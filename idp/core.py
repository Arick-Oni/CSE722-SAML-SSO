"""IdP protocol logic: check a signed AuthnRequest, build a signed and encrypted Response."""
import base64
import binascii
import datetime as dt
import secrets
import zlib
from urllib.parse import unquote_plus

import xmlsec
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from lxml import etree

from common.saml import (BINDING_POST, NAMEID_ENTITY, NAMEID_PERSISTENT, NS, RSA_SHA256, SamlError, body_to_pem,
                         now, parse_time, parse_xml, q, stamp)

MAX_REQUEST = 64 * 1024
REQUEST_MAX_AGE = dt.timedelta(minutes=5)
CLOCK_SKEW = dt.timedelta(minutes=2)


def read_redirect_request(query_string, sp, sso_url):
    """Validate an AuthnRequest that arrived over HTTP-Redirect.

    With this binding the signature is not inside the XML. It covers the exact octets
    SAMLRequest=...&RelayState=...&SigAlg=... of the query string, so the raw, still
    URL-encoded values are used here.
    """
    raw = {}
    for part in query_string.split("&"):
        key, _, value = part.partition("=")
        if key in raw:
            raise SamlError("repeated parameter %s" % key)
        raw[key] = value
    if "SAMLRequest" not in raw:
        raise SamlError("no SAMLRequest")
    if not raw.get("Signature") or not raw.get("SigAlg"):
        raise SamlError("the AuthnRequest is not signed")
    if unquote_plus(raw["SigAlg"]) != RSA_SHA256:
        raise SamlError("signature algorithm not allowed")
    signed = "&".join("%s=%s" % (k, raw[k]) for k in ("SAMLRequest", "RelayState", "SigAlg") if k in raw).encode()
    try:
        signature = base64.b64decode(unquote_plus(raw["Signature"]), validate=True)
        deflated = base64.b64decode(unquote_plus(raw["SAMLRequest"]), validate=True)
    except binascii.Error as exc:
        raise SamlError("bad base64") from exc
    if not any(_rsa_ok(cert, signature, signed) for cert in sp["signing"]):
        raise SamlError("AuthnRequest signature does not match the signing certificate in the SP metadata")

    try:
        inflater = zlib.decompressobj(-15)
        xml = inflater.decompress(deflated, MAX_REQUEST)
    except zlib.error as exc:
        raise SamlError("bad DEFLATE data") from exc
    if inflater.unconsumed_tail:
        raise SamlError("AuthnRequest too large")
    root = parse_xml(xml)
    if root.tag != q("samlp", "AuthnRequest") or root.get("Version") != "2.0":
        raise SamlError("not a SAML 2.0 AuthnRequest")
    if (root.findtext("saml:Issuer", namespaces=NS) or "").strip() != sp["entity_id"]:
        raise SamlError("the issuer is not a registered SP")
    if root.get("Destination") != sso_url:
        raise SamlError("the request was addressed to another endpoint")
    try:
        issued = parse_time(root.get("IssueInstant") or "")
        fresh = now() - REQUEST_MAX_AGE <= issued <= now() + CLOCK_SKEW
    except (ValueError, TypeError) as exc:
        raise SamlError("bad IssueInstant") from exc
    if not fresh:
        raise SamlError("the request is too old or from the future")
    if root.get("IsPassive") in ("true", "1"):
        raise SamlError("IsPassive is not supported")
    allowed = [url for binding, url in sp["endpoints"] if binding == BINDING_POST]
    acs = root.get("AssertionConsumerServiceURL") or (allowed[0] if allowed else None)
    if acs not in allowed:
        raise SamlError("the ACS URL is not in the SP metadata")
    if not root.get("ID"):
        raise SamlError("the request has no ID")
    return {"id": root.get("ID"), "acs": acs, "relay_state": unquote_plus(raw.get("RelayState", "")),
            "force": root.get("ForceAuthn") in ("true", "1"), "xml": xml.decode()}


def _rsa_ok(cert_body, signature, data):
    public = x509.load_pem_x509_certificate(body_to_pem(cert_body).encode()).public_key()
    try:
        public.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def _issuer(parent, entity_id):
    etree.SubElement(parent, q("saml", "Issuer"), Format=NAMEID_ENTITY).text = entity_id


def sign(element, key_pem, cert_pem):
    """Add an enveloped RSA-SHA256 signature over the element, right after its Issuer."""
    sig = xmlsec.template.create(element, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds")
    element.insert(1, sig)
    ref = xmlsec.template.add_reference(sig, xmlsec.Transform.SHA256, uri="#" + element.get("ID"))
    xmlsec.template.add_transform(ref, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(ref, xmlsec.Transform.EXCL_C14N)
    xmlsec.template.add_x509_data(xmlsec.template.ensure_key_info(sig))
    xmlsec.tree.add_ids(element, ["ID"])
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_memory(key_pem, xmlsec.KeyFormat.PEM)
    ctx.key.load_cert_from_memory(cert_pem, xmlsec.KeyFormat.PEM)
    ctx.sign(sig)


def encrypt(assertion, sp_cert_body):
    """Replace the assertion by EncryptedData: AES-256-GCM content, RSA-OAEP wrapped key."""
    enc = xmlsec.template.encrypted_data_create(
        assertion, xmlsec.Transform.AES256_GCM, type=xmlsec.EncryptionType.ELEMENT, ns="xenc")
    xmlsec.template.encrypted_data_ensure_cipher_value(enc)
    info = xmlsec.template.encrypted_data_ensure_key_info(enc, ns="ds")
    wrapped = xmlsec.template.add_encrypted_key(info, xmlsec.Transform.RSA_OAEP)
    xmlsec.template.encrypted_data_ensure_cipher_value(wrapped)
    manager = xmlsec.KeysManager()
    manager.add_key(xmlsec.Key.from_memory(body_to_pem(sp_cert_body), xmlsec.KeyFormat.CERT_PEM))
    ctx = xmlsec.EncryptionContext(manager)
    ctx.key = xmlsec.Key.generate(xmlsec.KeyData.AES, 256, xmlsec.KeyDataType.SESSION)
    ctx.encrypt_xml(enc, assertion)


def build_response(cfg, sp, request, subject, attributes, login, key_pem, cert_pem, encrypted=True,
                   sign_assertion=True, sign_response=True, issued=None, audience=None):
    """Return the Response XML. The last keyword arguments exist so tests can build bad ones."""
    issued = issued or now()
    expires = stamp(issued + dt.timedelta(seconds=cfg["assertion_lifetime_seconds"]))
    nsmap = {"samlp": NS["samlp"], "saml": NS["saml"]}
    resp = etree.Element(q("samlp", "Response"), nsmap=nsmap, ID="_" + secrets.token_hex(20), Version="2.0",
                         IssueInstant=stamp(issued), Destination=request["acs"], InResponseTo=request["id"])
    _issuer(resp, cfg["entity_id"])
    status = etree.SubElement(resp, q("samlp", "Status"))
    etree.SubElement(status, q("samlp", "StatusCode"), Value="urn:oasis:names:tc:SAML:2.0:status:Success")

    holder = etree.SubElement(resp, q("saml", "EncryptedAssertion")) if encrypted else resp
    a = etree.SubElement(holder, q("saml", "Assertion"), ID="_" + secrets.token_hex(20), Version="2.0",
                         IssueInstant=stamp(issued))
    _issuer(a, cfg["entity_id"])
    subj = etree.SubElement(a, q("saml", "Subject"))
    etree.SubElement(subj, q("saml", "NameID"), Format=NAMEID_PERSISTENT, NameQualifier=cfg["entity_id"],
                     SPNameQualifier=sp["entity_id"]).text = subject
    conf = etree.SubElement(subj, q("saml", "SubjectConfirmation"), Method="urn:oasis:names:tc:SAML:2.0:cm:bearer")
    etree.SubElement(conf, q("saml", "SubjectConfirmationData"), NotOnOrAfter=expires, Recipient=request["acs"],
                     InResponseTo=request["id"])
    cond = etree.SubElement(a, q("saml", "Conditions"), NotBefore=stamp(issued - dt.timedelta(seconds=30)),
                            NotOnOrAfter=expires)
    restriction = etree.SubElement(cond, q("saml", "AudienceRestriction"))
    etree.SubElement(restriction, q("saml", "Audience")).text = audience or sp["entity_id"]
    authn = etree.SubElement(a, q("saml", "AuthnStatement"), AuthnInstant=stamp(login["at"]),
                             SessionIndex=login["index"], SessionNotOnOrAfter=stamp(login["expires"]))
    ctx = etree.SubElement(authn, q("saml", "AuthnContext"))
    etree.SubElement(ctx, q("saml", "AuthnContextClassRef")).text = \
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    statement = etree.SubElement(a, q("saml", "AttributeStatement"))
    for key, value in attributes.items():
        attr = etree.SubElement(statement, q("saml", "Attribute"), Name=key,
                                NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
        etree.SubElement(attr, q("saml", "AttributeValue")).text = value

    # Order matters: sign the assertion, encrypt it, then sign the Response around the ciphertext.
    if sign_assertion:
        sign(a, key_pem, cert_pem)
    if encrypted:
        encrypt(a, sp["encryption"][0])
    if sign_response:
        sign(resp, key_pem, cert_pem)
    return etree.tostring(resp)
