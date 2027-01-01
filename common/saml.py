"""Small helpers shared by the IdP and the SP: XML parsing, certificates, metadata."""
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree

NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "xenc": "http://www.w3.org/2001/04/xmlenc#",
}
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
NAMEID_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
NAMEID_ENTITY = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"


class SamlError(Exception):
    """A SAML message or metadata file that must not be accepted."""


def q(prefix, name):
    return "{%s}%s" % (NS[prefix], name)


def parse_xml(data):
    """Parse untrusted XML: no DTDs, no entities, no network access."""
    if isinstance(data, str):
        data = data.encode()
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(data, parser)
    except etree.XMLSyntaxError as exc:
        raise SamlError("malformed XML: %s" % exc) from exc
    if root.getroottree().docinfo.doctype:
        raise SamlError("DTDs are not allowed")
    return root


def now():
    return dt.datetime.now(dt.timezone.utc)


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def load_config(entity_dir):
    return json.loads((Path(entity_dir) / "config.json").read_text(encoding="utf-8"))


def cert_body(pem):
    """Base64 DER of a PEM certificate, as it is written inside ds:X509Certificate."""
    cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
    return base64.b64encode(cert.public_bytes(Encoding.DER)).decode()


def body_to_pem(body):
    raw = "".join(body.split())
    lines = [raw[i:i + 64] for i in range(0, len(raw), 64)]
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines)


def fingerprint(body):
    digest = hashlib.sha256(base64.b64decode("".join(body.split()))).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def add_key_descriptor(parent, use, cert_pem, enc_methods=()):
    kd = etree.SubElement(parent, q("md", "KeyDescriptor"), use=use)
    info = etree.SubElement(kd, q("ds", "KeyInfo"), nsmap={"ds": NS["ds"]})
    data = etree.SubElement(info, q("ds", "X509Data"))
    etree.SubElement(data, q("ds", "X509Certificate")).text = cert_body(cert_pem)
    for alg in enc_methods:
        etree.SubElement(kd, q("md", "EncryptionMethod"), Algorithm=alg)


def read_metadata(data, expected_entity_id=None):
    """Read an IdP or SP metadata document and check that it is usable."""
    root = parse_xml(data)
    if root.tag != q("md", "EntityDescriptor"):
        raise SamlError("not an EntityDescriptor")
    info = {"entity_id": root.get("entityID"), "valid_until": root.get("validUntil")}
    if expected_entity_id and info["entity_id"] != expected_entity_id:
        raise SamlError("metadata is for %s, expected %s" % (info["entity_id"], expected_entity_id))
    if info["valid_until"] and parse_time(info["valid_until"]) <= now():
        raise SamlError("metadata expired at %s" % info["valid_until"])
    role = root.find("md:IDPSSODescriptor", NS)
    info["role"] = "IdP"
    if role is None:
        role = root.find("md:SPSSODescriptor", NS)
        info["role"] = "SP"
    if role is None:
        raise SamlError("no IdP or SP role in the metadata")
    for use in ("signing", "encryption"):
        certs = role.xpath("md:KeyDescriptor[not(@use) or @use='%s']//ds:X509Certificate/text()" % use, namespaces=NS)
        info[use] = ["".join(c.split()) for c in certs]
    if not info["signing"]:
        raise SamlError("metadata has no signing certificate")
    if info["role"] == "IdP":
        info["endpoints"] = [(e.get("Binding"), e.get("Location")) for e in role.findall("md:SingleSignOnService", NS)]
    else:
        info["endpoints"] = [(e.get("Binding"), e.get("Location")) for e in role.findall("md:AssertionConsumerService", NS)]
        if not info["encryption"]:
            raise SamlError("SP metadata has no encryption certificate")
    return info
