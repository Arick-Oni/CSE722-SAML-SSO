"""SAML 2.0 Service Provider, entity ID https://sp.example.com, hosting two protected services."""
import datetime as dt
import secrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, Response, abort, g, make_response, redirect, render_template_string, request
from lxml import etree
from markupsafe import Markup
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

from common import page
from common.saml import (BINDING_POST, NAMEID_PERSISTENT, NS, RSA_SHA256, SamlError, add_key_descriptor, load_config,
                         now, parse_xml, q, read_metadata, stamp)

COOKIE = "__Host-sp_session"
HERE = Path(__file__).resolve().parent
PENDING_SECONDS = 600

HOME = """<h1>Service Provider</h1><p>Both services need a sign-in at the identity provider.</p><ul>
{% for path, label in services.items() %}<li><a href="/{{ path }}">{{ label }}</a> - {{ "signed in" if path in active else "no session yet" }}</li>{% endfor %}</ul>
<p><a href="/metadata">SAML metadata</a></p>
{% if active %}<form method="post" action="/logout"><button>Clear the SP session</button></form>{% endif %}"""
SERVICE = """<h1>{{ label }}</h1><p>Signed in as <b>{{ s.attributes.displayName[0] }}</b>.</p>
<nav>{% for path, l in services.items() %}<a href="/{{ path }}">{{ l }}</a>{% endfor %}<a href="/">Home</a></nav>
<h2>Attributes released by the IdP</h2><table>{% for k, v in s.attributes.items() %}<tr><th>{{ k }}</th><td>{{ v | join(", ") }}</td></tr>{% endfor %}
<tr><th>NameID (persistent)</th><td>{{ s.name_id }}</td></tr></table>
<h2>SAML login used for this service</h2><table>
<tr><th>Issuer</th><td>{{ s.issuer }}</td></tr><tr><th>Audience</th><td>{{ s.audience }}</td></tr>
<tr><th>Our AuthnRequest ID</th><td>{{ s.request_id }}</td></tr><tr><th>Assertion ID</th><td>{{ s.assertion_id }}</td></tr>
<tr><th>Valid</th><td>{{ s.not_before }} to {{ s.not_on_or_after }}</td></tr>
<tr><th>Password entered at</th><td>{{ s.authn_instant }}</td></tr><tr><th>IdP session index</th><td>{{ s.session_index }}</td></tr></table>
{% if s.xml %}<h2>Assertion after decryption at the SP</h2><details><summary>Show the verified XML</summary><pre>{{ s.xml }}</pre></details>{% endif %}"""


def sp_metadata(cfg, signing_cert, encryption_cert):
    root = etree.Element(q("md", "EntityDescriptor"), nsmap={"md": NS["md"]}, entityID=cfg["entity_id"],
                         validUntil=stamp(now() + dt.timedelta(days=cfg["metadata_valid_days"])))
    role = etree.SubElement(root, q("md", "SPSSODescriptor"), AuthnRequestsSigned="true", WantAssertionsSigned="true",
                            protocolSupportEnumeration=NS["samlp"])
    add_key_descriptor(role, "signing", signing_cert)
    add_key_descriptor(role, "encryption", encryption_cert, ("http://www.w3.org/2009/xmlenc11#aes256-gcm",
                                                             "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"))
    etree.SubElement(role, q("md", "NameIDFormat")).text = NAMEID_PERSISTENT
    etree.SubElement(role, q("md", "AssertionConsumerService"), Binding=BINDING_POST,
                     Location=cfg["base_url"] + cfg["acs_path"], index="0", isDefault="true")
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)


def create_app(entity_dir=HERE, config=None):
    entity_dir = Path(entity_dir)
    cfg = config or load_config(HERE)
    pem = {n: (entity_dir / "keys" / n).read_text() for n in ("signing.key", "signing.crt", "encryption.key", "encryption.crt")}
    metadata = sp_metadata(cfg, pem["signing.crt"], pem["encryption.crt"])
    trusted = entity_dir / "trusted/idp-metadata.xml"
    lock = threading.Lock()
    sessions, used_assertions = {}, {}

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 512 * 1024
    app.config["MAX_FORM_MEMORY_SIZE"] = 512 * 1024

    def saml_auth(purpose):
        """python3-saml with the IdP taken from imported metadata.

        purpose 'signing' signs AuthnRequests; purpose 'encryption' decrypts assertions, so the
        two private keys never do each other's job.
        """
        if not trusted.exists():
            raise SamlError("no identity provider is registered: import the IdP metadata first")
        xml = trusted.read_bytes()
        read_metadata(xml, cfg["trusted_idp_entity_id"])
        idp = OneLogin_Saml2_IdPMetadataParser.parse(xml, entity_id=cfg["trusted_idp_entity_id"])["idp"]
        settings = {
            "strict": True, "debug": False,
            "sp": {"entityId": cfg["entity_id"], "NameIDFormat": NAMEID_PERSISTENT,
                   "assertionConsumerService": {"url": cfg["base_url"] + cfg["acs_path"], "binding": BINDING_POST},
                   "x509cert": pem[purpose + ".crt"], "privateKey": pem[purpose + ".key"]},
            "idp": idp,
            "security": {"authnRequestsSigned": True, "wantMessagesSigned": True, "wantAssertionsSigned": True,
                         "wantAssertionsEncrypted": True, "wantNameId": True, "wantAttributeStatement": True,
                         "requestedAuthnContext": False, "signatureAlgorithm": RSA_SHA256,
                         "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
                         "rejectDeprecatedAlgorithm": True},
        }
        req = {"https": "on", "http_host": cfg["host"], "script_name": request.path,
               "get_data": request.args.to_dict(), "post_data": request.form.to_dict()}
        return OneLogin_Saml2_Auth(req, old_settings=settings)

    def show(body, status=200, **values):
        inner = Markup(render_template_string(body, **values))
        out = make_response(page.render("Service Provider", "Service Provider - sp.example.com", "#226a4a", g.nonce, inner), status)
        return page.security_headers(out, g.nonce)

    def fail(message, status=403):
        app.logger.warning("rejected: %s", message)
        return show('<h1>Sign-in refused</h1><p class="err">{{ m }}</p><p><a href="/">Back to the start</a></p>', status, m=message)

    def prune():
        t = time.time()
        for k in [k for k, v in sessions.items() if v["until"] < t]:
            del sessions[k]
        for k in [k for k, v in used_assertions.items() if v < t]:
            del used_assertions[k]

    def current():
        prune()
        return sessions.get(request.cookies.get(COOKIE, ""))

    def set_cookie(out, sid):
        out.set_cookie(COOKIE, sid, secure=True, httponly=True, samesite="Lax", path="/")
        return out

    @app.before_request
    def start():
        g.nonce = secrets.token_urlsafe(16)
        if request.host != cfg["host"]:
            abort(421)

    @app.get("/")
    def home():
        with lock:
            sess = current()
            active = [k for k, v in (sess or {"services": {}})["services"].items() if v["until"] > time.time()]
        return show(HOME, services=cfg["services"], active=active)

    @app.get("/metadata")
    def show_metadata():
        return Response(metadata, mimetype="application/samlmetadata+xml")

    def service(name):
        with lock:
            sess = current()
            login = sess and sess["services"].get(name)
        if login and login["until"] > time.time():
            return show(SERVICE, label=cfg["services"][name], services=cfg["services"], s=login)
        # No valid login for this service: send the browser to the IdP with a signed AuthnRequest.
        # Each service keeps its own login, so the second one also asks the IdP, which answers
        # from its existing session without showing the password form. That is the SSO step.
        try:
            auth = saml_auth("signing")
        except SamlError as exc:
            return fail("Cannot start a sign-in: %s." % exc, 503)
        relay = secrets.token_urlsafe(32)
        target = auth.login(return_to=relay)
        out = redirect(target, 302)
        out.headers["Cache-Control"] = "no-store"
        with lock:
            sess = current()
            if sess is None:
                sid = secrets.token_urlsafe(32)
                sess = sessions[sid] = {"services": {}, "pending": {}, "until": 0}
                set_cookie(out, sid)
            sess["until"] = max(sess["until"], time.time() + cfg["session_lifetime_seconds"])
            if len(sess["pending"]) >= 20:
                sess["pending"].clear()
            sess["pending"][relay] = {"request_id": auth.get_last_request_id(), "service": name,
                                      "until": time.time() + PENDING_SECONDS}
        app.logger.warning("no session for /%s: AuthnRequest %s sent to the IdP", name, auth.get_last_request_id())
        return out

    for service_name in cfg["services"]:
        app.add_url_rule("/" + service_name, service_name, lambda n=service_name: service(n), methods=["GET"])

    @app.post(cfg["acs_path"])
    def acs():
        with lock:
            sess = current()
            # One use only, and only in the browser session that started the login.
            wait = sess and sess["pending"].pop(request.form.get("RelayState", ""), None)
        if not wait or wait["until"] < time.time():
            return fail("This response does not belong to a sign-in started in this browser.")
        try:
            auth = saml_auth("encryption")
            # Checks: Response and Assertion signatures against the certificate from the IdP metadata,
            # Issuer, Destination, Audience, Recipient, InResponseTo, and the validity period.
            auth.process_response(request_id=wait["request_id"])
        except SamlError as exc:
            return fail("Cannot check the response: %s." % exc, 503)
        except Exception as exc:  # python3-saml raises library errors for unreadable messages
            return fail("SAML Response refused: %s." % exc)
        if auth.get_errors() or not auth.is_authenticated():
            return fail("SAML Response refused: %s" % (auth.get_last_error_reason() or ", ".join(auth.get_errors())))
        assertion_id = auth.get_last_assertion_id()
        doc = parse_xml(auth.get_last_response_xml())
        if doc.get("InResponseTo") != wait["request_id"]:  # the library accepts a missing attribute
            return fail("SAML Response refused: InResponseTo is missing.")
        assertion = doc.find(".//saml:Assertion", NS)
        conditions = assertion.find("saml:Conditions", NS)
        authn = assertion.find("saml:AuthnStatement", NS)
        until = time.time() + cfg["session_lifetime_seconds"]
        if auth.get_session_expiration():
            until = min(until, auth.get_session_expiration())
        login = {
            "until": until, "attributes": auth.get_attributes(), "name_id": auth.get_nameid(),
            "issuer": assertion.findtext("saml:Issuer", namespaces=NS), "audience": assertion.findtext(".//saml:Audience", namespaces=NS),
            "request_id": wait["request_id"], "assertion_id": assertion_id, "not_before": conditions.get("NotBefore"),
            "not_on_or_after": conditions.get("NotOnOrAfter"), "authn_instant": authn.get("AuthnInstant"),
            "session_index": auth.get_session_index(),
            "xml": etree.tostring(assertion, encoding="unicode") if cfg["show_decrypted_assertion"] else None,
        }
        sid = secrets.token_urlsafe(32)
        with lock:
            if assertion_id in used_assertions:
                return fail("SAML Response refused: this assertion was already used.")
            used_assertions[assertion_id] = time.time() + 900
            if any(s["name_id"] != login["name_id"] for s in sess["services"].values()):
                sess["services"].clear()
            sess["services"][wait["service"]] = login
            sess["until"] = until
            # New session ID after login, so an ID known before login is worthless.
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            sessions[sid] = sess
        app.logger.warning("accepted assertion %s for /%s", assertion_id, wait["service"])
        return set_cookie(redirect("/" + wait["service"], 303), sid)

    @app.post("/logout")
    def logout():
        with lock:
            sessions.pop(request.cookies.get(COOKIE, ""), None)
        out = redirect("/", 303)
        out.delete_cookie(COOKIE, secure=True, httponly=True, samesite="Lax", path="/")
        return out

    return app


if __name__ == "__main__":
    from common.server import serve
    serve(create_app(), load_config(HERE), HERE / "keys")
