"""SAML 2.0 Identity Provider, entity ID https://idp.example.com"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, Response, abort, g, make_response, redirect, render_template_string, request
from lxml import etree
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

from common import page
from common.saml import (BINDING_REDIRECT, NAMEID_PERSISTENT, NS, SamlError, add_key_descriptor, load_config, now, q,
                         read_metadata, stamp)
from idp.core import build_response, read_redirect_request

COOKIE = "__Host-idp_session"
HERE = Path(__file__).resolve().parent
RELEASED = ("username", "email", "displayName", "role")
MAX_FAILURES, LOCK_SECONDS = 5, 60

LOGIN = """<h1>Sign in</h1><p class="note">{{ sp }} asked this identity provider to authenticate you.</p>
{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}
<form method="post" action="/login"><input type="hidden" name="txn" value="{{ txn }}">
<label for="u">Username</label><input id="u" name="username" autocomplete="username" required autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<br><button>Sign in</button></form>"""
POST_BACK = """<h1>Returning you to the service</h1>
<form id="f" method="post" action="{{ acs }}"><input type="hidden" name="SAMLResponse" value="{{ response }}">
<input type="hidden" name="RelayState" value="{{ relay }}"><noscript><button>Continue</button></noscript></form>
<script nonce="{{ nonce }}">document.getElementById("f").submit()</script>"""


def idp_metadata(cfg, signing_cert):
    root = etree.Element(q("md", "EntityDescriptor"), nsmap={"md": NS["md"]}, entityID=cfg["entity_id"],
                         validUntil=stamp(now() + dt.timedelta(days=cfg["metadata_valid_days"])))
    role = etree.SubElement(root, q("md", "IDPSSODescriptor"), WantAuthnRequestsSigned="true",
                            protocolSupportEnumeration=NS["samlp"])
    add_key_descriptor(role, "signing", signing_cert)
    etree.SubElement(role, q("md", "NameIDFormat")).text = NAMEID_PERSISTENT
    etree.SubElement(role, q("md", "SingleSignOnService"), Binding=BINDING_REDIRECT,
                     Location=cfg["base_url"] + cfg["sso_path"])
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)


def create_app(entity_dir=HERE, config=None):
    entity_dir = Path(entity_dir)
    cfg = config or load_config(HERE)
    key = (entity_dir / "keys/signing.key").read_bytes()
    cert = (entity_dir / "keys/signing.crt").read_bytes()
    users = json.loads((HERE / "users.json").read_text(encoding="utf-8"))
    metadata = idp_metadata(cfg, cert)
    trusted = entity_dir / "trusted/sp-metadata.xml"
    dummy_hash = generate_password_hash(secrets.token_hex(8))
    # Pairwise identifiers stay stable for one installation but reveal nothing about the username.
    pairwise_key = hashlib.sha256(b"pairwise-id" + key).digest()
    lock = threading.Lock()
    sessions, pending, seen, failures = {}, {}, {}, {}

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

    def show(body, status=200, form_action="'self'", **values):
        inner = Markup(render_template_string(body, nonce=g.nonce, **values))
        out = make_response(page.render("Identity Provider", "Identity Provider - idp.example.com", "#1f4e79", g.nonce, inner), status)
        return page.security_headers(out, g.nonce, form_action)

    def fail(message, status=400):
        app.logger.warning("rejected: %s", message)
        return show('<h1>Request refused</h1><p class="err">{{ m }}</p>', status, m=message)

    def prune():
        t = time.time()
        for store in (sessions, pending, seen):
            for k in [k for k, v in store.items() if v["until"] < t]:
                del store[k]

    def current_session():
        with lock:
            prune()
            return sessions.get(request.cookies.get(COOKIE, ""))

    def respond(req, sp, sess):
        user = users[sess["user"]]
        subject = hmac.new(pairwise_key, (sp["entity_id"] + "|" + sess["user"]).encode(), hashlib.sha256).hexdigest()
        attributes = {"username": sess["user"], **{k: user[k] for k in RELEASED if k != "username"}}
        xml = build_response(cfg, sp, req, subject, attributes, sess["login"], key, cert)
        app.logger.warning("issued Response for %s to %s (InResponseTo %s)", sess["user"], sp["entity_id"], req["id"])
        return show(POST_BACK, form_action=req["acs"], acs=req["acs"], relay=req["relay_state"],
                    response=base64.b64encode(xml).decode())

    @app.before_request
    def start():
        g.nonce = secrets.token_urlsafe(16)
        if request.host != cfg["host"]:
            abort(421)

    @app.get("/")
    def home():
        sess = current_session()
        return show("""<h1>Identity Provider</h1>{% if u %}<p>Signed in as <b>{{ u }}</b>.</p>
<form method="post" action="/logout"><button>Sign out of the IdP</button></form>{% else %}<p>No active IdP session.</p>{% endif %}
<p><a href="/metadata">SAML metadata</a></p>""", u=sess and sess["user"])

    @app.get("/metadata")
    def show_metadata():
        return Response(metadata, mimetype="application/samlmetadata+xml")

    @app.get(cfg["sso_path"])
    def sso():
        if not trusted.exists():
            return fail("No service provider is registered: import the SP metadata first.", 403)
        try:
            sp = read_metadata(trusted.read_bytes())
            req = read_redirect_request(request.query_string.decode("ascii", "replace"), sp, cfg["base_url"] + cfg["sso_path"])
        except SamlError as exc:
            return fail("AuthnRequest refused: %s." % exc, 403)
        sess = current_session()
        with lock:
            if req["id"] in seen:
                return fail("AuthnRequest refused: this request was already used.", 403)
            seen[req["id"]] = {"until": time.time() + 900}
        if sess and not req["force"]:
            return respond(req, sp, sess)
        txn = secrets.token_urlsafe(32)
        with lock:
            pending[txn] = {"req": req, "sp": sp, "until": time.time() + 600}
        return redirect("/login?txn=" + txn, 303)

    @app.get("/login")
    def login_form():
        txn = request.args.get("txn", "")
        entry = pending.get(txn)
        if not entry or entry["until"] < time.time():
            return fail("This sign-in has expired. Open the service again.")
        return show(LOGIN, sp=entry["sp"]["entity_id"], txn=txn, error=None)

    @app.post("/login")
    def login():
        txn, username = request.form.get("txn", ""), request.form.get("username", "").strip().lower()
        entry = pending.get(txn)
        if not entry or entry["until"] < time.time():
            return fail("This sign-in has expired. Open the service again.")
        with lock:
            recent = [t for t in failures.get(username, []) if t > time.time() - LOCK_SECONDS]
        if len(recent) >= MAX_FAILURES:
            return show(LOGIN, 429, sp=entry["sp"]["entity_id"], txn=txn, error="Too many attempts. Wait a minute and try again.")
        user = users.get(username)
        # The dummy hash keeps the response time the same for unknown usernames.
        good = check_password_hash(user["password_hash"] if user else dummy_hash, request.form.get("password", ""))
        if not (user and good):
            with lock:
                if len(failures) > 1000:
                    failures.clear()
                failures[username] = recent + [time.time()]
            return show(LOGIN, 401, sp=entry["sp"]["entity_id"], txn=txn, error="Wrong username or password.")
        until = now() + dt.timedelta(seconds=cfg["session_lifetime_seconds"])
        sess = {"user": username, "until": until.timestamp(),
                "login": {"at": now(), "index": "_" + secrets.token_hex(16), "expires": until}}
        sid = secrets.token_urlsafe(32)
        with lock:
            if pending.pop(txn, None) is None:
                return fail("This sign-in was already used.")
            failures.pop(username, None)
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            sessions[sid] = sess
        out = respond(entry["req"], entry["sp"], sess)
        out.set_cookie(COOKIE, sid, secure=True, httponly=True, samesite="Lax", path="/")
        return out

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
