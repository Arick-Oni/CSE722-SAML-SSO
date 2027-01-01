"""Protocol tests. Run from the project folder: .venv\\Scripts\\python -m unittest -v tests.test_saml

Both apps run in this process with fresh keys in a temporary folder, so nothing on port 443 is needed.
"""
import base64
import contextlib
import datetime as dt
import html
import io
import logging
import re
import shutil
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, quote_plus, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.saml import NS, load_config, now, parse_xml, read_metadata
from idp.app import create_app as create_idp
from idp.core import build_response, sign
from scripts.gen_keys import generate
from scripts.make_users import USERS
from sp.app import create_app as create_sp

IDP, SP = "https://idp.example.com", "https://sp.example.com"
logging.disable(logging.CRITICAL)


def fields(page):
    return {k: html.unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', page)}


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        with contextlib.redirect_stdout(io.StringIO()):
            generate(cls.tmp / "a")
            generate(cls.tmp / "other")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.dir = self.tmp / "a"
        self.idp_app, self.sp_app = create_idp(self.dir / "idp"), create_sp(self.dir / "sp")
        self.idp = self.idp_app.test_client()
        self.sp = self.sp_app.test_client()
        self.idp_md = self.idp.get("/metadata", base_url=IDP).data
        self.sp_md = self.sp.get("/metadata", base_url=SP).data
        for entity, md, name in (("idp", self.sp_md, "sp"), ("sp", self.idp_md, "idp")):
            (self.dir / entity / "trusted").mkdir(exist_ok=True)
            self.trust(entity, name, md)

    def trust(self, entity, name, data):
        (self.dir / entity / "trusted" / (name + "-metadata.xml")).write_bytes(data)

    def start(self, service="service1"):
        r = self.sp.get("/" + service, base_url=SP)
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.location.startswith(IDP + "/sso?SAMLRequest="))
        return r.location

    def to_idp(self, location):
        return self.idp.get("/sso?" + urlsplit(location).query, base_url=IDP)

    def login(self, location, user="alice", password=None):
        r = self.to_idp(location)
        self.assertEqual(r.status_code, 303)
        txn = parse_qs(urlsplit(r.location).query)["txn"][0]
        return self.idp.post("/login", base_url=IDP, data={"txn": txn, "username": user, "password": password or USERS[user][0]})

    def acs(self, form):
        return self.sp.post("/acs", base_url=SP, data=form)

    def forge(self, location, key_dir=None, **kw):
        """A Response to a real pending request, built with the IdP's code but deliberately odd."""
        params = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        request_id = parse_xml(zlib.decompress(base64.b64decode(params["SAMLRequest"]), -15)).get("ID")
        cfg = dict(load_config(ROOT / "idp"), **kw.pop("cfg", {}))
        keys = (key_dir or self.dir) / "idp/keys"
        req = {"id": kw.pop("in_response_to", request_id), "acs": kw.pop("acs", SP + "/acs")}
        login = {"at": now(), "index": "_x", "expires": now() + dt.timedelta(hours=1)}
        xml = build_response(cfg, read_metadata(self.sp_md), req, "subject", {"username": "mallory", "displayName": "M"},
                             login, (keys / "signing.key").read_bytes(), (keys / "signing.crt").read_bytes(), **kw)
        return {"SAMLResponse": base64.b64encode(xml).decode(), "RelayState": params["RelayState"]}

    def refused(self, form, reason):
        r = self.acs(form)
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn(reason.lower(), html.unescape(r.text).lower())
        self.assertEqual(self.sp.get("/service1", base_url=SP).status_code, 302)


class Flow(Case):
    def test_login_then_sso_to_second_service(self):
        r = self.login(self.start("service1"))
        self.assertEqual(r.status_code, 200)
        done = self.acs(fields(r.text))
        self.assertEqual((done.status_code, done.location), (303, "/service1"))
        first = self.sp.get("/service1", base_url=SP).text
        for value in ("alice", "alice@example.com", "Alice Rahman", "student"):
            self.assertIn(value, first)
        # Service B: a new request reaches the IdP, which answers at once with no login page.
        r = self.to_idp(self.start("service2"))
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("password", r.text)
        self.assertEqual(self.acs(fields(r.text)).location, "/service2")
        second = self.sp.get("/service2", base_url=SP).text
        row = lambda page, name: re.search(name + r"</th><td>([^<]+)", page).group(1)
        for same in ("IdP session index", "Password entered at", r"NameID \(persistent\)"):
            self.assertEqual(row(first, same), row(second, same))
        self.assertNotEqual(row(first, "Assertion ID"), row(second, "Assertion ID"))

    def test_response_shows_only_ciphertext(self):
        xml = base64.b64decode(fields(self.login(self.start()).text)["SAMLResponse"])
        doc = parse_xml(xml)
        self.assertIsNone(doc.find(".//saml:Assertion", NS))
        self.assertIsNotNone(doc.find("saml:EncryptedAssertion/xenc:EncryptedData", NS))
        self.assertIsNotNone(doc.find("ds:Signature", NS))
        self.assertNotIn(b"alice", xml)

    def test_wrong_password_and_unknown_user(self):
        for user, password in (("alice", "nope"), ("nobody", "nope")):
            r = self.login(self.start(), user, password)
            self.assertEqual(r.status_code, 401)
            self.assertNotIn("SAMLResponse", r.text)

    def test_lockout_after_repeated_failures(self):
        for _ in range(5):
            self.login(self.start(), "bob", "nope")
        self.assertEqual(self.login(self.start(), "bob").status_code, 429)


class IdpRefuses(Case):
    def check(self, query, reason):
        r = self.idp.get("/sso?" + query, base_url=IDP)
        self.assertEqual(r.status_code, 403)
        self.assertIn(reason, html.unescape(r.text))

    def test_unsigned_request(self):
        q = urlsplit(self.start()).query
        self.check(q.split("&SigAlg")[0], "not signed")

    def test_altered_request(self):
        q = urlsplit(self.start()).query
        self.check(re.sub(r"RelayState=[^&]+", "RelayState=changed", q), "does not match")
        raw = parse_qs(q)["SAMLRequest"][0]
        xml = zlib.decompress(base64.b64decode(raw), -15).replace(b"sp.example.com/acs", b"evil.example.com/a")
        c = zlib.compressobj(wbits=-15)
        bad = quote_plus(base64.b64encode(c.compress(xml) + c.flush()).decode())
        self.check(re.sub(r"SAMLRequest=[^&]+", "SAMLRequest=" + bad, q), "does not match")

    def test_replayed_request(self):
        location = self.start()
        self.assertEqual(self.to_idp(location).status_code, 303)
        self.check(urlsplit(location).query, "already used")

    def test_expired_request(self):
        location = self.start()
        with mock.patch("idp.core.now", lambda: now() + dt.timedelta(minutes=10)):
            self.check(urlsplit(location).query, "too old")

    def test_sp_certificate_mismatch(self):
        other = create_sp(self.tmp / "other/sp").test_client().get("/metadata", base_url=SP).data
        self.trust("idp", "sp", other)
        self.check(urlsplit(self.start()).query, "does not match the signing certificate in the SP metadata")

    def test_no_sp_metadata(self):
        location = self.start()
        (self.dir / "idp/trusted/sp-metadata.xml").unlink()
        self.check(urlsplit(location).query, "import the SP metadata")


class SpRefuses(Case):
    def test_forge_helper_is_accepted_when_nothing_is_wrong(self):
        self.assertEqual(self.acs(self.forge(self.start())).status_code, 303)

    def test_signed_by_another_key(self):
        self.refused(self.forge(self.start(), key_dir=self.tmp / "other"), "signature validation failed")

    def test_unsigned_assertion(self):
        self.refused(self.forge(self.start(), sign_assertion=False), "assertion of the response is not signed")

    def test_unsigned_response(self):
        self.refused(self.forge(self.start(), sign_response=False), "message of the response is not signed")

    def test_unencrypted_assertion(self):
        self.refused(self.forge(self.start(), encrypted=False), "not encrypted")

    def test_wrong_audience(self):
        self.refused(self.forge(self.start(), audience="https://other.example.com"), "not a valid audience")

    def test_wrong_issuer(self):
        self.refused(self.forge(self.start(), cfg={"entity_id": "https://evil.example.com"}), "invalid issuer")

    def test_expired(self):
        self.refused(self.forge(self.start(), issued=now() - dt.timedelta(hours=1)), "expired")

    def test_not_yet_valid(self):
        self.refused(self.forge(self.start(), issued=now() + dt.timedelta(hours=1)), "not yet valid")

    def test_answer_to_another_request(self):
        self.refused(self.forge(self.start(), in_response_to="_other"), "InResponseTo")

    def test_answer_that_names_no_request(self):
        def strip_then_sign(element, *keys):
            for node in element.iter():
                node.attrib.pop("InResponseTo", None)
            return sign(element, *keys)
        with mock.patch("idp.core.sign", strip_then_sign):
            form = self.forge(self.start())
        self.refused(form, "InResponseTo is missing")

    def test_wrong_destination(self):
        self.refused(self.forge(self.start(), acs=SP + "/other"), "received at")

    def test_altered_response(self):
        form = self.forge(self.start())
        xml = base64.b64decode(form["SAMLResponse"])
        value = re.search(rb"<xenc:CipherValue>([^<]{40,})</xenc:CipherValue>\s*</xenc:CipherData>\s*</xenc:EncryptedData>", xml)
        at = value.start(1) + 30
        flipped = xml[:at] + (b"A" if xml[at:at + 1] != b"A" else b"B") + xml[at + 1:]
        self.refused(dict(form, SAMLResponse=base64.b64encode(flipped).decode()), "failed to decrypt")

    def test_replayed_response(self):
        form = self.forge(self.start())
        self.assertEqual(self.acs(form).status_code, 303)
        self.assertEqual(self.acs(form).status_code, 403)

    def test_response_in_another_browser(self):
        form = self.forge(self.start())
        stranger = self.sp_app.test_client().post("/acs", base_url=SP, data=form)
        self.assertEqual(stranger.status_code, 403)

    def test_idp_certificate_mismatch(self):
        other = create_idp(self.tmp / "other/idp").test_client().get("/metadata", base_url=IDP).data
        location = self.start()
        form = fields(self.login(location).text)
        self.trust("sp", "idp", other)
        self.refused(form, "signature validation failed")

    def test_old_sp_encryption_certificate_at_idp(self):
        old = re.search(rb'use="encryption".*?<ds:X509Certificate>([^<]+)',
                        create_sp(self.tmp / "other/sp").test_client().get("/metadata", base_url=SP).data, re.S).group(1)
        new = re.search(rb'use="encryption".*?<ds:X509Certificate>([^<]+)', self.sp_md, re.S).group(1)
        self.trust("idp", "sp", self.sp_md.replace(new, old))
        self.refused(fields(self.login(self.start()).text), "failed to decrypt")

    def test_wrong_entity_id_or_missing_metadata(self):
        self.trust("sp", "idp", self.idp_md.replace(b'entityID="https://idp', b'entityID="https://xyz'))
        self.assertEqual(self.sp.get("/service1", base_url=SP).status_code, 503)
        (self.dir / "sp/trusted/idp-metadata.xml").unlink()
        self.assertEqual(self.sp.get("/service1", base_url=SP).status_code, 503)


if __name__ == "__main__":
    unittest.main()
