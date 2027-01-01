"""End-to-end check of the running servers over real HTTPS. Add --no-hosts if the hosts file is not set up."""
import argparse
import html
import re
import socket
import ssl
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import requests

from common.saml import cert_body, fingerprint, load_config
from scripts.exchange_metadata import resolve_locally
from scripts.make_users import USERS

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--no-hosts", action="store_true")
args = ap.parse_args()
CFG = {n: load_config(ROOT / n) for n in ("idp", "sp")}
if args.no_hosts:
    resolve_locally([(c["host"], c["listen_ip"]) for c in CFG.values()])
CA = str(ROOT / "ca/ca.crt")
failed = 0


def check(label, ok, detail=""):
    global failed
    failed += not ok
    print("%s  %s%s" % ("PASS" if ok else "FAIL", label, "  (%s)" % detail if detail else ""))


def tls(host, old_protocols=False, **limits):
    ctx = ssl.create_default_context(cafile=CA)
    if old_protocols:  # let this client really offer TLS 1.1, so that a refusal comes from the server
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    for k, v in limits.items():
        setattr(ctx, k, v)
    with socket.create_connection((host, 443), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        return s.version(), s.cipher()[0], ssl.DER_cert_to_PEM_cert(s.getpeercert(True))


for name, cfg in CFG.items():
    host = cfg["host"]
    version, cipher, pem = tls(host)
    check("%s: TLS certificate verifies against the lab CA" % host, True, "%s, %s" % (version, cipher))
    saml = {p.name: fingerprint(cert_body(p.read_text())) for p in (ROOT / name / "keys").glob("*.crt") if p.name != "tls.crt"}
    check("%s: TLS certificate is not one of the SAML certificates" % host, fingerprint(cert_body(pem)) not in saml.values())
    try:
        requests.get(cfg["base_url"], timeout=10)
        check("%s: a client without the lab CA refuses the connection" % host, False)
    except requests.exceptions.SSLError:
        check("%s: a client without the lab CA refuses the connection" % host, True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            tls(host, True, minimum_version=ssl.TLSVersion.TLSv1_1, maximum_version=ssl.TLSVersion.TLSv1_1)
            check("%s: TLS 1.1 is refused by the server" % host, False)
        except (ssl.SSLError, OSError) as exc:
            reason = getattr(exc, "reason", None) or str(exc)
            check("%s: TLS 1.1 is refused by the server" % host, "ALERT" in reason.upper(), reason)
    r = requests.get("http://%s/service1" % host, allow_redirects=False, timeout=10)
    check("%s: plain HTTP GET is redirected" % host, r.status_code == 301 and r.headers["Location"] == "https://%s/service1" % host,
          "%s -> %s" % (r.status_code, r.headers.get("Location")))
    r = requests.post("http://%s/login" % host, data={"a": "b"}, allow_redirects=False, timeout=10)
    check("%s: plain HTTP POST is refused" % host, r.status_code == 403)

http = requests.Session()
http.verify = CA
fields = lambda page: {k: html.unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', page)}
for path in ("service1", "service2"):
    r = requests.get(CFG["sp"]["base_url"] + "/" + path, verify=CA, allow_redirects=False)
    check("unauthenticated /%s goes to the IdP" % path, r.status_code == 302 and r.headers["Location"].startswith(CFG["idp"]["base_url"] + "/sso?"))
r = http.get(CFG["sp"]["base_url"] + "/service1")
check("Service A shows the IdP login page", r.url.startswith(CFG["idp"]["base_url"] + "/login"))
r = http.post(CFG["idp"]["base_url"] + "/login", data=dict(fields(r.text), username="alice", password=USERS["alice"][0]))
r = http.post(CFG["sp"]["base_url"] + "/acs", data=fields(r.text))
check("Service A opens with the released attributes", r.url.endswith("/service1") and "alice@example.com" in r.text)
r = http.get(CFG["sp"]["base_url"] + "/service2")
check("Service B: the IdP answers without a login form", "SAMLResponse" in r.text and "password" not in r.text)
r = http.post(CFG["sp"]["base_url"] + "/acs", data=fields(r.text))
check("Service B opens for the same user", r.url.endswith("/service2") and "alice@example.com" in r.text)
print("\n%s" % ("ALL CHECKS PASSED" if not failed else "%d CHECK(S) FAILED" % failed))
sys.exit(bool(failed))
