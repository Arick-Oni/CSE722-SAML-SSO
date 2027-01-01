"""Federate the IdP and the SP by exchanging metadata.

Downloads each side's metadata over HTTPS (verified with the lab CA), checks it, shows the
certificate fingerprints for an out-of-band comparison, and imports it into the other side.
Use --idp-file/--sp-file to import files that were handed over some other way.
"""
import argparse
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import requests

from common.saml import SamlError, fingerprint, load_config, read_metadata


def resolve_locally(pairs):
    """Map host names to addresses for this process only (used when the hosts file is not set up)."""
    table, original = dict(pairs), socket.getaddrinfo
    socket.getaddrinfo = lambda host, *a, **k: original(table.get(host, host), *a, **k)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--idp-file")
    ap.add_argument("--sp-file")
    ap.add_argument("--yes", action="store_true", help="import without asking")
    ap.add_argument("--no-hosts", action="store_true", help="take the addresses from config.json instead of DNS/hosts")
    args = ap.parse_args()
    cfg = {n: load_config(ROOT / n) for n in ("idp", "sp")}
    if args.no_hosts:
        resolve_locally([(c["host"], c["listen_ip"]) for c in cfg.values()])
    jobs = [("idp", args.idp_file, ROOT / "sp/trusted/idp-metadata.xml"),
            ("sp", args.sp_file, ROOT / "idp/trusted/sp-metadata.xml")]
    ready = []
    for side, source, target in jobs:
        if source:
            data = Path(source).read_bytes()
        else:
            reply = requests.get(cfg[side]["base_url"] + "/metadata", verify=str(ROOT / "ca/ca.crt"), timeout=10)
            reply.raise_for_status()
            data = reply.content
        try:
            info = read_metadata(data, cfg[side]["entity_id"])
        except SamlError as exc:
            sys.exit("%s metadata refused: %s" % (side, exc))
        print("\n%s metadata\n  entityID    %s\n  valid until %s" % (info["role"], info["entity_id"], info["valid_until"]))
        for binding, url in info["endpoints"]:
            print("  endpoint    %s (%s)" % (url, binding.rsplit(":", 1)[1]))
        for use in ("signing", "encryption"):
            for cert in info[use]:
                print("  %-11s SHA-256 %s" % (use, fingerprint(cert)))
        ready.append((target, data))
    print("\nCompare the fingerprints with the ones printed by gen_keys.py on each side.")
    if not args.yes and input("Import both files? [y/N] ").strip().lower() != "y":
        sys.exit("Nothing imported.")
    for target, data in ready:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        print("imported", target.relative_to(ROOT))


if __name__ == "__main__":
    main()
