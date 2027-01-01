"""Create every key pair and certificate used by the project.

  ca/            private CA, signs the two TLS certificates only
  idp/keys/tls.*         IdP HTTPS
  idp/keys/signing.*     IdP signs SAML Responses and Assertions
  sp/keys/tls.*          SP HTTPS
  sp/keys/signing.*      SP signs AuthnRequests
  sp/keys/encryption.*   IdP encrypts assertions to this; SP decrypts with it

The SAML certificates are self-signed on purpose: they are trusted because they arrive in
exchanged metadata, not because a CA vouches for them.
"""
import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parent.parent


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CSE722 Project 2 Lab"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key_usage(**on):
    flags = dict.fromkeys(["digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                           "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"], False)
    flags.update(on)
    return x509.KeyUsage(**flags)


def make(subject, issuer_name, issuer_key, days, bits, extensions):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    signer = issuer_key or key
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name or subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(start).not_valid_after(start + dt.timedelta(days=days))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical)
    return key, builder.sign(signer, hashes.SHA256())


def save(folder, stem, key, cert):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / (stem + ".key")).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (folder / (stem + ".crt")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print("  %-28s SHA-256 %s" % ((folder.name if folder.name == "ca" else folder.parent.name) + "/" + stem,
                                  cert.fingerprint(hashes.SHA256()).hex(":").upper()))


def generate(root):
    root = Path(root)
    ca_name = name("CSE722 Lab Root CA")
    # The name constraint means this CA can only ever vouch for example.com names.
    ca_key, ca_cert = make(ca_name, None, None, 365, 3072, [
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (key_usage(key_cert_sign=True, crl_sign=True), True),
        (x509.NameConstraints([x509.DNSName("example.com")], None), True)])
    save(root / "ca", "ca", ca_key, ca_cert)
    for entity, host in (("idp", "idp.example.com"), ("sp", "sp.example.com")):
        folder = root / entity / "keys"
        save(folder, "tls", *make(name(host), ca_name, ca_key, 180, 2048, [
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (x509.SubjectAlternativeName([x509.DNSName(host)]), False),
            (key_usage(digital_signature=True, key_encipherment=True), True),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)]))
        save(folder, "signing", *make(name(host + " SAML signing"), None, None, 365, 3072, [
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (key_usage(digital_signature=True), True)]))
    save(root / "sp" / "keys", "encryption", *make(name("sp.example.com SAML encryption"), None, None, 365, 3072, [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (key_usage(key_encipherment=True), True)]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--force", action="store_true", help="replace existing keys (metadata must be exchanged again)")
    args = ap.parse_args()
    if (ROOT / "ca" / "ca.key").exists() and not args.force:
        sys.exit("Keys already exist. Use --force to replace them.")
    for stale in (ROOT / "idp/trusted/sp-metadata.xml", ROOT / "sp/trusted/idp-metadata.xml"):
        stale.unlink(missing_ok=True)
    generate(ROOT)
