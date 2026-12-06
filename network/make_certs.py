"""
make_certs.py - builds the PKI (certificates) used for mutual TLS authentication.

  python3 -m network.make_certs            set up: CA, server certificate, alice/bob/carol, rogue mallory
  python3 -m network.make_certs add dave   register a new user: certificate signed by the EXISTING CA

Creates in ./certs:
  ca.crt / ca.key              our Certificate Authority - everyone trusts ONLY this CA
  server.crt / server.key      server identity   (its address, used for TLS server auth)
  <user>.crt / <user>.key      one per registered user (CN=<username>, used for TLS client auth)
  mallory.crt / mallory.key    signed by a DIFFERENT (rogue) CA -> server must reject it

To give a user access on another computer, copy ca.crt, <user>.crt and <user>.key to their certs/ folder.
"""
import datetime
import ipaddress
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from network.tls_channel import HOST

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"
USERS = ["alice", "bob", "carol"]            # created at set-up; more are added with "add <name>"
RESERVED = {"ca", "server", "mallory"}       # names that would overwrite other files
VALIDITY = datetime.timedelta(days=365)


def new_key():
    # ECDSA P-256 key pair: small, fast, supported by every TLS 1.3 implementation
    return ec.generate_private_key(ec.SECP256R1())


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn):
    """Self-signed CA certificate (issuer == subject) that is allowed to sign other certificates."""
    key = new_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def issue(ca_key, ca_cert, cn, server):
    """Leaf certificate for `cn`, signed by the CA. Extended Key Usage marks it as a server or client cert."""
    key = new_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    if server:
        # the client checks the server's hostname against this list
        names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        if HOST != "127.0.0.1":                  # the address set with CHAT_HOST, for other machines
            names.append(x509.IPAddress(ipaddress.ip_address(HOST)) if HOST[0].isdigit() else x509.DNSName(HOST))
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def save(filename, key, cert):
    key_path = CERT_DIR / f"{filename}.key"
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    key_path.chmod(0o600)  # private key readable only by owner
    (CERT_DIR / f"{filename}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def add_user(name):
    """Registration: a new user gets a certificate signed by our existing CA."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{1,19}", name) or name in RESERVED:
        raise SystemExit(f"invalid user name '{name}': use 2-20 lowercase letters/digits, not {sorted(RESERVED)}")
    if (CERT_DIR / f"{name}.crt").exists():
        raise SystemExit(f"'{name}' is already registered")
    ca_key = serialization.load_pem_private_key((CERT_DIR / "ca.key").read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate((CERT_DIR / "ca.crt").read_bytes())
    save(name, *issue(ca_key, ca_cert, name, server=False))
    print(f"registered '{name}': certs/{name}.crt and certs/{name}.key")


def main(args=()):
    if args and args[0] == "add":
        for name in args[1:]:
            add_user(name)
        return
    CERT_DIR.mkdir(exist_ok=True)

    ca_key, ca_cert = make_ca("ChatApp Root CA")
    save("ca", ca_key, ca_cert)
    save("server", *issue(ca_key, ca_cert, "localhost", server=True))
    for user in USERS:
        save(user, *issue(ca_key, ca_cert, user, server=False))

    # attacker: valid-looking certificate, but from a CA nobody trusts
    rogue_key, rogue_cert = make_ca("Rogue CA")
    save("mallory", *issue(rogue_key, rogue_cert, "mallory", server=False))

    print(f"certificates written to {CERT_DIR}")
    print(f"  trusted users: {', '.join(USERS)}   untrusted: mallory")


if __name__ == "__main__":
    main(sys.argv[1:])
