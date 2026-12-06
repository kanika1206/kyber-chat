"""
tls_channel.py - everything about the connection between client and server.

  1. TLS 1.3 contexts    -> this is where MUTUAL AUTHENTICATION is configured
  2. message framing     -> 4-byte length + JSON
  3. certificate binding -> proves a Signal identity key belongs to a certificate holder

Imported on purpose (not written by us): Python's `ssl` module (TLS 1.3 from OpenSSL) and the
`cryptography` package for X.509 certificates and their ECDSA signatures. These are transport
infrastructure, not the protocol we were asked to build - every algorithm that touches a chat
message is in primitives/ and protocol/.
"""
import asyncio
import datetime
import json
import os
import ssl
import struct
from base64 import b64decode, b64encode
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"
# The server's address. Default: this computer only. To chat across machines, set CHAT_HOST to the
# server's IP (e.g. CHAT_HOST=192.168.1.20) on the server AND the clients before creating certificates.
HOST, PORT = os.environ.get("CHAT_HOST", "127.0.0.1"), 8443
SERVER_NAME = "localhost" if HOST == "127.0.0.1" else HOST   # must match a name inside server.crt
MAX_FRAME = 1 << 20         # 1 MiB: refuse absurd message sizes


# ---------------------------------------------------------------- 1. TLS 1.3

def server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(CERT_DIR / "server.crt", CERT_DIR / "server.key")  # who we are
    ctx.load_verify_locations(CERT_DIR / "ca.crt")                          # whom we trust
    ctx.verify_mode = ssl.CERT_REQUIRED      # the client MUST send a valid certificate
    return ctx


def client_context(user):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies the server cert + hostname by default
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(CERT_DIR / "ca.crt")
    ctx.load_cert_chain(CERT_DIR / f"{user}.crt", CERT_DIR / f"{user}.key")
    return ctx


def common_name(peercert):
    """The CN from a verified certificate. The server uses it as the username."""
    for rdn in peercert["subject"]:
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


# ------------------------------------------------------------- 2. framing

async def send_msg(writer, obj):
    data = json.dumps(obj).encode()
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


async def recv_msg(reader):
    """Next message as a dict, or None when the other side closed the connection."""
    try:
        (length,) = struct.unpack(">I", await reader.readexactly(4))
        if length > MAX_FRAME:
            raise ValueError("frame too large")
        return json.loads(await reader.readexactly(length))
    except asyncio.IncompleteReadError:
        return None


# --------------------------------------------------- 3. certificate binding

def prove_identity(user, identity_pub: bytes) -> dict:
    """Sign our Signal identity key with our certificate's private key."""
    key = serialization.load_pem_private_key((CERT_DIR / f"{user}.key").read_bytes(), password=None)
    return {
        "cert": (CERT_DIR / f"{user}.crt").read_text(),
        "cert_sig": b64encode(key.sign(identity_pub, ec.ECDSA(hashes.SHA256()))).decode(),
    }


def verify_identity(user, identity_pub: bytes, proof: dict):
    """Raises unless `identity_pub` really belongs to certificate holder `user`.
    This is what stops a malicious server from swapping in its own keys."""
    cert = x509.load_pem_x509_certificate(proof["cert"].encode())
    ca = x509.load_pem_x509_certificate((CERT_DIR / "ca.crt").read_bytes())

    cert.verify_directly_issued_by(ca)                                    # 1. signed by our CA
    now = datetime.datetime.now(datetime.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:  # 2. still valid
        raise ValueError("certificate expired or not yet valid")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if cn != user:                                                        # 3. belongs to this user
        raise ValueError(f"certificate belongs to '{cn}', not '{user}'")
    cert.public_key().verify(b64decode(proof["cert_sig"]), identity_pub, ec.ECDSA(hashes.SHA256()))  # 4. they signed the key
