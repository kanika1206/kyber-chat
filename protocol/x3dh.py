"""
x3dh.py - PQXDH: the X3DH key agreement upgraded with ML-KEM (what Signal deployed in 2023).

Alice wants to message Bob, who may be offline. She fetches his prekey bundle from the server:

  DH1 = DH(IK_A,  SPK_B)    only the real Alice has IK_A          -> authenticates Alice
  DH2 = DH(EK_A,  IK_B)     only the real Bob has IK_B            -> authenticates Bob
  DH3 = DH(EK_A,  SPK_B)    fresh ephemeral key                   -> forward secrecy
  DH4 = DH(EK_A,  OPK_B)    one-time key, then deleted            -> stops replays (if one was left)
  SS  = ML-KEM secret, encapsulated to Bob's PQ prekey            -> quantum-safe

  SK  = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)

HYBRID: to learn SK an attacker must break X25519 AND ML-KEM. A quantum computer breaks only
X25519, so SK stays secret - even for traffic recorded today and attacked years later
("harvest now, decrypt later").

AUTHENTICATION is hybrid too: Bob's prekeys carry an Ed25519 AND an ML-DSA-65 signature, and both
must verify. Otherwise a quantum attacker could forge the prekey signature and impersonate Bob live.
"""
from primitives import mlkem
from primitives.curve25519 import new_private_key, x25519, x25519_public
from primitives.hashing import hkdf
from protocol.keys import b64d, b64e, hybrid_verify, prekey_signature_data, split_identity

F = b"\xff" * 32               # spec: 32 bytes of 0xFF in front (domain separation for X25519)
INFO = b"ChatApp_PQXDH_X25519_SHA-256_ML-KEM-768"


def _derive_sk(dh_outputs, pq_secret):
    return hkdf(F + b"".join(dh_outputs) + pq_secret, salt=bytes(32), info=INFO, length=32)


def x3dh_initiate(identity, bundle):
    """Alice's side. Returns (SK, AD, header for Bob, Bob's signed prekey)."""
    bob_identity = b64d(bundle["identity"])
    _, bob_dh_public, _ = split_identity(bob_identity)
    spk, pq_prekey = b64d(bundle["signed_prekey"]), b64d(bundle["pq_prekey"])

    # 1. both prekeys must really be signed by Bob's identity key (Ed25519 AND ML-DSA-65), otherwise abort
    hybrid_verify(bob_identity, prekey_signature_data(spk, pq_prekey), b64d(bundle["prekey_signature"]))

    # 2. classical part: four Diffie-Hellman exchanges with a fresh ephemeral key
    ek = new_private_key()                      # used for this one agreement, then forgotten
    dh_outputs = [x25519(identity.dh_private, spk), x25519(ek, bob_dh_public), x25519(ek, spk)]
    if bundle.get("one_time_prekey"):
        dh_outputs.append(x25519(ek, b64d(bundle["one_time_prekey"])))

    # 3. post-quantum part: a random secret only Bob's PQ private key can recover
    pq_secret, pq_ciphertext = mlkem.encapsulate(pq_prekey)

    ad = identity.public + bob_identity         # both identities, bound to every message of the session
    header = {"identity": b64e(identity.public), "ephemeral": b64e(x25519_public(ek)),
              "spk_id": bundle["spk_id"], "opk_id": bundle.get("opk_id"), "pq_ciphertext": b64e(pq_ciphertext)}
    return _derive_sk(dh_outputs, pq_secret), ad, header, spk


def x3dh_respond(prekeys, header):
    """Bob's side: rebuild the same SK from Alice's header. Returns (SK, AD, SPK private key)."""
    alice_identity = b64d(header["identity"])
    ek = b64d(header["ephemeral"])
    spk = prekeys.signed.get(header["spk_id"])
    if spk is None:
        raise ValueError("signed prekey unknown (already rotated out)")

    # the same four DH values, computed from the other side
    _, alice_dh_public, _ = split_identity(alice_identity)   # also rejects identity keys of the wrong size
    dh_outputs = [x25519(spk.dh_private, alice_dh_public), x25519(prekeys.identity.dh_private, ek),
                  x25519(spk.dh_private, ek)]
    if header.get("opk_id") is not None:
        # only looked up here; deleted once the message really decrypts (see session.py),
        # so a forged message cannot waste the one-time prekey of a genuine sender
        opk = prekeys.one_time.get(header["opk_id"])
        if opk is None:
            raise ValueError("one-time prekey unknown or already used")
        dh_outputs.append(x25519(opk, ek))

    pq_secret = mlkem.decapsulate(spk.pq_private, b64d(header["pq_ciphertext"]))
    return _derive_sk(dh_outputs, pq_secret), alice_identity + prekeys.identity.public, spk.dh_private
