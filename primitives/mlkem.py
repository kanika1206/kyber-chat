"""
mlkem.py - ML-KEM-768 (formerly CRYSTALS-Kyber), the NIST post-quantum standard FIPS 203.

THIS IS THE ONE CRYPTO LIBRARY WE IMPORT (kyber-py, a pure-Python implementation of FIPS 203).
Everything else in primitives/ is our own code. What we built is how it is USED: see protocol/x3dh.py.

Why we need it: a large quantum computer running Shor's algorithm would break X25519 and Ed25519,
because they rely on the discrete-logarithm problem. ML-KEM relies on a lattice problem
(Module Learning With Errors) for which no fast quantum algorithm is known.

A KEM ("key encapsulation mechanism") works differently from Diffie-Hellman:
  1. Bob:   keygen()                  -> encapsulation key (public), decapsulation key (private)
  2. Alice: encapsulate(public key)   -> a random 32-byte secret + a ciphertext that hides it
  3. Bob:   decapsulate(private, ct)  -> the same 32-byte secret
Only the ciphertext travels; the secret never does.

Sizes for ML-KEM-768: public key 1184 bytes, private key 2400 bytes, ciphertext 1088 bytes.
"""
from kyber_py.ml_kem import ML_KEM_768


def keygen():
    """Returns (encapsulation_key, decapsulation_key) = (public, private)."""
    return ML_KEM_768.keygen()


def encapsulate(encapsulation_key: bytes):
    """Returns (shared_secret, ciphertext)."""
    return ML_KEM_768.encaps(encapsulation_key)


def decapsulate(decapsulation_key: bytes, ciphertext: bytes) -> bytes:
    """Returns the shared secret. A tampered ciphertext gives a DIFFERENT, random-looking secret
    (no error is raised), so the message MAC check later is what detects the tampering."""
    return ML_KEM_768.decaps(decapsulation_key, ciphertext)
