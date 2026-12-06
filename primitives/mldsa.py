"""
mldsa.py - ML-DSA-65 (formerly CRYSTALS-Dilithium), the NIST post-quantum signature standard FIPS 204.

THE SECOND IMPORTED CRYPTO LIBRARY (dilithium-py, a pure-Python implementation of FIPS 204, by the
same author as kyber-py which we use for ML-KEM). Like mlkem.py, what we built is how it is USED:
see protocol/keys.py (signing) and protocol/x3dh.py (verifying).

Why we need it: ML-KEM protects the SECRECY of the key agreement against a quantum computer, but the
prekeys were only signed with Ed25519. Shor's algorithm breaks Ed25519, so a future attacker with a
quantum computer could forge Bob's prekey signature and run an active man-in-the-middle. ML-DSA relies
on Module-LWE / Module-SIS lattice problems, for which no fast quantum algorithm is known.

We use it in HYBRID mode next to Ed25519 (see protocol/keys.py): a forger must break BOTH.
  - quantum computer       breaks Ed25519, not ML-DSA  -> still safe
  - flaw found in ML-DSA   (young standard)            -> Ed25519 still protects us
Same reasoning as X25519 + ML-KEM in PQXDH.

Sizes for ML-DSA-65 (NIST security category 3, matching ML-KEM-768):
  public key 1952 bytes, private key 4032 bytes, signature 3309 bytes.

Note: cryptography>=46 also exposes ML-DSA (cryptography.hazmat.primitives.asymmetric.mldsa), but only
when its OpenSSL backend was built with ML-DSA; on this machine generate() raises UnsupportedAlgorithm.
dilithium-py always works, so we use it.
"""
from dilithium_py.ml_dsa import ML_DSA_65

PUBLIC_KEY_SIZE = 1952
PRIVATE_KEY_SIZE = 4032
SIGNATURE_SIZE = 3309

# FIPS 204 "context string": binds every signature to THIS application and purpose,
# so a signature made here can never be replayed as valid in another protocol using the same key.
CONTEXT = b"ChatApp-PQXDH-prekey-v1"


def keygen():
    """Returns (public_key, private_key)."""
    return ML_DSA_65.keygen()


def sign(private_key: bytes, message: bytes) -> bytes:
    """Hedged signing (FIPS 204 default): fresh randomness mixed with the key, so a weak RNG alone
    cannot leak the key."""
    return ML_DSA_65.sign(private_key, message, ctx=CONTEXT)


def verify(public_key: bytes, message: bytes, signature: bytes):
    """Raises ValueError unless the signature is valid (same convention as ed25519_verify)."""
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        raise ValueError("bad ML-DSA key or signature length")
    if not ML_DSA_65.verify(public_key, message, signature, ctx=CONTEXT):
        raise ValueError("bad ML-DSA signature")
