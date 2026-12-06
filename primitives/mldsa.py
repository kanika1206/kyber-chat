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
import hmac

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


def check_keypair(public_key: bytes, private_key: bytes):
    """Raises ValueError unless private_key is the well-formed FIPS 204 private key belonging to public_key.

    Used when a stored identity is loaded, so a corrupted or mixed-up key file fails loudly at startup
    instead of producing signatures nobody can verify. Nothing is signed; the check is deterministic.

    A FIPS 204 private key is rho || K || tr || s1 || s2 || t0, and everything except K follows from
    (rho, s1, s2): t = A*s1 + s2 splits into (t1, t0), the public key is rho || t1 and tr = H(public key).
    We recompute all of it and compare byte for byte. K is a random seed with no relation to the public
    key, so it cannot be checked; any K still gives valid signatures (FIPS 204 mixes it with fresh randomness).

    Uses dilithium-py internals (the same steps as its pk_from_sk, which skips the t0 comparison);
    if a future version renames them this raises AttributeError, so it can never pass silently.
    """
    if len(public_key) != PUBLIC_KEY_SIZE or len(private_key) != PRIVATE_KEY_SIZE:
        raise ValueError("bad ML-DSA key length")
    scheme = ML_DSA_65
    rho, k, tr, s1, s2, _ = scheme._unpack_sk(private_key)
    t = (scheme._expand_matrix_from_seed(rho) @ s1.to_ntt()).from_ntt() + s2
    t1, t0 = t.power_2_round(scheme.d)
    derived_public = scheme._pack_pk(rho, t1)
    if not hmac.compare_digest(derived_public, public_key):
        raise ValueError("ML-DSA private key does not match the public key")
    if not hmac.compare_digest(scheme._h(public_key, 64), tr):
        raise ValueError("ML-DSA private key is corrupted (tr)")
    if not hmac.compare_digest(scheme._pack_sk(rho, k, tr, s1, s2, t0), private_key):
        raise ValueError("ML-DSA private key is corrupted (non-canonical encoding)")


def verify(public_key: bytes, message: bytes, signature: bytes):
    """Raises ValueError unless the signature is valid (same convention as ed25519_verify)."""
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        raise ValueError("bad ML-DSA key or signature length")
    if not ML_DSA_65.verify(public_key, message, signature, ctx=CONTEXT):
        raise ValueError("bad ML-DSA signature")
