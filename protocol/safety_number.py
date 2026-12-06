"""
safety_number.py - the 60-digit security code two users compare (Signal's "safety number",
WhatsApp's "security code").

If the server ever swapped in its own key (a man-in-the-middle), the two screens would show
DIFFERENT numbers. Users compare them in person or on a call.
"""
from functools import lru_cache

from primitives.hashing import sha512

ITERATIONS = 5200   # same as Signal: makes searching for a look-alike key very expensive


@lru_cache(maxsize=16)  # our SHA-512 is pure Python (~1.5 s for 2 x 5200 rounds), so compute each code once
def safety_number(user_a, key_a, user_b, key_b):
    """Each user contributes 30 digits from their own identity key; sorted, so both screens match."""
    halves = sorted([_fingerprint(user_a, key_a), _fingerprint(user_b, key_b)])
    code = "".join(halves)
    return " ".join(code[i:i + 5] for i in range(0, 60, 5))


def _fingerprint(user, identity_key):
    # The identity key is 2016 bytes since it holds an ML-DSA-65 public key. Hash it ONCE to 64 bytes
    # (still covers every byte, incl. the ML-DSA part), so the 5200-round loop stays as fast as before.
    identity_key = sha512(identity_key)
    digest = b"\x00\x00" + identity_key + user.encode()
    for _ in range(ITERATIONS):
        digest = sha512(digest + identity_key)
    # first 30 bytes -> 6 chunks of 5 bytes -> each chunk mod 100000 -> 5 digits
    return "".join(f"{int.from_bytes(digest[i:i + 5], 'big') % 100000:05d}" for i in range(0, 30, 5))
