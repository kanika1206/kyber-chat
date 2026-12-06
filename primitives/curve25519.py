"""
curve25519.py - X25519 key exchange (RFC 7748) and Ed25519 signatures (RFC 8032).

Both work with points on the same curve, over numbers modulo the prime P = 2^255 - 19.
A private key is just 32 random bytes; the public key is "private number x base point".
Going forward (multiply) is fast; going back (find the number from the point) is the
elliptic-curve discrete logarithm problem, which is what makes these keys secure.

  X25519   both sides combine their private key with the other's public key -> same secret
  Ed25519  sign with the private key, anyone verifies with the public key

Used by: protocol/keys.py, protocol/x3dh.py, protocol/ratchet.py
"""
import os

from primitives.hashing import sha512

P = 2 ** 255 - 19                                    # the field prime (gives the curve its name)
L = 2 ** 252 + 27742317777372353535851937790883648493  # number of points in the base point's group


def _inverse(x):
    return pow(x, P - 2, P)                          # Fermat's little theorem: x^(P-2) = 1/x mod P


def new_private_key() -> bytes:
    return os.urandom(32)                            # randomness must come from the operating system


# ======================================================================= X25519
# Montgomery form of the curve: y^2 = x^3 + 486662 x^2 + x. Only x-coordinates are used.

def _clamp(k: bytes) -> int:
    """Fixed bits in every private key: a multiple of 8 (avoids small-subgroup attacks)
    and the top bit set (same running time for every key)."""
    n = int.from_bytes(k, "little")
    n &= ~7
    n &= ~(1 << 255)
    n |= 1 << 254
    return n


def x25519(private_key: bytes, public_key: bytes) -> bytes:
    """Scalar multiplication with the Montgomery ladder (RFC 7748, section 5)."""
    k = _clamp(private_key)
    u = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3 = u, 1, 0, u, 1               # (x2:z2) = 0 * point, (x3:z3) = 1 * point
    for bit in reversed(range(255)):
        if (k >> bit) & 1:                           # keep the invariant (x3:z3) = (x2:z2) + point
            x2, x3, z2, z3 = x3, x2, z3, z2
        a, b = x2 + z2, x2 - z2
        c, d = x3 + z3, x3 - z3
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P              # add
        aa, bb = a * a % P, b * b % P
        x2, z2 = aa * bb % P, (aa - bb) * (aa + 121665 * (aa - bb)) % P  # double
        if (k >> bit) & 1:
            x2, x3, z2, z3 = x3, x2, z3, z2
    shared = (x2 * _inverse(z2) % P).to_bytes(32, "little")
    if shared == bytes(32):
        # the peer sent a "low-order" point that forces the result to zero: refuse it
        raise ValueError("invalid public key")
    return shared


def x25519_public(private_key: bytes) -> bytes:
    return x25519(private_key, (9).to_bytes(32, "little"))   # 9 is the base point's x-coordinate


# ====================================================================== Ed25519
# Twisted Edwards form of the same curve: -x^2 + y^2 = 1 + d x^2 y^2.
# Points are kept as (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z, so no division is needed per step.

D = -121665 * _inverse(121666) % P
SQRT_MINUS_1 = pow(2, (P - 1) // 4, P)


def _add(p, q):
    """Add two points (RFC 8032, section 5.1.4). The same formula also doubles a point."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _multiply(n, point):
    """n * point by double-and-add: walk the bits of n."""
    result = (0, 1, 1, 0)                            # the neutral point (0, 1)
    while n:
        if n & 1:
            result = _add(result, point)
        point = _add(point, point)
        n >>= 1
    return result


def _recover_x(y, sign):
    """Solve the curve equation for x given y (a square root mod P)."""
    x2 = (y * y - 1) * _inverse(D * y * y + 1) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_MINUS_1 % P
    if (x * x - x2) % P != 0:
        raise ValueError("not a point on the curve")
    if x & 1 != sign:
        x = P - x
    return x


def _encode(point) -> bytes:
    """32 bytes: y, with the lowest bit of x stored in the top bit."""
    x, y, z, _ = point
    zi = _inverse(z)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(data: bytes):
    if len(data) != 32:
        raise ValueError("a point is 32 bytes")
    n = int.from_bytes(data, "little")
    y, sign = n & ((1 << 255) - 1), n >> 255
    if y >= P:
        raise ValueError("not a point on the curve")
    x = _recover_x(y, sign)
    return x, y, 1, x * y % P


_BASE_Y = 4 * _inverse(5) % P                      # the standard base point B has y = 4/5
_BASE_X = _recover_x(_BASE_Y, 0)
BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % P)


def _hash_to_number(data: bytes) -> int:
    return int.from_bytes(sha512(data), "little") % L


def _expand(private_key: bytes):
    """SHA-512 of the private key: first half -> secret number a, second half -> nonce prefix."""
    h = sha512(private_key)
    return _clamp(h[:32]), h[32:]


def ed25519_public(private_key: bytes) -> bytes:
    a, _ = _expand(private_key)
    return _encode(_multiply(a, BASE))


def ed25519_sign(private_key: bytes, message: bytes) -> bytes:
    """Signature (R, S) with  R = r*B  and  S = r + H(R, A, message) * a.
    r is derived from the key and the message, so a bad random generator can never leak the key."""
    a, prefix = _expand(private_key)
    public = _encode(_multiply(a, BASE))
    r = _hash_to_number(prefix + message)
    R = _encode(_multiply(r, BASE))
    s = (r + _hash_to_number(R + public + message) * a) % L
    return R + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes):
    """Raises ValueError unless  S*B == R + H(R, A, message) * A."""
    if len(signature) != 64:
        raise ValueError("bad signature length")
    A, R = _decode(public_key), _decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        raise ValueError("bad signature")
    h = _hash_to_number(signature[:32] + public_key + message)
    if _encode(_multiply(s, BASE)) != _encode(_add(R, _multiply(h, A))):
        raise ValueError("bad signature")
