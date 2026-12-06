"""
hashing.py - SHA-256, SHA-512, HMAC-SHA256 and HKDF-SHA256, written from the standards.

  sha256 / sha512   FIPS 180-4   fingerprint of any data (Ed25519 and the security code use SHA-512)
  hmac_sha256       RFC 2104     a keyed hash: proves a message was not changed
  hkdf              RFC 5869     turns one shared secret into as many independent keys as we need

Used by: every other part of the project.
"""

# ---------------------------------------------------------------- constants
# SHA-2 constants are "nothing up my sleeve" numbers: the fractional parts of square and
# cube roots of the first primes. We compute them instead of copying 80-entry tables.

def _first_primes(count):
    primes, n = [], 2
    while len(primes) < count:
        if all(n % p for p in primes):
            primes.append(n)
        n += 1
    return primes


def _integer_root(a, k):
    """Largest x with x**k <= a (binary search)."""
    low, high = 0, 1 << (a.bit_length() // k + 1)
    while low < high:
        mid = (low + high + 1) // 2
        if mid ** k <= a:
            low = mid
        else:
            high = mid - 1
    return low


def _fraction_bits(n, k, bits):
    """First `bits` bits of the fractional part of the k-th root of n."""
    return _integer_root(n << (k * bits), k) & ((1 << bits) - 1)


_PRIMES = _first_primes(80)

# the two variants differ only in word size, number of rounds and rotation amounts
SHA256 = dict(bits=32, rounds=64, block=64,
              sigma0=(7, 18, 3), sigma1=(17, 19, 10), Sigma0=(2, 13, 22), Sigma1=(6, 11, 25))
SHA512 = dict(bits=64, rounds=80, block=128,
              sigma0=(1, 8, 7), sigma1=(19, 61, 6), Sigma0=(28, 34, 39), Sigma1=(14, 18, 41))

for _v in (SHA256, SHA512):
    _v["H"] = [_fraction_bits(p, 2, _v["bits"]) for p in _PRIMES[:8]]               # initial hash value
    _v["K"] = [_fraction_bits(p, 3, _v["bits"]) for p in _PRIMES[:_v["rounds"]]]   # round constants


# --------------------------------------------------------------- SHA-2 core

def _sha2(data: bytes, v) -> bytes:
    bits, mask = v["bits"], (1 << v["bits"]) - 1
    word = bits // 8

    def rotr(x, n):  # rotate right
        return ((x >> n) | (x << (bits - n))) & mask

    # 1. padding: append 0x80, zeros, then the message length in bits -> a whole number of blocks
    length_field = 2 * word
    padded = data + b"\x80"
    padded += b"\x00" * (-(len(padded) + length_field) % v["block"])
    padded += (len(data) * 8).to_bytes(length_field, "big")

    h = list(v["H"])
    s0, s1, S0, S1 = v["sigma0"], v["sigma1"], v["Sigma0"], v["Sigma1"]
    for start in range(0, len(padded), v["block"]):
        block = padded[start:start + v["block"]]

        # 2. message schedule: 16 words from the block, expanded to one word per round
        w = [int.from_bytes(block[i:i + word], "big") for i in range(0, v["block"], word)]
        for t in range(16, v["rounds"]):
            small0 = rotr(w[t - 15], s0[0]) ^ rotr(w[t - 15], s0[1]) ^ (w[t - 15] >> s0[2])
            small1 = rotr(w[t - 2], s1[0]) ^ rotr(w[t - 2], s1[1]) ^ (w[t - 2] >> s1[2])
            w.append((w[t - 16] + small0 + w[t - 7] + small1) & mask)

        # 3. compression: mix every schedule word into the eight working variables
        a, b, c, d, e, f, g, hh = h
        for t in range(v["rounds"]):
            big1 = rotr(e, S1[0]) ^ rotr(e, S1[1]) ^ rotr(e, S1[2])
            choose = (e & f) ^ (~e & g)                 # bit by bit: e ? f : g
            temp1 = (hh + big1 + choose + v["K"][t] + w[t]) & mask
            big0 = rotr(a, S0[0]) ^ rotr(a, S0[1]) ^ rotr(a, S0[2])
            majority = (a & b) ^ (a & c) ^ (b & c)      # bit by bit: the majority of a, b, c
            temp2 = (big0 + majority) & mask
            a, b, c, d, e, f, g, hh = (temp1 + temp2) & mask, a, b, c, (d + temp1) & mask, e, f, g

        # 4. add the result to the running hash value
        h = [(x + y) & mask for x, y in zip(h, (a, b, c, d, e, f, g, hh))]

    return b"".join(x.to_bytes(word, "big") for x in h)


def sha256(data: bytes) -> bytes:
    return _sha2(data, SHA256)


def sha512(data: bytes) -> bytes:
    return _sha2(data, SHA512)


# --------------------------------------------------------------------- HMAC

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC = H((key ^ opad) || H((key ^ ipad) || message)).
    The two nested hashes stop length-extension attacks that a plain H(key || message) allows."""
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")                  # SHA-256 block size is 64 bytes
    inner = bytes(k ^ 0x36 for k in key)
    outer = bytes(k ^ 0x5C for k in key)
    return sha256(outer + sha256(inner + message))


def equal(a: bytes, b: bytes) -> bool:
    """Compare two MACs without stopping at the first different byte, so the time taken
    does not tell an attacker how many leading bytes of a forged MAC were right."""
    if len(a) != len(b):
        return False
    difference = 0
    for x, y in zip(a, b):
        difference |= x ^ y
    return difference == 0


# --------------------------------------------------------------------- HKDF

def hkdf(input_key: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Extract: squeeze the input into one uniformly random key (PRK).
    Expand:  stretch PRK into `length` bytes; `info` gives every use its own independent output."""
    prk = hmac_sha256(salt or bytes(32), input_key)
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]
