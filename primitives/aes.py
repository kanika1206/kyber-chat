"""
aes.py - AES-256 (FIPS 197) in CBC mode with PKCS#7 padding (NIST SP 800-38A).

  AES itself scrambles exactly one 16-byte block under a 32-byte key (14 rounds).
  CBC chains blocks together so equal plaintext blocks still give different ciphertext.
  PKCS#7 padding fills the last block, so messages of any length can be encrypted.

Used by: protocol/ratchet.py, to encrypt every chat message.
"""

# ------------------------------------------------------------ field GF(2^8)
# AES does its arithmetic on bytes as polynomials modulo x^8 + x^4 + x^3 + x + 1 (0x11B).

def _xtime(a):
    """Multiply by x (i.e. by 2): shift left, reduce if the top bit fell off."""
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def _mul(a, b):
    """Multiply two bytes in GF(2^8) (shift-and-add, like long multiplication)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a, b = _xtime(a), b >> 1
    return result


def _make_sbox():
    """S-box = multiplicative inverse in GF(2^8), then a fixed affine transformation.
    Computing it shows WHERE the famous table comes from, instead of pasting 256 numbers."""
    sbox = []
    for x in range(256):
        inverse = 0 if x == 0 else next(y for y in range(1, 256) if _mul(x, y) == 1)
        value = inverse
        for shift in range(1, 5):   # XOR with itself rotated left by 1, 2, 3 and 4 bits
            value ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox.append(value ^ 0x63)
    return sbox


SBOX = _make_sbox()
INV_SBOX = [SBOX.index(i) for i in range(256)]
ROUNDS = 14                         # AES-256 has 14 rounds


# ---------------------------------------------------------- key expansion

def expand_key(key: bytes):
    """32-byte key -> 15 round keys of 16 bytes (one before the rounds + one per round)."""
    assert len(key) == 32, "AES-256 needs a 32-byte key"
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    round_constant = 1
    while len(words) < 4 * (ROUNDS + 1):
        temp = list(words[-1])
        if len(words) % 8 == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]   # rotate, substitute
            temp[0] ^= round_constant
            round_constant = _xtime(round_constant)
        elif len(words) % 8 == 4:                           # extra step for 256-bit keys
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[-8], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(ROUNDS + 1)]


# ------------------------------------------------------------ round steps
# The 16-byte state is a 4x4 grid stored column by column: state[row + 4 * column].

def _add_round_key(state, round_key):
    return [s ^ k for s, k in zip(state, round_key)]


def _shift_rows(state, direction=1):
    """Row r moves r places left (direction=1) or right (direction=-1, for decryption)."""
    return [state[row + 4 * ((col + direction * row) % 4)] for col in range(4) for row in range(4)]


def _mix_columns(state, matrix):
    """Every column is multiplied by a fixed matrix: each output byte depends on all four inputs."""
    out = []
    for col in range(4):
        column = state[4 * col:4 * col + 4]
        for row in range(4):
            value = 0
            for i in range(4):
                value ^= _mul(matrix[row][i], column[i])
            out.append(value)
    return out


MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]


# ------------------------------------------------------------ block cipher

def encrypt_block(round_keys, block: bytes) -> bytes:
    state = _add_round_key(list(block), round_keys[0])
    for r in range(1, ROUNDS + 1):
        state = [SBOX[b] for b in state]              # SubBytes    - the only non-linear step
        state = _shift_rows(state)                    # ShiftRows   - spreads bytes across columns
        if r != ROUNDS:                               #               (last round has no MixColumns)
            state = _mix_columns(state, MIX)          # MixColumns  - spreads bytes within a column
        state = _add_round_key(state, round_keys[r])  # AddRoundKey - mixes in the key
    return bytes(state)


def decrypt_block(round_keys, block: bytes) -> bytes:
    """The same steps, inverted and in reverse order."""
    state = _add_round_key(list(block), round_keys[ROUNDS])
    for r in range(ROUNDS - 1, -1, -1):
        state = _shift_rows(state, direction=-1)
        state = [INV_SBOX[b] for b in state]
        state = _add_round_key(state, round_keys[r])
        if r != 0:
            state = _mix_columns(state, INV_MIX)
    return bytes(state)


# ------------------------------------------------------------ CBC + padding

def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Each block is XORed with the previous ciphertext block (the first with the IV), then encrypted."""
    round_keys = expand_key(key)
    pad = 16 - len(plaintext) % 16                    # PKCS#7: always 1..16 bytes, each equal to the count
    data = plaintext + bytes([pad]) * pad
    previous, out = iv, b""
    for i in range(0, len(data), 16):
        block = bytes(p ^ c for p, c in zip(data[i:i + 16], previous))
        previous = encrypt_block(round_keys, block)
        out += previous
    return out


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("ciphertext is not a whole number of blocks")
    round_keys = expand_key(key)
    previous, data = iv, b""
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        data += bytes(p ^ c for p, c in zip(decrypt_block(round_keys, block), previous))
        previous = block
    pad = data[-1]
    if not 1 <= pad <= 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return data[:-pad]
