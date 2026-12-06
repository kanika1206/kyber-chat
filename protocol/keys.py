"""
keys.py - the keys every user owns (X3DH spec section 2, PQXDH spec section 2).

  identity key  IK     long-term, created once per "install". Three parts:
                       Ed25519 + ML-DSA-65 to sign things (hybrid), X25519 for key agreement.  <- post-quantum
  signed prekey SPK    X25519, replaced weekly, signed by IK (hybrid) so the server cannot fake it.
  PQ prekey     PQPK   ML-KEM-768, created, signed and replaced together with the SPK.   <- post-quantum
  one-time prekeys OPK X25519, each used for exactly one conversation, then deleted.

The server only ever receives the PUBLIC halves (the "prekey bundle"), so anyone can start a
conversation with us while we are offline. Private keys never leave this computer.
"""
import time
from base64 import b64decode, b64encode

from primitives import mldsa, mlkem
from primitives.curve25519 import ed25519_public, ed25519_sign, ed25519_verify, new_private_key, x25519_public

OPK_BATCH = 20                 # one-time prekeys uploaded at a time
OPK_REFILL_BELOW = 5           # upload more when the server has fewer than this left
SPK_LIFETIME = 7 * 24 * 3600   # the signed prekey (and PQ prekey) is replaced weekly


def b64e(data: bytes) -> str:  # bytes -> text, so keys fit into JSON
    return b64encode(data).decode()


def b64d(text: str) -> bytes:
    return b64decode(text)


def prekey_signature_data(spk_public: bytes, pq_public: bytes) -> bytes:
    """What the identity key signs: BOTH prekeys at once, so neither can be swapped by the server."""
    return spk_public + pq_public


# Public identity key layout (2016 bytes):
#   Ed25519 public (32) || X25519 public (32) || ML-DSA-65 public (1952)
# X25519 stays at bytes 32..64, so the classical DH code only needs the explicit slice.
ED_PUB = slice(0, 32)
DH_PUB = slice(32, 64)
PQ_SIGN_PUB = slice(64, 64 + mldsa.PUBLIC_KEY_SIZE)
IDENTITY_SIZE = 64 + mldsa.PUBLIC_KEY_SIZE

# Hybrid signature layout (3373 bytes): Ed25519 signature (64) || ML-DSA-65 signature (3309)
ED_SIG_SIZE = 64
HYBRID_SIG_SIZE = ED_SIG_SIZE + mldsa.SIGNATURE_SIZE


def split_identity(identity_public: bytes):
    """Returns (ed25519_public, x25519_public, mldsa_public). Rejects keys of the wrong size."""
    if len(identity_public) != IDENTITY_SIZE:
        raise ValueError("bad identity key length")
    return identity_public[ED_PUB], identity_public[DH_PUB], identity_public[PQ_SIGN_PUB]


def hybrid_verify(identity_public: bytes, data: bytes, signature: bytes):
    """Raises ValueError unless BOTH the Ed25519 AND the ML-DSA-65 signature are valid.
    A forger must break both: a quantum computer breaks Ed25519 only, a flaw in the young
    ML-DSA standard breaks ML-DSA only. Same AND-combination as X25519 + ML-KEM in PQXDH."""
    if len(signature) != HYBRID_SIG_SIZE:
        raise ValueError("bad hybrid signature length")
    ed_public, _, pq_public = split_identity(identity_public)
    ed25519_verify(ed_public, data, signature[:ED_SIG_SIZE])
    mldsa.verify(pq_public, data, signature[ED_SIG_SIZE:])


class IdentityKeys:
    """IK. Simplification: Signal signs with its X25519 key (XEdDSA); we keep a separate Ed25519 key,
    plus an ML-DSA-65 key so the signatures stay unforgeable against a quantum computer."""

    def __init__(self, sign_private=None, dh_private=None, pq_sign_public=None, pq_sign_private=None):
        # Only a missing key (None) is generated. Anything passed in is kept or rejected, never replaced:
        # silently swapping a stored key for a fresh one would change the user's identity.
        self.sign_private = new_private_key() if sign_private is None else sign_private
        self.dh_private = new_private_key() if dh_private is None else dh_private
        if pq_sign_public is None and pq_sign_private is None:
            pq_sign_public, pq_sign_private = mldsa.keygen()
        elif pq_sign_public is None or pq_sign_private is None:
            raise ValueError("ML-DSA identity key needs both its public and private half")
        else:
            mldsa.check_keypair(pq_sign_public, pq_sign_private)  # sizes + private key belongs to public key
        self.pq_sign_public, self.pq_sign_private = pq_sign_public, pq_sign_private
        # Ed25519 public (32) || X25519 public (32) || ML-DSA-65 public (1952), see layout above
        self.public = ed25519_public(self.sign_private) + x25519_public(self.dh_private) + self.pq_sign_public

    @property
    def dh_public(self) -> bytes:
        return self.public[DH_PUB]

    def sign(self, data: bytes) -> bytes:
        """Hybrid signature: Ed25519 || ML-DSA-65 over the same data."""
        return ed25519_sign(self.sign_private, data) + mldsa.sign(self.pq_sign_private, data)

    def to_dict(self):
        return {"sign": b64e(self.sign_private), "dh": b64e(self.dh_private),
                "pq_sign_public": b64e(self.pq_sign_public), "pq_sign_private": b64e(self.pq_sign_private)}

    @classmethod
    def from_dict(cls, d):
        """Loads a stored identity. Raises ValueError if any part is missing, malformed or does not match;
        it never falls back to a new identity, so the user's existing keys are never silently replaced."""
        sizes = {"sign": 32, "dh": 32,
                 "pq_sign_public": mldsa.PUBLIC_KEY_SIZE, "pq_sign_private": mldsa.PRIVATE_KEY_SIZE}
        keys = {}
        for name, size in sizes.items():
            if not isinstance(d.get(name), str):
                raise ValueError(f"stored identity key is missing '{name}'")
            try:
                keys[name] = b64decode(d[name], validate=True)  # strict: stray characters are an error
            except ValueError:
                raise ValueError(f"stored identity key '{name}' is not valid base64") from None
            if len(keys[name]) != size:
                raise ValueError(f"stored identity key '{name}' has the wrong length")
        return cls(keys["sign"], keys["dh"], keys["pq_sign_public"], keys["pq_sign_private"])


class SignedPreKey:
    """SPK (X25519) and PQPK (ML-KEM-768), with one identity-key signature covering both."""

    def __init__(self, dh_private, pq_public, pq_private, signature, created):
        self.dh_private = dh_private
        self.pq_public, self.pq_private = pq_public, pq_private
        self.signature = signature
        self.created = created

    @classmethod
    def create(cls, identity):
        dh_private = new_private_key()
        pq_public, pq_private = mlkem.keygen()
        signature = identity.sign(prekey_signature_data(x25519_public(dh_private), pq_public))
        return cls(dh_private, pq_public, pq_private, signature, time.time())

    def to_dict(self):
        return {"dh": b64e(self.dh_private), "pq_public": b64e(self.pq_public),
                "pq_private": b64e(self.pq_private), "sig": b64e(self.signature), "created": self.created}

    @classmethod
    def from_dict(cls, d):
        return cls(b64d(d["dh"]), b64d(d["pq_public"]), b64d(d["pq_private"]), b64d(d["sig"]), d["created"])


class PreKeys:
    """Our private prekeys, plus the public bundle we hand to the server."""

    def __init__(self, identity):
        self.identity = identity
        self.signed = {}          # spk_id -> SignedPreKey (the current one, plus the previous one)
        self.current_spk = None   # id of the signed prekey we publish now
        self.one_time = {}        # opk_id -> private key, deleted once used
        self.next_id = 0          # prekey ids are never reused

    def _new_id(self):
        self.next_id += 1
        return str(self.next_id)

    def rotate_signed_prekey(self):
        """New SPK + PQPK once a week. The previous pair is kept for messages still in transit."""
        if self.current_spk and time.time() - self.signed[self.current_spk].created < SPK_LIFETIME:
            return
        self.signed = {i: k for i, k in self.signed.items() if i == self.current_spk}  # drop older ones
        self.current_spk = self._new_id()
        self.signed[self.current_spk] = SignedPreKey.create(self.identity)

    def new_one_time_prekeys(self):
        """A batch of OPKs. Returns {id: public key} for upload."""
        fresh = {self._new_id(): new_private_key() for _ in range(OPK_BATCH)}
        self.one_time.update(fresh)
        return {i: b64e(x25519_public(k)) for i, k in fresh.items()}

    def public_bundle(self):
        spk = self.signed[self.current_spk]
        return {
            "identity": b64e(self.identity.public),
            "spk_id": self.current_spk,
            "signed_prekey": b64e(x25519_public(spk.dh_private)),
            "pq_prekey": b64e(spk.pq_public),
            "prekey_signature": b64e(spk.signature),
        }

    def to_dict(self):
        return {"signed": {i: k.to_dict() for i, k in self.signed.items()}, "current_spk": self.current_spk,
                "one_time": {i: b64e(k) for i, k in self.one_time.items()}, "next_id": self.next_id}

    @classmethod
    def from_dict(cls, identity, d):
        prekeys = cls(identity)
        prekeys.signed = {i: SignedPreKey.from_dict(k) for i, k in d["signed"].items()}
        prekeys.current_spk = d["current_spk"]
        prekeys.one_time = {i: b64d(k) for i, k in d["one_time"].items()}
        prekeys.next_id = d["next_id"]
        return prekeys
