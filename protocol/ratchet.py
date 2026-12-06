"""
ratchet.py - the Double Ratchet (signal.org/docs/specifications/doubleratchet) and message encryption.

X3DH gives both sides one shared secret SK. The Double Ratchet turns it into a NEW key for EVERY message:

  symmetric ratchet   chain key --HMAC--> next chain key + message key, old keys deleted at once
                      => forward secrecy: a stolen key cannot decrypt EARLIER messages
  DH ratchet          every time the direction changes, a fresh X25519 pair is mixed into the root key
                      => post-compromise security: a stolen key stops working for LATER messages

        root key ──HKDF(DH output)──> new root key + new chain key      (DH ratchet step)
        chain key ──HMAC──> next chain key + message key               (symmetric step)
        message key ──HKDF──> AES key + MAC key + IV                    (one message)
"""
import json

from primitives import aes
from primitives.curve25519 import new_private_key, x25519, x25519_public
from primitives.hashing import equal, hkdf, hmac_sha256
from protocol.keys import b64d, b64e

MAX_SKIP = 1000                # most message keys we keep for messages that arrive out of order


# ------------------------------------------------------ message encryption
# AES-256-CBC, then HMAC-SHA256 over (associated data || ciphertext): "encrypt-then-MAC".

def _message_keys(message_key):
    keys = hkdf(message_key, salt=bytes(32), info=b"ChatApp message key", length=80)
    return keys[:32], keys[32:64], keys[64:]          # AES key, MAC key, IV


def encrypt(message_key, plaintext, associated_data):
    aes_key, mac_key, iv = _message_keys(message_key)
    ciphertext = aes.cbc_encrypt(aes_key, iv, plaintext)
    return ciphertext + hmac_sha256(mac_key, associated_data + ciphertext)   # ciphertext || 32-byte MAC


def decrypt(message_key, data, associated_data):
    """Check the MAC FIRST; decrypt only if nothing was changed."""
    aes_key, mac_key, iv = _message_keys(message_key)
    ciphertext, mac = data[:-32], data[-32:]
    if not equal(mac, hmac_sha256(mac_key, associated_data + ciphertext)):
        raise ValueError("message was modified (MAC check failed)")
    return aes.cbc_decrypt(aes_key, iv, ciphertext)


# ----------------------------------------------------------- the ratchets

def kdf_root(root_key, dh_output):
    """DH ratchet step -> (new root key, new chain key)."""
    out = hkdf(dh_output, salt=root_key, info=b"ChatApp ratchet", length=64)
    return out[:32], out[32:]


def kdf_chain(chain_key):
    """Symmetric ratchet step -> (next chain key, message key). One-way: you cannot go back."""
    return hmac_sha256(chain_key, b"\x02"), hmac_sha256(chain_key, b"\x01")


class DoubleRatchet:
    def __init__(self, root_key, dh_private, dh_remote):
        self.dh_private = dh_private  # DHs: our current ratchet private key
        self.dh_remote = dh_remote    # DHr: the peer's current ratchet public key
        self.root_key = root_key      # RK
        self.send_chain = None        # CKs
        self.recv_chain = None        # CKr
        self.n_send = 0               # Ns: messages sent in the current sending chain
        self.n_recv = 0               # Nr: messages received in the current receiving chain
        self.prev_send = 0            # PN: length of our previous sending chain
        self.skipped = {}             # (peer ratchet key, n) -> message key, for out-of-order messages

    @classmethod
    def initiator(cls, sk, peer_spk):
        """Alice: Bob's signed prekey is his first ratchet key, so she can send at once."""
        ratchet = cls(sk, new_private_key(), peer_spk)
        ratchet.root_key, ratchet.send_chain = kdf_root(sk, x25519(ratchet.dh_private, peer_spk))
        return ratchet

    @classmethod
    def responder(cls, sk, spk_private):
        """Bob: starts with his signed prekey; he must receive before he can send."""
        return cls(sk, spk_private, None)

    def encrypt(self, plaintext, ad):
        self.send_chain, message_key = kdf_chain(self.send_chain)
        header = {"dh": b64e(x25519_public(self.dh_private)), "pn": self.prev_send, "n": self.n_send}
        self.n_send += 1
        return header, encrypt(message_key, plaintext, ad + _encode(header))   # header is authenticated too

    def decrypt(self, header, ciphertext, ad):
        saved = {**vars(self), "skipped": dict(self.skipped)}
        try:
            return self._decrypt(header, ciphertext, ad + _encode(header))
        except Exception:
            vars(self).update(saved)  # a forged message must not change our state
            raise

    def _decrypt(self, header, ciphertext, ad):
        their_dh = b64d(header["dh"])
        if (their_dh, header["n"]) in self.skipped:     # a late, out-of-order message
            return decrypt(self.skipped.pop((their_dh, header["n"])), ciphertext, ad)
        if their_dh != self.dh_remote:                  # the peer has a new ratchet key -> DH ratchet step
            self._skip_until(header["pn"])              # keep keys of messages still missing from the old chain
            self._dh_ratchet(their_dh)
        self._skip_until(header["n"])
        self.recv_chain, message_key = kdf_chain(self.recv_chain)
        self.n_recv += 1
        return decrypt(message_key, ciphertext, ad)

    def _skip_until(self, until):
        if self.recv_chain is None:
            return
        if until - self.n_recv > MAX_SKIP:
            raise ValueError("too many skipped messages")
        while self.n_recv < until:
            self.recv_chain, message_key = kdf_chain(self.recv_chain)
            self.skipped[(self.dh_remote, self.n_recv)] = message_key
            self.n_recv += 1

    def _dh_ratchet(self, their_dh):
        self.prev_send, self.n_send, self.n_recv = self.n_send, 0, 0
        self.dh_remote = their_dh
        self.root_key, self.recv_chain = kdf_root(self.root_key, x25519(self.dh_private, their_dh))  # receiving
        self.dh_private = new_private_key()                                                         # our new key
        self.root_key, self.send_chain = kdf_root(self.root_key, x25519(self.dh_private, their_dh))  # sending

    def to_dict(self):
        return {"dh_private": b64e(self.dh_private), "dh_remote": _maybe_b64e(self.dh_remote),
                "root_key": b64e(self.root_key), "send_chain": _maybe_b64e(self.send_chain),
                "recv_chain": _maybe_b64e(self.recv_chain), "n": [self.n_send, self.n_recv, self.prev_send],
                "skipped": [[b64e(k), n, b64e(mk)] for (k, n), mk in self.skipped.items()]}

    @classmethod
    def from_dict(cls, d):
        ratchet = cls(b64d(d["root_key"]), b64d(d["dh_private"]), _maybe_b64d(d["dh_remote"]))
        ratchet.send_chain, ratchet.recv_chain = _maybe_b64d(d["send_chain"]), _maybe_b64d(d["recv_chain"])
        ratchet.n_send, ratchet.n_recv, ratchet.prev_send = d["n"]
        ratchet.skipped = {(b64d(k), n): b64d(mk) for k, n, mk in d["skipped"]}
        return ratchet


def _encode(header):
    return json.dumps(header, sort_keys=True).encode()


def _maybe_b64e(value):
    return None if value is None else b64e(value)


def _maybe_b64d(value):
    return None if value is None else b64d(value)
