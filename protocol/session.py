"""
session.py - SessionManager: all Signal state of ONE user, and the only part the app talks to.

  start_session(peer, bundle)  run PQXDH with the peer's prekey bundle      (we write first)
  encrypt(peer, text)          -> envelope for the server
  decrypt(peer, envelope)      -> text; runs PQXDH on Bob's side if this message opens a session

Like WhatsApp keeps keys on the phone, we keep them in data/<user>.json (owner-only file),
so messages that arrived while we were offline still decrypt later.
"""
import json
import os
from pathlib import Path

from protocol.keys import IdentityKeys, PreKeys, b64d, b64e
from protocol.ratchet import DoubleRatchet
from protocol.safety_number import safety_number
from protocol.x3dh import x3dh_initiate, x3dh_respond
from network.tls_channel import prove_identity, verify_identity

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
FORMAT = 3                     # bumped when the saved state changes (2 = PQ prekeys, 3 = ML-DSA identity key)


class Session:
    """One conversation, named after the initiator's ephemeral key EK_A. Every message names its
    session, so if two users start a session with each other at the same moment, both still work."""

    def __init__(self, ratchet, ad, x3dh_header=None):
        self.ratchet = ratchet
        self.ad = ad                    # associated data: IK_initiator || IK_responder
        self.x3dh_header = x3dh_header  # the initiator attaches this until the peer replies

    def to_dict(self):
        return {"ratchet": self.ratchet.to_dict(), "ad": b64e(self.ad), "x3dh": self.x3dh_header}

    @classmethod
    def from_dict(cls, d):
        return cls(DoubleRatchet.from_dict(d["ratchet"]), b64d(d["ad"]), d["x3dh"])


class SessionManager:
    def __init__(self, user):
        self.user = user
        self.path = DATA_DIR / f"{user}.json"
        state = json.loads(self.path.read_text()) if self.path.exists() else None
        if state and state.get("format") == FORMAT:
            self._load(state)
        else:  # first run = "installing the app": brand-new identity
            self.identity = IdentityKeys()
            self.prekeys = PreKeys(self.identity)
            self.sessions = {}          # peer -> {session_id: Session}
            self.active = {}            # peer -> session_id we send with
            self.known_identities = {}  # peer -> identity key seen before (to notice changes)
        self.prekeys.rotate_signed_prekey()
        self.proof = prove_identity(user, self.identity.public)  # our certificate vouches for our identity key
        self.save()

    # ------------------------------------------------------------ keys we publish

    def public_bundle(self):
        return {**self.prekeys.public_bundle(), **self.proof}

    def new_one_time_prekeys(self):
        keys = self.prekeys.new_one_time_prekeys()
        self.save()
        return keys

    # ---------------------------------------------------------------- sessions

    def has_session(self, peer):
        return peer in self.active

    def start_session(self, peer, bundle):
        """Initiator: run PQXDH on the peer's bundle. Returns "new", or "changed" if their keys changed."""
        peer_identity = b64d(bundle["identity"])
        verify_identity(peer, peer_identity, bundle)   # the key really belongs to <peer>, not to the server
        status = self._check_identity(peer, peer_identity)
        sk, ad, header, peer_spk = x3dh_initiate(self.identity, bundle)
        header.update(self.proof)                      # so the peer can verify OUR identity key too
        session_id = header["ephemeral"]
        self.sessions.setdefault(peer, {})[session_id] = Session(DoubleRatchet.initiator(sk, peer_spk), ad, header)
        self.active[peer] = session_id
        self.save()
        return status

    def encrypt(self, peer, text):
        session_id = self.active[peer]
        session = self.sessions[peer][session_id]
        header, ciphertext = session.ratchet.encrypt(text.encode(), session.ad)
        envelope = {"session": session_id, "header": header, "ciphertext": b64e(ciphertext)}
        if session.x3dh_header:
            envelope["x3dh"] = session.x3dh_header
        self.save()
        return envelope

    def decrypt(self, peer, envelope):
        """Returns (plaintext, status) where status is None, "new" or "changed". Raises on any failure."""
        session_id = envelope["session"]
        session = self.sessions.get(peer, {}).get(session_id)
        status = None
        if session is None:
            session, status = self._accept_session(peer, envelope)
        plaintext = session.ratchet.decrypt(envelope["header"], b64d(envelope["ciphertext"]), session.ad)
        if status is not None:  # this message created the session: now its one-time prekey can go
            opk_id = envelope["x3dh"].get("opk_id")
            if opk_id is not None:
                self.prekeys.one_time.pop(opk_id, None)

        self.sessions.setdefault(peer, {})[session_id] = session
        self.active[peer] = session_id
        session.x3dh_header = None  # the peer clearly has this session now
        self.save()
        return plaintext.decode(), status

    def _accept_session(self, peer, envelope):
        """Responder: the first message of a new session must carry the PQXDH header."""
        header = envelope.get("x3dh")
        if header is None or header["ephemeral"] != envelope["session"]:
            raise ValueError("unknown session and no X3DH header")
        peer_identity = b64d(header["identity"])
        verify_identity(peer, peer_identity, header)
        status = self._check_identity(peer, peer_identity)
        sk, ad, spk_private = x3dh_respond(self.prekeys, header)
        return Session(DoubleRatchet.responder(sk, spk_private), ad), status

    def _check_identity(self, peer, identity):
        """Trust on first use, like WhatsApp: remember the peer's key and report if it ever changes."""
        known = self.known_identities.get(peer)
        changed = known is not None and known != identity
        if changed:
            self.forget(peer)  # sessions built on the old key are useless
        self.known_identities[peer] = identity
        return "changed" if changed else "new"

    def forget(self, peer):
        """Drop everything tied to the peer's old keys: sessions + remembered identity."""
        self.sessions.pop(peer, None)
        self.active.pop(peer, None)
        self.known_identities.pop(peer, None)
        self.save()

    def safety_number(self, peer):
        key = self.known_identities.get(peer)
        return key and safety_number(self.user, self.identity.public, peer, key)

    # ------------------------------------------------------- saving and loading

    def save(self):
        state = {
            "format": FORMAT,
            "identity": self.identity.to_dict(),
            "prekeys": self.prekeys.to_dict(),
            "sessions": {p: {sid: s.to_dict() for sid, s in ss.items()} for p, ss in self.sessions.items()},
            "active": self.active,
            "known_identities": {p: b64e(k) for p, k in self.known_identities.items()},
        }
        DATA_DIR.mkdir(exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:  # owner-only file
            json.dump(state, f)
        os.replace(tmp, self.path)  # atomic: a crash never leaves a half-written file

    def _load(self, state):
        self.identity = IdentityKeys.from_dict(state["identity"])
        self.prekeys = PreKeys.from_dict(self.identity, state["prekeys"])
        self.sessions = {p: {sid: Session.from_dict(s) for sid, s in ss.items()}
                         for p, ss in state["sessions"].items()}
        self.active = state["active"]
        self.known_identities = {p: b64d(k) for p, k in state["known_identities"].items()}
