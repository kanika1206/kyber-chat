"""
Tests for the Signal layer and the certificate binding.

Run from the project folder:   python3 -m unittest tests.test_signal

The tests talk to SessionManager directly, so no server or network is involved.
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from network import make_certs
import protocol.keys
import protocol.session
from protocol.keys import b64d
from protocol.session import SessionManager
from network.tls_channel import verify_identity


def setUpModule():
    """Certificates are not in git, so create them if this is a fresh clone."""
    if not (ROOT / "certs" / "ca.crt").exists():
        make_certs.main()


class SignalTestCase(unittest.TestCase):
    """Base class: each test gets its own empty data directory, so runs never affect each other."""

    def setUp(self):
        self.data_dir = Path(tempfile.mkdtemp())
        protocol.session.DATA_DIR = self.data_dir
        self.addCleanup(shutil.rmtree, self.data_dir)

    def session(self, user):
        return SessionManager(user)

    def bundle_of(self, user_session):
        """What the server would hand out: public keys plus one one-time prekey."""
        bundle = user_session.public_bundle()
        opks = user_session.new_one_time_prekeys()
        bundle["opk_id"], bundle["one_time_prekey"] = opks.popitem()
        return bundle


class X3DHTests(SignalTestCase):
    def test_both_sides_derive_the_same_secret(self):
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        text, status = bob.decrypt("alice", alice.encrypt("bob", "hello"))
        self.assertEqual(text, "hello")
        self.assertEqual(status, "new")  # X3DH ran on Bob's side too

    def test_one_time_prekey_cannot_be_used_twice(self):
        alice, bob = self.session("alice"), self.session("bob")
        bundle = self.bundle_of(bob)
        alice.start_session("bob", bundle)
        first = alice.encrypt("bob", "first")
        bob.decrypt("alice", first)

        # a second X3DH with the same bundle must fail: Bob deleted that one-time prekey
        mallory_view = self.session("carol")
        mallory_view.start_session("bob", bundle)
        with self.assertRaises(ValueError):
            bob.decrypt("carol", mallory_view.encrypt("bob", "replayed prekey"))

    def test_forged_first_message_does_not_waste_a_one_time_prekey(self):
        """A forged opening message must not consume the prekey the genuine sender is using."""
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        genuine = alice.encrypt("bob", "genuine first message")

        forged = dict(genuine)
        forged["ciphertext"] = "AAAA" + forged["ciphertext"][4:]
        with self.assertRaises(Exception):
            bob.decrypt("alice", forged)
        self.assertEqual(bob.decrypt("alice", genuine)[0], "genuine first message")

    def test_tampered_signed_prekey_is_rejected(self):
        alice, bob = self.session("alice"), self.session("bob")
        bundle = self.bundle_of(bob)
        bundle["signed_prekey"] = bundle["one_time_prekey"]  # swap in a key the signature does not cover
        with self.assertRaises(Exception):
            alice.start_session("bob", bundle)


class HybridSignatureTests(SignalTestCase):
    """The prekey signature is Ed25519 || ML-DSA-65; breaking either half alone must not be enough."""

    def _tamper_signature(self, index):
        alice, bob = self.session("alice"), self.session("bob")
        bundle = self.bundle_of(bob)
        sig = bytearray(b64d(bundle["prekey_signature"]))
        sig[index] ^= 1
        bundle["prekey_signature"] = protocol.keys.b64e(bytes(sig))
        with self.assertRaises(ValueError):
            alice.start_session("bob", bundle)

    def test_broken_ed25519_half_is_rejected(self):
        self._tamper_signature(0)                                   # inside the Ed25519 signature

    def test_broken_mldsa_half_is_rejected(self):
        """Even with a valid Ed25519 half (what a quantum forger could make), ML-DSA must also pass."""
        self._tamper_signature(protocol.keys.ED_SIG_SIZE + 10)     # inside the ML-DSA signature

    def test_ed25519_only_signature_is_rejected(self):
        """An old-style 64-byte signature (downgrade attempt) is refused."""
        alice, bob = self.session("alice"), self.session("bob")
        bundle = self.bundle_of(bob)
        bundle["prekey_signature"] = protocol.keys.b64e(b64d(bundle["prekey_signature"])[:64])
        with self.assertRaises(ValueError):
            alice.start_session("bob", bundle)

    def test_identity_key_layout(self):
        bob = self.session("bob")
        identity = bob.identity.public
        self.assertEqual(len(identity), protocol.keys.IDENTITY_SIZE)
        ed, dh, pq = protocol.keys.split_identity(identity)
        self.assertEqual(dh, bob.identity.dh_public)
        self.assertEqual(pq, bob.identity.pq_sign_public)


class PostQuantumTests(SignalTestCase):
    def test_swapped_pq_prekey_is_rejected(self):
        """The identity key signs the ML-KEM prekey too, so the server cannot substitute its own."""
        alice, bob, carol = self.session("alice"), self.session("bob"), self.session("carol")
        bundle = self.bundle_of(bob)
        bundle["pq_prekey"] = carol.public_bundle()["pq_prekey"]
        with self.assertRaises(ValueError):
            alice.start_session("bob", bundle)

    def test_tampered_pq_ciphertext_breaks_the_session(self):
        """A modified ML-KEM ciphertext gives Bob a different secret, so the first message fails its MAC."""
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        message = alice.encrypt("bob", "hello")
        ct = bytearray(b64d(message["x3dh"]["pq_ciphertext"]))
        ct[0] ^= 1
        message["x3dh"] = {**message["x3dh"], "pq_ciphertext": protocol.keys.b64e(bytes(ct))}
        with self.assertRaises(ValueError):
            bob.decrypt("alice", message)


class DoubleRatchetTests(SignalTestCase):
    def setUp(self):
        super().setUp()
        self.alice, self.bob = self.session("alice"), self.session("bob")
        self.alice.start_session("bob", self.bundle_of(self.bob))

    def test_out_of_order_messages(self):
        messages = [self.alice.encrypt("bob", f"m{i}") for i in range(4)]
        # deliver 0, 3, 1, 2 - the ratchet must keep the skipped message keys
        for index in (0, 3, 1, 2):
            text, _ = self.bob.decrypt("alice", messages[index])
            self.assertEqual(text, f"m{index}")

    def test_tampered_message_is_rejected_and_state_survives(self):
        good = self.alice.encrypt("bob", "genuine")
        forged = dict(good)
        forged["ciphertext"] = "AAAA" + forged["ciphertext"][4:]
        with self.assertRaises(Exception):
            self.bob.decrypt("alice", forged)
        # the failed attempt must not have advanced Bob's ratchet
        self.assertEqual(self.bob.decrypt("alice", good)[0], "genuine")

    def test_replay_is_rejected(self):
        message = self.alice.encrypt("bob", "only once")
        self.bob.decrypt("alice", message)
        with self.assertRaises(Exception):
            self.bob.decrypt("alice", message)  # message key was deleted after first use

    def test_reply_turns_the_dh_ratchet(self):
        """A reply must use a NEW ratchet key: that is what gives post-compromise security."""
        self.bob.decrypt("alice", self.alice.encrypt("bob", "hi"))
        first_key = self.alice.encrypt("bob", "again")["header"]["dh"]
        reply = self.bob.encrypt("alice", "hello back")
        self.assertNotEqual(reply["header"]["dh"], first_key)
        self.alice.decrypt("bob", reply)
        self.assertNotEqual(self.alice.encrypt("bob", "third")["header"]["dh"], first_key)


class PersistenceTests(SignalTestCase):
    def test_keys_and_sessions_survive_a_restart(self):
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        sent = [alice.encrypt("bob", "before restart"), alice.encrypt("bob", "after restart")]

        bob.decrypt("alice", sent[0])
        bob = self.session("bob")  # reload from data/bob.json, as if the app restarted
        self.assertEqual(bob.decrypt("alice", sent[1])[0], "after restart")

    def test_new_identity_is_reported_as_changed(self):
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        bob.decrypt("alice", alice.encrypt("bob", "hi"))

        (self.data_dir / "bob.json").unlink()      # Bob "reinstalls": brand-new identity key
        new_bob = self.session("bob")
        self.assertEqual(alice.start_session("bob", self.bundle_of(new_bob)), "changed")


class IdentityVerificationTests(SignalTestCase):
    def test_safety_numbers_match_on_both_sides(self):
        alice, bob = self.session("alice"), self.session("bob")
        alice.start_session("bob", self.bundle_of(bob))
        bob.decrypt("alice", alice.encrypt("bob", "hi"))
        self.assertEqual(alice.safety_number("bob"), bob.safety_number("alice"))
        self.assertEqual(len(alice.safety_number("bob").replace(" ", "")), 60)

    def test_certificate_from_untrusted_ca_is_rejected(self):
        """mallory.crt is signed by a rogue CA, so her identity key must not be accepted."""
        mallory = self.session("mallory")
        bundle = mallory.public_bundle()
        with self.assertRaises(Exception):
            verify_identity("mallory", b64d(bundle["identity"]), bundle)

    def test_certificate_for_a_different_user_is_rejected(self):
        """Alice's certificate cannot vouch for an identity key published as Bob's."""
        alice = self.session("alice")
        bundle = alice.public_bundle()
        with self.assertRaises(ValueError):
            verify_identity("bob", b64d(bundle["identity"]), bundle)


if __name__ == "__main__":
    unittest.main()
