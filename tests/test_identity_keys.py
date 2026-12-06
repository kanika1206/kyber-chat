"""
Tests for the ML-DSA-65 part of the identity key: generation, saving, reloading and load-time validation.

Run from the project folder:   python3 -m unittest tests.test_identity_keys

A stored identity must come back byte for byte, keep producing signatures that verify under the
ORIGINAL public key, and a damaged or mixed-up key file must be refused loudly (never replaced by a
fresh identity behind the user's back).
"""
import json
import shutil
import sys
import tempfile
import unittest
from base64 import b64decode, b64encode
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from network import make_certs
import protocol.session
from primitives import mldsa
from protocol.keys import (IdentityKeys, PreKeys, SignedPreKey, b64d, hybrid_verify,
                           prekey_signature_data, split_identity)
from primitives.curve25519 import x25519_public
from protocol.session import SessionManager


def setUpModule():
    """Certificates are not in git, so create them if this is a fresh clone (SessionManager needs them)."""
    if not (ROOT / "certs" / "ca.crt").exists():
        make_certs.main()


def reload(identity):
    """Save and load through real JSON text, exactly like data/<user>.json."""
    return IdentityKeys.from_dict(json.loads(json.dumps(identity.to_dict())))


def flip_bit(b64_text, index):
    data = bytearray(b64decode(b64_text))
    data[index] ^= 1
    return b64encode(bytes(data)).decode()


class SerializationTests(unittest.TestCase):
    """Every key survives to_dict -> JSON -> from_dict unchanged."""

    @classmethod
    def setUpClass(cls):
        cls.original = IdentityKeys()
        cls.loaded = reload(cls.original)

    def test_every_private_and_public_key_is_preserved_byte_for_byte(self):
        for attribute in ("sign_private", "dh_private", "pq_sign_public", "pq_sign_private", "public"):
            with self.subTest(attribute=attribute):
                self.assertEqual(getattr(self.loaded, attribute), getattr(self.original, attribute))

    def test_mldsa_keys_have_the_fips_204_sizes(self):
        self.assertEqual(len(self.loaded.pq_sign_public), mldsa.PUBLIC_KEY_SIZE)
        self.assertEqual(len(self.loaded.pq_sign_private), mldsa.PRIVATE_KEY_SIZE)
        self.assertEqual(split_identity(self.loaded.public)[2], self.original.pq_sign_public)

    def test_saving_again_gives_identical_stored_form(self):
        self.assertEqual(self.loaded.to_dict(), self.original.to_dict())
        self.assertEqual(reload(self.loaded).to_dict(), self.original.to_dict())

    def test_identity_survives_a_session_manager_restart(self):
        data_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, data_dir)
        old_dir, protocol.session.DATA_DIR = protocol.session.DATA_DIR, data_dir
        self.addCleanup(setattr, protocol.session, "DATA_DIR", old_dir)

        first = SessionManager("alice")
        stored = json.loads((data_dir / "alice.json").read_text())["identity"]
        second = SessionManager("alice")  # app restart
        self.assertEqual(second.identity.public, first.identity.public)
        self.assertEqual(second.identity.pq_sign_private, first.identity.pq_sign_private)
        self.assertEqual(json.loads((data_dir / "alice.json").read_text())["identity"], stored)


class SignAfterReloadTests(unittest.TestCase):
    """Signatures made by a reloaded identity verify under the public key published BEFORE the reload."""

    def test_signed_prekey_created_after_reload_verifies_with_original_public_key(self):
        original = IdentityKeys()
        published = original.public               # what the server and peers already hold
        prekey = SignedPreKey.create(reload(original))
        data = prekey_signature_data(x25519_public(prekey.dh_private), prekey.pq_public)
        hybrid_verify(published, data, prekey.signature)                      # both halves valid
        mldsa.verify(split_identity(published)[2], data, prekey.signature[64:])  # ML-DSA half on its own

    def test_bundle_from_reloaded_prekeys_verifies_with_original_public_key(self):
        original = IdentityKeys()
        published = original.public
        prekeys = PreKeys(reload(original))
        prekeys.rotate_signed_prekey()
        bundle = prekeys.public_bundle()
        self.assertEqual(b64d(bundle["identity"]), published)
        hybrid_verify(published,
                      prekey_signature_data(b64d(bundle["signed_prekey"]), b64d(bundle["pq_prekey"])),
                      b64d(bundle["prekey_signature"]))

    def test_signature_from_reloaded_identity_fails_under_another_identity(self):
        original, other = IdentityKeys(), IdentityKeys()
        prekey = SignedPreKey.create(reload(original))
        data = prekey_signature_data(x25519_public(prekey.dh_private), prekey.pq_public)
        with self.assertRaises(ValueError):
            hybrid_verify(other.public, data, prekey.signature)


class DistinctIdentityTests(unittest.TestCase):
    def test_new_identities_get_distinct_mldsa_key_pairs(self):
        identities = [IdentityKeys() for _ in range(4)]
        self.assertEqual(len({i.pq_sign_public for i in identities}), len(identities))
        self.assertEqual(len({i.pq_sign_private for i in identities}), len(identities))
        self.assertEqual(len({i.public for i in identities}), len(identities))


class RejectBadStoredKeysTests(unittest.TestCase):
    """from_dict refuses anything that is not a complete, matching key set, and never regenerates."""

    @classmethod
    def setUpClass(cls):
        cls.stored = IdentityKeys().to_dict()
        cls.other = IdentityKeys().to_dict()

    def assert_rejected(self, **changes):
        bad = {**self.stored, **changes}
        bad = {k: v for k, v in bad.items() if v is not None}
        with self.assertRaises(ValueError):
            IdentityKeys.from_dict(bad)

    def test_mldsa_public_key_from_another_identity(self):
        self.assert_rejected(pq_sign_public=self.other["pq_sign_public"])

    def test_mldsa_private_key_from_another_identity(self):
        self.assert_rejected(pq_sign_private=self.other["pq_sign_private"])

    def test_flipped_bit_in_mldsa_public_key(self):
        for index in (0, 31, 32, 1000, mldsa.PUBLIC_KEY_SIZE - 1):     # rho and t1
            with self.subTest(index=index):
                self.assert_rejected(pq_sign_public=flip_bit(self.stored["pq_sign_public"], index))

    def test_flipped_bit_in_mldsa_private_key(self):
        # rho, tr, s1, s2, t0. (Bytes 32..63 are K, a free random seed that no check can tie to the key.)
        for index in (0, 31, 64, 127, 128, 800, 1500, 2500, mldsa.PRIVATE_KEY_SIZE - 1):
            with self.subTest(index=index):
                self.assert_rejected(pq_sign_private=flip_bit(self.stored["pq_sign_private"], index))

    def test_wrong_length_mldsa_keys(self):
        pub, priv = b64decode(self.stored["pq_sign_public"]), b64decode(self.stored["pq_sign_private"])
        for name, value in (("pq_sign_public", pub[:-1]), ("pq_sign_public", pub + b"\0"),
                            ("pq_sign_private", priv[:-1]), ("pq_sign_private", priv + b"\0"),
                            ("pq_sign_public", b""), ("pq_sign_private", b"")):
            with self.subTest(name=name, length=len(value)):
                self.assert_rejected(**{name: b64encode(value).decode()})

    def test_missing_fields(self):
        for name in ("sign", "dh", "pq_sign_public", "pq_sign_private"):
            with self.subTest(name=name):
                self.assert_rejected(**{name: None})

    def test_empty_classical_keys_are_not_regenerated(self):
        for name in ("sign", "dh"):
            with self.subTest(name=name):
                self.assert_rejected(**{name: ""})

    def test_invalid_base64(self):
        self.assert_rejected(pq_sign_private="!!" + self.stored["pq_sign_private"][2:])

    def test_constructor_refuses_half_an_mldsa_key_pair(self):
        sign, dh = b64decode(self.stored["sign"]), b64decode(self.stored["dh"])
        with self.assertRaises(ValueError):
            IdentityKeys(sign, dh, b64decode(self.stored["pq_sign_public"]), None)
        with self.assertRaises(ValueError):
            IdentityKeys(sign, dh, None, b64decode(self.stored["pq_sign_private"]))

    def test_check_keypair_accepts_a_genuine_pair(self):
        mldsa.check_keypair(b64decode(self.stored["pq_sign_public"]), b64decode(self.stored["pq_sign_private"]))


class CorruptedStateFileTests(unittest.TestCase):
    """A damaged data/<user>.json stops the app instead of being overwritten with a new identity."""

    def setUp(self):
        self.data_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.data_dir)
        old_dir, protocol.session.DATA_DIR = protocol.session.DATA_DIR, self.data_dir
        self.addCleanup(setattr, protocol.session, "DATA_DIR", old_dir)

    def test_mismatched_stored_mldsa_key_is_refused_and_file_left_untouched(self):
        SessionManager("bob")
        path = self.data_dir / "bob.json"
        state = json.loads(path.read_text())
        state["identity"]["pq_sign_public"] = IdentityKeys().to_dict()["pq_sign_public"]
        path.write_text(json.dumps(state))
        before = path.read_bytes()

        with self.assertRaises(ValueError):
            SessionManager("bob")
        self.assertEqual(path.read_bytes(), before)   # nothing regenerated, nothing overwritten


if __name__ == "__main__":
    unittest.main()
