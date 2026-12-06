"""
Tests for our own primitives, using the OFFICIAL test vectors from each standard.
If our code gives the published answer, it implements the standard correctly.

Run from the project folder:   python3 -m unittest tests.test_primitives
"""
import unittest

from primitives import aes, mldsa, mlkem
from primitives.curve25519 import ed25519_public, ed25519_sign, ed25519_verify, x25519, x25519_public
from primitives.hashing import hkdf, hmac_sha256, sha256, sha512

h = bytes.fromhex


class HashingTests(unittest.TestCase):
    def test_sha256_fips_180(self):
        self.assertEqual(sha256(b"abc").hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(sha256(b"").hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_sha512_fips_180(self):
        self.assertEqual(sha512(b"abc").hex(),
                         "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                         "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")

    def test_hmac_rfc_4231_case_2(self):
        self.assertEqual(hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex(),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_hkdf_rfc_5869_case_1(self):
        okm = hkdf(h("0b" * 22), salt=h("000102030405060708090a0b0c"), info=h("f0f1f2f3f4f5f6f7f8f9"), length=42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                    "34007208d5b887185865")


class AESTests(unittest.TestCase):
    def test_aes256_fips_197_appendix_c3(self):
        round_keys = aes.expand_key(bytes(range(32)))
        plaintext = h("00112233445566778899aabbccddeeff")
        ciphertext = aes.encrypt_block(round_keys, plaintext)
        self.assertEqual(ciphertext.hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(aes.decrypt_block(round_keys, ciphertext), plaintext)

    def test_cbc_sp800_38a_f25(self):
        key = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        iv = h("000102030405060708090a0b0c0d0e0f")
        block = h("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(aes.cbc_encrypt(key, iv, block)[:16].hex(), "f58c4c04d6e5f1ba779eabfb5f7bfbd6")

    def test_cbc_round_trip_and_bad_padding(self):
        key, iv = bytes(32), bytes(16)
        for message in (b"", b"hi", b"x" * 16, b"y" * 40):
            self.assertEqual(aes.cbc_decrypt(key, iv, aes.cbc_encrypt(key, iv, message)), message)
        with self.assertRaises(ValueError):
            aes.cbc_decrypt(key, iv, bytes(16))


class Curve25519Tests(unittest.TestCase):
    def test_x25519_rfc_7748_section_6_1(self):
        alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        self.assertEqual(x25519_public(alice).hex(),
                         "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(x25519(alice, x25519_public(bob)).hex(), shared)
        self.assertEqual(x25519(bob, x25519_public(alice)).hex(), shared)

    def test_x25519_rejects_low_order_point(self):
        with self.assertRaises(ValueError):
            x25519(bytes(range(32)), bytes(32))   # the point 0 forces an all-zero secret

    def test_ed25519_rfc_8032_test_2(self):
        private = h("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        public = ed25519_public(private)
        self.assertEqual(public.hex(), "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        signature = ed25519_sign(private, b"\x72")
        self.assertEqual(signature.hex(),
                         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                         "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        ed25519_verify(public, b"\x72", signature)            # no exception = valid
        with self.assertRaises(ValueError):
            ed25519_verify(public, b"\x73", signature)        # different message


class MLDSATests(unittest.TestCase):
    def test_sign_and_verify(self):
        public, private = mldsa.keygen()
        self.assertEqual(len(public), mldsa.PUBLIC_KEY_SIZE)
        self.assertEqual(len(private), mldsa.PRIVATE_KEY_SIZE)
        signature = mldsa.sign(private, b"prekeys")
        self.assertEqual(len(signature), mldsa.SIGNATURE_SIZE)
        mldsa.verify(public, b"prekeys", signature)          # no exception = valid

    def test_rejects_wrong_message_key_or_signature(self):
        public, private = mldsa.keygen()
        other_public, _ = mldsa.keygen()
        signature = mldsa.sign(private, b"prekeys")
        with self.assertRaises(ValueError):
            mldsa.verify(public, b"prekeyz", signature)      # different message
        with self.assertRaises(ValueError):
            mldsa.verify(other_public, b"prekeys", signature)  # different key
        bad = bytearray(signature)
        bad[100] ^= 1
        with self.assertRaises(ValueError):
            mldsa.verify(public, b"prekeys", bytes(bad))     # flipped bit
        with self.assertRaises(ValueError):
            mldsa.verify(public, b"prekeys", signature[:-1])  # truncated


class MLKEMTests(unittest.TestCase):
    def test_both_sides_get_the_same_secret(self):
        public, private = mlkem.keygen()
        secret, ciphertext = mlkem.encapsulate(public)
        self.assertEqual(mlkem.decapsulate(private, ciphertext), secret)
        self.assertEqual((len(public), len(ciphertext), len(secret)), (1184, 1088, 32))


if __name__ == "__main__":
    unittest.main()
