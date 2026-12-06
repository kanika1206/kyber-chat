"""
primitives/ - the cryptographic building blocks, written by us from the official standards.

  hashing.py     SHA-256, SHA-512, HMAC, HKDF          (FIPS 180-4, RFC 2104, RFC 5869)
  aes.py         AES-256 + CBC mode + PKCS#7 padding   (FIPS 197, SP 800-38A)
  curve25519.py  X25519 key exchange, Ed25519 signatures (RFC 7748, RFC 8032)
  mlkem.py       ML-KEM-768 (Kyber), post-quantum KEM          (FIPS 203) - imported library (kyber-py)
  mldsa.py       ML-DSA-65 (Dilithium), post-quantum signature (FIPS 204) - imported library (dilithium-py)

Everything here is checked against the official test vectors in test_primitives.py.
Teaching code: correct, but slow and not hardened against timing side channels.
"""
