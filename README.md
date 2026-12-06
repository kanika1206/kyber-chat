# Secure Chat App — End-to-End Encrypted, Post-Quantum Messaging

A group project in which we built a working end-to-end encrypted chat application from the ground up,
following the design of the **Signal protocol** (X3DH / PQXDH + Double Ratchet). Our goal was not just
to make a chat app that works, but to understand every cryptographic step a message goes through, so
we implemented most of the primitives ourselves from the official standards and tested them against
the published test vectors.



---

## Table of Contents

1. [Features](#features)
2. [Getting Started](#getting-started)
3. [Architecture](#architecture)
4. [How a Message Travels](#how-a-message-travels)
5. [Project Structure](#project-structure)
6. [Security Properties](#security-properties)
7. [Testing](#testing)
8. [Individual Contributions](#individual-contributions)
9. [What We Learned](#what-we-learned)
10. [References](#references)

---

## Features

- **End-to-end encryption** — the server only ever sees ciphertext.
- **Mutual TLS 1.3** — the client and server authenticate each other with certificates issued by our
  own Certificate Authority; a user cannot claim someone else's name.
- **PQXDH key agreement** — X3DH upgraded with **ML-KEM-768**, so conversations stay secret even
  against a future quantum computer ("harvest now, decrypt later").
- **Hybrid signatures** — prekeys are signed with **Ed25519 and ML-DSA-65**; a forger must break both.
- **Double Ratchet** — a fresh key for every message, giving forward secrecy and post-compromise security.
- **Offline messaging** — users publish prekey bundles, so others can start a conversation while they are offline.
- **Safety numbers** — a 60-digit code users can compare to detect a man-in-the-middle.
- **Persistence** — the server and every client save their state, so a restart loses no keys or queued messages.
- **Browser UI** — each user gets a chat window served locally; all cryptography stays in Python.

---

## Getting Started

### Requirements

- Python 3
- Dependencies:

```bash
pip install -r requirements.txt
```

| Package          | Used for                                                          |
|------------------|-------------------------------------------------------------------|
| `cryptography`   | X.509 certificates for TLS only (`network/`)                      |
| `kyber-py`       | ML-KEM-768 post-quantum key encapsulation (`primitives/mlkem.py`) |
| `dilithium-py`   | ML-DSA-65 post-quantum signatures (`primitives/mldsa.py`)         |

### Running the app

One command starts the server and opens a chat window for every registered user:

```bash
python run.py                 # server + windows for alice, bob, carol (created on first run)
python run.py dave eve        # also registers new users and opens their windows
python run.py mallory         # demo: an attacker with a certificate from a rogue CA is rejected
```

On the first run, `run.py` creates the Certificate Authority and certificates in `certs/`.
Press **Ctrl+C** to stop everything.

To run the pieces separately:

```bash
python -m network.make_certs          # create the CA, server and user certificates
python -m network.server              # start the relay server
python -m app.chat_app alice          # open alice's chat window
```

To chat across machines, set `CHAT_HOST` to the server's IP on the server **and** the clients
before creating the certificates.

---

## Architecture

The project is split into four layers. Each layer only talks to the one directly below it, which made
it possible for us to work on different parts in parallel and test each one on its own.

```
┌──────────────────────────────────────────────────────────────────────┐
│  app/             Client                                             │
│  chat_app.py      ChatApp (browser UI)  ◄──events──  ChatCore        │
│  ui/index.html                                                       │
└──────────────────────────────┬───────────────────────────────────────┘
                               │ encrypt(peer, text) / decrypt(peer, envelope)
┌──────────────────────────────▼───────────────────────────────────────┐
│  protocol/        Signal protocol                                    │
│  session.py       SessionManager – one user's state, saved to disk   │
│  keys.py          identity key, signed prekey, PQ prekey, one-time   │
│  x3dh.py          PQXDH handshake → shared secret SK                 │
│  ratchet.py       Double Ratchet + AES-CBC / HMAC message encryption │
│  safety_number.py 60-digit verification code                         │
└──────────────────────────────┬───────────────────────────────────────┘
                               │
┌──────────────────────────────▼───────────────────────────────────────┐
│  primitives/      Cryptographic building blocks                      │
│  hashing.py       SHA-256, SHA-512, HMAC-SHA256, HKDF   (our own)    │
│  aes.py           AES-256-CBC + PKCS#7                  (our own)    │
│  curve25519.py    X25519, Ed25519                       (our own)    │
│  mlkem.py         ML-KEM-768                            (kyber-py)   │
│  mldsa.py         ML-DSA-65                         (dilithium-py)   │
└──────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│  network/         Transport (used by app/ and protocol/session.py)   │
│  tls_channel.py   TLS 1.3 contexts, message framing, identity binding│
│  server.py        relay server: prekey directory + offline queue     │
│  make_certs.py    our Certificate Authority                          │
└──────────────────────────────────────────────────────────────────────┘
```

### 1. Client (`app/`)

`chat_app.py` has two parts:

- **`ChatCore`** runs in a background thread. It holds the TLS connection to the server and a
  `SessionManager`, and reports everything to the interface through a single callback
  (`connected`, `contacts`, `message`, `ack`, `receipt`, `presence`, `error`, ...). The interface
  never touches sockets or keys.
- **`ChatApp`** keeps the state the window shows (contacts, one conversation per contact, delivery
  ticks, status) and runs a small HTTP server on `127.0.0.1` that serves `ui/index.html`. A random
  token in the URL keeps other local programs out.

### 2. Server (`network/server.py`)

The server is deliberately "dumb" — it is trusted for availability, not for secrecy:

1. Accepts only **TLS 1.3** connections that present a client certificate signed by our CA.
2. Takes the username from the certificate's Common Name, so nobody can log in as someone else.
3. Stores each user's **public** prekey bundle and hands out one-time prekeys (each only once).
4. Relays encrypted envelopes and queues them for users who are offline.
5. Saves its state to `data/server.json`, so a restart loses nothing.

`tls_channel.py` configures both sides of TLS (mutual authentication), frames messages as
4-byte length + JSON (max 1 MiB), and binds each user's Signal identity key to their certificate.
`make_certs.py` builds the PKI: our CA, the server certificate, user certificates, and a rogue
"mallory" certificate used to show that the server rejects untrusted clients.

### 3. Keys and Handshake (`protocol/keys.py`, `protocol/x3dh.py`)

Every user owns:

| Key | Algorithm | Lifetime | Purpose |
|-----|-----------|----------|---------|
| Identity key **IK** | Ed25519 + ML-DSA-65 (signing), X25519 (DH) | long-term | who you are |
| Signed prekey **SPK** | X25519 | replaced weekly | signed by IK so the server cannot fake it |
| PQ prekey **PQPK** | ML-KEM-768 | replaced with SPK | quantum-safe key agreement |
| One-time prekeys **OPK** | X25519 | used once | stops replays; refilled in batches of 20 |

When Alice wants to message Bob, she fetches his bundle and runs **PQXDH**:

```
verify  Ed25519(IK_B, SPK_B || PQPK_B)  AND  ML-DSA-65(IK_B, SPK_B || PQPK_B)

DH1 = DH(IK_A, SPK_B)     authenticates Alice
DH2 = DH(EK_A, IK_B)      authenticates Bob
DH3 = DH(EK_A, SPK_B)     forward secrecy
DH4 = DH(EK_A, OPK_B)     one-time key (if available)
SS  = ML-KEM-768 encapsulate(PQPK_B)   quantum-safe secret

SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3 [|| DH4] || SS)
```

The key agreement and the signatures are both **hybrid**: an attacker has to break the classical
**and** the post-quantum algorithm. Bob runs the same computation from the header Alice attaches to
her first message, and both sides end up with the same `SK`.

### 4. Encryption (`protocol/ratchet.py`)

The **Double Ratchet** turns `SK` into a new key for every message:

```
root key    ──HKDF(DH output)──►  new root key + new chain key    (DH ratchet: on every reply)
chain key   ──HMAC─────────────►  next chain key + message key    (symmetric ratchet: every message)
message key ──HKDF─────────────►  AES key + MAC key + IV          (one message)
```

Each message is encrypted with **AES-256-CBC** and then authenticated with **HMAC-SHA256** over
`associated data || ciphertext` (encrypt-then-MAC). On receipt, the MAC is checked **first**, and the
message is only decrypted if nothing was changed. Up to 1000 skipped message keys are kept so that
out-of-order messages still decrypt.

### 5. Hashing (`primitives/hashing.py`)

SHA-256, SHA-512, HMAC-SHA256 and HKDF are the foundation every other module depends on: Ed25519
uses SHA-512, the ratchet uses HMAC and HKDF, PQXDH derives `SK` with HKDF, and the safety number is
5200 rounds of SHA-512. Instead of copying the SHA-2 constant tables, we compute them from the
square and cube roots of the first primes, exactly as the standard describes.

---

## How a Message Travels

1. **Alice** types "hi" in her browser window → `ChatApp` passes it to `ChatCore`.
2. If there is no session with Bob yet, `SessionManager` fetches Bob's prekey bundle from the server,
   verifies both signatures, and runs PQXDH to get `SK`.
3. The Double Ratchet derives a fresh message key; the text is encrypted with AES-256-CBC and
   authenticated with HMAC-SHA256.
4. The envelope (ratchet header + ciphertext + MAC, plus the PQXDH header on the first message) is
   sent to the server over mutual TLS 1.3.
5. The **server** sees only ciphertext. It forwards the envelope to Bob, or queues it if he is offline.
6. **Bob's** `SessionManager` runs PQXDH on his side (first message only), steps his ratchet, checks
   the MAC, decrypts, and his window shows "hi". A delivery receipt goes back to Alice.

---

## Project Structure

```
.
├── run.py                  starts the server and one window per user
├── requirements.txt
├── app/
│   ├── chat_app.py         ChatCore (network + Signal) and ChatApp (UI server)
│   └── ui/index.html       the chat window
├── network/
│   ├── server.py           relay server
│   ├── tls_channel.py      TLS 1.3, framing, identity binding
│   └── make_certs.py       certificate authority
├── protocol/
│   ├── keys.py             key types and hybrid signatures
│   ├── x3dh.py             PQXDH handshake
│   ├── ratchet.py          Double Ratchet + message encryption
│   ├── safety_number.py    60-digit security code
│   └── session.py          SessionManager
├── primitives/
│   ├── hashing.py          SHA-256 / SHA-512 / HMAC / HKDF
│   ├── aes.py              AES-256-CBC
│   ├── curve25519.py       X25519 / Ed25519
│   ├── mlkem.py            ML-KEM-768 wrapper
│   └── mldsa.py            ML-DSA-65 wrapper
└── tests/
    ├── test_primitives.py  official test vectors
    └── test_signal.py      protocol tests
```

Generated at runtime and **not** committed: `certs/` (private keys) and `data/` (per-user state).

---

## Security Properties

| Property | How we achieve it |
|----------|-------------------|
| Confidentiality | AES-256-CBC with a unique key per message |
| Integrity | HMAC-SHA256, encrypt-then-MAC, checked before decryption |
| Authentication (transport) | Mutual TLS 1.3 with our own CA |
| Authentication (end-to-end) | Hybrid Ed25519 + ML-DSA-65 prekey signatures, safety numbers |
| Forward secrecy | Symmetric ratchet deletes old keys; ephemeral and one-time prekeys |
| Post-compromise security | DH ratchet mixes in fresh X25519 keys on every reply |
| Quantum resistance | ML-KEM-768 in the handshake, ML-DSA-65 on prekeys |
| Server cannot read messages | Server only relays ciphertext and public keys |

**Known limitations:** the primitives are pure Python and not constant-time; local state in `data/`
is stored unencrypted (protected only by file permissions); there is no group chat.

---

## Testing

```bash
python -m unittest                         # everything
python -m unittest tests.test_primitives   # primitives against official test vectors
python -m unittest tests.test_signal       # PQXDH, hybrid signatures, ratchet, persistence
```

- `test_primitives.py` checks SHA-256/512 (FIPS 180-4), HMAC (RFC 4231), HKDF (RFC 5869),
  AES-256 (FIPS 197), X25519 (RFC 7748), Ed25519 (RFC 8032), ML-KEM and ML-DSA.
- `test_signal.py` checks the handshake, that forged or swapped signatures are rejected,
  the post-quantum secret, out-of-order messages, persistence across restarts, and the
  certificate-to-identity-key binding.

---

## Individual Contributions

| Member | Area | Main files |
|--------|------|------------|
| **Anand** | Client | `app/chat_app.py`, `app/ui/index.html`, `run.py` |
| **Mohit** | Server | `network/server.py`, `network/tls_channel.py`, `network/make_certs.py` |
| **Aniket** | Hashing | `primitives/hashing.py`, `protocol/safety_number.py` |
| **Kanika** | Keys and Handshake | `protocol/keys.py`, `protocol/x3dh.py`, `primitives/curve25519.py`, `primitives/mlkem.py`, `primitives/mldsa.py` |
| **Kiran** | Encryption | `protocol/ratchet.py`, `primitives/aes.py` |

- **Anand — Client.** Built the chat application: `ChatCore`, which runs the TLS connection and the
  Signal session in a background thread, and `ChatApp`, which serves the browser interface with
  contacts, conversations, delivery ticks and presence. Also wrote `run.py` to start the whole system
  with one command.
- **Mohit — Server.** Built the relay server that stores prekey bundles, hands out one-time prekeys,
  relays and queues encrypted messages, and persists its state. Set up mutual TLS 1.3, message
  framing, and our own Certificate Authority, including the rogue-certificate demo.
- **Aniket — Hashing.** Implemented SHA-256, SHA-512, HMAC-SHA256 and HKDF from FIPS 180-4,
  RFC 2104 and RFC 5869, computing the SHA-2 constants instead of copying them. These are used by
  every other part of the project. Also built the safety number on top of SHA-512.
- **Kanika — Keys and Handshake.** Designed the key types (identity key, signed prekey, PQ prekey,
  one-time prekeys) and implemented the PQXDH handshake with X25519 and ML-KEM-768. Added hybrid
  Ed25519 + ML-DSA-65 signatures on the prekeys, so the handshake's authentication is also
  quantum-resistant.
- **Kiran — Encryption.** Implemented AES-256 (computing the S-box from GF(2⁸)) in CBC mode with
  PKCS#7 padding, and the Double Ratchet with encrypt-then-MAC message encryption, skipped-key
  handling for out-of-order messages, and forward secrecy.

---

## What We Learned

- Why real protocols are **layered**: transport security (TLS) and end-to-end security (Signal) solve
  different problems, and the server should be trusted as little as possible.
- How much depends on **hash functions** — HMAC, HKDF, signatures and the safety number all build on them.
- Why **hybrid** cryptography matters right now: post-quantum standards are new, so combining them with
  well-studied classical algorithms protects us whichever one turns out to be weaker.
- That implementing a standard means being exact: our code only passed once it matched the official
  test vectors byte for byte.

---

## References

- Signal — [X3DH](https://signal.org/docs/specifications/x3dh/),
  [PQXDH](https://signal.org/docs/specifications/pqxdh/),
  [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/)
- FIPS 180-4 (SHA-2), FIPS 197 (AES), NIST SP 800-38A (CBC mode)
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA)
- RFC 2104 (HMAC), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8446 (TLS 1.3)
