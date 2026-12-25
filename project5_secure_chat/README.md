cat > ~/Desktop/project5_secure_chat/README.md << 'EOF'
# Project 5 — Quantum-Safe End-to-End Encrypted Chat

## Overview

A complete client-server encrypted chat application that combines every concept from the previous projects:

- **Project 3** — Hybrid key exchange (X25519 + ML-KEM-768)
- **Project 2** — ML-DSA-65 quantum-safe signatures
- **AES-256-GCM** — message encryption
- **TCP sockets** — real networking
- **Relay server** — sees only encrypted bytes, cannot read anything

Two clients connect, perform a hybrid handshake, and then exchange messages. Every message is encrypted with AES-256-GCM and signed with ML-DSA-65. The server has no keys and cannot decrypt or forge anything.

## Why this project

This is the integration project. It proves that the pieces from Projects 2 and 3 actually work together in a real application:

- Hybrid KEX gives a quantum-safe session key
- ML-DSA-65 authenticates both parties and every message
- AES-256-GCM provides confidentiality and integrity
- The relay server models a real untrusted network

## Architecture

```text
crypto_utils.py   → X25519, ML-KEM-768, ML-DSA-65, HKDF, AES-GCM primitives
protocol.py       → length-prefixed JSON frames over TCP
server.py         → TCP relay: pairs two clients, forwards bytes, no crypto
client.py         → ChatClient: handshake + send/receive encrypted messages
demo.py           → in-process demo (server + Alice + Bob)
test_crypto.py    → 8 unit tests for crypto primitives
test_chat.py      → 2 integration tests (full handshake + chat)
```

## How it works

### Handshake (before any message)

```text
CLIENT A (initiator)                    SERVER                    CLIENT B (responder)
  │                                       │                                │
  ├─ JOIN ───────────────────────────────▶│                                │
  │                                       │◀─────────────────────── JOIN ──┤
  │◀──────────────── PAIRED (initiator) ──│───── PAIRED (responder) ──────▶│
  │                                       │                                │
  │  Generate X25519 + ML-KEM-768         │                                │
  │  Generate ML-DSA identity keypair     │                                │
  │  Sign INIT message                    │                                │
  ├─ HANDSHAKE_INIT ─────────────────────▶│───────────────────────────────▶│
  │                                       │                                │
  │                                       │   Verify initiator signature   │
  │                                       │   Generate X25519 + encapsulate ML-KEM
  │                                       │   Sign RESP message            │
  │◀──────────────── HANDSHAKE_RESP ──────│◀───────────────────────────────┤
  │                                       │                                │
  │  Verify responder signature           │                                │
  │  Compute ss_x = X25519                │                                │
  │  Compute ss_m = ML-KEM decaps         │                                │
  │  transcript = sha256(...)             │                                │
  │  session_key = HKDF(ss_x||ss_m)       │                                │
  │                                       │                                │
  │  Same on both sides → identical 32-byte session key                    │
```

### Message exchange

For every message:

1. `nonce = seq.to_bytes(12, "big")` (unique per message)
2. `aad = seq || sender_id || transcript_hash`
3. `ciphertext = AES-256-GCM(session_key, nonce, plaintext, aad)`
4. `signature = ML-DSA-65(identity_priv, seq || nonce || ciphertext || transcript_hash)`
5. Send `{seq, nonce, ciphertext, signature}` over TCP
6. Receiver verifies signature, decrypts with AES-GCM, checks AAD

The server just forwards bytes. It never sees the plaintext, the session key, or the identity keys.

## Security properties

| Property | How it is achieved |
|---|---|
| **Confidentiality** | AES-256-GCM with per-message unique nonce |
| **Integrity** | AES-GCM authentication tag + ML-DSA signature |
| **Authentication** | ML-DSA-65 identity signatures on handshake |
| **Forward secrecy** | Ephemeral X25519 + ML-KEM keys per session |
| **Quantum resistance** | ML-KEM-768 for KEX, ML-DSA-65 for signatures |
| **Replay protection** | Sequence numbers in AAD + nonce |
| **MITM resistance** | Transcript binding in HKDF salt + signed handshake |
| **Server blindness** | Server has no keys, only forwards bytes |

## Technology stack

| Component | Library / Algorithm |
|---|---|
| Classical KEX | X25519 (`cryptography`) |
| Post-quantum KEM | ML-KEM-768 (`pq_lite.kem`) |
| Post-quantum signatures | ML-DSA-65 (`pq_lite.sig`) |
| Key derivation | HKDF-SHA256 (`cryptography`) |
| Message encryption | AES-256-GCM (`cryptography`) |
| Transport | TCP sockets (stdlib) |
| Framing | 4-byte big-endian length prefix + JSON |
| Testing | pytest |

## Installation

Project 5 uses the same virtual environment as Projects 2, 3, and 4.

```bash
source ~/Desktop/project2_ml_dsa/venv/bin/activate
```

If starting fresh:

```bash
python3 -m venv venv
source venv/bin/activate
pip install pq-lite-python cryptography pytest
```

## Testing

```bash
cd ~/Desktop/project5_secure_chat
python -m pytest -v test_crypto.py test_chat.py
```

Expected: **10 passed**

Tests prove:

*Crypto primitives (`test_crypto.py` — 8 tests):*
- X25519 exchange produces identical shared secret on both sides
- ML-KEM-768 encapsulate/decapsulate returns same secret
- ML-DSA-65 sign/verify roundtrip works
- ML-DSA-65 rejects tampered messages
- HKDF-SHA256 is deterministic
- AES-GCM encrypt/decrypt roundtrip works
- AES-GCM rejects tampered ciphertext
- AES-GCM rejects tampered AAD

*Integration (`test_chat.py` — 2 tests):*
- Full handshake + bidirectional chat works through the relay
- Two independent sessions produce different session keys

## Demo

```bash
python demo.py
```

Demonstrates:
- Server starts on an ephemeral port
- Alice and Bob connect and are paired
- Hybrid handshake completes (both sides derive identical 32-byte key)
- Alice sends a message → Bob receives and decrypts it
- Bob sends a message → Alice receives and decrypts it
- Multiple sequential messages work (sequence numbers)
- Final check: `[✓] Session keys MATCH`

## Files

| File | Purpose |
|---|---|
| `crypto_utils.py` | All cryptographic primitives |
| `protocol.py` | Frame encoding/decoding |
| `server.py` | TCP relay server |
| `client.py` | ChatClient implementation |
| `demo.py` | In-process demonstration |
| `test_crypto.py` | 8 crypto unit tests |
| `test_chat.py` | 2 integration tests |
| `README.md` | This file |

## What is real and what is not

**Real:**
- Actual X25519 key exchange via `cryptography`
- Actual ML-KEM-768 encapsulation/decapsulation via `pq_lite`
- Actual ML-DSA-65 signing/verification via `pq_lite`
- Actual AES-256-GCM via `cryptography`
- Actual TCP sockets and real network framing
- Actual signature verification on every handshake and every message
- Actual transcript binding that breaks on any tamper

**Not included (by design):**
- Persistent identity keys (keys are ephemeral per session)
- Key rotation mid-session (seq numbers go up to 2^32)
- Multi-party rooms (2-party only)
- File transfer (text messages only)
- Username/password authentication (identity is proven by ML-DSA public key)

## Limitations

- The relay server pairs clients in arrival order. No matchmaking.
- Identity keys are generated fresh per process. There is no persistent trust store.
- Sequence numbers are 32-bit; wrap-around is not handled.
- No rekeying after N messages.
- No compression; PQC signatures make each message larger (~3.3 KB for ML-DSA-65 signature).

## Author / context

This is Project 5 of a post-quantum cryptography learning series:
- Project 5: End-to-end encrypted chat (this one)
EOF
