cat << 'EOF' > ~/Desktop/project3_hybrid_kex/README.md
# Project 3 — True Hybrid Key Exchange (X25519 + ML-KEM-768)

## Overview

A complete Python implementation of **hybrid key exchange** combining a classical elliptic-curve exchange (X25519) with a post-quantum key encapsulation mechanism (ML-KEM-768), both mixed via HKDF-SHA256 into a single 32-byte master key.

This is the same philosophy used by real production servers (Cloudflare, Google Chrome) in TLS 1.3 hybrid groups like **X25519MLKEM768**.

## Why hybrid

- **If a quantum computer breaks X25519** → ML-KEM-768 still protects the session.
- **If a math flaw is found in ML-KEM-768** → X25519 still protects the session.
- **If both remain secure** → the session is secure.

Neither side is trusted alone. Both secrets must be present.

## Architecture

```text
hybrid_kex.py   → X25519 + ML-KEM-768 + HKDF-SHA256 core
test_hybrid.py  → 6 automated tests (roundtrip, tamper, session independence)
demo_hybrid.py  → runnable demonstration of full handshake
```

## How it works

```text
SERVER                                  CLIENT
  │                                       │
  ├─ X25519 keypair (ephemeral)           │
  ├─ ML-KEM-768 keypair (ephemeral)       │
  │                                       │
  │ ─── ServerHello ────────────────────▶ │
  │     (server_x25519_pub,               │
  │      server_mlkem_pub)                │
  │                                       │
  │                                       ├─ X25519 keypair (ephemeral)
  │                                       ├─ ss_x = X25519(client_priv, server_x25519_pub)
  │                                       ├─ ss_m, ct = ML-KEM-768.encapsulate(server_mlkem_pub)
  │                                       │
  │ ◀── ClientHello ───────────────────── │
  │     (client_x25519_pub,               │
  │      mlkem_ciphertext)                │
  │                                       │
  ├─ ss_x = X25519(server_priv, client_x25519_pub)
  ├─ ss_m = ML-KEM-768.decapsulate(server_mlkem_priv, ct)
  │                                       │
  └─────── HKDF-SHA256 ───────────────────┘
           IKM    = ss_x || ss_m
           salt   = sha256(transcript)
           info   = "hybrid-X25519-MLKEM768-v1"
           output = 32-byte master key
```

Both sides compute the **exact same master key** from the same inputs.

## Transcript binding

The HKDF salt is a SHA-256 hash of a deterministic transcript that includes:

```text
PROTOCOL_LABEL | client_x25519_pub | server_x25519_pub | server_mlkem_pub | mlkem_ciphertext
```

This prevents:
- Cross-session key reuse
- Mix-and-match attacks (attacker swapping one component)
- Downgrade to classical-only or PQC-only

If any transcript field changes, the derived key changes.

## Technology stack

| Component | Library / Algorithm |
|---|---|
| Classical KEX | X25519 (`cryptography`) |
| Post-quantum KEM | ML-KEM-768 (`pq_lite.kem`, FIPS 203) |
| KDF | HKDF-SHA256 (`cryptography`) |
| Transcript | SHA-256 (`hashlib`) |
| Testing | pytest |

## Installation

Project 3 uses the same virtual environment as Project 2 (no extra dependencies).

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
cd ~/Desktop/project3_hybrid_kex
python -m pytest -v test_hybrid.py
```

Expected: **6 passed**

Tests prove:
- `test_mlkem_roundtrip` — ML-KEM-768 encapsulate → decapsulate returns same secret
- `test_full_handshake_keys_match` — client and server derive identical 32-byte master key
- `test_two_sessions_different_keys` — every handshake produces a new key
- `test_tampered_ciphertext_breaks_key` — flip 1 byte in ML-KEM ciphertext → server key differs
- `test_tampered_client_x25519_breaks_key` — flip 1 byte in client X25519 pubkey → server key differs
- `test_tampered_server_hello_breaks_key` — flip 1 byte in server X25519 pubkey → server key differs

## Demo

```bash
python demo_hybrid.py
```

Expected output highlights:
- `Master keys match: True`
- `Different: True` (two sessions → different keys)

## API reference

### `server_init() → (state, hello)`
Server generates ephemeral X25519 + ML-KEM-768 keypairs. Returns private state (kept server-side) and a hello dict to send to the client.

### `client_respond(hello) → (client_hello, master_key)`
Client generates ephemeral X25519, performs both exchanges, derives master key. Returns `client_hello` to send back and the derived key.

### `server_finish(state, hello, client_hello) → master_key`
Server completes the exchange using its private state and the client's response. Returns the derived key.

### `run_handshake() → master_key`
Convenience function. Runs the full handshake in-memory and verifies both sides agree.

## What the system proves

| Feature | How it's proven |
|---|---|
| ML-KEM-768 works | `test_mlkem_roundtrip` |
| Hybrid KEX produces same key | `test_full_handshake_keys_match` |
| Forward secrecy (new key per session) | `test_two_sessions_different_keys` |
| Tamper detection on ML-KEM ciphertext | `test_tampered_ciphertext_breaks_key` |
| Tamper detection on X25519 exchange | `test_tampered_client_x25519_breaks_key` |
| Tamper detection on ServerHello | `test_tampered_server_hello_breaks_key` |

## What is real and what is not

**Real:**
- Actual X25519 key exchange via `cryptography`
- Actual ML-KEM-768 encapsulation/decapsulation via `pq_lite`
- Actual HKDF-SHA256 derivation
- Actual transcript binding

**Not included (by design):**
- Network transport (this is in-memory; Project 5 will add sockets)
- Authentication of public keys (that requires a signature — Project 2 provides it)
- Identity keys (only ephemeral keys here)

## Files

| File | Purpose |
|---|---|
| `hybrid_kex.py` | Core hybrid key exchange implementation |
| `test_hybrid.py` | 6 automated tests |
| `demo_hybrid.py` | Runnable demonstration |
| `README.md` | This file |

- Project 3: Hybrid key exchange (X25519 + ML-KEM-768)
