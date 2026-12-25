# Project 2: ML-DSA-65 Quantum-Safe Signature & Auth System

## What this does

- Generates real ML-DSA-65 keypairs (FIPS 204).
- Signs canonical JSON payloads.
- Verifies signatures and rejects tampering.
- Exposes a FastAPI microservice.
- Provides a CLI.

## Install

```bash
pip install -r requirements.txt

cat << 'EOF' > ~/Desktop/project2_ml_dsa/README.md
# Project 2 — Quantum-Safe Digital Signature & Auth System (ML-DSA-65)

## Overview

A complete Python implementation of **ML-DSA-65** (NIST FIPS 204, formerly Dilithium) for signing and verifying JSON payloads. Provides a CLI and a FastAPI microservice. Used for quantum-safe authentication, tamper-proof API payloads, and software release signing.

## Why this project

Classical signature algorithms (RSA, ECDSA) are vulnerable to Shor's algorithm on a quantum computer. **ML-DSA-65** is a NIST-standardized post-quantum signature scheme. This project shows how to use it in a real application.

## Key insight

An ML-DSA-65 signature is **3,309 bytes** — about 50x larger than ECDSA (~64 bytes). This is why PQC-signed tokens are heavy for HTTP headers. This project validates the exact signature size at every step.

## Architecture

```text
core.py         → signing, verification, key management (pq_lite backend)
api.py          → FastAPI microservice (/sign, /verify, /public-key, /health)
cli.py          → command-line interface (keygen, sign, verify, info)
test_core.py    → 5 automated tests proving correctness + tamper detection
```

## Technology stack

| Component | Library / Algorithm |
|---|---|
| Signature algorithm | ML-DSA-65 (FIPS 204) |
| Backend | `pq-lite-python` (pure Python, no native build) |
| Web framework | FastAPI + Uvicorn |
| Validation | Pydantic v2 |
| Testing | pytest |

**Note on backend choice:** `pqcrypto` has no pre-built wheel for Python 3.14 on Linux, and building it from source requires Rust/maturin. `pq-lite-python` is a pure-Python alternative that implements the same FIPS 204 standard via `cryptography`, so it installs cleanly everywhere.

## Installation

```bash
cd ~/Desktop/project2_ml_dsa
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Testing

```bash
python -m pytest -v test_core.py
```

Expected: **5 passed**

Tests prove:
- Signature is exactly 3,309 bytes
- Sign → verify round-trip works
- Tampered payload is rejected
- Wrong public key is rejected
- Canonical JSON is order-independent

## CLI usage

```bash
# Show algorithm info
python cli.py info

# Generate keypair
python cli.py keygen --public public.key --secret secret.key

# Sign a payload
python cli.py sign --secret secret.key \
  --payload '{"user":"alice","role":"admin","nonce":12345}'

# Verify a signature (paste signature_b64 from sign output)
python cli.py verify --public public.key \
  --payload '{"user":"alice","role":"admin","nonce":12345}' \
  --signature "PASTE_SIGNATURE_B64"

# Tamper test — change payload, keep signature → must fail
python cli.py verify --public public.key \
  --payload '{"user":"alice","role":"superadmin","nonce":12345}' \
  --signature "PASTE_SIGNATURE_B64"
```

## FastAPI usage

Start the server:

```bash
export ML_DSA_PUBLIC_KEY_PATH=public.key
export ML_DSA_SECRET_KEY_PATH=secret.key
export ML_DSA_SIGN_API_KEY=change-me
uvicorn api:app --host 127.0.0.1 --port 8000
```

Endpoints:

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/algorithm` | Algorithm metadata |
| GET | `/public-key` | Public key (base64) |
| POST | `/sign` | Sign a JSON payload (requires `X-API-Key` header) |
| POST | `/verify` | Verify a payload signature |
| GET | `/docs` | Swagger UI |

Sign via API:

```bash
curl -X POST [http://127.0.0.1:8000/sign](http://127.0.0.1:8000/sign) \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me" \
  -d '{"payload":{"user":"alice","role":"admin","nonce":12345}}'
```

Verify via API:

```bash
curl -X POST [http://127.0.0.1:8000/verify](http://127.0.0.1:8000/verify) \
  -H "Content-Type: application/json" \
  -d '{"payload":{"user":"alice","role":"admin","nonce":12345},"signature_b64":"PASTE_SIGNATURE"}'
```

## What the system proves

| Feature | How it's proven |
|---|---|
| Real ML-DSA-65 signatures | `test_signature_size` + `test_sign_and_verify_roundtrip` |
| Tamper detection | `test_tampered_payload_is_rejected` |
| Wrong-key rejection | `test_wrong_public_key_is_rejected` |
| Deterministic canonical JSON | `test_canonical_json_order_independence` |
| API key protection | `/sign` returns 401 without `X-API-Key` |
| End-to-end API | Sign → verify curl flow works |

## What is real and what is not

**Real:**
- Actual ML-DSA-65 key generation, signing, and verification via `pq_lite`
- Real 3,309-byte signature size
- Real FastAPI service with live endpoints
- Real cryptographic failures on tamper

**Not included (by design):**
- Certificate trust-chain validation (that is Project 4)
- Quantum-safe key exchange (that is Project 3)
- Token format serialization (JWT-style encoding) — not part of this project

## Files

| File | Purpose |
|---|---|
| `core.py` | Signing/verification primitives |
| `api.py` | FastAPI microservice |
| `cli.py` | Command-line tool |
| `test_core.py` | Automated tests |
| `requirements.txt` | Dependencies |
| `README.md` | This file |
| `public.key`, `secret.key` | Generated keys (created by `cli.py keygen`) |
| `api_sig.b64` | Last signature from API test (created by `curl`) |

- Project 2: Quantum-safe digital signatures (ML-DSA-65)
