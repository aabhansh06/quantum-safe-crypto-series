cat > ~/Desktop/project4_tls_scanner/README.md << 'EOF'
# Project 4 — X.509 Certificate & TLS Crypto Scanner (Mini CBOM Tool)

## Overview

A Python CLI tool that scans **X.509 certificates** (local PEM/DER files) and **live TLS endpoints** to determine their cryptographic posture against quantum computers.

It answers three questions for any certificate or HTTPS domain:

1. **What public-key algorithm is used?** (RSA, ECDSA, Ed25519, or PQC)
2. **What signature algorithm is used?** (sha256WithRSAEncryption, ecdsa-with-SHA256, etc.)
3. **Is it quantum-safe or quantum-vulnerable?**

For live TLS endpoints, it also captures the TLS version, cipher suite, and — when `pyOpenSSL` is available — the negotiated key-exchange group (e.g. `X25519MLKEM768`).

This is a **Mini CBOM tool**. CBOM means Cryptographic Bill of Materials — an inventory of which cryptographic algorithms a system uses.

## Why this project

Shor's algorithm on a quantum computer breaks RSA, ECDSA, Ed25519, and X25519. Before migrating to post-quantum cryptography, organisations need to know which parts of their infrastructure still use classical algorithms.

This tool automates that discovery for certificates and TLS endpoints.

## Architecture

```text
quantum_tls_scanner.py  → main scanner (file mode + live TLS mode)
test_scanner.py         → 8 automated tests (classification + cert parsing)
```

## Modes of operation

| Mode | Command | Purpose |
|---|---|---|
| File mode | `--file cert.crt` | Parse a local PEM or DER certificate |
| Live TLS mode | `--host google.com` | Connect, handshake, inspect peer cert |
| JSON output | `--json` | Structured output for automation |

## How classification works

### Public-key algorithms

| Category | Examples |
|---|---|
| **Quantum-Vulnerable** | RSA, DSA, ECDSA, Ed25519, Ed448, X25519, X448, DH, ECDH |
| **Quantum-Safe** | ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, Falcon, SPHINCS+ |
| **Hybrid** | X25519MLKEM768, X25519Kyber768Draft00, SecP256r1MLKEM768, SecP384r1MLKEM1024 |

### Signature algorithms

| Category | Examples |
|---|---|
| **Quantum-Vulnerable** | sha256WithRSAEncryption, sha384WithRSAEncryption, ecdsa-with-SHA256, ecdsa-with-SHA384, Ed25519, Ed448 |
| **Quantum-Safe** | ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-* |

### Classification order

Hybrid and PQC are checked **before** classical, because names like `X25519MLKEM768` contain the classical substring `X25519`. Substring matching in the wrong order would misclassify hybrid groups as vulnerable.

Order: **Hybrid → PQC → Classical → Unknown**

## Verdict logic

The scanner is **conservative**:

- If **any** component is Quantum-Vulnerable → overall verdict is **Quantum-Vulnerable**
- If **all known** components are Quantum-Safe → overall verdict is **Quantum-Safe**
- If a hybrid group is detected → key-exchange verdict is **Hybrid**, overall is **Hybrid (Quantum-Safe with caveats)**
- If the key-exchange group cannot be determined → **Indeterminate** (never claims safe without proof)
- For TLS 1.3 without exposed group info → warns that it likely uses classical ECDHE

## Technology stack

| Component | Library / Algorithm |
|---|---|
| TLS handshake | Python stdlib `ssl`, `socket` |
| Certificate parsing | `cryptography.x509` |
| Negotiated group detection | `pyOpenSSL` (optional) |
| Testing | pytest |

## Installation

Project 4 uses the same virtual environment as Project 2 and 3 (no extra dependencies).

```bash
source ~/Desktop/project2_ml_dsa/venv/bin/activate
```

If starting fresh:

```bash
python3 -m venv venv
source venv/bin/activate
pip install cryptography pytest
# Optional — for TLS 1.3 group detection:
pip install pyOpenSSL
```

## Testing

```bash
cd ~/Desktop/project4_tls_scanner
python -m pytest -v test_scanner.py
```

Expected: **8 passed**

Tests prove:
- RSA certificate → Quantum-Vulnerable
- ECDSA certificate → Quantum-Vulnerable
- Ed25519 certificate → Quantum-Vulnerable
- DER format parsed correctly
- Classifier correctly identifies PQC algorithms
- Classifier correctly identifies classical algorithms
- Classifier correctly identifies hybrid groups
- Signature classifier works

## Usage — file mode

Generate test certificates with OpenSSL:

```bash
# RSA
openssl req -x509 -newkey rsa:2048 -keyout rsa.key -out rsa.crt \
  -days 365 -nodes -subj "/CN=test-rsa.local"

# ECDSA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout ec.key -out ec.crt -days 365 -nodes -subj "/CN=test-ecdsa.local"

# Ed25519
openssl genpkey -algorithm ed25519 -out ed.key
openssl req -x509 -key ed.key -out ed.crt -days 365 -subj "/CN=test-ed25519.local"
```

Scan them:

```bash
python quantum_tls_scanner.py --file rsa.crt
python quantum_tls_scanner.py --file ec.crt
python quantum_tls_scanner.py --file ed.crt
```

Each produces:

```text
Target: FILE <path>
Overall Verdict: Quantum-Vulnerable
Reasons:
  - Public key: Quantum-Vulnerable (RSA)
  - Signature: Quantum-Vulnerable (sha256WithRSAEncryption)
--- Certificate ---
Subject: CN=test-rsa.local
Issuer:  CN=test-rsa.local
Valid:   2025-... -> 2026-...
Public Key: RSA (2048 bits) — Quantum-Vulnerable
Signature:  sha256WithRSAEncryption — Quantum-Vulnerable
```

## Usage — live TLS mode

```bash
python quantum_tls_scanner.py --host google.com
python quantum_tls_scanner.py --host cloudflare.com
python quantum_tls_scanner.py --host github.com
```

Output includes:

```text
Target: google.com:443
Overall Verdict: Quantum-Vulnerable
Reasons:
  - Public key: Quantum-Vulnerable (ECDSA (curve: secp256r1))
  - Signature: Quantum-Vulnerable (ecdsa-with-SHA256)
  - KEX group: X25519 (classical)
--- Certificate ---
...
--- TLS ---
Version:   TLSv1.3
Cipher:    TLS_AES_256_GCM_SHA384 (256 bits)
KEX Group: X25519 — Quantum-Vulnerable
```

## Usage — JSON output

```bash
python quantum_tls_scanner.py --file rsa.crt --json
python quantum_tls_scanner.py --host google.com --json
```

Produces structured JSON with `verdict`, `reasons`, and `details.certificate` / `details.tls`.

## What the system proves

| Feature | How it's proven |
|---|---|
| RSA detected as vulnerable | `test_rsa_cert_is_vulnerable` |
| ECDSA detected as vulnerable | `test_ecdsa_cert_is_vulnerable` |
| Ed25519 detected as vulnerable | `test_ed25519_cert_is_vulnerable` |
| DER format supported | `test_der_format` |
| PQC classified safe | `test_classifier_pqc_safe` |
| Classical classified vulnerable | `test_classifier_classical` |
| Hybrid groups detected | `test_classifier_hybrid` |
| Signature algorithms classified | `test_sig_classifier` |

## What is real and what is not

**Real:**
- Actual X.509 parsing via `cryptography.x509`
- Actual TLS handshake via Python `ssl`
- Actual certificate field extraction (subject, issuer, validity, algorithms)
- Real quantum-safety classification using known NIST PQC standards

**Not included (by design):**
- Certificate trust-chain validation (the tool does not verify the chain of trust)
- Exploitation or man-in-the-middle testing
- Full vulnerability database lookups
- Hybrid group detection without `pyOpenSSL`

## Limitations

- Python's built-in `ssl` module does **not** expose the negotiated TLS 1.3 key-exchange group. The tool warns about this but cannot confirm.
- Hybrid group detection requires `pyOpenSSL` and a modern OpenSSL (3.5+ recommended).
- The certificate's signature algorithm describes the **issuer's signature**, not the server's key exchange.
- The verdict is based on known algorithm mappings and may need updates as PQC standards evolve.

## Files

| File | Purpose |
|---|---|
| `quantum_tls_scanner.py` | Main scanner (CLI) |
| `test_scanner.py` | 8 automated tests |
| `README.md` | This file |
| `rsa.crt`, `ec.crt`, `ed.crt` | Test certificates (generated by OpenSSL) |
| `rsa.key`, `ec.key`, `ed.key` | Test private keys (generated by OpenSSL) |

- Project 4: X.509 / TLS crypto scanner (Mini CBOM tool)
