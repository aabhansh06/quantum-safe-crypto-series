cd ~/Desktop/quantum-safe-crypto-series

cat > README.md << 'EOF'
# Quantum-Safe Crypto Series (Python)

A 4-project learning series implementing real post-quantum cryptography using NIST standards. No demos, no simulation — every test runs against real `pq-lite-python` (FIPS 203/204) and `cryptography` primitives.

## Projects

| # | Project | Description | Tests |
| --- | --- | --- | --- |
| 2 | [project2_ml_dsa](project2_ml_dsa/) | ML-DSA-65 (FIPS 204) signatures — CLI + FastAPI | 5 passed |
| 3 | [project3_hybrid_kex](project3_hybrid_kex/) | Hybrid X25519 + ML-KEM-768 key exchange | 6 passed |
| 4 | [project4_tls_scanner](project4_tls_scanner/) | X.509 / TLS crypto scanner (Mini CBOM) | 8 passed |
| 5 | [project5_secure_chat](project5_secure_chat/) | End-to-end encrypted chat (all combined) | 10 passed |

**Total: 29 tests passing.**

## Standards covered

| Algorithm | Standard | Used in |
| --- | --- | --- |
| ML-KEM-768 | FIPS 203 | Project 3, 5 |
| ML-DSA-65 | FIPS 204 | Project 2, 5 |
| X25519 + ML-KEM-768 hybrid | Production TLS 1.3 pattern | Project 3, 5 |
| AES-256-GCM | FIPS 197 | Project 5 |
| HKDF-SHA256 | RFC 5869 | Project 3, 5 |
| SHA-256 | FIPS 180-4 | Project 3, 5 |

## Tech stack

| Component | Library |
| --- | --- |
| Post-quantum signatures (ML-DSA-65) | `pq-lite-python` |
| Post-quantum KEM (ML-KEM-768) | `pq-lite-python` |
| Classical KEX (X25519) | `cryptography` |
| KDF (HKDF-SHA256) | `cryptography` |
| Symmetric AEAD (AES-256-GCM) | `cryptography` |
| X.509 parsing | `cryptography.x509` |
| TLS client handshake | Python stdlib `ssl` + `socket` |
| Web service | FastAPI + Uvicorn |
| Validation | Pydantic v2 |
| Testing | pytest |

## Install

```bash
git clone [https://github.com/aabhansh06/quantum-safe-crypto-series.git](https://github.com/aabhansh06/quantum-safe-crypto-series.git)
cd quantum-safe-crypto-series
python3 -m venv venv
source venv/bin/activate
pip install pq-lite-python cryptography fastapi "uvicorn[standard]" pydantic pytest 


## Run all tests

source venv/bin/activate
(cd project2_ml_dsa && python -m pytest -q test_core.py) && \
(cd project3_hybrid_kex && python -m pytest -q test_hybrid.py) && \
(cd project4_tls_scanner && python -m pytest -q test_scanner.py) && \
(cd project5_secure_chat && python -m pytest -q test_crypto.py test_chat.py)
