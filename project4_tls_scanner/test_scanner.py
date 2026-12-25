"""
test_scanner.py
Tests for quantum_tls_scanner.
"""

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.x509.oid import NameOID

from quantum_tls_scanner import (
    assess_pubkey,
    assess_sig,
    cert_summary,
    load_cert_file,
)


def _make_self_signed(key, kind, days=365):
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"test-{kind}.local"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
    )
    if kind == "ed25519":
        return builder.sign(key, None)
    return builder.sign(key, hashes.SHA256())


def test_rsa_cert_is_vulnerable(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _make_self_signed(key, "rsa")
    path = tmp_path / "rsa.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    info = cert_summary(load_cert_file(str(path)))
    assert info["public_key"]["algorithm"] == "RSA"
    assert info["public_key"]["verdict"] == "Quantum-Vulnerable"
    assert info["signature_algorithm"]["verdict"] == "Quantum-Vulnerable"


def test_ecdsa_cert_is_vulnerable(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _make_self_signed(key, "ec")
    path = tmp_path / "ec.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    info = cert_summary(load_cert_file(str(path)))
    assert "ECDSA" in info["public_key"]["algorithm"]
    assert info["public_key"]["verdict"] == "Quantum-Vulnerable"


def test_ed25519_cert_is_vulnerable(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    cert = _make_self_signed(key, "ed25519")
    path = tmp_path / "ed.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    info = cert_summary(load_cert_file(str(path)))
    assert info["public_key"]["algorithm"] == "Ed25519"
    assert info["public_key"]["verdict"] == "Quantum-Vulnerable"


def test_der_format(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _make_self_signed(key, "rsa")
    path = tmp_path / "rsa.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    info = cert_summary(load_cert_file(str(path)))
    assert info["public_key"]["algorithm"] == "RSA"


def test_classifier_pqc_safe():
    assert assess_pubkey("ML-KEM")[0] == "Quantum-Safe"
    assert assess_pubkey("ML-DSA-65")[0] == "Quantum-Safe"


def test_classifier_classical():
    assert assess_pubkey("RSA")[0] == "Quantum-Vulnerable"
    assert assess_pubkey("ECDSA")[0] == "Quantum-Vulnerable"
    assert assess_pubkey("Ed25519")[0] == "Quantum-Vulnerable"


def test_classifier_hybrid():
    assert assess_pubkey("X25519MLKEM768")[0] == "Hybrid"


def test_sig_classifier():
    assert assess_sig("sha256WithRSAEncryption")[0] == "Quantum-Vulnerable"
    assert assess_sig("ecdsa-with-SHA256")[0] == "Quantum-Vulnerable"
    assert assess_sig("ML-DSA-65")[0] == "Quantum-Safe"
