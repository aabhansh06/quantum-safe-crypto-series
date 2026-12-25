"""
test_core.py
Tests for ML-DSA-65 signing and verification.
Run: pytest -q test_core.py
"""

import pytest

from core import (
    ML_DSA_65_SIGNATURE_BYTES,
    SignatureVerificationError,
    canonical_json,
    generate_keypair,
    sign_payload,
    verify_payload,
)


def test_signature_size():
    pk, sk = generate_keypair()
    payload = {"user": "alice", "role": "admin", "nonce": 12345}
    sig = sign_payload(payload, sk)
    assert len(sig) == ML_DSA_65_SIGNATURE_BYTES


def test_sign_and_verify_roundtrip():
    pk, sk = generate_keypair()
    payload = {"amount": 100, "currency": "USD", "to": "bob"}
    sig = sign_payload(payload, sk)
    verify_payload(payload, sig, pk)  # must not raise


def test_tampered_payload_is_rejected():
    pk, sk = generate_keypair()
    payload = {"amount": 100, "currency": "USD", "to": "bob"}
    sig = sign_payload(payload, sk)

    tampered = {"amount": 100, "currency": "USD", "to": "mallory"}

    with pytest.raises(SignatureVerificationError):
        verify_payload(tampered, sig, pk)


def test_wrong_public_key_is_rejected():
    pk1, sk1 = generate_keypair()
    pk2, _ = generate_keypair()

    payload = {"message": "hello"}
    sig = sign_payload(payload, sk1)

    with pytest.raises(SignatureVerificationError):
        verify_payload(payload, sig, pk2)


def test_canonical_json_order_independence():
    a = {"b": 2, "a": 1}
    b = {"a": 1, "b": 2}
    assert canonical_json(a) == canonical_json(b)
