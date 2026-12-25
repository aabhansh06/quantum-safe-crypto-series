"""
core.py — ML-DSA-65 using pq_lite (pure Python, no native build)
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Tuple

import pq_lite
pq_sig = pq_lite.sig

ML_DSA_65_SIGNATURE_BYTES = 3309
DEFAULT_CONTEXT = b"project2-ml-dsa-65-auth-v1"


class SignatureVerificationError(Exception):
    """Raised when a signature is invalid or malformed."""


def canonical_json(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def generate_keypair() -> Tuple[bytes, bytes]:
    """
    Returns (public_key_der, private_key_der) as raw bytes.
    pq_lite keys are DER (spki / pkcs8).
    """
    kp = pq_sig.keygen()
    return kp["publicKey"], kp["privateKey"]


def sign_payload(payload: Any, private_key_der: bytes, context: bytes = DEFAULT_CONTEXT) -> bytes:
    message = canonical_json(payload)
    # pq_lite sign() accepts raw message bytes and returns raw FIPS signature bytes.
    signature = pq_sig.sign(private_key_der, message)
    return signature


def verify_payload(
    payload: Any,
    signature: bytes,
    public_key_der: bytes,
    context: bytes = DEFAULT_CONTEXT,
) -> None:
    message = canonical_json(payload)
    ok = pq_sig.verify(public_key_der, message, signature)
    if not ok:
        raise SignatureVerificationError("Signature verification failed.")


def save_keypair(public_key: bytes, private_key: bytes, public_path: str | Path, private_path: str | Path) -> None:
    Path(public_path).write_bytes(public_key)
    Path(private_path).write_bytes(private_key)
    try:
        Path(private_path).chmod(0o600)
    except OSError:
        pass


def load_public_key(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def load_private_key(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def signature_info() -> dict:
    return {
        "algorithm": "ML-DSA-65",
        "standard": "FIPS 204",
        "signature_bytes": ML_DSA_65_SIGNATURE_BYTES,
        "context": DEFAULT_CONTEXT.decode("ascii"),
        "backend": "pq-lite-python (pure Python)",
    }
