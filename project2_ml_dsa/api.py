"""
api.py
FastAPI service for ML-DSA-65 signing and verification.

Run:
    uvicorn api:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import os
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from core import (
    SignatureVerificationError,
    b64d,
    b64e,
    load_public_key,
    load_private_key,
    sign_payload,
    signature_info,
    verify_payload,
)

# Paths are configured by environment variables so the service can run
# with externally managed key files.
PUBLIC_KEY_PATH = os.environ.get("ML_DSA_PUBLIC_KEY_PATH", "public.key")
SECRET_KEY_PATH = os.environ.get("ML_DSA_SECRET_KEY_PATH", "secret.key")

# Optional API key for the signing endpoint.
# If set, clients must send X-API-Key on /sign.
SIGN_API_KEY = os.environ.get("ML_DSA_SIGN_API_KEY")

app = FastAPI(
    title="ML-DSA-65 Signing Service",
    version="1.0.0",
    description="Quantum-safe JSON payload signing and verification using ML-DSA-65.",
)


class SignRequest(BaseModel):
    payload: Any = Field(..., description="JSON-compatible payload to sign.")


class SignResponse(BaseModel):
    signature_b64: str
    algorithm: str
    signature_bytes: int
    context: str


class VerifyRequest(BaseModel):
    payload: Any = Field(..., description="Original JSON-compatible payload.")
    signature_b64: str = Field(..., description="Base64-encoded ML-DSA-65 signature.")


class VerifyResponse(BaseModel):
    valid: bool
    algorithm: str


class PublicKeyResponse(BaseModel):
    public_key_b64: str
    algorithm: str
    public_key_bytes: int


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "algorithm": "ML-DSA-65"}


@app.get("/public-key", response_model=PublicKeyResponse)
def get_public_key() -> PublicKeyResponse:
    public_key = load_public_key(PUBLIC_KEY_PATH)
    return PublicKeyResponse(
        public_key_b64=b64e(public_key),
        algorithm="ML-DSA-65",
        public_key_bytes=len(public_key),
    )


@app.post("/sign", response_model=SignResponse)
def sign_endpoint(
    request: SignRequest,
    x_api_key: Optional[str] = Header(default=None),
) -> SignResponse:
    if SIGN_API_KEY and x_api_key != SIGN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    secret_key = load_private_key(SECRET_KEY_PATH)
    signature = sign_payload(request.payload, secret_key)
    return SignResponse(
        signature_b64=b64e(signature),
        algorithm="ML-DSA-65",
        signature_bytes=len(signature),
        context=signature_info()["context"],
    )


@app.post("/verify", response_model=VerifyResponse)
def verify_endpoint(request: VerifyRequest) -> VerifyResponse:
    public_key = load_public_key(PUBLIC_KEY_PATH)

    try:
        signature = b64d(request.signature_b64)
        verify_payload(request.payload, signature, public_key)
    except SignatureVerificationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return VerifyResponse(valid=True, algorithm="ML-DSA-65")


@app.get("/algorithm")
def algorithm_info() -> dict:
    return signature_info()
