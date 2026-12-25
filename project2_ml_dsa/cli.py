"""
cli.py
Command-line interface for ML-DSA-65 keygen, sign, and verify.
Uses pq_lite backend via core.py.

Examples:
    python cli.py keygen --public public.key --secret secret.key
    python cli.py sign --secret secret.key --payload '{"user":"alice","role":"admin"}'
    python cli.py verify --public public.key --payload '{"user":"alice","role":"admin"}' --signature <base64>
    python cli.py info
"""

from __future__ import annotations

import argparse
import json
import sys

from core import (
    ML_DSA_65_SIGNATURE_BYTES,
    SignatureVerificationError,
    b64d,
    b64e,
    generate_keypair,
    load_private_key,
    load_public_key,
    save_keypair,
    sign_payload,
    signature_info,
    verify_payload,
)


def cmd_keygen(args: argparse.Namespace) -> None:
    public_key, private_key = generate_keypair()
    save_keypair(public_key, private_key, args.public, args.secret)

    info = signature_info()
    print(json.dumps({
        "status": "keypair generated",
        "public_key_path": args.public,
        "secret_key_path": args.secret,
        "public_key_bytes": len(public_key),
        "secret_key_bytes": len(private_key),
        "algorithm": info["algorithm"],
        "backend": info.get("backend", "unknown"),
    }, indent=2))


def cmd_sign(args: argparse.Namespace) -> None:
    try:
        payload = json.loads(args.payload)
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"Invalid JSON payload: {exc}"}), file=sys.stderr)
        sys.exit(2)

    private_key = load_private_key(args.secret)
    signature = sign_payload(payload, private_key)

    print(json.dumps({
        "signature_b64": b64e(signature),
        "signature_bytes": len(signature),
        "expected_signature_bytes": ML_DSA_65_SIGNATURE_BYTES,
        "algorithm": "ML-DSA-65",
    }, indent=2))


def cmd_verify(args: argparse.Namespace) -> None:
    try:
        payload = json.loads(args.payload)
    except json.JSONDecodeError as exc:
        print(json.dumps({"valid": False, "error": f"Invalid JSON payload: {exc}"}), indent=2)
        sys.exit(2)

    public_key = load_public_key(args.public)

    try:
        signature = b64d(args.signature)
    except Exception as exc:
        print(json.dumps({"valid": False, "error": f"Invalid base64 signature: {exc}"}), indent=2)
        sys.exit(2)

    try:
        verify_payload(payload, signature, public_key)
    except SignatureVerificationError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        sys.exit(1)

    print(json.dumps({"valid": True, "algorithm": "ML-DSA-65"}, indent=2))


def cmd_info(_args: argparse.Namespace) -> None:
    info = signature_info()
    print(json.dumps(info, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="ML-DSA-65 signing and verification CLI (pq_lite backend)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate an ML-DSA-65 keypair")
    p_keygen.add_argument("--public", default="public.key", help="Public key output path")
    p_keygen.add_argument("--secret", default="secret.key", help="Secret/private key output path")
    p_keygen.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="Sign a JSON payload")
    p_sign.add_argument("--secret", default="secret.key", help="Secret/private key path")
    p_sign.add_argument("--payload", required=True, help="JSON payload string")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify a JSON payload signature")
    p_verify.add_argument("--public", default="public.key", help="Public key path")
    p_verify.add_argument("--payload", required=True, help="JSON payload string")
    p_verify.add_argument("--signature", required=True, help="Base64-encoded signature")
    p_verify.set_defaults(func=cmd_verify)

    p_info = sub.add_parser("info", help="Show algorithm info")
    p_info.set_defaults(func=cmd_info)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
