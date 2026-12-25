#!/usr/bin/env python3
"""
Project 4: Quantum-Safe X.509 Certificate & TLS Crypto Scanner (Mini CBOM Tool)

Usage:
    python quantum_tls_scanner.py --file server.crt
    python quantum_tls_scanner.py --host google.com --port 443
    python quantum_tls_scanner.py --host google.com --json
"""

import argparse
import json
import socket
import ssl
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa

try:
    from OpenSSL import SSL as PyOpenSSL
    HAVE_PYOPENSSL = True
except ImportError:
    HAVE_PYOPENSSL = False


CLASSICAL_VULNERABLE = {
    "RSA", "DSA", "ECDSA", "Ed25519", "Ed448", "X25519", "X448", "DH", "ECDH"
}
PQC_SAFE = {
    "ML-KEM", "ML-DSA", "SLH-DSA", "Kyber", "Dilithium", "Falcon", "SPHINCS+"
}
HYBRID_GROUPS = {
    "X25519MLKEM768", "X25519Kyber768Draft00",
    "SecP256r1MLKEM768", "SecP384r1MLKEM1024"
}
SIG_VULNERABLE = {
    "sha256WithRSAEncryption", "sha384WithRSAEncryption", "sha512WithRSAEncryption",
    "sha1WithRSAEncryption", "RSASSA-PSS",
    "ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512",
    "dsa-with-SHA1", "dsa-with-SHA256",
    "Ed25519", "Ed448"
}
SIG_SAFE = {
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f"
}


def assess_pubkey(alg_name: str):
    upper = alg_name.upper()
    # Order matters: hybrid and PQC first, classical last.
    # Otherwise "X25519MLKEM768" would match "X25519" and wrongly be flagged vulnerable.
    for hybrid in HYBRID_GROUPS:
        if hybrid.upper() in upper:
            return "Hybrid", "Hybrid classical+PQC."
    for pqc in PQC_SAFE:
        if pqc.upper() in upper:
            return "Quantum-Safe", "PQC public-key algorithm."
    for classical in CLASSICAL_VULNERABLE:
        if classical.upper() in upper:
            return "Quantum-Vulnerable", "Shor's algorithm breaks this in polynomial time."
    return "Unknown", f"Algorithm '{alg_name}' not classified."


def assess_sig(alg_name: str):
    upper = alg_name.upper()
    if any(s.upper() in upper for s in SIG_SAFE):
        return "Quantum-Safe", "PQC signature."
    if any(s.upper() in upper for s in SIG_VULNERABLE):
        return "Quantum-Vulnerable", "Classical signature."
    return "Unknown", f"Signature '{alg_name}' not classified."


def parse_public_key(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "key_size": pub.key_size}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"algorithm": f"ECDSA (curve: {pub.curve.name})", "key_size": pub.key_size}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "key_size": 256}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "key_size": 456}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "key_size": pub.key_size}
    return {"algorithm": type(pub).__name__, "key_size": None}


def parse_sig_algo(cert):
    oid = cert.signature_algorithm_oid
    oid_str = oid.dotted_string
    friendly_map = {
        "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
        "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
        "1.3.101.112": "Ed25519",
        "1.3.101.113": "Ed448",
    }
    return {
        "oid": oid_str,
        "friendly_name": friendly_map.get(oid_str, oid_str),
        "hash_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    }


def load_cert_file(path: str):
    data = Path(path).read_bytes()
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def cert_summary(cert):
    pub = parse_public_key(cert.public_key())
    sig = parse_sig_algo(cert)
    pub_v, pub_r = assess_pubkey(pub["algorithm"])
    sig_v, sig_r = assess_sig(sig["friendly_name"])
    nb = cert.not_valid_before_utc.isoformat() if hasattr(cert, "not_valid_before_utc") else str(cert.not_valid_before)
    na = cert.not_valid_after_utc.isoformat() if hasattr(cert, "not_valid_after_utc") else str(cert.not_valid_after)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": str(cert.serial_number),
        "not_before": nb,
        "not_after": na,
        "public_key": {**pub, "verdict": pub_v, "reason": pub_r},
        "signature_algorithm": {**sig, "verdict": sig_v, "reason": sig_r},
    }


def tls_handshake(host, port, timeout=10.0):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    result = {"host": host, "port": port}
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cipher = ssock.cipher()
            result["tls_version"] = ssock.version()
            result["cipher_suite"] = cipher[0] if cipher else None
            result["cipher_bits"] = cipher[2] if cipher else None
            result["peer_cert_der"] = ssock.getpeercert(binary_form=True)
    result["negotiated_group"] = None
    if HAVE_PYOPENSSL:
        try:
            result["negotiated_group"] = _detect_group(host, port, timeout)
        except Exception:
            pass
    return result


def _detect_group(host, port, timeout):
    ctx = PyOpenSSL.Context(PyOpenSSL.TLS_CLIENT_METHOD)
    ctx.set_verify(PyOpenSSL.VERIFY_NONE, lambda *args: True)
    conn = PyOpenSSL.Connection(ctx, host)
    conn.set_tlsext_host_name(host.encode())
    conn.connect((host, port))
    group = conn.get_group_name()
    conn.shutdown()
    return group.decode() if isinstance(group, bytes) else group


def assess_tls(tls_info):
    cert_der = tls_info.get("peer_cert_der")
    if not cert_der:
        return {"verdict": "Unknown", "reasons": ["No peer certificate received."]}
    cert = x509.load_der_x509_certificate(cert_der)
    cert_info = cert_summary(cert)
    group = tls_info.get("negotiated_group")
    cipher = tls_info.get("cipher_suite") or ""
    tls_version = tls_info.get("tls_version") or ""
    reasons = []
    pub_v = cert_info["public_key"]["verdict"]
    sig_v = cert_info["signature_algorithm"]["verdict"]
    reasons.append(f"Public key: {pub_v} ({cert_info['public_key']['algorithm']})")
    reasons.append(f"Signature: {sig_v} ({cert_info['signature_algorithm']['friendly_name']})")
    kex_verdict = "Unknown"
    if group:
        if group.upper() in {g.upper() for g in HYBRID_GROUPS}:
            kex_verdict = "Quantum-Safe"
            reasons.append(f"KEX group: {group} (hybrid PQC)")
        elif group.upper() in {"X25519", "SECP256R1", "SECP384R1"}:
            kex_verdict = "Quantum-Vulnerable"
            reasons.append(f"KEX group: {group} (classical)")
        else:
            reasons.append(f"KEX group: {group} (unclassified)")
    else:
        if "TLS 1.3" in tls_version:
            reasons.append("KEX group not exposed by Python ssl; TLS 1.3 likely uses classical ECDHE unless confirmed")
        elif "RSA" in cipher.upper():
            kex_verdict = "Quantum-Vulnerable"
            reasons.append(f"RSA key exchange in cipher: {cipher}")
        else:
            reasons.append(f"KEX group not determinable from cipher: {cipher}")
    all_verdicts = [pub_v, sig_v, kex_verdict]
    if "Quantum-Vulnerable" in all_verdicts:
        overall = "Quantum-Vulnerable"
    elif all(v == "Quantum-Safe" for v in all_verdicts if v != "Unknown") and "Unknown" not in all_verdicts:
        overall = "Quantum-Safe"
    elif "Hybrid" in all_verdicts:
        overall = "Hybrid (Quantum-Safe with caveats)"
    else:
        overall = "Indeterminate"
    return {
        "verdict": overall,
        "reasons": reasons,
        "details": {
            "certificate": cert_info,
            "tls": {
                "version": tls_version,
                "cipher_suite": cipher,
                "cipher_bits": tls_info.get("cipher_bits"),
                "negotiated_group": group,
                "kex_verdict": kex_verdict,
            }
        }
    }


def print_report(report):
    print("=" * 70)
    print("QUANTUM-SAFE TLS / CERTIFICATE SCANNER")
    print("=" * 70)
    if "file" in report:
        print(f"Target: FILE {report['file']}")
    else:
        print(f"Target: {report.get('host')}:{report.get('port')}")
    print(f"Overall Verdict: {report['verdict']}")
    print("\nReasons:")
    for r in report["reasons"]:
        print(f"  - {r}")
    details = report.get("details", {})
    cert = details.get("certificate")
    if cert:
        print("\n--- Certificate ---")
        print(f"Subject: {cert['subject']}")
        print(f"Issuer:  {cert['issuer']}")
        print(f"Valid:   {cert['not_before']} -> {cert['not_after']}")
        pub = cert["public_key"]
        print(f"Public Key: {pub['algorithm']} ({pub['key_size']} bits) — {pub['verdict']}")
        sig = cert["signature_algorithm"]
        print(f"Signature:  {sig['friendly_name']} — {sig['verdict']}")
    tls = details.get("tls")
    if tls:
        print("\n--- TLS ---")
        print(f"Version:   {tls['version']}")
        print(f"Cipher:    {tls['cipher_suite']} ({tls['cipher_bits']} bits)")
        print(f"KEX Group: {tls['negotiated_group'] or 'Not exposed'} — {tls['kex_verdict']}")
    print("=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Quantum-Safe X.509 / TLS Scanner")
    parser.add_argument("--file", help="Certificate file (PEM or DER)")
    parser.add_argument("--host", help="Live TLS host")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()
    if not args.file and not args.host:
        parser.error("Provide --file or --host")
    if args.file:
        try:
            cert = load_cert_file(args.file)
        except Exception as e:
            print(f"Error loading certificate: {e}", file=sys.stderr)
            sys.exit(1)
        info = cert_summary(cert)
        pub_v = info["public_key"]["verdict"]
        sig_v = info["signature_algorithm"]["verdict"]
        if "Quantum-Vulnerable" in (pub_v, sig_v):
            overall = "Quantum-Vulnerable"
        elif pub_v == "Quantum-Safe" and sig_v == "Quantum-Safe":
            overall = "Quantum-Safe"
        else:
            overall = "Indeterminate"
        report = {
            "file": args.file,
            "verdict": overall,
            "reasons": [
                f"Public key: {pub_v} ({info['public_key']['algorithm']})",
                f"Signature: {sig_v} ({info['signature_algorithm']['friendly_name']})"
            ],
            "details": {"certificate": info}
        }
    else:
        try:
            tls_info = tls_handshake(args.host, args.port, args.timeout)
        except Exception as e:
            print(f"TLS handshake failed: {e}", file=sys.stderr)
            sys.exit(1)
        report = assess_tls(tls_info)
        report["host"] = args.host
        report["port"] = args.port
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
