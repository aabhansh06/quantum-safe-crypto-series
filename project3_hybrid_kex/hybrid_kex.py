"""
hybrid_kex.py
True Hybrid Key Exchange: X25519 + ML-KEM-768 + HKDF-SHA256
"""

from __future__ import annotations

import base64
import hashlib
from typing import Dict, Tuple

import pq_lite
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MLKEM_ALG = "ML-KEM-768"
PROTOCOL_LABEL = b"hybrid-X25519-MLKEM768-v1"
MASTER_KEY_LENGTH = 32


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def x25519_keygen() -> Tuple[bytes, bytes]:
    priv = X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_bytes, pub_bytes


def x25519_exchange(priv_bytes: bytes, peer_pub_bytes: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    return priv.exchange(pub)


def mlkem_keygen() -> Tuple[bytes, bytes]:
    kp = pq_lite.kem.keygen(MLKEM_ALG)
    return kp["privateKey"], kp["publicKey"]


def mlkem_encapsulate(public_key: bytes) -> Tuple[bytes, bytes]:
    r = pq_lite.kem.encapsulate(public_key)
    return r["ciphertext"], r["sharedSecret"]


def _detect_decaps_order() -> str:
    priv, pub = mlkem_keygen()
    ct, ss1 = mlkem_encapsulate(pub)
    try:
        ss2 = pq_lite.kem.decapsulate(priv, ct)
        if ss2 == ss1:
            return "priv_first"
    except (TypeError, ValueError):
        pass
    try:
        ss2 = pq_lite.kem.decapsulate(ct, priv)
        if ss2 == ss1:
            return "ct_first"
    except (TypeError, ValueError):
        pass
    raise RuntimeError("Cannot determine decapsulate argument order.")


_DECAPS_ORDER = _detect_decaps_order()


def mlkem_decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    if _DECAPS_ORDER == "priv_first":
        return pq_lite.kem.decapsulate(private_key, ciphertext)
    return pq_lite.kem.decapsulate(ciphertext, private_key)


def build_transcript(
    client_x25519_pub: bytes,
    server_x25519_pub: bytes,
    server_mlkem_pub: bytes,
    mlkem_ciphertext: bytes,
) -> bytes:
    return (
        PROTOCOL_LABEL
        + b"|c_x25519|" + client_x25519_pub
        + b"|s_x25519|" + server_x25519_pub
        + b"|s_mlkem|" + server_mlkem_pub
        + b"|mlkem_ct|" + mlkem_ciphertext
    )


def derive_master_key(ss_x25519: bytes, ss_mlkem: bytes, transcript: bytes) -> bytes:
    ikm = ss_x25519 + ss_mlkem
    salt = hashlib.sha256(transcript).digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=MASTER_KEY_LENGTH,
        salt=salt,
        info=PROTOCOL_LABEL,
    )
    return hkdf.derive(ikm)


def server_init() -> Tuple[Dict[str, bytes], Dict[str, str]]:
    sx_priv, sx_pub = x25519_keygen()
    mk_priv, mk_pub = mlkem_keygen()
    state = {"x25519_priv": sx_priv, "mlkem_priv": mk_priv}
    hello = {"x25519_pub": b64e(sx_pub), "mlkem_pub": b64e(mk_pub)}
    return state, hello


def client_respond(server_hello: Dict[str, str]) -> Tuple[Dict[str, str], bytes]:
    sx_pub = b64d(server_hello["x25519_pub"])
    mk_pub = b64d(server_hello["mlkem_pub"])
    cx_priv, cx_pub = x25519_keygen()
    ss_x = x25519_exchange(cx_priv, sx_pub)
    ct, ss_ml = mlkem_encapsulate(mk_pub)
    transcript = build_transcript(cx_pub, sx_pub, mk_pub, ct)
    master = derive_master_key(ss_x, ss_ml, transcript)
    client_hello = {"x25519_pub": b64e(cx_pub), "mlkem_ciphertext": b64e(ct)}
    return client_hello, master


def server_finish(
    server_state: Dict[str, bytes],
    server_hello: Dict[str, str],
    client_hello: Dict[str, str],
) -> bytes:
    sx_priv = server_state["x25519_priv"]
    mk_priv = server_state["mlkem_priv"]
    sx_pub = b64d(server_hello["x25519_pub"])
    mk_pub = b64d(server_hello["mlkem_pub"])
    cx_pub = b64d(client_hello["x25519_pub"])
    ct = b64d(client_hello["mlkem_ciphertext"])
    ss_x = x25519_exchange(sx_priv, cx_pub)
    ss_ml = mlkem_decapsulate(mk_priv, ct)
    transcript = build_transcript(cx_pub, sx_pub, mk_pub, ct)
    return derive_master_key(ss_x, ss_ml, transcript)


def run_handshake() -> bytes:
    state, hello = server_init()
    client_hello, client_key = client_respond(hello)
    server_key = server_finish(state, hello, client_hello)
    if client_key != server_key:
        raise RuntimeError("Hybrid handshake key mismatch!")
    return client_key
