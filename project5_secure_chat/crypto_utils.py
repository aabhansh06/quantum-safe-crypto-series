"""Crypto primitives for Project 5."""

import base64
import pq_lite
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def x25519_keygen():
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


def x25519_exchange(priv_bytes, peer_pub_bytes):
    priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    return priv.exchange(pub)


def mlkem_keygen():
    kp = pq_lite.kem.keygen("ML-KEM-768")
    return kp["privateKey"], kp["publicKey"]


def mlkem_encapsulate(public_key):
    r = pq_lite.kem.encapsulate(public_key)
    return r["ciphertext"], r["sharedSecret"]


def _detect_decaps_order():
    priv, pub = mlkem_keygen()
    ct, ss1 = mlkem_encapsulate(pub)
    try:
        ss2 = pq_lite.kem.decapsulate(priv, ct)
        if ss2 == ss1:
            return "priv_first"
    except Exception:
        pass
    try:
        ss2 = pq_lite.kem.decapsulate(ct, priv)
        if ss2 == ss1:
            return "ct_first"
    except Exception:
        pass
    raise RuntimeError("Cannot detect decaps order")


_DECAPS_ORDER = _detect_decaps_order()


def mlkem_decapsulate(priv, ct):
    if _DECAPS_ORDER == "priv_first":
        return pq_lite.kem.decapsulate(priv, ct)
    return pq_lite.kem.decapsulate(ct, priv)


def mldsa_keygen():
    kp = pq_lite.sig.keygen()
    return kp["privateKey"], kp["publicKey"]


def mldsa_sign(priv, message):
    return pq_lite.sig.sign(priv, message)


def mldsa_verify(pub, message, signature):
    try:
        return pq_lite.sig.verify(pub, message, signature) is True
    except Exception:
        return False


def hkdf_sha256(ikm, salt, info, length=32):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def aes_gcm_encrypt(key, nonce, plaintext, aad):
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key, nonce, ciphertext, aad):
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
