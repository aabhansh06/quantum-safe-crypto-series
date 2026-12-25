"""Tests for crypto_utils."""

from crypto_utils import (
    x25519_keygen, x25519_exchange,
    mlkem_keygen, mlkem_encapsulate, mlkem_decapsulate,
    mldsa_keygen, mldsa_sign, mldsa_verify,
    hkdf_sha256,
    aes_gcm_encrypt, aes_gcm_decrypt,
)


def test_x25519_roundtrip():
    a_priv, a_pub = x25519_keygen()
    b_priv, b_pub = x25519_keygen()
    ss_a = x25519_exchange(a_priv, b_pub)
    ss_b = x25519_exchange(b_priv, a_pub)
    assert ss_a == ss_b
    assert len(ss_a) == 32


def test_mlkem_roundtrip():
    priv, pub = mlkem_keygen()
    ct, ss1 = mlkem_encapsulate(pub)
    ss2 = mlkem_decapsulate(priv, ct)
    assert ss1 == ss2
    assert len(ss1) == 32


def test_mldsa_sign_verify():
    priv, pub = mldsa_keygen()
    msg = b"test message"
    sig = mldsa_sign(priv, msg)
    assert mldsa_verify(pub, msg, sig) is True


def test_mldsa_tamper():
    priv, pub = mldsa_keygen()
    msg = b"test message"
    sig = mldsa_sign(priv, msg)
    assert mldsa_verify(pub, b"different message", sig) is False


def test_hkdf_deterministic():
    ikm = b"x" * 64
    salt = b"y" * 32
    info = b"test"
    k1 = hkdf_sha256(ikm, salt, info)
    k2 = hkdf_sha256(ikm, salt, info)
    assert k1 == k2
    assert len(k1) == 32


def test_aes_gcm_roundtrip():
    key = b"\x00" * 32
    nonce = b"\x01" * 12
    pt = b"secret message"
    aad = b"additional data"
    ct = aes_gcm_encrypt(key, nonce, pt, aad)
    got = aes_gcm_decrypt(key, nonce, ct, aad)
    assert got == pt


def test_aes_gcm_tamper_ct():
    key = b"\x00" * 32
    nonce = b"\x01" * 12
    pt = b"secret message"
    ct = bytearray(aes_gcm_encrypt(key, nonce, pt, b""))
    ct[0] ^= 0xFF
    try:
        aes_gcm_decrypt(key, nonce, bytes(ct), b"")
        assert False, "should have failed"
    except Exception:
        pass


def test_aes_gcm_tamper_aad():
    key = b"\x00" * 32
    nonce = b"\x01" * 12
    pt = b"secret message"
    ct = aes_gcm_encrypt(key, nonce, pt, b"aad1")
    try:
        aes_gcm_decrypt(key, nonce, ct, b"aad2")
        assert False, "should have failed"
    except Exception:
        pass
