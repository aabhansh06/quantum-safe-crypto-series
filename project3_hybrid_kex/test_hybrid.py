"""
test_hybrid.py
Tests for hybrid X25519 + ML-KEM-768 key exchange.
"""

from hybrid_kex import (
    MASTER_KEY_LENGTH,
    b64d,
    b64e,
    client_respond,
    mlkem_decapsulate,
    mlkem_encapsulate,
    mlkem_keygen,
    run_handshake,
    server_finish,
    server_init,
)


def test_mlkem_roundtrip():
    priv, pub = mlkem_keygen()
    ct, ss1 = mlkem_encapsulate(pub)
    ss2 = mlkem_decapsulate(priv, ct)
    assert ss1 == ss2
    assert len(ss1) == 32


def test_full_handshake_keys_match():
    master = run_handshake()
    assert len(master) == MASTER_KEY_LENGTH


def test_two_sessions_different_keys():
    k1 = run_handshake()
    k2 = run_handshake()
    assert k1 != k2


def test_tampered_ciphertext_breaks_key():
    state, hello = server_init()
    client_hello, client_key = client_respond(hello)
    ct = bytearray(b64d(client_hello["mlkem_ciphertext"]))
    ct[0] ^= 0xFF
    tampered = dict(client_hello)
    tampered["mlkem_ciphertext"] = b64e(bytes(ct))
    server_key = server_finish(state, hello, tampered)
    assert server_key != client_key


def test_tampered_client_x25519_breaks_key():
    state, hello = server_init()
    client_hello, client_key = client_respond(hello)
    x = bytearray(b64d(client_hello["x25519_pub"]))
    x[0] ^= 0xFF
    tampered = dict(client_hello)
    tampered["x25519_pub"] = b64e(bytes(x))
    server_key = server_finish(state, hello, tampered)
    assert server_key != client_key


def test_tampered_server_hello_breaks_key():
    state, hello = server_init()
    client_hello, client_key = client_respond(hello)
    tampered_hello = dict(hello)
    x = bytearray(b64d(hello["x25519_pub"]))
    x[0] ^= 0xFF
    tampered_hello["x25519_pub"] = b64e(bytes(x))
    server_key = server_finish(state, tampered_hello, client_hello)
    assert server_key != client_key
