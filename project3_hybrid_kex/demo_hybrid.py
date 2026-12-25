"""
demo_hybrid.py
Runnable demonstration of hybrid X25519 + ML-KEM-768 key exchange.
"""

from hybrid_kex import (
    b64e,
    client_respond,
    run_handshake,
    server_finish,
    server_init,
)


def main():
    print("=" * 70)
    print("PROJECT 3: HYBRID KEY EXCHANGE (X25519 + ML-KEM-768)")
    print("=" * 70)

    print("\n[1] Server generates ephemeral X25519 + ML-KEM-768 keys...")
    state, hello = server_init()
    print(f"    Server X25519 pubkey   : {hello['x25519_pub'][:40]}...")
    print(f"    Server ML-KEM pubkey   : {hello['mlkem_pub'][:40]}...")

    print("\n[2] Client responds with its ephemeral X25519 + ML-KEM ciphertext...")
    client_hello, client_key = client_respond(hello)
    print(f"    Client X25519 pubkey   : {client_hello['x25519_pub'][:40]}...")
    print(f"    ML-KEM ciphertext      : {client_hello['mlkem_ciphertext'][:40]}...")
    print(f"    Client master key      : {b64e(client_key)}")

    print("\n[3] Server completes the exchange...")
    server_key = server_finish(state, hello, client_hello)
    print(f"    Server master key      : {b64e(server_key)}")

    print(f"\n[4] Master keys match: {client_key == server_key}")

    print("\n[5] Two independent sessions produce DIFFERENT keys:")
    k1 = run_handshake()
    k2 = run_handshake()
    print(f"    Session 1 key: {b64e(k1)}")
    print(f"    Session 2 key: {b64e(k2)}")
    print(f"    Different: {k1 != k2}")

    print("\n" + "=" * 70)
    print("If keys match and sessions differ, hybrid KEX is working correctly.")
    print("=" * 70)


if __name__ == "__main__":
    main()
