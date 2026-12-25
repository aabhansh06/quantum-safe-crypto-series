"""Demo: two clients chat through relay server. Everything in one process."""

import threading
import time
from server import ChatServer
from client import ChatClient


def run_demo():
    print("=" * 70)
    print("PROJECT 5: QUANTUM-SAFE END-TO-END ENCRYPTED CHAT")
    print("=" * 70)

    srv = ChatServer(host="127.0.0.1", port=0)
    threading.Thread(target=srv.start, daemon=True).start()
    srv.started.wait(timeout=5)
    port = srv.port
    print(f"\n[SERVER] Started on port {port}")

    alice = ChatClient("127.0.0.1", port, "Alice")
    bob = ChatClient("127.0.0.1", port, "Bob")

    def do_handshake(client, label):
        print(f"[{label}] Connecting...")
        role = client.connect()
        print(f"[{label}] Role: {role}, peer: {client.peer_id}")
        client.handshake(role)
        print(f"[{label}] Handshake complete")
        print(f"[{label}] Session key: {client.session_key.hex()[:32]}...")

    t_a = threading.Thread(target=do_handshake, args=(alice, "Alice"))
    t_b = threading.Thread(target=do_handshake, args=(bob, "Bob"))
    t_a.start()
    t_b.start()
    t_a.join()
    t_b.join()

    if alice.session_key == bob.session_key:
        print("\n[✓] Session keys MATCH")
    else:
        print("\n[✗] Session keys DO NOT MATCH")
        return

    print("\n--- Alice sends to Bob ---")
    msg1 = "Hello Bob! This message is quantum-safe encrypted."
    print(f"Alice plaintext: {msg1}")
    alice.send_message(msg1)
    received = bob.receive_message()
    print(f"Bob received:    {received}")
    assert received == msg1

    print("\n--- Bob sends to Alice ---")
    msg2 = "Hi Alice! Received your message. Quantum-safe chat works!"
    print(f"Bob plaintext:   {msg2}")
    bob.send_message(msg2)
    received = alice.receive_message()
    print(f"Alice received:  {received}")
    assert received == msg2

    print("\n--- Sending multiple messages (testing sequence) ---")
    for i in range(3):
        msg = f"Message number {i}"
        alice.send_message(msg)
        got = bob.receive_message()
        print(f"  Alice->Bob #{i}: {got}")
        assert got == msg

    print("\n" + "=" * 70)
    print("DEMO COMPLETE")
    print("=" * 70)
    print("""
What was demonstrated:
  - Server relays encrypted bytes only (no crypto, no keys)
  - Hybrid KEX: X25519 + ML-KEM-768 (quantum-safe key exchange)
  - Identity signatures: ML-DSA-65 (quantum-safe authentication)
  - Message encryption: AES-256-GCM
  - Message signatures: ML-DSA-65 (per-message authentication)
  - Sequence numbers prevent replay
  - Transcript binding prevents MITM
    """)


if __name__ == "__main__":
    run_demo()
