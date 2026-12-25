"""Integration test: full handshake + chat via relay server."""

import threading
from server import ChatServer
from client import ChatClient


def _run_session():
    srv = ChatServer(host="127.0.0.1", port=0)
    threading.Thread(target=srv.start, daemon=True).start()
    srv.started.wait(timeout=5)
    port = srv.port

    alice = ChatClient("127.0.0.1", port, "Alice")
    bob = ChatClient("127.0.0.1", port, "Bob")

    def hs(client):
        role = client.connect()
        client.handshake(role)

    ta = threading.Thread(target=hs, args=(alice,))
    tb = threading.Thread(target=hs, args=(bob,))
    ta.start()
    tb.start()
    ta.join()
    tb.join()
    return alice, bob


def test_full_chat():
    alice, bob = _run_session()
    assert alice.session_key == bob.session_key

    alice.send_message("hello bob")
    assert bob.receive_message() == "hello bob"

    bob.send_message("hi alice")
    assert alice.receive_message() == "hi alice"

    for i in range(3):
        alice.send_message(f"msg {i}")
        assert bob.receive_message() == f"msg {i}"


def test_two_sessions_different_keys():
    alice1, bob1 = _run_session()
    k1 = alice1.session_key
    alice1.close()
    bob1.close()

    alice2, bob2 = _run_session()
    k2 = alice2.session_key
    alice2.close()
    bob2.close()

    assert k1 != k2
