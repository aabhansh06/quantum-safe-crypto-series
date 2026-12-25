"""Wire protocol: length-prefixed JSON frames."""

import json
import struct

MSG_JOIN = "join"
MSG_PAIRED = "paired"
MSG_HANDSHAKE_INIT = "handshake_init"
MSG_HANDSHAKE_RESP = "handshake_resp"
MSG_CHAT = "chat"
MSG_ERROR = "error"


def encode_frame(msg_type, payload):
    body = json.dumps({"type": msg_type, "payload": payload}).encode()
    return struct.pack(">I", len(body)) + body


def decode_frame(data):
    obj = json.loads(data.decode())
    return obj["type"], obj["payload"]


def send_frame(sock, msg_type, payload):
    sock.sendall(encode_frame(msg_type, payload))


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_frame(sock):
    header = _recv_exact(sock, 4)
    if header is None:
        return None, None
    length = struct.unpack(">I", header)[0]
    body = _recv_exact(sock, length)
    if body is None:
        return None, None
    return decode_frame(body)
