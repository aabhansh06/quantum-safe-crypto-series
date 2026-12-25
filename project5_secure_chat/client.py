"""Quantum-safe chat client."""

import hashlib
import socket

from protocol import (
    send_frame, read_frame,
    MSG_JOIN, MSG_PAIRED, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MSG_CHAT,
)
from crypto_utils import (
    b64e, b64d,
    x25519_keygen, x25519_exchange,
    mlkem_keygen, mlkem_encapsulate, mlkem_decapsulate,
    mldsa_keygen, mldsa_sign, mldsa_verify,
    hkdf_sha256,
    aes_gcm_encrypt, aes_gcm_decrypt,
)

PROTOCOL_LABEL = b"quantum-safe-chat-v1"
SESSION_KEY_LEN = 32


class ChatClient:
    def __init__(self, host, port, client_id):
        self.host = host
        self.port = port
        self.client_id = client_id
        self.sock = None
        self.peer_id = None
        self.peer_identity_pub = None
        self.session_key = None
        self.transcript_hash = None
        self.send_seq = 0
        self.recv_seq = 0
        self.identity_priv, self.identity_pub = mldsa_keygen()

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=10.0)
        send_frame(self.sock, MSG_JOIN, {"client_id": self.client_id})
        msg_type, payload = read_frame(self.sock)
        if msg_type != MSG_PAIRED:
            raise RuntimeError(f"Expected PAIRED, got {msg_type}")
        self.peer_id = payload["peer_id"]
        return payload["role"]

    def handshake(self, role):
        if role == "initiator":
            self._handshake_initiator()
        elif role == "responder":
            self._handshake_responder()
        else:
            raise ValueError(f"Unknown role: {role}")
        return True

    def _handshake_initiator(self):
        sx_priv, sx_pub = x25519_keygen()
        mk_priv, mk_pub = mlkem_keygen()

        to_sign = (
            PROTOCOL_LABEL
            + b"|init|" + self.client_id.encode()
            + b"|init_id|" + self.identity_pub
            + b"|resp|" + self.peer_id.encode()
            + b"|sx|" + sx_pub
            + b"|mk|" + mk_pub
        )
        sig = mldsa_sign(self.identity_priv, to_sign)

        send_frame(self.sock, MSG_HANDSHAKE_INIT, {
            "client_id": self.client_id,
            "identity_pub": b64e(self.identity_pub),
            "x25519_pub": b64e(sx_pub),
            "mlkem_pub": b64e(mk_pub),
            "signature": b64e(sig),
        })

        msg_type, payload = read_frame(self.sock)
        if msg_type != MSG_HANDSHAKE_RESP:
            raise RuntimeError(f"Expected HANDSHAKE_RESP, got {msg_type}")

        resp_id = payload["client_id"]
        resp_identity = b64d(payload["identity_pub"])
        resp_x25519 = b64d(payload["x25519_pub"])
        resp_ct = b64d(payload["mlkem_ciphertext"])
        resp_sig = b64d(payload["signature"])

        to_verify = (
            PROTOCOL_LABEL
            + b"|resp|" + resp_id.encode()
            + b"|resp_id|" + resp_identity
            + b"|init|" + self.client_id.encode()
            + b"|init_id|" + self.identity_pub
            + b"|rx|" + resp_x25519
            + b"|ct|" + resp_ct
        )
        if not mldsa_verify(resp_identity, to_verify, resp_sig):
            raise RuntimeError("Responder signature invalid")

        ss_x = x25519_exchange(sx_priv, resp_x25519)
        ss_m = mlkem_decapsulate(mk_priv, resp_ct)

        transcript = (
            PROTOCOL_LABEL
            + b"|init_id|" + self.identity_pub
            + b"|resp_id|" + resp_identity
            + b"|sx|" + sx_pub
            + b"|mk|" + mk_pub
            + b"|rx|" + resp_x25519
            + b"|ct|" + resp_ct
        )
        self.transcript_hash = hashlib.sha256(transcript).digest()

        self.session_key = hkdf_sha256(
            ikm=ss_x + ss_m,
            salt=self.transcript_hash,
            info=PROTOCOL_LABEL,
            length=SESSION_KEY_LEN,
        )
        self.peer_identity_pub = resp_identity

    def _handshake_responder(self):
        msg_type, payload = read_frame(self.sock)
        if msg_type != MSG_HANDSHAKE_INIT:
            raise RuntimeError(f"Expected HANDSHAKE_INIT, got {msg_type}")

        init_id = payload["client_id"]
        init_identity = b64d(payload["identity_pub"])
        init_x25519 = b64d(payload["x25519_pub"])
        init_mlkem = b64d(payload["mlkem_pub"])
        init_sig = b64d(payload["signature"])

        to_verify = (
            PROTOCOL_LABEL
            + b"|init|" + init_id.encode()
            + b"|init_id|" + init_identity
            + b"|resp|" + self.client_id.encode()
            + b"|sx|" + init_x25519
            + b"|mk|" + init_mlkem
        )
        if not mldsa_verify(init_identity, to_verify, init_sig):
            raise RuntimeError("Initiator signature invalid")

        rx_priv, rx_pub = x25519_keygen()
        ct, ss_m = mlkem_encapsulate(init_mlkem)
        ss_x = x25519_exchange(rx_priv, init_x25519)

        to_sign = (
            PROTOCOL_LABEL
            + b"|resp|" + self.client_id.encode()
            + b"|resp_id|" + self.identity_pub
            + b"|init|" + init_id.encode()
            + b"|init_id|" + init_identity
            + b"|rx|" + rx_pub
            + b"|ct|" + ct
        )
        sig = mldsa_sign(self.identity_priv, to_sign)

        send_frame(self.sock, MSG_HANDSHAKE_RESP, {
            "client_id": self.client_id,
            "identity_pub": b64e(self.identity_pub),
            "x25519_pub": b64e(rx_pub),
            "mlkem_ciphertext": b64e(ct),
            "signature": b64e(sig),
        })

        transcript = (
            PROTOCOL_LABEL
            + b"|init_id|" + init_identity
            + b"|resp_id|" + self.identity_pub
            + b"|sx|" + init_x25519
            + b"|mk|" + init_mlkem
            + b"|rx|" + rx_pub
            + b"|ct|" + ct
        )
        self.transcript_hash = hashlib.sha256(transcript).digest()

        self.session_key = hkdf_sha256(
            ikm=ss_x + ss_m,
            salt=self.transcript_hash,
            info=PROTOCOL_LABEL,
            length=SESSION_KEY_LEN,
        )
        self.peer_identity_pub = init_identity
        self.peer_id = init_id

    def send_message(self, text):
        if self.session_key is None:
            raise RuntimeError("Handshake not complete")

        plaintext = text.encode("utf-8")
        nonce = self.send_seq.to_bytes(12, "big")
        aad = (
            self.send_seq.to_bytes(4, "big")
            + self.client_id.encode()
            + self.transcript_hash
        )
        ciphertext = aes_gcm_encrypt(self.session_key, nonce, plaintext, aad)

        to_sign = (
            self.send_seq.to_bytes(4, "big")
            + nonce
            + ciphertext
            + self.transcript_hash
        )
        signature = mldsa_sign(self.identity_priv, to_sign)

        send_frame(self.sock, MSG_CHAT, {
            "seq": self.send_seq,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
            "signature": b64e(signature),
        })
        self.send_seq += 1

    def receive_message(self):
        if self.session_key is None:
            raise RuntimeError("Handshake not complete")

        msg_type, payload = read_frame(self.sock)
        if msg_type != MSG_CHAT:
            raise RuntimeError(f"Expected CHAT, got {msg_type}")

        seq = payload["seq"]
        nonce = b64d(payload["nonce"])
        ciphertext = b64d(payload["ciphertext"])
        signature = b64d(payload["signature"])

        to_verify = (
            seq.to_bytes(4, "big")
            + nonce
            + ciphertext
            + self.transcript_hash
        )
        if not mldsa_verify(self.peer_identity_pub, to_verify, signature):
            raise RuntimeError("Message signature invalid")

        aad = (
            seq.to_bytes(4, "big")
            + self.peer_id.encode()
            + self.transcript_hash
        )
        try:
            plaintext = aes_gcm_decrypt(self.session_key, nonce, ciphertext, aad)
        except Exception as e:
            raise RuntimeError(f"Decryption failed: {e}")

        self.recv_seq = seq + 1
        return plaintext.decode("utf-8")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
