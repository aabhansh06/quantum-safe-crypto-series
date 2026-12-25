"""TCP relay server. No crypto. Just pairs two clients and forwards bytes."""

import socket
import threading

from protocol import send_frame, read_frame, MSG_JOIN, MSG_PAIRED, MSG_ERROR


class ChatServer:
    def __init__(self, host="127.0.0.1", port=9000):
        self.host = host
        self.port = port
        self.srv = None
        self.lock = threading.Lock()
        self.waiting = None
        self.started = threading.Event()

    def start(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((self.host, self.port))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(2)
        print(f"[SERVER] Listening on {self.host}:{self.port}")
        self.started.set()
        while True:
            conn, addr = self.srv.accept()
            threading.Thread(
                target=self._handle, args=(conn, addr), daemon=True
            ).start()

    def _handle(self, conn, addr):
        try:
            msg_type, payload = read_frame(conn)
        except Exception as e:
            print(f"[SERVER] read error: {e}")
            conn.close()
            return
        if msg_type != MSG_JOIN:
            try:
                send_frame(conn, MSG_ERROR, {"error": "expected JOIN"})
            except Exception:
                pass
            conn.close()
            return
        client_id = payload.get("client_id", str(addr))

        with self.lock:
            if self.waiting is None:
                self.waiting = (conn, client_id)
                print(f"[SERVER] {client_id} waiting")
                return
            partner_conn, partner_id = self.waiting
            self.waiting = None

        print(f"[SERVER] Pairing {partner_id} <-> {client_id}")
        try:
            send_frame(partner_conn, MSG_PAIRED, {
                "role": "initiator", "peer_id": client_id,
            })
            send_frame(conn, MSG_PAIRED, {
                "role": "responder", "peer_id": partner_id,
            })
        except Exception as e:
            print(f"[SERVER] pairing error: {e}")
            partner_conn.close()
            conn.close()
            return

        self._relay(partner_conn, conn)

    def _relay(self, a, b):
        def pipe(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except Exception:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass

        t1 = threading.Thread(target=pipe, args=(a, b), daemon=True)
        t2 = threading.Thread(target=pipe, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        try:
            a.close()
        except Exception:
            pass
        try:
            b.close()
        except Exception:
            pass
        print("[SERVER] Connection closed")
