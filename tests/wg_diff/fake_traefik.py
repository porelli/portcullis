"""wg differential harness: the fake Traefik (vpnsecure, 172.31.254.66:8443).

Records every connection the edge makes: the source address (it must be
wg's edge address, the only one vpnsecure trusts), the PROXY v2 header
the edge wrote, and the payload after it. It answers line by line: for
every newline-terminated line it gets it writes "pong:<line>" (so the
answer never depends on how TCP cut the stream), and ends its side when
the edge ends its. The records are what proof bar B calls the edge's
allow: any record means a PROXY header was sent to Traefik.
"""
import socket
import struct
import threading
import time

SIG = b"\r\n\r\n\x00\r\nQUIT\n"


class FakeTraefik:
    def __init__(self, host, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(256)
        self.lock = threading.Lock()
        self.records = []
        self.open = 0
        self.stopped = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stopped:
            try:
                c, peer = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c, peer), daemon=True).start()

    def _serve(self, c, peer):
        rec = {"source": peer[0], "header": "", "payload": "", "end": ""}
        with self.lock:
            self.records.append(rec)
            self.open += 1
        buf = b""
        header_done = False
        pending = b""
        try:
            c.settimeout(60)
            while True:
                try:
                    b = c.recv(65536)
                except (ConnectionResetError, socket.timeout):
                    rec["end"] = "rst"
                    break
                if not b:
                    rec["end"] = "fin"
                    break
                buf += b
                if not header_done:
                    if len(buf) < 16:
                        continue
                    if buf[:12] != SIG:
                        header_done = True
                        rec["header"] = "not-proxy-v2"
                    else:
                        n = 16 + struct.unpack("!H", buf[14:16])[0]
                        if len(buf) < n:
                            continue
                        rec["header"] = buf[:n].hex()
                        buf = buf[n:]
                        header_done = True
                rec["payload"] += buf.hex()
                pending += buf
                buf = b""
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    c.sendall(b"pong:" + line + b"\n")
            try:
                c.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        finally:
            c.close()
            with self.lock:
                self.open -= 1

    def take(self, settle=0.0):
        """The records since the last take (after settle seconds)."""
        if settle:
            time.sleep(settle)
        with self.lock:
            out, self.records = self.records, []
        # Records of connections still open stay referenced by their
        # thread; the copy is what the step saw.
        return [dict(r) for r in out]

    def close(self):
        self.stopped = True
        try:
            self.sock.close()
        except OSError:
            pass
