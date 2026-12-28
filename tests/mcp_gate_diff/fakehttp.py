"""The fakes' HTTP/1.1 server (stdlib, Task 22): one listener per port,
routed by the request's Host (container mode: every companion alias and
keycloak share :8080, as their production URLs do) with a default route
(native mode: one fake per port). Every request is recorded with the
step it arrived in: method, target, the header lines as sent (order and
case kept, Host included) and the body bytes. Answers are scripted by the
fake: a status, header lines in order, and a body that is bytes, an
iterator of chunks (sent chunked, one write each; a chunk may be a
callable that blocks: the streaming proof's release gates), or a "reset"
(the connection closed without an answer).
"""

import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

RESET = object()


class Answer:
    def __init__(self, status=200, headers=None, body=b"", reason=None):
        self.status = status
        self.reason = reason
        self.headers = list(headers or [])
        self.body = body


class Recorder:
    """Requests of every fake, in arrival order, tagged with the step."""

    def __init__(self):
        self.lock = threading.Lock()
        self.step = -1
        self.items = []

    def set_step(self, i):
        with self.lock:
            self.step = i

    def clear(self):
        with self.lock:
            self.step = -1
            self.items = []

    def count(self):
        with self.lock:
            return len(self.items)

    def add(self, target, method, path, headers, body):
        with self.lock:
            rec = {"step": self.step, "target": target, "method": method, "path": path,
                   "headers": headers, "body": body, "t": time.monotonic()}
            self.items.append(rec)
            return rec

    def of_step(self, i):
        with self.lock:
            return [r for r in self.items if r["step"] == i]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fake"
    sys_version = ""

    def log_message(self, *a):  # never print requests (they carry credentials)
        pass

    def _one(self):
        srv = self.server
        hdrs = [(k, v) for k, v in self.headers.raw_items()]
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].lower()
        fake = srv.routes.get(host, srv.default)
        n = self.headers.get("Content-Length")
        body = b""
        if n is not None and n.strip().isdigit():
            body = self.rfile.read(int(n))
        elif (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
            body = self._read_chunked()
        if fake is None:
            # Recorded too: a request nobody routes is still one the gate sent.
            rec = srv.recorder.add("unrouted:%s" % host, self.command, self.path, hdrs, body)
            ans = Answer(404, [("Content-Type", "text/plain")], b"not routed\n")
        else:
            rec = srv.recorder.add(fake.name_for(host), self.command, self.path, hdrs, body)
            try:
                ans = fake.answer(rec)
            except Exception as e:  # a fake's bug: a 599 the comparison shows on both sides
                ans = Answer(599, [("Content-Type", "text/plain")], ("fake error: %s" % type(e).__name__).encode())
        if ans is RESET:
            rec["answer"] = {"reset": True}
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        self._send(ans, rec)

    def _read_chunked(self):
        out = b""
        while True:
            line = self.rfile.readline(65537)
            size = int(line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                self.rfile.readline()
                return out
            out += self.rfile.read(size)
            self.rfile.readline()

    def _send(self, ans, rec):
        # What the fake answered (the export's replay data, I10): status,
        # headers, then the body or each chunk as it went out; `end` how
        # the answer ended (done, reset, a write error).
        out = {"status": ans.status, "reason": ans.reason, "headers": list(ans.headers), "chunks": [], "end": "done"}
        rec["answer"] = out
        self.send_response_only(ans.status, ans.reason)
        names = {k.lower() for k, _ in ans.headers}
        for k, v in ans.headers:
            self.send_header(k, v)
        stream = not isinstance(ans.body, (bytes, bytearray))
        if stream:
            if "transfer-encoding" not in names:
                self.send_header("Transfer-Encoding", "chunked")
        elif "content-length" not in names:
            self.send_header("Content-Length", str(len(ans.body)))
        self.end_headers()
        try:
            if not stream:
                out["body"] = bytes(ans.body)
                self.wfile.write(ans.body)
                self.wfile.flush()
                return
            for chunk in ans.body:
                if callable(chunk):
                    chunk = chunk()
                if chunk is RESET:
                    out["end"] = "reset"
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                if chunk:
                    out["chunks"].append(bytes(chunk))
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            out["end"] = "write_error"
            self.close_connection = True

    def do_GET(self):
        self._one()

    do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128  # a parallel step's upstream connections arrive at once

    def __init__(self, addr, recorder, default=None):
        self.routes = {}
        self.default = default
        self.recorder = recorder
        super().__init__(addr, _Handler)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    # A peer closing its side (a gate dropping an idle keep-alive or an
    # abandoned upstream request) is expected; it is counted, not printed.
    # Every other handler error keeps socketserver's traceback.
    PEER_GONE = (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)
    peer_gone = 0

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], self.PEER_GONE):
            self.peer_gone += 1
            return
        super().handle_error(request, client_address)

    @property
    def port(self):
        return self.server_address[1]

    def stop(self):
        self.shutdown()
        self.server_close()


class Fake:
    """A scripted fake. Subclasses implement answer(rec) -> Answer | RESET."""

    name = "fake"

    def name_for(self, host):
        return self.name

    def reset(self):
        pass

    def answer(self, rec):
        return Answer(404)
