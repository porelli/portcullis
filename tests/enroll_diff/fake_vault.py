"""The harness's Vault front (stdlib only): one HTTP/1.1 listener on
127.0.0.1:VAULT_PORT that every enroll run talks to, recording each
request as bytes, and answering it in one of three ways, per scenario:

- proxy: the request goes to that side's own real dev Vault (a fresh one
  per side, initialised by vault_setup.sh: the real enroll.hcl), on a new
  upstream connection; the answer comes back re-framed (Content-Length,
  no Connection / Date header), so enroll's own keep-alive is what the
  client side sees;
- script: "<METHOD> <request URI>" -> the answers in turn (the last one
  repeats; a missing key answers 404 {"errors":[]}; an answer {"hang":
  true} never answers: the request is recorded at once and the
  connection held until the client gives up, cert_list's "HANG"), as the
  Go oracle's
  fake Vault (oracle_yubikey_test.go / oracle_nodes_test.go /
  oracle_ssh_test.go): this is how the hostile answers ("Vault lies":
  wrong CN, other key, missing revocation_time, odd ca_chain, extra SANs,
  wrong serial) reach both binaries byte for byte;
- faults, over either: rules {"match": "<METHOD> <path prefix>", "times":
  n, "do": {"status": s, "body": text} | {"delay": seconds} | {"close":
  true}} taken in order before the answer (403 re-login, 5xx sequences, a
  delay past the 15 s operation deadline, a dropped connection).

The fake never decides anything: both sides get the same script and the
same faults, and the proxy forwards to that side's own Vault.
"""
import binascii
import socket
import threading

from fixtures import HttpFake, _parse_answers, VAULT_PORT

DROP = {"connection", "date", "content-length", "transfer-encoding", "keep-alive"}


def _hex(s):
    try:
        return binascii.unhexlify(s)
    except (binascii.Error, TypeError, ValueError):
        return s.encode() if isinstance(s, str) else b""


class FakeVault(HttpFake):
    def __init__(self, port=VAULT_PORT):
        super().__init__(port)
        self.mode = "down"
        self.upstream = None  # (host, port)
        self.answers = {}
        self.seen = {}
        self.faults = []
        self.slock = threading.Lock()

    def configure(self, mode, upstream=None, answers=None, faults=None):
        """A scenario's set-up; called between runs only (no request in flight)."""
        with self.slock:
            self.mode = mode
            self.upstream = upstream
            self.answers = answers or {}
            self.seen = {}
            self.faults = [dict(f, left=f.get("times", 1)) for f in (faults or [])]
        self.take()

    def _fault(self, key):
        with self.slock:
            for f in self.faults:
                if f["left"] > 0 and key.startswith(f["match"]):
                    f["left"] -= 1
                    return f["do"]
        return None

    def handle(self, req):
        key = "%s %s" % (req.method, req.target)
        f = self._fault(key)
        if f is not None:
            if f.get("close"):
                return {"raw": b"", "close": True, "meta": {"fault": "close"}}
            if "delay" in f:
                out = self._answer(req, key)
                if isinstance(out, tuple):
                    out = {"raw": self.render(*out)}
                return dict(out, delay=f["delay"], meta={"fault": "delay"})
            return {"raw": self.render(f.get("status", 500), f.get("reason", "Error"),
                                       [("Content-Type", "application/json")], f.get("body", '{"errors":["fault"]}')),
                    "meta": {"fault": "status"}}
        return self._answer(req, key)

    def _answer(self, req, key):
        if self.mode == "script":
            with self.slock:
                n = self.seen.get(key, 0)
                self.seen[key] = n + 1
                lst = self.answers.get(key)
            if not lst:
                return 404, "Not Found", [("Content-Type", "application/json")], b'{"errors":[]}'
            a = lst[min(n, len(lst) - 1)]
            if a.get("hang"):
                return {"raw": b"", "hang": True, "meta": {"fault": "hang"}}
            hdrs = a.get("headers") or [("Content-Type", "application/json")]
            return a["status"], a.get("reason", "X"), hdrs, _hex(a.get("body", ""))
        if self.mode == "proxy" and self.upstream:
            return self._proxy(req)
        return {"raw": b"", "close": True, "meta": {"fault": "down"}}

    def _proxy(self, req):
        head = "%s %s HTTP/1.1\r\nHost: %s:%d\r\n" % (req.method, req.target, self.upstream[0], self.upstream[1])
        for k, v in req.headers:
            if k.lower() in ("host", "connection", "content-length", "transfer-encoding"):
                continue
            head += "%s: %s\r\n" % (k, v)
        head += "Connection: close\r\nContent-Length: %d\r\n\r\n" % len(req.body)
        try:
            c = socket.create_connection(self.upstream, timeout=60)
            c.sendall(head.encode("latin-1") + req.body)
            buf = b""
            while True:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            c.close()
        except OSError:
            return {"raw": b"", "close": True, "meta": {"fault": "upstream"}}
        heads, _ = _parse_answers(buf)
        if not heads:
            return {"raw": b"", "close": True, "meta": {"fault": "upstream"}}
        status_line, hdrs, _, body = heads[-1]
        parts = status_line.split(" ", 2)
        code = int(parts[1])
        reason = parts[2] if len(parts) > 2 else ""
        keep = [(k, v) for k, v in hdrs if k.lower() not in DROP]
        return code, reason, keep, body
