"""The harness's clients (spec "Clients"): raw HTTP/1.1 over a socket
(exact request bytes, so malformed requests go out as written), reading
the answer as it arrives: a plain body by Content-Length, chunked or the
close; an event stream event by event (the SSE fields id / event / data /
retry, in order) with a callback per event (the streaming proof releases
the next upstream event from it) and the stream's end class: "closed"
(the server ended it), "open" (still open when the read stopped: idle
after the answer, or the step's wait ran out) or "reset".

mcpclient() drives a whole tests/e2e/mcpclient flow (the go-sdk client)
with `--dial` at the gate: the resource's production host stays the
Host header. Its answer is one JSON document; the status line is
"MCPCLIENT <n>": 200 on exit 0 (a result or a JSON-RPC error, which the
body shows), the HTTP refusal's status on exit 2, 599 on any other
failure (whose stderr, naming addresses, isn't compared).
"""

import json
import os
import socket
import subprocess
import tempfile
import time

CRLF = b"\r\n"


class Answer:
    def __init__(self):
        self.status_line = b""
        self.headers = []
        self.body = b""
        self.events = []
        self.end = None
        self.t_head = None
        self.t_first_event = None
        self.closed_early = False

    @property
    def status(self):
        try:
            return int(self.status_line.split(b" ")[1])
        except (IndexError, ValueError):
            return 0

    def header(self, name):
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def sse(self):
        return any(v.split(";")[0].strip().lower() == "text/event-stream" for v in self.header("content-type"))

    def to_dict(self):
        return {"status_line": self.status_line.decode("latin-1"), "headers": self.headers,
                # Lossless (surrogateescape): the comparison is on these bytes.
                "body": self.body.decode("utf-8", "surrogateescape"),
                "body_len": len(self.body), "events": self.events, "end": self.end}


def mcpclient_argv(spec, url_host=None):
    """The flow's arguments, the token file and --dial aside (those are
    added per run): also the step's recorded input."""
    a = ["call", "--url", "http://%s%s" % (url_host or spec["host"], spec.get("path", "/mcp")),
         "--method", spec.get("method", "tools/list")]
    for k, flag in (("protocol", "--protocol"), ("tool", "--tool"), ("elicitation", "--elicitation"),
                    ("elicit_answer", "--elicit-answer")):
        if spec.get(k):
            a += [flag, spec[k]]
    if "args" in spec:
        a += ["--args", json.dumps(spec["args"], separators=(",", ":"), sort_keys=True)]
    return a


def mcpclient(binary, addr, spec, token, timeout=60.0):
    """One mcpclient flow against the gate at addr. The token goes into
    a 0600 file of its own (never argv) that is removed afterwards."""
    a = Answer()
    d = tempfile.mkdtemp(prefix="mcpclient-")
    tf = os.path.join(d, "token.json")
    try:
        fd = os.open(tf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"access_token": token, "token_type": "Bearer"}, f)
        argv = [binary] + mcpclient_argv(spec) + ["--token-file", tf, "--dial", "%s:%d" % tuple(addr)]
        t0 = time.monotonic()
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
            rc, out = p.returncode, p.stdout
        except subprocess.TimeoutExpired as e:
            rc, out = -1, e.stdout or b""
        a.t_head = time.monotonic() - t0
        code = 200 if rc == 0 else 599
        if rc == 2:
            try:
                code = int(json.loads(out)["http_status"])
            except (ValueError, KeyError, TypeError):
                code = 599
        a.status_line = b"MCPCLIENT %d" % code
        a.headers = [("Content-Type", "application/json")]
        a.body = out
        a.end = "closed" if rc >= 0 else "timeout"
        return a
    finally:
        try:
            os.unlink(tf)
        except OSError:
            pass
        os.rmdir(d)


def build(method, path, headers, body=b""):
    """Request bytes: headers in the order given (a list of pairs);
    Content-Length added for a body unless the caller set one."""
    out = b"%s %s HTTP/1.1\r\n" % (method.encode(), path.encode())
    names = {k.lower() for k, _ in headers}
    for k, v in headers:
        out += k.encode("latin-1") + b": " + v.encode("latin-1") + CRLF
    if body and "content-length" not in names and "transfer-encoding" not in names:
        out += b"Content-Length: %d\r\n" % len(body)
    return out + CRLF + body


class _Reader:
    def __init__(self, sock, deadline):
        self.s = sock
        self.buf = b""
        self.deadline = deadline
        self.eof = False
        self.reset = False

    def fill(self, until=None):
        left = (until or self.deadline) - time.monotonic()
        if left <= 0:
            return False
        self.s.settimeout(left)
        try:
            d = self.s.recv(65536)
        except socket.timeout:
            return False
        except (ConnectionResetError, BrokenPipeError, OSError):
            self.reset = True
            self.eof = True
            return False
        if not d:
            self.eof = True
            return False
        self.buf += d
        return True

    def line(self):
        while CRLF not in self.buf:
            if not self.fill():
                return None
        ln, _, self.buf = self.buf.partition(CRLF)
        return ln

    def exact(self, n):
        while len(self.buf) < n:
            if not self.fill():
                return None
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _chunks(r):
    """Yields the body's chunks as they come (None: ended badly)."""
    while True:
        ln = r.line()
        if ln is None:
            yield None
            return
        try:
            size = int(ln.split(b";")[0].strip(), 16)
        except ValueError:
            yield None
            return
        if size == 0:
            r.line()
            return
        data = r.exact(size)
        if data is None:
            yield None
            return
        r.exact(2)
        yield data


def parse_sse(buf, out):
    """Moves every complete event of buf into out; returns the rest."""
    buf = buf.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    while b"\n\n" in buf:
        block, _, buf = buf.partition(b"\n\n")
        ev = {"id": None, "event": None, "data": None, "retry": None}
        data = []
        seen = False
        for ln in block.split(b"\n"):
            if not ln or ln.startswith(b":"):
                continue
            k, _, v = ln.partition(b":")
            v = v[1:] if v.startswith(b" ") else v
            k = k.decode("latin-1")
            if k == "data":
                data.append(v)
                seen = True
            elif k in ("id", "event", "retry"):
                ev[k] = v.decode("utf-8", "surrogateescape")
                seen = True
        if seen:
            ev["data"] = b"\n".join(data).decode("utf-8", "surrogateescape") if data else None
            out.append(ev)
    return buf


def request(addr, raw, timeout=20.0, on_event=None, idle_after=None, linger=0.5, head=False):
    """Sends raw to addr (host, port) on a new connection and reads one
    answer. on_event(k, event) runs as event k arrives. An event stream is
    read until the server ends it, or idle_after(events) says the answer is
    in and nothing more came within `linger` seconds ("open")."""
    a = Answer()
    t0 = time.monotonic()
    deadline = t0 + timeout
    try:
        s = socket.create_connection(addr, timeout=10)
    except OSError:
        a.end = "refused"
        return a
    try:
        try:
            s.sendall(raw)
        except OSError:
            pass
        r = _Reader(s, deadline)
        a.status_line = r.line() or b""
        if not a.status_line:
            a.end = "reset" if r.reset else ("closed" if r.eof else "timeout")
            return a
        a.t_head = time.monotonic() - t0
        while True:
            ln = r.line()
            if ln is None or ln == b"":
                break
            k, _, v = ln.partition(b":")
            a.headers.append((k.decode("latin-1"), v.strip(b" \t").decode("latin-1")))
        te = [v.lower() for v in a.header("transfer-encoding")]
        cl = a.header("content-length")
        if head or a.status in (204, 304) or (100 <= a.status < 200):
            a.end = "closed"
            return a
        if a.sse:
            return _read_sse(a, r, te, cl, t0, on_event, idle_after, linger)
        if "chunked" in te:
            for c in _chunks(r):
                if c is None:
                    a.end = "reset" if r.reset else "cut"
                    return a
                a.body += c
        elif cl:
            n = int(cl[0]) if cl[0].isdigit() else 0
            got = r.exact(n)
            if got is None:  # shorter than its Content-Length
                a.body = r.buf
                a.end = "short"
                return a
            a.body = got
        else:
            while r.fill():
                pass
            a.body = r.buf
        a.end = "closed"
        return a
    finally:
        s.close()


def _read_sse(a, r, te, cl, t0, on_event, idle_after, linger):
    pending = b""

    def feed(data):
        nonlocal pending
        a.body += data  # the stream's bytes as sent (de-chunked): compared raw
        before = len(a.events)
        pending = parse_sse(pending + data, a.events)
        for k in range(before, len(a.events)):
            if a.t_first_event is None:
                a.t_first_event = time.monotonic() - t0
            if on_event:
                on_event(k, a.events[k])

    chunked = "chunked" in te
    if r.buf and not chunked:
        feed(r.buf)
        r.buf = b""
    while True:
        until = None
        if idle_after is not None and idle_after(a.events):
            until = time.monotonic() + linger
        if chunked:
            # One chunk at a time, honouring the idle stop.
            got = _one_chunk(r, until)
            if got == "idle":
                a.end = "open"
                return a
            if got is None:
                a.end = "reset" if r.reset else "closed"
                return a
            if got == b"":
                a.end = "closed"
                return a
            feed(got)
        else:
            if not r.fill(until):
                a.end = "reset" if r.reset else ("closed" if r.eof else "open")
                return a
            feed(r.buf)
            r.buf = b""


def _one_chunk(r, until):
    while CRLF not in r.buf:
        if not r.fill(until):
            return None if r.eof else "idle"
    ln, _, rest = r.buf.partition(CRLF)
    try:
        size = int(ln.split(b";")[0].strip(), 16)
    except ValueError:
        return None
    if size == 0:
        r.buf = rest
        return b""
    while len(rest) < size + 2:
        if not r.fill(until):
            return None if r.eof else "idle"
        rest = r.buf.partition(CRLF)[2]
    r.buf = rest[size + 2:]
    return rest[:size]
