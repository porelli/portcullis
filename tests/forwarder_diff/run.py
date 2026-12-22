#!/usr/bin/env python3
"""Differential harness: the Go forwarder against the Rust one (pass bar B).

Every case runs first against the Go binary, then against the Rust binary,
each on fresh loopback ports, and the two runs are compared:

- start-up: every env case of forwarder/tests/vectors/startup.json (exit
  code, stderr with the log stamp normalised, stdout empty). A vector with
  `recorded` (F2 / F3 / D13) is the only accepted difference: Go must give
  the record's `go` outcome and Rust the top-level refusal (exit 2, the
  FORWARDER_LISTEN text). Anything else must be equal, and equal to the
  vector.
- sockets: a fake edge on 127.0.0.1 and clients on 127.0.0.1 / ::1 drive
  the forwarder by a step script (the case's `steps`); per connection the
  edge's received bytes (the PROXY v2 header, which must equal the one the
  harness computes from the client's bound port, then the payload), the
  client's received bytes, how each side saw the end (eof / reset / open)
  and the close class (immediate < 1 s, 5s in 4.5-6 s, after_edge < 1 s
  after the edge's end; anything else fails) must be
  equal. Every byte the forwarder forwards is an allow (D4): there is no
  accepted class for them.

Fail closed: a case that can't run, a step that errors, zero cases run or
any difference not recorded fails the run. Secret scan: payloads carry an
RDSECRET<n> marker that must appear in neither side's stderr, the report,
the export nor this script's own output.

    run.py --go <bin> --rust <bin> [--seed N] [--report F] [--export F]
           [--kind all|startup|socket] [--only REGEX] [--jobs N]

Linux, non-root, net.ipv4.ip_unprivileged_port_start > 443 (the start-up
vectors' EACCES cases), IPv6 loopback (--allow-no-ipv6 skips the IPv6 cases
with a printed line instead of failing). Every socket is loopback. stdlib
only. The export (--export) is the Rust side only, with the inputs in
order: forwarder/tests/diff_fixed.rs replays it.
"""
import argparse
import datetime
import hashlib
import json
import os
import random
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "forwarder" / "tests" / "vectors" / "startup.json"
MARKER = b"RDSECRET"
SIGV2 = b"\r\n\r\n\x00\r\nQUIT\n"
LISTEN_USAGE = "forwarder: FORWARDER_LISTEN must be [<host>]:<port>\n"
STAMP_RE = re.compile(rb"^([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ")
STAMP = "${STAMP} "
IO_TIMEOUT = 10.0
START_TIMEOUT = 10.0
EXPORT_VERSION = 1


class HarnessError(Exception):
    """A step that could not run: the case fails."""


# --- output with the secret scan -------------------------------------------

_out_lock = threading.Lock()
_leaked = []


def say(text):
    """Print a line; a line carrying the marker is withheld and fails the run."""
    with _out_lock:
        if "RDSECRET" in text:
            _leaked.append(1)
            text = "<a line carrying a payload marker was withheld (secret scan)>"
        print(text, flush=True)


def redact(s):
    return "<redacted: carries a payload marker>" if "RDSECRET" in s else s


# --- payloads, headers -----------------------------------------------------

class Payloads:
    def __init__(self):
        self.n = 0

    def make(self, rng, size):
        self.n += 1
        head = b"RDSECRET%d " % self.n
        size = max(size, len(head))
        return (head + rng.randbytes(size - len(head))).hex()


def header_v2(src_ip, src_port, dst_ip, dst_port):
    """go-proxyproto HeaderProxyFromAddrs(2, src, dst).Format() for TCP:
    TCPv4 when both are IPv4 (a mapped address counts as IPv4), else TCPv6."""
    def unmap(ip):
        if ip.startswith("::ffff:") and "." in ip:
            return ip[len("::ffff:"):]
        return ip
    s, d = unmap(src_ip), unmap(dst_ip)
    if "." in s and "." in d:
        body = socket.inet_pton(socket.AF_INET, s) + socket.inet_pton(socket.AF_INET, d)
        fam = 0x11
    else:
        def a16(ip):
            return socket.inet_pton(socket.AF_INET6, ip if ":" in ip else "::ffff:" + ip)
        body = a16(s) + a16(d)
        fam = 0x21
    body += struct.pack("!HH", src_port, dst_port)
    return SIGV2 + bytes([0x21, fam]) + struct.pack("!H", len(body)) + body


def header_len(b):
    """Length of the v2 header at the start of b, or None."""
    if len(b) < 16 or b[:12] != SIGV2:
        return None
    n = 16 + struct.unpack("!H", b[14:16])[0]
    return n if len(b) >= n else None


def header_ports_at(b):
    """(src port offset, dst port offset) of a TCPv4 / TCPv6 header, or None."""
    if header_len(b) is None:
        return None
    fam, ln = b[13], struct.unpack("!H", b[14:16])[0]
    if fam == 0x11 and ln >= 12:
        return 16 + 8, 16 + 10
    if fam == 0x21 and ln >= 36:
        return 16 + 32, 16 + 34
    return None


def normalise_edge(b, client_port, listen_port):
    """The edge bytes with the header's two ports zeroed, after checking they
    are the client's and the listener's; None when they aren't."""
    at = header_ports_at(b)
    if at is None:
        return None
    sp, dp = at
    if struct.unpack("!H", b[sp:sp + 2])[0] != client_port or struct.unpack("!H", b[dp:dp + 2])[0] != listen_port:
        return None
    out = bytearray(b)
    out[sp:sp + 2] = b"\0\0"
    out[dp:dp + 2] = b"\0\0"
    return bytes(out)


def digest(b):
    return "%d bytes sha256:%s" % (len(b), hashlib.sha256(b).hexdigest()[:16])


# --- cases -----------------------------------------------------------------

def load_vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def startup_cases(vectors, have_ipv6):
    """One case per vector a process environment can carry (a NUL can't be
    in one: those 32 are config::from_env's, tests/startup.rs)."""
    cases, nul, no_v6 = [], 0, 0
    for i, v in enumerate(vectors):
        env = v["env"]
        if any("\0" in k or "\0" in x for k, x in env.items()):
            nul += 1
            continue
        listen = env.get("FORWARDER_LISTEN")
        needs_v6 = listen is not None and "[" in listen
        if needs_v6 and not have_ipv6:
            no_v6 += 1
            continue
        name = "startup/%d edge=%r listen=%r" % (i, env.get("PORTCULLIS_VPN_EDGE"), listen)
        go = v.get("go", v) if v.get("recorded") else v
        steps = []
        if any("${INUSE}" in x for x in env.values()):
            steps.append({"op": "inuse"})
        steps.append({"op": "start", "require_started": False})
        steps.append({"op": "stop", "signal": v.get("signal", "SIGTERM")})
        c = {"name": name, "kind": "startup", "env": env, "steps": steps, "vector": i,
             "needs_ipv6": needs_v6, "want_rust": outcome_of(v), "want_go": outcome_of(go)}
        if v.get("recorded"):
            c["recorded"] = v["recorded"]
        if v.get("privileged_port"):
            c["privileged_port"] = v["privileged_port"]
        cases.append(c)
    return cases, nul, no_v6


def outcome_of(v):
    """A vector outcome as (exit, stderr_lines)."""
    if v.get("started"):
        return 0, [STAMP + v["log"]]
    return v["exit"], split_lines(v["stderr"])


def split_lines(s):
    out, cur = [], ""
    for ch in s:
        cur += ch
        if ch == "\n":
            out.append(cur)
            cur = ""
    if cur:
        out.append(cur)
    return out


def socket_cases(seed, have_ipv6):
    pay = Payloads()
    cases, skipped = [], 0

    def rng_for(name):
        return random.Random("%s:%s" % (seed, name))

    def make(name, steps, *, listen="127.0.0.1:${PORT}", mode="listen", expect, accepts, needs_ipv6=False):
        nonlocal skipped
        if needs_ipv6 and not have_ipv6:
            skipped += 1
            return
        env = {"PORTCULLIS_VPN_EDGE": "127.0.0.1:${EDGE}", "FORWARDER_LISTEN": listen}
        full = [{"op": "edge", "mode": mode}, {"op": "start", "require_started": True}]
        full += steps + [{"op": "stop", "signal": "SIGTERM"}]
        cases.append({"name": name, "kind": "socket", "env": env, "steps": full, "needs_ipv6": needs_ipv6,
                      "expect": {"conns": expect, "edge_accepts": accepts}})

    def op(o, i=None, **kw):
        d = {"op": o}
        if i is not None:
            d["conn"] = i
        d.update(kw)
        return d

    def nbytes(h):
        return len(h) // 2

    ok = {"connect": "ok", "client_close": "eof", "close_class": "after_edge", "edge_close": "eof"}

    def exchange(i, rng, lo=1, hi=2048):
        a, b = pay.make(rng, rng.randint(lo, hi)), pay.make(rng, rng.randint(lo, hi))
        return [op("client_send", i, hex=a), op("edge_accept", i), op("edge_read", i, n=nbytes(a)),
                op("edge_send", i, hex=b), op("edge_shutdown", i), op("client_read_end", i),
                op("client_close", i), op("edge_read_end", i), op("edge_close", i)]

    r = rng_for("request_response")
    make("request_response", [op("connect", 0, family=4)] + exchange(0, r), expect=[ok], accepts=1)

    r = rng_for("client_half_close_first")
    a, b = pay.make(r, r.randint(1, 4096)), pay.make(r, r.randint(1, 4096))
    make("client_half_close_first",
         [op("connect", 0, family=4), op("client_send", 0, hex=a[:len(a) // 2 // 2 * 2]),
          op("client_send", 0, hex=a[len(a) // 2 // 2 * 2:]), op("client_shutdown", 0), op("edge_accept", 0),
          op("edge_read_end", 0), op("edge_send", 0, hex=b), op("edge_close", 0), op("client_read_end", 0),
          op("client_close", 0)],
         expect=[ok], accepts=1)

    r = rng_for("edge_half_close_first")
    g, late = pay.make(r, r.randint(1, 4096)), pay.make(r, r.randint(1, 4096))
    make("edge_half_close_first",
         [op("connect", 0, family=4), op("edge_accept", 0), op("edge_send", 0, hex=g), op("edge_shutdown", 0),
          op("client_read_end", 0), op("client_send", 0, hex=late), op("client_shutdown", 0),
          op("edge_read_end", 0), op("edge_close", 0), op("client_close", 0)],
         expect=[ok], accepts=1)

    r = rng_for("client_reset_mid_stream")
    a = pay.make(r, r.randint(1, 4096))
    make("client_reset_mid_stream",
         [op("connect", 0, family=4), op("client_send", 0, hex=a), op("edge_accept", 0),
          op("edge_read", 0, n=nbytes(a)), op("client_reset", 0), op("edge_read_end", 0), op("edge_close", 0)],
         expect=[{"connect": "ok", "client_close": None, "close_class": None, "edge_close": "eof"}], accepts=1)

    r = rng_for("edge_reset_mid_stream")
    a, b = pay.make(r, r.randint(1, 4096)), pay.make(r, r.randint(1, 4096))
    make("edge_reset_mid_stream",
         [op("connect", 0, family=4), op("client_send", 0, hex=a), op("edge_accept", 0),
          op("edge_read", 0, n=nbytes(a)), op("edge_send", 0, hex=b), op("client_read", 0, n=nbytes(b)),
          op("edge_reset", 0), op("client_read_end", 0), op("client_close", 0)],
         expect=[{"connect": "ok", "client_close": "eof", "close_class": "after_edge", "edge_close": None}],
         accepts=1)

    make("edge_down", [op("connect", 0, family=4), op("client_read_end", 0), op("client_close", 0)],
         mode="down", expect=[{"connect": "ok", "client_close": "eof", "close_class": "immediate", "edge_close": None}],
         accepts=0)

    make("edge_queue_full",
         [op("connect", 0, family=4), op("client_read_end", 0), op("client_close", 0), op("edge_drain", ms=3000)],
         mode="full", expect=[{"connect": "ok", "client_close": "eof", "close_class": "5s", "edge_close": None}],
         accepts=0)

    r = rng_for("slow_edge")
    big, b = pay.make(r, 1 << 20), pay.make(r, r.randint(1, 4096))
    make("slow_edge",
         [op("connect", 0, family=4), op("client_send", 0, hex=big, wait=False), op("edge_accept", 0),
          op("sleep", ms=2000), op("edge_read", 0, n=nbytes(big)), op("client_wait", 0), op("client_shutdown", 0),
          op("edge_read_end", 0), op("edge_send", 0, hex=b), op("edge_close", 0), op("client_read_end", 0),
          op("client_close", 0)],
         expect=[ok], accepts=1)

    r = rng_for("many_parallel")
    n = 64
    steps = [op("connect", i, family=4) for i in range(n)]
    for i in range(n):
        steps += [op("client_send", i, hex=pay.make(r, r.randint(1, 4096))), op("client_shutdown", i)]
    steps += [op("edge_accept", i) for i in range(n)]
    # All 64 are open, accepted and carrying data together; the closes go
    # one connection at a time, so each close class is seen at once.
    for i in range(n):
        steps += [op("edge_read_end", i), op("edge_send", i, hex=pay.make(r, r.randint(1, 4096))), op("edge_close", i),
                  op("client_read_end", i), op("client_close", i)]
    make("many_parallel", steps, expect=[ok] * n, accepts=n)

    r = rng_for("pipelined_early_bytes")
    a, b = pay.make(r, r.randint(1, 4096)), pay.make(r, r.randint(1, 4096))
    make("pipelined_early_bytes",
         [op("connect", 0, family=4), op("client_send", 0, hex=a), op("sleep", ms=300), op("edge_accept", 0),
          op("edge_read", 0, n=nbytes(a)), op("edge_send", 0, hex=b), op("edge_shutdown", 0),
          op("client_read_end", 0), op("client_close", 0), op("edge_read_end", 0), op("edge_close", 0)],
         expect=[ok], accepts=1)

    r = rng_for("pipelined_before_dial")
    a, b = pay.make(r, r.randint(1, 4096)), pay.make(r, r.randint(1, 4096))
    make("pipelined_before_dial",
         [op("connect", 0, family=4), op("sleep", ms=300), op("client_send", 0, hex=a), op("sleep", ms=300),
          op("edge_free"), op("edge_accept", 0), op("edge_read", 0, n=nbytes(a)), op("edge_send", 0, hex=b),
          op("edge_shutdown", 0), op("client_read_end", 0), op("client_close", 0), op("edge_read_end", 0),
          op("edge_close", 0)],
         mode="full", expect=[ok], accepts=1)

    refused = {"connect": "refused", "client_close": None, "close_class": None, "edge_close": None}
    for host in ("127.0.0.1", "[::1]", "[::]", ""):
        for fam in (4, 6):
            name = "ipv%d_peer@%s" % (fam, host or ":")
            r = rng_for(name)
            reaches = host in ("[::]", "") or (host == "127.0.0.1") == (fam == 4)
            steps = [op("connect", 0, family=fam)] + (exchange(0, r) if reaches else [])
            make(name, steps, listen="%s:${PORT}" % host, expect=[ok if reaches else refused],
                 accepts=1 if reaches else 0, needs_ipv6=not (host == "127.0.0.1" and fam == 4))
    return cases, skipped


# --- the forwarder process --------------------------------------------------

class Proc:
    """The forwarder child; its pipes are read without threads (selectors,
    from whichever call is waiting), so a run holds no reader thread."""

    def __init__(self, binary, env):
        envb = {k.encode("utf-8"): v.encode("utf-8") for k, v in env.items()}
        self.p = subprocess.Popen([binary], env=envb, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, close_fds=True)
        self.err, self.out = bytearray(), bytearray()
        self.sel = selectors.DefaultSelector()
        for f, buf in ((self.p.stderr, self.err), (self.p.stdout, self.out)):
            os.set_blocking(f.fileno(), False)
            self.sel.register(f, selectors.EVENT_READ, buf)

    def _pump(self, timeout):
        """Read what the pipes have, waiting up to `timeout`; False once both closed."""
        if not self.sel.get_map():
            return False
        for key, _ in self.sel.select(timeout):
            try:
                b = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if b:
                key.data.extend(b)
            else:
                self.sel.unregister(key.fileobj)
        return bool(self.sel.get_map())

    def wait_start(self, timeout):
        """'started' once a whole stamped first stderr line is there,
        'exited' once the process ended, else 'hung'."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self._pump(0.002)
            # The start line begins with its log stamp; a refusal's text
            # with "forwarder:" (and the process exits: never signal it).
            if b"\n" in self.err and self.err[:1].isdigit():
                return "started"
            if self.p.poll() is not None:
                return "exited"
        return "hung"

    def stop(self, sig, timeout=START_TIMEOUT):
        if self.p.poll() is None:
            self.p.send_signal(sig)
        end = time.monotonic() + timeout
        while self.p.poll() is None:
            if time.monotonic() >= end:
                self.p.kill()
                self.p.wait()
                raise HarnessError("still running %.0f s after %s" % (timeout, signal.Signals(sig).name))
            self._pump(0.005)

    def finish(self):
        """Exit code, stderr, stdout once the process ended and the pipes closed."""
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        end = time.monotonic() + 5
        while self._pump(0.05) and time.monotonic() < end:
            pass
        self.sel.close()
        self.p.stderr.close()
        self.p.stdout.close()
        return self.p.returncode, bytes(self.err), bytes(self.out)


def norm_stderr(raw, subs):
    """stderr as lines (each with its "\\n"), the log stamp replaced by
    ${STAMP} once checked to be UTC now (F8), the run's ports put back as
    their tokens."""
    lines, cur = [], bytearray()
    for byte in raw:
        cur.append(byte)
        if byte == 0x0A:
            lines.append(bytes(cur))
            cur = bytearray()
    if cur:
        lines.append(bytes(cur))
    out = []
    now = datetime.datetime.now(datetime.timezone.utc)
    for line in lines:
        m = STAMP_RE.match(line)
        if m:
            try:
                t = datetime.datetime(*map(int, m.groups()), tzinfo=datetime.timezone.utc)
                good = abs((now - t).total_seconds()) <= 120
            except ValueError:
                good = False
            line = (STAMP if good else "${BADSTAMP} ").encode() + line[20:]
        for real, templ in subs:
            line = line.replace(real, templ)
        out.append(line.decode("utf-8", "backslashreplace"))
    return out


# --- one side's run of a case ----------------------------------------------

def recv_until(s, want, deadline):
    """Read up to `want` bytes (None: to the end) until `deadline`:
    (bytes, end) with end None (got them), 'eof', 'reset' or 'open'."""
    data = bytearray()
    while want is None or len(data) < want:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(data), "open"
        s.settimeout(left)
        try:
            b = s.recv(65536 if want is None else min(65536, want - len(data)))
        except socket.timeout:
            return bytes(data), "open"
        except ConnectionResetError:
            return bytes(data), "reset"
        except OSError as e:
            raise HarnessError("recv: %s" % e.strerror)
        if not b:
            return bytes(data), "eof"
        data.extend(b)
    return bytes(data), None


def linger0_close(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()


class Conn:
    def __init__(self):
        self.family = None
        self.connect = None
        self.client = None
        self.client_port = None
        self.dst_ip = None
        self.t0 = None
        self.sent = bytearray()
        self.client_bytes = bytearray()
        self.client_close = None
        self.t_client_end = None
        self.send_threads = []
        self.send_errors = []
        self.edge = None
        self.edge_bytes = bytearray()
        self.edge_sent = bytearray()
        self.edge_close = None
        self.t_edge_end = None


class Edge:
    def __init__(self, mode):
        self.mode, self.ln, self.filler, self.filler_port, self.down = mode, None, None, None, None
        self.pending, self.accepts = [], 0
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        if mode == "down":
            # Bound, never listening: a connect is refused, and the port
            # stays taken (the listen port can't be the same one).
            self.down = s
            return
        s.listen(0 if mode == "full" else 1024)
        self.ln = s
        if mode == "full":
            self.filler = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            self.filler_port = self.filler.getsockname()[1]

    def _accept(self, deadline):
        """The next forwarder connection (the filler, when it comes, is
        closed on both ends and skipped); None at the deadline."""
        if self.ln is None:
            raise HarnessError("edge: no listener (mode %s)" % self.mode)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.ln.settimeout(left)
            try:
                c, peer = self.ln.accept()
            except socket.timeout:
                return None
            if self.filler is not None and peer[1] == self.filler_port:
                c.close()
                self.filler.close()
                self.filler = None
                continue
            self.accepts += 1
            return c

    def free(self):
        """Accept the filler (the full queue's one connection) and close it."""
        if self.filler is None:
            raise HarnessError("edge_free: no filler")
        self.ln.settimeout(IO_TIMEOUT)
        try:
            c, peer = self.ln.accept()
        except socket.timeout:
            raise HarnessError("edge_free: the filler was not accepted")
        if peer[1] != self.filler_port:
            raise HarnessError("edge_free: the first connection in the queue is not the filler")
        c.close()
        self.filler.close()
        self.filler = None

    def accept_for(self, conn):
        """The forwarder connection whose header names conn's client port;
        the header is read into conn.edge_bytes."""
        for k, (s, head, port) in enumerate(self.pending):
            if port == conn.client_port:
                del self.pending[k]
                return s, head
        deadline = time.monotonic() + IO_TIMEOUT
        while True:
            s = self._accept(deadline)
            if s is None:
                raise HarnessError("edge_accept: no connection for the client within %.0f s" % IO_TIMEOUT)
            head, end = recv_until(s, 16, deadline)
            if end is not None or head[:12] != SIGV2:
                raise HarnessError("edge_accept: no PROXY v2 signature (%s)" % digest(head))
            rest, end = recv_until(s, struct.unpack("!H", head[14:16])[0], deadline)
            head += rest
            if end is not None:
                raise HarnessError("edge_accept: the PROXY header was cut short (%s)" % digest(head))
            at = header_ports_at(head)
            if at is None:
                raise HarnessError("edge_accept: a PROXY header that is not TCPv4 / TCPv6 (%s)" % digest(head))
            port = struct.unpack("!H", head[at[0]:at[0] + 2])[0]
            if port == conn.client_port:
                return s, head
            self.pending.append((s, head, port))

    def drain(self, ms):
        deadline = time.monotonic() + ms / 1000.0
        while True:
            s = self._accept(deadline)
            if s is None:
                return
            s.close()

    def close(self):
        for s, _, _ in self.pending:
            s.close()
        if self.ln is not None:
            self.ln.close()
        if self.filler is not None:
            self.filler.close()
        if self.down is not None:
            self.down.close()


def free_port(ipv6):
    """A port free on 127.0.0.1 and, with IPv6, on every address of both families."""
    if ipv6:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", 0))
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run_side(binary, case, have_ipv6):
    """One run of a case against one binary: its result dict."""
    res = {"exit": None, "stderr_lines": [], "stdout_hex": "", "conns": [], "edge_accepts": 0, "error": None,
           "secret": False}
    tokens, conns, edge, proc, inuse = {}, {}, None, None, None
    try:
        for st in case["steps"]:
            o = st["op"]
            c = conns.setdefault(st["conn"], Conn()) if "conn" in st else None
            if o == "inuse":
                inuse = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                inuse.bind(("127.0.0.1", 0))
                inuse.listen(1)
                tokens["${INUSE}"] = str(inuse.getsockname()[1])
            elif o == "edge":
                edge = Edge(st["mode"])
                tokens["${EDGE}"] = str(edge.port)
            elif o == "start":
                if "${PORT}" in json.dumps(case["env"]):
                    tokens["${PORT}"] = str(free_port(have_ipv6))
                env = {k: sub_tokens(v, tokens) for k, v in case["env"].items()}
                proc = Proc(binary, env)
                state = proc.wait_start(START_TIMEOUT)
                if state == "hung":
                    raise HarnessError("neither started nor exited within %.0f s" % START_TIMEOUT)
                if st.get("require_started") and state != "started":
                    raise HarnessError("exited at start-up")
            elif o == "stop":
                proc.stop(getattr(signal, st["signal"]))
            elif o == "connect":
                connect(c, st["family"], int(tokens["${PORT}"]))
            elif o == "sleep":
                time.sleep(st["ms"] / 1000.0)
            elif o == "edge_free":
                edge.free()
            elif o == "edge_drain":
                edge.drain(st["ms"])
            elif o.startswith("client_"):
                client_op(c, o, st)
            elif o.startswith("edge_"):
                edge_op(edge, c, o, st)
            else:
                raise HarnessError("unknown step %r" % o)
    except HarnessError as e:
        res["error"] = str(e)
    except OSError as e:
        res["error"] = "socket: %s" % (e.strerror or e)
    except Exception as e:  # noqa: BLE001 - any failure fails the case; the child is still collected below
        res["error"] = "harness: %s: %s" % (type(e).__name__, e)
    finally:
        for c in conns.values():
            for t in c.send_threads:
                t.join(IO_TIMEOUT)
            for s in (c.client, c.edge):
                if s is not None:
                    s.close()
        if edge is not None:
            res["edge_accepts"] = edge.accepts
            edge.close()
        if inuse is not None:
            inuse.close()
    if proc is not None:
        try:
            code, err, out = proc.finish()
        finally:
            if proc.p.poll() is None:
                proc.p.kill()
                proc.p.wait()
        if res["error"] is None and code is not None and code < 0 and case["kind"] == "socket":
            res["error"] = "killed by signal %d" % -code
        res["exit"] = code
        res["secret"] = MARKER in err or MARKER in out
        subs = sorted(((sub_tokens(v, tokens).encode(), v.encode()) for v in case["env"].values()
                       if sub_tokens(v, tokens) != v), key=lambda x: -len(x[0]))
        res["stderr_lines"] = norm_stderr(err, subs)
        res["stdout_hex"] = out.hex()
    for i in sorted(conns):
        c = conns[i]
        res["conns"].append(conn_result(c, case, int(tokens.get("${PORT}", "0"))))
    return res


def sub_tokens(v, tokens):
    for k, x in tokens.items():
        v = v.replace(k, x)
    return v


def connect(c, family, port):
    fam = socket.AF_INET if family == 4 else socket.AF_INET6
    lo = "127.0.0.1" if family == 4 else "::1"
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.bind((lo, 0))
    c.family, c.client_port, c.dst_ip = family, s.getsockname()[1], lo
    s.settimeout(IO_TIMEOUT)
    try:
        s.connect((lo, port))
    except ConnectionRefusedError:
        s.close()
        c.connect = "refused"
        return
    c.connect, c.client, c.t0 = "ok", s, time.monotonic()


def need(sock, what):
    if sock is None:
        raise HarnessError("%s: no connection" % what)
    return sock


def client_op(c, o, st):
    s = need(c.client, o)
    if o == "client_send":
        data = bytes.fromhex(st["hex"])
        c.sent.extend(data)

        def send():
            try:
                s.settimeout(60)
                s.sendall(data)
            except OSError as e:
                c.send_errors.append(e.strerror or str(e))
        if st.get("wait", True):
            send()
        else:
            t = threading.Thread(target=send, daemon=True)
            t.start()
            c.send_threads.append(t)
    elif o == "client_wait":
        for t in c.send_threads:
            t.join(60)
            if t.is_alive():
                raise HarnessError("client_wait: the send didn't finish within 60 s")
        c.send_threads = []
    elif o == "client_shutdown":
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    elif o == "client_reset":
        linger0_close(s)
        c.client = None
    elif o == "client_close":
        s.close()
        c.client = None
    elif o in ("client_read", "client_read_end"):
        data, end = recv_until(s, st.get("n") if o == "client_read" else None, time.monotonic() + IO_TIMEOUT)
        c.client_bytes.extend(data)
        if end is not None and c.client_close is None:
            c.client_close = end
            if end in ("eof", "reset"):
                c.t_client_end = time.monotonic()
    else:
        raise HarnessError("unknown step %r" % o)


def edge_op(edge, c, o, st):
    if edge is None:
        raise HarnessError("%s: no edge" % o)
    if o == "edge_accept":
        if c.connect != "ok":
            raise HarnessError("edge_accept: the client is not connected")
        c.edge, head = edge.accept_for(c)
        c.edge_bytes.extend(head)
        return
    s = need(c.edge, o)
    if o == "edge_send":
        data = bytes.fromhex(st["hex"])
        c.edge_sent.extend(data)
        try:
            s.settimeout(60)
            s.sendall(data)
        except OSError as e:
            raise HarnessError("edge_send: %s" % (e.strerror or e))
    elif o == "edge_shutdown":
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        c.t_edge_end = c.t_edge_end or time.monotonic()
    elif o == "edge_reset":
        linger0_close(s)
        c.edge = None
        c.t_edge_end = c.t_edge_end or time.monotonic()
    elif o == "edge_close":
        s.close()
        c.edge = None
        c.t_edge_end = c.t_edge_end or time.monotonic()
    elif o in ("edge_read", "edge_read_end"):
        data, end = recv_until(s, st.get("n") if o == "edge_read" else None, time.monotonic() + IO_TIMEOUT)
        c.edge_bytes.extend(data)
        if end is not None and c.edge_close is None:
            c.edge_close = end
    else:
        raise HarnessError("unknown step %r" % o)


def close_class(c):
    if c.t_client_end is None:
        return None
    if c.t_edge_end is not None and c.t_client_end >= c.t_edge_end:
        # Seen within 1 s of the edge's end; a later close is no class.
        gap = c.t_client_end - c.t_edge_end
        return "after_edge" if gap < 1.0 else "unclassified (%.2f s after the edge)" % gap
    d = c.t_client_end - c.t0
    if d < 1.0:
        return "immediate"
    if 4.5 <= d <= 6.0:
        return "5s"
    return "unclassified (%.2f s)" % d


def conn_result(c, case, listen_port):
    edge = bytes(c.edge_bytes)
    r = {"connect": c.connect, "family": c.family, "client_hex": bytes(c.client_bytes).hex(),
         "client_close": c.client_close, "close_class": close_class(c), "edge_close": c.edge_close,
         "send_errors": list(c.send_errors), "problems": []}
    if c.connect == "ok" and edge:
        # The client's bound address and port; the destination is the
        # address it dialled (a dual-stack listener's IPv4 client is IPv4).
        want = header_v2(c.dst_ip, c.client_port, c.dst_ip, listen_port)
        if edge[:len(want)] != want:
            r["problems"].append("PROXY header %s, want the computed %s" % (digest(edge[:header_len(edge) or 0]), digest(want)))
        if edge[len(want):] != bytes(c.sent):
            r["problems"].append("edge payload %s, the client sent %s" % (digest(edge[len(want):]), digest(bytes(c.sent))))
        n = normalise_edge(edge, c.client_port, listen_port)
        r["edge_hex"] = n.hex() if n is not None else "unnormalisable:" + hashlib.sha256(edge).hexdigest()
    else:
        r["edge_hex"] = ""
    if bytes(c.client_bytes) != bytes(c.edge_sent):
        r["problems"].append("client got %s, the edge sent %s" % (digest(bytes(c.client_bytes)), digest(bytes(c.edge_sent))))
    return r


# --- comparison ------------------------------------------------------------

def compare_startup(case, go, rust):
    p = []
    for side, res in (("go", go), ("rust", rust)):
        if res["error"]:
            p.append("%s: %s" % (side, res["error"]))
        if res["stdout_hex"]:
            p.append("%s: wrote %d bytes to stdout" % (side, len(res["stdout_hex"]) // 2))
    if p:
        return p
    got_go, got_rust = (go["exit"], go["stderr_lines"]), (rust["exit"], rust["stderr_lines"])
    want_go, want_rust = tuple(case["want_go"]), tuple(case["want_rust"])
    if case.get("recorded"):
        if case["recorded"] not in ("F2", "F3", "D13"):
            p.append("recorded %r: not a recorded rule (F2, F3, D13)" % case["recorded"])
        if want_rust != (2, [LISTEN_USAGE]):
            p.append("recorded %s: the record's Rust outcome is not the FORWARDER_LISTEN refusal" % case["recorded"])
        if got_go != want_go:
            p.append("recorded %s: Go gave %s, the record says %s" % (case["recorded"], fmt(got_go), fmt(want_go)))
        if got_rust != want_rust:
            p.append("recorded %s: Rust gave %s, the record says %s" % (case["recorded"], fmt(got_rust), fmt(want_rust)))
        return p
    if got_go != got_rust:
        p.append("go %s, rust %s" % (fmt(got_go), fmt(got_rust)))
    if got_go != want_go:
        p.append("go %s, the vector says %s" % (fmt(got_go), fmt(want_go)))
    if got_rust != want_rust:
        p.append("rust %s, the vector says %s" % (fmt(got_rust), fmt(want_rust)))
    return p


def fmt(outcome):
    return redact("exit %s stderr %s" % (outcome[0], json.dumps(outcome[1], ensure_ascii=False)))


def compare_socket(case, go, rust):
    p = []
    start = [STAMP + "forwarder: %s \u2192 %s (PROXY v2)\n" % (case["env"]["FORWARDER_LISTEN"], case["env"]["PORTCULLIS_VPN_EDGE"])]
    for side, res in (("go", go), ("rust", rust)):
        if res["error"]:
            p.append("%s: %s" % (side, res["error"]))
        if res["exit"] != 0:
            p.append("%s: exit %s, want 0 after SIGTERM" % (side, res["exit"]))
        if res["stdout_hex"]:
            p.append("%s: wrote %d bytes to stdout" % (side, len(res["stdout_hex"]) // 2))
        if res["stderr_lines"] != start:
            p.append("%s: stderr %s, want the start line" % (side, redact(json.dumps(res["stderr_lines"], ensure_ascii=False))))
        if res["edge_accepts"] != case["expect"]["edge_accepts"]:
            p.append("%s: the edge accepted %d connections, want %d" % (side, res["edge_accepts"], case["expect"]["edge_accepts"]))
        want = case["expect"]["conns"]
        if len(res["conns"]) != len(want):
            p.append("%s: %d connections, want %d" % (side, len(res["conns"]), len(want)))
            continue
        for i, (c, w) in enumerate(zip(res["conns"], want)):
            for q in c["problems"]:
                p.append("%s conn %d: %s" % (side, i, q))
            for k, v in w.items():
                if c[k] != v:
                    p.append("%s conn %d: %s %s, want %s" % (side, i, k, c[k], v))
    if go["edge_accepts"] != rust["edge_accepts"]:
        p.append("edge accepts go %d, rust %d" % (go["edge_accepts"], rust["edge_accepts"]))
    for i, (g, r) in enumerate(zip(go["conns"], rust["conns"])):
        for k in ("connect", "family", "client_close", "close_class", "edge_close", "send_errors"):
            if g[k] != r[k]:
                p.append("conn %d: %s go %s, rust %s" % (i, k, g[k], r[k]))
        for k in ("edge_hex", "client_hex"):
            if g[k] != r[k]:
                p.append("conn %d: %s go %s, rust %s" % (i, k.replace("_hex", " bytes"), hexdigest(g[k]), hexdigest(r[k])))
    return p


def hexdigest(h):
    if h.startswith("unnormalisable:"):
        return "unnormalisable header"
    return digest(bytes.fromhex(h))


# --- main ------------------------------------------------------------------

def have_ipv6_loopback():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


def unprivileged_port_start():
    try:
        return int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text().strip())
    except (OSError, ValueError):
        return -1


def run_case(case, go_bin, rust_bin, have_ipv6):
    go = run_side(go_bin, case, have_ipv6)
    rust = run_side(rust_bin, case, have_ipv6)
    problems = (compare_startup if case["kind"] == "startup" else compare_socket)(case, go, rust)
    for side, res in (("go", go), ("rust", rust)):
        if res["secret"]:
            problems.append("secret scan: a payload marker on %s's stderr / stdout" % side)
    return go, rust, problems


def export_case(case, rust):
    e = {"name": case["name"], "kind": case["kind"], "env": case["env"], "steps": case["steps"]}
    for k in ("needs_ipv6", "privileged_port", "recorded"):
        if case.get(k):
            e[k] = case[k]
    conns = rust["conns"]
    e["rust"] = {
        "exit": rust["exit"],
        "stderr_lines": [redact(x) for x in rust["stderr_lines"]],
        "stdout_hex": rust["stdout_hex"],
        "edge_accepts": rust["edge_accepts"],
        "connect": [c["connect"] for c in conns],
        "edge_bytes_hex": [c["edge_hex"] for c in conns],
        "client_bytes_hex": [c["client_hex"] for c in conns],
        "client_close": [c["client_close"] for c in conns],
        "edge_close": [c["edge_close"] for c in conns],
        "close_class": [c["close_class"] for c in conns],
    }
    return e


def summary(res):
    return {"exit": res["exit"], "error": res["error"], "edge_accepts": res["edge_accepts"],
            "stderr_lines": [redact(x) for x in res["stderr_lines"]],
            "conns": [{k: (hexdigest(v) if k.endswith("_hex") and v else v) for k, v in c.items()} for c in res["conns"]]}


def write_scanned(path, obj, what):
    text = json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    if "RDSECRET" in text:
        say("FAIL secret scan: the %s carries a payload marker; not written" % what)
        return False
    Path(path).write_text(text, encoding="utf-8")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--seed", default=os.environ.get("FORWARDER_DIFF_SEED", "1"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--kind", choices=("all", "startup", "socket"), default="all")
    ap.add_argument("--only", help="run only the cases whose name matches this regex")
    ap.add_argument("--jobs", type=int, default=1, help="start-up cases run in parallel (default one at a time)")
    ap.add_argument("--allow-no-ipv6", action="store_true")
    a = ap.parse_args()
    go_bin, rust_bin = os.path.abspath(a.go), os.path.abspath(a.rust)
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    say("forwarder diff: seed %s (FORWARDER_DIFF_SEED=%s repeats it), run %s" % (a.seed, a.seed, run_id))
    failed = []

    for b in (go_bin, rust_bin):
        if not os.access(b, os.X_OK):
            say("FAIL precondition: %s is not an executable" % b)
            return 1
    have_ipv6 = have_ipv6_loopback()
    if not have_ipv6:
        if not a.allow_no_ipv6:
            say("FAIL precondition: no IPv6 loopback (::1); --allow-no-ipv6 skips the IPv6 cases")
            return 1
        say("precondition: no IPv6 loopback: the IPv6 cases are skipped (--allow-no-ipv6)")

    cases, notes = [], []
    if a.kind in ("all", "startup"):
        if os.geteuid() == 0 or unprivileged_port_start() <= 443:
            say("FAIL precondition: the start-up cases need a non-root user and "
                "net.ipv4.ip_unprivileged_port_start > 443 (is %d, euid %d)" % (unprivileged_port_start(), os.geteuid()))
            return 1
        sc, nul, no_v6 = startup_cases(load_vectors(), have_ipv6)
        cases += sc
        notes.append("%d start-up vectors carry a NUL (no process environment can: config::from_env's, tests/startup.rs)" % nul)
        if no_v6:
            notes.append("%d start-up vectors skipped: no IPv6 loopback" % no_v6)
    if a.kind in ("all", "socket"):
        kc, skipped = socket_cases(a.seed, have_ipv6)
        cases += kc
        if skipped:
            notes.append("%d socket cases skipped: no IPv6 loopback" % skipped)
    if a.only:
        rx = re.compile(a.only)
        cases = [c for c in cases if rx.search(c["name"])]
    for n in notes:
        say("note: " + n)
    if not cases:
        say("FAIL zero cases run")
        return 1

    results = {}
    t_start = time.monotonic()

    def one(case):
        try:
            results[case["name"]] = run_case(case, go_bin, rust_bin, have_ipv6)
        except Exception as e:  # noqa: BLE001 - any harness failure fails the case
            results[case["name"]] = (None, None, ["harness: %s: %s" % (type(e).__name__, e)])

    startup = [c for c in cases if c["kind"] == "startup"]
    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        list(pool.map(one, startup))
    for c in cases:
        if c["kind"] == "socket":
            one(c)
            problems = results[c["name"]][2]
            say("FAIL %s: %s" % (c["name"], "; ".join(problems)) if problems else "ok   %s" % c["name"])

    report = {"run_id": run_id, "seed": a.seed, "cases": []}
    export = {"version": EXPORT_VERSION, "run_id": run_id, "seed": a.seed, "cases": []}
    counts = {"cases": len(cases), "startup": len(startup), "socket": len(cases) - len(startup),
              "recorded": sum(1 for c in cases if c.get("recorded")), "steps": 0, "connections": 0,
              "failed": 0}
    for c in cases:
        go, rust, problems = results[c["name"]]
        if problems:
            failed.append(c["name"])
            if c["kind"] == "startup":
                say("FAIL %s: %s" % (c["name"], "; ".join(problems)))
        report["cases"].append({"name": c["name"], "kind": c["kind"], "ok": not problems, "problems": problems,
                                "recorded": c.get("recorded"),
                                "go": summary(go) if go else None, "rust": summary(rust) if rust else None})
        if rust is not None:
            export["cases"].append(export_case(c, rust))
            counts["steps"] += len(c["steps"])
            counts["connections"] += len(rust["conns"])
    counts["failed"] = len(failed)
    report["counts"] = export["counts"] = counts
    if a.report and not write_scanned(a.report, report, "report"):
        failed.append("<report>")
    if a.export:
        if failed:
            say("export not written: the run failed")
        elif not write_scanned(a.export, export, "export"):
            failed.append("<export>")
    took = time.monotonic() - t_start
    if _leaked:
        failed.append("<output>")
        say("FAIL secret scan: run.py's own output carried a payload marker")
    if failed:
        say("FAIL: %d of %d cases differ or could not run (%.0f s)" % (len(failed), len(cases), took))
        return 1
    say("PASS: %d cases (%d start-up, %d recorded, %d socket; %d connections, %d steps), zero differences outside "
        "the recorded start-up class (%.0f s)" % (counts["cases"], counts["startup"], counts["recorded"],
                                                  counts["socket"], counts["connections"], counts["steps"], took))
    return 0


if __name__ == "__main__":
    sys.exit(main())
