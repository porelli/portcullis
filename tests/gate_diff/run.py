#!/usr/bin/env python3
"""Differential harness: group-gate.py against the Rust group-gate (Task 15).

Spec "Proof of equality" §2, pass bar B (user ruling 2026-12-18), plan
rulings R5–R7. Stdlib only.

Both gates start on free ports with the same environment and fixture tree
(fixtures.py); every request goes to both, sequentially, as raw bytes on a
new connection (duplicate headers, header-name case and wire mutations
preserved). Compared per request:
- the status, every response header but the R7 framing ones below, the body
  bytes, and the log lines the gate printed for that request;
- the once-per-change lines of lazily loaded files (vpn.json,
  impersonation.json, the attributes file) and the VPN mode warning, as a
  set: strictly on every request of a phase until its first differing
  request (whose path may load a file on one side only); from that request
  to the phase end as one set, closed by the phase end's fixed probes
  (`probes`: one request per lazy file, so both sides have loaded every
  file);
- the /metrics counters: a snapshot of both gates after every request. On an
  equal request the per-request families' deltas (`PER_REQUEST`) must be
  equal; a differing request's deltas are subtracted from that gate from
  then on (`moff`), so a /metrics answer in the stream is compared in full
  (HELP / TYPE lines, per-request series by value net of the subtracted
  deltas, background counters by name, gauges by value,
  `crl_last_success` by presence) and nothing is skipped;
- the answers' secret scan (headers and bodies; a marker the request line
  itself carries may come back, e.g. in a step-up URL);
- a differing request Rust denied: Rust wrote no opened-log line for it.
Every 16 requests (a segment): the opened-log lines (time removed) of both
gates. A line only one side wrote passes only as the trace of an accepted
difference: Python-only for a host of a request Python allowed and Rust
denied in the segment, whose (session, host) neither side wrote before;
Rust-only once for a (session, host) Python wrote before the segment and
Rust never did (each gate writes one line per pair per process).
Per gate pair: the start-up lines (with their once-per-change lines), and
the lines other threads print (`BACKGROUND`) counted per pair (CRL fetch
lines within max(2, 10 %) of each other and on both sides; the rest
exactly). Per phase end: the background counters (opened-log failures
exactly, CRL fetch failures within max(2, 10 %)). At the end: the secret
scan of every log line, the opened logs and the report.

Framing differences ignored, explicitly and narrowly (PORTING.md "server /
handler / Decision notes"):
- the status line's HTTP version within HTTP/1.0 and HTTP/1.1 (Rust answers
  HTTP/1.1, Python HTTP/1.0; anything else is garbage, below);
- the reason phrase of a 501;
- `Content-Length` when only Rust sends it and it equals the body's length,
  and on a HEAD answer without a body (Python announces its error page's
  length; Traefik's forward-auth only sends GET);
- `Connection: close` / `keep-alive`, `Keep-Alive: timeout=N[, max=N]`, an
  HTTP `Date` and Python's `Server: BaseHTTP/… Python/…` (R7; Rust sends
  `Connection: close` on every answer and no `Server`) — any other value of
  these headers is compared (a `Connection` naming a header would make a
  proxy drop it);
- header-name case (hyper title-cases: `X-Stepup-Url`) and the order of
  differently named headers (same-named headers keep their order);
- in log lines: Python's hash-ordered set literals (`{'b', 'a'}`) sorted, the
  parenthesised exception detail of `… failed (<Type>: <msg>)` /
  `can't be used (<Type>: <msg>)` lines (ledger ruling P5), each gate's own
  port and opened-log directory in its start-up lines, and a Python
  traceback (socketserver's handle_error block) collapsed into one
  `<python traceback: <exception class>>` line.
/metrics: the Rust-only `group_gate_panics_total` family is dropped.

A Rust answer a strict reader can't take as one final HTTP/1.x answer
(`Answer.problem`: no CRLF CRLF, a bare LF / CR in the head, a status line
that isn't `HTTP/1.[01] NNN`, a 1xx, a header line without a colon, a
Content-Length that isn't the body's, two of them, Transfer-Encoding, no
length and the connection kept open) is its own failure (`framing`): Go's
client in Traefik is laxer, so it could be an allow there. No rule or
pinned case can accept it.

Any other difference is classified (pass bar B):
- allow-side — Rust answered 2xx and anything differs → FAIL, never acceptable;
- deny-side (Rust did not answer 2xx) → accepted only by a pinned case
  `accepted/<sha256>.json` (that request, both answers recorded and equal) or
  by a reviewed class rule in `accepted/classes.json` (each names its
  PORTING.md class and a predicate here); else FAIL, and the candidate file
  (the request's summary: header values hashed) is written to
  `<report dir>/candidates/` for a human to review.
A class rule that lets Python allow while Rust denies needs `ruling` (a user
ruling); no rule or pinned case can name a 2xx Rust answer.

Coverage (fix round 2, N2): when the documents run too they get 4 s each out
of `--budget` (their own deadline, twice that, starts with them) and the
generated part the rest, split over every VPN mode × phase by weight (each
phase's slice = the time left × its weight / the weight still to run), so a
slow runner trims every phase instead of dropping a mode. The run FAILS
(`coverage`) when a mode × phase got fewer generated requests than
min(--min-per-phase, its target), a mode's raws didn't run, or a document
didn't load. The summary prints the generated requests per mode.

Usage:
  run.py [--rust BIN] [--python-gate group-gate.py] [--python INTERP]
         [--seed N] [--cap 5000] [--budget 300] [--min-per-phase 10] [--report-dir DIR]
         [--only suite,signin,examples,generated,documents] [--suite-limit N]
Environment defaults: GATE_RUST_BIN, GATE_PY, GATE_PY_INTERP, GATE_DIFF_SEED.
Exit 0 = the pass bar is met; 1 = a failure (see gate-diff-report.json); 2 = harness error.
"""

import argparse
import base64
import hashlib
import json
import math
import os
import random
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fixtures  # noqa: E402
import generators  # noqa: E402
import pyjson_depth  # noqa: E402
import scenarios  # noqa: E402
from fixtures import SECRETS  # noqa: E402

REPO = HERE.parent.parent
PARTS = ("suite", "signin", "examples", "generated", "documents")
# The once-per-change lines of lazily loaded files and the once-per-process
# VPN mode warning: which request first loads them depends on the decision
# path, so a differing request can load a file on one side only (module
# docstring: compared as a set, with the probes).
DEFERRED = [re.compile(p) for p in (
    r"^group-gate: \S+ (can't be read|is invalid).*: every VPN-only request is denied$",
    r"^group-gate: WARNING: the policy's VPN mode ",
    r"^group-gate: \S+ .*: no impersonation counts",
    r"^group-gate: \S+ was written more than ",
    r"^group-gate: ignoring corrupt \S+: .* \(no attribute headers\)$",
)]
# Lines of other threads: counted per gate pair (close_pair).
BACKGROUND = [re.compile(p) for p in (
    r"^group-gate: CRL (loaded from|fetch from) ",
    r"^group-gate: WARNING no list in GATE_(DELTA_)?CRL_URLS",
    r"^group-gate: WARNING cannot save the CRL order state ",
    r"^group-gate: the first-read check failed",
    r"^group-gate: opened log (write failed|prune)",
    r"^group-gate: pruned \d+ opened log",
    r"^group-gate: the CRL refresh interval",
)]
# Background lines whose count follows each gate's own refresh clock.
BACKGROUND_TIMED = [re.compile(p) for p in (
    r"^group-gate: CRL (loaded from|fetch from) ",
    r"^group-gate: WARNING cannot save the CRL order state ",
)]
PER_REQUEST = ("group_gate_requests_total", "group_gate_denials_total", "group_gate_stepups_total",
               "group_gate_policy_load_errors_total")
BACKGROUND_COUNTERS = ("group_gate_crl_fetch_failures_total", "group_gate_opened_log_failures_total")
PRESENCE_GAUGES = ("group_gate_crl_last_success_timestamp_seconds",)
SET_RE = re.compile(r"\{'(?:[^'\\]|\\.)*'(?:, '(?:[^'\\]|\\.)*')*\}")
SET_ITEM_RE = re.compile(r"'(?:[^'\\]|\\.)*'")
P5_RE = re.compile(r"(failed|can't be used) \([A-Za-z_][A-Za-z0-9_.]*: .*?\)(?=: | —|;|$)")
TB_DASHES = "-" * 40
RUST_PANIC = "group-gate: ERROR: request handler panicked ("
HTTP_DATE = re.compile(r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
                       r"\d{4} \d\d:\d\d:\d\d GMT")


# --- wire ---------------------------------------------------------------------------

def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --export (plan Task 20): the recorder of everything the Rust gate saw.
EXPORT = None


class Export:
    """`--export FILE`: every request the harness sent to the Rust gate, in
    order (the exchanges, the /metrics snapshots, the health checks), each
    with the clock it was sent at and the fixture files as they were then
    (a `file` event when one changed: kind, bytes, mtime, mode), every Rust
    gate start (its environment, paths as placeholders) and stop, the CRL
    server's lists, and for an exchange the harness compared: the Rust
    answer, Python's status and the outcome (equal / accepted, by which
    rule). group-gate/tests/diff_fixed.rs replays it on the Rust gate with
    the recorded clock and must reproduce every recorded answer."""

    TREE_FILES = ("map.conf",) + tuple(fixtures.FILE_NAMES[k] for k in fixtures.FILES)

    def __init__(self):
        self.events = []
        self.contents = {}
        self.files = {}
        self.harness = None
        self.rust_port = None
        self.subs = []
        self.rule = None

    def blob(self, data: bytes) -> str:
        key = sha(data)
        self.contents.setdefault(key, base64.b64encode(data).decode())
        return key

    def norm(self, value: str) -> str:
        for old, new in self.subs:
            value = value.replace(old, new)
        return value

    def start(self, gate):
        tree = self.harness.tree
        # The files as the gate finds them at its start (its CRL refresh
        # checks the lists against the CA files right away).
        self.scan()
        self.rust_port = gate.port
        self.subs = [(f"http://127.0.0.1:{tree.crl.port}", "{CRL}"), (str(gate.opened), "{OPENED}"),
                     (str(tree.root), "{TREE}")]
        env = {}
        for k, v in sorted(gate.env.items()):
            if k in ("PATH", "GATE_PORT") or k.startswith("PYTHON"):
                continue
            env[k] = "{STATE}" if k == "GATE_CRL_STATE_FILE" else self.norm(v)
        self.events.append({"ev": "start", "t": time.time(), "env": env})

    def stop(self):
        self.events.append({"ev": "stop", "t": time.time()})
        self.rust_port = None

    def scan(self):
        root = self.harness.tree.root
        for name in self.TREE_FILES:
            p = root / name
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                ident = ("missing",)
            else:
                if os.path.isdir(p):
                    ident = ("dir",)
                else:
                    ident = ("file", st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode & 0o7777)
            if self.files.get(name) == ident:
                continue
            self.files[name] = ident
            ev = {"ev": "file", "name": name, "kind": ident[0]}
            if ident[0] == "file":
                mode = ident[4]
                try:
                    data = p.read_bytes()
                except PermissionError:
                    # A mode-0 fixture: read it once (the mode back after;
                    # inode, mtime and size, the gates' cache key, unchanged).
                    os.chmod(p, 0o600)
                    try:
                        data = p.read_bytes()
                    finally:
                        os.chmod(p, mode)
                ev.update(sha=self.blob(data), mtime_ns=ident[2], mode=mode)
            self.events.append(ev)

    def before(self, port: int):
        if port != self.rust_port:
            return None
        self.scan()
        return time.time()

    def after(self, port: int, t, raw: bytes, data: bytes, kept_open: bool):
        if t is None or port != self.rust_port:
            return
        self.events.append({"ev": "send", "t": t, "raw": self.blob(raw), "answer_sha": sha(data),
                            "kept_open": kept_open})

    def mark(self, index: int, kind: str, label, result: str, rule, py, rs):
        # The send event of this exchange: the first after `index` (file
        # events come before it).
        ev = next(e for e in self.events[index:] if e["ev"] == "send")
        assert "exchange" not in ev, ev
        ev["exchange"] = {
            "kind": kind, "label": label, "result": result, "rule": rule,
            "python_status": py.status, "python_body": sha(py.body),
            "rust": {"status": rs.status, "reason": rs.reason, "headers": [list(h) for h in rs.headers],
                     "body": self.blob(rs.body), "kept_open": rs.kept_open},
        }

    def write(self, path: str, h):
        doc = {
            "about": "group-gate/tests/diff_fixed.rs: tests/gate_diff/run.py --export (plan Task 20)",
            "seed": h.args.seed, "passed": h.passed(), "counts": dict(h.counts),
            "accepted": dict(h.accepted_counts), "python": sys.version.split()[0],
            "rust_sha256": sha(Path(h.rs_cmd[0]).read_bytes()) if Path(h.rs_cmd[0]).is_file() else None,
            "crl": {f"/{k}": self.blob(v) for k, v in h.tree.pki.crl.items()},
            "events": self.events, "contents": self.contents,
        }
        Path(path).write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


def send(port: int, raw: bytes, timeout: float = 10.0):
    """(answer bytes, kept_open): the whole answer up to the server's close."""
    t = EXPORT.before(port) if EXPORT is not None else None
    out, kept_open = _send(port, raw, timeout)
    if EXPORT is not None:
        EXPORT.after(port, t, raw, out, kept_open)
    return out, kept_open


def _send(port: int, raw: bytes, timeout: float):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    out, kept_open = b"", False
    try:
        try:
            s.sendall(raw)
        except OSError:
            pass
        while True:
            try:
                d = s.recv(65536)
            except (ConnectionResetError, BrokenPipeError):
                break
            except socket.timeout:
                kept_open = True
                break
            if not d:
                break
            out += d
    finally:
        s.close()
    return out, kept_open


VERSIONS = ("HTTP/1.0", "HTTP/1.1")


class Answer:
    """One answer as bytes on the wire. `status` is the final status (int),
    "closed" (nothing came back), or "garbage" with `problem` set: anything
    a strict reader can't take as one final HTTP/1.x answer (module
    docstring). A Rust garbage answer is its own failure, never a deny."""

    def __init__(self, data: bytes, kept_open: bool = False, head: bool = False):
        self.raw = data
        self.kept_open = kept_open
        self.version = self.reason = None
        self.headers = []
        self.body = b""
        self.problem = None
        if not data:
            self.status = "closed"
            return
        hd, sep, body = data.partition(b"\r\n\r\n")
        lines = hd.split(b"\r\n")
        first = lines[0].split(b" ", 2)
        bare = hd.replace(b"\r\n", b"")
        if not sep:
            self.problem = "no CRLF CRLF after the head"
        elif b"\n" in bare or b"\r" in bare:
            self.problem = "a bare LF / CR in the head"
        elif len(first) < 2 or first[0].decode("latin-1") not in VERSIONS or not re.fullmatch(rb"\d{3}", first[1]):
            self.problem = "status line"
        elif int(first[1]) < 200:
            self.problem = f"interim {int(first[1])} answer"
        elif any(b":" not in line for line in lines[1:]):
            self.problem = "a header line without a colon"
        if not self.problem:
            self.version = first[0].decode("latin-1")
            self.status = int(first[1])
            self.reason = first[2].decode("latin-1") if len(first) > 2 else ""
            for line in lines[1:]:
                k, _, v = line.partition(b":")
                self.headers.append((k.decode("latin-1"), (v[1:] if v.startswith(b" ") else v).decode("latin-1")))
            self.body = body
            self.problem = self._length_problem(head)
        if self.problem:
            self.status = "garbage"
            self.version = self.reason = None
            self.headers = []
            self.body = data

    def _length_problem(self, head: bool):
        lengths = self.header("content-length")
        if self.header("transfer-encoding"):
            return "Transfer-Encoding"
        if len(lengths) > 1:
            return "more than one Content-Length"
        if lengths:
            if not re.fullmatch(r"[0-9]+", lengths[0].strip(" \t")):
                return "Content-Length not a number"
            n = int(lengths[0].strip(" \t"))
            if head and not self.body:
                return None
            if n != len(self.body):
                return f"Content-Length {n} with a {len(self.body)}-byte body"
        elif self.kept_open:
            return "no Content-Length and the connection kept open"
        return None

    @property
    def allow(self) -> bool:
        return isinstance(self.status, int) and 200 <= self.status < 300

    def header(self, name):
        return [v for k, v in self.headers if k.lower() == name]

    def summary(self) -> dict:
        return {"status": self.status, "reason": self.reason, "problem": self.problem,
                "headers": [[k, sha(v.encode("latin-1"))] for k, v in self.headers],
                "body_sha256": sha(self.body), "body_len": len(self.body)}


def minute_guard():
    """Never send across a whole minute: every impersonation `until` the
    fixtures write is on one (fixtures.on_minute), so the banner's minute
    count can't step between the Python and the Rust answer."""
    r = time.time() % 60
    if r > 59.7:
        time.sleep(60.05 - r)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def r7_dropped(name: str, value: str) -> bool:
    """R7's framing headers, only with the values a gate legitimately sends."""
    v = value.strip(" \t")
    if name == "connection":
        return v.lower() in ("close", "keep-alive")
    if name == "keep-alive":
        return re.fullmatch(r"timeout=\d+(, ?max=\d+)?", v) is not None
    if name == "date":
        return HTTP_DATE.fullmatch(v) is not None
    if name == "server":
        return re.fullmatch(r"BaseHTTP(/[0-9.]+)? Python/[0-9A-Za-z.+]+", v) is not None
    return False


def comparable(py: Answer, rs: Answer, mviews=None, head: bool = False):
    """Both answers with the framing differences removed (module docstring);
    `mviews` = both /metrics bodies as metrics_view gives them."""
    def one(a, other, view):
        if not isinstance(a.status, int):
            return (a.status, a.body if a.status == "garbage" else b"")
        hs = []
        for k, v in a.headers:
            kl = k.lower()
            if r7_dropped(kl, v):
                continue
            if kl == "content-length":
                if not other.header("content-length") and v == str(len(a.body)):
                    continue
                if view is not None or (head and not a.body and not other.body):
                    continue
            hs.append((kl, v))
        # Names case-insensitive (hyper title-cases: X-Stepup-Url) and the
        # order of differently named headers free; same-named ones keep theirs.
        hs.sort(key=lambda h: h[0])
        body = view if view is not None else a.body
        reason = None if a.status == 501 else a.reason
        return (a.status, reason, hs, body)
    vp, vr = mviews or (None, None)
    return one(py, rs, vp), one(rs, py, vr)


# --- metrics --------------------------------------------------------------------------

def family(series: str) -> str:
    return series.split("{")[0]


def parse_metrics(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.rpartition(" ")
        if name.startswith("group_gate_panics_total"):
            continue
        out[name] = value
    return out


def _num(v) -> str:
    v = float(v)
    return str(int(v)) if v.is_integer() else repr(v)


def metrics_view(body: bytes, moff: Counter, absorbed=frozenset()) -> bytes:
    """A /metrics answer for comparison: HELP / TYPE lines as they are, the
    per-request series net of the deltas of this gate's differing requests
    (`moff`; a series either gate's differing requests moved — `absorbed` —
    is dropped at a net 0 on both sides alike), background counters by
    name, `crl_last_success` by presence, other gauges by value."""
    out = []
    for line in body.decode("utf-8", "replace").splitlines():
        if "group_gate_panics_total" in line:
            continue
        if not line or line.startswith("#"):
            out.append(line)
            continue
        name, _, value = line.rpartition(" ")
        fam = family(name)
        try:
            float(value)
        except ValueError:
            out.append(line)
            continue
        if fam in PER_REQUEST:
            v = float(value) - moff.get(name, 0)
            if v == 0 and name in absorbed:
                continue
            out.append(f"{name} {_num(v)}")
        elif fam in BACKGROUND_COUNTERS:
            out.append(f"{name} <background>")
        elif fam in PRESENCE_GAUGES:
            out.append(f"{name} <present>")
        else:
            out.append(line)
    return "\n".join(out).encode()


def per_request_delta(before: dict, after: dict) -> dict:
    out = {}
    for k, v in after.items():
        if family(k) not in PER_REQUEST:
            continue
        try:
            d = float(v) - float(before.get(k, "0"))
        except ValueError:
            d = v
        if d:
            out[k] = d
    return out


def within(a: float, b: float) -> bool:
    return abs(a - b) <= max(2, 0.1 * max(a, b))


# --- processes -------------------------------------------------------------------------

class Gate:
    """One gate process; its stdout + stderr as lines (a Python traceback block
    collapsed into one marker line)."""

    def __init__(self, side, cmd, env, opened):
        self.side, self.cmd, self.env, self.opened = side, cmd, dict(env), opened
        self.port = None
        self.proc = None
        self.lines = []
        self.raw_lines = []
        self.cursor = 0
        self.lock = threading.Lock()

    def start(self):
        self.port = free_port()
        self.env["GATE_PORT"] = str(self.port)
        self.env["GATE_OPENED_DIR"] = str(self.opened)
        # Each gate's own CRL order state (the default /data/crl-order.json
        # isn't writable here), fresh per start.
        self.env.setdefault("GATE_CRL_STATE_FILE", f"{self.opened}.crl-order-{self.port}.json")
        if EXPORT is not None and self.side == "rust":
            EXPORT.start(self)
        self.proc = subprocess.Popen(self.cmd, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        tb = None
        for raw in iter(self.proc.stdout.readline, b""):
            line = raw.rstrip(b"\r\n").decode("utf-8", "backslashreplace")
            with self.lock:
                self.raw_lines.append(line)
            if tb is None and line == TB_DASHES:
                tb = []
                continue
            if tb is not None:
                if line == TB_DASHES:
                    last = next((x for x in reversed(tb) if x and not x.startswith(" ")), "")
                    line = f"<python traceback: {last.split(':')[0]}>"
                    tb = None
                else:
                    tb.append(line)
                    continue
            with self.lock:
                self.lines.append(line)

    def take(self):
        with self.lock:
            out = self.lines[self.cursor:]
            self.cursor = len(self.lines)
        return out

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait_healthy(self, timeout=20.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if not self.alive():
                return False
            try:
                a = Answer(*send(self.port, b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n", timeout=2))
                if a.status == 200:
                    return True
            except OSError:
                pass
            time.sleep(0.05)
        return False

    def stop(self):
        if self.proc is None:
            return
        if EXPORT is not None and self.side == "rust" and EXPORT.rust_port == self.port:
            EXPORT.stop()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        if self.proc.stdout:
            self.proc.stdout.close()


class Pair:
    def __init__(self, harness, label, env):
        self.label = label
        self.py = Gate("python", harness.py_cmd, env, harness.tree.opened["python"])
        self.rs = Gate("rust", harness.rs_cmd, env, harness.tree.opened["rust"])

    def start(self):
        self.py.start()
        self.rs.start()
        ok_py, ok_rs = self.py.wait_healthy(), self.rs.wait_healthy()
        time.sleep(0.3)
        return ok_py, ok_rs

    def stop(self):
        self.py.stop()
        self.rs.stop()


# --- normalisation ----------------------------------------------------------------------

def _sort_set(m):
    items = sorted(SET_ITEM_RE.findall(m.group(0)))
    return "{" + ", ".join(items) + "}"


def normalise_line(line: str, gate: Gate) -> str:
    line = SET_RE.sub(_sort_set, line)
    line = P5_RE.sub(r"\1 (<error>)", line)
    if gate.port is not None:
        line = line.replace(f"listening on :{gate.port},", "listening on :{PORT},")
    return line.replace(str(gate.opened), "{OPENED}")


# pyjson::refusal_note: a document json.loads reads, or (fix round 2, N1) one
# it refuses after nesting past 127.
PYJSON_NOTE = (r"(?:json\.loads accepts it, this gate does not"
               r"|json\.loads refuses it too, past its own depth limit with RecursionError)")
PYJSON_LINE = re.compile(r"^group-gate: (\S+) is invalid \([^()]*: " + PYJSON_NOTE + r"\): "
                         r"(every VPN-only request is denied|no impersonation counts .*)$")
FILE_LINE = re.compile(r"^group-gate: (\S+) (?:is invalid|can't be read) ")


CORRUPT_LINE = re.compile(r"^group-gate: ignoring corrupt (\S+): .* \(no attribute headers\)$")


def deferred_pyjson(python_only, rust_only, refused_paths) -> bool:
    """Every Rust-only line is its pyjson refusal of a file whose content now
    is one pyjson refuses (`refused_paths`), and every Python-only line is
    Python's own refusal of one of those files, or Python's "ignoring
    corrupt" line for such an attributes file (Rust refused that file with
    a request line of its own and denies what needs it: pyjson_document)."""
    files = set()
    for line in rust_only:
        m = PYJSON_LINE.match(line)
        if not m or m.group(1) not in refused_paths:
            return False
        files.add(m.group(1))
    for line in python_only:
        m = FILE_LINE.match(line)
        if m and m.group(1) in files:
            continue
        m = CORRUPT_LINE.match(line)
        if m and m.group(1) in refused_paths:
            continue
        return False
    return bool(rust_only or python_only)


def split_lines(lines, gate):
    """(request lines, background lines, once-per-change lines), normalised."""
    fg, bg, dq = [], [], []
    for line in lines:
        n = normalise_line(line, gate)
        if any(p.search(line) for p in DEFERRED):
            dq.append(n)
        elif any(p.search(line) for p in BACKGROUND):
            bg.append(n)
        else:
            fg.append(n)
    return fg, bg, dq


# --- accepted cases and class rules -----------------------------------------------------

TOKEN_CHARS = set(b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def head_of(raw: bytes) -> bytes:
    for sep in (b"\r\n\r\n", b"\n\n"):
        i = raw.find(sep)
        if i >= 0:
            return raw[:i]
    return raw


def head_lines(raw: bytes):
    return [line[:-1] if line.endswith(b"\r") else line for line in head_of(raw).split(b"\n")]


def header_fields(raw: bytes):
    out = []
    for line in head_lines(raw)[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            out.append((name, value.strip(b" \t")))
    return out


def request_hosts(raw: bytes) -> set:
    """The X-Forwarded-Host values of a request as an opened-log line could
    hold them (lowercase, with and without a port)."""
    out = set()
    for n, v in header_fields(raw):
        if n.strip().lower() == b"x-forwarded-host":
            h = v.decode("latin-1").strip().lower()
            out |= {h, h.rsplit(":", 1)[0], h.rstrip(".")}
    return out


def request_sessions(raw: bytes) -> set:
    """The opened-log sessions a request could get (group-gate.py
    `log_session_id`: the token's sid, else <user>@<auth_time>)."""
    out = set()
    users = [v.decode("latin-1").lower() for n, v in header_fields(raw)
             if n.strip().lower() == b"x-auth-request-preferred-username"]
    for seg in _token_segments(raw):
        try:
            claims = json.loads(seg)
        except (ValueError, UnicodeDecodeError, RecursionError):
            continue
        if not isinstance(claims, dict):
            continue
        sid = claims.get("sid")
        if isinstance(sid, str) and sid.strip():
            out.add(sid.strip())
        if type(claims.get("auth_time")) is int:
            out |= {f"{u}@{claims['auth_time']}" for u in users}
    return out


def malformed_head_reasons(raw: bytes):
    """Why hyper refuses this head where Python's http.server serves it
    (PORTING.md "Deny-side classes of the server")."""
    reasons = []
    lines = head_lines(raw)
    m = re.fullmatch(rb"(\S+) (\S+) HTTP/(\d)\.(\d)", lines[0])
    if not m:
        reasons.append("request line")
    else:
        method, target, major, minor = m.groups()
        if not set(method) <= TOKEN_CHARS:
            reasons.append("method not a token")
        if (major, minor) not in ((b"1", b"0"), (b"1", b"1")):
            reasons.append("HTTP version")
        if not (target.startswith(b"/") or target.startswith(b"http://")):
            reasons.append("origin-less target")
        if any(b > 0x7e or b < 0x21 for b in target):
            reasons.append("target byte")
    for line in lines[1:]:
        if line[:1] in (b" ", b"\t"):
            reasons.append("obs-fold")
            continue
        name, sep, value = line.partition(b":")
        if not sep or not name or not set(name) <= TOKEN_CHARS:
            reasons.append("header name")
        if any((b < 0x20 and b != 0x09) or b == 0x7f for b in value):
            reasons.append("control byte in a value")
    return reasons


# The Rust gate's pyjson nesting limit (group-gate/src/pyjson.rs MAX_DEPTH).
RUST_MAX_DEPTH = 127


def pyjson_refused(data: bytes) -> bool:
    """json.loads accepts it, but it holds what the Rust gate's pyjson refuses
    (NaN / ±Infinity, a lone surrogate, nesting deeper than 127 — PORTING.md
    "the pyjson class"), duplicates included; or json.loads refuses it after
    nesting deeper than 127, which pyjson refuses as too deep instead of with
    Python's text (fix round 2, N1: `pyjson_depth`)."""
    flag = []

    def const(_):
        flag.append("const")
        return None

    def pairs(items):
        for k, v in items:
            if _has_surrogate(k) or (isinstance(v, str) and _has_surrogate(v)):
                flag.append("surrogate")
        return dict(items)

    try:
        doc = json.loads(data, parse_constant=const, object_pairs_hook=pairs)
    except RecursionError:
        return True  # deeper than this interpreter reads: both refuse, Rust with its own text
    except UnicodeDecodeError:
        return False
    except ValueError:
        return pyjson_depth.refused(data)
    try:
        if _walk_strings(doc) or _depth(doc) > RUST_MAX_DEPTH:
            flag.append("x")
    except RecursionError:
        return True
    return bool(flag)


def _has_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _walk_strings(o) -> bool:
    if isinstance(o, str):
        return _has_surrogate(o)
    if isinstance(o, list):
        return any(_walk_strings(x) for x in o)
    if isinstance(o, dict):
        return any(_has_surrogate(k) or _walk_strings(v) for k, v in o.items())
    return False


def _depth(o, d=0) -> int:
    if isinstance(o, list):
        return max([_depth(x, d + 1) for x in o] + [d + 1])
    if isinstance(o, dict):
        return max([_depth(x, d + 1) for x in o.values()] + [d + 1])
    return d


def _token_segments(raw: bytes):
    for name, value in header_fields(raw):
        if name.lower() == b"x-forwarded-access-token":
            parts = value.split(b".")
            for seg in parts[:2]:
                try:
                    yield base64.urlsafe_b64decode(seg + b"=" * (-len(seg) % 4))
                except (ValueError, base64.binascii.Error):
                    continue


def _impersonated(raw: bytes) -> bool:
    """The access token's payload names act or pc_imp (an impersonated request)."""
    for seg in _token_segments(raw):
        try:
            claims = json.loads(seg)
        except (ValueError, UnicodeDecodeError, RecursionError):
            continue
        if isinstance(claims, dict) and ("act" in claims or "pc_imp" in claims):
            return True
    return False


def _rust_log(c, pattern) -> bool:
    return any(re.search(pattern, x) for x in c["rs_logs"])


def _usernames(c):
    return [v for n, v in header_fields(c["raw"]) if n.lower() == b"x-auth-request-preferred-username"]


def p_duplicate_username(c):
    return len(_usernames(c)) > 1 and c["rs"].status == 403 and _rust_log(
        c, r"^group-gate: DENIED host=.* reason=more than one X-Auth-Request-Preferred-Username$")


def p_non_utf8_username(c):
    names = _usernames(c)
    if len(names) != 1:
        return False
    try:
        names[0].decode("utf-8")
        return False
    except UnicodeDecodeError:
        pass
    return c["rs"].status == 403 and _rust_log(
        c, r"^group-gate: DENIED host=.* reason=X-Auth-Request-Preferred-Username is not UTF-8$")


def p_malformed_head(c):
    return bool(malformed_head_reasons(c["raw"]))


def p_oversized_head(c):
    return len(header_fields(c["raw"])) > 100 or len(head_of(c["raw"])) > 65536


def p_python_exception(c):
    return any(x.startswith("<python traceback: ") for x in c["py_logs"])


def p_rust_internal(c):
    return c["rs"].status == 500 and c["rs"].body == b"internal error\n" and any(
        x.startswith(RUST_PANIC) for x in c["rs_logs"])


def p_pyjson_document(c):
    """A fixture file json.loads reads and pyjson refuses, and Rust's deny is
    that file's: its own reason in Rust's log line for this request."""
    files = c["files"]

    def refused(kind):
        return isinstance(files.get(kind), bytes) and pyjson_refused(files[kind])

    if c["rs"].status != 403:
        return False
    if refused("policy") and _rust_log(
            c, r"reason=malformed policy: cannot read policy file: .*\(" + PYJSON_NOTE + r"\)$"):
        return True
    if refused("attributes") and _rust_log(c, r" reason=user attributes unreadable \(every signed-in request is denied\)$"):
        return True
    if refused("vpn") and _rust_log(c, r"^group-gate: DENIED .* reason=vpn_no_doc$"):
        return True
    return refused("impersonation") and _impersonated(c["raw"]) and _rust_log(
        c, r"^group-gate: DENIED .* reason=impersonation_ended \(")


def p_claims_unreadable(c):
    return any(pyjson_refused(seg) for seg in _token_segments(c["raw"])) and _rust_log(
        c, r"reason=access token claims unreadable$")


PREDICATES = {
    "duplicate_username": p_duplicate_username,
    "non_utf8_username": p_non_utf8_username,
    "malformed_head": p_malformed_head,
    "oversized_head": p_oversized_head,
    "python_exception": p_python_exception,
    "rust_internal": p_rust_internal,
    "pyjson_document": p_pyjson_document,
    "claims_unreadable": p_claims_unreadable,
}


class HarnessError(Exception):
    pass


class Accepted:
    """accepted/classes.json (rules) and accepted/<sha256>.json (pinned cases)."""

    def __init__(self, directory: Path):
        self.dir = directory
        self.rules = []
        self.pinned = {}
        rules_file = directory / "classes.json"
        if rules_file.exists():
            doc = json.loads(rules_file.read_text(encoding="utf-8"))
            for r in doc["rules"]:
                self._check_rule(r)
                self.rules.append(r)
        for f in sorted(directory.glob("*.json")):
            if f.name == "classes.json":
                continue
            case = json.loads(f.read_text(encoding="utf-8"))
            if f.stem != case.get("sha256"):
                raise HarnessError(f"{f.name}: the file name is not its case's sha256")
            for side in ("python", "rust"):
                if not {"status", "body_sha256"} <= set(case.get(side, {})):
                    raise HarnessError(f"{f.name}: {side} needs status and body_sha256")
            if not _deny_status(case["rust"]["status"]) or not _deny_status(case["python"]["status"]):
                raise HarnessError(f"{f.name}: a pinned case holds deny answers only (pass bar B)")
            if not case.get("reason"):
                raise HarnessError(f"{f.name}: no reason")
            self.pinned[f.stem] = case

    @staticmethod
    def _check_rule(r):
        rid = r.get("id")
        for key in ("id", "porting", "reason", "predicates", "rust_status", "python_status"):
            if key not in r:
                raise HarnessError(f"rule {rid}: missing {key}")
        bad = [p for p in r["predicates"] if p not in PREDICATES]
        if bad or not r["predicates"]:
            raise HarnessError(f"rule {rid}: unknown predicates {bad}")
        rust = r["rust_status"]
        if rust != "any-deny" and (not isinstance(rust, list) or not rust or not all(_deny_status(s) for s in rust)):
            raise HarnessError(f"rule {rid}: rust_status must be 'any-deny' or non-2xx statuses (never an allow)")
        py = r["python_status"]
        if py != "any" and not isinstance(py, list):
            raise HarnessError(f"rule {rid}: python_status must be 'any' or a list")
        if (py == "any" or any(isinstance(s, int) and 200 <= s < 300 for s in py)) and not r.get("ruling"):
            raise HarnessError(f"rule {rid}: Python may allow here: a user ruling is required (`ruling`)")

    def rule_for(self, c):
        for r in self.rules:
            if r["rust_status"] != "any-deny" and c["rs"].status not in r["rust_status"]:
                continue
            if r["python_status"] != "any" and c["py"].status not in r["python_status"]:
                continue
            if all(PREDICATES[p](c) for p in r["predicates"]):
                return r
        return None


def _deny_status(s) -> bool:
    """A deny: a non-2xx status or a closed connection. Never "garbage"
    (an answer Traefik might read as an allow)."""
    return s == "closed" or (isinstance(s, int) and not 200 <= s < 300)


# --- the run ---------------------------------------------------------------------------------

def secret_kind(hit: str) -> str:
    """What leaked, never the secret itself (the report is scanned too)."""
    return "a token / credential marker" if hit.startswith(fixtures.SECRET_PREFIX) else "a certificate slice"


def redact_line(line: str) -> str:
    return "<redacted: the line held a secret>" if SECRETS.find(line) else line


def request_summary(raw: bytes) -> dict:
    lines = head_lines(raw)
    first = lines[0].decode("latin-1")
    if SECRETS.find(first) or "?" in first:
        first = "<request line sha256 " + sha(lines[0])[:16] + ">"
    return {"request_line": first,
            "headers": [[n.decode("latin-1"), sha(v)[:16]] for n, v in header_fields(raw)],
            "head_len": len(head_of(raw)), "raw_sha256": sha(raw)}


def canonical_sha(phase: str, canonical: bytes) -> str:
    """The pinned-case key: the phase and the request with the run-specific
    secret markers folded (they are numbered per run)."""
    folded = re.sub(rb"GDSECRET\d{4}", b"GDSECRET", canonical)
    return sha(phase.encode() + b"\0" + folded)


def opened_key(line: str):
    try:
        e = json.loads(line)
        return (e.get("session"), e.get("host"))
    except (ValueError, AttributeError):
        return None


class Harness:
    def __init__(self, args):
        self.args = args
        self.t0 = time.monotonic()
        self.deadline = float("inf")  # set when the generated part starts (run)
        # N2: generated requests per "mode/phase", each mode's per-phase target
        # and raw count (check_coverage).
        self.coverage, self.coverage_target, self.coverage_raws = {}, {}, {}
        self.now = time.time()
        self.tmp = Path(tempfile.mkdtemp(prefix="gate-diff-"))
        self.report_dir = Path(args.report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.accepted = Accepted(Path(args.accepted))
        self.py_cmd = [args.python, "-I", "-u", "-B", args.python_gate]
        self.rs_cmd = json.loads(args.rust_cmd) if args.rust_cmd else [args.rust]
        self.tree = fixtures.Tree(self.tmp / "tree", args.python, self.now)
        self.tree.write_base(self.now)
        self.pair = None
        self.pair_key = None
        self.pair_opened = [{}, {}]
        self.counts = Counter()
        self.accepted_counts = Counter()
        self.failures = []
        self.candidates = []
        self.phases = []
        self.phase = None
        self.seg = None
        self.pool = None
        self.probing = False
        self.prev_rs_allow = False
        self.py_only = {"hosts": set(), "sessions": set()}
        self.last_mviews = None
        self.msnap = [{}, {}]
        self.moff = {"python": Counter(), "rust": Counter()}
        self.bgc = {"python": Counter(), "rust": Counter()}
        self.gates_seen = []
        self.notes = []

    # pairs
    def use_pair(self, key, env_kw=None, force=False):
        if self.pair is not None and self.pair_key == key and not force:
            return self.pair
        self.end_phase()
        self.close_pair()
        env = self.tree.env(**(env_kw or {}))
        self.pair = Pair(self, key, env)
        self.pair_key = key
        ok_py, ok_rs = self.pair.start()
        self.pair_opened = self.opened_offsets(settle=True)
        self.prev_rs_allow = False
        # Sessions / hosts of this pair's requests Python allowed and Rust
        # denied: the only Python-only opened lines that can pass.
        self.py_only = {"hosts": set(), "sessions": set()}
        self.gates_seen += [self.pair.py, self.pair.rs]
        self.counts["pairs"] += 1
        sp, bp, dp = split_lines(self.pair.py.take(), self.pair.py)
        sr, br, dr = split_lines(self.pair.rs.take(), self.pair.rs)
        self.bgc = {"python": Counter(bp), "rust": Counter(br)}
        if (ok_py, ok_rs) != (True, True) or sp != sr or set(dp) != set(dr):
            self.fail("startup", {"pair": key, "python_started": ok_py, "rust_started": ok_rs,
                                  "python_lines": [redact_line(x) for x in sp + sorted(set(dp))],
                                  "rust_lines": [redact_line(x) for x in sr + sorted(set(dr))]})
            if not (ok_py and ok_rs):
                raise HarnessError(f"pair {key}: a gate did not start (python {ok_py}, rust {ok_rs})")
        self.moff = {"python": Counter(), "rust": Counter()}
        self.msnap = self.metrics_snapshot()
        return self.pair

    def close_pair(self):
        """The pair's background lines, counted (module docstring), and the
        request lines nothing took."""
        if self.pair is None:
            return
        time.sleep(0.05)
        fp, bp, dp = split_lines(self.pair.py.take(), self.pair.py)
        fr, br, dr = split_lines(self.pair.rs.take(), self.pair.rs)
        self.bgc["python"].update(bp)
        self.bgc["rust"].update(br)
        if fp != fr or set(dp) != set(dr):
            self.fail("trailing_lines", {"pair": self.pair_key,
                                         "python": [redact_line(x) for x in fp + dp][:20],
                                         "rust": [redact_line(x) for x in fr + dr][:20]})
        cp, cr = self.bgc["python"], self.bgc["rust"]
        bad = []
        for line in sorted(set(cp) | set(cr)):
            a, b = cp[line], cr[line]
            if any(p.search(line) for p in BACKGROUND_TIMED):
                ok = a > 0 and b > 0 and within(a, b)
            else:
                ok = a == b
            if not ok:
                bad.append([redact_line(line), a, b])
        if bad:
            self.fail("background_lines", {"pair": self.pair_key, "lines": bad[:20]})
        self.pair.stop()
        self.pair = None

    def stop(self):
        self.end_phase()
        self.close_pair()

    # phases
    # A phase is cut into segments of SEGMENT requests; the opened-log lines
    # of each segment are compared (close_segment).
    SEGMENT = 16

    def begin_phase(self, name):
        self.end_phase()
        self.phase = {"name": f"{self.pair_key}/{name}", "requests": 0, "differences": 0, "segments": 0}
        self.open_segment()

    def open_segment(self, offsets=None):
        self.seg = {"opened": offsets or self.opened_offsets(settle=True), "n": 0}

    def count_in_segment(self, differed: bool):
        if self.phase is None:
            return
        self.phase["requests"] += 1
        self.seg["n"] += 1
        if differed:
            self.phase["differences"] += 1
        if self.seg["n"] >= self.SEGMENT:
            self.open_segment(self.close_segment())

    def close_segment(self):
        """Compare the segment's opened-log lines; the end offsets."""
        seg, ph = self.seg, self.phase
        end = self.opened_offsets(settle=True)
        if seg is None or seg["n"] == 0:
            return end
        ph["segments"] += 1
        op = self.opened_lines("python", seg["opened"][0], end[0])
        orl = self.opened_lines("rust", seg["opened"][1], end[1])
        if op == orl:
            return end
        py_before = Counter(opened_key(x) for x in self.opened_lines("python", self.pair_opened[0], seg["opened"][0]).elements())
        rs_before = Counter(opened_key(x) for x in self.opened_lines("rust", self.pair_opened[1], seg["opened"][1]).elements())
        rs_all = Counter(opened_key(x) for x in self.opened_lines("rust", self.pair_opened[1], end[1]).elements())
        py_seg = Counter(opened_key(x) for x in op.elements())
        bad_p, bad_r = [], []
        for line, n in (op - orl).items():
            k = opened_key(line)
            if (k is not None and n == 1 and (k[0] in self.py_only["sessions"] or k[1] in self.py_only["hosts"])
                    and not py_before[k] and not rs_before[k]):
                self.counts["opened_python_only_accepted"] += 1
                continue
            bad_p += [line] * n
        for line, n in (orl - op).items():
            k = opened_key(line)
            if (k is not None and n == 1 and (py_before[k] or py_seg[k]) and not rs_before[k]
                    and rs_all[k] == 1):
                self.counts["opened_carried"] += 1
                continue
            bad_r += [line] * n
        if bad_p or bad_r:
            self.fail("opened_log", {"phase": ph["name"], "python_only": [redact_line(x) for x in bad_p][:10],
                                     "rust_only": [redact_line(x) for x in bad_r][:10],
                                     "python_allowed_rust_denied": len(self.py_only["sessions"])})
        return end

    def end_phase(self):
        ph = self.phase
        if ph is None or self.pair is None:
            self.phase = None
            return
        # The fixed probes: every lazy file loaded on both sides before the
        # phase's files change (their once-per-change lines compared).
        self.run_probes()
        self.close_segment()
        self.background_counters(ph["name"])
        self.phase = None
        self.seg = None
        self.counts["segments"] += ph["segments"]
        self.phases.append({k: ph[k] for k in ("name", "requests", "differences", "segments")})

    def background_counters(self, where):
        for wait in (0, 0.05, 0.2, 0.6):
            time.sleep(wait)
            snap = self.metrics_snapshot()
            bad = []
            for name in sorted(set(snap[0]) | set(snap[1])):
                fam = family(name)
                if fam not in BACKGROUND_COUNTERS:
                    continue
                a, b = float(snap[0].get(name, 0)), float(snap[1].get(name, 0))
                ok = a == b if fam == "group_gate_opened_log_failures_total" else within(a, b)
                if not ok:
                    bad.append([name, a, b])
            self.msnap = snap
            if not bad:
                return
        self.fail("metrics", {"phase": where, "background": bad})

    def metrics_snapshot(self):
        out = []
        for g in (self.pair.py, self.pair.rs):
            a = Answer(*send(g.port, b"GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n"))
            text = a.body.decode("utf-8", "replace")
            hit = SECRETS.find(text)
            if hit:
                self.fail("secret", {"where": f"{g.side} /metrics", "secret": secret_kind(hit)})
            out.append(parse_metrics(text))
        return out

    def metrics_step(self, equal: bool, ctx: dict):
        """The snapshot after a request: per-request deltas equal on an equal
        request; a differing request's deltas go into moff."""
        waits = (0, 0.02, 0.1, 0.3) if equal else (0.005, 0.02, 0.05)
        prev = None
        for w in waits:
            time.sleep(w)
            snap = self.metrics_snapshot()
            dp = per_request_delta(self.msnap[0], snap[0])
            dr = per_request_delta(self.msnap[1], snap[1])
            if equal and dp == dr:
                break
            if not equal and prev == (dp, dr):
                break
            prev = (dp, dr)
        if equal and dp != dr:
            keys = sorted(set(dp) | set(dr))
            self.fail("metrics", dict(ctx, series=[[k, dp.get(k), dr.get(k)] for k in keys
                                                   if dp.get(k) != dr.get(k)][:40]))
        if not equal or dp != dr:
            self.moff["python"].update(dp)
            self.moff["rust"].update(dr)
        self.msnap = snap

    def side_offsets(self, side, settle=False):
        d = self.tree.opened[side]

        def read():
            return {f.name: f.stat().st_size for f in d.iterdir() if f.is_file()}
        now = read()
        for _ in range(100 if settle else 0):
            time.sleep(0.01)
            again = read()
            if again == now:
                break
            now = again
        return now

    def opened_offsets(self, settle=False):
        """Per gate: {day file: size} of its opened-log directory now (with
        `settle`: once two readings 10 ms apart agree, at most ~1 s)."""
        return [self.side_offsets("python", settle), self.side_offsets("rust", settle)]

    def opened_lines(self, side, offsets: dict, until: dict = None):
        """The opened-log lines written since `offsets` (up to `until`; whole
        lines only), the time removed."""
        new = b""
        d = self.tree.opened[side]
        for f in sorted(d.iterdir()):
            if not f.is_file():
                continue
            with open(f, "rb") as fh:
                start = offsets.get(f.name, 0)
                fh.seek(start)
                chunk = fh.read() if until is None else fh.read(max(0, until.get(f.name, 0) - start))
            new += chunk[: chunk.rfind(b"\n") + 1]
        out = Counter()
        for line in new.splitlines():
            try:
                entry = json.loads(line)
                entry.pop("time", None)
                out[json.dumps(entry, sort_keys=True)] += 1
            except ValueError:
                out[line.decode("utf-8", "replace")] += 1
        return out

    def refused_paths(self) -> set:
        return {str(self.tree.path(k)) for k in ("policy", "attributes", "vpn", "impersonation")
                if isinstance(self.tree.files.get(k), bytes) and pyjson_refused(self.tree.files[k])}

    def compare_deferred(self, py, rs, where):
        """Once-per-change lines of one request or one pool, as sets."""
        py, rs = set(py), set(rs)
        if py == rs:
            return
        refused = self.refused_paths()
        if str(self.tree.path("policy")) in refused and rs <= py:
            # A policy file pyjson refuses: Rust denies every request before
            # it loads any lazy file (pyjson_document), so only Python
            # prints their once-per-change lines.
            self.accepted_counts["pyjson-document-policy-lines"] += 1
            return
        if deferred_pyjson(py - rs, rs - py, refused):
            # the pyjson-document class on a file's own line: Rust refused a
            # document json.loads reads (both fail closed: the lines say
            # every VPN-only request is denied / no impersonation counts)
            self.accepted_counts["pyjson-document-line"] += 1
            return
        self.fail("deferred_lines", dict(where, python_only=sorted(redact_line(x) for x in py - rs)[:20],
                                         rust_only=sorted(redact_line(x) for x in rs - py)[:20]))

    def request_lines(self):
        pair = self.pair
        fp, bp, dp = split_lines(pair.py.take(), pair.py)
        fr, br, dr = split_lines(pair.rs.take(), pair.rs)
        delay = 0.005
        while (fp != fr or set(dp) != set(dr)) and delay < 0.5:
            time.sleep(delay)
            delay *= 2
            for g, f, b, q in ((pair.py, fp, bp, dp), (pair.rs, fr, br, dr)):
                a, bb, qq = split_lines(g.take(), g)
                f += a
                b += bb
                q += qq
        self.bgc["python"].update(bp)
        self.bgc["rust"].update(br)
        return fp, fr, dp, dr

    # The token headers group-gate echoes unchanged on an allow
    # (group-gate.py TOKEN_HEADERS: authResponseHeaders hand them to the app).
    ECHOED = ("authorization", "x-forwarded-access-token")

    def scan_answer(self, side, a: Answer, raw: bytes, ctx):
        """The answer's secrets, but the request's own token headers echoed
        unchanged in the head (`ECHOED`; also on Python's obs-fold answers,
        which are garbage), and markers the client's own page carries (the
        request line, X-Forwarded-Uri / -Host: a step-up URL names the
        page). A token anywhere else — another header, the body — is a leak."""
        text = a.raw.decode("latin-1")
        if not SECRETS.find(text):
            return
        sent = {(n.strip().lower().decode("latin-1"), v.decode("latin-1")) for n, v in header_fields(raw)}
        kept = []
        hd, _, body = text.partition("\r\n\r\n")
        for line in hd.split("\r\n"):
            name, sep, value = line.partition(":")
            if sep and name.lower() in self.ECHOED and (name.lower(), value.strip(" \t")) in sent:
                continue
            kept.append(line)
        kept.append(body)
        hits = SECRETS.find_all("\r\n".join(kept))
        if not hits:
            return
        # The client's own page (the request line, X-Forwarded-Uri / -Host):
        # a step-up URL or a page names it back to the same client.
        page = [head_lines(raw)[0]] + [v for n, v in header_fields(raw)
                                       if n.strip().lower() in (b"x-forwarded-uri", b"x-forwarded-host")]
        own = SECRETS.find_all("\n".join(x.decode("latin-1") for x in page))
        leaked = hits - own
        if leaked:
            at = "body"
            for line in kept[:-1]:
                if any(s in line for s in leaked):
                    at = "header " + line.partition(":")[0][:40]
                    break
            self.fail("secret", dict(ctx, where=f"{side} answer {at}", secret=secret_kind(sorted(leaked)[0]),
                                     request=request_summary(raw)))

    # one request
    def exchange(self, raw: bytes, kind: str, canonical: bytes = None, label: str = None):
        pair = self.pair
        minute_guard()
        rs_before = self.side_offsets("rust", settle=self.prev_rs_allow)
        target = head_lines(raw)[0].split(b" ")
        is_head = target[0] == b"HEAD"
        is_metrics = len(target) > 1 and target[1].split(b"?")[0] == b"/metrics"
        py = Answer(*send(pair.py.port, raw), head=is_head)
        ex_index = len(EXPORT.events) if EXPORT is not None else None
        rs = Answer(*send(pair.rs.port, raw), head=is_head)
        phase = self.phase["name"] if self.phase else self.pair_key
        ctx = {"phase": phase, "kind": kind, "label": label}
        self.scan_answer("python", py, raw, ctx)
        self.scan_answer("rust", rs, raw, ctx)
        fp, fr, dp, dr = self.request_lines()
        self.counts["sent"] += 1
        self.counts[f"sent_{kind}"] += 1
        mviews = None
        if is_metrics:
            absorbed = {k for side in ("python", "rust") for k, v in self.moff[side].items() if v}
            mviews = (metrics_view(py.body, self.moff["python"], absorbed),
                      metrics_view(rs.body, self.moff["rust"], absorbed))
        self.last_mviews = mviews
        cp, cr = comparable(py, rs, mviews, head=is_head)
        if rs.problem:
            case = self.case(raw, kind, py, rs, fp, fr)
            self.fail("framing", self.detail(case, label))
            result = "fail"
        elif cp == cr and fp == fr:
            if py.allow:
                self.counts["equal_allow"] += 1
            self.counts["equal"] += 1
            result = "equal"
        else:
            before = Counter(self.accepted_counts)
            result = self.classify(raw, kind, canonical, label, py, rs, fp, fr)
            if EXPORT is not None:
                gained = [k for k in self.accepted_counts if self.accepted_counts[k] != before[k]]
                EXPORT.rule = gained[0] if gained else None
        if EXPORT is not None:
            EXPORT.mark(ex_index, kind, label, result, EXPORT.rule if result == "accepted" else None, py, rs)
            EXPORT.rule = None
        differed = result != "equal"
        self.metrics_step(not differed, dict(ctx, request=request_summary(raw)))
        if differed and not rs.allow:
            # A Rust deny writes no opened-log line.
            written = self.opened_lines("rust", rs_before, self.side_offsets("rust", settle=True))
            if written:
                self.fail("opened_on_deny", dict(ctx, lines=sum(written.values())))
        if differed and py.allow and not rs.allow:
            self.py_only["hosts"] |= request_hosts(raw)
            self.py_only["sessions"] |= request_sessions(raw)
        self.prev_rs_allow = rs.allow or rs.status == "garbage"
        self.count_in_segment(differed)
        if self.pool is not None:
            self.pool["python"] += dp
            self.pool["rust"] += dr
        elif differed and self.phase is not None:
            # From here to the phase end (whose probes load every lazy file
            # on both sides) the once-per-change lines are one set.
            self.pool = {"python": list(dp), "rust": list(dr), "from": dict(ctx)}
        else:
            self.compare_deferred(dp, dr, ctx)
        return result

    def probes(self):
        """One request per lazily loaded file, each a new session: the
        policy (bob on grafana's admin path), the attributes file (alice on
        grafana), vpn.json (bob's device on the VPN path of a VPN-only host)
        and impersonation.json (an impersonated token of the live session)."""
        D = fixtures.DOMAIN
        now = time.time()
        n = self.counts["sent_probe"]
        tok = fixtures.token

        def t(user, extra=None, i=0):
            claims = {"amr": ["hwk", "mtls"], "preferred_username": user, "sid": f"probe-{n}-{i}"}
            claims.update(extra or {})
            return tok(claims)
        cert = self.tree.pki.cert_header("bob-yubikey")
        return [
            (f"GET / HTTP/1.1\r\nX-Forwarded-Host: grafana.{D}\r\nX-Forwarded-Uri: /admin/x\r\n"
             f"X-Auth-Request-Preferred-Username: bob\r\nX-Auth-Request-Groups: users_grafana,admin_g\r\n"
             f"X-Forwarded-Access-Token: {t('bob', i=0)}\r\nConnection: close\r\n\r\n"),
            (f"GET / HTTP/1.1\r\nX-Forwarded-Host: grafana.{D}\r\nX-Forwarded-Uri: /\r\n"
             f"X-Auth-Request-Preferred-Username: alice\r\nX-Auth-Request-Groups: users_grafana\r\n"
             f"X-Forwarded-Access-Token: {t('alice', i=1)}\r\nConnection: close\r\n\r\n"),
            (f"GET /auth/vpn HTTP/1.1\r\nX-Forwarded-Host: vpnapp.{D}\r\nX-Forwarded-Uri: /\r\n"
             f"X-Forwarded-For: 10.213.0.5\r\nX-Auth-Request-Preferred-Username: bob\r\n"
             f"X-Auth-Request-Groups: users_vpn\r\nX-Forwarded-Access-Token: {t('bob', i=2)}\r\n"
             f"X-Forwarded-Tls-Client-Cert: {cert}\r\nConnection: close\r\n\r\n"),
            (f"GET / HTTP/1.1\r\nX-Forwarded-Host: grafana.{D}\r\nX-Forwarded-Uri: /\r\n"
             f"X-Auth-Request-Preferred-Username: alice\r\nX-Auth-Request-Groups: users_grafana\r\n"
             f"X-Forwarded-Access-Token: {t('alice', fixtures.imp_claims(now), i=3)}\r\nConnection: close\r\n\r\n"),
        ]

    def run_probes(self):
        """The phase-end probes; then the pool (once-per-change lines since
        the phase's first differing request, the probes' included) is
        compared as one set. A phase without a difference compared them
        request by request; the probes' own lines then too."""
        if self.probing or self.pair is None:
            return
        self.probing = True
        try:
            for raw in self.probes():
                self.exchange(raw.encode(), "probe", label="probe")
        finally:
            self.probing = False
            if self.pool is not None:
                pool, self.pool = self.pool, None
                self.compare_deferred(pool["python"], pool["rust"],
                                      dict(pool["from"], until="the phase end's probes"))

    def case(self, raw, kind, py, rs, fp, fr):
        return {"raw": raw, "py": py, "rs": rs, "py_logs": fp, "rs_logs": fr, "files": dict(self.tree.files),
                "phase": self.phase["name"] if self.phase else self.pair_key, "kind": kind}

    def classify(self, raw, kind, canonical, label, py, rs, fp, fr):
        case = self.case(raw, kind, py, rs, fp, fr)
        detail = self.detail(case, label)
        if rs.allow:
            self.fail("allow_side", detail)
            return "fail"
        key = canonical_sha(case["phase"], canonical if canonical is not None else raw)
        pinned = self.accepted.pinned.get(key)
        if pinned is not None:
            if (pinned["python"]["status"], pinned["python"]["body_sha256"],
                    pinned["rust"]["status"], pinned["rust"]["body_sha256"]) == (
                    py.status, sha(py.body), rs.status, sha(rs.body)):
                self.accepted_counts["pinned"] += 1
                return "accepted"
            detail["pinned_case_changed"] = key
            self.fail("pinned_changed", detail)
            return "fail"
        rule = self.accepted.rule_for(case)
        if rule is not None:
            self.accepted_counts[rule["id"]] += 1
            return "accepted"
        self.fail("unrecorded_deny_side", detail)
        self.write_candidate(key, case, label)
        return "fail"

    def detail(self, case, label):
        out = {"phase": case["phase"], "kind": case["kind"], "label": label,
               "request": request_summary(case["raw"]),
               "python": dict(case["py"].summary(), logs=[redact_line(x) for x in case["py_logs"]]),
               "rust": dict(case["rs"].summary(), logs=[redact_line(x) for x in case["rs_logs"]])}
        if self.last_mviews is not None:
            # /metrics carries no secret: the differing lines of both views
            vp, vr = (v.decode().splitlines() for v in self.last_mviews)
            out["metrics_python_only"] = [redact_line(x) for x in vp if x not in vr][:20]
            out["metrics_rust_only"] = [redact_line(x) for x in vr if x not in vp][:20]
        return out

    def write_candidate(self, key, case, label):
        """The case for review: the request's summary (header values hashed,
        no request bytes), both statuses and body hashes, Python's and
        Rust's log lines (redacted)."""
        d = self.report_dir / "candidates"
        d.mkdir(exist_ok=True)
        if len(self.candidates) >= 200:
            return
        doc = {"sha256": key, "phase": case["phase"], "label": label,
               "request_summary": request_summary(case["raw"]),
               "python": {"status": case["py"].status, "body_sha256": sha(case["py"].body),
                          "logs": [redact_line(x) for x in case["py_logs"]]},
               "rust": {"status": case["rs"].status, "body_sha256": sha(case["rs"].body),
                        "logs": [redact_line(x) for x in case["rs_logs"]]},
               "reason": ""}
        text = json.dumps(doc, indent=1) + "\n"
        if SECRETS.find(text):
            self.fail("secret", {"where": "candidate", "phase": case["phase"], "label": label, "secret": "<withheld>"})
            return
        (d / f"{key}.json").write_text(text, encoding="utf-8")
        self.candidates.append(f"{key}.json")

    def fail(self, kind, detail):
        self.counts[f"fail_{kind}"] += 1
        if len(self.failures) < 300:
            self.failures.append(dict(detail, failure=kind))

    def out_of_budget(self) -> bool:
        return time.monotonic() > self.deadline

    # parts
    def run_suite(self):
        reqs, skipped = scenarios.suite()
        if self.args.suite_limit:
            reqs = reqs[: self.args.suite_limit]
        self.notes.append(f"suite: {len(reqs)} recorded requests ({skipped} with the domain switched off skipped)")
        by_config = {}
        for r in reqs:
            by_config.setdefault(r.config, []).append(r)
        for (mode, enrol), items in sorted(by_config.items()):
            self.use_pair(f"suite-{mode}-{'enrol' if enrol else 'noenrol'}",
                          {"vpn_mode": mode, "public_enrol": enrol})
            self.begin_phase("suite")
            for r in items:
                # The gates then see the request 0.25–1.25 s after its
                # recorded clock, never at it: a test's whole-second offsets
                # (until = now + 600) can't tie between the two answers.
                delta = math.floor(time.time() - r.rec["now"] - 0.25)
                for kind, content in r.files(delta).items():
                    self.tree.write(kind, content)
                self.exchange(r.raw(delta), "suite", canonical=r.canonical, label=f"{r.test} #{r.index}")
            self.end_phase()
        self.tree.write_base(time.time())

    def run_signin(self):
        self.use_pair("apps", {})
        self.begin_phase("signin-vectors")
        for case in scenarios.signin(self.tree.pki, time.time()):
            self.tree.write("policy", case.policy)
            self.exchange(case.raw, "signin", label=case.label)
        self.end_phase()
        self.tree.write_base(time.time())

    def run_examples(self):
        self.use_pair("apps", {})
        self.begin_phase("examples")
        self.tree.write_base(time.time())
        for r in self.accepted.rules:
            for ex in r.get("examples", []):
                raw = base64.b64decode(ex)
                before = Counter(self.accepted_counts)
                res = self.exchange(raw, "example", label=f"example of {r['id']}")
                if res == "equal":
                    self.notes.append(f"rule {r['id']}: an example no longer differs (stale?)")
                elif res == "accepted" and self.accepted_counts[r["id"]] == before[r["id"]]:
                    self.notes.append(f"rule {r['id']}: an example was accepted by another rule")
        self.end_phase()

    GENERATED_MODES = (("apps", 0.6), ("admin", 0.2), ("server", 0.2))

    def run_generated(self):
        """Every VPN mode × phase runs (fix round 2, N2): each phase gets its
        slice of the time left — the mode's share over its phases, out of the
        weight still to run — so a slow runner trims every phase instead of
        dropping the last modes, and `check_coverage` fails the run when a
        phase got fewer generated requests than the floor."""
        rnd = random.Random(self.args.seed)
        cap = self.args.cap
        sent = 0
        stopped = False
        plan = []
        for mode, share in self.GENERATED_MODES:
            names = [p[0] for p in generators.phases(time.time())]
            if mode != "apps":
                names = ["base", "imp-stale", "vpn-missing", "vpn-hs-stale", "base-again"]
            plan.append((mode, share, names))
        weight_left = sum(share for _, share, _ in plan)
        for mode, share, names in plan:
            now = time.time()
            gen = generators.RequestGen(rnd, self.tree.pki, now)
            raws = generators.raws(gen)
            budget = int(cap * share)
            per_phase = max(1, (budget - len(raws)) // len(names))
            self.coverage_target[mode] = per_phase
            self.use_pair(mode, {"vpn_mode": mode})
            self.tree.write_base(now)
            for name in names:
                weight = share / len(names)
                # Built now: a fresh impersonation file's age stays far below
                # its 300 s limit (a mode's phases take seconds).
                files = dict(generators.phases(time.time()))[name]
                for k, v in files.items():
                    self.tree.write(k, v)
                if name in ("base", "base-again"):
                    self.tree.write_base(time.time())
                self.begin_phase(name)
                if name == "base":
                    for raw in raws:
                        self.exchange(raw, "raw")
                        sent += 1
                    self.coverage_raws[mode] = len(raws)
                # The slice starts after the raws (some wait seconds for a
                # timeout): their time comes out of what is left for all.
                left = max(0.0, self.deadline - time.monotonic())
                slice_end = time.monotonic() + left * weight / weight_left
                weight_left -= weight
                n = 0
                for _ in range(per_phase):
                    if time.monotonic() > slice_end:
                        stopped = True
                        break
                    if sent >= cap:
                        break
                    self.exchange(gen.next(), "generated")
                    sent += 1
                    n += 1
                self.end_phase()
                self.coverage[f"{mode}/{name}"] = n
            self.tree.write_base(time.time())
        per_mode = self.generated_per_mode()
        why = "some phases stopped by their time slice" if stopped else "the modes' shares, whole phases"
        self.notes.append(f"generated: {sent} requests (cap {cap}: {why}); per mode {per_mode}")
        self.check_coverage()

    DOC_SECONDS = 4.0

    def documents_reserve(self) -> float:
        """The documents' share of --budget: DOC_SECONDS per document (the
        fixed head counts even when --documents is smaller)."""
        n = len(generators.documents(random.Random(0), time.time(), self.args.documents))
        return self.DOC_SECONDS * n

    def generated_per_mode(self) -> dict:
        out = {mode: 0 for mode, _ in self.GENERATED_MODES}
        for key, n in self.coverage.items():
            out[key.split("/", 1)[0]] += n
        return out

    def check_coverage(self):
        """The coverage floor (N2): every mode's raws, and at least
        min(--min-per-phase, the phase's target) generated requests in every
        mode × phase; anything less fails the run (`coverage`)."""
        for mode, _ in self.GENERATED_MODES:
            if mode not in self.coverage_target:
                self.fail("coverage", {"what": f"mode {mode} never ran"})
                continue
            if self.coverage_raws.get(mode, 0) == 0:
                self.fail("coverage", {"what": f"mode {mode}: its raw requests never ran"})
        for key, n in self.coverage.items():
            floor = min(self.args.min_per_phase, self.coverage_target[key.split("/", 1)[0]])
            if n < floor:
                self.fail("coverage", {"what": f"{key}: {n} generated requests (floor {floor})"})

    def run_documents(self):
        rnd = random.Random(self.args.seed + 1)
        now = time.time()
        pki = self.tree.pki
        tok = fixtures.token
        probes = {
            "policy": ("GET / HTTP/1.1\r\nX-Forwarded-Host: grafana.example.com\r\nX-Forwarded-Uri: /admin/x\r\n"
                       "X-Auth-Request-Preferred-Username: bob\r\nX-Auth-Request-Groups: users_grafana,admin_g\r\n"
                       "X-Forwarded-Access-Token: {t}\r\nConnection: close\r\n\r\n"),
            "attributes": ("GET / HTTP/1.1\r\nX-Forwarded-Host: grafana.example.com\r\nX-Forwarded-Uri: /\r\n"
                           "X-Auth-Request-Preferred-Username: alice\r\nX-Auth-Request-Groups: users_grafana\r\n"
                           "X-Forwarded-Access-Token: {t}\r\nConnection: close\r\n\r\n"),
            "vpn": ("GET /auth/vpn HTTP/1.1\r\nX-Forwarded-Host: vpnapp.example.com\r\nX-Forwarded-Uri: /\r\n"
                    "X-Forwarded-For: 10.213.0.5\r\nX-Auth-Request-Preferred-Username: bob\r\n"
                    "X-Auth-Request-Groups: users_vpn\r\nX-Forwarded-Access-Token: {t}\r\n"
                    "X-Forwarded-Tls-Client-Cert: {c}\r\nConnection: close\r\n\r\n"),
        }
        docs = generators.documents(rnd, now, self.args.documents)
        for i, (kind, label, text) in enumerate(docs):
            if self.out_of_budget():
                # The coverage floor (N2): every document loads.
                self.fail("coverage", {"what": f"documents: {i} of {len(docs)} loaded (stopped by the time budget)"})
                break
            self.tree.write_base(time.time())
            self.tree.write(kind, text)
            self.use_pair(f"doc-{kind}-{label}", {}, force=True)
            self.begin_phase("load")
            user = "alice" if kind == "attributes" else "bob"
            t = tok({"amr": ["hwk", "mtls"], "preferred_username": user, "sid": "d"})
            raw = probes[kind].format(t=t, c=pki.cert_header("bob-yubikey")).encode()
            self.exchange(raw, "document", label=f"{kind}/{label}")
            self.end_phase()
        self.tree.write_base(time.time())

    def run(self):
        only = set(self.args.only.split(",")) if self.args.only else set(PARTS)
        try:
            for part in PARTS:
                if part == "generated":
                    # R5's budget: the generated requests and documents (the
                    # suite and the vectors before them always run whole).
                    # The documents (~3.3 s each in the image: a gate pair
                    # per document) get DOC_SECONDS each out of it, the
                    # generated part the rest (at least half).
                    reserve = self.documents_reserve() if "documents" in only else 0.0
                    self.deadline = time.monotonic() + max(self.args.budget - reserve, self.args.budget / 2)
                if part == "documents":
                    # Their own deadline from when they start (the coverage
                    # floor needs every document): twice the reserve, a
                    # bound for a stuck run only.
                    self.deadline = time.monotonic() + (
                        2 * self.documents_reserve() if "generated" in only else self.args.budget)
                if part in only:
                    getattr(self, f"run_{part}")()
        finally:
            self.stop()
        self.finish()

    def finish(self):
        for g in self.gates_seen:
            with g.lock:
                text = "\n".join(g.raw_lines)
            hit = SECRETS.find(text)
            if hit:
                self.fail("secret", {"where": f"{g.side} log", "secret": secret_kind(hit)})
        for side, d in self.tree.opened.items():
            for f in d.iterdir():
                if f.is_file() and SECRETS.find(f.read_bytes().decode("utf-8", "replace")):
                    self.fail("secret", {"where": f"{side} opened log", "secret": "<withheld>"})
        report = {
            "seed": self.args.seed, "cap": self.args.cap, "budget_seconds": self.args.budget,
            "duration_seconds": round(time.monotonic() - self.t0, 1),
            "python_gate": str(self.args.python_gate), "rust": " ".join(shlex.quote(x) for x in self.rs_cmd),
            "rust_sha256": sha(Path(self.rs_cmd[0]).read_bytes()) if Path(self.rs_cmd[0]).is_file() else None,
            "counts": dict(self.counts), "accepted": dict(self.accepted_counts),
            "generated_per_mode": self.generated_per_mode(), "coverage": self.coverage,
            "phases": self.phases, "notes": self.notes, "failures": self.failures, "candidates": self.candidates,
        }
        text = json.dumps(report, indent=1, default=str)
        hit = SECRETS.find(text)
        if hit:
            self.counts["fail_secret"] += 1
            report["failures"] = [{"failure": "secret", "where": "report", "secret": "<withheld>"}]
            report["counts"] = dict(self.counts)
            text = json.dumps({k: report[k] for k in ("seed", "counts", "failures")}, indent=1)
        (self.report_dir / "gate-diff-report.json").write_text(text + "\n", encoding="utf-8")
        self.report = report

    def passed(self) -> bool:
        return not any(k.startswith("fail_") and v for k, v in self.counts.items())


def summary_line(h: Harness) -> str:
    c = h.counts
    fails = {k[5:]: v for k, v in c.items() if k.startswith("fail_") and v}
    return (f"gate-diff: seed={h.args.seed} sent={c['sent']} (suite {c['sent_suite']}, signin {c['sent_signin']}, "
            f"examples {c['sent_example']}, generated {c['sent_generated']}, raw {c['sent_raw']}, "
            f"documents {c['sent_document']}, probes {c['sent_probe']}) "
            f"generated per mode {h.generated_per_mode()} equal={c['equal']} (allows {c['equal_allow']}) "
            f"accepted={dict(h.accepted_counts)} failures={fails or 0} in {time.monotonic() - h.t0:.0f}s")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rust", default=os.environ.get("GATE_RUST_BIN", ""))
    ap.add_argument("--rust-cmd", default="", help=argparse.SUPPRESS)  # JSON argv (the self-test's fake)
    ap.add_argument("--python-gate", default=os.environ.get("GATE_PY", str(REPO / "tests" / "gate_diff" / "python" / "group-gate.py")))
    ap.add_argument("--python", default=os.environ.get("GATE_PY_INTERP", sys.executable))
    ap.add_argument("--seed", type=int, default=int(os.environ.get("GATE_DIFF_SEED") or random.randrange(2 ** 31)))
    ap.add_argument("--cap", type=int, default=5000, help="generated requests per run (R5)")
    ap.add_argument("--budget", type=float, default=300, help="seconds (R5); parts stop early past it")
    ap.add_argument("--documents", type=int, default=30, help="mutated documents (one restart each)")
    ap.add_argument("--min-per-phase", type=int, default=10,
                    help="coverage floor: generated requests every mode × phase must get (N2)")
    ap.add_argument("--report-dir", default="gate-diff-report")
    ap.add_argument("--accepted", default=str(HERE / "accepted"))
    ap.add_argument("--only", default="", help="comma list of " + ",".join(PARTS))
    ap.add_argument("--suite-limit", type=int, default=0)
    ap.add_argument("--export", default="", help="write everything the Rust gate saw and answered "
                    "(group-gate/tests/diff_fixed.rs's input) to this file")
    args = ap.parse_args(argv)
    if not args.rust and not args.rust_cmd:
        ap.error("the Rust binary: --rust or GATE_RUST_BIN")
    print(f"gate-diff: seed {args.seed} (GATE_DIFF_SEED={args.seed} repeats this run)", flush=True)
    global EXPORT
    if args.export:
        EXPORT = Export()
    try:
        h = Harness(args)
        if EXPORT is not None:
            EXPORT.harness = h
        try:
            h.run()
        finally:
            h.tree.close()
    except HarnessError as e:
        print(f"gate-diff: harness error: {e}", file=sys.stderr)
        return 2
    print(summary_line(h), flush=True)
    if EXPORT is not None:
        EXPORT.write(args.export, h)
        sends = sum(1 for e in EXPORT.events if e["ev"] == "send")
        answers = sum(1 for e in EXPORT.events if "exchange" in e)
        print(f"gate-diff: exported {answers} answers ({sends} requests to the Rust gate) to {args.export}",
              flush=True)
    for f in h.failures[:10]:
        print("gate-diff: FAIL " + json.dumps({k: f.get(k) for k in ("failure", "phase", "label", "request")},
                                              default=str)[:600], flush=True)
    print(f"gate-diff: report {Path(args.report_dir) / 'gate-diff-report.json'}", flush=True)
    return 0 if h.passed() else 1


if __name__ == "__main__":
    sys.exit(main())
