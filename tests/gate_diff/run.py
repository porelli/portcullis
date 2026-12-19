#!/usr/bin/env python3
"""Differential harness: group-gate.py against the Rust group-gate (Task 15).

Spec "Proof of equality" §2, pass bar B (user ruling 2026-12-18), plan
rulings R5–R7. Stdlib only.

Both gates start on free ports with the same environment and fixture tree
(fixtures.py); every request goes to both, sequentially, as raw bytes on a
new connection (duplicate headers, header-name case and wire mutations
preserved). Compared per request: the status, every response header but
Date / Server / Connection / Keep-Alive (R7), the body bytes, and the log
lines the gate printed for that request. Every 16 requests (a segment): the
/metrics counter deltas and the opened-log lines (time removed) of the
segment, when no answer in it differed (an accepted difference moves both by
design; an opened line only one side wrote is dropped when the other side's
process wrote that (session, host) earlier: one line per pair per process).
Per gate pair: the start-up lines. Per phase: the once-per-change lines of
lazily loaded files (vpn.json, impersonation.json) and, per gate process,
the VPN mode warning, as sets, in phases / processes without an accepted
difference (which request first loads a file depends on the requests
before it). At the end: lines other threads print (CRL refreshes, the
coverage warning, opened-log writer lines) as a set, and the secret scan.

Framing differences ignored, explicitly and narrowly (PORTING.md "server /
handler / Decision notes"):
- the status line's HTTP version (Rust answers HTTP/1.1, Python HTTP/1.0);
- the reason phrase of a 501;
- `Content-Length` when only Rust sends it and it equals the body's length,
  and on a HEAD answer without a body (Python announces its error page's
  length; Traefik's forward-auth only sends GET);
- `Connection`, `Keep-Alive`, `Date`, `Server` (R7; Rust sends
  `Connection: close` on every answer and no `Server`);
- header-name case (hyper title-cases: `X-Stepup-Url`) and the order of
  differently named headers (same-named headers keep their order);
- in log lines: Python's hash-ordered set literals (`{'b', 'a'}`) sorted, the
  parenthesised exception detail of `… failed (<Type>: <msg>)` /
  `can't be used (<Type>: <msg>)` lines (ledger ruling P5), each gate's own
  port and opened-log directory in its start-up lines, and a Python
  traceback (socketserver's handle_error block) collapsed into one
  `<python traceback: <exception class>>` line.
/metrics: the Rust-only `group_gate_panics_total` family is dropped and
`group_gate_crl_last_success_timestamp_seconds` compared by presence (each
gate fetches on its own clock).

A difference is classified (pass bar B):
- allow-side — Rust answered 2xx and anything differs → FAIL, never acceptable;
- deny-side (Rust did not answer 2xx) → accepted only by a pinned case
  `accepted/<sha256>.json` (that request, both answers recorded and equal) or
  by a reviewed class rule in `accepted/classes.json` (each names its
  PORTING.md class and a predicate here); else FAIL, and the candidate file
  is written to `<report dir>/candidates/` for a human to review.
A class rule that lets Python allow while Rust denies needs `ruling` (a user
ruling); no rule or pinned case can name a 2xx Rust answer.

Usage:
  run.py [--rust BIN] [--python-gate group-gate.py] [--python INTERP]
         [--seed N] [--cap 5000] [--budget 300] [--report-dir DIR]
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
import scenarios  # noqa: E402
from fixtures import SECRETS  # noqa: E402

REPO = HERE.parent.parent
PARTS = ("suite", "signin", "examples", "generated", "documents")
R7_DROPPED = {"date", "server", "connection", "keep-alive"}
# The once-per-change lines of lazily loaded files and the once-per-process
# VPN mode warning: which request first loads them depends on the requests
# before it, and a request accepted as a deny-side difference (Rust denying
# before the load, or a pyjson-refused document's own text) moves or changes
# them. Compared as one set per phase (finish), and only in phases without
# an accepted difference.
DEFERRED = [re.compile(p) for p in (
    r"^group-gate: \S+ (can't be read|is invalid).*: every VPN-only request is denied$",
    r"^group-gate: WARNING: the policy's VPN mode ",
    r"^group-gate: \S+ .*: no impersonation counts",
    r"^group-gate: \S+ was written more than ",
    # The attributes file's once-per-version line: loaded only for an allowed
    # request, so an accepted Python-allows / Rust-denies case moves it.
    r"^group-gate: ignoring corrupt \S+: .* \(no attribute headers\)$",
)]
MODE_WARNING = "group-gate: WARNING: the policy's VPN mode "
# Lines of other threads: compared as one set per run (finish).
BACKGROUND = [re.compile(p) for p in (
    r"^group-gate: CRL (loaded from|fetch from) ",
    r"^group-gate: WARNING no list in GATE_(DELTA_)?CRL_URLS",
    r"^group-gate: WARNING cannot save the CRL order state ",
    r"^group-gate: the first-read check failed",
    r"^group-gate: opened log (write failed|prune)",
    r"^group-gate: pruned \d+ opened log",
    r"^group-gate: the CRL refresh interval",
)]
SET_RE = re.compile(r"\{'(?:[^'\\]|\\.)*'(?:, '(?:[^'\\]|\\.)*')*\}")
SET_ITEM_RE = re.compile(r"'(?:[^'\\]|\\.)*'")
P5_RE = re.compile(r"(failed|can't be used) \([A-Za-z_][A-Za-z0-9_.]*: .*?\)(?=: | —|;|$)")
TB_DASHES = "-" * 40
RUST_PANIC = "group-gate: ERROR: request handler panicked ("


# --- wire ---------------------------------------------------------------------------

def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def send(port: int, raw: bytes, timeout: float = 10.0):
    """(answer bytes, kept_open): the whole answer up to the server's close."""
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


class Answer:
    def __init__(self, data: bytes, kept_open: bool = False):
        self.kept_open = kept_open
        self.version = self.reason = None
        self.headers = []
        self.body = b""
        if not data:
            self.status = "closed"
            return
        head, sep, body = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        first = lines[0].split(b" ", 2)
        if not sep or len(first) < 2 or not first[0].startswith(b"HTTP/") or not first[1].isdigit():
            self.status = "garbage"
            self.body = data
            return
        self.version = first[0].decode("latin-1")
        self.status = int(first[1])
        self.reason = first[2].decode("latin-1") if len(first) > 2 else ""
        for line in lines[1:]:
            k, _, v = line.partition(b":")
            self.headers.append((k.decode("latin-1"), (v[1:] if v.startswith(b" ") else v).decode("latin-1")))
        self.body = body

    @property
    def allow(self) -> bool:
        return isinstance(self.status, int) and 200 <= self.status < 300

    def header(self, name):
        return [v for k, v in self.headers if k.lower() == name]

    def summary(self) -> dict:
        return {"status": self.status, "reason": self.reason,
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


def comparable(py: Answer, rs: Answer, metrics: bool = False, head: bool = False):
    """Both answers with the framing differences removed (module docstring)."""
    def one(a, other):
        if not isinstance(a.status, int):
            return (a.status, a.body if a.status == "garbage" else b"")
        hs = []
        for k, v in a.headers:
            kl = k.lower()
            if kl in R7_DROPPED:
                continue
            if kl == "content-length":
                if not other.header("content-length") and v == str(len(a.body)):
                    continue
                if metrics or (head and not a.body and not other.body):
                    continue
            hs.append((kl, v))
        # Names case-insensitive (hyper title-cases: X-Stepup-Url) and the
        # order of differently named headers free; same-named ones keep theirs.
        hs.sort(key=lambda h: h[0])
        body = metrics_names(a.body) if metrics else a.body
        reason = None if a.status == 501 else a.reason
        return (a.status, reason, hs, body)
    return one(py, rs), one(rs, py)


# --- metrics --------------------------------------------------------------------------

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


def metrics_names(body: bytes):
    """/metrics answered to a generated request: its HELP / TYPE lines (which
    series exist and their values depend on every earlier answer, accepted
    differences included; the values are compared per phase instead)."""
    text = body.decode("utf-8", "replace")
    keep = [line for line in text.splitlines() if line.startswith("#") and "group_gate_panics_total" not in line]
    return "\n".join(keep).encode()


def metrics_delta(before: dict, after: dict) -> dict:
    out = {}
    for k, v in after.items():
        if k.startswith("group_gate_crl_last_success_timestamp_seconds"):
            out[k] = "present"
            continue
        try:
            d = float(v) - float(before.get(k, "0"))
        except ValueError:
            d = v
        if k.split("{")[0].endswith("_total"):
            if d:
                out[k] = d
        else:
            out[k] = v  # gauges: the value itself
    return out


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


PYJSON_LINE = re.compile(r"^group-gate: (\S+) is invalid \([^()]*: json\.loads accepts it, this gate does not\): "
                         r"(every VPN-only request is denied|no impersonation counts .*)$")
FILE_LINE = re.compile(r"^group-gate: (\S+) (?:is invalid|can't be read) ")


def deferred_pyjson(python_only, rust_only) -> bool:
    """Every Rust-only line is its pyjson refusal of a file, and every
    Python-only line is Python's own refusal of one of those files."""
    files = set()
    for line in rust_only:
        m = PYJSON_LINE.match(line)
        if not m:
            return False
        files.add(m.group(1))
    for line in python_only:
        m = FILE_LINE.match(line)
        if not m or m.group(1) not in files:
            return False
    return bool(rust_only)


def split_background(lines, gate, deferred=None):
    """(request lines, background lines); DEFERRED lines go to `deferred`."""
    fg, bg = [], []
    for line in lines:
        if any(p.search(line) for p in DEFERRED):
            if deferred is not None:
                deferred.append(normalise_line(line, gate))
            continue
        (bg if any(p.search(line) for p in BACKGROUND) else fg).append(normalise_line(line, gate))
    return fg, bg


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


def pyjson_refused(data: bytes) -> bool:
    """json.loads accepts it, but it holds what the Rust gate's pyjson refuses
    (NaN / ±Infinity, a lone surrogate, deep nesting — PORTING.md "the pyjson
    class"), duplicates included."""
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
    except (ValueError, UnicodeDecodeError):
        return False
    try:
        if _walk_strings(doc) or _depth(doc) > 100:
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


def p_duplicate_username(c):
    return sum(1 for n, _ in header_fields(c["raw"]) if n.lower() == b"x-auth-request-preferred-username") > 1


def p_non_utf8_username(c):
    for n, v in header_fields(c["raw"]):
        if n.lower() == b"x-auth-request-preferred-username":
            try:
                v.decode("utf-8")
            except UnicodeDecodeError:
                return True
    return False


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
    files = c["files"]
    return any(isinstance(files.get(k), bytes) and pyjson_refused(files[k])
               for k in ("policy", "attributes", "vpn", "impersonation"))


def p_claims_unreadable(c):
    return any(pyjson_refused(seg) for seg in _token_segments(c["raw"])) and any(
        "reason=access token claims unreadable" in x for x in c["rs_logs"])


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
    return s in ("closed", "garbage") or (isinstance(s, int) and not 200 <= s < 300)


# --- the run ---------------------------------------------------------------------------------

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


class Harness:
    def __init__(self, args):
        self.args = args
        self.t0 = time.monotonic()
        self.deadline = float("inf")  # set when the generated part starts (run)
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
        self.bg = {"python": set(), "rust": set()}
        # phase (or pair) name -> {"python": set, "rust": set, "accepted": bool}
        self.deferred = {}
        self.gates_seen = []
        self.notes = []

    # pairs
    def use_pair(self, key, env_kw=None, force=False):
        if self.pair is not None and self.pair_key == key and not force:
            return self.pair
        self.end_phase()
        if self.pair is not None:
            self.pair.stop()
        env = self.tree.env(**(env_kw or {}))
        self.pair = Pair(self, key, env)
        self.pair_key = key
        ok_py, ok_rs = self.pair.start()
        self.pair_opened = self.opened_offsets(settle=True)
        self.gates_seen += [self.pair.py, self.pair.rs]
        self.counts["pairs"] += 1
        dp, dr = [], []
        sp, bp = split_background(self.pair.py.take(), self.pair.py, dp)
        sr, br = split_background(self.pair.rs.take(), self.pair.rs, dr)
        self.add_deferred("python", dp)
        self.add_deferred("rust", dr)
        self.bg["python"].update(bp)
        self.bg["rust"].update(br)
        if (ok_py, ok_rs) != (True, True) or sp != sr:
            self.fail("startup", {"pair": key, "python_started": ok_py, "rust_started": ok_rs,
                                  "python_lines": [redact_line(x) for x in sp],
                                  "rust_lines": [redact_line(x) for x in sr]})
            if not (ok_py and ok_rs):
                raise HarnessError(f"pair {key}: a gate did not start (python {ok_py}, rust {ok_rs})")
        return self.pair

    def stop(self):
        self.end_phase()
        if self.pair is not None:
            self.pair.stop()
            self.pair = None

    # phases
    # A phase is cut into segments of SEGMENT requests. The /metrics counter
    # deltas and the opened-log lines of a segment are compared when every
    # answer in it was equal (an accepted difference moves counters and
    # opened lines by design; the next segment starts from fresh snapshots).
    SEGMENT = 16

    def begin_phase(self, name):
        self.end_phase()
        self.phase = {"name": f"{self.pair_key}/{name}", "requests": 0, "differences": 0,
                      "segments": 0, "segments_compared": 0}
        self.open_segment()

    def open_segment(self, snapshot=None):
        # After a segment that wasn't compared (or a phase change) an opened
        # line of its last requests may still be on its way: wait for both
        # directories to stand still so it isn't counted in this segment.
        opened = self.opened_offsets(settle=snapshot is None)
        self.seg = {"metrics": snapshot or self.metrics_snapshot(), "opened": opened, "n": 0, "diff": 0}

    def count_in_segment(self, differed: bool):
        if self.phase is None:
            return
        self.phase["requests"] += 1
        self.seg["n"] += 1
        if differed:
            self.phase["differences"] += 1
            self.seg["diff"] += 1
        if self.seg["n"] >= self.SEGMENT:
            self.open_segment(self.close_segment())

    def close_segment(self):
        seg, ph = self.seg, self.phase
        if seg["n"] == 0:
            return seg["metrics"]
        ph["segments"] += 1
        if seg["diff"]:
            return None
        ph["segments_compared"] += 1
        for wait in (0, 0.05, 0.2, 0.6):
            time.sleep(wait)
            after = self.metrics_snapshot()
            dp = metrics_delta(seg["metrics"][0], after[0])
            dr = metrics_delta(seg["metrics"][1], after[1])
            op = self.opened_lines("python", seg["opened"][0])
            orl = self.opened_lines("rust", seg["opened"][1])
            op, orl = self.opened_carry(op, orl, seg["opened"])
            if dp == dr and op == orl:
                return after
        if dp != dr:
            keys = sorted(set(dp) | set(dr))
            self.fail("metrics", {"phase": ph["name"], "series": [
                [k, dp.get(k), dr.get(k)] for k in keys if dp.get(k) != dr.get(k)][:40]})
        if op != orl:
            self.fail("opened_log", {"phase": ph["name"], "python_only": sum((op - orl).values()),
                                     "rust_only": sum((orl - op).values())})
        return after

    def end_phase(self):
        ph = self.phase
        if ph is None or self.pair is None:
            self.phase = None
            return
        self.close_segment()
        self.phase = None
        self.counts["segments"] += ph["segments"]
        self.counts["segments_compared"] += ph["segments_compared"]
        self.phases.append({k: ph[k] for k in ("name", "requests", "differences", "segments", "segments_compared")})

    def metrics_snapshot(self):
        out = []
        for g in (self.pair.py, self.pair.rs):
            a = Answer(*send(g.port, b"GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n"))
            text = a.body.decode("utf-8", "replace")
            hit = SECRETS.find(text)
            if hit:
                self.fail("secret", {"where": f"{g.side} /metrics", "secret": hit})
            out.append(parse_metrics(text))
        return out

    def opened_offsets(self, settle=False):
        """Per gate: {day file: size} of its opened-log directory now (with
        `settle`: once two readings 30 ms apart agree, at most ~1 s)."""
        def read():
            out = []
            for side in ("python", "rust"):
                d = self.tree.opened[side]
                out.append({f.name: f.stat().st_size for f in d.iterdir() if f.is_file()})
            return out
        now = read()
        for _ in range(30 if settle else 0):
            time.sleep(0.03)
            again = read()
            if again == now:
                break
            now = again
        return now

    @staticmethod
    def _opened_key(line: str):
        try:
            e = json.loads(line)
            return (e.get("session"), e.get("host"))
        except (ValueError, AttributeError):
            return None

    def opened_carry(self, op, orl, seg_offsets):
        """Each gate writes one line per (session, host) per process. After
        an accepted difference where only one gate allowed, that gate has
        written the pair's line and the other writes it at its next allow:
        a line only one side wrote in this segment is dropped when the
        other side's process wrote that pair before the segment."""
        op, orl = Counter(op), Counter(orl)
        only_p, only_r = op - orl, orl - op
        if not (only_p or only_r):
            return op, orl
        before = {}
        for i, side in enumerate(("python", "rust")):
            lines = self.opened_lines(side, self.pair_opened[i], seg_offsets[i])
            before[side] = {self._opened_key(x) for x in lines}
        for line in only_p:
            if self._opened_key(line) in before["rust"]:
                self.counts["opened_carried"] += only_p[line]
                del op[line]
        for line in only_r:
            if self._opened_key(line) in before["python"]:
                self.counts["opened_carried"] += only_r[line]
                del orl[line]
        return op, orl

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

    # one request
    def exchange(self, raw: bytes, kind: str, canonical: bytes = None, label: str = None):
        pair = self.pair
        minute_guard()
        py = Answer(*send(pair.py.port, raw))
        rs = Answer(*send(pair.rs.port, raw))
        lp, lr = pair.py.take(), pair.rs.take()
        dp, dr = [], []
        fp, bp = split_background(lp, pair.py, dp)
        fr, br = split_background(lr, pair.rs, dr)
        delay = 0.005
        while fp != fr and delay < 0.5:
            time.sleep(delay)
            delay *= 2
            ap, bpp = split_background(pair.py.take(), pair.py, dp)
            ar, brr = split_background(pair.rs.take(), pair.rs, dr)
            fp += ap
            fr += ar
            bp += bpp
            br += brr
        self.bg["python"].update(bp)
        self.bg["rust"].update(br)
        self.add_deferred("python", dp)
        self.add_deferred("rust", dr)
        self.counts["sent"] += 1
        self.counts[f"sent_{kind}"] += 1
        target = head_lines(raw)[0].split(b" ")
        is_metrics = len(target) > 1 and target[1].split(b"?")[0] == b"/metrics"
        cp, cr = comparable(py, rs, metrics=is_metrics, head=target[0] == b"HEAD")
        if cp == cr and fp == fr:
            if py.allow:
                self.counts["equal_allow"] += 1
            self.counts["equal"] += 1
            self.count_in_segment(False)
            return "equal"
        result = self.classify(raw, kind, canonical, label, py, rs, fp, fr)
        self.count_in_segment(True)
        return result

    def deferred_bucket(self, process=False):
        """A file's once-per-change line: this phase's bucket. The VPN mode
        warning (once per process): the gate pair's (`process`)."""
        name = (f"{self.pair_key} (process #{self.counts['pairs']})" if process or not self.phase
                else f"{self.phase['name']} #{self.counts['pairs']}")
        return self.deferred.setdefault(name, {"python": set(), "rust": set(), "accepted": False})

    def add_deferred(self, side, lines):
        for line in lines:
            self.deferred_bucket(process=line.startswith(MODE_WARNING))[side].add(line)

    def mark_accepted(self):
        self.deferred_bucket()["accepted"] = True
        self.deferred_bucket(process=True)["accepted"] = True

    def classify(self, raw, kind, canonical, label, py, rs, fp, fr):
        case = {"raw": raw, "py": py, "rs": rs, "py_logs": fp, "rs_logs": fr, "files": dict(self.tree.files),
                "phase": self.phase["name"] if self.phase else self.pair_key, "kind": kind}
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
                self.mark_accepted()
                return "accepted"
            detail["pinned_case_changed"] = key
            self.fail("pinned_changed", detail)
            return "fail"
        rule = self.accepted.rule_for(case)
        if rule is not None:
            self.accepted_counts[rule["id"]] += 1
            self.mark_accepted()
            return "accepted"
        self.fail("unrecorded_deny_side", detail)
        self.write_candidate(key, case, label)
        return "fail"

    def detail(self, case, label):
        return {"phase": case["phase"], "kind": case["kind"], "label": label,
                "request": request_summary(case["raw"]),
                "python": dict(case["py"].summary(), logs=[redact_line(x) for x in case["py_logs"]]),
                "rust": dict(case["rs"].summary(), logs=[redact_line(x) for x in case["rs_logs"]])}

    def write_candidate(self, key, case, label):
        d = self.report_dir / "candidates"
        d.mkdir(exist_ok=True)
        if len(self.candidates) >= 200:
            return
        doc = {"sha256": key, "phase": case["phase"], "label": label,
               "request_summary": request_summary(case["raw"]),
               "python": {"status": case["py"].status, "body_sha256": sha(case["py"].body)},
               "rust": {"status": case["rs"].status, "body_sha256": sha(case["rs"].body)},
               "reason": "", "request_b64": base64.b64encode(case["raw"]).decode()}
        (d / f"{key}.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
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

    def run_generated(self):
        rnd = random.Random(self.args.seed)
        cap = self.args.cap
        modes = [("apps", 0.6), ("admin", 0.2), ("server", 0.2)]
        sent = 0
        for mode, share in modes:
            now = time.time()
            gen = generators.RequestGen(rnd, self.tree.pki, now)
            names = [p[0] for p in generators.phases(now)]
            if mode != "apps":
                names = ["base", "imp-stale", "vpn-missing", "vpn-hs-stale", "base-again"]
            raws = generators.raws(gen)
            budget = int(cap * share)
            per_phase = max(1, (budget - len(raws)) // len(names))
            self.use_pair(mode, {"vpn_mode": mode})
            self.tree.write_base(now)
            for name in names:
                if self.out_of_budget() or sent >= cap:
                    break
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
                for _ in range(per_phase):
                    if self.out_of_budget() or sent >= cap:
                        break
                    self.exchange(gen.next(), "generated")
                    sent += 1
                self.end_phase()
            self.tree.write_base(time.time())
        if sent < cap:
            self.notes.append(f"generated: {sent} of the {cap} cap sent (time budget)")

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
        for kind, label, text in docs:
            if self.out_of_budget():
                self.notes.append("documents: stopped by the time budget")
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
                    self.deadline = time.monotonic() + self.args.budget
                if part in only:
                    getattr(self, f"run_{part}")()
        finally:
            self.stop()
        self.finish()

    def finish(self):
        # background lines (other threads): compared as sets
        if self.bg["python"] != self.bg["rust"]:
            self.fail("background_lines", {"python_only": sorted(redact_line(x) for x in self.bg["python"] - self.bg["rust"])[:20],
                                           "rust_only": sorted(redact_line(x) for x in self.bg["rust"] - self.bg["python"])[:20]})
        # once-per-change lines: per phase, where no difference was accepted
        for name, dq in self.deferred.items():
            if dq["accepted"]:
                self.counts["deferred_skipped_phases"] += 1
                continue
            if dq["python"] != dq["rust"] and deferred_pyjson(dq["python"] - dq["rust"], dq["rust"] - dq["python"]):
                # the pyjson-document class on a file's own line: Rust refused
                # a document json.loads reads (both fail closed: the lines
                # say every VPN-only request is denied / no impersonation)
                self.accepted_counts["pyjson-document"] += 1
                continue
            if dq["python"] != dq["rust"]:
                self.fail("deferred_lines", {"phase": name,
                                             "python_only": sorted(redact_line(x) for x in dq["python"] - dq["rust"])[:20],
                                             "rust_only": sorted(redact_line(x) for x in dq["rust"] - dq["python"])[:20]})
        for g in self.gates_seen:
            with g.lock:
                text = "\n".join(g.raw_lines)
            hit = SECRETS.find(text)
            if hit:
                self.fail("secret", {"where": f"{g.side} log", "secret": hit})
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
            f"documents {c['sent_document']}) equal={c['equal']} (allows {c['equal_allow']}) "
            f"accepted={dict(h.accepted_counts)} failures={fails or 0} in {time.monotonic() - h.t0:.0f}s")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rust", default=os.environ.get("GATE_RUST_BIN", ""))
    ap.add_argument("--rust-cmd", default="", help=argparse.SUPPRESS)  # JSON argv (the self-test's fake)
    ap.add_argument("--python-gate", default=os.environ.get("GATE_PY", str(REPO / "group-gate" / "group-gate.py")))
    ap.add_argument("--python", default=os.environ.get("GATE_PY_INTERP", sys.executable))
    ap.add_argument("--seed", type=int, default=int(os.environ.get("GATE_DIFF_SEED") or random.randrange(2 ** 31)))
    ap.add_argument("--cap", type=int, default=5000, help="generated requests per run (R5)")
    ap.add_argument("--budget", type=float, default=300, help="seconds (R5); parts stop early past it")
    ap.add_argument("--documents", type=int, default=30, help="mutated documents (one restart each)")
    ap.add_argument("--report-dir", default="gate-diff-report")
    ap.add_argument("--accepted", default=str(HERE / "accepted"))
    ap.add_argument("--only", default="", help="comma list of " + ",".join(PARTS))
    ap.add_argument("--suite-limit", type=int, default=0)
    args = ap.parse_args(argv)
    if not args.rust and not args.rust_cmd:
        ap.error("the Rust binary: --rust or GATE_RUST_BIN")
    print(f"gate-diff: seed {args.seed} (GATE_DIFF_SEED={args.seed} repeats this run)", flush=True)
    try:
        h = Harness(args)
        try:
            h.run()
        finally:
            h.tree.close()
    except HarnessError as e:
        print(f"gate-diff: harness error: {e}", file=sys.stderr)
        return 2
    print(summary_line(h), flush=True)
    for f in h.failures[:10]:
        print("gate-diff: FAIL " + json.dumps({k: f.get(k) for k in ("failure", "phase", "label", "request")},
                                              default=str)[:600], flush=True)
    print(f"gate-diff: report {Path(args.report_dir) / 'gate-diff-report.json'}", flush=True)
    return 0 if h.passed() else 1


if __name__ == "__main__":
    sys.exit(main())
