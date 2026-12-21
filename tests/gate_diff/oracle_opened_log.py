"""Task 12 oracle generator: the opened log and the log port
(opened_log.json).

`generate_opened_log_vectors()` records what group-gate.py does for:

- `json.dumps(s, ensure_ascii=False)` and `_log_field` over a hostile
  string corpus (controls, quotes, backslashes, C1, U+2028/9, non-BMP,
  combining marks, long texts);
- `OpenedLog.record()`'s line, byte for byte, and its day file name, over
  hand-made and SEEDED entries (every field hostile, methods in any order
  with unknown ids, VPN fields, empty sessions / hosts = no line);
- the (session, host) LRU: sequences of records with a small capacity →
  the sessions written, in order;
- the write failures' log texts (a directory below a regular file, a day
  file at DAY_FILE_MAX) with the scenario directory as `{DIR}`;
- `parse_rfc3339`, `encode_cursor` / `decode_cursor` and `log_query` over
  hand-made and SEEDED texts (LogPortTest's queries, Unicode digits, hour
  24, offsets, out-of-range normalisation, sub-microsecond fractions);
- `urllib.parse.urlsplit(target)`'s path and query for request targets;
- HTTP scenarios: a directory layout (day files with torn / long / bad
  lines, generation files, non-day names, a directory, a symlink) and raw
  requests sent to a real `LogServer(LogHandler)` on 127.0.0.1 → the raw
  answer with its `Server` and `Date` header lines removed, and the lines
  the gate printed;
- `prune(days, now)` over layouts → the count and the names left.

Deterministic (fixed seed, fixed times), so `oracle.py --check` compares
byte for byte.
"""

import base64
import contextlib
import datetime
import importlib.util
import io
import json
import os
import random
import shutil
import socket
import tempfile
import threading
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 1212
DOMAIN = "example.com"
NOW = datetime.datetime(2026, 11, 18, 10, 0, 0, 123456, tzinfo=datetime.timezone.utc)

_GG = None


def _load():
    global _GG
    if _GG is not None:
        return _GG
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = DOMAIN
        for k in ("GATE_MAP", "GATE_LOG_PORT", "GATE_OPENED_PRUNE_DAYS"):
            os.environ.pop(k, None)
        spec = importlib.util.spec_from_file_location("group_gate_opened", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _GG = module
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


HOSTILE = [
    "", "a", "bob", "Bob", "BOB@Example.COM", "x" * 300, "é" * 300, "\u0130stanbul", "ß", "ΣΑΣ",
    'quote"s', "back\\slash", "both\\\"", "new\nline", "tab\tchar", "\r\n", "\x00nul", "\x1f\x7f\x80\x9f\xa0",
    "\u2028sep\u2029", "\U0001F600 emoji", "e\u0301", "\u200bzero", "\ufeffbom", "\u0085nel",
    "Mozilla/5.0 \x01" + "x" * 400, "  spaced  ", "<script>&amp;", "\\u0041", "/", "'", "\x08\x0c",
    "\U0010ffff", "a" * 255 + "\x00" + "b", "\x7f" * 5 + "z",
]


def _cursor_list(c):
    return None if c is None else [c[0], c[1], c[2], c[3]]


# ── strings ───────────────────────────────────────────────────────────

def _strings(gg):
    return [{"s": s, "dumps": json.dumps(s, ensure_ascii=False), "field": gg._log_field(s, 256),
             "field5": gg._log_field(s, 5)} for s in HOSTILE]


# ── record lines ──────────────────────────────────────────────────────

def _entries(rng, gg):
    ids = list(gg.METHOD_IDS)
    out = [
        dict(user="bob", session="sid-1", host="grafana.example.com", app="Grafana",
             methods=["passkey_synced", "security_key"], ip="203.0.113.7", ua="Mozilla/5.0 \x01" + "x" * 400,
             act="", vpn=None),
        dict(user="Bob", session="bob@1700000001", host="Example.COM", app="example.com",
             methods=[], ip="", ua="", act="admin", vpn={"provider": "builtin", "device_id": "dev-1"}),
        dict(user="bob", session="", host="h.example.com", app="H", methods=[], ip="", ua="", act="", vpn=None),
        dict(user="bob", session="s", host="", app="H", methods=[], ip="", ua="", act="", vpn=None),
        dict(user="bob", session="\n\x00", host="h", app="H", methods=["nope", "password"], ip="1.2.3.4\n",
             ua="ua ", act="", vpn=None),
        dict(user="bob", session="s", host="\u0130" * 260, app="H", methods=list(reversed(ids)), ip="x" * 80,
             ua="u", act="a" * 300, vpn={"provider": "p\x00" * 200, "device_id": "\u2028d"}),
    ]
    for _ in range(200):
        pick = lambda: rng.choice(HOSTILE) if rng.random() < 0.7 else "".join(
            rng.choice(["a", "Z", "\x00", "\"", "\\", "é", "\u2028", "\U0001F600", "\x85", " ", "İ", "\x7f"])
            for _ in range(rng.randrange(0, 40)))
        out.append(dict(user=pick(), session=pick() or "s", host=pick() or "h", app=pick(),
                        methods=rng.sample(ids + ["nope", "hwk"], rng.randrange(0, 5)), ip=pick(), ua=pick(),
                        act=pick(), vpn=None if rng.random() < 0.6 else
                        {"provider": pick(), "device_id": pick()}))
    return out


def _record_lines(gg, rng):
    out = []
    for e in _entries(rng, gg):
        d = tempfile.mkdtemp()
        try:
            log = gg.OpenedLog(os.path.join(d, "opened"), gid=os.getgid())
            log.record(e["user"], e["session"], e["host"], e["app"], e["methods"], e["ip"], e["ua"],
                       act=e["act"], now=NOW, vpn=e["vpn"])
            assert log.flush()
            files = []
            od = os.path.join(d, "opened")
            for name in sorted(os.listdir(od)) if os.path.isdir(od) else []:
                with open(os.path.join(od, name), "rb") as f:
                    files.append({"name": name, "data": b64(f.read())})
            out.append({"entry": e, "now": int(NOW.timestamp()), "files": files})
        finally:
            shutil.rmtree(d)
    return out


def _lru(gg):
    cases = [
        (2, ["a", "b", "a", "c", "a", "b"]),
        (1, ["a", "a", "b", "a", "b", "b"]),
        (3, ["a", "b", "c", "d", "a", "b", "c", "d"]),
        (3, ["a", "b", "c", "a", "d", "b", "e", "a"]),
        (10000, ["a", "b", "a"]),
    ]
    out = []
    for cap, seq in cases:
        d = tempfile.mkdtemp()
        try:
            log = gg.OpenedLog(os.path.join(d, "opened"), capacity=cap, gid=os.getgid())
            for sid in seq:
                log.record("bob", sid, "h.example.com", "H", ["security_key"], "", "", now=NOW)
                assert log.flush()
            with open(os.path.join(d, "opened", "2026-11-18.jsonl")) as f:
                written = [json.loads(x)["session"] for x in f]
            out.append({"capacity": cap, "sessions": seq, "written": written})
        finally:
            shutil.rmtree(d)
    return out


def _failures(gg):
    out = []
    # A directory below a regular file: mkdir fails (ENOTDIR).
    d = tempfile.mkdtemp()
    try:
        blocker = os.path.join(d, "file")
        open(blocker, "w").close()
        log = gg.OpenedLog(os.path.join(blocker, "opened"), gid=os.getgid())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            for i in range(3):
                log.record("bob", f"s{i}", "h.example.com", "H", [], "", "", now=NOW)
                assert log.flush()
        out.append({"case": "under_file", "printed": buf.getvalue().replace(d, "{DIR}").splitlines(),
                    "last_error": log._last_error.replace(d, "{DIR}")})
        # A day file at DAY_FILE_MAX.
        small = gg.OpenedLog(os.path.join(d, "opened"), gid=os.getgid())
        small.DAY_FILE_MAX = 1
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            small.record("bob", "z", "h.example.com", "H", [], "", "", now=NOW)
            assert small.flush()
        out.append({"case": "day_file_max_1", "printed": buf.getvalue().replace(d, "{DIR}").splitlines(),
                    "last_error": small._last_error.replace(d, "{DIR}")})
    finally:
        shutil.rmtree(d)
    return out


# ── query parsing ─────────────────────────────────────────────────────

RFC_TEXTS = [
    "2026-11-18T10:00:00Z", "2026-11-18t10:00:00z", "2026-11-18T10:00:00.5Z", "2026-11-18T11:00:00.5+01:00",
    "2026-11-18T10:00:00.0000001Z", "2026-11-18T10:00:00.000000000Z", "2026-11-18T10:00:00.1234567890Z",
    "2026-11-18T10:00:00.123456789Z", "2026-11-18T10:00:00.000001Z", "2026-11-18T10:00:00.0000010Z",
    "2026-11-18T10:00:00.000000٠Z", "2026-11-18T10:00:00.٥Z", "٢٠٢٦-11-18T10:00:00Z", "2026-11-18T10:00:00+٠١:00",
    "2026-11-18T24:00:00Z", "2026-11-18T24:00:00.5Z", "2026-11-18T24:00:01Z", "2026-12-31T24:00:00Z",
    "9999-12-31T24:00:00Z", "9999-12-31T23:59:59.999999Z", "9999-12-31T23:59:59.9999991Z",
    "9999-12-31T23:59:59.5Z", "9999-12-31T23:59:59-23:59", "0001-01-01T00:00:00+23:59",
    "0001-01-01T00:00:00Z", "0001-01-01T00:00:00-00:01", "0000-01-01T00:00:00Z", "2026-13-40T10:00:00Z",
    "2026-02-29T10:00:00Z", "2024-02-29T10:00:00Z", "2026-11-18T10:60:00Z", "2026-11-18T10:00:60Z",
    "2026-11-18T10:00:00+24:00", "2026-11-18T10:00:00+23:60", "2026-11-18T10:00:00-00:00",
    "2026-11-18T10:00:00Z\n", "2026-11-18T10:00:00+01:00\n", "2026-11-18T10:00:00", "2026-11-18",
    "2026-11-18T10:00:00 01:00", "2026-11-18 10:00:00Z", "2026-11-18T10:00:00.Z", "yesterday", "",
    " 2026-11-18T10:00:00Z", "2026-11-18T10:00:00Z ", "2026-11-18T10:00:00.5\n", "2026-11-18T10:00:00+01:00:00",
    "2026-11-18T10:00:00.1234567890+01:00", "1969-12-31T23:59:59.999999Z", "1970-01-01T00:00:00Z",
    # Year 0: fromisoformat refuses it, except hour 24 on 0000-12-31 rolling into 0001-01-01.
    "0000-12-31T24:00:00Z", "0000-12-31T24:00:00.5Z", "0000-12-31T24:00:00.0000001Z", "0000-12-31T24:00:00-05:00",
    "0000-12-31T24:00:00+05:00", "0000-12-31T24:00:00+00:01", "0000-12-31T24:00:00-23:59", "0000-12-30T24:00:00Z",
    "0000-12-32T24:00:00Z", "0000-13-31T24:00:00Z", "0000-11-30T24:00:00Z", "0000-12-31T24:00:01Z",
    "0000-12-31T23:59:59Z", "0000-02-29T24:00:00Z", "2025-02-29T24:00:00Z", "2024-02-29T24:00:00Z",
    "2025-04-30T24:00:00Z", "2025-04-31T24:00:00Z",
    # Day 0 with hour 24: CPython 3.15.2 (the production image) rolls it to day 1; 3.15.3 refuses it.
    "2026-11-00T24:00:00Z", "2026-01-00T24:00:00-05:00", "2026-11-00T24:00:01Z", "2026-11-00T23:00:00Z",
    "0000-01-00T24:00:00Z", "0001-01-00T24:00:00Z", "2026-00-00T24:00:00Z", "2026-11-00T24:00:00.5Z",
]


def _rfc_corpus(rng):
    out = list(RFC_TEXTS)
    base = "2026-11-18T10:00:00.5+01:00"
    alphabet = ["0", "9", "٩", "²", "T", "t", "Z", "z", "+", "-", ":", ".", "\n", " ", "2", "4", "6"]
    for _ in range(600):
        s = list(rng.choice(RFC_TEXTS[:30] + [base]))
        for _ in range(rng.randrange(1, 3)):
            op = rng.randrange(3)
            i = rng.randrange(len(s) + 1)
            if op == 0 and s:
                s[min(i, len(s) - 1)] = rng.choice(alphabet)
            elif op == 1:
                s.insert(i, rng.choice(alphabet))
            elif s:
                del s[min(i, len(s) - 1)]
        out.append("".join(s))
    return out


def _rfc(gg, corpus):
    out = []
    for t in corpus:
        r = gg.parse_rfc3339(t)
        out.append({"text": t, "iso": None if r is None else r.isoformat()})
    return out


def _cursors(gg, rng):
    enc = []
    tuples = [("2026-11-18", 0, 0, ""), ("2026-11-18", 12, 1763460000, "a" * 32), ("0001-01-01", 0, 0, ""),
              ("1960-01-01", 0, -315619200, ""), ("9999-12-31", 9999999999, 99999999999, "0" * 32),
              ("2026-11-18", 1, 2, "0123456789abcdef0123456789abcdef")]
    for t in tuples:
        enc.append({"cursor": list(t), "text": gg.encode_cursor(t)})
    good = gg.encode_cursor(("2026-11-18", 0, 0, ""))
    texts = [e["text"] for e in enc] + [
        "", "***", good + "A", good + "\n", good[:-1], "A", "AA", "AAA", "AAAA", "x" * 97, "x" * 96,
        good.replace("Z", "z"),
    ]
    raws = [b"gg2|2026-11-18|01|0|", b"gg2|2026-02-30|0|0|", b"gg2|2026-11-18|0|999999999999|",
            b"gg1|2026-11-18|0|0", b"gg2|2026-11-18|0|0|ABC", b"gg2|2026-11-18|0|0|" + b"A" * 32,
            b"gg2|2026-11-18|0|0|\n", b"gg2|2026-11-18|0|0|" + b"a" * 32 + b"\n", b"gg2|0000-01-01|0|0|",
            b"gg2|2026-11-18|-1|0|", b"gg2|2026-11-18|0|-1|", b"gg2|2026-11-18|10000000000|0|",
            b"gg2|2026-11-18|9999999999|0|", b"gg2|\xd9\xa2026-11-18|0|0|", b"gg2|2026-11-18|0|0||",
            b"gg2|2026-11-18|0|0", b"gg2|2026-11-18|0|99999999999|", b"gg2|2026-1-18|0|0|"]
    for r in raws:
        texts.append(base64.urlsafe_b64encode(r).decode().rstrip("="))
        texts.append(base64.urlsafe_b64encode(r).decode())
    for _ in range(200):
        s = list(rng.choice(texts[:6]))
        if s:
            i = rng.randrange(len(s))
            s[i] = rng.choice("AQgw_-+/=0aZ\n")
        texts.append("".join(s))
    dec = []
    for t in texts:
        try:
            dec.append({"text": t, "cursor": list(gg.decode_cursor(t))})
        except ValueError as e:
            dec.append({"text": t, "error": str(e)})
    return {"encode": enc, "decode": dec}


LPT_QUERIES = [
    "limit=0", "limit=10001", "limit=20000", "limit=-1", "limit=1.5", "limit=", "limit=abc", "limit=00001",
    "limit=01", "limit=%2B5", "from=2026-11-18", "from=2026-11-18T10:00:00", "from=yesterday", "from=",
    "from=2026-11-18T10:00:00+01:00", "from=2026-13-40T10:00:00Z", "limit=1&limit=2",
    "since=2026-11-18T10:00:00Z", "x", "from=0001-01-01T00:00:00%2B23:59", "from=9999-12-31T23:59:59.5Z",
    "from=9999-12-31T23:59:59-23:59", "cursor=", "cursor=***", "", "limit=1", "limit=10000", "limit=9999",
    "limit=%31", "from=2026-11-18T10:00:00Z", "from=2026-11-18T10:00:00.5Z&limit=3",
    "from=" + urllib.parse.quote("2026-11-18T11:00:00.5+01:00"), "from=2026-11-18T10:00:00.0000001Z",
    "a=1&b=2&c=3&d=4", "a=1&b=2&c=3&d=4&e=5", "limit=1&&", "&", "=", "limit", "limit=1&", "&limit=1",
    "LIMIT=1", "limit=1+", "limit=+1", "from+=x", "fr%6Fm=2026-11-18T10:00:00Z", "%66rom=x&limit=2",
    "zeta=1&alpha=2", "b=1&a=2", "from=x&cursor=y", "cursor=y&from=x", "limit=1;from=x", "limit=%FF",
    "%FF=1", "from=2026-11-18T10:00:00Z&from=2026-11-18T10:00:00Z", "limit=1&cursor=***",
    "cursor=***&limit=0", "limit=0&cursor=***", "unknown=1&limit=0", "from=2026-11-18T10%3A00%3A00Z",
    "from=2026-11-18T24:00:00Z", "from=1969-12-31T23:59:59.5Z", "from=0001-01-01T00:00:00Z",
    "from=2026-11-18T10:00:00%0A", "limit=10%00", "é=1", "limit=١", "from=2026-11-18T10:00:00.%D9%A5Z",
    "from=0000-12-31T24:00:00Z", "from=0000-12-31T24:00:00.5Z", "from=0000-12-31T24:00:00-05:00",
    "from=0000-12-31T24:00:00%2B05:00", "from=0000-12-31T24:00:00%2B00:00", "from=0000-12-30T24:00:00Z",
]


def _queries(gg, rng, rfc, cursors):
    qs = list(LPT_QUERIES)
    good = gg.encode_cursor(("2026-11-18", 0, 0, ""))
    qs += ["cursor=" + good, "cursor=" + good + "A", f"cursor={good}&from=2026-11-18T10:00:00Z",
           f"cursor={good}&cursor={good}", f"cursor={good}&limit=5"]
    parts = (["from=" + urllib.parse.quote(t, safe="") for t in rfc[:80]]
             + ["from=" + t.replace("+", "%2B") for t in rfc[:40]]
             + ["cursor=" + c["text"] for c in cursors["decode"][:60]]
             + ["limit=" + x for x in ["1", "0", "10000", "10001", "05", "abc", "", "99999", "100000"]]
             + ["x=1", "x", "", "from", "cursor=", "limit"])
    for _ in range(700):
        n = rng.randrange(1, 6)
        qs.append("&".join(rng.choice(parts) for _ in range(n)))
    out = []
    for q in qs:
        try:
            f, c, lim = gg.log_query(q)
            out.append({"query": q, "from_key": f, "cursor": _cursor_list(c), "limit": lim})
        except ValueError as e:
            out.append({"query": q, "error": str(e)})
    return out


def _urlsplit(rng):
    targets = ["/v1/log", "/v1/log?limit=1", "/v1/log?limit=1#frag", "/v1/log#a?b", "http://x/v1/log?q=1",
               "//v1/log", "/v1/log/", "/v1/log/x", "/V1/log", "/v1/log?", "?limit=1", "", "*",
               "http://[::1]/v1/log", "http://[bad/v1/log", "x:/v1/log", "1x:/v1/log", "/v1/log?a?b",
               "/v1/%6Cog", " /v1/log", "\x01/v1/log", "/v1/log?\x00", "\u00e9/v1/log"]
    out = []
    for t in targets:
        try:
            p = urllib.parse.urlsplit(t)
            out.append({"target": t, "path": p.path, "query": p.query, "fragment": p.fragment})
        except ValueError:
            out.append({"target": t, "error": True})
    return out


# ── HTTP scenarios ────────────────────────────────────────────────────

def _line(t, host="a.example.com", **kw):
    return {"time": t, "user": "bob", "session": "s1", "host": host, "app": "A", "methods": ["hwk"],
            "ip": "192.0.2.1", "ua": "UA", "act": "", **kw}


def _jl(*docs):
    return b"".join((json.dumps(d, separators=(",", ":")) + "\n").encode() for d in docs)


GEN_A = "0123456789abcdef0123456789abcdef"
GEN_B = "fedcba9876543210fedcba9876543210"


# The Rust gate serves a line nested up to this deep and fails the read past
# it (pyjson::PY_NESTING_FLOOR). Python's own limit in a log port handler
# thread is host-dependent (~7000): measured through the real server, it
# must be at least PY_MIN_LIMIT on this machine (else generating / checking
# fails) and is never recorded (fix round 2, CI-2); FAR is well past it.
RUST_NESTING_FLOOR = 4096
PY_MIN_LIMIT = RUST_NESTING_FLOOR + 1024
FAR = 30000


def _deep_line(n):
    """A line record() could have written, nested n levels deep (n >= 2)."""
    return b'{"time":"2026-11-18T10:00:03Z","a":' + b"[" * (n - 1) + b"]" * (n - 1) + b"}\n"


def _invalid_deep_line(n):
    """A record-headed line json.loads refuses, truncated n levels deep (fix
    round 2, N3: past Python's limit its RecursionError fails the read)."""
    return b'{"time":"2026-11-18T10:00:03Z","a":' + b"[" * (n - 1) + b"\n"


def _depth_layout(n, valid=True):
    line = _deep_line(n) if valid else _invalid_deep_line(n)
    return [("file", "2026-11-18.jsonl", _jl(_line("2026-11-18T10:00:00Z")) + line
             + _jl(_line("2026-11-18T10:00:05Z")))]


def _layouts(depths=True):
    deep = b'{"time":"2026-11-18T10:00:03Z","a":' + b"[" * 3000 + b"]" * 3000 + b"}\n"
    long_line = (b'{"time":"2026-11-18T10:00:04Z","ua":"' + b"y" * 70000 + b'"}\n')
    depth = {}
    if depths:
        # The Rust floor ±1 and well past Python's limit, valid and invalid
        # (invalid: also pyjson's MAX_DEPTH boundary).
        for n in (RUST_NESTING_FLOOR, RUST_NESTING_FLOOR + 1, FAR):
            depth[f"depth_{n}"] = _depth_layout(n)
        for n in (127, 128, RUST_NESTING_FLOOR, RUST_NESTING_FLOOR + 1, FAR):
            depth[f"invalid_{n}"] = _depth_layout(n, valid=False)
    return depth | {
        "two_days": [
            ("file", "2026-11-17.jsonl", _jl(_line("2026-11-17T23:59:59Z", "d1.example.com"))),
            ("file", "2026-11-18.jsonl", _jl(_line("2026-11-18T10:00:00Z", "a.example.com"),
                                             _line("2026-11-18T10:00:02Z", "c.example.com"),
                                             _line("2026-11-18T10:00:01Z", "b.example.com"))
             + b'not json\n{"time":"x"}\n{"time":"2026-11-18T10:00:09Z","bad":}\n'
             + b'{"time":"2026-13-45T99:99:99Z",}\n' + deep + long_line
             + b'{"time":"2026-11-18T10:00:05Z","nan":NaN,"s":"\\ud800"}\n'
             + b'{"time":"2026-11-18T10:00:06Z"}\r\n'
             + b'{"time":"2026-11-18T11:00:00Z","host":"torn'),
            ("file", "notes.txt", _jl(_line("2026-11-18T12:00:00Z"))),
            ("dir", "2026-11-19.jsonl", b""),
            ("file", "2026-02-30.jsonl", _jl(_line("2026-02-30T10:00:00Z"))),
            ("file", "2026-11-20.jsonl", b""),
        ],
        "bad_time_served": [
            ("file", "2026-11-18.jsonl", _jl(_line("2026-11-18T10:00:00Z")) + b'{"time":"2026-13-45T10:00:00Z"}\n'),
        ],
        "generations": [
            ("file", ".2026-11-18.gen", GEN_A.encode()),
            ("file", "2026-11-18.jsonl", _jl(*[_line("2026-11-18T10:00:00Z", f"h{i}.example.com") for i in range(4)])),
            ("file", ".2026-11-19.gen", b"  " + GEN_B.encode() + b"\n"),
            ("file", "2026-11-19.jsonl", _jl(_line("2026-11-19T10:00:00Z"))),
            ("file", ".2026-11-20.gen", b"NOT-A-TOKEN"),
            ("file", "2026-11-20.jsonl", _jl(_line("2026-11-20T10:00:00Z"))),
        ],
        "gen_is_dir": [
            ("dir", ".2026-11-18.gen", b""),
            ("file", "2026-11-18.jsonl", _jl(_line("2026-11-18T10:00:00Z"))),
        ],
        "symlinked_day": [
            ("file", "2026-11-18.jsonl", _jl(_line("2026-11-18T10:00:00Z"))),
            ("symlink_out", "2026-11-19.jsonl", _jl(_line("2026-11-19T10:00:00Z", "secret.example.com"))),
        ],
        "dir_symlink": "dir_symlink",
        "missing": "missing",
        "empty": [],
        "many": [
            ("file", "2026-11-18.jsonl", _jl(*[_line("2026-11-18T10:00:%02dZ" % (i % 60), f"h{i}.example.com")
                                               for i in range(30)])),
        ],
    }


def _build(root, layout):
    d = os.path.join(root, "opened")
    if layout == "missing":
        return d
    if layout == "dir_symlink":
        target = os.path.join(root, "elsewhere")
        os.mkdir(target)
        with open(os.path.join(target, "2026-11-18.jsonl"), "wb") as f:
            f.write(_jl(_line("2026-11-18T10:00:00Z", "secret.example.com")))
        os.symlink(target, d)
        return d
    os.mkdir(d)
    for kind, name, data in layout:
        p = os.path.join(d, name)
        if kind == "file":
            with open(p, "wb") as f:
                f.write(data)
        elif kind == "dir":
            os.mkdir(p)
        elif kind == "symlink_out":
            out = os.path.join(root, "outside-" + name)
            with open(out, "wb") as f:
                f.write(data)
            os.symlink(out, p)
    return d


def _layout_spec(layout):
    if isinstance(layout, str):
        return layout
    return [{"kind": k, "name": n, "data": b64(d)} for k, n, d in layout]


def _requests(gg):
    c = gg.encode_cursor
    g = [
        b"GET /v1/log HTTP/1.0\r\n\r\n",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /v1/log?limit=2 HTTP/1.0\r\n\r\n",
        b"GET /v1/log?limit=1 HTTP/1.0\r\n\r\n",
        b"GET /v1/log?from=2026-11-18T10:00:01Z HTTP/1.0\r\n\r\n",
        b"GET /v1/log?from=2026-11-18T10:00:00.0000001Z HTTP/1.0\r\n\r\n",
        b"GET /v1/log?from=2026-11-19T00:00:00Z HTTP/1.0\r\n\r\n",
        b"GET /v1/log?from=1960-01-01T00:00:00Z&limit=1 HTTP/1.0\r\n\r\n",
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 0, 0, ""))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 0, 0, GEN_A))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 0, 0, GEN_B))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 5, 0, ""))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 5, 0, GEN_A))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-18", 9999999, 0, ""))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-17", 0, 7, GEN_A))).encode(),
        ("GET /v1/log?cursor=%s&limit=1 HTTP/1.0\r\n\r\n" % c(("2026-11-19", 0, 7, GEN_B))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-21", 0, 7, ""))).encode(),
        ("GET /v1/log?cursor=%s HTTP/1.0\r\n\r\n" % c(("2026-11-21", 0, 7, GEN_A))).encode(),
        b"GET /v1/log?limit=0 HTTP/1.0\r\n\r\n",
        b"GET /v1/log?x HTTP/1.0\r\n\r\n",
        b"GET /v1/log?zeta=1&alpha=2 HTTP/1.0\r\n\r\n",
        b"GET /v1/log?%E9=1 HTTP/1.0\r\n\r\n",
        b"GET /v1/log?\xe9=1 HTTP/1.0\r\n\r\n",
        b"GET /v1/log/x HTTP/1.0\r\n\r\n",
        b"GET / HTTP/1.0\r\n\r\n",
        b"GET //v1/log HTTP/1.0\r\n\r\n",
        b"GET ///v1/log?limit=1 HTTP/1.0\r\n\r\n",
        b"GET http://x/v1/log?limit=1 HTTP/1.0\r\n\r\n",
        b"GET http://[bad/v1/log HTTP/1.0\r\n\r\n",
        b"GET /v1/log#frag HTTP/1.0\r\n\r\n",
        b"HEAD /v1/log HTTP/1.0\r\n\r\n",
        b"POST /v1/log HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}",
        b"PUT /v1/log HTTP/1.0\r\n\r\n",
        b"DELETE /v1/log HTTP/1.0\r\n\r\n",
        b"OPTIONS * HTTP/1.0\r\n\r\n",
        b"FOO /v1/log HTTP/1.0\r\n\r\n",
        b"get /v1/log HTTP/1.0\r\n\r\n",
        b"GET /v1/log\r\n",
        b"GET /v1/log?limit=1\r\n",
        b"HEAD /v1/log\r\n",
        b"GET\r\n\r\n",
        b"GET /v1/log HTTP/1.0 extra\r\n\r\n",
        b"GET /v1/log HTTP/x\r\n\r\n",
        b"GET /v1/log HTTP/1\r\n\r\n",
        b"GET /v1/log HTTP/1.0.1\r\n\r\n",
        b"GET /v1/log HTTP/01.00000000001\r\n\r\n",
        b"GET /v1/log HTTP/1.\xb2\r\n\r\n",
        b"GET /v1/log \xe9HTTP/1.0\r\n\r\n",
        b"GET /v1/log HTTP/2.0\r\n\r\n",
        b"GET /v1/log HTTP/3.1\r\n\r\n",
        b"GET /v1/<log> HTTP/9\r\n\r\n",
        b"GET\xa0/v1/log\xa0HTTP/1.0\r\n\r\n",
        b"GET\x85/v1/log HTTP/1.0\r\n\r\n",
        b"\r\n",
        b"",
        b"GET /v1/log HTTP/1.0\r\n",
        b"GET /v1/log HTTP/1.0\n\n",
        b"GET /v1/log HTTP/1.0",
    ]
    # (prefix, a unit repeated n times, suffix): long requests stay small.
    specs = [(raw, b"", 0, b"") for raw in g] + [
        (b"GET /v1/log HTTP/1.0\r\n", b"X-A: b\r\n", 100, b"\r\n"),
        (b"GET /v1/log HTTP/1.0\r\n", b"X-A: b\r\n", 101, b"\r\n"),
        (b"HEAD /v1/log HTTP/1.0\r\n", b"X-A: b\r\n", 101, b"\r\n"),
        (b"GET /v1/log HTTP/1.0\r\nX-A: ", b"a", 65530, b"\r\n\r\n"),
        (b"GET /v1/log HTTP/1.0\r\nX-A: ", b"a", 65540, b"\r\n\r\n"),
        (b"GET /", b"a", 65540, b" HTTP/1.0\r\n\r\n"),
        (b"GET /", b"a", 65520, b" HTTP/1.0\r\n\r\n"),
    ]
    return specs


def _expand(spec):
    prefix, unit, n, suffix = spec
    return prefix + unit * n + suffix


def _ask(port, raw):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        if raw:
            s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except ConnectionResetError:
                break
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    finally:
        s.close()


def strip_server_date(resp: bytes) -> bytes:
    """The answer without its `Server:` and `Date:` header lines (status
    line and headers end at the first blank line)."""
    head, sep, body = resp.partition(b"\r\n\r\n")
    if not sep or not head.startswith(b"HTTP/"):
        return resp
    lines = [ln for ln in head.split(b"\r\n") if not ln.startswith((b"Server: ", b"Date: "))]
    return b"\r\n".join(lines) + sep + body


def _http(gg):
    requests = _requests(gg)
    srv = gg.LogServer(("127.0.0.1", 0), gg.LogHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old = gg.OPENED_LOG
    out = []
    try:
        _py_nesting_limit(gg, port)  # fails unless PY_MIN_LIMIT <= it < FAR here
        for name, layout in _layouts().items():
            root = tempfile.mkdtemp()
            try:
                d = _build(root, layout)
                gg.OPENED_LOG = gg.OpenedLog(d, gid=os.getgid())
                answers = []
                for spec in requests:
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        resp = _ask(port, _expand(spec))
                    answers.append({"answer": b64(strip_server_date(resp)), "printed": buf.getvalue().splitlines()})
                out.append({"layout": name, "files": _layout_spec(layout), "answers": answers})
            finally:
                shutil.rmtree(root)
    finally:
        gg.OPENED_LOG = old
        srv.shutdown()
        srv.server_close()
    return {"requests": [[b64(p), b64(u), n, b64(s)] for p, u, n, s in requests], "layouts": out,
            "python_min_limit": PY_MIN_LIMIT, "far": FAR, "rust_nesting_floor": RUST_NESTING_FLOOR}


def _py_nesting_limit(gg, port):
    """The deepest line the log port still serves (200; one level more is
    its RecursionError 500), found by bisection through the real server."""
    def served(n):
        root = tempfile.mkdtemp()
        try:
            gg.OPENED_LOG = gg.OpenedLog(_build(root, _depth_layout(n)), gid=os.getgid())
            with contextlib.redirect_stdout(io.StringIO()):
                resp = _ask(port, b"GET /v1/log HTTP/1.0\r\n\r\n")
            if resp.startswith(b"HTTP/1.0 200 "):
                return True
            if resp.startswith(b"HTTP/1.0 500 "):
                return False
            raise RuntimeError(f"unexpected log port answer at depth {n}: {resp[:60]!r}")
        finally:
            shutil.rmtree(root)
    lo, hi = PY_MIN_LIMIT, FAR
    if not served(lo) or served(hi):
        raise RuntimeError(f"the log port's nesting limit is outside {lo}..{hi - 1} on this machine "
                           f"(the Rust floor {RUST_NESTING_FLOOR} + a 1024 margin .. well past it)")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if served(mid):
            lo = mid
        else:
            hi = mid
    return lo


# ── pruning ───────────────────────────────────────────────────────────

def _prune(gg):
    today = datetime.date(2026, 11, 18)
    def day(age):
        return (today - datetime.timedelta(days=age)).isoformat()
    base = [("file", day(a) + ".jsonl", b"x\n") for a in (30, 9, 8, 7, 2, 0, -1)]
    base += [("file", "notes.txt", b""), ("file", f".{day(9)}.gen", GEN_A.encode()),
             ("file", f".{day(7)}.gen", GEN_A.encode()), ("file", ".2026-10-01.gen", b"0" * 32),
             ("file", ".٢٠٢٦-01-01.gen", b""), ("file", ".2026-01-01.gen.tmp", b""),
             ("dir", day(20) + ".jsonl", b""), ("symlink_out", day(15) + ".jsonl", b"keep\n"),
             ("file", "2026-02-30.jsonl", b""), ("file", day(12) + ".jsonl\n", b"")]
    cases = [("base", base, d) for d in (0, 1, 7, 8, 30, 99999)] + [
        ("missing", "missing", 7), ("dir_symlink", "dir_symlink", 7), ("empty", [], 7)]
    out = []
    for name, layout, days in cases:
        root = tempfile.mkdtemp()
        try:
            d = _build(root, layout)
            log = gg.OpenedLog(d, gid=os.getgid())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    n = log.prune(days, now=datetime.datetime(2026, 11, 18, 23, 0, tzinfo=datetime.timezone.utc))
                    err = None
                except Exception as e:  # noqa: BLE001
                    n, err = None, f"{type(e).__name__}: {e}"
            left = sorted(os.listdir(d)) if os.path.isdir(d) else None
            out.append({"layout": name, "files": _layout_spec(layout), "days": days, "today": [2026, 11, 18],
                        "removed": n, "error": err, "left": left, "printed_lines": len(buf.getvalue().splitlines())})
        finally:
            shutil.rmtree(root)
    return out


def generate_opened_log_vectors():
    gg = _load()
    rng = random.Random(SEED)
    rfc = _rfc_corpus(rng)
    cursors = _cursors(gg, rng)
    return {
        "constants": {"DAY_FILE_MAX": gg.OpenedLog.DAY_FILE_MAX, "FIELD_MAX": gg.OpenedLog.FIELD_MAX,
                      "QUEUE_MAX": gg.OpenedLog.QUEUE_MAX, "LOG_EVERY": gg.OpenedLog.LOG_EVERY,
                      "LINE_MAX": gg.OpenedLog.LINE_MAX, "LOG_PATH": gg.LOG_PATH,
                      "LOG_ANSWER_MAX": gg.LOG_ANSWER_MAX, "LOG_LIMIT_DEFAULT": gg.LOG_LIMIT_DEFAULT,
                      "LOG_LIMIT_MAX": gg.LOG_LIMIT_MAX, "LOG_MAX_CONNECTIONS": gg.LOG_MAX_CONNECTIONS,
                      "LOG_REQUEST_DEADLINE": gg.LOG_REQUEST_DEADLINE, "LogHandler.timeout": gg.LogHandler.timeout},
        "strings": _strings(gg),
        "lines": _record_lines(gg, rng),
        "lru": _lru(gg),
        "failures": _failures(gg),
        "rfc3339": _rfc(gg, rfc),
        "cursors": cursors,
        "log_query": _queries(gg, rng, rfc, cursors),
        "urlsplit": _urlsplit(rng),
        "http": _http(gg),
        "prune": _prune(gg),
    }
