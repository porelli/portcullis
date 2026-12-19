"""JSON nesting depth: production Python's effective limit per context (Task 15 fix 1, C1).

CPython raises RecursionError past some nesting depth; where depends on the
context (the C stack already in use). group-gate.py parses JSON in the main
thread (start-up: the CRL order state), in background threads (the CRL
refresher, the opened-log writer) and in ThreadingHTTPServer handler threads
(every lazily loaded file, the access token's claims, the log port). This
measures, in each context, the deepest document each parser group-gate.py
uses still reads (`limit`; one level more raises), for arrays and objects,
and records the outcome at the Rust gate's boundaries (127 / 128: pyjson's
MAX_DEPTH; 4096 / 4097: PY_NESTING_FLOOR) and at Python's own (limit,
limit + 1). The Rust test (tests/depth.rs) checks the Rust limits are below
every one of these (fail closed) and refuses at each boundary + 1.

Parsers: `json.loads(str)` (json.load of policy / attributes /
impersonation / portal-apps), `json.loads(str, object_pairs_hook=...)`
(vpn.json), `json.loads(bytes)` (opened-log lines, the CRL order state),
PyJWT's `jwt.decode` (session claims; PyJWT turns RecursionError into
DecodeError, which session_claims reads as no claims).
"""

import base64
import http.server
import json
import socket
import threading

import jwt

DOCS = ("array", "object")
PARSERS = ("json_text", "json_pairs", "json_bytes", "jwt")
RUST_MAX_DEPTH = 127
RUST_NESTING_FLOOR = 4096


def _doc(kind, n):
    if kind == "array":
        return "[" * n + "]" * n
    return '{"a": ' * n + "1" + "}" * n


def _token(kind, n):
    def b64(s):
        return base64.urlsafe_b64encode(s.encode()).rstrip(b"=").decode()
    inner = "[" * (n - 1) + "]" * (n - 1) if kind == "array" else '{"a": ' * (n - 1) + "1" + "}" * (n - 1)
    return b64('{"alg": "none", "typ": "JWT"}') + "." + b64('{"x": ' + inner + "}") + "."


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reads(parser, kind, n):
    """True when the parser reads an n-deep document; False on RecursionError."""
    try:
        if parser == "json_text":
            json.loads(_doc(kind, n))
        elif parser == "json_pairs":
            json.loads(_doc(kind, n), object_pairs_hook=_pairs)
        elif parser == "json_bytes":
            json.loads(_doc(kind, n).encode())
        else:
            jwt.decode(_token(kind, n), options={"verify_signature": False})
        return True
    except RecursionError:
        return False
    except jwt.DecodeError as e:
        if isinstance(e.__cause__, RecursionError):
            return False
        raise


def _limit(parser, kind):
    lo, hi = RUST_NESTING_FLOOR, 30000
    if not _reads(parser, kind, lo) or _reads(parser, kind, hi):
        raise RuntimeError(f"{parser}/{kind}: the limit is outside {lo}..{hi}")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _reads(parser, kind, mid):
            lo = mid
        else:
            hi = mid
    return lo


def _measure():
    out = []
    for parser in PARSERS:
        for kind in DOCS:
            lim = _limit(parser, kind)
            depths = (RUST_MAX_DEPTH, RUST_MAX_DEPTH + 1, RUST_NESTING_FLOOR, RUST_NESTING_FLOOR + 1, lim, lim + 1)
            out.append({"parser": parser, "doc": kind, "limit": lim,
                        "reads": {str(n): _reads(parser, kind, n) for n in depths}})
    return out


def _in_thread():
    out = []
    t = threading.Thread(target=lambda: out.extend(_measure()))
    t.start()
    t.join()
    return out


def _in_handler():
    out = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            out.extend(_measure())
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = socket.create_connection(srv.server_address, timeout=120)
        c.sendall(b"GET / HTTP/1.0\r\n\r\n")
        c.recv(100)
        c.close()
    finally:
        srv.shutdown()
        srv.server_close()
    return out


def generate_depth_vectors():
    return {"rust_max_depth": RUST_MAX_DEPTH, "rust_nesting_floor": RUST_NESTING_FLOOR,
            "contexts": {"main": _measure(), "thread": _in_thread(), "handler": _in_handler()}}
