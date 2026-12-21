"""JSON nesting depth against production Python (Task 15 fix 1 C1, fix 2 N1 / N3 / CI-2).

CPython raises RecursionError past some nesting depth. Where that happens
depends on the host's C stack (3.15.2's stack protection) and on the context:
the main thread (start-up: the CRL order state), background threads (the CRL
refresher, the opened-log writer) or ThreadingHTTPServer handler threads
(every lazily loaded file, the access token's claims, the log port). It is
about 7000 levels in the production image, but the exact number differs
between hosts (7032 on a GitHub runner, 7048 on another host, for the same
image), so it is never recorded. Instead the generator measures it on THIS
machine and FAILS unless every context's limit is at least `PY_MIN_LIMIT`
(the Rust floor 4096 + a 1024 margin) and below `FAR` (fail closed:
`oracle.py --check` then fails). What is recorded is machine-independent:
the outcome at the Rust gate's boundaries (126 / 127 / 128: pyjson's
MAX_DEPTH; 4095 / 4096 / 4097: PY_NESTING_FLOOR) and well past Python's
limit (`FAR`).

Rows:
- `valid`: an n-deep document per parser and container kind;
- `invalid` (N1): an n-deep text json.loads refuses — truncated, a wrong
  closer at the end, a bad token at the bottom, and truncated inside an
  object value (`{"users": [[[…`) — per parser. Python raises ValueError
  below its limit and RecursionError past it; the Rust gate's pyjson must
  give Python's ValueError text up to 127 and refuse it as too deep past
  127 (stricter), never Python's ordinary error past Python's limit;
- `portal` (N3): `load_portal_apps()` in a handler thread over a
  portal-apps.json n levels deep, valid or truncated: apps, no apps, or
  RecursionError (its loader catches only OSError / ValueError, so the
  portal page fails).

Parsers: `json.loads(str)` (json.load of policy / attributes /
impersonation / portal-apps), `json.loads(str, object_pairs_hook=...)`
(vpn.json), `json.loads(bytes)` (opened-log lines, the CRL order state),
PyJWT's `jwt.decode` (session claims; PyJWT turns RecursionError into
DecodeError, which session_claims reads as no claims).
"""

import base64
import contextlib
import http.server
import io
import json
import os
import socket
import tempfile
import threading

import jwt

import oracle_policy

KINDS = ("array", "object")
PARSERS = ("json_text", "json_pairs", "json_bytes", "jwt")
RUST_MAX_DEPTH = 127
RUST_NESTING_FLOOR = 4096
MARGIN = 1024
PY_MIN_LIMIT = RUST_NESTING_FLOOR + MARGIN
FAR = 30000
DEPTHS = (RUST_MAX_DEPTH - 1, RUST_MAX_DEPTH, RUST_MAX_DEPTH + 1,
          RUST_NESTING_FLOOR - 1, RUST_NESTING_FLOOR, RUST_NESTING_FLOOR + 1, FAR)
SHAPES = ("truncated", "bad_tail", "bad_token", "in_object_value")


def valid_doc(kind, n):
    if kind == "array":
        return "[" * n + "]" * n
    return '{"a": ' * n + "1" + "}" * n


def invalid_doc(kind, shape, n):
    """An n-deep text json.loads refuses (its scan reaches depth n first)."""
    if shape == "in_object_value":
        inner = "[" if kind == "array" else '{"a": '
        return '{"users": ' + inner * (n - 1)
    if kind == "array":
        return {"truncated": "[" * n, "bad_tail": "[" * n + "]" * (n - 1) + "}",
                "bad_token": "[" * n + "x" + "]" * n}[shape]
    return {"truncated": '{"a": ' * n, "bad_tail": '{"a": ' * n + "1" + "}" * (n - 1) + "]",
            "bad_token": '{"a": ' * n + "x" + "}" * n}[shape]


def _b64(s):
    return base64.urlsafe_b64encode(s.encode()).rstrip(b"=").decode()


def token(text):
    """A token whose payload is `{"x": <text>}` (one level more)."""
    return _b64('{"alg": "none", "typ": "JWT"}') + "." + _b64('{"x": ' + text + "}") + "."


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def outcome(parser, text):
    """"reads", "value_error: <str(e)>" or "recursion" (jwt: "reads",
    "decode_error: <str(e)>", "recursion" when PyJWT's DecodeError comes from
    a RecursionError). `text` for jwt is the payload's inner value."""
    try:
        if parser == "json_text":
            json.loads(text)
        elif parser == "json_pairs":
            json.loads(text, object_pairs_hook=_pairs)
        elif parser == "json_bytes":
            json.loads(text.encode())
        else:
            jwt.decode(token(text), options={"verify_signature": False})
        return "reads"
    except RecursionError:
        return "recursion"
    except jwt.DecodeError as e:
        if isinstance(e.__cause__, RecursionError):
            return "recursion"
        return f"decode_error: {e}"
    except ValueError as e:
        return f"value_error: {e}"


def _reads(parser, kind, n):
    # jwt: the payload is one level deeper than its inner value.
    text = valid_doc(kind, n - 1 if parser == "jwt" else n)
    got = outcome(parser, text)
    if got not in ("reads", "recursion"):
        raise RuntimeError(f"{parser}/{kind}/{n}: {got}")
    return got == "reads"


def _limit(parser, kind):
    """Python's own limit here (the deepest document it reads), asserted to be
    in PY_MIN_LIMIT .. FAR - 1 (fail closed); never recorded."""
    lo, hi = PY_MIN_LIMIT, FAR
    if not _reads(parser, kind, lo):
        raise RuntimeError(f"{parser}/{kind}: Python reads less than {lo} levels on this machine "
                           f"(the Rust floor {RUST_NESTING_FLOOR} + margin {MARGIN})")
    if _reads(parser, kind, hi):
        raise RuntimeError(f"{parser}/{kind}: Python reads {hi} levels: not 'well past its limit'")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _reads(parser, kind, mid):
            lo = mid
        else:
            hi = mid
    return lo


def _measure():
    valid, invalid = [], []
    for parser in PARSERS:
        for kind in KINDS:
            _limit(parser, kind)
            reads = {}
            for n in DEPTHS:
                text = valid_doc(kind, n - 1 if parser == "jwt" else n)
                reads[str(n)] = outcome(parser, text)
            valid.append({"parser": parser, "doc": kind, "outcomes": reads})
            for shape in SHAPES:
                outs = {}
                for n in DEPTHS:
                    text = invalid_doc(kind, shape, n - 1 if parser == "jwt" else n)
                    outs[str(n)] = outcome(parser, text)
                invalid.append({"parser": parser, "doc": kind, "shape": shape, "outcomes": outs})
    return {"valid": valid, "invalid": invalid}


def portal_doc(n, valid):
    """portal-apps.json nested n levels deep (the document itself is level 1)."""
    head = '{"version": 1, "apps": [{"name": "A", "urls": [{"url": "https://a.example.com/"}]}], "x": '
    return head + (valid_doc("array", n - 1) + "}" if valid else "[" * (n - 1))


def _portal(gg):
    out = []
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "portal-apps.json")
    old = gg.PORTAL_FILE
    gg.PORTAL_FILE = path
    try:
        for valid in (True, False):
            for n in DEPTHS:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(portal_doc(n, valid))
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        apps, _ = gg.load_portal_apps()
                    got = "none" if apps is None else f"apps: {len(apps)}"
                except RecursionError:
                    got = "recursion"
                out.append({"valid": valid, "depth": n, "outcome": got})
    finally:
        gg.PORTAL_FILE = old
        os.remove(path)
        os.rmdir(tmp)
    return out


def _in_thread():
    out = []
    t = threading.Thread(target=lambda: out.append(_measure()))
    t.start()
    t.join()
    if not out:
        raise RuntimeError("the thread measurement failed")
    return out[0]


def _in_handler(gg):
    out, err = [], []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                out.append((_measure(), _portal(gg)))
            except Exception as e:  # noqa: BLE001 — reported below
                err.append(e)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = socket.create_connection(srv.server_address, timeout=300)
        c.sendall(b"GET / HTTP/1.0\r\n\r\n")
        c.recv(100)
        c.close()
    finally:
        srv.shutdown()
        srv.server_close()
    if err:
        raise err[0]
    return out[0]


def generate_depth_vectors():
    gg = oracle_policy._load()
    handler, portal = _in_handler(gg)
    return {"rust_max_depth": RUST_MAX_DEPTH, "rust_nesting_floor": RUST_NESTING_FLOOR,
            "python_min_limit": PY_MIN_LIMIT, "far": FAR,
            "contexts": {"main": _measure(), "thread": _in_thread(), "handler": handler},
            "portal": portal}
