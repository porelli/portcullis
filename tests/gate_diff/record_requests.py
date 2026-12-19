"""Records every request the Python suite sends to group-gate's Handler.

Runs all of tests/test_group_gate.py (it must pass) with `Handler.do_GET`
wrapped, and writes argv[1] (JSON) with, per request in the order handled:

- `test`: [class, method] of the test that sent it;
- `now`: `time.time()` when do_GET started (the Rust replay's clock);
- `path`, `headers` ([name, latin-1 text] in wire order);
- the state the request saw: every file the gate reads (`files`: kind,
  content hash, identity = path / inode / mtime / size, mtime), the CRL
  cache (`crl`: ready, per-CA ready_yubikey / ready_browser, stub = the
  suite's ReadyCrl, serials, last_success, next_update or None), the core
  VPN mode, and how often the test cleared `_IMP_CACHE` /
  `_VPN_MODE_WARNED`;
- the answer: `raised` (exception class) or status, headers, the body's
  sha256 / length (the whole body for /metrics and short bodies);
- `logs`: the lines the request's thread printed (paths as `{policy}` …);
- `metrics`: the counter deltas the request made (`gg.METRICS._values`).

Also, in the same list, `event: "print"` entries: a line the gate printed on
the test's own thread outside any request (a test calling a gate function
directly). Its cache is warm from then on, so the replay warms the same one.
`domain` / `domain_ok` record a test switching the domain off: Rust refuses
to start with that domain, so the replay skips those requests.

`contents` maps a sha256 to the base64 file bytes. Not deterministic (the
suite makes fresh keys and certificates): regenerate, never byte-compare.
Usage: /tmp/gg-venv/bin/python -I tests/gate_diff/record_requests.py OUT
"""

import base64
import builtins
import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Tests whose outcome depends on the machine, not on the gate: the log
# port's fifth connection is reset instead of closed on macOS, and the
# sign-in-unavailable text is compared with a sibling portcullis-keycloak
# checkout when one exists (whatever branch it is on).
ENV_DEPENDENT = {"test_log_port_connection_cap", "test_signin_unavailable_page"}

FILE_KEYS = (
    ("policy", "POLICY_FILE"),
    ("portal", "PORTAL_FILE"),
    ("attributes", "ATTRIBUTES_FILE"),
    ("vpn", "VPN_FILE"),
    ("impersonation", "IMPERSONATION_FILE"),
    ("yubikey_ca", "YUBIKEY_CA_FILE"),
    ("browser_ca", "BROWSER_CA_FILE"),
    ("revoked", "REVOKED_FILE"),
)


def main():
    out_path = sys.argv[1]
    spec = importlib.util.spec_from_file_location("test_group_gate", REPO_ROOT / "tests" / "test_group_gate.py")
    tg = importlib.util.module_from_spec(spec)
    sys.modules["test_group_gate"] = tg
    spec.loader.exec_module(tg)
    gg = tg.gg

    contents = {}
    records = []
    lock = threading.Lock()
    local = threading.local()
    current = {"test": None}
    clears = {"imp": 0, "vpn_warned": 0}

    # Lines printed on the request's own thread (gg's module-level print).
    real_print = builtins.print

    def gate_print(*args, **kw):
        buf = getattr(local, "logs", None)
        text = kw.get("sep", " ").join(str(a) for a in args) + kw.get("end", "\n")
        if buf is not None and kw.get("file") is None:
            buf.append(text)
        elif buf is None and threading.current_thread() is threading.main_thread():
            # The test called a gate function itself (outside a request):
            # its caches are warm now, which later requests depend on.
            ev = state()
            ev.update(event="print", lines=[normalise(line) for line in text.splitlines()])
            with lock:
                records.append(ev)
        real_print(*args, **kw)

    gg.print = gate_print

    # Count only the clears the TESTS make (the gate's own are its state).
    def counting(kind, base):
        class Counting(base):
            def clear(self):
                if sys._getframe(1).f_globals is tg.__dict__:
                    clears[kind] += 1
                super().clear()
        return Counting

    gg._IMP_CACHE = counting("imp", type(gg._IMP_CACHE))(gg._IMP_CACHE)
    gg._VPN_MODE_WARNED = counting("vpn_warned", type(gg._VPN_MODE_WARNED))(gg._VPN_MODE_WARNED)

    def ident_of(*parts):
        # A digest: the replay only compares identities (no host paths or
        # inode numbers in the vectors).
        return hashlib.sha256(repr(parts).encode()).hexdigest()[:16]

    def snap(path):
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return {"kind": "missing", "ident": ident_of(path)}
        except OSError as e:
            return {"kind": "error", "ident": ident_of(path), "error": type(e).__name__}
        ident = ident_of(path, st.st_ino, st.st_mtime_ns, st.st_size)
        if stat.S_ISDIR(st.st_mode):
            return {"kind": "dir", "ident": ident}
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return {"kind": "unreadable", "ident": ident, "mtime_ns": st.st_mtime_ns}
        h = hashlib.sha256(data).hexdigest()
        contents.setdefault(h, base64.b64encode(data).decode())
        return {"kind": "file", "sha": h, "ident": ident, "mtime_ns": st.st_mtime_ns}

    def quiet_ca(path):
        """`ca_certificate(path)` without its cache or its log line (the
        request must still see a cold cache and print its own warning)."""
        try:
            with open(path, "rb") as f:
                data = f.read(1 << 20)
            if data.lstrip().startswith(b"-----BEGIN"):
                cert = gg.x509.load_pem_x509_certificate(data)
            else:
                cert = gg.x509.load_der_x509_certificate(data)
            if not cert.extensions.get_extension_for_class(gg.x509.BasicConstraints).value.ca:
                return None
            names = cert.subject.get_attributes_for_oid(gg.x509.NameOID.COMMON_NAME)
            if len(names) != 1 or not isinstance(names[0].value, str) or not names[0].value:
                return None
            return cert
        except Exception:  # noqa: BLE001
            return None

    def crl_state():
        c = gg.CRL_CACHE
        if c is None:
            return None
        # crl_ready(method) per CA (ready_for of its CA file), read quietly.
        return {"ready": bool(c.ready), "stub": type(c).__name__ != "CrlCache",
                "ready_yubikey": bool(c.ready_for(quiet_ca(gg.YUBIKEY_CA_FILE))),
                "ready_browser": bool(c.ready_for(quiet_ca(gg.BROWSER_CA_FILE))),
                "serials": sorted(format(s, "x") for s in c.serials),
                "last_success": float(c.last_success),
                "next_update": None if c.next_update is None else float(c.next_update)}

    def normalise(text):
        names = sorted(((getattr(gg, attr), key) for key, attr in FILE_KEYS), key=lambda p: -len(p[0]))
        for path, key in names:
            if path:
                text = text.replace(path, "{" + key + "}")
        return text.replace(tg.TMP, "{TMP}")

    def counters():
        with gg.METRICS._lock:
            return dict(gg.METRICS._values)

    original = gg.Handler.do_GET

    def state():
        return {"test": current["test"], "now": time.time(),
                "files": {key: snap(getattr(gg, attr)) for key, attr in FILE_KEYS},
                "crl": crl_state(), "vpn_mode": str(gg.VPN_MODE), "vpn_public_enrol": bool(gg.VPN_PUBLIC_ENROL),
                "domain": gg.DOMAIN, "domain_ok": bool(gg.DOMAIN_OK),
                "imp_clears": clears["imp"], "vpn_warned_clears": clears["vpn_warned"]}

    def do_GET(self):
        rec = state()
        rec.update(path=self.path, headers=[[k, v] for k, v in self.headers.raw_items()])
        before = counters()
        local.logs = []
        real_wfile, self.wfile = self.wfile, io.BytesIO()
        try:
            original(self)
        except BaseException as e:
            rec["raised"] = type(e).__name__
            raise
        finally:
            data = self.wfile.getvalue()
            self.wfile = real_wfile
            logs, local.logs = local.logs, None
            after = counters()
            rec["logs"] = [normalise(line) for line in "".join(logs).splitlines()]
            rec["metrics"] = sorted(gg.METRICS._fmt(k[0], k[1], after[k] - before.get(k, 0))
                                    for k in after if after[k] != before.get(k, 0))
            if "raised" not in rec:
                head, _, body = data.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                rec["status"] = int(lines[0].split(" ")[1])
                rec["resp_headers"] = [list(line.split(": ", 1)) for line in lines[1:]]
                rec["body_sha"] = hashlib.sha256(body).hexdigest()
                rec["body_len"] = len(body)
                if len(body) <= 1024 or self.path.startswith("/metrics"):
                    rec["body"] = normalise(body.decode("utf-8", "replace"))
            with lock:
                records.append(rec)
            real_wfile.write(data)

    gg.Handler.do_GET = do_GET

    class Result(unittest.TextTestResult):
        def startTest(self, test):
            current["test"] = [type(test).__name__, test._testMethodName]
            super().startTest(test)

    suite = unittest.TestLoader().loadTestsFromModule(tg)
    tests = sorted({(type(t).__name__, t._testMethodName) for t in _iter(suite)})
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=0, resultclass=Result).run(suite)
    failed = {t._testMethodName for t, _ in result.errors + result.failures}
    if failed - ENV_DEPENDENT:
        sys.stderr.write(stream.getvalue()[-8000:])
        sys.exit(1)
    for name in sorted(failed):
        real_print(f"note: {name} failed (environment-dependent, not a gate request)", file=sys.stderr)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"tests": tests, "requests": records, "contents": contents}, f, separators=(",", ":"))
    real_print(f"{len(records)} requests from {len({tuple(r['test']) for r in records})} tests", file=sys.stderr)


def _iter(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from _iter(t)
        else:
            yield t


if __name__ == "__main__":
    main()
