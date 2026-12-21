#!/usr/bin/env python3
"""Self-test of the differential harness (Task 15 Step 6).

A fake "Rust" gate (this file, `fake-rust <config>`) runs the real Python
gate behind a tiny stdlib proxy and changes chosen answers. run.py must:
- pass when the fake changes nothing;
- fail on an allow-side difference (a Python 403 answered 200);
- fail on an unrecorded deny-side difference (a Python 403 answered 401),
  writing candidates — and pass once those candidates are pinned in an
  accepted directory;
- fail when a secret (an access token) appears in the fake's log;
- fail on each of the Task 15 review's mutations: a token echoed into
  /metrics (`metrics-echo`) or a deny's header and body (`deny-leak`), an
  opened-log line written twice (`opened-dup`), an extra identity header on
  an allow (`extra-ident`), a duplicate-username deny that isn't the
  class's 403 (`dup-302`), an LF-only "200" (`garbage-200`), a hop-by-hop
  `Connection` naming an identity header and a secret in `Keep-Alive`
  (`conn-hdr`).
Plus `Accepted`'s refusals: a rule or pinned case naming a 2xx Rust answer,
a rule letting Python allow without a ruling; garbage answers and R7's values.

Usage: GATE_PY_INTERP=<the gate's venv python> python3 tests/gate_diff/test_harness.py
"""

import json
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
REPO = HERE.parent.parent
GATE = REPO / "tests" / "gate_diff" / "python" / "group-gate.py"
INTERP = os.environ.get("GATE_PY_INTERP", sys.executable)


# --- the fake Rust gate -------------------------------------------------------------

def _read_head(conn):
    data = b""
    conn.settimeout(2)
    while b"\r\n\r\n" not in data and b"\n\n" not in data:
        try:
            d = conn.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        data += d
    return data


def _headers(raw, name):
    out = []
    for line in raw.split(b"\n")[1:]:
        k, sep, v = line.partition(b":")
        if sep and k.strip().lower() == name:
            out.append(v.strip())
    return out


def _header(raw, name):
    values = _headers(raw, name)
    return values[0] if values else None


def fake_rust(config_path):
    cfg = json.loads(Path(config_path).read_text())
    mode = cfg["mode"]
    port = int(os.environ["GATE_PORT"])
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    inner_port = s.getsockname()[1]
    s.close()
    env = dict(os.environ, GATE_PORT=str(inner_port))
    inner = subprocess.Popen([cfg["interp"], "-I", "-u", "-B", cfg["gate"]], env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out_lock = threading.Lock()

    def relay():
        for line in iter(inner.stdout.readline, b""):
            # The start-up line names the inner gate's port: show ours.
            line = line.replace(b"listening on :%d," % inner_port, b"listening on :%d," % port)
            with out_lock:
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()

    threading.Thread(target=relay, daemon=True).start()

    def stop(*_):
        inner.terminate()
        try:
            inner.wait(5)
        except subprocess.TimeoutExpired:
            inner.kill()
        os._exit(0)

    signal.signal(signal.SIGTERM, stop)
    opened = Path(os.environ.get("GATE_OPENED_DIR", "/nonexistent"))
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", inner_port), timeout=1).close()
            break
        except OSError:
            time.sleep(0.05)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            raw = _read_head(self.request)
            if mode == "leak":
                tok = _header(raw, b"x-forwarded-access-token")
                if tok:
                    with out_lock:
                        sys.stdout.buffer.write(b"group-gate: debug token=" + tok + b"\n")
                        sys.stdout.buffer.flush()
            c = socket.create_connection(("127.0.0.1", inner_port), timeout=10)
            c.sendall(raw)
            answer = b""
            while True:
                try:
                    d = c.recv(65536)
                except (ConnectionResetError, socket.timeout):
                    break
                if not d:
                    break
                answer += d
            c.close()
            status = answer.split(b" ", 2)[1] if answer.startswith(b"HTTP/") else b""
            grafana = (_header(raw, b"x-forwarded-host") or b"").lower() == b"grafana.example.com"
            target = raw.split(b"\n", 1)[0].split(b" ")
            path = target[1] if len(target) > 1 else b""
            tok = _header(raw, b"x-forwarded-access-token") or b""
            dup = len(_headers(raw, b"x-auth-request-preferred-username")) > 1
            head, sep, body = answer.partition(b"\r\n\r\n")
            if mode == "allow" and status == b"403" and grafana:
                answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            elif mode == "deny-differently" and status == b"403" and grafana:
                answer = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\nother\n"
            # The Task 15 review's mutations (each must fail the run):
            elif mode == "metrics-echo" and path.split(b"?")[0] == b"/metrics" and tok and status == b"200":
                # /metrics with an access token: a sample line carrying it
                body += b'leak_token{t="' + tok + b'"} 1\n'
                lines = [x for x in head.split(b"\r\n") if not x.lower().startswith(b"content-length:")]
                answer = b"\r\n".join(lines + [b"Content-Length: %d" % len(body)]) + sep + body
            elif mode == "deny-leak" and dup:
                # a duplicate-username deny with the token in a header and the body
                b = b"denied " + tok + b"\n"
                answer = b"HTTP/1.1 403 Forbidden\r\nX-Debug-Token: " + tok + b"\r\nContent-Length: %d\r\n\r\n" % len(b) + b
            elif mode == "dup-302" and dup:
                # a duplicate-username deny that isn't the class's 403
                answer = b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"
            elif mode == "garbage-200" and status == b"403" and grafana:
                # an LF-only "200" Go's client could read as an allow
                answer = b"HTTP/1.1 200 OK\nX-Forwarded-User: bob\nContent-Length: 0\n\n"
            elif mode == "extra-ident" and status.startswith(b"2") and b"\r\nx-forwarded-user:" in head.lower():
                answer = head + b"\r\nX-Forwarded-Groups: lldap_admin" + sep + body
            elif mode == "conn-hdr" and status.startswith(b"2"):
                # hop-by-hop: a proxy would drop X-Forwarded-User; a secret in Keep-Alive
                answer = head + b"\r\nConnection: X-Forwarded-User\r\nKeep-Alive: GDSECRETleak" + sep + body
            try:
                self.request.sendall(answer)
            except OSError:
                pass
            if mode == "opened-dup" and status.startswith(b"2"):
                # a dedupe bug: the first opened-log line written again
                time.sleep(0.05)
                for f in sorted(opened.glob("*.jsonl")):
                    lines = f.read_bytes().splitlines(keepends=True)
                    if lines:
                        with open(f, "ab") as fh:
                            fh.write(lines[0])
                    break

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    Server(("127.0.0.1", port), Handler).serve_forever()


# --- the tests ----------------------------------------------------------------------

def harness(tmp, mode, accepted=None, extra=()):
    cfg = Path(tmp) / f"fake-{mode}.json"
    cfg.write_text(json.dumps({"mode": mode, "interp": INTERP, "gate": str(GATE)}))
    report = Path(tmp) / f"report-{mode}-{time.monotonic_ns()}"
    argv = [INTERP, "-I", str(HERE / "run.py"), "--python", INTERP, "--python-gate", str(GATE),
            "--rust-cmd", json.dumps([INTERP, "-I", str(Path(__file__).resolve()), "fake-rust", str(cfg)]),
            "--seed", "7", "--only", "suite", "--suite-limit", "40", "--report-dir", str(report), *extra]
    if accepted:
        argv += ["--accepted", str(accepted)]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=600)
    doc = json.loads((report / "gate-diff-report.json").read_text())
    return p.returncode, doc, report, p.stdout + p.stderr


class HarnessSelfTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="gate-diff-selftest-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_same_answers_pass(self):
        rc, doc, _, out = harness(self.tmp, "same")
        self.assertEqual(rc, 0, out)
        self.assertEqual(doc["counts"]["sent_suite"], 40)
        self.assertGreater(doc["counts"]["sent_probe"], 0)
        self.assertEqual(doc["counts"]["equal"], doc["counts"]["sent"])

    def test_generated_runs_every_mode(self):
        # N2: every VPN mode × phase runs and the per-mode counts are printed.
        rc, doc, _, out = harness(self.tmp, "same", extra=["--only", "generated", "--cap", "300"])
        # The fake "Rust" is the Python gate: its HTTP/0.9 answers (no status
        # line) to the raw requests are framing failures, as they would be
        # for the Rust gate; nothing else fails.
        kinds = {f["failure"] for f in doc["failures"]}
        self.assertEqual(kinds, {"framing"}, out)
        self.assertTrue(all("HTTP/1." not in f["request"]["request_line"] for f in doc["failures"]), out)
        per_mode = doc["generated_per_mode"]
        self.assertEqual(sorted(per_mode), ["admin", "apps", "server"])
        self.assertTrue(all(n > 0 for n in per_mode.values()), per_mode)
        self.assertEqual(len([k for k in doc["coverage"] if k.startswith("server/")]), 5)
        self.assertIn("generated per mode {'apps': ", out)

    def test_coverage_floor_fails(self):
        # N2: a budget too small for the floor (and for the documents) fails
        # the run, named, instead of dropping coverage silently.
        for extra, prefix in ((["--only", "generated", "--cap", "300", "--budget", "1"], "server/"),
                              (["--only", "documents", "--budget", "0", "--documents", "2"], "documents: ")):
            rc, doc, _, out = harness(self.tmp, "same", extra=extra)
            self.assertEqual(rc, 1, out)
            self.assertGreater(doc["counts"].get("fail_coverage", 0), 0, json.dumps(doc["counts"]))
            whats = [f["what"] for f in doc["failures"] if f["failure"] == "coverage"]
            self.assertTrue(any(w.startswith(prefix) for w in whats), whats)

    def test_allow_side_difference_fails(self):
        rc, doc, _, out = harness(self.tmp, "allow")
        self.assertEqual(rc, 1, out)
        self.assertGreater(doc["counts"].get("fail_allow_side", 0), 0)
        self.assertFalse(any(f["failure"] == "unrecorded_deny_side" for f in doc["failures"]))

    def test_unrecorded_deny_side_fails_then_pinned_passes(self):
        rc, doc, report, out = harness(self.tmp, "deny-differently")
        self.assertEqual(rc, 1, out)
        n = doc["counts"].get("fail_unrecorded_deny_side", 0)
        self.assertGreater(n, 0)
        self.assertEqual(len(doc["candidates"]), n)
        accepted = Path(self.tmp) / "accepted-pinned"
        accepted.mkdir()
        shutil.copy(HERE / "accepted" / "classes.json", accepted / "classes.json")
        for name in doc["candidates"]:
            case = json.loads((report / "candidates" / name).read_text())
            self.assertEqual((case["python"]["status"], case["rust"]["status"]), (403, 401))
            case["reason"] = "self-test: a recorded deny-side case"
            (accepted / name).write_text(json.dumps(case))
        rc, doc, _, out = harness(self.tmp, "deny-differently", accepted=accepted)
        self.assertEqual(rc, 0, out)
        self.assertEqual(doc["accepted"].get("pinned"), n)

    def test_secret_in_log_fails(self):
        rc, doc, _, out = harness(self.tmp, "leak")
        self.assertEqual(rc, 1, out)
        self.assertGreater(doc["counts"].get("fail_secret", 0), 0)
        self.assertNotIn("GDSECRET", json.dumps(doc))

    def _mutation_fails(self, mode, failure, extra):
        rc, doc, _, out = harness(self.tmp, mode, extra=extra)
        self.assertEqual(rc, 1, out)
        self.assertGreater(doc["counts"].get(f"fail_{failure}", 0), 0, json.dumps(doc["counts"]))
        self.assertNotIn("GDSECRET", json.dumps(doc))

    # The Task 15 review's mutated fakes: each must fail the run.
    def test_metrics_echo_fails(self):
        self._mutation_fails("metrics-echo", "secret", ["--only", "generated", "--cap", "400"])

    def test_deny_leak_fails(self):
        self._mutation_fails("deny-leak", "secret", ["--only", "examples"])

    def test_opened_dup_fails(self):
        self._mutation_fails("opened-dup", "opened_log", [])

    def test_extra_ident_fails(self):
        self._mutation_fails("extra-ident", "allow_side", [])

    def test_dup_302_fails(self):
        self._mutation_fails("dup-302", "unrecorded_deny_side", ["--only", "examples"])

    def test_garbage_200_fails(self):
        self._mutation_fails("garbage-200", "framing", [])

    def test_conn_hdr_fails(self):
        self._mutation_fails("conn-hdr", "secret", [])

    def test_accepted_refuses_allows(self):
        import run
        d = Path(self.tmp) / "accepted-bad"
        d.mkdir(exist_ok=True)
        rule = {"id": "x", "porting": "p", "reason": "r", "predicates": ["malformed_head"],
                "python_status": [403], "rust_status": [200]}
        (d / "classes.json").write_text(json.dumps({"rules": [rule]}))
        with self.assertRaisesRegex(run.HarnessError, "never an allow"):
            run.Accepted(d)
        rule.update(rust_status=[403], python_status="any")
        (d / "classes.json").write_text(json.dumps({"rules": [rule]}))
        with self.assertRaisesRegex(run.HarnessError, "user ruling"):
            run.Accepted(d)
        (d / "classes.json").unlink()
        case = {"sha256": "ab", "python": {"status": 403, "body_sha256": "x"},
                "rust": {"status": 204, "body_sha256": "y"}, "reason": "r"}
        (d / "ab.json").write_text(json.dumps(case))
        with self.assertRaisesRegex(run.HarnessError, "deny answers only"):
            run.Accepted(d)

    def test_shipped_rules_load(self):
        import run
        acc = run.Accepted(HERE / "accepted")
        self.assertTrue(acc.rules)

    def test_deferred_pyjson_only_rust_refusals(self):
        import run
        tail = ": every VPN-only request is denied"
        refused = {"/t/vpn.json"}
        rust = {f"group-gate: /t/vpn.json is invalid (NaN or Infinity: json.loads accepts it, this gate does not){tail}"}
        py = {f"group-gate: /t/vpn.json is invalid (providers[0].edge_port: not an integer){tail}"}
        self.assertTrue(run.deferred_pyjson(py, rust, refused))
        self.assertTrue(run.deferred_pyjson(set(), rust, refused))
        # the file's content now isn't one pyjson refuses: a difference
        self.assertFalse(run.deferred_pyjson(set(), rust, set()))
        # Python refusing alone, another file, or any other Rust line: a difference
        self.assertFalse(run.deferred_pyjson(py, set(), refused))
        self.assertFalse(run.deferred_pyjson({py.pop().replace("/t/vpn.json", "/t/other.json")}, rust, refused))
        self.assertFalse(run.deferred_pyjson(set(), {f"group-gate: /t/vpn.json is invalid (x: y){tail}"}, refused))
        # Python's "ignoring corrupt" line for an attributes file pyjson refuses
        corrupt = {"group-gate: ignoring corrupt /t/attrs.json: field 'dept' of user 'alice' is not a list of strings"
                   " (no attribute headers)"}
        self.assertTrue(run.deferred_pyjson(corrupt, set(), {"/t/attrs.json"}))
        self.assertFalse(run.deferred_pyjson(corrupt, set(), refused))

    def test_garbage_answers(self):
        import run
        ok = run.Answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.assertEqual((ok.status, ok.problem), (200, None))
        for data in (b"HTTP/1.1 200 OK\nContent-Length: 0\n\n", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
                     b"HTTP/2 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
                     b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"HTTP/1.1 200 OK\r\nX\r\n\r\n"):
            a = run.Answer(data)
            self.assertEqual(a.status, "garbage", data)
            self.assertFalse(a.allow)
        self.assertEqual(run.Answer(b"HTTP/1.1 403 F\r\nContent-Length: 9\r\n\r\n", head=True).status, 403)
        self.assertFalse(run._deny_status("garbage"))

    def test_r7_values(self):
        import run
        self.assertTrue(run.r7_dropped("connection", "close"))
        self.assertFalse(run.r7_dropped("connection", "X-Forwarded-User"))
        self.assertTrue(run.r7_dropped("keep-alive", "timeout=5, max=100"))
        self.assertFalse(run.r7_dropped("keep-alive", "GDSECRETleak"))
        self.assertTrue(run.r7_dropped("server", "BaseHTTP/0.6 Python/3.15.2"))
        self.assertFalse(run.r7_dropped("server", "evil"))

    def test_pyjson_refused_invalid_deep(self):
        # N1: a text json.loads refuses after nesting past 127 is one the Rust
        # gate refuses as too deep; up to 127 its error is Python's.
        import run
        import pyjson_depth
        self.assertTrue(run.pyjson_refused(b'{"users": ' + b"[" * 200))
        self.assertTrue(run.pyjson_refused(b"[" * 30000))
        self.assertFalse(run.pyjson_refused(b'{"users": ' + b"[" * 126))
        self.assertFalse(run.pyjson_refused(b"[" * 127 + b"x"))
        self.assertTrue(run.pyjson_refused(b"[" * 128 + b"x"))
        self.assertFalse(run.pyjson_refused(b'{"a": "[[[[' + b"[" * 200 + b'", }'))
        self.assertEqual(pyjson_depth.depth_reached('[{"a": "[[[", "b": [', 20), 3)
        self.assertEqual(pyjson_depth.depth_reached('[{"a": "[[[", "b": [', 19), 2)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "fake-rust":
        fake_rust(sys.argv[2])
    else:
        unittest.main()
