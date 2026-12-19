#!/usr/bin/env python3
"""Self-test of the differential harness (Task 15 Step 6).

A fake "Rust" gate (this file, `fake-rust <config>`) runs the real Python
gate behind a tiny stdlib proxy and changes chosen answers. run.py must:
- pass when the fake changes nothing;
- fail on an allow-side difference (a Python 403 answered 200);
- fail on an unrecorded deny-side difference (a Python 403 answered 401),
  writing candidates — and pass once those candidates are pinned in an
  accepted directory;
- fail when a secret (an access token) appears in the fake's log.
Plus `Accepted`'s refusals: a rule or pinned case naming a 2xx Rust answer,
a rule letting Python allow without a ruling.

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
GATE = REPO / "group-gate" / "group-gate.py"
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


def _header(raw, name):
    for line in raw.split(b"\n")[1:]:
        k, sep, v = line.partition(b":")
        if sep and k.strip().lower() == name:
            return v.strip()
    return None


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
            if mode == "allow" and status == b"403" and grafana:
                answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            elif mode == "deny-differently" and status == b"403" and grafana:
                answer = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\nother\n"
            try:
                self.request.sendall(answer)
            except OSError:
                pass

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
        self.assertEqual(doc["counts"]["sent"], 40)
        self.assertEqual(doc["counts"]["equal"], 40)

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
        rust = {f"group-gate: /t/vpn.json is invalid (NaN or Infinity: json.loads accepts it, this gate does not){tail}"}
        py = {f"group-gate: /t/vpn.json is invalid (providers[0].edge_port: not an integer){tail}"}
        self.assertTrue(run.deferred_pyjson(py, rust))
        self.assertTrue(run.deferred_pyjson(set(), rust))
        # Python refusing alone, another file, or any other Rust line: a difference
        self.assertFalse(run.deferred_pyjson(py, set()))
        self.assertFalse(run.deferred_pyjson({py.pop().replace("/t/vpn.json", "/t/other.json")}, rust))
        self.assertFalse(run.deferred_pyjson(set(), {f"group-gate: /t/vpn.json is invalid (x: y){tail}"}))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "fake-rust":
        fake_rust(sys.argv[2])
    else:
        unittest.main()
