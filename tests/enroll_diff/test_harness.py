#!/usr/bin/env python3
"""Self-test of the enroll differential harness (tests/enroll_diff/run.py).

Both sides are a tiny Python "enroll" written here into a temp dir and
driven by a self-test scenario module (also written here, given to run.py
with --scenarios). The "Go" side always runs mode `go`; the "Rust" side
runs one of:

  go           behaves as Go                              -> run.py passes
  allow_diff   an extra field in the 201 of a Vault sign  -> fails (allow-side)
  deny_diff    another 404 text on a refused path         -> fails unless pinned
  leak         logs the Hub bearer (an RDSECRET marker)   -> the secret scan fails
  rust_denies  403 where Go signs (201 + a Vault call)    -> fails (allow-side)

plus: a pin can never accept an allow-side diff, a filter that selects no
scenario fails, and run.py's own output, report and export never carry the
marker.

    python3 tests/enroll_diff/test_harness.py [-v] [unittest args]

Linux or macOS, loopback ports 8443-8446, 18200, 13890, 18080 free. The
real binaries are not needed (run.py against them is the real run). stdlib
only.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE / "run.py"

# The fake enroll. MODE is substituted per test.
FAKE = r'''#!@PYTHON@ -I
import http.client, json, os, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = "@MODE@"


def log(msg):
    sys.stderr.write(time.strftime("%Y/%m/%d %H:%M:%S ", time.gmtime()) + msg + "\n")
    sys.stderr.flush()


sec = os.environ["ENROLL_SECRETS_DIR"]
with open(os.path.join(sec, "invite-api-secret")) as f:
    API = f.read().strip()
VAULT = os.environ["VAULT_ADDR"].split("//", 1)[1]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fake-enroll"
    sys_version = ""

    def log_message(self, *a):
        pass

    def answer(self, code, ctype, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        port = self.server.server_address[1]
        if port == 8443 and self.path == "/healthz":
            return self.answer(200, "text/plain; charset=utf-8", "ok\n")
        text = "not found\n" if MODE == "deny_diff" else "nope\n"
        return self.answer(404, "text/plain; charset=utf-8", text)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        port = self.server.server_address[1]
        if port != 8444 or self.path != "/internal/sign":
            return self.answer(404, "text/plain; charset=utf-8", "nope\n")
        if self.headers.get("Authorization") != "Bearer " + API:
            return self.answer(401, "application/json", '{"error":"unauthorized"}\n')
        if MODE == "rust_denies":
            return self.answer(403, "application/json", '{"error":"forbidden"}\n')
        c = http.client.HTTPConnection(VAULT, timeout=10)
        c.request("PUT", "/v1/pki_int/sign/client-cert", body='{"common_name":"alice"}',
                  headers={"Content-Type": "application/json"})
        v = json.loads(c.getresponse().read())
        c.close()
        out = {"serial": v["data"]["serial_number"], "token": secrets.token_hex(16)}
        if MODE == "allow_diff":
            out["extra"] = 1
        log("signed alice" + (" with " + API if MODE == "leak" else ""))
        return self.answer(201, "application/json", json.dumps(out, separators=(",", ":")) + "\n")


servers = [ThreadingHTTPServer(("127.0.0.1", p), H) for p in (8443, 8444, 8445, 8446)]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
log("fake enroll listening on :8443")
servers[0].serve_forever()
'''

SCENARIOS = r'''
import binascii


def hexed(s):
    return binascii.hexlify(s.encode()).decode()


SIGN = {"PUT /v1/pki_int/sign/client-cert": [{"status": 200, "body": hexed('{"data":{"serial_number":"1a:2b:3c"}}')}]}
BEARER = [["Authorization", "Bearer ${FIX:API_SECRET}"], ["Content-Type", "application/json"]]


def scenarios(seed):
    return [
        {"name": "health", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "get", "listener": "public", "request": {"method": "GET", "target": "/healthz"}}]},
        {"name": "deny", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "missing", "listener": "public", "request": {"method": "GET", "target": "/missing"}}]},
        {"name": "sign", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": SIGN},
         "steps": [
             {"name": "ok", "listener": "api",
              "request": {"method": "POST", "target": "/internal/sign", "headers": BEARER, "body": "{}"}},
             {"name": "no_bearer", "listener": "api",
              "request": {"method": "POST", "target": "/internal/sign", "body": "{}"}},
         ]},
    ]
'''

PIN_404 = {"id": "selftest-404-text", "class": "selftest", "scenario": "^deny$", "step": "^missing$",
           "may_differ": ["headers", "body", "framing"],
           "go": {"status": 404, "body": "nope\n"}, "rust": {"status": 404, "body": "not found\n"},
           "why": "self-test: both refuse, only the page text differs"}
# A pin over the allow-side step: must never be honoured.
PIN_ALLOW = {"id": "selftest-allow", "class": "selftest", "scenario": "^sign$", "step": "^ok$",
             "may_differ": ["headers", "body", "framing"], "why": "self-test: an allow pin is refused"}


class HarnessSelfTest(unittest.TestCase):
    tmp = None

    @classmethod
    def setUpClass(cls):
        if not RUN.exists():
            raise RuntimeError("%s is missing" % RUN)
        cls.tmp = tempfile.TemporaryDirectory(prefix="enroll-selftest-")
        d = Path(cls.tmp.name)
        cls.scen = d / "selftest_scenarios.py"
        cls.scen.write_text(SCENARIOS)
        cls.fakes = {}
        for mode in ("go", "allow_diff", "deny_diff", "leak", "rust_denies"):
            p = d / ("fake-%s.py" % mode)
            p.write_text(FAKE.replace("@PYTHON@", sys.executable).replace("@MODE@", mode))
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
            cls.fakes[mode] = str(p)

    @classmethod
    def tearDownClass(cls):
        if cls.tmp:
            cls.tmp.cleanup()

    def pins(self, *pins):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        (Path(d) / "harness.json").write_text(json.dumps({"about": "self-test pins", "pins": list(pins)}))
        return d

    def harness(self, mode, *extra, accepted=None):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        report, export = os.path.join(d, "report.json"), os.path.join(d, "export.json")
        cmd = [sys.executable, "-I", str(RUN), "--go", self.fakes["go"], "--rust", self.fakes[mode],
               "--scenarios", str(self.scen), "--seed", "7", "--report", report, "--export", export,
               "--accepted", accepted or self.pins()]
        p = subprocess.run(cmd + list(extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        out = p.stdout.decode("utf-8", "replace")
        self.assertNotIn("RDSECRET", out, "run.py printed a marker")
        for f in (report, export):
            if os.path.exists(f):
                self.assertNotIn("RDSECRET", Path(f).read_text(), "%s carries a marker" % f)
        return p.returncode, out, report, export

    def test_a_go_against_go_passes(self):
        code, out, report, export = self.harness("go")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)
        self.assertNotIn("FAIL", out)
        rep = json.loads(Path(report).read_text())
        self.assertEqual(rep["counts"]["scenarios"], 3, out)
        exp = json.loads(Path(export).read_text())
        self.assertEqual([s["step"] for s in exp["steps"] if s["scenario"] == "sign"],
                         ["start", "ok", "no_bearer", "stop"])
        # The 201's random token is bound, never exported as a value.
        ok = [s for s in exp["steps"] if s["scenario"] == "sign" and s["step"] == "ok"][0]
        self.assertIn("${TOKEN1}", ok["rust"]["body"], ok)
        self.assertEqual(ok["rust"]["status"], 201)
        self.assertTrue(ok["rust"]["transcript"]["vault"], ok)

    def test_b_allow_side_diff_fails(self):
        code, out, _, _ = self.harness("allow_diff")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL sign/ok", out)
        self.assertIn("allow-side", out)

    def test_c_pinned_deny_side_diff_passes(self):
        code, out, report, _ = self.harness("deny_diff", accepted=self.pins(PIN_404))
        self.assertEqual(code, 0, out)
        self.assertIn("accepted deny/missing", out)
        self.assertIn("selftest-404-text", out)
        rep = json.loads(Path(report).read_text())
        self.assertEqual(rep["counts"]["accepted"], {"selftest-404-text": 1}, out)

    def test_d_unpinned_deny_side_diff_fails(self):
        code, out, _, export = self.harness("deny_diff")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL deny/missing", out)
        self.assertIn("deny-side", out)
        self.assertIn("not pinned", out)
        self.assertFalse(os.path.exists(export), "an export of a failed run")

    def test_e_a_pin_never_accepts_an_allow_side_diff(self):
        code, out, _, _ = self.harness("allow_diff", accepted=self.pins(PIN_404, PIN_ALLOW))
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL sign/ok", out)
        self.assertIn("allow-side", out)

    def test_f_a_marker_in_a_log_fails_the_secret_scan(self):
        code, out, _, _ = self.harness("leak")
        self.assertNotEqual(code, 0, out)
        self.assertIn("secret scan", out)

    def test_g_rust_denies_where_go_allows_fails(self):
        code, out, _, _ = self.harness("rust_denies", accepted=self.pins(PIN_404))
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL sign/ok", out)
        self.assertIn("allow-side", out)

    def test_h_no_scenario_selected_fails(self):
        code, out, _, _ = self.harness("go", "--only", "^no such scenario$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("zero scenarios", out)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]])
