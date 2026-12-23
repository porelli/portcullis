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
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
# ENROLL_DIFF_RUN: another run.py to test (the TDD check against an older one).
RUN = Path(os.environ.get("ENROLL_DIFF_RUN") or HERE / "run.py")

# The fake enroll. MODE is substituted per test.
FAKE = r'''#!@PYTHON@ -I
import http.client, json, os, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = "@MODE@"

if len(sys.argv) > 1 and sys.argv[1] == "invite":
    # The CLI: one line on stdout, exit 0 (cli_diff: another text).
    user = sys.argv[2] if len(sys.argv) > 2 else ""
    sys.stdout.write(("invite for %s\n" if MODE != "cli_diff" else "an invite for %s\n") % user)
    sys.exit(0)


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


SIGN = {"PUT /v1/pki_int/sign/client-cert": [{"status": 200, "body": hexed(
    '{"request_id":"selftest-request-id-1","data":{"serial_number":"1a:2b:3c"}}')}]}
BEARER = [["Authorization", "Bearer ${FIX:API_SECRET}"], ["Content-Type", "application/json"]]


def scenarios(seed):
    return [
        {"name": "health", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "get", "listener": "public", "request": {"method": "GET", "target": "/healthz"}}]},
        {"name": "deny", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "missing", "listener": "public", "request": {"method": "GET", "target": "/missing"}}]},
        {"name": "cli", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "invite", "cli": ["alice"]}]},
        {"name": "sign", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": SIGN},
         "steps": [
             {"name": "ok", "listener": "api",
              "request": {"method": "POST", "target": "/internal/sign", "headers": BEARER, "body": "{}"}},
             {"name": "no_bearer", "listener": "api", "keycloak": {"mode": "token_500"},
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
        for mode in ("go", "allow_diff", "deny_diff", "leak", "rust_denies", "cli_diff"):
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
        self.assertEqual(rep["counts"]["scenarios"], 4, out)
        exp = json.loads(Path(export).read_text())
        self.assertEqual([s["step"] for s in exp["steps"] if s["scenario"] == "sign"],
                         ["start", "ok", "no_bearer", "stop"])
        # The 201's random token is bound, never exported as a value.
        ok = [s for s in exp["steps"] if s["scenario"] == "sign" and s["step"] == "ok"][0]
        self.assertIn("${TOKEN1}", ok["rust"]["body"], ok)
        self.assertEqual(ok["rust"]["status"], 201)
        self.assertTrue(ok["rust"]["transcript"]["vault"], ok)

    def test_a2_the_export_carries_the_replay_inputs(self):
        """What diff_fixed.rs replays from: each step's own fake set-up and
        timeout, the bytes left after the answers, the Rust side's raw Vault
        answers (opaque values as placeholders, never as values), the binding
        table as sha256s and the derived RNG seed."""
        code, out, _, export = self.harness("go")
        self.assertEqual(code, 0, out)
        text = Path(export).read_text()
        self.assertNotIn("selftest-request-id-1", text, "an opaque Vault value exported as a value")
        exp = json.loads(text)
        steps = {s["step"]: s for s in exp["steps"] if s["scenario"] == "sign"}
        self.assertEqual(steps["no_bearer"]["setup"], {"keycloak": {"mode": "token_500"}})
        self.assertEqual(steps["ok"]["setup"], {})
        self.assertEqual(steps["ok"]["timeout"], 30.0)
        self.assertIsNone(steps["start"]["setup"])
        self.assertEqual(steps["ok"]["rust"]["extra"], "")
        raw = steps["ok"]["vault_raw"]
        self.assertEqual(len(raw), 1, steps["ok"])
        self.assertTrue(raw[0]["answer"].startswith("HTTP/1.1 200 "), raw)
        self.assertIn('"request_id":"${REQID1}"', raw[0]["answer"])
        self.assertIn('"serial_number":"1a:2b:3c"', raw[0]["answer"])
        self.assertEqual(raw[0]["close"], False)
        scen = [s for s in exp["scenarios"] if s["name"] == "sign"][0]
        self.assertEqual(scen["rust_seed"], "enroll-diff:7:sign")
        self.assertEqual(scen["setup"]["role_id"], "role")
        self.assertEqual(scen["bindings"]["${REQID1}"],
                         __import__("hashlib").sha256(b"selftest-request-id-1").hexdigest())
        self.assertIn("${TOKEN1}", scen["bindings"])
        self.assertEqual(scen["lens"]["${REQID1}"], len("selftest-request-id-1"))
        self.assertFalse([k for k in scen["bindings"] if k.startswith("${FIX:")])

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

    def test_i_cli_step_compared_and_allow_side(self):
        code, out, report, _ = self.harness("go", "--only", "^cli$")
        self.assertEqual(code, 0, out)
        rep = json.loads(Path(report).read_text())
        st = [x for x in rep["scenarios"][0]["steps"] if x["step"] == "invite"][0]
        self.assertEqual(st["go"]["cli"], {"exit": 0, "stdout": "invite for alice\n", "stderr": []})
        self.assertEqual(st["class"], "allow")
        code, out, _, _ = self.harness("cli_diff", "--only", "^cli$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL cli/invite", out)
        self.assertIn("allow-side", out)

    def test_h_no_scenario_selected_fails(self):
        code, out, _, _ = self.harness("go", "--only", "^no such scenario$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("zero scenarios", out)


def load_run():
    spec = importlib.util.spec_from_file_location("enroll_diff_run_under_test", RUN)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(HERE))
    spec.loader.exec_module(mod)
    return mod


class RunUnitTest(unittest.TestCase):
    """run.py's pieces without a binary: the raw templates' Content-Length,
    the nanosecond clock, Vault's own times, dash-form serials, captures,
    and the fakes' new answers."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()

    def binder(self, vault_times=False, clock=1767225600.0):
        r = self.rp
        return r.Binder(dict({"FIX:%s" % k: v for k, v in r.FIX.items()}, ROLE_ID="role", SECRET_ID="secret"), clock,
                        vault_times=vault_times)

    def test_raw_content_length_fixed_after_substitution(self):
        tmpl_body = '{"serial":"${SERIAL1}","b":"${FIX:API_SECRET}"}'
        nxt = "GET /next HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        raw = "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s%s" % (len(tmpl_body), tmpl_body, nxt)
        b = self.binder()
        b.bind("SERIAL", "1a:2b:3c:4d")
        out = self.rp.build_request({"raw": raw}, b).decode("latin-1")
        head, _, rest = out.partition("\r\n\r\n")
        body = '{"serial":"1a:2b:3c:4d","b":"%s"}' % self.rp.FIX["API_SECRET"]
        self.assertIn("Content-Length: %d" % len(body), head)
        self.assertEqual(rest, body + nxt)

    def test_raw_content_length_verbatim_when_marked(self):
        raw = "POST /x HTTP/1.1\r\nContent-Length: 99\r\n\r\n${FIX:API_SECRET}"
        out = self.rp.build_request({"raw": raw, "cl_verbatim": True}, self.binder()).decode("latin-1")
        self.assertIn("Content-Length: 99\r\n", out)
        self.assertTrue(out.endswith(self.rp.FIX["API_SECRET"]))

    def test_raw_chunked_with_a_placeholder_in_the_body_is_refused(self):
        raw = "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n${FIX:API_SECRET}\r\n0\r\n\r\n"
        with self.assertRaises(self.rp.HarnessError):
            self.rp.build_request({"raw": raw}, self.binder())

    def test_clock_in_nanoseconds(self):
        r = self.rp
        t = r.parse_ns("2026-12-22T10:00:00Z")
        self.assertEqual(r.format_ns(r.advance_ns(t, "+1ns")), "2026-12-22T10:00:00.000000001Z")
        self.assertEqual(r.format_ns(r.advance_ns(t, "+59.999")), "2026-12-22T10:00:59.999Z")
        self.assertEqual(r.format_ns(r.advance_ns(t, "+7200")), "2026-12-22T12:00:00Z")
        self.assertEqual(r.parse_ns("2026-12-22T10:00:00.5+01:00"), t - 3600 * 10**9 + 5 * 10**8)

    def test_vault_times_by_shape_and_within_the_window(self):
        r = self.rp
        go = self.binder(vault_times=True)
        out = go.text('{"expiration":1767229200,"revocation_time":0,"t":"2026-01-01T00:00:30Z"}')
        self.assertEqual(out, '{"expiration":${VTIME1},"revocation_time":0,"t":"${VTIME2}"}')
        g = go.take_vtimes()
        self.assertEqual(g, [["${VTIME1}", 3600.0], ["${VTIME2}", 30.0]])
        rust = self.binder(vault_times=True)
        rust.text('{"expiration":1767229300,"revocation_time":0,"t":"2026-01-01T00:02:30Z"}')
        self.assertTrue(r.same("vtimes", g, rust.take_vtimes()))
        late = self.binder(vault_times=True)
        late.text('{"expiration":1767229321,"revocation_time":0,"t":"2026-01-01T00:00:30Z"}')
        self.assertFalse(r.same("vtimes", g, late.take_vtimes()))
        fewer = self.binder(vault_times=True)
        fewer.text('{"expiration":1767229200}')
        self.assertFalse(r.same("vtimes", g, fewer.take_vtimes()))
        # Not a proxy scenario: times stay exact values.
        self.assertEqual(self.binder().text('{"t":"2026-01-01T00:00:30Z"}'), '{"t":"2026-01-01T00:00:30Z"}')

    def test_proxy_scenarios_bind_each_vaults_own_values(self):
        doc = ('{"issuer_id":"iss-a","key_id":"key-a","authority_key_id":"aa:bb",'
               '"aki_like":"01:02:03:04:05:06:07:08","u":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",'
               '"k":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc="}')
        out = self.binder(vault_times=True).text(doc)
        for ph in ("${VID1}", "${VID2}", "${KEYID1}", "${SERIAL1}", "${UUID1}", "${SSHKEY1}"):
            self.assertIn(ph, out)
        # Script mode: the fake's values are fixed, so they are compared as is.
        plain = self.binder().text(doc)
        for v in ("iss-a", "key-a", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "ssh-ed25519 AAAA"):
            self.assertIn(v, plain)

    def test_dash_form_serials_bound_with_their_serial(self):
        b = self.binder()
        self.assertEqual(b.text('{"serial_number":"1a:2b:3c:4d"}'), '{"serial_number":"${SERIAL1}"}')
        self.assertEqual(b.text("GET /v1/pki_int/cert/1a-2b-3c-4d"), "GET /v1/pki_int/cert/${SERIAL1_DASH}")
        self.assertEqual(b.sub("/cert/${SERIAL1_DASH} ${SERIAL1}"), "/cert/1a-2b-3c-4d 1a:2b:3c:4d")

    def test_captures(self):
        b = self.binder()
        since = len(b.order)
        b.text('{"url":"https://enroll.example.org/invite/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}')
        spec = [{"as": "tok", "kind": "INVITE"}, {"as": "tok0", "kind": "INVITE", "once": True}]
        self.assertEqual(b.capture(since, spec), {"tok": "${INVITE1}", "tok0": "${INVITE1}"})
        since = len(b.order)
        b.text('{"url":"https://enroll.example.org/invite/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}')
        self.assertEqual(b.capture(since, spec), {"tok": "${INVITE2}"})
        self.assertEqual(b.sub("${CAP:tok0} ${CAP:tok}"), "A" * 43 + " " + "B" * 43)
        since = len(b.order)
        self.assertEqual(b.capture(since, spec), {})
        self.assertEqual(b.sub("${CAP:tok}"), "B" * 43)
        with self.assertRaises(self.rp.HarnessError):
            b.sub("${CAP:cookie}")

    def test_export_step_carries_the_capture_spec(self):
        """diff_fixed.rs captures again from the spec (not the result)."""
        spec = [{"as": "tok", "kind": "INVITE", "once": True}]
        step_def = {"name": "s", "request": {"method": "GET", "target": "/"}, "capture": spec}
        r = {"name": "s", "kind": "step", "status": 200, "answer": {"heads": []}, "captured": {"tok": "${INVITE1}"}}
        out = self.rp.export_step({"name": "x", "_clock": "2026-01-01T00:00:00Z"}, step_def, r)
        self.assertEqual(out["capture"], spec)
        self.assertEqual(out["rust"]["captured"], {"tok": "${INVITE1}"})
        out = self.rp.export_step({"name": "x", "_clock": "2026-01-01T00:00:00Z"}, None, dict(r, kind="start"))
        self.assertIsNone(out["capture"])

    def test_fake_vault_hang_records_and_never_answers(self):
        import socket
        from fake_vault import FakeVault
        v = FakeVault(port=0)
        try:
            port = v.sock.getsockname()[1]
            v.configure("script", answers={"GET /v1/x": [{"hang": True}]})
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            c.sendall(b"GET /v1/x HTTP/1.1\r\nHost: v\r\n\r\n")
            c.settimeout(0.5)
            with self.assertRaises(socket.timeout):
                c.recv(10)
            log = v.take()
            self.assertEqual([(e["req"].target, e["meta"].get("fault")) for e in log], [("/v1/x", "hang")])
            c.close()
        finally:
            v.close()

    def test_fake_ldap_group_search_error_for_a_listed_user(self):
        import fake_ldap as fl
        d = fl.directory_bytes({"people": {"dave": ["dave@example.org", "", ""]}, "groups": {"g": ["dave"]},
                                "errors": ["dave"]})
        self.assertEqual(d["people"], {b"dave": (b"dave@example.org", b"", b"")})
        srv = fl.FakeLdap(port=0)
        try:
            srv.set_directory({"people": {"dave": ["d@x", "", ""], "erin": ["e@x", "", ""]},
                               "groups": {"g": ["dave", "erin"]}, "errors": ["dave"]})

            def search(uid):
                flt = fl.tlv(0xA3, fl.octets(b"member") + fl.octets(b"uid=" + uid + b",ou=people," + srv.base))
                op = fl.tlv(0x63, fl.octets(b"ou=groups," + srv.base) + fl.tlv(0x0A, b"\x02") + fl.tlv(0x0A, b"\x00")
                            + fl.ber_int(0x02, 0) + fl.ber_int(0x02, 0) + fl.tlv(0x01, b"\x00") + flt
                            + fl.tlv(0x30, fl.octets(b"cn")))
                return srv.answer(fl._msg(2, op))
            out, rec = search(b"dave")
            self.assertEqual(rec.get("error"), 1)
            self.assertEqual(out, fl._result(0x65, 2, 1, diag=b"operations error"))
            out, rec = search(b"erin")
            self.assertNotIn("error", rec)
            self.assertEqual(rec["entries"], 1)
        finally:
            srv.close()

    def test_fake_keycloak_step_reconfiguration_keeps_the_users(self):
        from fake_keycloak import FakeKeycloak
        k = FakeKeycloak(port=0)
        try:
            k.users["alice"]["requiredActions"] = ["webauthn-register-passwordless"]
            k.configure("totp_500", keep_users=True)
            self.assertEqual(k.users["alice"]["requiredActions"], ["webauthn-register-passwordless"])
            self.assertEqual(k.mode, "totp_500")
            k.configure("ok")
            self.assertEqual(k.users["alice"]["requiredActions"], [])
        finally:
            k.close()


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]])
