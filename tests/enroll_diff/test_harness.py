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
  leak_vault   / leak_kc / leak_answer: the bearer in a header to the fake
               Vault, in a request to the fake Keycloak, in a 404 page
                                                          -> the secret scan fails
  leak_chunkext / leak_trailer / leak_leftover: the bearer on the wire to
               the fake Vault only: a chunk extension, a chunked trailer,
               bytes sent after the request before the close
                                                          -> the wire scan fails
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
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
# ENROLL_DIFF_RUN: another run.py to test (the TDD check against an older one).
RUN = Path(os.environ.get("ENROLL_DIFF_RUN") or HERE / "run.py")
sys.path.insert(0, str(HERE))
ACCEPTED = HERE.parents[1] / "enroll" / "tests" / "vectors" / "accepted"

# The fake enroll. MODE is substituted per test.
FAKE = r'''#!@PYTHON@ -I
import http.client, json, os, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = "@MODE@"
# The .p12 / id_token checks' answers (no secret: the vectors' test values).
P12_ANSWER = @P12@
ID_TOKEN = @IDTOKEN@
JWKS = @JWKS@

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
        if port == 8445 and self.path == "/oidc/jwks":
            return self.answer(200, "application/json", JWKS)
        if port == 8443 and self.path == "/healthz":
            return self.answer(200, "text/plain; charset=utf-8", "ok\n")
        text = "not found\n" if MODE == "deny_diff" else "nope\n"
        if MODE == "leak_answer":
            text = "nope " + API + "\n"
        return self.answer(404, "text/plain; charset=utf-8", text)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        port = self.server.server_address[1]
        if port == 8444 and self.path == "/internal/browser":
            return self.answer(201, "application/json", json.dumps(P12_ANSWER, separators=(",", ":")) + "\n")
        if port == 8445 and self.path == "/oidc/token":
            return self.answer(200, "application/json", json.dumps(
                {"access_token": secrets.token_hex(16), "id_token": ID_TOKEN, "token_type": "Bearer"},
                separators=(",", ":")) + "\n")
        if port != 8444 or self.path != "/internal/sign":
            return self.answer(404, "text/plain; charset=utf-8", "nope\n")
        if self.headers.get("Authorization") != "Bearer " + API:
            return self.answer(401, "application/json", '{"error":"unauthorized"}\n')
        if MODE == "rust_denies":
            return self.answer(403, "application/json", '{"error":"forbidden"}\n')
        if MODE in ("leak_chunkext", "leak_trailer", "leak_leftover"):
            v = json.loads(wire_sign())
            out = {"serial": v["data"]["serial_number"], "token": secrets.token_hex(16)}
            return self.answer(201, "application/json", json.dumps(out, separators=(",", ":")) + "\n")
        c = http.client.HTTPConnection(VAULT, timeout=10)
        hdrs = {"Content-Type": "application/json"}
        if MODE == "leak_vault":
            hdrs["X-Leak"] = API
        c.request("PUT", "/v1/pki_int/sign/client-cert", body='{"common_name":"alice"}', headers=hdrs)
        v = json.loads(c.getresponse().read())
        c.close()
        if MODE == "leak_kc":
            k = http.client.HTTPConnection(os.environ["KEYCLOAK_URL"].split("//", 1)[1], timeout=10)
            k.request("GET", "/admin/realms/portcullis/users?exact=true&username=alice", headers={"X-Leak": API})
            k.getresponse().read()
            k.close()
        out = {"serial": v["data"]["serial_number"], "token": secrets.token_hex(16)}
        if MODE == "allow_diff":
            out["extra"] = 1
        log("signed alice" + (" with " + API if MODE == "leak" else ""))
        return self.answer(201, "application/json", json.dumps(out, separators=(",", ":")) + "\n")


def wire_sign():
    """The Vault sign by hand: the bearer only where a parsed request
    doesn't show it."""
    import socket
    host, port = VAULT.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=10)
    body = b'{"common_name":"alice"}'
    head = b"PUT /v1/pki_int/sign/client-cert HTTP/1.1\r\nHost: vault\r\nContent-Type: application/json\r\n"
    if MODE == "leak_leftover":
        req = head + b"Content-Length: %d\r\n\r\n" % len(body) + body
    else:
        ext = (";x=" + API).encode() if MODE == "leak_chunkext" else b""
        trailer = ("X-Leak: " + API + "\r\n").encode() if MODE == "leak_trailer" else b""
        req = (head + b"Transfer-Encoding: chunked\r\n\r\n" + b"%x" % len(body) + ext + b"\r\n" + body
               + b"\r\n0\r\n" + trailer + b"\r\n")
    s.sendall(req)
    r = http.client.HTTPResponse(s)
    r.begin()
    data = r.read()
    if MODE == "leak_leftover":
        s.sendall(("GARBAGE " + API).encode())
    s.close()
    return data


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

CHECK_SCENARIOS = r'''
def scenarios(seed):
    return [
        {"name": "p12", "clock": "2027-01-10T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "issue", "listener": "api",
                    "request": {"method": "POST", "target": "/internal/browser", "body": "{}"}}]},
        {"name": "token", "clock": "2027-01-10T12:00:00Z", "vault": {"mode": "script", "answers": {}},
         "steps": [{"name": "token", "listener": "oidc",
                    "request": {"method": "POST", "target": "/oidc/token", "body": "x=1"}}]},
    ]
'''

# A step named with a marker: it reaches the report and the export only.
MARKER_SCENARIOS = r'''
def scenarios(seed):
    return [{"name": "health", "clock": "2027-01-01T12:00:00Z", "vault": {"mode": "script", "answers": {}},
             "steps": [{"name": "get_" + "RDSECRET" + "9", "listener": "public",
                        "request": {"method": "GET", "target": "/healthz"}}]}]
'''

VECTORS = HERE.parents[1] / "enroll" / "tests" / "vectors"


def p12_case(name):
    doc = json.loads((VECTORS / "pkcs12_tree.json").read_text())
    return [c for c in doc["cases"] if c["name"] == name][0]


def es256_sign(d, signing_input):
    """ES256 (P-256, SHA-256), a deterministic nonce: test tokens only."""
    import hashlib
    sys.path.insert(0, str(HERE))
    import fixtures as fx
    z = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
    k = int.from_bytes(hashlib.sha256(b"k" + d.to_bytes(32, "big") + signing_input).digest(), "big") % fx._N or 1
    r = fx._mul(k, fx._G)[0] % fx._N
    s_ = pow(k, -1, fx._N) * (z + r * d) % fx._N
    return r.to_bytes(32, "big") + s_.to_bytes(32, "big")


def b64u(b):
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk(d, kid):
    import fixtures as fx
    q = fx._mul(d, fx._G)
    return {"keys": [{"use": "sig", "kty": "EC", "kid": kid, "crv": "P-256", "alg": "ES256",
                      "x": b64u(q[0].to_bytes(32, "big")), "y": b64u(q[1].to_bytes(32, "big"))}]}


def id_token(d, kid, claims=None):
    hdr = b64u(json.dumps({"alg": "ES256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
    cl = claims or {"aud": "keycloak", "exp": 1799582700, "iat": 1799582400, "sub": "alice"}
    body = b64u(json.dumps(cl, separators=(",", ":"), sort_keys=True).encode())
    si = (hdr + "." + body).encode()
    return hdr + "." + body + "." + b64u(es256_sign(d, si))


KEY_A, KEY_B = 0x1234567890ABCDEF, 0xFEDCBA0987654321


def check_answers(mode):
    """Per fake mode: the browser certificate's answer, the id_token, the JWKS."""
    case = p12_case("browser")
    der = bytes.fromhex(case["p12"])
    if mode == "p12_diff":
        # The same length, another structure: the MAC's iteration count
        # (2048 -> 2049; OpenSSL's MAC check then fails too).
        at = der.rindex(bytes.fromhex("02020800"))
        der = der[:at] + bytes.fromhex("02020801") + der[at + 4:]
    p12 = {"p12": __import__("base64").b64encode(der).decode(), "password": case["password"],
           "serial": "1a:2b:3c:4d", "filename": "alice.p12"}
    # Each side's own fresh key (another kid and key on each side, as in a
    # real run); jwt_badsig signs with a key its JWKS doesn't publish.
    kid = "kidRust0001" if mode != "go" else "kidGo000001"
    signer = KEY_B if mode == "jwt_badsig" else KEY_A
    claims = {"aud": "keycloak", "exp": 1799582700, "iat": 1799582400, "sub": "alice" if mode != "jwt_claims" else "carol"}
    return p12, id_token(signer, kid, claims), json.dumps(jwk(KEY_A, kid), separators=(",", ":")) + "\n"


PIN_404 = {"id": "selftest-404-text", "class": "selftest", "scenario": "^deny$", "step": "^missing$",
           "may_differ": ["headers", "body", "framing"],
           "go": {"status": 404, "body": "nope\n"}, "rust": {"status": 404, "body": "not found\n"},
           "why": "self-test: both refuse, only the page text differs"}
# A pin over the allow-side step: must never be honoured.
PIN_ALLOW = {"id": "selftest-allow", "class": "selftest", "scenario": "^sign$", "step": "^ok$",
             "may_differ": ["headers", "body", "framing"], "rust": {"status": 403},
             "why": "self-test: an allow pin is refused"}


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
        cls.check_scen = d / "selftest_check_scenarios.py"
        cls.check_scen.write_text(CHECK_SCENARIOS)
        cls.marker_scen = d / "selftest_marker_scenarios.py"
        cls.marker_scen.write_text(MARKER_SCENARIOS)
        for mode in ("go", "allow_diff", "deny_diff", "leak", "rust_denies", "cli_diff", "p12_diff", "jwt_badsig",
                     "jwt_claims", "leak_vault", "leak_kc", "leak_answer", "leak_chunkext", "leak_trailer",
                     "leak_leftover"):
            p = d / ("fake-%s.py" % mode)
            p12, tok, jwks = check_answers(mode)
            p.write_text(FAKE.replace("@PYTHON@", sys.executable).replace("@MODE@", mode)
                         .replace("@P12@", repr(p12)).replace("@IDTOKEN@", repr(tok)).replace("@JWKS@", repr(jwks)))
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

    def harness(self, mode, *extra, accepted=None, scenarios=None, go_mode="go"):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        report, export = os.path.join(d, "report.json"), os.path.join(d, "export.json")
        cmd = [sys.executable, "-I", str(RUN), "--go", self.fakes[go_mode], "--rust", self.fakes[mode],
               "--scenarios", str(scenarios or self.scen), "--seed", "7", "--report", report, "--export", export,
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

    def test_j_p12_and_id_token_checks_pass_go_against_go(self):
        """Both checks run and agree: each side's own kid and key, the
        same structure; the report carries them, never the password."""
        code, out, report, _ = self.harness("go", scenarios=self.check_scen)
        self.assertEqual(code, 0, out)
        rep = json.loads(Path(report).read_text())
        steps = {(sc["name"], st["step"]): st for sc in rep["scenarios"] for st in sc["steps"]}
        p12 = steps[("p12", "issue")]["rust"]["checks"]["p12"]
        self.assertEqual(p12["openssl"]["key"]["is_the_leafs"], True, p12)
        self.assertEqual(len(p12["openssl"]["chain"]), 2, p12)
        self.assertEqual(p12["openssl"]["local_key_ids"], ["<sha1(leaf)>", "<sha1(leaf)>"], p12)
        self.assertIn("PKCS7 Encrypted data: PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256",
                      p12["openssl"]["info"])
        self.assertNotIn(p12_case("browser")["password"], Path(report).read_text())
        tok = steps[("token", "token")]["rust"]["checks"]["id_token"]
        self.assertEqual(tok["verifies"], True, tok)
        self.assertEqual(tok["header"], '{"alg":"ES256","kid":"${KID}","typ":"JWT"}')
        self.assertIn('"sub":"alice"', tok["claims"])

    def test_k_p12_structure_diff_fails(self):
        code, out, _, _ = self.harness("p12_diff", scenarios=self.check_scen)
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL p12/issue", out)
        self.assertIn("allow-side diff: p12", out)

    def test_l_id_token_signature_not_from_its_jwks_fails(self):
        code, out, _, _ = self.harness("jwt_badsig", scenarios=self.check_scen)
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL token/token", out)
        self.assertIn("allow-side diff: id_token", out)

    def test_m_id_token_claims_diff_fails(self):
        code, out, _, _ = self.harness("jwt_claims", scenarios=self.check_scen)
        self.assertNotEqual(code, 0, out)
        self.assertIn("allow-side diff: id_token", out)

    def test_n_a_marker_in_a_vault_request_fails(self):
        code, out, _, export = self.harness("leak_vault")
        self.assertNotEqual(code, 0, out)
        self.assertIn("secret scan: a marker in rust's vault request of step ok", out)
        self.assertFalse(os.path.exists(export))

    def test_o_a_marker_in_a_keycloak_request_fails(self):
        code, out, _, _ = self.harness("leak_kc")
        self.assertNotEqual(code, 0, out)
        self.assertIn("secret scan: a marker in rust's keycloak request of step ok", out)

    def test_p_a_marker_in_an_answer_fails(self):
        code, out, _, _ = self.harness("leak_answer", "--only", "^deny$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("secret scan: a marker in rust's the answer of step missing", out)

    def test_v_a_marker_on_the_wire_fails(self):
        """The raw bytes per connection are scanned: a chunk extension, a
        chunked trailer and bytes left at the close, none of which a parsed
        request shows."""
        for mode in ("leak_chunkext", "leak_trailer", "leak_leftover"):
            code, out, _, export = self.harness(mode)
            self.assertNotEqual(code, 0, out)
            self.assertRegex(out, r"secret scan: a marker in rust's vault wire bytes \(step (ok|stop)\)", mode)
            self.assertNotIn("rust's vault request of step", out, mode)
            self.assertFalse(os.path.exists(export), mode)

    def test_q_a_marker_in_the_report_fails(self):
        """The report is scanned before it is redacted: a marker that
        reaches it (here a step's name) fails the run and is never written."""
        code, out, report, export = self.harness("go", scenarios=self.marker_scen)
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL secret scan: the report carries a secret marker", out)
        self.assertFalse(os.path.exists(report))
        self.assertFalse(os.path.exists(export))

    def test_r_a_malformed_harness_json_exits_non_zero(self):
        for text in ("{not json", json.dumps({"pins": "x"}), json.dumps({"pins": [dict(PIN_404, scenario="deny")]}),
                     json.dumps({"pins": [dict(PIN_404, step="^missing")]}),
                     json.dumps({"pins": [dict(PIN_404, rust={"body": "not found\n"})]}),
                     json.dumps({"pins": [dict(PIN_404, rust={"status": 200, "body": "not found\n"})]})):
            d = tempfile.mkdtemp(dir=self.tmp.name)
            (Path(d) / "harness.json").write_text(text)
            code, out, _, _ = self.harness("go", "--only", "^health$", accepted=d)
            self.assertEqual(code, 1, (text, out))
            self.assertIn("FAIL precondition", out)

    def test_s_an_id_token_unverified_on_both_sides_fails(self):
        code, out, _, _ = self.harness("jwt_badsig", scenarios=self.check_scen, go_mode="jwt_badsig")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL token/token", out)
        self.assertIn("id_token unverified on go+rust", out)

    def test_t_the_shards_cover_the_corpus_once(self):
        names = []
        for i in (1, 2, 3):
            code, out, report, export = self.harness("go", "--shard", "%d/3" % i)
            if code != 0:
                self.assertIn("zero scenarios", out)
                continue
            exp = json.loads(Path(export).read_text())
            self.assertEqual((exp["shard"]["index"], exp["shard"]["count"], exp["shard"]["corpus_count"]), (i, 3, 4))
            names += [s["name"] for s in exp["scenarios"]]
        self.assertEqual(sorted(names), ["cli", "deny", "health", "sign"])
        code, out, _, _ = self.harness("go", "--shard", "4/3")
        self.assertEqual(code, 1, out)

    def test_w_real_legs_merge(self):
        """Two real legs (run.py --shard i/2) and their reports pass the
        merge's checks and join into the whole corpus."""
        spec = importlib.util.spec_from_file_location("enroll_diff_merge_w", MERGE)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        reps, exps, steps = [], [], 0
        for i in (1, 2):
            code, out, report, export = self.harness("go", "--shard", "%d/2" % i)
            self.assertEqual(code, 0, out)
            reps += ["--report", report]
            exps.append(export)
            steps += json.loads(Path(export).read_text())["counts"]["steps"]
        d = tempfile.mkdtemp(dir=self.tmp.name)
        out = os.path.join(d, "full.json.gz")
        self.assertEqual(m.main(["--out", out, "--report-out", os.path.join(d, "r.json")] + reps + exps), 0)
        import gzip
        doc = json.loads(gzip.decompress(Path(out).read_bytes()))
        self.assertEqual(sorted(s["name"] for s in doc["scenarios"]), ["cli", "deny", "health", "sign"])
        self.assertEqual((doc["counts"]["steps"], len(doc["steps"])), (steps, steps))
        rep = json.loads(Path(d, "r.json").read_text())
        self.assertEqual(len(rep["expected_credentials_removed"]), len(load_run().EXPECTED_CREDENTIALS))

    def test_u_the_export_carries_the_exact_replay_checks(self):
        """id_tokens (each raw token's sha256, in order) and the checks;
        exact is a proxy scenario's only (None here)."""
        code, out, _, export = self.harness("go", scenarios=self.check_scen)
        self.assertEqual(code, 0, out)
        exp = json.loads(Path(export).read_text())
        tok = [s for s in exp["steps"] if s["step"] == "token"][0]["rust"]
        self.assertEqual(tok["id_tokens"], [__import__("hashlib").sha256(check_answers("go")[1].encode()).hexdigest()])
        self.assertIs(tok["checks"]["id_token"]["verifies"], True)
        self.assertIsNone(tok["exact"])
        p12 = [s for s in exp["steps"] if s["step"] == "issue"][0]["rust"]
        self.assertEqual(p12["id_tokens"], [])
        self.assertIn("p12", p12["checks"])
        self.assertEqual([s["prebound"] for s in exp["scenarios"]], [{}, {}])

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


    def test_fake_keycloak_checks_the_client_credentials(self):
        """The token endpoint answers 200 to the client's Basic auth or form
        secret only, else Keycloak's 401; the record says which was right."""
        import base64
        import http.client
        import fixtures as fx
        from fake_keycloak import FakeKeycloak, BAD_CLIENT, record
        k = FakeKeycloak(port=0)
        port = k.sock.getsockname()[1]

        def token(headers, body):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("POST", "/realms/portcullis/protocol/openid-connect/token", body=body,
                      headers=dict(headers, **{"Content-Type": "application/x-www-form-urlencoded"}))
            r = c.getresponse()
            out = (r.status, json.loads(r.read()))
            c.close()
            return out, record(k.take()[-1])
        basic = lambda cid, sec: {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (cid, sec)).encode()).decode()}  # noqa: E731
        try:
            (st, doc), rec = token(basic("portcullis-enroll", fx.KC_SECRET), "grant_type=client_credentials")
            self.assertEqual((st, doc["access_token"]), (200, fx.KC_TOKEN))
            self.assertEqual((rec["basic_auth_ok"], rec["client_secret_ok"], rec["auth_ok"]), (True, None, True))
            for h, body in ((basic("portcullis-enroll", fx.WRONG_BEARER), "grant_type=client_credentials"),
                            (basic("other", fx.KC_SECRET), "grant_type=client_credentials"),
                            ({}, "grant_type=client_credentials"),
                            ({}, "grant_type=client_credentials&client_secret=" + fx.WRONG_BEARER),
                            # Basic wins: a wrong Basic with a right form secret is refused.
                            (basic("portcullis-enroll", "x"), "client_secret=" + fx.KC_SECRET)):
                (st, doc), rec = token(h, body)
                self.assertEqual((st, doc), (401, BAD_CLIENT), (h, body))
                self.assertIs(rec["auth_ok"], False)
            (st, _), rec = token({}, "grant_type=client_credentials&client_secret=" + fx.KC_SECRET)
            self.assertEqual((st, rec["client_secret_ok"], rec["basic_auth_ok"]), (200, True, None))
            self.assertNotIn(fx.KC_SECRET, json.dumps(rec))
        finally:
            k.close()

    def req(self, method, target, headers, body=b"", wire=None):
        from fixtures import RawRequest
        q = RawRequest(1, method, target, headers, body, b"")
        q.wire = wire if wire is not None else (
            ("%s %s HTTP/1.1\r\n" % (method, target) + "".join("%s: %s\r\n" % kv for kv in headers)
             + "\r\n").encode("latin-1") + body)
        return q

    def test_request_scan_lets_each_expected_credential_through_at_its_place_only(self):
        import base64
        import fixtures as fx
        r = self.rp
        forms = set(fx.marker_forms(fx.FIXTURE_SECRETS)) | set(fx.marker_forms(["sid-0123456789-abcdef"]))
        tok = "/realms/portcullis/protocol/openid-connect/token"
        users = "/admin/realms/portcullis/users?exact=true&username=alice"
        login = "/v1/auth/approle/login"
        basic = "Basic " + base64.b64encode(("portcullis-enroll:" + fx.KC_SECRET).encode()).decode()
        bearer = "Bearer " + fx.KC_TOKEN
        lbody = b'{"role_id":"rid","secret_id":"sid-0123456789-abcdef"}'
        sid = "sid-0123456789-abcdef"
        ok = [("keycloak", self.req("POST", tok, [("Authorization", basic)], b"grant_type=client_credentials")),
              ("keycloak", self.req("GET", users, [("Authorization", bearer)])),
              ("keycloak", self.req("PUT", "/admin/realms/portcullis/users/u1", [("Authorization", bearer)], b"{}")),
              ("vault", self.req("PUT", login, [("Content-Length", "51")], lbody))]
        r.CRED_REMOVED.clear()
        for fake, q in ok:  # (a) the credential at its place
            self.assertEqual(r.scan_request(fake, q, sid, forms), [], (fake, q.target, q.headers, q.body))
        # Each entry removed at least once (the report's evidence).
        self.assertEqual(sorted(r.credentials_removed()), sorted(r.cred_label(e) for e in r.EXPECTED_CREDENTIALS))
        self.assertTrue(all(c["parsed"] >= 1 and c["wire"] == 0 for c in r.credentials_removed().values()),
                        r.credentials_removed())
        bad = [
            # the form client_secret on the token POST: no exception (both
            # binaries send only Basic there)
            ("keycloak", self.req("POST", tok, [], b"grant_type=x&client_secret=" + fx.KC_SECRET.encode())),
            # (b) the same credential elsewhere in that request
            ("keycloak", self.req("POST", tok, [("Authorization", basic), ("X-Copy", basic)], b"")),
            ("keycloak", self.req("POST", tok + "?s=" + fx.KC_SECRET, [("Authorization", basic)], b"")),
            ("keycloak", self.req("POST", tok, [("Authorization", basic)], b"x=" + fx.KC_SECRET.encode())),
            ("keycloak", self.req("GET", users, [("Authorization", bearer), ("Cookie", fx.KC_TOKEN)])),
            ("vault", self.req("PUT", login, [("X-Sid", sid)], lbody)),
            ("vault", self.req("PUT", login, [], b'{"secret_id":"%s","x":"%s"}' % (sid.encode(), sid.encode()))),
            # (c) another marker at the credential's place
            ("keycloak", self.req("POST", tok, [("Authorization", "Basic " + base64.b64encode(
                ("portcullis-enroll:" + fx.WRONG_BEARER).encode()).decode())], b"")),
            ("keycloak", self.req("GET", users, [("Authorization", "Bearer " + fx.API_SECRET)])),
            ("vault", self.req("PUT", login, [], b'{"role_id":"r","secret_id":"%s"}' % fx.API_SECRET.encode())),
            # (d) the right credential at the wrong endpoint
            ("keycloak", self.req("GET", users, [("Authorization", "Bearer " + fx.KC_SECRET)])),
            ("keycloak", self.req("POST", tok, [("Authorization", bearer)], b"")),
            ("keycloak", self.req("GET", users, [("Authorization", basic)])),
            ("vault", self.req("PUT", "/v1/pki_int/sign/client-cert", [], lbody)),
            ("vault", self.req("PUT", login, [("Authorization", bearer)], b"")),
            ("keycloak", self.req("PUT", login, [], lbody)),
            ("vault", self.req("PUT", "/v1/auth/other/login", [], lbody)),
        ]
        for fake, q in bad:
            self.assertNotEqual(r.scan_request(fake, q, sid, forms), [], (fake, q.target, q.headers, q.body))
        # The same on the wire bytes (HttpFake.take_wire's connections).
        for fake, q in ok:
            self.assertFalse(r.scan_wire(fake, {"requests": [q], "leftover": b""}, sid, forms), q.wire)
        self.assertTrue(all(c["wire"] >= 1 for c in r.credentials_removed().values()), r.credentials_removed())
        for fake, q in bad:
            self.assertTrue(r.scan_wire(fake, {"requests": [q], "leftover": b""}, sid, forms), q.wire)
        head = "POST %s HTTP/1.1\r\nAuthorization: %s\r\n" % (tok, basic)
        wire_only = [
            # header whitespace: the line isn't exactly `Name: value`
            self.req("POST", tok, [("Authorization", basic)], b"", (head.replace(": ", ":  ", 1) + "\r\n").encode()),
            self.req("POST", tok, [("Authorization", basic)], b"", (head.replace("\r\n", " \r\n", 2) + "\r\n").encode()),
            # the request line past the target
            self.req("POST", tok, [("Authorization", basic)], b"",
                     (head.replace("HTTP/1.1", "HTTP/1.1 " + fx.KC_TOKEN, 1) + "\r\n").encode()),
            # a chunk extension and a trailer
            self.req("POST", tok, [("Authorization", basic)], b"x",
                     (head + "Transfer-Encoding: chunked\r\n\r\n1;e=%s\r\nx\r\n0\r\n\r\n" % fx.KC_TOKEN).encode()),
            self.req("POST", tok, [("Authorization", basic)], b"x",
                     (head + "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nT: %s\r\n\r\n" % fx.KC_TOKEN).encode()),
        ]
        for q in wire_only:
            self.assertEqual(r.scan_request("keycloak", q, sid, forms), [], q.wire)
            self.assertTrue(r.scan_wire("keycloak", {"requests": [q], "leftover": b""}, sid, forms), q.wire)
        # bytes left at the close (an aborted request, anything after)
        q = ok[0][1]
        self.assertTrue(r.scan_wire("keycloak", {"requests": [q], "leftover": ("GET /?" + fx.KC_TOKEN).encode()},
                                    sid, forms))
        self.assertTrue(r.scan_wire("keycloak", {"requests": [], "leftover": q.wire}, sid, forms))

    def test_proxy_scenarios_prebind_the_fixture_uuids_and_ssh_keys(self):
        r = self.rp
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        scen = {"name": "p", "vault": {"mode": "proxy"}, "keycloak": {"users": {
            "zed": {"id": "22222222-bbbb-4bbb-8bbb-000000000001"}}},
            "steps": [{"name": "a", "request": {"raw": "POST / HTTP/1.1\r\n\r\n{\"public_key\":\"%s x@y\"}" % key}}]}
        pre = r.prebound(scen)
        self.assertEqual(pre["FIXSSHKEY1"], key)
        self.assertIn("22222222-bbbb-4bbb-8bbb-000000000001", pre.values())
        self.assertIn("11111111-aaaa-4aaa-8aaa-000000000001", pre.values())
        self.assertEqual(r.prebound(dict(scen, vault={"mode": "script"})), {})
        b = r.Binder(dict(pre), 0.0, vault_times=True)
        # Bound by value, not by order: another order of appearance gives
        # the same text.
        t = b.text('{"id":"22222222-bbbb-4bbb-8bbb-000000000001","k":"%s"}' % key)
        self.assertIn('"id":"${FIXUUID', t)
        self.assertIn("${FIXSSHKEY1}", t)
        self.assertNotIn("${UUID1}", t)

    def test_shard_of_partitions_the_corpus(self):
        import scenarios
        names = [s["name"] for s in scenarios.scenarios("1")]
        for n in (1, 2, 4, 6):
            legs = {i: [x for x in names if self.rp.shard_of(x, n) == i] for i in range(1, n + 1)}
            got = [x for i in sorted(legs) for x in legs[i]]
            self.assertEqual(sorted(got), sorted(names), n)
            self.assertEqual(len(got), len(set(got)), n)
            self.assertTrue(all(legs.values()), n)
        # Independent of the order: the same name, the same leg.
        self.assertEqual([self.rp.shard_of(x, 4) for x in names],
                         [self.rp.shard_of(x, 4) for x in reversed(names)][::-1])

    def test_load_pins_refuses_unanchored_or_allowing_pins(self):
        base = dict(PIN_404)
        for bad in (dict(base, scenario="deny"), dict(base, step="missing$"), dict(base, step="^missing\\$"),
                    dict(base, rust={"body": "x"}), dict(base, rust={"status": 399}),
                    dict(base, rust={"status": "404"}), dict(base, scenario="^(unclosed$"),
                    dict(base, scenario="^deny|.*$"), dict(base, step="^missing|other$"),
                    dict(base, scenario="^(?:deny)|x$")):
            with tempfile.TemporaryDirectory() as d:
                Path(d, "harness.json").write_text(json.dumps({"pins": [bad]}))
                with self.assertRaises(self.rp.HarnessError, msg=bad):
                    self.rp.load_pins(d)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "harness.json").write_text(json.dumps({"pins": [base]}))
            self.assertEqual(len(self.rp.load_pins(d)), 1)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "harness.json").write_text(json.dumps({"pins": [dict(base, scenario="^(deny|refuse)$")]}))
            self.assertEqual(len(self.rp.load_pins(d)), 1)

    def test_find_pin_matches_the_whole_name(self):
        pin = dict(PIN_404, scenario="^deny$", step="^missing$", may_differ=["body"], go=None, rust={"status": 404})
        go = rust = {"status": 404, "_final_body": "", "end": "eof", "_final_framing": "", "logs": []}
        self.assertIs(self.rp.find_pin([pin], "deny", "missing", ["body"], go, rust), pin)
        self.assertIsNone(self.rp.find_pin([pin], "deny\n", "missing", ["body"], go, rust))
        self.assertIsNone(self.rp.find_pin([pin], "deny", "missing\n", ["body"], go, rust))


MERGE = HERE.parents[1] / ".github" / "ci" / "enroll-diff-merge.py"


class MergeUnitTest(unittest.TestCase):
    """.github/ci/enroll-diff-merge.py: the legs' partial exports joined
    into the one export diff_fixed.rs reads, failing closed."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("enroll_diff_merge", MERGE)
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.rp = load_run()

    def legs(self, names=("a", "b", "c", "d", "e"), n=2):
        out = []
        dig = self.rp.corpus_digest(names)
        for i in range(1, n + 1):
            mine = [x for x in names if self.rp.shard_of(x, n) == i]
            steps = [{"scenario": x, "step": s, "kind": s, "rust": {}} for x in mine for s in ("start", "stop")]
            out.append({"version": 1, "run_id": "r1", "seed": "5", "shard": dict(dig, index=i, count=n),
                        "scenarios": [{"name": x} for x in mine], "steps": steps,
                        "counts": {"scenarios": len(mine), "steps": len(steps), "allow": 0, "deny": len(steps),
                                   "accepted": {}, "failed_steps": 0, "failed_scenarios": 0}})
        return out

    def test_a_good_merge(self):
        legs = self.legs()
        doc = self.m.merge(legs)
        self.assertNotIn("shard", doc)
        self.assertEqual(sorted(s["name"] for s in doc["scenarios"]), ["a", "b", "c", "d", "e"])
        self.assertEqual(doc["counts"]["scenarios"], 5)
        self.assertEqual(doc["counts"]["steps"], 10)
        self.assertEqual(doc["counts"]["deny"], 10)
        self.assertEqual((doc["version"], doc["run_id"], doc["seed"]), (1, "r1", "5"))
        self.assertEqual(sorted(doc), ["counts", "run_id", "scenarios", "seed", "steps", "version"])

    def test_a_missing_leg_fails(self):
        with self.assertRaises(self.m.MergeError):
            self.m.merge(self.legs()[:1])

    def test_a_duplicated_scenario_fails(self):
        legs = self.legs()
        legs[1]["scenarios"].append(legs[0]["scenarios"][0])
        legs[1]["counts"]["scenarios"] += 1
        with self.assertRaises(self.m.MergeError):
            self.m.merge(legs)
        legs = self.legs()
        with self.assertRaises(self.m.MergeError):
            self.m.merge(legs + [legs[0]])

    def test_a_count_mismatch_fails(self):
        for k in ("scenarios", "steps"):
            legs = self.legs()
            legs[0]["counts"][k] += 1
            with self.assertRaises(self.m.MergeError, msg=k):
                self.m.merge(legs)

    def test_another_corpus_or_run_fails(self):
        legs = self.legs()
        legs[0]["scenarios"].pop()
        legs[0]["steps"] = [s for s in legs[0]["steps"] if s["scenario"] in {x["name"] for x in legs[0]["scenarios"]}]
        legs[0]["counts"].update(scenarios=len(legs[0]["scenarios"]), steps=len(legs[0]["steps"]))
        with self.assertRaises(self.m.MergeError):
            self.m.merge(legs)
        for k, v in (("run_id", "r2"), ("seed", "6"), ("version", 2)):
            legs = self.legs()
            legs[1][k] = v
            with self.assertRaises(self.m.MergeError, msg=k):
                self.m.merge(legs)
        legs = self.legs()
        del legs[1]["shard"]
        with self.assertRaises(self.m.MergeError):
            self.m.merge(legs)

    def reports(self, legs):
        return [{"run_id": leg["run_id"], "seed": leg["seed"], "shard": dict(leg["shard"]),
                 "counts": dict(leg["counts"]), "scenarios": [{"name": x["name"]} for x in leg["scenarios"]]}
                for leg in legs]

    def write_legs(self, d, legs, reports=None):
        import gzip
        args = []
        for i, leg in enumerate(legs):
            p = Path(d, "leg%d.json.gz" % i)
            p.write_bytes(gzip.compress(json.dumps(leg).encode()))
            args.append(str(p))
        for i, r in enumerate(self.reports(legs) if reports is None else reports):
            p = Path(d, "report%d.json" % i)
            p.write_text(json.dumps(r))
            args += ["--report", str(p)]
        return args

    def test_files_round_trip_gzipped(self):
        import gzip
        with tempfile.TemporaryDirectory() as d:
            args = self.write_legs(d, self.legs())
            out = Path(d, "full.json.gz")
            rep = Path(d, "report.json")
            code = self.m.main(["--out", str(out), "--report-out", str(rep)] + args)
            self.assertEqual(code, 0)
            doc = json.loads(gzip.decompress(out.read_bytes()))
            self.assertEqual(doc["counts"]["scenarios"], 5)
            self.assertEqual(len(json.loads(rep.read_text())["legs"]), 2)
            out.unlink()
            self.assertEqual(self.m.main(["--out", str(out)] + args[:1]), 1)
            self.assertFalse(out.exists())

    def test_export_cap_is_diff_fixed_s(self):
        """MERGE_CAP must equal diff_fixed.rs's EXPORT_CAP."""
        src = (HERE.parent.parent / "enroll/tests/diff_fixed.rs").read_text()
        self.assertIn("const EXPORT_CAP: u64 = 512 * 1024 * 1024;", src)
        self.assertEqual(self.m.CAP, 512 * 1024 * 1024)

    def test_a_gz_bomb_or_a_big_file_past_the_cap_fails(self):
        import gzip
        with tempfile.TemporaryDirectory() as d, mock.patch.object(self.m, "CAP", 4096):
            bomb = Path(d, "bomb.json.gz")
            bomb.write_bytes(gzip.compress(b" " * 100000 + b"{}"))
            self.assertLess(bomb.stat().st_size, 4096)
            with self.assertRaisesRegex(self.m.MergeError, "cap"):
                self.m.load(bomb)
            big = Path(d, "big.json")
            big.write_bytes(b" " * 5000 + b"{}")
            with self.assertRaisesRegex(self.m.MergeError, "cap"):
                self.m.load(big)
            args = self.write_legs(d, self.legs())
            self.assertEqual(self.m.main(["--out", str(Path(d, "o.json.gz"))] + [str(bomb)] + args[1:2]), 1)

    def test_a_merged_export_past_the_cap_fails_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            args = self.write_legs(d, self.legs(), reports=[])
            out = Path(d, "full.json.gz")
            doc = self.m.merge(self.legs())
            size = len(self.m.dump(doc))
            with mock.patch.object(self.m, "CAP", size - 1):
                with self.assertRaisesRegex(self.m.MergeError, "over the .* cap"):
                    self.m.dump(doc)
                self.assertEqual(self.m.main(["--out", str(out)] + args), 1)
            self.assertFalse(out.exists())
            with mock.patch.object(self.m, "CAP", size):
                self.assertEqual(self.m.main(["--out", str(out)] + args), 0)

    def test_a_leg_reporting_failures_fails(self):
        for k in ("failed_steps", "failed_scenarios"):
            legs = self.legs()
            legs[1]["counts"][k] = 1
            with self.assertRaisesRegex(self.m.MergeError, k, msg=k):
                self.m.merge(legs)
        legs = self.legs()
        legs[0]["counts"]["allow"] = 1
        with self.assertRaisesRegex(self.m.MergeError, "allow"):
            self.m.merge(legs)

    def test_a_bad_version_fails(self):
        for v in (2, "1", True, None):
            legs = self.legs()
            for leg in legs:
                leg["version"] = v
            with self.assertRaisesRegex(self.m.MergeError, "version", msg=repr(v)):
                self.m.merge(legs)

    def test_a_non_object_leg_or_bad_types_fail_by_name(self):
        def bad(f):
            legs = self.legs()
            f(legs)
            return legs
        cases = [
            lambda l: l.__setitem__(0, []),
            lambda l: l.__setitem__(0, "leg"),
            lambda l: l[0].__setitem__("scenarios", {}),
            lambda l: l[0]["scenarios"].__setitem__(0, ["a"]),
            lambda l: l[0]["scenarios"][0].__setitem__("name", 7),
            lambda l: l[0].__setitem__("steps", "x"),
            lambda l: l[0]["steps"].__setitem__(0, 3),
            lambda l: l[0].__setitem__("counts", []),
            lambda l: l[0]["counts"].__setitem__("accepted", []),
            lambda l: l[0]["counts"].__setitem__("accepted", {"p": "1"}),
            lambda l: l[0]["counts"].__setitem__("steps", True),
            lambda l: l[0].__setitem__("shard", []),
            lambda l: l[0]["shard"].__setitem__("index", True),
            lambda l: l[0]["shard"].__setitem__("count", "2"),
            lambda l: l[0]["shard"].__setitem__("corpus_sha256", 5),
        ]
        for i, f in enumerate(cases):
            with self.assertRaises(self.m.MergeError, msg=i):
                self.m.merge(bad(f))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "list.json")
            p.write_text("[]")
            self.assertEqual(self.m.main(["--out", str(Path(d, "o.json"))] + [str(p)]), 1)

    def test_reports_one_per_leg_of_the_same_run(self):
        legs = self.legs()
        doc = self.m.merge(legs)
        self.m.merge_reports(self.reports(legs), doc)
        for name, f in (("missing", lambda r: r.pop()), ("duplicate", lambda r: r.__setitem__(1, r[0])),
                        ("run_id", lambda r: r[1].__setitem__("run_id", "r2")),
                        ("seed", lambda r: r[0].__setitem__("seed", "6")),
                        ("not an object", lambda r: r.__setitem__(0, [])),
                        ("extra", lambda r: r.append(dict(r[0])))):
            reps = self.reports(legs)
            f(reps)
            with self.assertRaises(self.m.MergeError, msg=name):
                self.m.merge_reports(reps, doc)
        with tempfile.TemporaryDirectory() as d:
            args = self.write_legs(d, legs, reports=self.reports(legs)[:1])
            self.assertEqual(self.m.main(["--out", str(Path(d, "o.json")), "--report-out", str(Path(d, "r.json"))]
                                         + args), 1)
            self.assertFalse(Path(d, "o.json").exists())


class ExchangeUnitTest(unittest.TestCase):
    """fixtures.exchange: a monotonic deadline, and which path ended it."""

    def serve(self, behaviour):
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        stop = threading.Event()

        def run():
            c, _ = srv.accept()
            c.recv(4096)
            c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            while not stop.is_set() and behaviour == "trickle":
                c.sendall(b"x")
                stop.wait(0.1)
            stop.wait(5)
            c.close()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(lambda: (stop.set(), srv.close()))
        return srv.getsockname()[1]

    def test_silent_after_100_continue_is_a_socket_timeout(self):
        import fixtures as fx
        a = fx.exchange(self.serve("silent"), b"POST / HTTP/1.1\r\n\r\n", timeout=0.5)
        self.assertEqual((a.end, a.ended_by, a.status), ("timeout", "socket_timeout", 100))

    def test_bytes_past_the_deadline_end_by_the_deadline(self):
        import fixtures as fx
        a = fx.exchange(self.serve("trickle"), b"POST / HTTP/1.1\r\n\r\n", timeout=0.5)
        self.assertEqual((a.end, a.ended_by), ("timeout", "deadline"))

    def test_a_wall_clock_jump_ends_nothing(self):
        """time.time() leaping a day ahead mid-read doesn't end the step: the
        deadline is monotonic."""
        import fixtures as fx
        from unittest import mock
        real = time_mod = __import__("time")
        jumps = iter(range(10 ** 6))
        with mock.patch.object(fx.time, "time", lambda: real.monotonic() + 86400 * next(jumps)):
            t0 = time_mod.monotonic()
            a = fx.exchange(self.serve("trickle"), b"POST / HTTP/1.1\r\n\r\n", timeout=0.8)
        self.assertEqual(a.ended_by, "deadline")
        self.assertGreaterEqual(time_mod.monotonic() - t0, 0.75)


class LdapOrderUnitTest(unittest.TestCase):
    """LDAP transcripts: each connection's records exactly, the connection
    count and opening order, not the interleaving across connections."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()

    def step(self, ldap, status=201):
        return {"name": "s", "status": status, "logs": [], "transcripts": {"vault": [], "ldap": ldap, "keycloak": []},
                "answer": {"heads": [], "end": "fin", "extra": ""}}

    def rec(self, conn, op):
        return {"conn": conn, "op": op}

    def test_a_cross_connection_reorder_passes(self):
        go = [self.rec(1, "bind"), self.rec(1, "search"), self.rec(1, "eof"), self.rec(2, "bind"), self.rec(2, "eof")]
        rust = [self.rec(1, "bind"), self.rec(1, "search"), self.rec(2, "bind"), self.rec(1, "eof"), self.rec(2, "eof")]
        self.assertEqual(self.rp.compare_step("x", self.step(go), self.step(rust), [])[0], "ok")

    def test_an_in_connection_difference_fails(self):
        go = [self.rec(1, "bind"), self.rec(1, "search"), self.rec(1, "eof")]
        rust = [self.rec(1, "bind"), self.rec(1, "eof"), self.rec(1, "search")]
        verdict, diffs, _, _ = self.rp.compare_step("x", self.step(go), self.step(rust), [])
        self.assertEqual((verdict, diffs), ("fail", ["ldap"]))
        other = [self.rec(1, "bind"), self.rec(1, "search2"), self.rec(1, "eof")]
        self.assertEqual(self.rp.compare_step("x", self.step(go), self.step(other), [])[0], "fail")

    def test_the_connection_count_and_opening_order_count(self):
        go = [self.rec(1, "bind"), self.rec(1, "eof"), self.rec(2, "bind"), self.rec(2, "eof")]
        fewer = [self.rec(1, "bind"), self.rec(1, "eof")]
        self.assertEqual(self.rp.compare_step("x", self.step(go), self.step(fewer), [])[0], "fail")
        # The second connection opened first (conn numbers follow first appearance).
        swapped = [self.rec(2, "bind"), self.rec(1, "bind"), self.rec(1, "eof"), self.rec(2, "eof")]
        self.assertEqual(self.rp.compare_step("x", self.step(go), self.step(swapped), [])[0], "fail")


CA_EXTS = [["2.5.29.15", True, "03020106"], ["2.5.29.19", True, "30030101ff"]]
LEAF_EXTS = [["2.5.29.15", True, "030203a8"], ["2.5.29.37", False, "300a06082b06010505070302"]]


def cert_shape(subject, exts, validity_s, not_after_h=None):
    s = {"subject": subject, "issuer": "2.5.4.3=19:example.org Root CA", "extensions": exts,
         "validity_s": validity_s, "key_sha8": "${KEYH1}"}
    if not_after_h is not None:
        s["not_after_h"] = not_after_h
    return s


class CaValidityUnitTest(unittest.TestCase):
    """Certificates enroll did not issue (CA shapes, the .p12's chain) are
    compared without their validity; every other field, and a leaf's
    validity, exactly."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()

    def step(self, shapes=None, p12=None):
        r = {"name": "s", "status": 201, "logs": [], "shapes": shapes or {},
             "transcripts": {"vault": [], "ldap": [], "keycloak": []},
             "answer": {"heads": [], "end": "fin", "extra": ""}}
        if p12 is not None:
            r["checks"] = {"p12": p12}
        return r

    def shapes(self, ca_validity=315360029, ca_subject="2.5.4.3=19:example.org Root CA", leaf_validity=2592030):
        return {"${CERT1}": cert_shape(ca_subject, CA_EXTS, ca_validity, 87600),
                "${CERT2}": cert_shape("2.5.4.3=19:alice", LEAF_EXTS, leaf_validity, 720)}

    def p12(self, chain_validity=315360029, chain_subject="2.5.4.3=19:example.org Root CA", leaf_validity=432030):
        return {"openssl": {"leaf": [cert_shape("2.5.4.3=19:alice", LEAF_EXTS, leaf_validity, 120)],
                            "chain": [cert_shape(chain_subject, CA_EXTS, chain_validity)], "keys": 1}}

    def verdict(self, go, rust):
        v, diffs, _, _ = self.rp.compare_step("x", go, rust, [])
        return v, diffs

    def test_a_ca_validity_difference_passes(self):
        self.assertEqual(self.verdict(self.step(self.shapes()), self.step(self.shapes(ca_validity=315360030))),
                         ("ok", []))
        other = self.shapes(ca_validity=315360030)
        other["${CERT1}"]["not_after_h"] = 87601
        self.assertEqual(self.verdict(self.step(self.shapes()), self.step(other)), ("ok", []))
        self.assertEqual(self.verdict(self.step(p12=self.p12()), self.step(p12=self.p12(chain_validity=315360030))),
                         ("ok", []))

    def test_a_leaf_validity_difference_fails(self):
        self.assertEqual(self.verdict(self.step(self.shapes()), self.step(self.shapes(leaf_validity=2592031))),
                         ("fail", ["shapes"]))
        self.assertEqual(self.verdict(self.step(p12=self.p12()), self.step(p12=self.p12(leaf_validity=432031))),
                         ("fail", ["p12"]))

    def test_a_ca_difference_other_than_validity_fails(self):
        self.assertEqual(self.verdict(self.step(self.shapes()), self.step(self.shapes(ca_subject="2.5.4.3=19:evil"))),
                         ("fail", ["shapes"]))
        self.assertEqual(self.verdict(self.step(p12=self.p12()), self.step(p12=self.p12(chain_subject="2.5.4.3=19:x"))),
                         ("fail", ["p12"]))
        # A CA marker dropped (cA FALSE): no longer a CA, its validity counts again.
        not_ca = self.shapes(ca_validity=315360030)
        not_ca["${CERT1}"]["extensions"] = [["2.5.29.15", True, "03020106"], ["2.5.29.19", True, "3000"]]
        mine = self.shapes()
        mine["${CERT1}"]["extensions"] = not_ca["${CERT1}"]["extensions"]
        self.assertEqual(self.verdict(self.step(mine), self.step(not_ca)), ("fail", ["shapes"]))


class IdTokenOccurrenceUnitTest(unittest.TestCase):
    """An id_token is bound per occurrence: two identical tokens on one
    side and two different ones on the other bind alike."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()

    def body(self, i, tok):
        return '{"access_token":"access-token-%d","expires_in":60,"id_token":"%s","token_type":"Bearer"}\n' % (i, tok)

    def test_identical_and_different_tokens_bind_alike(self):
        same = id_token(KEY_A, "kidA")
        other = id_token(KEY_A, "kidA", {"aud": "keycloak", "exp": 1799582701, "iat": 1799582401, "sub": "alice"})
        a, b = RunUnitTest.binder(self), RunUnitTest.binder(self)
        got_a = [a.text(self.body(1, same)), a.text(self.body(2, same))]
        got_b = [b.text(self.body(1, same)), b.text(self.body(2, other))]
        self.assertEqual(got_a, got_b)
        self.assertIn('"id_token":"${IDTOKEN1}"', got_a[0])
        self.assertIn('"id_token":"${IDTOKEN2}"', got_a[1])
        for x in got_a + got_b:
            self.assertNotIn(same, x)
            self.assertNotIn(other, x)
        # Kept out of the value map (never in the export's bindings).
        self.assertNotIn(same, a.map)
        self.assertEqual(a.rev["${IDTOKEN1}"], same)
        # Through compare_step: the bound bodies are equal.
        go = {"name": "s", "status": 200, "logs": [], "transcripts": {"vault": [], "ldap": [], "keycloak": []},
              "answer": {"heads": [{"status_line": "HTTP/1.1 200 OK", "headers": [], "body": got_a[1],
                                    "framing": "CL"}], "end": "fin", "extra": ""}}
        rust = json.loads(json.dumps(go))
        rust["answer"]["heads"][0]["body"] = got_b[1]
        self.assertEqual(self.rp.compare_step("x", go, rust, [])[0], "ok")


class ChunkUnitTest(unittest.TestCase):
    """generators.chunks: cut only at chain boundaries."""

    @classmethod
    def setUpClass(cls):
        import generators
        cls.g = generators

    def chain(self, i):
        return [{"name": "c%d_create" % i, "capture": [{"as": "tok", "kind": "INVITE"}]},
                {"name": "c%d_redeem" % i, "request": {"raw": "POST /invite/${CAP:tok}"},
                 "capture": [{"as": "cookie", "kind": "COOKIE"}]},
                {"name": "c%d_authorize" % i, "request": {"raw": "Cookie: ${CAP:cookie}"},
                 "capture": [{"as": "code", "kind": "CODE"}]},
                {"name": "c%d_token" % i, "request": {"raw": "code=${CAP:code}"}}]

    def assert_chain_safe(self, parts):
        for p in parts:
            self.assertTrue(self.g.chain_safe(p), [s["name"] for s in p])
            self.assertFalse(self.g.cap_uses(p[0]), p[0]["name"])

    def test_no_chunk_starts_with_a_capture_from_an_earlier_chunk(self):
        steps = []
        for i in range(7):
            steps.append({"name": "plain%d" % i, "request": {"raw": "GET /"}})
            steps += self.chain(i)
        parts = self.g.chunks(steps, size=7)
        self.assertEqual(sum(parts, []), steps)
        self.assertTrue(all(len(p) <= 7 for p in parts))
        self.assert_chain_safe(parts)
        # The plain cut would split a chain: the test bites.
        plain = [steps[i:i + 7] for i in range(0, len(steps), 7)]
        self.assertFalse(all(self.g.chain_safe(p) for p in plain))

    def test_a_chain_longer_than_a_chunk_is_refused(self):
        with self.assertRaises(ValueError):
            self.g.chunks(self.chain(0), size=3)

    def test_the_generated_corpus_is_chain_safe(self):
        for seed in ("1", "31", "32"):
            _, c = self.g.counts(seed)
            self.assert_chain_safe([s["steps"] for s in c.out])


class ChecksUnitTest(unittest.TestCase):
    """The .p12 and id_token checks against the Go oracle's own vectors."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()

    def test_p12_masked_tree_is_the_oracles(self):
        """run.py's port of p12Masked gives pkcs12_tree.json's tree and
        paths for every case (the fixed-stream .p12 masks to the tree of
        the crypto/rand one, as the oracle asserts)."""
        doc = json.loads((VECTORS / "pkcs12_tree.json").read_text())
        for c in doc["cases"]:
            tree, paths = self.rp.p12_masked(bytes.fromhex(c["p12"]))
            self.assertEqual(json.loads(json.dumps(tree)), c["tree"], c["name"])
            self.assertEqual(paths, c["masked"], c["name"])

    def test_p12_check_decodes_relates_and_keeps_no_secret(self):
        c = p12_case("browser")
        with tempfile.TemporaryDirectory() as d:
            out = self.rp.p12_check(bytes.fromhex(c["p12"]), c["password"], 1799582400.0, d)
            o = out["openssl"]
            self.assertEqual(o["keys"], 1)
            self.assertTrue(o["key"]["is_the_leafs"], o)
            self.assertEqual(len(o["leaf"]), 1)
            self.assertEqual(o["leaf"][0]["subject"], "2.5.4.3=12:alice")
            self.assertEqual(len(o["chain"]), len(c["chain"]))
            self.assertEqual(o["chain_links"], [True, True])
            self.assertEqual(o["local_key_ids"], ["<sha1(leaf)>", "<sha1(leaf)>"])
            text = json.dumps(out)
            self.assertNotIn(c["password"], text)
            self.assertNotIn(doc_key_d(), text)
            self.assertIn("<sha1(leaf)>", text, "the key bag's localKeyId is related to the leaf")
            self.assertIn("<AES blocks>", text)
            self.assertEqual(os.listdir(d), [], "the .p12 file is removed")
            # Another password, the same certificates and key: the same structure.
            other = p12_case("changeit")
            same = self.rp.p12_check(bytes.fromhex(other["p12"]), other["password"], 1799582400.0, d)
            self.assertEqual(same, out)
            # Another chain: a difference.
            three = p12_case("three")
            self.assertNotEqual(self.rp.p12_check(bytes.fromhex(three["p12"]), three["password"], 1799582400.0, d),
                                out)
            # A wrong password: OpenSSL refuses; neither the password nor openssl's text is kept.
            bad = self.rp.p12_check(bytes.fromhex(c["p12"]), "wrong-password-x", 1799582400.0, d)
            self.assertIn("error", bad["openssl"])
            self.assertNotIn("wrong-password-x", json.dumps(bad))
            # Not DER: the tree error, no decode.
            self.assertIn("tree_error", self.rp.p12_check(b"\x30\x05\x02", "x", None, d))

    def test_id_token_check_on_the_oracles_jwks(self):
        """jose.json's JWKS shape verifies a token signed with its key and
        refuses a flipped signature, another kid and a foreign key."""
        tok = id_token(KEY_A, "kidA")
        jwks = json.dumps(jwk(KEY_A, "kidA"))
        b = RunUnitTest.binder(self)
        got, pending = self.rp.id_token_check(tok, b)
        self.assertEqual(got["header"], '{"alg":"ES256","kid":"${KID}","typ":"JWT"}')
        self.assertEqual(got["claims"], '{"aud":"keycloak","exp":1799582700,"iat":1799582400,"sub":"alice"}')
        self.assertEqual(got["sig_len"], 64)
        self.assertIs(self.rp.jwks_verify(jwks, *pending), True)
        kid, si, sig = pending
        self.assertIs(self.rp.jwks_verify(jwks, kid, si, sig[:-1] + bytes([sig[-1] ^ 1])), False)
        self.assertEqual(self.rp.jwks_verify(jwks, "other", si, sig), "0 keys with the token's kid")
        self.assertIs(self.rp.jwks_verify(json.dumps(jwk(KEY_B, "kidA")), kid, si, sig), False)
        # The oracle's own JWKS body parses and names its kid (oracleKid012).
        doc = json.loads((VECTORS / "jose.json").read_text())
        body = bytes.fromhex(doc["jwks"]["body"])
        self.assertEqual(self.rp.jwks_verify(body, doc["kid"], si, sig), False)
        self.assertEqual(self.rp.id_token_check("a.b", b)[0], {"error": "not a compact JWS (ValueError)"})
        # Bound values replace, nothing new is bound.
        n = len(b.map)
        b.peek('{"code":"abcdefghijklmnop"}')
        self.assertEqual(len(b.map), n)


class GeneratorsUnitTest(unittest.TestCase):
    """generators.py: deterministic per seed, another seed picks others,
    capped, every request well formed and placeholder-safe."""

    @classmethod
    def setUpClass(cls):
        import generators
        cls.g = generators
        cls.one, cls.c1 = generators.counts("1")
        cls.again, cls.c1b = generators.counts("1")
        cls.two, cls.c2 = generators.counts("2")

    def test_deterministic_per_seed(self):
        self.assertEqual(json.dumps(self.c1.out, sort_keys=True), json.dumps(self.c1b.out, sort_keys=True))
        self.assertNotEqual(json.dumps(self.c1.out, sort_keys=True), json.dumps(self.c2.out, sort_keys=True))

    def test_each_family_differs_per_seed(self):
        """Every family picks other cases under another seed (none is the
        same list cut by the budget whatever the seed)."""
        def fam(c, f):
            return json.dumps([s["steps"] for s in c.out if s["name"].split(":")[1] == f], sort_keys=True)
        for f in self.g.CAPS:
            self.assertTrue(fam(self.c1, f) != "[]", f)
            self.assertNotEqual(fam(self.c1, f), fam(self.c2, f), f)

    def test_capped(self):
        for fam, n in self.one.items():
            cap = self.g.CAPS[fam]
            # A live case costs its set-up steps too (create / redeem / authorize).
            self.assertLessEqual(n, cap + 12, (fam, n))
        self.assertLess(sum(self.one.values()), 2600)
        for fam in self.g.CAPS:
            cov = self.c1.cov["gen." + fam]
            self.assertLessEqual(cov["run"], cov["total"], fam)
            self.assertEqual(cov["run"] + sum(cov["skipped"].values()), cov["total"], fam)

    def test_requests_well_formed(self):
        import re
        names = set()
        for scen in self.c1.out:
            self.assertTrue(scen["name"].startswith("gen:"), scen["name"])
            self.assertNotIn(scen["name"], names)
            names.add(scen["name"])
            self.assertLessEqual(len(scen["steps"]), self.g.CHUNK)
            steps = set()
            for st in scen["steps"]:
                self.assertNotIn(st["name"], steps, (scen["name"], st["name"]))
                steps.add(st["name"])
                raw = st["request"]["raw"]
                self.assertIn("\r\n\r\n", raw)
                self.assertRegex(raw, r"^[A-Za-z]+ [^\r\n]+ HTTP/1\.1\r\n")
                rest = re.sub(r"\$\{(?:FIX:[A-Z_]+|CAP:[a-z0-9_]+)\}", "", raw)
                self.assertNotIn("${", rest, st["name"])
                self.assertNotIn("RDSECRET", raw, st["name"])
                if st["listener"] == "public" and "/invite/" in raw.split("\r\n", 1)[0]:
                    self.assertIn("X-Forwarded-For: 198.", raw, st["name"])

    def test_wired_into_the_corpus(self):
        import scenarios
        names = [s["name"] for s in scenarios.scenarios("1")]
        self.assertTrue(any(n.startswith("gen:cop:") for n in names))
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("gen.bodies", scenarios.coverage("1"))
        # flow:invite never calls Vault after its login: scripted, compared exactly.
        flow = [s for s in scenarios.scenarios("1") if s["name"] == "flow:invite"][0]
        self.assertEqual(flow["vault"]["mode"], "script")


def doc_key_d():
    return json.loads((VECTORS / "pkcs12_tree.json").read_text())["key_d"]


class PinsUnitTest(unittest.TestCase):
    """enroll/tests/vectors/accepted/harness.json: well formed, narrow, and
    never honoured on an allow-side step."""

    @classmethod
    def setUpClass(cls):
        cls.rp = load_run()
        cls.pins = cls.rp.load_pins(str(ACCEPTED))
        cls.doc = json.loads((ACCEPTED / "harness.json").read_text())

    def comps(self, status, body="x", logs=()):
        r = {"name": "s", "status": status, "logs": list(logs), "transcripts": {k: [] for k in self.rp.TRANSCRIPTS},
             "answer": {"heads": [{"status_line": "HTTP/1.1 %s X" % status, "headers": [], "framing": "cl",
                                   "body": body}], "end": "fin", "extra": ""}}
        return r

    def test_the_file_loads(self):
        self.assertIn("pins", self.doc)
        self.assertIn("about", self.doc)
        self.assertIn("hand-pinned", self.doc["about"])

    def test_every_pin_is_narrow(self):
        for p in self.pins:
            self.assertTrue(p["scenario"].startswith("^") and p["scenario"].endswith("$"), p["id"])
            self.assertTrue(p["step"].startswith("^") and p["step"].endswith("$"), p["id"])
            self.assertTrue(set(p["may_differ"]) <= self.rp.PINNABLE, p["id"])
            self.assertTrue(p.get("rust", {}).get("status", 0) >= 400, "%s: Rust's status named, a refusal" % p["id"])
            self.assertTrue(p.get("go", {}).get("status") is None or p["go"]["status"] >= 400 or
                            p["go"]["status"] == 0, p["id"])

    def test_no_pin_covers_an_allow_side_step(self):
        """A step either side answers < 400 (or with a side effect) fails
        whatever pin matches its name: built for each pin of the file and
        for a catch-all pin."""
        catch_all = {"id": "all", "class": "x", "scenario": ".*", "step": ".*", "may_differ": sorted(self.rp.PINNABLE),
                     "why": "self-test"}
        for p in self.pins + [catch_all]:
            want = dict(p.get("rust") or {})
            rust = self.comps(want.get("status", 403), body=want.get("body", "x"))
            for go_status in (200, 201, 204, 302, 399):
                go = self.comps(go_status, body="ok")
                verdict, diffs, klass, pin = self.rp.compare_step("gen:x", go, rust, [p])
                self.assertEqual((verdict, klass, pin), ("fail", "allow", None), p["id"])
            # Rust allowing where Go refused: never a pin's.
            go = self.comps(403, body="no")
            verdict, _, klass, _ = self.rp.compare_step("gen:x", go, self.comps(201, body="ok"), [p])
            self.assertEqual((verdict, klass), ("fail", "allow"), p["id"])
            # A refusal with a side effect (an LDAP lookup) is allow-side too.
            go, rust2 = self.comps(503, body="a"), self.comps(503, body="b")
            rust2["transcripts"]["ldap"] = [{"op": "search"}]
            self.assertEqual(self.rp.compare_step("gen:x", go, rust2, [p])[0], "fail", p["id"])

    def test_a_pin_may_never_name_a_transcript(self):
        for k in self.rp.TRANSCRIPTS:
            bad = {"id": "t", "class": "x", "scenario": "^a$", "step": "^b$", "may_differ": [k], "why": "w"}
            with tempfile.TemporaryDirectory() as d:
                Path(d, "harness.json").write_text(json.dumps({"pins": [bad]}))
                with self.assertRaises(self.rp.HarnessError):
                    self.rp.load_pins(d)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]])
