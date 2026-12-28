#!/usr/bin/env python3
"""The harness's self-test (Task 22 step 4), stdlib unittest, no Docker,
no real gate: two fake binaries (one Python script, "go" and "rust"
wrappers) that serve, forward to the fake companions and write access-log
lines, the Rust one differing as each case asks. Proves the classifier:
a difference on an allow fails; a pinned deny-side case passes; an
unpinned one fails; a pinned case that turned into an allow fails; a
backend request only Rust sent fails; class 14's Rust-only
deny:write_timeout line passes only through its pin; a leaked marker
fails. Also: the cursor envelope unwrap, the D3 masks, keygen's shape,
every real scenario's requests build, and the token corpus verifies
under keys.json (RS256 in pure Python)."""

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import compare  # noqa: E402
import fixtures  # noqa: E402
import run  # noqa: E402
import scenarios  # noqa: E402
from clients import Answer  # noqa: E402
from net import NativeNet  # noqa: E402
from scenarios import Scenario, Step, post, rpc  # noqa: E402

FAKE_GATE = r'''
import base64, json, os, re, socket, sys, time, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
side = sys.argv[1]
variant = os.environ.get("FAKE_GATE_VARIANT", "same")
host, port = os.environ["MCP_GATE_LISTEN"].rsplit(":", 1)
logf = os.path.join(os.environ["MCP_GATE_DATA"], "access.jsonl")
ups = dict(kv.split("=", 1) for kv in os.environ["FAKE_GATE_UPSTREAMS"].split(",") if kv)
def log(s):
    sys.stderr.write(time.strftime("%Y/%m/%d %H:%M:%S ") + s + "\n"); sys.stderr.flush()
def line(decision, status, **extra):
    with open(logf, "a") as f:
        f.write(json.dumps(dict({"time": "2026-12-27T00:00:00Z", "user": "alice", "decision": decision,
                                 "upstream_status": status, "duration_ms": 0}, **extra),
                           separators=(",", ":")) + "\n")
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def answer(self, status, body):
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            msg = json.loads(body)
            if not isinstance(msg, dict):
                raise ValueError("not an object")
        except ValueError:
            line("deny:parse", 0)
            return self.answer(400, b'{"error":"parse"}')
        cursor = (msg.get("params") or {}).get("cursor")
        rust = side == "rust"
        if rust and isinstance(cursor, str):
            # R8's envelope, as the real Rust gate: unwrap one it made
            # (a zero tag here), pass anything else on.
            try:
                raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
                if len(raw) > 33 and raw[0] == 1:
                    msg["params"]["cursor"] = raw[33:].decode()
                    body = json.dumps(msg, separators=(",", ":")).encode()
            except (ValueError, UnicodeDecodeError):
                pass
        if rust and variant == "leak":
            log("mcp-gate: oops RDSECRET1-gitea-alice")
        if rust and cursor and variant in ("pinned_deny", "unpinned_deny"):
            line("deny:cursor" if variant == "pinned_deny" else "deny:other", 0)
            code = -32602 if variant == "pinned_deny" else -32000
            text = "cursor not issued for this listing" if variant == "pinned_deny" else "no"
            return self.answer(200, json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                                "error": {"code": code, "message": text}}).encode())
        if variant == "deny_both" and cursor:
            if rust and variant == "deny_both":
                self.forward(body)
            line("deny:x", 0)
            return self.answer(403, b"not allowed\n")
        status, data = self.forward(body)
        line("allow", status)
        if rust and variant == "wt_line":
            line("deny:write_timeout", 0, after="allow")
        if rust and variant == "allow_diff":
            data = data.replace(b"list_issues", b"LIST_issues")
        if rust:
            data = re.sub(rb'"nextCursor":"([^"]+)"', lambda m: b'"nextCursor":"' + base64.urlsafe_b64encode(
                b"\x01" + bytes(32) + m.group(1)).rstrip(b"=") + b'"', data)
        return self.answer(200, data)
    def forward(self, body):
        up = ups["portcullis-mcp-gitea--gitea"]
        req = urllib.request.Request("http://%s/mcp" % up, data=body, method="POST", headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            "Authorization": "token RDSECRET1-gitea-alice", "Host": "portcullis-mcp-gitea--gitea:8080"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except Exception as e:
            return 502, b"{}"
os.makedirs(os.environ["MCP_GATE_DATA"], exist_ok=True)
srv = ThreadingHTTPServer((host, int(port)), H)
log("mcp-gate: listening on " + os.environ["MCP_GATE_LISTEN"])
import signal
signal.signal(signal.SIGTERM, lambda *a: (srv.shutdown(), sys.exit(0)))
threading.Thread(target=srv.serve_forever, daemon=True).start()
while True: time.sleep(1)
'''

R8 = {"file": "bridge_r8_cursor.json", "class": "R8", "case": {"method": "tools/list"}}
G = "gitea.example.com"


def mini(variant, pin=None):
    steps = [Step("list", post(G, rpc("tools/list"), token="alice_gitea")),
             Step("cursor", post(G, rpc("tools/list", {"cursor": "page-2"}, mid=2), token="alice_gitea"), pin=pin)]
    return Scenario("t_" + variant, "companions", steps, env={"FAKE_GATE_VARIANT": variant}, needs_companions=True)


class FakeGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="mcp-gate-diff-test-"))
        script = cls.tmp / "fakegate.py"
        script.write_text(FAKE_GATE)
        bins = {}
        for side in ("go", "rust"):
            w = cls.tmp / side
            w.write_text("#!/bin/sh\nexec '%s' -I '%s' %s \"$@\"\n" % (sys.executable, script, side))
            w.chmod(0o755)
            bins[side] = str(w)
        cls.net = NativeNet(bins["go"], bins["rust"], fake_gates=True)
        cls.fakes = run.Fakes(cls.net)
        cls.pins = compare.load_pins()

    @classmethod
    def tearDownClass(cls):
        cls.net.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_sc(self, sc):
        recs = {}
        for side in run.SIDES:
            recs[side], tree = run.run_side(side, sc, self.net, self.fakes, self.tmp / sc.name)
            self.net.cleanup(tree)
        for side in run.SIDES:
            self.assertNotIn("error", recs[side], recs[side].get("error"))
        res = run.compare_scenario(sc, recs, self.pins)
        return {r["step"]: r["outcome"] for r in res}, recs, res

    def test_same_is_equal(self):
        out, recs, _ = self.run_sc(mini("same"))
        self.assertEqual(set(out.values()), {"equal"}, out)
        self.assertEqual(run.secret_findings(mini("same"), recs), [])

    def test_allow_difference_fails(self):
        out, _, _ = self.run_sc(mini("allow_diff"))
        self.assertEqual(out["list"], "allow-side")

    def test_pinned_deny_passes(self):
        out, _, _ = self.run_sc(mini("pinned_deny", pin=R8))
        self.assertEqual(out["cursor"], "accepted:bridge_r8_cursor.json")
        self.assertEqual(out["list"], "equal")

    def test_unpinned_deny_fails(self):
        out, _, _ = self.run_sc(mini("unpinned_deny"))
        self.assertEqual(out["cursor"], "deny-side-new")

    def test_pin_with_wrong_shape_fails(self):
        out, _, _ = self.run_sc(mini("unpinned_deny", pin=R8))
        self.assertEqual(out["cursor"], "pin-mismatch")

    def test_pinned_case_now_allows_fails(self):
        out, _, _ = self.run_sc(mini("same", pin=R8))
        self.assertEqual(out["cursor"], "pin-now-allows")

    def test_rust_only_upstream_request_fails(self):
        out, _, _ = self.run_sc(mini("deny_both"))
        self.assertEqual(out["cursor"], "allow-side")

    def test_write_timeout_line_only_through_its_pin(self):
        out, _, _ = self.run_sc(mini("wt_line"))
        self.assertEqual(out["list"], "accepted:server_write_timeout.json")
        pins = dict(self.pins)
        pins.pop(compare.WT_PIN)
        sc = mini("wt_line")
        recs = {}
        for side in run.SIDES:
            recs[side], tree = run.run_side(side, sc, self.net, self.fakes, self.tmp / "wt2")
            self.net.cleanup(tree)
        res = {r["step"]: r["outcome"] for r in run.compare_scenario(sc, recs, pins)}
        self.assertEqual(res["list"], "deny-side-new")

    def test_perf_floors(self):
        import perf
        self.assertEqual(perf.floors("cheap", {"a": {"p99_us": 10}}, {"a": {"p99_us": 20}}), [])
        self.assertEqual(len(perf.floors("cheap", {"a": {"p99_us": 10}}, {"a": {"p99_us": 21}})), 1)
        self.assertEqual(len(perf.floors("idle", {"rss": 5}, {"rss": 6})), 1)
        self.assertEqual(perf.floors("large", {"x": {"first_event_ms": 1.0}}, {"x": {"first_event_ms": 6.0}}), [])
        self.assertEqual(len(perf.floors("budget", {"peak": 900 << 20}, {"peak": 800 << 20})), 1)

    @unittest.skipUnless(os.environ.get("MCP_GATE_DIFF_SELFTEST_ALL"), "every scenario on the fake gates: minutes")
    def test_every_scenario_runs(self):
        """Every serve scenario (g28's sudo aside) runs on two equal fake
        gates without a harness error, and compares equal."""
        for sc in scenarios.load():
            if sc.expect != "serve" or sc.group == "g28":
                continue
            _, _, res = self.run_sc(sc)
            # A pinned step on two equal gates: a pin that no longer
            # differs (an allow), or equal (both refuse alike).
            pinned = {s.name for s in sc.steps if s.pin}
            bad = [r for r in res if r["outcome"] not in (
                ("pin-now-allows", "equal") if r["step"] in pinned else ("equal",))]
            self.assertEqual(bad, [], sc.name)

    def test_leaked_marker_fails(self):
        sc = mini("leak")
        _, recs, _ = self.run_sc(sc)
        found = run.secret_findings(sc, recs)
        self.assertTrue(any("rust stderr" in w for w, _ in found), found)


class Units(unittest.TestCase):
    def test_cursor_envelope(self):
        inner = b"page-2"
        env = base64.urlsafe_b64encode(b"\x01" + b"T" * 32 + inner).rstrip(b"=").decode()
        self.assertEqual(compare.unwrap_cursor(env), b"page-2")
        self.assertIsNone(compare.unwrap_cursor("page-2"))
        self.assertIsNone(compare.unwrap_cursor(base64.urlsafe_b64encode(b"\x02" + b"T" * 32).decode()))
        go = compare.splice_cursor('{"result":{"nextCursor":"page-2","tools":[]}}', "go")
        rs = compare.splice_cursor('{"result":{"nextCursor":"%s","tools":[]}}' % env, "rust")
        self.assertEqual(go, rs)
        # Never the raw envelope: Go's bare cursor on the Rust side differs.
        self.assertNotEqual(compare.splice_cursor('{"result":{"nextCursor":"page-2"}}', "rust"), go)
        # Only result.nextCursor: one inside a tool result stays as sent.
        inner = '{"result":{"content":[],"structuredContent":{"nextCursor":"%s"}}}' % env
        self.assertEqual(compare.splice_cursor(inner, "rust"), inner)
        self.assertNotEqual(compare.flip_tag(env), env)
        self.assertEqual(compare.unwrap_cursor(compare.flip_tag(env)), b"page-2")

    def test_masks_at_positions_only(self):
        m = compare.Masks()
        self.assertEqual(m.header("Mcp-Session-Id", "ABCDEFGHIJKLMNOPQRSTUV2345"), "<sid1>")
        self.assertEqual(m.header("Mcp-Session-Id", "ZZZZZZZZZZZZZZZZZZZZZZZZZZ"), "<sid2>")
        # A numbered value is its number everywhere after; an unknown one
        # in a body is compared as it is.
        self.assertEqual(m.text("s=ABCDEFGHIJKLMNOPQRSTUV2345 q=QQQQQQQQQQQQQQQQQQQQQQQQQQ"),
                         "s=<sid1> q=QQQQQQQQQQQQQQQQQQQQQQQQQQ")
        # A client-chosen value maps to itself.
        m2 = compare.Masks()
        m2.seed("Mcp-Session-Id: NOSUCHSESSIONNOSUCHSESSION")
        self.assertEqual(m2.header("Mcp-Session-Id", "NOSUCHSESSIONNOSUCHSESSION"), "NOSUCHSESSIONNOSUCHSESSION")
        # Two sides issuing in swapped order differ.
        g, r = compare.Masks(), compare.Masks()
        for x in ("A" * 26, "B" * 26):
            g.header("Mcp-Session-Id", x)
        for x in ("B" * 26, "A" * 26):
            r.header("Mcp-Session-Id", x)
        self.assertNotEqual(g.text("use " + "A" * 26), r.text("use " + "A" * 26))

    def test_access_line(self):
        m = compare.Masks()
        a = compare.access_line('{"time":"2026-01-01T00:00:00Z","decision":"allow","duration_ms":1500}', m)
        self.assertEqual(a, '{"time":"<time>","decision":"allow","duration_ms":">=1s"}')

    def test_bytes_compared_not_json(self):
        """C1: every encoder difference the review probed is allow-side."""
        def side(body, events=None):
            return {"input": b"POST /mcp HTTP/1.1\r\n\r\n{}",
                    "answer": {"status_line": "HTTP/1.1 200 OK", "headers": [["Content-Type", "application/json"]],
                               "body": body, "body_len": len(body), "events": events or [], "end": "closed"},
                    "backend": [], "access": ['{"decision":"allow"}'], "stderr": []}
        pairs = [('{"t":"\\u003cb\\u003e"}', '{"t":"<b>"}'), ('{"n":1.0}', '{"n":1.00}'),
                 ('{"a":1}', '{ "a": 1 }'), ('{"a":1,"a":2}', '{"a":2}'),
                 ('{"t":"\\u0026"}', '{"t":"&"}'), ('{"t":"\\u2028"}', '{"t":"\u2028"}')]
        for gb, rb in pairs:
            g = compare.normalise(side(gb), "go", compare.Masks())
            r = compare.normalise(side(rb), "rust", compare.Masks())
            self.assertEqual(compare.classify({}, g, r, {})[0], "allow-side", (gb, rb))
        # The same in an upstream request body (Review Focus 3).
        rec = lambda b: {"target": "gitea/gitea", "method": "POST", "path": "/mcp", "headers": [], "body": b}
        g = dict(side('{}'), backend=[rec(b'{"a":"\\u003c"}')])
        r = dict(side('{}'), backend=[rec(b'{"a":"<"}')])
        out = compare.classify({}, compare.normalise(g, "go", compare.Masks()),
                               compare.normalise(r, "rust", compare.Masks()), {})
        self.assertEqual(out[0], "allow-side")

    def test_keygen_shape(self):
        out = compare.keygen_shape("# created: 2026-12-27T00:00:00Z\n# public key: age1" + "q" * 58 +
                                   "\nAGE-SECRET-KEY-1" + "Q" * 58 + "\n")
        self.assertEqual(out, "# created: <RFC 3339 UTC>\n# public key: <age1 recipient>\n<AGE-SECRET-KEY-1 identity>\n")

    def test_every_scenario_builds(self):
        class Stub:
            answers = {}

            def session_of(self, name):
                return ""

            def result(self, name):
                return None

            def answer(self, name):
                return Answer()
        n = 0
        for sc in scenarios.load():
            for st in sc.steps:
                if st.request is not None:
                    raw = st.request(Stub()) if callable(st.request) else st.request
                    self.assertIsInstance(raw, bytes, (sc.name, st.name))
                    self.assertIn(b"\r\n\r\n", raw)
                    n += 1
        self.assertGreater(n, 300)
        self.assertEqual({s.group for s in scenarios.load()}, set(scenarios.GROUPS))

    def test_pins_load(self):
        pins = compare.load_pins()
        self.assertEqual(len(pins), 43)
        for sc in scenarios.load():
            for st in sc.steps + [Step("<startup>", pin=sc.pin)]:
                if st.pin:
                    self.assertIn(st.pin["file"], pins, sc.name)
                    self.assertEqual(pins[st.pin["file"]]["class"], st.pin["class"])

    def test_tokens_verify(self):
        keys = json.loads((fixtures.FIX / "keys.json").read_text())
        toks = json.loads((fixtures.FIX / "tokens.json").read_text())["tokens"]

        def b64(s):
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        checked = 0
        for name, t in toks.items():
            if t["kid"] not in ("r1", "r2"):
                continue
            jwk = keys[t["kid"]]["jwk"]
            n, e = int.from_bytes(b64(jwk["n"]), "big"), int.from_bytes(b64(jwk["e"]), "big")
            h, p, s = t["token"].split(".")
            em = pow(int.from_bytes(b64(s), "big"), e, n).to_bytes(256, "big")
            want = b"\x00\x01" + b"\xff" * (256 - 3 - len(prefix) - 32) + b"\x00" + prefix + \
                hashlib.sha256((h + "." + p).encode()).digest()
            self.assertEqual(em, want, name)
            self.assertEqual(json.loads(b64(p)), t["claims"], name)
            checked += 1
        self.assertGreater(checked, 40)

    def test_secrets_never_in_fixture_names(self):
        lits = fixtures.secret_literals()
        self.assertTrue(all(lit for _, lit in lits))
        red = fixtures.redact("x " + fixtures.token("alice_gitea") + " RDSECRET1-gitea-alice")
        self.assertEqual(red, "x <token:alice_gitea> <credential:gitea/gitea/alice>")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main(verbosity=1)
