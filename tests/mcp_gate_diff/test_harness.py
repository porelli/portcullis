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

import clients  # noqa: E402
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
# A client that resets mid-request (the trickled body) is no output: the
# socketserver traceback would land on whichever side saw the reset.
ThreadingHTTPServer.handle_error = lambda *a: None
ThreadingHTTPServer.request_queue_size = 128  # parallel steps connect at once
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

    def test_perf_aggregate_gate(self):
        """The 20 x 1000 row's gate: 20 grafana clones, each with its own
        copy of the committed grafana caller secret (secret_ref
        "<instance>/<companion>", the gate file's rule), every host / scope
        / alias its own, all aggregated, resources sorted by url, and each
        clone's fake serving 1000 tools. Round 5 (CI 52260487127): both
        gates refused the old file (unsorted, every clone on
        grafana/grafana) and answered 503."""
        import perf
        g = perf.agg_gate(fixtures.base_gate())
        clones = [r for r in g["resources"] if r["instance"].startswith("p")]
        self.assertEqual(len(clones), perf.AGG_N)
        urls = [r["url"] for r in g["resources"]]
        self.assertEqual(urls, sorted(urls))
        for k in ("url", "scope", "host", "upstream", "label"):
            vals = [r[k] for r in g["resources"] if r[k]]  # the Portcullis / aggregate ones have no upstream
            self.assertEqual(len(set(vals)), len(vals), k)
        self.assertEqual(len({r["upstream"] for r in clones}), perf.AGG_N)
        for r in clones:
            self.assertTrue(r["aggregate"])
            self.assertEqual(r["identity"]["secret_ref"], "%s/grafana" % r["instance"])
            self.assertIn("alice", r["population"])
        creds = perf.AGG_SCENARIO.creds_doc()["caller_secrets"]
        refs = [c["ref"] for c in creds]
        self.assertEqual(refs, sorted(set(refs)))
        shared = [c for c in creds if c["ref"] == "grafana/grafana"][0]
        for r in clones:
            copy = [c for c in creds if c["ref"] == r["identity"]["secret_ref"]][0]
            self.assertEqual(dict(copy, ref=shared["ref"]), shared)
        for n in perf.agg_names():
            self.assertEqual(len(perf.AGG_SCENARIO.companions[n]["tools"]), perf.AGG_TOOLS)
        self.assertIn("aggregate_20x1000", [n for n, _ in perf.ROWS])

    def test_perf_verify_workers(self):
        """verify_rs256 / verify_es256 (round 5, CI 52260487127: one person
        for every worker met the 6-in-flight cap, 429 on both sides): each
        of the 64 workers its own perf person, in gitea's population with
        a gitea credential, the token signed with the row's algorithm, and
        every ES256 token in the perf report's secret scan."""
        import perf
        g = perf.ROW_SCENARIOS["verify_es256"].gate(fixtures.base_gate())
        pop = set(fixtures.resource(g, "gitea")["population"])
        creds = {(c["instance"], c["user"]) for c in perf.ROW_SCENARIOS["verify_es256"].creds_doc()["credentials"]}
        self.assertIs(perf.ROW_SCENARIOS["verify_rs256"], perf.ROW_SCENARIOS["verify_es256"])
        lits = {v for _, v in fixtures.perf_secret_literals()}
        for alg, want in (("rs256", "RS256"), ("es256", "ES256")):
            toks = [b(None)[len("Bearer "):] for b in perf.verify_tokens(alg)]
            self.assertEqual(len(toks), max(perf.VERIFY_CONC))
            users = []
            for t in toks:
                h, p, _ = t.split(".")
                hd = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
                cl = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
                self.assertEqual(hd["alg"], want)
                self.assertEqual(cl["aud"], ["https://gitea.example.com/mcp"])
                users.append(cl["preferred_username"])
                self.assertIn(t, lits)
            self.assertEqual(len(set(users)), len(users))
            for u in users:
                self.assertIn(u, pop)
                self.assertIn(("gitea", u), creds)

    def test_perf_people_fixtures(self):
        """The second set: 200 people, a gitea credential each (age), a
        gitea and a grafana token each signed by the first set's r1 (RSA
        PKCS#1 v1.5 checked here with pow), RDSECRET12 / RDSECRET13."""
        import perf
        jwk = fixtures.public_jwks()["r1"]

        def num(s):
            return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")
        n, e = num(jwk["n"]), num(jwk["e"])
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        for p in ("p000", "p123", "p199"):
            for res in ("gitea", "grafana"):
                tok = fixtures.perf_token("%s_%s" % (p, res))
                head, body, sig = tok.split(".")
                k = (n.bit_length() + 7) // 8
                em = pow(num(sig), e, n).to_bytes(k, "big")
                digest = hashlib.sha256((head + "." + body).encode()).digest()
                self.assertEqual(em, b"\x00\x01" + b"\xff" * (k - 3 - len(prefix) - 32) + b"\x00" + prefix + digest)
                claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
                self.assertEqual(claims["preferred_username"], p)
                self.assertEqual(claims["jti"], "RDSECRET13-%s-%s" % (p, res))
                self.assertEqual(json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))["kid"], "r1")
        creds = fixtures.perf_credentials()
        self.assertEqual(sorted(c["user"] for c in creds), fixtures.PERF_PEOPLE)
        self.assertTrue(all(c["age"].startswith("-----BEGIN AGE ENCRYPTED FILE-----") for c in creds))
        self.assertEqual(len(perf.people_creds()["credentials"]), len(fixtures.creds_doc()["credentials"]) + 200)
        g = perf.people_gate(fixtures.base_gate())
        for name in ("gitea", "grafana"):
            self.assertTrue(set(fixtures.PERF_PEOPLE) <= set(fixtures.resource(g, name)["population"]))
        labels = {lbl.split(":")[0] for lbl, _ in fixtures.perf_secret_literals()}
        self.assertTrue({"perf-token", "perf-token-signature", "perf-credential"} <= labels)
        self.assertIn("people_200x16", [n for n, _ in perf.ROWS])

    def test_perf_floors(self):
        import perf
        # "row": a name with no expected() outcome, so only the floors count.
        self.assertEqual(perf.floors("row", {"a": {"p99_us": 10}}, {"a": {"p99_us": 20}}), [])
        self.assertEqual(len(perf.floors("row", {"a": {"p99_us": 10}}, {"a": {"p99_us": 21}})), 1)
        self.assertEqual(len(perf.floors("idle", {"rss": 5}, {"rss": 6})), 1)
        self.assertEqual(perf.floors("row", {"x": {"first_event_ms": 1.0}}, {"x": {"first_event_ms": 6.0}}), [])
        b = {"status_set": ["200", "503"], "first_503_s": 2.0}
        self.assertEqual(len(perf.floors("budget", dict(b, peak=900 << 20), dict(b, peak=800 << 20))), 1)
        # I8: a side that didn't run, and an answer that isn't Go's, miss.
        self.assertEqual(len(perf.floors("idle", {"rss": 5}, {"error": "boom"})), 1)
        self.assertEqual(len(perf.floors("idle", {}, {"rss": 5})), 1)
        self.assertEqual(len(perf.floors("row", {"a": {"codes": {"200": 200}}}, {"a": {"codes": {"200": 199, "503": 1}}})), 1)
        self.assertEqual(len(perf.floors("row", {"x": {"status": "HTTP/1.1 200 OK"}}, {"x": {"status": "HTTP/1.1 413 x"}})), 1)
        # Rust's status set not Go's: the walk's miss and expected()'s.
        self.assertEqual(len(perf.floors("budget", dict(b, peak=9), dict(b, peak=9, status_set=["200"]))), 2)
        self.assertEqual(len(perf.floors("row", {"a": {"p99_us": 1}}, {"b": 1})), 1)
        self.assertIn("GOMEMLIMIT", perf.COMPOSE_ENV)

    def test_perf_status_of_real_answers(self):
        """Round 5 (CI 52241503506, row_cheap TypeError): the rows read
        clients.Answer, whose status line is bytes."""
        import perf
        a = clients.Answer()
        a.status_line = b"HTTP/1.1 503 Service Unavailable"
        self.assertEqual(perf.status_key(a), "503")
        self.assertEqual(perf.status_text(a), "HTTP/1.1 503 Service Unavailable")
        self.assertEqual(perf._code(perf.status_text(a)), "503")
        gone = clients.Answer()
        gone.end = "reset"
        self.assertEqual(perf.status_key(gone), "reset")
        json.dumps({"status": perf.status_text(a)})  # the rows' JSON export

    def test_perf_answers_sse_pages_and_ungated_events(self):
        """Round 5 (CI 52293381609): the answer is read from a JSON body or
        an SSE stream, the aggregate's pages are followed by nextCursor,
        and sse_100x64k's events go upstream at once."""
        import clients
        import perf
        from fake_companion import Companion

        def answer(msg, sse):
            a = clients.Answer()
            a.status_line = b"HTTP/1.1 200 OK"
            if sse:
                a.headers = [("Content-Type", "text/event-stream")]
                a.events = [{"data": json.dumps({"jsonrpc": "2.0", "method": "notifications/message"})},
                            {"data": json.dumps(msg)}]
            else:
                a.headers = [("Content-Type", "application/json")]
                a.body = json.dumps(msg).encode()
            return a

        def page(names, cursor=None):
            res = {"tools": [{"name": n} for n in names]}
            if cursor:
                res["nextCursor"] = cursor
            return {"jsonrpc": "2.0", "id": 1, "result": res}
        for sse in (False, True):
            self.assertEqual(perf.tool_names(answer(page(["a", "b"]), sse)), ["a", "b"])
        self.assertIsNone(perf.rpc_answer(answer({"jsonrpc": "2.0", "method": "x"}, True)))

        class S:
            def __init__(self):
                self.sent = []

            def req(self, raw, timeout):
                self.sent.append(raw)
                return answer(page(["c"], "k2") if len(self.sent) == 1 else page(["d"]), True)
        s = S()
        self.assertEqual(perf.agg_rest(s, answer(page(["a"], "k1"), True)), (["c", "d"], 3))
        self.assertIn(b'"cursor": "k1"', s.sent[0].replace(b'":"', b'": "'))
        self.assertEqual(perf.agg_rest(S(), answer(page(["a"]), False)), ([], 1))

        c = Companion("gitea/gitea")
        c.script["behaviour"] = {"list_issues": {"kind": "events", "n": 3, "pad": 4, "gated": False}}
        out = c.call(1, {"name": "list_issues"}, "k")
        self.assertEqual(len(out), 4)
        self.assertTrue(all(isinstance(e, bytes) for e in out), "nothing waits on a gate")
        self.assertEqual(c.gates, [])
        c.script["behaviour"]["list_issues"]["gated"] = True
        self.assertTrue(all(callable(e) for e in c.call(1, {"name": "list_issues"}, "k")))

    def test_perf_expected(self):
        """Round 2 I2: each row's expected outcome, a miss on either side
        when it isn't met — even when Go and Rust agree on the refusal."""
        import perf
        ok = "HTTP/1.1 200 OK"
        verify = {"codes": {"200": 200}, "c16": {"codes": {"200": 640}}, "c64": {"codes": {"200": 640}}}
        self.assertEqual(perf.expected("verify_rs256", verify), [])
        both429 = dict(verify, codes={"200": 30, "429": 170})
        self.assertEqual(len(perf.floors("verify_rs256", both429, both429)), 2)  # one per side
        large = {"body_8mib": {"status": ok}, "result_16mib": {"status": ok}, "sse_16mib": {"status": ok},
                 "sse_100x64k": {"status": ok, "events": 1, "answer_ok": True}}
        self.assertEqual(perf.expected("large", large), [])
        self.assertEqual(len(perf.expected("large", dict(large, body_8mib={"status": "HTTP/1.1 413 x"}))), 1)
        self.assertEqual(len(perf.expected("large", dict(large, sse_100x64k={"status": ok, "events": 7,
                                                                             "answer_ok": True}))), 1)
        # Round 5: the gate's own timeout answer is one event too.
        self.assertEqual(len(perf.expected("large", dict(large, sse_100x64k={"status": ok, "events": 1,
                                                                             "answer_ok": False}))), 1)
        n = perf.AGG_N * perf.AGG_TOOLS
        agg = {"first": {"status": "200 tools=%d" % (n + 12), "clone_tools": n, "fixture_tools": 12,
                         "distinct": True}, "cached": {"codes": {"200": 50}}}
        self.assertEqual(perf.expected("aggregate_20x1000", agg), [])
        short = {"first": {"status": "200 tools=%d" % (n - 1 + 12), "clone_tools": n - 1, "fixture_tools": 12,
                           "distinct": True}, "cached": {"codes": {"200": 50}}}
        self.assertEqual(len(perf.expected("aggregate_20x1000", short)), 2)
        none = {"first": {"status": "200 tools=%d" % n, "clone_tools": n, "fixture_tools": 0, "distinct": True},
                "cached": {"codes": {"200": 50}}}
        self.assertEqual(len(perf.expected("aggregate_20x1000", none)), 1)
        dup = dict(agg, first=dict(agg["first"], distinct=False))
        self.assertEqual(len(perf.expected("aggregate_20x1000", dup)), 1)
        self.assertEqual(perf.PEOPLE_N, 6400)
        people = {"init": {"codes": {"200": 6400}}, "get": {"codes": {"200": 6400}}, "list": {"codes": {"200": 400}}}
        self.assertEqual(perf.expected("people_200x16", people), [])
        self.assertEqual(len(perf.expected("people_200x16", dict(people, get={"codes": {"200": 6399, "429": 1}}))), 1)
        # Round 3: idle, cheap and budget have their own expected outcomes.
        self.assertEqual(perf.expected("idle", {"rss": 12 << 20}), [])
        for bad in (0, None, True):
            self.assertEqual(len(perf.expected("idle", {"rss": bad})), 1, bad)
        cheap = {"metadata": {"codes": {"200": 200}}, "no_token": {"codes": {"401": 200}},
                 "population": {"codes": {"403": 200}}}
        self.assertEqual(perf.expected("cheap", cheap), [])
        self.assertEqual(len(perf.expected("cheap", dict(cheap, no_token={"codes": {"429": 200}}))), 1)
        self.assertEqual(len(perf.expected("cheap", dict(cheap, population={"codes": {"403": 199, "200": 1}}))), 1)
        bothrefuse = dict(cheap, metadata={"codes": {"503": 200}})
        self.assertEqual(len(perf.floors("cheap", bothrefuse, bothrefuse)), 2)  # one per side
        budget = {"status_set": ["200", "503"], "first_503_s": 2.01, "peak": 1}
        self.assertEqual(perf.expected("budget", budget), [])
        for ss in (["200"], ["503"], ["200", "403", "503"]):
            self.assertEqual(len(perf.expected("budget", dict(budget, status_set=ss))), 1, ss)
        self.assertEqual(len(perf.expected("budget", dict(budget, first_503_s=None))), 1)
        # The budget row charges past both sides' limits, its companion slow
        # past BudgetWait, every sender in gitea's population.
        self.assertGreater(len(perf.BUDGET_PEOPLE) * 6 * 3 * perf.BLOB, 896 << 20)
        self.assertGreaterEqual(perf.BUDGET_SLOW_S, 4.0)
        bg = perf.BUDGET_SCENARIO.gate_doc()
        self.assertTrue(set(perf.BUDGET_PEOPLE) <= set(fixtures.resource(bg, "gitea")["population"]))
        self.assertEqual(perf.BUDGET_SCENARIO.companions["gitea/gitea"]["behaviour"]["list_issues"],
                         {"kind": "slow", "seconds": perf.BUDGET_SLOW_S})
        self.assertIs(perf.ROW_SCENARIOS["budget"], perf.BUDGET_SCENARIO)
        # The rows run with the rates raised and payloads inside the fixed
        # size limits.
        g = perf.DEFAULT_SCENARIO.gate_doc()
        self.assertEqual(g["limits"]["resource_burst"], perf.PERF_RATE)
        self.assertEqual(perf.AGG_SCENARIO.gate_doc()["limits"]["person_rpm"], perf.PERF_RATE)
        self.assertEqual(perf.PEOPLE_SCENARIO.gate_doc()["limits"]["resource_rpm"], perf.PERF_RATE)
        self.assertLess(perf.BLOB, g["limits"]["max_request_bytes"])
        self.assertLess(perf.RESULT, g["limits"]["max_result_bytes"])

    @unittest.skipUnless(os.environ.get("MCP_GATE_DIFF_SELFTEST_ALL"), "every scenario on the fake gates: minutes")
    def test_every_scenario_runs(self):
        """Every serve scenario (g28's sudo aside) runs on two equal fake
        gates without a harness error, and compares equal."""
        for sc in scenarios.load():
            if sc.expect != "serve" or sc.group == "g28":
                continue
            if sc.needs_mcpclient and not run.mcpclient_binary():
                continue  # MCP_GATE_DIFF_MCPCLIENT names the built tests/e2e/mcpclient
            _, recs, res = self.run_sc(sc)
            # A pinned step on two equal gates: a pin that no longer
            # differs (an allow), or equal (both refuse alike).
            pinned = {s.name for s in sc.steps if s.pin}
            # The fake gates forward every POST and serve no GET, log port
            # or refusal: a step's expect= is about Go, checked by the real
            # run, so its coverage outcome here is no harness fault.
            marked = {s.name for s in sc.steps if s.expect}
            bad = [r for r in res if r["outcome"] not in (
                ("pin-now-allows", "equal") if r["step"] in pinned else ("equal",))
                and not (r["outcome"] == "coverage" and r["step"] in marked)]
            self.assertEqual(bad, [], sc.name)
            # I5: the scenario's export and report entries, as run.py
            # writes them, carry no secret (forged values, token
            # signatures, decrypted credentials, the caller secret).
            lits = fixtures.secret_literals()
            for side in run.SIDES:
                text = json.dumps({"scenario": run.export_scenario(sc, recs[side], "native"),
                                   "steps": run.export_side(sc, recs[side]), "results": res},
                                  sort_keys=True, ensure_ascii=False)
                self.assertEqual(compare.scan(text, sc.name + " " + side, lits), [], sc.name)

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

    @staticmethod
    def side(status="HTTP/1.1 200 OK", body='{"jsonrpc":"2.0","id":1,"result":{}}', access=('{"decision":"allow"}',),
             backend=(), stderr=()):
        return compare.normalise({
            "input": b"POST /mcp HTTP/1.1\r\n\r\n{}",
            "answer": {"status_line": status, "headers": [["Content-Type", "application/json"]],
                       "body": body, "body_len": len(body), "events": [], "end": "closed"},
            "backend": list(backend), "access": list(access), "stderr": list(stderr)}, "go", compare.Masks())

    def test_passthrough_elicitation_id_compared(self):
        """Round 2 I1: a companion's elicitationId passes through; a gate
        that changes it ("e1" → "ATTACKER") is allow-side, never equal."""
        def ev(eid):
            return ('{"jsonrpc":"2.0","id":3,"method":"elicitation/create","params":{"mode":"url",'
                    '"url":"https://gitea.example.com/x","elicitationId":"%s"}}' % eid)
        out = compare.classify({}, self.side(body=ev("e1")), self.side(body=ev("ATTACKER")), {})
        self.assertEqual(out[0], "allow-side")
        self.assertEqual(compare.classify({}, self.side(body=ev("e1")), self.side(body=ev("e1")), {})[0], "equal")
        # The gates' own: the Hub's fixed confirmation id, equal as it is.
        fixed = sorted(compare.FIXED_IDS)[0]
        self.assertEqual(compare.classify({}, self.side(body=ev(fixed)), self.side(body=ev(fixed)), {})[0], "equal")

    def test_expect_allow_go_refused_fails(self):
        """I6: both sides refusing a flow step is a harness failure."""
        deny = self.side("HTTP/1.1 403 Forbidden", '{"error":"x"}', ('{"decision":"deny:x"}',))
        out = compare.classify({"expect": "allow"}, deny, deny, {})
        self.assertEqual(out[0], "coverage")
        self.assertIn("coverage", compare.FAILING)
        self.assertEqual(compare.classify({"expect": "allow"}, self.side(), self.side(), {})[0], "equal")

    def test_list_changed_order_only_on_the_standalone_stream(self):
        """CI 52336782773: each list_changed kind's debounce timer fires
        on its own goroutine in go-sdk, so adjacent list_changed events on
        a GET's stream are a multiset; anything else stays exact."""
        def lc(kind):
            return ('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/%s/list_changed",'
                    '"params":{}}' % kind)
        get_ = {"input": b"GET /mcp HTTP/1.1\r\n\r\n"}
        post_ = {"input": b"POST /mcp HTTP/1.1\r\n\r\n{}"}
        g = self.side(body=": ok\n\n%s\n\n%s\n\n" % (lc("prompts"), lc("tools")))
        r = self.side(body=": ok\n\n%s\n\n%s\n\n" % (lc("tools"), lc("prompts")))
        self.assertEqual(compare.classify(get_, g, r, {})[0], "equal")
        # A POST's stream keeps its order.
        self.assertEqual(compare.classify(post_, g, r, {})[0], "allow-side")
        # Another set (a kind twice, one missing) or count.
        r2 = self.side(body=": ok\n\n%s\n\n%s\n\n" % (lc("tools"), lc("tools")))
        self.assertEqual(compare.classify(get_, g, r2, {})[0], "allow-side")
        r3 = self.side(body=": ok\n\n%s\n\n" % lc("prompts"))
        self.assertEqual(compare.classify(get_, g, r3, {})[0], "allow-side")
        # Only within a run: another event between them keeps the order.
        mid = 'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{}}'
        g4 = self.side(body="%s\n\n%s\n\n%s\n\n" % (lc("prompts"), mid, lc("tools")))
        r4 = self.side(body="%s\n\n%s\n\n%s\n\n" % (lc("tools"), mid, lc("prompts")))
        self.assertEqual(compare.classify(get_, g4, r4, {})[0], "allow-side")
        # Not go-sdk's exact shape (an id, params) keeps the order.
        odd = lc("tools").replace('"params":{}', '"params":{"x":1}')
        g5 = self.side(body="%s\n\n%s\n\n" % (lc("prompts"), odd))
        r5 = self.side(body="%s\n\n%s\n\n" % (odd, lc("prompts")))
        self.assertEqual(compare.classify(get_, g5, r5, {})[0], "allow-side")

    def test_fanout_unordered_only_when_marked(self):
        """I7: the fan-out's order counts only on steps not marked."""
        rec = lambda t: {"target": t, "method": "POST", "path": "/mcp", "headers": [], "body": b"{}"}
        g = self.side(backend=[rec("gitea/gitea"), rec("grafana/grafana")],
                      access=('{"decision":"allow","a":1}', '{"decision":"allow","a":2}'))
        r = self.side(backend=[rec("grafana/grafana"), rec("gitea/gitea")],
                      access=('{"decision":"allow","a":2}', '{"decision":"allow","a":1}'))
        self.assertEqual(compare.classify({"fanout": True}, g, r, {})[0], "equal")
        self.assertNotEqual(compare.classify({}, g, r, {})[0], "equal")
        # Round 5 (CI 52241503506): the aggregate's initialize fans out
        # too; every one is marked, the session's other handshake step not.
        agg = [st for s in scenarios.load(["aggregate"]) for st in s.steps]
        inits = [st for st in agg if st.name.endswith("_initialize")]
        self.assertEqual(len(inits), 11)  # alice bob carol root x i p u t v n
        self.assertTrue(all(st.fanout for st in inits))
        self.assertFalse(any(st.fanout for st in agg if st.name.endswith("_initialized")))

    def test_parallel_view(self):
        """Round 5 (CI 52241503506: busy_parallel, mint_parallel): in a
        parallel step the concurrent requests' order and which racing id
        each takes are the race; the multiset of bodies (ids masked), the
        ids sent and everything else stay exact."""
        def rq(method, mid, extra=""):
            return {"target": "gitea/gitea", "method": "POST", "path": "/mcp",
                    "headers": [["Mcp-Method", method]],
                    "body": '{"jsonrpc":"2.0","id":%d,"method":"%s","params":{%s}}' % (mid, method, extra)}
        L = "subscriptions/listen"
        hub = {"target": "hub", "method": "POST", "path": "/internal/credentials", "headers": [], "body": "{}"}
        go = self.side(backend=[hub, rq("server/discover", 1), rq("tools/list", 2), rq(L, 3), rq("tools/list", 4),
                                rq("tools/call", 5), rq("tools/list", 6), rq("tools/call", 7)])
        # busy_parallel's Rust order: the listen and a list trade ids, a
        # call goes out before a list.
        rust = self.side(backend=[hub, rq("server/discover", 1), rq(L, 2), rq("tools/list", 3), rq("tools/list", 4),
                                  rq("tools/call", 7), rq("tools/list", 6), rq("tools/call", 5)])
        self.assertEqual(compare.classify({"parallel": 8, "fanout": True}, go, rust, {})[0], "equal")
        self.assertNotEqual(compare.classify({"fanout": True}, go, rust, {})[0], "equal")
        bad = {
            "an extra request": rust["backend"] + [rq("tools/list", 8)],
            "an id outside the set": rust["backend"][:-1] + [rq("tools/call", 9)],
            "a changed body": rust["backend"][:-1] + [rq("tools/call", 5, extra='"x":1')],
            "a missing request": rust["backend"][:-1],
            "another method": rust["backend"][:-1] + [rq("tools/list", 5)],
        }
        for why, b in bad.items():
            out = compare.classify({"parallel": 8, "fanout": True}, go, dict(rust, backend=b), {})[0]
            self.assertNotEqual(out, "equal", why)
        # Review minor: the order the race can't give. A session's request
        # before that target's initialize (or, but for the GET listen,
        # before its notifications/initialized) is allow-side.
        def sq(mid, method, sid=None, http="POST"):
            h = [["Mcp-Session-Id", sid]] if sid else []
            if http == "GET":
                return {"target": "gitea/gitea", "method": "GET", "path": "/mcp",
                        "headers": h + [["Accept", "text/event-stream"]], "body": ""}
            body = ('{"jsonrpc":"2.0","method":"%s"}' % method if mid is None
                    else '{"jsonrpc":"2.0","id":%d,"method":"%s","params":{}}' % (mid, method))
            return {"target": "gitea/gitea", "method": "POST", "path": "/mcp", "headers": h, "body": body}
        good = [sq(1, "initialize"), sq(None, "", "S", "GET"), sq(None, "notifications/initialized", "S"),
                sq(2, "tools/call", "S"), sq(3, "tools/call", "S")]
        swapped = [good[0], good[1], good[2], good[4], good[3]]
        self.assertEqual(compare.classify({"parallel": 2}, self.side(backend=good), self.side(backend=swapped),
                                          {})[0], "equal")
        for why, b in {
            "a call before its initialize": [sq(2, "tools/call", "S")] + [good[0], good[1], good[2], good[4]],
            "a call before its initialized": [good[0], good[1], sq(2, "tools/call", "S"), good[2], good[4]],
        }.items():
            out = compare.classify({"parallel": 2}, self.side(backend=good), self.side(backend=b), {})[0]
            self.assertEqual(out, "allow-side", why)
        # A companion's own request's answer keeps its id.
        resp = {"target": "gitea/gitea", "method": "POST", "path": "/mcp", "headers": [],
                "body": '{"jsonrpc":"2.0","id":%d,"result":{}}'}
        g2 = dict(go, backend=go["backend"] + [dict(resp, body=resp["body"] % 1)])
        r2 = dict(rust, backend=rust["backend"] + [dict(resp, body=resp["body"] % 2)])
        self.assertEqual(compare.classify({"parallel": 8, "fanout": True}, g2, r2, {})[0], "allow-side")

    def test_e10_decoder_texts(self):
        """Round 5 (CI 52241503506: f_list, t_call; PORTING class 11): Rust
        withholds a JSON decoder's text in the upstream error line; only
        that tail, only after `unmarshaling jsonrpc message: `."""
        pre = ('2026-12-28T07:00:00Z mcp-gate: tools/call "https://gitea.example.com/mcp" user="alice": upstream error: '
               'calling "tools/call": sending "tools/call": failed to decode event: unmarshaling jsonrpc message: ')
        W = compare.DECODER_TEXT_WITHHELD
        deny = ("HTTP/1.1 200 OK", '{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"x"}}',
                ('{"decision":"deny:upstream"}',))
        g = self.side(*deny, stderr=(pre + "unexpected EOF",))
        self.assertEqual(compare.classify({}, g, self.side(*deny, stderr=(pre + W,)), {})[0], "equal")
        bad = {
            "another prefix": pre.replace("tools/call", "tools/list", 1) + W,
            "Go's text kept by Rust": pre + "unexpected EOF",
            "a different tail": pre + "unexpected EOF!",
            "not after the JSON-RPC decode": pre.replace(compare.JSONRPC_DECODE, "") + W,
        }
        for why, rl in bad.items():
            if rl == pre + "unexpected EOF":
                continue  # equal by itself
            self.assertNotEqual(compare.classify({}, g, self.side(*deny, stderr=(rl,)), {})[0], "equal", why)
        # A go-sdk text Rust keeps is never withheld.
        kept = self.side(*deny, stderr=(pre + "invalid message version tag \"1.0\"; expected \"2.0\"",))
        self.assertNotEqual(compare.classify({}, kept, self.side(*deny, stderr=(pre + W,)), {})[0], "equal")
        # Only at the same position.
        g2 = self.side(*deny, stderr=(pre + "unexpected EOF", "other"))
        self.assertNotEqual(compare.classify({}, g2, self.side(*deny, stderr=("other", pre + W)), {})[0], "equal")

    def test_init_race_texts(self):
        """CI 52445740193 (companion_fault_html f_list): go-sdk's shuttingDown
        picks readErr (EOF) or writeErr (the failed server/discover) by
        timing; Go's EOF equals Rust's discover text only, deny-side, with
        everything else equal."""
        pre = ('<ts> mcp-gate: tools/list "https://gitea.example.com/mcp" user="alice": upstream error: '
               'connection closed: calling "initialize": ')
        disc = pre + 'sending "server/discover": unsupported content type "text/html"'
        eof = pre + "EOF"
        deny = ("HTTP/1.1 200 OK", '{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"x"}}', ())
        disc_req = [{"target": "gitea/gitea", "method": "POST", "path": "/mcp", "headers": [],
                     "body": '{"jsonrpc":"2.0","id":1,"method":"server/discover"}'}]
        g = self.side(*deny, backend=disc_req, stderr=(eof,))
        self.assertEqual(compare.classify({}, g, self.side(*deny, backend=disc_req, stderr=(disc,)), {})[0], "equal")
        bad = {
            "another Go tail": (pre + "unexpected EOF", disc),
            "another Rust tail": (eof, pre + 'sending "initialize": unsupported content type "text/html"'),
            "an empty Rust tail": (eof, pre + 'sending "server/discover": '),
            "a two-line Rust tail": (eof, disc + "\nmore"),
            "reversed (Go discover, Rust EOF)": (disc, eof),
            "a prefix mismatch": (eof, disc.replace("tools/list", "tools/call", 1)),
            "not after upstream error": (eof.replace("upstream error: ", ""),
                                         disc.replace("upstream error: ", "")),
        }
        for why, (gl, rl) in bad.items():
            out = compare.classify({}, self.side(*deny, backend=disc_req, stderr=(gl,)),
                                   self.side(*deny, backend=disc_req, stderr=(rl,)), {})[0]
            self.assertEqual(out, "deny-side-new", why)
        # A differing transcript: the rule doesn't apply, stderr still differs.
        other = [dict(disc_req[0], body='{"jsonrpc":"2.0","id":1,"method":"initialize"}')]
        r = self.side(*deny, backend=other, stderr=(disc,))
        self.assertEqual(compare.init_race_view(g, r), r)
        self.assertNotEqual(compare.classify({}, g, r, {})[0], "equal")
        # A differing answer or access line: likewise.
        for why, rs in {
            "answer": self.side("HTTP/1.1 502 Bad Gateway", deny[1], (), backend=disc_req, stderr=(disc,)),
            "access": self.side(deny[0], deny[1], ('{"decision":"deny:upstream"}',), backend=disc_req,
                                stderr=(disc,)),
        }.items():
            self.assertEqual(compare.init_race_view(g, rs), rs, why)
        # Allowed on either side: never.
        ok = self.side(backend=disc_req, stderr=(eof,))
        rok = self.side(backend=disc_req, stderr=(disc,))
        self.assertEqual(compare.init_race_view(ok, rok), rok)
        # Only at the same position, with the same line count.
        g2 = self.side(*deny, backend=disc_req, stderr=(eof, "other"))
        self.assertNotEqual(compare.classify({}, g2, self.side(*deny, backend=disc_req, stderr=("other", disc)),
                                             {})[0], "equal")
        self.assertNotEqual(compare.classify({}, g2, self.side(*deny, backend=disc_req, stderr=(disc,)), {})[0],
                            "equal")

    def test_pin_cascade(self):
        """Round 5 (CI 52241503506: c_empty_cursor, companion_r8_replayed
        <end>): after an accepted pin where Go forwarded N requests Rust
        refused, Rust's later ids in that session are N lower, and Go
        closes the session it opened only there; nothing else is let by."""
        def rq(mid, method="tools/list", target="gitea/gitea", sid=None, extra=""):
            h = [["Mcp-Method", method]] + ([["Mcp-Session-Id", sid]] if sid else [])
            return {"target": target, "method": "POST", "path": "/mcp", "headers": h,
                    "body": '{"jsonrpc":"2.0","id":%d,"method":"%s","params":{%s}}' % (mid, method, extra)}

        def dele(sid, target="grafana/grafana"):
            return {"target": target, "method": "DELETE", "path": "/mcp", "headers": [["Mcp-Session-Id", sid]],
                    "body": ""}
        c = compare.PinCascade()
        # The pinned step: Go forwarded three (one opening a grafana
        # session), Rust none.
        # (Each side() numbers its own sessions: the one here is <sid1>.)
        c.record("accepted:bridge_r8_cursor.json",
                 self.side(backend=[rq(6), rq(7), rq(8), rq(1, target="grafana/grafana", sid="S")]), self.side())
        g, r = c.view(self.side(backend=[rq(9)]), self.side(backend=[rq(6)]))
        self.assertEqual(compare.classify({}, g, r, {})[0], "equal")
        g, r = c.view(self.side(backend=[dele("S")]), self.side(backend=[]))
        self.assertEqual(compare.classify({}, g, r, {})[0], "equal")
        bad = {
            "another id": ([rq(9)], [rq(7)]),
            "another body": ([rq(9)], [rq(6, extra='"x":1')]),
            "an extra Rust request": ([rq(9)], [rq(6), rq(7)]),
            "Go's other request in its own session": ([rq(2, target="grafana/grafana", sid="S")], []),
            "a DELETE of another target's session": ([dele("S", target="gitea/gitea")], []),
        }
        for why, (gb, rb) in bad.items():
            g, r = c.view(self.side(backend=gb), self.side(backend=rb))
            self.assertNotEqual(compare.classify({}, g, r, {})[0], "equal", why)
        # Review minor: a Go-only session's initialize (no session id yet)
        # owes nothing to a later, identical initialize on that target.
        c3 = compare.PinCascade()
        c3.record("accepted:bridge_r8_cursor.json",
                  self.side(backend=[rq(1, "initialize", target="grafana/grafana"),
                                     rq(2, target="grafana/grafana", sid="S")]), self.side())
        g, r = c3.view(self.side(backend=[rq(1, "initialize", target="grafana/grafana")]),
                       self.side(backend=[rq(1, "initialize", target="grafana/grafana")]))
        self.assertEqual(compare.classify({}, g, r, {})[0], "equal")
        # Only accepted steps count.
        c2 = compare.PinCascade()
        c2.record("allow-side", self.side(backend=[rq(6)]), self.side())
        g, r = c2.view(self.side(backend=[rq(7)]), self.side(backend=[rq(6)]))
        self.assertNotEqual(compare.classify({}, g, r, {})[0], "equal")

    def test_sigterm_cancels(self):
        """Round 5 (C2 / I-B (a); CI 52241503506 and 52260487127,
        companion_tool_unknown_id): at <end> Go's notifications/cancelled
        for a subscriptions/listen it forwarded in the same upstream
        session, which the companion never answered (go-sdk's
        ClientSession.Close, client.go:354), is dropped; nothing else."""
        def rq(mid, method="tools/call", target="gitea/gitea", sid=None):
            h = [["Mcp-Session-Id", sid]] if sid else []
            return {"target": target, "method": "POST", "path": "/mcp", "headers": h,
                    "body": '{"jsonrpc":"2.0","id":%d,"method":"%s","params":{}}' % (mid, method)}

        def cancel(rid, target="gitea/gitea", sid=None):
            h = [["Mcp-Session-Id", sid]] if sid else []
            return {"target": target, "method": "POST", "path": "/mcp", "headers": h,
                    "body": '{"jsonrpc":"2.0","method":"notifications/cancelled",'
                            '"params":{"reason":"context canceled","requestId":%d}}' % rid}
        keepalive = {"status": 200, "chunks": [b": keep-alive\n\n"] * 3, "end": "done"}

        def reply(mid, sse=False):
            m = json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}).encode()
            return {"status": 200, "chunks": [b"event: message\ndata: " + m + b"\n\n"], "end": "done"} if sse \
                else {"status": 200, "body": m, "end": "done"}
        # The CI shape: discover 1, tools/list 2, the listen 3 (open,
        # keep-alives only), the call 4 answered with another id.
        steps = [
            ([rq(1, "server/discover"), rq(2, "tools/list"), rq(3, "subscriptions/listen"), rq(4)],
             [reply(1), reply(2), keepalive, {"status": 200, "body": b'{"jsonrpc":"2.0","id":"not-4","result":{}}'}]),
            # Another session's listen 7, answered on its stream (an error).
            ([rq(7, "subscriptions/listen", sid="s2")],
             [{"status": 200, "chunks": [b'data: {"jsonrpc":"2.0","id":7,"error":{"code":-1,"message":"x"}}\n\n']}]),
            # A third session's listen 5, answered as JSON.
            ([rq(5, "subscriptions/listen", sid="s3")], [reply(5)]),
        ]

        def recorder():
            s = compare.SigtermCancels()
            for bs, answers in steps:
                s.record(self.side(backend=bs), {"backend": [{"answer": a} for a in answers]})
            return s

        def end(go_backend, rust_backend=()):
            g = recorder().view(self.side(access=(), backend=go_backend))
            return compare.classify({}, g, self.side(access=(), backend=list(rust_backend)), {})[0]
        self.assertEqual(end([cancel(3)]), "equal")
        for why, gb in {
            "a cancel naming the tools/call": [cancel(4)],
            "a cancel of a listen answered on its stream": [cancel(7, sid="s2")],
            "a cancel of a listen answered as JSON": [cancel(5, sid="s3")],
            "the open listen's id in another session": [cancel(3, sid="s2")],
            "the open listen's id on another target": [cancel(3, target="grafana/grafana")],
            "a request nobody forwarded": [cancel(9)],
            "another Go-only request beside it": [cancel(3), rq(9)],
        }.items():
            self.assertNotEqual(end(gb), "equal", why)
        # What Rust sends is never dropped.
        self.assertEqual(end([], [cancel(3)]), "allow-side")
        # Before <end> (no view): compared as it is.
        g = self.side(access=(), backend=[cancel(3)])
        self.assertNotEqual(compare.classify({}, g, self.side(access=()), {})[0], "equal")
        # A listen recorded only after the cancel's phase isn't known yet.
        s = compare.SigtermCancels()
        self.assertEqual(s.view(self.side(access=(), backend=[cancel(3)]))["backend"], [cancel(3)])

    def test_log_port_paging(self):
        """Round 5 (CI 52241503506, logport_paging): the served lines'
        time by position and duration_ms by class, the cursor's log-file
        id and time by position, its offset exact; anything else differs."""
        import base64

        def cur(gen, off, t):
            return base64.urlsafe_b64encode(("mg2|%s|%d|%d" % (gen, off, t)).encode()).rstrip(b"=").decode()

        def line(t, ms, tool="gitea__list"):
            return ('{"time":"%s","decision":"allow","tool":"%s","duration_ms":%d}' % (t, tool, ms))

        def side(next_cursor, lines):
            body = "".join(ln + "\n" for ln in lines)
            return compare.normalise({
                "input": b"GET /log?limit=1 HTTP/1.1\r\n\r\n",
                "answer": {"status_line": "HTTP/1.1 200 OK",
                           "headers": [["Content-Type", "application/x-ndjson"], ["X-Portcullis-Next", next_cursor]],
                           "body": body, "body_len": len(body), "events": [], "end": "closed"},
                "backend": [], "access": [], "stderr": []}, "go", compare.Masks())

        go_gen, rust_gen = "fd64aae864881f33e1088a1033da65cf", "69ba2fa3b722f805248ac38dbb3b9274"
        go = side(cur(go_gen, 285, 1798443156), [line("2026-12-27T10:00:00.1Z", 3)])
        rust = side(cur(rust_gen, 285, 1798443163), [line("2026-12-27T10:00:07.9Z", 12)])
        self.assertEqual(compare.classify({}, go, rust, {})[0], "equal")
        self.assertEqual(dict(go["headers"])["X-Portcullis-Next"], "<log cursor mg2|<gen1>|285|<unix time>>")
        self.assertIn('"time":"<time>"', go["body"])
        self.assertIn('"duration_ms":"<1s"', go["body"])
        # An empty generation (no file yet) stays empty.
        self.assertEqual(compare.log_cursor(cur("", 0, 1), compare.Masks()), "<log cursor mg2||0|<unix time>>")
        bad = {
            "a changed offset": side(cur(rust_gen, 286, 1798443163), [line("2026-12-27T10:00:07.9Z", 12)]),
            "a changed line": side(cur(rust_gen, 285, 1798443163), [line("2026-12-27T10:00:07.9Z", 12, "gitea__x")]),
            "another duration class": side(cur(rust_gen, 285, 1798443163), [line("2026-12-27T10:00:07.9Z", 1000)]),
            "an extra line": side(cur(rust_gen, 285, 1798443163), [line("t", 1), line("t", 1)]),
            "a non-canonical cursor": side(cur(rust_gen, 285, 1798443163) + "=", [line("t", 1)]),
            "a cursor with a sign": side(base64.urlsafe_b64encode(("mg2|%s|+285|1" % rust_gen).encode())
                                         .rstrip(b"=").decode(), [line("t", 1)]),
        }
        for why, r in bad.items():
            self.assertEqual(compare.classify({}, go, r, {})[0], "allow-side", why)

    def test_e10_dropped_names(self):
        """Round 5 (CI 52241503506; PORTING class 11, E10): Rust quotes a
        dropped name outside the tool alphabet in warnDropped's line, Go
        writes it raw. Equal only when the quoted name unquotes to Go's
        and quote_clipped leaves it whole."""
        p = "2026/12/28 07:29:51 mcp-gate: template warning: aggregate resource names collide and are dropped: "
        go = self.side(stderr=(p + "file:///r0",))
        self.assertTrue(go["stderr"][0].startswith("<ts> mcp-gate:"), go["stderr"])
        self.assertEqual(compare.classify({}, go, self.side(stderr=(p + '"file:///r0"',)), {})[0], "equal")
        # Several names, plain and quoted, a Go escape in one.
        pt = p.replace("resource", "tool")
        g2 = self.side(stderr=(pt + "a__x, b c\n, file:///r1",))
        r2 = self.side(stderr=(pt + 'a__x, "b c\\n", "file:///r1"',))
        self.assertEqual(compare.classify({}, g2, r2, {})[0], "equal")
        # A clipped name (quote_clipped cut it at 256 bytes) still differs.
        long = "file:///" + "x" * 300
        g3 = self.side(stderr=(p + long,))
        r3 = self.side(stderr=(p + '"' + long[:256] + '"',))
        self.assertEqual(compare.classify({}, g3, r3, {})[0], "allow-side")
        # A tool-alphabet name is never quoted by Rust: quoted, it differs.
        g4 = self.side(stderr=(pt + "a__x",))
        self.assertEqual(compare.classify({}, g4, self.side(stderr=(pt + '"a__x"',)), {})[0], "allow-side")
        # Another name, and another line that only looks alike, differ.
        self.assertEqual(compare.classify({}, go, self.side(stderr=(p + '"file:///r9"',)), {})[0], "allow-side")
        other = "<ts> mcp-gate: aggregate: names collide and are dropped: "
        self.assertIsNone(compare.e10_dropped_line(other + '"file:///r0"'))
        # A quote that isn't Go's own form of the name (another escape).
        self.assertIsNone(compare.e10_dropped_line(p + '"file:\\x3a///r0"'))
        self.assertEqual(compare.go_quote("a\x00b\u2028\"\\"), '"a\\x00b\\u2028\\"\\\\"')

    def test_parallel_answer(self):
        """Round 2: a parallel step compares the outcome multiset and the
        mint count, not the race's order; such steps aren't replayed."""
        class A:
            def __init__(self, status, body):
                self.status_line, self.body, self.events, self.end = status, body, [], "closed"
        ok = A(b"HTTP/1.1 200 OK", b'{"jsonrpc":"2.0","id":2,"result":{"content":[]}}')
        busy = A(b"HTTP/1.1 429 Too Many Requests", b'{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"x"}}')
        x = run.parallel_answer([ok, busy, ok], 1)
        y = run.parallel_answer([busy, ok, ok], 1)
        self.assertEqual(x, y)
        doc = json.loads(x["body"])
        self.assertEqual({k: doc[k] for k in ("outcomes", "mints")}, {"outcomes": {"200 ok": 2, "429 -32000": 1}, "mints": 1})
        self.assertNotEqual(x, run.parallel_answer([busy, ok, ok], 3))
        self.assertTrue(run.parallel_answer([ok, ok], 1)["status_line"].startswith("HTTP/1.1 200 "))
        # Round 3: the masked bodies' digests, sorted: one copy's changed
        # body (same outcome) differs; a gate state masked per answer
        # doesn't, whatever the order.
        other = A(b"HTTP/1.1 200 OK", b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"x"}]}}')
        self.assertEqual(len(doc["bodies"]), 3)
        self.assertNotEqual(run.parallel_answer([ok, ok, busy], 1), run.parallel_answer([ok, other, busy], 1))
        st = lambda s: A(b"HTTP/1.1 200 OK", b'{"state":"portcullis-gate:%s"}' % s)  # noqa: E731
        self.assertEqual(run.parallel_answer([st(b"AAA"), st(b"BBB")], 0), run.parallel_answer([st(b"CCC"), st(b"DDD")], 0))
        g = compare.normalise({"input": b"", "answer": run.parallel_answer([ok, ok, ok], 1), "backend": [],
                               "access": [], "stderr": []}, "go", compare.Masks())
        r = compare.normalise({"input": b"", "answer": run.parallel_answer([ok, ok, other], 1), "backend": [],
                               "access": [], "stderr": []}, "rust", compare.Masks())
        self.assertEqual(compare.classify({}, g, r, {})[0], "allow-side")
        steps = [st for s in scenarios.load() for st in s.steps if st.parallel]
        self.assertEqual(sorted(st.name for st in steps), ["busy_parallel", "mint_parallel"])
        self.assertTrue(all(st.fanout and not st.replay for st in steps))
        self.assertTrue(all(not st.replay for s in scenarios.load() for st in s.steps if st.client))

    def test_expect_deny_go_allowed_fails(self):
        """Round 2: a step marked expect="deny" that Go allowed (a reload
        Go never applied) is coverage, never equal."""
        ok = self.side()
        self.assertEqual(compare.classify({"expect": "deny"}, ok, ok, {})[0], "coverage")
        no = self.side(status="HTTP/1.1 403 Forbidden", body="", access=('{"decision":"deny:population"}',))
        self.assertEqual(compare.classify({"expect": "deny"}, no, no, {})[0], "equal")
        marked = {(s.name, st.name) for s in scenarios.load() for st in s.steps if st.expect == "deny"}
        self.assertTrue({("reloads_leaver_mid_session", "l_call_after_leaving")} <= marked, marked)
        # Round 3: the in-flight cap's parallel step must see Go refuse.
        self.assertIn(("pipeline_person_in_flight", "busy_parallel"), marked)
        all200 = self.side(body='{"mints":0,"outcomes":{"200 ok":8}}', access=('{"decision":"allow"}',) * 8)
        some429 = self.side(status="HTTP/1.1 599 parallel", body='{"mints":0,"outcomes":{"200 ok":6,"429 ok":2}}',
                            access=('{"decision":"allow"}',) * 6 + ('{"decision":"rate_limited"}',) * 2)
        self.assertEqual(compare.classify({"expect": "deny"}, all200, all200, {})[0], "coverage")
        self.assertEqual(compare.classify({"expect": "deny"}, some429, some429, {})[0], "equal")
        self.assertEqual({n for _, n in marked} & {"gate_disabled", "gate_alice_removed"},
                         {"gate_disabled", "gate_alice_removed"})

    def test_r5_protocol_stage_line(self):
        """Round 3 (CI 52221456333 decoy_initialize, the controller's
        ruling): an R5 pin accepts Rust's CheckProtocol-stage line (method,
        tool and args_sha256 empty, deny:protocol), as Go writes for its own
        CheckProtocol refusals; nothing else is loosened."""
        from scenarios import protocol
        pins = compare.load_pins()
        spec = {"file": "protocol_r5_initialize_protocolversion.json", "class": "R5", "go_allows": True,
                "input_path": "request.body"}

        def line(**kw):
            v = {"time": "<time>", "user": "alice", "client": "portcullis-ai-claude-code",
                 "resource": "https://gitea.example.com/mcp", "instance": "gitea", "companion": "gitea",
                 "via": "direct", "method": "initialize", "tool": "", "args_sha256": "", "decision": "allow",
                 "upstream_status": 0, "duration_ms": "<1s"}
            v.update(kw)
            return json.dumps(v, separators=(",", ":"))
        msg = "request params hold a key that differs from a checked field only in letter case"
        go = {"status_line": "HTTP/1.1 200 OK",
              "headers": [["Cache-Control", "no-cache, no-transform"], ["Connection", "keep-alive"],
                          ["Content-Type", "text/event-stream"], ["Mcp-Session-Id", "<sid1>"],
                          ["X-Accel-Buffering", "no"], ["Transfer-Encoding", "chunked"]],
              "body": 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n', "end": "closed",
              "_events": ['{"jsonrpc":"2.0","id":1,"result":{}}'], "backend": [], "access": [line()], "stderr": []}

        def rust(**kw):
            hs = kw.pop("headers", [["Content-Type", "application/json"], ["Content-Length", "<body length>"]])
            return {"status_line": "HTTP/1.1 400 Bad Request", "headers": hs,
                    "body": '{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"%s"}}' % msg,
                    "end": "closed", "_events": [], "backend": [], "stderr": [],
                    "access": [line(method="", decision="deny:protocol", **kw)]}
        pin = pins[spec["file"]]
        raw = b"POST /mcp HTTP/1.1\r\nHost: gitea.example.com\r\n\r\n" + protocol.DECOY
        self.assertIsNone(compare.pin_fits(pin, spec, go, rust(), raw))
        step = {"pin": spec, "input": raw}
        self.assertEqual(compare.classify(step, go, rust(), pins)[0], "accepted:" + spec["file"])
        bad = {
            # (Go's own method, "initialize", isn't a difference at all.)
            "another method logged": dict(rust(), access=[line(method="tools/list", decision="deny:protocol")]),
            "another user": rust(user="bob"),
            "another resource": rust(resource="https://grafana.example.com/mcp"),
            "a tool logged": rust(tool="x"),
            "another decision": dict(rust(), access=[line(method="", decision="deny:busy")]),
            "a header Go's answer lacks": rust(headers=[["Content-Type", "application/json"],
                                                         ["Set-Cookie", "a=1"]]),
        }
        for why, r in bad.items():
            self.assertIsNotNone(compare.pin_fits(pin, spec, go, r, raw), why)
        # Round 4 (M2): where Go refused, only Go's own protocol-stage line
        # lets Rust's differ there. An R5 pin with go_allows false:
        deny_pin = dict(pin, doc=dict(pin["doc"], go_allows=False))
        dspec = dict(spec, go_allows=False)
        go_deny = dict(rust(), access=[line(decision="deny:population")], headers=rust()["headers"])
        self.assertIn("access lines differ", compare.pin_fits(deny_pin, dspec, go_deny, rust(), raw))
        go_proto = dict(rust(), access=[line(method="", decision="deny:protocol")])
        self.assertIsNone(compare.pin_fits(deny_pin, dspec, go_proto, rust(), raw))
        # A non-R5 pin with the same content: the empty method is a mismatch.
        other = dict(pin, **{"class": "R8"})
        self.assertIn("access lines differ", compare.pin_fits(other, dict(spec, **{"class": "R8"}), go, rust(), raw))

    def test_fake_server_peer_gone_quiet(self):
        """Round 3: a peer's reset is counted without a traceback; any other
        handler error keeps socketserver's."""
        import contextlib
        import io
        import fakehttp
        srv = fakehttp.Server(("127.0.0.1", 0), fakehttp.Recorder())
        try:
            for exc in (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                buf = io.StringIO()
                try:
                    raise exc()
                except OSError:
                    with contextlib.redirect_stderr(buf):
                        srv.handle_error(None, ("127.0.0.1", 1))
                self.assertEqual(buf.getvalue(), "", exc)
            self.assertEqual(srv.peer_gone, 3)
            buf = io.StringIO()
            try:
                raise ValueError("a fake's bug")
            except ValueError:
                with contextlib.redirect_stderr(buf):
                    srv.handle_error(None, ("127.0.0.1", 1))
            self.assertIn("ValueError: a fake's bug", buf.getvalue())
            self.assertEqual(srv.peer_gone, 3)
        finally:
            srv.stop()

    def test_background_listen_race(self):
        """Round 3 (CI 52221456333): the upstream listen lands anywhere
        among the step's requests and takes one of the racing ids (Go's
        race); an extra listen, a changed listen body or an id outside the
        set stays allow-side, and so does any other difference."""
        def rq(method, mid, target="gitea/gitea", extra=""):
            body = '{"jsonrpc":"2.0","id":%d,"method":"%s","params":{%s}}' % (mid, method, extra)
            return {"target": target, "method": "POST", "path": "/mcp",
                    "headers": [["Mcp-Method", method]], "body": body}
        hub = {"target": "hub", "method": "POST", "path": "/internal/credentials", "headers": [],
               "body": '{"user":"carol"}'}

        def n(backend):
            return {"status_line": "HTTP/1.1 200 OK", "headers": [], "body": '{"result":{}}', "end": "closed",
                    "backend": list(backend), "access": ['{"decision":"allow"}'], "stderr": []}
        L = "subscriptions/listen"
        go = n([hub, rq("server/discover", 1), rq("tools/list", 2), rq(L, 3), rq("tools/call", 4)])
        # mint_slow_write's Rust order: the listen first, the ids swapped.
        rust = n([hub, rq("server/discover", 1), rq(L, 2), rq("tools/list", 3), rq("tools/call", 4)])
        self.assertEqual(compare.classify({}, go, rust, {}), ("equal", ""))
        # sdk_confirm's: the listen before or after the Hub's request.
        g2 = n([rq("server/discover", 1), hub, rq(L, 2)])
        r2 = n([rq("server/discover", 1), rq(L, 2), hub])
        self.assertEqual(compare.classify({}, g2, r2, {})[0], "equal")
        bad = {
            "an extra listen": n([hub, rq("server/discover", 1), rq(L, 2), rq("tools/list", 3), rq("tools/call", 4),
                                  rq(L, 5)]),
            "a changed listen body": n([hub, rq("server/discover", 1), rq(L, 2, extra='"x":1'), rq("tools/list", 3),
                                        rq("tools/call", 4)]),
            "an id outside the set": n([hub, rq("server/discover", 1), rq(L, 7), rq("tools/list", 3),
                                        rq("tools/call", 4)]),
            "ids out of send order": n([hub, rq("server/discover", 1), rq(L, 2), rq("tools/list", 4),
                                        rq("tools/call", 3)]),
            "a listen before the session's first request": n([hub, rq(L, 1), rq("server/discover", 2),
                                                              rq("tools/list", 3), rq("tools/call", 4)]),
            "a missing request": n([hub, rq("server/discover", 1), rq(L, 2), rq("tools/call", 4)]),
            "a changed other body": n([hub, rq("server/discover", 1), rq(L, 2), rq("tools/list", 3, extra='"y":1'),
                                       rq("tools/call", 4)]),
            "other requests reordered": n([rq("server/discover", 1), hub, rq(L, 2), rq("tools/list", 3),
                                           rq("tools/call", 4)]),
            "no listen": n([hub, rq("server/discover", 1), rq("tools/list", 2), rq("tools/call", 3)]),
        }
        for why, r in bad.items():
            self.assertEqual(compare.classify({}, go, r, {})[0], "allow-side", why)
        # A step without a listen is compared as it was.
        plain = n([hub, rq("tools/list", 2)])
        self.assertEqual(compare.listen_view(plain, plain), (plain, plain))
        # Round 4 (I1): the gate's response to a companion's own request
        # (elicitation, sampling, roots) keeps the companion's int id.
        def resp(mid):
            return {"target": "gitea/gitea", "method": "POST", "path": "/mcp", "headers": [],
                    "body": '{"jsonrpc":"2.0","id":%d,"result":{"action":"accept"}}' % mid}
        g3 = n([rq("server/discover", 1), rq("tools/call", 4), rq(L, 5), resp(6)])
        r3 = n([rq("server/discover", 1), rq("tools/call", 4), resp(5), rq(L, 6)])
        self.assertEqual(compare.classify({}, g3, r3, {})[0], "allow-side")
        err = dict(resp(6), body='{"jsonrpc":"2.0","id":6,"error":{"code":-1,"message":"x"}}')
        self.assertIsNone(compare._rpc_id(err))
        self.assertIsNone(compare._rpc_id(resp(6)))
        self.assertEqual(compare._rpc_id(rq("tools/call", 4))[0], 4)
        # Round 4 (M1): a standalone SSE GET listen, per session.
        def sid(b, s):
            return dict(b, headers=b["headers"] + [["Mcp-Session-Id", s]])

        def get(s, target="gitea/gitea"):
            return {"target": target, "method": "GET", "path": "/mcp",
                    "headers": [["Accept", "text/event-stream"], ["Mcp-Session-Id", s]], "body": ""}
        # The real order of a new stateful session: initialize (no session
        # id), the GET, notifications/initialized, then the requests.
        def nt(method, s):
            return {"target": "gitea/gitea", "method": "POST", "path": "/mcp",
                    "headers": [["Mcp-Method", method], ["Mcp-Session-Id", s]],
                    "body": '{"jsonrpc":"2.0","method":"%s"}' % method}
        init = rq("initialize", 1)
        g5 = n([init, get("<sid1>"), nt("notifications/initialized", "<sid1>"),
                sid(rq("tools/list", 2), "<sid1>"), hub])
        self.assertIsNotNone(compare._listen_split(g5))
        self.assertEqual(compare.classify({}, g5, g5, {})[0], "equal")
        for r5 in (n([init, nt("notifications/initialized", "<sid1>"), get("<sid1>"),
                      sid(rq("tools/list", 2), "<sid1>"), hub]),
                   n([init, nt("notifications/initialized", "<sid1>"), sid(rq("tools/list", 2), "<sid1>"),
                      get("<sid1>"), hub])):
            self.assertEqual(compare.classify({}, g5, r5, {})[0], "equal")
        # ... never before its target's first request (the initialize).
        early = n([get("<sid1>"), init, nt("notifications/initialized", "<sid1>"),
                   sid(rq("tools/list", 2), "<sid1>"), hub])
        self.assertIsNone(compare._listen_split(early))
        self.assertEqual(compare.classify({}, g5, early, {})[0], "allow-side")
        # ... and a GET of another session isn't this one's.
        other_s = n([init, get("<sid2>"), nt("notifications/initialized", "<sid1>"),
                     sid(rq("tools/list", 2), "<sid1>"), hub])
        self.assertEqual(compare.classify({}, g5, other_s, {})[0], "allow-side")
        # A listen on another target is that target's: moved there, it differs.
        g6 = n([rq("server/discover", 1), rq(L, 2), rq("server/discover", 1, target="grafana/grafana"),
                rq(L, 2, target="grafana/grafana")])
        r6 = n([rq("server/discover", 1), rq("server/discover", 1, target="grafana/grafana"),
                rq(L, 2, target="grafana/grafana"), rq(L, 2)])
        self.assertEqual(compare.classify({}, g6, r6, {})[0], "equal")
        r6b = n([rq("server/discover", 1), rq("server/discover", 1, target="grafana/grafana"),
                 rq(L, 2, target="grafana/grafana"), rq(L, 3, target="grafana/grafana")])
        self.assertEqual(compare.classify({}, g6, r6b, {})[0], "allow-side")
        # A fan-out step with an extra listen stays allow-side.
        r6c = n(r6["backend"] + [rq(L, 3)])
        self.assertEqual(compare.classify({"fanout": True}, g6, r6, {})[0], "equal")
        self.assertEqual(compare.classify({"fanout": True}, g6, r6c, {})[0], "allow-side")
        # The same response at the same place on both sides is equal.
        g4 = n([rq("server/discover", 1), rq("tools/call", 2), resp(6), rq(L, 3)])
        r4 = n([rq("server/discover", 1), rq(L, 2), rq("tools/call", 3), resp(6)])
        self.assertEqual(compare.classify({}, g4, r4, {})[0], "equal")

    def test_pin_fits_headers_and_flat_backend(self):
        """Round 2: a pinned deny may differ in its content headers only;
        the pin's checks and Rust's extra requests use the flat backend
        list, the fan-out view only the diff."""
        pin = {"class": None, "doc": {"go_allows": False, "rust": {"status": 403}}}
        b = lambda t, p: {"target": t, "method": "POST", "path": p, "headers": [], "body": ""}  # noqa: E731

        def n(body, hs, backend=()):
            return {"status_line": "HTTP/1.1 403 Forbidden", "headers": hs, "body": body, "end": "closed",
                    "backend": list(backend), "access": ['{"decision":"deny:x"}'], "stderr": []}
        g = n("a", [["Content-Type", "text/plain"], ["Retry-After", "1"]])
        self.assertIsNone(compare.pin_fits(pin, {}, g, n("b", [["Content-Type", "application/json"],
                                                            ["Retry-After", "1"]])))
        self.assertIn("other than Content-*", compare.pin_fits(pin, {}, g, n("b", [["Content-Type", "text/plain"],
                                                                                  ["Retry-After", "9"]])))
        pins = {"p.json": pin}
        fan = [b("gitea/gitea", "/1"), b("grafana/grafana", "/2")]
        hs = [["Content-Type", "text/plain"]]
        out = compare.classify({"fanout": True, "pin": {"file": "p.json"}}, n("a", hs, fan), n("b", hs, fan[::-1]), pins)
        self.assertEqual(out[0], "accepted:p.json", out)
        out = compare.classify({"fanout": True, "pin": {"file": "p.json"}}, n("a", hs, fan),
                               n("b", hs, fan + [b("gitea/gitea", "/3")]), pins)
        self.assertEqual(out[0], "allow-side", out)

    def test_pin_case_selected(self):
        """I2: the case the step names decides; a case the pin lacks fails."""
        pins = compare.load_pins()
        doc = pins["aggregate_r8_cursor.json"]
        self.assertEqual(compare.pin_case(doc, {"case": {"name": "bare gob"}})["name"], "bare gob")
        self.assertIsNone(compare.pin_case(doc, {"case": {"name": "no such case"}}))
        bridge = pins["bridge_r8_cursor.json"]
        self.assertEqual(compare.pin_case(bridge, {"case": {"method": "prompts/list"}})["method"], "prompts/list")

        def req(method, params):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
            return b"POST /mcp HTTP/1.1\r\nHost: x\r\n\r\n" + body
        # Round 2: the case fits only the request that was sent: its method.
        sel = {"case": {"method": "prompts/list"}}
        self.assertIsNotNone(compare.pin_case(bridge, sel, req("prompts/list", {"cursor": "c"})))
        self.assertIsNone(compare.pin_case(bridge, sel, req("tools/list", {"cursor": "c"})))
        # Round 3: the bare gob case's cursor is checked harness-side (never
        # read from the vector): go-sdk's encodeCursor("t10"), byte for byte.
        from scenarios import aggregate
        gob = {"case": {"name": "bare gob"}, "cursor_shape": "gob"}
        self.assertEqual(aggregate.BARE_GOB, "In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAI_4ABA3QxMAA=")
        self.assertTrue(compare.bare_gob_cursor(aggregate.BARE_GOB))
        self.assertIsNotNone(compare.pin_case(doc, gob, req("tools/list", {"cursor": aggregate.BARE_GOB})))
        env = base64.urlsafe_b64encode(b"\x01" + b"T" * 32 + base64.urlsafe_b64decode(aggregate.BARE_GOB))
        bad = [
            "Kf-BAwEBCnBhZ2VUb2tlbgH_ggABAQEDVUlEAQwAAAAI_4IBA3QxMAA=",  # round 2's: field UID
            env.rstrip(b"=").decode(),  # a gate envelope around it
            aggregate.BARE_GOB.rstrip("="),  # unpadded: not URLEncoding
            base64.urlsafe_b64encode(compare.PAGE_TOKEN_DEF + b"\x08\xff\x80\x01\x03t10\x00\x00").decode(),
            "Dv-x",
        ]
        for c in bad:
            self.assertFalse(compare.bare_gob_cursor(c), c)
            self.assertIsNone(compare.pin_case(doc, gob, req("tools/list", {"cursor": c})), c)
        self.assertIsNone(compare.pin_case(doc, gob, req("tools/list", {})))
        self.assertNotIn("cursor", compare.pin_case(doc, {"case": {"name": "bare gob"}}))

        class Stub:
            answers = {}

            def session_of(self, name):
                return ""

            def result(self, name):
                return None
        # Every pinned step in the scenarios names a case that exists, an
        # input that is the pin's, and sends the case's method / cursor.
        for sc in scenarios.load():
            for st in [scenarios.Step("<startup>", pin=sc.pin)] + sc.steps:
                if st.pin:
                    p = pins.get(st.pin["file"])
                    self.assertIsNotNone(p, st.pin["file"])
                    self.assertIsNotNone(compare.pin_case(p, st.pin), (sc.name, st.name))
                    if st.pin.get("input_env"):
                        self.assertEqual(compare._get(p["doc"], st.pin["input_path"]), sc.env[st.pin["input_env"]])
                    if callable(st.request):
                        raw = st.request(Stub())
                        self.assertIsNotNone(compare.pin_case(p, st.pin, raw), (sc.name, st.name))
        from scenarios import protocol
        self.assertEqual(protocol.DECOY.decode(),
                         compare._get(pins["protocol_r5_initialize_protocolversion.json"]["doc"], "request.body"))

    def test_export_blobs(self):
        """I10: large values carry their generator; binary values hex
        after redaction; a fake's answer is exported."""
        big = b'{"text":"' + b"x" * ((1 << 20) + 5) + b'"}'
        v = run.blob(big)
        self.assertEqual(v["len"], len(big))
        g = v["gen"]
        rebuilt = g["prefix"].encode() + bytes.fromhex(g["fill"]) * g["count"] + g["suffix"].encode()
        self.assertEqual(hashlib.sha256(rebuilt).hexdigest(), v["sha256"])
        tok = fixtures.token("alice_gitea")
        self.assertEqual(run.blob(b"\xff" + tok.encode()), {"hex": (b"\xff<token:alice_gitea>").hex()})
        self.assertEqual(run.blob("a " + tok), "a <token:alice_gitea>")
        a = run.fake_answer({"status": 200, "reason": "OK", "headers": [("X", "1")], "chunks": [b"a", b"b"],
                             "end": "done"})
        self.assertEqual(a["chunks"], ["a", "b"])
        self.assertEqual(run.fake_answer({"reset": True}), {"reset": True})

    def test_merge_exports(self):
        d = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        try:
            paths = []
            for g in scenarios.GROUPS:
                p = d / ("export-%s.json" % g)
                p.write_text(json.dumps({"version": run.EXPORT_VERSION, "run_id": "7", "seed": "7",
                                         "mode": "container", "scenarios": [{"name": g, "group": g}],
                                         "steps": [{"scenario": g}]}))
                paths.append(str(p))
            out, bad = run.merge_exports(paths)
            self.assertEqual(bad, [])
            self.assertEqual(out["counts"], {"scenarios": len(scenarios.GROUPS), "steps": len(scenarios.GROUPS)})
            _, bad = run.merge_exports(paths[1:])
            self.assertTrue(bad)
        finally:
            shutil.rmtree(d)

    def test_stub_report_on_finding(self):
        """I4: a flagged report is replaced by a stub naming the classes."""
        d = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        try:
            lit = fixtures.CALLER_SECRET
            report = {"seed": "1", "mode": "native", "groups": ["x"], "secrets": [],
                      "scenarios": [{"name": "s", "results": [{"step": "a", "outcome": "equal",
                                                               "detail": "leak " + lit}]}]}
            args = type("A", (), {"report": str(d / "r.json"), "export": str(d / "e.json"), "mode": "native"})
            self.assertEqual(run.finish(report, {"scenarios": [], "steps": []}, args), 1)
            text = (d / "r.json").read_text()
            self.assertNotIn(lit, text)
            stub = json.loads(text)
            self.assertFalse(stub["pass"])
            self.assertEqual(stub["scenarios"], [])
            self.assertTrue(stub["secret_finding"])
            self.assertFalse((d / "e.json").exists())
        finally:
            shutil.rmtree(d)

    def test_mcpclient_runner(self):
        """clients.mcpclient: the token in a 0600 file (never argv) that is
        gone afterwards, --dial at the gate, the exit mapped to a status."""
        d = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        try:
            fake = d / "mcpclient"
            fake.write_text(
                "#!%s -I\nimport json, os, stat, sys\na = sys.argv[1:]\n"
                "tf = a[a.index('--token-file') + 1]\n"
                "mode = stat.S_IMODE(os.stat(tf).st_mode)\n"
                "json.dump({'argv': a, 'mode': mode, 'tok': json.load(open(tf))['access_token']},"
                " open(os.path.join(%r, 'seen.json'), 'w'))\n"
                "code = int(os.environ.get('FAKE_RC', '0'))\n"
                "print(json.dumps({'http_status': 401} if code == 2 else {'result': {'tools': []}}))\n"
                "sys.exit(code)\n" % (sys.executable, str(d)))
            fake.chmod(0o755)
            spec = {"host": "gitea.example.com", "token": "alice_gitea", "method": "tools/call",
                    "protocol": "2025-11-25", "tool": "list_issues", "args": {"b": 1}}
            a = clients.mcpclient(str(fake), ("127.0.0.1", 8123), spec, "TOKVALUE")
            self.assertEqual(a.status, 200)
            self.assertEqual(json.loads(a.body), {"result": {"tools": []}})
            seen = json.loads((d / "seen.json").read_text())
            self.assertEqual(seen["mode"], 0o600)
            self.assertEqual(seen["tok"], "TOKVALUE")
            self.assertNotIn("TOKVALUE", " ".join(seen["argv"]))
            self.assertIn("127.0.0.1:8123", seen["argv"])
            self.assertIn("http://gitea.example.com/mcp", seen["argv"])
            self.assertFalse(Path(seen["argv"][seen["argv"].index("--token-file") + 1]).exists())
            os.environ["FAKE_RC"] = "2"
            try:
                self.assertEqual(clients.mcpclient(str(fake), ("127.0.0.1", 8123), spec, "T").status, 401)
                os.environ["FAKE_RC"] = "1"
                self.assertEqual(clients.mcpclient(str(fake), ("127.0.0.1", 8123), spec, "T").status, 599)
            finally:
                del os.environ["FAKE_RC"]
        finally:
            shutil.rmtree(d)

    def test_coverage_floor(self):
        """I6: the floors are today's allow marks, and a group whose
        marked steps weren't proven fails, unless the mode couldn't run it."""
        marks = {}
        for s in scenarios.load():
            for st in s.steps:
                if st.expect == "allow":
                    marks[s.group] = marks.get(s.group, 0) + 1
        self.assertEqual(run.MIN_ALLOWED, marks)
        ok = [{"step": "a", "outcome": "equal", "expect": "allow"}] * run.MIN_ALLOWED["g28"]
        rep = {"groups": ["g28"], "scenarios": [{"name": "s", "group": "g28", "results": ok}]}
        self.assertEqual(run.coverage_problems(rep), [])
        self.assertEqual(run.proven(rep)["g28"], {"allowed": run.MIN_ALLOWED["g28"], "pinned": 0})
        rep["scenarios"][0]["results"] = [{"step": "a", "outcome": "equal"}] * 9
        self.assertEqual(len(run.coverage_problems(rep)), 1)
        rep["scenarios"][0]["results"] = [{"step": "<mode>", "outcome": "unsupported"}]
        self.assertEqual(run.coverage_problems(rep), [])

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
