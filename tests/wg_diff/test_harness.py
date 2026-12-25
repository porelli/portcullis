#!/usr/bin/env python3
"""Self-test of the wg differential harness (tests/wg_diff/run.py).

Plain stdlib unittest (CI: `python3 -I tests/wg_diff/test_harness.py`).

- The D4 decision on synthetic step results: Rust allowing where Go
  denies is CRITICAL (a held connection Rust closes later too), a
  difference on an allow fails, a deny-side difference passes only through
  a matching pin, a pinned case Rust allows fails; pins must name a
  PORTING.md class; the secret scan finds a marked secret raw, in hex and
  base64 at every alignment.
- End to end (only where net.py's addresses are local: the wg-diff job,
  after `net.py up`): run.py against fake binaries (a small Python edge)
  that agree → pass; differ on an allow → fail (CRITICAL); differ on a
  pinned deny case → pass; on an unpinned one → fail; leak a marker → fail.
"""
import base64
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generators as g  # noqa: E402
import net  # noqa: E402
import run  # noqa: E402


def result(name="s1", do="edge", allow=False, action=None, **comp):
    r = {"name": name, "action": {"do": do, **(action or {})}, "allow": allow}
    for c in run.COMPONENTS:
        r[c] = comp.get(c, [] if c in ("traefik_bytes", "preamble", "agent", "dns_bytes", "logs") else
                        {} if c in ("outcome", "metrics_delta") else None)
    return r


def pin(**kw):
    p = {"class": "edge-stale-ingress", "scenario": "sc", "step": "s1", "components": ["outcome"],
         "rust": {"outcome": {"end": "fin"}}, "_used": 0, "_i": 0}
    p.update(kw)
    return p


class Decision(unittest.TestCase):
    def test_equal_passes(self):
        self.assertIsNone(run.compare_step("sc", result(), result(), []))

    def test_rust_allows_go_denies_is_critical(self):
        go = result(outcome={"end": "rst"})
        rust = result(allow=True, outcome={"end": "fin"}, traefik_bytes=[{"header": "0d0a"}])
        f = run.compare_step("sc", go, rust, [])
        self.assertEqual(f["kind"], "CRITICAL")

    def test_allow_difference_fails(self):
        go = result(allow=True, outcome={"recv": "aa"})
        rust = result(allow=True, outcome={"recv": "bb"})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "allow_diff")

    def test_deny_difference_needs_a_pin(self):
        go = result(outcome={"end": "rst"})
        rust = result(outcome={"end": "fin"})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "unpinned_deny")
        p = pin()
        self.assertIsNone(run.compare_step("sc", go, rust, [p]))
        self.assertEqual(p["_used"], 1)

    def test_go_allow_rust_deny_needs_a_pin(self):
        go = result(allow=True, outcome={"end": "fin"}, traefik_bytes=[{"header": "0d0a"}])
        rust = result(outcome={"end": "fin"})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "unpinned_deny")
        self.assertIsNone(run.compare_step("sc", go, rust, [pin(components=["traefik_bytes"])]))

    def test_pin_must_cover_every_differing_component(self):
        go = result(outcome={"end": "rst"}, logs=["a"])
        rust = result(outcome={"end": "fin"}, logs=["b"])
        self.assertEqual(run.compare_step("sc", go, rust, [pin()])["kind"], "unpinned_deny")

    def test_pin_answer_must_match(self):
        go = result(outcome={"end": "rst"})
        rust = result(outcome={"end": "open"})
        self.assertEqual(run.compare_step("sc", go, rust, [pin()])["kind"], "unpinned_deny")

    def test_pin_other_step_does_not_apply(self):
        go = result(outcome={"end": "rst"})
        rust = result(outcome={"end": "fin"})
        self.assertEqual(run.compare_step("sc", go, rust, [pin(step="s2")])["kind"], "unpinned_deny")

    def test_pinned_case_turned_allow_fails(self):
        both = result(allow=True)
        self.assertEqual(run.compare_step("sc", both, dict(both), [pin()])["kind"], "pin_turned_allow")

    def test_critical_on_a_pinned_step_is_critical(self):
        # Rust allows what Go denies on a step a pin names: CRITICAL first.
        go = result(outcome={"end": "rst"})
        rust = result(allow=True, outcome={"end": "fin"})
        self.assertEqual(run.compare_step("sc", go, rust, [pin()])["kind"], "CRITICAL")

    def test_rust_keeps_held_open_where_go_closed_is_critical(self):
        # Go's connection ended at an earlier step (no class this step),
        # Rust's is still open: CRITICAL, and no pin can accept it.
        go = result(do="vpn_doc", outcome={"held": {"a": {"end": "fin", "class": None}}})
        rust = result(do="vpn_doc", outcome={"held": {"a": {"end": "open", "class": "open"}}})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "CRITICAL")
        p = pin(rust={"outcome": {"held": {"a": {"end": "open", "class": "open"}}}})
        self.assertEqual(run.compare_step("sc", go, rust, [p])["kind"], "CRITICAL")
        self.assertEqual(p["_used"], 0)
        # Closed this step on Go's side (immediate), open on Rust's.
        go2 = result(do="vpn_doc", outcome={"held": {"a": {"end": "rst", "class": "immediate"}}})
        self.assertEqual(run.compare_step("sc", go2, rust, [p])["kind"], "CRITICAL")

    def test_held_state_classes_an_open_connection(self):
        class H:
            def __init__(self, end, closes):
                self.end, self.closes = end, closes

            def poll(self, wait):
                if self.end == "open" and self.closes:
                    self.end = "fin"

        side = type("S", (), {})()
        side.held = {"a": H("open", False), "b": H("open", True), "c": H("rst", False)}
        st = run.Side.held_state(side, 0)
        self.assertEqual(st["a"], {"end": "open", "class": "open"})
        self.assertEqual(st["b"], {"end": "fin", "class": "immediate"})
        self.assertEqual(st["c"], {"end": "rst", "class": None})

    def test_connect_hold_rust_open_where_go_closed_is_critical(self):
        act = {"path": "control", "hex": "00", "hold": "c1"}
        rust = result(do="connect", action=act, outcome={"connect": "connected", "status": 403, "recv": "",
                                                         "end": "open"})
        p = pin(rust={"outcome": {"end": "open"}})
        for go_o in ({"connect": "connected", "status": 403, "recv": "", "end": "fin"},
                     {"connect": "connected", "status": 403, "recv": "", "end": "rst"},
                     {"connect": "refused"}, {"connect": "no_answer"}):
            go = result(do="connect", action=act, outcome=go_o)
            self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "CRITICAL", go_o)
            self.assertEqual(run.compare_step("sc", go, rust, [p])["kind"], "CRITICAL", go_o)
        self.assertEqual(p["_used"], 0)
        # Without hold the connection is the harness's to close: a deny.
        nohold = {"path": "control", "hex": "00"}
        go = result(do="connect", action=nohold, outcome={"connect": "connected", "status": 403, "recv": "",
                                                          "end": "fin"})
        rust2 = result(do="connect", action=nohold, outcome=dict(rust["outcome"]))
        self.assertEqual(run.compare_step("sc", go, rust2, [])["kind"], "unpinned_deny")

    def test_connect_hold_ended_is_still_held(self):
        # Go's connection ended at the connect: recorded with its end, so a
        # later step's held state compares it with Rust's still-open one.
        side = type("S", (), {})()
        side.held = {}
        run.Side._hold_ended(side, "c1", None, b"", "fin")
        run.Side._hold_ended(side, "c2", None, b"", "refused")
        st = run.Side.held_state(side, 0)
        self.assertEqual(st, {"c1": {"end": "fin", "class": None}, "c2": {"end": "refused", "class": None}})
        w = run.Side.watch(side, ["c1"], 0.1)["held"]["c1"]
        self.assertEqual((w["end"], w["class"]), ("fin", "missing"))
        go = result(do="vpn_doc", outcome={"held": st})
        rust = result(do="vpn_doc", outcome={"held": {"c1": {"end": "open", "class": "open"},
                                                      "c2": {"end": "open", "class": "open"}}})
        p = pin(rust={"outcome": rust["outcome"]})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "CRITICAL")
        self.assertEqual(run.compare_step("sc", go, rust, [p])["kind"], "CRITICAL")
        side.held["c1"].close()

    def test_rust_held_send_open_where_go_closed_is_critical(self):
        for do, action in (("held_send", {"hold": "a", "hex": "00"}), ("edge", {"hold": "a"})):
            go = result(do=do, action=action, outcome={"recv": "", "end": "fin"})
            rust = result(do=do, action=action, outcome={"recv": "", "end": "open"})
            self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "CRITICAL", do)
            p = pin(rust={"outcome": {"recv": "", "end": "open"}})
            self.assertEqual(run.compare_step("sc", go, rust, [p])["kind"], "CRITICAL", do)
            rst = result(do=do, action=action, outcome={"recv": "", "end": "rst"})
            self.assertEqual(run.compare_step("sc", rst, rust, [p])["kind"], "CRITICAL", do)
        # An edge step without hold: "open" is only the read's timeout (the
        # harness closes it), a deny-side difference.
        go = result(outcome={"recv": "", "end": "fin"})
        rust = result(outcome={"recv": "", "end": "open"})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "unpinned_deny")

    def test_later_close_is_critical(self):
        go = result(do="held_watch", outcome={"held": {"a": {"class": "within_2s", "end": "fin"}}})
        rust = result(do="held_watch", outcome={"held": {"a": {"class": "at_5s", "end": "fin"}}})
        self.assertEqual(run.compare_step("sc", go, rust, [])["kind"], "CRITICAL")
        sooner = result(do="held_watch", outcome={"held": {"a": {"class": "immediate", "end": "fin"}}})
        self.assertEqual(run.compare_step("sc", go, sooner, [])["kind"], "unpinned_deny")

    def test_allow_of(self):
        formerr = bytes.fromhex("12348181000000000000")
        ok = bytes.fromhex("12348180000100010000")
        self.assertFalse(run.allow_of(result(do="dns", outcome={"replies": [formerr.hex()]})))
        self.assertTrue(run.allow_of(result(do="dns", outcome={"replies": [ok.hex()]})))
        self.assertTrue(run.allow_of(result(do="dns", dns_bytes=[{"query": "x"}])))
        self.assertTrue(run.allow_of(result(do="connect", outcome={"status": 200})))
        self.assertFalse(run.allow_of(result(do="connect", outcome={"status": 403})))
        self.assertTrue(run.allow_of(result(traefik_bytes=[{"header": "0d0a"}])))
        # Reaching Traefik at all is an allow, header or not.
        self.assertTrue(run.allow_of(result(traefik_bytes=[{"header": "", "payload": "", "end": "fin"}])))
        self.assertTrue(run.allow_of(result(do="people_http", outcome={"status": 308})))
        self.assertTrue(run.allow_of(result(do="vpn_doc", logs=[])))
        self.assertFalse(run.allow_of(result(do="vpn_doc", logs=["wg: vpn.json: x: every VPN connection is refused"])))

    def test_pins_name_a_porting_class(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "h.json"
            f.write_text(json.dumps({"pins": [{"class": "no-such-class", "scenario": "a", "step": "b",
                                               "components": ["outcome"], "rust": {"outcome": {}}}]}))
            with self.assertRaises(run.HarnessError):
                run.load_pins(f)
            f.write_text(json.dumps({"pins": [{"class": "edge-stale-ingress", "scenario": "a", "step": "b",
                                               "components": ["outcome"], "rust": {"outcome": {"end": "fin"}}}]}))
            self.assertEqual(len(run.load_pins(f)), 1)
            # Only the Deny-side classes section counts, and the class needs
            # a row in accepted/README.md.
            porting = Path(d) / "PORTING.md"
            readme = Path(d) / "README.md"
            row = "| `x.json` | `edge-stale-ingress`: … | tests |\n"
            porting.write_text("## Deny-side classes\n\n**`other`**\n\n## Recorded differences\n\n"
                               "**`edge-stale-ingress`**\n")
            readme.write_text(row)
            with self.assertRaises(run.HarnessError):
                run.load_pins(f, porting, readme)
            porting.write_text("## Deny-side classes\n\n**`edge-stale-ingress`**\n\n## Next\n")
            self.assertEqual(len(run.load_pins(f, porting, readme)), 1)
            readme.write_text("| `harness.json` | pins, e.g. `edge-stale-ingress` | CI |\n")
            with self.assertRaises(run.HarnessError):
                run.load_pins(f, porting, readme)

    def test_secret_redact_key_lines(self):
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as d:
            line = "MHcCAQEEIKeyLineThatIsLongEnough0123456789"
            (Path(d) / "w1.key").write_text(f"-----BEGIN EC PRIVATE KEY-----\n{line}\n-----END EC PRIVATE KEY-----\n")
            sec = run.Secrets(keys, Path(d))
            self.assertTrue(sec.hits("x " + line))
            self.assertNotIn(line, sec.redact("x " + line + " y"))

    def test_histogram_counts_are_numeric(self):
        m = run.parse_metrics(b"h_seconds_bucket{le=\"1\"} 3\nh_seconds_count 3\nh_seconds_sum 0.25\n"
                              b"wg_handshake_age 7\n")
        self.assertEqual(m['h_seconds_bucket{le="1"}'], "3")
        self.assertEqual(m["h_seconds_count"], "3")
        self.assertEqual(m["h_seconds_sum"], "<n>")
        self.assertEqual(m["wg_handshake_age"], "<n>")
        # status.json's per-peer byte counters by shape, the rest by value.
        self.assertEqual(run.norm_status({"link": {"peers": [{"id": "w1", "rx": 5, "tx": 6}]}}),
                         {"link": {"peers": [{"id": "w1", "rx": "<n>", "tx": "<n>"}]}})

    def test_the_accepted_file_loads(self):
        self.assertTrue(run.load_pins(run.DEFAULT_ACCEPTED))
        self.assertTrue(run.load_go_norms(run.DEFAULT_ACCEPTED))

    def test_go_normalisations(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "h.json"
            f.write_text(json.dumps({"go_normalisations": [{"class": "no-such-class", "component": "logs",
                                                            "drop_line_prefix": "x"}]}))
            with self.assertRaises(run.HarnessError):
                run.load_go_norms(f)
            f.write_text(json.dumps({"go_normalisations": [{"class": "device-log-lines", "component": "outcome",
                                                            "strip": "x"}]}))
            with self.assertRaises(run.HarnessError):
                run.load_go_norms(f)
        norms = run.load_go_norms(run.DEFAULT_ACCEPTED)
        go = result(logs=["ERROR: wireguard: 2026/12/24 peer(x) - no known endpoint", "wg: a"],
                    agent=[{"request": "GET / HTTP/1.1\r\nAccept-Encoding: gzip\r\n\r\n"}])
        run.apply_go_norms(go, norms)
        self.assertEqual(go["logs"], ["wg: a"])
        self.assertEqual(go["agent"], [{"request": "GET / HTTP/1.1\r\n\r\n"}])
        # Rust's lines are never normalised: a Rust line with the prefix differs.
        self.assertEqual(run.compare_step("sc", go, result(logs=["wg: a"],
                                                           agent=[{"request": "GET / HTTP/1.1\r\n\r\n"}]), []), None)

    def test_metrics_delta_changes(self):
        d = run.metrics_delta({"a": "1", "b": "2", "#HELP a": "x", "h_bytes": "<n>"},
                              {"a": "3", "c": "0", "#HELP c": "y", "h_bytes": "<n>", "g_seconds": "<n>"})
        self.assertEqual(d, {"a": "+2", "b": "gone", "c": "+0", "g_seconds": "new"})

    def test_rust_only_families_left_out_exactly(self):
        raw = (b"# HELP wg_governor_bytes Bytes charged.\n# TYPE wg_governor_bytes gauge\n"
               b'wg_governor_bytes{role="link"} 24000\n'
               b"# TYPE wg_governor_shared_bytes gauge\nwg_governor_shared_bytes 0\n"
               b'# TYPE wg_governor_refused_total counter\nwg_governor_refused_total{role="edge"} 3\n'
               b"# TYPE wg_governor_bytes_extra gauge\nwg_governor_bytes_extra 1\n"
               b"# TYPE wg_edge_sessions gauge\nwg_edge_sessions 2\n")
        m = run.parse_metrics(raw)
        self.assertFalse([k for k in m if "wg_governor_bytes{" in k or k.endswith(" wg_governor_bytes")
                          or "shared_bytes" in k or "refused_total" in k])
        # Exact names only: a look-alike family is still compared.
        self.assertEqual(m["wg_governor_bytes_extra"], "<n>")
        self.assertEqual(m["#TYPE wg_governor_bytes_extra"], "gauge")
        self.assertEqual(m["wg_edge_sessions"], "2")

    def test_secret_scan_every_form(self):
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as d:
            sec = run.Secrets(keys, Path(d))
            s = keys.priv["people"]
            self.assertTrue(sec.hits(s))
            self.assertTrue(sec.hits(s.hex()))
            for pad in range(3):
                enc = base64.b64encode(b"x" * pad + s)
                self.assertTrue(sec.hits(b"key=" + enc), pad)
                self.assertTrue(sec.hits(base64.urlsafe_b64encode(b"x" * pad + s)), pad)
            self.assertTrue(sec.hits(b"bearer " + g.bearer(2).encode()))
            self.assertFalse(sec.hits(b"nothing secret here: " + keys.pub("people").encode()))
            self.assertEqual(sec.redact("k=" + g.b64(s)).count("<secret>") >= 1, True)

    def test_a_pin_component_pinned_on_neither_side_is_refused(self):
        """C-M1: a component a pin accepts as different must be pinned on
        the Rust or the Go side (else any value there would pass)."""
        with tempfile.TemporaryDirectory() as d:
            f, porting, readme = Path(d) / "h.json", Path(d) / "P.md", Path(d) / "R.md"
            porting.write_text("## Deny-side classes\n\n**`edge-stale-ingress`**\n\n## Next\n")
            readme.write_text("| `edge_stale_ingress.json` | `edge-stale-ingress` | x |\n")
            base = {"class": "edge-stale-ingress", "scenario": "s", "step": "t",
                    "components": ["logs", "metrics_delta"], "rust": {"logs": ["x"]}}
            f.write_text(json.dumps({"pins": [base]}))
            with self.assertRaises(run.HarnessError) as e:
                run.load_pins(f, porting, readme)
            self.assertIn("metrics_delta", str(e.exception))
            for side in ("rust", "go"):
                p = json.loads(json.dumps(base))
                p.setdefault(side, {})["metrics_delta"] = {}
                f.write_text(json.dumps({"pins": [p]}))
                self.assertEqual(len(run.load_pins(f, porting, readme)), 1, side)
        # The committed pins all pin every component (vpndoc-trailing-close's
        # metrics_delta added from run 51723623280's export).
        pins = run.load_pins(run.DEFAULT_ACCEPTED)
        tc = [p for p in pins if p["step"] == "trailing_close"]
        self.assertEqual(tc[0]["rust"]["metrics_delta"], {})

    def test_the_positive_control_file(self):
        """C-I4: go_expected.json is run 51723623280's 21 scenarios / 458
        steps / 133 allowed, every name a scenario's own once."""
        x = run.load_go_expected(str(run.DEFAULT_GO_EXPECTED))
        self.assertEqual(x["run_id"], "51723623280")
        s = x["scenarios"]
        self.assertEqual(len(s), 21)
        self.assertEqual(sum(v["steps"] for v in s.values()), 458)
        self.assertEqual(sum(len(v["go_allow"]) for v in s.values()), 133)
        for name, v in s.items():
            self.assertFalse(set(v["go_allow"]) & set(v["unknown"]), name)
            self.assertEqual(v["go_allow"], sorted(set(v["go_allow"])), name)
        import scenarios as sc
        built = {b["name"]: [st["name"] for st in b["steps"]] for b in sc.scenarios(g.Keys(), "1")}
        self.assertEqual(set(built), set(s), "every scenario has its entry")
        for name, v in s.items():
            # The harness adds start and stop around a scenario's steps.
            self.assertEqual(v["steps"], len(built[name]) + 2, name)
            self.assertTrue(set(v["go_allow"]) | set(v["unknown"]) <= set(built[name]), name)
        self.assertIsNone(run.load_go_expected("none"))
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "x.json"
            bad.write_text("{")
            with self.assertRaises(run.HarnessError):
                run.load_go_expected(str(bad))

    def test_go_off_its_recorded_allow_set_is_a_harness_error(self):
        """C-I4: Go is the oracle; its allow set or step count off the
        recorded run = harness error (exit 2), unknown steps either way."""
        exp = {"path": "go_expected.json", "run_id": "1",
               "scenarios": {"sc": {"steps": 3, "go_allow": ["a"], "unknown": ["u"]}}}
        go = [result("a", allow=True), result("u", allow=False), result("d")]
        run.check_go_expected("sc", go, exp)
        go[1]["allow"] = True
        run.check_go_expected("sc", go, exp)
        cases = {"denied everything": [result("a"), result("u"), result("d")],
                 "allowed more": [result("a", allow=True), result("u"), result("d", allow=True)],
                 "a step less": [result("a", allow=True), result("u")]}
        for why, g_ in cases.items():
            with self.assertRaises(run.HarnessError, msg=why) as e:
                run.check_go_expected("sc", g_, exp)
            self.assertIn("go_expected.json", str(e.exception))
            self.assertIn("--go-expected", str(e.exception))
        with self.assertRaises(run.HarnessError):
            run.check_go_expected("other", go, exp)
        run.check_go_expected("anything", [], None)

    def test_unreachable_metrics_are_a_harness_error(self):
        """C-I4: /metrics unanswered on either side measures nothing."""
        ok = [result("a", metrics_delta={"x": "+1"})]
        run.check_reachable("sc", "go", ok)
        self.assertEqual(run.parse_metrics(None), {"(unreachable)": "1"})
        for bad in ([result("a", metrics_delta={"(unreachable)": "1"})],
                    [dict(result("a"), _unreachable=True)]):
            with self.assertRaises(run.HarnessError) as e:
                run.check_reachable("sc", "rust", bad)
            self.assertIn("rust", str(e.exception))

    def test_secret_scan_finds_a_clamped_key(self):
        """C-I3: X25519 clamps bytes 0 and 31; the clamped scalar leaks
        in no unclamped form, so it has forms of its own."""
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as d:
            sec = run.Secrets(keys, Path(d))
            s = keys.priv["people"]
            c = g.clamp(s)
            self.assertNotEqual(c[:1], s[:1], "the marker's byte 0 is clamped")
            self.assertTrue(c.startswith(b"PDSECRET"))
            for leak in (c, c.hex().encode(), c.hex().upper().encode(), base64.b64encode(c),
                         base64.urlsafe_b64encode(b"x" + c), base64.b64encode(b"xy" + c)):
                self.assertTrue(sec.hits(b"scalar=" + leak), leak)
            # Any marked secret's clamped head, not only the known keys'.
            other = g.clamp(g.secret(77))
            self.assertTrue(sec.hits(b"k=" + base64.b64encode(other)))
            self.assertFalse(sec.hits(b"PublicKey = " + keys.pub("people").encode()))

    def test_secret_scan_finds_a_tls_key_in_any_form(self):
        """C-I3: a TLS key's PKCS#8 DER (hex, base64), its inner SEC1 key
        and its raw scalar are found, not only its PEM lines."""
        d_scalar = bytes(range(0x40, 0x60))
        pub = b"\x04" + bytes(range(0x80, 0xC0))
        sec1 = (b"\x30\x77\x02\x01\x01\x04\x20" + d_scalar
                + b"\xa1\x44\x03\x42\x00" + pub)
        sec1 = b"\x30" + bytes([len(sec1) - 2]) + sec1[2:]
        alg = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
        inner = b"\x02\x01\x00" + alg + b"\x04" + bytes([len(sec1)]) + sec1
        der = b"\x30\x81" + bytes([len(inner)]) + inner
        pem = base64.encodebytes(der).decode().replace("\n", "")
        lines = [pem[i:i + 64] for i in range(0, len(pem), 64)]
        text = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"
        got = g.tls_key_secrets(text)
        self.assertIn(der, got)
        self.assertIn(sec1, got)
        self.assertIn(d_scalar, got)
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as dd:
            (Path(dd) / "w1.key").write_text(text)
            sec = run.Secrets(keys, Path(dd))
            for leak in (der.hex(), der.hex().upper(), base64.b64encode(der).decode(), sec1.hex(),
                         base64.b64encode(b"z" + sec1).decode(), d_scalar.hex(), base64.b64encode(d_scalar).decode()):
                self.assertTrue(sec.hits("x " + leak), leak)
            self.assertTrue(sec.hits(b"raw " + d_scalar))
            self.assertFalse(sec.hits(pub.hex()), "the public key is no secret")

    def test_a_pem_block_that_is_no_key_adds_no_form(self):
        """The EndToEnd fixture's fake key files ("fake" in base64) must not
        make "fake" a secret form: every scenario name, log and /metrics
        page of fake_edge would then be a leak (CI run 51739413015). Only a
        DER SEQUENCE of a key's size is a key."""
        fake = "-----BEGIN X-----\nZmFrZQ==\n-----END X-----\n"
        self.assertEqual(g.tls_key_secrets(fake), [])
        short = base64.b64encode(b"\x30\x03\x02\x01\x00").decode()
        self.assertEqual(g.tls_key_secrets(f"-----BEGIN X-----\n{short}\n-----END X-----\n"), [])
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as dd:
            (Path(dd) / "w1.key").write_text(fake)
            sec = run.Secrets(keys, Path(dd))
            self.assertFalse(sec.hits(b"fake_edge: 8 steps, wg_edge_rejected_total 1\n66616b65"))

    def test_templated_export_holds_no_secret(self):
        keys = g.Keys()
        with tempfile.TemporaryDirectory() as d:
            sec = run.Secrets(keys, Path(d))
            act = {"do": "connect", "hex": f"Bearer {g.bearer(1)}\r\n".encode().hex()}
            t = run.templated(act, sec)
            self.assertNotIn("hex", t)
            self.assertIn("${SECRET", t["hex_tmpl"])
            self.assertFalse(sec.hits(json.dumps(t)))

    def test_x25519(self):
        k = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        self.assertEqual(g.x25519(k).hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    def test_scenarios_build(self):
        import scenarios as sc

        names = [s["name"] for s in sc.scenarios(g.Keys(), "1")]
        self.assertEqual(len(names), len(set(names)))
        for s in sc.scenarios(g.Keys(), "1"):
            steps = [st["name"] for st in s["steps"]]
            self.assertEqual(len(steps), len(set(steps)), s["name"])
            # status.json is compared on status steps: every scenario ends
            # with one (before the harness's stop), PORTING D3 note.
            self.assertEqual(s["steps"][-1]["do"], "status", s["name"])


# --- end to end with fake binaries ---------------------------------------

FAKE_WG = r'''
import json, os, socket, struct, sys, threading, time
MODE = sys.argv[1]
env = os.environ
doc = json.load(open(env["WG_VPN_FILE"]))
vpn, edge = env["WG_VPN_ADDR"], env["WG_EDGE_ADDR"]
th, tp = env["WG_TRAEFIK"].split(":")
mh, mp = env["WG_METRICS"].split(":")
counts = {}
lock = threading.Lock()
if MODE == "leak":
    sys.stderr.write("wg: key " + open(env["WG_PEOPLE_KEY"]).read().strip() + "\n")
sys.stderr.write("wg: fake up\n"); sys.stderr.flush()

def count(k):
    with lock:
        counts[k] = counts.get(k, 0) + 1

def serve(ln, prov):
    while True:
        c, peer = ln.accept()
        threading.Thread(target=conn, args=(c, peer, prov), daemon=True).start()

kept = []

def conn(c, peer, prov):
    if peer[0] != prov["gateway_ip"] and MODE == "keep_open":
        # Refused (nothing forwarded) but never closed: Go cut it.
        count("wrong_gateway"); kept.append(c); return
    if peer[0] != prov["gateway_ip"] and MODE != "allow_wrong_gateway":
        count("wrong_gateway"); c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); c.close(); return
    h = b""
    while len(h) < 16:
        b = c.recv(16 - len(h))
        if not b: c.close(); return
        h += b
    n = struct.unpack("!H", h[14:16])[0]
    while len(h) < 16 + n:
        h += c.recv(16 + n - len(h))
    sport = struct.unpack("!H", h[24:26])[0]
    if MODE.startswith("deny_") and sport == 40001:
        count("busy"); c.close(); return
    up = socket.socket(); up.bind((edge, 0)); up.connect((th, int(tp)))
    count("accepted")
    up.sendall(h)
    def pump(a, b):
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
        try: b.shutdown(socket.SHUT_WR)
        except OSError: pass
    t = threading.Thread(target=pump, args=(up, c), daemon=True); t.start()
    pump(c, up); t.join(5); c.close(); up.close()

for p in doc["providers"]:
    if p["edge_port"]:
        ln = socket.socket(); ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ln.bind((vpn, p["edge_port"])); ln.listen(16)
        threading.Thread(target=serve, args=(ln, p), daemon=True).start()

def metrics():
    ln = socket.socket(); ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ln.bind((mh, int(mp))); ln.listen(16)
    while True:
        c, _ = ln.accept()
        c.recv(65536)
        with lock:
            body = "".join("fake_total{reason=\"%s\"} %d\n" % kv for kv in sorted(counts.items())).encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        c.close()
threading.Thread(target=metrics, daemon=True).start()
import signal
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
while True:
    tmp = env["WG_STATUS_FILE"] + ".tmp"
    open(tmp, "w").write(json.dumps({"mode": "apps", "edge": {"ok": True}}))
    os.replace(tmp, env["WG_STATUS_FILE"])
    time.sleep(1)
'''

FAKE_PEER = r'''
import os, sys
d = sys.argv[2]
for n in ["ca.crt", "link-tls.crt", "link-tls.key"] + [x + s for x in sys.argv[3:] for s in (".crt", ".key")]:
    open(os.path.join(d, n), "w").write("-----BEGIN X-----\nZmFrZQ==\n-----END X-----\n")
'''


def e2e_scenarios():
    keys = g.Keys()
    import datetime as dt
    t0 = dt.datetime(2031, 3, 4, 5, 6, 7, tzinfo=dt.timezone.utc)
    doc = g.vpn_doc(t0, keys, providers=[g.hs_provider()],
                    devices=[("100.64.0.7", "hs", "alice", "hs:1", None)])

    def edge(name, src, sport):
        return {"name": name, "do": "edge", "src": src, "port": 9001,
                "chunks": [[(g.v2("100.64.0.7", sport) + b"ping\n").hex(), 0]], "close_write": True,
                "wait_ms": 1000}
    held = dict(edge("held_wrong_gateway", "nongw", 40000), hold="h1", close_write=False)
    send = {"name": "held_send", "do": "held_send", "hold": "h1", "hex": b"more\n".hex(), "wait_ms": 500}
    close = {"name": "held_close", "do": "held_close", "names": ["h1"]}
    return [{"name": "fake_edge", "profile": "edge", "vpn": doc,
             "steps": [edge("admitted", "gw1", 40000), edge("wrong_gateway", "nongw", 40000), held, send, close,
                       edge("pinned_case", "gw1", 40001)]}]


@unittest.skipUnless(sys.platform.startswith("linux") and not net.missing(), "needs net.py up (the wg-diff job)")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="wg-diff-selftest-"))
        (cls.dir / "fake_wg.py").write_text(FAKE_WG)
        (cls.dir / "fake_peer.py").write_text(FAKE_PEER)
        for mode in ("same", "allow_wrong_gateway", "deny_pinned", "deny_unpinned", "leak", "keep_open"):
            w = cls.dir / f"wg-{mode}"
            w.write_text(f"#!/bin/sh\nexec {sys.executable} -I {cls.dir / 'fake_wg.py'} {mode}\n")
            w.chmod(w.stat().st_mode | stat.S_IEXEC)
        p = cls.dir / "peer"
        p.write_text(f"#!/bin/sh\nexec {sys.executable} -I {cls.dir / 'fake_peer.py'} \"$@\"\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        (cls.dir / "scen.json").write_text(json.dumps(e2e_scenarios()))
        (cls.dir / "pins.json").write_text(json.dumps({"pins": [{
            "class": "edge-stale-ingress", "scenario": "fake_edge", "step": "pinned_case",
            "components": ["outcome", "traefik_bytes", "metrics_delta"],
            # How it ends (FIN, or RST with the payload unread) isn't pinned;
            # every component is pinned on a side (load_pins, C-M1).
            "rust": {"outcome": {"recv": ""}, "traefik_bytes": [],
                     "metrics_delta": {'fake_total{reason="busy"}': "+1"}}}]}))
        (cls.dir / "nopins.json").write_text(json.dumps({"pins": []}))
        # Pins trying to accept Rust keeping open what Go closed.
        (cls.dir / "keep-pins.json").write_text(json.dumps({"pins": [
            {"class": "edge-stale-ingress", "scenario": "fake_edge", "step": s,
             "components": ["outcome"], "rust": {"outcome": {"end": "open"}}}
            for s in ("wrong_gateway", "held_wrong_gateway", "held_send")]}))

    def run_harness(self, mode, pins="nopins.json"):
        rep = self.dir / f"report-{mode}.json"
        exp = self.dir / f"export-{mode}.json"
        r = subprocess.run([sys.executable, "-I", str(HERE / "run.py"), "--go", str(self.dir / "wg-same"),
                            "--rust", str(self.dir / f"wg-{mode}"), "--peer", str(self.dir / "peer"),
                            "--scenarios", str(self.dir / "scen.json"), "--accepted", str(self.dir / pins),
                            # The fake scenarios aren't the recorded run's.
                            "--go-expected", "none",
                            "--report", str(rep), "--export", str(exp), "--work", str(self.dir / f"work-{mode}")],
                           capture_output=True, text=True, timeout=300)
        return r, json.loads(rep.read_text()) if rep.exists() else None

    def kinds(self, rep):
        return sorted({f["kind"] for f in rep["failures"]})

    def assert_no_leak(self, r, rep):
        """A leak makes the report a stub (failure kinds only, no counts,
        steps or diffs): say so instead of a KeyError on a missing field."""
        self.assertIsNotNone(rep, r.stdout + r.stderr)
        self.assertNotIn("secret_leak", self.kinds(rep), r.stdout + r.stderr)

    def test_same_passes(self):
        r, rep = self.run_harness("same")
        self.assert_no_leak(r, rep)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["counts"]["failures"], 0)

    def test_allow_difference_fails_critical(self):
        r, rep = self.run_harness("allow_wrong_gateway")
        self.assert_no_leak(r, rep)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("CRITICAL", self.kinds(rep))

    def test_pinned_deny_passes(self):
        r, rep = self.run_harness("deny_pinned", pins="pins.json")
        self.assert_no_leak(r, rep)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["counts"]["pinned"], 1)

    def test_unpinned_deny_fails(self):
        r, rep = self.run_harness("deny_unpinned")
        self.assert_no_leak(r, rep)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.kinds(rep), ["unpinned_deny"])
        # A failed run writes no export (diff_fixed.rs would replay it).
        self.assertFalse((self.dir / "export-deny_unpinned.json").exists())

    def test_rust_keeping_open_is_critical_even_pinned(self):
        for pins in ("nopins.json", "keep-pins.json"):
            r, rep = self.run_harness("keep_open", pins=pins)
            self.assert_no_leak(r, rep)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            crit = sorted(f.get("step") for f in rep["failures"] if f["kind"] == "CRITICAL")
            self.assertEqual(crit, ["held_send", "held_wrong_gateway"], (pins, rep["failures"]))
            self.assertEqual(rep["counts"]["critical"], 2)
            self.assertEqual(rep["counts"]["pinned"], 0 if pins == "nopins.json" else 1, pins)

    def test_leak_fails(self):
        r, rep = self.run_harness("leak")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("secret_leak", self.kinds(rep))
        self.assertNotIn(g.secret(1).decode(), json.dumps(rep))
        # The stub report: the failure kinds only; no export.
        self.assertEqual(set(rep), {"failures"})
        self.assertTrue(all(set(f) == {"kind"} for f in rep["failures"]))
        self.assertFalse((self.dir / "export-leak.json").exists())


if __name__ == "__main__":
    unittest.main()
