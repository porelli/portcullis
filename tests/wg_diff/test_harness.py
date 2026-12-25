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
            # How it ends (FIN, or RST with the payload unread) isn't pinned.
            "rust": {"outcome": {"recv": ""}}}]}))
        (cls.dir / "nopins.json").write_text(json.dumps({"pins": []}))
        # Pins trying to accept Rust keeping open what Go closed.
        (cls.dir / "keep-pins.json").write_text(json.dumps({"pins": [
            {"class": "edge-stale-ingress", "scenario": "fake_edge", "step": s,
             "components": ["outcome", "metrics_delta"], "rust": {"outcome": {"end": "open"}}}
            for s in ("wrong_gateway", "held_wrong_gateway", "held_send")]}))

    def run_harness(self, mode, pins="nopins.json"):
        rep = self.dir / f"report-{mode}.json"
        exp = self.dir / f"export-{mode}.json"
        r = subprocess.run([sys.executable, "-I", str(HERE / "run.py"), "--go", str(self.dir / "wg-same"),
                            "--rust", str(self.dir / f"wg-{mode}"), "--peer", str(self.dir / "peer"),
                            "--scenarios", str(self.dir / "scen.json"), "--accepted", str(self.dir / pins),
                            "--report", str(rep), "--export", str(exp), "--work", str(self.dir / f"work-{mode}")],
                           capture_output=True, text=True, timeout=300)
        return r, json.loads(rep.read_text()) if rep.exists() else None

    def kinds(self, rep):
        return sorted({f["kind"] for f in rep["failures"]})

    def test_same_passes(self):
        r, rep = self.run_harness("same")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["counts"]["failures"], 0)

    def test_allow_difference_fails_critical(self):
        r, rep = self.run_harness("allow_wrong_gateway")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("CRITICAL", self.kinds(rep))

    def test_pinned_deny_passes(self):
        r, rep = self.run_harness("deny_pinned", pins="pins.json")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["counts"]["pinned"], 1)

    def test_unpinned_deny_fails(self):
        r, rep = self.run_harness("deny_unpinned")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.kinds(rep), ["unpinned_deny"])
        # A failed run writes no export (diff_fixed.rs would replay it).
        self.assertFalse((self.dir / "export-deny_unpinned.json").exists())

    def test_rust_keeping_open_is_critical_even_pinned(self):
        for pins in ("nopins.json", "keep-pins.json"):
            r, rep = self.run_harness("keep_open", pins=pins)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            crit = sorted(f["step"] for f in rep["failures"] if f["kind"] == "CRITICAL")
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
