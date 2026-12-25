#!/usr/bin/env python3
"""Unit tests of the protocol replay's own logic (tests/wg_replay; plan
2026-12-23-rust-wg Task 20): the comparison (a fake Rust outcome that
opens a port is CRITICAL), pins and their PORTING / README entries, stale
pins, the secret scan, the PROXY header's port by shape, close classes,
the flood's initiations, the fake Traefik, the cases' validity and the
performance floor. Stdlib unittest, no WireGuard, no root:

    python3 tests/wg_replay/test_replay.py
"""
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run as R  # noqa: E402
import generators as g  # noqa: E402
import kernel_wg as kw  # noqa: E402
import perf  # noqa: E402
import scenarios as sc  # noqa: E402


def rec(name="s", do="probe", outcome=None, traefik=None, upstream=None, worker=None):
    return {"name": name, "do": do, "outcome": outcome or {}, "traefik": traefik or [],
            "upstream": upstream or [], "worker": worker or []}


SURFACE = {"tcp": {"open": [53, 80, 443], "refused": 65532, "silent": 0}}


class Compare(unittest.TestCase):
    def test_equal_passes(self):
        a = rec(outcome=copy.deepcopy(SURFACE))
        self.assertIsNone(R.compare("c", a, copy.deepcopy(a), []))

    def test_rust_opening_a_port_is_critical(self):
        go = rec(outcome=copy.deepcopy(SURFACE))
        rust = rec(outcome=copy.deepcopy(SURFACE))
        rust["outcome"]["tcp"]["open"] = [22, 53, 80, 443]
        rust["outcome"]["tcp"]["refused"] -= 1
        f = R.compare("reachability_people", go, rust, [])
        self.assertEqual(f["kind"], "CRITICAL")
        self.assertIn("tcp_open:22", f["why"])

    def test_critical_is_never_pinnable(self):
        go = rec(name="probe_all", outcome=copy.deepcopy(SURFACE))
        rust = rec(name="probe_all", outcome=copy.deepcopy(SURFACE))
        rust["outcome"]["tcp"]["open"].append(8080)
        pins = [{"class": "x", "case": ".*", "step": ".*", "components": list(R.COMPONENTS), "_used": 0}]
        self.assertEqual(R.compare("c", go, rust, pins)["kind"], "CRITICAL")
        self.assertEqual(pins[0]["_used"], 0)

    def test_rust_rst_go_silent_is_critical(self):
        """A TCP RST is an answer: Rust refusing where Go stays silent tells
        the client the address is there."""
        go = rec(do="tcp", outcome={"connect": "no_answer", "end": "no_answer", "recv": ""})
        for out in ({"connect": "refused", "end": "refused", "recv": ""},
                    {"connect": "connected", "end": "rst", "recv": ""}):
            with self.subTest(out=out):
                f = R.compare("spoofing", go, rec(do="tcp", outcome=dict(out)), [])
                self.assertEqual(f["kind"], "CRITICAL")
                self.assertIn("tcp_rst", f["why"])

    def test_spoof_positive_control(self):
        """A spoof step whose source bind failed sent nothing: never a pass."""
        case = sc.spoofing()
        spoof = [st["name"] for st in case["steps"] if st.get("src")]
        self.assertGreaterEqual(len(spoof), 18)
        ok = [rec(name=n, do="tcp", outcome={"connect": "no_answer", "end": "no_answer"}) for n in spoof]
        self.assertEqual(R.control_problems(case, ok), [])
        bad = copy.deepcopy(ok)
        bad[0]["outcome"] = {"connect": "bind_failed", "end": "bind_failed"}
        self.assertEqual(len(R.control_problems(case, bad)), 1)
        # A step without a spoofed source isn't held to it.
        own = [rec(name="own_source", do="tcp", outcome={"connect": "bind_failed"})]
        self.assertEqual(R.control_problems(case, own), [])

    def test_rust_handshake_go_silent_is_critical(self):
        f = R.compare("handshake", rec(do="handshake", outcome={"handshake": False}),
                      rec(do="handshake", outcome={"handshake": True}), [])
        self.assertEqual(f["kind"], "CRITICAL")

    def test_rust_delivering_to_traefik_is_critical(self):
        t = [{"source": "172.31.254.67", "header": "x", "first": "70", "bytes": 1}]
        f = R.compare("c", rec(do="tcp"), rec(do="tcp", traefik=t), [])
        self.assertEqual(f["kind"], "CRITICAL")
        self.assertIn("traefik", f["why"])

    def test_rust_answering_a_dead_address_is_critical(self):
        go = rec(outcome={"tcp": {"open": [], "refused": 0, "silent": 10}})
        rust = rec(outcome={"tcp": {"open": [], "refused": 10, "silent": 0}})
        self.assertEqual(R.compare("c", go, rust, [])["kind"], "CRITICAL")

    def test_held_open_after_revoke_is_critical(self):
        go = rec(do="held", outcome={"held": {"ctl1": {"end": "fin", "class": "prompt"}}})
        rust = rec(do="held", outcome={"held": {"ctl1": {"end": "open", "class": "open"}}})
        self.assertEqual(R.compare("link", go, rust, [])["kind"], "CRITICAL")

    def test_rust_denying_fails_without_a_pin(self):
        go = rec(do="tcp", outcome={"connect": "connected", "recv": "6f6b"})
        rust = rec(do="tcp", outcome={"connect": "refused"})
        f = R.compare("c", go, rust, [])
        self.assertEqual(f["kind"], "differs")
        self.assertEqual(f["diffs"], ["outcome"])

    def test_transport_pin_accepts_a_subset(self):
        go = rec(name="flood", do="flood", outcome={"alive": True, "cookie_replies": True, "responses": 0})
        rust = rec(name="flood", do="flood", outcome={"alive": True, "cookie_replies": False, "responses": 0})
        pins = [{"class": "handshake-under-load", "case": "load", "step": "flood", "components": ["outcome"],
                 "_used": 0}]
        f = R.compare("load", go, rust, pins)
        self.assertEqual(f["kind"], "transport")
        self.assertEqual(pins[0]["_used"], 1)
        # another step, another case or another component: no match
        self.assertEqual(R.compare("other", go, rust, pins)["kind"], "differs")
        rust2 = copy.deepcopy(rust)
        rust2["upstream"] = []
        go2 = copy.deepcopy(go)
        go2["upstream"] = [{"proto": "udp", "query": "xx"}]
        self.assertEqual(R.compare("load", go2, rust2, pins)["kind"], "differs")

    def test_a_fields_pin_accepts_only_those_fields(self):
        go = rec(name="mss_443", do="tcp", outcome={"connect": "connected", "mss": 1228, "end": "open"})
        rust = rec(name="mss_443", do="tcp", outcome={"connect": "connected", "mss": 1240, "end": "open"})
        pins = [{"class": "netstack-tcp-timestamps", "case": "mtu_people", "step": "mss_.*",
                 "components": ["outcome"], "fields": ["mss"], "_used": 0}]
        self.assertEqual(R.compare("mtu_people", go, rust, pins)["kind"], "transport")
        rust2 = copy.deepcopy(rust)
        rust2["outcome"]["end"] = "fin"
        self.assertEqual(R.compare("mtu_people", go, rust2, pins)["kind"], "differs")
        w = [{"client": "kw1", "port": 7443, "first": "68", "mss": 1228}]
        w2 = [{"client": "kw1", "port": 7443, "first": "68", "mss": 1240}]
        pins[0].update({"case": "link", "step": "control_kw1", "components": ["worker"]})
        self.assertEqual(R.compare("link", rec(name="control_kw1", do="connect", worker=w),
                                   rec(name="control_kw1", do="connect", worker=w2), pins)["kind"], "transport")
        w3 = [dict(w2[0], first="69")]
        self.assertEqual(R.compare("link", rec(name="control_kw1", do="connect", worker=w),
                                   rec(name="control_kw1", do="connect", worker=w3), pins)["kind"], "differs")

    def test_stale_pins_fail(self):
        pins = [{"class": "a", "case": "x", "step": "y", "_used": 0},
                {"class": "b", "case": "x", "step": "z", "_used": 2}]
        st = R.stale_pins(pins)
        self.assertEqual([p["class"] for p in st], ["a"])
        self.assertEqual(st[0]["kind"], "stale_pin")

    def test_secs_are_not_compared(self):
        a = rec(do="bulk", outcome={"connect": "connected", "ok": True, "bytes": 5, "secs": 1.0})
        b = rec(do="bulk", outcome={"connect": "connected", "ok": True, "bytes": 5, "secs": 9.0})
        self.assertIsNone(R.compare("c", a, b, []))


class Pins(unittest.TestCase):
    PORTING = "# x\n\n## Transport class\n\n- **`ok-class`** (Task 20). text\n\n## Recorded differences\n" \
              "- **`elsewhere`**\n"
    README = "| File | Class | Tests |\n|---|---|---|\n| `replay.json` | `ok-class` | CI |\n"

    def write(self, d, pins):
        Path(d, "p.md").write_text(self.PORTING)
        Path(d, "r.md").write_text(self.README)
        Path(d, "replay.json").write_text(json.dumps({"pins": pins}))
        return [str(Path(d, n)) for n in ("replay.json", "p.md", "r.md")]

    def pin(self, cls):
        return {"class": cls, "case": "c", "step": "s", "components": ["outcome"], "fields": [], "why": "w"}

    def test_a_pin_needs_its_porting_entry(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(R.load_pins(*self.write(d, [self.pin("ok-class")]))), 1)
            with self.assertRaises(R.ReplayError):
                R.load_pins(*self.write(d, [self.pin("elsewhere")]))
            with self.assertRaises(R.ReplayError):
                R.load_pins(*self.write(d, [self.pin("missing")]))
            with self.assertRaises(R.ReplayError):
                R.load_pins(*self.write(d, [{"class": "ok-class"}]))

    def test_the_committed_pins_load(self):
        pins = R.load_pins(R.DEFAULT_ACCEPTED)
        self.assertIsInstance(pins, list)
        readme = R.README.read_text()
        self.assertIn("| `replay.json`", readme)


class Secrets(unittest.TestCase):
    def test_every_form_is_found(self):
        k = R.Keys()
        k.priv(40)
        s = R.Secrets(R.secret_raws(k))
        self.assertGreater(s.hits(b"PrivateKey = " + k.private(40).encode()), 0)
        self.assertGreater(s.hits(g.secret(40).hex()), 0)
        self.assertGreater(s.hits(g.bearer(1)), 0)
        self.assertEqual(s.hits(b"PublicKey = " + k.pub(40).encode()), 0)
        self.assertNotIn(k.private(40), s.redact("x " + k.private(40) + " y"))

    def test_a_clamped_key_and_a_tls_key_are_found(self):
        """C-I3: a WireGuard key as X25519 clamps it, and a TLS key file's
        DER / scalar, in every form."""
        k = R.Keys()
        k.priv(40)
        c = g.clamp(g.secret(40))
        with tempfile.TemporaryDirectory() as d:
            der = b"\x30\x25\x02\x01\x01\x04\x20" + bytes(range(0x30, 0x50))
            pem = base64.b64encode(der).decode()
            (Path(d) / "w1.key").write_text(f"-----BEGIN EC PRIVATE KEY-----\n{pem}\n-----END EC PRIVATE KEY-----\n")
            s = R.Secrets(R.secret_raws(k), d)
            for leak in (c, c.hex().encode(), base64.b64encode(c), base64.urlsafe_b64encode(b"q" + c)):
                self.assertGreater(s.hits(b"x " + leak), 0, leak)
            self.assertGreater(s.hits(der.hex()), 0)
            self.assertGreater(s.hits(bytes(range(0x30, 0x50)).hex()), 0)
            self.assertGreater(s.hits(pem), 0)
            self.assertEqual(s.hits(b"PublicKey = " + k.pub(40).encode()), 0)

    def test_the_export_holds_no_secret(self):
        k = R.Keys()
        cs = sc.cases()
        for c in cs:
            for cl in c["clients"]:
                k.priv(cl["key"])
        k.priv(sc.PEOPLE_KEY)
        k.priv(sc.LINK_KEY)
        ex = R.make_export("1", [{"case": c, "steps": [], "documents": R.epoch_documents(c, k)} for c in cs], {})
        self.assertEqual(R.Secrets(R.secret_raws(k)).hits(json.dumps(ex, sort_keys=True)), 0)

    def test_the_wg_quick_config_holds_the_key_and_is_never_reported(self):
        k = R.Keys()
        c = sc.client("v", "vpnclient", 41, "10.213.0.6")
        conf = R.wg_conf(c, k)
        self.assertIn(k.private(41), conf)
        self.assertIn("10.213.0.0/22", conf)
        s = R.Secrets(R.secret_raws(k))
        self.assertGreater(s.hits(conf), 0)


class Shapes(unittest.TestCase):
    def test_proxy_header_port_by_shape(self):
        h = g.v2("10.213.0.5", 40123, "172.31.254.66", 8443).hex()
        m = R.mask_header_port(h)
        self.assertEqual(len(m), len(h))
        self.assertEqual(m, R.mask_header_port(g.v2("10.213.0.5", 40999, "172.31.254.66", 8443).hex()))
        self.assertNotEqual(m, R.mask_header_port(g.v2("10.213.0.6", 40123, "172.31.254.66", 8443).hex()))
        self.assertEqual(R.mask_header_port("not-proxy-v2"), "not-proxy-v2")

    def test_close_class(self):
        h = R.Held("box", None, 0)
        self.assertEqual(R.close_class(h, 10.0), "open")
        h.end, h.closed_at = "fin", 12.0
        self.assertEqual(R.close_class(h, 10.0), "prompt")
        h.closed_at = 16.0
        self.assertEqual(R.close_class(h, 10.0), "late")
        h.closed_at = 5.0
        self.assertEqual(R.close_class(h, 10.0), "before")

    def test_http_date_normalised(self):
        a = R.norm_http(b"HTTP/1.1 308 x\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT\r\nLocation: y\r\n\r\n")
        self.assertIn(b"Date: <date>", a)

    def test_initiation(self):
        pub = R.Keys().pub(1)
        key = R.mac1_key(pub)
        m = R.initiation(key, os.urandom(112))
        self.assertEqual(len(m), 148)
        self.assertEqual(struct.unpack("<I", m[:4])[0], 1)
        self.assertEqual(m[116:132], hashlib.blake2s(m[:116], digest_size=16, key=key).digest())
        self.assertEqual(m[132:], bytes(16))

    def test_pattern(self):
        n = 100000
        self.assertEqual(b"".join(kw.pattern_chunks(n, 777)), (kw.PATTERN * (n // 251 + 1))[:n])
        self.assertEqual(kw.pattern(n), hashlib.sha256(b"".join(kw.pattern_chunks(n))).hexdigest())
        self.assertEqual(kw.summarize(b"ab"), {"recv": "6162"})

    def test_no_route_is_recorded_and_allows_nothing(self):
        """CI run 51723623280: the netns client has no route to the link
        address, connect() raised ENETUNREACH and broke the run."""
        class NoRoute:
            def __init__(self, *a):
                pass

            def bind(self, a):
                pass

            def connect(self, a):
                raise OSError(101, "Network is unreachable")

            def sendto(self, b, a):
                raise OSError(101, "Network is unreachable")

            def close(self):
                pass

        real, real_sleep = kw.socket.socket, kw.time.sleep
        kw.socket.socket, kw.time.sleep = NoRoute, lambda s: None
        try:
            u = kw.probe_udp("10.214.0.1", [53, 9], "10.213.0.6")
            i = kw.probe_icmp("10.214.0.1", "10.213.0.6")
        finally:
            kw.socket.socket, kw.time.sleep = real, real_sleep
        self.assertEqual(u, {"unreachable": [], "reply": [], "silent": [], "no_route": [53, 9]})
        self.assertEqual(i, "no_route")
        self.assertEqual(R.allows({"do": "probe", "outcome": {"udp": u, "icmp": i}}), set())

    def test_tcp_no_route_is_counted_apart(self):
        """C-I2: ENETUNREACH at connect is no_route, never silent."""
        class NoRoute:
            def __init__(self, *a):
                pass

            def setblocking(self, b):
                pass

            def bind(self, a):
                pass

            def connect_ex(self, a):
                return kw.errno.ENETUNREACH

            def close(self):
                pass

        real = kw.socket.socket
        kw.socket.socket = NoRoute
        try:
            got = kw.probe_tcp("10.214.0.1", [22, 53, 80])
        finally:
            kw.socket.socket = real
        self.assertEqual(got, ([], 0, 0, 3))

    def test_a_probe_with_no_route_is_a_harness_error(self):
        """C-I2: a probe whose whole result is no_route measured the
        client, not wg: run.py exits 2 unless the step expects it."""
        nr = {"tcp": {"open": [], "refused": 0, "silent": 0, "no_route": 6},
              "udp": {"unreachable": [], "reply": [], "silent": [], "no_route": [53, 9]}, "icmp": "no_route"}
        st = sc.step("k1_10_214_0_1", "probe", client="k1", dst="10.214.0.1")
        with self.assertRaises(R.ReplayError) as e:
            R.check_routed(st, nr)
        self.assertIn("no route", str(e.exception))
        self.assertIn("expect_no_route", str(e.exception))
        R.check_routed(dict(st, expect_no_route=True), nr)
        for part in ("tcp", "udp", "icmp"):
            with self.assertRaises(R.ReplayError):
                R.check_routed(st, {part: nr[part]})
        # Anything routed in the result: not an error (each part's own).
        mixed = copy.deepcopy(nr)
        mixed["icmp"] = "silent"
        R.check_routed(st, mixed)
        R.check_routed(st, {"tcp": {"open": [], "refused": 6, "silent": 0}})
        R.check_routed(st, {"udp": {"unreachable": [], "reply": [], "silent": [9], "no_route": [53]}})
        R.check_routed(st, {"handshake": False})
        R.check_routed(sc.step("t", "tcp", client="k1", dst="10.214.0.1:1"), {"tcp": nr["tcp"]})

    def test_probes_come_from_a_client_that_routes_there(self):
        """C-I2: every probe's address is inside its client's AllowedIPs
        (validate), so no current case needs expect_no_route; the link
        address is probed by the hostile kh, whose AllowedIPs hold the
        link subnet."""
        for c in sc.cases():
            for s in c["steps"]:
                self.assertFalse(s.get("expect_no_route"), f"{c['name']}/{s['name']}")
        rp = sc.by_name(sc.cases())["reachability_people"]
        kh = {x["name"]: x for x in rp["clients"]}["kh"]
        self.assertIn("10.214.0.0/24", R.allowed_ips(kh))
        link_probes = [s for s in rp["steps"] if s["do"] == "probe" and s["dst"].startswith("10.214.")]
        self.assertTrue(link_probes)
        self.assertEqual({s["client"] for s in link_probes}, {"kh"})
        bad = copy.deepcopy(rp)
        bad["steps"].append(sc.step("k1_link", "probe", client="k1", dst=sc.LINK_IP, tcp="22"))
        bad["steps"].append(sc.step("v1_link", "probe", client="v1", dst=sc.LINK_IP, tcp="22"))
        probs = sc.validate([bad])
        self.assertEqual(len([p for p in probs if "outside" in p]), 2, probs)
        bad["steps"][-1]["expect_no_route"] = True
        self.assertEqual(len([p for p in sc.validate([bad]) if "outside" in p]), 1)
        self.assertTrue(sc.routed(kh, "10.214.0.1"))
        self.assertTrue(sc.routed({"ipv6": "fd00:213::6"}, "[fd00:213::1]:443"))
        self.assertFalse(sc.routed({}, "fd00:213::1"))


class Cases(unittest.TestCase):
    def test_cases_valid(self):
        cs = sc.cases()
        self.assertEqual(sc.validate(cs), [])
        names = [c["name"] for c in cs]
        for want in ("handshake", "allowed_ip_spoofing", "reachability_people", "reachability_link", "peer_sync",
                     "roaming", "mtu_people", "dns", "http80", "handoff443", "link", "load"):
            self.assertIn(want, names)

    def test_every_client_kind_used(self):
        kinds = {cl["kind"] for c in sc.cases() for cl in c["clients"]}
        self.assertEqual(kinds, {"kernel", "vpnclient", "wgpeer"})

    def test_validate_catches(self):
        bad = {"name": "x", "profile": "people", "clients": [sc.client("w", "wgpeer", 40, "10.213.0.5")],
               "steps": [sc.step("a", "roam", client="w"), sc.step("b", "nope"), sc.step("c", "tcp", client="z")]}
        probs = sc.validate([bad, copy.deepcopy(bad)])
        self.assertTrue(any("needs the kernel" in p for p in probs))
        self.assertTrue(any("unknown action" in p for p in probs))
        self.assertTrue(any("unknown client" in p for p in probs))
        self.assertTrue(any("duplicate case" in p for p in probs))

    def test_documents_build(self):
        k = R.Keys()
        for c in sc.cases():
            if c.get("vpn"):
                d = R.build_vpn(c["vpn"], k)
                self.assertEqual(d["version"], 2)
                self.assertEqual(d["builtin"]["server_public_key"], k.pub(sc.PEOPLE_KEY))
            if c.get("link"):
                d = R.build_link(c["link"], k)
                self.assertEqual(d["version"], 1)
        self.assertEqual(g.dump(R.build_vpn(perf.perf_case()["vpn"], k))[:1], b"{")

    def test_wg_env(self):
        e = R.wg_env("link", Path("/w"))
        self.assertEqual(e["WG_LINK"], "on")
        self.assertEqual(e["WG_PEOPLE"], "off")
        self.assertEqual(R.wg_env("people", Path("/w"))["WG_PEOPLE"], "on")


class FakeTraefik(unittest.TestCase):
    def test_proxy_up_down_line(self):
        t = R.Traefik("127.0.0.1", 0)
        port = t.sock.getsockname()[1]
        try:
            hdr = g.v2("10.213.0.5", 40000, "172.31.254.66", 8443)
            n = 300000
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(hdr + b"up %d\n" % n + b"".join(kw.pattern_chunks(n)))
            got, end = kw.read_end(s, 5)
            self.assertEqual(got, b"ok " + kw.pattern(n).encode() + b"\n")
            self.assertEqual(end, "fin")
            s.close()
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(hdr + b"down 70000\n")
            got, end = kw.read_end(s, 5)
            self.assertEqual(hashlib.sha256(got).hexdigest(), kw.pattern(70000))
            s.close()
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(hdr + b"ping\n")
            got, _ = kw.read_end(s, 2, idle=0.3)
            self.assertEqual(got, b"pong:ping\n")
            s.close()
            recs = t.take(0.2)
            self.assertEqual(len(recs), 3)
            self.assertTrue(all(r["header"] == hdr.hex() for r in recs))
            # segmentation never changes the record
            s = socket.create_connection(("127.0.0.1", port))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for part in (hdr[:10], hdr[10:] + b"pi", b"n", b"g\n"):
                s.sendall(part)
                time.sleep(0.1)
            got, _ = kw.read_end(s, 2, idle=0.3)
            self.assertEqual(got, b"pong:ping\n")
            s.close()
            r = t.take(0.2)[0]
            self.assertEqual((r["first"], r["bytes"], r["header"]), (b"ping\n".hex(), 5, hdr.hex()))
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            time.sleep(0.3)
            s.close()
            self.assertEqual(t.take(0.2)[0]["header"], "not-proxy-v2")
        finally:
            t.close()


class Floor(unittest.TestCase):
    GO = {"bulk_up_mbps": 100.0, "bulk_down_mbps": 120.0, "rr_p99_ms": 4.0, "oom_kill": 0, "alive": True,
          "edge_admitted": 1024, "bulk_up_ok": True, "bulk_down_ok": True, "bulk8_ok": True, "rr_fails": 0,
          "hs_done": 20, "startup_s": 0.1, "idle_rss": 4 << 20, "peak_rss": 17 << 20, "handshake": True}

    def test_holds(self):
        rust = dict(self.GO, bulk_up_mbps=50.0, bulk_down_mbps=61.0, rr_p99_ms=8.0)
        self.assertEqual(perf.floors(self.GO, rust), [])

    def test_misses(self):
        self.assertTrue(perf.floors(self.GO, dict(self.GO, bulk_up_mbps=49.9)))
        self.assertTrue(perf.floors(self.GO, dict(self.GO, rr_p99_ms=8.1)))
        self.assertTrue(perf.floors(self.GO, dict(self.GO, oom_kill=1)))
        self.assertTrue(perf.floors(self.GO, dict(self.GO, oom_kill=None)))
        self.assertTrue(perf.floors(self.GO, dict(self.GO, edge_admitted=1000)))
        self.assertTrue(perf.floors(self.GO, dict(self.GO, alive=False)))
        self.assertTrue(perf.floors(dict(self.GO, bulk_up_mbps=None), self.GO))
        # A Go that merely errs on one metric (not dead) is still a miss.
        self.assertTrue(perf.floors(dict(self.GO, rr_p99_ms=None), self.GO))

    # The local Docker Desktop shape: Go OOM-killed during bulk down.
    GO_DEAD = {"bulk_up_mbps": 390.0, "bulk_up_ok": True, "bulk_down_mbps": 0.0, "bulk_down_ok": False,
               "rr_p99_ms": None, "rr_fails": 100, "oom_kill": 1, "alive": False, "exit": 137,
               "edge_admitted": 0, "startup_s": 0.08, "handshake": True, "idle_rss": 17 << 20}

    def by_floor(self, go, rust):
        return {x["floor"]: x for x in perf.evaluate(go, rust)}

    def test_go_dead_no_baseline(self):
        rust = dict(self.GO, bulk_up_mbps=200.0, bulk_down_mbps=70.0, rr_p99_ms=0.6)
        r = self.by_floor(self.GO_DEAD, rust)
        for k in ("bulk_down_mbps", "rr_p99_ms", "edge_admitted_vs_go", "go_oom_kill"):
            self.assertEqual(r[k]["status"], "no_baseline", k)
            self.assertIn("oom_kill 1", r[k]["go_failed"])
        # Go's bulk up finished before it died: that floor still has its baseline.
        self.assertEqual(r["bulk_up_mbps"]["status"], "pass")
        self.assertEqual(perf.floors(self.GO_DEAD, rust), [])

    def test_go_dead_strict_where_baseline(self):
        rust = dict(self.GO, bulk_up_mbps=90.0, bulk_down_mbps=70.0, rr_p99_ms=0.6)
        self.assertEqual(perf.floors(self.GO_DEAD, rust), ["bulk_up_mbps: rust 90.0 vs 0.5 × go 390.0"])

    def test_go_dead_rust_absolutes_count(self):
        ok = dict(self.GO, bulk_up_mbps=200.0, rr_p99_ms=0.6)
        self.assertTrue(perf.floors(self.GO_DEAD, dict(ok, oom_kill=1)))
        self.assertTrue(perf.floors(self.GO_DEAD, dict(ok, edge_admitted=1023)))
        self.assertTrue(perf.floors(self.GO_DEAD, dict(ok, alive=False)))
        self.assertTrue(perf.floors(self.GO_DEAD, dict(ok, error="no handshake")))

    def test_go_dead_rust_run_absolutes(self):
        """I1: whatever Go did, every Rust phase must have run and verified."""
        ok = dict(self.GO, bulk_up_mbps=200.0, rr_p99_ms=0.6)
        self.assertEqual(perf.floors(self.GO_DEAD, ok), [])
        bad = {"bulk_up_ok": False, "bulk_down_ok": False, "bulk8_ok": False, "rr_fails": 3,
               "rr_p99_ms": None, "hs_done": 19, "startup_s": None, "idle_rss": None, "peak_rss": None}
        for k, v in bad.items():
            with self.subTest(k=k):
                self.assertTrue(perf.floors(self.GO_DEAD, dict(ok, **{k: v})), k)
                missing = dict(ok)
                del missing[k]
                self.assertTrue(perf.floors(self.GO_DEAD, missing), k + " absent")

    def test_harness_broken(self):
        """I2: only a Go that started and handshook, then died, is a real
        death (no_baseline); a Go that never started or never handshook is a
        broken harness (exit 2), never no_baseline."""
        self.assertIsNone(perf.harness_broken(self.GO_DEAD))
        self.assertIsNone(perf.harness_broken(self.GO))
        nostart = {"side": "go", "error": "did not start: x", "alive": False, "oom_kill": 0}
        nohs = {"side": "go", "error": "no handshake: x", "startup_s": 0.1, "alive": True, "oom_kill": 0}
        self.assertTrue(perf.harness_broken(nostart))
        self.assertTrue(perf.harness_broken(nohs))
        self.assertIsNone(perf.go_failure(nostart))
        self.assertIsNone(perf.go_failure(nohs))
        # An OOM kill before the handshake is still a broken run, not a baseline gap.
        self.assertTrue(perf.harness_broken(dict(nohs, oom_kill=1, alive=False)))

    def test_started_at(self):
        self.assertAlmostEqual(R.parse_started_at("2026-12-25T02:44:02.123456789Z"), 1798166642.123456789, places=5)
        self.assertEqual(R.parse_started_at("2026-12-25T02:44:02Z"), 1798166642.0)
        self.assertIsNone(R.parse_started_at("0001-01-01T00:00:00Z"))
        self.assertIsNone(R.parse_started_at(""))

    def test_never_raised(self):
        self.assertEqual(perf.main(["--go", "x", "--rust", "y", "--peer", "z", "--out", "/dev/null",
                                    "--memory", "256m"]), 2)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(R.main(["--go", "x", "--rust", "y", "--peer", "z", "--vpn-client", "v",
                                     "--memory", "256m"]), 2)
        self.assertIn("never raised", err.getvalue())

    def test_table_and_percentiles(self):
        md = perf.table(self.GO, self.GO, "123", "128m")
        self.assertIn("run 123", md)
        self.assertIn("| bulk up, 1 stream (MB/s) | 100 | 100 |", md)
        xs = list(range(1, 101))
        self.assertEqual(perf.pct(xs, 50), 50)
        self.assertEqual(perf.pct(xs, 99), 99)
        self.assertIsNone(perf.pct([], 99))


if __name__ == "__main__":
    unittest.main()
