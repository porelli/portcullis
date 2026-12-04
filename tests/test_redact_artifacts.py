#!/usr/bin/env python3
"""Unit tests for .github/ci/redact_artifacts.py (e2e-ha-vm's failure
evidence): a collected file with a key or token shape is masked in place,
WireGuard public keys and ordinary log text are kept. Stdlib only; CI
unit-tests."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("redact_artifacts", HERE.parent / ".github" / "ci" / "redact_artifacts.py")
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)

KEY_B64 = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1IY0NBUUVFSUtwTDNORUpa"
JWT = "eyJhbGciOiJSUzI1NiIsImtpZCI6IjEyMyJ9.eyJzdWIiOiJzeXN0ZW06c2EifQ.c2lnbmF0dXJlLXZhbHVlLXg"
PUB = "Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eHF1dXg="
SAMPLES = {
    "kubeconfig line": (f"    client-key-data: {KEY_B64}", KEY_B64),
    "pem": ("x\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIKpL3NEJZ1eEnRbr\n-----END EC PRIVATE KEY-----\ny", "MHcCAQEEIKpL3NEJZ1eEnRbr"),
    "jwt": (f"level=INFO msg=\"token\" value={JWT}", JWT),
    "bearer": ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnopqrstuvwxyz0123"),
    "k3s token": ("--token K10" + "ab" * 16 + "::server:" + "c" * 32, "c" * 32),
    "join code": ("code pcj1." + "A" * 40, "A" * 40),
    "setup link": ("https://enroll.ex/invite/" + "B" * 43, "B" * 43),
    "json token": ('{"token": "s3cr3t-t0ken-value", "x": 1}', "s3cr3t-t0ken-value"),
    "wg private": (f"PrivateKey = {PUB}", PUB),
    "password env": ("LLDAP_LDAP_USER_PASS=hunter2hunter2", "hunter2hunter2"),
}


class Redact(unittest.TestCase):
    def test_shapes_masked(self):
        for name, (text, secret) in SAMPLES.items():
            self.assertNotIn(secret, ra.redact(text), name)

    def test_kept(self):
        for text in (f"peer: {PUB}\n  endpoint: 192.0.2.3:51830\n  latest handshake: 12 seconds ago",
                     f"{PUB}\t192.0.2.3:51830", "level=INFO msg=\"mesh peers applied\" peers=2 changed=2",
                     "nodeagent join: the join failed: no mesh answer from node-1: the node can't join"):
            self.assertEqual(ra.redact(text), text)

    def test_private_addresses(self):
        # RFC 1918 literals are masked (the VMs' private addresses reached
        # e2e-ha-vm's ha-enable.log in an ACME account URL), the fixed
        # Portcullis / k3s ranges and the documentation ranges stay.
        hosts = set()
        for text, gone in (("account https://192.168.77.147:14443/my-account/4340999a", "192.168.77.147"),
                           ("lan 10.0.12.34, gw 192.168.1.1", "10.0.12.34"), ("x 192.168.1.1:22", "192.168.1.1"),
                           ("from 172.16.0.9 and 172.31.0.5", "172.16.0.9")):
            out = ra.redact(text, hosts)
            self.assertNotIn(gone, out, text)
            self.assertIn("<private address>", out)
        self.assertNotIn("172.31.0.5", ra.redact("x 172.31.0.5 y", hosts))
        for text in ("mesh 10.215.0.3 link 10.214.0.1 vpn 10.213.0.9", "pod 10.42.1.7 svc 10.43.0.10",
                     "traefik 172.31.250.2 mcp 172.31.253.2", "public 203.0.113.10 198.51.100.11 192.0.2.3:51830",
                     "public 8.8.8.8 1.1.1.1", "172.15.0.1 172.32.0.1 192.169.0.1 11.0.0.1", "version 1.37.2.10.5"):
            self.assertEqual(ra.redact(text, hosts), text, text)

    def test_ipv6(self):
        # Final review minor: IPv6 literals too (a dual-stack VM's address):
        # every one outside the documentation range 2001:db8::/32 and
        # loopback goes, whether or not the inventory is known; things that
        # only look like them (times, MACs, Rust / C++ paths) stay.
        for hosts in (set(), None):
            for text, gone in (("peer [2600:1f14:abc:1200::5]:51830 up", "2600:1f14:abc:1200::5"),
                               ("ll fe80::1c2:3ff:fe4:5%eth0 x", "fe80::1c2:3ff:fe4:5"),
                               ("ula fd12:3456:789a::1/64", "fd12:3456:789a::1"),
                               ("full 2a05:d018:0:0:0:0:0:1 end", "2a05:d018:0:0:0:0:0:1"),
                               ("mapped ::ffff:10.77.1.3 end", "10.77.1.3"),
                               # Glued to other text (the coordinator's security review).
                               ("addr:2600:1f14::5 up", "2600:1f14::5"), ("ip=2600::5x", "2600::5"),
                               ("at [2600:1f14::5]:443 ok", "2600:1f14::5"), ("v6=2a05:d018::1,next", "2a05:d018::1"),
                               ("host-2600:1f14::9.log", "2600:1f14::9"), ("a2600:1f14::7b c", "2600:1f14::7")):
                out = ra.redact(text, hosts)
                self.assertNotIn(gone, out, (text, hosts))
                self.assertIn("address>", out, (text, hosts))
            for text in ("doc 2001:db8::10 and [2001:db8:1::2]:443", "lo ::1 and [::1]:8080", "any :: bound",
                         "at 12:34:56.789 ok", "time=13:41:54Z", "mac 02:42:ac:11:00:02", "mac=aa:bb:cc:dd:ee:ff",
                         "ratio 3:2 and a:b:c"):
                self.assertEqual(ra.redact(text, hosts), text, (text, hosts))
        # Both glued addresses of a run go, the text around them kept.
        self.assertEqual(ra.redact("addr:2600:1f14::5 ip=2600::5x", set()), "addr:<address> ip=<address>x")
        # An inventory / REDACT_ADDRESSES host in IPv6: <host address>.
        self.assertEqual(ra.redact("x 2600:1f14::7 y", {"2600:1f14::7"}), "x <host address> y")
        self.assertEqual(ra.redact("x 2600:1f14::8 y", set()), "x <address> y")

    def test_inventory_hosts(self):
        # The VM inventory's addresses (public and private) are masked
        # wherever they appear, even inside a kept range or public space.
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "inventory.json").write_text('{"vms": [{"vm": "vm1", "public": "198.51.100.77", "private": "10.215.0.200"},'
                                                    ' {"vm": "vm2", "public": "10.77.1.3", "private": "192.168.77.9"}]}')
            old = os.environ.get("E2E_HA_VM_DIR"), os.environ.get("REDACT_ADDRESSES")
            os.environ["E2E_HA_VM_DIR"], os.environ["REDACT_ADDRESSES"] = d, "100.64.1.1"
            try:
                hosts = ra.host_addresses()
                out = ra.redact("a 198.51.100.77 b 10.215.0.200 c 10.77.1.3:22 d 192.168.77.9 e 100.64.1.1 f 10.215.0.1")
            finally:
                for k, v in zip(("E2E_HA_VM_DIR", "REDACT_ADDRESSES"), old):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            self.assertEqual(hosts, {"198.51.100.77", "10.215.0.200", "10.77.1.3", "192.168.77.9", "100.64.1.1"})
            self.assertEqual(out, "a <host address> b <host address> c <host address>:22 d <host address> e <host address> f 10.215.0.1")
            sub = Path(d) / "ev"
            sub.mkdir()
            (sub / "ha-enable.log").write_text("ordered with https://192.168.77.9:14443/my-account/1\n")
            os.environ["E2E_HA_VM_DIR"] = d
            try:
                ra.main([str(sub)])
            finally:
                os.environ.pop("E2E_HA_VM_DIR")
            self.assertEqual((sub / "ha-enable.log").read_text(), "ordered with https://<host address>:14443/my-account/1\n")

    def _run_with_inventory(self, write):
        """main --mark on one evidence file with E2E_HA_VM_DIR set and its
        inventory.json made by write(path) (None = absent)."""
        d = tempfile.mkdtemp()
        inv = Path(d) / "inventory.json"
        if write:
            write(inv)
        ev = Path(d) / "ev"
        ev.mkdir()
        (ev / "ha-enable.log").write_text("account https://192.168.77.147:14443/x public 10.77.1.3 mesh 10.215.0.2 doc 203.0.113.10 lo 127.0.0.1\n")
        old = os.environ.get("E2E_HA_VM_DIR")
        os.environ["E2E_HA_VM_DIR"] = d
        try:
            rc = ra.main(["--mark", str(ev)])
        finally:
            if old is None:
                os.environ.pop("E2E_HA_VM_DIR", None)
            else:
                os.environ["E2E_HA_VM_DIR"] = old
        return rc, ev

    def assert_failed_closed(self, rc, ev, why):
        self.assertNotEqual(rc, 0, why)
        self.assertFalse((ev / "REDACTED.txt").exists(), f"{why}: the upload marker was written")
        out = (ev / "ha-enable.log").read_text()
        for a in ("192.168.77.147", "10.77.1.3", "10.215.0.2"):
            self.assertNotIn(a, out, f"{why}: {a} left in the evidence")
        self.assertIn("203.0.113.10", out)
        self.assertIn("127.0.0.1", out)

    def test_inventory_missing_fails_closed(self):
        rc, ev = self._run_with_inventory(None)
        self.assert_failed_closed(rc, ev, "a missing inventory")

    def test_inventory_unreadable_fails_closed(self):
        def unreadable(p):
            p.write_text('{"vms": [{"public": "10.77.1.3", "private": "192.168.77.147"}]}')
            p.chmod(0)
        if os.geteuid() == 0:
            self.skipTest("root reads a 0000 file")
        rc, ev = self._run_with_inventory(unreadable)
        self.assert_failed_closed(rc, ev, "an unreadable inventory")

    def test_inventory_unparseable_fails_closed(self):
        for body in ("not json", "[]", '{"vms": 3}', '{"vms": [1]}', '{"vms": []}', '{"other": []}'):
            rc, ev = self._run_with_inventory(lambda p, b=body: p.write_text(b))
            self.assert_failed_closed(rc, ev, f"inventory {body!r}")

    def test_inventory_good_passes(self):
        # The control for the three above: a readable inventory masks its
        # hosts and writes the marker.
        rc, ev = self._run_with_inventory(lambda p: p.write_text('{"vms": [{"public": "10.77.1.3", "private": "192.168.77.147"}]}'))
        self.assertEqual(rc, 0)
        self.assertTrue((ev / "REDACTED.txt").exists())
        out = (ev / "ha-enable.log").read_text()
        self.assertNotIn("192.168.77.147", out)
        self.assertNotIn("10.77.1.3", out)
        self.assertIn("10.215.0.2", out)

    def test_strict_without_hosts(self):
        out = ra.redact("pub 8.8.8.8 priv 10.1.2.3 mesh 10.215.0.1 doc 192.0.2.7 198.51.100.1 203.0.113.9 lo 127.0.0.53", None)
        self.assertEqual(out, "pub <address> priv <address> mesh <address> doc 192.0.2.7 198.51.100.1 203.0.113.9 lo 127.0.0.53")

    def test_files_in_place(self):
        with tempfile.TemporaryDirectory() as d:
            sub = Path(d) / "failure-x"
            sub.mkdir()
            (sub / "vm-nodeagent-vm1.log").write_text(f"ok line\n    client-key-data: {KEY_B64}\n")
            (sub / "vm-mesh-vm1.txt").write_text(f"{PUB}\t192.0.2.3:51830\n")
            ra.main([d])
            self.assertNotIn(KEY_B64, (sub / "vm-nodeagent-vm1.log").read_text())
            self.assertIn("ok line", (sub / "vm-nodeagent-vm1.log").read_text())
            self.assertIn(PUB, (sub / "vm-mesh-vm1.txt").read_text())

    def test_unreadable_file_removed(self):
        # Final review M5: a file the redactor can't read is never left
        # behind unredacted: it is deleted (the run still succeeds).
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "vm-log.log"
            bad.write_text(f"client-key-data: {KEY_B64}\n")
            ok = Path(d) / "ok.txt"
            ok.write_text("fine\n")
            real = ra.open_text
            ra.open_text = lambda p, mode="r": (_ for _ in ()).throw(PermissionError(p)) if p == str(bad) and mode == "r" else real(p, mode)
            try:
                self.assertEqual(ra.main([d]), 0)
            finally:
                ra.open_text = real
            self.assertFalse(bad.exists(), "an unreadable file was kept unredacted")
            self.assertTrue(ok.exists())

    def test_undeletable_file_fails(self):
        # ... and when it can't be deleted either, the run fails (the
        # caller then removes the whole directory: nothing raw uploaded).
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "vm-log.log"
            bad.write_text("x\n")
            real_open, real_rm = ra.open_text, ra.remove
            ra.open_text = lambda p, mode="r": (_ for _ in ()).throw(PermissionError(p)) if mode == "r" else real_open(p, mode)
            ra.remove = lambda p: (_ for _ in ()).throw(PermissionError(p))
            try:
                self.assertNotEqual(ra.main([d]), 0)
            finally:
                ra.open_text, ra.remove = real_open, real_rm

    def test_marker_only_on_success(self):
        # The upload is gated on REDACTED.txt, written by --mark only when
        # every file was redacted (or removed).
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.log").write_text(f"token: {JWT}\n")
            self.assertEqual(ra.main(["--mark", d]), 0)
            self.assertTrue((Path(d) / "REDACTED.txt").exists())
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.log").write_text("x\n")
            real_open, real_rm = ra.open_text, ra.remove
            ra.open_text = lambda p, mode="r": (_ for _ in ()).throw(PermissionError(p)) if mode == "r" else real_open(p, mode)
            ra.remove = lambda p: (_ for _ in ()).throw(PermissionError(p))
            try:
                self.assertNotEqual(ra.main(["--mark", d]), 0)
            finally:
                ra.open_text, ra.remove = real_open, real_rm
            self.assertFalse((Path(d) / "REDACTED.txt").exists())

    def test_shell_redact_files_deletes_on_failure(self):
        # e2e-ha-vm-chaos.sh's redact_files: the redactor failing deletes
        # the directory it was given and fails (final review M5).
        import subprocess
        script = (HERE.parent / ".github" / "ci" / "e2e-ha-vm-chaos.sh").read_text()
        fn = script[script.index("redact_files() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        with tempfile.TemporaryDirectory() as d:
            ev = Path(d) / "final"
            ev.mkdir()
            (ev / "raw.log").write_text("x\n")
            stub = Path(d) / "py"
            stub.write_text("#!/bin/sh\nexit 3\n")
            stub.chmod(0o755)
            r = subprocess.run(["bash", "-c", fn + '\nredact_files --mark "$1"', "_", str(ev)],
                               env={"PATH": os.environ.get("PATH", ""), "E2E_PY": str(stub)}, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(ev.exists(), "raw evidence kept after a failed redaction")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
