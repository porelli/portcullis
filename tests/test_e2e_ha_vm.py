#!/usr/bin/env python3
"""Unit tests for tests/e2e/e2e_ha_vm.py's pure helpers (no VM, no cluster):
the writer log's one-history judgement (ha_vm_partition, power_off,
disk_kill), etcd member names (ha_vm_etcd_remove_member), the redaction of
setup links and join codes, the WireGuard route parse (ha_vm_nat_relay) and
the victim rotation's back-off wait. Run by CI unit-tests; stdlib only."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "e2e"))

_d = tempfile.mkdtemp()
os.chmod(_d, 0o700)
(Path(_d) / "inventory.json").write_text(json.dumps({
    "user": "ubuntu", "domain": "ha.example.test", "lan_cidr": "10.0.0.0/16",
    "vms": [{"vm": "vm1", "node": "node-1", "role": "first", "site": "main", "public": "192.0.2.1", "private": "10.0.0.1"},
            {"vm": "vm2", "node": "vm2", "role": "server", "site": "main", "public": "192.0.2.2", "private": "10.0.0.2"},
            {"vm": "vm3", "node": "vm3", "role": "server", "site": "main", "public": "192.0.2.3", "private": "10.0.0.3"},
            {"vm": "vm4", "node": "vm4", "role": "agent", "site": "edge", "public": "192.0.2.4", "private": "10.1.0.4"}]}))
os.environ["E2E_HA_VM_DIR"] = _d
os.environ.pop("E2E_SCENARIOS", None)
import e2e_ha_vm as m  # noqa: E402


class LogConsistent(unittest.TestCase):
    def test_one_history_passes(self):
        m.log_consistent([(1, 100, "a"), (2, 101, "a"), (3, 140, "b"), (4, 141, "b")])

    def test_gap_fails(self):
        with self.assertRaisesRegex(AssertionError, "one history"):
            m.log_consistent([(1, 100, "a"), (3, 140, "b")])

    def test_repeat_fails(self):  # a fork: two writers continued the same seq
        with self.assertRaisesRegex(AssertionError, "one history"):
            m.log_consistent([(1, 100, "a"), (2, 101, "a"), (2, 102, "b")])

    def test_old_writer_back_fails(self):
        with self.assertRaisesRegex(AssertionError, "wrote again"):
            m.log_consistent([(1, 100, "a"), (2, 140, "b"), (3, 141, "a")])

    def test_overlap_fails(self):  # two writers at once (b started before a's last line)
        with self.assertRaisesRegex(AssertionError, "overlap"):
            m.log_consistent([(1, 100, "a"), (2, 150, "a"), (3, 120, "b")])

    def test_must_start_at_one(self):
        with self.assertRaisesRegex(AssertionError, "starts at 5"):
            m.log_consistent([(5, 100, "a"), (6, 101, "a")])

    def test_empty_fails(self):
        with self.assertRaises(AssertionError):
            m.log_consistent([])


class EtcdMembers(unittest.TestCase):
    def test_member_of(self):
        members = ["node-1-1a2b3c", "vm2-4d5e6f", "vm3-2-aa11bb"]
        self.assertTrue(m.member_of("node-1", members))
        self.assertTrue(m.member_of("vm3-2", members))
        self.assertFalse(m.member_of("vm3", ["node-1-1a2b3c", "vm2-4d5e6f"]))
        # a prefix that isn't a name boundary doesn't count
        self.assertFalse(m.member_of("vm", members))


class Redact(unittest.TestCase):
    def test_links_and_codes(self):
        text = "see https://enroll.ha.example.test/invite/AbCdEf0123456789_-xyzAbCdEf0123456789_-xyzAB and pcj2.QUJDREVGR0hJSktMTU5PUFFSU1RVVldY"
        out = m.redact(text)
        self.assertNotIn("AbCdEf0123456789", out)
        self.assertNotIn("QUJDREVGR0hJSktM", out)
        self.assertIn("/invite/<redacted>", out)
        self.assertIn("<join code>", out)


class WgRoute(unittest.TestCase):
    def route(self, allowed: str, mesh: str) -> str:
        real = m.vm
        m.vm = lambda h, cmd, **kw: allowed
        try:
            return m.wg_route("vm4", mesh)
        finally:
            m.vm = real

    def test_direct(self):
        a = "keyA=\t10.215.0.1/32\nkeyB=\t10.215.0.2/32\nkeyC=\t10.215.0.3/32\n"
        self.assertEqual(self.route(a, "10.215.0.2"), "10.215.0.2")

    def test_through_the_gateway(self):
        a = "keyA=\t10.215.0.1/32 10.215.0.2/32 10.42.1.0/24\nkeyC=\t10.215.0.3/32\n"
        self.assertEqual(self.route(a, "10.215.0.2"), "10.215.0.1")

    def test_absent(self):
        self.assertEqual(self.route("keyA=\t10.215.0.1/32\n", "10.215.0.2"), "")


class FreshVictim(unittest.TestCase):
    def setUp(self):
        self.real = (m.storage_servers, m.time.sleep, m.note)
        self.slept = []
        m.storage_servers = lambda: ["node-1", "vm2", "vm3"]
        m.time.sleep = self.slept.append
        m.note = lambda _t: None
        m.last_cut.clear()

    def tearDown(self):
        m.storage_servers, m.time.sleep, m.note = self.real
        m.last_cut.clear()

    def test_never_vm1_and_least_recent(self):
        m.last_cut.update({"vm2": m.time.time() - 3600})
        self.assertEqual(m.fresh_victim(), "vm3")  # never cut beats long ago
        self.assertEqual(self.slept, [])

    def test_waits_out_the_backoff(self):
        now = m.time.time()
        m.last_cut.update({"vm2": now - 60, "vm3": now - 120})
        self.assertEqual(m.fresh_victim(), "vm3")
        self.assertEqual(len(self.slept), 1)
        self.assertGreater(self.slept[0], m.BACKOFF_S - 130)

    def test_no_wait_without_fencing(self):
        now = m.time.time()
        m.last_cut.update({"vm2": now - 60, "vm3": now - 120})
        self.assertEqual(m.fresh_victim(need_fence=False), "vm3")
        self.assertEqual(self.slept, [])



class ScenarioSelection(unittest.TestCase):
    """main() under E2E_SCENARIOS: every check() it names is defined (VM run 8
    died on a NameError, ha_vm_disk_full deleted by an edit, after the two
    drills before it), and each subset runs exactly its drills plus the ones
    their needs() pull in. main() runs with the cluster, the browser and
    check() stubbed: check() records what would run."""

    ALL = ["ha_vm_pebble_issue_sni", "ha_vm_db_upgrade", "ha_vm_same_site_reach", "ha_vm_partition", "ha_vm_snr_without_workers", "ha_vm_power_off",
           "ha_vm_pg_local_api", "ha_vm_pg_primary_crash", "ha_vm_disk_kill", "ha_vm_disk_full", "ha_vm_lose_small", "ha_vm_rolling_upgrade",
           "ha_vm_maintenance_nodeadm_node", "ha_vm_maintenance_reboot", "ha_vm_pg_primary_reboot", "ha_vm_sentinel_stale", "ha_vm_sessions_master_reboot", "ha_vm_sessions_replica_reboot",
           "ha_vm_relay_silent_pair", "ha_vm_site_uplink_down", "ha_vm_site_down", "ha_vm_nat_relay", "ha_vm_wan_no_flap", "ha_vm_front_door_node",
           "ha_vm_front_door_nodeadm_one_node", "ha_vm_cert_renew_leader_move", "ha_vm_interrupted_removal",
           "ha_vm_revoke_restarts", "ha_vm_etcd_remove_member", "ha_vm_cut_list_at_start",
           "ha_vm_hostcare_enable", "ha_vm_hostcare_node_off", "ha_vm_hostcare_reboot_one_at_a_time",
           "ha_vm_hostcare_install_host", "ha_vm_hostcare_disable"]
    PULLED = {"ha_vm_etcd_remove_member": {"ha_vm_revoke_restarts"}, "ha_vm_cut_list_at_start": {"ha_vm_revoke_restarts"},
              "ha_vm_hostcare_node_off": {"ha_vm_hostcare_enable"}, "ha_vm_hostcare_reboot_one_at_a_time": {"ha_vm_hostcare_enable"},
              "ha_vm_hostcare_install_host": {"ha_vm_hostcare_enable"}, "ha_vm_hostcare_disable": {"ha_vm_hostcare_enable"}}

    def run_main(self, subset, part=None):
        import contextlib
        import types
        ran = []
        old_part = os.environ.get(m.PART_ENV)
        if part is None:
            os.environ.pop(m.PART_ENV, None)
        else:
            os.environ[m.PART_ENV] = part
        saved = {k: getattr(m, k) for k in ("check", "_hub_secret", "retarget_api", "fixtures_ok", "helper_image")}
        saved_report = m.e2e_ha.report
        pw = types.ModuleType("playwright.sync_api")
        pw.sync_playwright = lambda: contextlib.nullcontext(object())
        mods = {"playwright": types.ModuleType("playwright"), "playwright.sync_api": pw}
        old_mods = {k: sys.modules.get(k) for k in mods}
        old_env = os.environ.get(m.scenarios.ENV)
        try:
            sys.modules.update(mods)
            if subset:
                os.environ[m.scenarios.ENV] = ",".join(subset)
            else:
                os.environ.pop(m.scenarios.ENV, None)
            m.scenarios._WANT = None

            def check(name, fn):
                self.assertTrue(callable(fn), name)
                key = name.split(":")[0]
                if key.startswith("ha_vm_"):
                    self.assertEqual(fn.__name__, key, f"check {key!r} runs {fn.__name__}")
                if not m.scenarios.skip(name) and not m.part_skip(name):  # check()'s own two gates
                    ran.append(key)
            m.check = check
            m._hub_secret = lambda: "x"
            m.retarget_api = lambda *a, **k: None
            m.fixtures_ok = lambda: None
            m.helper_image = lambda: "img@sha256:" + "0" * 64
            m.e2e_ha.report = lambda: 0
            with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
                self.assertEqual(m.main(), 0)
        finally:
            for k, v in saved.items():
                setattr(m, k, v)
            m.e2e_ha.report = saved_report
            for k, v in old_mods.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
            if old_env is None:
                os.environ.pop(m.scenarios.ENV, None)
            else:
                os.environ[m.scenarios.ENV] = old_env
            if old_part is None:
                os.environ.pop(m.PART_ENV, None)
            else:
                os.environ[m.PART_ENV] = old_part
            m.scenarios._WANT = None
        return ran

    def expect(self, subset):
        want = set(subset)
        for s in subset:
            want |= self.PULLED.get(s, set())
        return ["admin signs in (a setup link, a virtual passkey) through a main ingress node"] + [n for n in self.ALL if n in want]

    def test_all(self):
        self.assertEqual(self.run_main([]), ["admin signs in (a setup link, a virtual passkey) through a main ingress node"] + self.ALL)

    def test_each_single(self):
        for n in self.ALL:
            with self.subTest(n):
                self.assertEqual(self.run_main([n]), self.expect([n]))

    SETUP = "admin signs in (a setup link, a virtual passkey) through a main ingress node"

    def test_parts(self):
        # Ruling R39: two ci.yml steps, E2E_HA_VM_PART drills | hostcare.
        hc = [n for n in self.ALL if n.startswith("ha_vm_hostcare_")]
        drills = [n for n in self.ALL if not n.startswith("ha_vm_hostcare_")]
        self.assertEqual(len(hc), 5)
        self.assertEqual(self.run_main([], part="drills"), [self.SETUP] + drills)
        self.assertEqual(self.run_main([], part="hostcare"), [self.SETUP] + hc)
        self.assertEqual(self.run_main(["ha_vm_partition", "ha_vm_hostcare_disable"], part="drills"), [self.SETUP, "ha_vm_partition"])
        self.assertEqual(self.run_main(["ha_vm_partition", "ha_vm_hostcare_disable"], part="hostcare"),
                         [self.SETUP, "ha_vm_hostcare_enable", "ha_vm_hostcare_disable"])
        # The host-care step with none of them selected: nothing at all, not
        # even the setup sign-in (exit 0).
        self.assertEqual(self.run_main(["ha_vm_partition"], part="hostcare"), [])
        # The drills step with only host care selected: the setup alone.
        self.assertEqual(self.run_main(["ha_vm_hostcare_node_off"], part="drills"), [self.SETUP])

    def test_check_gates_the_part(self):
        # The stub above mirrors check()'s gates: the real one must have both.
        import inspect
        src = inspect.getsource(m.check)
        self.assertIn("if scenarios.skip(name) or scenarios.stopped(name):", src)
        self.assertIn("if part_skip(name):", src)

    def test_bad_part_refused(self):
        os.environ[m.PART_ENV] = "all"
        try:
            with mock.patch("sys.stderr"), self.assertRaises(SystemExit) as cm:
                m.run_part()
            self.assertEqual(cm.exception.code, 2)
        finally:
            os.environ.pop(m.PART_ENV, None)

    def test_run_8_subset_and_prefixes(self):
        six = ["ha_vm_power_off", "ha_vm_disk_kill", "ha_vm_front_door_nodeadm_one_node",
               "ha_vm_interrupted_removal", "ha_vm_revoke_restarts", "ha_vm_etcd_remove_member"]
        for k in range(1, len(six) + 1):
            with self.subTest(k=k):
                self.assertEqual(self.run_main(six[:k]), self.expect(six[:k]))


class SessionsTarget(unittest.TestCase):
    """HA follow-ups 3, item A: the reboot drills take the Valkey pod in the
    role asked, never on the operator's node (vm1): a Sentinel failover
    swaps the roles first when that pod is there."""
    NODES = {"sessions-0": "node-1", "sessions-1": "vm2"}

    def test_master_off_vm1(self):
        self.assertEqual(m.sessions_target("master", "sessions-1", self.NODES, "node-1"), ("sessions-1", "vm2", False))

    def test_master_on_vm1_swaps(self):
        self.assertEqual(m.sessions_target("master", "sessions-0", self.NODES, "node-1"), ("sessions-0", "node-1", True))

    def test_replica(self):
        self.assertEqual(m.sessions_target("replica", "sessions-0", self.NODES, "node-1"), ("sessions-1", "vm2", False))
        self.assertEqual(m.sessions_target("replica", "sessions-1", self.NODES, "node-1"), ("sessions-0", "node-1", True))


class PlannedEndpoint(unittest.TestCase):
    """Item B's drill reads each main node's stored plan: the peer whose
    allowed IPs are exactly the joiner's /32 (a gateway carrying it too
    isn't it)."""
    PLAN = {"peers": [{"id": "vm2", "endpoint": "10.0.0.2:51830", "allowed_ips": ["10.215.0.2/32", "10.215.0.4/32"]},
                      {"id": "vm4-2", "endpoint": "198.51.100.4:51830", "allowed_ips": ["10.215.0.4/32"]}]}

    def test_direct_peer(self):
        self.assertEqual(m.planned_endpoint(self.PLAN, "10.215.0.4"), "198.51.100.4:51830")

    def test_none(self):
        self.assertEqual(m.planned_endpoint({"peers": [{"id": "x", "endpoint": None, "allowed_ips": ["10.215.0.4/32"]}]}, "10.215.0.4"), "")
        self.assertEqual(m.planned_endpoint({"peers": []}, "10.215.0.4"), "")
        self.assertEqual(m.planned_endpoint({}, "10.215.0.4"), "")


class PacedLoop(unittest.TestCase):
    """The reboot drills pace their 60 sign-ins (one per 3 s) so the loop
    spans the shutdown, the failover and the boot."""

    def test_paced(self):
        calls = []

        class S:
            page = type("P", (), {"url": "https://x/"})()

            def signin(self):
                calls.append(time.time())
                return True
        with mock.patch.object(m.time, "sleep", lambda d: calls.append(("sleep", round(d, 1)))):
            self.assertEqual(m.signin_loop(S(), 3, [], pace=3), 0)
        sleeps = [c[1] for c in calls if isinstance(c, tuple)]
        self.assertEqual(len(sleeps), 3)
        self.assertTrue(all(2.5 <= d <= 3 for d in sleeps), sleeps)


class SshLost(unittest.TestCase):
    """vm(): ssh's own exit 255 is named a lost connection with what a fresh
    connection sees (VM run 10's bare "exit 255"); a command's failure keeps
    its own message; ssh_ready fails named when the host never answers."""

    def fake(self, body):
        d = tempfile.mkdtemp()
        f = Path(d) / "ssh"
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o700)
        return [str(f)]

    def test_255_named(self):
        old = m.SSH
        try:
            m.SSH = self.fake('case "$*" in *boot_id*) echo "abcdef1234"; exit 0;; esac; exit 255')
            with self.assertRaisesRegex(AssertionError, r"lost SSH to vm4 \(exit 255.*answers \(boot abcdef12\)"):
                m.vm("vm4", "true")
        finally:
            m.SSH = old

    def test_command_failure_kept(self):
        old = m.SSH
        try:
            m.SSH = self.fake('echo "no such unit" >&2; exit 5')
            with self.assertRaisesRegex(AssertionError, r"vm4: exit 5: no such unit"):
                m.vm("vm4", "systemctl restart x")
        finally:
            m.SSH = old

    def test_timeout_named(self):  # VM run 12: a raw TimeoutExpired from a rebooting host
        old = m.SSH
        try:
            m.SSH = self.fake('case "$*" in *boot_id*) echo "abcdef1234"; exit 0;; esac; sleep 5')
            self.assertEqual(m.vm("vm2", "cat x", check=False, timeout=1), "")
            with self.assertRaisesRegex(AssertionError, r"ssh vm2 timed out after 1 s: a fresh connection answers"):
                m.vm("vm2", "cat x", timeout=1)
        finally:
            m.SSH = old

    def test_ready_times_out(self):
        old = m.SSH
        try:
            m.SSH = self.fake('echo "Connection timed out" >&2; exit 255')
            with self.assertRaisesRegex(AssertionError, r"vm4 doesn't answer SSH before its join .*fails \(exit 255: Connection timed out\)"):
                m.ssh_ready("vm4", "its join", timeout=0)
        finally:
            m.SSH = old


class TokenPassword(unittest.TestCase):
    """The k3s secure token's basic-auth password (VM run 11 sent the whole
    token: 401 before and after a rotation)."""

    def test_secure(self):
        self.assertEqual(m.token_password("K10" + "a" * 64 + "::server:s3cr3t\n"), "s3cr3t")

    def test_refused(self):
        for bad in ("s3cr3t", "K10abc::node:x", "K10abc::server:", "X10abc::server:x"):
            with self.subTest(bad), self.assertRaisesRegex(AssertionError, "isn't a k3s secure token"):
                m.token_password(bad)


class PendingWhy(unittest.TestCase):
    """A core pod not running, named with its cause (VM run 13)."""

    def test_gone_local_volume(self):
        p = {"metadata": {"name": "vault-2"}, "status": {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False",
             "message": "0/2 nodes are available: 2 node(s) didn't match PersistentVolume's node affinity."}]}}
        # Never "gone" (VM run 46578880082: the server was live, the spread
        # refused a second member there): the scheduler's own reason.
        self.assertEqual(m.pending_why(p), "vault-2 (Pending: its local volume's server can't take it: 0/2 nodes are available: 2 node(s) didn't match PersistentVolume's node affinity.)")

    def test_other(self):
        p = {"metadata": {"name": "x-1"}, "status": {"phase": "Failed", "conditions": []}}
        self.assertEqual(m.pending_why(p), "x-1 (Failed)")

class JournalSince(unittest.TestCase):
    """no_fatal_since's window: since_min back, never before the host's
    wipe (VM run 46541152232: a re-joined server read its revoked
    identity's fatal line)."""

    def test_floor_wins_when_later(self):
        self.assertEqual(m.journal_since(10_000, 3, 9_950), 9_950)

    def test_window_when_no_floor(self):
        self.assertEqual(m.journal_since(10_000, 3, None), 9_820)
        self.assertEqual(m.journal_since(10_000, 3, 1_000), 9_820)

    def test_only_the_wiped_host_is_floored(self):
        # no_fatal_since through its own calls: the wiped vm3 starts at its
        # floor, a survivor (vm2, never wiped) keeps its full window.
        seen = []

        def fake_vm(h, command, **kw):
            if command.startswith("date"):
                return "10000\n"
            seen.append((h, command))
            return ""
        orig_vm, orig_floor = m.vm, dict(m.JOURNAL_FLOOR)
        try:
            m.vm = fake_vm
            m.JOURNAL_FLOOR.clear()
            m.JOURNAL_FLOOR["vm3"] = 9_950
            m.no_fatal_since("vm3")
            m.no_fatal_since("vm2")
            m.no_fatal_since("vm2", 15)
        finally:
            m.vm = orig_vm
            m.JOURNAL_FLOOR.clear()
            m.JOURNAL_FLOOR.update(orig_floor)
        self.assertIn("--since '@9950'", seen[0][1])
        self.assertIn("--since '@9820'", seen[1][1])
        self.assertIn("--since '@9100'", seen[2][1])

    def test_wipe_floors_only_its_host(self):
        src = (HERE / "e2e" / "e2e_ha_vm.py").read_text()
        self.assertEqual(src.count("JOURNAL_FLOOR["), 1)
        self.assertIn("JOURNAL_FLOOR[vmn] = ", src)


class Mask(unittest.TestCase):
    """mask(): every printed line is one ::add-mask:: command (a multi-line
    print's later lines are plain output: VM runs 46194242002 / 46479942802
    showed a kubeconfig's client-key-data), each line and each key's value
    masked."""
    KC = ("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: Q0FDRVJUREFUQQ==\n"
          "    server: https://127.0.0.1:6443\n  name: portcullis\nusers:\n- name: portcullis\n  user:\n"
          "    client-certificate-data: Q0VSVERBVEFDRVJU\n    client-key-data: S0VZREFUQUtFWURBVEFLRVk=\n")

    def masked(self, *values):
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            m.mask(*values)
        return out.getvalue().splitlines()

    def test_every_line_is_a_command(self):
        lines = self.masked(self.KC)
        self.assertTrue(lines)
        for ln in lines:
            self.assertTrue(ln.startswith("::add-mask::"), ln)

    def test_key_values_masked(self):
        got = {ln[len("::add-mask::"):] for ln in self.masked(self.KC)}
        for v in ("S0VZREFUQUtFWURBVEFLRVk=", "client-key-data: S0VZREFUQUtFWURBVEFLRVk=", "Q0VSVERBVEFDRVJU", "Q0FDRVJUREFUQQ=="):
            self.assertIn(v, got)

    def test_single_line_value(self):
        self.assertEqual(self.masked("  tok3n-value \n"), ["::add-mask::tok3n-value"])


class CheckFailFast(unittest.TestCase):
    """check() with E2E_FAIL_FAST (ci.yml's fail_fast, the keep iteration
    mode): the first failed scenario still gets its settle, then every
    later check is skipped (its function and settle never run); off, every
    scenario runs. A failed settle stops the run too."""

    def setUp(self):
        self.calls = []
        m.scenarios._STOPPED = None
        self.addCleanup(setattr, m.scenarios, "_STOPPED", None)
        self.addCleanup(os.environ.pop, "E2E_FAIL_FAST", None)
        self.settle_fails = False

        def settle(*a, **k):
            self.calls.append("settle")
            if self.settle_fails:
                self.settle_fails = False
                raise AssertionError("not settled")
        patches = [mock.patch.object(m, "settle", settle), mock.patch.object(m, "results", []),
                   mock.patch("builtins.print"), mock.patch("traceback.print_exc")]
        patches += [mock.patch.object(m, n, lambda *a, **k: None) for n in ("failure_snapshot", "retarget_api")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def fn(self, tag, ok=True):
        def f():
            self.calls.append(tag)
            assert ok, f"{tag} broke"
        return f

    def run_three(self):
        m.check("a_first: passes", self.fn("a"))
        m.check("b_second: fails", self.fn("b", ok=False))
        m.check("c_third: after the failure", self.fn("c"))
        return [(n.split(":")[0], ok) for n, ok, _ in m.results]

    def test_on_stops_after_the_failure_and_its_settle(self):
        os.environ["E2E_FAIL_FAST"] = "true"
        self.assertEqual(self.run_three(), [("a_first", True), ("b_second", False)])
        self.assertEqual(self.calls, ["a", "settle", "b", "settle"])

    def test_off_runs_everything(self):
        os.environ["E2E_FAIL_FAST"] = "false"
        self.assertEqual(self.run_three(), [("a_first", True), ("b_second", False), ("c_third", True)])
        self.assertEqual(self.calls, ["a", "settle", "b", "settle", "c", "settle"])

    def test_a_failed_settle_stops_too(self):
        os.environ["E2E_FAIL_FAST"] = "1"
        self.settle_fails = True
        m.check("a_first: passes, its settle doesn't", self.fn("a"))
        m.check("b_second: skipped", self.fn("b"))
        self.assertEqual(self.calls, ["a", "settle"])
        # R36-17: the drill whose settle failed fails itself (one result,
        # naming the settle), so a cascade fails where it started.
        self.assertEqual([(n.split(":")[0], ok) for n, ok, _ in m.results], [("a_first", False)])
        self.assertIn("didn't settle", m.results[0][2])

    def test_a_failed_settle_takes_the_failure_snapshot(self):
        os.environ["E2E_FAIL_FAST"] = "false"
        self.settle_fails = True
        snaps = []
        with mock.patch.object(m, "failure_snapshot", lambda name: snaps.append(name)):
            m.check("a_first: passes, its settle doesn't", self.fn("a"))
        self.assertEqual(len(snaps), 1)
        self.assertIn("settle", snaps[0])



class WriteSettled(unittest.TestCase):
    """Task 36 ruling R36-13: settled.json only when the run's final settle
    passed; a failed or missing one removes an earlier run's."""

    def test_written_only_on_a_passed_settle(self):
        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "settled.json")
        m.write_settled(d, True, "abc")
        with open(p) as f:
            self.assertEqual(json.load(f), {"commit": "abc"})
        m.write_settled(d, False, "abc")
        self.assertFalse(os.path.exists(p))
        m.write_settled(d, True, "abc")
        m.write_settled(d, None, "")
        self.assertFalse(os.path.exists(p))



def _node(name, site="main", ready=True, taints=None, unschedulable=False, cls=None):
    labels = {"portcullis.io/site": site, "kubernetes.io/hostname": name}
    if cls:
        labels["portcullis.io/class"] = cls
    return {"metadata": {"name": name, "labels": labels},
            "spec": {"taints": taints or [], "unschedulable": unschedulable},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}


def _workload(name, replicas, kind="StatefulSet", affinity=None, tolerations=None):
    t = {"metadata": {"labels": {"portcullis.io/component": name}}, "spec": {"containers": [{"name": "c"}]}}
    if affinity is not None:
        t["spec"]["affinity"] = affinity
    if tolerations is not None:
        t["spec"]["tolerations"] = tolerations
    return {"kind": kind, "metadata": {"name": name},
            "spec": {"replicas": replicas, "selector": {"matchLabels": {"portcullis.io/component": name}}, "template": t}}


def _pods(name, nodes):
    return [{"metadata": {"name": f"{name}-{i}", "labels": {"portcullis.io/component": name}},
             "spec": {"nodeName": n}, "status": {"phase": "Running"}} for i, n in enumerate(nodes)]


MAIN = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
    {"matchExpressions": [{"key": "portcullis.io/site", "operator": "In", "values": ["main"]}]}]}}}
SMALL = {"key": "portcullis.io/class", "value": "small", "effect": "NoSchedule"}


class Placement(unittest.TestCase):
    """settle()'s placement check (core Task 36 ruling R36-15): no core
    workload has more than ceil(replicas / eligible nodes) pods on one node;
    the error names the workload and the node."""
    NODES = [_node("node-1"), _node("vm2"), _node("vm3"), _node("vm4", site="edge")]

    def test_spread_passes(self):
        self.assertEqual(m.placement_problems([_workload("keycloak", 3, affinity=MAIN)], _pods("keycloak", ["node-1", "vm2", "vm3"]), self.NODES), [])

    def test_packed_fails_naming_the_node(self):  # VM run 47078922967: 2 of 3 on vm3
        got = m.placement_problems([_workload("keycloak", 3, affinity=MAIN)], _pods("keycloak", ["node-1", "vm3", "vm3"]), self.NODES)
        self.assertEqual(len(got), 1)
        self.assertIn("keycloak", got[0])
        self.assertIn("vm3", got[0])
        self.assertIn("2 of 3", got[0])

    def test_two_replicas_on_three_nodes(self):  # ceil(2/3) = 1
        self.assertEqual(m.placement_problems([_workload("forward-auth", 2, affinity=MAIN)], _pods("forward-auth", ["vm2", "vm2"]), self.NODES)[0].count("on node vm2"), 1)
        self.assertEqual(m.placement_problems([_workload("forward-auth", 2, affinity=MAIN)], _pods("forward-auth", ["vm2", "vm3"]), self.NODES), [])

    def test_site_pin_counts_only_main(self):  # vm4 at edge isn't eligible: ceil(4/3) = 2
        self.assertEqual(m.placement_problems([_workload("x", 4, affinity=MAIN)], _pods("x", ["node-1", "node-1", "vm2", "vm3"]), self.NODES), [])
        # Without the pin, vm4 counts: ceil(4/4) = 1.
        self.assertTrue(m.placement_problems([_workload("x", 4)], _pods("x", ["node-1", "node-1", "vm2", "vm3"]), self.NODES))

    def test_untolerated_taint_not_eligible(self):
        nodes = [_node("node-1"), _node("vm2"), _node("vm3", taints=[SMALL], cls="small")]
        self.assertEqual(m.placement_problems([_workload("keycloak", 3, affinity=MAIN)], _pods("keycloak", ["node-1", "node-1", "vm2"]), nodes), [])
        tol = [{"key": "portcullis.io/class", "operator": "Equal", "value": "small", "effect": "NoSchedule"}]
        self.assertTrue(m.placement_problems([_workload("sentinel", 3, affinity=MAIN, tolerations=tol)], _pods("sentinel", ["node-1", "node-1", "vm2"]), nodes))

    def test_not_ready_or_cordoned_not_eligible(self):
        nodes = [_node("node-1"), _node("vm2"), _node("vm3", ready=False)]
        self.assertEqual(m.placement_problems([_workload("k", 3, affinity=MAIN)], _pods("k", ["node-1", "node-1", "vm2"]), nodes), [])
        nodes = [_node("node-1"), _node("vm2"), _node("vm3", unschedulable=True)]
        self.assertEqual(m.placement_problems([_workload("k", 3, affinity=MAIN)], _pods("k", ["node-1", "node-1", "vm2"]), nodes), [])

    def test_notin_and_one_replica(self):
        aff = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "portcullis.io/site", "operator": "In", "values": ["main"]},
                                  {"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]}]}]}}}
        nodes = [_node("node-1"), _node("vm2"), _node("vm3", cls="small")]
        self.assertEqual(m.placement_problems([_workload("lldap", 2, kind="Deployment", affinity=aff)], _pods("lldap", ["node-1", "vm2"]), nodes), [])
        self.assertTrue(m.placement_problems([_workload("lldap", 2, kind="Deployment", affinity=aff)], _pods("lldap", ["vm2", "vm2"]), nodes))
        self.assertEqual(m.placement_problems([_workload("hub", 1, kind="Deployment")], _pods("hub", ["vm2"]), nodes), [])

    def test_terminating_and_finished_pods_ignored(self):
        pods = _pods("k", ["node-1", "vm3", "vm3"])
        pods[2]["metadata"]["deletionTimestamp"] = "2026-12-03T00:00:00Z"
        self.assertEqual(m.placement_problems([_workload("k", 3, affinity=MAIN)], pods, self.NODES), [])
        pods[2] = dict(pods[2], metadata={"name": "k-2", "labels": {"portcullis.io/component": "k"}}, status={"phase": "Succeeded"})
        self.assertEqual(m.placement_problems([_workload("k", 3, affinity=MAIN)], pods, self.NODES), [])




class LonghornProblems(unittest.TestCase):
    """R36-17: settle()'s Longhorn check fails on any degraded or faulted
    volume, attached or detached (a detached faulted volume is the one a
    pod can't start on: VM run 47215407597, the Hub's hub-state-r)."""

    def vol(self, name, state, robustness):
        return {"metadata": {"name": name}, "status": {"state": state, "robustness": robustness}}

    def test_healthy_and_idle_pass(self):
        self.assertEqual(m.longhorn_problems([self.vol("a", "attached", "healthy"), self.vol("b", "detached", "unknown")]), [])

    def test_faulted_detached_fails(self):
        self.assertEqual(m.longhorn_problems([self.vol("h", "detached", "faulted")]), ["h: detached, faulted"])

    def test_degraded_attached_fails(self):
        self.assertEqual(m.longhorn_problems([self.vol("d", "attached", "degraded")]), ["d: attached, degraded"])

    def test_attached_unknown_fails(self):
        self.assertEqual(m.longhorn_problems([self.vol("u", "attached", "unknown")]), ["u: attached, unknown"])


class CrashloopingPG(unittest.TestCase):
    """R36-19: settle() runs ha repair-replicas, as an operator following
    the runbook would, for a CNPG replica crash-looping 5+ times; never for
    the primary (current or target) or a pod restarted fewer times."""

    def pod(self, name, restarts, reason="CrashLoopBackOff"):
        return {"metadata": {"name": name}, "status": {"containerStatuses": [
            {"name": "postgres", "restartCount": restarts, "state": {"waiting": {"reason": reason}}}]}}

    def cl(self, primary="pg-1", target=None):
        return {"status": {"currentPrimary": primary, "targetPrimary": target or primary}}

    def test_replica_crashlooping(self):
        self.assertEqual(m.crashlooping_pg([self.pod("pg-1", 0, ""), self.pod("pg-2", 9)], self.cl()), ["pg-2"])

    def test_primary_or_target_never(self):
        self.assertEqual(m.crashlooping_pg([self.pod("pg-2", 9)], self.cl("pg-2")), [])
        self.assertEqual(m.crashlooping_pg([self.pod("pg-2", 9)], self.cl("pg-1", "pg-2")), [])

    def test_few_restarts_or_running(self):
        self.assertEqual(m.crashlooping_pg([self.pod("pg-2", 2), self.pod("pg-3", 9, "")], self.cl()), [])


class UnhealthyCorePods(unittest.TestCase):
    """R36-21: cluster health reads a CronJob's runs only through its last
    schedule's outcome, never its old pods; every other core pod must be
    Running or Succeeded."""

    def pod(self, name, phase, job=None):
        md = {"name": name}
        if job:
            md["ownerReferences"] = [{"kind": "Job", "name": job}]
        return {"metadata": md, "status": {"phase": phase}}

    def test_cronjob_pods_never_count(self):
        pods = [self.pod("descheduler-29-a", "Failed", "descheduler-29"), self.pod("keycloak-0", "Running"), self.pod("lldap-schema-x", "Succeeded")]
        self.assertEqual(m.unhealthy_core_pods(pods, ["descheduler"]), [])

    def test_anything_else_failed_or_pending_counts(self):
        bad = m.unhealthy_core_pods([self.pod("hub-x", "Failed"), self.pod("vault-2", "Pending"),
                                     self.pod("x-job-1", "Failed", "x-job"), self.pod("descheduler-1", "Failed")], ["descheduler"])
        self.assertEqual([p["metadata"]["name"] for p in bad], ["hub-x", "vault-2", "x-job-1", "descheduler-1"])

    def test_node_shutdown_leftover_never_counts(self):
        """A pod the kubelet's graceful node shutdown ended (a reboot, R4-PG)
        stays Failed until garbage-collected; its ReplicaSet has replaced it
        (final run 48065317914: lldap's on vm2). Only that shape: a Failed
        pod for any other reason, or without a controller, still counts."""
        def shut(name, owner="ReplicaSet", reason="Terminated", msg="Pod was terminated in response to imminent node shutdown."):
            p = self.pod(name, "Failed")
            if owner:
                p["metadata"]["ownerReferences"] = [{"kind": owner, "name": name.rsplit("-", 1)[0]}]
            p["status"].update({"reason": reason, "message": msg})
            return p
        pods = [shut("lldap-65c-rnp4t"), shut("lldap-65c-ab12", reason="NodeShutdown", msg="Pod was rejected as the node is shutting down."),
                shut("hub-x", owner=None), shut("vault-2", owner="StatefulSet", reason="Error", msg="crashed"),
                shut("gate-1", owner="ReplicaSet", reason="Evicted", msg="The node was low on resource: memory.")]
        self.assertEqual([p["metadata"]["name"] for p in m.unhealthy_core_pods(pods, [])], ["hub-x", "vault-2", "gate-1"])

    def cj(self, sched=None, ok=None, active=None):
        st = {}
        if sched:
            st["lastScheduleTime"] = sched
        if ok:
            st["lastSuccessfulTime"] = ok
        if active:
            st["active"] = active
        return {"metadata": {"name": "descheduler"}, "status": st}

    def test_cronjob_outcome(self):
        self.assertEqual(m.cronjob_problems([self.cj()]), [])  # never ran yet
        self.assertEqual(m.cronjob_problems([self.cj("2026-12-04T10:03:00Z", "2026-12-04T10:03:20Z")]), [])
        self.assertEqual(m.cronjob_problems([self.cj("2026-12-04T10:06:00Z", "2026-12-04T10:03:20Z", [{"name": "descheduler-1"}])]), [])  # running
        got = m.cronjob_problems([self.cj("2026-12-04T10:06:00Z", "2026-12-04T10:03:20Z")])
        self.assertTrue(got and "descheduler" in got[0] and "10:06:00" in got[0])
        self.assertTrue(m.cronjob_problems([self.cj("2026-12-04T10:06:00Z")]))  # never succeeded


class RebuildRoom(unittest.TestCase):
    """ha_vm_disk_kill (R36-18: 3 replicas on the 3 storage servers): the
    killed disk's copy can be rebuilt elsewhere only on a storage node that
    holds none of the volume's copies; with none, the volume must stay
    serving, degraded, on the others, and be whole again once the disk is
    back (settle)."""

    def test_no_room_with_one_copy_per_server(self):
        self.assertEqual(m.rebuild_room(["node-1", "vm2", "vm3"], ["node-1", "vm2", "vm3"], "vm3"), [])

    def test_room_on_a_fourth_storage_node(self):
        self.assertEqual(m.rebuild_room(["node-1", "vm2", "vm3", "vm5"], ["node-1", "vm2", "vm3"], "vm3"), ["vm5"])

    def test_two_copies_leave_room(self):
        self.assertEqual(m.rebuild_room(["node-1", "vm2", "vm3"], ["vm2", "vm3"], "vm3"), ["node-1"])


class RevokeStuckSplit(unittest.TestCase):
    """HA follow-ups 6 (VM run 47818025633): after a server's revoke a CNPG
    standby crash-looping after a failed recovery on its own live node is
    repair-replicas' to re-clone, never a "stuck elsewhere" failure; any
    other entry off the revoked server still is."""

    def test_split(self):
        gone = {"set": "vault", "pod": "vault-1", "node": "vm3"}
        pg_gone = {"set": "postgres", "kind": "cnpg", "pod": "pg-3", "node": "vm3"}
        rc = {"set": "postgres", "kind": "cnpg", "reason": "crashloop", "pod": "pg-2", "node": "vm2",
              "recovery_failed": True, "own_live_node": True}
        self.assertEqual(m.revoke_stuck_split([gone, pg_gone, rc], "vm3"), ([gone, pg_gone], [rc], []))

    def test_not_a_failed_recovery_or_not_its_node_is_other(self):
        for k, v in (("recovery_failed", False), ("own_live_node", False), ("reason", None)):
            x = {"set": "postgres", "kind": "cnpg", "reason": "crashloop", "pod": "pg-2", "node": "vm2",
                 "recovery_failed": True, "own_live_node": True}
            x[k] = v
            self.assertEqual(m.revoke_stuck_split([x], "vm3"), ([], [], [x]), k)

    def test_a_member_elsewhere_is_other(self):
        x = {"set": "group-gate", "pod": "group-gate-1", "node": "vm2"}
        self.assertEqual(m.revoke_stuck_split([x], "vm3"), ([], [], [x]))


class PlaceKeepsThePrimary(unittest.TestCase):
    """HA follow-ups 6: place() never cordons (CNPG switches its primary off
    a cordoned node onto the one about to be cut) and, when the primary is
    on the target, switches it first to a Ready replica on another node."""

    def pod(self, name, node, rdy=True):
        return {"metadata": {"name": name}, "spec": {"nodeName": node},
                "status": {"phase": "Running", "containerStatuses": [{"name": "postgres", "ready": rdy}]}}

    def cl(self, prim):
        return {"status": {"currentPrimary": prim, "targetPrimary": prim}}

    def test_primary_elsewhere_no_switch(self):
        ps = [self.pod("pg-1", "node-1"), self.pod("pg-2", "vm2"), self.pod("pg-3", "vm3")]
        self.assertIsNone(m.pg_switch_candidate(ps, self.cl("pg-1"), "vm2"))

    def test_primary_on_target_a_ready_replica_elsewhere(self):
        ps = [self.pod("pg-1", "node-1", rdy=False), self.pod("pg-2", "vm2"), self.pod("pg-3", "vm3")]
        self.assertEqual(m.pg_switch_candidate(ps, self.cl("pg-2"), "vm2"), "pg-3")

    def test_none_ready_elsewhere(self):
        ps = [self.pod("pg-1", "node-1", rdy=False), self.pod("pg-2", "vm2")]
        self.assertEqual(m.pg_switch_candidate(ps, self.cl("pg-2"), "vm2"), "")

    def test_place_never_cordons(self):
        import inspect
        src = inspect.getsource(m.place)
        self.assertNotIn('"cordon"', src)
        self.assertIn("pg_primary_off(target)", src)
        self.assertIn("PLACING_TAINT", src)
        self.assertNotIn("node.kubernetes.io/unschedulable", m.PLACING_TAINT)

    def test_place_taints_switches_first_and_untaints(self):
        calls = []
        with mock.patch.object(m, "K", lambda *a, **k: calls.append(a) or ""), \
                mock.patch.object(m, "pg_primary_off", lambda t: calls.append(("pg_primary_off", t))), \
                mock.patch.object(m, "singleton", side_effect=[self.pod("fd", "node-1"), self.pod("fd", "vm2")]), \
                mock.patch.object(m, "wait_for", lambda what, fn, *a, **k: fn()), \
                mock.patch.object(m, "SERVERS", ["node-1", "vm2", "vm3"]):
            m.place("vm2", ["frontdoor"])
        self.assertEqual(calls[0], ("pg_primary_off", "vm2"))
        taints = [c for c in calls if c[:1] == ("taint",)]
        self.assertEqual([c[2] for c in taints], ["node-1", "vm3", "node-1", "vm3"])
        self.assertTrue(all(c[3].startswith(m.PLACING_TAINT) for c in taints))
        self.assertFalse(any(c[:1] == ("cordon",) for c in calls))


class RelayDrillHelpers(unittest.TestCase):
    """HA follow-ups 7: the relay-B drill's path cut (its own tagged rules
    only, both ends, both directions; all of them removed after)."""

    def test_wg_endpoint_ip(self):
        out = "AAA=\t198.51.100.7:51830\nBBB=\t(none)\n"
        with mock.patch.object(m, "vm", return_value=out):
            self.assertEqual(m.wg_endpoint_ip("vm4", "AAA="), "198.51.100.7")
            self.assertEqual(m.wg_endpoint_ip("vm4", "BBB="), "")
            self.assertEqual(m.wg_endpoint_ip("vm4", "CCC="), "")

    def test_silence_pair(self):
        cmds = []
        rules = {"vm2": [], "vm4": []}

        def fake_vm(h, cmd, **kw):
            cmds.append((h, cmd))
            if cmd.startswith("sudo iptables -I "):
                rules[h].append("-A " + cmd[len("sudo iptables -I "):])
            elif cmd.startswith("sudo iptables -D "):
                rules[h].remove("-A " + cmd[len("sudo iptables -D "):])
            elif "grep -c" in cmd:
                return str(len(rules[h]))
            elif "iptables -S" in cmd:  # the grep: only the drill's own rules
                return "\n".join(r for r in rules[h] if m.RELAY_TAG in r)
            return ""
        vms = {"vm2": {"public": "198.51.100.2", "private": "10.0.0.2"}, "vm4": {"public": "198.51.100.4", "private": "10.0.0.4"}}
        with mock.patch.object(m, "vm", side_effect=fake_vm), mock.patch.object(m, "VMS", vms), \
                mock.patch.object(m, "mesh_pub", side_effect=lambda h: h.upper()), \
                mock.patch.object(m, "wg_endpoint_ip", side_effect=lambda h, pub: {"vm2": "203.0.113.4", "vm4": "203.0.113.2"}[h]):
            m.silence_pair("vm2", "vm4", True)
            for h, ips in (("vm2", ["10.0.0.4", "198.51.100.4", "203.0.113.4"]), ("vm4", ["10.0.0.2", "198.51.100.2", "203.0.113.2"])):
                for ip in ips:
                    for rule in (f"-A INPUT -p udp -s {ip} --sport 51830 -m comment --comment {m.RELAY_TAG} -j DROP",
                                 f"-A OUTPUT -p udp -d {ip} --dport 51830 -m comment --comment {m.RELAY_TAG} -j DROP"):
                        self.assertIn(rule, rules[h])
                self.assertEqual(len(rules[h]), 2 * len(ips))
            m.silence_pair("vm2", "vm4", False)
            self.assertEqual(rules, {"vm2": [], "vm4": []})


class HostCareHelpers(unittest.TestCase):
    """plan 05 Task 7: the host-care scenarios' pure helpers."""

    def whole(self):
        return {"ha": True, "enable": {"done": [{"step": "install"}, {"step": "status"}]},
                "hub": {"checklist": [{"id": "a", "ok": True}],
                        "quorum": {"etcd": {"voters": 3, "healthy": 3}, "vault": {"voters": 3, "healthy": 3}},
                        "nodes": [{"name": f"n{i}", "ready": True} for i in range(4)]}}

    def test_ha_status_whole(self):
        self.assertEqual(m.ha_status_whole(self.whole()), [])
        d = self.whole()
        d["ha"] = False
        self.assertEqual(m.ha_status_whole(d), ["HA isn't on"])
        d = self.whole()
        d["enable"]["done"] = [{"step": "install"}]
        self.assertEqual(m.ha_status_whole(d), ["ha enable isn't done"])
        d = self.whole()
        d["hub"]["checklist"].append({"id": "b", "ok": False})
        d["hub"]["checklist"].append({"id": "c"})
        self.assertEqual(m.ha_status_whole(d), ["checklist b not ok", "checklist c not ok"])
        d = self.whole()
        d["hub"]["quorum"]["etcd"] = {"voters": 3, "healthy": 2}
        d["hub"]["quorum"]["vault"] = {"voters": 2, "healthy": 2}
        why = m.ha_status_whole(d)
        self.assertEqual(len(why), 2)
        self.assertTrue(why[0].startswith("quorum etcd") and why[1].startswith("quorum vault"), why)
        d = self.whole()
        d["hub"]["quorum"]["x"] = None
        self.assertEqual(len(m.ha_status_whole(d)), 1)
        d = self.whole()
        d["hub"]["nodes"][2]["ready"] = "true"
        self.assertEqual(m.ha_status_whole(d), ["node n2 not ready"])
        d = self.whole()
        d["hub"]["nodes"].pop()
        self.assertEqual(m.ha_status_whole(d), ["3 nodes, want 4"])
        self.assertEqual(m.ha_status_whole(d, nodes=3), [])
        self.assertEqual(len(m.ha_status_whole({})), 3)

    WIN = {"windows": [{"node": "a", "on_at": "2026-12-30T10:00:00Z", "off_at": "2026-12-30T10:20:00Z", "why": "window"},
                       {"node": "b", "on_at": "2026-12-30T10:21:00Z", "off_at": None, "why": "window"},
                       {"node": "a", "on_at": "2026-12-29T10:00:00Z", "off_at": "2026-12-29T10:20:00Z", "why": "window"},
                       {"node": "c", "on_at": "2026-12-30T10:22:00Z"}]}

    def test_open_windows(self):
        self.assertEqual(m.open_windows(self.WIN), ["b", "c"])
        self.assertEqual(m.open_windows({}), [])
        self.assertEqual(m.open_windows({"windows": None}), [])

    def test_window_entries(self):
        since = m.e2e_ha.hc_time("2026-12-30T00:00:00Z")
        self.assertEqual([w["on_at"] for w in m.window_entries(self.WIN, "a", since)], ["2026-12-30T10:00:00Z"])
        self.assertEqual(len(m.window_entries(self.WIN, "a", 0)), 2)
        self.assertEqual(m.window_entries(self.WIN, "z", 0), [])
        with self.assertRaises(AssertionError):  # a malformed time fails, never counts as old
            m.window_entries({"windows": [{"node": "a", "on_at": "yesterday"}]}, "a", 0)

    def test_refused_by(self):
        text = "node vm2-x is in maintenance: one node at a time"
        self.assertEqual(m.ANOTHER_WINDOW.format("vm2-x"), text)
        self.assertTrue(m.refused_by({"maintenance": {"state": "refused", "why": text}}, "vm2-x"))
        self.assertTrue(m.refused_by({"reboot": {"postponed": {"reason": "maintenance_refused", "text": f"nodeadm: {text}"}}}, "vm2-x"))
        self.assertFalse(m.refused_by({"maintenance": {"state": "refused", "why": text}}, "vm3-x"))
        self.assertFalse(m.refused_by({"maintenance": {"state": "wanted", "why": text}}, "vm2-x"))
        self.assertFalse(m.refused_by({"reboot": {"postponed": {"reason": "nodeadm_busy", "text": text}}}, "vm2-x"))
        self.assertFalse(m.refused_by({"maintenance": {"state": "refused", "why": "drain failed"}}, "vm2-x"))
        self.assertFalse(m.refused_by(None, "vm2-x"))
        self.assertFalse(m.refused_by({"maintenance": None, "reboot": {"postponed": None}}, "vm2-x"))

    def test_non_daemonset_pods(self):
        def pod(name, node="vm2", owner=None, phase="Running", mirror=False, ns="portcullis"):
            md = {"name": name, "namespace": ns}
            if owner:
                md["ownerReferences"] = [{"kind": owner, "name": "x"}]
            if mirror:
                md["annotations"] = {"kubernetes.io/config.mirror": "abc"}
            return {"metadata": md, "spec": {"nodeName": node}, "status": {"phase": phase}}
        items = [pod("ds", owner="DaemonSet"), pod("mirror", mirror=True), pod("done", owner="Job", phase="Succeeded"),
                 pod("failed", phase="Failed"), pod("elsewhere", node="vm3", owner="ReplicaSet"),
                 pod("hub-1", owner="ReplicaSet"), pod("pg-2", owner="StatefulSet", ns="cnpg-system"), pod("bare")]
        self.assertEqual(m.non_daemonset_pods(items, "vm2"), ["cnpg-system/pg-2", "portcullis/bare", "portcullis/hub-1"])
        self.assertEqual(m.non_daemonset_pods(items[:5], "vm2"), [])
        self.assertEqual(m.non_daemonset_pods([], "vm2"), [])
        term = pod("leaving", owner="ReplicaSet")
        term["metadata"]["deletionTimestamp"] = "2026-12-30T10:00:00Z"
        self.assertEqual(m.non_daemonset_pods([term], "vm2"), ["portcullis/leaving"])  # terminating still counts
        # nodeadm's own pod (drainPods' keepSelf): left out by its namespace
        # and label; the label elsewhere, or another pod there, still counts.
        na = pod("nodeadm-abc", owner="ReplicaSet", ns="portcullis-nodeadm")
        na["metadata"]["labels"] = {"portcullis.io/component": "nodeadm"}
        self.assertEqual(m.non_daemonset_pods([na], "vm2"), [])
        other_ns = pod("nodeadm-x", owner="ReplicaSet", ns="portcullis")
        other_ns["metadata"]["labels"] = {"portcullis.io/component": "nodeadm"}
        unlabelled = pod("helper", owner="ReplicaSet", ns="portcullis-nodeadm")
        self.assertEqual(m.non_daemonset_pods([na, other_ns, unlabelled], "vm2"), ["portcullis-nodeadm/helper", "portcullis/nodeadm-x"])

    def test_hostcare_blocked_without_setup(self):
        # R41 N1: the host-care part's setup (sign-in + settle) failed: each
        # ha_vm_hostcare_* check fails named and its scenario never runs
        # (nothing frozen); the drills are untouched by this gate.
        saved = m.state.get("setup_ok", "absent")
        n0 = len(m.results)
        ran = []
        try:
            for ok in (False, None):
                m.state["setup_ok"] = ok
                self.assertIn("nothing frozen", m.hostcare_blocked("ha_vm_hostcare_enable: x"))
                self.assertIsNone(m.hostcare_blocked("ha_vm_partition: x"))
                self.assertIsNone(m.hostcare_blocked(m.SETUP_CHECK))
            m.state.pop("setup_ok")
            self.assertIsNotNone(m.hostcare_blocked("ha_vm_hostcare_disable: x"))
            m.state["setup_ok"] = True
            self.assertIsNone(m.hostcare_blocked("ha_vm_hostcare_enable: x"))
            m.state["setup_ok"] = False
            with mock.patch.dict(os.environ, {m.PART_ENV: "hostcare"}), mock.patch("builtins.print"):
                os.environ.pop(m.scenarios.ENV, None)
                m.scenarios._WANT = None
                m.check("ha_vm_hostcare_enable: the freeze", lambda: ran.append(1))
            self.assertEqual(ran, [])
            self.assertEqual(len(m.results), n0 + 1)
            name, ok, why = m.results[-1]
            self.assertEqual((name, ok), ("ha_vm_hostcare_enable: the freeze", False))
            self.assertIn("didn't pass", why)
        finally:
            del m.results[n0:]
            if saved == "absent":
                m.state.pop("setup_ok", None)
            else:
                m.state["setup_ok"] = saved

    def test_part_skip(self):
        cases = {"": (False, False, False), "drills": (False, False, True), "hostcare": (False, True, False)}
        for p, (setup, drill, hc) in cases.items():
            with self.subTest(part=p), mock.patch.dict(os.environ, {m.PART_ENV: p}), mock.patch("builtins.print"):
                self.assertIs(m.part_skip("admin signs in (a setup link, a virtual passkey) through a main ingress node"), setup)
                self.assertIs(m.part_skip("ha_vm_partition: x"), drill)
                self.assertIs(m.part_skip("ha_vm_hostcare_enable: x"), hc)

    def test_hc_off_clean(self):
        clean = {"state": "off", "paths": {"binary": False, "dir": False}, "markers": {"disabling": False}}
        self.assertEqual(m.hc_off_clean(clean), [])
        self.assertEqual(m.hc_off_clean({**clean, "state": "on"}), ["state on"])
        self.assertEqual(m.hc_off_clean({**clean, "paths": {"binary": True, "dir": False}}), ["binary"])
        self.assertEqual(m.hc_off_clean({**clean, "paths": {"dir": None}}), ["dir"])  # unknown is not absent
        self.assertEqual(m.hc_off_clean({**clean, "markers": {"off_pending": True}}), ["off_pending"])
        self.assertEqual(m.hc_off_clean({}), ["state None"])

    def test_hc_unit_ended(self):
        # mid_run_restart: exit 0, or 1 / 101 after a broken pipe (R48 m3).
        unit = "portcullis-nodeagent-hostcare.service"
        self.assertTrue(m.hc_unit_ended(f"{unit}: Deactivated successfully."))
        self.assertTrue(m.hc_unit_ended(f"{unit}: Main process exited, code=exited, status=1/FAILURE"))
        self.assertTrue(m.hc_unit_ended(f"{unit}: Main process exited, code=exited, status=101/n/a"))
        for other in ("status=2/INVALIDARGUMENT", "status=10/n/a", "status=11/SEGV", "status=6/ABRT", ""):
            self.assertFalse(m.hc_unit_ended(f"{unit}: Main process exited, code=exited, {other}"), other)
        self.assertFalse(m.hc_unit_ended(f"{unit}: Main process exited, code=killed, status=1/HUP"))


if __name__ == "__main__":
    unittest.main()
