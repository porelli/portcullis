#!/usr/bin/env python3
"""Unit tests for tests/e2e/scenarios.py (E2E_SCENARIOS, ci.yml's
`scenarios` input): names from check() names, setup always runs, the
needs() closure, the per-job check, unknown names refused.

Run: python3 tests/test_e2e_scenarios.py (or python3 -m pytest -q tests/)
"""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "e2e"))
# The job's (a dispatch's) selection never reaches these tests: each case
# that needs one sets it itself.
os.environ.pop("E2E_SCENARIOS", None)
os.environ.pop("E2E_FAIL_FAST", None)
import scenarios  # noqa: E402


class Keys(unittest.TestCase):
    def test_names(self):
        k = scenarios.keys
        self.assertEqual(k("4 mail_password_flow"), ["4", "mail_password_flow"])
        self.assertEqual(k("3 gtube_rejected_at_data, between_thresholds_to_junk"),
                         ["3", "gtube_rejected_at_data", "between_thresholds_to_junk"])
        self.assertEqual(k("1 exchange_both_ways (dkim ed25519 + rsa, spf, dmarc; the DMARC report)"),
                         ["1", "exchange_both_ways"])
        self.assertEqual(k("cross_domain_sso: a stale ext cookie signs in again"), ["cross_domain_sso"])
        self.assertEqual(k("imp_refused_concurrent + imp_next_bound (reuse): a second start"),
                         ["imp_refused_concurrent", "imp_next_bound"])
        self.assertEqual(k("fourth_refused / remove: at 3 the page offers no + Add"), ["fourth_refused", "remove"])
        self.assertEqual(k("reclassify (1): with the key's entry gone"), ["reclassify"])
        self.assertEqual(k("login_theme_brand"), ["login_theme_brand"])

    def test_setup_has_no_key(self):
        for n in ("alice, bob and carol: setup link → passkey → portal", "the session reaches the app",
                  "X.509 login via Keycloak satisfies a YubiKey-certificate template",
                  "headscale is wired as a VPN provider and its map is fresh"):
            self.assertEqual(scenarios.keys(n), [], n)


RUNNER = textwrap.dedent('''
    state = {}
    def needs(*k): pass
    def check(name, fn): pass
    def main():
        def a():
            state["made_by_a"] = 1
        check("a_first: makes state", a)
        def b():
            needs("made_by_a")
            state["b1"], state["b2"] = 1, 2
        check("b_second: needs a", b)
        def c():
            needs("b2")
        check("c_third: needs b", c)
        check("d_alone: nothing", lambda: helper())
        check("prose check, always runs", a)
    def helper():
        pass
''')


class Closure(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.p = Path(self.d.name) / "e2e_fake.py"
        self.p.write_text(RUNNER)

    def tearDown(self):
        self.d.cleanup()

    def test_known(self):
        self.assertEqual(scenarios.known([self.p])["e2e_fake.py"], {"a_first", "b_second", "c_third", "d_alone"})

    def test_transitive(self):
        self.assertEqual(scenarios.closure({"c_third"}, [self.p]), {"a_first", "b_second", "c_third"})
        self.assertEqual(scenarios.closure({"d_alone"}, [self.p]), {"d_alone"})


class Wanted(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("E2E_SCENARIOS", None)
        scenarios._WANT = None

    def test_empty_runs_all(self):
        scenarios._WANT = None
        self.assertTrue(scenarios.wanted("5 revoke_within_8s"))

    def test_filter(self):
        os.environ["E2E_SCENARIOS"] = "4"
        scenarios._WANT = None
        self.assertTrue(scenarios.wanted("4 mail_password_flow"))
        self.assertTrue(scenarios.wanted("setup: people, mail domains"))
        self.assertTrue(scenarios.wanted("alice, bob and carol: setup link"))
        self.assertFalse(scenarios.wanted("5 revoke_within_8s"))


def cli(*args, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run([sys.executable, str(HERE / "e2e" / "scenarios.py"), *args], capture_output=True, text=True, env=e)


class Cli(unittest.TestCase):
    def test_check_known_and_unknown(self):
        ok = cli("check", "--jobs", "e2e-mail", "--scenarios", "4,members_only_list")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("e2e_mail.py: 4 members_only_list", ok.stdout)
        bad = cli("check", "--jobs", "e2e-mail", "--scenarios", "4 no_such_scenario")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("no_such_scenario", bad.stderr)
        # a name of another job's runner is unknown for this job
        other = cli("check", "--jobs", "e2e-mail", "--scenarios", "replay_refused")
        self.assertEqual(other.returncode, 1)
        self.assertEqual(cli("check", "--jobs", "e2e-signin", "--scenarios", "replay_refused").returncode, 0)

    def test_every_e2e_job_has_runners(self):
        per_job = scenarios.job_runners(HERE.parent / ".github/workflows/ci.yml")
        for job in ("e2e-mail", "e2e-signin", "e2e-ai", "e2e-vpn", "e2e-folders", "e2e-filesharing",
                    "e2e-settings", "e2e-instances", "e2e", "e2e-ha-k3d"):
            self.assertTrue(per_job.get(job), job)

    def test_ha_k3d_scenarios(self):
        # Task 33 part A: the job runs tests/e2e/e2e_ha.py, which knows every
        # k3d scenario (each check gated by scenarios.skip, below).
        per_job = scenarios.job_runners(HERE.parent / ".github/workflows/ci.yml")
        self.assertIn(HERE / "e2e" / "e2e_ha.py", per_job.get("e2e-ha-k3d", []))
        names = scenarios.known([HERE / "e2e" / "e2e_ha.py"])["e2e_ha.py"]
        for n in ("ha_cnpg_failover", "ha_signin_continuity", "ha_sentinel_promotion", "ha_vault_leader_loss",
                  "ha_hub_lease_handover", "ha_dns_failover", "ha_n_minus_1", "ha_published_docs",
                  "ha_dns_failover_sites", "ha_coredns_node_kill", "ha_dns_failover_nodeadm_node", "ha_rebalance", "ha_sentinel_node_cut", "ha_keycloak_cluster", "ha_sentinel_stale",
                  "ha_hostcare_settings_roundtrip"):
            self.assertIn(n, names)
        ok = cli("check", "--jobs", "e2e-ha-k3d", "--scenarios", "ha_cnpg_failover")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(cli("check", "--jobs", "e2e-k3s", "--scenarios", "ha_cnpg_failover").returncode, 1)

    def test_ha_vm_scenarios(self):
        # Task 33 part B: the e2e-ha-vm job runs tests/e2e/e2e_ha_vm.py (the
        # physical drills), which knows every ha_vm_* scenario (each check
        # gated by scenarios.skip).
        per_job = scenarios.job_runners(HERE.parent / ".github/workflows/ci.yml")
        self.assertIn(HERE / "e2e" / "e2e_ha_vm.py", per_job.get("e2e-ha-vm", []))
        names = scenarios.known([HERE / "e2e" / "e2e_ha_vm.py"])["e2e_ha_vm.py"]
        for n in ("ha_vm_partition", "ha_vm_power_off", "ha_vm_disk_kill", "ha_vm_disk_full",
                  "ha_vm_lose_small", "ha_vm_rolling_upgrade", "ha_vm_maintenance_nodeadm_node", "ha_vm_maintenance_reboot", "ha_vm_sentinel_stale", "ha_vm_sessions_master_reboot",
                  "ha_vm_sessions_replica_reboot", "ha_vm_site_uplink_down", "ha_vm_site_down",
                  "ha_vm_nat_relay", "ha_vm_revoke_restarts", "ha_vm_pebble_issue_sni",
                  "ha_vm_cert_renew_leader_move", "ha_vm_same_site_reach", "ha_vm_etcd_remove_member",
                  "ha_vm_interrupted_removal", "ha_vm_front_door_node", "ha_vm_front_door_nodeadm_one_node", "ha_vm_cut_list_at_start",
                  "ha_vm_hostcare_enable", "ha_vm_hostcare_node_off", "ha_vm_hostcare_reboot_one_at_a_time",
                  "ha_vm_hostcare_install_host", "ha_vm_hostcare_disable"):
            self.assertIn(n, names)
        ok = cli("check", "--jobs", "e2e-ha-vm", "--scenarios", "ha_vm_partition")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(cli("check", "--jobs", "e2e-ha-k3d", "--scenarios", "ha_vm_partition").returncode, 1)

    def test_hostcare_scenarios(self):
        # plan 02 Task 8 + plan 03 Task 7: both host-care jobs run
        # tests/e2e/e2e_hostcare.py (through .github/ci/e2e-hostcare-vm.sh).
        per_job = scenarios.job_runners(HERE.parent / ".github/workflows/ci.yml")
        runner = HERE / "e2e" / "e2e_hostcare.py"
        for job in ("e2e-hostcare-vm", "e2e-hostcare-local"):
            self.assertIn(runner, per_job.get(job, []), job)
        names = scenarios.known([runner])["e2e_hostcare.py"]
        self.assertEqual(names, {"hc_enable_restore", "hc_hub_settings", "hc_ops_running_postponed",
                                 "hc_backup_failed_postponed", "hc_old_kernels", "hc_reboot_window",
                                 "hc_cli_reboot_unlimited", "hc_post_boot_container_restart", "hc_boot_hold",
                                 "hc_hub_reboot_request", "hc_worker_enable_settings", "hc_worker_ops_block",
                                 "hc_worker_metrics", "hc_worker_reboot_window"})
        # Plan 04: the worker's scenarios stand alone (the harness's join
        # phase makes their state), so each runs by its name only.
        for n in ("hc_worker_enable_settings", "hc_worker_ops_block", "hc_worker_metrics", "hc_worker_reboot_window"):
            self.assertEqual(scenarios.closure({n}, [runner]), {n}, n)
        ok = cli("check", "--jobs", "e2e-hostcare-vm", "--scenarios", "hc_worker_metrics")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        # The agent-carrier case is e2e_servers.py's, run by e2e-servers-podman.
        servers = HERE / "e2e" / "e2e_servers.py"
        self.assertIn(servers, per_job.get("e2e-servers-podman", []))
        self.assertIn("hostcare_worker_carrier", scenarios.known([servers])["e2e_servers.py"])
        ok = cli("check", "--jobs", "e2e-servers-podman", "--scenarios", "hostcare_worker_carrier")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for job in ("e2e-hostcare-vm", "e2e-hostcare-local"):
            ok = cli("check", "--jobs", job, "--scenarios", "hc_hub_settings")
            self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(cli("check", "--jobs", "e2e-ha-vm", "--scenarios", "hc_reboot_window").returncode, 1)
        # The state chain: a scenario that builds on a reboot pulls in the
        # one reboot that makes the state, nothing more.
        self.assertEqual(scenarios.closure({"hc_hub_reboot_request"}, [runner]), {"hc_hub_reboot_request", "hc_reboot_window"})
        self.assertEqual(scenarios.closure({"hc_cli_reboot_unlimited"}, [runner]), {"hc_cli_reboot_unlimited", "hc_reboot_window"})
        self.assertEqual(scenarios.closure({"hc_hub_settings"}, [runner]), {"hc_hub_settings"})
        # The VM-only scenarios are the ones the local job skips; the
        # reboot-free three run on both (ruling R18, R31).
        src = runner.read_text()
        for n in ("hc_backup_failed_postponed", "hc_old_kernels", "hc_reboot_window", "hc_cli_reboot_unlimited",
                  "hc_post_boot_container_restart", "hc_boot_hold", "hc_hub_reboot_request",
                  "hc_worker_enable_settings", "hc_worker_ops_block", "hc_worker_metrics", "hc_worker_reboot_window"):
            self.assertIn(f'"{n}"', src.split("VM_ONLY = {", 1)[1].split("}", 1)[0], n)
        for n in ("hc_enable_restore", "hc_hub_settings", "hc_ops_running_postponed"):
            self.assertNotIn(f'"{n}"', src.split("VM_ONLY = {", 1)[1].split("}", 1)[0], n)

    def test_import_refuses_unknown(self):
        r = subprocess.run([sys.executable, "-c", "import scenarios"], cwd=HERE / "e2e", capture_output=True,
                           text=True, env=dict(os.environ, E2E_SCENARIOS="no_such_scenario"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown scenario", r.stderr)

    def test_every_runner_check_is_gated(self):
        # every runner that defines check() must start it with scenarios.skip
        for p in sorted((HERE / "e2e").glob("e2e_*.py")):
            src = p.read_text()
            if "\ndef check(name: str, fn) -> None:\n" in src:
                self.assertIn("def check(name: str, fn) -> None:\n    if scenarios.skip(name)", src, p.name)
                # A runner with fail fast (E2E_FAIL_FAST) gates on stopped() too.
                if "scenarios.failed(" in src:
                    self.assertIn("def check(name: str, fn) -> None:\n    if scenarios.skip(name) or scenarios.stopped(name):", src, p.name)

    def test_fail_fast_runners(self):
        # The HA runners (e2e-ha-k3d, e2e-ha-vm) stop at the first failure.
        for f in ("e2e_ha.py", "e2e_ha_vm.py", "e2e_hostcare.py"):
            self.assertIn("scenarios.failed(name)", (HERE / "e2e" / f).read_text(), f)


class FailFast(unittest.TestCase):
    """E2E_FAIL_FAST: the first failed scenario (after its settle) stops the
    run; later checks are skipped; a `finally` check still runs."""

    def setUp(self):
        self.addCleanup(setattr, scenarios, "_STOPPED", None)
        self.addCleanup(os.environ.pop, "E2E_FAIL_FAST", None)
        scenarios._STOPPED = None

    def test_values(self):
        for v, on in (("", False), ("0", False), ("false", False), ("no", False),
                      ("1", True), ("true", True), ("TRUE", True), ("yes", True), ("on", True)):
            os.environ["E2E_FAIL_FAST"] = v
            self.assertEqual(scenarios.fail_fast(), on, v)
        os.environ.pop("E2E_FAIL_FAST")
        self.assertFalse(scenarios.fail_fast())

    def test_off_never_stops(self):
        with unittest.mock.patch("builtins.print"):
            scenarios.failed("a_first: broke")
            self.assertFalse(scenarios.stopped("b_second: next"))

    def test_on_stops_after_the_first(self):
        os.environ["E2E_FAIL_FAST"] = "true"
        with unittest.mock.patch("builtins.print") as pr:
            self.assertFalse(scenarios.stopped("a_first: runs"))
            scenarios.failed("a_first: broke")
            scenarios.failed("b_second: a second failure keeps the first name")
            self.assertTrue(scenarios.stopped("b_second: skipped"))
            self.assertTrue(scenarios.stopped("prose setup, skipped too"))
            self.assertFalse(scenarios.stopped("finally: cleanup still runs"))
        self.assertEqual(scenarios._STOPPED, "a_first")
        out = " ".join(str(c) for c in pr.call_args_list)
        self.assertIn("stopping after a_first", out)
        self.assertIn("SKIP: b_second: skipped (fail fast: stopped after a_first)", out)


if __name__ == "__main__":
    unittest.main()
