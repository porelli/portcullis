#!/usr/bin/env python3
"""Unit tests for tests/e2e/e2e_ha.py's HubAPI.wait_serving (no cluster):
a new Hub pod is Ready before it listens (it waits for the Lease first),
and kubectl port-forward exits at the first refused connection, so the
wait re-forwards after every refusal and treats 503 "standing by" as not
serving (k3d run 46159195822, ha_n_minus_1). Run by CI unit-tests; stdlib
only."""
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "e2e"))
os.environ.pop("E2E_SCENARIOS", None)
import e2e_ha as m  # noqa: E402


class FakeForward:
    made: list = []

    def __init__(self, target, port, ns=m.NS):
        assert (target, port) == ("svc/hub", 8888)
        self.port, self.closed = 40000 + len(FakeForward.made), False
        FakeForward.made.append(self)

    def close(self):
        self.closed = True


def answers(*seq):
    it = iter(seq)

    def call(port, method, path, body=None, timeout=60):
        a = next(it)
        if isinstance(a, BaseException):
            raise a
        return a
    return call


class WaitServing(unittest.TestCase):
    def setUp(self):
        FakeForward.made = []
        self.clock = [1000.0]
        patches = [mock.patch.object(m, "Forward", FakeForward),
                   mock.patch.object(m.time, "sleep", lambda s: self.clock.__setitem__(0, self.clock[0] + s)),
                   mock.patch.object(m.time, "time", lambda: self.clock[0])]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_refused_then_standby_then_serving(self):
        refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        with mock.patch.object(m, "_hub_call", answers(refused, ConnectionResetError(), (503, {"error": "standing by"}), (200, []))):
            self.assertEqual(m.HubAPI().wait_serving(600), 200)
        # A new forward after each refusal (the old one closed), none after the 503.
        self.assertEqual(len(FakeForward.made), 3)
        self.assertTrue(FakeForward.made[0].closed and FakeForward.made[1].closed)
        self.assertFalse(FakeForward.made[2].closed)

    def test_any_http_answer_but_503_is_serving(self):
        with mock.patch.object(m, "_hub_call", answers((401, "no"))):
            self.assertEqual(m.HubAPI().wait_serving(600), 401)

    def test_forward_that_cannot_start_is_retried(self):
        made = []

        def flaky(target, port, ns=m.NS):
            made.append(1)
            if len(made) == 1:
                raise AssertionError("no port-forward to svc/hub")
            return FakeForward(target, port)
        with mock.patch.object(m, "Forward", flaky), mock.patch.object(m, "_hub_call", answers((200, []))):
            self.assertEqual(m.HubAPI().wait_serving(600), 200)
        self.assertEqual(len(made), 2)

    def test_never_serving_fails_with_the_last_reason(self):
        refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        with mock.patch.object(m, "_hub_call", answers(*[refused] * 1000)):
            with self.assertRaisesRegex(AssertionError, r"the Hub answering through svc/hub: not within 30 s \(URLError.*refused"):
                m.HubAPI().wait_serving(30)

    def test_standby_forever_is_not_serving(self):
        with mock.patch.object(m, "_hub_call", answers(*[(503, "standing by")] * 1000)):
            with self.assertRaisesRegex(AssertionError, "HTTP 503"):
                m.HubAPI().wait_serving(30)



class CnpgSettled(unittest.TestCase):
    """settle() wants CNPG done failing over (Task 33b ruling 3): a failover a
    scenario set off can land after its heal, in the next scenario."""

    @staticmethod
    def c(ready=3, phase="Cluster in healthy state", cur="pg-1", tgt="pg-1"):
        return {"spec": {"instances": 3}, "status": {"readyInstances": ready, "phase": phase,
                                                      "currentPrimary": cur, "targetPrimary": tgt}}

    def test_settled(self):
        self.assertEqual(m.cnpg_unsettled(self.c()), "")

    def test_not_settled(self):
        for c, word in ((self.c(ready=2), "2/3"), (self.c(phase="Failing over"), "Failing over"),
                        (self.c(tgt="pg-2"), "pg-1 → pg-2"), (self.c(cur=None, tgt=None), "None"),
                        ({"spec": {"instances": 3}}, "None/3")):
            why = m.cnpg_unsettled(c)
            self.assertTrue(why and word in why, (c, why))


class PsqlNotStarted(unittest.TestCase):
    """psql(..., tunnel_wait) retries only errors that prove kubectl's
    request ran nothing: the kubelet tunnel's 502 (row 4) and the
    apiserver's own 503 "apiserver not ready" / a refused connection to
    it (row 53, k3d run 53094437034: right after start_node)."""

    NOT_RUN = (
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: Error from server (ServiceUnavailable): apiserver not ready",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: error: unable to upgrade connection: error dialing backend: "
        "proxy error from 127.0.0.1:6443 while dialing 10.215.0.1:10250, code 502",
        "kubectl -n cnpg-system get cluster.postgresql.cnpg.io portcullis-pg -o: exit 1: "
        "The connection to the server 0.0.0.0:6443 was refused - did you specify the right host or port?",
    )
    MAY_HAVE_RUN = (
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: ERROR:  relation \"e2e_ha_rows\" does not exist",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: Error from server (ServiceUnavailable): the server is currently unable to handle the request",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: Error from server (ServiceUnavailable)",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: command terminated with exit code 2: connection refused",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: error: Internal error occurred: error executing command in container",
        "kubectl -n cnpg-system exec -i portcullis-pg-1 -c: exit 1: E0101 read: connection reset by peer",
    )

    def test_matcher(self):
        for e in self.NOT_RUN:
            self.assertTrue(m.not_started(e), e)
        for e in self.MAY_HAVE_RUN:
            self.assertFalse(m.not_started(e), e)

    def run_psql(self, fails, tunnel_wait=60):
        calls = []

        def k(*argv, **kw):
            calls.append(argv)
            if len(calls) <= len(fails):
                raise AssertionError(fails[len(calls) - 1])
            return "1\n2\n"
        with mock.patch.object(m, "K", k), mock.patch.object(m.time, "sleep", lambda s: None):
            return m.psql(lambda: f"pg-{len(calls) + 1}", "SELECT 1;", tunnel_wait=tunnel_wait), calls

    def test_apiserver_not_ready_retried(self):
        out, calls = self.run_psql([self.NOT_RUN[0], self.NOT_RUN[1]])
        self.assertEqual(out, "1\n2\n")
        self.assertEqual(len(calls), 3)
        # The pod is asked again on every try (a callable).
        self.assertEqual([c[c.index("-i") + 1] for c in calls], ["pg-1", "pg-2", "pg-3"])

    def test_other_errors_raised_at_once(self):
        with self.assertRaises(AssertionError):
            self.run_psql([self.MAY_HAVE_RUN[0]])

    def test_no_wait_no_retry(self):
        with self.assertRaises(AssertionError):
            self.run_psql([self.NOT_RUN[0]], tunnel_wait=0)

    def test_bound_kept(self):
        t = iter([0.0] + [61.0] * 10)
        with mock.patch.object(m.time, "time", lambda: next(t)), self.assertRaises(AssertionError):
            self.run_psql([self.NOT_RUN[0]] * 5)


class PgRecloneWanted(unittest.TestCase):
    """settle()'s runbook step: only the Postgres instances status names for
    a re-clone on their own live node (core #255 run 52798072733)."""

    def test_names_crashloop_and_rewind_failed(self):
        st = {"stuck_replicas": [{"kind": "cnpg", "reason": "rewind_failed", "pod": "pg-2"},
                                 {"kind": "cnpg", "reason": "crashloop", "pod": "pg-3"},
                                 {"kind": "cnpg", "pod": "pg-4"},
                                 {"kind": "set", "reason": "crashloop", "pod": "vault-1"}]}
        self.assertEqual(m.pg_reclone_wanted(st), ["pg-2", "pg-3"])

    def test_nothing_or_unreadable(self):
        for st in ({}, {"stuck_replicas": None}, {"stuck_replicas": []}, {"stuck_replicas": ["x"]}):
            self.assertEqual(m.pg_reclone_wanted(st), [], st)


class SentinelSettled(unittest.TestCase):
    """Task 36 ruling R36-6 (k3d 46890274408 ha_sentinel_promotion): the
    next scenario starts only once the Sentinels report a master with a
    good replica and Sentinel's failover delay (2 × failover-timeout, its
    'Next failover delay') has passed since the last failover (the
    master's role-reported-time)."""
    MASTER = ["name", "portcullis-sessions", "ip", "sessions-1.sessions-pods", "flags", "master",
              "role-reported-time", "130000", "failover-timeout", "60000", "num-slaves", "1"]
    GOOD = [["name", "sessions-0:6379", "flags", "slave", "master-link-status", "ok"]]

    def test_settled(self):
        self.assertIsNone(m.sentinel_unsettled(self.MASTER, self.GOOD))

    def test_recent_failover(self):
        mm = list(self.MASTER)
        mm[mm.index("role-reported-time") + 1] = "119000"
        self.assertIn("failover", m.sentinel_unsettled(mm, self.GOOD))

    def test_master_flags(self):
        for f in ("master,s_down", "master,o_down", "master,failover_in_progress"):
            mm = list(self.MASTER)
            mm[mm.index("flags") + 1] = f
            self.assertIn("flags", m.sentinel_unsettled(mm, self.GOOD), f)

    def test_no_good_replica(self):
        for reps in ([], [["name", "sessions-0:6379", "flags", "slave,s_down", "master-link-status", "ok"]],
                     [["name", "sessions-0:6379", "flags", "slave", "master-link-status", "err"]]):
            self.assertIn("replica", m.sentinel_unsettled(self.MASTER, reps), reps)

    def test_parse(self):
        self.assertEqual(m.sentinel_kv("name\nx\nflags\nmaster\n"), ["name", "x", "flags", "master"])
        self.assertEqual(m.sentinel_kvs("name\na\nflags\nslave\nname\nb\nflags\nslave\n"),
                         [["name", "a", "flags", "slave"], ["name", "b", "flags", "slave"]])


class SessionsSplit(unittest.TestCase):
    """HA follow-ups 3, item A (VM run 47514399323: one Sentinel named
    sessions-1, two sessions-0, and forward-auth wrote to a replica): the
    store is settled only when all three Sentinels answer, all name one
    pod, that pod says role:master and the other role:slave."""
    S = ("sessions-sentinel-0", "sessions-sentinel-1", "sessions-sentinel-2")
    ROLES = {"sessions-0": "master", "sessions-1": "slave"}

    def named(self, *masters):
        return dict(zip(self.S, masters))

    def test_settled(self):
        self.assertIsNone(m.sessions_split(self.named("sessions-0", "sessions-0", "sessions-0"), self.ROLES))

    def test_one_sentinel_disagrees(self):  # the run's state
        why = m.sessions_split(self.named("sessions-0", "sessions-1", "sessions-0"), self.ROLES)
        self.assertIn("disagree", why)
        self.assertIn("sessions-sentinel-1=sessions-1", why)

    def test_a_sentinel_silent(self):
        for named in (self.named("sessions-0", "", "sessions-0"), self.named("sessions-0", "sessions-0")):
            self.assertIn("no answer", m.sessions_split(named, self.ROLES), named)

    def test_the_named_master_not_a_master(self):
        for roles in ({"sessions-0": "slave", "sessions-1": "master"}, {"sessions-0": "", "sessions-1": "slave"}):
            self.assertIn("says role", m.sessions_split(self.named("sessions-0", "sessions-0", "sessions-0"), roles), roles)

    def test_no_replica(self):
        for r1 in ("master", ""):
            why = m.sessions_split(self.named("sessions-0", "sessions-0", "sessions-0"), {"sessions-0": "master", "sessions-1": r1})
            self.assertIn("replica", why, r1)

    def test_parse_view(self):
        self.assertEqual(m.sentinel_named("sessions-1.sessions-pods.portcullis.svc.cluster.local\n6379\n"), "sessions-1")
        self.assertEqual(m.sentinel_named(""), "")
        self.assertEqual(m.valkey_role("# Replication\r\nrole:slave\r\nmaster_host:x\r\n"), "slave")
        self.assertEqual(m.valkey_role("Error: Connection refused"), "")


class LiveRemovals(unittest.TestCase):
    """Task 36 ruling R36-4: the front door's zone change log (outside the
    cluster) shows no live node's address deleted since the cut; only the
    victim's may go."""
    LOG = [(100.0, 'delete portcullis.local. @ A "198.51.100.14"'),
           (110.0, 'append portcullis.local. @ A "198.51.100.12"'),
           (120.0, 'delete portcullis.local. * A "198.51.100.13"'),
           (90.0, 'delete portcullis.local. * A "198.51.100.12"')]

    def test_live_removal_found(self):
        self.assertEqual(m.live_removals(self.LOG, 95.0, "198.51.100.14"), ['delete portcullis.local. * A "198.51.100.13"'])

    def test_victim_and_before_the_cut_ignored(self):
        self.assertEqual(m.live_removals(self.LOG[:2], 95.0, "198.51.100.14"), [])
        self.assertEqual(m.live_removals(self.LOG[3:], 95.0, "198.51.100.14"), [])


class FailureLogFetches(unittest.TestCase):
    """Task 36 ruling R36-7b: on a failure every pod's containers (init
    ones too), each current AND previous, one kubectl call each (one
    container that can't answer never hides the others), with a --since
    covering the whole scenario."""
    POD = {"metadata": {"name": "traefik-x"}, "spec": {"initContainers": [{"name": "init"}], "containers": [{"name": "traefik"}, {"name": "side"}]}}

    def test_every_container_both_runs(self):
        got = m.log_fetches(self.POD, 1234.2)
        self.assertEqual([(c, prev) for c, prev, _ in got],
                         [("init", False), ("init", True), ("traefik", False), ("traefik", True), ("side", False), ("side", True)])
        for c, prev, argv in got:
            self.assertIn("traefik-x", argv)
            self.assertIn(f"--container={c}", argv)
            self.assertNotIn("--all-containers", argv)
            self.assertEqual("--previous" in argv, prev)
            self.assertIn("--since=1355s", argv)  # the scenario's span + 2 min, rounded up
            self.assertFalse(any(a.startswith("--limit-bytes") for a in argv))

    def test_short_scenario_still_10_min(self):
        self.assertIn("--since=600s", m.log_fetches(self.POD, 30)[0][2])


class VaultSigningPod(unittest.TestCase):
    """sign_node_cert signs on the active voter raft's leader is (final
    review ruling C): a stale active pod is logged and never used."""

    def run_with(self, status, leader):
        names = sorted(status)
        with mock.patch.object(m, "pods", lambda ns, sel: [{"metadata": {"name": n}} for n in names]), \
             mock.patch.object(m, "vault_status", lambda p: status[p]), \
             mock.patch.object(m, "vault_raft_leader", lambda p: leader):
            return m.vault_signing_pod()

    A = {"is_self": True, "ha_enabled": True, "sealed": False}
    S = {"is_self": False, "ha_enabled": True, "sealed": False}

    def test_stale_active_skipped(self):
        with mock.patch("builtins.print") as pr:
            self.assertEqual(self.run_with({"vault-0": self.S, "vault-1": self.A, "vault-2": self.A}, "vault-2"), "vault-2")
        self.assertTrue(any("vault-1 claims active but raft's leader is vault-2" in str(c) for c in pr.call_args_list))

    def test_normal_leader(self):
        self.assertEqual(self.run_with({"vault-0": self.S, "vault-1": self.A, "vault-2": self.S}, "vault-1"), "vault-1")

    def test_leader_not_active_yet(self):
        with mock.patch("builtins.print"):
            self.assertEqual(self.run_with({"vault-0": self.S, "vault-1": self.A, "vault-2": self.S}, "vault-2"), "")


class NodeadmSample(unittest.TestCase):
    """Row 6's sampler line: the EndpointSlice flags (ready / serving /
    terminating), the pods with their deleting mark, and node_net for the
    front door's node and each nodeadm pod's node (DNAT targets, ipset
    counts, policy chains); a part that can't be read says so."""

    SLICES = {"items": [{"endpoints": [
        {"addresses": ["10.42.3.69"], "nodeName": "s2", "targetRef": {"name": "old"},
         "conditions": {"ready": False, "serving": False, "terminating": True}},
        {"addresses": ["10.42.1.110"], "nodeName": "s1", "targetRef": {"name": "new"},
         "conditions": {"ready": True, "serving": True, "terminating": False}}]}]}
    PODS = {"items": [
        {"metadata": {"name": "old", "deletionTimestamp": "x"}, "spec": {"nodeName": "s2"},
         "status": {"phase": "Running", "podIP": "10.42.3.69", "conditions": [{"type": "Ready", "status": "False"}]}},
        {"metadata": {"name": "new"}, "spec": {"nodeName": "s1"},
         "status": {"phase": "Running", "podIP": "10.42.1.110", "conditions": [{"type": "Ready", "status": "True"}]}}]}

    def test_line(self):
        out = mock.Mock(returncode=0, stdout="to-destination 10.42.1.110:8443 |10.42.1.110=2 10.42.3.69=0 |nwplcy=2 podfw=1")
        with mock.patch.object(m, "Kj", side_effect=[self.SLICES, self.PODS]), mock.patch.object(m.subprocess, "run", return_value=out) as run:
            line = m.nodeadm_sample("s0")
        self.assertIn("10.42.1.110@s1/new:rs- 10.42.3.69@s2/old:--t", line)
        self.assertIn("old@s2/10.42.3.69:Running,ready=False,deleting", line)
        self.assertIn("s0: dnat [to-destination 10.42.1.110:8443] ipsets [10.42.1.110=2 10.42.3.69=0] chains [nwplcy=2 podfw=1]", line)
        # The front door's node first, then each nodeadm pod's node once.
        self.assertEqual([c[0][0][4] for c in run.call_args_list], ["s0", "s2", "s1"])
        self.assertEqual(run.call_args[0][0][3], "IPS=10.42.3.69 10.42.1.110")

    def test_unreadable_parts_say_so(self):
        with mock.patch.object(m, "Kj", side_effect=AssertionError("kubectl get: exit 1")):
            line = m.nodeadm_sample("")
        self.assertIn("slices ? (kubectl get: exit 1)", line)
        self.assertIn("pods ? (kubectl get: exit 1)", line)

    def test_node_net_unreadable(self):
        out = mock.Mock(returncode=0, stdout="unreadable|unreadable|unreadable")
        with mock.patch.object(m.subprocess, "run", return_value=out):
            self.assertEqual(m.node_net("s0", []), "s0: dnat [unreadable] ipsets [unreadable] chains [unreadable]")
        with mock.patch.object(m.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")):
            self.assertEqual(m.node_net("s0", []), "s0: ? (docker exec: exit 1)")

    def test_node_net_script(self):
        """_NODE_NET_SH against stand-in iptables-save and ipset."""
        with tempfile.TemporaryDirectory() as d:
            for name, body in {
                "iptables-save": "if [ \"$2\" = nat ]; then echo '-A KUBE-SEP-X -m comment --comment \"portcullis-nodeadm/nodeadm:internal\" -j DNAT --to-destination 10.42.1.110:8443';"
                                 " else printf ':KUBE-NWPLCY-A - [0:0]\\n:KUBE-POD-FW-B - [0:0]\\n'; fi",
                "ipset": "printf 'Name: a\\n10.42.1.110 timeout 0\\n10.42.1.110\\n10.42.3.690\\n'",
            }.items():
                f = os.path.join(d, name)
                with open(f, "w") as fh:
                    fh.write("#!/bin/sh\n" + body + "\n")
                os.chmod(f, 0o755)
            env = {"PATH": d + ":/usr/bin:/bin", "IPS": "10.42.1.110 10.42.3.69"}
            r = subprocess.run(["sh", "-c", m._NODE_NET_SH], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.replace("\n", ""), "to-destination 10.42.1.110:8443 |10.42.1.110=2 10.42.3.69=0 |nwplcy=1 podfw=1")
            env["PATH"] = "/nonexistent"
            r = subprocess.run(["/bin/sh", "-c", m._NODE_NET_SH], env=env, capture_output=True, text=True)
            self.assertEqual(r.stdout.replace("\n", ""), "unreadable|unreadable|unreadable")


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
        patches += [mock.patch.object(m, n, lambda *a, **k: None) for n in ("failure_logs",)]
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
        self.assertEqual([ok for _, ok, _ in m.results], [True, False])


class UncordonAll(unittest.TestCase):
    """settle()'s first node listing retries a transient API error (k3d run
    47182615606: one 503 right after ha_dns_failover_sites failed its
    settle at once, outside the wait)."""

    def test_transient_error_retried_then_uncordons(self):
        calls = {"n": 0}
        nodes = {"items": [{"metadata": {"name": "a"}, "spec": {"unschedulable": True}}, {"metadata": {"name": "b"}, "spec": {}}]}

        def kj(*argv, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise AssertionError("kubectl get nodes -o json: exit 1: Error from server (ServiceUnavailable)")
            return nodes
        k = mock.Mock(return_value="")
        with mock.patch.object(m, "Kj", kj), mock.patch.object(m, "K", k), mock.patch.object(m.time, "sleep", lambda s: None):
            m.uncordon_all(30)
        self.assertEqual(calls["n"], 2)
        k.assert_called_once_with("uncordon", "a")


class KeycloakView(unittest.TestCase):
    """R36-22b: the last Infinispan cluster view's member count in a log."""

    def test_last_view(self):
        log = ("2026 INFO [org.infinispan.CLUSTER] ISPN000094: Received new cluster view for channel ISPN: [keycloak-0-1|1] (2) [keycloak-0-1, keycloak-1-2]\n"
               "2026 INFO [org.infinispan.CLUSTER] ISPN000094: Received new cluster view for channel ISPN: [keycloak-0-1|2] (3) [keycloak-0-1, keycloak-1-2, keycloak-2-3]\n")
        self.assertEqual(m.keycloak_view_size(log), 3)

    def test_first_member(self):
        self.assertEqual(m.keycloak_view_size("ISPN000093: Received new, MERGED cluster view for channel ISPN: [keycloak-1-2|5] (1) [keycloak-1-2]"), 1)

    def test_none(self):
        self.assertIsNone(m.keycloak_view_size("nothing here"))


class RebalanceCountsFromServing(unittest.TestCase):
    """ha_rebalance counts sign-ins only once the packed layout serves one
    (k3d run 48848422671 attempt 1: the packing deleted both forward-auth
    replicas — a direct delete, no PodDisruptionBudget —, they were Ready
    again, but Traefik's health checks of their per-pod names still failed
    for 10 s (no headless record while they weren't Ready): 5 sign-ins
    answered 503 before the descheduler had moved anything, and failed the
    rebalance's limit). The packed layout's own recovery happens while the
    others are still cordoned; the window measures the rebalance."""

    def setUp(self):
        self.events: list[str] = []
        self.answers = [False] * 5 + [True] * 200
        clock = [1000.0]
        test = self

        class FakeSession:
            page = mock.Mock(url="https://portcullis.local/")

            def signin(self):
                ok = test.answers.pop(0)
                test.events.append(f"signin:{'ok' if ok else 'fail'}")
                return ok

        def wl(kind, name):
            return {"kind": kind, "metadata": {"name": name},
                    "spec": {"replicas": 2, "selector": {"matchLabels": {"app": name}}, "template": {"spec": {"volumes": []}}},
                    "status": {"readyReplicas": 2}}
        workloads = {"deployments": [wl("Deployment", "keycloak"), wl("Deployment", "sessions-sentinel")],
                     "statefulsets": [wl("StatefulSet", "forward-auth")]}
        servers = {"items": [{"metadata": {"name": f"s{i}"}} for i in range(3)]}

        def kj(*argv, **kw):
            if argv[:2] == ("get", "nodes"):
                return servers
            if argv[-1] in workloads:
                return {"items": workloads[argv[-1]]}
            return {"items": []}

        def k(*argv, **kw):
            if argv and argv[0] in ("cordon", "uncordon"):
                self.events.append(argv[0])
            return ""
        calls = {"n": 0}

        def problems(*a):
            calls["n"] += 1
            return ["packed"] if calls["n"] == 1 else []
        placement = type(sys)("placement")
        placement.placement_problems = problems
        patches = [mock.patch.object(m, "Kj", kj), mock.patch.object(m, "K", k),
                   mock.patch.object(m, "pods", lambda ns, sel, ctx=None: []),
                   mock.patch.object(m.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)),
                   mock.patch.object(m.time, "time", lambda: clock[0]),
                   mock.patch.dict(sys.modules, {"placement": placement}),
                   mock.patch.dict(m.state, {"session": FakeSession()})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_packed_layout_recovers_before_the_window(self):
        m.rebalance()
        first_uncordon = self.events.index("uncordon")
        # The failures happened while packed (the others cordoned), and a
        # sign-in served before any node was uncordoned.
        self.assertEqual(self.events[:first_uncordon].count("signin:fail"), 5)
        self.assertIn("signin:ok", self.events[:first_uncordon])
        self.assertNotIn("signin:fail", self.events[first_uncordon:])

    def test_failures_in_the_window_still_fail(self):
        self.answers = [True] + [False] * 4 + [True] * 200
        with self.assertRaisesRegex(AssertionError, "4 of 5 sign-ins failed while rebalancing"):
            m.rebalance()


class SecondHubPolicies(unittest.TestCase):
    """ha_hub_lease_handover's second Hub (component hub-e2e-second, out of
    the hub Service) gets the Hub's own NetworkPolicies: the chart's
    kube-api policy selects component in (hub, traefik), so without a copy
    the second Hub's every new connection to the API was refused by
    default-deny (kube-router answers icmp port unreachable) and it reached
    the Lease only over a connection made before kube-router installed its
    pod chain (k3d run 48848422671 attempt 2: "Error retrieving lease lock
    ... connect: connection refused", the Lease never taken)."""

    HUB = {"portcullis.io/component": "hub", "portcullis.io/net-portcullis": "true", "portcullis.io/egress": "true"}
    SECOND = dict(HUB, **{"portcullis.io/component": "hub-e2e-second", "portcullis.io/e2e-second": "hub-e2e-second-1"})

    def test_second_hub_pod_carries_its_policy_label(self):
        live = {"metadata": {"name": "hub-1", "labels": dict(self.HUB, **{"pod-template-hash": "abc"}), "annotations": {}},
                "spec": {"containers": [{"name": "hub"}], "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "hub-data"}}], "nodeName": "n"},
                "status": {"phase": "Running", "containerStatuses": [{"ready": True}]}}
        with mock.patch.object(m, "pods", lambda ns, sel, ctx=None: [live]):
            pod = m.second_hub("hub-e2e-second-1")
        self.assertEqual(pod["metadata"]["labels"], self.SECOND)
        self.assertEqual(pod["spec"]["volumes"], [{"name": "d", "emptyDir": {}}])

    def pol(self, name, selector, types=("Egress",)):
        return {"metadata": {"name": name, "namespace": m.NS, "uid": "u", "resourceVersion": "1", "labels": {"x": "y"}},
                "spec": {"podSelector": selector, "policyTypes": list(types), "egress": [{"to": [{"ipBlock": {"cidr": "10.215.0.1/32"}}]}]}}

    def test_only_policies_selecting_the_hub_but_not_the_second(self):
        pols = [self.pol("kube-api", {"matchExpressions": [{"key": "portcullis.io/component", "operator": "In", "values": ["hub", "traefik"]}]}),
                self.pol("hub-to-nodeadm", {"matchLabels": {"portcullis.io/component": "hub"}}),
                self.pol("default-deny", {}, ("Ingress", "Egress")),
                self.pol("egress-internet", {"matchLabels": {"portcullis.io/egress": "true"}}),
                self.pol("to-postgres", {"matchExpressions": [{"key": "portcullis.io/component", "operator": "In", "values": ["keycloak"]}]}),
                self.pol("not-hub", {"matchExpressions": [{"key": "portcullis.io/component", "operator": "NotIn", "values": ["hub"]}]})]
        out = m.second_hub_policies(pols, self.HUB, self.SECOND, "hub-e2e-second-1")
        self.assertEqual([p["metadata"]["name"] for p in out], ["hub-e2e-second-1-kube-api", "hub-e2e-second-1-hub-to-nodeadm"])
        for p in out:
            # Only that pod (its own label, which second_hub sets).
            self.assertEqual(p["spec"]["podSelector"], {"matchLabels": {"portcullis.io/e2e-second": "hub-e2e-second-1"}})
            self.assertEqual(p["metadata"]["labels"], {"portcullis.io/e2e-second": "hub-e2e-second-1"})
            self.assertNotIn("uid", p["metadata"])
            self.assertNotIn("resourceVersion", p["metadata"])
            self.assertEqual(p["spec"]["egress"], [{"to": [{"ipBlock": {"cidr": "10.215.0.1/32"}}]}])

    def test_selector_semantics(self):
        self.assertTrue(m.label_selects({}, {"a": "1"}))
        self.assertTrue(m.label_selects({"matchExpressions": [{"key": "a", "operator": "Exists"}]}, {"a": "1"}))
        self.assertFalse(m.label_selects({"matchExpressions": [{"key": "a", "operator": "DoesNotExist"}]}, {"a": "1"}))
        self.assertTrue(m.label_selects({"matchExpressions": [{"key": "b", "operator": "NotIn", "values": ["1"]}]}, {"a": "1"}))
        self.assertFalse(m.label_selects({"matchLabels": {"a": "1", "b": "2"}}, {"a": "1"}))
        with self.assertRaises(AssertionError):
            m.label_selects({"matchExpressions": [{"key": "a", "operator": "Gt", "values": ["1"]}]}, {"a": "1"})


class MtlsProbeVerdict(unittest.TestCase):
    """R36-22c: a peer without the cluster's certificate is refused; a closed
    port never counts as a refusal."""

    def test_refused(self):
        self.assertEqual(m.mtls_probe_problem("SERVER-TLS CN=keycloak\nREFUSED SSLHandshakeException: bad_certificate\n", "rogue"), "")
        self.assertEqual(m.mtls_probe_problem("CONNECTED\nREFUSED EOF\n", "plain"), "")

    def test_accepted_fails(self):
        self.assertIn("not refused", m.mtls_probe_problem("SERVER-TLS CN=keycloak\nACCEPTED\n", "nocert"))

    def test_closed_port_isnt_a_refusal(self):
        self.assertIn("never answered", m.mtls_probe_problem("REFUSED ConnectException: Connection refused\n", "nocert"))
        self.assertIn("never answered", m.mtls_probe_problem("REFUSED ConnectException\n", "plain"))


class DnsProbeTally(unittest.TestCase):
    """ha_coredns_node_kill reads the probe pod's own lookup log (main run
    53217151648: a kubectl exec per lookup hung on the control plane)."""

    LOG = "lookup 99 0\nlookup 100 0\nlookup 101 1\nnoise\nlookup 150 0\nlookup 189 0\nlookup 190 1\nlookup x 0\n"

    def test_window(self):
        # 99 is before the kill, 190 past the 90 s window.
        self.assertEqual(m.dns_probe_tally(self.LOG, 100.4, 90), (4, 1, 189))

    def test_empty(self):
        self.assertEqual(m.dns_probe_tally("", 100, 90), (0, 0, -1))

    def test_timed_out_lookup_fails(self):
        self.assertEqual(m.dns_probe_tally("lookup 100 143\n", 100, 90), (1, 1, 100))

    def test_loop_shape(self):
        self.assertIn("timeout 10 nslookup kubernetes.default.svc.cluster.local", m.DNS_PROBE_LOOP)
        self.assertIn('echo "lookup $s $?"', m.DNS_PROBE_LOOP)


class HostCareHelpers(unittest.TestCase):
    """ha_hostcare_settings_roundtrip's readers of nodeadm's GET /v1/hostcare
    (plan 05 Task 7A)."""

    ANS = {"v": 1, "settings": None, "windows": [], "nodes": [
        {"node": "k3d-ha-agent-0", "enabled": False, "reported_at": None, "status": None, "zone": None, "last_off": None},
        {"node": "k3d-ha-server-0", "enabled": False, "reported_at": None, "status": None, "zone": None,
         "last_off": {"actor": "admin", "at": "2026-12-30T10:00:00Z"}}]}

    def test_time(self):
        self.assertEqual(m.hc_time("1970-01-01T00:01:00Z"), 60)
        for bad in ("2026-12-30T10:00:00.5Z", "2026-12-30T10:00:00+00:00", "", None):
            with self.assertRaises(AssertionError):
                m.hc_time(bad)

    def test_node(self):
        self.assertEqual(m.hc_node(self.ANS, "k3d-ha-server-0")["last_off"]["actor"], "admin")
        with self.assertRaises(AssertionError):
            m.hc_node(self.ANS, "k3d-ha-server-9")

    def test_all_off(self):
        m.hc_all_off(self.ANS, "t")
        import copy
        on = copy.deepcopy(self.ANS)
        on["nodes"][0]["enabled"] = True
        with self.assertRaises(AssertionError):
            m.hc_all_off(on, "t")
        rep = copy.deepcopy(self.ANS)
        rep["nodes"][1]["status"] = {"v": 1}
        with self.assertRaises(AssertionError):
            m.hc_all_off(rep, "t")

    def test_registered_and_sharded(self):
        import scenarios
        self.assertIn("ha_hostcare_settings_roundtrip", scenarios.known([HERE / "e2e" / "e2e_ha.py"])["e2e_ha.py"])
        import json
        shards = json.loads((HERE.parent / ".github/ci/e2e-ha-k3d-shards.json").read_text())["shards"]
        self.assertEqual(sum(s.count("ha_hostcare_settings_roundtrip") for s in shards), 1)


if __name__ == "__main__":
    unittest.main()
