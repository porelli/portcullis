#!/usr/bin/env python3
"""Unit tests for ci.yml's port 80 / 443 pre-check (CI unit-tests, PyYAML
from tests/k8s-requirements.txt).

GitHub's outbound-proxy on 127.0.0.2:443 (actions/runner-images#15496)
makes Traefik's 0.0.0.0:443 bind fail on some hosted VMs. Every job that
publishes the runner's :80 / :443 runs .github/ci/port443-precheck.sh right
after checkout (a fast failure that ci-flake-rerun.yml re-runs on another
VM), and its failure logs print the `ss` line flake-rerun.sh reads for a
late bind refusal. The two go together:

1. the jobs with the pre-check = the jobs whose steps (or the
   .github/ci scripts they run) print that ss line;
2. the pre-check is the step right after checkout, its run line exact,
   with a timeout;
3. the jobs that only ever run on self-hosted runners (the builder, EC2)
   don't have it: there is no outbound-proxy there and the script would
   skip anyway.

Run: /tmp/k8s-venv/bin/python tests/test_ci_precheck.py
"""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
JOBS = CI["jobs"]

SS = "sudo ss -ltnpH '( sport = :80 or sport = :443 )'"
PRECHECK_RUN = "bash .github/ci/port443-precheck.sh"
SCRIPT_RE = re.compile(r"\.github/ci/([\w.-]+\.sh)")


def job_text(job):
    """Every run: of the job plus the .github/ci scripts it calls (not the
    pre-check itself, which runs the same ss)."""
    parts = []
    for step in job.get("steps", []):
        run = step.get("run", "")
        parts.append(run)
        for name in SCRIPT_RE.findall(run):
            if name != "port443-precheck.sh":
                p = ROOT / ".github/ci" / name
                if p.is_file():
                    parts.append(p.read_text())
    return "\n".join(parts)


PRECHECK_NETNS = PRECHECK_RUN + " --netns"
NETNS_UP = "bash .github/ci/stack-netns.sh up"
NETNS_DOWN = "bash .github/ci/stack-netns.sh down"
NETNS_SHELL = "bash .github/ci/stack-netns.sh run {0}"
# Reviewed: steps that run on the runner itself in a netns job. e2e-k3s'
# k3s phases: k3s is installed on the runner (pcmesh, the netns client) and
# its Traefik is a ServiceLB hostPort (iptables rules, no listening socket:
# no bind the squatter can refuse); only its Docker phase has the namespace.
ON_RUNNER = {
    "e2e-k3s": re.compile(r"^bash \.github/ci/e2e-k3s-(install\.sh --netns-client|assert\.sh|signout\.sh|collect\.sh"
                          r"|phases\.sh (init|seed|hub|vpn|restore|dest))$"),
}
# e2e-podman's Podman phase: the runner user's systemd manager in a
# namespace of the host's, after the dind is down and Docker stopped.
HOST_UP = "bash .github/ci/stack-netns.sh host-up"
HOST_SHELL = "bash .github/ci/stack-netns.sh host-run {0}"
# A step that runs the product (between the two namespaces, nothing may).
PRODUCT_RE = re.compile(r"\./portcullis|docker compose|python3? tests/e2e/|bash \.github/ci/e2e-")
# A step that runs the product or dials the stack (after `up`, it must run
# in the stack's namespace).
STACK_RE = re.compile(r"\./portcullis|docker compose (up|restart|exec|down|logs|ps)|(^|[ |;(])curl |iptables|/etc/hosts|\bss\b|python3? tests/e2e/|bash \.github/ci/e2e-")


def has_precheck(job):
    return any(s.get("run", "").strip() in (PRECHECK_RUN, PRECHECK_NETNS) for s in job.get("steps", []))


def is_netns_job(job):
    return any(s.get("run", "").strip() == NETNS_UP for s in job.get("steps", []))


class Precheck(unittest.TestCase):
    def test_precheck_jobs_are_the_ss_jobs(self):
        ss_jobs = {n for n, j in JOBS.items() if SS in job_text(j)}
        pre_jobs = {n for n, j in JOBS.items() if has_precheck(j)}
        self.assertEqual(pre_jobs, ss_jobs,
                         "a job publishing :80 / :443 needs both the pre-check step and the ss line in its failure logs")
        # The jobs this was decided for (a new one joins by having both).
        for n in ("build-and-test", "e2e", "e2e-podman", "e2e-k3s", "e2e-servers", "e2e-servers-podman", "e2e-ssh", "e2e-fxa",
                  "e2e-hostcare-local"):
            self.assertIn(n, pre_jobs, n)

    def test_right_after_checkout(self):
        for n, j in JOBS.items():
            if not has_precheck(j):
                continue
            steps = j["steps"]
            self.assertTrue(steps[0].get("uses", "").startswith("actions/checkout@"), f"{n}: first step isn't checkout")
            self.assertEqual(steps[1].get("run", "").strip(), PRECHECK_NETNS if is_netns_job(j) else PRECHECK_RUN,
                             f"{n}: the pre-check isn't the step right after checkout (--netns exactly when the stack has its own namespace)")
            self.assertLessEqual(int(steps[1].get("timeout-minutes", 99)), 5, f"{n}: the pre-check needs a short timeout")
            self.assertNotIn("if", steps[1], f"{n}: the pre-check always runs")
            self.assertEqual(sum(has_precheck({"steps": [s]}) for s in steps), 1, f"{n}: one pre-check")

    def test_not_on_self_hosted_only_jobs(self):
        for n in ("e2e-ha-vm", "e2e-ha-k3d-ec2", "e2e-hostcare-vm"):
            self.assertFalse(has_precheck(JOBS[n]), n)

    def test_netns_jobs(self):
        """A job whose stack has its own namespace (stack-netns.sh): `up`
        right after ghcr-login (its Docker Hub mirror restarts dockerd),
        every later step that runs or dials the stack in that namespace,
        `down` always and last."""
        netns = {n for n, j in JOBS.items() if is_netns_job(j)}
        self.assertLessEqual({"e2e-mail", "e2e-k3s", "e2e-servers", "e2e-servers-podman", "e2e-podman"}, netns)
        for n in netns:
            steps = JOBS[n]["steps"]
            up = next(i for i, s in enumerate(steps) if s.get("run", "").strip() == NETNS_UP)
            self.assertIn("ghcr-login", steps[up - 1].get("uses", ""), f"{n}: `up` isn't right after ghcr-login")
            self.assertFalse(any("docker" in s.get("run", "") or s.get("uses", "").startswith("./.github/actions/")
                                 for s in steps[:up - 1]), f"{n}: a Docker step before the namespace is up")
            self.assertEqual(steps[-1].get("run", "").strip(), NETNS_DOWN, f"{n}: `down` isn't the last step")
            self.assertEqual(steps[-1].get("if"), "always()", f"{n}: `down` must always run")
            host =[i for i, s in enumerate(steps) if s.get("run", "").strip() == HOST_UP]
            end = len(steps) - 1
            if host:
                # The second shape (e2e-podman): the dind's `down` before
                # Docker stops, then `host-up`, then every stack step in the
                # host namespace's shell.
                self.assertEqual(len(host), 1, f"{n}: one host-up")
                hu = host[0]
                mid = [i for i, s in enumerate(steps[:hu]) if s.get("run", "").strip() == NETNS_DOWN]
                self.assertEqual(len(mid), 1, f"{n}: host-up needs the dind's `down` before it")
                end = mid[0]
                self.assertNotIn("if", steps[end], f"{n}: the dind's `down` before host-up is a normal step")
                stop = [i for i in range(end + 1, hu) if "systemctl disable --now docker" in steps[i].get("run", "")]
                self.assertTrue(stop, f"{n}: Docker isn't stopped between the dind's `down` and host-up")
                for s in steps[end + 1:hu]:
                    self.assertFalse(PRODUCT_RE.search(s.get("run", "")), f"{n}: {s.get('name')}: runs the product outside both namespaces")
                    self.assertNotIn(s.get("shell"), (NETNS_SHELL, HOST_SHELL), f"{n}: {s.get('name')}: a namespace shell between the two")
                for s in steps[hu + 1:-1]:
                    if STACK_RE.search(s.get("run", "")):
                        self.assertEqual(s.get("shell"), HOST_SHELL, f"{n}: {s.get('name')}: runs or dials the stack outside the host namespace")
            for s in steps[up + 1:end]:
                if STACK_RE.search(s.get("run", "")) and not (n in ON_RUNNER and ON_RUNNER[n].search(s.get("run", ""))):
                    self.assertEqual(s.get("shell"), NETNS_SHELL, f"{n}: {s.get('name')}: runs or dials the stack outside its namespace")
        for n, j in JOBS.items():
            if n not in netns:
                self.assertFalse(any(s.get("run", "").strip() in (PRECHECK_NETNS, HOST_UP) or s.get("shell") in (NETNS_SHELL, HOST_SHELL)
                                     for s in j.get("steps", [])), f"{n}: --netns / a namespace shell without `up`")

    def test_the_script_is_shared(self):
        # No copy-pasted check: the ss literal in ci.yml only in the logs
        # steps (failure() / always()), never in a normal step.
        for n, j in JOBS.items():
            for s in j.get("steps", []):
                if SS in s.get("run", ""):
                    self.assertIn(s.get("if"), ("failure()", "always()"), f"{n}: {s.get('name')}: the ss line in a normal step")


if __name__ == "__main__":
    unittest.main()
