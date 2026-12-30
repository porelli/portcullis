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


def has_precheck(job):
    return any(s.get("run", "").strip() == PRECHECK_RUN for s in job.get("steps", []))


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
            self.assertEqual(steps[1].get("run", "").strip(), PRECHECK_RUN, f"{n}: the pre-check isn't the step right after checkout")
            self.assertLessEqual(int(steps[1].get("timeout-minutes", 99)), 5, f"{n}: the pre-check needs a short timeout")
            self.assertNotIn("if", steps[1], f"{n}: the pre-check always runs")
            self.assertEqual(sum(has_precheck({"steps": [s]}) for s in steps), 1, f"{n}: one pre-check")

    def test_not_on_self_hosted_only_jobs(self):
        for n in ("e2e-ha-vm", "e2e-ha-k3d-ec2", "e2e-hostcare-vm"):
            self.assertFalse(has_precheck(JOBS[n]), n)

    def test_the_script_is_shared(self):
        # No copy-pasted check: the ss literal in ci.yml only in the logs
        # steps (failure() / always()), never in a normal step.
        for n, j in JOBS.items():
            for s in j.get("steps", []):
                if SS in s.get("run", ""):
                    self.assertIn(s.get("if"), ("failure()", "always()"), f"{n}: {s.get('name')}: the ss line in a normal step")


if __name__ == "__main__":
    unittest.main()
