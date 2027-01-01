#!/usr/bin/env python3
"""Unit tests: e2e-servers / e2e-servers-podman workers never pull a known
image themselves (CI unit-tests, PyYAML from tests/k8s-requirements.txt).

A worker (a docker:dind container, or the rootless Podman container) has
its own engine: none of the runner's ghcr login, Docker Hub mirror or
pull-retry.sh. Its pulls failed worker joins on ghcr's "error from
registry: retry-after …, allowed: 44000/minute" (flaky-tests rows 22/23,
55). .github/ci/e2e-servers-worker.sh's hand_over gives every worker the
runner's copy of each image by digest instead. These keep it that way:

1. the script's image list (`e2e-servers-worker.sh images`) is exactly
   the pinned images of docker-compose.worker.yml, of every CI template
   e2e-servers-setup.sh gives the Hub, and of every image e2e_servers.py
   or e2e-servers-rogue.sh runs on a worker from the job's environment;
   each is pinned tag@sha256;
2. both worker kinds call hand_over before worker join (stdin never the
   dind join code);
3. no worker-side pull outside pull-retry.sh: no `docker|podman pull` in
   the worker script, the rogue script or e2e_servers.py's worker calls
   (the detector is tested on known-bad lines too);
4. both jobs set those environment images and pre-pull core's ghcr images
   with pull-retry.sh (the runner's copies).

Run: /tmp/k8s-venv/bin/python tests/test_ci_worker_images.py
"""
import os
import re
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
JOBS = ("e2e-servers", "e2e-servers-podman")
WORKER = ROOT / ".github/ci/e2e-servers-worker.sh"
SETUP = ROOT / ".github/ci/e2e-servers-setup.sh"
ROGUE = ROOT / ".github/ci/e2e-servers-rogue.sh"
E2E = ROOT / "tests/e2e/e2e_servers.py"
PIN_RE = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)\s*$", re.M)
# A pull by an engine: a line naming one (docker, podman, the worker
# script's wengine / wexec / pexec) with a bare `pull` word after it
# (shell or an argument list: "docker", "pull"); never pull-retry.sh.
PULL_RE = re.compile(r"""\b(docker|podman|wengine|wexec|pexec)\b.*(?<![\w.-])pull(?![\w.-])""")


def job_env(name):
    return {k: str(v) for k, v in (CI["jobs"][name].get("env") or {}).items()}


def pinned_images(path):
    """Every image: of a compose file, no variable ones (the agent's)."""
    return {m for m in IMAGE_RE.findall(path.read_text()) if "$" not in m}


def setup_templates():
    """The CI templates e2e-servers-setup.sh copies into the Hub's source."""
    m = re.search(r"cp -r ((?:/src/[a-z0-9-]+ )+)/data/repos/ci/", SETUP.read_text())
    assert m, "e2e-servers-setup.sh: no `cp -r /src/… /data/repos/ci/` line"
    return {p.removeprefix("/src/") for p in m.group(1).split()}


def worker_env_images():
    """The job-environment images e2e_servers.py and the rogue script run
    on a worker (wexec(…, os.environ["X"]…) / `$W" exec w1 … $X`)."""
    names = set()
    for call in re.findall(r"wexec\((.*)", E2E.read_text()):
        names |= set(re.findall(r'os\.environ\["([A-Z_]+)"\]', call))
    for line in ROGUE.read_text().splitlines():
        if re.search(r'"\$W" (exec|compose) ', line):
            names |= set(re.findall(r"\$\{?([A-Z_]*(?:IMG|IMAGE|ALPINE)[A-Z_]*)\}?", line)) - {"AGENT_IMAGE"}
    return names


def worker_pulls(text):
    """Lines of text that pull with an engine, not through pull-retry.sh."""
    return [ln.strip() for ln in text.splitlines()
            if PULL_RE.search(ln) and "pull-retry.sh" not in ln and not ln.lstrip().startswith("#")]


def script_images(env):
    e = dict(os.environ, RUNNER_IP="192.0.2.1", **env)
    p = subprocess.run(["bash", str(WORKER), "images"], cwd=ROOT, env=e, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, f"e2e-servers-worker.sh images: exit {p.returncode}: {p.stderr}"
    return p.stdout.split()


def case_branch(text, kind):
    """The body of the worker script's `  <kind>)` case branch."""
    m = re.search(rf"^  {kind}\)\n(.*?)^    rt=[a-z]+ ;;$", text, re.M | re.S)
    assert m, f"e2e-servers-worker.sh: no `{kind})` branch ending in rt=…"
    return m.group(1)


class WorkerImages(unittest.TestCase):
    def test_list_is_whole_and_pinned(self):
        script_templates = re.search(r"^CI_TEMPLATES=\(([^)]*)\)$", WORKER.read_text(), re.M)
        self.assertTrue(script_templates, "e2e-servers-worker.sh: no CI_TEMPLATES=(…)")
        self.assertEqual(set(script_templates.group(1).split()), setup_templates(),
                         "CI_TEMPLATES isn't the set of templates e2e-servers-setup.sh gives the Hub")
        env_names = worker_env_images()
        self.assertIn("ALPINE", env_names, "e2e_servers.py's marker runs $ALPINE on w1: the scan found nothing")
        for job in JOBS:
            env = job_env(job)
            want = pinned_images(ROOT / "docker-compose.worker.yml")
            for t in setup_templates():
                want |= pinned_images(ROOT / "tests/e2e/apps" / t / "compose.yml")
            for n in env_names:
                self.assertIn(n, env, f"{job}: {n} (run on a worker) isn't in the job's env")
                want.add(env[n])
            got = script_images(env)
            self.assertEqual(len(got), len(set(got)), f"{job}: duplicates in {got}")
            self.assertEqual(set(got), want, f"{job}: the images every worker gets from the runner")
            for ref in got:
                self.assertRegex(ref, PIN_RE, f"{ref}: not pinned tag@sha256")

    def test_ghcr_socket_proxy_listed(self):
        # The image of the 44000/minute failures (jobs 161408533900,
        # 161579815551, 162186970138, 164480089736).
        got = script_images(job_env("e2e-servers"))
        self.assertTrue(any(r.startswith("ghcr.io/linuxserver/socket-proxy:") for r in got), got)

    def test_both_kinds_hand_over_before_join(self):
        text = WORKER.read_text()
        dind, podman = case_branch(text, "dind"), case_branch(text, "podman")
        self.assertRegex(dind, r"(?m)^    hand_over \"\$name\" </dev/null$",
                         "dind: hand_over must not read the script's stdin (the join code)")
        self.assertIn('hand_over "$name"', podman)
        self.assertIn("} </dev/null", podman, "podman: the setup block's stdin is /dev/null")
        tail = text[text.index("    rt=podman ;;"):]
        self.assertIn("worker join", tail, "worker join comes after both branches")
        self.assertNotIn("hand_pinned", text, "hand_pinned was replaced by hand_over")

    def test_no_worker_side_pull(self):
        for path in (WORKER, ROGUE):
            self.assertEqual(worker_pulls(path.read_text()), [], f"{path.name}: a pull outside pull-retry.sh")
        calls = "\n".join(re.findall(r"(?:wexec|wroot|pexec)\(.*", E2E.read_text()))
        self.assertEqual(worker_pulls(calls), [], "e2e_servers.py: a worker-side pull")

    def test_pull_detector(self):
        bad = [
            'docker exec "e2e-$n" docker pull ghcr.io/linuxserver/socket-proxy:3.4.11@sha256:' + "0" * 64,
            'pexec "$n" podman pull "$ref"',
            'wexec("w1", "docker", "pull", os.environ["ALPINE"])',
            'wengine "$n" image pull "$ref"',
        ]
        for ln in bad:
            self.assertEqual(worker_pulls(ln), [ln], ln)
        for ln in ['wexec "$n" bash .github/ci/pull-retry.sh "$ref"', "# docker pull in a comment",
                   'docker save "$ref" | wengine "$n" load -q']:
            self.assertEqual(worker_pulls(ln), [], ln)

    def test_runner_pre_pulls_ghcr(self):
        for job in JOBS:
            runs = [s.get("run", "") for s in CI["jobs"][job]["steps"]]
            self.assertIn("bash .github/ci/pull-retry.sh --ghcr-core", [r.strip() for r in runs],
                          f"{job}: the runner's copies of core's ghcr images")


if __name__ == "__main__":
    unittest.main()
