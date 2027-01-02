#!/usr/bin/env python3
"""Unit tests for CI's on-demand EC2 runners and the e2e-ha-vm golden
snapshots' workflow logic (CI unit-tests, PyYAML from tests/k8s-requirements.txt):

1. every action in ci.yml and ec2-reaper.yml is pinned by a full commit SHA;
2. the EC2 jobs run only for a workflow_dispatch with runner=ec2 (their
   `if`s evaluated for push, pull_request, workflow_call and the other
   runners), the GitHub-hosted HA k3d jobs step aside then, and no job a
   pull_request reaches names the runner App, an AWS role or id-token;
3. the runner launch: JIT, IMDSv2 hop 1, the unique per-run label, on-demand
   by default (spot then on-demand opt-in), the bootstrap's no-reboot guard
   and its 4 h shutdown, the AMI pin;
4. the IAM documents: OIDC trust only for this repo's workflow_dispatch of
   ci.yml (and the reaper's schedule on main), never pull_request; the
   instance-type allowlist = ci.yml's ec2_type choices; tag-scoped
   terminate; the HA VM role (EC2 golden snapshots) tag- and
   region-scoped with tags only at creation; no account id or resource id
   in the repo;
5. the reaper: hourly, 5 h, only schedule / workflow_dispatch; reap.sh
   against a fake `aws` (only instances older than 5 h; a run's / a leg's
   filters);
6. plan.py: every e2e_ha.py main scenario in exactly one shard, the legs for
   the jobs / scenarios inputs, labels unique per run;
7. vm_base: golden / refresh need runner=builder and no keep; refresh skips
   the drills; the restore runs before keep-check.

Run: /tmp/k8s-venv/bin/python tests/test_ci_ec2.py
"""
import json
from datetime import datetime
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / ".github/ci/ec2-runner"))
from test_ci_concurrency import evaluate, interpolate  # noqa: E402
import fleet  # noqa: E402
import plan  # noqa: E402

CI_TEXT = (ROOT / ".github/workflows/ci.yml").read_text()
CI = yaml.safe_load(CI_TEXT)
REAPER = yaml.safe_load((ROOT / ".github/workflows/ec2-reaper.yml").read_text())
EC2 = ROOT / ".github/ci/ec2-runner"
EC2_JOBS = ("ec2-plan", "ec2-start", "e2e-ha-k3d-ec2", "ec2-stop")
ON = CI.get("on", CI.get(True))


def cond(job, c):
    src = CI["jobs"][job].get("if", "true")
    src = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", src.strip(), flags=re.S)
    return bool(evaluate(src, c))


def ctx(event, **inputs):
    base = {"jobs": "", "runner": "", "scenarios": "", "keep": False, "fail_fast": "", "vm_base": "", "ec2_type": ""}
    base.update(inputs)
    if event != "workflow_dispatch":
        base = {k: "" for k in base} if event == "workflow_call" else {}
        base.update({"jobs": inputs.get("jobs", "all")} if event == "workflow_call" else {})
    legs = json.dumps([{"leg": "1", "label": "pc-ec2-1-1-1-00000000"}])
    return {"github": {"event_name": event, "ref": "refs/heads/main", "run_id": "1", "run_attempt": "1"}, "inputs": base,
            "needs": {"jobs-input": {"result": "success"}, "ec2-plan": {"result": "success"},
                      "ec2-start": {"result": "success"},
                      "ec2-launch": {"result": "success" if base.get("runner") == "ec2-all" else "skipped",
                                     "outputs": {"legs": legs if base.get("runner") == "ec2-all" else ""}}}}


def uses(doc):
    for name, job in doc["jobs"].items():
        for st in job.get("steps", []):
            if "uses" in st:
                yield name, st["uses"]


class Pins(unittest.TestCase):
    def test_every_action_pinned_by_sha(self):
        for doc in (CI, REAPER):
            for job, u in uses(doc):
                if u.startswith("./"):
                    continue
                self.assertRegex(u, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", f"{job}: {u} isn't pinned by a commit SHA")

    def test_the_new_actions_carry_their_version(self):
        text = CI_TEXT + (ROOT / ".github/workflows/ec2-reaper.yml").read_text()
        for a in ("machulav/ec2-github-runner", "actions/create-github-app-token", "aws-actions/configure-aws-credentials"):
            lines = [l for l in text.splitlines() if f"uses: {a}@" in l]
            self.assertTrue(lines, a)
            for l in lines:
                self.assertRegex(l, r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$", l)
            self.assertEqual(len({l.strip().split("@")[1] for l in lines}), 1, f"{a}: one pin everywhere")


class Gating(unittest.TestCase):
    def test_runner_choice_has_ec2(self):
        r = ON["workflow_dispatch"]["inputs"]["runner"]
        self.assertEqual(r["options"], ["github", "builder", "ec2", "ec2-all"])
        self.assertEqual(r["default"], "github")
        self.assertNotIn("runner", ON["workflow_call"]["inputs"])

    def test_ec2_jobs_only_on_dispatch_with_ec2(self):
        for job in EC2_JOBS:
            for ev in ("push", "pull_request", "workflow_call"):
                self.assertFalse(cond(job, ctx(ev)), f"{job} runs on {ev}")
            for r in ("github", "builder", ""):
                self.assertFalse(cond(job, ctx("workflow_dispatch", jobs="all", runner=r)), f"{job} runs with runner={r}")
            self.assertTrue(cond(job, ctx("workflow_dispatch", jobs="e2e-ha-k3d", runner="ec2")), job)
        self.assertFalse(cond("ec2-plan", ctx("workflow_dispatch", jobs="e2e-signin", runner="ec2")))
        self.assertTrue(cond("ec2-plan", ctx("workflow_dispatch", jobs="e2e-ha-k3d-sites", runner="ec2")))

    def test_ec2_stop_always_after_a_plan(self):
        c = ctx("workflow_dispatch", jobs="e2e-ha-k3d", runner="ec2")
        c["_status"] = "failure"
        self.assertTrue(cond("ec2-stop", c))
        self.assertIn("always()", CI["jobs"]["ec2-stop"]["if"])
        # Each mode's stop waits only for the jobs that may run on its EC2
        # runners: runner=ec2's idle HA instances aren't held up by the moved
        # jobs queued on GitHub.
        self.assertEqual(set(CI["jobs"]["ec2-stop"]["needs"]), {"ec2-plan", "ec2-start", "e2e-ha-k3d-ec2"})
        self.assertEqual(set(CI["jobs"]["ec2-all-stop"]["needs"]), {"ec2-launch", "e2e-ha-k3d-ec2", *fleet.MOVED})
        self.assertFalse(cond("ec2-all-stop", c))
        c = ctx("workflow_dispatch", jobs="all", runner="ec2-all")
        c["_status"] = "failure"
        self.assertFalse(cond("ec2-stop", c))
        self.assertTrue(cond("ec2-all-stop", c))
        self.assertIn("always()", CI["jobs"]["ec2-all-stop"]["if"])
        c["needs"]["ec2-launch"]["result"] = "skipped"  # jobs-input failed: nothing started
        self.assertFalse(cond("ec2-all-stop", c))
        for ev in ("push", "pull_request", "workflow_call"):
            self.assertFalse(cond("ec2-all-stop", ctx(ev)), ev)
        for r in ("github", "builder", "ec2", ""):
            self.assertFalse(cond("ec2-all-stop", ctx("workflow_dispatch", jobs="all", runner=r)), r)

    def test_hosted_ha_k3d_jobs_step_aside_for_ec2(self):
        for job in ("e2e-ha-k3d", "e2e-ha-k3d-sites"):
            self.assertTrue(cond(job, ctx("push")), job)
            self.assertTrue(cond(job, ctx("pull_request")), job)
            self.assertTrue(cond(job, ctx("workflow_dispatch", jobs="e2e-ha-k3d", runner="github")), job)
            for r in ("ec2", "ec2-all"):
                self.assertFalse(cond(job, ctx("workflow_dispatch", jobs="e2e-ha-k3d", runner=r)), job)

    def test_no_pull_request_job_holds_cloud_credentials(self):
        for name, job in CI["jobs"].items():
            text = yaml.safe_dump(job)
            sensitive = any(k in text for k in ("RUNNER_APP_", "AWS_CI_", "EC2_RUNNER_NETWORK", "id-token"))
            if not sensitive:
                continue
            for ev in ("push", "pull_request", "workflow_call"):
                self.assertFalse(cond(name, ctx(ev)), f"{name} holds cloud credentials and runs on {ev}")

    def test_ec2_labels_only_from_the_plan(self):
        j = CI["jobs"]["e2e-ha-k3d-ec2"]
        self.assertEqual(j["runs-on"], "${{ contains(matrix.leg.label, format('-{0}-{1}-', github.run_id, github.run_attempt))"
                                       " && matrix.leg.label || 'ubuntu-26.04' }}")
        for runner in ("ec2", "ec2-all"):
            c = ctx("workflow_dispatch", jobs="e2e-ha-k3d", runner=runner)
            c["github"].update(run_id="53", run_attempt="1")
            c["matrix"] = {"leg": {"label": "pc-ec2-53-1-2-0000abcd"}}
            self.assertEqual(interpolate(j["runs-on"], c), "pc-ec2-53-1-2-0000abcd")
            # "Re-run failed jobs": attempt 2 keeps attempt 1's plan / launch
            # outputs, whose runners are gone (a label nobody serves would
            # queue up to 24 h): GitHub's runner instead, as e2e-ha-k3d.
            c["github"]["run_attempt"] = "2"
            self.assertEqual(interpolate(j["runs-on"], c), "ubuntu-26.04")
            c["github"].update(run_id="531", run_attempt="1")  # another run's label never matches
            self.assertEqual(interpolate(j["runs-on"], c), "ubuntu-26.04")
        self.assertEqual(j["strategy"]["matrix"]["leg"],
                         "${{ fromJSON(inputs.runner == 'ec2' && needs.ec2-plan.outputs.legs || needs.ec2-launch.outputs.legs) }}")
        for name, job in CI["jobs"].items():
            if "matrix.leg.label" in str(job.get("runs-on", "")):
                self.assertIn(name, EC2_JOBS)
            if "ec2-launch.outputs" in str(job.get("runs-on", "")):
                self.assertIn(name, fleet.MOVED)

    def test_the_plan_needs_jobs_input(self):
        # jobs-input reads the job names from the jobs' keys, so the EC2 jobs
        # are known names; ec2-plan runs only after it passed.
        self.assertEqual(CI["jobs"]["ec2-plan"]["needs"], "jobs-input")


class Launch(unittest.TestCase):
    def steps(self):
        return [s for s in CI["jobs"]["ec2-start"]["steps"] if str(s.get("uses", "")).startswith("machulav/")]

    def test_market_input(self):
        # A spot reclaim mid-leg loses the leg (run 48466302392: shard 1's
        # instance reclaimed 40 min in), so on-demand is the default and
        # spot (then on-demand if spot can't start) is opt-in.
        m = ON["workflow_dispatch"]["inputs"]["ec2_market"]
        self.assertEqual(m["type"], "choice")
        self.assertEqual(m["options"], ["on-demand", "spot"])
        self.assertEqual(m["default"], "on-demand")
        self.assertNotIn("ec2_market", ON["workflow_call"]["inputs"])

    def test_spot_opt_in_then_on_demand(self):
        st = self.steps()
        self.assertEqual(len(st), 2)
        self.assertEqual(st[0]["with"]["market-type"], "spot")
        self.assertTrue(st[0]["continue-on-error"])
        self.assertEqual(st[0]["if"], "inputs.ec2_market == 'spot'")
        self.assertNotIn("market-type", st[1]["with"])
        self.assertEqual(st[1]["if"], "inputs.ec2_market != 'spot' || steps.spot.outcome == 'failure'")
        clean = [s for s in CI["jobs"]["ec2-start"]["steps"] if s.get("name") == "Clean up the failed spot try"]
        self.assertEqual(clean[0]["if"], "steps.spot.outcome == 'failure'")

    def test_runner_settings(self):
        for s in self.steps():
            w = s["with"]
            self.assertEqual(w["mode"], "start")
            self.assertTrue(w["use-jit"])
            self.assertEqual(w["label"], "${{ matrix.leg.label }}")
            self.assertEqual(w["github-token"], "${{ steps.app.outputs.token }}")
            md = json.loads(w["metadata-options"])
            self.assertEqual(md["HttpTokens"], "required")
            self.assertEqual(md["HttpPutResponseHopLimit"], 1)
            self.assertNotIn("iam-role-name", w)
            self.assertEqual(w["pre-runner-script"], "${{ steps.cfg.outputs.bootstrap }}")
            self.assertEqual(w["ec2-instance-type"], "${{ inputs.ec2_type }}")

    def test_app_token_is_short_lived_and_admin_only(self):
        for job in ("ec2-start", "ec2-stop"):
            st = [s for s in CI["jobs"][job]["steps"] if str(s.get("uses", "")).startswith("actions/create-github-app-token")]
            self.assertEqual(len(st), 1, job)
            w = st[0]["with"]
            self.assertEqual(w["app-id"], "${{ secrets.RUNNER_APP_ID }}")
            self.assertEqual(w["private-key"], "${{ secrets.RUNNER_APP_PRIVATE_KEY }}")
            self.assertEqual({k for k in w if k.startswith("permission-")}, {"permission-administration"})
            self.assertEqual(CI["jobs"][job]["permissions"], {"contents": "read", "id-token": "write"})

    def test_bootstrap_shuts_down_first(self):
        # Before the deadline only the no-reboot guard, every line of it
        # unable to stop the script (`|| true`); its `shutdown -c` (a reboot
        # unattended-upgrades already scheduled) comes before the deadline
        # and never after it.
        lines = [l for l in (EC2 / "bootstrap.sh").read_text().splitlines() if l.strip() and not l.startswith("#")]
        d = next(i for i, l in enumerate(lines) if l.startswith("shutdown -h +240"))
        self.assertTrue(all(l.endswith("|| true") for l in lines[:d]), lines[:d])
        self.assertTrue(any(l.startswith("shutdown -c") for l in lines[:d]))
        self.assertFalse(any("shutdown -c" in l for l in lines[d + 1:]))

    def test_bootstrap_powers_off_when_the_runner_exits(self):
        # Run 52989884767: ec2-stop sat queued over an hour behind the
        # account's 20-job cap with the instance still running. The EXIT
        # trap of the action's setup script (bootstrap.sh is `source`d into
        # it; the JIT run.sh is its last command) powers off when the job is
        # over; set right after the deadline, before anything can fail.
        lines = [l for l in (EC2 / "bootstrap.sh").read_text().splitlines() if l.strip() and not l.startswith("#")]
        d = next(i for i, l in enumerate(lines) if l.startswith("shutdown -h +240"))
        self.assertTrue(lines[d + 1].startswith("trap 'shutdown -h now "), lines[d + 1])
        self.assertTrue(lines[d + 1].endswith("|| true' EXIT"), lines[d + 1])
        self.assertEqual(sum(l.startswith("trap ") for l in lines), 1)

    def test_on_demand_runner_terminates_on_power_off(self):
        steps = CI["jobs"]["ec2-start"]["steps"]
        names = [s.get("name") for s in steps]
        od = next(i for i, s in enumerate(steps) if s.get("id") == "ondemand")
        mod = next(i for i, s in enumerate(steps) if "modify-instance-attribute" in str(s.get("run", "")))
        self.assertGreater(mod, od, names)
        st = steps[mod]
        self.assertEqual(st["if"], "steps.ondemand.outcome == 'success'")
        self.assertEqual(st["env"]["ID"], "${{ steps.ondemand.outputs.ec2-instance-id }}")
        self.assertIn("--instance-initiated-shutdown-behavior Value=terminate", st["run"])
        self.assertIn('--region "$EC2_REGION"', st["run"])
        self.assertEqual(sum("modify-instance-attribute" in str(s.get("run", "")) for s in steps), 1)
        self.assertNotIn("continue-on-error", st)
        m = {s["Sid"]: s for s in json.loads((EC2 / "aws" / "policy-ec2.json").read_text())["Statement"]}["TerminateOnShutdownOnlyRunners"]
        self.assertEqual(m["Action"], "ec2:ModifyInstanceAttribute")
        self.assertEqual(m["Condition"], {"StringEquals": {"aws:ResourceTag/portcullis-ci": "runner",
                                                           "ec2:Attribute/InstanceInitiatedShutdownBehavior": "terminate"}})

    def test_bootstrap_no_reboot_guard(self):
        # Run 48466302392's and 48475936642's shard 3: the account's SSM
        # Patch Manager association (AWS-RunPatchBaseline Install, every
        # managed instance) reached the new runner through its SSM agent
        # 27 s after launch and rebooted it minutes later; a JIT runner never
        # comes back ("lost communication"). The agent goes first (it would
        # also get the runner an instance profile), then a reboot can't
        # start (reboot.target masked: the 4 h deadline is a power-off), and
        # unattended-upgrades can't reboot it either.
        boot = (EC2 / "bootstrap.sh").read_text()
        lines = [l for l in boot.splitlines() if l.strip() and not l.startswith("#")]
        self.assertTrue(lines[0].startswith("snap stop --disable amazon-ssm-agent"), lines[0])
        self.assertTrue(any(l.startswith("pkill -f /snap/amazon-ssm-agent/") for l in lines[:3]), lines[:3])
        self.assertRegex(boot, r"systemctl mask[^\n]*\breboot\.target\b[^\n]*\bctrl-alt-del\.target\b[^\n]*\bkexec\.target\b")
        self.assertNotRegex(boot, r"mask[^\n]*poweroff\.target")
        for u in ("apt-daily.timer", "apt-daily-upgrade.timer", "apt-daily.service", "apt-daily-upgrade.service",
                  "unattended-upgrades.service"):
            self.assertRegex(boot, rf"systemctl stop[^\n]*\b{re.escape(u)}", u)
            self.assertRegex(boot, rf"systemctl mask[^\n]*\b{re.escape(u)}", u)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot "false";', boot)
        self.assertIn("dpkg --configure -a", boot)

    def test_ha_vm_prep_not_ssm_managed(self):
        # The same patch reboot would hit a drill run on the test VMs.
        prep = (ROOT / ".github/ci/e2e-ha-vm-setup.sh").read_text()
        self.assertIn("snap stop --disable amazon-ssm-agent >/dev/null 2>&1 || true", prep)
        self.assertIn("pkill -f /snap/amazon-ssm-agent/ >/dev/null 2>&1 || true", prep)

    def test_bootstrap_yq_pin_is_the_builder_images(self):
        boot = (EC2 / "bootstrap.sh").read_text()
        df = (ROOT / ".github/ci/local/Dockerfile").read_text()
        for k in ("YQ_VERSION", "YQ_SHA256"):
            a = re.search(rf"^{k}=(\S+)$", boot, re.M).group(1)
            b = re.search(rf"^ARG {k}=(\S+)$", df, re.M).group(1)
            self.assertEqual(a, b, k)

    def test_ami_pin(self):
        self.assertRegex(CI["env"]["EC2_RUNNER_AMI"], r"^ami-[0-9a-f]{17}$")
        self.assertEqual(CI["env"]["EC2_REGION"], "us-west-2")

    def test_instances_tagged_for_this_run(self):
        cfg = [s for s in CI["jobs"]["ec2-start"]["steps"] if s.get("id") == "cfg"][0]["run"]
        for k in ("portcullis-ci", "portcullis-ci-run", "portcullis-ci-leg"):
            self.assertIn(f'Key: "{k}"', cfg)
        self.assertIn('Value: "runner"', cfg)
        self.assertIn("::add-mask::$sg", cfg)


class Iam(unittest.TestCase):
    def doc(self, name):
        return json.loads((EC2 / "aws" / name).read_text())

    def test_no_account_or_resource_ids_in_the_repo(self):
        for p in sorted((EC2 / "aws").glob("*.json")) + [EC2 / "aws-setup.sh", ROOT / ".github/workflows/ec2-reaper.yml",
                                                  ROOT / ".github/ci/e2e-ha-vm-golden.sh", EC2 / "ha-vms.sh",
                                                  ROOT / "tests/test_ha_vm_golden.sh"]:
            t = p.read_text()
            self.assertNotRegex(t, r"(?<![0-9a-f])[0-9]{12}(?![0-9])", f"{p.name}: an account id?")
            self.assertNotRegex(t, r"\b(sg|subnet|vpc|i|vol|snap|eipalloc|ami)-[0-9a-f]{8,}\b" if p.name != "ec2-reaper.yml" else r"\b(sg|subnet|vpc)-[0-9a-f]{8,}\b",
                                f"{p.name}: a resource id")
            # No real (public) address: only the documentation, private and loopback ranges.
            for ip in re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", t):
                self.assertRegex(ip, r"^(192\.0\.2|198\.51\.100|203\.0\.113|192\.168)\.|^10\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^127\.|^0\.0\.0\.0$", f"{p.name}: {ip}")
        self.assertNotRegex(CI_TEXT, r"\b(sg|subnet|vpc)-[0-9a-f]{8,}\b")
        self.assertNotRegex(CI_TEXT, r"arn:aws:iam::[0-9]")

    def test_trust_only_dispatch_of_ci_yml(self):
        for name in ("trust-ec2.json", "trust-ha-vm.json"):
            st = self.doc(name)["Statement"]
            self.assertEqual(len(st), 1)
            c = st[0]["Condition"]
            self.assertEqual(c["StringEquals"]["token.actions.githubusercontent.com:aud"], "sts.amazonaws.com")
            sub = c["StringLike"]["token.actions.githubusercontent.com:sub"]
            self.assertEqual(sub, "repo:porelli/portcullis:ref:refs/heads/*:event_name:workflow_dispatch:"
                                  "job_workflow_ref:porelli/portcullis/.github/workflows/ci.yml@refs/heads/*")

    def test_reaper_trust(self):
        sub = self.doc("trust-reaper.json")["Statement"][0]["Condition"]["StringLike"]["token.actions.githubusercontent.com:sub"]
        self.assertEqual(len(sub), 2)
        self.assertIn("ref:refs/heads/main:event_name:schedule:", sub[0])
        for s in sub:
            self.assertTrue(s.startswith("repo:porelli/portcullis:ref:refs/heads/"), s)
            self.assertIn("ec2-reaper.yml@refs/heads/", s)
            self.assertNotIn("pull_request", s)

    def test_no_pull_request_anywhere_in_trust(self):
        for name in ("trust-ec2.json", "trust-ha-vm.json", "trust-reaper.json"):
            self.assertNotIn("pull_request", (EC2 / "aws" / name).read_text())

    def test_run_instances_conditions(self):
        st = {s["Sid"]: s for s in self.doc("policy-ec2.json")["Statement"]}
        inst = st["RunTaggedRunnerInstance"]
        self.assertEqual(inst["Condition"]["StringEquals"]["aws:RequestTag/portcullis-ci"], "runner")
        self.assertEqual(inst["Condition"]["StringEquals"]["ec2:MetadataHttpTokens"], "required")
        types = inst["Condition"]["StringEqualsIfExists"]["ec2:InstanceType"]
        self.assertEqual(sorted(types), sorted(ON["workflow_dispatch"]["inputs"]["ec2_type"]["options"]))
        self.assertEqual(inst["Condition"]["Null"]["ec2:InstanceProfile"], "true")
        img = st["RunFromThePinnedImageIntoTheRunnerNetwork"]["Resource"]
        self.assertIn("arn:aws:ec2:${EC2_REGION}::image/${AMI_ID}", img)
        self.assertEqual(st["TagOnlyAtLaunch"]["Condition"]["StringEquals"]["ec2:CreateAction"], "RunInstances")
        for pol in ("policy-ec2.json", "policy-reaper.json"):
            t = {s["Sid"]: s for s in self.doc(pol)["Statement"]}["TerminateOnlyRunners"]
            self.assertEqual(t["Condition"]["StringEquals"]["aws:ResourceTag/portcullis-ci"], "runner")

    def test_policies_grant_nothing_else(self):
        acts = set()
        for s in self.doc("policy-ec2.json")["Statement"]:
            acts |= set([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
        self.assertEqual(acts, {"ec2:RunInstances", "ec2:CreateTags", "ec2:TerminateInstances", "ec2:GetConsoleOutput",
                                "ec2:ModifyInstanceAttribute", "ec2:DescribeInstances", "ec2:DescribeInstanceStatus"})
        acts = set()
        for s in self.doc("policy-reaper.json")["Statement"]:
            acts |= set([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
        self.assertEqual(acts, {"ec2:DescribeInstances", "ec2:TerminateInstances"})
        acts = set()
        for st in self.doc("policy-ha-vm.json")["Statement"]:
            acts |= set(self.acts(st))
        self.assertEqual(acts, {"ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeVolumes", "ec2:DescribeSnapshots",
                                "ec2:DescribeReplaceRootVolumeTasks", "ec2:StopInstances", "ec2:StartInstances",
                                "ec2:CreateSnapshots", "ec2:CreateTags", "ec2:CreateReplaceRootVolumeTask", "ec2:DeleteSnapshot"})

    @staticmethod
    def acts(st):
        return [st["Action"]] if isinstance(st["Action"], str) else st["Action"]

    @staticmethod
    def res(st):
        return [st["Resource"]] if isinstance(st["Resource"], str) else st["Resource"]

    def test_ha_vm_every_statement_region_scoped(self):
        # Every ARN pinned to the two test regions; "*" only for the
        # Describe calls (which take no resource), pinned by
        # aws:RequestedRegion.
        for st in self.doc("policy-ha-vm.json")["Statement"]:
            self.assertEqual(st["Effect"], "Allow", st["Sid"])
            self.assertNotIn("NotAction", st, st["Sid"])
            self.assertNotIn("NotResource", st, st["Sid"])
            for a in self.acts(st):
                self.assertNotIn("*", a, f"{st['Sid']}: a wildcard action")
            for r in self.res(st):
                if r == "*":
                    self.assertTrue(all(a.startswith("ec2:Describe") for a in self.acts(st)), st["Sid"])
                    self.assertEqual(st["Condition"]["StringEquals"]["aws:RequestedRegion"], ["us-west-2", "us-east-2"], st["Sid"])
                    continue
                self.assertRegex(r, r"^arn:aws:ec2:(us-west-2|us-east-2):(\$\{ACCOUNT_ID\})?:(instance|volume|snapshot|replace-root-volume-task)/\*$",
                                 st["Sid"])
                self.assertEqual(r.startswith("arn:aws:ec2:us-west-2:"), True if "us-west-2" in r else False)
            regions = sorted({r.split(":")[3] for r in self.res(st) if r != "*"})
            if regions:
                self.assertEqual(regions, ["us-east-2", "us-west-2"], st["Sid"])

    def test_ha_vm_tags_only_at_creation(self):
        # Security review rule (2026-12-05, carried from the Lightsail role):
        # nothing may tag an existing resource into scope. ec2:CreateTags only
        # with ec2:CreateAction (the tags of a CreateSnapshots /
        # CreateReplaceRootVolumeTask request), only on the resource that
        # request makes, only with the golden / task tag and its keys.
        # Measured 2026-12-08 with a probe role: a standalone CreateTags on an
        # untagged instance, an untagged volume and a golden snapshot is
        # UnauthorizedOperation.
        tagging = [st for st in self.doc("policy-ha-vm.json")["Statement"] if "ec2:CreateTags" in self.acts(st)]
        self.assertEqual(len(tagging), 2)
        for st in tagging:
            self.assertEqual(self.acts(st), ["ec2:CreateTags"], st["Sid"])
            c = st["Condition"]
            want = {"CreateSnapshots": ("snapshot", "ha-vm-golden"), "CreateReplaceRootVolumeTask": ("replace-root-volume-task", "ha-vm")}
            act = c["StringEquals"]["ec2:CreateAction"]
            self.assertIn(act, want, st["Sid"])
            kind, tag = want[act]
            self.assertTrue(all(r.endswith(f":{kind}/*") for r in self.res(st)), st["Sid"])
            self.assertEqual(c["StringEquals"]["aws:RequestTag/portcullis-ci"], tag, st["Sid"])
            self.assertTrue(any(k.startswith("ForAllValues:") for k in c), f"{st['Sid']}: tag keys unlimited")
        for st in self.doc("policy-ha-vm.json")["Statement"]:
            self.assertNotIn("ec2:DeleteTags", self.acts(st))
            self.assertNotIn("ec2:ModifySnapshotAttribute", self.acts(st))
            self.assertNotIn("ec2:TerminateInstances", self.acts(st))

    def test_ha_vm_writes_are_tag_scoped(self):
        # Every write statement names the test VMs' tag (instances), the
        # golden tag (snapshots) or the request tag of what it creates. Two
        # reviewed statements carry none, because EC2 gives them nothing to
        # check: the volumes CreateSnapshots authorizes (only ever the named
        # instance's attached volumes; a replaced root has no tags) and the
        # new volume a replacement creates (aws:ResourceBeingCreated).
        allowed_untagged = {"SnapshotTheTestVmsAttachedVolumes": "ec2:CreateSnapshots",
                            "ReplaceRootTheNewVolumeOnly": "ec2:CreateReplaceRootVolumeTask"}
        for st in self.doc("policy-ha-vm.json")["Statement"]:
            if all(a.startswith("ec2:Describe") for a in self.acts(st)):
                continue
            cond = json.dumps(st.get("Condition", {}))
            if st["Sid"] in allowed_untagged:
                self.assertEqual(self.acts(st), [allowed_untagged[st["Sid"]]], st["Sid"])
                self.assertTrue(all(r.endswith(":volume/*") for r in self.res(st)), st["Sid"])
                if st["Sid"] == "ReplaceRootTheNewVolumeOnly":
                    self.assertEqual(st["Condition"], {"Bool": {"aws:ResourceBeingCreated": "true"}})
                continue
            self.assertTrue("aws:ResourceTag/portcullis-ci" in cond or "aws:RequestTag/portcullis-ci" in cond,
                            f"{st['Sid']}: a write without a tag condition")
        st = {s["Sid"]: s for s in self.doc("policy-ha-vm.json")["Statement"]}
        rt = lambda sid: st[sid]["Condition"]["StringEquals"]["aws:ResourceTag/portcullis-ci"]
        self.assertEqual(rt("StopStartOnlyTheTestVms"), "ha-vm")
        self.assertEqual(rt("SnapshotOnlyTheTestVms"), "ha-vm")
        self.assertTrue(all(r.endswith(":instance/*") for r in self.res(st["SnapshotOnlyTheTestVms"])))
        self.assertEqual(rt("ReplaceRootOnlyOfTheTestVms"), "ha-vm")
        self.assertTrue(all(r.endswith(":instance/*") for r in self.res(st["ReplaceRootOnlyOfTheTestVms"])))
        self.assertEqual(rt("ReplaceRootOnlyFromGoldenSnapshots"), "ha-vm-golden")
        self.assertEqual(rt("DeleteOnlyGoldenSnapshots"), "ha-vm-golden")
        self.assertEqual(st["CreateOnlyGoldenSnapshots"]["Condition"]["StringEquals"]["aws:RequestTag/portcullis-ci"], "ha-vm-golden")
        self.assertEqual(st["ReplaceRootTasksTaggedAtCreation"]["Condition"]["StringEquals"]["aws:RequestTag/portcullis-ci"], "ha-vm")
        # The single-volume CreateSnapshot (any volume id) is never granted.
        for s_ in st.values():
            self.assertNotIn("ec2:CreateSnapshot", self.acts(s_))


class Reaper(unittest.TestCase):
    def test_triggers(self):
        on = REAPER.get("on", REAPER.get(True))
        self.assertEqual(set(on), {"schedule", "workflow_dispatch"})
        self.assertEqual(on["schedule"], [{"cron": "17 * * * *"}])
        self.assertEqual(REAPER["env"]["REAP_AFTER_HOURS"], "5")
        self.assertIn('reap.sh old "$REAP_AFTER_HOURS"', yaml.safe_dump(REAPER))

    def fake(self, d, instances):
        (d / "instances.txt").write_text(instances)
        aws = d / "aws"
        aws.write_text("""#!/usr/bin/env bash
echo "$*" >> "$FAKE/log"
case "$2" in
  describe-instances)
    f=""; for a in "$@"; do case "$a" in Name=tag:portcullis-ci-run,Values=*) f="run=${a##*=}" ;; Name=tag:portcullis-ci-leg,Values=*) f="$f leg=${a##*=}" ;; esac; done
    while read -r id t run leg; do
      [ -n "$id" ] || continue
      case "$f" in *run=*) [[ "$f" == *"run=$run"* ]] || continue ;; esac
      case "$f" in *leg=*) [[ "$f" == *"leg=$leg"* ]] || continue ;; esac
      printf '%s\\t%s\\n' "$id" "$t"
    done < "$FAKE/instances.txt" ;;
  terminate-instances) echo terminated ;;
esac
""")
        aws.chmod(aws.stat().st_mode | stat.S_IEXEC)

    def run_reap(self, *args, now="2026-12-05T12:00:00Z"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            self.fake(d, "i-old 2026-12-05T06:00:00+00:00 9-1 1\ni-new 2026-12-05T08:30:00+00:00 9-1 2\n"
                         "i-other 2026-12-05T11:00:00+00:00 8-2 sites\n")
            env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}", FAKE=str(d), AWS_REGION="us-west-2",
                       REAP_NOW=str(int(datetime.fromisoformat(now.replace("Z", "+00:00")).timestamp())))
            r = subprocess.run(["bash", str(EC2 / "reap.sh"), *args], env=env, capture_output=True, text=True)
            log = (d / "log").read_text() if (d / "log").exists() else ""
            return r, log

    def test_old_only_past_five_hours(self):
        r, log = self.run_reap("old", "5")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("terminated i-old", r.stdout)
        self.assertNotIn("i-new", r.stdout)
        self.assertIn("Name=tag:portcullis-ci,Values=runner", log)
        self.assertIn("terminate-instances --region us-west-2 --instance-ids i-old", log)

    def test_run_and_leg(self):
        r, _ = self.run_reap("run", "9-1")
        self.assertIn("terminated i-old i-new", r.stdout)
        r, _ = self.run_reap("leg", "9-1", "2")
        self.assertIn("terminated i-new", r.stdout)
        self.assertNotIn("i-old", r.stdout)
        r, _ = self.run_reap("run", "1;rm")
        self.assertEqual(r.returncode, 2)

    def test_nothing(self):
        r, log = self.run_reap("run", "7-1")
        self.assertIn("nothing to terminate", r.stdout)
        self.assertNotIn("terminate-instances", log)


class Plan(unittest.TestCase):
    shards = plan.load()

    def test_shards_cover_every_main_scenario_once(self):
        self.assertEqual(plan.problems(self.shards), [])

    def test_a_missing_scenario_is_caught(self):
        bad = [s[:] for s in self.shards]
        bad[0] = bad[0][1:]
        self.assertTrue(any("in no shard" in p for p in plan.problems(bad)))
        bad = [s[:] for s in self.shards]
        bad[1].append(bad[0][0])
        self.assertTrue(any("is in shards" in p for p in plan.problems(bad)))

    def legs(self, jobs="", scen=""):
        n = iter(range(1000))
        return plan.legs(jobs, scen, "77", "2", self.shards, rand=lambda: f"{next(n):08x}")

    def test_all(self):
        legs = self.legs("e2e-ha-k3d")
        self.assertEqual([l["leg"] for l in legs], ["1", "2", "3", "4", "sites"])
        self.assertEqual([l["admission"] for l in legs], [True, False, False, False, False])
        self.assertEqual(len({l["label"] for l in legs}), 5)
        for l in legs:
            self.assertRegex(l["label"], r"^pc-ec2-77-2-(1|2|3|4|sites)-[0-9a-f]{8}$")
        self.assertEqual(self.legs("all"), self.legs(""))

    def test_sites_only_and_scenarios(self):
        self.assertEqual([l["leg"] for l in self.legs("e2e-ha-k3d-sites")], ["sites"])
        legs = self.legs("e2e-ha-k3d", "ha_n_minus_1 ha_rebalance")
        self.assertEqual([(l["leg"], l["scenarios"]) for l in legs], [("1", "ha_rebalance"), ("3", "ha_n_minus_1")])
        self.assertTrue(legs[0]["admission"])
        self.assertEqual([l["leg"] for l in self.legs("e2e-ha-k3d", "ha_dns_failover_sites")], ["sites"])
        self.assertEqual(self.legs("e2e-signin"), [])

    def test_bad_run_ids(self):
        with self.assertRaises(ValueError):
            plan.legs("", "", "1;x", "1", self.shards)


class EcAll(unittest.TestCase):
    """runner=ec2-all: one launcher and one stop on the builder (fleet.py),
    the moved jobs on their own EC2 runners, push / PR untouched."""
    BUILDER = ["self-hosted", "linux", "x64", "pc-builder"]

    def test_gating(self):
        c = ctx("workflow_dispatch", jobs="all", runner="ec2-all")
        self.assertTrue(cond("ec2-launch", c))
        self.assertTrue(cond("e2e-ha-k3d-ec2", c))
        self.assertFalse(cond("ec2-plan", c))
        self.assertFalse(cond("ec2-start", c))
        c["needs"]["ec2-launch"]["outputs"]["legs"] = "[]"  # no HA leg came up / selected
        self.assertFalse(cond("e2e-ha-k3d-ec2", c))
        for ev in ("push", "pull_request", "workflow_call"):
            self.assertFalse(cond("ec2-launch", ctx(ev)), ev)
        for r in ("github", "builder", "ec2", ""):
            self.assertFalse(cond("ec2-launch", ctx("workflow_dispatch", jobs="all", runner=r)), r)

    def test_launch_and_stop_on_the_builder(self):
        self.assertEqual(CI["jobs"]["ec2-launch"]["runs-on"], self.BUILDER)
        self.assertEqual(CI["jobs"]["ec2-all-stop"]["runs-on"], self.BUILDER)
        self.assertEqual(CI["jobs"]["ec2-stop"]["runs-on"], "ubuntu-latest")
        # one job each, the same steps (a YAML anchor), fleet.py start / stop
        for job in ("ec2-stop", "ec2-all-stop"):
            self.assertEqual(CI["jobs"]["ec2-launch"]["steps"], CI["jobs"][job]["steps"], job)
        run = CI["jobs"]["ec2-launch"]["steps"][-1]
        self.assertEqual(run["run"], "python3 .github/ci/ec2-runner/fleet.py ${{ github.job == 'ec2-launch' && 'start' || 'stop' }}")
        self.assertEqual(run["env"]["NET"], "${{ github.job == 'ec2-launch' && secrets.EC2_RUNNER_NETWORK || '' }}")
        for job in ("ec2-launch", "ec2-stop", "ec2-all-stop"):
            self.assertEqual(CI["jobs"][job]["permissions"], {"contents": "read", "id-token": "write"})
        outs = CI["jobs"]["ec2-launch"]["outputs"]
        self.assertEqual(set(outs), {"legs", *fleet.MOVED})

    def test_moved_jobs(self):
        for job, leg in fleet.MOVED.items():
            j = CI["jobs"][job]
            self.assertEqual(j["needs"], ["jobs-input", "ec2-launch"], job)
            ro = j["runs-on"]
            # Today's label for everything but runner=ec2-all (the builder-switch shape).
            self.assertEqual(ro, "${{ github.event_name == 'workflow_dispatch' && inputs.runner == 'ec2-all' && "
                                 f"contains(needs.ec2-launch.outputs.{job}, format('-{{0}}-{{1}}-', github.run_id, github.run_attempt)) && "
                                 f"needs.ec2-launch.outputs.{job} || 'ubuntu-26.04' }}}}", job)
            for ev in ("push", "pull_request", "workflow_call"):
                self.assertEqual(interpolate(ro, ctx(ev)), "ubuntu-26.04")
                self.assertTrue(cond(job, ctx(ev)), f"{job} on {ev}")
            for r in ("github", "builder", "ec2"):
                self.assertEqual(interpolate(ro, ctx("workflow_dispatch", jobs="all", runner=r)), "ubuntu-26.04")
            c = ctx("workflow_dispatch", jobs="all", runner="ec2-all")
            c["github"].update(run_id="9", run_attempt="1")
            c["needs"]["ec2-launch"]["outputs"][job] = f"pc-ec2-9-1-{leg}-0000aaaa"
            self.assertEqual(interpolate(ro, c), f"pc-ec2-9-1-{leg}-0000aaaa")
            self.assertTrue(cond(job, c))
            # "Re-run failed jobs" (attempt 2): the launch isn't re-run, its
            # outputs still name attempt 1's runners, which are gone — GitHub's
            # runner, never a label nobody serves (queued up to 24 h).
            c["github"]["run_attempt"] = "2"
            self.assertEqual(interpolate(ro, c), "ubuntu-26.04")
            c["github"]["run_attempt"] = "1"
            # its leg didn't come up: GitHub's runner, as with runner=github
            c["needs"]["ec2-launch"] = {"result": "failure", "outputs": {}}
            self.assertEqual(interpolate(ro, c), "ubuntu-26.04")
            self.assertTrue(cond(job, c))
            c["needs"]["jobs-input"]["result"] = "failure"
            self.assertFalse(cond(job, c))
            self.assertFalse(cond(job, ctx("workflow_dispatch", jobs="e2e-signin", runner="ec2-all")))
            self.assertFalse(cond(job, dict(ctx("push"), _status="cancelled")))
            # no cache write from an EC2 runner: saves only on a push
            for st in j["steps"]:
                for k in ("save", "cache-to"):
                    if k in st.get("with", {}):
                        self.assertRegex(str(st["with"][k]), r"^\$\{\{ github\.event_name == 'push' && ", (job, st.get("name")))
                if str(st.get("uses", "")).startswith("actions/setup-go@"):
                    self.assertIs(st["with"]["cache"], False, job)

    def test_moved_jobs_are_ubuntu_26_04(self):
        # The AMI is Ubuntu 26.04: only jobs of that image move.
        self.assertIn("ubuntu/server/26.04", CI_TEXT)
        for job in fleet.MOVED:
            self.assertTrue(CI["jobs"][job]["runs-on"].endswith("|| 'ubuntu-26.04' }}"), job)

    def legs(self, jobs="", scen="", ha_type="c7i.4xlarge"):
        n = iter(range(1000))
        return fleet.legs(jobs, scen, "77", "2", ha_type, plan.load(), rand=lambda: f"{next(n):08x}")

    def test_fleet_legs(self):
        legs = self.legs()
        self.assertEqual([l["leg"] for l in legs], ["1", "2", "3", "4", "sites", "podman", "k3s", "servers", "serverspodman"])
        self.assertEqual({l["type"] for l in legs if l["kind"] != "job"}, {"c7i.4xlarge"})
        self.assertEqual({l["type"] for l in legs if l["kind"] == "job"}, {fleet.JOB_TYPE})
        self.assertEqual(len({l["label"] for l in legs}), 9)
        for l in legs:
            self.assertRegex(l["label"], r"^pc-ec2-77-2-[a-z0-9]+-[0-9a-f]{8}$")
            # runners.sh / reap.sh accept every name and leg
            self.assertRegex(f"ec2-{l['label']}", r"^ec2-pc-ec2-[0-9]+-[0-9]+-[a-z0-9]+-[0-9a-f]+$")
        self.assertEqual([l["leg"] for l in self.legs("e2e-k3s,e2e-signin")], ["k3s"])
        self.assertEqual([l["job"] for l in self.legs("e2e-servers e2e-servers-podman")], ["e2e-servers", "e2e-servers-podman"])
        self.assertEqual(self.legs("e2e-signin"), [])
        self.assertEqual([l["leg"] for l in self.legs("e2e-ha-k3d-sites,e2e-podman")], ["sites", "podman"])
        with self.assertRaises(ValueError):
            fleet.legs("", "", "1;x", "1", "c7i.4xlarge", plan.load())

    def test_launch_params(self):
        os.environ.setdefault("EC2_RUNNER_AMI", CI["env"]["EC2_RUNNER_AMI"])
        leg = self.legs("e2e-podman")[0]
        for market in ("spot", "on-demand"):
            p = fleet.params(leg, market, "subnet-0a", "sg-0b", "#!/bin/bash\n", "77-2")
            self.assertEqual(p["ImageId"], os.environ["EC2_RUNNER_AMI"])
            self.assertEqual(p["InstanceType"], "c7i.2xlarge")
            self.assertEqual(p["MetadataOptions"], {"HttpTokens": "required", "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 1})
            self.assertNotIn("IamInstanceProfile", p)
            self.assertEqual(p["InstanceInitiatedShutdownBehavior"], "terminate")
            self.assertEqual(p["BlockDeviceMappings"][0]["Ebs"]["VolumeSize"], 150)
            tags = {t["Key"]: t["Value"] for t in p["TagSpecifications"][0]["Tags"]}
            self.assertEqual(tags, {"portcullis-ci": "runner", "portcullis-ci-run": "77-2", "portcullis-ci-leg": "podman",
                                    "Name": "pc-ci-runner-77-2-podman"})
            self.assertEqual([t["ResourceType"] for t in p["TagSpecifications"]], ["instance", "volume"])
            self.assertEqual(p["TagSpecifications"][0]["Tags"], p["TagSpecifications"][1]["Tags"])
        self.assertEqual(fleet.params(leg, "spot", "s", "g", "", "1-1")["InstanceMarketOptions"]["MarketType"], "spot")
        self.assertNotIn("InstanceMarketOptions", fleet.params(leg, "on-demand", "s", "g", "", "1-1"))
        self.assertEqual(fleet.markets("spot"), ["spot", "on-demand"])
        self.assertEqual(fleet.markets("on-demand"), ["on-demand"])
        self.assertEqual(fleet.markets(""), ["on-demand"])
        # the IAM role's allowlist
        pol = json.loads((EC2 / "aws" / "policy-ec2.json").read_text())["Statement"][0]["Condition"]
        self.assertIn(fleet.JOB_TYPE, pol["StringEqualsIfExists"]["ec2:InstanceType"])
        self.assertEqual(set(tags), set(pol["ForAllValues:StringEquals"]["aws:TagKeys"]))

    def test_user_data(self):
        leg = self.legs("e2e-k3s")[0]
        boot = (EC2 / "bootstrap.sh").read_text()
        ud = fleet.user_data(leg, boot, "2.339.1", "ab" * 32, "QUJD+/==")
        self.assertIn(boot, ud)
        setup = ud.split("cat > /opt/pc-runner/setup.sh <<'PC_SETUP_EOF'\n", 1)[1].split("PC_SETUP_EOF\n", 1)[0]
        lines = [l for l in setup.splitlines() if l.strip()]
        # bootstrap first (its deadline and power-off trap), the JIT run.sh last
        self.assertLess(lines.index("source /opt/pc-runner/bootstrap.sh"), lines.index("runuser -u runner -- ./run.sh"))
        self.assertEqual(lines[-1], "runuser -u runner -- ./run.sh")
        self.assertIn('echo "' + "ab" * 32 + '  r.tgz" | sha256sum -c --quiet -', setup)
        # the JIT config only in a root-only env file, never on a command line
        self.assertEqual(ud.count("QUJD+/=="), 1)
        self.assertIn("printf 'ACTIONS_RUNNER_INPUT_JITCONFIG=%s\\n' 'QUJD+/==' > /opt/pc-runner/jit.env", ud)
        self.assertLess(ud.index("umask 077"), ud.index("jit.env"))
        self.assertNotIn("--jitconfig", ud)
        self.assertTrue(ud.rstrip().endswith("systemd-run --unit=pc-runner --collect /opt/pc-runner/setup.sh"))
        with self.assertRaises(ValueError):
            fleet.user_data(leg, boot, "2.339.1", "ab" * 32, "x'; reboot #")
        with self.assertRaises(ValueError):
            fleet.user_data(leg, "x" * 17000, "2.339.1", "ab" * 32, "QQ==")

    def test_network_secret_checked_and_masked(self):
        env = {"RUN_ID": "1", "RUN_ATTEMPT": "1", "NET": json.dumps({"sg": "sg-0abc", "subnets": ["subnet-01", "subnet-02"]})}
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            f = fleet.Fleet(env)
        self.assertEqual(out.getvalue().split(), ["::add-mask::sg-0abc", "::add-mask::subnet-01", "::add-mask::subnet-02"])
        self.assertEqual(f.market, "on-demand")
        for bad in ({"sg": "x", "subnets": ["subnet-01"]}, {"sg": "sg-01", "subnets": []}, {"sg": "sg-01", "subnets": ["s;x"]}):
            with self.assertRaises(ValueError):
                fleet.Fleet(dict(env, NET=json.dumps(bad)))

    def test_k3s_longhorn_on_a_throwaway_runner(self):
        # GitHub's runner or a CI EC2 runner (the marker): e2e-k3s provides
        # Longhorn's prerequisites itself, as on GitHub (no skipped step).
        self.assertIn("touch /etc/portcullis-ci-runner", (EC2 / "bootstrap.sh").read_text())
        ph = (ROOT / ".github/ci/e2e-k3s-phases.sh").read_text()
        self.assertIn('throwaway() { [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || [ -e /etc/portcullis-ci-runner ]; }', ph)
        self.assertNotIn('"${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then', ph)
        self.assertNotIn("GitHub-hosted runner", ph)


def http_error(code):
    import io
    import urllib.error
    return urllib.error.HTTPError("https://api.github.com/x", code, "x", {}, io.BytesIO(b""))


class FleetCalls(unittest.TestCase):
    """fleet.py against fake GitHub / AWS calls: a failed poll is tried
    again, a 404 on a DELETE is done, AWS errors are logged by code only."""

    def setUp(self):
        from unittest import mock
        self.mock = mock
        self.out = []
        for p in (mock.patch.object(fleet.time, "sleep", lambda s: None),
                  mock.patch.object(fleet, "log", self.out.append),
                  mock.patch.dict(os.environ, {"EC2_REGION": "us-west-2"})):
            p.start()
            self.addCleanup(p.stop)
        env = {"RUN_ID": "5", "RUN_ATTEMPT": "1", "NET": json.dumps({"sg": "sg-0abc", "subnets": ["subnet-01"]})}
        self.f = fleet.Fleet(env)

    def calls(self, seq):
        it = iter(seq)

        def call(*a, **k):
            v = next(it)
            if isinstance(v, BaseException):
                raise v
            return v
        return call

    def test_online_survives_transient_poll_errors(self):
        notfound = fleet.AwsError("An error occurred (InvalidInstanceID.NotFound) when calling the DescribeInstances "
                                  "operation: The instance ID 'i-0abc' does not exist", 254)
        import urllib.error
        gh = self.calls([http_error(502), {"status": "offline"}, urllib.error.URLError("reset"), {"status": "offline"},
                         {"status": "offline"}, {"status": "online"}])
        aws = self.calls([notfound, fleet.AwsError("An error occurred (RequestLimitExceeded) when calling the "
                                                   "DescribeInstances operation: slow down", 254), "pending"])
        with self.mock.patch.object(fleet, "gh", gh), self.mock.patch.object(fleet, "aws", aws):
            self.assertTrue(self.f.online(7, "i-0abc"))
        self.assertEqual(sum("poll failed, trying again" in l for l in self.out), 4)
        # an instance that really ended still ends the leg at once
        with self.mock.patch.object(fleet, "gh", lambda *a: {"status": "offline"}), \
                self.mock.patch.object(fleet, "aws", lambda *a: "terminated"):
            self.assertFalse(self.f.online(7, "i-0abc"))
        # every poll failing: no exception, the deadline ends it
        with self.mock.patch.object(fleet, "ONLINE_S", 0.05), \
                self.mock.patch.object(fleet, "gh", self.mock.Mock(side_effect=http_error(503))):
            self.assertFalse(self.f.online(7, "i-0abc"))

    def test_jit_config_retried_on_5xx_only(self):
        leg = {"leg": "k3s", "label": "pc-ec2-5-1-k3s-0000abcd"}
        cfg = {"encoded_jit_config": "QQ==", "runner": {"id": 7}}
        with self.mock.patch.object(fleet, "gh", self.calls([http_error(502), http_error(429), cfg])):
            self.assertEqual(self.f.jit(leg), cfg)
        with self.mock.patch.object(fleet, "gh", self.calls([http_error(502)] * 3)):
            with self.assertRaises(fleet.urllib.error.HTTPError):
                self.f.jit(leg)
        g = self.mock.Mock(side_effect=http_error(403))
        with self.mock.patch.object(fleet, "gh", g):
            with self.assertRaises(fleet.urllib.error.HTTPError):
                self.f.jit(leg)
        self.assertEqual(g.call_count, 1)

    def test_stop_ignores_a_runner_already_gone(self):
        runners = {"runners": [{"id": 1, "name": "ec2-pc-ec2-5-1-k3s-0000abcd", "busy": False},
                               {"id": 2, "name": "ec2-pc-ec2-5-1-podman-0000abce", "busy": False},
                               {"id": 3, "name": "ec2-pc-ec2-6-1-k3s-0000abcf", "busy": False}]}
        deleted = []

        def gh(method, path, body=None):
            if method == "GET":
                return runners
            deleted.append(path)
            if path.endswith("/1"):
                raise http_error(404)  # the runner's own job removed it meanwhile
            return None
        with self.mock.patch.object(fleet, "gh", gh), \
                self.mock.patch.object(fleet.subprocess, "run", lambda *a, **k: None):
            self.assertEqual(fleet.stop("5-1"), 0)
        self.assertEqual(deleted, ["/repos/porelli/portcullis/actions/runners/1", "/repos/porelli/portcullis/actions/runners/2"])
        self.assertIn("runners: ec2-pc-ec2-5-1-k3s-0000abcd was already gone", self.out)
        # any other failure still fails the stop
        with self.mock.patch.object(fleet, "gh", lambda m, p, b=None: runners if m == "GET" else (_ for _ in ()).throw(http_error(500))), \
                self.mock.patch.object(fleet.subprocess, "run", lambda *a, **k: None):
            with self.assertRaises(fleet.urllib.error.HTTPError):
                fleet.stop("5-1")

    def test_aws_errors_name_only_the_code(self):
        err = ("\nAn error occurred (InvalidSubnetID.NotFound) when calling the RunInstances operation: "
               "The subnet ID 'subnet-0123456789abcdef0' does not exist in account 123456789012 " + "x" * 500)
        e = fleet.AwsError(err, 254)
        self.assertEqual((str(e), e.code), ("RunInstances: InvalidSubnetID.NotFound", "InvalidSubnetID.NotFound"))
        self.assertEqual(str(fleet.AwsError("Unable to locate credentials subnet-0123", 253)), "aws exit 253")
        r = self.mock.Mock(returncode=254, stderr=err, stdout="")
        with self.mock.patch.object(fleet.subprocess, "run", lambda *a, **k: r):
            with self.assertRaises(fleet.AwsError) as cm:
                fleet.aws("run-instances")
        self.assertNotRegex(str(cm.exception), r"subnet-|\d{12}")


class VmBase(unittest.TestCase):
    def test_input(self):
        v = ON["workflow_dispatch"]["inputs"]["vm_base"]
        self.assertEqual((v["options"], v["default"]), (["fresh", "golden", "refresh"], "fresh"))

    def test_checked_by_jobs_input(self):
        st = [s for s in CI["jobs"]["jobs-input"]["steps"] if s.get("name") == "Check the vm_base input"][0]
        self.assertIn("needs runner=builder", st["run"])
        self.assertIn("keep=true don't go together", st["run"])

    def test_steps(self):
        steps = CI["jobs"]["e2e-ha-vm"]["steps"]
        names = [s.get("name", s.get("uses", "")) for s in steps]
        i_restore = names.index("Restore the golden snapshot set (vm_base=golden)")
        i_keep = [i for i, s in enumerate(steps) if s.get("id") == "keep"][0]
        self.assertLess(i_restore, i_keep)
        drills = [s for s in steps if s.get("name", "").startswith("The HA VM drills")][0]
        self.assertEqual(drills["if"], "env.E2E_HA_VM_BASE != 'refresh'")
        save = [s for s in steps if s.get("name", "").startswith("A new golden snapshot set")][0]
        self.assertEqual(save["if"], "env.E2E_HA_VM_BASE == 'refresh'")
        self.assertLess(names.index("Install (init on vm1, the joins, ha enable)"), steps.index(save))
        self.assertEqual(CI["jobs"]["e2e-ha-vm"]["env"]["E2E_HA_VM_BASE"], "${{ inputs.vm_base || 'fresh' }}")
        # The AWS session is taken right before its use: the restore's before
        # the restore; the save's after the install (run 47962275615: a
        # session taken at the start expired during the first, 65-min
        # snapshot), long enough for the save.
        creds = [i for i, st in enumerate(steps) if "configure-aws-credentials" in st.get("uses", "")]
        self.assertEqual(len(creds), 2)
        r, sv = steps[creds[0]], steps[creds[1]]
        self.assertEqual((r["if"], creds[0] + 1), ("env.E2E_HA_VM_BASE == 'golden'", i_restore))
        self.assertEqual((sv["if"], creds[1] + 1), ("env.E2E_HA_VM_BASE == 'refresh'", steps.index(save)))
        self.assertGreaterEqual(sv["with"]["role-duration-seconds"], 7200)
        for st in (r, sv):
            self.assertEqual(st["with"]["role-to-assume"], "${{ secrets.AWS_CI_HA_VM_ROLE_ARN }}")
            self.assertTrue(st["with"]["mask-aws-account-id"])
        self.assertIn("portcullis-ci-ha-vm aws/trust-ha-vm.json aws/policy-ha-vm.json 7200", (EC2 / "aws-setup.sh").read_text())


if __name__ == "__main__":
    unittest.main()
