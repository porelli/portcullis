#!/usr/bin/env python3
"""Unit tests for ci.yml's concurrency rules (CI unit-tests, PyYAML from
tests/k8s-requirements.txt):

1. the workflow's group: a push or PR supersedes the older run of its ref
   (cancel-in-progress); workflow_dispatch runs of different `jobs` (or
   runners) on one ref run side by side (e2e-ha-k3d next to e2e-ha-vm); the
   same jobs again on the same ref supersede the older one; empty and `all`
   are one group;
2. e2e-ha-vm's job group: one constant group for every ref and every jobs
   input, never cancel-in-progress (one set of test VMs: queued, never side
   by side, never cancelled).

The group expressions are evaluated (a small evaluator of the GitHub
expression subset they use), not only compared as text.

Run: /tmp/k8s-venv/bin/python tests/test_ci_concurrency.py
"""
import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())

_TOK = re.compile(r"\s*(?:(?P<s>'(?:[^']|'')*')|(?P<op>&&|\|\||==|!=|[()!,])|(?P<id>[A-Za-z_][A-Za-z0-9_.-]*))")


def _lex(src):
    out, i = [], 0
    while i < len(src):
        m = _TOK.match(src, i)
        if not m or m.end() == i:
            if src[i:].strip() == "":
                break
            raise ValueError(f"can't lex {src[i:]!r}")
        i = m.end()
        if m.group("s") is not None:
            out.append(("s", m.group("s")[1:-1].replace("''", "'")))
        elif m.group("op"):
            out.append(("op", m.group("op")))
        else:
            out.append(("id", m.group("id")))
    return out


def evaluate(src, ctx):
    """A GitHub expression (the subset: strings, context paths, ==, !=, !,
    &&, ||, parentheses, format(), contains(), startsWith(), fromJSON(), always() / success() /
    failure() / cancelled() (ctx["_status"], default success), true/false)
    under ctx (tests/test_ci_ec2.py evaluates the jobs' `if`s with it)."""
    toks = _lex(src)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else (None, None)

    def take(v=None):
        t = toks[pos[0]]
        if v is not None and t[1] != v:
            raise ValueError(f"want {v}, got {t}")
        pos[0] += 1
        return t

    def truthy(v):
        return v not in (None, False, "", 0)

    def eq(a, b):
        if isinstance(a, str) and isinstance(b, str):
            return a.lower() == b.lower()
        return a == b

    def primary():
        k, v = peek()
        if v == "(":
            take("(")
            r = orx()
            take(")")
            return r
        if v == "!":
            take("!")
            return not truthy(primary())
        if k == "s":
            take()
            return v
        if k == "id":
            take()
            if v == "true":
                return True
            if v == "false":
                return False
            if peek()[1] == "(":
                take("(")
                args = [] if peek()[1] == ")" else [orx()]
                while peek()[1] == ",":
                    take(",")
                    args.append(orx())
                take(")")
                if v == "contains":
                    return str(args[1] or "").lower() in str(args[0] or "").lower()
                if v == "startsWith":
                    return str(args[0] or "").lower().startswith(str(args[1] or "").lower())
                if v == "fromJSON":
                    return json.loads(args[0])
                if v == "always":
                    return True
                if v in ("success", "failure", "cancelled"):
                    return ctx.get("_status", "success") == v
                assert v == "format", v
                return re.sub(r"\{(\d+)\}", lambda m: str(args[1 + int(m.group(1))] if args[1 + int(m.group(1))] is not None else ""), args[0])
            cur = ctx
            for part in v.split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            return cur
        raise ValueError(f"unexpected {k} {v}")

    def cmp():
        a = primary()
        while peek()[1] in ("==", "!="):
            op = take()[1]
            b = primary()
            a = eq(a, b) if op == "==" else not eq(a, b)
        return a

    def andx():
        a = cmp()
        while peek()[1] == "&&":
            take()
            b = cmp()
            a = b if truthy(a) else a
        return a

    def orx():
        a = andx()
        while peek()[1] == "||":
            take()
            b = andx()
            a = a if truthy(a) else b
        return a

    r = orx()
    assert pos[0] == len(toks), f"trailing tokens in {src!r}"
    return r


def interpolate(text, ctx):
    """A YAML value with ${{ … }} parts, as the runner renders it."""
    if not isinstance(text, str):
        return text
    whole = re.fullmatch(r"\s*\$\{\{(.*)\}\}\s*", text, re.S)
    if whole:
        return evaluate(whole.group(1), ctx)
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: "" if (v := evaluate(m.group(1), ctx)) is None else str(v).lower() if isinstance(v, bool) else str(v), text)


def ctx(event, ref="refs/heads/main", **inputs):
    return {"github": {"workflow": "CI", "ref": ref, "event_name": event}, "inputs": inputs}


def dispatch(jobs="all", ref="refs/heads/ha", runner="builder", **more):
    return ctx("workflow_dispatch", ref, jobs=jobs, runner=runner, scenarios="", keep=False, fail_fast="auto", **more)


def wf_group(c):
    return interpolate(CI["concurrency"]["group"], c)


def wf_cancel(c):
    return interpolate(CI["concurrency"]["cancel-in-progress"], c)


class Evaluator(unittest.TestCase):
    def test_basics(self):
        c = {"a": {"b": "x"}, "inputs": {"k": True}}
        self.assertEqual(evaluate("a.b == 'X'", c), True)
        self.assertEqual(evaluate("a.b != 'x' && 'y' || 'z'", c), "z")
        self.assertEqual(evaluate("format('-{0}-{1}', a.b, 'q')", c), "-x-q")
        self.assertEqual(evaluate("inputs.k && 'on' || ''", c), "on")
        self.assertEqual(evaluate("!(a.b == 'x')", c), False)


class WorkflowGroup(unittest.TestCase):
    def test_push_and_pr_supersede_their_ref(self):
        for ev in ("push", "pull_request"):
            c1, c2 = ctx(ev, "refs/heads/feat"), ctx(ev, "refs/heads/feat")
            self.assertEqual(wf_group(c1), wf_group(c2))
            self.assertEqual(wf_group(c1), "ci-CI-refs/heads/feat")
            self.assertIs(wf_cancel(c1), True, ev)
        self.assertEqual(wf_group(ctx("push")), "ci-CI-refs/heads/main")
        self.assertNotEqual(wf_group(ctx("push")), wf_group(ctx("push", "refs/heads/other")))

    def test_main_push_never_cancelled(self):
        # A newer push to main queues behind the running one: main always
        # gets complete runs (with cancelling, a busy day finished none).
        self.assertIs(wf_cancel(ctx("push")), False)
        self.assertIs(wf_cancel(ctx("push", "refs/heads/other")), True)
        self.assertIs(wf_cancel(ctx("pull_request")), True)
        self.assertIs(wf_cancel(dispatch("all", ref="refs/heads/main", runner="github")), True)

    def test_workflow_call_never_cancelled(self):
        self.assertIs(wf_cancel(ctx("workflow_call")), False)

    def test_k3d_and_vm_dispatches_run_side_by_side(self):
        k3d, vm = dispatch("e2e-ha-k3d"), dispatch("e2e-ha-vm")
        self.assertNotEqual(wf_group(k3d), wf_group(vm))
        self.assertNotEqual(wf_group(dispatch("e2e-ha-k3d", runner="github")), wf_group(vm))
        # Neither is a push's group either.
        self.assertNotEqual(wf_group(k3d), wf_group(ctx("push", "refs/heads/ha")))

    def test_the_same_dispatch_again_supersedes(self):
        self.assertEqual(wf_group(dispatch("e2e-ha-k3d")), wf_group(dispatch("e2e-ha-k3d")))
        self.assertIs(wf_cancel(dispatch("e2e-ha-k3d")), True)
        self.assertEqual(wf_group(dispatch("")), wf_group(dispatch("all")))
        self.assertNotEqual(wf_group(dispatch("e2e-ha-k3d", ref="refs/heads/a")), wf_group(dispatch("e2e-ha-k3d", ref="refs/heads/b")))


class VmJobGroup(unittest.TestCase):
    def test_one_global_group_never_cancelled(self):
        cc = CI["jobs"]["e2e-ha-vm"].get("concurrency")
        self.assertIsInstance(cc, dict, "e2e-ha-vm needs a job-level concurrency group")
        self.assertNotIn("${{", str(cc["group"]), "the VM group must be one constant (every ref, every jobs input)")
        groups = {interpolate(cc["group"], c) for c in (dispatch("e2e-ha-vm"), dispatch("all", ref="refs/heads/main"),
                                                        dispatch("e2e-ha-k3d,e2e-ha-vm", ref="refs/heads/x"))}
        self.assertEqual(len(groups), 1)
        self.assertIs(cc.get("cancel-in-progress"), False)

    def test_vm_only_on_the_builder_by_dispatch(self):
        for name in ("e2e-ha-vm", "e2e-hostcare-vm"):
            job = CI["jobs"][name]
            self.assertTrue(job["if"].startswith("github.event_name == 'workflow_dispatch' && inputs.runner == 'builder'"), name)

    def test_both_vm_jobs_share_the_group(self):
        """e2e-ha-vm and e2e-hostcare-vm use the same VMs: one group, both
        evaluating to the same constant, never cancelled."""
        groups = set()
        for name in ("e2e-ha-vm", "e2e-hostcare-vm"):
            cc = CI["jobs"][name].get("concurrency")
            self.assertIsInstance(cc, dict, f"{name} needs a job-level concurrency group")
            self.assertIs(cc.get("cancel-in-progress"), False, name)
            for c in (dispatch(name), dispatch("all", ref="refs/heads/main"), dispatch("e2e-ha-vm,e2e-hostcare-vm", ref="refs/heads/x")):
                groups.add(interpolate(cc["group"], c))
        self.assertEqual(groups, {"e2e-ha-vm-test-vms"})

    def test_hostcare_vm_job_shape(self):
        job = CI["jobs"]["e2e-hostcare-vm"]
        self.assertEqual(job["timeout-minutes"], 210)
        self.assertEqual(job["permissions"].get("id-token"), "write")
        steps = [s.get("run", "") for s in job["steps"]]
        order = ["e2e-ha-vm-setup.sh access", "e2e-ha-vm-setup.sh reset vm1 vm2", "e2e-ha-vm-setup.sh prep vm1 vm2",
                 "e2e-hostcare-vm.sh vm snapshot", "e2e-hostcare-vm.sh vm freeze", "e2e-hostcare-vm.sh vm install",
                 "e2e-hostcare-vm.sh vm join", "e2e-hostcare-vm.sh vm run", "e2e-hostcare-vm.sh vm putback", "e2e-hostcare-vm.sh vm collect"]
        at = [next(i for i, r in enumerate(steps) if want in r) for want in order]
        self.assertEqual(at, sorted(at), "the host-care VM job's steps out of order")
        by_run = {s.get("run", ""): s for s in job["steps"]}
        for phase in ("putback", "collect"):
            s = next(v for k, v in by_run.items() if f"e2e-hostcare-vm.sh vm {phase}" in k)
            self.assertTrue(str(s.get("if", "")).startswith("always()"), phase)
        # The OIDC token is used by the golden fallback alone.
        aws = [s for s in job["steps"] if "configure-aws-credentials" in str(s.get("uses", ""))]
        self.assertEqual(len(aws), 1)
        self.assertIn("steps.putback.outputs.golden == 'needed'", aws[0]["if"])

    def test_ha_vm_hostcare_step(self):
        # Ruling R39 (plan 05 Task 7B): the ha_vm_hostcare_* scenarios run
        # as their own step after the drills (180 min; the drills keep 270),
        # the job's timeout raised by those 180; the always() put-back after.
        job = CI["jobs"]["e2e-ha-vm"]
        self.assertEqual(job["timeout-minutes"], 390 + 180)
        steps = job["steps"]
        runs = [s.get("run", "") for s in steps]
        drills = next(i for i, r in enumerate(runs) if "e2e-ha-vm-chaos.sh scenarios drills" in r)
        hc = next(i for i, r in enumerate(runs) if "e2e-ha-vm-chaos.sh scenarios hostcare" in r)
        end = next(i for i, r in enumerate(runs) if "e2e-ha-vm-setup.sh hostcare-end" in r)
        self.assertLess(drills, hc)
        self.assertLess(hc, end)
        self.assertEqual(steps[drills]["timeout-minutes"], 270)
        self.assertEqual(steps[drills].get("id"), "drills")
        self.assertEqual(steps[hc]["timeout-minutes"], 180)
        cond = " ".join(str(steps[hc]["if"]).split())
        self.assertTrue(cond.startswith("!cancelled()"), cond)
        self.assertIn("steps.drills.outcome == 'success'", cond)
        self.assertIn("steps.drills.outcome == 'failure' && env.E2E_FAIL_FAST != 'true'", cond)
        self.assertTrue(str(steps[end]["if"]).startswith("always()"))
        # Exactly one run of each part; the bare `scenarios` (no part) is
        # refused by the script, so no step may use it.
        self.assertEqual(sum("chaos.sh scenarios" in r for r in runs), 2)
        self.assertNotIn("e2e_ha_vm.py", " ".join(r for r in runs if "chaos.sh" not in r))

    def test_hostcare_local_never_on_the_builder(self):
        # It preps, pins and enables host care on its own machine (prep isn't
        # put back): a throwaway GitHub-hosted runner only, whatever the inputs.
        job = CI["jobs"]["e2e-hostcare-local"]
        ro = job["runs-on"]
        self.assertEqual(ro, "ubuntu-24.04", f"e2e-hostcare-local runs-on {ro!r}")
        for word in ("pc-builder", "self-hosted", "inputs.runner"):
            self.assertNotIn(word, str(ro))
        for c in (dispatch("all", runner="builder"), dispatch("e2e-hostcare-local", runner="builder")):
            self.assertEqual(interpolate(str(ro), c), "ubuntu-24.04")
        steps = " ".join(s.get("run", "") for s in job["steps"])
        self.assertIn("e2e-hostcare-vm.sh local prep", steps)


class KeepInputs(unittest.TestCase):
    def test_fail_fast_env(self):
        e = CI["env"]["E2E_FAIL_FAST"]
        for keep, ff, want in ((False, "auto", ""), (True, "auto", "true"), (True, "false", ""),
                               (False, "true", "true"), (True, "true", "true")):
            self.assertEqual(interpolate(e, dispatch("e2e-ha-k3d") | {"inputs": {"keep": keep, "fail_fast": ff}}), want, (keep, ff))
        for ev in ("push", "pull_request", "workflow_call"):
            self.assertEqual(interpolate(e, ctx(ev)), "", ev)

    def test_k3d_keep_only_on_the_builder(self):
        e = CI["jobs"]["e2e-ha-k3d"]["env"]["E2E_HA_K3D_KEEP"]
        self.assertEqual(interpolate(e, dispatch("e2e-ha-k3d") | {"inputs": {"keep": True, "runner": "builder"}}), "true")
        self.assertEqual(interpolate(e, dispatch("e2e-ha-k3d") | {"inputs": {"keep": True, "runner": "github"}}), "")
        self.assertEqual(interpolate(e, ctx("push")), "")


if __name__ == "__main__":
    unittest.main()
