#!/usr/bin/env python3
"""The EC2 runners of a `runner=ec2-all` dispatch, started and stopped in one
job each (ci.yml ec2-launch and ec2-all-stop, both on the builder's runner: a
shortage of GitHub-hosted runners can't hold them up, and neither is one job
per leg).

    fleet.py start   (ec2-launch) one single-job JIT runner per leg, all legs
                     in parallel: every e2e-ha-k3d shard + the sites leg
                     (plan.py, instance type TYPE) and each job of MOVED
                     (JOB_TYPE) that JOBS selects
    fleet.py stop    (ec2-all-stop, and runner=ec2's ec2-stop) every instance
                     of this run terminated by tag (reap.sh run) and its
                     runner registrations removed (busy ones are left: their
                     job removes them)

Each leg gets what ec2-start's machulav/ec2-github-runner gives a HA k3d leg:
a JIT runner config from the runner App (GH_TOKEN, Administration write)
under a label unique to the run, attempt and leg (random part), the pinned
AMI, IMDSv2 only with hop limit 1, no instance profile, the inbound-less
security group, a 150 GB gp3 root disk, tags portcullis-ci=runner + the run
+ the leg (instance and volume), spot first with MARKET=spot (then
on-demand), shutdown behaviour terminate, and bootstrap.sh before the
runner: the SSM agent stopped, no reboots, `shutdown -h +240`, a power-off
when the runner exits. The runner runs as user `runner` in a systemd unit of
its own (as on GitHub's runners, not in a login session); its JIT config
reaches it in the environment (ACTIONS_RUNNER_INPUT_JITCONFIG, which the
runner reads and clears), never on a command line or in a log. The launch
parameters go to the AWS CLI in a 0600 file (--cli-input-json), so the
subnets and the security group (secrets: EC2_RUNNER_NETWORK) are in no argv
either, and are masked.

A leg is up when its runner is online on GitHub (within ONLINE_S of the
launch); a spot leg that isn't (or whose instance ends) is terminated and
deregistered, and started again on-demand. `start` writes the outputs for
the legs that came up: `legs` (the HA legs, e2e-ha-k3d-ec2's matrix, as
plan.py) and `<job>=<label>` for each moved job (its runs-on; a job whose
leg failed runs on GitHub's runner as with runner=github), and fails when
any leg failed. Env: JOBS, SCENARIOS, RUN_ID, RUN_ATTEMPT, TYPE, MARKET,
NET (EC2_RUNNER_NETWORK: {"sg": …, "subnets": […]}), EC2_RUNNER_AMI,
EC2_REGION, GH_TOKEN, GITHUB_REPOSITORY.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import plan  # noqa: E402

# The jobs runner=ec2-all moves (ci.yml: their runs-on reads
# needs.ec2-launch.outputs.<job>) and their leg names. Only ubuntu-26.04
# jobs (the AMI's release) that install their own tools.
MOVED = {"e2e-podman": "podman", "e2e-k3s": "k3s", "e2e-servers": "servers", "e2e-servers-podman": "serverspodman"}
JOB_TYPE = "c7i.2xlarge"  # 8 vCPU / 16 GiB (GitHub's runner: 4 / 16)
ONLINE_S = 900
API = os.environ.get("FLEET_API", "https://api.github.com")
REPO = os.environ.get("GITHUB_REPOSITORY", "porelli/portcullis")


def log(msg: str) -> None:
    print(msg, flush=True)


def legs(jobs: str, wanted: str, run_id: str, attempt: str, ha_type: str, shards, rand=None) -> list[dict]:
    rand = rand or (lambda: secrets.token_hex(4))
    out = [dict(leg, type=ha_type) for leg in plan.legs(jobs, wanted, run_id, attempt, shards, rand)]
    for job, leg in MOVED.items():
        if plan._wants(jobs, job):
            out.append({"leg": leg, "kind": "job", "job": job, "type": JOB_TYPE,
                        "label": f"pc-ec2-{run_id}-{attempt}-{leg}-{rand()}"})
    return out


def gh(method: str, path: str, body=None):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                                          "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return json.loads(data) if data else None


def gh_delete(path: str) -> bool:
    """DELETE that takes 404 as done (the runner's job or another stop removed it first)."""
    try:
        gh("DELETE", path)
        return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


class AwsError(RuntimeError):
    """An AWS CLI failure, named only by its error code and operation: the
    CLI's message can carry account, subnet or security-group ids, and a cut
    of it could leave a fragment the runner's masking no longer matches."""

    def __init__(self, stderr: str, rc: int):
        m = re.search(r"An error occurred \(([A-Za-z0-9.]+)\) when calling the ([A-Za-z]+) operation", stderr)
        self.code = m.group(1) if m else ""
        super().__init__(f"{m.group(2)}: {self.code}" if m else f"aws exit {rc}")


def aws(*args: str) -> str:
    r = subprocess.run(["aws", "ec2", *args, "--region", os.environ["EC2_REGION"]], capture_output=True, text=True)
    if r.returncode:
        raise AwsError(r.stderr, r.returncode)
    return r.stdout.strip()


# A poll that fails this way is tried again at the next poll: GitHub's 5xx /
# rate limits / network, AWS throttling or an instance id EC2 doesn't know yet
# right after run-instances (eventual consistency).
TRANSIENT = (urllib.error.URLError, OSError, ValueError, AwsError)


def runner_release() -> tuple[str, str]:
    """The actions/runner release (latest, as machulav/ec2-github-runner) and its tarball's sha256."""
    rel = gh("GET", "/repos/actions/runner/releases/latest")
    v = rel["tag_name"].lstrip("v")
    name = f"actions-runner-linux-x64-{v}.tar.gz"
    digest = next((a.get("digest") or "" for a in rel["assets"] if a["name"] == name), "")
    if not re.fullmatch(r"[0-9.]+", v) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise RuntimeError(f"no digest for {name} in the runner release")
    return v, digest.split(":", 1)[1]


def user_data(leg: dict, bootstrap: str, version: str, sha: str, jit: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", jit):
        raise ValueError("unexpected JIT config")
    ud = _user_data(leg, bootstrap, version, sha, jit)
    if len(ud.encode()) > 16384:  # EC2's limit
        raise ValueError(f"user data {len(ud.encode())} bytes, over 16 KiB")
    return ud


def _user_data(leg: dict, bootstrap: str, version: str, sha: str, jit: str) -> str:
    return f"""#!/bin/bash
# portcullis CI runner {leg['label']} (.github/ci/ec2-runner/fleet.py)
set -e
install -d -m 0700 /opt/pc-runner
umask 077
cat > /opt/pc-runner/bootstrap.sh <<'PC_BOOTSTRAP_EOF'
{bootstrap}
PC_BOOTSTRAP_EOF
printf 'ACTIONS_RUNNER_INPUT_JITCONFIG=%s\\n' '{jit}' > /opt/pc-runner/jit.env
cat > /opt/pc-runner/setup.sh <<'PC_SETUP_EOF'
#!/bin/bash
set -e
exec >>/var/log/pc-runner-setup.log 2>&1
export LANG=C.UTF-8
mkdir -p /opt/actions-runner && cd /opt/actions-runner
source /opt/pc-runner/bootstrap.sh
curl -fsSL --retry 3 -o r.tgz https://github.com/actions/runner/releases/download/v{version}/actions-runner-linux-x64-{version}.tar.gz
echo "{sha}  r.tgz" | sha256sum -c --quiet -
tar xzf r.tgz && rm -f r.tgz
chown -R runner:runner /opt/actions-runner
set -a; . /opt/pc-runner/jit.env; set +a
runuser -u runner -- ./run.sh
PC_SETUP_EOF
chmod 0700 /opt/pc-runner/setup.sh
systemd-run --unit=pc-runner --collect /opt/pc-runner/setup.sh
"""


def params(leg: dict, market: str, subnet: str, sg: str, ud: str, run: str) -> dict:
    tags = [{"Key": "portcullis-ci", "Value": "runner"}, {"Key": "portcullis-ci-run", "Value": run},
            {"Key": "portcullis-ci-leg", "Value": leg["leg"]}, {"Key": "Name", "Value": f"pc-ci-runner-{run}-{leg['leg']}"}]
    p = {"ImageId": os.environ["EC2_RUNNER_AMI"], "InstanceType": leg["type"], "MinCount": 1, "MaxCount": 1,
         "SubnetId": subnet, "SecurityGroupIds": [sg], "UserData": ud, "InstanceInitiatedShutdownBehavior": "terminate",
         "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 1},
         "BlockDeviceMappings": [{"DeviceName": "/dev/sda1",
                                  "Ebs": {"VolumeSize": 150, "VolumeType": "gp3", "DeleteOnTermination": True}}],
         "TagSpecifications": [{"ResourceType": "instance", "Tags": tags}, {"ResourceType": "volume", "Tags": tags}]}
    if market == "spot":
        p["InstanceMarketOptions"] = {"MarketType": "spot", "SpotOptions": {"SpotInstanceType": "one-time"}}
    return p


def markets(market: str) -> list[str]:
    return ["spot", "on-demand"] if market == "spot" else ["on-demand"]


class Fleet:
    def __init__(self, env=os.environ):
        self.run = f"{env['RUN_ID']}-{env['RUN_ATTEMPT']}"
        net = json.loads(env["NET"])
        self.sg = net["sg"]
        self.subnets = list(net["subnets"])
        if not re.fullmatch(r"sg-[0-9a-f]+", self.sg) or not self.subnets \
                or not all(re.fullmatch(r"subnet-[0-9a-f]+", s) for s in self.subnets):
            raise ValueError("EC2_RUNNER_NETWORK: want {\"sg\": \"sg-…\", \"subnets\": [\"subnet-…\"]}")
        for v in (self.sg, *self.subnets):
            log(f"::add-mask::{v}")
        self.market = env.get("MARKET", "on-demand")
        self.bootstrap = (HERE / "bootstrap.sh").read_text()
        self.tmp = env.get("RUNNER_TEMP") or tempfile.gettempdir()

    def launch(self, leg: dict, market: str, ud: str) -> str | None:
        for subnet in self.subnets:
            fd, path = tempfile.mkstemp(dir=self.tmp, suffix=".json")
            try:
                with os.fdopen(fd, "w") as f:
                    json.dump(params(leg, market, subnet, self.sg, ud, self.run), f)
                iid = aws("run-instances", "--cli-input-json", f"file://{path}", "--query", "Instances[0].InstanceId",
                          "--output", "text")
                if re.fullmatch(r"i-[0-9a-f]+", iid):
                    return iid
            except RuntimeError as e:
                log(f"leg {leg['leg']}: {market} launch failed: {e}")
            finally:
                os.unlink(path)
        return None

    def online(self, rid: int, iid: str) -> bool:
        """Until ONLINE_S: True once the runner is online, False once the
        instance is in any state but pending / running. A failed poll
        (TRANSIENT) is logged and tried again, never the leg's end."""
        end = time.time() + ONLINE_S
        while time.time() < end:
            try:
                if (gh("GET", f"/repos/{REPO}/actions/runners/{rid}") or {}).get("status") == "online":
                    return True
                st = aws("describe-instances", "--instance-ids", iid, "--query",
                         "Reservations[0].Instances[0].State.Name", "--output", "text")
                if st not in ("pending", "running"):
                    log(f"leg {iid}: the instance is {st}")
                    return False
            except TRANSIENT as e:
                log(f"leg {iid}: poll failed, trying again ({type(e).__name__}: {e})")
            time.sleep(15)
        return False

    def jit(self, leg: dict) -> dict:
        """The leg's JIT config; a transient failure is tried 3 times, 10 s apart."""
        for n in range(3):
            try:
                return gh("POST", f"/repos/{REPO}/actions/runners/generate-jitconfig",
                          {"name": f"ec2-{leg['label']}", "runner_group_id": 1, "labels": [leg["label"]],
                           "work_folder": "_work"})
            except urllib.error.HTTPError as e:
                if e.code < 500 and e.code != 429 or n == 2:
                    raise
            except TRANSIENT:
                if n == 2:
                    raise
            time.sleep(10)
        raise AssertionError("unreachable")

    def leg_up(self, leg: dict, release: tuple[str, str]) -> str | None:
        for market in markets(self.market):
            cfg = self.jit(leg)
            jit, rid = cfg["encoded_jit_config"], cfg["runner"]["id"]
            log(f"::add-mask::{jit}")
            iid = self.launch(leg, market, user_data(leg, self.bootstrap, *release, jit))
            if iid and self.online(rid, iid):
                log(f"leg {leg['leg']}: {iid} online ({leg['type']}, {market})")
                return market
            log(f"leg {leg['leg']}: no {market} runner; cleaning up")
            subprocess.run(["bash", str(HERE / "reap.sh"), "leg", self.run, leg["leg"]],
                           env=dict(os.environ, AWS_REGION=os.environ["EC2_REGION"]), check=True)
            gh_delete(f"/repos/{REPO}/actions/runners/{rid}")
        return None

    def start(self, plan_legs: list[dict]) -> int:
        release = runner_release()
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(plan_legs)) as ex:
            futs = {ex.submit(self.leg_up, leg, release): leg for leg in plan_legs}
            got = {}
            for f, leg in futs.items():
                try:
                    got[leg["label"]] = f.result()
                except Exception as e:  # noqa: BLE001 — one leg's failure must not hide the others'
                    log(f"leg {leg['leg']}: {type(e).__name__}: {e}")
                    got[leg["label"]] = None
        up = [leg for leg in plan_legs if got[leg["label"]]]
        ha = [{k: v for k, v in leg.items() if k != "type"} for leg in up if leg["kind"] != "job"]
        lines = [f"legs={json.dumps(ha, separators=(',', ':'))}"] + [f"{leg['job']}={leg['label']}" for leg in up if leg["kind"] == "job"]
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a") as f:
                f.write("\n".join(lines) + "\n")
        summary = []
        for leg in plan_legs:
            what = f"leg {leg['leg']} ({leg['job']})" if leg["kind"] == "job" else f"leg {leg['leg']}"
            fail = "FAILED (its job runs on GitHub's runner)" if leg["kind"] == "job" else "FAILED"
            summary.append(f"{what}: {leg['type']}, {got[leg['label']] or fail}")
        sf = os.environ.get("GITHUB_STEP_SUMMARY")
        for s in summary:
            log(s)
        if sf:
            with open(sf, "a") as f:
                f.write("\n".join(f"- {s}" for s in summary) + "\n")
        return 0 if len(up) == len(plan_legs) else 1


def stop(run: str) -> int:
    subprocess.run(["bash", str(HERE / "reap.sh"), "run", run], env=dict(os.environ, AWS_REGION=os.environ["EC2_REGION"]),
                   check=True)
    prefix, n, page = f"ec2-pc-ec2-{run}-", 0, 1
    gone = []
    while True:
        rs = (gh("GET", f"/repos/{REPO}/actions/runners?per_page=100&page={page}") or {}).get("runners", [])
        gone += [r for r in rs if r["name"].startswith(prefix)]
        if len(rs) < 100:
            break
        page += 1
    for r in gone:
        if r.get("busy"):
            log(f"runners: {r['name']} is busy (its job removes it)")
            continue
        if gh_delete(f"/repos/{REPO}/actions/runners/{r['id']}"):
            log(f"runners: removed {r['name']}")
            n += 1
        else:
            log(f"runners: {r['name']} was already gone")
    if not n:
        log("runners: none to remove")
    return 0


def main(argv: list[str]) -> int:
    env = os.environ
    run_id, attempt = env.get("RUN_ID", ""), env.get("RUN_ATTEMPT", "")
    if not re.fullmatch(r"[0-9]+", run_id) or not re.fullmatch(r"[0-9]+", attempt):
        print("fleet: RUN_ID and RUN_ATTEMPT must be numbers", file=sys.stderr)
        return 2
    if argv[:1] == ["stop"]:
        return stop(f"{run_id}-{attempt}")
    if argv[:1] != ["start"]:
        print("usage: fleet.py start|stop", file=sys.stderr)
        return 2
    todo = legs(env.get("JOBS", ""), env.get("SCENARIOS", ""), run_id, attempt, env.get("TYPE") or "c7i.4xlarge", plan.load())
    if not todo:
        print("FAIL: runner=ec2-all: none of the selected jobs runs on EC2", file=sys.stderr)
        return 1
    return Fleet().start(todo)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
