#!/usr/bin/env python3
"""Host care end to end (contract §21; plan 02 Task 8, plan 03 Task 7).

Run by .github/ci/e2e-hostcare-vm.sh run, after its freeze and install
phases, on one of two targets (E2E_HOSTCARE_TARGET):

  vm     ci.yml job e2e-hostcare-vm: vm1 of the HA test VMs (Ubuntu 24.04,
         Docker, a single server at ~/portcullis), through the harness's
         `exec vm1` (e2e-ha-vm-setup.sh's ssh). The test-hooks hostcare
         (HOSTCARE_TEST_BUILD=1, staged at ~/e2e-hostcare/hostcare-test) is
         swapped in after every ./portcullis host enable (ruling R24); its
         clock offset file is read by portcullis-host.service only (a
         drop-in): portcullis-host-boot.service runs without it, so the
         post-boot health wait is real. Every scenario keeps the offset at
         0 (#257): hostcare's clock moved on reads the Hub's
         running-ops.json, written at the real time, as stale
         (ops_file_stale, no reboot), so the reboot scenarios move
         state.json's times back instead (backdate_state, under the run
         lock). Reboots are real.
  local  ci.yml job e2e-hostcare-local: this GitHub-hosted runner, the
         release binary, no clock hook, never a reboot: only the scenarios
         below marked "both".

Scenarios (check names; E2E_SCENARIOS picks a subset, tests/e2e/scenarios.py):

  hc_enable_restore        (both) nothing of host care before enable; enable:
                           the four units, the binary 0755 0:0, status.json,
                           the Hub's rw mount of hostcare-data/hub, a fresh
                           running-ops.json, ./portcullis status exit 0 with
                           its Host block; enable --mode B again = seq + 1;
                           the automatic tool upgrades pc-hc-e2e 1.0 → 1.1 and
                           nothing else; updates.held = the runtime packages
                           apt would upgrade; disable puts the host back
                           (prior-check compare frozen after_disable, the
                           package aside), every path gone, the Hub healthy
                           without a host-care mount
  hc_hub_settings          (both) the Hub API (proxy secret, X-Forwarded-User
                           admin) saves mode A with a window; the next run's
                           settings: source hub, the Hub's seq (no fresh
                           sign-in: the Hub asks none for settings)
  hc_ops_running_postponed (both) the Hub stopped; a running-ops.json with one
                           op (as the Hub's uid) → operation_running; one
                           written 11 min ago → ops_file_stale; host care off
                           again (the CLI request goes with it), the Hub up
  hc_backup_failed_postponed (vm) backups/ 000 → backup_failed, no reboot,
                           the postponed metric line in host.prom
  hc_old_kernels           (vm) three older kernels (.debs from freeze) →
                           after a run only the keep set is installed
  hc_reboot_window         (vm) mode C, grace 1, a window from now + 2 min;
                           /var/run/reboot-required; the announcement and the
                           grace start moved 2 days back in state.json → in
                           the window a backup, the reboot, healthy, no hold
  hc_cli_reboot_unlimited  (vm, U1) ./portcullis host reboot --at now reboots
                           (a backup first, healthy) despite the 24 h limit;
                           then a Hub-written reboot_now → rate_limited,
                           accepted, no reboot
  hc_post_boot_container_restart (vm, ruling R8) a recorded unless-stopped
                           container left down at boot: started once →
                           healthy, named in reboot.last.detail; one that
                           can't start → unhealthy and the hold
  hc_boot_hold             (vm) the Hub with restart "no": after the reboot it
                           is down, status exit 1, unhealthy, the hold; a
                           request then waits on the hold; clear-hold clears it
  hc_hub_reboot_request    (vm, plan 03) the Hub's reboot request (a fresh
                           sign-in proof); then a daily window from 2-3 min
                           on: scheduled at its start; in it first
                           rate_limited (U1), accepted, no reboot; with the
                           last reboot moved 25 h back in state.json, it
                           reboots in that window, the request done, never
                           expired

Worker servers (plan 04; vm only): vm2 joined vm1 as a Docker worker in the
harness's join phase (`./portcullis link init` on vm1, `worker join` on vm2,
the code on its stdin). Host care runs on vm2 as on any host; the agent is
its carrier (worker-data/hostcare).

  hc_worker_enable_settings (vm) nothing before (the Hub reads off, no tree);
                           enable on vm2: the tree 0750 10008:10001,
                           status.json 0644 0:0 with carrier worker and server
                           vm2, config.json's holds_core false; the Hub reads
                           on; its settings save is the agent's settings.json
                           (0640 10008:10001, the next seq) and the next run's
                           settings (source hub)
  hc_worker_ops_block      (vm) a backup of an app on vm2 in the agent's
                           running-ops.json; ./portcullis host reboot --at now
                           on vm2 → operation_running, no reboot of either VM
  hc_worker_metrics        (vm) vm1's Prometheus has portcullis_host_info
                           {server="vm2", carrier="worker"} (job link)
  hc_worker_reboot_window  (vm) mode C on vm2, the window, the clock at grace
                           + 24 h → vm2 reboots, healthy, no hold, the agent
                           ready again; vm1 neither rebooted nor backed up

Environment: E2E_HOSTCARE_TARGET (vm|local), E2E_HA_VM_DIR (vm: the
inventory, the SSH config), E2E_DOMAIN, E2E_ARTIFACTS, E2E_FIXTURE (the
virtual authenticator, hc_hub_reboot_request). Stdlib only; Playwright is
imported by hc_hub_reboot_request alone. No secret reaches argv or the log:
the Hub's proxy secret stays on the host (~/e2e-hostcare/hubapi reads it
from .env there).
"""
from __future__ import annotations

import datetime
import contextlib
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import scenarios  # noqa: E402

TARGET = os.environ.get("E2E_HOSTCARE_TARGET", "")
if TARGET not in ("vm", "local"):
    print("E2E_HOSTCARE_TARGET must be vm or local", file=sys.stderr)
    sys.exit(2)
HOST = "vm1" if TARGET == "vm" else "local"
HARNESS = os.path.join(ROOT, ".github", "ci", "e2e-hostcare-vm.sh")
PRIOR = os.path.join(ROOT, ".github", "ci", "hostcare-prior-check.sh")
CK = "~/portcullis" if TARGET == "vm" else shlex.quote(os.environ.get("E2E_HOSTCARE_CHECKOUT", ROOT))
ART = os.environ.get("E2E_ARTIFACTS", "e2e-artifacts")
if TARGET == "vm":
    INV = json.load(open(os.path.join(os.environ["E2E_HA_VM_DIR"], "inventory.json")))
    DOMAIN = INV["domain"]
    VM1_PUBLIC = next(v["public"] for v in INV["vms"] if v["vm"] == "vm1")
else:
    DOMAIN = os.environ.get("PORTCULLIS_DOMAIN", "portcullis.local")
os.environ.setdefault("E2E_DOMAIN", DOMAIN)

UNITS = ("portcullis-host.service", "portcullis-host.timer", "portcullis-host-request.path", "portcullis-host-boot.service")
BIN = "/usr/local/lib/portcullis/hostcare"
GONE = ["/etc/portcullis-hostcare", "/var/lib/portcullis-hostcare", BIN] + [f"/etc/systemd/system/{u}" for u in UNITS]
STATUS = f"{CK}/hostcare-data/host/status.json"
# The worker (vm2, the harness's join phase): its checkout at the same
# path, host care's tree in the agent's worker-data (contract §21.1).
WORKER = "vm2"
W_HC = f"{CK}/worker-data/hostcare"
W_STATUS = f"{W_HC}/status.json"
HUB_IN = f"{CK}/hostcare-data/hub"
PROM = f"{CK}/monitoring/textfile/host.prom"
OFFSET = "/var/lib/e2e-hostcare/clock-offset"
DROPIN_DIR = "/etc/systemd/system/portcullis-host.service.d"
DROPIN = f"{DROPIN_DIR}/90-e2e-clock.conf"
READY_UNIT = "/etc/systemd/system/e2e-hostcare-ready.service"
APP = "e2e-hc-app"
APP_SRC = "/run/e2e-hostcare/app"
ALPINE = "docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
# hostcare/src/adapter.rs RUNTIME_PACKAGES, exactly and in its order
# (rulings R47, R51, R52; tests/test_hostcare_vm.sh holds it equal). The
# harness's local freeze picks the R50 fake from its own copy,
# .github/ci/e2e-hostcare-vm.sh RUNTIME_FAKE_ORDER: moby-tini first, then
# this order.
RUNTIME_ORDER = ("docker-ce", "docker-ce-cli", "containerd", "containerd.io", "podman", "runc", "crun", "conmon",
                 "k3s", "k3s-selinux", "docker-buildx-plugin", "docker-compose-plugin",
                 "moby-engine", "moby-cli", "moby-containerd", "moby-runc", "moby-buildx", "moby-compose", "moby-tini",
                 "docker.io", "docker-cli", "docker-compose-v2", "docker-buildx", "docker-compose",
                 "netavark", "aardvark-dns", "containers-common", "golang-github-containers-common", "passt",
                 "slirp4netns", "catatonit")
RUNTIME = set(RUNTIME_ORDER)
# Scenarios that reboot or need the test-hooks build: the VMs only.
VM_ONLY = {"hc_backup_failed_postponed", "hc_old_kernels", "hc_reboot_window", "hc_cli_reboot_unlimited",
           "hc_post_boot_container_restart", "hc_boot_hold", "hc_hub_reboot_request",
           "hc_worker_enable_settings", "hc_worker_ops_block", "hc_worker_metrics", "hc_worker_reboot_window"}

state: dict = {}
results: list[tuple[str, bool, str]] = []
REDACT = [(re.compile(r"(/invite/)[A-Za-z0-9_-]+"), r"\1<redacted>"),
          (re.compile(r"pcj1\.[A-Za-z0-9_-]+"), "pcj1.<redacted>")]
# The host the helpers below act on (at(): the worker's scenarios).
CUR = {"host": HOST}


@contextlib.contextmanager
def at(host: str):
    """The helpers (on, pc, status, enable, the clock, reboots) on `host`."""
    prev = CUR["host"]
    CUR["host"] = host
    try:
        yield
    finally:
        CUR["host"] = prev


def redact(text: str) -> str:
    for rx, to in REDACT:
        text = rx.sub(to, text)
    return text


# ── the host ──────────────────────────────────────────────

def on(cmd: str, inp: str | None = None, timeout: float = 600, check: bool = True,
       host: str | None = None) -> tuple[int, str]:
    """cmd on the current host (at(); `host` overrides) as the operator (the
    harness's exec): (exit, stdout)."""
    h = host or CUR["host"]
    try:
        r = subprocess.run(["bash", HARNESS, "exec", h, cmd], input=inp, capture_output=True, text=True,
                           timeout=timeout, cwd=ROOT)
    except subprocess.TimeoutExpired:
        if check:
            raise AssertionError(f"{h}: `{cmd[:80]}` timed out after {timeout:.0f} s") from None
        return 124, ""
    if check and r.returncode != 0:
        raise AssertionError(redact(f"{h}: `{cmd[:120]}`: exit {r.returncode}: {(r.stderr or r.stdout).strip()[-600:]}"))
    return r.returncode, r.stdout


def out(cmd: str, **kw) -> str:
    return on(cmd, **kw)[1]


def pc(args: str, timeout: float = 1800, check: bool = True, host: str | None = None) -> tuple[int, str]:
    """./portcullis <args> in the checkout, with the CI environment."""
    rc, o = on(f"~/e2e-hostcare/pc {args} 2>&1", timeout=timeout, check=False, host=host)
    if check and rc != 0:
        raise AssertionError(redact(f"./portcullis {args}: exit {rc}: {o.strip()[-1500:]}"))
    return rc, o


def exists(path: str) -> bool:
    return on(f"sudo test -e {path} -o -L {path}", check=False)[0] == 0


def host_now() -> int:
    return int(out("date -u +%s").strip())


def iso(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> int:
    return int(datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp())


def wait(fn, timeout: float, what: str, every: float = 10):
    """fn() until it returns something truthy (exceptions count as not yet)."""
    t0, last = time.time(), ""
    while True:
        try:
            v = fn()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            last = f" (last: {type(e).__name__}: {str(e)[-200:]})"
        if time.time() - t0 >= timeout:
            raise AssertionError(f"{what}: not within {timeout:.0f} s{last}")
        time.sleep(every)


def is_worker() -> bool:
    return CUR["host"] == WORKER


def status_path() -> str:
    """The current host's status.json: the primary's out dir, or the worker's tree."""
    return W_STATUS if is_worker() else STATUS


def status() -> dict:
    return json.loads(out(f"sudo cat {status_path()}", timeout=60))


def boot_id(host: str | None = None) -> str:
    return out("cat /proc/sys/kernel/random/boot_id", timeout=30, host=host).strip()


def backups() -> int:
    """The primary's core backups (never the worker's: it has none)."""
    return int(out(f"ls -1A {CK}/backups | wc -l", host=HOST).strip())


def write_hub_file(name: str, doc: dict) -> None:
    """A file of the Hub's input dir as the Hub writes it: its uid, 0640."""
    on(f"sudo install -o 10001 -g 10001 -m 0640 /dev/stdin {HUB_IN}/{name}", inp=json.dumps(doc), host=HOST)


def rm_hub_file(name: str) -> None:
    on(f"sudo rm -f {HUB_IN}/{name}", host=HOST)


# ── the Hub ───────────────────────────────────────────────

def hub_id() -> str:
    return out("docker ps -q --filter label=com.docker.compose.project=portcullis --filter label=com.docker.compose.service=hub",
               host=HOST).strip()


def hub_health() -> str:
    i = hub_id()
    return out(f"docker inspect -f '{{{{.State.Health.Status}}}}' {i}", host=HOST).strip() if i else "missing"


def hub_mounts() -> list[dict]:
    return json.loads(out(f"docker inspect -f '{{{{json .Mounts}}}}' {hub_id()}", host=HOST))


def hub_healthy(timeout: float = 300) -> None:
    wait(lambda: hub_health() == "healthy", timeout, "the Hub healthy")


def hubapi(method: str, path: str, body: dict | None = None) -> tuple[int, dict | str]:
    """The Hub's admin API through ~/e2e-hostcare/hubapi on the primary."""
    o = out(f"~/e2e-hostcare/hubapi {method} {shlex.quote(path)}", inp=json.dumps(body) if body is not None else "",
            host=HOST)
    code, _, rest = o.partition("\n")
    try:
        return int(code), json.loads(rest) if rest.strip() else {}
    except json.JSONDecodeError:
        return int(code), rest[-400:]


# ── host care ─────────────────────────────────────────────

def swap_test_binary() -> None:
    if TARGET == "vm":
        on(f"sudo install -o 0 -g 0 -m 0755 ~/e2e-hostcare/hostcare-test {BIN}")


def is_on() -> bool:
    return exists("/etc/portcullis-hostcare/config.json")


def enable(args: str = "") -> None:
    host_pc(f"enable {args}".strip(), timeout=2700)
    swap_test_binary()
    if is_worker():
        worker_ready()  # a worker has no Hub: its agent
    else:
        hub_healthy()


def worker_ready(timeout: float = 300) -> None:
    """vm2's agent ready (./portcullis worker status --json on vm2) and the
    Hub's view of server vm2 ready."""
    def ready():
        rc, o = on("~/e2e-hostcare/pc worker status --json", timeout=120, check=False, host=WORKER)
        ag = (json.loads(o) if rc == 0 else {}).get("agent") or {}
        if ag.get("state") != "ready" or ag.get("server_id") != WORKER:
            return None
        code, s = hubapi("GET", f"/api/servers/{WORKER}")
        return code == 200 and isinstance(s, dict) and s.get("state") == "ready"
    wait(ready, timeout, f"{WORKER}'s agent ready (worker status, the Hub's server state)", every=10)


def disable() -> None:
    host_pc("disable", timeout=900)


def fresh_on(args: str = "") -> None:
    """Host care turned on from nothing (its state, the 24 h limit included, gone)."""
    if is_on():
        disable()
    enable(args)


def ensure_on(args: str = "") -> None:
    if not is_on():
        enable(args)
    else:
        swap_test_binary()


def clock(offset: int) -> None:
    """hostcare's clock (portcullis-host.service only) at real + offset s."""
    assert TARGET == "vm", "the clock hook is the test build's (VM only)"
    on(f"sudo mkdir -p /var/lib/e2e-hostcare && printf '%d\\n' {int(offset)} | sudo install -m 0644 /dev/stdin {OFFSET}")
    if not exists(DROPIN):
        on(f"sudo mkdir -p {DROPIN_DIR} && printf '[Service]\\nEnvironment=HOSTCARE_TEST_CLOCK_OFFSET_FILE={OFFSET}\\n' "
           f"| sudo install -m 0644 /dev/stdin {DROPIN} && sudo systemctl daemon-reload")


def clock_off() -> None:
    """The drop-in and the offset gone (the prior-check compares see /etc/systemd/system)."""
    if exists(DROPIN_DIR):
        on(f"sudo rm -f {DROPIN} && sudo rmdir {DROPIN_DIR} && sudo systemctl daemon-reload")
    on(f"sudo rm -f {OFFSET}")


STATE = "/var/lib/portcullis-hostcare/state.json"
RUN_LOCK = "/run/portcullis-hostcare.lock"
# Run on the VM as root under hostcare's run lock: the named state.json
# times (a time, or a map of times) moved back by argv[1] seconds, written
# 0600 next to it and renamed over it. Nothing of the state is printed.
STATE_BACKDATE = r'''
import datetime, json, os, sys
path, back = sys.argv[1], datetime.timedelta(seconds=int(sys.argv[2]))
fmt = "%Y-%m-%dT%H:%M:%SZ"
def move(v):
    return (datetime.datetime.strptime(v, fmt) - back).strftime(fmt)
with open(path, "rb") as f:
    st = json.load(f)
for k in sys.argv[3:]:
    v = st.get(k)
    if isinstance(v, str):
        st[k] = move(v)
    elif isinstance(v, dict) and v:
        st[k] = {r: move(t) for r, t in v.items()}
    else:
        sys.exit(f"state.json {k}: no time to move back ({type(v).__name__})")
tmp = path + ".e2e-backdate"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(st, f, separators=(",", ":"))
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, path)
'''


def backdate_state(secs: int, *fields: str) -> None:
    """state.json's `fields` moved `secs` back, under hostcare's run lock (a
    run in flight is waited for, so it can't save over the change). This
    replaces a clock offset (#257): with hostcare's clock moved on, the
    Hub's running-ops.json, written at the real time, reads as stale and
    every reboot is postponed ops_file_stale. A malformed result is a
    rebuilt state with a hold: the scenario fails on it, visibly."""
    assert TARGET == "vm", "the reboot scenarios are the VM's"
    assert fields, "no state.json field named"
    on(f"sudo test -f {RUN_LOCK} && sudo flock -w 900 {RUN_LOCK} python3 -I - {STATE} {int(secs)} "
       + " ".join(shlex.quote(f) for f in fields), inp=STATE_BACKDATE, timeout=960)


HOST_SERVICES = ("portcullis-host.service", "portcullis-host-boot.service")
HOST_BUSY = ("activating", "active", "deactivating", "reloading", "refreshing")
LOCK_BUSY = "another hostcare holds /run/portcullis-hostcare.lock: nothing was changed"  # lock.rs LockError::Busy


def host_idle(timeout: float = 3600) -> None:
    """No hostcare of systemd's running (flaky-tests row 42): host enable turns
    on portcullis-host.timer (OnCalendar=hourly, no randomized delay: it fires
    at :00 sharp) and the request path unit, so a run of their own can hold
    the run lock when a case's CLI call starts, which hostcare refuses (exit 6,
    or 1 where the CLI maps it). On the VM a `systemctl start` while one runs
    would only join that run, not start a new one. ActiveState itself:
    `systemctl is-active` misses activating, which is a oneshot's running state.
    A unit that isn't installed reads inactive, so this holds with host care off."""
    def idle() -> bool:
        st = out(f"systemctl show -p ActiveState --value {' '.join(HOST_SERVICES)}", timeout=30).split()
        return len(st) == len(HOST_SERVICES) and not any(s in HOST_BUSY for s in st)
    wait(idle, timeout, "portcullis-host(-boot).service idle", every=2)


def host_pc(args: str, timeout: float = 1800, check: bool = True, tries: int = 3) -> tuple[int, str]:
    """./portcullis host <args> once systemd's hostcare is idle. The timer or
    path unit can still start a run between that check and the CLI's lock, so
    a lock refusal (nothing changed) waits for idle again and retries, at most
    `tries` times; any other result is returned as it is."""
    for n in range(tries):
        host_idle()
        rc, o = pc(f"host {args}", timeout=timeout, check=False)
        if rc == 0 or LOCK_BUSY not in o or n == tries - 1:
            break
        print(f"  host {args}: the run lock was held by systemd's run; waiting and retrying ({n + 2}/{tries})", flush=True)
    if check and rc != 0:
        raise AssertionError(redact(f"./portcullis host {args}: exit {rc}: {o.strip()[-1500:]}"))
    return rc, o


def run_once() -> None:
    """One host-care run to its end (the VM: the service, so the clock hook applies).
    On the VM the timer or path unit can still start a run between host_idle
    and systemctl start, which then joins that run: the same binary and
    configuration, so it counts as this run."""
    if TARGET == "vm":
        host_idle()
        on("sudo systemctl start portcullis-host.service", timeout=3600)
    else:
        host_pc("run", timeout=3600)


def run_no_block() -> None:
    host_idle()
    on("sudo systemctl start --no-block portcullis-host.service")


def run_finished(timeout: float = 1800) -> None:
    wait(lambda: on("systemctl is-active --quiet portcullis-host.service", check=False)[0] != 0, timeout,
         "the host-care run finished", every=5)


def reboot_of(st: dict) -> dict:
    return st.get("reboot") or {}


def postponed(reason: str, timeout: float = 900) -> dict:
    def got():
        st = status()
        p = reboot_of(st).get("postponed") or {}
        return st if p.get("reason") == reason else None
    return wait(got, timeout, f"reboot.postponed.reason {reason}")


POST_BOOT_WINDOW = 900  # s from the boot id change: the fake zone re-seeded within it
RESEED_EVERY = 20


def wait_reboot(b0: str, timeout: float = 900) -> str:
    """The current VM back with another boot id, then, when it is the
    primary, the fake DNS zone re-seeded (ruling R44). The fake provider's
    zone lives in the primary's domains container's memory, so the
    primary's reboot empties it and ./portcullis status (hostcare's
    post-boot check) can't come out clean. Within POST_BOOT_WINDOW of the
    boot id change: the domains service healthy AND `pc dns setup --yes`
    exit 0 (the harness's install step), retried every RESEED_EVERY s;
    still failing at the end raises (the scenario fails). A worker's reboot
    (at(WORKER)) leaves the primary's zone alone: nothing re-seeded. It
    never judges the reboot: the callers' status / last_result checks run
    after it, unchanged. VM only (the local target never reboots)."""
    assert TARGET == "vm", "wait_reboot is the VM target's"
    d = os.environ["E2E_HA_VM_DIR"]
    h = CUR["host"]

    def back():
        subprocess.run(["ssh", "-F", os.path.join(d, "ssh_config"), "-O", "exit", h], capture_output=True, timeout=20)
        rc, b = on("cat /proc/sys/kernel/random/boot_id", timeout=30, check=False)
        b = b.strip()
        return b if rc == 0 and b and b != b0 else None
    b = wait(back, timeout, f"{h} rebooted (a new boot id)", every=15)
    if h == HOST:
        reseed_zone(time.time())
    return b


def domains_health(timeout: float = 60) -> str:
    """The primary's domains service's container health (missing when none
    runs); `timeout` bounds the two docker calls together."""
    t0 = time.time()
    i = out("docker ps -q --filter label=com.docker.compose.project=portcullis "
            "--filter label=com.docker.compose.service=domains", timeout=timeout, check=False, host=HOST).strip()
    if not i:
        return "missing"
    rest = timeout - (time.time() - t0)
    if rest <= 0:
        return "unknown"
    return out(f"docker inspect -f '{{{{.State.Health.Status}}}}' {i}", timeout=rest, check=False,
               host=HOST).strip() or "unknown"


RESEED_MIN_LEFT = 5  # s: with this little of the window left, no new step starts


def reseed_zone(t_boot: float, window: float = POST_BOOT_WINDOW, every: float = RESEED_EVERY) -> None:
    """The fake provider's records written again after a reboot (see
    wait_reboot). Every step — the health check's docker calls and each
    dns setup — gets at most what is left of the window, so nothing runs
    past it; with RESEED_MIN_LEFT s or less left it raises."""
    last = "not tried"

    def left() -> float:
        return window - (time.time() - t_boot)

    while True:
        if left() <= RESEED_MIN_LEFT:
            raise AssertionError(redact(f"the fake DNS zone wasn't re-seeded within {window:.0f} s of the boot ({last})"))
        h = domains_health(timeout=min(60.0, left()))
        if h != "healthy":
            last = f"the domains service is {h}"
        elif left() > RESEED_MIN_LEFT:
            rc, o = pc("dns setup --yes", timeout=min(300.0, left()), check=False, host=HOST)
            if rc == 0:
                print(f"  fake DNS zone re-seeded {time.time() - t_boot:.0f} s after the boot", flush=True)
                return
            last = f"dns setup exit {rc}" + (" (timed out)" if rc == 124 else f": {o.strip()[-300:]}")
        if left() - every <= RESEED_MIN_LEFT:
            raise AssertionError(redact(f"the fake DNS zone wasn't re-seeded within {window:.0f} s of the boot ({last})"))
        time.sleep(every)


def last_result(want: tuple[str, ...] = ("healthy", "unhealthy"), timeout: float = 1500) -> dict:
    """reboot.last once the post-boot check has judged it."""
    def got():
        last = reboot_of(status()).get("last") or {}
        return last if last.get("result") in want else None
    return wait(got, timeout, f"reboot.last.result in {want}", every=20)


def status_ok(timeout: float = 900) -> None:
    wait(lambda: pc("status --json", check=False)[0] == 0, timeout, "./portcullis status exit 0", every=15)


def no_reboot(b0: str) -> None:
    run_finished()
    assert boot_id() == b0, f"{CUR['host']} rebooted although the reboot was postponed"


def cli_reboot() -> str:
    """./portcullis host reboot --at now: the boot id before."""
    b0 = boot_id()
    host_pc("reboot --at now", timeout=300)
    return b0


# ── the runner ────────────────────────────────────────────

def needs(*keys: str) -> None:
    for k in keys:
        if not state.get(k):
            raise AssertionError(f"needs {k} from an earlier scenario (name it in E2E_SCENARIOS too)")


def check(name: str, fn) -> None:
    if scenarios.skip(name) or scenarios.stopped(name):
        return
    key = scenarios.keys(name)[0] if scenarios.keys(name) else ""
    if TARGET == "local" and key in VM_ONLY:
        print(f"SKIP: {name} (VM only)", flush=True)
        return
    t0 = time.time()
    try:
        fn()
        results.append((name, True, ""))
        print(f"PASS: {name} ({time.time() - t0:.0f} s)", flush=True)
    except Exception as e:  # noqa: BLE001
        why = redact(f"{type(e).__name__}: {e}")
        results.append((name, False, why))
        print(f"FAIL: {name}: {why}", flush=True)
        print(redact(traceback.format_exc()), flush=True)
        evidence(key or "setup")
        scenarios.failed(name)  # E2E_FAIL_FAST: the later checks are skipped


def evidence(label: str) -> None:
    """status.json and the host-care journal of the moment (no secret in
    either); a worker scenario's from vm2 too."""
    hosts = [(HOST, STATUS, "")] + ([(WORKER, W_STATUS, f"-{WORKER}")] if label.startswith("hc_worker") else [])
    for h, path, suffix in hosts:
        try:
            os.makedirs(ART, exist_ok=True)
            rc, st = on(f"sudo cat {path}", check=False, host=h)
            with open(os.path.join(ART, f"hostcare-{label}{suffix}-status.json"), "w") as f:
                f.write(st if rc == 0 else "(no status.json)\n")
            rc, j = on("sudo journalctl -u 'portcullis-host*' --no-pager -n 300 -o short-iso", check=False, host=h)
            with open(os.path.join(ART, f"hostcare-{label}{suffix}-journal.log"), "w") as f:
                f.write(redact(j))
        except Exception as e:  # noqa: BLE001
            print(f"  (no evidence for {label} on {h}: {e})", flush=True)


# ── scenarios ─────────────────────────────────────────────

APT_DROPIN = "/etc/apt/apt.conf.d/52portcullis-hostcare"  # hostcare/src/apt.rs APT_CONF
APT_TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")  # apt.rs units(); enable: unmask + enable --now


def blacklist_entry(p: str) -> str:
    """apt.rs blacklist_entry: ^<name>$ with each dot as [.]."""
    return "^" + p.replace(".", "[.]") + "$"


def automatic_tool_on() -> None:
    """Host care turned the automatic tool on (prep had it off): both apt
    timers enabled and active, its drop-in with the periodic switches on and
    every runtime package in its unattended-upgrades blacklist — in the
    file and in apt's effective configuration (no later file overriding)."""
    for u in APT_TIMERS:
        en = out(f"systemctl is-enabled {u} 2>/dev/null || true", check=False).strip()
        act = out(f"systemctl is-active {u} 2>/dev/null || true", check=False).strip()
        assert (en, act) == ("enabled", "active"), f"{u} is {en} / {act} after host enable (want enabled / active)"
    conf = out(f"sudo cat {APT_DROPIN}")
    for line in ('APT::Periodic::Update-Package-Lists "1";', 'APT::Periodic::Unattended-Upgrade "1";',
                 'Unattended-Upgrade::Automatic-Reboot "false";'):
        assert line in conf.splitlines(), f"{APT_DROPIN} lacks {line}"
    m = re.search(r"^Unattended-Upgrade::Package-Blacklist \{\n(.*?)^\};", conf, re.M | re.S)
    assert m, f"{APT_DROPIN} has no Unattended-Upgrade::Package-Blacklist block"
    listed = set(re.findall(r'^\s*"([^"]+)";\s*$', m.group(1), re.M))
    missing = sorted(p for p in RUNTIME if blacklist_entry(p) not in listed)
    assert not missing, f"the runtime packages {missing} aren't in host care's unattended-upgrades blacklist"
    assert {"docker-ce", "containerd.io"} <= RUNTIME
    dump = out("apt-config dump")
    for k in ("APT::Periodic::Update-Package-Lists", "APT::Periodic::Unattended-Upgrade"):
        vals = re.findall(rf'^{re.escape(k)} "([^"]*)";$', dump, re.M)
        assert vals and vals[-1] == "1", f"apt's effective {k} is {vals[-1:] or 'unset'} (want 1)"
    eff = set(re.findall(r'^Unattended-Upgrade::Package-Blacklist:: "([^"]+)";$', dump, re.M))
    # R49: every runtime package INSTALLED here is in apt's effective
    # blacklist (the engine's packages, whatever they are named). None
    # installed means host care's list misses this engine's packages.
    installed = installed_runtime()
    print(f"runtime packages installed: {' '.join(installed) or '(none)'}", flush=True)
    assert installed, "no host-care runtime package is installed: the engine's packages aren't in host care's list"
    missing = [p for p in installed if blacklist_entry(p) not in eff]
    assert not missing, f"the installed runtime packages {missing} aren't in apt's effective Package-Blacklist"


def installed_runtime() -> list[str]:
    """The runtime packages dpkg has installed (status ii), in RUNTIME_ORDER."""
    lines = out("dpkg-query -W -f '${Package} ${db:Status-Abbrev}\\n'", timeout=60).splitlines()
    ii = {f[0] for f in (ln.split() for ln in lines) if len(f) >= 2 and f[1] == "ii"}
    return [p for p in RUNTIME_ORDER if p in ii]


def apt_update(tries: int = 3, pause: float = 20) -> None:
    """apt-get update on the host, up to 3 attempts 20 s apart (R41 minor 3: a
    flaky third-party source), then a failure (fail closed). The harness's
    apt_update does the same in its own bodies."""
    for i in range(1, tries + 1):
        rc, _ = on("sudo apt-get -o DPkg::Lock::Timeout=600 update -qq", timeout=1800, check=i == tries)
        if rc == 0:
            return
        print(f"apt-get update failed (attempt {i} of {tries}): again in {pause:.0f} s", flush=True)
        time.sleep(pause)


def runtime_fake() -> tuple[str, str] | None:
    """Ruling R50: the runtime package the local freeze made the fixture
    offer at <version>+pc99 (empty), as ~/e2e-hostcare/runtime-fake says:
    (name, installed version). The VM target has none (R49's checks only);
    the local one must have it."""
    rc, o = on("cat ~/e2e-hostcare/runtime-fake", timeout=30, check=False)
    if TARGET == "vm":
        assert rc != 0, "a runtime fake on the VM target: only the local freeze adds one"
        return None
    assert rc == 0, "~/e2e-hostcare/runtime-fake missing: the local freeze picks one (R50)"
    parts = o.split()
    assert len(parts) == 2 and parts[0] in RUNTIME, f"runtime-fake isn't '<runtime package> <version>': {o.strip()[:200]}"
    return parts[0], parts[1]


def hc_enable_restore() -> None:
    if TARGET == "vm":
        clock_off()
    if is_on():
        disable()
    # U3: nothing of host care before enable.
    assert not exists(f"{CK}/hostcare-data"), "hostcare-data/ exists before host enable"
    assert not [m for m in hub_mounts() if m.get("Destination", "").startswith("/project/hostcare-data")], \
        "the Hub has a host-care mount before host enable"
    t_enable = host_now()
    host_pc("enable", timeout=2700)
    for u in UNITS:
        assert exists(f"/etc/systemd/system/{u}"), f"{u} missing after enable"
    assert out(f"sudo stat -c '%a %u:%g' {BIN}").strip() == "755 0:0", "the hostcare binary isn't 0755 0:0"
    swap_test_binary()
    hub_healthy()
    rw = [m for m in hub_mounts() if m.get("Destination") == "/project/hostcare-data/hub"]
    assert rw and rw[0].get("RW") is True, f"the Hub's hostcare-data/hub mount isn't read-write: {rw}"
    # Enable ends with one run (contract §21): its status.json is there.
    assert exists(STATUS), f"{STATUS} missing after host enable (enable ends with one run)"
    automatic_tool_on()
    st = status()
    assert st["settings"]["source"] == "cli", f"settings.source {st['settings']['source']} after enable"

    def fresh_ops():
        doc = json.loads(out(f"sudo cat {HUB_IN}/running-ops.json"))
        return parse_iso(doc["written_at"]) >= t_enable - 5 and host_now() - parse_iso(doc["written_at"]) <= 90
    wait(fresh_ops, 90, "a running-ops.json the Hub wrote within 90 s", every=5)
    rc, o = pc("status", check=False)
    assert rc == 0, f"./portcullis status exit {rc} with host care on: {o.strip()[-1200:]}"
    assert re.search(r"^\s*(\x1b\[[0-9;]*m)*Host(\x1b\[[0-9;]*m)*\s*$", o, re.M), "./portcullis status has no Host block"
    # enable again: the next seq.
    seq = st["settings"]["seq"]
    enable("--mode B")
    run_once()
    st = status()
    assert st["settings"]["seq"] == seq + 1, f"seq {st['settings']['seq']} after enable --mode B (want {seq + 1})"
    assert st["settings"]["effective"]["mode"] == "B"
    # The automatic tool under host care's configuration (unattended-upgrade
    # itself, what apt-daily-upgrade.service runs, without apt.systemd.daily's
    # once-a-day stamp): pc-hc-e2e 1.0 → 1.1, nothing else.
    # The timers host care just turned on may fire at once (Persistent: a
    # missed run), and neither unattended-upgrade nor the lists lock waits:
    # one started by hand while apt-daily(-upgrade).service runs exits
    # "Lock file is already taken" / "Lock could not be acquired" (CI run
    # 52788078617). So: idle before the update, then up to three runs, each
    # between two idle waits, until pc-hc-e2e is 1.1 (an upgrade done by the
    # timer's own run counts: the same tool and configuration; a real
    # origin / configuration mismatch fails all three).
    # (Both are oneshot services: "activating" for the whole run, which
    # systemctl is-active doesn't count as active, so ActiveState itself;
    # and no unattended-upgrade process left, whoever started it.)
    def apt_idle() -> bool:
        st = out("systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service", timeout=30).split()
        busy, _ = on("pgrep -f '/usr/bin/[u]nattended-upgrade'", timeout=30, check=False)
        return len(st) == 2 and all(s in ("inactive", "failed") for s in st) and busy == 1

    wait(apt_idle, 1800, "apt-daily(-upgrade).service idle", every=10)
    apt_update()
    ver = ""
    for _ in range(3):
        wait(apt_idle, 1800, "apt-daily(-upgrade).service idle", every=10)
        on("sudo unattended-upgrade -v >/dev/null 2>&1", timeout=3600, check=False)
        wait(apt_idle, 1800, "apt-daily(-upgrade).service idle", every=10)
        ver = out("dpkg-query -W -f '${Version}' pc-hc-e2e").strip()
        if ver == "1.1":
            break
    assert ver == "1.1", f"pc-hc-e2e is {ver} after the automatic run (want 1.1): " \
        + out("sudo tail -n 30 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null || true", check=False)
    now = dict(line.split(" ", 1) for line in out("dpkg-query -W -f '${Package} ${Version}\\n' | sort").splitlines() if " " in line)
    frozen = dict(line.split(" ", 1) for line in out("cat ~/e2e-hostcare/frozen/packages").splitlines() if " " in line)
    changed = sorted(k for k in set(now) | set(frozen) if now.get(k) != frozen.get(k))
    assert changed == ["pc-hc-e2e"], f"the automatic run changed more than pc-hc-e2e: {changed[:20]}"
    fake = runtime_fake()
    if fake:
        name, v = fake
        now_v = out(f"dpkg-query -W -f '${{Version}}' {name}").strip()
        assert now_v == v, f"{name} is {now_v} after the automatic run (want {v}: host care must hold the fixture's {v}+pc99)"
    run_once()
    held = sorted(h["name"] for h in status()["updates"]["held"])
    # The simulation must succeed: a failed one would make `want` empty.
    src, sim_all = on("LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>&1", check=False)
    assert src == 0, f"apt-get -s dist-upgrade failed (exit {src}): {sim_all.strip()[-800:]}"
    sim = "\n".join(ln.split()[1] for ln in sim_all.splitlines() if ln.startswith("Inst ") and len(ln.split()) > 1)
    want = sorted({p for p in sim.split() if p in RUNTIME})
    assert held == want, f"updates.held {held}, apt would upgrade the runtime packages {want}"
    if fake:
        # R50: a runtime upgrade really pending, and held (want non-empty).
        assert fake[0] in held, f"updates.held {held} lacks the pending runtime fake {fake[0]} {fake[1]}+pc99"
    # disable: the host as frozen (pc-hc-e2e's version aside).
    disable()
    subprocess.run(["bash", PRIOR, "snapshot", HOST, "after_disable"], check=True, cwd=ROOT, timeout=600)
    r = subprocess.run(["bash", PRIOR, "compare", HOST, "frozen", "after_disable", "--ignore-package", "pc-hc-e2e"],
                       capture_output=True, text=True, cwd=ROOT, timeout=600)
    assert r.returncode == 0, f"after disable the host isn't as frozen (exit {r.returncode}):\n{r.stdout[-3000:]}{r.stderr[-500:]}"
    for p in GONE + [f"{CK}/hostcare-data", PROM]:
        assert not exists(p), f"{p} is left after disable"
    hub_healthy()
    assert not [m for m in hub_mounts() if m.get("Destination", "").startswith("/project/hostcare-data")], \
        "the Hub keeps a host-care mount after disable"


def hc_hub_settings() -> None:
    ensure_on()
    hub_healthy()
    code, view = hubapi("GET", "/api/servers/primary/hostcare")
    assert code == 200, f"GET hostcare: {code} {view}"
    body = {"mode": "A", "window": {"days": ["sun"], "start": "03:00", "minutes": 120}, "grace_days": 14, "updates": "security"}
    code, saved = hubapi("PUT", "/api/servers/primary/hostcare/settings", body)
    assert code == 200 and isinstance(saved, dict) and isinstance(saved.get("seq"), int), \
        f"PUT settings (no fresh sign-in): {code} {saved}"
    run_once()
    st = status()["settings"]
    assert st["source"] == "hub" and st["seq"] == saved["seq"], f"settings after the Hub's save: {st}"
    assert st["effective"]["mode"] == "A" and st["refused"] is None, f"settings after the Hub's save: {st}"


def hc_ops_running_postponed() -> None:
    ensure_on()
    b0 = boot_id()
    on(f"cd {CK} && docker compose stop hub", timeout=300)
    try:
        t = host_now()
        write_hub_file("running-ops.json", {"v": 1, "written_at": iso(t), "ops": [
            {"op_id": "a1b2c3d4e5f60718", "op": "backup", "key": "e2e-hostcare", "started_at": iso(t - 30)}]})
        host_pc("reboot --at now", timeout=300)
        postponed("operation_running")
        no_reboot(b0)
        write_hub_file("running-ops.json", {"v": 1, "written_at": iso(host_now() - 660), "ops": []})
        run_once()
        st = postponed("ops_file_stale", timeout=120)
        assert boot_id() == b0, "rebooted on a stale ops file"
        assert (reboot_of(st).get("request") or {}).get("state") == "accepted", "the CLI request isn't accepted"
    finally:
        # Host care off with the Hub still stopped: the accepted request
        # goes with its state; disable recreates the Hub without host care.
        disable()
        if hub_health() == "missing":
            on(f"cd {CK} && docker compose start hub", timeout=300, check=False)
    hub_healthy()


def hc_backup_failed_postponed() -> None:
    fresh_on()
    b0 = boot_id()
    mode = out(f"stat -c '%a' {CK}/backups").strip()
    assert re.fullmatch(r"[0-7]{3,4}", mode), f"backups/ mode {mode}"
    on(f"chmod 000 {CK}/backups")
    try:
        host_pc("reboot --at now", timeout=300)
        postponed("backup_failed", timeout=1200)
        no_reboot(b0)
        prom = out(f"cat {PROM}")
        assert 'portcullis_host_reboot_postponed{reason="backup_failed",server="primary"} 1' in prom, \
            "host.prom has no postponed backup_failed line"
    finally:
        on(f"chmod {mode} {CK}/backups", check=False)
        disable()


def hc_old_kernels() -> None:
    if is_on():
        disable()
    run_k = out("uname -r").strip()
    on("cd ~/e2e-hostcare/debs && sudo DEBIAN_FRONTEND=noninteractive dpkg -i ./*.deb >/dev/null", timeout=1800)

    def images() -> list[str]:
        o = out("dpkg-query -W -f '${Package} ${db:Status-Abbrev}\\n' 'linux-image-[0-9]*' 2>/dev/null || true")
        return sorted(line.split()[0][len("linux-image-"):] for line in o.splitlines() if re.match(r"\S+ .i", line))
    before = images()
    assert len(before) >= 4, f"the three older kernels aren't installed: {before}"

    def vkey(v: str):
        return [int(x) if x.isdigit() else x for x in re.split(r"[.-]", v)]
    older = [v for v in before if vkey(v) < vkey(run_k)]
    keep = {run_k, max(before, key=vkey)} | ({max(older, key=vkey)} if older else set())
    enable()
    run_once()
    st = status()
    fix = next((f for f in st.get("fixes") or [] if f["id"] == "old_kernels"), None)
    assert fix and fix["result"] == "ok", f"old_kernels fix: {fix}"
    after = images()
    assert set(after) == keep, f"kernels after the run {after}, the keep set {sorted(keep)}"


def hc_reboot_window() -> None:
    # The window: daily, from the VM's local time + 2 min (the next whole
    # minute + 2), 60 min. hostcare's clock stays the host's (#257: moved
    # on, it reads the Hub's running-ops.json as stale): the grace start
    # and the announcement are moved 2 days back in state.json instead.
    begin = (host_now() // 60 + 3) * 60
    start = out(f"date -d @{begin} +%H:%M").strip()
    fresh_on(f"--mode C --grace 1 --window daily@{start}+60")
    clock(0)
    on("sudo touch /var/run/reboot-required")
    run_once()  # the announcement
    st = status()
    assert reboot_of(st).get("required") is True, f"reboot not required: {reboot_of(st)}"
    # Not due in today's window yet: the backdate is what makes it due.
    sch = reboot_of(st).get("scheduled") or {}
    assert sch.get("kind") == "auto" and sch.get("at") and parse_iso(sch["at"]) > begin, \
        f"reboot.scheduled {sch} before the backdate (want after {iso(begin)})"
    n_backups = backups()
    # The boot id before anything can make the reboot due: a timer or path
    # run may reboot as soon as the window opens.
    b0 = boot_id()
    backdate_state((1 + 1) * 86400, "announced_at", "reasons_seen")  # grace (1 day) + the 24 h announcement
    if host_now() < begin - 60:
        # Still before the window: a run only schedules (a run inside it
        # would reboot under the blocking start).
        run_once()
        sch = reboot_of(status()).get("scheduled") or {}
        assert sch.get("kind") == "auto" and sch.get("at") == iso(begin), \
            f"reboot.scheduled {sch} after the backdate (want {iso(begin)})"
    assert host_now() < begin + 50 * 60, "the window was nearly over before the state moved (enable took too long)"
    wait(lambda: host_now() >= begin + 30, 600, "the window opened", every=10)
    run_no_block()
    wait_reboot(b0)
    last = last_result()
    assert last["result"] == "healthy", f"reboot.last: {last}"
    st = status()
    assert reboot_of(st).get("hold") is None, f"a hold after a healthy reboot: {reboot_of(st).get('hold')}"
    assert backups() > n_backups, "no new backup before the window reboot"
    status_ok()
    state["window_reboot"] = True
    state["recent_reboot"] = True


def hc_cli_reboot_unlimited() -> None:
    needs("window_reboot")
    ensure_on()
    clock(0)
    n_backups = backups()
    b0 = cli_reboot()
    wait_reboot(b0)
    last = last_result()
    assert last["result"] == "healthy", f"reboot.last after the CLI reboot: {last}"
    assert backups() > n_backups, "no backup before the CLI reboot"
    status_ok()
    # A request file (the Hub's) inside the 24 h: rate limited, kept.
    b1 = boot_id()
    rid = secrets.token_hex(8)
    write_hub_file("request.json", {"v": 1, "id": rid, "kind": "reboot_now", "at": iso(host_now()), "actor": "e2e-hub"})
    try:
        run_once()
        st = postponed("rate_limited", timeout=300)
        req = reboot_of(st).get("request") or {}
        assert req.get("id") == rid and req.get("state") == "accepted", f"reboot.request {req}"
        no_reboot(b1)
    finally:
        rm_hub_file("request.json")


def hc_post_boot_container_restart() -> None:
    ensure_on()
    clock(0)
    # Variant 1: Docker's start at boot fails (the bind source is made
    # later, by a unit ordered after Docker and before the post-boot
    # check); hostcare's one start succeeds → healthy, named.
    on(f"sudo mkdir -p {APP_SRC} && docker rm -f {APP} >/dev/null 2>&1; docker run -d --name {APP} --restart unless-stopped "
       f"--read-only --cap-drop ALL --security-opt no-new-privileges --network none "
       f"--mount type=bind,source={APP_SRC},target=/app {ALPINE} sleep infinity >/dev/null", timeout=600)
    unit = ("[Unit]\nDescription=e2e host care: the app's bind source after Docker\nAfter=docker.service\n"
            "Before=portcullis-host-boot.service\n[Service]\nType=oneshot\nExecStart=/bin/mkdir -p " + APP_SRC +
            "\n[Install]\nWantedBy=multi-user.target\n")
    on(f"sudo install -m 0644 /dev/stdin {READY_UNIT} && sudo systemctl daemon-reload && sudo systemctl enable e2e-hostcare-ready.service",
       inp=unit)
    try:
        b0 = cli_reboot()
        wait_reboot(b0)
        last = last_result()
        assert last["result"] == "healthy" and APP in (last.get("detail") or ""), f"reboot.last (variant 1): {last}"
        assert out(f"docker inspect -f '{{{{.State.Running}}}}' {APP}").strip() == "true", f"{APP} isn't running"
        status_ok()
    finally:
        on(f"sudo systemctl disable e2e-hostcare-ready.service; sudo rm -f {READY_UNIT}; sudo systemctl daemon-reload", check=False)
    # Variant 2: no unit: neither start can work → unhealthy, the hold.
    b0 = cli_reboot()
    wait_reboot(b0)
    try:
        last = last_result()
        assert last["result"] == "unhealthy", f"reboot.last (variant 2): {last}"
        hold = reboot_of(status()).get("hold")
        assert hold, "no hold after an unhealthy post-boot check"
    finally:
        on(f"docker rm -f {APP} >/dev/null", check=False)
        host_pc("clear-hold", timeout=300, check=False)
    run_once()
    assert reboot_of(status()).get("hold") is None, "clear-hold left the hold"
    status_ok()


def hc_boot_hold() -> None:
    ensure_on()
    clock(0)
    base = out("cat ~/e2e-hostcare/override.base.yml")
    assert "\n  hub:\n" in base, "the CI override has no hub block"
    held = base.replace("\n  hub:\n", "\n  hub:\n    restart: \"no\"\n", 1)
    on(f"cat > {CK}/docker-compose.override.yml", inp=held)
    try:
        pc("up", timeout=1800)
        assert out(f"docker inspect -f '{{{{.HostConfig.RestartPolicy.Name}}}}' {hub_id()}").strip() == "no", \
            "the Hub's restart policy isn't no"
        b0 = cli_reboot()
        wait_reboot(b0)
        last = last_result()
        assert last["result"] == "unhealthy", f"reboot.last with the Hub down: {last}"
        assert hub_health() in ("missing", "exited") or not hub_id(), "the Hub runs after the boot"
        rc, _ = pc("status", check=False)
        assert rc == 1, f"./portcullis status exit {rc} with the Hub down (want 1)"
        assert reboot_of(status()).get("hold"), "no hold"
        # The next reboot waits on the hold.
        b1 = boot_id()
        host_pc("reboot --at now", timeout=300)
        postponed("hold", timeout=300)
        no_reboot(b1)
        host_pc("clear-hold", timeout=300)
    finally:
        on(f"cp ~/e2e-hostcare/override.base.yml {CK}/docker-compose.override.yml")
        pc("up", timeout=1800, check=False)
    hub_healthy()
    status_ok()
    # The request the hold kept waiting runs at the next run (it reboots,
    # healthy); with none left, the run just reports no hold.
    req = reboot_of(status()).get("request") or {}
    if req.get("state") == "accepted":
        b2 = boot_id()
        run_no_block()
        wait_reboot(b2)
        last = last_result()
        assert last["result"] == "healthy", f"reboot.last after the hold: {last}"
        status_ok()
    else:
        run_once()
    st = status()
    assert reboot_of(st).get("hold") is None, f"clear-hold left the hold: {reboot_of(st).get('hold')}"


def fresh_proof(page, label: str, view_path: str = "/api/servers/primary/hostcare") -> dict:
    """The Hub's fresh sign-in (prompt=login, max_age=0, PKCE S256), as
    e2e_servers.py's fresh_proof: the proof a reboot request (or a server
    add, view_path /api/servers) takes; view_path's answer has fresh_auth."""
    import base64
    import hashlib
    import urllib.parse
    code, view = hubapi("GET", view_path)
    assert code == 200 and isinstance(view, dict), f"GET {view_path}: {code}"
    fa = view["fresh_auth"]
    redirect = fa["redirect_uri"]
    seen: list[str] = []
    page.on("request", lambda r: seen.append(r.url) if r.url.startswith(redirect + "?") else None)
    verifier, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(16)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"client_id": fa["client_id"], "response_type": "code", "scope": "openid", "redirect_uri": redirect,
         "state": secrets.token_urlsafe(12), "nonce": nonce, "code_challenge": challenge,
         "code_challenge_method": "S256", "prompt": "login", "max_age": "0"}
    if fa.get("pc_method"):
        q["pc_method"] = fa["pc_method"]
    page.goto(fa["authorize_url"] + "?" + urllib.parse.urlencode(q), wait_until="domcontentloaded")
    deadline = time.time() + 90
    while time.time() < deadline:
        for u in seen:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
            if qs.get("code") and qs.get("state") == [q["state"]]:
                return {"code": qs["code"][0], "code_verifier": verifier, "nonce": nonce}
        if page.url.startswith(f"https://auth.{DOMAIN}") and page.locator("#authenticateWebAuthnButton").is_visible():
            page.click("#authenticateWebAuthnButton")
        page.wait_for_timeout(700)
    raise AssertionError(f"{label}: no fresh-auth code (stuck at {page.url.split('?')[0]})")


def mint_admin() -> str:
    o = pc("invite admin --to portal --json", timeout=300)[1]
    url = json.loads(o.strip().splitlines()[-1])["url"]
    assert re.fullmatch(r"https://enroll\.[A-Za-z0-9.-]+/invite/[A-Za-z0-9_-]{43}", url), "malformed setup link"
    # Never printed (no ::add-mask:: either: it would print the link itself,
    # and the harness's redact already rewrites every /invite/<code>).
    return url


def signed_in_proof(label: str, view_path: str = "/api/servers/primary/hostcare") -> dict:
    """admin signed in from a setup link (Chromium, CDP virtual authenticator,
    vm1's names mapped to its public address), then fresh_proof()."""
    from playwright.sync_api import sync_playwright
    import e2e_login
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=[f"--host-resolver-rules=MAP {DOMAIN} {VM1_PUBLIC},MAP *.{DOMAIN} {VM1_PUBLIC}"])
        try:
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()
            page.set_default_timeout(30_000)
            e2e_login.Authenticator(page)
            e2e_login.setup_link_signin(page, mint_admin(), who="admin", mint=mint_admin, until=f"https://{DOMAIN}/",
                                        label=f"{label}-admin", expect_stepups=1)
            return fresh_proof(page, label, view_path)
        finally:
            browser.close()


def hc_hub_reboot_request() -> None:
    needs("recent_reboot")
    ensure_on()
    clock(0)
    hub_healthy()
    days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]

    def put_window(start: str) -> dict:
        code, saved = hubapi("PUT", "/api/servers/primary/hostcare/settings",
                             {"mode": "B", "window": {"days": days, "start": start, "minutes": 120}, "grace_days": 14,
                              "updates": "security"})
        assert code == 200, f"PUT settings: {code} {saved}"
        return saved

    # Any daily window not open now; the request's own is set once its
    # `at` is known.
    saved = put_window(out("date -d '+6 hours' +%H:%M").strip())
    run_once()
    assert status()["settings"]["seq"] == saved["seq"], "the Hub's settings didn't apply"
    proof = signed_in_proof("hc_hub_reboot_request")
    b0 = boot_id()
    code, acc = hubapi("POST", "/api/servers/primary/hostcare/reboot", {"when": "window", **proof})
    assert code == 202 and isinstance(acc, dict) and re.fullmatch(r"[0-9a-f]{16}", acc.get("request_id", "")), \
        f"POST reboot: {code} {acc if code != 202 else ''}"
    rid = acc["request_id"]
    # The request's window is the first one starting after its `at`
    # (§21.4): a daily one from 2-3 min on. hostcare's clock stays the
    # host's (#257: moved on, it reads the Hub's running-ops.json as stale).
    begin = (host_now() // 60 + 3) * 60
    saved = put_window(out(f"date -d @{begin} +%H:%M").strip())
    run_finished()
    run_once()
    st = status()
    assert st["settings"]["seq"] == saved["seq"], "the Hub's second settings didn't apply"
    sch = reboot_of(st).get("scheduled") or {}
    assert sch.get("at") == iso(begin) and sch.get("kind") == "requested", f"reboot.scheduled {sch} (want {iso(begin)})"
    wait(lambda: host_now() >= begin + 30, 600, "the window opened", every=10)
    # U1: the Hub's request inside the 24 h limit (the earlier reboots).
    run_finished()
    run_once()
    st = postponed("rate_limited", timeout=300)
    req = reboot_of(st).get("request") or {}
    assert req.get("id") == rid and req.get("state") == "accepted", f"reboot.request {req}"
    no_reboot(b0)
    # Past the limit: the last reboot moved 25 h back; the same window.
    backdate_state(25 * 3600, "last_reboot_at")
    run_no_block()
    wait_reboot(b0)

    def done():
        r = reboot_of(status()).get("request") or {}
        assert r.get("state") != "expired", f"the request expired: {r}"
        return r if r.get("id") == rid and r.get("state") == "done" else None
    wait(done, 1500, "the Hub's request done", every=20)
    last = last_result()
    assert last["result"] == "healthy", f"reboot.last after the Hub's request: {last}"
    status_ok()


# ── worker servers (plan 04: vm2 joined vm1 in the harness's join phase) ──

AGENT_IDS = "10008:10001"  # the agent and the Hub's group: rootful Docker, host ids = container ids
W_ECHO = "hcw-echo"  # the CI template echo on vm2 (hc_worker_ops_block)


def hub_view(server: str) -> dict:
    code, v = hubapi("GET", f"/api/servers/{server}/hostcare")
    assert code == 200 and isinstance(v, dict), f"GET /api/servers/{server}/hostcare: {code} {str(v)[:300]}"
    return v


def mode_owner(path: str) -> str:
    """'<octal mode> <uid>:<gid>' of path on the current host, as root."""
    return out(f"sudo stat -c '%a %u:%g' {path}").strip()


def hub_op(method: str, path: str, body: dict, timeout: float = 900, instance: str | None = None) -> dict:
    """A Hub route that answers 202, then its record until it ended, ok."""
    import e2e_ops
    code, ans = hubapi(method, path, body)
    assert code == 202, f"{method} {path}: {code} {str(ans)[:300]}"
    acc = e2e_ops.accepted(ans, instance=instance)
    return e2e_ops.wait_ok(lambda p: hubapi("GET", p)[1], acc, timeout)


def add_worker(code_path: str) -> int:
    """The harness's join phase: server vm2 added on vm1's Hub (POST
    /api/servers with admin's fresh sign-in proof); the join code goes to
    code_path (O_EXCL, 0600) only, never to stdout, stderr or argv."""
    assert TARGET == "vm", "add-worker: the VM pair only"
    proof = signed_in_proof("add-vm2", "/api/servers")
    code, ans = hubapi("POST", "/api/servers", {"id": WORKER, "name": WORKER.upper(), **proof})
    if not (code == 201 and isinstance(ans, dict) and str(ans.get("code") or "").startswith("pcj1.")):
        print(f"FAIL: POST /api/servers {WORKER}: {code} {redact(str(ans))[:300]}", file=sys.stderr, flush=True)
        return 1
    with os.fdopen(os.open(code_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(ans["code"])
    print(f"server {WORKER} added on vm1's Hub (the join code in a 0600 file, op {ans.get('op_id')})", flush=True)
    return 0


def hc_worker_enable_settings() -> None:
    worker_ready()
    # Nothing of host care on vm2 before its enable (U3), and the Hub reads off.
    v = hub_view(WORKER)
    assert v.get("state") == "off" and v.get("status") is None, f"vm2's host care before enable: {str(v)[:300]}"
    with at(WORKER):
        assert not is_on(), "host care is on on vm2 before the test enabled it"
        assert not exists(W_HC), f"{W_HC} exists on vm2 before host enable"
        enable()
        assert mode_owner(W_HC) == f"750 {AGENT_IDS}", f"{W_HC} is {mode_owner(W_HC)} (want 750 {AGENT_IDS})"
        assert mode_owner(W_STATUS) == "644 0:0", f"{W_STATUS} is {mode_owner(W_STATUS)} (want 644 0:0)"
        cfg = json.loads(out("sudo cat /etc/portcullis-hostcare/config.json"))
        assert (cfg.get("carrier"), cfg.get("server"), cfg.get("holds_core")) == ("worker", WORKER, False), \
            f"vm2's config.json: carrier {cfg.get('carrier')}, server {cfg.get('server')}, holds_core {cfg.get('holds_core')}"
        st = status()
        assert (st.get("server"), st.get("carrier"), st["settings"]["source"]) == (WORKER, "worker", "cli"), \
            f"vm2's status: server {st.get('server')}, carrier {st.get('carrier')}, settings {st.get('settings')}"
        # A window day three days on (no reboot can fall in it during the run).
        day = out("date -d '+3 days' +%a").strip().lower()[:3]
        assert day in ("mon", "tue", "wed", "thu", "fri", "sat", "sun"), f"date +%a gave {day!r}"
    t_on = time.time()

    def hub_on():
        x = hub_view(WORKER)
        s = x.get("status") or {}
        return x if x.get("state") == "on" and s.get("server") == WORKER and s.get("carrier") == "worker" else None
    v = wait(hub_on, 60, "the Hub reads vm2's host care on (through the agent)", every=5)
    s = v["status"]["settings"]
    want = max(s["seq"], (s.get("refused") or {}).get("seq") or 0) + 1
    body = {"mode": "A", "window": {"days": [day], "start": "03:00", "minutes": 120}, "grace_days": 14, "updates": "security"}
    code, saved = hubapi("PUT", f"/api/servers/{WORKER}/hostcare/settings", body)
    assert code == 200 and isinstance(saved, dict) and saved.get("seq") == want, \
        f"PUT vm2's settings: {code} {str(saved)[:300]} (want seq {want})"
    with at(WORKER):
        assert mode_owner(f"{W_HC}/settings.json") == f"640 {AGENT_IDS}", \
            f"settings.json is {mode_owner(f'{W_HC}/settings.json')} (want 640 {AGENT_IDS}: the agent wrote it)"
        got = json.loads(out(f"sudo cat {W_HC}/settings.json"))
        assert got.get("seq") == want and got.get("mode") == "A" and got.get("window") == body["window"] \
            and got.get("actor") == "admin", f"the agent's settings.json: {got}"

        # The Hub's running-ops push (every 30 s while it reads on): within
        # 60 s of the Hub reading on, checked before the run below.
        def ops():
            return on(f"sudo test -f {W_HC}/running-ops.json", check=False)[0] == 0 \
                and json.loads(out(f"sudo cat {W_HC}/running-ops.json")).get("v") == 1
        wait(ops, max(5.0, 60 - (time.time() - t_on)), "the Hub's running-ops.json on vm2", every=5)
        print(f"    running-ops.json on vm2 {time.time() - t_on:.0f} s after the Hub read on", flush=True)
        assert mode_owner(f"{W_HC}/running-ops.json") == f"640 {AGENT_IDS}", \
            f"running-ops.json is {mode_owner(f'{W_HC}/running-ops.json')} (want 640 {AGENT_IDS})"
        run_once()
        st = status()["settings"]
        assert st["source"] == "hub" and st["seq"] == want and st["effective"]["mode"] == "A" and st["refused"] is None, \
            f"vm2's settings after the Hub's save: {st}"


def hc_worker_ops_block() -> None:
    import e2e_ops
    worker_ready()
    with at(WORKER):
        ensure_on()
        clock(0)
    # The Hub pushes running-ops only while it reads vm2's host care on.
    wait(lambda: hub_view(WORKER).get("state") == "on", 90, "the Hub reads vm2's host care on", every=5)
    # The CI template echo on vm2, its backup slowed by the stop grace
    # (compose waits out the SIGTERM-ignoring hold): 600 s covers the push
    # (≤ 60 s) and the host-care run with a wide margin (the times are
    # printed for tuning).
    code, _ = hubapi("GET", f"/api/instances/{W_ECHO}")
    if code == 404:
        hub_op("POST", "/api/instances", {"template": "echo", "id": W_ECHO, "label": "HCW", "hosts": {"echo": f"{W_ECHO}.{DOMAIN}"},
                                          "server": WORKER})
    else:
        assert code == 200, f"GET /api/instances/{W_ECHO}: {code}"
    # The 600 s save is inside the try: whatever fails after it (the save's
    # own restart, the enable, the backup's start), the finally sets the
    # grace back to 1s.
    acc = None
    made_rr = False
    reset_err = None
    try:
        # (Enabled already, on a re-run: the restart this save queues ends first.)
        settings_and_restart(W_ECHO, {"echo_stop_grace": "600s"})
        hub_op("POST", "/api/templates/enable", {"id": W_ECHO}, timeout=900)
        code, rows = hubapi("GET", "/api/instances")
        rows = rows if isinstance(rows, list) else (rows.get("instances") or []) if isinstance(rows, dict) else []
        srv = [r.get("server") for r in rows if isinstance(r, dict) and r.get("id") == W_ECHO]
        assert code == 200 and srv == [WORKER], f"{W_ECHO}'s server: {srv} (want [{WORKER!r}])"
        with at(WORKER):
            made_rr = not exists("/var/run/reboot-required")
            on("sudo touch /var/run/reboot-required")
        code, ans = hubapi("POST", f"/api/instances/{W_ECHO}/backups", {})
        assert code == 202, f"POST {W_ECHO}'s backup: {code} {str(ans)[:300]}"
        acc = e2e_ops.accepted(ans, instance=W_ECHO)
        t_b = time.time()
        with at(WORKER):
            def listed():
                d = json.loads(out(f"sudo cat {W_HC}/running-ops.json"))
                return d if any(o.get("key") == W_ECHO and o.get("op_id") == acc["op_id"] for o in d.get("ops") or []) else None
            wait(listed, max(5.0, 60 - (time.time() - t_b)), f"{W_ECHO}'s backup in vm2's running-ops.json", every=5)
            t_listed = time.time() - t_b
            p0, b0 = boot_id(HOST), boot_id()
            t_req = host_now()
            host_pc("reboot --at now", timeout=300)

            # This request's postponement (postponed.at at or after it), not an earlier one's.
            def this_postponed():
                st = status()
                p = reboot_of(st).get("postponed") or {}
                ok = p.get("reason") == "operation_running" and p.get("at") and parse_iso(p["at"]) >= t_req
                return st if ok else None
            st = wait(this_postponed, 300, "reboot.postponed operation_running for this request", every=10)
            t_post = time.time() - t_b
            assert (reboot_of(st).get("request") or {}).get("state") == "accepted", f"the CLI request: {reboot_of(st)}"
            no_reboot(b0)
        assert boot_id(HOST) == p0, "vm1 rebooted (a worker's request)"
        rec = hubapi("GET", acc["poll"])[1]
        t_done = time.time() - t_b
        print(f"    timing (from the backup's 202): listed {t_listed:.0f} s, postponed {t_post:.0f} s, "
              f"checks done {t_done:.0f} s (stop grace 600 s)", flush=True)
        assert isinstance(rec, dict) and rec.get("running") is True, \
            f"{W_ECHO}'s backup ended before the check (the 600 s margin too short?): {e2e_ops.describe(rec)}"
    finally:
        if acc is not None:
            # Host care off first: the accepted CLI request goes with its
            # state (it would reboot vm2 at the next run once the backup
            # ended).
            with at(WORKER):
                disable()
                if made_rr:
                    on("sudo rm -f /var/run/reboot-required", check=False)
            hubapi("POST", f"/api/instances/{W_ECHO}/op/stop", {"op_id": acc["op_id"]})
            try:
                e2e_ops.wait(lambda p: hubapi("GET", p)[1], acc, 1200)
            except Exception as e:  # noqa: BLE001
                print(f"    ({W_ECHO}'s backup: {redact(str(e))[:200]})", flush=True)
        elif made_rr:
            # The backup never started: only the marker this run made goes.
            with at(WORKER):
                on("sudo rm -f /var/run/reboot-required", check=False)
        # The slow stop back to the template's default (1s): putback's
        # worker leave and later stops never wait out 600 s. The save
        # queues a background restart whose down still waits out the old
        # 600 s: waited for here, so hc_worker_metrics /
        # hc_worker_reboot_window never meet it as operation_running.
        try:
            settings_and_restart(W_ECHO, {"echo_stop_grace": "1s"})
        except Exception as e:  # noqa: BLE001
            print(f"    ({W_ECHO}'s reset: {redact(str(e))[:300]})", flush=True)
            reset_err = e
    if reset_err:
        raise reset_err


def settings_and_restart(iid: str, values: dict, timeout: float = 1200) -> None:
    """PUT an instance's settings and, when the answer owes a restart (the
    Hub ran or queued a delivery for an enabled instance, effect restart;
    unclear = owed), wait until that restart's record ended, ok: the
    first `restart` record whose op_id isn't the one current before the
    save (the restart is queued in the background and replaces it). No
    such record within the timeout fails."""
    import e2e_ops
    code, r = hubapi("GET", f"/api/instances/{iid}/op")
    assert code == 200 and isinstance(r, dict) and r.get("op_id"), f"{iid}'s current op record: {code} {str(r)[:200]}"
    before = r["op_id"]
    code, ans = hubapi("PUT", f"/api/instances/{iid}/settings", {"values": values})
    assert code == 200 and isinstance(ans, dict), f"PUT {iid}'s settings: {code} {str(ans)[:300]}"
    if "deliveries" not in ans or ans.get("effect", "restart") != "restart":
        return

    def ended():
        c, rec = hubapi("GET", f"/api/instances/{iid}/op")
        if c != 200 or not isinstance(rec, dict) or rec.get("op") != "restart" \
                or not rec.get("op_id") or rec.get("op_id") == before:
            return None
        # An ended record has no `running` key (the Hub's omitempty).
        return rec if not rec.get("running") else None
    t0 = time.time()
    rec = wait(ended, timeout, f"{iid}'s queued restart ended", every=10)
    assert rec.get("ok") is True, f"{iid}'s restart after the settings save failed: {e2e_ops.describe(rec)}"
    print(f"    {iid}'s restart after the settings save: {time.time() - t0:.0f} s", flush=True)


def hc_worker_metrics() -> None:
    import urllib.parse
    worker_ready()
    with at(WORKER):
        ensure_on()
        run_once()
    q = urllib.parse.quote(f'portcullis_host_info{{server="{WORKER}"}}', safe="")

    def series():
        o = out(f"cd {CK} && docker compose exec -T prometheus wget -q -T 10 -O - "
                f"'http://127.0.0.1:9090/api/v1/query?query={q}'", timeout=60, host=HOST)
        d = json.loads(o)
        assert d.get("status") == "success", f"Prometheus: {o[:300]}"
        return d["data"]["result"] or None
    res = wait(series, 300, f'portcullis_host_info{{server="{WORKER}"}} in vm1\'s Prometheus', every=15)
    m = res[0]["metric"]
    assert len(res) == 1 and m.get("job") == "link" and m.get("carrier") == "worker" and res[0]["value"][1] == "1", \
        f"vm2's host-care metric: {res}"


def worker_backups() -> str:
    """vm2's checkout backups/: "absent", else its entries (a worker never has one)."""
    rc, o = on(f"if [ -e {CK}/backups ]; then ls -1A {CK}/backups; else echo '<absent>'; fi", host=WORKER, check=False)
    assert rc == 0, f"vm2's {CK}/backups can't be listed (exit {rc})"
    return o.strip() or "<empty>"


def hc_worker_reboot_window() -> None:
    worker_ready()
    with at(WORKER):
        begin = (host_now() // 60 + 3) * 60
        start = out(f"date -d @{begin} +%H:%M").strip()
        fresh_on(f"--mode C --grace 1 --window daily@{start}+60")
        # The re-enabled config is still a worker's: no core to back up.
        cfg = json.loads(out("sudo cat /etc/portcullis-hostcare/config.json"))
        assert (cfg.get("carrier"), cfg.get("holds_core")) == ("worker", False), \
            f"vm2's config.json after fresh_on: carrier {cfg.get('carrier')}, holds_core {cfg.get('holds_core')}"
        clock(0)
        on("sudo touch /var/run/reboot-required")
        run_once()  # the announcement, at hostcare's real now
        assert reboot_of(status()).get("required") is True, f"vm2: reboot not required: {reboot_of(status())}"
    n_backups, p0 = backups(), boot_id(HOST)
    w_backups = worker_backups()
    with at(WORKER):
        clock((1 + 1) * 86400)  # grace (1 day) + the 24 h announcement
        assert host_now() < begin + 50 * 60, "the window was nearly over before the clock moved (enable took too long)"
        wait(lambda: host_now() >= begin + 30, 600, "vm2's window opened", every=10)
        b0 = boot_id()
        t_run = host_now()
        run_no_block()
        wait_reboot(b0)
        last = last_result()
        assert last["result"] == "healthy", f"vm2's reboot.last: {last}"
        clock(0)
        assert reboot_of(status()).get("hold") is None, f"a hold on vm2 after a healthy reboot: {reboot_of(status()).get('hold')}"
    worker_ready()
    with at(WORKER):
        status_ok()
        # A worker holds no core: the run took no backup step (hostcare's
        # step 4 runs ./portcullis backup, and its output and any failure
        # reach the journal as "./portcullis backup …"; operator.rs).
        rc, j = on(f"sudo journalctl -u portcullis-host.service --since @{t_run} --no-pager -o short-iso", check=False)
        assert rc == 0 and "portcullis-host" in j, f"vm2's portcullis-host journal since the run is unreadable or empty (exit {rc})"
        hits = [ln for ln in j.splitlines() if "./portcullis backup" in ln]
        assert not hits, f"vm2's run took a backup step: {redact(hits[0])[:300]}"
    assert worker_backups() == w_backups, f"vm2's {CK}/backups changed: {w_backups} → {worker_backups()}"
    # And none on vm1; vm1 kept running.
    assert backups() == n_backups, "vm1 took a core backup for vm2's reboot"
    assert boot_id(HOST) == p0, "vm1 rebooted with vm2"


def main() -> int:
    print(f"host care e2e on {HOST} ({TARGET})", flush=True)
    check("hc_enable_restore: enable, an automatic update, disable puts the host back", hc_enable_restore)
    check("hc_hub_settings: the Hub's settings reach hostcare (source hub, its seq)", hc_hub_settings)
    check("hc_ops_running_postponed: a running op and a stale ops file postpone the reboot", hc_ops_running_postponed)
    check("hc_backup_failed_postponed: a failed backup postpones the reboot", hc_backup_failed_postponed)
    check("hc_old_kernels: only the keep set of kernels stays", hc_old_kernels)
    check("hc_reboot_window: mode C reboots in the window after the grace, healthy", hc_reboot_window)
    check("hc_cli_reboot_unlimited: the CLI reboot skips the 24 h limit, a request file doesn't", hc_cli_reboot_unlimited)
    check("hc_post_boot_container_restart: a container down at boot is started once, else the hold",
          hc_post_boot_container_restart)
    check("hc_boot_hold: an unhealthy boot holds the next reboot until clear-hold", hc_boot_hold)
    check("hc_hub_reboot_request: the Hub's window request waits on the limit, then reboots", hc_hub_reboot_request)
    # vm2, the worker (the harness's join phase), after vm1's reboots.
    check("hc_worker_enable_settings: host care on the worker, the agent its carrier, the Hub's settings",
          hc_worker_enable_settings)
    check("hc_worker_ops_block: a running op on the worker postpones its reboot", hc_worker_ops_block)
    check("hc_worker_metrics: the worker's host-care metrics in vm1's Prometheus (job link)", hc_worker_metrics)
    check("hc_worker_reboot_window: mode C reboots the worker in its window, healthy, vm1 untouched",
          hc_worker_reboot_window)
    if TARGET == "vm":
        for h in (HOST, WORKER):
            try:
                with at(h):
                    clock_off()
            except Exception as e:  # noqa: BLE001
                print(f"  (the clock hook on {h} stays for putback: {e})", flush=True)
    failed = [r for r in results if not r[1]]
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"### host care e2e ({TARGET})\n\n")
            for name, ok, why in results:
                f.write(f"- {'PASS' if ok else 'FAIL'} {name.split(':')[0]}{'' if ok else ': ' + why[:300]}\n")
    print(f"host care e2e: {len(results) - len(failed)} passed, {len(failed)} failed", flush=True)
    return 1 if failed or not results else 0


if __name__ == "__main__":
    # e2e-hostcare-vm.sh join: e2e_hostcare.py add-worker <code file>.
    if len(sys.argv) == 3 and sys.argv[1] == "add-worker":
        sys.exit(add_worker(sys.argv[2]))
    if len(sys.argv) != 1:
        print("usage: e2e_hostcare.py [add-worker <code file>]", file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
