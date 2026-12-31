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

Environment: E2E_HOSTCARE_TARGET (vm|local), E2E_HA_VM_DIR (vm: the
inventory, the SSH config), E2E_DOMAIN, E2E_ARTIFACTS, E2E_FIXTURE (the
virtual authenticator, hc_hub_reboot_request). Stdlib only; Playwright is
imported by hc_hub_reboot_request alone. No secret reaches argv or the log:
the Hub's proxy secret stays on the host (~/e2e-hostcare/hubapi reads it
from .env there).
"""
from __future__ import annotations

import datetime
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
           "hc_post_boot_container_restart", "hc_boot_hold", "hc_hub_reboot_request"}

state: dict = {}
results: list[tuple[str, bool, str]] = []
REDACT = [(re.compile(r"(/invite/)[A-Za-z0-9_-]+"), r"\1<redacted>")]


def redact(text: str) -> str:
    for rx, to in REDACT:
        text = rx.sub(to, text)
    return text


# ── the host ──────────────────────────────────────────────

def on(cmd: str, inp: str | None = None, timeout: float = 600, check: bool = True) -> tuple[int, str]:
    """cmd on the target host as the operator (the harness's exec): (exit, stdout)."""
    try:
        r = subprocess.run(["bash", HARNESS, "exec", HOST, cmd], input=inp, capture_output=True, text=True,
                           timeout=timeout, cwd=ROOT)
    except subprocess.TimeoutExpired:
        if check:
            raise AssertionError(f"{HOST}: `{cmd[:80]}` timed out after {timeout:.0f} s") from None
        return 124, ""
    if check and r.returncode != 0:
        raise AssertionError(redact(f"{HOST}: `{cmd[:120]}`: exit {r.returncode}: {(r.stderr or r.stdout).strip()[-600:]}"))
    return r.returncode, r.stdout


def out(cmd: str, **kw) -> str:
    return on(cmd, **kw)[1]


def pc(args: str, timeout: float = 1800, check: bool = True) -> tuple[int, str]:
    """./portcullis <args> in the checkout, with the CI environment."""
    rc, o = on(f"~/e2e-hostcare/pc {args} 2>&1", timeout=timeout, check=False)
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


def status() -> dict:
    return json.loads(out(f"sudo cat {STATUS}", timeout=60))


def boot_id() -> str:
    return out("cat /proc/sys/kernel/random/boot_id", timeout=30).strip()


def backups() -> int:
    return int(out(f"ls -1A {CK}/backups | wc -l").strip())


def write_hub_file(name: str, doc: dict) -> None:
    """A file of the Hub's input dir as the Hub writes it: its uid, 0640."""
    on(f"sudo install -o 10001 -g 10001 -m 0640 /dev/stdin {HUB_IN}/{name}", inp=json.dumps(doc))


def rm_hub_file(name: str) -> None:
    on(f"sudo rm -f {HUB_IN}/{name}")


# ── the Hub ───────────────────────────────────────────────

def hub_id() -> str:
    return out("docker ps -q --filter label=com.docker.compose.project=portcullis --filter label=com.docker.compose.service=hub").strip()


def hub_health() -> str:
    i = hub_id()
    return out(f"docker inspect -f '{{{{.State.Health.Status}}}}' {i}").strip() if i else "missing"


def hub_mounts() -> list[dict]:
    return json.loads(out(f"docker inspect -f '{{{{json .Mounts}}}}' {hub_id()}"))


def hub_healthy(timeout: float = 300) -> None:
    wait(lambda: hub_health() == "healthy", timeout, "the Hub healthy")


def hubapi(method: str, path: str, body: dict | None = None) -> tuple[int, dict | str]:
    """The Hub's admin API through ~/e2e-hostcare/hubapi on the host."""
    o = out(f"~/e2e-hostcare/hubapi {method} {shlex.quote(path)}", inp=json.dumps(body) if body is not None else "")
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
    hub_healthy()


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
    """The VM back with another boot id, then the fake DNS zone re-seeded
    (ruling R44). The fake provider's zone lives in the domains container's
    memory, so a reboot empties it and ./portcullis status (hostcare's
    post-boot check) can't come out clean. Within POST_BOOT_WINDOW of the
    boot id change: the domains service healthy AND `pc dns setup --yes`
    exit 0 (the harness's install step), retried every RESEED_EVERY s;
    still failing at the end raises (the scenario fails). It never judges
    the reboot: the callers' status / last_result checks run after it,
    unchanged. VM only (wait_reboot is: the local target never reboots)."""
    assert TARGET == "vm", "wait_reboot is the VM target's"
    d = os.environ["E2E_HA_VM_DIR"]

    def back():
        subprocess.run(["ssh", "-F", os.path.join(d, "ssh_config"), "-O", "exit", "vm1"], capture_output=True, timeout=20)
        rc, b = on("cat /proc/sys/kernel/random/boot_id", timeout=30, check=False)
        b = b.strip()
        return b if rc == 0 and b and b != b0 else None
    b = wait(back, timeout, "vm1 rebooted (a new boot id)", every=15)
    reseed_zone(time.time())
    return b


def domains_health(timeout: float = 60) -> str:
    """The domains service's container health (missing when none runs);
    `timeout` bounds the two docker calls together."""
    t0 = time.time()
    i = out("docker ps -q --filter label=com.docker.compose.project=portcullis "
            "--filter label=com.docker.compose.service=domains", timeout=timeout, check=False).strip()
    if not i:
        return "missing"
    rest = timeout - (time.time() - t0)
    if rest <= 0:
        return "unknown"
    return out(f"docker inspect -f '{{{{.State.Health.Status}}}}' {i}", timeout=rest, check=False).strip() or "unknown"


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
            rc, o = pc("dns setup --yes", timeout=min(300.0, left()), check=False)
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
    assert boot_id() == b0, "vm1 rebooted although the reboot was postponed"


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
    """status.json and the host-care journal of the moment (no secret in either)."""
    try:
        os.makedirs(ART, exist_ok=True)
        rc, st = on(f"sudo cat {STATUS}", check=False)
        with open(os.path.join(ART, f"hostcare-{label}-status.json"), "w") as f:
            f.write(st if rc == 0 else "(no status.json)\n")
        rc, j = on("sudo journalctl -u 'portcullis-host*' --no-pager -n 300 -o short-iso", check=False)
        with open(os.path.join(ART, f"hostcare-{label}-journal.log"), "w") as f:
            f.write(redact(j))
    except Exception as e:  # noqa: BLE001
        print(f"  (no evidence for {label}: {e})", flush=True)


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


def fresh_proof(page, label: str) -> dict:
    """The Hub's fresh sign-in (prompt=login, max_age=0, PKCE S256), as
    e2e_servers.py's fresh_proof: the proof a reboot request takes."""
    import base64
    import hashlib
    import urllib.parse
    code, view = hubapi("GET", "/api/servers/primary/hostcare")
    assert code == 200 and isinstance(view, dict), f"GET hostcare: {code}"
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
                                        label="hostcare-admin", expect_stepups=1)
            proof = fresh_proof(page, "hc_hub_reboot_request")
        finally:
            browser.close()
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
    if TARGET == "vm":
        try:
            clock_off()
        except Exception as e:  # noqa: BLE001
            print(f"  (the clock hook stays for putback: {e})", flush=True)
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
    sys.exit(main())
