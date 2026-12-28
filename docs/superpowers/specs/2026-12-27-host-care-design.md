# Host care — design

Status: draft for the user's review, 2026-12-27. The user approved option 1 (a host timer installed on request). This document applies their decisions; everything else is marked as main's call.

## Intent

People will run Portcullis for years and forget the machines it runs on. Portcullis keeps its own containers current, but the host underneath does not keep itself current: OS packages, the kernel, and the clutter that builds up around them. A forgotten host is the hole that's left.

The test server shows the problem:
- automatic package updates are on, but nothing ever reboots;
- it has been up 279 days on kernel 6.12.74, with 28 newer kernels installed and unused (up to 7.2.12);
- `/var/run/reboot-required` has been set for months;
- `/lib/modules` and `/boot` keep growing.

Host care is an **opt-in** part of core that keeps each Portcullis host patched and reports its health. It bothers the owner only when they're needed.

**Success:** a host nobody looks at still ends up running patched packages and a current kernel. When something needs a person, such as a hardware error, a failing disk or an end-of-life OS, the owner hears about it, and nothing else bothers them.

## Goals

1. **Updates:**
   - install OS updates automatically with the distribution's own tooling;
   - by default security updates only; all updates if the admin chooses.
2. **Reboots** when an update needs one, by policy:
   - **A** reboot in the maintenance window;
   - **B** never reboot on its own, just remind;
   - **C** (default) remind, then reboot in the first window after the grace period.
   - Before any reboot: it is announced in advance, a core backup is taken, and no Portcullis operation is running.
   - After it: a health check, reported either way.
3. **Health, report only:**
   - kernel-reported errors (below);
   - disk space and `/boot` space;
   - clock drift or no time sync;
   - failed systemd units;
   - reboot pending and for how long;
   - the OS reaching end of life.
4. **Fixes it makes on its own, and only these:**
   - remove old kernels, keeping the running one and one previous;
   - clean the package cache.
5. **Kernel-reported errors:**
   - **Categories:**
     - disk and NVMe I/O errors;
     - a filesystem switched to read-only;
     - OOM kills, naming the container when it can be found;
     - machine-check (CPU or memory) hardware errors;
     - repeated crashes (segfaults) of the same process.
   - **Grouping:** repeats are grouped ("12 I/O errors on nvme0n1 since Tuesday") and each group has a severity.
   - **Severity:** a read-only filesystem and hardware errors are critical. A single segfault is a note.
6. **Settings, changeable by admins, per server:**
   - mode (A/B/C);
   - window (day(s) and time, in the server's time zone);
   - grace period (default 14 days);
   - security-only or all updates.
7. **Where it shows:**
   - the Hub's health/doctor page, per server, with recent kernel errors;
   - `./portcullis status`;
   - alert email through the existing monitoring profile's Alertmanager, when it's on.
   - Critical findings and an upcoming forced reboot always alert. Notes are shown on the Hub only.
8. **Every host, in one version (user ruling 2026-12-27: everything at once, not phased):**
   - the single server;
   - multi-server workers;
   - Kubernetes nodes. Reboots there go one node at a time through nodeadm's maintenance window.

## Non-goals

- Distribution major upgrades (e.g. Debian 13 → 14). It reports end of life and the next step; it never does the upgrade.
- Firmware, BIOS, live kernel patching.
- Managing software on the host that isn't the OS or Portcullis.
- Changing firewall, SSH or other security settings of the host. It may report on them later, but not in this design.
- Restarting failed services. It reports them only.
- Fixing hardware problems. It reports them only.

## Anti-goals (a failure even if it "works")

- **Portcullis depending on it.** With host care off, Portcullis behaves exactly as today:
  - no checks fail;
  - no warnings appear, apart from one neutral "host care is off" line with how to enable it;
  - no unit, file or package config is left behind after `disable`.
- **A surprise reboot.** Every automatic reboot is announced on the Hub at least 24 h ahead (mode A: when the window is set; C: from the grace start), and the deadline is shown.
- **A reboot that can lose data.** If the pre-reboot backup fails, or a Portcullis operation is running, the reboot is postponed to the next window and that is alerted.
- **Any container getting host root.** The Hub, and everything in containers, can only write bounded settings and a reboot request. It can never make the host run anything else.
- **A boot loop.** If a host that host care rebooted comes back unhealthy, there are no more automatic reboots on it until an admin clears the hold.
- **Noise.** Repeats are grouped, and notes never email.

## Constraints

- **Standing project rules:**
  - fail closed;
  - secrets never on argv, in logs, audit, errors or CI;
  - no back-compat or migrations before a release;
  - Always ACME_STAGING=true on the test server;
  - never test with outbound port 25.
- **Hub UI:** new Hub pages go in the Next.js UI only. The old `web/` UI is frozen.
- **Supported hosts:** the distributions Portcullis supports today.
  - Debian/Ubuntu use `unattended-upgrades`, `needrestart` where present, and `/var/run/reboot-required`.
  - Fedora uses `dnf-automatic` and `dnf needs-restarting -r`.
  - Rootless Podman hosts are included. `enable` needs root once, and the timer runs as root (system units).
  - An unsupported host: `enable` refuses with a clear message, and nothing is installed.
- **Existing host package-manager config:** the test server already has `unattended-upgrades` enabled.
  - `enable` records the prior state of everything it changes.
  - `disable` restores it exactly.
- **Existing patterns to reuse:**
  - generated systemd units, like `portcullis-backup.timer` (`backup schedule --systemd`) and `portcullis-mail.timer`;
  - status the Hub reads read-only from the project directory, like `monitoring/textfile/backup_*.prom` via the Hub's `/project` mount;
  - Prometheus textfile metrics and alerts in `monitoring/prometheus/alerts.yml`;
  - nodeadm's maintenance window on Kubernetes (it already refuses DB upgrades and drains meanwhile).

## Approaches (decided: 1)

1. **A host timer that `./portcullis host enable` installs** (chosen).
   - A systemd service and timer run the root-owned `/usr/local/lib/portcullis/hostcare run` as root, using the distro's tools. They never run `./portcullis host run`: root never runs the operator-writable checkout. This is main's ruling of 2026-12-27; the plan README's "Rulings" section records it. The units are generated the way the backup timer's are, and the repo still has no standalone scripts.
   - Status goes to a file that the Hub reads read-only. Settings and requests from the Hub go to a file the script validates (a bad or missing file = do nothing).
   - `disable` removes it all.
   - Chosen because no container gets host root, it follows existing patterns, and off really means off.
2. **A privileged Marketplace companion container.** Rejected:
   - a container with full host root sits next to the sign-in gateway;
   - it conflicts with rootless Podman and the Kubernetes admission rules.
3. **A dedicated long-running Rust host agent with a local API.** Rejected: a permanent root daemon to secure, much more work, and nothing it does needs to be always-on.

The user accepted that host care is an opt-in part of core, not a Marketplace app (ruling 2026-12-27).

## Decided behaviour

### Lifecycle (CLI)

- **`./portcullis host enable [--mode A|B|C] [--window …] [--grace DAYS] [--all-updates]`:**
  - checks the host is supported;
  - records the prior package-manager state;
  - configures automatic updates (security-only by default);
  - installs and starts the timer;
  - runs one check at once.
  - It needs root. As with `backup schedule --systemd`, it either installs directly when run as root, or prints the exact install commands. Main's call: install directly when run with sudo, otherwise print, matching the existing pattern.
- **`./portcullis host disable`:**
  - stops and removes the units, the script's config and its state;
  - restores the recorded package-manager config;
  - leaves the status file saying "off", or removes it.
- **`./portcullis host status [--json]`:** what the Hub shows.
- **`./portcullis host reboot [--at WINDOW|now]`:** asks for a reboot under the same safety checks.
- **`./portcullis host clear-hold`:** clears a boot-loop hold.
- **`./portcullis status`:** gains a "Host" block, or one "· host care off" line.

### The timer's run: `hostcare run` (hourly; main's call)

`scripts/lib/host.sh` (`cmd_host` + `help_host`, listed in `help_main`, extended in `tests/test_cli.sh`) does the lifecycle (enable / disable / status) and installs the root-owned `hostcare` binary that the timer runs. `./portcullis host run` runs the same binary at once, by hand, through sudo. The steps below are the binary's, see "One implementation, three carriers".

1. Read and validate the settings file. Invalid → keep the last good settings. If there were never any valid settings → report only, never reboot.
2. Read the update state: updates pending (security / other), reboot required since when, the running kernel vs the newest installed.
3. Read kernel errors since the last run (`journalctl -k`, priority ≤ err, plus the known patterns), classify them, and merge them into groups. The group history is kept for 30 days (main's call), with a cap on the stored size. No raw log lines past a fixed length.
4. Other checks: disk / `/boot` free space, time sync, failed units, OS end of life.
5. Safe fixes: old kernels (keep the running one + one previous) and the package cache, through the distro's own commands.
6. Decide on a reboot per mode, window, grace period and safety checks. If a reboot is due:
   - write the announcement;
   - at the window: wait for no Portcullis operation lock;
   - take a core backup;
   - reboot.
   - Any failed step → postpone + alert.
7. Write the status file and textfile metrics.

### After a reboot

A boot-time unit runs the health check (`./portcullis status`, the services healthy within N minutes) and records the result.

Unhealthy after a host-care reboot:
- a hold is set (no more automatic reboots);
- a critical alert is sent;
- the Hub shows how to clear the hold.

### Hub

- **Health/doctor page:** per server, a "Host care" section showing:
  - mode and window;
  - updates pending;
  - reboot pending since, and the scheduled reboot (time, or "postponed: why");
  - the kernel-error groups, with their severity;
  - the other checks.
- **Admins can change the settings and ask for "Reboot now" or "Reboot in the next window".**
  - These are admin-only actions, audited, with the Hub's usual fresh-authentication for disruptive actions.
  - The Hub writes only the bounded settings and request file, validated again by the host script.
- **Host care off:** the section shows one line on how to enable it. Enabling happens on the host (root); the Hub never installs it.

### Alerts (monitoring profile)

- **Always alert (critical):** filesystem read-only, hardware error, an automatic reboot within 24 h, a reboot postponed, a boot-loop hold, `/boot` almost full, the OS past end of life.
- **Warning:** a reboot pending longer than the grace period with mode B, the disk nearly full, time not synced, failed units.
- **Notes:** shown on the Hub only.

### One implementation, three carriers (main's call, after the user chose "everything at once")

The checks, safe fixes and reboot decision live in **one one-shot Rust binary, `hostcare`**, in core (`hostcare/`, built and hardened like the other Rust crates: the shared lints, cargo-deny, a static binary).
- It runs as root only while a run lasts. It is never a daemon, which keeps approach 3's rejection valid.
- Its decision logic is a pure function of state + settings + clock, unit-tested without a host.
- It never talks to the network. It reads and writes the files of its carrier, runs the distro's tools, and reboots.

How it is installed and how its files travel differs by host:

| Host | Installed by | Runs it | Settings and requests come from | Status goes to |
|---|---|---|---|---|
| Single server (Docker/Podman) | `./portcullis host enable` | the `portcullis-host.timer` system unit (the root-owned `/usr/local/lib/portcullis/hostcare run`) | the Hub writes a bounded settings/request file into a volume the host reads | a status file the Hub reads read-only via `/project`, plus textfile metrics |
| Multi-server worker | `./portcullis host enable` on the worker (`worker_role_guard` allows `host …` there) | the same timer | the primary's Hub → the worker agent (contract §17.7 gains host-care messages) → `worker-data/hostcare/settings.json`, which the root run validates | `worker-data/hostcare/status.json` (read by the agent, read-only) → the agent's report to the primary |
| Kubernetes node | `hostcare` sits next to `nodeagent` only while host care is on there: `sudo nodeagent hostcare enable` installs it (downloaded, or the copy `nodeadm/join.sh --hostcare` fetched and checked), the node upgrade path replaces it only when present, turning off removes it (controller ruling P5, 2026-12-28); turned on per node, on the node itself (`./portcullis host enable` on the install host, the join command's `--hostcare`, or `sudo nodeagent hostcare enable`); per-node off possible, also from the Hub (user ruling 2026-12-28) | `nodeagent` runs it hourly (a host unit, root) | the Hub → nodeadm (the Hub's existing client certificate) → the node's own nodeagent | nodeagent → nodeadm (a new route for the node's own identity, about its own node only) → the Hub |

**Kubernetes reboots:**
- nodeagent asks nodeadm for a maintenance window on its own node only. This is a new route admitted for the node's own identity; it can never name another node.
- nodeadm's rules stay as they are: quorum, one node at a time, DB-upgrade hold, drains, `maintMax` 2 h.
- A refusal postpones the reboot to the next window.
- The window ends when the node is back and healthy, or by `maintMax`.

**Single-node cluster:** behaves like a single server, with sign-in down during the reboot, announced.

### Main's calls on the builder check (2026-12-27)

1. **Package installs and the window:**
   - Ordinary updates install whenever the distro tool runs them.
   - Container-runtime packages (`docker-ce`, `containerd(.io)`, `podman`, `runc`, `crun`, `k3s` / its packages) are held. They install only in the maintenance window, after the same checks and the same 24 h announcement as a reboot: their upgrade restarts every container, sign-in included.
   - `needrestart` is set to list only. "Services need a restart" counts as reboot-pending.
2. **"A Portcullis operation is running"** means either of these:
   - the CLI's lock (`cli_lock`) is held;
   - the Hub's running-operations file is not empty. This is a new read-only file the Hub writes (its op records), carried like the status on workers; on Kubernetes nodeadm reduces it to one cluster-wide "busy" flag per node answer (user ruling 2026-12-28).
   - On Kubernetes, nodeadm's own op lock also counts, enforced by nodeadm.
   - An unreadable or stale file (older than 10 min) counts as running: postpone, fail closed.
3. **The pre-reboot backup:**
   - It runs only on the host that holds the core: the single server, the primary, or the Kubernetes install host when that host is the node being rebooted.
   - Workers and other Kubernetes nodes skip the backup but still need no running operation on their apps.
   - On rootless Podman, root runs the backup as the operator (`runuser` with the operator's `XDG_RUNTIME_DIR`), never as root.
4. **Supported hosts:** Debian 12/13, Ubuntu 24.04/26.04, the two current Fedora releases, and RHEL-family 9/10 (`dnf-automatic`). Anything else: `enable` refuses and installs nothing.
   - The end-of-life table ships with each release and works offline.
   - The e2e matrix needs a Debian/Ubuntu VM and a Fedora VM.
5. **Packages:**
   - `enable` installs missing tooling (`unattended-upgrades`, `dnf-automatic`, `needrestart`) and records what it installed and every config it changed.
   - `disable` restores the configs and removes only the packages it installed.

## Docs

These pages are in the docs repo:
- `docs/operations/cli.md` (the `host` command);
- `docs/operations/monitoring.md` (metrics and alerts);
- `docs/operations/hub.md` (the Hub section);
- `docs/operations/hardening.md` (what runs as root, and the bounded file interface between the Hub and the host).

## Left to the builder

- **Files:** exact file layout and formats for the status, settings and request files, and their ownership. The Hub must only read the status file and only write the settings/request file.
- **Metric names:** under `portcullis_host_*`.
- **Kernel-error matching:** the exact patterns for each category, and how an OOM kill is mapped to its container.
- **End-of-life data:** where it comes from (a table shipped with a release, or the distro's own data). It must work offline.
- **The time-sync check and the disk thresholds:** reuse the doctor's existing thresholds where they exist.
- **Tests:**
  - unit tests for the decision logic: mode / window / grace / safety checks → reboot or not;
  - e2e on real VMs, with one for each supported distribution family:
    - enable → updates configured, timer running;
    - disable → prior state exactly restored;
    - a simulated reboot-required + window → backup + reboot + post-boot check;
    - a failed backup → postponed.
  - The CI VMs already exist for HA (EC2).
