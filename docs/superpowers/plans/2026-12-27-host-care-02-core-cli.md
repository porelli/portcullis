# Host care — 02 The server CLI, status, monitoring and VM e2e Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire `hostcare` into the server CLI. This means:
- `./portcullis host enable|disable|status|run|reboot|clear-hold` (contract §21.15);
- the units, the config and the Hub's bind directory;
- the "Host" block in `./portcullis status`;
- the alerts with promtool tests;
- `worker_role_guard`;
- the e2e on real Debian and Fedora VMs, proving the whole primary carrier: enable, restore, reboot, backup gate, post-boot, hold.

**Architecture:**
- **`scripts/lib/host.sh`** is a thin orchestrator. It:
  - builds the `portcullis-hostcare` image (plan 01) with the runtime layer;
  - extracts the host-arch binary;
  - writes `config.json` and the units into a temp dir;
  - installs them as root (directly, or through `sudo`, or prints the commands, in the `kube_check_timer_install` pattern);
  - hands every distro change to `hostcare enable|disable`, which owns the prior-state record (plan 01 Task 11).
- **The units run the root-owned binary**, never the checkout.
- **Status** reads `hostcare-data/host/status.json` with jq.

**Tech Stack:** bash (`set -euo pipefail`), jq, systemd, Prometheus rules (`promtool`), Python 3 stdlib e2e (`tests/e2e/e2e_hostcare.py`), EC2 VMs (an admin script modelled on `.github/ci/ec2-runner/ha-vms.sh`).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md`. **Contract:** plan 00 §21 (docs `integration-contracts.md` §21), mainly §21.1, 21.2, 21.10, 21.13, 21.15. **Binary:** plan 01 (merged): `hostcare` subcommands and exit codes (§21.14), image `portcullis-hostcare` with `/hostcare-linux-{amd64,arm64}`, build arg `HOSTCARE_TEST_BUILD`.

**Repo / branch / worktree:** core, branch `feat/host-care-cli`, worktree `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-cli/`.

## Global Constraints

- **CLI rules** (core `CLAUDE.md` "Admin CLI"):
  - `cmd_host` + `help_host` (+ `help_host_<sub>`) live in `scripts/lib/host.sh`, sourced by `portcullis`, listed in `help_main`, extended in `tests/test_cli.sh`;
  - `--help` works without `.env` or an engine;
  - argument errors exit 2 (`usage_error`);
  - no `dc` / `docker` outside `_rt_docker_only` functions or the `rt_*` verbs;
  - no standalone scripts (test and CI scripts under `tests/` and `.github/ci/` excepted).
- **Root.** The CLI runs as the operator. Root steps run directly when `id -u` is 0, else via `sudo`. A failed sudo prints the exact commands (with `_sq` quoting) and exits 1, having changed nothing as root.
  - Under rootless Podman the CLI itself is never run as root (the runtime layer refuses). `host enable` must work as the operator there with sudo for the root steps only.
- **Off means off.**
  - Without `enable` there is no unit, no `/etc/portcullis-hostcare`, no `/usr/local/lib/portcullis/hostcare`, no `/var/lib/portcullis-hostcare` and no `host.prom`.
  - `./portcullis status` prints exactly one neutral line, `· host care is off (./portcullis host enable)`, and its exit code never depends on host care.
- **Off means nothing left behind.** After `disable` the same four paths are gone and the distro config is byte-identical (plan 01's restore). The e2e proves it.
- **Secrets.** None are involved. Still, nothing from `status.json` but enums and numbers goes into `.env` or argv. `tests/test_cli.sh`'s argv grep stays clean.
- **Never test outbound port 25.** The VMs run `ACME_STAGING`-equivalent Pebble only, as in `e2e-ha-vm`.

## Review Focus

- **`sudo` asks for a password with no tty** (`ssh host './portcullis host enable'`). It must fail at once with the printed commands, never hang. Test `host_enable_sudo_noninteractive` (Task 3): `sudo -n` first, an interactive `sudo` only when stdin is a tty.
- **The checkout moved after enable** (`config.json`'s `checkout` points nowhere). The backup and post-boot would fail. `host status` must say "the checkout moved: run ./portcullis host enable again from the new place", and the status block shows it as a warning. Test `host_status_checkout_moved` (Task 5).
- **A second `enable` with other options while enabled.** It must update the settings (seq + 1) and reinstall the binary when the checkout's version differs, without touching `prior.json`. Test `host_enable_again_updates` (Task 3) plus the e2e `hc_enable_restore`.
- **`./portcullis upgrade` leaves an older root binary installed.** `status` warns "host care binary <old> is older than this checkout's <new>: ./portcullis host enable". It never upgrades as root on its own. Test `host_status_binary_outdated` (Task 5).
- **A rootless Podman host whose user manager isn't up at boot when the post-boot check runs.** The boot unit orders `After=user@<uid>.service`, and `hostcare post-boot` waits its 15 min. e2e `hc_reboot_window` on the Fedora VM covers it.

---

## File structure

| File | Responsibility |
|---|---|
| `scripts/lib/host.sh` (new) | `cmd_host`, helps, enable / disable / status / run / reboot / clear-hold, image build + extract, config + units, status lines + JSON |
| `portcullis` | source `host`; dispatch `host`; `help_main` "Host care" group |
| `scripts/lib/worker.sh` | `worker_role_guard` allows `host` |
| `scripts/lib/common.sh` | `stack_prepare`: `hostcare-data/`, `hostcare-data/hub` (`ct_own 10001:10001`, `0750`), `hostcare-data/host` (operator `0755`, left alone when root-owned) |
| `scripts/lib/status.sh` | the Host block in `status_run` and `host{}` in `--json` |
| `docker-compose.yml` | the Hub: `./hostcare-data/hub:/project/hostcare-data/hub:rw` |
| `docker-compose.podman-selinux.yml` | the long-syntax entry for that bind (`Z`) and `./hostcare-data/host` → `/project/hostcare-data/host` read-only (`z`) inside the Hub's tmpfs `/project`; the bind count bumped |
| `tests/k8s_parity_deltas.yaml` | a reviewed delta: "host care: the Hub's hostcare-data binds are Docker/Podman only (kubernetes: nodeadm, plan 05)" |
| `.gitignore` | `hostcare-data/` |
| `monitoring/prometheus/alerts.yml`, `monitoring/prometheus/tests/alerts_test.yml` | the 13 alerts of §21.10 and their tests |
| `tests/test_cli.sh` | host command tests (stub `docker` / `sudo` / `systemctl`) |
| `tests/test_shell_libs.sh` | window SPEC parser, unit text, config JSON |
| `.github/ci/ec2-runner/hostcare-vms.sh` (new) | admin-only: create / access / reset / delete the two host-care VMs |
| `.github/ci/ec2-runner/aws/policy-hostcare-vm.json` (new) | the CI role's tag-scoped policy for those VMs |
| `.github/ci/e2e-hostcare-vm.sh` (new) | the job's phases: reset, prep, install, scenarios, collect |
| `.github/ci/hostcare-prior-check.sh` (new) | snapshot / compare of package-manager files, unit states and package sets |
| `tests/e2e/e2e_hostcare.py` (new) | the scenarios (stdlib, ssh to the VM through `e2e-hostcare-vm.sh exec`) |
| `.github/workflows/ci.yml` | job `e2e-hostcare-vm` (workflow_dispatch, runner=builder) |
| `CLAUDE.md`, `CHANGELOG.md` | rows and the Unreleased entry |

---

### Task 1: `host.sh` skeleton, help, argument parsing, the window grammar

**Files:**
- Create: `scripts/lib/host.sh`
- Modify: `portcullis` (source list: add `host` after `worker`; the `case` list: `host`; `help_main` "Host care:" with six lines), `scripts/lib/worker.sh` (`worker_role_guard`: `worker|host|help|version|status`)
- Test: `tests/test_cli.sh`, `tests/test_shell_libs.sh`

**Interfaces:**
- Produces:
  - `cmd_host <sub> [args]`, which dispatches to `host_enable`, `host_disable`, `host_status`, `host_run`, `host_reboot` and `host_clear_hold`. No sub prints `help_host` and exits 2.
  - `help_host`, and `help_host_enable` … `help_host_clear_hold`, with exactly §21.15's synopsis lines.
  - `host_window_parse <spec>` prints `{"days": [...], "start": "HH:MM", "minutes": N}` (compact JSON, days in `mon…sun` order). It exits 2 via `usage_error host "--window: <why>"` for each bad form.
  - `host_settings_json <mode> <window-json> <grace> <updates> <seq> <actor>` prints the §21.3 document (jq `-n` with `--arg` / `--argjson` for non-secret values).
  - `help_main` lines:

```
Host care (opt-in: OS updates, reboots, host health):
  host enable                 Turn host care on (root via sudo): updates, reboot policy, checks
  host disable                Turn host care off and restore the package-manager config exactly
  host status                 Host care: updates, reboot pending / scheduled, kernel errors, checks
  host run                    Run host care's hourly check now (root via sudo)
  host reboot                 Ask for a reboot now or in the next window (same safety checks)
  host clear-hold             Clear a boot-loop hold after an unhealthy reboot
```

- [ ] **Step 1: Write the failing tests** (`tests/test_cli.sh`):
  - `host --help` exits 0 without `.env`;
  - each sub `--help` exits 0;
  - `host` alone exits 2;
  - `host enable --mode D` exits 2 naming `--mode`;
  - `host enable --grace 0` and `--grace 91` exit 2;
  - `host enable --all-updates --security-only` exits 2;
  - `host reboot --at later` exits 2;
  - `host enable --node x` off Kubernetes exits 2 ("--node is for a Kubernetes install host").
  - `tests/test_shell_libs.sh`:
    - `host_window_parse 'sun@03:00+120'` → `{"days":["sun"],"start":"03:00","minutes":120}`;
    - `daily@04:30` → all seven, 120;
    - `sat,sun@02:00+180`;
    - refusals: `sun@3:00`, `sun@24:00`, `sun@03:00+59`, `sun@03:00+361`, `sun,sun@03:00`, `funday@03:00`, `@03:00`.
  - Worker: `worker_role_guard host status` returns 0 on a stubbed worker `.env`.
- [ ] **Step 2: Run them and see them fail** — `bash tests/test_cli.sh && bash tests/test_shell_libs.sh` — FAIL (unknown command `host`).
- [ ] **Step 3: Implement** the skeleton, the help texts and the two pure helpers.
- [ ] **Step 4: Run them and see them pass, and shellcheck** — `bash tests/test_cli.sh && bash tests/test_shell_libs.sh && shellcheck -S warning portcullis scripts/lib/*.sh tests/*.sh` — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(cli): ./portcullis host — help, arguments, window grammar; host allowed on workers"`

### Task 2: The Hub's bind directory, stack_prepare, compose and the overlays

**Files:**
- Modify: `scripts/lib/common.sh` (`stack_prepare` next to the `appfiles/` block), `docker-compose.yml` (the Hub's volumes after `./appfiles:/project/appfiles:rw`), `docker-compose.podman-selinux.yml`, `tests/k8s_parity_deltas.yaml`, `.gitignore`, the overlay's bind-count constant in `.github/ci/unit-tests-*.sh` (wherever "the count bumped" is checked), `tests/test_shell_libs.sh` (the static "every bind source is made by stack_prepare" check)
- Test: `tests/test_shell_libs.sh`, `tests/test_cli.sh`, CI unit-tests (`docker compose config -q`)

**Interfaces:**
- Produces:
  - `<root>/hostcare-data/` (operator, `0755`);
  - `<root>/hostcare-data/hub/` (`ct_own "$CT_UID_HUB:$CT_UID_HUB"`, `0750`);
  - `<root>/hostcare-data/host/` (operator `0755`; when it is already `0:0`-owned, `stack_prepare` leaves it alone);
  - the Hub sees `/project/hostcare-data/hub` (rw) and `/project/hostcare-data/host` (ro, through `.:/project:ro` on the base; the SELinux overlay binds it into its tmpfs).
- Planner's call: these directories exist while host care is off. They are Portcullis's own project directories, like `appfiles/`, not host config. The Hub writes `running-ops.json` there whether host care is on or not (plan 03), so the first host-care run already has a fresh file.

- [ ] **Step 1: Write the failing tests.**
  - `tests/test_shell_libs.sh` `stack_prepare_makes_hostcare_dirs`: stub `ct_own` and check its calls and the modes;
  - and `stack_prepare_leaves_root_owned_host_dir`.
- [ ] **Step 2: Fail, implement, pass.** Run: `bash tests/test_shell_libs.sh && PORTCULLIS_ROOT=/Volumes/workspace/portcullis/tmp/hc-env ./portcullis init --env-only --runtime docker --non-interactive --domain ci.example.org --dns-provider none && docker compose -f docker-compose.yml --env-file /Volumes/workspace/portcullis/tmp/hc-env/.env config -q`
Expected: PASS and `config -q` exit 0.
- [ ] **Step 3: Commit** — `git commit -m "feat(core): hostcare-data/ directories and the Hub's bind (host care inputs)"`

### Task 3: Build, extract, install — `host enable`

**Files:**
- Modify: `scripts/lib/host.sh`
- Test: `tests/test_cli.sh` (stub `docker`, `sudo`, `systemctl`, `install` recorder, and a fake `hostcare` that answers `check-host` / `enable` / `version`)

**Interfaces:**
- Consumes: plan 01's image and binary CLI; `runtime_build_local`-style building (`_host_build_image`: under docker `docker build`, under podman `podman build --format docker`, from `$PORTCULLIS_HOME/hostcare`, tag `portcullis-hostcare:local`); `ct_host_id`, `ct_host_gid`, `ct_operator_id`, `_sq`.
- Produces:
  - `_host_build_image` (starts with `_rt_docker_only`; kubernetes is plan 05).
  - `_host_extract <out-file>`: `create --entrypoint /hostcare-linux-<arch>` of the image, `cp` of `/hostcare-linux-<arch>` to `<out-file>`, `rm`. The arch is `uname -m`, `x86_64` → `amd64`, `aarch64` → `arm64`, anything else refused.
  - `_host_root <cmd…>`: runs the command directly as root, via `sudo -n`, or via interactive `sudo` when stdin is a tty. A failure returns 1 without retry.
  - `host_units <dir> <carrier>`: writes the four units (below) into `<dir>`.
  - `host_config_json <carrier>`: prints §21.2. For a primary:
    - `server` `primary`, `holds_core` true;
    - `in_dir` / `out_dir` / `textfile_dir` / `lock_file` under `$PORTCULLIS_ROOT`;
    - `writer_uid` = `ct_host_id 10001`;
    - `operator` = the invoking user (`id -un`, `id -u`, `id -g`; `runtime_dir` = `$XDG_RUNTIME_DIR` under podman, else null);
    - `checkout` = `$PORTCULLIS_ROOT`;
    - `runtime` from `.env`.
    - For a worker: `server` = the agent's `server_id` (`_worker_agent status | jq -r .server_id`, as `worker_status_json` reads it; an agent not `ready` refuses with "the worker's agent isn't ready: ./portcullis worker status"); `holds_core` false; `in_dir` = `out_dir` = `$PORTCULLIS_ROOT/worker-data/hostcare`; `writer_uid` = `ct_host_id 10008`; `textfile_dir` null.
  - `host_enable [opts]`. In order:
    1. need systemd (`/run/systemd/system`), else fail "host care needs systemd";
    2. build and extract to a `mktemp` file under `$PORTCULLIS_ROOT/tmp`, or `mktemp -d` (removed by an EXIT trap);
    3. `<tmp> check-host`: exit 3 prints its reason, and the CLI exits 1 with nothing installed;
    4. write the config and units to the temp dir;
    5. as root: `install -d -m 0755 /usr/local/lib/portcullis /etc/portcullis-hostcare`, `install -o 0 -g 0 -m 0755 <tmp> /usr/local/lib/portcullis/hostcare`, `install -m 0644` the config and units, `chown 0:0 <out_dir>` (primary; the worker dir is plan 04's), `systemctl daemon-reload`;
    6. `hostcare enable --settings-stdin` with the settings document on stdin (seq = the current `status.json` `settings.seq` + 1, else 1; actor `cli:<user>`);
    7. `systemctl enable --now portcullis-host.timer portcullis-host-request.path`, `systemctl enable portcullis-host-boot.service`;
    8. print `ok "Host care is on: mode <m>, window <w>, grace <g> days, <updates> updates"` and the first status block.
  - With print mode (sudo failed), every step-5–7 command is printed, in order, with the temp files copied to `$PORTCULLIS_ROOT/hostcare-data/install/` (operator `0700`, removed on the next successful enable).

**The units** (generated text; `<bin>` = `/usr/local/lib/portcullis/hostcare`):

```ini
# portcullis-host.service — generated by ./portcullis host enable
[Unit]
Description=Portcullis host care (updates, reboot policy, checks)
Wants=network-online.target
After=network-online.target <docker.service | user@<uid>.service>
[Service]
Type=oneshot
ExecStart=<bin> run
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=3h

# portcullis-host.timer
[Unit]
Description=Hourly Portcullis host care
[Timer]
OnCalendar=hourly
Persistent=true
AccuracySec=1min
[Install]
WantedBy=timers.target

# portcullis-host-request.path — a Hub or CLI reboot request starts a run at once
[Unit]
Description=Portcullis host care: act on a reboot request
[Path]
PathModified=<in_dir>/request.json
Unit=portcullis-host.service
[Install]
WantedBy=paths.target

# portcullis-host-boot.service
[Unit]
Description=Portcullis host care: health check after a host-care reboot
After=multi-user.target <docker.service | user@<uid>.service>
[Service]
Type=oneshot
ExecStart=<bin> post-boot
TimeoutStartSec=20min
[Install]
WantedBy=multi-user.target
```

Planner's call: the request path unit starts a run within seconds of a Hub "Reboot now". Otherwise "now" would mean up to an hour. The unit only triggers a run; the run validates the file.

- [ ] **Step 1: Write the failing tests** (`tests/test_cli.sh`, stubs on `PATH`):
  - `host_enable_as_operator_uses_sudo`: the stub `sudo` records `-n install …`, and the order is binary, config, units, chown, `daemon-reload`, `hostcare enable --settings-stdin`, `systemctl enable --now …`;
  - `host_enable_sudo_noninteractive`: `sudo -n` fails, stdin is not a tty → exit 1, the printed lines contain `install -o 0 -g 0 -m 0755`, no root step ran;
  - `host_enable_unsupported_installs_nothing`: the fake `check-host` exits 3 → exit 1, the reason printed, no `sudo` call;
  - `host_enable_again_updates`: an existing status with seq 4 → the settings on stdin have seq 5;
  - `host_units_docker_vs_podman`: `After=docker.service` vs `user@1000.service`;
  - `host_config_primary_json` (jq-checked keys, `writer_uid` from a stubbed rootless map);
  - `host_enable_refuses_without_systemd`.
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host enable — build and install hostcare, config, units (root via sudo or printed)"`

### Task 4: `host disable`, `host run`, `host reboot`, `host clear-hold`

**Files:**
- Modify: `scripts/lib/host.sh`
- Test: `tests/test_cli.sh`

**Interfaces:**
- Produces:
  - `host_disable`. As root, in order:
    1. `systemctl disable --now portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service`, and `systemctl stop portcullis-host.service`;
    2. `hostcare disable` (exit 1 → stop here, print its stderr, exit 1, units stay disabled);
    3. remove the four unit files, `daemon-reload`;
    4. remove `/etc/portcullis-hostcare/config.json`, `/etc/portcullis-hostcare`, `/usr/local/lib/portcullis/hostcare`;
    5. `/usr/local/lib/portcullis` only when empty (nodeagent may live there on Kubernetes);
    6. `chown <operator>:<operator gid> <out_dir>`.

    Every removal is a literal path built from constants, never from `config.json`. Then `ok "Host care is off; the package-manager configuration is as it was before enable"`.
  - `host_run`: `_host_root /usr/local/lib/portcullis/hostcare run`, passing its exit code through. 6 prints "a host care run is already going".
  - `host_reboot [--at window|now]` (default `window`): `_host_root <bin> request --kind reboot_window|reboot_now --actor "cli:$(id -un)"`, then `systemctl start --no-block portcullis-host.service`.
  - `host_clear_hold`: `_host_root <bin> clear-hold --actor "cli:$(id -un)"`.
  - All four refuse, exit 1 and print "host care is off (./portcullis host enable)" when `/etc/portcullis-hostcare/config.json` is missing.

- [ ] **Step 1: Write the failing tests:**
  - `host_disable_order_and_literal_paths`;
  - `host_disable_stops_on_hostcare_failure`;
  - `host_run_passes_exit_6`;
  - `host_reboot_default_window`;
  - `host_off_refuses`.
- [ ] **Step 2: Fail, implement, pass.**
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host disable / run / reboot / clear-hold"`

### Task 5: `host status` and the Host block in `./portcullis status`

**Files:**
- Modify: `scripts/lib/host.sh` (`host_status_json`, `host_status_lines`), `scripts/lib/status.sh` (`status_run`: after the SSH / mail blocks, `if declare -F host_status_lines …`; the JSON object gains `host`)
- Test: `tests/test_cli.sh` with status fixtures (copies of `hostcare/testdata/contract/status_vectors.json`'s full document, edited per case)

**Interfaces:**
- Produces:
  - `host_status_json`: `{"enabled", "status", "stale", "problems": [...], "binary": {"installed": "<ver>"|null, "checkout": "<ver>"}, "checkout_ok": bool}`.
    - `enabled` = `/etc/portcullis-hostcare/config.json` exists.
    - `stale` = `written_at` > 2 h old.
    - `problems` lists every check of severity ≥ warning, plus postponed, hold, stale, outdated binary and moved checkout (text only).
  - `host_status_lines`, one line per item, `_st_line` style:
    - off: `note "host care is off (./portcullis host enable)"`;
    - on: mode / window / grace; updates pending and held; the reboot line ("reboot pending since <date>: scheduled <time> (announced)" / "postponed: <text>" / "hold: <why> — sudo ./portcullis host clear-hold"); the kernel groups (≤ 5, then "+N more in ./portcullis host status"); each non-ok check.
  - `status_run` never changes `problems` for host care (planner's call: a host-care finding such as an OS past EOL must not fail `./portcullis status`, or the post-boot health check would hold every reboot). `--json` gains `"host": <host_status_json>`.
  - `host status [--json]` prints the same.

- [ ] **Step 1: Write the failing tests:**
  - `status_host_off_one_line` (exact text, exit code unchanged);
  - `status_host_critical_does_not_fail_status`;
  - `host_status_postponed_line`;
  - `host_status_hold_line_names_clear_hold`;
  - `host_status_stale`;
  - `host_status_checkout_moved`;
  - `host_status_binary_outdated`;
  - `status_json_has_host`.
- [ ] **Step 2: Fail, implement, pass.**
- [ ] **Step 3: Commit** — `git commit -m "feat(status): the Host block (host care) in ./portcullis status and host{} in --json"`

### Task 6: Alerts and promtool tests

**Files:**
- Modify: `monitoring/prometheus/alerts.yml` (§21.10's 13 rules, after `PortcullisNodeadmBlind`), `monitoring/prometheus/tests/alerts_test.yml`
- Test: `promtool test rules monitoring/prometheus/tests/alerts_test.yml`

**Interfaces:**
- Produces: the alert names, expressions, `for` and severities exactly as §21.10. Each has `summary` and a `description` naming the server (`{{ $labels.server }}`) and the fix:
  - `PortcullisHostRebootHold`: "… came back unhealthy after a host-care reboot; no more automatic reboots until you run sudo ./portcullis host clear-hold on it (Kubernetes node: sudo /usr/local/lib/portcullis/hostcare clear-hold --actor <you>)";
  - `PortcullisHostRebootPostponed`: "… reason {{ $labels.reason }}: see the Hub's Host care section".

- [ ] **Step 1: Write the failing tests.** One block per alert, firing and not firing, samples every 1m, `exp_annotations` on every expected alert:
  - `RebootSoon` fires at scheduled − 23 h, not at − 25 h, and not after the time has passed;
  - `CareStale` fires at 3 h 16 min, not at 2 h 59 min;
  - a note-severity check never fires anything;
  - `DiskLow` fires for `disk_data` == 2 and 3.
- [ ] **Step 2: Run them and see them fail**

Run: `promtool check rules monitoring/prometheus/alerts.yml && promtool test rules monitoring/prometheus/tests/alerts_test.yml`
Expected: FAIL (no such alert).

- [ ] **Step 3: Implement the rules.**
- [ ] **Step 4: Run them and see them pass** — the same command — `SUCCESS`.
- [ ] **Step 5: Commit** — `git commit -m "feat(monitoring): host-care alerts (§21.10) with promtool tests"`

### Task 7: The host-care VMs (admin script and CI role)

**Files:**
- Create: `.github/ci/ec2-runner/hostcare-vms.sh` (subcommands `create|firewall|access|delete`, the `ha-vms.sh` shape)
- Create: `.github/ci/ec2-runner/aws/policy-hostcare-vm.json`
- Modify: `.github/ci/ec2-runner/aws-setup.sh` (attach the policy to the existing HA VM role, or a role `portcullis-ci-hostcare-vm`, `AWS_CI_HOSTCARE_VM_ROLE_ARN`)
- Modify: `tests/test_ci_ec2.py` (pins the new statements like the HA ones)

**Interfaces:**
- Produces two instances, tagged at creation `portcullis-ci=hostcare-vm` + `pc-hostcare-vm=<deb|fed>`:
  - **`pc-hc-deb`:** Debian 13, the official Debian AMI by SSM parameter; Docker CE from Docker's apt repo, pinned at prep.
  - **`pc-hc-fed`:** Fedora, the newest of the two current releases, by the Fedora project's published AMI; rootless Podman, SELinux enforcing.

  Both are t3.large, us-west-2, with an Elastic IP and security group `portcullis-ci-hostcare-vm` (SSH from the admin and the builder only; 80/443 from each other and the builder). They have the HA VMs' SSM-agent-disabled prep (`bootstrap.sh`'s lines) **without** the reboot masking: these VMs must reboot.
- `access` writes `$E2E_HOSTCARE_VM_DIR/inventory.json` + `known_hosts`, checking the host keys over two paths (as `ha-vms.sh access`).
- **The policy:** `ec2:CreateReplaceRootVolumeTask` with `ImageId` (reset to launch state, the root volume replaced in place: the same instance, address and host keys) and `ec2:DescribeReplaceRootVolumeTasks`, tag-scoped to `portcullis-ci=hostcare-vm`; `ec2:RebootInstances` not needed (the VM reboots itself).
- Planner's call: the reset uses `CreateReplaceRootVolumeTask` from the launch AMI. There are no golden snapshots: a host-care e2e must start from a distribution's stock state, which is what "prior state restored exactly" is about.
- **This needs the admin (the user) to run `aws-setup.sh` and `hostcare-vms.sh create` once.** The plan's implementer writes the scripts and tests only and never runs them against AWS. The main session asks the user.

- [ ] **Step 1: Write the failing test.** In `tests/test_ci_ec2.py`, `test_hostcare_policy_tag_scoped`: every `Resource` is pinned to the region and the tag condition; no `ec2:*`.
- [ ] **Step 2: Fail, implement, pass** — `python3 tests/test_ci_ec2.py`.
- [ ] **Step 3: shellcheck and commit** — `git commit -m "ci(ec2): host-care test VMs (Debian 13, Fedora) — admin script and tag-scoped policy"`

### Task 8: The VM e2e — `e2e-hostcare-vm`

**Files:**
- Create: `.github/ci/e2e-hostcare-vm.sh` (phases `reset`, `prep`, `install`, `run`, `collect`, `exec <vm> <cmd>`), `.github/ci/hostcare-prior-check.sh` (`snapshot <vm> <name>` / `compare <vm> <a> <b>`), `tests/e2e/e2e_hostcare.py`
- Modify:
  - `.github/workflows/ci.yml`: job `e2e-hostcare-vm`, `if:` workflow_dispatch + `inputs.runner == 'builder'`, `runs-on` the builder, concurrency group `e2e-hostcare-vm-test-vms` (constant, `cancel-in-progress: false`), `timeout-minutes: 120`, a matrix over `vm: [deb, fed]`, max-parallel 2;
  - `tests/test_ci_concurrency.py` (the group);
  - `tests/e2e/scenarios.py` names via the `check()` gate.
- Test: the job itself; `tests/test_e2e_scenarios.py` picks up the new names

**Interfaces:**
- Consumes:
  - `hostcare-vms.sh`'s inventory;
  - the HA VM job's install shape for a single server: `testprovider` domains with fake DNS, Pebble as the ACME CA (`E2E_HA_VM_ACME_CA`-style), so no public DNS or Let's Encrypt is touched; the CI override as in `e2e-ha-vm-setup.sh` `install`;
  - the `portcullis-hostcare` image built with `--build-arg HOSTCARE_TEST_BUILD=1` (the clock offset file only; real reboots).
- Produces:
  - **`prep`:**
    - Debian: Docker, jq, the CI user as operator.
    - Fedora: podman, passt, subuid, linger, `podman.socket`, `podman-restart.service`, the `runtime_host_checks` items, SELinux left enforcing.
    - Both: `hostcare-prior-check.sh snapshot <vm> before`.
  - **`install`:** `./portcullis init` (docker on deb, podman on fed), healthy `./portcullis status`.
  - **Scenarios** in `e2e_hostcare.py`, each `check("<name>: …", fn)`:
    - `hc_enable_restore`:
      1. `./portcullis host enable` (sudo -n configured for the CI user only on these VMs);
      2. assert the four units, the binary `0755 0:0`, `status.json` present, `./portcullis status` shows the Host block and exits 0;
      3. `host enable --mode B` again → seq + 1;
      4. `host disable` → `hostcare-prior-check.sh compare <vm> before after_disable` reports identical files (sha256, mode, owner), the same `systemctl is-enabled` / `is-active` words, and the same `dpkg-query -W` / `rpm -qa` set;
      5. the four paths are gone.
    - `hc_reboot_window`:
      1. enable mode C, grace 1, a window starting at the VM's local time + 2 min for 60 min;
      2. touch `/var/run/reboot-required` (Debian) or install a newer kernel-core from the repo (Fedora; the VM's AMI is older than the repo, which `prep` checks and fails on if not);
      3. set the clock offset file to grace + 24 h;
      4. wait for the run (start `portcullis-host.service`);
      5. assert a new backup in `backups/`, the boot id changed within 15 min, after boot `reboot.last.result` `healthy`, no hold, `./portcullis status` exit 0.
    - `hc_backup_failed_postponed`: make the backup fail (`chmod 000` on `backups/`; the operator's backup then fails) → status `postponed.reason` `backup_failed`, no reboot (boot id unchanged after 10 min), `PortcullisHostRebootPostponed`'s metric line in `monitoring/textfile/host.prom`; then restore the mode.
    - `hc_ops_running_postponed`: write a `running-ops.json` with one op (as the Hub's uid via `ct_own`) → `operation_running`; an mtime 11 min old → `ops_file_stale`.
    - `hc_boot_hold`: before the reboot, a CI override (`docker-compose.override.yml` on that VM only) sets the Hub's `restart: "no"`. After the boot the Hub isn't running and `./portcullis status` exits 1. Assert `reboot.last.result` `unhealthy`, the hold set, the next window not rebooting, and `host clear-hold` clearing it; then remove the override and `./portcullis up`.
    - `hc_old_kernels` (Fedora and Debian): install 3 extra kernel packages older than the running one (from the repo) → after a run, only the keep set is installed.
    - Plan 03 adds `hc_hub_settings` and `hc_hub_reboot_request` to this file when the Hub section lands. They drive the Hub API with the admin's session as the other e2e jobs do.
  - **`collect`:** `journalctl -u portcullis-host*`, `status.json`, `host.prom`, the prior-check reports. Never `.env` or `secrets/`.

- [ ] **Step 1: Write the scenarios and the scripts.** Start with `hc_enable_restore` only, run it on `deb`.

Run: `gh workflow run ci.yml --ref feat/host-care-cli -f runner=builder -f jobs=e2e-hostcare-vm -f scenarios=hc_enable_restore`
Expected: green on both VMs.

- [ ] **Step 2: Add the remaining scenarios one by one, each run alone first** (`-f scenarios=<name>`). Expected: each green on both VMs.
- [ ] **Step 3: A full run.** Expected: green, all scenarios on both VMs.
- [ ] **Step 4: Commit** — `git commit -m "test(e2e): host care on real Debian 13 (Docker) and Fedora (rootless Podman, SELinux) VMs"`

### Task 9: Docs pointers in core, CLAUDE.md, CHANGELOG

**Files:**
- Modify: `CLAUDE.md`:
  - an "Admin CLI" bullet for `./portcullis host …` (root through sudo, the units run the root-owned binary, `hostcare-data/`, status never fails for host care);
  - a "Testing" bullet for `e2e-hostcare-vm`;
  - Key Files rows for `scripts/lib/host.sh` and `hostcare-data/`.
- Modify: `CHANGELOG.md` (`Unreleased` → Added: host care).
- The docs repo pages are plan 06's.

- [ ] **Step 1: Run the full unit checks**

Run: `bash tests/test_cli.sh && bash tests/test_shell_libs.sh && shellcheck -S warning portcullis scripts/lib/*.sh tests/*.sh .github/ci/*.sh && actionlint && promtool test rules monitoring/prometheus/tests/alerts_test.yml && python3 tests/test_ci_concurrency.py && python3 tests/test_e2e_scenarios.py`
Expected: all exit 0.

- [ ] **Step 2: Commit and open the PR** — `git commit -m "docs: host care in CLAUDE.md and CHANGELOG"`. PR "host care: ./portcullis host, status, alerts, VM e2e".

## Self-review notes (planner)

- **Coverage:**
  - Lifecycle CLI: Tasks 1, 3, 4, 5.
  - Prior-state record and exact restore: plan 01 Task 11 does it, wired in Tasks 3–4 and proven by Task 8 `hc_enable_restore`.
  - The package install record: `packages_installed` (plan 01), proven by the package-set compare.
  - Systemd units, the post-boot unit included: Task 3.
  - The runtime-package hold: plan 01 Task 7 (blacklist / excludepkgs), shown in the Host block (Task 5) and covered on the VMs by the held-package check in `hc_enable_restore`. `prep` installs Docker / Podman from repos with pending updates where available, and asserts `held` lists them.
  - The backup gate with rootless Podman `runuser`: plan 01 Task 12, proven on the Fedora VM by `hc_reboot_window` and `hc_backup_failed_postponed`.
  - `status` integration: Task 5. Textfile and alerts: plan 01 Task 12 and Task 6. `worker_role_guard`: Task 1. e2e on both families: Task 8.
- **Planner's calls in this plan:**
  - the root steps go via `sudo -n` / tty `sudo`, else printed (the `kube_check_timer_install` pattern, matching the spec's "install directly … otherwise print");
  - `hostcare-data/` exists while off;
  - the request `.path` unit;
  - host-care findings never change `./portcullis status`'s exit code;
  - the VM reset from the launch AMI (no golden snapshots);
  - the hold scenario made unhealthy through a CI override.
