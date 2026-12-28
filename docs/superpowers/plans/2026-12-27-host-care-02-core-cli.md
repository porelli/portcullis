# Host care — 02 The server CLI, status, monitoring and VM e2e Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire `hostcare` into the server CLI. This means:
- `./portcullis host enable|disable|status|run|reboot|clear-hold` (contract §21.15);
- the units, the config, `hostcare-data/` and the Hub's host-care overlay (both only while host care is on);
- the "Host" block in `./portcullis status`;
- the alerts with promtool tests;
- `worker_role_guard`;
- the e2e on the existing HA test VMs (`pc-ha-vm*`, Ubuntu 24.04, Docker), proving the whole primary carrier: enable, restore, reboot, backup gate, post-boot, hold. The VMs are put back exactly for the HA drills afterwards. Fedora with SELinux enforcing (rootless Podman) is a manual release-gate check (user ruling 2026-12-27: no new VMs, no Fedora run in CI).

**Architecture:**
- **`scripts/lib/host.sh`** is a thin orchestrator. It:
  - builds the `portcullis-hostcare` image (plan 01) with the runtime layer;
  - extracts the host-arch binary;
  - writes `config.json` and the units into a temp dir;
  - installs them as root (directly, or through `sudo`, or prints the commands, in the `kube_check_timer_install` pattern);
  - hands every distro change to `hostcare enable|disable`, which owns the prior-state record (plan 01 Task 11).
- **The units run the root-owned binary**, never the checkout.
- **Status** reads `hostcare-data/host/status.json` with jq.

**Tech Stack:** bash (`set -euo pipefail`), jq, systemd, Prometheus rules (`promtool`), Python 3 stdlib e2e (`tests/e2e/e2e_hostcare.py`), the existing HA test VMs through `.github/ci/e2e-ha-vm-setup.sh` (no new VM, no new IAM policy).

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
  - **User ruling 2026-12-28 (U3): while host care is off nothing host-care related is created or written.** There is no `<root>/hostcare-data/` (never made by `stack_prepare`), and the Hub has no host-care bind: its read-write `hostcare-data/hub` bind is a compose overlay that `runtime_export` adds only while `hostcare-data/hub` is a directory and `portcullis-host.timer` is enabled (only `enable` makes the one and enables the other; T-round), and never a bind Docker could create on its own. `enable` creates the tree and recreates the Hub; `disable` removes the whole tree, the Hub's `running-ops.json` included, and recreates the Hub without the overlay.
  - `./portcullis status` prints exactly one neutral line, `· host care is off (./portcullis host enable)`, and its exit code never depends on host care.
- **Off means nothing left behind.** After `disable` the same four paths and `<root>/hostcare-data/` are gone, the Hub has no host-care mount, and the distro config is byte-identical (plan 01's restore). The e2e proves it.
- **Secrets.** None are involved. Still, nothing from `status.json` but enums and numbers goes into `.env` or argv. `tests/test_cli.sh`'s argv grep stays clean.
- **Never test outbound port 25.** The VMs run `ACME_STAGING`-equivalent Pebble only, as in `e2e-ha-vm`.

## Review Focus

- **`sudo` asks for a password with no tty** (`ssh host './portcullis host enable'`). It must fail at once with the printed commands, never hang. Test `host_enable_sudo_noninteractive` (Task 3): `sudo -n` first, an interactive `sudo` only when stdin is a tty.
- **The checkout moved after enable** (`config.json`'s `checkout` points nowhere). The backup and post-boot would fail. `host status` must say "the checkout moved: run ./portcullis host enable again from the new place", and the status block shows it as a warning. Test `host_status_checkout_moved` (Task 5).
- **A second `enable` with other options while enabled.** It must update the settings (seq + 1) and reinstall the binary when the checkout's version differs, without touching `prior.json`. Test `host_enable_again_updates` (Task 3) plus the e2e `hc_enable_restore`.
- **`./portcullis upgrade` leaves an older root binary installed.** `status` warns "host care binary <old> is older than this checkout's <new>: ./portcullis host enable". It never upgrades as root on its own. Test `host_status_binary_outdated` (Task 5).
- **A rootless Podman host whose user manager isn't up at boot when the post-boot check runs.** The boot unit orders `After=user@<uid>.service`, and `hostcare post-boot` waits its 15 min. Test `host_units_docker_vs_podman` (Task 3, the unit text), plus the manual Fedora release-gate check (Task 9); CI has no Podman VM.
- **Main's call (test-server finding 2026-12-27): containers that stay down after a reboot.** On the test server, `apt dist-upgrade` upgraded docker-ce, which stopped the daemon mid-run. After the reboot the Hub and 3 app containers stayed `Exited (255)` despite `restart: unless-stopped`. With the Hub down, hub.<d> showed group-gate's VPN-only page through the priority-1 `core-vpn-required` fallback.
  - Contract §21.13 now makes post-boot check every container that was running with `unless-stopped` / `always` before the reboot. It starts the exited ones once as the operator and re-checks. If they are missing or still down, the boot is unhealthy and the hold is set, naming them.
  - Add the e2e scenario `hc_post_boot_container_restart`. Before the window reboot, make a recorded app container (restart `unless-stopped`) stay down at boot. For example, the e2e stops the engine with the container's state left `running`, the way the docker-ce upgrade did, then reboots. Then expect `reboot.last.result` `healthy` with it named in `detail`. A second variant leaves it unable to start and expects the hold.
  - This also confirms the runtime-package hold (§21.12): a docker-ce upgrade takes the whole stack down outside any window.
- **The host-care e2e leaves an HA test VM changed** (a package upgraded, an apt or needrestart file, a unit state, an extra kernel). The next HA drill would run on a host that is not the one its golden set and fresh install assume. Task 7's put-back compares every VM with its `before` snapshot and fails closed with a marker that `access` refuses; tests `reset_disables_hostcare_first`, `access_refuses_hostcare_dirty` (Task 7).

---

## File structure

| File | Responsibility |
|---|---|
| `scripts/lib/host.sh` (new) | `cmd_host`, helps, enable / disable / status / run / reboot / clear-hold, image build + extract, config + units, status lines + JSON |
| `portcullis` | source `host`; dispatch `host`; `help_main` "Host care" group |
| `scripts/lib/worker.sh` | `worker_role_guard` allows `host` |
| `scripts/lib/common.sh` | `stack_prepare` unchanged: it never creates `hostcare-data/` (U3) |
| `scripts/lib/status.sh` | the Host block in `status_run` and `host{}` in `--json` |
| `docker-compose.hostcare.yml` (new) | the Hub only: `./hostcare-data/hub` → `/project/hostcare-data/hub` rw, long syntax with `bind: {create_host_path: false}` |
| `docker-compose.hostcare.podman-selinux.yml` (new) | the same bind labelled `Z`, and `./hostcare-data/host` → `/project/hostcare-data/host` read-only (`z`) inside the Hub's tmpfs `/project` |
| `scripts/lib/runtime.sh` | `runtime_export` → `_runtime_hostcare_overlay`: adds the overlay(s) to `COMPOSE_FILE` only while host care is enabled (`hostcare-data/hub` a directory and `portcullis-host.timer` enabled; primary only; never on a worker or Kubernetes) |
| `docker-compose.yml`, `docker-compose.podman-selinux.yml` | unchanged (the base has no host-care bind; the SELinux bind count is unchanged) |
| `tests/k8s_parity_deltas.yaml` | a reviewed delta: "host care: the Hub's hostcare-data overlay is Docker/Podman only (kubernetes: nodeadm, plan 05)" |
| `.gitignore` | `hostcare-data/` |
| `monitoring/prometheus/alerts.yml`, `monitoring/prometheus/tests/alerts_test.yml` | the 13 alerts of §21.10 and their tests |
| `tests/test_cli.sh` | host command tests (stub `docker` / `sudo` / `systemctl`) |
| `tests/test_shell_libs.sh` | window SPEC parser, unit text, config JSON |
| `.github/ci/e2e-ha-vm-setup.sh` | `reset_one` puts host care back first; `access` refuses a VM marked host-care-dirty |
| `.github/ci/e2e-hostcare-vm.sh` (new) | the job's phases on vm1 / vm2: freeze, install, scenarios, put-back, collect |
| `tests/e2e/hostcare/fixture-repo.sh` (new) | the local apt fixture repo (one package `pc-hc-e2e`, 1.0 installed, 1.1 offered) |
| `.github/ci/hostcare-prior-check.sh` (new) | snapshot / compare of package-manager files, unit states and package sets |
| `tests/e2e/e2e_hostcare.py` (new) | the scenarios (stdlib, ssh to the VM through `e2e-hostcare-vm.sh exec`) |
| `.github/workflows/ci.yml` | job `e2e-hostcare-vm` (workflow_dispatch, runner=builder, job concurrency group `e2e-ha-vm-test-vms`) |
| `tests/test_ha_vm_keep.sh` | the fake-ssh tests of the reset and access changes |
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
  - `help_host`, and `help_host_enable` … `help_host_clear_hold`, with exactly §21.15's synopsis lines as amended for U2: `host enable` has no `--node`; `host disable [--node ID | --all-nodes]`. `host disable --hub-only` (§21.15, docs 803fd60: the operator's step 2 of a printed disable, Task 4) is its own synopsis line, `./portcullis host disable --hub-only`. It exits 2 with `--node` / `--all-nodes`, on a worker and on Kubernetes.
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
  - `host enable --node x` exits 2 on every runtime (user ruling 2026-12-28, U2: the Hub can only turn host care off), naming the on-node commands: "host care is turned on on the node itself: ./portcullis host enable on the install host, sudo nodeagent hostcare enable on another node, or the join command's --hostcare";
  - `host disable --node x` and `host disable --all-nodes` off Kubernetes exit 2 ("--node and --all-nodes are for a Kubernetes install host"); `--node` with `--all-nodes` exits 2 (plan 05 Task 6 implements both).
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

### Task 2: The Hub's host-care overlay (only while on)

User ruling 2026-12-28 (U3): off means off. Nothing here exists, and the Hub has no host-care mount, until `host enable` (Task 3) makes the tree.

**Files:**
- Create: `docker-compose.hostcare.yml`, `docker-compose.hostcare.podman-selinux.yml`
- Modify: `scripts/lib/runtime.sh` (`runtime_export` → `_runtime_hostcare_overlay`, after the Podman overlays and before `_runtime_db_pin`, so the database pin stays last), `tests/k8s_parity_deltas.yaml`, `.gitignore` (`hostcare-data/`), the SELinux overlay checks in `.github/ci/unit-tests-*.sh` (the new overlay's binds follow the Z/z rule and the forbidden-sources lint), `tests/test_shell_libs.sh` (the static "every bind source is made by stack_prepare or is in git" check gains: the host-care overlay's sources are made by `host enable`)
- Test: `tests/test_shell_libs.sh`, `tests/test_cli.sh`, CI unit-tests (`docker compose config -q` with and without the overlay)

**Interfaces:**
- Produces:
  - **`docker-compose.hostcare.yml`:** the Hub's `volumes` gains `{type: bind, source: ./hostcare-data/hub, target: /project/hostcare-data/hub, read_only: false, bind: {create_host_path: false}}`. `create_host_path: false` makes a missing source fail `up` instead of Docker creating a root-owned directory.
  - **`docker-compose.hostcare.podman-selinux.yml`** (added after it when `_rt_selinux_enforcing`): the same bind with `selinux: Z`, plus `./hostcare-data/host` → `/project/hostcare-data/host` read-only, `z` (the Hub's `/project` is a tmpfs there). On Docker and non-SELinux Podman the Hub sees `hostcare-data/host` through the base's `.:/project:ro`.
  - **`_runtime_hostcare_overlay`** (controller ruling): on a primary (not `PORTCULLIS_ROLE=worker`, not Kubernetes), when `$PORTCULLIS_ROOT/hostcare-data/hub` exists as a directory (not a symlink) **and** `systemctl is-enabled portcullis-host.timer` prints exactly `enabled` (T-round; readable as the operator; `static`, `disabled`, `masked`, a missing unit or no systemd count as not enabled), append the overlay(s) to `COMPOSE_FILE` (absolute paths, no duplicates, the existing dedupe loop). Only `host enable` makes that directory and enables the timer, and `disable` disables the timer in its step 1, so both together are the "on" test: a plain `./portcullis up` after `host disable --hub-only` (timer disabled, tree still there) stays overlay-free. Without them nothing is added and no bind can be created by the engine. A config without the directory is reported by `host status` (Task 5). `runtime_export --hostcare-overlay off` (an argument, passed only by `host_disable`, Task 4, I1(a)) adds no overlay even while the directory exists. It is not an environment variable. `runtime_export` starts with `unset PORTCULLIS_HOSTCARE_OVERLAY`, and `.env` keys of that name are ignored (it is in no `env_get` list), so neither `.env` nor the caller's environment can turn the overlay off. Tests `runtime_export_overlay_off_skips_overlay`, `runtime_export_ignores_stray_overlay_env`.
  - `stack_prepare` never creates `hostcare-data/` or anything in it.
- The overlay files live in the checkout (`$PORTCULLIS_HOME`), like the Podman overlays.

- [ ] **Step 1: Write the failing tests.**
  - `tests/test_shell_libs.sh`:
    - `stack_prepare_never_makes_hostcare_data` (a temp root, `stack_prepare` with stubs → no `hostcare-data/`);
    - `runtime_export_adds_hostcare_overlay_only_when_dir_exists` (a stubbed `systemctl is-enabled` saying `enabled`: no dir → absent; dir → present, before the db pin; a symlink → absent; worker role → absent);
    - `runtime_export_overlay_needs_timer_enabled` (T-round: dir present, the stub says `disabled`, `static`, `masked` or fails → absent; `enabled` → present);
    - `up_after_hub_only_stays_overlay_free` (T-round: after `host disable --hub-only` with the tree still there and the timer disabled, a plain `./portcullis up` (stubbed `rt_up`) runs with a `COMPOSE_FILE` lacking `docker-compose.hostcare*.yml`);
    - `runtime_export_overlay_off_skips_overlay` (dir present, `runtime_export --hostcare-overlay off` → absent);
    - `runtime_export_ignores_stray_overlay_env` (dir present, `PORTCULLIS_HOSTCARE_OVERLAY=off` in `.env` and in the caller's environment, plain `runtime_export` → the overlay is still added; the variable is unset afterwards);
    - `runtime_export_config_without_dir_no_overlay`;
    - `hostcare_overlay_never_auto_creates` (static: every bind in both overlay files has `create_host_path: false`, the base `docker-compose.yml` names no `hostcare-data` path).
  - CI unit-tests: `docker compose config -q` with the base alone and with the overlay (and the SELinux pair on a stubbed Enforcing).
- [ ] **Step 2: Fail, implement, pass.** Run: `bash tests/test_shell_libs.sh && PORTCULLIS_ROOT=/Volumes/workspace/portcullis/tmp/hc-env ./portcullis init --env-only --runtime docker --non-interactive --domain ci.example.org --dns-provider none && docker compose -f docker-compose.yml --env-file /Volumes/workspace/portcullis/tmp/hc-env/.env config -q && docker compose -f docker-compose.yml -f docker-compose.hostcare.yml --env-file /Volumes/workspace/portcullis/tmp/hc-env/.env config -q`
Expected: PASS and both `config -q` exit 0.
- [ ] **Step 3: Commit** — `git commit -m "feat(core): the Hub's host-care overlay, added only while host care is on"`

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
    - `operator` = the invoking user (`id -un`, `id -u`, `id -g`; `home` = the user's home from `getent passwd`, absolute, ≤ 256 bytes (FR9); `runtime_dir` = `$XDG_RUNTIME_DIR` under podman, else null);
    - `checkout` = `$PORTCULLIS_ROOT`;
    - `runtime` from `.env`.
    - For a worker: `server` = the agent's `server_id` (`_worker_agent status | jq -r .server_id`, as `worker_status_json` reads it; an agent not `ready` refuses with "the worker's agent isn't ready: ./portcullis worker status"); `holds_core` false; `in_dir` = `out_dir` = `$PORTCULLIS_ROOT/worker-data/hostcare`; `writer_uid` = `ct_host_id 10008`; `textfile_dir` null; `operator` and `checkout` set exactly as on a primary (FR1: the worker's post-boot health runs `./portcullis worker status --json` as the operator).
  - `host_enable [opts]`. In order:
    1. need systemd (`/run/systemd/system`), else fail "host care needs systemd";
    2. build and extract to a `mktemp` file under `$PORTCULLIS_ROOT/tmp`, or `mktemp -d` (removed by an EXIT trap);
    3. `<tmp> check-host`: exit 3 prints its reason, and the CLI exits 1 with nothing installed;
    4. write the config and units to the temp dir;
    5. **the host-care tree (U3, primary)**, only now: `<root>/hostcare-data/` (operator `0755`), `<root>/hostcare-data/hub/` (`ct_own "$CT_UID_HUB:$CT_UID_HUB"`, `0750`), `<root>/hostcare-data/host/` (`0755`; chowned `0:0` in step 6). An existing tree is kept (a second `enable`). The worker's `worker-data/hostcare/` is plan 04's;
    6. as root: `install -d -m 0755 /usr/local/lib/portcullis /etc/portcullis-hostcare`, `install -o 0 -g 0 -m 0755 <tmp> /usr/local/lib/portcullis/hostcare`, `install -m 0644` the config and units, `chown 0:0 <out_dir>` (primary), `systemctl daemon-reload`;
    7. `hostcare enable --settings-stdin` with the settings document on stdin (seq = the current `status.json` `settings.seq` + 1, else 1; actor `cli:<user>`). Its first run may postpone with `ops_file_stale` until the Hub writes `running-ops.json` (fail closed);
    8. `systemctl enable --now portcullis-host.timer portcullis-host-request.path`, `systemctl enable portcullis-host-boot.service`. The units are installed and enabled **before** the Hub is recreated (contract 34a2cf4), because the overlay rule needs the timer enabled (Task 2);
    9. **recreate the Hub with the overlay**: `runtime_export` again (the directory now exists and the timer is enabled, so `_runtime_hostcare_overlay` adds it), then `rt_up_service hub`. A failed recreate stops here (exit 1) and prints `./portcullis up`. Until the Hub writes `running-ops.json`, runs postpone with `ops_file_stale` (fail closed);
    10. print `ok "Host care is on: mode <m>, window <w>, grace <g> days, <updates> updates"` and the first status block.
  - With print mode (sudo failed), every step-6–8 root command is printed, in order (with `./portcullis up` last, after the `systemctl enable`, as the operator, for the Hub's overlay), with the temp files copied to `$PORTCULLIS_ROOT/tmp/hostcare-install/` (operator `0700`, removed on the next successful enable and by `disable`). Print mode makes no tree and keeps none (U3: while off, and with no `/etc/portcullis-hostcare/config.json` host care is off, nothing is created). The step-5 tree this run made is removed again before printing. The printed root commands install the config first (`install -d -m 0755 /etc/portcullis-hostcare`, `install -m 0644` of the config), and only then make the tree: `install -d` of `<root>/hostcare-data/` (`0755`, the operator), `hostcare-data/hub/` (`0750`) and `hostcare-data/host/` (`0:0` `0755`). The owner printed for `hub/` is the **mapped host id** of the Hub's container uid/gid, the same numbers `ct_own` would set: `ct_host_id "$CT_UID_HUB"` / `ct_host_gid "$CT_UID_HUB"`, i.e. the subuid on rootless Podman, never the raw `$CT_UID_HUB`. An unreadable map refuses the enable rather than printing a guess. So the tree exists only once the operator runs them, after the config is installed. Any other failure before step 6 also removes the tree this run created (`host_enable_failure_leaves_no_tree`).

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
  - `host_enable_as_operator_uses_sudo`: the stub `sudo` records `-n install …`, and the order is the tree, binary, config, units, chown, `daemon-reload`, `hostcare enable --settings-stdin`, `systemctl enable --now …`, then the Hub recreated (contract 34a2cf4: units enabled before the recreate);
  - `host_enable_makes_hostcare_data_and_recreates_hub` (U3: `hostcare-data/hub` via `ct_own 10001:10001` `0750`, `rt_up_service hub` called with the overlay in `COMPOSE_FILE`);
  - `host_enable_failure_leaves_no_tree` (U3: `check-host` exits 3 → no `hostcare-data/`);
  - `host_enable_print_mode_leaves_no_tree` (U3: sudo fails → no `hostcare-data/` afterwards; the printed commands install the config before the three `install -d` lines of the tree);
  - `host_enable_print_mode_mapped_owner` (rootless Podman stub map: `hub/`'s printed owner is the stubbed subuid:subgid, never `10001:10001`);
  - `host_config_worker_json` (FR1: `operator` with `home`, `checkout` set, `holds_core` false);
  - `host_enable_sudo_noninteractive`: `sudo -n` fails, stdin is not a tty → exit 1, the printed lines contain `install -o 0 -g 0 -m 0755`, no root step ran;
  - `host_enable_unsupported_installs_nothing`: the fake `check-host` exits 3 → exit 1, the reason printed, no `sudo` call;
  - `host_enable_again_updates`: an existing status with seq 4 → the settings on stdin have seq 5;
  - `host_units_docker_vs_podman`: `After=docker.service` vs `user@1000.service`;
  - `host_config_primary_json` (jq-checked keys incl. `operator.home`, `writer_uid` from a stubbed rootless map);
  - `host_enable_refuses_without_systemd`.
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host enable — build and install hostcare, config, units (root via sudo or printed)"`

### Task 4: `host disable`, `host run`, `host reboot`, `host clear-hold`

**Files:**
- Modify: `scripts/lib/host.sh`
- Test: `tests/test_cli.sh`

**Interfaces:**
- Produces:
  - `host_disable` (controller rulings I1, Q-round, and the R-round re-review: never half-off; contract §21.15 as amended to this order). It works from whatever is left. A missing `config.json` is not a refusal: each step does what its leftover needs, and a re-run after any failure finishes the job. **"Already off"** is judged from files on disk only and never needs the container engine. It means none of these exists: the four unit files, `/etc/portcullis-hostcare/config.json`, `/usr/local/lib/portcullis/hostcare`, `<root>/hostcare-data/` (tested with `-e || -L`), a `docker-compose.hostcare*.yml` in the compose file list `runtime_export` would export (computed from disk, as `_runtime_hostcare_overlay` does), `/var/lib/portcullis-hostcare/` and `<root>/monitoring/textfile/host.prom`. Then it prints "host care is already off" and exits 0. As root this is checked directly. In print mode it is checked inside the printed root script, because the state dir is root-only (below). Otherwise, as root, in order:
    1. stop **and disable** every unit, without removing the files yet: `systemctl disable --now portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service` and `systemctl disable --runtime` of the same four (each only when its unit file exists; U-round: this clears a runtime enablement in `/run/systemd/system`, so an `enabled-runtime` unit can't block `--hub-only` or keep the overlay), so no run starts mid-disable and none comes back at boot. The printed step 1 of print mode has both commands;
    2. **(a) stop the Hub writing first.** `runtime_export --hostcare-overlay off` (an argument, used only by `host_disable`; `_runtime_hostcare_overlay` then adds no overlay although `hostcare-data/hub` still exists), then `rt_up_service hub`, so the Hub's bind into `hostcare-data/hub` is gone before anything there is removed. A failed recreate stops here, exit 1, nothing else changed. The units were already stopped in step 1, so no run writes meanwhile;
    3. **(b) `hostcare disable`.** (Contract 34a2cf4 / T-round: steps 3–5 below.) It branches on the state dir `S=/var/lib/portcullis-hostcare` and `P=$S/prior.json`. **Absent** means `[ ! -e "$P" ] && [ ! -L "$P" ]` (T-round); a dangling symlink or a `P` of another type is present, goes to `hostcare disable`, and is refused there as invalid (plan 01's fix-by-hand message):
       - **`P` present:** first put back what is missing. A missing binary is rebuilt from the checkout (`_host_build_image`, as `enable` does) and installed root-owned `0755`. A missing config is regenerated by `host_config_json` and installed `0644`. If either can't be restored (no image build, an invalid `.env`), stop, exit 1, change nothing else ("prior.json is kept; host care can only be turned off with it: fix <what> and run ./portcullis host disable again"). Then run `hostcare disable`. On success it restores the package-manager configuration and removes `host.prom`, `<in>`, `<out>`, `<root>/hostcare-data/` and, last, **the whole state dir** (`prior.json` its last file) (§21.14). Step 4 is then skipped: a tree left after a successful `hostcare disable` is never removed by the CLI, and the gone-check (step 5) fails. Exit 1 → stop here, pass its stderr through, exit 1, everything else left for a re-run (the units stay stopped and disabled). For an invalid `prior.json` that stderr is plan 01's fix-by-hand message. `prior.json` is never removed or replaced by the CLI;
       - **`P` absent but `S` exists** (a state dir without `prior.json`): nothing can be restored, and `hostcare disable` is skipped. This step removes nothing; it notes the warning case. Only here does the CLI print "no prior.json: the package-manager configuration was not restored; check it by hand", and it exits 1 at the end (after steps 4–6);
       - **`S` absent:** a previous `hostcare disable` already succeeded (an interrupted step 6) or host care was never on here. No warning; `hostcare disable` is skipped. The CLI goes on to step 4, finishes, and exits 0;
    4. **(c) the leftovers, only when `P` was absent** (T-round; contract §21.15 step 4). The CLI removes what is still there (`-e || -L`): the tree `<root>/hostcare-data/`, `<root>/monitoring/textfile/host.prom` and the state dir `S`, `host.prom` also in the "`S` absent" branch. The mount refusal covers all three and comes first, then the removals, in this order:
       - **mounts:** if `/proc/self/mountinfo` lists any mount point at or under `$PORTCULLIS_ROOT/hostcare-data`, `host.prom` or `$S` (after `realpath -m` of both), refuse: exit 1 naming the mount, nothing removed;
       - **a symlinked top:** when `$PORTCULLIS_ROOT/hostcare-data` or `$S` is a symlink, the CLI unlinks the link itself (`rm -f -- <link>`, never `rm -r`, never its target) and says so: "<path> was a symlink to <target>: removed the link only, <target> was left as it is";
       - **otherwise:** `rm -r --one-file-system -- "$PORTCULLIS_ROOT/hostcare-data"` and `rm -r --one-file-system -- /var/lib/portcullis-hostcare` (GNU `rm -r` unlinks symlinks inside the tree and never follows them), and `rm -f -- "$PORTCULLIS_ROOT/monitoring/textfile/host.prom"`.
       This is plan 01's "the carrier removes a leftover" path. On a primary the only writer, the Hub, lost its bind in step 2, so there is no retry here. With `P` present this step is skipped;
    5. **(d) the gone-check:** `[ -e "$p" ] || [ -L "$p" ]` for `<root>/hostcare-data` and `$S` means still there: exit 1 naming it, before anything below is removed (also after a successful `hostcare disable` that left either);
    6. **(e)** only then remove the four unit files (`daemon-reload`), `/etc/portcullis-hostcare/config.json`, `/etc/portcullis-hostcare`, `/usr/local/lib/portcullis/hostcare`, `/usr/local/lib/portcullis` only when empty (nodeagent may live there on Kubernetes), and `$PORTCULLIS_ROOT/tmp/hostcare-install/` if present;
    7. a plain `runtime_export`: the directory is gone, so there is no overlay. The Hub was already recreated without it in step 2.

    Every removal is a literal path built from constants and `$PORTCULLIS_ROOT`, never from `config.json`. Then `ok "Host care is off; the package-manager configuration is as it was before enable"` (or the step 3 warning).

  - `host_disable_hub_only` (`./portcullis host disable --hub-only`, §21.15): step 2 on its own. It runs on a primary only, as the operator, with no root and no `sudo`. It does `runtime_export --hostcare-overlay off` and `rt_up_service hub`, and touches nothing else; it never adds the overlay. It is allowed only while host care is being turned off or is already off: no `portcullis-host.*` unit enabled or running (`systemctl is-enabled` / `is-active` on the four units, all readable as the operator). The off states are listed (U-round): `is-enabled` printing `disabled`, `static` (the `.service` units have no `[Install]` section), `masked`, or the unit not found; and `is-active` printing `inactive` or `failed`. Any other answer (`enabled`, `enabled-runtime`, `linked`, `alias`, `indirect`, `generated`, `transient`, `active`, `activating`, `deactivating`, `reloading`, an unreadable answer, …) counts as on. Otherwise it exits 1 with "host care is still on: run ./portcullis host disable (step 1 first)". With `--node` / `--all-nodes`, on a worker or on Kubernetes it exits 2.

    **Print mode** (sudo fails). The CLI changes nothing itself (S-round ruling) and never tests a root-only path as the operator (the state dir is `0700` root). It prints the steps in order, each marked with who runs it:
    - `# step 1 (root)`: the `systemctl disable --now` and `systemctl disable --runtime` of the four units;
    - `# step 2 (operator)`: `./portcullis host disable --hub-only`;
    - `# steps 3–6 (root)`: one root shell script (`sudo sh -eu <<'EOF' … EOF`, printed in full).

    The script decides the branch itself, in shell conditionals over `S` and `P`:
    - it starts with the "already off" test → `echo "host care is already off"; exit 0`;
    - `P` present (`[ -e "$P" ] || [ -L "$P" ]`) → for the binary and the config, each only if missing: install the staged copy from `$PORTCULLIS_ROOT/tmp/hostcare-install/` when one is there (a staged binary there is accepted, T-round), else `echo` "prior.json is kept; <what> is missing and nothing was staged: run ./portcullis host disable again as the operator" and `exit 1` with nothing changed. Then `hostcare disable`. A non-zero exit prints hostcare's stderr (for an invalid `prior.json`, the fix-by-hand message) and `exit 1`;
    - `P` absent and `S` present → only the warning, and the final exit 1 noted; the removal is the next block's;
    - `S` absent → nothing.

    Then, **only in the `P`-absent branches**, the leftover removal of the tree, `host.prom` and `S` with its guards (the mountinfo check, the symlink test, `rm -r --one-file-system`); then the gone-check (in every branch), and only then the step 6 removals. The binary and config the `P` branch may need are staged in `$PORTCULLIS_ROOT/tmp/hostcare-install/` (`0700`) whenever `/usr/local/lib/portcullis/hostcare` or `/etc/portcullis-hostcare/config.json` is missing; both paths are world-readable, so testing them as the operator is allowed. A missing one that could not be staged (the image build fails as the operator) is still printed: the script's own check then exits 1 if `P` turns out to be present. The CLI exits 1 after printing. Running `./portcullis host disable` again as root afterwards finishes or reports "already off".
  - `host_run`: `_host_root /usr/local/lib/portcullis/hostcare run`, passing its exit code through. 6 prints "a host care run is already going".
  - `host_reboot [--at window|now]` (default `window`): `_host_root <bin> request --kind reboot_window|reboot_now --actor "cli:$(id -un)"`, then `systemctl start --no-block portcullis-host.service`. User ruling 2026-12-28 (U1): a reboot asked here is never held by the 24 h limit (every other safety step still applies), and it counts as the last reboot, so a later automatic or Hub-requested one waits 24 h after it. Controller ruling P3 (2026-12-28): on a Kubernetes install host the reboot still needs nodeadm's maintenance grant, so nodeadm's host-care window and its once-per-24 h cap apply there (plan 05 Task 6); only hostcare's own 24 h limit is lifted. `help_host_reboot` says all three.
  - `host_clear_hold`: `_host_root <bin> clear-hold --actor "cli:$(id -un)"`.
  - `host_run`, `host_reboot` and `host_clear_hold` (not `host_disable`, which works from leftovers) refuse, exit 1 and print "host care is off (./portcullis host enable)" when `/etc/portcullis-hostcare/config.json` is missing.

- [ ] **Step 1: Write the failing tests:**
  - `host_disable_order_and_literal_paths` (I1: units stopped, the Hub recreated without the overlay, `hostcare disable`, the tree check, then the unit files / config / binary removed, in that order);
  - `host_disable_overlay_gone_before_tree` (I1(a): the stubbed `rt_up_service hub` runs with a `COMPOSE_FILE` lacking `docker-compose.hostcare*.yml` while `hostcare-data/hub` still exists, before the stubbed `hostcare disable`);
  - `host_disable_removes_hostcare_data_tree` (U3, §21.14: the stubbed `hostcare disable` removes it; no `hostcare-data/` afterwards, `running-ops.json` included; the next `runtime_export` adds no overlay);
  - `host_disable_no_prior_json_removes_leftover` (I1(c): a state dir without `prior.json` → `hostcare disable` not run, the CLI removes the tree, a symlink inside it unlinked and its target untouched, `/var/lib/portcullis-hostcare/` and `monitoring/textfile/host.prom` removed, the warning printed, exit 1, the config, binary and units gone);
  - `host_disable_rerun_after_interrupted_step6` (S-round: no state dir, the config and one unit file left → no warning, both removed, exit 0);
  - `host_disable_step1_disables_all_units` (all four units `disable --now`, `portcullis-host-boot.service` and the `.path` unit included);
  - `host_disable_already_off_without_engine` (a stub engine that fails every call → "already off" judged from disk, exit 0);
  - `host_disable_print_mode_never_tests_root_paths` (sudo fails; `/var/lib/portcullis-hostcare` is unreadable to the operator in the test root → the CLI makes no test of it and changes nothing: no Hub recreate, no file touched; the printed text has the step 1 (root), step 2 (operator: `host disable --hub-only`), steps 3–6 (root) markers in that order);
  - `host_disable_printed_script_branches` (the printed root script run with `sh` against three test roots: `P` present → the stubbed `hostcare disable` runs; `P` absent with `S` present → `S` removed and the warning, exit 1; an invalid `P` (the stub exits 1 with the fix-by-hand text) → that text and exit 1, nothing else removed);
  - `host_disable_prior_present_binary_missing_reinstalls` (R-round: `prior.json` present, binary missing → the stubbed build + install, then `hostcare disable` runs; no warning);
  - `host_disable_prior_present_config_missing_regenerates` (the config regenerated, then `hostcare disable`);
  - `host_disable_prior_present_cannot_restore_touches_nothing` (the stubbed build fails → exit 1; `prior.json`, the tree, the config, the units all still there);
  - `host_disable_invalid_prior_message` (the stub exits 1 with plan 01's fix-by-hand message for an invalid `prior.json` → it is passed through, exit 1, `prior.json` unchanged, nothing else removed);
  - `host_disable_warning_only_without_prior` (the warning only for a state dir without `prior.json`: never with `prior.json` present, never with no state dir);
  - `host_disable_already_off_checks_state_and_prom` (only `/var/lib/portcullis-hostcare/` left → not "already off", it is removed; only `host.prom` left → likewise; nothing left → "already off", exit 0);
  - `host_disable_refuses_mount_under_tree` (a stubbed `/proc/self/mountinfo` with a mount at `hostcare-data/hub` → exit 1 naming it, nothing removed);
  - `host_disable_symlinked_top_unlinks_link_only` (`hostcare-data` → a directory elsewhere: the link gone, the target and its files untouched, the message says so);
  - `host_disable_gone_check_sees_dangling_symlink` (a dangling `hostcare-data` symlink that a stub leaves behind → exit 1 before the final removals);
  - `host_disable_print_mode_order` (sudo fails → nothing changed by the CLI; printed: step 1 (root), step 2 (operator), steps 3–6 (root) with the guards and the gone-check before the removals, exit 1);
  - `host_disable_hub_only_entry` (`host disable --hub-only` as the operator, every unit disabled and inactive → only `runtime_export --hostcare-overlay off` and `rt_up_service hub`, no `sudo`, nothing removed; already off → the same, exit 0);
  - `host_disable_hub_only_refused_while_on` (the timer enabled, or the service active → exit 1 with the "still on" text, no Hub recreate);
  - `host_disable_hub_only_usage` (with `--node` / `--all-nodes` → exit 2; on a worker → exit 2; on Kubernetes → exit 2);
  - `host_disable_tree_left_fails_before_removals` (I1(d): the tree can't be removed → exit 1 naming it; the config, binary and unit files still there);
  - `host_disable_tree_left_after_success_not_removed` (T-round: `prior.json` present, the stubbed `hostcare disable` exits 0 but leaves `hostcare-data/` → the CLI removes nothing of it, the gone-check exits 1 naming it, config, binary and units kept);
  - `host_disable_dangling_prior_goes_to_hostcare` (T-round: `prior.json` a dangling symlink, or a directory → not absent: `hostcare disable` runs and its invalid-`prior.json` exit 1 is passed through; no leftover removal, no warning);
  - `host_disable_step3_removes_nothing` (T-round: `S` without `P` → step 3 only notes the warning; the tree, `host.prom` and `S` go in step 4, after the mount check; a mount under `S` → exit 1, nothing removed);
  - `host_disable_state_absent_removes_prom` (T-round: no `S`, a leftover `host.prom` → removed in step 4, no warning, exit 0);
  - `host_disable_printed_script_prior_unstaged_exits_1` (T-round: the printed script run against a root with `P` present and the binary missing, nothing in `tmp/hostcare-install/` → exit 1 with the "nothing was staged" text, nothing changed; with a staged binary there → installed, `hostcare disable` runs);
  - `host_disable_hub_only_static_not_enabled` (T-round: `systemctl is-enabled` says `static` for the two `.service` units, the timer and `.path` `disabled`, nothing active → allowed);
  - `host_disable_hub_only_off_states` (U-round, a table over the stubbed `systemctl`: `disabled` / `static` / `masked` / not found with `inactive` / `failed` → allowed; each of `enabled`, `enabled-runtime`, `linked`, `alias`, `indirect`, `generated`, `transient`, an unknown word, `active`, `activating`, `deactivating`, `reloading` → exit 1 "still on");
  - `host_disable_step1_clears_runtime_enablement` (U-round: the timer `enabled-runtime` → step 1 runs `systemctl disable --now` and `systemctl disable --runtime` of it; afterwards `is-enabled` says `disabled`, `--hub-only` is allowed and `runtime_export` adds no overlay);
  - `host_enable_units_before_hub` (contract 34a2cf4: `systemctl enable --now` of the timer before `rt_up_service hub`, whose `COMPOSE_FILE` has the overlay);
  - `host_disable_rerun_after_failure` (I1: a first run whose `hostcare disable` exits 1 leaves everything; after fixing the stub, a second run with the same leftovers finishes; a third run with no config and only a leftover unit file removes it; a run with nothing left → "already off", exit 0);
  - `host_reboot_help_names_rate_limit_rule` (U1; P3: the help also says a Kubernetes install host waits for nodeadm's window and 24 h cap);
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
    - `problems` lists every check of severity ≥ warning, plus postponed, hold, stale, outdated binary, moved checkout, and (U3) "hostcare-data/hub is missing, so the Hub can't reach host care: ./portcullis host enable again" when the config exists without the directory (text only).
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
  - `host_status_hostcare_data_missing` (U3);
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

### Task 7: The HA test VMs as host-care VMs (put back, guard)

User ruling 2026-12-27: no new VMs and no new IAM policy. The host-care VM e2e reuses the HA test VMs (`pc-ha-vm*`, Ubuntu 24.04), and must never leave them changed for the HA drills. Fedora is not run in CI (Task 9: manual release gate).

**Files:**
- Create: `.github/ci/hostcare-prior-check.sh`:
  - `snapshot <vm> <name>` and `compare <vm> <a> <b>`;
  - the snapshot holds sha256 / mode / owner of every file under `/etc/apt/apt.conf.d`, `/etc/apt/preferences.d`, `/etc/apt/sources.list.d`, `/etc/needrestart`, `/etc/systemd/system`, plus `/etc/portcullis-hostcare`, `/var/lib/portcullis-hostcare` and `/usr/local/lib/portcullis/hostcare`;
  - also the `systemctl is-enabled` / `is-active` words of `apt-daily.timer`, `apt-daily-upgrade.timer`, `unattended-upgrades.service` and `portcullis-host*`;
  - also `dpkg-query -W -f '${Package} ${Version}\n'` (every package and version, kernels included) and the running kernel (`uname -r`);
  - it writes into `~/e2e-hostcare/` on the VM.
- Modify `.github/ci/e2e-ha-vm-setup.sh`:
  - **`reset_one`**, before anything else: when `/var/lib/portcullis-hostcare/prior.json` exists, run `sudo /usr/local/lib/portcullis/hostcare disable` (the exact restore). Then fail the reset, naming the VM, if any host-care path above is still there. A leftover is never silently deleted: it would hide a broken restore.
  - **`access`**: refuse to start (exit 1) while any VM has `/var/lib/e2e-hostcare-dirty`, with the text "<vm> was changed by a host-care run that couldn't put it back: run e2e-ha-vm with vm_base=golden or reset it by hand". The marker lives outside `/var/lib/e2e-ha` so `reset` never removes it. A golden restore replaces the root volume, and so removes it.
- Test: `tests/test_ha_vm_keep.sh` (fake ssh): `reset_disables_hostcare_first`, `reset_fails_on_hostcare_leftover`, `access_refuses_hostcare_dirty`.

**Interfaces:**
- Produces `snapshot` / `compare` for Task 8, plus the marker contract: written by Task 8's put-back only, read by `access`.
- Planner's call: put back by an exact compare, plus the existing reset. The golden restore is used only as the fallback when the compare fails and a matching golden set exists, through the existing HA VM role (no new policy). Without a golden set the marker stays, and the HA job refuses until it is cleared by hand.

- [ ] **Step 1: Write the failing tests.** Run `bash tests/test_ha_vm_keep.sh`. Expected: the three new cases FAIL.
- [ ] **Step 2: Implement, then pass.** Run the same command, then `shellcheck -S warning .github/ci/*.sh`.
- [ ] **Step 3: Commit.** `git commit -m "ci(ha-vm): put host care back in the reset; refuse host-care-dirty VMs"`

### Task 8: The VM e2e — `e2e-hostcare-vm`

**Files:**
- Create:
  - `.github/ci/e2e-hostcare-vm.sh` (phases `freeze`, `install`, `run`, `putback`, `collect`, `exec <vm> <cmd>`);
  - `tests/e2e/hostcare/fixture-repo.sh`;
  - `tests/e2e/e2e_hostcare.py`.
- Modify:
  - `.github/workflows/ci.yml`, job `e2e-hostcare-vm`:
    - `if:` workflow_dispatch + `inputs.runner == 'builder'`, `runs-on` the builder;
    - **job concurrency group `e2e-ha-vm-test-vms`**, the HA job's own constant group, `cancel-in-progress: false`. One set of VMs, so host-care and HA runs queue behind each other. GitHub keeps one pending job per group, as for e2e-ha-vm;
    - `timeout-minutes: 150`;
    - `id-token: write` (only for the golden fallback);
    - the steps: access → reset vm1 vm2 → prep vm1 vm2 → snapshot → freeze → install → run → putback (`if: always()`) → collect (`if: always()`).
  - `tests/test_ci_concurrency.py`: both jobs evaluate to the same group.
  - `tests/e2e/scenarios.py`: the names, through the `check()` gate.
- Test: the job itself; `tests/test_e2e_scenarios.py` picks up the new names.

**Interfaces:**
- Consumes:
  - `e2e-ha-vm-setup.sh access|reset|prep` and its inventory. Only vm1 and vm2 are used, and vm3 / vm4 are not touched. vm1's `keep.json` is invalidated first (`keep-invalidate`), so a kept HA install is never reused after a host-care run.
  - The HA VM job's install shape for a single server: `testprovider` domains with fake DNS, Pebble as the ACME CA (`E2E_HA_VM_ACME_CA`), so no public DNS or Let's Encrypt is touched, and the CI override as in `e2e-ha-vm-setup.sh` `install`. vm1 runs a single Docker server; plan 04 joins vm2 as a Docker worker.
  - The `portcullis-hostcare` image built with `--build-arg HOSTCARE_TEST_BUILD=1`: the clock offset file only, and real reboots.
- Produces:
  - **The snapshot.** After `prep` (the HA prep's state, apt timers off included), `hostcare-prior-check.sh snapshot <vm> before` on vm1 and vm2.
  - **`freeze`**, so that host care can upgrade nothing real:
    1. download the kernel `.deb`s `hc_old_kernels` needs (`apt-get download`, into `~/e2e-hostcare/debs`);
    2. write `/etc/apt/preferences.d/90-e2e-hostcare`, which pins every configured Ubuntu archive site (from `ubuntu.sources`) at `-1`;
    3. add the fixture repo (`fixture-repo.sh`): a `file://` repo signed with a throwaway key (`signed-by`, this source only), whose Release says `Origin: Ubuntu`, `Suite: noble-security`, so the production drop-in's security pattern matches it unchanged;
    4. install `pc-hc-e2e` 1.0 from it; the repo offers 1.1.
    - Planner's call: a test-only fixture shaped like the security pocket, instead of a test hook in the binary. The production Origins-Pattern is exercised as shipped, and the only package host care can upgrade is `pc-hc-e2e`.
  - **`install`:** `./portcullis init --runtime docker` on vm1, then a healthy `./portcullis status`.
  - **`putback`** (always), on vm1 and vm2:
    1. `./portcullis host disable` (or `hostcare disable` directly when the CLI is gone);
    2. purge `pc-hc-e2e`, then remove the fixture source, its key and the pin;
    3. purge every kernel package not in `before`;
    4. reboot when the running kernel differs from `before`;
    5. `./portcullis down -v`, then `e2e-ha-vm-setup.sh reset` for vm1 and vm2;
    6. `hostcare-prior-check.sh compare <vm> before final`.
    - Identical: done.
    - Different: the diff goes in the job summary, the job fails, and the golden fallback runs (`e2e-ha-vm-golden.sh restore`, when a matching set exists). With no set, the VM gets `/var/lib/e2e-hostcare-dirty`.
  - **Scenarios** in `e2e_hostcare.py`, each `check("<name>: …", fn)`:
    - `hc_enable_restore`:
      1. before enable (U3): no `hostcare-data/` under the install, and the Hub container has no mount whose destination starts `/project/hostcare-data` (`docker inspect`); then `./portcullis host enable` (the VMs' `ubuntu` user already has passwordless sudo);
      2. assert the four units, the binary `0755 0:0`, `status.json` present, the Hub's rw mount of `hostcare-data/hub` and a fresh `running-ops.json` within 90 s, `./portcullis status` shows the Host block and exits 0;
      3. `host enable --mode B` again → seq + 1;
      4. a run upgrades `pc-hc-e2e` to 1.1, and nothing else changes in `dpkg-query -W`; `status.json`'s `held` lists the runtime packages (docker-ce, containerd.io);
      5. `host disable` → `hostcare-prior-check.sh compare vm1 frozen after_disable` (`frozen` = a snapshot taken right after `freeze`, with the `pc-hc-e2e` line ignored) reports identical files (sha256, mode, owner), the same `systemctl is-enabled` / `is-active` words, and the same package set;
      6. the four paths are gone, and so is `hostcare-data/` (U3); the Hub has no host-care mount again and is healthy.
    - `hc_cli_reboot_unlimited` (U1), right after `hc_reboot_window` (whose reboot was < 24 h ago): `./portcullis host reboot --at now` → the boot id changes within 15 min although the last reboot was < 24 h ago, a backup was taken first, `reboot.last.result` `healthy`. Then a `request.json` written as the Hub's uid (a `reboot_now` file request) → `postponed.reason` `rate_limited`, `reboot.request.state` `accepted`, no reboot within 10 min; the request file is then removed.
    - `hc_reboot_window`:
      1. enable mode C, grace 1, a window starting at the VM's local time + 2 min for 60 min;
      2. touch `/var/run/reboot-required` (the running kernel stays the same);
      3. set the clock offset file to grace + 24 h;
      4. wait for the run (start `portcullis-host.service`);
      5. assert a new backup in `backups/`, the boot id changed within 15 min, after boot `reboot.last.result` `healthy`, no hold, `./portcullis status` exit 0.
    - `hc_backup_failed_postponed`: make the backup fail (`chmod 000` on `backups/`; the operator's backup then fails) → status `postponed.reason` `backup_failed`, no reboot (boot id unchanged after 10 min), `PortcullisHostRebootPostponed`'s metric line in `monitoring/textfile/host.prom`; then restore the mode.
    - `hc_ops_running_postponed`: write a `running-ops.json` with one op (as the Hub's uid via `ct_own`) → `operation_running`; a `written_at` 11 min old (§21.5 judges `written_at`, not the mtime) → `ops_file_stale`. The Hub is stopped for this scenario (`rt_stop hub`, started again after), or it would overwrite the file within 60 s.
    - `hc_boot_hold`: before the reboot, a CI override (`docker-compose.override.yml` on that VM only) sets the Hub's `restart: "no"`. After the boot the Hub isn't running and `./portcullis status` exits 1. Assert `reboot.last.result` `unhealthy`, the hold set, the next window not rebooting, and `host clear-hold` clearing it; then remove the override and `./portcullis up`.
    - `hc_old_kernels`: `dpkg -i` 3 kernel packages older than the running one (the `.deb`s `freeze` downloaded) → after a run, only the keep set is installed; `putback` purges what is left of them.
    - Plan 03 adds `hc_hub_settings` and `hc_hub_reboot_request` to this file when the Hub section lands. They drive the Hub API with the admin's session as the other e2e jobs do.
  - **`collect`:** `journalctl -u portcullis-host*`, `status.json`, `host.prom`, the prior-check reports. Never `.env` or `secrets/`.

- [ ] **Step 1: Write the scenarios and the scripts.** Start with `hc_enable_restore` only.

Run: `gh workflow run ci.yml --ref feat/host-care-cli -f runner=builder -f jobs=e2e-hostcare-vm -f scenarios=hc_enable_restore`
Expected: green, and `putback`'s compare reports identical on vm1 and vm2.

- [ ] **Step 2: Add the remaining scenarios one by one, each run alone first** (`-f scenarios=<name>`). Expected: each green, and `putback` identical.
- [ ] **Step 3: A full run, then prove the HA VMs are unharmed.**
  - Run the full set. Expected: green, and `putback` identical.
  - Then `gh workflow run ci.yml --ref feat/host-care-cli -f runner=builder -f jobs=e2e-ha-vm -f vm_base=fresh`. Expected: green, as on main.
- [ ] **Step 4: Commit** — `git commit -m "test(e2e): host care on the HA test VMs (Ubuntu 24.04, Docker), put back exactly"`

### Task 9: Docs pointers in core, CLAUDE.md, CHANGELOG

**Files:**
- Modify: `CLAUDE.md`:
  - an "Admin CLI" bullet for `./portcullis host …` (root through sudo, the units run the root-owned binary, `hostcare-data/` and the Hub's `docker-compose.hostcare*.yml` overlay only while on, a CLI reboot never rate-limited by hostcare (on a Kubernetes install host it still waits for nodeadm's grant, P3), status never fails for host care);
  - a "Testing" bullet for `e2e-hostcare-vm`: the HA test VMs, the shared group `e2e-ha-vm-test-vms`, freeze / putback, and the dirty marker;
  - **the release gate** (the "Release gate (until a CI runner with SELinux exists)" bullet under Deployment) gains host care on Fedora with SELinux enforcing and rootless Podman:
    - `./portcullis host enable` then `disable`, with `hostcare-prior-check.sh`-equivalent before/after lists (`rpm -qa`, the dnf5 automatic file, unit states), identical;
    - a window reboot whose backup runs through `runuser` as the operator;
    - post-boot `healthy` after the user manager comes up;
    - the hold after a forced unhealthy boot, and `clear-hold`;
    - `hc_old_kernels`' keep set with `kernel-core`;
    - user ruling 2026-12-27: no Fedora run in CI;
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
  - The runtime-package hold: plan 01 Task 7 (blacklist / excludepkgs), shown in the Host block (Task 5) and covered on the VMs by the held-package check in `hc_enable_restore` (`held` lists docker-ce / containerd.io).
  - The backup gate with rootless Podman `runuser`: plan 01 Task 12 (unit tests), then the manual Fedora release gate (Task 9). On Docker it is proven by `hc_reboot_window` and `hc_backup_failed_postponed`.
  - `status` integration: Task 5. Textfile and alerts: plan 01 Task 12 and Task 6. `worker_role_guard`: Task 1. e2e: Task 8 on Ubuntu 24.04 (the HA VMs). The dnf family is covered by plan 01's fixture tests and the manual Fedora gate.
- **Planner's calls in this plan:**
  - the root steps go via `sudo -n` / tty `sudo`, else printed (the `kube_check_timer_install` pattern, matching the spec's "install directly … otherwise print");
  - `hostcare-data/` exists only while host care is on, and the Hub's bind is an overlay added only then (user ruling 2026-12-28, U3, replacing the earlier call that kept it while off; Tasks 2–4);
  - the install staging for print mode lives in `$PORTCULLIS_ROOT/tmp/hostcare-install/`, not under `hostcare-data/` (U3);
  - the overlay's "on" test is the directory plus an enabled `portcullis-host.timer` (controller ruling, T-round: a plain `up` after `--hub-only` stays overlay-free; `enable` enables the units before it recreates the Hub), so `host disable` first recreates the Hub with the overlay forced off (`runtime_export --hostcare-overlay off`, an argument; no environment or `.env` value can do it), then has `hostcare disable` remove the tree (§21.14), removes a leftover itself only when `prior.json` is absent, and only then removes the config, binary and units (controller ruling I1); print mode never leaves a tree without a config (U3); the Hub never creates the directory, so its writes after the recreate just fail;
  - the request `.path` unit;
  - host-care findings never change `./portcullis status`'s exit code;
  - the HA test VMs are put back by an exact compare plus the existing reset, with the golden restore as the fallback, else a dirty marker (user ruling: reuse the HA VMs, never leave them changed);
  - a `file://` fixture repo shaped like the security pocket, and every real archive pinned at -1 for the run;
  - the hold scenario made unhealthy through a CI override.
