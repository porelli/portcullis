# Host care — 00 Contract Implementation Plan

> **Historical.** The published contract §21 (docs repo) supersedes this plan's pre-U text (`op_lock`, `nodes_off`, `cluster on`, `host.node_enabled` and the rest); read §21, not this body.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix every interface the host-care plans share (files, schemas, bounds, owners, modes, agent and nodeadm routes, metrics, alerts, CLI signatures, the `hostcare` binary's CLI) as contract §21 in the docs repo, with shared vector files byte-copied into core and the Hub.

**Architecture:** One new section, §21 "Host care", in `docs/guides/integration-contracts.md`, plus amendments to §17.4, §17.7, §20.2 and §20.3. One vector file per document type lives in core at `hostcare/testdata/contract/`. It is byte-copied to the Hub's `internal/hostcare/testdata/contract/` and to core's `nodeadm/testdata/hostcare/`. CI compares the copies the way the vpn.json and link.json vectors are compared.

**Tech Stack:** Markdown (Zensical, `zensical build --strict`), JSON vector files, bash CI steps.

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` (approved 2026-12-27). Read all of it, "Main's calls on the builder check" included. Every other host-care plan (`2026-12-27-host-care-0[1-6]-*.md`) consumes this one, and the README is `2026-12-27-host-care-README.md`.

## Global Constraints

- **Opt-in, and off means off.** With host care off, Portcullis behaves exactly as today. No check fails and no warning appears, apart from one neutral line "host care is off" with how to enable it. After `disable`, no unit, file or package config is left behind.
- **No surprise reboot.** Every automatic reboot is announced on the Hub at least 24 h ahead (mode A from when the window is set, mode C from the grace start), and the deadline is shown.
- **No reboot that can lose data.** A failed pre-reboot backup, or a running Portcullis operation, postpones to the next window and alerts.
- **No container gets host root.** The Hub, the worker agent and nodeadm can only write bounded settings, one reboot request and the running-operations list. `hostcare` validates each of them again and never runs anything named in them.
- **No boot loop.** Unhealthy after a host-care reboot means a hold: no more automatic reboots until an admin clears it on the host.
- **No noise.** Repeats are grouped. Notes never email.
- **Supported hosts:** Debian 12/13, Ubuntu 24.04/26.04, the two current Fedora releases, RHEL-family 9/10. Anything else: `enable` refuses and installs nothing.
- **Standing rules:** fail closed; secrets never on argv, in logs, audit, errors or CI; no back-compat; the test server always runs with ACME_STAGING=true; never test with outbound port 25.

## Review Focus

- **Clock skew between writer and host.** A Hub clock 6 min ahead must not make a stale running-operations file look fresh. The contract bounds future timestamps (+5 min). The `running_ops` vectors carry a future case, refused as stale.
- **A settings file with a valid shape but an old `seq`.** For example, a restored Hub writes seq 3 after the host has applied seq 7. The host must keep the newer settings and report the refusal. The `settings` vectors include `seq_not_newer` as a host-side case.
- **A window shorter than the timer period.** A 30-minute window could fall between two hourly runs. The contract floors the duration at 60 min. The vectors refuse 59.
- **A status document near 64 KiB on Kubernetes.** nodeadm's body cap is 64 KiB. The contract caps the status at 64 KiB everywhere, with kernel groups ≤ 50 and samples ≤ 200 characters. The vectors carry a 65 537-byte status, refused.
- **DST transitions in the server's time zone.** A window at 02:30 on a spring-forward day does not exist. The contract says such a window starts at the first valid minute after it. The `window` vectors carry Europe/Berlin 2027-03-28 02:30.

---

## File structure

| File | Repo | Responsibility |
|------|------|----------------|
| `docs/guides/integration-contracts.md` | docs | New §21, plus row and paragraph additions to §17.4, §17.7, §20.2 and §20.3 |
| `hostcare/testdata/contract/settings_vectors.json` | core | Settings documents: valid ones, each refusal, host-side seq rules |
| `hostcare/testdata/contract/request_vectors.json` | core | Request documents |
| `hostcare/testdata/contract/running_ops_vectors.json` | core | Running-operations documents, with freshness at a fixed clock |
| `hostcare/testdata/contract/status_vectors.json` | core | Status documents: a full valid one, the size cap, each enum |
| `hostcare/testdata/contract/window_vectors.json` | core | Window → next start/end at fixed clocks and time zones |
| `hostcare/testdata/contract/nodeadm_vectors.json` | core | nodeadm host-care routes: request → answer pairs |
| `hostcare/testdata/contract/metrics_golden.prom` | core | §21.10's families rendered from the full status vector, without a `server` label (each renderer adds its own); hostcare, the agent and nodeadm must produce exactly these bytes |
| `hostcare/testdata/contract/README.md` | core | One paragraph: "fixed expectations; a change is a reviewed contract change; byte copies in the Hub and nodeadm" |
| `internal/hostcare/testdata/contract/*.json` | Hub | Byte copies |
| `nodeadm/testdata/hostcare/*` | core | Byte copies of the `settings`, `request`, `running_ops`, `status` and `nodeadm` vectors and `metrics_golden.prom` |
| `.github/ci/hostcare-vectors-match.sh` | core | Compares core ↔ nodeadm copies always, and core ↔ the same-named Hub branch, else Hub main |
| `.github/workflows/ci.yml` | core | unit-tests step "Shared host-care vectors match the Hub and nodeadm" |

---

## The contract text (§21, to add to the docs repo verbatim, then edit for the docs' writing rules only)

The text below is the deliverable of Task 1. Implementers of plans 01–06 read it as the interface. Section numbers are final.

### §21 Host care — NEW (host care)

Opt-in, per server. Spec `portcullis` `docs/superpowers/specs/2026-12-27-host-care-design.md`. One one-shot root binary, **`hostcare`** (core `hostcare/`), does every check, fix and reboot decision. It is never a daemon and never talks to the network. Three carriers install it, start it and move its files:

| Carrier (`carrier`) | Installed by | Runs it | Files in (written by a non-root writer) | Status out |
|---|---|---|---|---|
| `primary` (a single server, or a primary with workers) | `./portcullis host enable` | `portcullis-host.timer` → `portcullis-host.service` (`ExecStart=/usr/local/lib/portcullis/hostcare run`: the root-owned copy, never the operator's checkout) | `<root>/hostcare-data/hub/` (the Hub) | `<root>/hostcare-data/host/status.json`, `<root>/monitoring/textfile/host.prom` |
| `worker` | `./portcullis host enable` on the worker | the same units | `<root>/worker-data/hostcare/` (the worker agent, from the Hub, §17.4) | `<root>/worker-data/hostcare/status.json` (the agent reads it, §17.4) |
| `kubernetes` | `nodeadm/join.sh`, nodeagent's upgrade, `kube_first_nodeagent` on the install host | `nodeagent` (hourly, and on a request) | `/var/lib/portcullis/nodeagent/hostcare/` (nodeagent, from nodeadm, §20.2) | the same directory (nodeagent posts it to nodeadm) |

`<root>` is `PORTCULLIS_ROOT` of the server's checkout.

#### 21.1 Host files

Every path is absolute. Every file `hostcare` writes is written to a temporary name in the same directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode set before the rename), fsynced, then renamed. All of this goes through a directory file descriptor opened component by component from `/` with `O_NOFOLLOW|O_DIRECTORY` (`openat` semantics), so a symlink anywhere in the path refuses the write.

| Path | Owner : group, mode | Written by | Read by |
|---|---|---|---|
| `/usr/local/lib/portcullis/hostcare` | `0:0` `0755` | the carrier's installer | systemd, nodeagent |
| `/etc/portcullis-hostcare/config.json` (§21.2) | `0:0` `0644`, dir `0755` | the carrier's installer | `hostcare` |
| `/var/lib/portcullis-hostcare/` | `0:0` `0700` | `hostcare` | `hostcare` only |
| `…/state.json` (§21.8) | `0:0` `0600` | `hostcare` | `hostcare` |
| `…/prior.json` (§21.9) | `0:0` `0600` | `hostcare enable` | `hostcare disable` |
| `/run/portcullis-hostcare.lock` | `0:0` `0600` | `hostcare` (flock, one run at a time) | — |
| `<in>/settings.json` (§21.3) | the writer, `0640` | Hub / agent / nodeagent | `hostcare` |
| `<in>/request.json` (§21.4) | the writer, `0640` | Hub / agent / nodeagent | `hostcare` |
| `<in>/running-ops.json` (§21.5) | the writer, `0640` | Hub / agent / nodeagent | `hostcare` |
| `<in>/maintenance.json` (§21.7, kubernetes only) | `0:0` `0600` | nodeagent | `hostcare` |
| `<out>/status.json` (§21.6) | `0:0` `0644` | `hostcare` | Hub, agent, nodeagent, `./portcullis` |
| `<root>/monitoring/textfile/host.prom` (§21.10, primary only) | `0:0` `0644` | `hostcare` | the textfile exporter, the Hub |

`<in>` and `<out>`:
- **primary:** `<in>` = `<root>/hostcare-data/hub` (dir owned by the Hub's host uid and gid, `0750`; made by `stack_prepare` with `ct_own 10001:10001`, also while host care is off). `<out>` = `<root>/hostcare-data/host` (`0755`; made operator-owned by `stack_prepare`, chowned `0:0` by `enable`, back to the operator by `disable`).
- **worker:** `<in>` = `<out>` = `<root>/worker-data/hostcare` (`0750`, `10008:10001`; made by `./portcullis host enable` on the worker, removed by `disable`).
- **kubernetes:** `<in>` = `<out>` = `/var/lib/portcullis/nodeagent/hostcare` (`0:0` `0700`; made by nodeagent when the cluster setting turns host care on for the node, emptied by `hostcare disable`).

**Reading an input file.** `hostcare` opens it relative to the `<in>` directory descriptor with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`. Then `fstat`. It accepts the file only when:
- it is a regular file;
- its owner uid is `config.writer_uid`;
- it has no group or other write bit;
- its size is at most the document's cap.

Then it decodes strictly: unknown, duplicate, missing or null keys and trailing data are refused. A refused file is treated as missing.

**Status is world-readable** (`0644`) because it carries nothing secret by construction:
- no environment, no tokens, no package-manager output;
- kernel samples redacted (§21.6 `kernel`).

#### 21.2 `config.json` (installer → hostcare)

```json
{"v": 1, "carrier": "primary", "server": "primary",
 "holds_core": true,
 "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
 "textfile_dir": "/srv/portcullis/monitoring/textfile",
 "writer_uid": 10001,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "runtime_dir": "/run/user/1000"},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock",
 "runtime": "docker"}
```

| Key | Rule |
|---|---|
| `v` | `1` |
| `carrier` | `primary` \| `worker` \| `kubernetes` |
| `server` | primary: `"primary"`; worker: the Hub's server id (`^[a-z][a-z0-9-]{0,30}$`, no trailing `-`, never `primary`); kubernetes: the node name (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`) |
| `holds_core` | `true` for a primary, `false` for a worker, and on kubernetes `true` only on the install host (written by `./portcullis host enable` there) |
| `in_dir`, `out_dir` | absolute, clean, no `..`, ≤ 256 bytes |
| `textfile_dir` | primary: absolute; otherwise `null` |
| `writer_uid` | the host uid that owns input files: primary = `ct_host_id 10001`, worker = `ct_host_id 10008`, kubernetes = `0` |
| `operator` | required when `holds_core` or `lock_file` is set, else `null`. `runtime_dir` is `null` except under rootless Podman. `user` matches `^[a-z_][a-z0-9_-]{0,31}$`. `uid` and `gid` are ≥ 1 |
| `checkout` | required when `holds_core`, else `null`. It is the operator's checkout: `hostcare` runs `./portcullis` there **only as the operator** (`runuser`), never as root |
| `lock_file` | primary and worker: `<root>/.portcullis.lock`; kubernetes install host: the same; other nodes: `null` |
| `runtime` | `docker` \| `podman` \| `kubernetes` |

Size ≤ 8 KiB. An unreadable or invalid config means `hostcare` exits 5 and does nothing.

#### 21.3 Settings (writer → hostcare)

```json
{"v": 1, "seq": 7, "mode": "C",
 "window": {"days": ["sun"], "start": "03:00", "minutes": 120},
 "grace_days": 14, "updates": "security",
 "written_at": "2026-12-27T10:00:00Z", "actor": "alice"}
```

| Key | Rule |
|---|---|
| `v` | `1` |
| `seq` | integer 1 … 2^53 − 1 |
| `mode` | `"A"` (reboot in the window) \| `"B"` (never on its own, remind) \| `"C"` (remind, then reboot in the first window after the grace period) |
| `window.days` | 1–7 unique values of `mon tue wed thu fri sat sun`, any order (the host sorts them) |
| `window.start` | `HH:MM`, 00:00–23:59, in the server's time zone (§21.11) |
| `window.minutes` | integer 60–360 |
| `grace_days` | integer 1–90 |
| `updates` | `"security"` \| `"all"` |
| `written_at` | RFC 3339 UTC (`Z`), seconds precision |
| `actor` | the LLDAP username of the admin, or `"cli:<operator user>"` for the CLI; ≤ 64 bytes, `^[a-z0-9._-]+$` or `^cli:[a-z_][a-z0-9_-]{0,31}$` |

**Defaults** (the CLI's `enable` without options; also what the Hub's form starts from): mode `C`, window `["sun"]` `03:00` `120`, grace `14`, updates `security`. Cap: 4 KiB.

**Host-side rules:**
- **Newer `seq` only.** A valid file whose `seq` is greater than the last applied `seq` becomes the last good settings, stored in `state.json`.
- **Not newer.** A valid file whose `seq` is ≤ the last applied one, but whose content differs from the stored settings, is reported as `settings.refused` `{seq, why: "seq_not_newer"}` and not applied.
- **Invalid.** Kept last good settings, and `settings.refused` gets the reason.
- **Never any valid settings** (`settings.source` `none`): report only. No reboot, no runtime-package install, no fixes. Distro automatic updates stay as `enable` configured them, security-only.
- **`enable` writes the initial settings itself**, with source `cli` and seq = last applied + 1. A Hub writing later uses the status's `settings.seq` + 1.

#### 21.4 Reboot request (writer → hostcare)

```json
{"v": 1, "id": "3f9a0c1d2e4b5a69", "kind": "reboot_now", "at": "2026-12-27T10:05:00Z", "actor": "alice"}
```

| Key | Rule |
|---|---|
| `id` | 16 lowercase hex characters |
| `kind` | `reboot_now` \| `reboot_window` |
| `at` | RFC 3339 UTC; refused if more than 5 min in the future of the host clock |
| `actor` | as in §21.3 |

Cap: 1 KiB. The file holds one request, and a new one replaces it. `hostcare` acts once per `id`: `state.json` keeps the last 32 ids.

- **`reboot_now`** stays valid for 6 h after `at`.
- **`reboot_window`** stays valid until the end of the first window that starts after `at`.

A requested reboot needs no 24 h announcement. Every other safety step still applies: §21.12 steps 2–5, and the hold. Until it runs, expires or is refused, the status's `reboot.request` says which. A request also performs held runtime-package upgrades (§21.12). In mode B, a request is the only way to reboot.

#### 21.5 Running operations (writer → hostcare)

```json
{"v": 1, "written_at": "2026-12-27T10:00:30Z",
 "ops": [{"op_id": "a1b2c3d4e5f60718", "op": "backup", "key": "grafana-team-a", "started_at": "2026-12-27T09:58:00Z"}]}
```

| Key | Rule |
|---|---|
| `written_at` | RFC 3339 UTC |
| `ops` | 0–256 entries |
| `op_id` | 16 lowercase hex |
| `op` | `^[a-z][a-z0-9_]{0,31}$` |
| `key` | the Hub's op key (`validOpKey`: an instance id, `_server.<id>`, `_folder.<id>`, `_doctor`, `_mail`, `_updates`, `_usage`, a domain key), or `_nodeadm` (nodeagent only, below); ≤ 128 bytes, printable ASCII without spaces |
| `started_at` | RFC 3339 UTC |

Cap: 64 KiB.

**Which ops each writer lists:**
- **The Hub** writes every op record with `Running == true`, every 60 s and on every change, to `hostcare-data/hub/running-ops.json`.
- **The Hub → a worker's agent** (§17.4): the running ops of that worker's instances, plus its `_server.<id>` op.
- **The Hub → nodeadm** (§20.2): every running op.

**Running** means any of:
- `ops` is not empty;
- the file is missing, unreadable or invalid;
- `written_at` is older than 10 min or more than 5 min ahead of the host clock;
- the operator's CLI lock (`config.lock_file`) is held (`flock(LOCK_EX|LOCK_NB)` fails);
- on kubernetes, nodeadm's `op_lock` (§20.2). nodeagent writes it into the running-ops file as one extra op, `{"op_id": "0000000000000000", "op": "nodeadm_lock", "key": "_nodeadm", "started_at": <now>}`, and `hostcare` reports that op as `nodeadm_busy`.
- on kubernetes, a `null` `running_ops` in nodeadm's answer: nodeagent then leaves the file unchanged, so it goes stale.

While running, every reboot and runtime-package install is postponed (§21.12).

#### 21.6 Status (hostcare → readers)

Cap: **64 KiB** (all carriers; nodeadm's body cap). Pretty-printing is not used. Keys are always present: an absent value is `null`, never missing. Times are RFC 3339 UTC.

```json
{"v": 1, "server": "primary", "carrier": "primary", "written_at": "…", "version": "0.1.0",
 "tz": "Europe/Rome", "boot_id": "<32 hex>", "uptime_seconds": 24105600,
 "os": {"id": "debian", "version_id": "13", "pretty_name": "Debian GNU/Linux 13 (trixie)",
        "family": "debian", "eol_date": "2030-06-30", "eol_state": "supported", "next_step": null},
 "settings": {"source": "hub", "seq": 7, "effective": {<the settings keys mode, window, grace_days, updates>}, "refused": null},
 "updates": {"tool": "unattended-upgrades", "security_pending": 2, "other_pending": 11,
             "held": [{"name": "docker-ce", "candidate": "5:29.1.3-1~debian.13~trixie"}],
             "checked_at": "…", "auto_last_run_at": "…", "auto_last_result": "ok"},
 "reboot": {"required": true, "since": "…", "reasons": ["kernel", "reboot_required_file"],
            "running_kernel": "6.12.74-amd64", "newest_kernel": "7.2.12-amd64", "services": [],
            "window_next": {"start": "…", "end": "…"},
            "scheduled": {"at": "…", "kind": "auto", "announced_at": "…", "sign_in_down": true},
            "postponed": null, "hold": null, "last": null, "request": null},
 "checks": [{"id": "disk_root", "severity": "ok", "text": "42 % free", "value": 0.42}, …],
 "kernel": {"groups": [{"id": "9e1f…", "category": "io_error", "subject": "nvme0n1", "container_id": null,
                        "severity": "warning", "count": 12, "first_at": "…", "last_at": "…",
                        "sample": "I/O error, dev nvme0n1, sector … op 0x0:(READ)"}],
            "dropped": 0, "since": "…"},
 "fixes": [{"id": "old_kernels", "at": "…", "result": "ok", "detail": "removed 27 kernels", "freed_bytes": 3221225472},
           {"id": "package_cache", "at": "…", "result": "ok", "detail": null, "freed_bytes": 104857600}],
 "maintenance": null}
```

**Enums and bounds:**

| Field | Values |
|---|---|
| `os.family` | `debian` \| `ubuntu` \| `fedora` \| `rhel` |
| `os.eol_state` | `supported` \| `soon` (≤ 90 days left) \| `past` \| `unknown` |
| `os.next_step` | ≤ 200 characters, e.g. "Upgrade to Debian 14 (not done by host care)"; `null` while `supported` |
| `settings.source` | `hub` \| `cli` \| `nodeadm` \| `none` |
| `settings.refused` | `null` \| `{"seq": n\|null, "why": "invalid" \| "seq_not_newer" \| "unreadable" \| "owner" \| "too_large"}` |
| `updates.tool` | `unattended-upgrades` \| `dnf-automatic` |
| `updates.auto_last_result` | `ok` \| `failed` \| `unknown` |
| `updates.held` | ≤ 32 entries; `name` ≤ 64, `candidate` ≤ 128 |
| `reboot.reasons` | subset, in this order: `kernel` (running ≠ newest installed), `reboot_required_file` (`/var/run/reboot-required`), `needs_restarting` (`dnf needs-restarting -r` exit 1), `services` (needrestart lists services), `runtime_packages` (held runtime packages pending) |
| `reboot.services` | ≤ 16 unit names, each ≤ 128 |
| `reboot.scheduled.kind` | `auto` \| `requested` |
| `reboot.postponed` | `null` \| `{"at", "until": <next window start>\|null, "reason", "text" ≤ 200}`; `reason` ∈ `operation_running`, `ops_file_stale`, `cli_lock_held`, `nodeadm_busy`, `backup_failed`, `window_ended`, `maintenance_refused`, `rate_limited`, `runtime_install_failed` |
| `reboot.hold` | `null` \| `{"since", "why" ≤ 200}` |
| `reboot.last` | `null` \| `{"at", "by": "hostcare" \| "other", "result": "pending" \| "healthy" \| "unhealthy", "detail" ≤ 200}` |
| `reboot.request` | `null` \| `{"id", "kind", "state": "accepted" \| "done" \| "refused" \| "expired", "text" ≤ 200}` |
| `checks[]` | exactly these ids, each once, in this order: `run`, `disk_root`, `disk_data`, `boot_space`, `time_sync`, `failed_units`, `os_eol`, `reboot_pending`, `updates_tool`; `severity` ∈ `ok` `note` `warning` `critical`; `text` ≤ 200; `value` number or `null` |
| `kernel.groups` | ≤ 50 (newest `last_at` kept; the count of dropped groups in `dropped`); `category` ∈ `io_error` `fs_readonly` `oom_kill` `machine_check` `segfault`; `subject` ≤ 64; `container_id` 64 hex or `null`; `sample` ≤ 200 characters, printable ASCII only, every hex run of 8+ digits (with or without `0x`) replaced by `…` (no kernel addresses) |
| `fixes[]` | at most one entry per id `old_kernels`, `package_cache`; `result` ∈ `ok` `failed` `skipped` |
| `maintenance` | kubernetes only, else `null`: `{"state": "none" \| "wanted" \| "granted" \| "refused", "until": …\|null, "why" ≤ 200\|null}` |

**Check thresholds** (the doctor's `server_disk_low` and `PortcullisServerDiskLow` use 10 %, so this reuses them):

| Check | ok | note | warning | critical |
|---|---|---|---|---|
| `disk_root` (`/`), `disk_data` (the engine's data root, or `/var/lib/rancher` on kubernetes; `value` = free ratio) | ≥ 10 % free | — | < 10 % free | < 3 % free |
| `boot_space` (`/boot` when it is its own filesystem, else the same as `disk_root`) | ≥ 20 % free and ≥ 100 MiB | — | — | < 20 % or < 100 MiB |
| `time_sync` (the same logic as `status_clock_synced`: `timedatectl` NTPSynchronized, else chrony offset < 5 s) | synced | unknown | not synced | — |
| `failed_units` (`systemctl --failed`; `value` = count; `text` names ≤ 5) | 0 | — | ≥ 1 | — |
| `os_eol` | supported | soon | — | past |
| `reboot_pending` | not required | required, within grace or mode A/C scheduled | mode B and pending longer than the grace period | — |
| `updates_tool` | the automatic-update unit ran in the last 48 h without failing | — | it failed, or didn't run for 48 h | — |
| `run` | the run finished | — | a step failed (`text` names it) | — |

**Kernel groups.** One group per `(category, subject, container_id)`. Each group gets `id` = the first 16 hex of sha256 of `category ‖ 0x00 ‖ subject ‖ 0x00 ‖ container_id or ""`. A group is kept 30 days after its `last_at`.

**Severity per category:**

| Category | Severity |
|---|---|
| `fs_readonly` | critical |
| `machine_check` | critical |
| `io_error` | warning |
| `oom_kill` | warning |
| `segfault` | note at 1–4 in 24 h for the same process, warning at ≥ 5 |

#### 21.7 Maintenance file (kubernetes only, nodeagent → hostcare)

```json
{"v": 1, "state": "granted", "until": "2026-12-27T12:00:00Z", "why": null, "at": "2026-12-27T10:00:00Z", "solo": false}
```

| Key | Rule |
|---|---|
| `state` | `granted` \| `refused` |
| `until` | RFC 3339 UTC when granted, else `null` |
| `why` | `null` when granted; otherwise ≤ 200 characters, nodeadm's refusal text |
| `at` | when nodeagent got the answer; a file older than 10 min is ignored |
| `solo` | `true` on a single-node cluster (no drain; sign-in is down during the reboot) |

Cap: 1 KiB. It is written by nodeagent only, `0:0` `0600`, so `writer_uid` 0.

#### 21.8 `state.json` (hostcare's own)

The format is internal to `hostcare` (`hostcare/src/state.rs`). It must not exceed 1 MiB: groups past the cap are dropped oldest first. It holds:
- the last applied settings and their source and seq;
- the kernel journal cursor;
- the kernel groups (30-day history);
- the first time each reboot reason was seen;
- the announcement (`announced_at`, `scheduled_at`);
- the last 32 request ids;
- the reboot marker `{boot_id_before, at, kind}`;
- the hold;
- the time of the last automatic reboot (at most one automatic reboot per 24 h, §21.12).

#### 21.9 `prior.json` (enable → disable)

```json
{"v": 1, "taken_at": "…", "family": "debian",
 "files": [{"path": "/etc/apt/apt.conf.d/52portcullis-hostcare", "existed": false},
           {"path": "/etc/dnf/automatic.conf", "existed": true, "mode": 420, "uid": 0, "gid": 0,
            "sha256": "<hex>", "content_b64": "<base64, ≤ 64 KiB decoded>"}],
 "units": [{"name": "apt-daily-upgrade.timer", "enabled": "enabled", "active": true}],
 "packages_installed": ["unattended-upgrades", "needrestart"]}
```

- `units[].enabled` is `systemctl is-enabled`'s word: `enabled`, `disabled`, `masked`, `static`, `not-found` and so on.
- **`disable` restores exactly:**
  - every listed file's bytes, mode and owner, or removes it when `existed` is false;
  - every unit's enablement and active state;
  - it removes only `packages_installed`.
- **`enable` run again** keeps the first record (it never re-records over a live one).
- **A missing or invalid `prior.json`** makes `disable` refuse (exit 1), naming the files it would touch. Nothing changes then.

#### 21.10 Metrics (`portcullis_host_*`)

The same families come from all three sources, each labelled `server`. Each source renders them from the status document. The bytes, without the `server` label, equal the shared golden `metrics_golden.prom`. Families come in this table's order, with `# HELP` / `# TYPE gauge` lines, and labels sorted by name.
- **primary:** `hostcare` writes `<root>/monitoring/textfile/host.prom` with `server="primary"`;
- **worker:** the agent's `GET /v1/metrics` exports them from its status file without a `server` label, and wg's link fetch adds `server=<id>` (job `link` keeps `portcullis_host_.*`);
- **kubernetes:** nodeadm's `:9105` exports them for every node's last report, `server=<node>`.

| Family | Labels | Value |
|---|---|---|
| `portcullis_host_info` | `server`, `carrier`, `os` (`<id> <version_id>`), `version` | 1 |
| `portcullis_host_status_timestamp_seconds` | `server` | `written_at` |
| `portcullis_host_run_ok` | `server` | 1 when check `run` is ok |
| `portcullis_host_updates_pending` | `server`, `kind` (`security`, `other`, `held`) | count |
| `portcullis_host_reboot_required` | `server` | 0 / 1 |
| `portcullis_host_reboot_required_since_timestamp_seconds` | `server` | `reboot.since` (absent when not required) |
| `portcullis_host_reboot_mode` | `server`, `mode` | 1 (absent with source `none`) |
| `portcullis_host_reboot_grace_seconds` | `server` | `grace_days` × 86400 (absent with source `none`) |
| `portcullis_host_reboot_scheduled_timestamp_seconds` | `server`, `kind` | `reboot.scheduled.at` (absent when none) |
| `portcullis_host_reboot_postponed` | `server`, `reason` | 1 (absent when not postponed) |
| `portcullis_host_reboot_hold` | `server` | 0 / 1 |
| `portcullis_host_check_severity` | `server`, `check` | 0 ok, 1 note, 2 warning, 3 critical |
| `portcullis_host_kernel_error_last_timestamp_seconds` | `server`, `category`, `severity` | newest `last_at` among the groups of that category and severity |
| `portcullis_host_os_eol_timestamp_seconds` | `server` | `os.eol_date` at 00:00 UTC (absent when unknown) |

**Alerts** (`monitoring/prometheus/alerts.yml`, group `portcullis`, each with `summary` and `description`):

| Alert | Severity | Expression (shape) | for |
|---|---|---|---|
| `PortcullisHostFilesystemReadOnly` | critical | `time() - portcullis_host_kernel_error_last_timestamp_seconds{category="fs_readonly"} < 7*86400` | 0m |
| `PortcullisHostHardwareError` | critical | the same with `category="machine_check"` | 0m |
| `PortcullisHostRebootSoon` | critical | `portcullis_host_reboot_scheduled_timestamp_seconds{kind="auto"} - time() < 86400 and > 0` | 0m |
| `PortcullisHostRebootPostponed` | critical | `portcullis_host_reboot_postponed == 1` | 0m |
| `PortcullisHostRebootHold` | critical | `portcullis_host_reboot_hold == 1` | 0m |
| `PortcullisHostBootSpaceLow` | critical | `portcullis_host_check_severity{check="boot_space"} == 3` | 15m |
| `PortcullisHostOSPastEndOfLife` | critical | `portcullis_host_check_severity{check="os_eol"} == 3` | 1h |
| `PortcullisHostRebootOverdue` | warning | `portcullis_host_check_severity{check="reboot_pending"} == 2` | 1h |
| `PortcullisHostDiskLow` | warning | `portcullis_host_check_severity{check=~"disk_root\|disk_data"} >= 2` | 15m |
| `PortcullisHostClockNotSynced` | warning | `portcullis_host_check_severity{check="time_sync"} == 2` | 30m |
| `PortcullisHostFailedUnits` | warning | `portcullis_host_check_severity{check="failed_units"} == 2` | 30m |
| `PortcullisHostDiskErrors` | warning | `time() - portcullis_host_kernel_error_last_timestamp_seconds{category="io_error"} < 86400` | 0m |
| `PortcullisHostCareStale` | warning | `time() - portcullis_host_status_timestamp_seconds > 3*3600` | 15m |

Notes (severity 1, `segfault` notes) never alert.

- Planner's call: `PortcullisHostDiskErrors` alerts I/O errors at warning. The spec lists the failing disk among things the owner must hear about.
- Planner's call: `PortcullisHostCareStale` alerts when host care stops reporting. Otherwise a broken host care is silent, which is the hole the feature closes.

#### 21.11 Window rules

- **Time zone.** Window times are in the server's time zone: `/etc/localtime` resolved to an IANA name. A host without one is UTC. The status's `tz` names it.
- **What a window is.** A window is `[start, start + minutes)` on each listed day.
- **Gaps and repeats.**
  - A `start` that falls in a DST gap begins at the first valid minute after it.
  - A `start` that falls in a DST repeat begins at its first occurrence.
- **Next window.** `window_next` is the first window whose end is after now.
- **The reboot itself.** A reboot may start only inside a window. If the safety steps (§21.12) are not done before the window ends, the reboot is postponed with reason `window_ended`.

#### 21.12 The reboot decision and the run

The decision is a pure function `decide(state, settings, facts, now) → Plan`, unit-tested without a host.

**Due** (each mode):
- **A:** `scheduled.at` = the start of the first window that starts ≥ `announced_at + 24 h`. `announced_at` is the first run that saw a reboot reason under mode A.
- **C:** `announced_at` = `reboot.since` (the grace start). `scheduled.at` = the first window start ≥ max(`since + grace_days`, `announced_at + 24 h`).
- **B:** never scheduled. `reboot_pending` turns warning once `since + grace_days` has passed.
- **A request:** `scheduled.kind` `requested`. A `reboot_now` is due at once; a `reboot_window` at the next window start.

**Runtime packages** (`docker-ce`, `docker-ce-cli`, `containerd`, `containerd.io`, `podman`, `runc`, `crun`, `conmon`, `k3s`, `k3s-selinux`, `docker-buildx-plugin`, `docker-compose-plugin`):
- The distro's automatic tool never installs them.
- When any of them is pending, the reason `runtime_packages` counts as reboot-pending: it is scheduled and announced exactly like a reboot.
- At the reboot, `hostcare` installs exactly the pending ones first, with the distro tool, then reboots.

**Planner's call: a runtime-package upgrade always ends with the reboot.** That gives one path, one post-boot health check, and one announcement covering both.

**When due**, inside the window, in order. Any failed step postpones (reason in brackets) and nothing later runs:
1. **The hold.** If `hold` is set: no automatic reboot (requests too), postponed with `text` "a boot-loop hold is set: sudo ./portcullis host clear-hold".
2. **The rate limit.** At most one automatic reboot per 24 h (`rate_limited`). Planner's call: this is a second guard against a boot loop.
3. **No operation running** (§21.5): `operation_running` / `ops_file_stale` / `cli_lock_held` / `nodeadm_busy`.
   - On a primary or worker, `hostcare` takes the CLI lock itself (`flock(LOCK_EX)` on `lock_file`, opened `O_NOFOLLOW`; created as the operator's file `0644` when missing) and holds it until the reboot. No `./portcullis` command can start in between.
4. **The backup**, only when `holds_core`:
   - `runuser -u <operator> -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=<home> PORTCULLIS_LOCKED=1 [XDG_RUNTIME_DIR=<runtime_dir>] <checkout>/portcullis backup`, in `<checkout>`, timeout 2 h. `PORTCULLIS_LOCKED=1` because `hostcare` holds the lock.
   - Exit ≠ 0 → `backup_failed`.
   - On kubernetes, the backup comes before the maintenance request, and it must be < 2 h old when the reboot starts.
5. **kubernetes only: the maintenance window.** `maintenance.json` must say `granted` with `until` in the future (`maintenance_refused` otherwise). `hostcare` sets `maintenance.state` `wanted` in its status, and nodeagent then asks nodeadm (§20.2).
6. **Runtime packages**, if pending: install them (`runtime_install_failed`).
7. **Write the reboot marker and the status, then reboot.**
   - The marker is `{boot_id_before, at, kind}`. The status has `reboot.last` `{result: "pending"}`.
   - Then `/usr/bin/systemctl reboot` (Fedora / RHEL: `/usr/bin/systemctl` too).

**A postponement** sets `postponed.until` = the next window start. It is re-decided at every run: a later run inside the same window may succeed.

**Every run**, in order:
1. config;
2. settings;
3. facts (updates, reboot reasons, kernel since the cursor, checks);
4. safe fixes (only with settings source ≠ `none`; at most once per 24 h);
5. post-boot follow-up (below);
6. decide;
7. act;
8. status and metrics.

**Safe fixes:**
- **Old kernels.** The keep set is {the running kernel, the newest installed kernel, the newest one older than the running kernel}. Every other installed kernel package of the family is removed by explicit package name. Planner's call: the newest installed kernel is kept too (it is the one the next boot uses). With an unidentifiable running kernel, nothing is removed.
- **The package cache.** `apt-get clean` / `dnf clean packages`.

#### 21.13 After a reboot

- **Primary and worker:** `portcullis-host-boot.service` runs `hostcare post-boot` at every boot. It is `Type=oneshot`, `After=multi-user.target`, plus `docker.service` (docker) or `user@<uid>.service` (podman).
- **Kubernetes:** nodeagent runs `hostcare post-boot --health ok|unhealthy` once at its start, after its own check: the node Ready in the `GET /node/v1/hostcare` answer within 15 min.
- **When `post-boot` acts.** Only when the reboot marker's `boot_id_before` ≠ the current boot id. Otherwise the reboot was not by host care, or has not happened.
- **Health, within 15 min** (planner's call, the spec's "N minutes"):
  - **primary:** `runuser -u <operator> … <checkout>/portcullis status --json` exits 0;
  - **worker:** `<checkout>/portcullis worker status --json` exits 0 and reports the agent `ready`;
  - **kubernetes:** the `--health` argument.
- **Healthy:** `reboot.last.result` becomes `healthy`, and the marker is removed.
- **Unhealthy:** `reboot.last.result` becomes `unhealthy`, the hold is set (`why` names the failed check), and the marker is removed.
- **A marker left over.** If the boot id changed but `post-boot` never ran, the next `run` does the post-boot step itself.
- **A reboot that didn't happen.** If the marker is older than 1 h with the same boot id, the reboot failed to happen: postponed, `text` "the reboot did not happen".

#### 21.14 The `hostcare` binary

`hostcare <subcommand> [--config /etc/portcullis-hostcare/config.json]`, argv only. It reads no environment but `HOSTCARE_TEST_*` in a `test-hooks` build. Release builds refuse that feature at compile time.

| Subcommand | Does | Exit codes |
|---|---|---|
| `version` | prints `hostcare <semver>` | 0 |
| `check-host` | detects the distribution and prints `supported <family> <id> <version_id>` or `unsupported <reason>`; changes nothing; needs no config | 0 supported, 3 unsupported |
| `enable [--settings-stdin]` | check-host; `prior.json` (§21.9); installs the missing tooling; writes its drop-ins; holds the runtime packages from the automatic tool; enables the distro units; with `--settings-stdin`, stores the settings doc on stdin as source `cli`; one `run` | 0, 1 failed (everything it changed so far restored), 3, 4, 5 |
| `disable` | restores `prior.json` exactly; removes the packages it installed, its state dir, `status.json`, `host.prom` and the input files it may delete (`settings.json`, `request.json`; not the Hub's `running-ops.json`) | 0, 1 (nothing changed), 4, 5 |
| `run` | one run (§21.12) | 0 the run finished (findings are in the status, not the exit code), 1 a step failed (status says which), 4, 5, 6 |
| `post-boot [--health ok\|unhealthy]` | §21.13 | 0, 1, 4, 5, 6 |
| `request --kind reboot_now\|reboot_window --actor <a>` | a CLI request, stored in state like a §21.4 file | 0, 2, 4, 5 |
| `clear-hold --actor <a>` | clears the hold, recorded in the status's `reboot.last.detail` | 0, 4, 5 |
| `status [--json]` | prints the status file (`--json`: the bytes) | 0, 1 none yet |

| Exit | Meaning |
|---|---|
| 0 | ok |
| 1 | failed (stderr says what) |
| 2 | usage |
| 3 | unsupported host |
| 4 | not root |
| 5 | config missing or invalid |
| 6 | another `hostcare` holds `/run/portcullis-hostcare.lock` |

#### 21.15 The server CLI (`./portcullis host …`)

```
./portcullis host enable [--mode A|B|C] [--window SPEC] [--grace DAYS] [--all-updates | --security-only] [--node ID]
./portcullis host disable [--node ID]
./portcullis host status [--json]
./portcullis host run
./portcullis host reboot [--at window|now]
./portcullis host clear-hold
```

**`--window SPEC`** is `<days>@<HH:MM>[+<minutes>]`. `<days>` is `daily` or a comma list of `mon … sun`. Examples: `sun@03:00+120`, `daily@04:30`, `sat,sun@02:00+180`.

- **Root.** The command runs as the operator. Root steps go through `sudo` when not root (the `kube_check_timer_install` pattern). When `sudo` fails, it prints the exact root commands and exits 1. Run as root, it does them directly.
- **Argument errors** exit 2. `--help` works without `.env` and without an engine.
- **`--node ID`** (kubernetes install host only) turns one node's host care on or off. Without it, `enable` / `disable` on the install host turn the cluster setting on or off through the Hub (`hub hostcare cluster on|off`, §21.16) and set up the install host's own `config.json`.
- **Workers.** `worker_role_guard` allows `host` on a worker.
- **`status`** prints the Host block (`./portcullis status` shows the same block). `--json` prints `{"enabled": bool, "status": <status doc>|null, "stale": bool, "problems": [...]}`. On kubernetes, `--json` prints `{"enabled": bool, "nodes": [{"node", "enabled", "status"}]}` from the Hub.

#### 21.16 Hub API (admins, the Hub listener)

| Route | Body | Answer | Audit |
|---|---|---|---|
| `GET /api/servers/{id}/hostcare` | — | `{"server", "state": "off"\|"on"\|"stale"\|"unreadable", "status": <status>\|null, "read_at", "pending_settings": <settings>\|null, "pending_request": <request>\|null, "fresh_auth": {…}}`; `{id}` = `primary`, a worker id or a node name | — |
| `PUT /api/servers/{id}/hostcare/settings` | `{"mode", "window": {"days", "start", "minutes"}, "grace_days", "updates"}` (strict) | `200` `{"seq"}`; `409` "host care is off on <server>: enable it on the host with ./portcullis host enable" | `host.settings` (detail: the changed fields) |
| `POST /api/servers/{id}/hostcare/reboot` | `{"when": "now"\|"window", "code", "code_verifier", "nonce"}` (fresh sign-in, action `host.reboot_request`) | `202` `{"request_id"}`; `409` while off; `403` without a fresh sign-in | `host.reboot_request` (detail `when=<w> id=<id>`) |
| `PUT /api/servers/{id}/hostcare/node` | `{"enabled": bool}` (kubernetes nodes only) | `204` | `host.node_enabled` |

- **Kubernetes:** the settings are cluster-wide, one document in nodeadm, and nodes reboot one at a time anyway. `PUT …/settings` on any node's id writes the cluster's settings and is audited with `server=cluster`. Only on / off is per node (`…/node`). Planner's call.
- `state` `stale` means `written_at` is more than 2 h old. `unreadable` means any read or decode failure. `off` means no status file, or kubernetes with the cluster or the node off.
- **Hub control socket** (`hub hostcare …`, for the CLI): `cluster on|off`, `node <id> on|off`, `settings` (a settings doc on stdin, source `cli`), `status [--json]`. Audited as the same actions, with `actor` `cli:<user>`.

#### 21.17 Amendments to other sections

- **§17.4 routes** (the agent's `ExtraRoutes`; ready, `hub.control` only):

  | Route | Body | Answer |
  |---|---|---|
  | `PUT /v1/hostcare/settings` | §21.3 doc (≤ 4 KiB) | `204`; `409` "host care is off on this server" when `worker-data/hostcare/` is missing |
  | `PUT /v1/hostcare/request` | §21.4 doc (≤ 1 KiB) | the same |
  | `PUT /v1/hostcare/running-ops` | §21.5 doc (≤ 64 KiB) | the same |
  | `GET /v1/hostcare/status` | — | `200` the status bytes (≤ 64 KiB, decoded strictly by the Hub); `204` no status file |

  - The agent re-validates each document with the same rules (the shared vectors). It writes each one atomically, `0640` `10008:10001`.
  - It exports §21.10's families from the status file on `GET /v1/metrics`.
  - An agent's catch-all `404` "not found" on these routes means "older than the Hub" (doctor Info, the section shows "this server's agent is older than the Hub").
  - The Hub pushes `running-ops` on every poll (30 s) to every ready worker whose last status said host care is on, and `settings` / `request` when an admin acts.
- **§17.7.** `./portcullis host …` is allowed on a worker (`worker_role_guard`). `worker-data/hostcare/` belongs to host care.
- **§20.2 internal routes** (`hub.control`):

  | Route | Body | Answer |
  |---|---|---|
  | `GET /v1/hostcare` | — | `{"v": 1, "enabled": bool, "settings": <§21.3>\|null, "nodes_off": [ids], "nodes": [{"node", "reported_at", "status": <raw status>}]}` |
  | `PUT /v1/hostcare` | `{"enabled", "settings", "nodes_off"}` (all three) | `204`; persisted in `nodeadm-state` key `hostcare` |
  | `POST /v1/hostcare/requests` | `{"node", "request": <§21.4>}` | `204`; `404` `unknown_node` |
  | `PUT /v1/hostcare/running-ops` | §21.5 doc | `204` (memory only: after a nodeadm restart nodes read `null`, which counts as running) |

- **§20.2 public routes** (signed requests, §20.2 "The signed join request"; the node's own identity only; the id comes only from the verified certificate, never from a body):

  | Route | Body | Answer |
  |---|---|---|
  | `GET /node/v1/hostcare` | — | `{"v": 1, "enabled": bool, "settings": …\|null, "request": …\|null, "running_ops": …\|null, "op_lock": bool, "node_ready": bool, "hostcare_sha256": {"amd64", "arm64"}}`; `op_lock` is true while nodeadm's operation lock or the DB-upgrade hold is held, a removal is under way, or another node holds a maintenance window |
  | `POST /node/v1/hostcare/status` | §21.6 doc (≤ 64 KiB, its `server` = the signing node, else `403`) | `204` (memory only, newest per node) |
  | `POST /node/v1/hostcare/maintenance` | `{"on": bool}` | on: `200` `{"until", "solo"}`, or `409` with `kind` `db_upgrade`, `being_removed`, `last_server`, `quorum_lost`, `confirm_needed`, `another_window`, `op_running`, `hostcare_off`; off: `204` |
  | `GET /node/hostcare-{arch}` | — | the hostcare binary (`amd64`, `arm64`) |

  - **Maintenance on** runs the existing `maintenanceOn` with `confirm: false`. Before that, the new route refuses with:
    - `another_window` while any other node holds a window;
    - `op_running` while the Hub's running-ops document is missing, stale or not empty;
    - `hostcare_off` while host care is off for the node.
  - **Planner's call:** "one node at a time" is new in this route only. nodeadm has no such rule today, and the spec relies on it.
  - **Single-node cluster** (`solo`): no drain and no quorum check, under the operation lock, with `maintMax`. It behaves like a single server, with sign-in down during the reboot.
  - **Router `portcullis-node`** gains exactly `/node/hostcare-amd64`, `/node/hostcare-arm64`, `/node/v1/hostcare`, `/node/v1/hostcare/status` and `/node/v1/hostcare/maintenance` (fourteen paths). **User ruling 2026-12-27:** the growth from 9 to 14 public paths is accepted as listed. Any further path needs the user again.
- **§20.3 join code v2** gains `"hostcare_sha256": {"amd64": "<hex>", "arm64": "<hex>"}`. `join.sh` downloads `/node/hostcare-<arch>`, checks it and installs it as `/usr/local/lib/portcullis/hostcare` (`0755` `0:0`). nodeagent's `POST /v1/agent/upgrade` body gains `hostcare_amd64` and `hostcare_arm64` (sha256), and the upgrade replaces the hostcare binary the same way it replaces its own.

---

## Task 1: The contract in the docs repo

**Files:**
- Modify: `docs/guides/integration-contracts.md` (docs worktree `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-host-care-contract/`): append §21; amend §17.4, §17.7, §20.2 and §20.3 as in §21.17, each amendment marked **NEW (host care)** the way the file marks others.

**Interfaces:**
- Produces: §21.1–§21.17 above, the only source of names for plans 01–06.

- [ ] **Step 1: Create the worktree**

```bash
git -C /Volumes/workspace/portcullis/portcullis-docs fetch -q
git -C /Volumes/workspace/portcullis/portcullis-docs worktree add /Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-host-care-contract -b feat/host-care-contract origin/main
```

- [ ] **Step 2: Add §21 and the amendments.** Copy the text above, apply the docs repo's writing rules (its `CLAUDE.md` "Writing rules"), and keep every name, bound and enum exactly.

- [ ] **Step 3: Build**

Run: `zensical build --strict` (venv from `requirements.txt`, Python ≥ 3.10)
Expected: exit 0, no warnings.

- [ ] **Step 4: Commit**

```bash
git add docs/guides/integration-contracts.md
git commit -m "docs(contracts): §21 host care; §17.4, §17.7, §20.2, §20.3 host-care routes"
```

## Task 2: Shared vectors in core, with the nodeadm copy

**Files:**
- Create: `hostcare/testdata/contract/{settings,request,running_ops,status,window,nodeadm}_vectors.json`, `hostcare/testdata/contract/metrics_golden.prom` (written by hand from §21.10 for the full status vector; plan 01's renderer must reproduce it, not the other way round), `hostcare/testdata/contract/README.md`
- Create: `nodeadm/testdata/hostcare/{settings,request,running_ops,status,nodeadm}_vectors.json` and `metrics_golden.prom` (byte copies)
- Create: `.github/ci/hostcare-vectors-match.sh`
- Modify: `.github/workflows/ci.yml` (job `unit-tests`: a step after "Shared vpn.json and link.json vectors match the Hub")
- Test: the script itself, run in unit-tests

**Interfaces:**
- Produces: the vector files. Each file is `{"v": 1, "cases": [...]}`.
  - **Document cases** have the shape `{"name", "doc": <JSON value or {"raw_b64": "<bytes>"}>, "now": "<RFC 3339>"?, "last_seq": n?, "valid": bool, "why": "<reason id>"?}`.
  - **Window cases** have the shape `{"name", "tz", "now", "window", "next": {"start", "end"}}`.
  - **nodeadm cases** have the shape `{"name", "route", "node", "state": {...}, "body", "status", "answer"}`.
- Reason ids (the readers' error ids, all lowercase snake case):
  - **parse:** `unknown_key`, `duplicate_key`, `missing_key`, `null_key`, `trailing_data`, `too_large`, `bad_version`;
  - **settings:** `bad_seq`, `bad_mode`, `bad_days`, `duplicate_day`, `bad_start`, `bad_minutes`, `bad_grace`, `bad_updates`, `bad_time`, `bad_actor`, `seq_not_newer` (host side, with `last_seq`);
  - **request:** `bad_id`, `bad_kind`, `future`;
  - **running ops:** `too_many_ops`, `bad_op_id`, `bad_op`, `bad_key`, and at a `now`, `stale` and `future`;
  - **status:** `bad_check_set` and the enum ids `bad_<field>`.

- [ ] **Step 1: Create the core worktree**

```bash
git -C /Volumes/workspace/portcullis/portcullis fetch -q
git -C /Volumes/workspace/portcullis/portcullis worktree add /Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-contract -b feat/host-care-contract origin/main
```

- [ ] **Step 2: Write the vectors.** At least these cases:
  - **Settings:** the defaults; each bound at its edge and one past it: seq 0 / 1 / 2^53−1 / 2^53, minutes 59 / 60 / 360 / 361, grace 0 / 1 / 90 / 91, days `[]` / 8 entries / `["sun","sun"]`, start `24:00` / `23:59` / `3:00`; every parse reason; `seq_not_newer` with `last_seq` 7 and seq 3.
  - **Request:** both kinds; `future` with `at` = now + 6 min and accepted at now + 4 min; a bad id.
  - **Running ops:** empty and fresh (`valid: true`); fresh at 9 m 59 s; `stale` at 10 m 01 s; `future` at +5 m 01 s; 257 ops; a key with a space.
  - **Status:**
    - one full document of every field;
    - one at exactly 65 536 bytes (valid);
    - one at 65 537 bytes (`too_large`);
    - a missing check id (`bad_check_set`);
    - a sample containing `0xffffa1b2c3d4` (the producer side must redact it; the reader accepts it, since readers don't police redaction).
  - **Window:**
    - UTC Sunday 03:00 at Sat 12:00;
    - inside a window (next = the current one);
    - Europe/Berlin 2027-03-28 02:30 (start 03:00 local);
    - America/New_York 2027-11-07 01:30 (the first 01:30);
    - `daily` at 23:59 + 360 crossing midnight.
  - **nodeadm:**
    - `GET /node/v1/hostcare` for an enabled node and for a node in `nodes_off`;
    - status with another node's `server` → 403;
    - maintenance `another_window`, `op_running` (stale ops) and `solo`.

- [ ] **Step 3: Write `.github/ci/hostcare-vectors-match.sh`.** It:
  - runs `cmp` on the six nodeadm copies;
  - fetches each Hub copy from the same-named Hub branch (`git ls-remote` + raw fetch with `curl`, as the vpn-vectors step does), else Hub `main`, and `cmp`s them;
  - on a difference, prints `hostcare vectors differ: <file> (<source>)` and exits 1.

- [ ] **Step 4: Run it locally against the uncommitted Hub copy**

Run: `bash .github/ci/hostcare-vectors-match.sh` (after Task 3 has pushed the Hub branch)
Expected: `hostcare vectors match (core, nodeadm, hub feat/host-care-contract)`.

- [ ] **Step 5: Add the ci.yml step and shellcheck**

Run: `shellcheck -S warning .github/ci/hostcare-vectors-match.sh && actionlint`
Expected: no output.

- [ ] **Step 6: Commit**

```bash
git add hostcare/testdata nodeadm/testdata/hostcare .github/ci/hostcare-vectors-match.sh .github/workflows/ci.yml
git commit -m "test(hostcare): shared host-care contract vectors (§21) with nodeadm and Hub copies"
```

## Task 3: The Hub's byte copies

**Files:**
- Create: `internal/hostcare/testdata/contract/*.json` and `metrics_golden.prom` (Hub worktree `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-contract/`), byte copies of core's seven files.
- Create: `internal/hostcare/doc.go`, holding only `// Package hostcare is the Hub's side of contract §21 (host care).` and `package hostcare`, so the testdata has a package.

- [ ] **Step 1: Worktree, copy, commit**

```bash
git -C /Volumes/workspace/portcullis/portcullis-hub fetch -q
git -C /Volumes/workspace/portcullis/portcullis-hub worktree add /Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-contract -b feat/host-care-contract origin/main
```

Copy with `cp` from the core worktree, then:

```bash
go vet ./internal/hostcare/ && git add internal/hostcare && git commit -m "test(hostcare): contract §21 vectors (byte copy of core hostcare/testdata/contract)"
```

- [ ] **Step 2: Push all three branches, open the PRs, and run core CI's unit-tests**

Run: `gh workflow run ci.yml --ref feat/host-care-contract -f jobs=unit-tests` in core
Expected: green, with the step "Shared host-care vectors match the Hub and nodeadm" passing.

- [ ] **Step 3: Merge order:** the Hub first, then core (whose compare step falls back to Hub main), then docs.

## Self-review notes (planner)

- **Spec coverage.** The files and owners are §21.1–21.5. The status, thresholds and kernel severities are §21.6. Metrics and alerts are §21.10. The window and the decision are §21.11–21.12. Post-boot and the hold are §21.13. The binary's CLI is §21.14 and the server CLI §21.15. The Hub is §21.16. The worker and Kubernetes carriers are §21.17.
- **Planner's calls in this plan:**
  - the minimum window of 60 min;
  - a runtime-package upgrade always ending in a reboot;
  - the rate limit of 1 automatic reboot per 24 h;
  - keeping the newest installed kernel;
  - the `PortcullisHostDiskErrors` and `PortcullisHostCareStale` alerts;
  - status world-readable, with kernel addresses redacted;
  - "one node at a time" added in the new nodeadm route only;
  - single-node clusters handled as `solo`;
  - `hostcare` holding the CLI lock through the backup and reboot;
  - the post-boot wait of 15 min;
  - the Debian EOL date = LTS end (plan 01);
  - **the root timer runs the root-owned `/usr/local/lib/portcullis/hostcare run`, not the checkout's `./portcullis host run`.** The spec words it "a systemd service and timer run `./portcullis host run` as root". But the checkout is operator-writable, so root running it would hand the operator root on a rootless-Podman host. `./portcullis host run` still exists, and runs the installed binary through `sudo`. This is stricter than the spec, never looser. **Accepted by main 2026-12-27**, and the spec's text was updated to match;
  - the host-side runtime directory is `<root>/hostcare-data/`, because `<root>/hostcare/` is the crate's source directory in the checkout;
  - the Hub's inputs go through a bind directory (`hostcare-data/hub`, the `appfiles/` pattern), not a named volume, because root needs a stable host path and rootless Podman keeps named volumes in the operator's home;
  - a `reboot_window` request expires at the end of the first window after it, and a `reboot_now` after 6 h;
  - the clear-hold is CLI-only, on the host. The Hub shows the command.
