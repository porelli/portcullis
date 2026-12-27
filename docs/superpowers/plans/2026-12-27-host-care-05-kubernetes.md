# Host care — 05 Kubernetes nodes (the nodeagent carrier) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry host care to Kubernetes nodes. This covers:
- `join.sh` and the node-upgrade path install `hostcare` next to nodeagent;
- nodeagent runs it hourly and on requests;
- nodeadm gets the new node-identity routes (its own node only: status, settings fetch, maintenance request) and the Hub-facing routes;
- the Hub ↔ nodeadm settings and status;
- `./portcullis host enable` on the install host sets host care cluster-wide;
- e2e on k3d (the Hub ↔ nodeadm round trip) and on the HA VMs (real installs and reboots, one node at a time).

**Architecture:**
- **nodeadm** (core, Go) adds `hostcare.go`. The cluster settings live in `nodeadm-state` (key `hostcare`); node statuses and the Hub's running-ops are in memory. It has four internal `hub.control` routes and three signed public node routes, plus the binary download.
- **The maintenance route** wraps the existing `maintenanceOn` with three new refusals (`another_window`, `op_running`, `hostcare_off`) and a `solo` path for single-node clusters.
- **nodeagent** (Hub repo, `internal/nodeagent/host`) adds `RunHostCare`:
  - fetch the settings, write the files, run `hostcare enable` / `disable` as the cluster setting says;
  - run hourly, post the status;
  - ask for and end the maintenance window;
  - run the post-boot check at start.
- **The Hub** adds `nodeadmSource` and `PUT /api/servers/{id}/hostcare/node`. Its control socket gets `hub hostcare …`.
- **The CLI's Kubernetes branch** of `host enable|disable|status` goes through `kube_ctl exec <hub pod> -- hub hostcare …`, the `ha_maintenance_cmd` pattern.

**Tech Stack:** Go (nodeadm, nodeagent, Hub), POSIX sh (`join.sh`), bash (CLI), Helm chart (`charts/portcullis`), Python e2e (`tests/e2e/e2e_ha.py`, `e2e_ha_vm.py`).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` (the Kubernetes row, "Kubernetes reboots", "Single-node cluster", "Main's calls" 2 and 3). **Contract:** plan 00 §21.1 (kubernetes rows), §21.5 (`nodeadm_lock`), §21.7, §21.12 step 4–5, §21.13 (kubernetes), §21.16 (cluster-wide settings), §21.17 (§20.2 and §20.3 amendments). **Depends on:** 01 (binary, `post-boot --health`), 02 (`host.sh`), 03 (`internal/hostcare`, `Source`, UI).

**Repos / branch / worktrees:** the same branch `feat/host-care-kubernetes` in both repos:
- core: `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-kubernetes/` (nodeadm, `join.sh`, chart, CLI, e2e);
- Hub: `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-kubernetes/` (nodeagent, Hub).

## Global Constraints

- **A node speaks only for itself.** Every public host-care route takes the node id only from `verifySignedAs` (the verified `node-cluster` certificate's CN and recorded serial). A body naming another node is `403`. No route lets a node name another node, read another node's status, or start another node's window.
- **nodeadm's existing rules stay as they are** (quorum, the DB-upgrade hold, drains, `maintMax` 2 h, the operation lock). The host-care maintenance route only adds refusals. The existing `hub.control` maintenance route is unchanged.
- **Router `portcullis-node`** gets exactly the five new paths of §21.17 (fourteen in all). `tests/k8s_hardening.py` / `k8s_parity.py` pin the list. **User ruling 2026-12-27:** this growth from 9 to 14 public paths (the two hostcare binary downloads and the three signed node routes) is accepted as planned. Any other path still needs the user.
- **The HA test VMs are never left changed for the HA drills** (user ruling 2026-12-27). The host-care scenarios use plan 02 Task 7's `freeze` / `putback` / prior-check on all four VMs (Task 7 below).
- **Bodies** are strict, ≤ 64 KiB (`readBody`, `decodeStrict`). Errors use `{"error", "kind"}` per §20.2. Never a certificate, token or key in a log line.
- **nodeagent runs `hostcare` as root** (it is root already). It never passes it an argument built from nodeadm's answer, only fixed subcommands. Everything it writes into the hostcare dir is a typed re-encoding (`internal/hostcare.Encode*`).
- **A node without host care runs nothing:** with the cluster setting off, or the node in `nodes_off`, nodeagent runs no `hostcare` subcommand but `disable` (only when `prior.json` exists), and writes no file.
- **The install host holds the core.** Its `config.json` is written by `./portcullis host enable` (`holds_core: true`, `operator`, `checkout`, `lock_file`). nodeagent writes `config.json` only when it is missing, with `holds_core: false`.

## Review Focus

- **Two nodes want a window in the same minute.** nodeadm serialises maintenance under `opMu`. The second must get `another_window`, and must succeed after the first window ends. Test `two_nodes_one_window` (Task 2) plus the HA VM scenario `ha_vm_hostcare_reboot_one_at_a_time`.
- **nodeadm restarts while a node is rebooting.** The in-memory running-ops and statuses are gone, and `st.Windows` survives in state. The rebooting node's window must end normally (nodeagent's off call after boot), while other nodes see `running_ops: null` → stale → no new window until the Hub's next push (≤ 60 s). Test `restart_mid_window` (Task 2, state reloaded in the harness).
- **The node comes back unhealthy.** nodeagent must not end the window (nodeadm expires it at `maintMax`, draining stays in force), and the hold is set. Test `unhealthy_keeps_window_until_maintmax` (Task 4). The HA VM scenario's unhealthy branch is covered by a unit test only (planner's call: an unhealthy k3s node on the shared HA VMs would break later scenarios).
- **A join code from before this change.** It has no `hostcare_sha256`, and `join.sh` must refuse it ("this join code predates host care: make a new one with ./portcullis node add"), never install nodeagent without hostcare. No back-compat, fail closed. Test `join_sh_refuses_code_without_hostcare_sha` (Task 3).
- **The install host's own `config.json` being overwritten** by nodeagent after a nodeagent upgrade. nodeagent writes it only when missing. Test `nodeagent_keeps_existing_config` (Task 4).

---

### Task 1: nodeadm — types, state, the Hub-facing routes, metrics

**Files:**
- Create: `nodeadm/hostcare.go`, `nodeadm/hostcare_test.go`
- Modify: `nodeadm/api.go` (the route table: `GET /v1/hostcare`, `PUT /v1/hostcare`, `POST /v1/hostcare/requests`, `PUT /v1/hostcare/running-ops` through `s.internal(write, false, h)`), the state struct (a `HostCare *hostCareState` field under key `hostcare`), `nodeadm/metrics.go` (the families)
- Test: `nodeadm/hostcare_test.go`, `nodeadm/api_test.go` (the vectors from `nodeadm/testdata/hostcare/`, plan 00)

**Interfaces:**
- Produces:
  - nodeadm's own copies of `Settings`, `Request`, `RunningOps` and the status envelope check, validated on `nodeadm/testdata/hostcare/*_vectors.json`. nodeadm can't import the Hub, so the copy is held equal by the vectors.
  - The status check verifies `v == 1`, `server == <node>`, the size, and that the body is a JSON object. The status is stored raw: the Hub decodes it strictly.
  - `type hostCareState struct { Enabled bool; Settings *Settings; NodesOff []string }`, persisted.
  - In memory: `statuses map[string]nodeStatus{At time.Time; Raw []byte}`, `ops *RunningOps` with `opsAt`, and `requests map[string]Request` (one per node, cleared once the node's status shows it as `done` / `refused` / `expired`).
  - `func (s *Server) hostCareGet(w, r)` (`200`, §21.17 shape), `hostCarePut` (`204`; `nodes_off` ⊆ known nodes, else `400`), `hostCareRequest` (`404 unknown_node`), `hostCareRunningOps`.
  - `func renderHostMetrics(raw []byte, node string) []byte`. Its output without the label equals `nodeadm/testdata/hostcare/metrics_golden.prom`. The `:9105` handler appends it for every stored status.

- [ ] **Step 1: Write the failing tests:**
  - `TestHostCareVectors`;
  - `TestHostCarePutPersists` (state reloaded);
  - `TestHostCarePutUnknownNodeOff400`;
  - `TestHostCareNotLeader503`;
  - `TestHostCareFrontdoorRefused403`;
  - `TestHostMetricsGolden`;
  - `TestRunningOpsMemoryOnly`.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go vet ./... && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): host-care cluster settings, statuses, running-ops (Hub routes) and metrics"`

### Task 2: nodeadm — the node's own routes and the maintenance request

**Files:**
- Modify: `nodeadm/hostcare.go`, `nodeadm/api.go` (public: `GET /node/v1/hostcare`, `POST /node/v1/hostcare/status`, `POST /node/v1/hostcare/maintenance` via `s.public(write, h)`, each starting with `id, err := s.verifySignedAs(r, body, st, true)`; `GET /node/{file}` serves `hostcare-amd64` / `hostcare-arm64` from `/usr/local/lib/portcullis/hostcare-<arch>`), `nodeadm/maintenance.go` (an exported-in-package helper `maintenanceOnFor(ctx, id string, solo bool)` used by both routes)
- Test: `nodeadm/hostcare_test.go`, `nodeadm/maintenance_test.go`, `nodeadm/harness_test.go` (signed-request helper already used by the renew tests)

**Interfaces:**
- Produces:
  - **`GET /node/v1/hostcare`:**
    - `enabled` = cluster enabled and id ∉ `nodes_off`;
    - `settings`, the node's pending `request`, `running_ops` (the Hub's doc, or `null` when none or older than 10 min);
    - `op_lock` = `opMu` held (a `TryLock` probe released at once), or the DB hold, or a removal op, or any other node in `st.Windows`;
    - `node_ready` from the API's Node condition;
    - `hostcare_sha256` from the image's files (computed once at start).
  - **`POST /node/v1/hostcare/status`:** stores it, or `403` when `server` ≠ id.
  - **`POST /node/v1/hostcare/maintenance`** `{"on": bool}`:
    - **On**, in order:
      1. host care off for the node → `409 hostcare_off`;
      2. `ops` missing, stale (> 10 min) or not empty → `409 op_running` ("a Portcullis operation is running (or the Hub hasn't reported for 10 minutes)");
      3. another node in `st.Windows` → `409 another_window` ("node <x> is in maintenance: one node at a time");
      4. a single-node cluster (exactly one node, it is this one) → `solo`: under `opMu`, with `refuseDBHeld` and no removal op, record the window `{Since, Until: now+maintMax}` without cordon or drain, then `200 {"until", "solo": true}`;
      5. otherwise `maintenanceOn(ctx, id, confirm=false)` with its refusals passed through by kind (`last_server`, `quorum_lost`, `confirm_needed`, `db_upgrade`, `being_removed`) → `200 {"until", "solo": false}`.
    - **Off:** `maintenanceEnd(ctx, id)` → `204`; no window → `204`.
  - Planner's call: a node never confirms a below-3-servers window (`confirm_needed` stays a refusal for host care). Only an admin's `./portcullis ha maintenance … --confirm` may accept that risk.

- [ ] **Step 1: Write the failing tests** (signed requests by the harness's node identities):
  - `node_get_own_settings`;
  - `node_in_nodes_off_gets_enabled_false`;
  - `node_status_other_server_403`;
  - `unsigned_403`;
  - `replayed_nonce_403`;
  - `maintenance_hostcare_off_409`;
  - `maintenance_op_running_409_on_stale_ops`;
  - `two_nodes_one_window`;
  - `maintenance_solo_no_drain` (the cluster of one: no cordon call on the fake API);
  - `maintenance_passes_quorum_refusals`;
  - `maintenance_off_ends_window`;
  - `restart_mid_window`;
  - `download_hostcare_arch` (and `404` for `hostcare-riscv`).
  - Add the cases to `nodeadm_api_vectors.json`, the existing contract file, if §20.2 requires every kind there; plan 00's `nodeadm_vectors.json` holds the host-care ones.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): node-identity host-care routes; maintenance one node at a time; solo clusters"`

### Task 3: The image, `join.sh`, the join code, the router and the first node

**Files:**
- Modify (core):
  - `nodeadm/Dockerfile`: `COPY --from=hostcare --chmod=0444 /hostcare-linux-amd64 /usr/local/lib/portcullis/hostcare-amd64` and the same for arm64;
  - `nodeadm/enrol.go`: the code's `HostcareSHA256 agentSums` under `json:"hostcare_sha256"`;
  - `nodeadm/join.sh`: after the nodeagent check, download `$endpoint/hostcare-$arch`, check it against `hostcare_sha256`, `install -m 0755 -o root -g root` to `$AGENT_DIR/hostcare`; a code without the field refuses;
  - `.github/workflows/images.yml`: build `portcullis-hostcare` first, then nodeadm with `build-contexts: nodeagent=…,hostcare=docker-image://<the hostcare image by digest>`;
  - `.github/ci/e2e-ha-k3d-phases.sh` and `.github/ci/e2e-ha-vm-setup.sh` (`--build-context hostcare=docker-image://portcullis-hostcare:ci`, built with `HOSTCARE_TEST_BUILD=1` for the VM job);
  - `charts/portcullis/templates/_helpers.tpl` (or wherever `portcullis-node`'s path list is) with the five new paths;
  - `tests/k8s_parity.py` / `tests/k8s_hardening.py` (the pinned list);
  - `scripts/lib/node.sh`: `kube_first_nodeagent` also installs `hostcare` from the nodeadm image on the install host, the `_kn_agent_from_image` way, generalised to `_kn_file_from_image <image> <path-in-image> <out>`, then `install -m 0755` to `/usr/local/lib/portcullis/hostcare` when its sha differs;
  - `tests/test_cli.sh` (join.sh's argv grep still clean; `join.sh` cases with a fake `curl`).

**Interfaces:**
- Produces:
  - every new join code carries `hostcare_sha256`;
  - every node has `/usr/local/lib/portcullis/hostcare` after join;
  - the install host has it after `up` / `kube check`.

- [ ] **Step 1: Write the failing tests:**
  - `join_sh_installs_hostcare` (fake `curl` serving both files, a fake `sha256sum`);
  - `join_sh_refuses_bad_hostcare_sha` (nothing installed, not even nodeagent: the hostcare check moves before any `install`);
  - `join_sh_refuses_code_without_hostcare_sha`;
  - `TestCodeHasHostcareSums` (nodeadm);
  - `portcullis_node_paths_fourteen` (k8s_hardening);
  - `kube_first_nodeagent_installs_hostcare` (stubs).
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh && cd nodeadm && go test -race ./... && cd .. && python3 tests/k8s_hardening.py && python3 tests/k8s_parity.py`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): ship hostcare in the image; join.sh and the first node install it"`

### Task 4: nodeagent runs host care (Hub repo)

**Files:**
- Create: `internal/nodeagent/host/hostcare.go`, `internal/nodeagent/host/hostcare_test.go`
- Modify:
  - `internal/nodeagent/host/agent.go` (constants `HostCareBinary = "/usr/local/lib/portcullis/hostcare"`, `HostCareDir = StateDir + "/hostcare"`);
  - `serve()` (start `RunHostCare`, and `PostBoot` once before it);
  - `internal/nodeagent/host/upgrade.go` (`UpgradeAgent` body `{amd64, arm64, hostcare_amd64, hostcare_arm64}`: hostcare replaced the same way, temp + rename; answer `current` / `upgraded`);
  - `internal/nodeagent/host/enrol.go` / `join` (write `config.json` when missing);
  - `internal/nodeagent/api.go` (the wire types);
  - core `nodeadm/clients.go` / `addresses.go` (`upgradeAgent` sends the hostcare sums).

**Interfaces:**
- Consumes: `joinSigner.headers` (signed requests), `internal/hostcare.Encode*` / `Decode*`, the §21.17 node routes.
- Produces:
  - `func RunHostCare(ctx context.Context, d Deps)`. The loop:
    - every 5 min (planner's call: a Hub "reboot now" reaches the node within 5 min), and at once after a `wanted` status:
      1. `GET /node/v1/hostcare`;
      2. if enabled:
         - write `config.json` (if missing), `settings.json`, `request.json` (if any) and `running-ops.json` (the Hub's doc, plus the `nodeadm_lock` op while `op_lock`; when `running_ops` is `null`, leave the file unchanged);
         - `hostcare enable` when `/var/lib/portcullis-hostcare/prior.json` is missing;
         - `hostcare run` when the last run is ≥ 1 h ago, a request arrived, or a grant arrived;
      3. if not enabled and `prior.json` exists: `hostcare disable`;
      4. after each run, read `status.json` and `POST /node/v1/hostcare/status`. The last status is re-posted every 10 min.
    - When the status's `maintenance.state` is `wanted`: `POST …/maintenance {"on": true}`, write `maintenance.json` (granted or refused, with nodeadm's text), and run `hostcare run` again at once.
  - `func PostBoot(ctx, d Deps)`:
    - if the reboot marker exists (`hostcare status --json` → `reboot.last.result == "pending"`), wait up to 15 min for `node_ready`, then run `hostcare post-boot --health ok|unhealthy`;
    - when healthy, `POST …/maintenance {"on": false}`. When unhealthy, leave the window for nodeadm to expire.
  - The files are written as root `0600`, through `fsutil.WriteFileAtomic`.

- [ ] **Step 1: Write the failing tests** (a fake nodeadm `httptest` server, a fake `hostcare` executable in a temp dir):
  - `writes_files_when_enabled`;
  - `null_running_ops_leaves_file`;
  - `op_lock_adds_nodeadm_lock_op`;
  - `enable_once_disable_when_off`;
  - `wanted_requests_window_then_runs`;
  - `refused_writes_refused_file`;
  - `post_boot_healthy_ends_window`;
  - `unhealthy_keeps_window_until_maintmax` (no off call);
  - `nodeagent_keeps_existing_config`;
  - `upgrade_replaces_hostcare`;
  - `status_reposted_every_10min`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/nodeagent/...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeagent): run host care on Kubernetes nodes (settings, status, maintenance window, post-boot)"`

### Task 5: The Hub — nodeadm source, per-node switch, control socket (Hub repo)

**Files:**
- Modify:
  - `internal/nodeadm/client.go` (`HostCare(ctx)`, `PutHostCare(ctx, HostCareState)`, `HostCareRequest(ctx, node, Request)`, `PutRunningOps(ctx, RunningOps)`);
  - `internal/hostcare/nodeadm.go` (new `NodeadmSource`): `Status` picks the node's entry and decodes it strictly, `WriteSettings` = `PutHostCare` with the settings replaced (cluster-wide), `WriteRequest` = `HostCareRequest`;
  - `internal/hub/hostcare.go` (`HostCareSource` on Kubernetes: every node name → `NodeadmSource`; `RunHostCareOps` pushes `RunningOpsFor("primary")` = every running op to nodeadm every 60 s and on change, while the cluster setting is on);
  - `internal/httpapi/hostcare.go` (`PUT /api/servers/{id}/hostcare/node` `{"enabled"}`, `adminOnly`, audited `host.node_enabled`);
  - `cmd/hub/hostcare.go` (new: `hub hostcare cluster on|off`, `hub hostcare node <id> on|off`, `hub hostcare settings` (stdin), `hub hostcare status [--json]`, over the control socket like `cmd/hub/ha.go`);
  - `api/openapi.yaml` + the generated types;
  - `ui/apps/hub/lib/host-care/model.ts` (Kubernetes wording: "Settings apply to every node", the maintenance state, the `solo` note "single-node cluster: sign-in is down during the reboot"), `ui/e2e/host-care.spec.ts` (+ fixtures `kube_nodes`, `kube_node_off`, `kube_maintenance_wanted`).
- Test: Go tests for each, Vitest, Playwright

- [ ] **Step 1: Write the failing tests:**
  - `nodeadm_source_decodes_node_status`;
  - `nodeadm_source_settings_cluster_wide`;
  - `node_switch_audited`;
  - `hub_hostcare_cli_cluster_on` (the control-socket test harness);
  - Vitest `kube wording`;
  - Playwright `kube node off toggle`, `settings sheet says every node`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./... && cd ui && npm test && npm run build && cd e2e && npx playwright test host-care.spec.ts`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care on Kubernetes nodes through nodeadm; per-node switch; hub hostcare CLI"`

### Task 6: The CLI's Kubernetes branch (core)

**Files:**
- Modify: `scripts/lib/host.sh` (`_rt_is_kube` branches), `tests/test_cli.sh`

**Interfaces:**
- Consumes: `kube_ctl`, the Hub pod lookup of `ha_maintenance_cmd`, `_host_root`, plan 02's `host_settings_json`.
- Produces:
  - **`host enable` on the install host** (Kubernetes runtime, this host a node, i.e. `systemctl cat k3s.service` succeeds; else refuse with "host care on Kubernetes runs on the cluster's own nodes: run this on the install host"):
    1. the settings doc → `kube_ctl exec -i <hub pod> -c hub -- hub hostcare settings` (stdin);
    2. `hub hostcare cluster on`;
    3. as root, write `/etc/portcullis-hostcare/config.json` (`carrier: kubernetes`, `server` = this node's name, `holds_core: true`, `in_dir` = `out_dir` = `/var/lib/portcullis/nodeagent/hostcare`, `writer_uid: 0`, `operator`, `checkout`, `lock_file`, `runtime: kubernetes`).
    - No units: nodeagent runs it.
  - **`host enable --node <id>` / `host disable --node <id>`:** `hub hostcare node <id> on|off`.
  - **`host disable`:** `hub hostcare cluster off`. It waits up to 15 min for every node's status to disappear (nodeagent ran `disable`), printing each node that remains. The install host's `config.json` is removed only after its own node has disabled.
  - **`host status [--json]`:** `hub hostcare status --json`.
  - **`host run|reboot|clear-hold` on the install host** act on this node only (`hostcare` directly as root, as on a primary). `reboot` runs `hostcare request --kind … --actor <operator>` (§21.11: stored in hostcare's state), and the next `run` asks nodeadm for the window like any other reboot.

- [ ] **Step 1: Write the failing tests:**
  - `host_enable_kube_install_host` (stub `kube_ctl`: the calls and the stdin JSON);
  - `host_enable_kube_not_a_node_refuses`;
  - `host_disable_kube_waits_for_nodes`;
  - `host_node_switch`.
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host care on Kubernetes — cluster-wide from the install host, per-node switch"`

### Task 7: e2e — k3d and the HA VMs

**Files:**
- Modify (core):
  - `tests/e2e/e2e_ha.py`: scenario `ha_hostcare_settings_roundtrip`. Through the Hub API, PUT settings and a node off; nodeadm's `GET /v1/hostcare` (from the Hub pod) reflects both; the Hub's running-ops reach nodeadm within 60 s. No nodeagent host-care loop runs on k3d: its nodes are containers without systemd, and nodeagent runs `--probes-only`.
  - `tests/e2e/e2e_ha_vm.py`, scenarios:
    - `ha_vm_hostcare_enable`: `./portcullis host enable` on vm1 (the install host). Within 10 min every node has `/var/lib/portcullis-hostcare/prior.json` and a status in the Hub, `holds_core` true only on vm1.
    - `ha_vm_hostcare_reboot_one_at_a_time`: settings mode C, grace 1, a window from now + 2 min for 120 min, the clock offset (test build) past grace + 24 h, `/var/run/reboot-required` on vm2 and vm3. Assert:
      - at no sampled moment (every 10 s) do two nodes hold a window;
      - vm2 and vm3 each reboot once, drained first;
      - each status ends `healthy`;
      - each window ends;
      - the cluster's `ha status` is whole after each;
      - one node's status showed `maintenance_refused` with nodeadm's `another_window` text while the other held the window.
    - `ha_vm_hostcare_install_host`: vm1 needs a reboot. Assert a core backup before its window was asked, vm1 rebooted, sign-in back, `healthy`.
    - `ha_vm_hostcare_disable`: `./portcullis host disable` on vm1. Every node's prior compare passes (`.github/ci/hostcare-prior-check.sh` over the inventory's VMs), and no hostcare state is left.
  - `.github/ci/e2e-ha-vm-setup.sh`, for the host-care scenarios:
    - the hostcare test build goes into the nodeadm image;
    - before `ha_vm_hostcare_enable`, `hostcare-prior-check.sh snapshot <vm> before` on every VM, then plan 02's `freeze` (every real archive pinned at -1, the `pc-hc-e2e` fixture repo), so host care upgrades only the fixture;
    - after `ha_vm_hostcare_disable` (and in the job's `always()` collect when a host-care scenario ran), plan 02's `putback`, then `compare <vm> before final`. A difference fails the job, is shown in the summary, and leaves `/var/lib/e2e-hostcare-dirty` (`access` refuses the next run until a golden restore or a hand reset).
  - The scenarios go last in `main()` (they reboot nodes). They invalidate the keep stamp first (`keep-invalidate`), and `keep-save` refuses after a run that selected one, so a kept install never carries host-care state.
  - Main's ruling 2026-12-27: no k3d-side test of nodeagent's loop. k3d has no systemd and runs nodeagent `--probes-only`, so the loop is covered by Task 4's unit tests and these HA VM scenarios. `ha_hostcare_settings_roundtrip` stays: it tests only Hub ↔ nodeadm.

- [ ] **Step 1: k3d**

Run: `gh workflow run ci.yml --ref feat/host-care-kubernetes -f jobs=e2e-ha-k3d -f scenarios=ha_hostcare_settings_roundtrip` (core)
Expected: green.

- [ ] **Step 2: HA VMs, fresh**

Run: `gh workflow run ci.yml --ref feat/host-care-kubernetes -f runner=builder -f jobs=e2e-ha-vm -f vm_base=fresh -f scenarios=ha_vm_hostcare_enable,ha_vm_hostcare_reboot_one_at_a_time,ha_vm_hostcare_install_host,ha_vm_hostcare_disable`
Expected: green, and the put-back reports identical on all four VMs.

- [ ] **Step 3: Prove the drills are unharmed.** Run `gh workflow run ci.yml --ref feat/host-care-kubernetes -f runner=builder -f jobs=e2e-ha-vm -f vm_base=fresh`. Expected: green, all scenarios.

- [ ] **Step 4: Commit (core)** — `git commit -m "test(e2e): host care on Kubernetes (k3d round trip; HA VMs: one node at a time, install host, disable)"`

### Task 8: Contract §20 vectors, CLAUDE.md, CHANGELOG, PRs

- [ ] **Step 1: Re-run the vector match.** If `nodeadm_api_vectors.json` gained cases, it is byte-copied to the Hub's `internal/nodeadm/testdata/` in the same PR pair. Run `bash .github/ci/hostcare-vectors-match.sh`.
- [ ] **Step 2: Update core `CLAUDE.md`.** In the Kubernetes / HA bullets, add: the router's fourteen paths; `hostcare` in the nodeadm image, `join.sh` and `kube_first_nodeagent`; "a node speaks only for itself"; the maintenance route's three new refusals and `solo`. Add the CHANGELOG entry.
- [ ] **Step 3: Run the full checks in both repos, and open the PRs.** Merge the Hub first (nodeagent), then core.

## Self-review notes (planner)

- **Coverage.**
  - `join.sh` and the upgrade path: Task 3, and Task 4 (`upgrade.go`).
  - nodeagent hourly: Task 4.
  - nodeadm's own-node routes (status, settings fetch, maintenance request): Task 2.
  - Hub ↔ nodeadm: Tasks 1 and 5.
  - The install host enabling cluster-wide: Task 6.
  - Per-node off: Tasks 5 and 6.
  - Single-node cluster: Task 2 `solo`.
  - nodeadm's op lock counted: Task 2 `op_lock`, and Task 4 `nodeadm_lock`.
  - e2e on k3d and HA: Task 7.
- **Planner's calls in this plan:**
  - settings are cluster-wide;
  - nodeagent polls every 5 min;
  - "one node at a time" only in the host-care route;
  - a node never confirms a below-3-servers window;
  - an unhealthy node keeps its window until `maintMax`;
  - `solo` windows have no drain;
  - nodeagent writes `config.json` only when missing;
  - k3d tests only the Hub ↔ nodeadm round trip;
  - the unhealthy-node branch is unit-tested only, not on the shared HA VMs.
- **Rulings recorded (2026-12-27):**
  - the router's 14 paths: user ruling, accepted;
  - no k3d-side nodeagent test: main's ruling;
  - the HA VMs put back exactly: user ruling.
