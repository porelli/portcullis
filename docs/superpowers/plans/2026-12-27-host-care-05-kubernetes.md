# Host care — 05 Kubernetes nodes (the nodeagent carrier) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry host care to Kubernetes nodes. This covers:
- the `hostcare` binary sits on a node only while host care is on there (P5): `nodeagent hostcare enable` installs it (downloaded, or the file `join.sh --hostcare` staged and checked, V-round), the node-upgrade path replaces it only when present, and turning off removes it;
- nodeagent runs it hourly and on requests, on a node whose host care was turned on on that node;
- nodeadm gets the new node-identity routes (its own node only: status, settings fetch, maintenance request) and the Hub-facing routes;
- the Hub ↔ nodeadm settings, status and off orders;
- `./portcullis host enable` on the install host turns host care on for that node and writes the cluster settings; every other node is turned on on the node itself (`join.sh --hostcare`, or `sudo nodeagent hostcare enable`); the Hub can only turn nodes off;
- e2e on k3d (the Hub ↔ nodeadm round trip) and on the HA VMs (real installs and reboots, one node at a time).

**User rulings 2026-12-28 (binding here):**
- **U1:** a Hub-relayed reboot (a §21.4 request nodeagent writes) is rate-limited like an automatic one; a CLI reboot (`./portcullis host reboot` on the install host → `hostcare request`) never is, but counts as the last reboot (plan 01).
- **U2:** the Hub may only turn host care OFF. ON happens only on the node itself. nodeadm's `PUT /v1/hostcare` carries settings only; `POST /v1/hostcare/off` `{"node": "<id>" | "*", "actor"}` is the only switch, and it only turns off. No cluster-wide "enabled" flag exists. nodeadm turns an off into a one-shot off order per node `{"id": 16 hex, "actor", "at"}`, returned in that node's `GET /node/v1/hostcare` (`off`, kept 7 days). nodeagent runs its disable once per order id (U-round: one seen id, `HostCareDir/off-seen`, written only by an `enable` that turns host care on, from the order its GET returns, and gone with `HostCareDir` on disable), so a later local ON is never undone by an old order. nodeadm keeps the last off per node `{actor, at}`, and the Hub shows "turned off by <actor> at <time>".
- **U3:** while a node is off, nodeagent creates and writes nothing host-care related: its host-care directory exists only while the node is on. The one exception (contract 803fd60, §20.3): the local off's pending-notice marker `/var/lib/portcullis/nodeagent/hostcare-off-pending` (Task 4).
- **U4:** `GET /node/v1/hostcare` answers `{"v": 1, "enabled", "settings", "request", "off", "busy", "node_ready", "hostcare_sha256"}`: this node's data only, no running-ops document, no instance ids, no domain keys, no other node's data. `busy` (cluster-wide) replaces `running_ops` and `op_lock`. nodeagent writes the running-ops file from `busy` (an empty list, or one `cluster_busy` op). A node may enter maintenance itself only during its host-care window (or while a Hub-relayed reboot request for it is pending), at most once per 24 h (`outside_window`, `rate_limited`). nodeadm logs host-care windows (the last 100) and the Hub shows them.

**Controller rulings P1–P9 (2026-12-28, after the U-wave re-review; binding here, rules.md "Round after the U-wave re-review and the plans update"):**
- **P1:** nodeadm counts a node as on while it has a stored report **and** no unread off order (§20.2).
- **P2:** while nodeagent wants its window it re-POSTs `{"on": true}` on every poll. A repeat during its own open host-care window → `200` with that window. After an admin ended it early, the next `on` is a new entry (→ `rate_limited` within 24 h) → `maintenance.json` `refused` → §21.12 step 8 postpones. The repeat path checks `hostcare_off` first: a node turned off gets `409` even with an open window. `POST /v1/hostcare/off` does not end an open window itself; nodeagent sends `{"on": false}` after its `hostcare disable`.
- **P3:** on Kubernetes a CLI reboot (`./portcullis host reboot` on the install host) still needs nodeadm's maintenance grant, so nodeadm's window rule and once-per-24 h cap apply. hostcare's own 24 h limit never applies to it (§21.4 / §21.14 / §21.15).
- **P4:** nodeadm answers a not-newer settings PUT with `409 seq_not_newer` and an invalid one with `400` and the reader id. nodeadm gets a byte copy of `window_vectors.json` (it computes windows), so nodeadm's copies become 8 files and the match script's nodeadm list grows. An admin `on` over a host-care window takes it over (the owner becomes `admin`). A hostcare-only upgrade doesn't restart nodeagent.
- **P5 (U3):** `join.sh` fetches the hostcare binary only with `--hostcare` (V-round: it stages and checks it, and `nodeagent hostcare enable --binary-file` installs it). `sudo nodeagent hostcare enable` otherwise downloads `/node/hostcare-<arch>` and checks its sha256 from the GET answer. nodeagent's upgrade replaces it only when present. nodeagent removes it in its disable's step 6 (T-round: `hostcare disable` never unlinks its own binary).
- **P6:** the window uses the time zone nodeadm pins for the node from its first stored report after the node turned on. Later reports with another `tz` don't move it, and the Hub shows the pinned zone. The once-per-24 h cap is the hard bound. (Flagged to main.)
- **P7:** the 24 h cap reads a per-node `last_window_at`, kept apart from the 100-entry log.
- **P8:** `POST /v1/hostcare/requests` refuses an off node with `409 hostcare_off`.
- **P9:** the status body of nodeadm vector "maintenance on: outside the window, a reboot request pending" is fixed (`reboot.request.text` is a string). The vectors README's busy sentence names a removal under way. New GET `busy` cases cover the DB-upgrade hold, a removal and Hub ops > 5 min ahead. A new maintenance case covers an off node with its own open window → `409 hostcare_off`. These fixes, and nodeadm's byte copy of `window_vectors.json` (P4), are made in plan 00 (core PR #236) and are on main before this plan starts. This plan takes them as given and makes its tests pass on them. It makes no contract change of its own for them.
- **Superseded (rules.md "Superseded note"):** FR8's "nodeadm answers `running_ops: null` …" and FR9's "the Hub writes at most 255 ops … `nodeadm_lock`" are superseded by U4 (the `busy` flag, the `cluster_busy` op). This plan has no `running_ops` / `op_lock` in the node answer and no 255 cap.

**Architecture:**
- **nodeadm** (core, Go) adds `hostcare.go`. `nodeadm-state` key `hostcare` holds the cluster settings, the off orders, the last off per node, each node's `last_window_at` (the 24 h rule, P7), each on node's pinned time zone (P6) and the window log; node statuses and the Hub's running-ops are in memory. It has five internal `hub.control` routes and three signed public node routes, plus the binary download.
- **The maintenance route** wraps the existing `maintenanceOn` with new refusals (`hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`) and a `solo` path for single-node clusters. nodeadm records which route opened each window (`admin` / `hostcare`, FR5).
- **nodeagent** (Hub repo, `internal/nodeagent/host`) adds `RunHostCare` and the local switch `nodeagent hostcare enable|disable`:
  - on a node turned on locally: fetch the settings, write the files, run `hostcare enable` once;
  - run hourly, post the status;
  - ask for and end the maintenance window;
  - run the post-boot check at start;
  - act once on each off order (the disable procedure: `hostcare disable`, then nodeagent's gone-check and its step 6, which removes `config.json` and the binary (P5), then end its own window, P2).
- **The Hub** adds `nodeadmSource` and `PUT /api/servers/{id}/hostcare/node` (off only). Its control socket gets `hub hostcare cluster off`, `node <id> off`, `settings`, `status` (no `on`).
- **The CLI's Kubernetes branch** of `host enable|disable|status` goes through `kube_ctl exec <hub pod> -- hub hostcare …`, the `ha_maintenance_cmd` pattern, and `nodeagent hostcare enable|disable` for the install host's own node.

**Tech Stack:** Go (nodeadm, nodeagent, Hub), POSIX sh (`join.sh`), bash (CLI), Helm chart (`charts/portcullis`), Python e2e (`tests/e2e/e2e_ha.py`, `e2e_ha_vm.py`).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` (the Kubernetes row, "Kubernetes reboots", "Single-node cluster", "Main's calls" 2 and 3). **Contract:** plan 00 §21.1 (kubernetes rows), §21.4 / §21.14 / §21.15 (the CLI reboot on Kubernetes, P3), §21.5 (`cluster_busy`, U4), §21.7, §21.12 steps 4–5 and 8, §21.13 (kubernetes), §21.16 (cluster-wide settings, the off-only node switch), §21.17 (§20.2, §20.3 and §20.4 amendments), as amended for U1–U4 and P1–P9. Where this plan names a key the amended contract spells differently, the contract wins. **Depends on:** 01 (binary, `post-boot --health`), 02 (`host.sh`), 03 (`internal/hostcare`, `Source`, UI).

**Repos / branch / worktrees:** the same branch `feat/host-care-kubernetes` in both repos:
- core: `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-kubernetes/` (nodeadm, `join.sh`, chart, CLI, e2e);
- Hub: `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-kubernetes/` (nodeagent, Hub).

## Global Constraints

- **A node speaks only for itself.** Every public host-care route takes the node id only from `verifySignedAs` (the verified `node-cluster` certificate's CN and recorded serial). A body naming another node is `403`. No route lets a node name another node, read another node's status, or start another node's window. The GET answer carries no running-ops document, no instance id, no domain key and nothing about another node (U4); `busy` is one bit.
- **nodeadm's existing rules stay as they are** (quorum, the DB-upgrade hold, drains, `maintMax` 2 h, the operation lock). The host-care maintenance route only adds refusals. The existing `hub.control` maintenance route is unchanged.
- **Router `portcullis-node`** gets exactly the six new paths of §20.2 / §21.17 (fifteen in all). `tests/k8s_hardening.py` / `k8s_parity.py` pin the list. **User ruling 2026-12-27:** the growth from 9 to 14 public paths (the two hostcare binary downloads and the three signed node routes) is accepted as planned. **User ruling 2026-12-28** (relayed by the controller): the fifteenth, the signed local-off notice `POST /node/v1/hostcare/off` (contract 803fd60, same rate limits), is allowed as specified. Any other path still needs the user.
- **The HA test VMs are never left changed for the HA drills** (user ruling 2026-12-27). The host-care scenarios use plan 02 Task 7's `freeze` / `putback` / prior-check on all four VMs (Task 7 below).
- **Bodies** are strict, ≤ 64 KiB (`readBody`, `decodeStrict`). Errors use `{"error", "kind"}` per §20.2. Never a certificate, token or key in a log line.
- **nodeagent runs `hostcare` as root** (it is root already). It never passes it an argument built from nodeadm's answer, only fixed subcommands. Everything it writes into the hostcare dir is a typed re-encoding (`internal/hostcare.Encode*`).
- **On only on the node; off from the Hub or the node (U2, U3).** A node is on while nodeagent's host-care directory (`HostCareDir`), `prior.json`, `config.json` and the binary are all present and the config passes the strict reader with `holds_core` equal to nodeagent's `state.json` `adopted`, with no disable-in-progress marker `/var/lib/portcullis/nodeagent/hostcare-disabling`; off while none of the directory, the state dir, `config.json`, the binary or the disable-in-progress marker is present (the pending-notice marker may be); and incomplete otherwise, always while the disable-in-progress marker is present (V/W/X-rounds, Task 4; the loop finishes an incomplete node's off and never enables). Only `nodeagent hostcare enable` (run by `join.sh --hostcare`, by hand with sudo, or by `./portcullis host enable` on the install host) creates the directory. While the node is off nodeagent runs no `hostcare` subcommand, asks nodeadm nothing about host care, and writes no host-care file (except a local off's pending notice and its marker, Task 4). An off order (or `nodeagent hostcare disable`) runs `hostcare disable` (only when `prior.json` exists; nodeagent removes a leftover directory itself only when it doesn't), then removes `config.json` and the binary (T-round; the seen off-order id goes with `HostCareDir`). The hostcare binary is on the node only while it is on (P5): a node joined without `--hostcare` has no `/usr/local/lib/portcullis/hostcare`.
- **The install host holds the core.** Its `config.json` (`holds_core: true`, `operator` with `home`, `checkout`, `lock_file`) is built by `./portcullis host enable` and written by nodeagent from `--config-stdin`, never by the CLI (Tasks 4 and 6).

## Review Focus

- **Two nodes want a window in the same minute.** nodeadm serialises maintenance under `opMu`. The second must get `another_window`, and must succeed after the first window ends. Test `two_nodes_one_window` (Task 2) plus the HA VM scenario `ha_vm_hostcare_reboot_one_at_a_time`.
- **nodeadm restarts while a node is rebooting.** The in-memory running-ops and statuses are gone; `st.Windows` (with each window's opener), the off orders, the last offs, the grants and the window log survive in state. The rebooting node's window must end normally (nodeagent's off call after boot), while other nodes see `busy: true` (the Hub's document is missing) and nodeagent writes the `cluster_busy` op → no new window until the Hub's next push (≤ 60 s). Until a node posts its status again (≤ 10 min) it counts as off for `hostcare_off` (fail closed). The pinned time zones and `last_window_at` (P6, P7) are in state, so a restart neither moves a window nor resets the 24 h cap. Test `restart_mid_window` (Task 2, state reloaded in the harness).
- **An old off order and a later local ON.** An admin turns node n2 off; days later someone runs `sudo nodeagent hostcare enable` on n2 while the order (kept 7 days) is still in the answer. The order must not undo the new ON. `enable` (from off) writes the current order id into `HostCareDir/off-seen` once the directory exists; `disable` records nothing (U-round). Tests `local_enable_marks_old_off_order_seen`, `reenable_after_off_order_not_undone`, `off_order_runs_disable_once` (Task 4).
- **The off order races the node's own status post.** nodeadm refuses a status POST with `409 hostcare_off` while that node has an off order not yet delivered in a `GET` answer, so a status written before the node saw the order can't turn it back on. Tests `status_with_undelivered_off_409`, `status_after_delivered_off_turns_node_on` (Task 2).
- **A node's own window doesn't make it busy** (ledger ruling): `busy` counts another node's window, never the asking node's own, or §21.12 step 8's re-check would postpone every reboot right after its grant (solo included: "under the operation lock" covers only turning the window on). Test `busy_ignores_own_window` (Task 2).
- **The node comes back unhealthy.** nodeagent must not end the window (nodeadm expires it at `maintMax`, draining stays in force), and the hold is set. Test `unhealthy_keeps_window_until_maintmax` (Task 4). The HA VM scenario's unhealthy branch is covered by a unit test only (planner's call: an unhealthy k3s node on the shared HA VMs would break later scenarios).
- **A join code from before this change.** It has no `hostcare_sha256`, and `join.sh` must refuse it ("this join code predates host care: make a new one with ./portcullis node add"), with or without `--hostcare`. No back-compat, fail closed. Test `join_sh_refuses_code_without_hostcare_sha` (Task 3).
- **The binary nodeagent downloads on `enable`** (P5). It must match the `hostcare_sha256` of the signed GET answer before it is installed. A mismatch installs nothing, creates no directory, and exits 1. Test `local_enable_bad_sha_installs_nothing` (Task 4).
- **The time zone a node reports** (P6). A node that changes its `tz` after turning on can't move its window: nodeadm uses the zone pinned from the first stored report, and the 24 h cap bounds the rest. Test `maintenance_window_uses_pinned_tz` (Task 2).
- **The install host's own `config.json` being overwritten** by nodeagent after a nodeagent upgrade. W-round: nodeagent writes a config only in `enable` (from off) and in the disable procedure's put-back of a missing one; the join and the loop never write it. Test `nodeagent_keeps_existing_config` (Task 4).
- **An admin ends a host-care window early** through the existing admin route (P2, which settles the open question of the first plans update). nodeagent re-POSTs `{"on": true}` on every poll while it wants its window. While its own window is open, the answer is `200` with that window. Once an admin has ended it, the next `on` is a new entry, refused `rate_limited` within 24 h, so `maintenance.json` becomes `refused` and §21.12 step 8 postpones. Tests `maintenance_on_after_admin_end_rate_limited` (Task 2), `wanted_reposts_on_every_poll`, `admin_end_makes_maintenance_refused` (Task 4).

---

### Task 1: nodeadm — types, state, the Hub-facing routes, metrics

**Files:**
- Create: `nodeadm/hostcare.go`, `nodeadm/hostcare_test.go`
- Modify: `nodeadm/api.go` (the route table: `GET /v1/hostcare`, `PUT /v1/hostcare`, `POST /v1/hostcare/off`, `POST /v1/hostcare/requests`, `PUT /v1/hostcare/running-ops` through `s.internal(write, false, h)`), the state struct (a `HostCare *hostCareState` field under key `hostcare`; `st.Windows` entries gain `Opener string`, `admin` | `hostcare`, FR5), `nodeadm/metrics.go` (the families)
- Test: `nodeadm/hostcare_test.go`, `nodeadm/api_test.go` (the vectors from `nodeadm/testdata/hostcare/`, plan 00 as amended for U2 / U4)

**Interfaces:**
- Produces:
  - nodeadm's own copies of `Settings`, `Request`, `RunningOps` and the status envelope check, validated on `nodeadm/testdata/hostcare/*_vectors.json` with §21.1's reader rules (FR6: `bad_utf8`, the time grammar, integers) and the clock checks at nodeadm's clock on `PUT` and again when it answers (FR2). nodeadm can't import the Hub, so the copy is held equal by the vectors.
  - The status check verifies `v == 1`, `server == <node>`, the size, and that the body is a JSON object. The status is stored raw: the Hub decodes it strictly.
  - An invalid §21 document in any body → `400` `{"error": "<text>", "kind": "<reader id>"}` (FR9), nothing changed.
  - `type hostCareState struct { Settings *Settings; Offs map[string]offOrder /* {ID, Actor, At, Delivered bool} */; LastOff map[string]offRecord /* {Actor, At} */; LastWindowAt map[string]time.Time /* last_window_at: the node's last host-care grant, read by the 24 h cap (P7), kept apart from the log */; PinnedTZ map[string]string /* the zone of the node's first stored report after it turned on (P6) */; WindowLog []windowEntry /* {Node, OnAt, OffAt *time.Time, Why: "window"|"request"}, the last 100, display only */ }`, persisted. There is no `Enabled` and no `NodesOff` (U2). An off clears the node's `PinnedTZ` entry (the next ON pins afresh); `LastWindowAt` survives an off, so turning off and on again doesn't reset the 24 h cap.
  - **A node is on in nodeadm** while it has a stored report and no unread off order (P1, §20.2). ON is the node's own act, and its status post is how nodeadm learns of it. An off drops the report, so the node is off until it posts again after it has read the order.
  - In memory: `statuses map[string]nodeStatus{At time.Time; Raw []byte}`, `ops *RunningOps` with `opsAt`, and `requests map[string]Request` (one per node, cleared once the node's status shows it as `done` / `refused` / `expired`).
  - `func (s *Server) hostCareGet(w, r)`: `200` `{"v": 1, "settings": <§21.3>|null, "nodes": [{"node", "enabled", "reported_at": …|null, "status": <raw>|null, "zone": <the pinned time zone>|null, "last_off": {"actor", "at"}|null}], "windows": [{"node", "on_at", "off_at": …|null, "why": "window"|"request"}]}` (§20.2 exactly; every cluster node listed by name, `status` raw, `zone` = the pinned zone, P6; `windows` = the window log).
  - `hostCarePut`: body `{"settings": <§21.3>}` only (an `enabled` or `nodes_off` key is `400` `unknown_key`); `204`. The Hub writes seq = the stored seq + 1 (FR9). A stored seq ≥ the new one is `409` `seq_not_newer`, and an invalid settings document is `400` with the reader id as `kind` (P4).
  - `hostCareOff`: `POST /v1/hostcare/off` `{"node": "<id>" | "*", "actor"}`. For each targeted known node: a new order `{id: 16 random hex, actor, at: now, delivered: false}` (replacing an older one), `last_off = {actor, at}`, its stored report, metrics, pinned zone and pending request dropped (FR8). It does **not** end an open host-care window (P2): nodeagent sends `{"on": false}` after its `hostcare disable`, and an unhealthy or unreachable node's window still ends at `maintMax`. `204`; an unknown node `404 unknown_node`; `*` covers every known node. Orders older than 7 days are pruned.
  - `hostCareRequest` (`404 unknown_node`; `409 hostcare_off` for an off node, i.e. no stored report or an unread off order, P1 / P8), `hostCareRunningOps` (memory only).
  - `func renderHostMetrics(raw []byte, node string) []byte`. Its output without the label equals `nodeadm/testdata/hostcare/metrics_golden.prom` (and `metrics_golden_none.prom` for the source-`none` case, FR7). The `:9105` handler appends it for every stored status, so an off node has none (FR8).

- [ ] **Step 1: Write the failing tests:**
  - `TestHostCareVectors`;
  - `TestHostCarePutSettingsOnly` (U2: `{"enabled": true, …}` → 400 `unknown_key`);
  - `TestHostCarePutPersists` (state reloaded);
  - `TestHostCarePutSeqNotNewer409` (P4);
  - `TestHostCarePutInvalid400ReaderID` (P4: `{"error", "kind": "<reader id>"}`, nothing stored);
  - `TestHostCareOffOneNode` (order, last off, report, metrics and pinned zone dropped);
  - `TestHostCareOffLeavesOpenWindow` (P2: the node's host-care window is still in `st.Windows` after the off);
  - `TestHostCareOffKeepsLastWindowAt` (P7: off then on again, the 24 h cap still counts the earlier grant);
  - `TestHostCareNodeOnNeedsReportAndNoUnreadOrder` (P1: a stored report with an unread order reads as off);
  - `TestHostCareOffStarAllNodes`;
  - `TestHostCareOffUnknownNode404`;
  - `TestHostCareOffOrdersPrunedAfter7Days`;
  - `TestHostCareGetShowsLastOffAndWindowLog`;
  - `TestHostCareWindowLogKeeps100`;
  - `TestHostCareRequestOffNode409` (P8: no stored report, and a stored report with an unread order);
  - `TestHostCareGetShowsZoneAndWindows` (P6: each node's `zone`; the top-level `windows`; no `tz` or `window_log` key);
  - `TestHostCareRunningOpsClockChecks400` (FR2: `stale` / `future` kinds, `bad_time` only when malformed);
  - `TestHostCareNotLeader503`;
  - `TestHostCareFrontdoorRefused403`;
  - `TestHostMetricsGolden` and `TestHostMetricsGoldenNone` (FR7);
  - `TestRunningOpsMemoryOnly`.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go vet ./... && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): host-care cluster settings, off orders, statuses, running-ops (Hub routes) and metrics"`

### Task 2: nodeadm — the node's own routes and the maintenance request

**Files:**
- Modify: `nodeadm/hostcare.go`, `nodeadm/api.go` (public: `GET /node/v1/hostcare`, `POST /node/v1/hostcare/status`, `POST /node/v1/hostcare/maintenance`, `POST /node/v1/hostcare/off` via `s.public(write, h)`, each starting with `id, err := s.verifySignedAs(r, body, st, true)`; `GET /node/{file}` serves `hostcare-amd64` / `hostcare-arm64` from `/usr/local/lib/portcullis/hostcare-<arch>`), `nodeadm/maintenance.go` (an exported-in-package helper `maintenanceOnFor(ctx, id string, solo bool)` used by both routes)
- Test: `nodeadm/hostcare_test.go`, `nodeadm/maintenance_test.go`, `nodeadm/harness_test.go` (signed-request helper already used by the renew tests)

**Interfaces:**
- Produces:
  - **`GET /node/v1/hostcare`** (U4), `{"v": 1, "enabled", "settings", "request", "off", "busy", "node_ready", "hostcare_sha256"}`, about this node only:
    - `enabled` = this node is on (a stored report and no unread off order, P1);
    - `settings` (the cluster's), this node's pending `request`;
    - `off` = this node's off order `{id, actor, at}` while it is ≤ 7 days old, else `null`; answering it marks the order delivered (persisted);
    - `busy` (cluster-wide) = the Hub's running-ops document missing, `written_at` > 10 min old or > 5 min ahead of nodeadm's clock, or not empty; or `opMu` held (a `TryLock` probe released at once), the DB-upgrade hold, a removal under way, or **another** node holding a window. The asking node's own window never counts (ledger ruling);
    - `node_ready` from the API's Node condition;
    - `hostcare_sha256` from the image's files (computed once at start); nodeagent checks the binary it downloads on `enable` against it (P5);
    - no running-ops document, no `op_lock`, no instance id, no domain key, no other node's data.
  - **`POST /node/v1/hostcare/status`:** `403` when `server` ≠ id; `409 hostcare_off` (nothing stored) while this node has an off order not yet read, i.e. not yet carried by a GET answer, within its 7 days (controller ruling); `400` `{"error", "kind"}` for an invalid document; else stored (`204`), which makes the node on. The first stored report after the node turned on pins its `tz` (P6); later reports with another `tz` are stored but don't change the pinned zone.
  - **`POST /node/v1/hostcare/maintenance`** `{"on": bool}`:
    - **On**, refused in this order (FR5, U4):
      1. host care off for the node (P1: no stored report, or an unread off order) → `409 hostcare_off`. This comes first even when the node holds an open host-care window (P2);
      2. (controller ruling, P2) the node already holds its own open host-care window → `200` with that window's `{"until", "solo"}`, and nothing else is checked; nothing changes, no new grant, no log entry, `last_window_at` not touched. nodeagent repeats `on` on every poll while hostcare's `maintenance.state` is `wanted` or `granted` (§21.7), so this is the normal answer. Repeating while `granted` is what makes an early end or a takeover visible: once the window has ended (an admin ended it early or took it over, or `maintMax`), the next `on` is a new entry and goes through the checks below;
      3. `outside_window`: now is not inside the cluster settings' window, taken in the node's pinned time zone (P6: `PinnedTZ[id]`, §21.11 rules), and no Hub-relayed reboot request for this node is pending in `requests`. No settings or no pinned zone → refused too ("host care can start maintenance only in its window"). A CLI reboot on the install host is not Hub-relayed, so it waits for the window (P3);
      4. `rate_limited`: this node was granted a host-care window less than 24 h ago (`LastWindowAt[id]`, P7; never read from the log);
      5. `op_running`: the Hub's running-ops document missing, stale, ahead or not empty ("a Portcullis operation is running (or the Hub hasn't reported for 10 minutes)");
      6. `admin_window`: an admin-opened window is open on this node;
      7. `another_window`: another node holds a window ("node <x> is in maintenance: one node at a time");
      8. then the window itself:
         - a single-node cluster (exactly one node, it is this one) → `solo`: under `opMu`, with `refuseDBHeld` and no removal op, record the window `{Since, Until: now+maintMax, Opener: hostcare}` without cordon or drain, then `200 {"until", "solo": true}`;
         - otherwise `maintenanceOn(ctx, id, confirm=false)` with its refusals passed through by kind (`db_upgrade`, `being_removed`, `last_server`, `quorum_lost`, `confirm_needed`) → the window recorded with `Opener: hostcare`, `200 {"until", "solo": false}`.
      - **Refusal texts fit §21.7's `why`** (≤ 200 characters), because nodeagent writes them there unchanged. nodeadm builds each `error` text from a fixed template, and a node name in it (`another_window`'s "node <x> …", or a passed-through `maintenanceOn` text) is cut to fit: the name is shortened to its first characters plus `…`, never the template. The whole text is then checked ≤ 200 characters (in runes) before it is sent. Test `maintenance_refusal_text_fits_why` (a 253-character node name in `another_window` → ≤ 200 characters, the template intact).
      - A grant sets `LastWindowAt[id] = now` and appends a window-log entry `{node, on_at: now, off_at: null, why: "window" | "request"}` (`request` when a pending request allowed it outside the window).
    - **Off:** ends the window only when host care opened it (`maintenanceEnd`, the log entry's `off_at` set) → `204`; an admin window or no window → `204`, nothing changes (FR5). A window ending at `maintMax` sets `off_at` too.
  - Planner's call: a node never confirms a below-3-servers window (`confirm_needed` stays a refusal for host care). Only an admin's `./portcullis ha maintenance … --confirm` may accept that risk.
  - P4 (was a planner's call for a deferred minor of plan 00): an admin `on` over a host-care window on the same node takes the window over: its `Opener` becomes `admin`, its log entry gets `off_at`, and host care's later `off` leaves it alone. The node's next `on` is then a new entry, and within 24 h it is refused in §20.2's order: `outside_window` when now is outside the window and no request is pending, else `rate_limited`. `rate_limited` is step 4 and `admin_window` step 6, so the cap answers first. Vector "maintenance on: again after an admin took its window over" pins it. It is never `admin_window` within those 24 h, even while the admin's window is open. The admin route's API is unchanged.
  - **`POST /node/v1/hostcare/off`** (contract 803fd60, §20.2 "A local off"): the node's notice that host care was turned off on it (`sudo nodeagent hostcare disable`). The body is exactly `{}`: any key → `400` `unknown_key`. nodeadm drops this node's stored report (and its `:9105` metrics), its pinned zone (`PinnedTZ[id]`) and any reboot request it holds for it, persists, and audits a local off of that node. It makes **no** off order and **no** `last_off`, and touches no window (nodeagent ends its own, Task 4). `204`, also when nothing is stored; a repeat changes nothing and answers `204` again. There is no "on" form.
  - **Rate limits** (R10, FR9): the signed `GET` and the three `POST`s take nodeadm's per-source and global limits before any work (`429` without `kind`).
  - **The window maths** in nodeadm (Go, `time.LoadLocation` with `time/tzdata` embedded, so the image needs no zoneinfo) follow §21.11; they are tested on `nodeadm/testdata/hostcare/window_vectors.json`, the byte copy plan 00 (core PR #236) already added to nodeadm's 8 files and to `hostcare-vectors-match.sh`'s nodeadm list (P4). This plan only reads it.

- [ ] **Step 1: Write the failing tests** (signed requests by the harness's node identities):
  - `node_get_own_settings`;
  - `node_get_has_no_other_node_data` (U4: the answer's keys are exactly the eight; no op key, instance id or other node's name in the bytes);
  - `node_get_busy_cases` (one case per `busy` source, and `false` when none; runs plan 00's P9 vectors for the DB-upgrade hold, a removal under way and Hub ops > 5 min ahead);
  - `busy_ignores_own_window` (ledger ruling, solo included);
  - `node_get_off_order_marks_delivered`;
  - `status_with_undelivered_off_409` and `status_after_delivered_off_turns_node_on`;
  - `node_status_other_server_403`;
  - `unsigned_403`;
  - `replayed_nonce_403`;
  - `maintenance_refusal_order` (a state with every fault, removed one by one: `hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`, then the existing kinds);
  - `maintenance_outside_window_409` (DST: a Europe/Berlin node, the R6 example);
  - `maintenance_window_uses_pinned_tz` (P6: the first report pins Europe/Berlin; a later report with Pacific/Kiritimati doesn't move the window);
  - `maintenance_off_node_with_open_window_409` (P2: an off order arrives while the node holds its window; the repeat `on` → `409 hostcare_off`, not `200`; plan 00's P9 maintenance vector);
  - `maintenance_on_after_admin_end_rate_limited` (P2: an admin ends the node's window; the next `on` inside the window → `rate_limited`);
  - `maintenance_on_after_admin_takeover_rate_limited` (P4, vector "maintenance on: again after an admin took its window over": an admin takes the node's window over and it is still open; the next `on` inside the window → `rate_limited`, not `admin_window`);
  - `maintenance_rate_limit_reads_last_window_at` (P7: the 100-entry log rotated past the grant; still `rate_limited`);
  - `host_care_off_does_not_end_window` (P2: `POST /v1/hostcare/off` leaves `st.Windows` alone; nodeagent's `off` ends it);
  - `maintenance_pending_request_allows_outside_window` (log `why: request`);
  - `maintenance_no_status_or_settings_409_outside_window`;
  - `maintenance_once_per_24h` (`rate_limited` at 23 h, granted at 24 h 1 min);
  - `maintenance_repeat_on_own_window_200` (the same window back, no second log entry, no new grant time);
  - `maintenance_admin_window_409`;
  - `maintenance_off_leaves_admin_window` (FR5: `204`, window unchanged);
  - `admin_on_takes_over_hostcare_window`;
  - `window_log_records_on_off_and_why` (off by route and by `maintMax`);
  - `two_nodes_one_window`;
  - `maintenance_solo_no_drain` (the cluster of one: no cordon call on the fake API);
  - `maintenance_passes_quorum_refusals`;
  - `maintenance_off_ends_window`;
  - `restart_mid_window`;
  - `local_off_drops_report_zone_and_request` (vector "local off: drops the report, the pinned zone and the request": a node with a stored report, `:9105` metrics, a pinned zone and a pending reboot request → `204`; all four gone, the audit line a local off, no off order, `last_off` unchanged, an open host-care window unchanged);
  - `local_off_repeat_nothing_stored_204` (vector "local off: again, nothing stored (a retried notice)": `204`, nothing changes);
  - `local_off_key_in_body_400` (vector "local off: a key in the body is refused": `{"on": true}` → `400` `{"error": "unknown key on", "kind": "unknown_key"}`, nothing dropped);
  - `node_hostcare_routes_rate_limited` (R10 / FR9; the local-off route included);
  - `download_hostcare_arch` (and `404` for `hostcare-riscv`);
  - `TestWindowVectors` (`window_vectors.json`, nodeadm's byte copy from plan 00, P4).
  - The P9 vectors come from plan 00 (core PR #236, on main before this plan starts): the fixed status body of "maintenance on: outside the window, a reboot request pending" (`reboot.request.text` a string), the README's `busy` sentence naming a removal, the `busy` cases "GET: the DB-upgrade hold (busy)", "GET: a removal under way (busy)" and "GET: the Hub's ops 6 min ahead (busy)", and the maintenance case "maintenance on: host care off, its own host-care window still open" (→ `409 hostcare_off`). `TestHostCareVectors` and the tests above run them as given. This plan never edits those files; a disagreement goes back to plan 00.
  - Add the cases to `nodeadm_api_vectors.json`, the existing contract file, if §20.2 requires every kind there; plan 00's `nodeadm_vectors.json` holds the host-care ones. This plan adds only the vectors plan 00 left to it (ledger) and that plan 00's U wave and PR #236 don't already have: the window opener (FR5), dropped reports (FR8), the status POST from an off node (`409 hostcare_off`), the new kinds `outside_window` / `rate_limited`. The three local-off cases ("local off: drops the report, the pinned zone and the request", "local off: again, nothing stored (a retried notice)", "local off: a key in the body is refused") are already in core dcb20d9b (`nodeadm/testdata/hostcare/nodeadm_vectors.json` and hostcare's copy): this plan runs them, never adds them. It checks main first and adds none twice.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): node-identity host-care routes; maintenance in the window, once per 24 h, one node at a time; solo clusters; window log"`

### Task 3: The image, `join.sh`, the join code, the router and the first node

**Files:**
- Modify (core):
  - `nodeadm/Dockerfile`: `COPY --from=hostcare --chmod=0444 /hostcare-linux-amd64 /usr/local/lib/portcullis/hostcare-amd64` and the same for arm64;
  - `nodeadm/enrol.go`: the code's `HostcareSHA256 agentSums` under `json:"hostcare_sha256"`;
  - `nodeadm/join.sh`: a code without `hostcare_sha256` refuses (with or without the option). **The host-care option `--hostcare`** (user ruling 2026-12-28, U2; P5): only with it, after the nodeagent check, download `$endpoint/hostcare-$arch` into a root-only `mktemp` file, check it against `hostcare_sha256` (before any `install`), and once the node has joined and nodeagent runs, `nodeagent hostcare enable --binary-file <tmp>` (Task 4: it checks the file against the GET answer's sha again and installs it itself, under its lock), then remove the temp file. V-round: join.sh never puts the binary at `$AGENT_DIR/hostcare` itself, because a binary there before the enable would make the node incomplete (Task 4) and the enable would refuse. Without it the node joins with host care off: no binary, no host-care directory, `config.json` or state (U3, P5);
  - `scripts/lib/node.sh`: `./portcullis node add` prints the join command and, under it, "add --hostcare to turn host care on for that node" (planner's call: the option is the joiner's choice, so the code itself carries no flag);
  - `.github/workflows/images.yml`: build `portcullis-hostcare` first, then nodeadm with `build-contexts: nodeagent=…,hostcare=docker-image://<the hostcare image by digest>`;
  - `.github/ci/e2e-ha-k3d-phases.sh` and `.github/ci/e2e-ha-vm-setup.sh` (`--build-context hostcare=docker-image://portcullis-hostcare:ci`, built with `HOSTCARE_TEST_BUILD=1` for the VM job);
  - `charts/portcullis/templates/_helpers.tpl` (or wherever `portcullis-node`'s path list is) with the six new paths (`/node/hostcare-amd64`, `/node/hostcare-arm64`, `/node/v1/hostcare`, `/node/v1/hostcare/status`, `/node/v1/hostcare/maintenance`, `/node/v1/hostcare/off`: fifteen in all);
  - `tests/k8s_parity.py` / `tests/k8s_hardening.py` (the pinned list);
  - `scripts/lib/node.sh`: `kube_first_nodeagent` does **not** install `hostcare` (P5): on the install host the binary arrives with `./portcullis host enable`, through `nodeagent hostcare enable`'s download (Task 6);
  - `tests/test_cli.sh` (join.sh's argv grep still clean; `join.sh` cases with a fake `curl`).

**Interfaces:**
- Produces:
  - every new join code carries `hostcare_sha256`;
  - a node has `/usr/local/lib/portcullis/hostcare` only while host care is on there (P5): after `nodeagent hostcare enable` (by hand, or run by `join.sh --hostcare` with its staged copy), never after a plain join, `up` or `kube check`.

- [ ] **Step 1: Write the failing tests:**
  - `join_sh_hostcare_stages_binary` (with `--hostcare`: fake `curl` serving both files, a fake `sha256sum`; the hostcare file staged in a temp file, never at `$AGENT_DIR/hostcare`, and handed to the fake `nodeagent hostcare enable --binary-file`; the temp file gone afterwards);
  - `join_sh_refuses_bad_hostcare_sha` (with `--hostcare`: nothing installed, not even nodeagent: the hostcare check moves before any `install`);
  - `join_sh_refuses_code_without_hostcare_sha` (with and without `--hostcare`);
  - `join_sh_hostcare_flag_turns_node_on` (a fake `nodeagent` records `hostcare enable` after the join);
  - `join_sh_without_hostcare_flag_leaves_off` (P5: no `hostcare-$arch` download, no `$AGENT_DIR/hostcare`, no `nodeagent hostcare` call, no `/var/lib/portcullis/nodeagent/hostcare`);
  - `node_add_prints_hostcare_option`;
  - `TestCodeHasHostcareSums` (nodeadm);
  - `portcullis_node_paths_fifteen` (k8s_hardening);
  - `kube_first_nodeagent_no_hostcare` (stubs, P5: no hostcare binary installed on the install host by `up` / `kube check`).
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh && cd nodeadm && go test -race ./... && cd .. && python3 tests/k8s_hardening.py && python3 tests/k8s_parity.py`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): ship hostcare in the image; join.sh --hostcare stages it for nodeagent hostcare enable"`

### Task 4: nodeagent runs host care (Hub repo)

**Files:**
- Create: `internal/nodeagent/host/hostcare.go`, `internal/nodeagent/host/hostcare_test.go`
- Modify:
  - `internal/nodeagent/host/agent.go` (constants `HostCareBinary = "/usr/local/lib/portcullis/hostcare"`, `HostCareDir = StateDir + "/hostcare"`);
  - `serve()` (start `RunHostCare`, and `PostBoot` once before it);
  - `internal/nodeagent/host/upgrade.go` (`UpgradeAgent` body `{amd64, arm64, hostcare_amd64, hostcare_arm64}`: hostcare replaced the same way, temp + rename, **only when `HostCareBinary` is present** (P5); answer `current` / `upgraded`);
  - `internal/nodeagent/api.go` (the wire types);
  - core `nodeadm/clients.go` / `addresses.go` (`upgradeAgent` sends the hostcare sums).

**Interfaces:**
- Consumes: `joinSigner.headers` (signed requests), `internal/hostcare.Encode*` / `Decode*`, the §21.17 node routes.
- Produces:
  - **The node's host-care state** (V-round), read from disk only (`-e || -L` for each path), never from nodeadm:
    - **on:** `HostCareDir`, `P = /var/lib/portcullis-hostcare/prior.json`, `/etc/portcullis-hostcare/config.json` and `HostCareBinary` are all present (W-round; present = `-e || -L`), **and** `config.json` passes `hostcare`'s strict config reader with `holds_core` equal to `state.json`'s `adopted` (X-round; a missing or false `adopted` = a joined node, so `holds_core` must be `false`), **and** the disable-in-progress marker is absent (Y-round);
    - **off:** none of `HostCareDir`, the state dir `S = /var/lib/portcullis-hostcare`, `/etc/portcullis-hostcare/config.json`, `HostCareBinary` or the disable-in-progress marker `/var/lib/portcullis/nodeagent/hostcare-disabling` is present (the pending-notice marker may be);
    - **incomplete:** anything else that isn't off, and always while the disable-in-progress marker is present (Y-round, even when everything else is gone): a disable that crashed, a crashed enable (`HostCareDir` without `P`), an on node whose config or binary went missing, a config the strict reader refuses, a config whose `holds_core` doesn't match `adopted` (e.g. a crash after the disable's step-1 rewrite left `holds_core: false` on the adopted install host), a disable that stopped part-way (`HostCareDir` gone, `S`, config or binary left), a config or binary alone.
    **`state.json`** (`/var/lib/portcullis/nodeagent/state.json`, X-round): missing or unreadable → `hostCareState` returns an error and no state: `nodeagent hostcare state` exits 1 with that error and prints no state word, both `enable` forms (plain and `--config-stdin`) exit 1 with nothing changed, and the loop doesn't run at all (nodeagent without its `state.json` isn't joined), so nothing starts a disable from this condition; inside a readable file a missing or `false` `adopted` means a joined node, `true` the install host.
    `func hostCareState() (HostCareState, error)` (`on`, `off`, `incomplete`) is the one reader; the loop, `enable`, `PostBoot` and plan 05 Task 6's CLI (through `nodeagent hostcare state`, which prints the word and exits 0, or on a reader error prints the error and exits 1) use it.
  - **The local switch** (user ruling 2026-12-28, U2), `nodeagent hostcare enable|disable|state` (new subcommands of the nodeagent binary, root only; exit 0 done, 1 failed, 2 usage, 6 busy, i.e. the nodeagent host-care lock or hostcare's own lock is held):
    - **the nodeagent host-care lock** (R-round): `/run/portcullis-nodeagent-hostcare.lock` (root `0600`, `flock(LOCK_EX)`). `enable` and `disable` hold it for their whole run, waiting up to 60 s for a loop round to finish, else exit 6 "a host-care round is running; try again". Each loop round takes it with `LOCK_NB` and skips the round when it is held. So while a local enable or disable is in progress the loop makes no GET, writes no file and **never posts a status**: a half-made `HostCareDir` can't be reported as on;
    - `enable` reads the state first, under the lock (V-round). **On:** print "host care is already on", exit 0, change nothing and record nothing (no GET, no seen id); an off order still pending for the node is not touched, and the loop runs it as usual. **Incomplete:** print "an earlier enable or disable didn't finish; run sudo nodeagent hostcare disable", exit 1, change nothing. Only **off** goes on. The install host's CLI hands its own config in with `--config-stdin` (Task 6), which `enable` writes under the lock after this check, so a config written ahead of the enable never makes the node incomplete;
    - **the install host** (contract §20.3): nodeagent's own `/var/lib/portcullis/nodeagent/state.json` has `"adopted": true` (`State.Adopted` in `internal/nodeagent/host/agent.go`, set only by `nodeagent adopt`, which core's `kube_first_nodeagent` runs for init's host). No new marker, no new route. There a plain `nodeagent hostcare enable` without `--config-stdin` exits 1 with "this is the install host: turn host care on with ./portcullis host enable" and changes nothing; its config comes from the CLI (`holds_core: true`). A missing or unreadable `state.json` → exit 1, nothing changed, for both enable forms (fail closed); in a readable one a missing `adopted` reads `false`;
    - **`--config-stdin`** (W-round) is read and checked before the GET and before anything is installed: it must decode with `hostcare`'s strict config reader and is pinned to `carrier: kubernetes`, `runtime: kubernetes`, `server` = the node id in nodeagent's `state.json`, `in_dir` = `out_dir` = `/var/lib/portcullis/nodeagent/hostcare`, and `holds_core` = that state's `adopted`. Any mismatch → exit 1, nothing changed, the bad field named;
    - `enable` from off first makes one signed `GET /node/v1/hostcare` (nodeadm unreachable → exit 1, nothing created). Its answer's `off.id`, if any, is written as the seen id only once `HostCareDir` exists (below), so an order that predates the local ON can never undo it. `disable` makes that GET only for step 1 (below) and records nothing;
    - `enable` (P5; from off, so `HostCareBinary` is never there yet): copy the file `--binary-file` names (`join.sh --hostcare`'s staged copy; opened without following symlinks, a regular file, `fstat`-checked) into a root-only temp file of its own (W-round: the check and the install use only that copy, never the named path again), or else download `/node/hostcare-<arch>` from nodeadm's endpoint into a root-only temp file; check the temp file's sha256 against the GET answer's `hostcare_sha256[<arch>]`, then `install -m 0755 -o root -g root` (temp + rename); a mismatch installs nothing, creates no directory and writes no seen id, exit 1 (the bad-sha exit comes before `HostCareDir` exists, so nothing is left while off). Then create `HostCareDir` (`0:0` `0700`), write the seen id `HostCareDir/off-seen` when the GET answer had an `off` order (below), write `config.json` (the `--config-stdin` one when given, already checked above, else `holds_core: false`; an off node has none), `hostcare enable`, one `hostcare run`, post the status (which makes the node on in nodeadm). nodeadm unreachable → exit 1, nothing created or downloaded (fail closed). **`hostcare` busy during `enable`** (its exit 6: another `hostcare` holds `/run/portcullis-hostcare.lock`) runs the same cleanup as any other failure (Y-round): nodeagent prints "hostcare is busy (another run holds its lock); try again", cleans up as below and exits 6 (the code passed through). For `disable`, exit 6 removes nothing but a config its step 1 rewrote. **Any `hostcare` failure during `enable`**, any non-zero exit, 6 included (controller ruling I2, Y-round): `hostcare` has already restored what it changed (§21.14). nodeagent then removes the `HostCareDir` it created (with `off-seen` in it), the `config.json` it wrote (its own or the `--config-stdin` one) and the binary, and exits with hostcare's code (1, or 6 when busy) without posting a status. The binary goes whether it was downloaded or came from `--binary-file` (an `enable` on an on or incomplete node never gets here: it changes nothing, above). So the loop, which reads the state, never sees the node as on, and nothing host-care related is left (U3);
    - `disable` runs **the disable procedure** (contract §21.15, S-round; the same as plan 02 Task 4's steps 3–6 with nodeagent as the carrier, `S = /var/lib/portcullis-hostcare`, `P = S/prior.json`, the tree = `HostCareDir`). There are no units to stop: the loop is held off by the lock.
      0. **the disable-in-progress marker** (Y-round): before step 1 (contract step 3), on every path (a local disable, an off order, the loop finishing an incomplete node), write `/var/lib/portcullis/nodeagent/hostcare-disabling` (`0:0` `0600`, empty, outside `HostCareDir`, `fsutil.WriteFileAtomic`; already there → kept; contract §21.1's file table row: kubernetes only, written by nodeagent's disable before step 3, removed after step 6, read by nodeagent). It is removed only after step 6 is done. So a disable that crashes or stops part-way, even one that already removed everything else, leaves the node **incomplete**, never off, and the loop finishes it;
      **Without a readable `state.json`** (Y-round), a local `nodeagent hostcare disable` still runs steps 0–6. This is checked first (contract 60c76bd): if step 1 would have to rewrite a missing `config.json`, or re-download a missing binary (that needs a signed GET), it exits 1 before changing anything (the disable-in-progress marker not written either). It ends no window, sends no local-off notice (nodeadm can't be reached without the node's identity) and writes no pending-notice marker;
      1. **`P` present, binary missing:** re-download it exactly as `enable` does (`/node/hostcare-<arch>`, checked against the GET answer's `hostcare_sha256`, temp + rename, `0755` `0:0`). Nodeadm unreachable or a mismatch → exit 1, nothing more changed. **`P` present, config missing:** nodeagent rewrites `config.json` the way `enable` writes its own (`holds_core: false`, on the install host too: `hostcare disable` never reads `holds_core`, confirmed by the controller; W-round, the CLI never writes or removes the kubernetes config at disable time). If the procedure then stops before step 6, with exit 1 or exit 6 (X-round), nodeagent removes the config it rewrote here again, so a failed or busy disable leaves no config it made (W-round);
      2. **`P` present:** `hostcare disable`. Exit 6 → exit 6, nothing removed but a config step 1 rewrote (X-round). Any other failure → exit 1, nothing more changed, its stderr passed through (an invalid `P` gives plan 01's fix-by-hand message). On success hostcare has removed `<in>` / `<out>` (= `HostCareDir`) and, last, `S` with `P` its last file (§21.14); it never touches its own binary or `config.json` (T-round);
      3. **`P` absent** (`! -e P && ! -L P`; a dangling symlink or a `P` of another type is not absent: it goes to step 2 and `hostcare disable` refuses it as invalid): this step itself removes nothing. It only notes whether `S` is there: **`S` present** → the warning "no prior.json: the package-manager configuration was not restored; check it by hand" and exit 1 at the end (after steps 4–6); **`S` absent** → an earlier disable succeeded, no warning;
      4. **only when `P` was absent** (T-round): remove what is left: the leftover `HostCareDir` (when `-e || -L`) and `S` (when `-e || -L`). Refuse (exit 1, nothing more removed) when `/proc/self/mountinfo` lists a mount at or under either. A symlinked one has only the link unlinked, and nodeagent says so. Otherwise remove each recursively through directory descriptors (`unix.Openat` `O_DIRECTORY|O_NOFOLLOW`, `Unlinkat`; no symlink followed, no other filesystem crossed). After a successful `hostcare disable` this step is skipped: nodeagent never removes a tree hostcare left behind;
      5. **the gone-check** (`-e || -L`) on `HostCareDir` and `S`: still there → exit 1 naming it (also when `hostcare disable` succeeded but left the tree);
      6. only then remove `/etc/portcullis-hostcare/config.json` whatever its `holds_core` (W-round: the install host's included; nodeagent wrote it there too, from `--config-stdin`), `/etc/portcullis-hostcare` when empty, and the binary `HostCareBinary` (`lstat`: a regular file is removed, a symlink only unlinked). nodeagent removes the binary here on every path, `P` present or not (T-round: `hostcare disable` never unlinks itself).
      7. **after step 6**: remove the disable-in-progress marker (Y-round), so the node reads off.
      The seen id needs no step of its own: `off-seen` lives in `HostCareDir` and goes with it (in step 2 or 4). Once step 6 is done (a local disable or the loop's off order alike), `POST …/maintenance {"on": false}` when nodeagent holds a granted window (P2); a local disable then sends the notice below. It works with nodeadm unreachable except in 1 (the window call is then skipped and the window ends at `maintMax`). A re-run after an interrupted step 6 finishes, exit 0.
    - **The local off's notice** (contract 803fd60, §20.3; except a local disable without a readable `state.json`, which ends no window, sends no notice and writes no pending-notice marker, above): after a **local** `nodeagent hostcare disable` that completed step 6 (exit 0, and also the `P`-absent branch that ends with exit 1 and the "not restored" warning: host care is off either way, T-round), nodeagent first ends its own open host-care window (`POST …/maintenance {"on": false}`, above), then sends the signed `POST /node/v1/hostcare/off` `{}`, so nodeadm drops the node's report, metrics, pinned zone and held request. When nodeadm can't be reached or answers anything but `204`, the disable keeps its exit code (0, or 1 for the warning branch) and prints a line saying the notice is pending: nodeagent writes the pending-notice marker `/var/lib/portcullis/nodeagent/hostcare-off-pending` (`0:0` `0600`, empty, outside `HostCareDir`, through `fsutil.WriteFileAtomic`; contract §21.1's file table row: kubernetes only, written by nodeagent for a local off nodeadm didn't take, read by nodeagent), and the loop resends the notice (below) until nodeadm answers `204`, then removes the marker. A disable that stops before step 6 is done (exit 1 or 6) sends no notice and writes no pending-notice marker: the node is left **incomplete** (its disable-in-progress marker stays), and the loop finishes it, sending the notice then (Z-round). The exception, as for an off order below: a stop before the disable-in-progress marker is written (the 60 s lock-wait exit 6, or the no-`state.json` exit 1) changes nothing, and the node stays as it was. **An off order sends no notice** and writes no marker: nodeadm already dropped the report. **A pending notice is never dropped** (Z-round): `enable` (from off, after the lock and the state check, before the download) first tries to send the owed notice once; a `204` removes the marker, anything else keeps it and the enable carries on (a failed enable keeps it too). While the node is on, every loop round sends a pending notice at its start (step 0, before the GET, with or without a run, so always before its status post) and removes the marker on `204`, so nodeadm drops the stale report before the new one arrives.
    - **The seen off-order id** (U-round): one id only, in `<in>/off-seen` = `HostCareDir/off-seen` (contract 81a5146: `0:0` `0600`, exactly 16 lowercase hex characters and a newline, through `fsutil.WriteFileAtomic`). It is read with `openat(HostCareDir fd, "off-seen", O_RDONLY|O_NOFOLLOW)` and `fstat`: a symlink, a file of any other type, or malformed content counts as no seen id (V-round). Only `enable` writes it, and only when it turns host care on from off, after `HostCareDir` exists. It goes with `HostCareDir` (`hostcare disable`, the leftover removal, the I2 cleanup), so an off node keeps no seen id: the pending-notice marker is the only host-care state it keeps. An off order that reaches a node while it is off is a no-op and is recorded nowhere (an off node makes no `GET`; `enable`'s own GET is the only one that sees such an order, and records it as it turns on). `disable` records nothing; its GET only serves step 1's re-download.
  - `func RunHostCare(ctx context.Context, d Deps)`. The loop:
    - the loop runs only while nodeagent's `state.json` is readable (X-round): without it there is no loop and no round, and nothing starts a disable from that condition;
    - every 5 min, under the nodeagent host-care lock (a held lock skips the round), it first reads the node's state (above, V-round); a reader error ends the round with nothing done:
    - **off:** nothing host-care related — no `GET`, no file, no `hostcare` subcommand (U3). The one exception: while the pending-notice marker exists, the round sends `POST /node/v1/hostcare/off` `{}` once; a `204` removes the marker, anything else leaves it for the next poll. Without the marker an off node makes no request at all;
    - **incomplete:** the round finishes the off, a node with the disable-in-progress marker included (a crashed disable of any kind). An existing pending-notice marker is resent this round too, before the procedure (a `204` removes it). It runs the disable procedure (above; contract §21.15 steps 3–6, with the marker written first and removed after step 6), which ends nodeagent's own window right after step 6 (`POST …/maintenance {"on": false}` when it holds a granted one). Once step 6 is done it sends the local-off notice (`POST /node/v1/hostcare/off` `{}`; not reachable or not `204` → the pending-notice marker, as for a local disable), so nodeadm drops a report the node may have posted before it stopped. It makes no `GET` (except the procedure's own step 1 re-download), writes no `<in>` file, posts **no status**, and never runs `hostcare enable`: the loop never turns host care on. A procedure that stops before step 6 leaves the node incomplete, and the next round tries again;
    - **on:** every 5 min (planner's call: a Hub "reboot now" reaches the node within 5 min), and at once after a `wanted` status. Each round holds the nodeagent host-care lock (above) from its GET to its status post; a held lock skips the round. A `hostcare` subcommand answering exit 6 (busy) ends the round without a status post, and the next round retries:
      0. **a pending notice first** (final round): when the pending-notice marker exists, send `POST /node/v1/hostcare/off` `{}` at the start of every round, before step 1 and whether or not the round runs `hostcare` (a `204` removes the marker; anything else keeps it and the round goes on);
      1. `GET /node/v1/hostcare`;
      2. **an off order** whose `id` is not the seen id in `off-seen`: run the disable procedure (above). The order counts as done once step 6 completes, the `P`-absent branch that ends with exit 1 and the warning included. Right after step 6, nodeagent ends its own host-care window (`POST …/maintenance {"on": false}` when it holds a granted one; P2: nodeadm's off doesn't end it; contract 81a5146). No off notice is sent, and the loop is then off. No id is kept (`off-seen` went with `HostCareDir`); a later `enable` records this order through its own GET. When the procedure stops before step 6 (exit 1 or 6), nothing is recorded and whatever it had not yet removed stays (a step that fails stops the procedure there; earlier steps may already have removed some files, e.g. `hostcare disable` the tree). No status is posted (nodeadm would refuse it anyway, `409 hostcare_off`). The disable-in-progress marker stays, so the node is **incomplete** (Z-round), and the next round's incomplete path above finishes it (only a refusal before step 0, such as a held lock, leaves it on, and the order, still unseen, is then retried);
      3. otherwise:
         - write the input files only (W-round: never `config.json`): `settings.json` (when non-null), `request.json` (when non-null);
         - write `running-ops.json` from `busy` (U4): `false` → `{"v":1,"written_at":<now>,"ops":[]}`; `true` → one op `{"op_id":"0000000000000000","op":"cluster_busy","key":"_nodeadm","started_at":<now>}`. nodeadm unreachable → the file is left unchanged (it goes stale → running);
         - while the window nodeadm granted is held (its last `on` answered `200`, its `until` in the future and no off sent yet), rewrite `maintenance.json` with a fresh `at` (ledger ruling: step 8's re-read sees it fresh). The repeat `on` below decides whether it is still held (P2);
         - `hostcare run` when the last run is ≥ 1 h ago, a request arrived, or a grant arrived;
      4. after each run, read `status.json` and `POST /node/v1/hostcare/status` (a pending notice already went out in step 0, before it). The last status is re-posted every 10 min. A `409 hostcare_off` answer is logged once and not retried until the next GET (the order it waits for arrives there).
    - `enabled` in the answer is informational: nodeagent never turns itself on or off from it.
    - When the status's `maintenance.state` is `wanted` or `granted` (P2: on every poll while hostcare wants its window, not only the first time): `POST …/maintenance {"on": true}`, write `maintenance.json` from the answer (granted with its `until`, or refused with `until` `null` and `why` = nodeadm's `error` text exactly as given, nothing added; the §21.7 document is strict and has no `kind` key, so the kind is not written at all), and run `hostcare run` again at once after a change. While nodeadm keeps answering `200` with the same window, the file is only refreshed. Once an admin has ended or taken over the window, the repeat is a new entry, refused within 24 h in §20.2's order (`outside_window` outside the window with no pending request, else `rate_limited`; never `admin_window`, which is checked after them), so the file says `refused` and §21.12 step 8 postpones. An `outside_window` or `rate_limited` refusal is written like any other refusal (`maintenance_refused`). This replaces "refresh `maintenance.json` until the granted `until`" as the only source of a granted file: a refresh never turns a refused answer back into granted.
  - `func PostBoot(ctx, d Deps)`:
    - only while the node is **on** (V-round); if the reboot marker exists (`hostcare status --json` → `reboot.last.result == "pending"`), wait up to 15 min for `node_ready`, then run `hostcare post-boot --health ok|unhealthy`;
    - when healthy, `POST …/maintenance {"on": false}` (FR5). When unhealthy, send nothing: the window ends at `maintMax`.
  - **The upgrade** (§20.4): the body is `{"amd64", "arm64", "hostcare_amd64", "hostcare_arm64"}`. P4 (was a planner's call deferred from plan 00): replacing only the hostcare binary (temp + rename; a running `hostcare` keeps its old inode) does not restart nodeagent; the answer is `upgraded`. P5: on a node without the binary (host care off) the hostcare sums are ignored and nothing is installed; the answer reflects nodeagent alone.
  - The files are written as root `0600`, through `fsutil.WriteFileAtomic`.

- [ ] **Step 1: Write the failing tests** (a fake nodeadm `httptest` server, a fake `hostcare` executable in a temp dir):
  - `writes_files_when_on`;
  - `off_dir_missing_runs_nothing_writes_nothing` (U3: no request to the fake nodeadm, no file, no `hostcare` call);
  - `busy_false_writes_empty_ops`;
  - `busy_true_writes_cluster_busy_op` (U4);
  - `nodeadm_unreachable_leaves_ops_file`;
  - `off_order_runs_disable_once` (the procedure, then the window ended right after step 6; the directory with `off-seen`, nodeagent's `config.json` and the binary gone; later polls make no `GET`);
  - `off_order_no_prior_branch_counts_done` (U-round: `S` without `P` → the warning branch completes step 6 → the order is done, the loop off, no retry);
  - `off_order_while_off_noop` (T-round: an off node with an order waiting in the fake nodeadm → no request, no file; a later `enable` records that order as seen and is not undone);
  - `local_enable_marks_old_off_order_seen` (an order already in the answer never undoes the new ON; `HostCareDir/off-seen` `0600` holds exactly that one id, written after the directory exists);
  - `local_enable_no_order_writes_no_seen_file` (an answer without `off` → no `off-seen`);
  - `off_seen_read_no_follow` (V-round: `off-seen` a symlink to a file holding the order's id, a directory, a FIFO, 15 hex, uppercase hex, no newline, trailing bytes → each counts as no seen id: the order runs);
  - `local_enable_already_on_changes_nothing` (U/V/Y-round: the full on state, i.e. `HostCareDir`, `prior.json`, a valid config with `holds_core` = `adopted` and the binary, no disable-in-progress marker → "already on", exit 0, no request to the fake nodeadm, no file written, `off-seen` unchanged);
  - `already_on_enable_pending_order_still_runs` (U-round: an unseen order waiting in the fake nodeadm, `enable` run while on → "already on"; the next loop round runs the order's disable and the node is off);
  - `local_enable_failure_leaves_no_seen_file` (I2 cleanup and the bad-sha exit: no `HostCareDir`, no `off-seen`, nothing under `/var/lib/portcullis/nodeagent` but nodeagent's own state);
  - `reenable_after_off_order_not_undone` (contract 34a2cf4: an off order runs, `off-seen` goes with `HostCareDir`; the fake nodeadm keeps returning that order (≤ 7 days); `nodeagent hostcare enable` writes its id into a new `off-seen`; three later polls run no disable and the node stays on);
  - `local_enable_nodeadm_unreachable_creates_nothing`;
  - `local_enable_downloads_binary` (P5: a fake nodeadm serves `/node/hostcare-amd64`; installed `0755` `0:0` after the sha check);
  - `local_enable_bad_sha_installs_nothing` (P5: no binary, no directory, exit 1);
  - `local_enable_holds_lock_loop_skips` (R-round: during a slow fake `hostcare enable`, a loop tick makes no request to the fake nodeagent and posts no status);
  - `loop_round_holds_lock_local_waits` (a slow round → `nodeagent hostcare enable` waits, then runs; over 60 s → exit 6, nothing created);
  - `local_enable_hostcare_busy_cleans_up` (Y-round: the fake `hostcare enable` exits 6 → exit 6, "busy" printed, the I2 cleanup ran: no `HostCareDir` (nor `off-seen`), no config, no binary; the state reads off);
  - `local_disable_hostcare_busy_removes_nothing` (exit 6 with the config present all along → nothing removed);
  - `loop_hostcare_busy_skips_status_post`;
  - `local_enable_hostcare_enable_fails_cleans_up` (I2: the fake `hostcare enable` exits 1 → no `HostCareDir`, no nodeagent `config.json`, no binary, no status post, exit 1; the next loop tick makes no request to the fake nodeadm);
  - `local_disable_removes_dir_and_config` (W-round: the config removed in step 6 whatever its `holds_core`, the install host's `holds_core: true` one included);
  - `local_disable_removes_binary` (P5, T-round: the fake `hostcare disable` leaves the binary; nodeagent's step 6 removes it, with `P` present and with `P` absent; a symlink there is only unlinked);
  - `local_disable_removes_seen_id` (U-round: `off-seen` gone with `HostCareDir`, by `hostcare disable` or by step 4 when `P` is absent);
  - `local_disable_tree_left_after_success_fails` (T-round: the fake `hostcare disable` exits 0 but leaves `HostCareDir` → nodeagent removes nothing of it, the gone-check exits 1 naming it, config and binary kept, no notice);
  - `local_disable_dangling_prior_goes_to_hostcare` (a dangling `P` symlink → `hostcare disable` runs and refuses it as invalid, exit 1, nothing removed);
  - `local_disable_prior_present_binary_missing_redownloads` (S-round: the fake nodeadm serves the binary → checked, installed, then `hostcare disable`; a bad sha → exit 1, `HostCareDir` and `P` untouched);
  - `local_disable_config_missing_regenerates` (`P` present, config missing → nodeagent rewrites it as `enable` writes its own, then `hostcare disable`);
  - `local_disable_failed_removes_rewritten_config` (W-round: the config rewritten in step 1, then the fake `hostcare disable` exits 1, and in a second case exits 6 (X-round) → in both the rewritten config removed again, `P`, the tree and the binary kept, the state incomplete; nodeagent's exit code 1 or 6 passed through);
  - `local_disable_hostcare_fails_changes_nothing` (the fake `hostcare disable` exits 1 → exit 1, `HostCareDir`, config and binary kept);
  - `local_disable_state_dir_without_prior_warns` (`S` without `P` → `S` and the tree removed in step 4, the warning, exit 1 after step 6; no `S` → no warning, exit 0);
  - `local_disable_no_prior_warning_sends_notice` (T-round: the warning branch completes step 6 → the notice is sent; nodeadm down → the marker written, exit stays 1);
  - `local_disable_ends_window_before_notice` (an open host-care window → the fake nodeadm sees `maintenance {"on": false}` first, then `POST /node/v1/hostcare/off`);
  - `local_disable_refuses_mount_under_dir`, `local_disable_symlinked_dir_unlinks_link_only`, `local_disable_gone_check_dangling_symlink`;
  - `local_disable_rerun_after_interrupted_step6` (only nodeagent's config left → removed, exit 0);
  - `local_disable_sends_off_notice` (the fake nodeadm records one `POST /node/v1/hostcare/off` with body `{}` after the disable; no marker left);
  - `off_notice_unreachable_writes_marker_and_retries` (the fake nodeadm down, then answering `500`, then `204`: the disable exits 0, the marker `0:0` `0600` empty, one notice per poll and no `GET`, the marker removed after the `204`, no request after that);
  - `local_disable_failed_sends_no_notice` (the fake `hostcare disable` exits 1 before step 6 → no notice, no marker);
  - `enable_sends_owed_notice` (Z-round: a leftover marker, the fake nodeadm answers `204` → one `POST /node/v1/hostcare/off` before the download, the marker removed; answering `500` → the marker kept and the enable carries on to on);
  - `failed_enable_keeps_pending_marker` (Z-round: the marker present, the notice refused, the fake `hostcare enable` exits 1 → the I2 cleanup ran and the marker is still there);
  - `loop_sends_pending_notice_before_status` (Z-round: an on node with the marker → in that round the fake nodeadm sees `POST /node/v1/hostcare/off` first, before the GET and before `POST /node/v1/hostcare/status`; a round with no run (last run < 1 h ago, no request, no grant) still sends it at its start; after a `204` the marker is gone and later rounds send no notice; an incomplete round with the marker resends it too, before the procedure);
  - `off_order_sends_no_notice` (an off order's disable → no `POST /node/v1/hostcare/off`, no marker);
  - `off_order_failed_not_recorded_retried` (the fake `hostcare disable` exits 1 on the first poll → the id not recorded, `HostCareDir` kept, no status post; it succeeds on the next poll → the directory with `off-seen` gone, no id kept);
  - `off_order_removes_binary_and_ends_window` (P2 / P5: `{"on": false}` right after step 6, the binary gone; a procedure stopped before step 6 sends no `{"on": false}`);
  - `wanted_reposts_on_every_poll` (P2: three polls → three `on` posts, the same window, `maintenance.json` granted);
  - `admin_end_makes_maintenance_refused` (P2: the fake nodeadm answers `rate_limited` to the repeat → `maintenance.json` `refused`);
  - `disable_marker_written_and_removed` (Y-round: the marker `0:0` `0600` empty is there from before step 1 to after step 6, for a local disable, an off order and the loop's finish; gone afterwards);
  - `crash_mid_disable_joined_node_finished` (Y-round: a joined node, the marker present and everything else already removed → the state reads incomplete, not off; the next round runs the procedure, removes the marker, sends the local-off notice; then the state is off);
  - `off_needs_marker_gone` (Y-round: only the disable-in-progress marker left → incomplete; only the pending-notice marker left → off);
  - `local_disable_without_state_json` (Y-round, contract 60c76bd: `state.json` unreadable → steps 0–6 run and the node ends off with no request to the fake nodeadm at all: no `maintenance {"on": false}`, no notice, no pending-notice marker; with `P` present and the config missing, or the binary missing → exit 1 before anything changes, no disable-in-progress marker);
  - `loop_never_enables` (V-round: `HostCareDir` without `prior.json` → the loop runs no `hostcare enable`, ever);
  - `state_on_off_incomplete` (W-round, a table over the five paths `HostCareDir`, `S`, `P`, config, binary and the marker: `HostCareDir`, `P`, config and binary all present (a dangling symlink counts as present) with a valid config whose `holds_core` = `adopted` → on; none of `HostCareDir`, `S`, config, binary and no disable-in-progress marker, with or without the pending-notice marker → off; the disable-in-progress marker alone → incomplete; every other combination → incomplete, including on minus the config, on minus the binary, X-round's "crash after the rewrite" (all four present, `adopted: true`, `holds_core: false`), a config with `holds_core: true` on a joined node, and an invalid config (an unknown key, a bad `carrier`, not JSON, a dangling config symlink); a missing or unreadable `state.json` → the reader returns an error and no state, `nodeagent hostcare state` exits 1 with it and prints no state word, no loop round runs, and no disable starts; a readable one without `adopted` → a joined node);
  - `local_enable_install_host_plain_refuses` (§20.3: a test `state.json` with `"adopted": true` and no `--config-stdin` → exit 1 with "this is the install host: turn host care on with ./portcullis host enable", no request to the fake nodeadm, nothing changed; `"adopted": false` or absent → the plain enable goes on; a missing or unreadable `state.json` → exit 1, nothing changed, for the plain and the `--config-stdin` form alike);
  - `local_enable_config_stdin_pinned` (a config with another `carrier`, a `runtime` other than `kubernetes`, a `server` other than `state.json`'s node id, another `in_dir` or `out_dir`, or one the strict reader refuses → exit 1 naming the field, before any request to the fake nodeadm, nothing installed or created);
  - `local_enable_config_stdin_holds_core_pin` (`holds_core` must equal `adopted`: `true` with `adopted: true` → accepted; `true` with `adopted: false`, and `false` with `adopted: true` → exit 1 naming `holds_core`, nothing changed);
  - `local_enable_binary_file_copied_first` (W-round: the named file replaced after the copy → the copy is what is checked and installed);
  - `loop_never_writes_config` (W-round: an on node, the config removed by hand → the next round writes no config; the node reads incomplete and the round finishes the off);
  - `join_never_writes_config` (W-round: nodeagent's join leaves `/etc/portcullis-hostcare` absent);
  - `loop_finishes_dir_gone_leftovers` (V-round: `HostCareDir` gone, `S`, `config.json` and the binary left → the round runs the procedure, posts no status, makes no `GET`; after step 6 the state is off and the notice is sent, or the marker written with the fake nodeadm down);
  - `loop_finishes_crashed_enable` (V-round: `HostCareDir` present, no `P` → incomplete: the procedure's `P`-absent branch removes the tree and `S` if there, step 6 the config and binary, the window ended, the notice sent; no `hostcare enable`, no status post);
  - `loop_incomplete_procedure_stops_retries` (a mount under `HostCareDir` → the procedure exits 1 before step 6, no notice, no status; the next round tries again);
  - `local_enable_incomplete_refuses` (V-round: each incomplete shape → exit 1 with "an earlier enable or disable didn't finish; run sudo nodeagent hostcare disable", no request to the fake nodeadm, nothing changed);
  - `local_enable_binary_file_checked` (V-round: `--binary-file` with the right sha → installed `0755` `0:0`, no download; a wrong sha or a symlink → exit 1, nothing installed or created);
  - `local_enable_config_stdin_written_after_check` (the install host's config on stdin → written under the lock after the off check; the node never reads incomplete in between);
  - `wanted_requests_window_then_runs`;
  - `refused_writes_refused_file` (incl. `outside_window`, `rate_limited`; the file decodes with §21.7's strict reader: `until` `null`, the text in `why`, no `kind` key);
  - `maintenance_file_refreshed_each_poll_while_granted`;
  - `post_boot_healthy_ends_window`;
  - `unhealthy_keeps_window_until_maintmax` (no off call);
  - `nodeagent_keeps_existing_config`;
  - `upgrade_replaces_hostcare`;
  - `upgrade_hostcare_only_no_restart`;
  - `upgrade_skips_hostcare_when_absent` (P5: no binary → none installed);
  - `status_reposted_every_10min`;
  - `status_409_hostcare_off_not_retried`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/nodeagent/...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeagent): run host care on Kubernetes nodes (local on/off, off orders, busy, maintenance window, post-boot)"`

### Task 5: The Hub — nodeadm source, per-node switch, control socket (Hub repo)

**Files:**
- Modify:
  - `internal/nodeadm/client.go` (`HostCare(ctx)`, `PutHostCareSettings(ctx, Settings)`, `HostCareOff(ctx, node string /* id or "*" */, actor string)`, `HostCareRequest(ctx, node, Request)`, `PutRunningOps(ctx, RunningOps)`);
  - `internal/hostcare/nodeadm.go` (new `NodeadmSource`): `Status` picks the node's entry and decodes it strictly (a node with `enabled: false` → `Off`; `View.LastOff` from the node's `last_off`, `View.Zone` from its `zone`, `View.Windows` = the top-level `windows` entries for that node, without the `node` key, §21.16), `WriteSettings` = `PutHostCareSettings` with seq = nodeadm's stored seq + 1 (FR9; cluster-wide), `WriteRequest` = `HostCareRequest`, `TurnOff(ctx, actor)` = `HostCareOff`;
  - `internal/hub/hostcare.go` (`HostCareSource` on Kubernetes: every node name → `NodeadmSource`; `RunHostCareOps` pushes `RunningOpsFor("primary")` = every running op (≤ 256, §21.5; FR9's 255 cap is superseded by U4) to nodeadm every 60 s and on change, while nodeadm's `GET /v1/hostcare` lists at least one node on — there is no cluster flag any more, U2);
  - `internal/httpapi/hostcare.go` (`PUT /api/servers/{id}/hostcare/node`, `adminOnly`, `RefuseWhileImpersonated`, strict body `{"enabled": false}` only → `TurnOff` → `204`, audited `host.node_disabled`; `{"enabled": true}` → `400` "host care is turned on on the node itself: ./portcullis host enable on the install host, sudo nodeagent hostcare enable on another node, or the join command's --hostcare", audited as refused; U2);
  - `cmd/hub/hostcare.go` (new: `hub hostcare cluster off` (`HostCareOff("*")`), `hub hostcare node <id> off`, `hub hostcare settings` (stdin), `hub hostcare status [--json]`, over the control socket like `cmd/hub/ha.go`; `cluster on` and `node <id> on` don't exist: exit 2 with the same on-node text; audited with `actor` `cli:<user>`);
  - `api/openapi.yaml` + the generated types (the GET answer's `last_off`, `zone` and `windows`, §21.16; plan 03 already has the keys, null / `[]` off Kubernetes);
  - `ui/apps/hub/lib/host-care/model.ts` (Kubernetes wording: "Settings apply to every node", the maintenance state, the `solo` note "single-node cluster: sign-in is down during the reboot"; an off node: "Host care is off on <node>. To turn it on, run `sudo nodeagent hostcare enable` on that node (or `./portcullis host enable` on the install host, or join it with --hostcare)", plus "Turned off by <actor> at <time>" when `last_off` is set (a local off sets no `last_off`, contract 803fd60, so after one the line shows an older Hub off or nothing: expected, plan 03); the node's pinned zone from the answer's `zone`, shown next to the window: "Window times in <zone> (from the node's first report)" (P6); the node's host-care windows from `windows`: on, off, "in its window" / "for a reboot request"), the node card's "Turn host care off" button (a confirm dialog; no "turn on" control anywhere), `ui/e2e/host-care.spec.ts` (+ fixtures `kube_nodes`, `kube_node_off`, `kube_node_turned_off_by`, `kube_maintenance_wanted`, `kube_windows`).
- Test: Go tests for each, Vitest, Playwright

- [ ] **Step 1: Write the failing tests:**
  - `nodeadm_source_decodes_node_status`;
  - `nodeadm_source_settings_cluster_wide`;
  - `nodeadm_source_seq_from_stored_plus_one` (FR9);
  - `nodeadm_source_off_node_has_last_off`;
  - `node_route_off_only` (U2: `{"enabled": true}` → 400 with the exact text; `{"enabled": false}` → 204 and nodeadm got `POST /v1/hostcare/off`);
  - `node_off_audited_host_node_disabled`;
  - `hub_hostcare_cli_cluster_off` and `hub_hostcare_cli_on_refused` (the control-socket test harness);
  - `push_running_ops_only_while_a_node_is_on`;
  - `nodeadm_source_zone_and_windows` (P6: `View.Zone` from the node's `zone`, `View.Windows` = only that node's `windows` entries);
  - `nodeadm_source_local_off_keeps_last_off` (a node whose report nodeadm dropped on a local off: off, `LastOff` as nodeadm returned it, never invented);
  - Vitest `kube wording`, `turned off by line` (incl. off with no `last_off`: the off text and the on-node command, no "Turned off by"), `windows rows`, `zone line`;
  - Playwright `kube node turn off (no turn on control)`, `off node shows turned off by and the on-node command`, `windows show self-entries`, `zone shown next to the window`, `settings sheet says every node`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./... && cd ui && npm test && npm run build && cd e2e && npx playwright test host-care.spec.ts`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care on Kubernetes nodes through nodeadm; off-only node switch; hub hostcare CLI"`

### Task 6: The CLI's Kubernetes branch (core)

**Files:**
- Modify: `scripts/lib/host.sh` (`_rt_is_kube` branches), `tests/test_cli.sh`

**Interfaces:**
- Consumes: `kube_ctl`, the Hub pod lookup of `ha_maintenance_cmd`, `_host_root`, plan 02's `host_settings_json`.
- Produces:
  - **`host enable` on the install host** (Kubernetes runtime, this host a node, i.e. `systemctl cat k3s.service` succeeds; else refuse with "host care on Kubernetes runs on the cluster's own nodes: run this on the install host"):
    0. **the state first** (V-round): as root, `nodeagent hostcare state` (Task 4). **on** → print "host care is already on", exit 0, touch nothing (no settings sent, no config rewrite). **incomplete** → exit 1 with the contract's text, pointing on the install host to the node's own disable (W-round): "an earlier enable or disable didn't finish; run sudo nodeagent hostcare disable". Only **off** goes on;
    1. the settings doc → `kube_ctl exec -i <hub pod> -c hub -- hub hostcare settings` (stdin);
    2. build the install host's config (`carrier: kubernetes`, `server` = this node's id as nodeagent's `state.json` holds it (nodeagent refuses any other, Task 4), `holds_core: true` (this host is adopted), `in_dir` = `out_dir` = `/var/lib/portcullis/nodeagent/hostcare`, `writer_uid: 0`, `operator` with `home`, `checkout`, `lock_file`, `runtime: kubernetes`). The CLI writes no file itself: the node is off, and a config on disk before the enable would make it incomplete (Task 4);
    3. as root, `nodeagent hostcare enable --config-stdin` with that config on stdin (this node only, U2). nodeagent re-checks the state under its lock, writes `/etc/portcullis-hostcare/config.json` from stdin, and downloads and checks the hostcare binary (P5: `up` never installs it). **On any non-zero exit, 6 included**, `host enable` removes `/etc/portcullis-hostcare/config.json` (and `/etc/portcullis-hostcare` when empty) when it is there and byte-equal to the config this command handed in, because the node was off before this command; then it prints nodeagent's error and exits 1 (W-round; fail closed, U3: an off host keeps nothing host-care related). A config with other bytes belongs to a concurrent enable and is left alone. nodeagent's own cleanup (Task 4: any `hostcare` failure, exit 6 included) normally leaves nothing; this byte-equal removal is only a backstop. The settings sent in step 1 are the cluster's and stay.
    - No `cluster on` (it doesn't exist) and no units: nodeagent runs it. Other nodes are turned on on themselves (`sudo nodeagent hostcare enable`, `join.sh --hostcare`); the command prints that.
  - **`host enable --node <id>`:** refused, exit 2, with the on-node text (plan 02 Task 1).
  - **`host disable`** (controller ruling): this host only, in this order (Z-round): **first** the Hub's off, `hub hostcare node <this node> off` (so nodeadm records who and when, and drops its report); a failure there does **not** stop the local disable (controller ruling: off is the safe direction and never depends on the Hub); **then** as root, locally, `sudo nodeagent hostcare disable`, whose local-off notice (or its pending-notice marker) carries the off to nodeadm. Exit code (final round): a failing local disable's code wins (1 or 6); otherwise a failed Hub off gives exit 1 at the end, after the local disable, naming the Hub error; else 0 (the disable procedure: it rewrites a missing config itself, removes `config.json` and the binary in its step 6, P5, and ends its window, P2). W-round: the CLI never writes or removes the kubernetes config at disable time; nodeagent's step 6 removes it whatever its `holds_core`. A failure (exit 1 or 6) exits with nodeagent's code and leaves the node incomplete or on, so a re-run of `host disable` (or the loop, for an incomplete node) finishes. Print mode follows plan 02's rule: nothing changed by the CLI, the steps printed with who runs each (`hub hostcare node <self> off` through `kube_ctl` as the operator, then the root commands).
  - **`host disable --node <id>`:** `hub hostcare node <id> off` (the Hub's off; nodeagent acts on its next poll, ≤ 5 min).
  - **`host disable --all-nodes`** (controller ruling): `hub hostcare cluster off` (nodeadm's `POST /v1/hostcare/off` with `"*"`) and this host as above, in the same order and with the same rules: a failed `cluster off` never stops the local `sudo nodeagent hostcare disable`. Only when `cluster off` succeeded does it wait up to 15 min for every node to show off in `hub hostcare status --json`, printing each node that remains; after a failed `cluster off` there is no wait. Exit code: a failing local disable's code wins; otherwise a failed `cluster off` gives exit 1; otherwise the wait's outcome.
  - **`host status [--json]`:** from `hub hostcare status --json`. `--json` prints exactly `{"nodes": [{"node", "enabled", "status", "last_off"}]}` (§21.15), with no top-level `enabled`. The text form prints one Host block per node, this node first.
  - **`host run|reboot|clear-hold` on the install host** act on this node only (`hostcare` directly as root, as on a primary). `reboot` runs `hostcare request --kind … --actor cli:<operator>` (stored in hostcare's state as a CLI request: never held by hostcare's 24 h limit, U1), and the next `run` asks nodeadm for the window like any other reboot. P3: on Kubernetes a CLI reboot still needs nodeadm's maintenance grant, so nodeadm's window rule and once-per-24 h cap apply (a CLI request is not a Hub-relayed one); hostcare's own 24 h limit never applies to it. `--at now` outside the window waits for it, and within 24 h of the node's last host-care window it waits for the cap. The command says so: "on Kubernetes the reboot waits for this node's host-care window and nodeadm's once-per-24 h limit".

- [ ] **Step 1: Write the failing tests:**
  - `host_enable_kube_install_host` (stub `kube_ctl`: `nodeagent hostcare state` says off, the settings on stdin, no `cluster on`, then `nodeagent hostcare enable --config-stdin` as root with the config on stdin; the CLI itself writes no file under `/etc/portcullis-hostcare`);
  - `host_enable_kube_already_on_touches_nothing` (V-round: the stub says on → "already on", exit 0, no settings sent, no `nodeagent hostcare enable`, the existing config's bytes and mtime unchanged);
  - `host_enable_kube_incomplete_refuses` (V-round: the stub says incomplete → exit 1 with "an earlier enable or disable didn't finish; run sudo nodeagent hostcare disable", nothing sent or written);
  - `host_enable_kube_nodeagent_busy_removes_config` (V-round: the stubbed `nodeagent hostcare enable` writes the config then exits 6 → the CLI removes it, exit 1; one that writes other bytes then exits 1 → that file is kept);
  - `host_enable_kube_not_a_node_refuses`;
  - `host_enable_node_refused_exit2` (U2, the on-node text);
  - `host_disable_kube_this_host_only` (`node <self> off` first, then `sudo nodeagent hostcare disable`, in that order in the stub log; the stubbed nodeagent disable removes the config; the CLI itself never touches it; no `cluster off`; a failing `node <self> off` → `sudo nodeagent hostcare disable` still runs (its notice or pending marker carries the off), and the command exits 1 at the end naming the Hub error; a failing local disable → its code (1 or 6), also when the Hub's off failed too; both ok → 0. With `--all-nodes`: a failing `cluster off` → the local disable still runs, no 15-minute wait (no `hub hostcare status` polling in the stub log), exit 1, or the local disable's code when that failed; `cluster off` ok → the wait runs);
  - `host_disable_kube_cli_never_touches_config` (W-round: with the stubbed `nodeagent hostcare disable` exiting 0, 1 or 6, the CLI writes, regenerates and removes nothing under `/etc/portcullis-hostcare`; it exits with nodeagent's code);
  - `host_disable_node_sends_off`;
  - `host_disable_all_nodes_waits_for_nodes` (`cluster off`, then the wait);
  - `host_reboot_kube_now_says_window` (P3: the printed text names the window and nodeadm's 24 h limit);
  - `host_enable_kube_no_binary_before_enable` (P5: the stubbed `nodeagent hostcare enable` is what installs it; nothing else in the CLI writes `/usr/local/lib/portcullis/hostcare`);
  - `host_enable_kube_nodeagent_fails_removes_config` (U3, fail closed: the stubbed `nodeagent hostcare enable` writes the handed-in config and exits 1 → no `/etc/portcullis-hostcare/config.json` left, exit 1);
  - `host_status_kube_json_nodes_only` (§21.15: the keys are exactly `nodes`, and each entry is exactly `node`, `enabled`, `status`, `last_off`).
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host care on Kubernetes — on per node on the node, off per node or all nodes"`

### Task 7: e2e — k3d and the HA VMs

**Files:**
- Modify (core):
  - `tests/e2e/e2e_ha.py`: scenario `ha_hostcare_settings_roundtrip`. Through the Hub API, PUT settings and a node off (`{"enabled": false}`; `{"enabled": true}` → 400 with the on-node text); nodeadm's `GET /v1/hostcare` (from the Hub pod) shows the settings with seq = the previous + 1 and that node's `last_off` with the admin and time; the Hub's GET shows "turned off by". The running-ops push needs a node on, which k3d never has, so it is checked as absent (no push while every node is off). No nodeagent host-care loop runs on k3d: its nodes are containers without systemd, and nodeagent runs `--probes-only`.
  - `tests/e2e/e2e_ha_vm.py`, scenarios:
    - `ha_vm_hostcare_enable`: `./portcullis host enable` on vm1 (the install host), then `sudo nodeagent hostcare enable` on vm2 and vm3 (U2: on only on the node). Within 10 min vm1–vm3 have `/var/lib/portcullis-hostcare/prior.json` and a status in the Hub, `holds_core` true only on vm1. vm4 stays off (U3, P5): no `/usr/local/lib/portcullis/hostcare`, no `/var/lib/portcullis/nodeagent/hostcare`, no `/etc/portcullis-hostcare`, no `/var/lib/portcullis-hostcare`, shown off in the Hub. vm1–vm3 have the binary with the image's sha256. The Hub's running-ops reach nodeadm within 60 s (a node is on now).
    - `ha_vm_hostcare_node_off`: through the Hub API, vm3 off → within 10 min vm3's prior compare passes and its host-care directory, config and binary are gone (P5), the Hub shows "turned off by <admin> at <time>". Then `sudo nodeagent hostcare enable` on vm3 again → on, and still on after two more polls (the old order, still in the answer, is never acted on again). Then `sudo nodeagent hostcare disable` on vm3 (a local off) → exit 0, the Hub shows vm3 off within 10 min with the earlier "turned off by" line unchanged, no `/var/lib/portcullis/nodeagent/hostcare-off-pending` left; then `sudo nodeagent hostcare enable` on vm3 again.
    - `ha_vm_hostcare_reboot_one_at_a_time`: settings mode C, grace 1, a window from now + 2 min for 120 min, the clock offset (test build) past grace + 24 h, `/var/run/reboot-required` on vm2 and vm3. Assert:
      - at no sampled moment (every 10 s) do two nodes hold a window;
      - vm2 and vm3 each reboot once, drained first;
      - each status ends `healthy`;
      - each window ends;
      - the cluster's `ha status` is whole after each;
      - one node's status showed `maintenance_refused` with nodeadm's `another_window` text while the other held the window;
      - nodeadm's window log (`GET /v1/hostcare`) has one entry each for vm2 and vm3, `why` `window`, with `off_at` set, and the Hub shows them (U4). The window is real time, as nodeadm judges it; only hostcare's clock is offset.
    - `ha_vm_hostcare_install_host`: vm1 needs a reboot. Assert a core backup before its window was asked, vm1 rebooted, sign-in back, `healthy`.
    - `ha_vm_hostcare_disable`: `./portcullis host disable --all-nodes` on vm1. Every node's prior compare passes (`.github/ci/hostcare-prior-check.sh` over the inventory's VMs), no hostcare state, host-care directory or hostcare binary is left on any node (U3, P5), and nodeadm lists no node on.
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

Run: `gh workflow run ci.yml --ref feat/host-care-kubernetes -f runner=builder -f jobs=e2e-ha-vm -f vm_base=fresh -f scenarios=ha_vm_hostcare_enable,ha_vm_hostcare_node_off,ha_vm_hostcare_reboot_one_at_a_time,ha_vm_hostcare_install_host,ha_vm_hostcare_disable`
Expected: green, and the put-back reports identical on all four VMs.

- [ ] **Step 3: Prove the drills are unharmed.** Run `gh workflow run ci.yml --ref feat/host-care-kubernetes -f runner=builder -f jobs=e2e-ha-vm -f vm_base=fresh`. Expected: green, all scenarios.

- [ ] **Step 4: Commit (core)** — `git commit -m "test(e2e): host care on Kubernetes (k3d round trip; HA VMs: one node at a time, install host, disable)"`

### Task 8: Contract §20 vectors, CLAUDE.md, CHANGELOG, PRs

- [ ] **Step 1: Re-run the vector match.** If `nodeadm_api_vectors.json` gained cases, it is byte-copied to the Hub's `internal/nodeadm/testdata/` in the same PR pair. `window_vectors.json` is already on nodeadm's list (plan 00, PR #236). Run `bash .github/ci/hostcare-vectors-match.sh`.
- [ ] **Step 2: Update core `CLAUDE.md`.** In the Kubernetes / HA bullets, add: the router's fifteen paths; the local off's notice (`POST /node/v1/hostcare/off` `{}`, the pending-notice marker `/var/lib/portcullis/nodeagent/hostcare-off-pending`, the only host-care file of an off node); the disable-in-progress marker `/var/lib/portcullis/nodeagent/hostcare-disabling` (a node with it reads incomplete and the loop finishes the off); `hostcare` in the nodeadm image, on a node only while on (installed by `nodeagent hostcare enable` from its checked download or `join.sh --hostcare`'s staged copy, removed on off; `kube_first_nodeagent` never installs it, P5); "a node speaks only for itself" and its answer's `busy`; on only on the node, off from the Hub (one-shot orders); the maintenance route's new refusals (`hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`), the window owner, the window log, `last_window_at`, the pinned zone and `solo`. Add the CHANGELOG entry.
- [ ] **Step 3: Run the full checks in both repos, and open the PRs.** Merge the Hub first (nodeagent), then core.

## Self-review notes (planner)

- **Coverage.**
  - `join.sh --hostcare`'s staged copy, the `enable` install and the upgrade path (the binary only while on, P5): Task 3, and Task 4 (`upgrade.go`).
  - nodeagent hourly: Task 4.
  - nodeadm's own-node routes (status, settings fetch, maintenance request): Task 2.
  - Hub ↔ nodeadm: Tasks 1 and 5.
  - On per node, on the node (install host, `join.sh --hostcare`, `nodeagent hostcare enable`): Tasks 3, 4 and 6.
  - Off per node or for all nodes, from the Hub or the CLI: Tasks 1, 4, 5 and 6.
  - Single-node cluster: Task 2 `solo`.
  - nodeadm's op lock counted: Task 2 `busy`, and Task 4 `cluster_busy`.
  - Self-entry only in the window, once per 24 h, and the window log: Task 2.
  - e2e on k3d and HA: Task 7.
- **Planner's calls in this plan:**
  - settings are cluster-wide;
  - nodeagent polls every 5 min;
  - "one node at a time" only in the host-care route;
  - a node never confirms a below-3-servers window;
  - an unhealthy node keeps its window until `maintMax`;
  - `solo` windows have no drain;
  - `config.json` is written only by `enable` (its own, or the `--config-stdin` one) and by the disable's step-1 rewrite of a missing one; never by the join or the loop;
  - k3d tests only the Hub ↔ nodeadm round trip;
  - the unhealthy-node branch is unit-tested only, not on the shared HA VMs;
  - `./portcullis node add` names `--hostcare` under the join command;
  - `last_window_at` survives an off (turning off and on again doesn't reset the 24 h cap), and the pinned zone doesn't (the next ON pins afresh);
  - `hostcare disable` never unlinks its own binary (T-round, plan 01); nodeagent removes the binary in its step 6 on every path, `prior.json` present or not.
- **Rulings recorded (2026-12-28, P1–P9, after the U-wave re-review):** a node is on with a stored report and no unread off order (P1); repeat `on` every poll, `hostcare_off` first, the off route doesn't end a window, nodeagent's `off` after its disable (P2, which closes the earlier open question about an admin ending a window early); a CLI reboot on Kubernetes still needs nodeadm's grant (P3); `seq_not_newer` 409 and the reader-id 400, nodeadm's `window_vectors.json` copy (8 files, made by plan 00), admin takeover, hostcare-only upgrade without restart (P4, formerly planner's calls); the binary only while on (P5); the pinned zone (P6); `last_window_at` (P7); requests refused for off nodes (P8); the vector fixes (P9), taken from plan 00 (core PR #236) as already on main, not a contract change of this plan. FR8's `running_ops: null` and FR9's 255 cap are superseded by U4.
- **Rulings recorded (2026-12-28):** user rulings U1–U4 (top of this plan); controller rulings: `host disable` = this host, `--node ID`, `--all-nodes`; the off order is read once a GET carries it, status posts `409 hostcare_off` while it is unread; the off drops the pending request; a repeat maintenance `on` during the node's own open host-care window answers `200` with that window; FR1–FR9 and the ledger rulings (own window not busy, `maintenance.json` refresh, the `hostcare_off` status refusal).
- **Rulings recorded (2026-12-27):**
  - the router's 15 paths: 14 by user ruling, the 15th (`/node/v1/hostcare/off`) by user ruling 2026-12-28;
  - no k3d-side nodeagent test: main's ruling;
  - the HA VMs put back exactly: user ruling.
