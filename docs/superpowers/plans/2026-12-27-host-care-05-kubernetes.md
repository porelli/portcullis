# Host care — 05 Kubernetes nodes (the nodeagent carrier) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry host care to Kubernetes nodes. This covers:
- `join.sh` and the node-upgrade path install `hostcare` next to nodeagent;
- nodeagent runs it hourly and on requests, on a node whose host care was turned on on that node;
- nodeadm gets the new node-identity routes (its own node only: status, settings fetch, maintenance request) and the Hub-facing routes;
- the Hub ↔ nodeadm settings, status and off orders;
- `./portcullis host enable` on the install host turns host care on for that node and writes the cluster settings; every other node is turned on on the node itself (`join.sh --hostcare`, or `sudo nodeagent hostcare enable`); the Hub can only turn nodes off;
- e2e on k3d (the Hub ↔ nodeadm round trip) and on the HA VMs (real installs and reboots, one node at a time).

**User rulings 2026-12-28 (binding here):**
- **U1:** a Hub-relayed reboot (a §21.4 request nodeagent writes) is rate-limited like an automatic one; a CLI reboot (`./portcullis host reboot` on the install host → `hostcare request`) never is, but counts as the last reboot (plan 01).
- **U2:** the Hub may only turn host care OFF. ON happens only on the node itself. nodeadm's `PUT /v1/hostcare` carries settings only; `POST /v1/hostcare/off` `{"node": "<id>" | "*", "actor"}` is the only switch, and it only turns off. No cluster-wide "enabled" flag exists. nodeadm turns an off into a one-shot off order per node `{"id": 16 hex, "actor", "at"}`, returned in that node's `GET /node/v1/hostcare` (`off`, kept 7 days). nodeagent runs `hostcare disable` once per order id (it keeps the last 32 ids), so a later local ON is never undone by an old order. nodeadm keeps the last off per node `{actor, at}`, and the Hub shows "turned off by <actor> at <time>".
- **U3:** while a node is off, nodeagent creates and writes nothing host-care related: its host-care directory exists only while the node is on.
- **U4:** `GET /node/v1/hostcare` answers `{"v": 1, "enabled", "settings", "request", "off", "busy", "node_ready", "hostcare_sha256"}`: this node's data only, no running-ops document, no instance ids, no domain keys, no other node's data. `busy` (cluster-wide) replaces `running_ops` and `op_lock`. nodeagent writes the running-ops file from `busy` (an empty list, or one `cluster_busy` op). A node may enter maintenance itself only during its host-care window (or while a Hub-relayed reboot request for it is pending), at most once per 24 h (`outside_window`, `rate_limited`). nodeadm logs host-care windows (the last 100) and the Hub shows them.

**Architecture:**
- **nodeadm** (core, Go) adds `hostcare.go`. `nodeadm-state` key `hostcare` holds the cluster settings, the off orders, the last off per node, each node's last host-care grant (for the 24 h rule) and the window log; node statuses and the Hub's running-ops are in memory. It has five internal `hub.control` routes and three signed public node routes, plus the binary download.
- **The maintenance route** wraps the existing `maintenanceOn` with new refusals (`hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`) and a `solo` path for single-node clusters. nodeadm records which route opened each window (`admin` / `hostcare`, FR5).
- **nodeagent** (Hub repo, `internal/nodeagent/host`) adds `RunHostCare` and the local switch `nodeagent hostcare enable|disable`:
  - on a node turned on locally: fetch the settings, write the files, run `hostcare enable` once;
  - run hourly, post the status;
  - ask for and end the maintenance window;
  - run the post-boot check at start;
  - act once on each off order (`hostcare disable`, remove its directory).
- **The Hub** adds `nodeadmSource` and `PUT /api/servers/{id}/hostcare/node` (off only). Its control socket gets `hub hostcare cluster off`, `node <id> off`, `settings`, `status` (no `on`).
- **The CLI's Kubernetes branch** of `host enable|disable|status` goes through `kube_ctl exec <hub pod> -- hub hostcare …`, the `ha_maintenance_cmd` pattern, and `nodeagent hostcare enable|disable` for the install host's own node.

**Tech Stack:** Go (nodeadm, nodeagent, Hub), POSIX sh (`join.sh`), bash (CLI), Helm chart (`charts/portcullis`), Python e2e (`tests/e2e/e2e_ha.py`, `e2e_ha_vm.py`).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` (the Kubernetes row, "Kubernetes reboots", "Single-node cluster", "Main's calls" 2 and 3). **Contract:** plan 00 §21.1 (kubernetes rows), §21.5 (`cluster_busy`, U4), §21.7, §21.12 steps 4–5 and 8, §21.13 (kubernetes), §21.16 (cluster-wide settings, the off-only node switch), §21.17 (§20.2, §20.3 and §20.4 amendments), as amended for U1–U4. Where this plan names a key the amended contract spells differently, the contract wins. **Depends on:** 01 (binary, `post-boot --health`), 02 (`host.sh`), 03 (`internal/hostcare`, `Source`, UI).

**Repos / branch / worktrees:** the same branch `feat/host-care-kubernetes` in both repos:
- core: `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-kubernetes/` (nodeadm, `join.sh`, chart, CLI, e2e);
- Hub: `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-kubernetes/` (nodeagent, Hub).

## Global Constraints

- **A node speaks only for itself.** Every public host-care route takes the node id only from `verifySignedAs` (the verified `node-cluster` certificate's CN and recorded serial). A body naming another node is `403`. No route lets a node name another node, read another node's status, or start another node's window. The GET answer carries no running-ops document, no instance id, no domain key and nothing about another node (U4); `busy` is one bit.
- **nodeadm's existing rules stay as they are** (quorum, the DB-upgrade hold, drains, `maintMax` 2 h, the operation lock). The host-care maintenance route only adds refusals. The existing `hub.control` maintenance route is unchanged.
- **Router `portcullis-node`** gets exactly the five new paths of §21.17 (fourteen in all). `tests/k8s_hardening.py` / `k8s_parity.py` pin the list. **User ruling 2026-12-27:** this growth from 9 to 14 public paths (the two hostcare binary downloads and the three signed node routes) is accepted as planned. Any other path still needs the user.
- **The HA test VMs are never left changed for the HA drills** (user ruling 2026-12-27). The host-care scenarios use plan 02 Task 7's `freeze` / `putback` / prior-check on all four VMs (Task 7 below).
- **Bodies** are strict, ≤ 64 KiB (`readBody`, `decodeStrict`). Errors use `{"error", "kind"}` per §20.2. Never a certificate, token or key in a log line.
- **nodeagent runs `hostcare` as root** (it is root already). It never passes it an argument built from nodeadm's answer, only fixed subcommands. Everything it writes into the hostcare dir is a typed re-encoding (`internal/hostcare.Encode*`).
- **On only on the node; off from the Hub or the node (U2, U3).** A node is on while nodeagent's host-care directory (`HostCareDir`) exists; only `nodeagent hostcare enable` (run by `join.sh --hostcare`, by hand with sudo, or by `./portcullis host enable` on the install host) creates it. While it is missing nodeagent runs no `hostcare` subcommand, asks nodeadm nothing about host care, and writes no host-care file. An off order (or `nodeagent hostcare disable`) runs `hostcare disable` (only when `prior.json` exists) and removes the directory.
- **The install host holds the core.** Its `config.json` is written by `./portcullis host enable` (`holds_core: true`, `operator` with `home`, `checkout`, `lock_file`). nodeagent writes `config.json` only when it is missing, with `holds_core: false`.

## Review Focus

- **Two nodes want a window in the same minute.** nodeadm serialises maintenance under `opMu`. The second must get `another_window`, and must succeed after the first window ends. Test `two_nodes_one_window` (Task 2) plus the HA VM scenario `ha_vm_hostcare_reboot_one_at_a_time`.
- **nodeadm restarts while a node is rebooting.** The in-memory running-ops and statuses are gone; `st.Windows` (with each window's opener), the off orders, the last offs, the grants and the window log survive in state. The rebooting node's window must end normally (nodeagent's off call after boot), while other nodes see `busy: true` (the Hub's document is missing) and nodeagent writes the `cluster_busy` op → no new window until the Hub's next push (≤ 60 s). Until a node posts its status again (≤ 10 min) it counts as off for `hostcare_off` (fail closed). Test `restart_mid_window` (Task 2, state reloaded in the harness).
- **An old off order and a later local ON.** An admin turns node n2 off; days later someone runs `sudo nodeagent hostcare enable` on n2 while the order (kept 7 days) is still in the answer. The order must not undo the new ON. Both local commands mark the current order id as seen before they act. Tests `local_enable_marks_old_off_order_seen`, `off_order_runs_disable_once` (Task 4).
- **The off order races the node's own status post.** nodeadm refuses a status POST with `409 hostcare_off` while that node has an off order not yet delivered in a `GET` answer, so a status written before the node saw the order can't turn it back on. Tests `status_with_undelivered_off_409`, `status_after_delivered_off_turns_node_on` (Task 2).
- **A node's own window doesn't make it busy** (ledger ruling): `busy` counts another node's window, never the asking node's own, or §21.12 step 8's re-check would postpone every reboot right after its grant (solo included: "under the operation lock" covers only turning the window on). Test `busy_ignores_own_window` (Task 2).
- **The node comes back unhealthy.** nodeagent must not end the window (nodeadm expires it at `maintMax`, draining stays in force), and the hold is set. Test `unhealthy_keeps_window_until_maintmax` (Task 4). The HA VM scenario's unhealthy branch is covered by a unit test only (planner's call: an unhealthy k3s node on the shared HA VMs would break later scenarios).
- **A join code from before this change.** It has no `hostcare_sha256`, and `join.sh` must refuse it ("this join code predates host care: make a new one with ./portcullis node add"), never install nodeagent without hostcare. No back-compat, fail closed. Test `join_sh_refuses_code_without_hostcare_sha` (Task 3).
- **The install host's own `config.json` being overwritten** by nodeagent after a nodeagent upgrade. nodeagent writes it only when missing. Test `nodeagent_keeps_existing_config` (Task 4).
- **An admin ends a host-care window early** through the existing admin route. U4's answer has no field for the node's own window, so nodeagent can't see it and keeps `maintenance.json` fresh until the granted `until`; §21.12 step 8 would then still see "granted". Open question for main (see the report): add the node's own window to the answer, or have nodeadm refuse the admin off on a host-care window. Until main rules, the implementer stops at this point of Task 4 and asks.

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
  - `type hostCareState struct { Settings *Settings; Offs map[string]offOrder /* {ID, Actor, At, Delivered bool} */; LastOff map[string]offRecord /* {Actor, At} */; Granted map[string]time.Time /* the node's last host-care grant, the 24 h rule */; WindowLog []windowEntry /* {Node, OnAt, OffAt *time.Time, Why: "window"|"request"}, the last 100 */ }`, persisted. There is no `Enabled` and no `NodesOff` (U2).
  - **A node is on in nodeadm** while it has a stored report (planner's reading of U2, flagged in the report: ON is the node's own act, and its status post is how nodeadm learns of it). An off drops the report, so the node is off until it posts again.
  - In memory: `statuses map[string]nodeStatus{At time.Time; Raw []byte}`, `ops *RunningOps` with `opsAt`, and `requests map[string]Request` (one per node, cleared once the node's status shows it as `done` / `refused` / `expired`).
  - `func (s *Server) hostCareGet(w, r)`: `200` `{"v": 1, "settings", "nodes": [{"node", "enabled", "reported_at", "status", "last_off"}], "window_log": [...]}` (the §20.2 shape as amended; every known node listed, `status` raw).
  - `hostCarePut`: body `{"settings": <§21.3>}` only (an `enabled` or `nodes_off` key is `400` `unknown_key`); `204`. The Hub writes seq = the stored seq + 1 (FR9); a stored seq ≥ the new one is `409` `seq_not_newer` (planner's call: two Hub saves racing never go backwards; flagged in the report as a contract addition).
  - `hostCareOff`: `POST /v1/hostcare/off` `{"node": "<id>" | "*", "actor"}`. For each targeted known node: a new order `{id: 16 random hex, actor, at: now, delivered: false}` (replacing an older one), `last_off = {actor, at}`, its stored report, metrics and pending request dropped (FR8). `204`; an unknown node `404 unknown_node`; `*` covers every known node. Orders older than 7 days are pruned.
  - `hostCareRequest` (`404 unknown_node`; `409 hostcare_off` for a node with no stored report), `hostCareRunningOps` (memory only).
  - `func renderHostMetrics(raw []byte, node string) []byte`. Its output without the label equals `nodeadm/testdata/hostcare/metrics_golden.prom` (and `metrics_golden_none.prom` for the source-`none` case, FR7). The `:9105` handler appends it for every stored status, so an off node has none (FR8).

- [ ] **Step 1: Write the failing tests:**
  - `TestHostCareVectors`;
  - `TestHostCarePutSettingsOnly` (U2: `{"enabled": true, …}` → 400 `unknown_key`);
  - `TestHostCarePutPersists` (state reloaded);
  - `TestHostCarePutSeqNotNewer409`;
  - `TestHostCareOffOneNode` (order, last off, report and metrics dropped);
  - `TestHostCareOffStarAllNodes`;
  - `TestHostCareOffUnknownNode404`;
  - `TestHostCareOffOrdersPrunedAfter7Days`;
  - `TestHostCareGetShowsLastOffAndWindowLog`;
  - `TestHostCareWindowLogKeeps100`;
  - `TestHostCareRequestOffNode409`;
  - `TestHostCareRunningOpsClockChecks400` (FR2: `stale` / `future` kinds, `bad_time` only when malformed);
  - `TestHostCareNotLeader503`;
  - `TestHostCareFrontdoorRefused403`;
  - `TestHostMetricsGolden` and `TestHostMetricsGoldenNone` (FR7);
  - `TestRunningOpsMemoryOnly`.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go vet ./... && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): host-care cluster settings, off orders, statuses, running-ops (Hub routes) and metrics"`

### Task 2: nodeadm — the node's own routes and the maintenance request

**Files:**
- Modify: `nodeadm/hostcare.go`, `nodeadm/api.go` (public: `GET /node/v1/hostcare`, `POST /node/v1/hostcare/status`, `POST /node/v1/hostcare/maintenance` via `s.public(write, h)`, each starting with `id, err := s.verifySignedAs(r, body, st, true)`; `GET /node/{file}` serves `hostcare-amd64` / `hostcare-arm64` from `/usr/local/lib/portcullis/hostcare-<arch>`), `nodeadm/maintenance.go` (an exported-in-package helper `maintenanceOnFor(ctx, id string, solo bool)` used by both routes)
- Test: `nodeadm/hostcare_test.go`, `nodeadm/maintenance_test.go`, `nodeadm/harness_test.go` (signed-request helper already used by the renew tests)

**Interfaces:**
- Produces:
  - **`GET /node/v1/hostcare`** (U4), `{"v": 1, "enabled", "settings", "request", "off", "busy", "node_ready", "hostcare_sha256"}`, about this node only:
    - `enabled` = this node has a stored report (Task 1's reading of U2);
    - `settings` (the cluster's), this node's pending `request`;
    - `off` = this node's off order `{id, actor, at}` while it is ≤ 7 days old, else `null`; answering it marks the order delivered (persisted);
    - `busy` (cluster-wide) = the Hub's running-ops document missing, `written_at` > 10 min old or > 5 min ahead of nodeadm's clock, or not empty; or `opMu` held (a `TryLock` probe released at once), the DB-upgrade hold, a removal under way, or **another** node holding a window. The asking node's own window never counts (ledger ruling);
    - `node_ready` from the API's Node condition;
    - `hostcare_sha256` from the image's files (computed once at start);
    - no running-ops document, no `op_lock`, no instance id, no domain key, no other node's data.
  - **`POST /node/v1/hostcare/status`:** `403` when `server` ≠ id; `409 hostcare_off` (nothing stored) while this node has an off order not yet read, i.e. not yet carried by a GET answer, within its 7 days (controller ruling); `400` `{"error", "kind"}` for an invalid document; else stored (`204`), which makes the node on.
  - **`POST /node/v1/hostcare/maintenance`** `{"on": bool}`:
    - **On**, refused in this order (FR5, U4):
      1. host care off for the node (no stored report) → `409 hostcare_off`;
      - (controller ruling) the node already holds its own open host-care window → `200` with that window's `{"until", "solo"}`; nothing changes, no new grant, no log entry, the 24 h rule not touched;
      2. `outside_window`: now is not inside the cluster settings' window, taken in the node's time zone (`tz` of its last status, §21.11 rules), and no Hub-relayed reboot request for this node is pending in `requests`. No settings or no status → refused too ("host care can start maintenance only in its window"). A CLI request on the install host is not Hub-relayed, so it waits for the window (flagged in the report);
      3. `rate_limited`: this node was granted a host-care window less than 24 h ago (`Granted[id]`);
      4. `op_running`: the Hub's running-ops document missing, stale, ahead or not empty ("a Portcullis operation is running (or the Hub hasn't reported for 10 minutes)");
      5. `admin_window`: an admin-opened window is open on this node;
      6. `another_window`: another node holds a window ("node <x> is in maintenance: one node at a time");
      7. then a single-node cluster (exactly one node, it is this one) → `solo`: under `opMu`, with `refuseDBHeld` and no removal op, record the window `{Since, Until: now+maintMax, Opener: hostcare}` without cordon or drain, then `200 {"until", "solo": true}`;
      8. otherwise `maintenanceOn(ctx, id, confirm=false)` with its refusals passed through by kind (`db_upgrade`, `being_removed`, `last_server`, `quorum_lost`, `confirm_needed`) → the window recorded with `Opener: hostcare`, `200 {"until", "solo": false}`.
      - A grant sets `Granted[id] = now` and appends a window-log entry `{node, on_at: now, off_at: null, why: "window" | "request"}` (`request` when a pending request allowed it outside the window).
    - **Off:** ends the window only when host care opened it (`maintenanceEnd`, the log entry's `off_at` set) → `204`; an admin window or no window → `204`, nothing changes (FR5). A window ending at `maintMax` sets `off_at` too.
  - Planner's call: a node never confirms a below-3-servers window (`confirm_needed` stays a refusal for host care). Only an admin's `./portcullis ha maintenance … --confirm` may accept that risk.
  - Planner's call (deferred minor of plan 00): an admin `on` over a host-care window on the same node takes the window over: its `Opener` becomes `admin`, its log entry gets `off_at`, and host care's later `off` leaves it alone. The admin route's API is unchanged.
  - **Rate limits** (R10, FR9): the signed `GET` and both `POST`s take nodeadm's per-source and global limits before any work (`429` without `kind`).
  - **The window maths** in nodeadm (Go, `time.LoadLocation` with `time/tzdata` embedded, so the image needs no zoneinfo) follow §21.11; `window_vectors.json` joins nodeadm's copied vector files (`hostcare-vectors-match.sh` list: a reviewed contract change in this plan's PR pair).

- [ ] **Step 1: Write the failing tests** (signed requests by the harness's node identities):
  - `node_get_own_settings`;
  - `node_get_has_no_other_node_data` (U4: the answer's keys are exactly the eight; no op key, instance id or other node's name in the bytes);
  - `node_get_busy_cases` (one case per `busy` source, and `false` when none);
  - `busy_ignores_own_window` (ledger ruling, solo included);
  - `node_get_off_order_marks_delivered`;
  - `status_with_undelivered_off_409` and `status_after_delivered_off_turns_node_on`;
  - `node_status_other_server_403`;
  - `unsigned_403`;
  - `replayed_nonce_403`;
  - `maintenance_refusal_order` (a state with every fault, removed one by one: `hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`, then the existing kinds);
  - `maintenance_outside_window_409` (DST: a Europe/Berlin node, the R6 example);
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
  - `node_hostcare_routes_rate_limited` (R10 / FR9);
  - `download_hostcare_arch` (and `404` for `hostcare-riscv`);
  - `TestWindowVectors` (`window_vectors.json`).
  - Add the cases to `nodeadm_api_vectors.json`, the existing contract file, if §20.2 requires every kind there; plan 00's `nodeadm_vectors.json` holds the host-care ones. This plan adds the vectors plan 00 left to it (ledger): the window opener (FR5), dropped reports (FR8), the status POST from an off node (`409 hostcare_off`), and the new kinds `outside_window` / `rate_limited` where plan 00's U wave didn't.
- [ ] **Step 2: Fail, implement, pass** — `cd nodeadm && go test -race ./...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeadm): node-identity host-care routes; maintenance in the window, once per 24 h, one node at a time; solo clusters; window log"`

### Task 3: The image, `join.sh`, the join code, the router and the first node

**Files:**
- Modify (core):
  - `nodeadm/Dockerfile`: `COPY --from=hostcare --chmod=0444 /hostcare-linux-amd64 /usr/local/lib/portcullis/hostcare-amd64` and the same for arm64;
  - `nodeadm/enrol.go`: the code's `HostcareSHA256 agentSums` under `json:"hostcare_sha256"`;
  - `nodeadm/join.sh`: after the nodeagent check, download `$endpoint/hostcare-$arch`, check it against `hostcare_sha256`, `install -m 0755 -o root -g root` to `$AGENT_DIR/hostcare`; a code without the field refuses. **The host-care option `--hostcare`** (user ruling 2026-12-28, U2): only with it, once the node has joined and nodeagent runs, `join.sh` runs `nodeagent hostcare enable` (Task 4). Without it the node joins with host care off: the binary is installed, but no host-care directory, `config.json` or state exists (U3);
  - `scripts/lib/node.sh`: `./portcullis node add` prints the join command and, under it, "add --hostcare to turn host care on for that node" (planner's call: the option is the joiner's choice, so the code itself carries no flag);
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
  - `join_sh_hostcare_flag_turns_node_on` (a fake `nodeagent` records `hostcare enable` after the join);
  - `join_sh_without_hostcare_flag_leaves_off` (no `nodeagent hostcare` call; no `/var/lib/portcullis/nodeagent/hostcare`);
  - `node_add_prints_hostcare_option`;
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
  - **The local switch** (user ruling 2026-12-28, U2), `nodeagent hostcare enable|disable` (new subcommands of the nodeagent binary, root only, exit 0 / 1, usage exit 2):
    - both first make one signed `GET /node/v1/hostcare` and record the current `off.id` (if any) as seen, so an order that predates the local act can never undo it;
    - `enable`: create `HostCareDir` (`0:0` `0700`), write `config.json` when missing (`holds_core: false`), `hostcare enable`, one `hostcare run`, post the status (which makes the node on in nodeadm). nodeadm unreachable → exit 1, nothing created (fail closed);
    - `disable`: `hostcare disable` (when `prior.json` exists), then remove `HostCareDir` and the `config.json` nodeagent wrote (`holds_core: false` only; the install host's is the CLI's, plan 02 / Task 6). It works with nodeadm unreachable (the seen-mark is then skipped, and the next poll's order, if any, finds nothing to do).
    - The seen ids (the last 32) live in nodeagent's own state file, never in `HostCareDir`.
  - `func RunHostCare(ctx context.Context, d Deps)`. The loop:
    - while `HostCareDir` is missing (off): nothing at all — no `GET`, no file, no `hostcare` subcommand (U3);
    - otherwise every 5 min (planner's call: a Hub "reboot now" reaches the node within 5 min), and at once after a `wanted` status:
      1. `GET /node/v1/hostcare`;
      2. **an off order** whose `id` is not among the seen ids: `hostcare disable` (when `prior.json` exists), remove `HostCareDir` and nodeagent's `config.json`, record the id, post nothing; the loop is then off;
      3. otherwise:
         - write `config.json` (if missing), `settings.json` (when non-null), `request.json` (when non-null);
         - write `running-ops.json` from `busy` (U4): `false` → `{"v":1,"written_at":<now>,"ops":[]}`; `true` → one op `{"op_id":"0000000000000000","op":"cluster_busy","key":"_nodeadm","started_at":<now>}`. nodeadm unreachable → the file is left unchanged (it goes stale → running);
         - while the window nodeadm granted is held (its `until` in the future and no off sent yet), rewrite `maintenance.json` with a fresh `at` (ledger ruling: step 8's re-read sees it fresh);
         - `hostcare enable` when `/var/lib/portcullis-hostcare/prior.json` is missing;
         - `hostcare run` when the last run is ≥ 1 h ago, a request arrived, or a grant arrived;
      4. after each run, read `status.json` and `POST /node/v1/hostcare/status`. The last status is re-posted every 10 min. A `409 hostcare_off` answer is logged once and not retried until the next GET (the order it waits for arrives there).
    - `enabled` in the answer is informational: nodeagent never turns itself on or off from it.
    - When the status's `maintenance.state` is `wanted`: `POST …/maintenance {"on": true}`, write `maintenance.json` (granted or refused, with nodeadm's text and `kind`), and run `hostcare run` again at once. An `outside_window` or `rate_limited` refusal is written like any other refusal (`maintenance_refused`).
  - `func PostBoot(ctx, d Deps)`:
    - only while `HostCareDir` exists; if the reboot marker exists (`hostcare status --json` → `reboot.last.result == "pending"`), wait up to 15 min for `node_ready`, then run `hostcare post-boot --health ok|unhealthy`;
    - when healthy, `POST …/maintenance {"on": false}` (FR5). When unhealthy, send nothing: the window ends at `maintMax`.
  - **The upgrade** (§20.4): the body is `{"amd64", "arm64", "hostcare_amd64", "hostcare_arm64"}`. Planner's call (deferred from plan 00): replacing only the hostcare binary (temp + rename; a running `hostcare` keeps its old inode) does not restart nodeagent; the answer is `upgraded`.
  - The files are written as root `0600`, through `fsutil.WriteFileAtomic`.

- [ ] **Step 1: Write the failing tests** (a fake nodeadm `httptest` server, a fake `hostcare` executable in a temp dir):
  - `writes_files_when_on`;
  - `off_dir_missing_runs_nothing_writes_nothing` (U3: no request to the fake nodeadm, no file, no `hostcare` call);
  - `busy_false_writes_empty_ops`;
  - `busy_true_writes_cluster_busy_op` (U4);
  - `nodeadm_unreachable_leaves_ops_file`;
  - `off_order_runs_disable_once` (the same order in later answers does nothing; the directory and nodeagent's `config.json` gone);
  - `off_order_seen_ids_keep_32`;
  - `local_enable_marks_old_off_order_seen` (an order already in the answer never undoes the new ON);
  - `local_enable_nodeadm_unreachable_creates_nothing`;
  - `local_disable_removes_dir_and_own_config` (the install host's CLI-written config is kept);
  - `enable_once` (`hostcare enable` only when `prior.json` is missing);
  - `wanted_requests_window_then_runs`;
  - `refused_writes_refused_file` (incl. `outside_window`, `rate_limited`);
  - `maintenance_file_refreshed_each_poll_while_granted`;
  - `post_boot_healthy_ends_window`;
  - `unhealthy_keeps_window_until_maintmax` (no off call);
  - `nodeagent_keeps_existing_config`;
  - `upgrade_replaces_hostcare`;
  - `upgrade_hostcare_only_no_restart`;
  - `status_reposted_every_10min`;
  - `status_409_hostcare_off_not_retried`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/nodeagent/...`.
- [ ] **Step 3: Commit** — `git commit -m "feat(nodeagent): run host care on Kubernetes nodes (local on/off, off orders, busy, maintenance window, post-boot)"`

### Task 5: The Hub — nodeadm source, per-node switch, control socket (Hub repo)

**Files:**
- Modify:
  - `internal/nodeadm/client.go` (`HostCare(ctx)`, `PutHostCareSettings(ctx, Settings)`, `HostCareOff(ctx, node string /* id or "*" */, actor string)`, `HostCareRequest(ctx, node, Request)`, `PutRunningOps(ctx, RunningOps)`);
  - `internal/hostcare/nodeadm.go` (new `NodeadmSource`): `Status` picks the node's entry and decodes it strictly (a node with `enabled: false` → `Off`, with `LastOff` from `last_off`; `WindowLog` = the log's entries for that node), `WriteSettings` = `PutHostCareSettings` with seq = nodeadm's stored seq + 1 (FR9; cluster-wide), `WriteRequest` = `HostCareRequest`, `TurnOff(ctx, actor)` = `HostCareOff`;
  - `internal/hub/hostcare.go` (`HostCareSource` on Kubernetes: every node name → `NodeadmSource`; `RunHostCareOps` pushes `RunningOpsFor("primary")` = every running op (≤ 255) to nodeadm every 60 s and on change, while nodeadm's `GET /v1/hostcare` lists at least one node on — there is no cluster flag any more, U2);
  - `internal/httpapi/hostcare.go` (`PUT /api/servers/{id}/hostcare/node`, `adminOnly`, `RefuseWhileImpersonated`, strict body `{"enabled": false}` only → `TurnOff` → `204`, audited `host.node_disabled`; `{"enabled": true}` → `400` "host care is turned on on the node itself: ./portcullis host enable on the install host, sudo nodeagent hostcare enable on another node, or the join command's --hostcare", audited as refused; U2);
  - `cmd/hub/hostcare.go` (new: `hub hostcare cluster off` (`HostCareOff("*")`), `hub hostcare node <id> off`, `hub hostcare settings` (stdin), `hub hostcare status [--json]`, over the control socket like `cmd/hub/ha.go`; `cluster on` and `node <id> on` don't exist: exit 2 with the same on-node text; audited with `actor` `cli:<user>`);
  - `api/openapi.yaml` + the generated types (the GET answer's last off and window log, §21.16 as amended);
  - `ui/apps/hub/lib/host-care/model.ts` (Kubernetes wording: "Settings apply to every node", the maintenance state, the `solo` note "single-node cluster: sign-in is down during the reboot"; an off node: "Host care is off on <node>. To turn it on, run `sudo nodeagent hostcare enable` on that node (or `./portcullis host enable` on the install host, or join it with --hostcare)", plus "Turned off by <actor> at <time>" when `last_off` is set; the node's host-care windows from the log: on, off, "in its window" / "for a reboot request"), the node card's "Turn host care off" button (a confirm dialog; no "turn on" control anywhere), `ui/e2e/host-care.spec.ts` (+ fixtures `kube_nodes`, `kube_node_off`, `kube_node_turned_off_by`, `kube_maintenance_wanted`, `kube_window_log`).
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
  - Vitest `kube wording`, `turned off by line`, `window log rows`;
  - Playwright `kube node turn off (no turn on control)`, `off node shows turned off by and the on-node command`, `window log shows self-entries`, `settings sheet says every node`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./... && cd ui && npm test && npm run build && cd e2e && npx playwright test host-care.spec.ts`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care on Kubernetes nodes through nodeadm; off-only node switch; hub hostcare CLI"`

### Task 6: The CLI's Kubernetes branch (core)

**Files:**
- Modify: `scripts/lib/host.sh` (`_rt_is_kube` branches), `tests/test_cli.sh`

**Interfaces:**
- Consumes: `kube_ctl`, the Hub pod lookup of `ha_maintenance_cmd`, `_host_root`, plan 02's `host_settings_json`.
- Produces:
  - **`host enable` on the install host** (Kubernetes runtime, this host a node, i.e. `systemctl cat k3s.service` succeeds; else refuse with "host care on Kubernetes runs on the cluster's own nodes: run this on the install host"):
    1. the settings doc → `kube_ctl exec -i <hub pod> -c hub -- hub hostcare settings` (stdin);
    2. as root, write `/etc/portcullis-hostcare/config.json` (`carrier: kubernetes`, `server` = this node's name, `holds_core: true`, `in_dir` = `out_dir` = `/var/lib/portcullis/nodeagent/hostcare`, `writer_uid: 0`, `operator` with `home`, `checkout`, `lock_file`, `runtime: kubernetes`);
    3. as root, `nodeagent hostcare enable` (this node only, U2; it keeps the config just written).
    - No `cluster on` (it doesn't exist) and no units: nodeagent runs it. Other nodes are turned on on themselves (`sudo nodeagent hostcare enable`, `join.sh --hostcare`); the command prints that.
  - **`host enable --node <id>`:** refused, exit 2, with the on-node text (plan 02 Task 1).
  - **`host disable`** (controller ruling): this host only — `hub hostcare node <this node> off` (so nodeadm records who and when, and drops its report), then as root `nodeagent hostcare disable`, then remove the install host's `config.json`.
  - **`host disable --node <id>`:** `hub hostcare node <id> off` (the Hub's off; nodeagent acts on its next poll, ≤ 5 min).
  - **`host disable --all-nodes`** (controller ruling): `hub hostcare cluster off` (nodeadm's `POST /v1/hostcare/off` with `"*"`) and this host as above. It waits up to 15 min for every node to show off in `hub hostcare status --json`, printing each node that remains.
  - **`host status [--json]`:** `hub hostcare status --json` (`enabled` is this node's; each node with its `enabled`, `status` and last off).
  - **`host run|reboot|clear-hold` on the install host** act on this node only (`hostcare` directly as root, as on a primary). `reboot` runs `hostcare request --kind … --actor cli:<operator>` (stored in hostcare's state as a CLI request: never held by hostcare's 24 h limit, U1), and the next `run` asks nodeadm for the window like any other reboot. A CLI request is not a Hub-relayed one, so nodeadm still grants the window only inside the host-care window and once per 24 h (U4): `--at now` outside the window waits for it. The command says so (planner's reading; flagged in the report).

- [ ] **Step 1: Write the failing tests:**
  - `host_enable_kube_install_host` (stub `kube_ctl`: the settings on stdin, no `cluster on`, then the config and `nodeagent hostcare enable` as root);
  - `host_enable_kube_not_a_node_refuses`;
  - `host_enable_node_refused_exit2` (U2, the on-node text);
  - `host_disable_kube_this_host_only` (`node <self> off`, `nodeagent hostcare disable`, the config removed; no `cluster off`);
  - `host_disable_node_sends_off`;
  - `host_disable_all_nodes_waits_for_nodes` (`cluster off`, then the wait);
  - `host_reboot_kube_now_says_window`.
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host care on Kubernetes — on per node on the node, off per node or all nodes"`

### Task 7: e2e — k3d and the HA VMs

**Files:**
- Modify (core):
  - `tests/e2e/e2e_ha.py`: scenario `ha_hostcare_settings_roundtrip`. Through the Hub API, PUT settings and a node off (`{"enabled": false}`; `{"enabled": true}` → 400 with the on-node text); nodeadm's `GET /v1/hostcare` (from the Hub pod) shows the settings with seq = the previous + 1 and that node's `last_off` with the admin and time; the Hub's GET shows "turned off by". The running-ops push needs a node on, which k3d never has, so it is checked as absent (no push while every node is off). No nodeagent host-care loop runs on k3d: its nodes are containers without systemd, and nodeagent runs `--probes-only`.
  - `tests/e2e/e2e_ha_vm.py`, scenarios:
    - `ha_vm_hostcare_enable`: `./portcullis host enable` on vm1 (the install host), then `sudo nodeagent hostcare enable` on vm2 and vm3 (U2: on only on the node). Within 10 min vm1–vm3 have `/var/lib/portcullis-hostcare/prior.json` and a status in the Hub, `holds_core` true only on vm1. vm4 stays off (U3): no `/var/lib/portcullis/nodeagent/hostcare`, no `/etc/portcullis-hostcare`, no `/var/lib/portcullis-hostcare`, shown off in the Hub. The Hub's running-ops reach nodeadm within 60 s (a node is on now).
    - `ha_vm_hostcare_node_off`: through the Hub API, vm3 off → within 10 min vm3's prior compare passes and its host-care directory and config are gone, the Hub shows "turned off by <admin> at <time>". Then `sudo nodeagent hostcare enable` on vm3 again → on, and still on after two more polls (the old order, still in the answer, is never acted on again).
    - `ha_vm_hostcare_reboot_one_at_a_time`: settings mode C, grace 1, a window from now + 2 min for 120 min, the clock offset (test build) past grace + 24 h, `/var/run/reboot-required` on vm2 and vm3. Assert:
      - at no sampled moment (every 10 s) do two nodes hold a window;
      - vm2 and vm3 each reboot once, drained first;
      - each status ends `healthy`;
      - each window ends;
      - the cluster's `ha status` is whole after each;
      - one node's status showed `maintenance_refused` with nodeadm's `another_window` text while the other held the window;
      - nodeadm's window log (`GET /v1/hostcare`) has one entry each for vm2 and vm3, `why` `window`, with `off_at` set, and the Hub shows them (U4). The window is real time, as nodeadm judges it; only hostcare's clock is offset.
    - `ha_vm_hostcare_install_host`: vm1 needs a reboot. Assert a core backup before its window was asked, vm1 rebooted, sign-in back, `healthy`.
    - `ha_vm_hostcare_disable`: `./portcullis host disable --all-nodes` on vm1. Every node's prior compare passes (`.github/ci/hostcare-prior-check.sh` over the inventory's VMs), no hostcare state or host-care directory is left on any node (U3), and nodeadm lists no node on.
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

- [ ] **Step 1: Re-run the vector match.** If `nodeadm_api_vectors.json` gained cases, it is byte-copied to the Hub's `internal/nodeadm/testdata/` in the same PR pair. `window_vectors.json` now joins nodeadm's list (Task 2). Run `bash .github/ci/hostcare-vectors-match.sh`.
- [ ] **Step 2: Update core `CLAUDE.md`.** In the Kubernetes / HA bullets, add: the router's fourteen paths; `hostcare` in the nodeadm image, `join.sh` (`--hostcare`) and `kube_first_nodeagent`; "a node speaks only for itself" and its answer's `busy`; on only on the node, off from the Hub (one-shot orders); the maintenance route's new refusals (`hostcare_off`, `outside_window`, `rate_limited`, `op_running`, `admin_window`, `another_window`), the window owner, the window log and `solo`. Add the CHANGELOG entry.
- [ ] **Step 3: Run the full checks in both repos, and open the PRs.** Merge the Hub first (nodeagent), then core.

## Self-review notes (planner)

- **Coverage.**
  - `join.sh` and the upgrade path: Task 3, and Task 4 (`upgrade.go`).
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
  - nodeagent writes `config.json` only when missing;
  - k3d tests only the Hub ↔ nodeadm round trip;
  - the unhealthy-node branch is unit-tested only, not on the shared HA VMs;
  - a node counts as on in nodeadm while it has a stored report (reading of U2);
  - an admin `on` over a host-care window takes it over;
  - a hostcare-only binary upgrade doesn't restart nodeagent;
  - nodeadm refuses a settings PUT whose seq isn't newer;
  - `./portcullis node add` names `--hostcare` under the join command.
- **Rulings recorded (2026-12-28):** user rulings U1–U4 (top of this plan); controller rulings: `host disable` = this host, `--node ID`, `--all-nodes`; the off order is read once a GET carries it, status posts `409 hostcare_off` while it is unread; the off drops the pending request; a repeat maintenance `on` during the node's own open host-care window answers `200` with that window; FR1–FR9 and the ledger rulings (own window not busy, `maintenance.json` refresh, the `hostcare_off` status refusal).
- **Rulings recorded (2026-12-27):**
  - the router's 14 paths: user ruling, accepted;
  - no k3d-side nodeagent test: main's ruling;
  - the HA VMs put back exactly: user ruling.
