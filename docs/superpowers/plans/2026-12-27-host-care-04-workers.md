# Host care — 04 Workers (the agent carrier) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry host care to multi-server workers. The primary's Hub sends settings, reboot requests and the running-operations list down through the worker agent (contract §17.4 additions, §21.17), the agent writes them into `worker-data/hostcare/`, and it carries `status.json` and the `portcullis_host_*` metrics back up. On the core side, `./portcullis host enable` on a worker, the link job's metric keep-list, and the e2e.

**Architecture:**
- **The agent** (Hub repo, `internal/agent`) adds four `ExtraRoutes` handlers. They re-validate with `internal/hostcare` (plan 03), write atomically into `<AGENT_DATA>/hostcare/`, and read `status.json` with the same caps. `GET /v1/metrics` gains the families, rendered from the status to equal the shared golden.
- **The Hub** adds `workerSource` (a `hostcare.Source` over `internal/runtime/agent.Backend`). `RunHostCareOps` pushes each worker its filtered running-ops on every poll. `HostCareSource(id)` returns a `workerSource` for worker ids.
- **Core** adds the worker branch of `host enable` / `disable` (`worker-data/hostcare/`, `writer_uid` 10008, `holds_core` false), the Prometheus `link` keep regex, and the e2e.

**Tech Stack:** Go (agent and Hub), bash (core CLI), Prometheus config, Python e2e.

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` ("One implementation, three carriers", the worker row; "Main's calls" 2 and 3). **Contract:** plan 00 §21.1 (worker rows), §21.5 (what the Hub sends a worker), §21.10, §21.17 (§17.4 / §17.7 amendments). **Depends on:** plan 01 (the binary), plan 02 (`host.sh`, the VM e2e), plan 03 (`internal/hostcare`, `Source`, `RunHostCareOps`, the UI section, which shows workers through `useServers()` unchanged).

**Repos / branch / worktrees:** the same branch `feat/host-care-workers` in both repos:
- Hub: `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-workers/`;
- core: `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-workers/`.

Core CI builds the agent from the same-named Hub branch (`AGENT_IMAGE`, `.github/actions/hub-image`).

## Global Constraints

- **The agent is untrusted input to the Hub, and the Hub is re-checked by the agent** (§17.4 "Re-validation"). Both sides decode strictly with `agentapi.Decode` / `internal/hostcare`, within the §21 caps.
- **The agent never runs anything for host care.** It only writes three files and reads one. hostcare (root) re-validates all of them (plan 01). The agent's container keeps its hardening exactly. There is no new mount: `worker-data` is already its `AGENT_DATA`.
- **Workers skip the backup** (`holds_core` false) but still need no running operation on their apps (§21.5's filter).
- **Version skew.** An agent without these routes answers the catch-all `404` "not found". The Hub shows the section's `OlderAgent` state, "this server's agent is older than the Hub: ./portcullis worker upgrade on it", and pushes nothing else to it.
- **Off means off on the worker.** Without `worker-data/hostcare/`, every write route answers `409` "host care is off on this server" and `GET status` answers `204`. User ruling 2026-12-28 (U3): the agent never creates `worker-data/hostcare/` (no `MkdirAll`); only `./portcullis host enable` on the worker makes it, and `hostcare disable` (run by `./portcullis host disable`) removes it (Task 3, §21.14).

## Review Focus

- **The worker goes offline mid-window, then comes back after the window.** Its running-ops file then goes stale (no push) and hostcare postpones with `ops_file_stale`. That is right, but the Hub must not show a misleading "postponed because an operation is running". The UI text for `ops_file_stale` on a worker reads "the primary's Hub hasn't reached this server for over 10 minutes". Test in `model.test.ts` (Task 4).
- **A move of an instance onto the worker during its window.** The move's op key is the instance id, and the instance is not on the worker yet. §21.5's filter must also include ops whose target server is the worker (the Hub's move records name the destination). Test `running_ops_for_worker_includes_incoming_move` (Task 2).
- **An agent returning a 64 KiB + 1 status.** It must be refused by both the agent's reader and the Hub's reader. Tests `agent_status_too_large_refused` (Task 1) and `worker_source_status_cap` (Task 2).
- **Rootless Podman worker: the agent's uid 10008 maps to a subuid.** `writer_uid` must be the mapped id, or hostcare refuses every file. CI has no Podman VM (user ruling 2026-12-27). The mapping is covered by e2e `hostcare_worker_carrier` in the rootless Podman worker container (the real `ct_own` and subuid map), by the manual Fedora release gate (plan 02 Task 9), and by a unit test that pins `host_config_json worker` with a stubbed map (Task 3).
- **Two Hubs.** A restored primary may hold a stale seq for the worker. The seq rule (status `seq` + 1) makes its first write newer. Covered by plan 03's seq tests. The worker case is `worker_settings_seq_from_worker_status` (Task 2).

---

### Task 1: The agent's host-care routes and metrics (Hub repo)

**Files:**
- Modify: `internal/agentapi/routes.go` (`ExtraRoutes`: `HostCareSettings` = `PUT /v1/hostcare/settings` BodyJSON→BodyNone, `HostCareRequest` = `PUT /v1/hostcare/request`, `HostCareRunningOps` = `PUT /v1/hostcare/running-ops`, `HostCareStatus` = `GET /v1/hostcare/status` BodyNone→BodyJSON)
- Create: `internal/agent/hostcare.go`, `internal/agent/hostcare_test.go`
- Modify: `internal/agent/projects.go` (`routes()`: `h(X["HostCare…"], a.hostCare…)`), the agent's metrics handler (append the families)
- Test: `internal/agent/hostcare_test.go`, `internal/agentapi` route tests

**Interfaces:**
- Consumes: `hostcare.Decode*` / `Encode*` / `MaxSettings` / `MaxRequest` / `MaxRunningOps` / `MaxStatus` (plan 03), `agentapi.ReadCapped`, `agentapi.Decode`, `fsutil.WriteFileAtomic`.
- Produces:
  - `func (a *API) hostCareDir() string` = `<AGENT_DATA>/hostcare`.
  - The handlers:
    - `PUT` handlers: if the dir is missing → 409 `{"error":"host care is off on this server"}`, and nothing is created. Otherwise decode strictly with the cap (413 over it; an invalid document → 400 `{"error": "<text>", "kind": "<reader id>"}`, FR9), with the clock checks at the agent's own clock (`future` for a request's `at`, `stale` / `future` for running-ops' `written_at`; FR2), write `<dir>/<name>.json` with 0640 via a group-aware atomic write (gid 10001; the agent runs with group 10001), and answer 204.
    - `GET status`: read `<dir>/status.json` with `O_NOFOLLOW` (`os.OpenInRoot` / `fsutil.OpenRoot`), capped at `MaxStatus`, decode strictly, and answer 200 with the original bytes. Missing → 204. Invalid → 502 `{"error":"host care's status is unreadable"}`.
  - `func renderHostMetrics(s *hostcare.Status) []byte`: §21.10's families without a `server` label. It must equal `internal/hostcare/testdata/contract/metrics_golden.prom` byte for byte for the full status vector, and `metrics_golden_none.prom` for the source-`none` case (FR7).
  - Planner's call: put the renderer in `internal/hostcare/metrics.go`, so nodeadm's copy (plan 05) can be checked against the same golden, and the agent imports it.

- [ ] **Step 1: Write the failing tests:**
  - `TestHostCareOffIs409`;
  - `TestHostCareNeverCreatesDir` (U3: a PUT with the dir missing → 409, the dir still missing);
  - `TestHostCareSettingsWritten0640` (bytes re-encoded from the typed value, not the request bytes);
  - `TestHostCareSettingsUnknownField400` (body `{"error", "kind": "unknown_key"}`);
  - `TestHostCareRunningOpsStale400` and `TestHostCareRequestFuture400` (FR2: `kind` `stale` / `future` at the agent's clock; `bad_time` only for a malformed time);
  - `TestHostCareVectorsAtAgent` (every shared vector case through the PUT handlers: `valid` → 204, else 400 with the case's `why`);
  - `TestHostCareRunningOpsCap413`;
  - `TestHostCareStatusMissing204`;
  - `agent_status_too_large_refused`;
  - `TestHostCareStatusSymlinkRefused`;
  - `TestHostCareMetricsGolden` and `TestHostCareMetricsGoldenNone` (FR7);
  - `TestHostCareRoutesNeedReadyAndControl` (CN `link.control` → 403; enrolling → 409).
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/agent/ ./internal/agentapi/ ./internal/hostcare/`.
- [ ] **Step 3: Commit** — `git commit -m "feat(agent): host-care routes (settings, request, running-ops down; status up) and metrics"`

### Task 2: The Hub's worker source and the running-ops push (Hub repo)

**Files:**
- Modify: `internal/runtime/agent/backend.go` (`HostCarePutSettings`, `HostCarePutRequest`, `HostCarePutRunningOps`, `HostCareStatus`, each mapping the catch-all 404 to `ErrOlderAgent` like `usageJSON`)
- Create: `internal/hostcare/worker.go` (a `WorkerSource` over a small interface `agentHostCare` the backend satisfies), `internal/hostcare/worker_test.go`
- Modify: `internal/hub/hostcare.go` (`HostCareSource`: worker ids → `WorkerSource`; `RunHostCareOps`: per ready worker whose last status is on, push `RunningOpsFor(id)`)
- Test: `internal/hostcare/worker_test.go`, `internal/hub/hostcare_test.go`

**Interfaces:**
- Produces:
  - `func (h *Hub) RunningOpsFor(server string) hostcare.RunningOps`. For `primary` it is every running op. For a worker it is the running ops whose key is an instance placed on that server, or whose record targets that server (a move's destination), or is `_server.<id>`.
  - `WorkerSource.Status`:
    - 204 → `Off`;
    - `ErrOlderAgent` → `OlderAgent`;
    - a server not ready → the last good view with `Stale` (and `Err` "server offline");
    - invalid → `Unreadable`.
  - The push runs on every poll tick of `RunServers` (30 s) for `ready` workers, through `serversTick`'s existing per-server loop (not a new goroutine per worker). A 409 "off" stops the pushes to that worker until its status says on again.

- [ ] **Step 1: Write the failing tests:**
  - `running_ops_for_worker_filters`;
  - `running_ops_for_worker_includes_incoming_move`;
  - `worker_source_older_agent`;
  - `worker_source_status_cap`;
  - `worker_offline_shows_stale_last_good`;
  - `worker_settings_seq_from_worker_status`;
  - `push_stops_on_409_off`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/hostcare/ ./internal/hub/ ./internal/runtime/agent/`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care on workers — status through the agent, settings and running-ops pushed"`

### Task 3: Core — `host enable` / `disable` on a worker, and the link job's metrics

**Files:**
- Modify (core): `scripts/lib/host.sh` (worker branch), `monitoring/prometheus/prometheus.yml` (job `link` keep regex `'wg_link_.*|portcullis_agent_.*|portcullis_host_.*'`; job `wg`'s drop regex the same, so a worker's host families never land under job `wg`), `tests/test_cli.sh`, `tests/test_shell_libs.sh`
- Test: as listed, plus `promtool check config --syntax-only`

**Interfaces:**
- Consumes: plan 02's `host_enable` / `host_disable` / `host_config_json` / `host_units`, `ct_own`, `ct_host_id`, `worker_role`, `_worker_agent status`.
- Produces, on a worker:
  - `host enable` makes `worker-data/hostcare/` with `ct_own 10008:10001` and `0750`, then proceeds as plan 02 with `carrier: worker`.
  - The boot unit orders `After=` the engine (docker / `user@<uid>`).
  - The post-boot health is `<checkout>/portcullis worker status --json` (hostcare's §21.13 worker rule), run by hostcare as the operator through `runuser` with `HOME=<operator.home>`, never as root (FR1). So the worker's `config.json` has `operator` (with `home`) and `checkout` set, like a primary's.
  - `host disable` on a worker follows plan 02 Task 4's order (controller ruling I1), with the worker's tree `worker-data/hostcare/`:
    - (a) a worker has no Hub and no overlay. Its one writer into the tree is the agent, which writes the Hub's pushed settings, request and running-ops files there (it never creates the directory). The agent is not stopped (it runs the worker's apps). Instead every removal of the tree, `hostcare`'s and the CLI's, retries an `ENOTEMPTY` (a file the agent wrote meanwhile) up to 5 times, 1 s apart, then fails. Once the directory is gone, the agent's writes answer `409` off and create nothing (planner's call: bounded retry, not stopping the agent);
    - step 1, as on a primary: stop **and disable** all four units (`portcullis-host-boot.service` and the request `.path` unit included);
    - (b) `hostcare disable` removes the tree itself (§21.14, plan 01 Task 11 step 6, through directory descriptors), with the same branches as plan 02 Task 4 step 3 over the state dir `S` and `P = S/prior.json`. With `P` present, a missing binary or config is put back first (binary rebuilt from the checkout, config regenerated), else exit 1, changing nothing. An invalid `P` gives hostcare's fix-by-hand message and exit 1. `P` is never discarded. On success `hostcare disable` removes the tree and, last, the whole state dir (`prior.json` its last file). "Absent" is `! -e P && ! -L P` (T-round): a dangling or other-type `P` goes to `hostcare disable` as invalid;
    - (c) **only when `P` is absent** (T-round): step 3 itself removes nothing, it only notes the "no prior.json" warning when `S` exists (exit 1 at the end); with `S` absent (an earlier disable succeeded) there is no warning. The CLI then removes what is left as root: the tree, `S` and a leftover `<root>/monitoring/textfile/host.prom` as on a primary (a worker's `textfile_dir` is null, so normally there is none). It refuses when `/proc/self/mountinfo` shows a mount at or under either. A tree left after a **successful** `hostcare disable` is never removed by the CLI: the gone-check (d) exits 1. A symlinked `worker-data/hostcare` has only the link itself unlinked, and the CLI says so. Otherwise it runs `rm -r --one-file-system -- "$PORTCULLIS_ROOT/worker-data/hostcare"` with the bounded retry; `worker-data/` itself is kept;
    - (d) the gone-check `[ -e p ] || [ -L p ]` on the tree and `S`, else exit 1 naming it;
    - (e) only then removes the config, binary and units. A re-run after an interrupted (e) finishes with exit 0.
    "Already off" is judged from files on disk only (no engine call), and includes `/var/lib/portcullis-hostcare/` and `host.prom`, as on a primary. A re-run works from any leftover, with or without a config. **Print mode** follows plan 02 Task 4's: the CLI changes nothing and never tests a root-only path. It prints `# step 1 (root)` and then `# steps 3–6 (root)` as one root script that decides the `P` / `S` branch itself; a worker has no step 2. Nothing host-care related is left on the worker (U3).
  - A worker has no Hub, so no compose overlay: plan 02's `_runtime_hostcare_overlay` never runs there.

- [ ] **Step 1: Write the failing tests:**
  - `host_enable_worker_makes_dir_and_config` (`writer_uid` = the stubbed mapped 10008, `holds_core` false, `checkout` and `operator` (with `home`) set (FR1), `server` = the stubbed agent `server_id`);
  - `worker_off_has_no_hostcare_dir` (U3: `worker join` and `worker upgrade` make no `worker-data/hostcare/`);
  - `host_enable_worker_agent_not_ready_refuses`;
  - `host_disable_worker_removes_dir` (the stubbed `hostcare disable` removes it; `worker-data/` kept);
  - `host_disable_worker_no_prior_removes_leftover` (I1(c): no `prior.json` → the CLI removes `worker-data/hostcare/`, a symlink inside unlinked and its target untouched, then the config, binary and units);
  - `host_disable_worker_enotempty_retries` (a stub that adds a file once during the removal → the retry removes it; a stub that keeps adding → exit 1 after 5 tries, the config and units kept);
  - `host_disable_worker_prior_present_binary_missing_reinstalls` (R-round: as plan 02's test, on a worker);
  - `host_disable_worker_refuses_mount_under_tree` and `host_disable_worker_symlinked_top_unlinks_link_only`;
  - `host_disable_worker_print_mode_root_script` (S-round: sudo fails → nothing changed, no test of the root-only state dir; printed step 1 (root) then the root script; run with `sh` against test roots, the script takes the `P` present / `S` without `P` / invalid `P` branches itself);
  - `host_disable_worker_config_missing_regenerates` (`P` present, config missing → regenerated, then `hostcare disable`);
  - `host_disable_worker_tree_left_after_success_not_removed` (T-round: the stubbed `hostcare disable` exits 0 but leaves `worker-data/hostcare/` → no CLI removal, the gone-check exits 1, config, binary and units kept);
  - `host_disable_worker_rerun_after_failure` (I1: the stubbed `hostcare disable` exits 1 → everything kept, exit 1; a re-run with it fixed finishes; a re-run with no config and only the leftover tree removes it);
  - in prometheus: a unit-tests assertion (the existing "link keeps only its families" check, extended) that `portcullis_host_info` with a `server` label is kept by `link` and dropped by `wg`.
- [ ] **Step 2: Fail, implement, pass** — `bash tests/test_cli.sh && bash tests/test_shell_libs.sh && promtool check config --syntax-only monitoring/prometheus/prometheus.yml`.
- [ ] **Step 3: Commit** — `git commit -m "feat(cli): host care on workers; Prometheus link job keeps portcullis_host_*"`

### Task 4: UI texts for workers (Hub repo)

**Files:**
- Modify: `ui/apps/hub/lib/host-care/model.ts` (+ `model.test.ts`), `ui/e2e/host-care-fixtures.ts` (scenarios `worker_on`, `worker_older_agent`, `worker_offline_stale`), `ui/e2e/host-care.spec.ts`

**Interfaces:**
- Produces:
  - the `OlderAgent` line;
  - `ops_file_stale` on a worker worded as in the Review Focus;
  - the dialog text for a worker ("Its apps are down until it is back; no core backup is needed");
  - the enable hint for a worker ("On that server: ./portcullis host enable").

- [ ] **Step 1: Write the failing tests:**
  - Vitest: `worker ops_file_stale wording`, `older agent wording`;
  - Playwright: `worker card shows older agent`, `worker reboot dialog says apps down, no backup`.
- [ ] **Step 2: Fail, implement, pass** — `cd ui && npm test -- host-care && npm run build && cd e2e && npx playwright test host-care.spec.ts`.
- [ ] **Step 3: Commit** — `git commit -m "feat(ui): host care wording for worker servers"`

### Task 5: e2e — the carrier in `e2e-servers-podman`, the reboot on the VMs

**Files:**
- Modify (core): `tests/e2e/e2e_servers.py` (scenario `hostcare_worker_carrier`), `.github/ci/e2e-servers-asserts.sh` if a shell assertion fits better, `tests/e2e/e2e_hostcare.py` (scenarios `hc_worker_enable_settings`, `hc_worker_reboot_window`, `hc_worker_ops_block`, `hc_worker_metrics`), `.github/ci/e2e-hostcare-vm.sh` (phase `join`: vm2 joins vm1 as a Docker worker with `./portcullis link init` on vm1 and `./portcullis worker join` on vm2, the code on stdin from the Hub API, as `e2e-servers-worker.sh` does; `putback` runs `worker leave --yes` on vm2 before its disable)
- No new workflow input: the HA test VMs are all Ubuntu 24.04, so there is no family swap (user ruling 2026-12-27).

**Interfaces:**
- **`hostcare_worker_carrier`** (no real hostcare: dind / container workers have no host to care for; planner's call). In the Podman worker container:
  1. the test makes `worker-data/hostcare/` as `./portcullis host enable` would (the same `ct_own`), and writes a root-owned fixture `status.json` (the full status vector with `server` = w1);
  2. it asserts that the Hub's `GET /api/servers/w1/hostcare` shows it `on`;
  3. a `PUT …/settings` lands as `worker-data/hostcare/settings.json` (0640, owner the agent's host uid) with the next seq;
  4. `running-ops.json` appears within 60 s and lists only w1's ops: an instance backup on w1 shows up, an op on the primary's instance doesn't;
  5. removing the directory → the next PUT is 409 and GET is off.
- **On the VMs** (the real carrier), each with `check()` names:
  - `hc_worker_enable_settings`: `host enable` on the worker; the Hub shows the worker on; a mode change through the Hub API reaches the worker's status (`settings.source` `hub`);
  - `hc_worker_reboot_window`: as plan 02's `hc_reboot_window`, on the worker. Assert no backup was taken there (`holds_core` false), the worker rebooted, the agent came back `ready`, `reboot.last.result` `healthy`, and the primary was untouched (its boot id unchanged);
  - `hc_worker_ops_block`: a long instance backup on the worker (the CI template echo's `ECHO_STOP_GRACE` slow-backup trick) during the window → `postponed.reason` `operation_running`, no reboot;
  - `hc_worker_metrics`: `portcullis_host_info{server="<worker id>"}` in the primary's Prometheus (`COMPOSE_PROFILES=monitoring` on the primary in this job).

- [ ] **Step 1: Run the container carrier**

Run: `gh workflow run ci.yml --ref feat/host-care-workers -f jobs=e2e-servers-podman -f scenarios=hostcare_worker_carrier` (core)
Expected: green.

- [ ] **Step 2: Run the VM pair**

Run: `gh workflow run ci.yml --ref feat/host-care-workers -f runner=builder -f jobs=e2e-hostcare-vm -f scenarios=hc_worker_enable_settings,hc_worker_reboot_window,hc_worker_ops_block,hc_worker_metrics`
Expected: green, and `putback` reports identical on vm1 and vm2.

- [ ] **Step 3: Commit (core)** — `git commit -m "test(e2e): host care on worker servers (agent carrier; real reboot on the VM pair)"`

### Task 6: CHANGELOG, CLAUDE.md, PRs

- [ ] **Step 1: Update core `CLAUDE.md`.** Add a sentence to the worker bullet: "`./portcullis host` is allowed on a worker; `worker-data/hostcare/` is host care's (contract §21.17)". Add the `link` keep-list to the Prometheus line.
- [ ] **Step 2: Run the Hub and core full checks** (plan 03 Task 7 Step 1, plan 02 Task 9 Step 1). Expected: all pass.
- [ ] **Step 3: Open both PRs.** Merge the Hub first, then core.

## Self-review notes (planner)

- **Coverage.** The worker row of the spec's carrier table is covered in both directions: settings / requests / running-ops down, status / metrics up (Tasks 1–3). `worker_role_guard` is plan 02's. The backup is skipped with the ops check kept (Task 5 `hc_worker_reboot_window`, `hc_worker_ops_block`).
- **Planner's calls in this plan:**
  - the metrics renderer is shared in `internal/hostcare`;
  - the running-ops filter includes moves targeting the worker;
  - pushes ride the existing 30 s poll;
  - dind / container workers test the carrier only, with the real hostcare on the VM pair;
  - the `wg` job drops the host families too.
