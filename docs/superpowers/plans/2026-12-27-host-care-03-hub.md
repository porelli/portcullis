# Host care — 03 The Hub Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Hub side of host care (contract §21.16). This covers:
- the running-operations file;
- the admin-only, audited, strictly bounded settings and reboot-request writer, with a fresh sign-in for reboots;
- reading the status read-only;
- the Next.js "Host care" section per server on the doctor page, with Playwright tests.

This plan covers the primary carrier. Workers (plan 04) and Kubernetes nodes (plan 05) plug in through the same `Source` interface.

**Architecture:**
- **`internal/hostcare`** (new Go package) holds the contract §21.3–21.6 types with strict decoding, tested on the shared vectors (plan 00), plus `Source`, the per-carrier interface:
  - `Status(ctx)`
  - `WriteSettings(ctx, s)`
  - `WriteRequest(ctx, r)`
  - `PushRunningOps(ctx, ops)`
- **`internal/hub/hostcare.go`** wires it:
  - the primary's `fileSource` over `/project/hostcare-data`;
  - the running-ops publisher loop;
  - the settings seq rule;
  - the audit.
- **`internal/httpapi/hostcare.go`** serves the four routes.
- **The UI** adds `lib/host-care/` and `components/doctor/host-care/`, rendered on `app/doctor`.

**Tech Stack:** Go (the Hub's version), `internal/jsonstrict`, `internal/fsutil` (`OpenRoot`, `WriteFileAtomicGroup`), Next.js App Router static export (`ui/apps/hub`), TanStack Query via `usePoll`, `@portcullis/api` (openapi-fetch, `api/openapi.yaml` → `npm run gen:api`), Vitest, Playwright (`ui/e2e`).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` ("Hub", "Alerts", anti-goals). **Contract:** plan 00 §21.3–21.6, §21.16. Hub patterns to copy:
- `internal/hub/corebackup.go`: `coreTextfileDir`, `CoreBackupStatus`, `fsutil.OpenRoot`, `errClass`;
- `internal/httpapi/servers.go`: `handleRevokeServer`, `adminOnly`, `decodeStrict`, `s.fresh(w, r, action, target, b.freshBody)`;
- `internal/hub/hosts.go`: `auditOp`;
- `ui/apps/hub/lib/hub-settings/servers/queries.ts`: `useServers`;
- `ui/apps/hub/lib/access/fresh.ts`: `useFreshThen`;
- `ui/e2e/settings-servers.spec.ts` and `ui/e2e/hub-settings-servers-fixtures.ts`.

**Repo / branch / worktree:** Hub `porelli/portcullis-hub`, branch `feat/host-care-hub`, worktree `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-hub/`.

## Global Constraints

- **No container gets host root.** The Hub writes exactly three files (`settings.json`, `request.json`, `running-ops.json`), each built from typed Go values, never from a client's bytes, validated by the same rules hostcare uses (the shared vectors), `0640`, through `fsutil.WriteFileAtomicGroup`. It never writes into `hostcare-data/host`.
- **Off means off (user ruling 2026-12-28, U3).** `/project/hostcare-data/hub` exists in the Hub only while host care is on: core's overlay binds it then and only then (plan 02 Task 2). The Hub never creates that directory (no `MkdirAll`, no `O_CREAT` on a directory), and it writes `running-ops.json`, `settings.json` and `request.json` only while the directory is there (mounted).
- **Admin-only and audited.** Every write route calls `adminOnly`, then `RefuseWhileImpersonated`, then `decodeStrict`. Each is audited (`host.settings`, `host.reboot_request`; plan 05 adds `host.node_disabled`), as are refusals. The reboot route requires `s.fresh(…, "host.reboot_request", <server>, …)`.
- **Fail closed when reading.** A missing status file means `off`. An unreadable, oversized or invalid one means `unreadable`, shown as "can't read host care's status" with the error class (`errClass`), never a guess. A `written_at` older than 2 h means `stale`.
- **Off means one line.** With host care off the section shows exactly one line per server, "Host care is off on <name>. To turn it on, run `./portcullis host enable` on that server.", with no warnings or badges.
- **New UI only.** No change under `web/`. If the old UI's parity checklist (`Parity checklist up to date` step) needs an entry, mark host care as new-UI only.
- **Secrets.** None are involved. The fresh-auth proof fields never reach logs or the audit (as in `handleRevokeServer`).

## Review Focus

- **Two admins save settings at once.** Both read seq 7 and both write seq 8 with different content. The host takes the first file it sees, and refuses the second as `seq_not_newer` only if it applied the first in between, otherwise it takes the second. The Hub must serialise writes with a mutex and read back its own last written seq, so the second save gets seq 9. Test `settings_concurrent_saves_get_distinct_seq` (Task 3).
- **A settings save while the host hasn't applied the previous one yet.** The UI must show "waiting for the host to apply (seq 8)" instead of the old values as if saved. `pending_settings` in the GET answer, test `pending_until_status_seq_catches_up` (Task 3), Playwright `shows_pending_settings` (Task 6).
- **The Hub's clock is wrong.** `stale` is judged on the Hub's clock against the host's `written_at`, so a 3 h skew would look stale. The answer carries `read_at`, and the UI says "status is <age> old (by the Hub's clock)". Accepted, not hidden.
- **A phone-width screen with 50 kernel groups.** The section must not scroll horizontally. Groups beyond 5 collapse behind "Show all (N)". Playwright `host_care_phone_no_horizontal_scroll` on the phone project.
- **A reboot request while the host is `stale` or `unreadable`.** The Hub can't tell whether the host is listening. The button stays enabled, but the dialog warns "host care hasn't reported for <age>; the request runs when it next does". Test in Task 4 plus Playwright `reboot_warns_when_stale`.

---

## File structure

| File | Responsibility |
|---|---|
| `internal/hostcare/types.go` | §21.3–21.6 types, `Decode*` with `jsonstrict`, `Validate` |
| `internal/hostcare/types_test.go` | the shared vectors (`testdata/contract/`, plan 00) |
| `internal/hostcare/source.go` | `type Source interface`, `View`, `State` enum |
| `internal/hostcare/file.go` | `FileSource` (primary): read status, write settings / request / running-ops |
| `internal/hub/hostcare.go` | `(*Hub) HostCare(ctx, server)`, `SetHostCareSettings`, `RequestHostReboot`, `RunHostCareOps(ctx)`, `RunningOps()`, sources per server |
| `internal/hub/hostcare_test.go` | seq rule, concurrency, ops publishing, the answer's keys |
| `internal/httpapi/hostcare.go` (+ `_test.go`) | the routes |
| `cmd/hub/main.go` | env `HUB_HOSTCARE_DIR`, `HUB_HOSTCARE_STATUS_FILE`; start `RunHostCareOps` |
| `api/openapi.yaml` | the routes and schemas → `ui/packages/api/src/schema.d.ts` (`npm run gen:api`) |
| `ui/apps/hub/lib/host-care/{model,queries}.ts` (+ `model.test.ts`) | view model, polling, mutations |
| `ui/apps/hub/components/doctor/host-care/{host-care-section,server-host-card,host-settings-sheet,reboot-dialog,kernel-groups}.tsx` | the section |
| `ui/apps/hub/components/doctor/doctor-page.tsx` | renders `<HostCareSection />` |
| `ui/apps/hub/test/fixtures/host-care.ts` | Vitest fixtures |
| `ui/e2e/host-care-fixtures.ts`, `ui/e2e/host-care.spec.ts` | Playwright |
| `internal/httpapi/testdata/uismoke/next/hub/api_servers_primary_hostcare.json` | the fixture Hub's static GET |

---

### Task 1: `internal/hostcare` types and strict decoding

**Files:**
- Create: `internal/hostcare/types.go`, `internal/hostcare/types_test.go` (`internal/hostcare/doc.go` and `testdata/contract/` exist from plan 00)

**Interfaces:**
- Produces:
  - `type Settings struct { V int; Seq uint64; Mode string; Window Window; GraceDays int; Updates string; WrittenAt time.Time; Actor string }` with JSON tags exactly the contract keys;
  - `type Window struct { Days []string; Start string; Minutes int }`;
  - `type Request struct { V int; ID, Kind string; At time.Time; Actor string }`;
  - `type RunningOps struct { V int; WrittenAt time.Time; Ops []Op }`, `type Op struct { OpID, Op, Key string; StartedAt time.Time }`;
  - `type Status struct { … }`, mirroring §21.6 field for field, with nested types;
  - `func DecodeSettings(b []byte) (Settings, error)` (and `DecodeRequest(b, now)`, `DecodeRunningOps(b, now)`, `DecodeStatus`): the vectors README's check order — the cap (trailing whitespace counted), the parse (`bad_utf8` for invalid UTF-8 or a lone-surrogate `\u` escape, which Go's decoder would silently replace, so check the bytes first; `trailing_data`), the key checks, `v`, `Validate` (FR6's time grammar `bad_time`, integers without fraction or exponent, the status string patterns), the cross-field checks, then the clock checks at `now` (`future`, `stale`; FR2). Errors are `*DocError{ID string}`, whose `ID` is the vectors' reason ids;
  - `func (s Settings) Validate() error`, likewise for the others;
  - `func (o RunningOps) Freshness(now time.Time) string` (`fresh` / `stale` / `future`);
  - `func EncodeSettings(s Settings) ([]byte, error)` (validates, compact), and likewise `EncodeRequest` and `EncodeRunningOps`.
  - Constants: `MaxSettings = 4 << 10`, `MaxRequest = 1 << 10`, `MaxRunningOps = 64 << 10`, `MaxStatus = 64 << 10`, `StaleAfter = 2 * time.Hour`.

- [ ] **Step 1: Write the failing test** `TestContractVectors`. It loads each `testdata/contract/<doc>_vectors.json`, decodes each case (`raw_b64` or `doc`) at the case's `now`, and asserts `valid` and `why`. It also round-trips every valid case through `Encode*`.
- [ ] **Step 2: Run it and see it fail** — `go test ./internal/hostcare/` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it and see it pass** — `go test -race ./internal/hostcare/` — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): contract §21 documents with strict decoding (shared vectors)"`

### Task 2: The primary's file source and the running-operations publisher

**Files:**
- Create: `internal/hostcare/source.go`, `internal/hostcare/file.go` (+ `file_test.go`)
- Modify: `internal/hub/hostcare.go` (new), `internal/hub/ops.go` (notify on every record save: a non-blocking send on `h.hostcareOpsChanged`), `internal/hub/hub.go` (`Config.HostCareDir`, `Config.HostCareStatusFile`; the channel), `cmd/hub/main.go` (env, start the loop)
- Test: `internal/hostcare/file_test.go`, `internal/hub/hostcare_test.go`

**Interfaces:**
- Produces:
  - `type State string` with `Off`, `On`, `Stale`, `Unreadable`, `OlderAgent` (the last one is used by plan 04).
  - `type View struct { Server string; State State; Status *Status; ReadAt time.Time; Err string; PendingSettings *Settings; PendingRequest *Request; LastOff *OffRecord; Zone *string; Windows []WindowEntry /* {OnAt, OffAt *time.Time, Why} */ }` (the last three filled by plan 05's nodeadm source only; elsewhere `nil`, `nil` and an empty list, §21.16).
  - `type Source interface`:
    - `Status(ctx context.Context) (View, error)`;
    - `WriteSettings(ctx context.Context, s Settings) error`;
    - `WriteRequest(ctx context.Context, r Request) error`;
    - `PushRunningOps(ctx context.Context, o RunningOps) error`.
  - `func NewFileSource(dir, statusFile string, gid int, now func() time.Time) *FileSource`.
    - `Status` opens the status's directory with `fsutil.OpenRoot` and reads `status.json` capped at `MaxStatus` (the symlink-out-of-root refusal comes from `OpenRoot`). Missing → `Off`.
    - The writes use `fsutil.WriteFileAtomicGroup(<dir>/<name>, b, 0o640, gid)`.
    - A missing `dir` makes every write return `ErrOff` ("host care is off on primary").
    - `PendingSettings` / `PendingRequest` are the Hub's own last-written docs (read back from `dir`) whose seq the status hasn't reached, or whose id isn't in `reboot.request` yet.
  - `func (h *Hub) RunningOps() hostcare.RunningOps`: every `h.ops` entry with `Running == true`, `op_id` / `op` / key / `At` as `started_at`, sorted by key, **at most 256** (§21.5's limit: when more run, the first 256 by key; the file is non-empty, so it reads as running either way). FR9's 255 cap, which left room for nodeagent's `nodeadm_lock` op, is superseded by U4: nodeagent no longer adds an op to the Hub's list, it writes its own file from nodeadm's `busy` (rules.md "Superseded note"). It is taken under `h.opsMu`.
  - `func (h *Hub) RunHostCareOps(ctx context.Context)`: on every `hostcareOpsChanged` and every 60 s, it calls `PushRunningOps` on the primary's source (plans 04 and 05 add the worker and nodeadm pushes here). A write error is logged once per distinct error class. With the directory missing, `PushRunningOps` returns `ErrOff` and nothing is written or created (U3); the loop keeps ticking, so the first tick after `host enable` recreated the Hub writes a fresh file.
  - Env: `HUB_HOSTCARE_DIR` (default `<ProjectDir>/hostcare-data/hub`), `HUB_HOSTCARE_STATUS_FILE` (default `<ProjectDir>/hostcare-data/host/status.json`). The gid is the Hub's own (`os.Getgid()`).
  - The Hub writes into the directory only while it is mounted, i.e. while host care is on (user ruling 2026-12-28, U3; this replaces the earlier planner's call to publish while off).

- [ ] **Step 1: Write the failing tests:**
  - `TestFileSourceOffWhenMissing`;
  - `TestFileSourceUnreadableOnBadJSON`;
  - `TestFileSourceStaleAfter2h`;
  - `TestFileSourceRefusesSymlinkOut` (status.json → `/etc/hosts` via a symlink: `Unreadable`);
  - `TestWriteSettingsMode0640Gid`;
  - `TestRunningOpsListsOnlyRunning`;
  - `TestRunHostCareOpsWritesWithin1sOfChange` (a fake clock and channel);
  - `TestRunningOpsEmptyIsFreshEveryMinute`;
  - `TestRunHostCareOpsNeverCreatesDir` (U3: the directory missing → no write, the directory still missing after several ticks, no error log flood);
  - `TestRunHostCareOpsWritesOnceMounted` (the directory appears → the next tick writes a fresh file);
  - `TestRunningOpsCapped256` (300 running ops → 256 written, valid; the 255 cap is superseded by U4).
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/hostcare/ ./internal/hub/ -run 'FileSource|RunningOps|RunHostCare'`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care status reader and running-operations file (primary)"`

### Task 3: Settings and requests in the Hub (seq, concurrency)

**Files:**
- Modify: `internal/hub/hostcare.go`
- Test: `internal/hub/hostcare_test.go`

**Interfaces:**
- Consumes: `Source`, `h.auditOp(actor, action, target, detail, err)`, and the runtime's container list (`h.rt` `List` with `all`, which gives the id, the compose project label `portcullis-<id>` and the service label).
- Produces:
  - `func (h *Hub) HostCareSource(server string) (hostcare.Source, error)`. `primary` → the `FileSource`. Any other id → `ErrUnknownServer` for now (plans 04 and 05 add workers and nodes).
  - `func (h *Hub) HostCare(ctx, server string) (hostcare.View, error)` returns the `hostcare.View` and nothing else (§21.16's keys); a kernel group's `container_id` is passed through as the status has it.
  - `type SettingsInput struct { Mode string; Window hostcare.Window; GraceDays int; Updates string }` (the body).
  - `func (h *Hub) SetHostCareSettings(ctx, a directory.Actor, server string, in SettingsInput) (uint64, error)`. Under `h.hostcareMu`:
    - seq = max(status `settings.seq`, last written seq) + 1;
    - build `Settings{V: 1, WrittenAt: now, Actor: a.Username}`;
    - `Validate`, then `WriteSettings`;
    - audit `host.settings` with detail `server=<s> seq=<n> mode=<m> window=<days>@<start>+<min> grace=<g> updates=<u>`.
    - `ErrOff` → `409`, invalid → `400` with the reason id.
  - `func (h *Hub) RequestHostReboot(ctx, a, server, when string) (string, error)`: id = 16 random hex, kind `reboot_now` / `reboot_window`, audit `host.reboot_request` `server=<s> when=<w> id=<id>`.

- [ ] **Step 1: Write the failing tests:**
  - `settings_seq_from_status_plus_one`;
  - `settings_concurrent_saves_get_distinct_seq` (two goroutines → seqs n+1 and n+2, both files valid, the second on disk);
  - `pending_until_status_seq_catches_up`;
  - `settings_off_is_409_and_audited_refused`;
  - `settings_invalid_window_400_reason`;
  - `reboot_request_ids_unique_and_audited`;
  - `hostcare_get_keys_exact` (§21.16: exactly the ten keys; no `containers`; `last_off` / `zone` `null` and `windows` `[]` on the primary);
  - `kernel_group_container_id_passed_raw` (the view carries a group's `container_id` unchanged; nothing is looked up on the runtime).
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/hub/ -run HostCare`.
- [ ] **Step 3: Commit** — `git commit -m "feat(hub): host care settings and reboot requests (seq rule, audit)"`

### Task 4: The HTTP routes and openapi

**Files:**
- Create: `internal/httpapi/hostcare.go`, `internal/httpapi/hostcare_test.go`
- Modify: the route registration (`registerServers` or a new `registerHostCare` called beside it), `api/openapi.yaml`, `ui/packages/api/src/schema.d.ts` (generated)
- Test: `internal/httpapi/hostcare_test.go`

**Interfaces:**
- Produces, exactly §21.16:
  - **`GET /api/servers/{id}/hostcare`:** `noStore`, `adminOnly`, the id through `serverIDOf` (`primary` accepted). It answers exactly §21.16's keys: `{"server", "state", "status", "read_at", "pending_settings", "pending_request", "last_off", "zone", "windows", "fresh_auth"}`, where `fresh_auth` = `s.Hub.AdminFreshAuthInfo()`. `last_off`, `zone` and `windows` are Kubernetes only (plan 05), else `null`, `null` and `[]`.
  - **`PUT /api/servers/{id}/hostcare/settings`:** `adminOnly`, `RefuseWhileImpersonated`, `decodeStrict(w, r, &SettingsInput, hostcareSettingsUsage)` → `200 {"seq"}`.
  - **`POST /api/servers/{id}/hostcare/reboot`:** body `{when, freshBody}`. `when` ∈ `now`/`window` (else `400`). Then `s.fresh(w, r, "host.reboot_request", id, b.freshBody)` → `202 {"request_id"}`.
  - `PUT /api/servers/{id}/hostcare/node` is registered by plan 05, not here. User ruling 2026-12-28 (U2): it accepts only `{"enabled": false}` (audited `host.node_disabled`); `{"enabled": true}` is a `400` naming the on-node commands. Plan 05 also adds the Hub control socket's `hub hostcare …` verbs (`cluster off`, `node <id> off`, `settings`, `status`; no `on`), and the Kubernetes node card's "turned off by <actor> at <time>" line, the pinned zone and the node's host-care windows (U4). `View` (Task 2) leaves room for them: `LastOff *OffRecord`, `Zone *string` and `Windows []WindowEntry`, `nil`, `nil` and empty on the primary and workers, and the GET answer carries them as `last_off`, `zone` and `windows` (§21.16). A **local off** (`sudo nodeagent hostcare disable`, its notice `POST /node/v1/hostcare/off`, contract 803fd60) leaves `last_off` as it was: nodeadm records no last off for it, so the "turned off by" line shows only Hub offs (or an older one, or nothing). That is expected, not a bug; the card shows the node off because its report is gone.
  - The openapi schemas are `HostCareView` (§21.16's keys exactly), `HostCareSettingsInput`, `HostCareRebootBody` and `HostCareStatus` (full §21.6).

- [ ] **Step 1: Write the failing tests:**
  - `TestHostCareGetAdminOnly` (a non-admin session → 403);
  - `TestHostCareSettingsStrict` (an unknown field → 400; minutes 30 → 400 `bad_minutes`);
  - `TestHostCareSettingsImpersonated403`;
  - `TestHostCareRebootNeedsFresh` (no proof → 403 audited "fresh sign-in refused: …");
  - `TestHostCareRebootStaleStillAccepted` (202 while the status is stale);
  - `TestHostCareUnknownServer404`.
- [ ] **Step 2: Fail, implement, pass** — `go test -race ./internal/httpapi/ -run HostCare`.
- [ ] **Step 3: Regenerate the API types and check**

Run: `cd ui && npm run gen:api && npm run typecheck`
Expected: typecheck passes. `packages/api/src/schema.d.ts` has changed, and it is committed with this task (CI's "Generated API types match api/openapi.yaml" then passes).

- [ ] **Step 4: Commit** — `git commit -m "feat(api): host care routes (GET status, PUT settings, POST reboot with a fresh sign-in)"`

### Task 5: The view model and queries (UI)

**Files:**
- Create: `ui/apps/hub/lib/host-care/model.ts`, `ui/apps/hub/lib/host-care/queries.ts`, `ui/apps/hub/lib/host-care/model.test.ts`, `ui/apps/hub/test/fixtures/host-care.ts`
- Test: Vitest

**Interfaces:**
- Consumes: `api`, `unwrap`, `usePoll`, `useServers()` (the server list: primary, workers, nodes).
- Produces:
  - `useHostCare(serverId: string)`: polls `GET /api/servers/{id}/hostcare` every 60 s while visible.
  - `useSaveHostSettings(serverId)` and `useRequestReboot(serverId)`, the latter wrapped in `useFreshThen` (`lib/access/fresh.ts`) for `fresh_auth_required`.
  - `toHostCareModel(v: HostCareView, now: Date): HostCareModel`, with these pure, tested functions:
    - `stateLine`: `off` / `stale (<age>)` / `unreadable (<class>)` / `on`;
    - `rebootLine`: "Reboot pending since <date> (<reasons in words>)", "Scheduled for <time in the server's tz> — announced <age> ago", "Postponed: <text>; next try <time>" (for `rate_limited`: "Waiting: at most one reboot per 24 hours, and this server rebooted <age> ago; the request runs after that, inside its validity", user ruling 2026-12-28, U1), "Hold: <why>. Run `sudo ./portcullis host clear-hold` on <server>", "Not scheduled: mode B reminds only", "Report only: no settings yet";
    - `checks` (each with a badge: ok hidden by default, note grey, warning amber, critical red);
    - `kernelGroups` (sorted critical → note, then newest; the container shown as the id's first 12 characters);
    - `updatesLine` ("2 security, 11 other pending; held until the window: docker-ce, containerd.io").
  - Times are shown in the server's `tz` with its name (`Intl.DateTimeFormat` with `timeZone: status.tz`).

- [ ] **Step 1: Write the failing tests** (`model.test.ts`):
  - `off shows one line and nothing else`;
  - `scheduled shows tz and announcement`;
  - `postponed names the reason and next try`;
  - `rate limited request says it waits for the 24 h limit` (U1);
  - `hold names clear-hold command`;
  - `mode B never says scheduled`;
  - `kernel groups order and raw container id`;
  - `stale after 2h by the Hub clock`.
- [ ] **Step 2: Fail, implement, pass** — `cd ui && npm test -- host-care`.
- [ ] **Step 3: Commit** — `git commit -m "feat(ui): host care view model and queries"`

### Task 6: The Host care section on the doctor page, with Playwright

**Files:**
- Create: `ui/apps/hub/components/doctor/host-care/host-care-section.tsx` (one card per server from `useServers()`), `server-host-card.tsx`, `host-settings-sheet.tsx`, `reboot-dialog.tsx`, `kernel-groups.tsx`
- Modify: `ui/apps/hub/components/doctor/doctor-page.tsx` (the section after the findings, with heading "Host care")
- Create: `ui/e2e/host-care-fixtures.ts` (`routeHostCare(page, scenario: HostCareScenario)` with scenarios `off`, `on_ok`, `on_pending`, `scheduled`, `postponed`, `hold`, `stale`, `unreadable`, `many_groups`, `pending_settings`), `ui/e2e/host-care.spec.ts`, `internal/httpapi/testdata/uismoke/next/hub/api_servers_primary_hostcare.json`
- Test: Playwright (all six projects)

**Interfaces:**
- Consumes: Task 5's hooks and model; `useCanWrite()` (writes off while impersonating, `READ_ONLY_REASON`).
- Produces the UI:
  - **A card per server:** its name, then the state line; when on, the mode, window and grace, the updates line, the reboot line, the non-ok checks, and the kernel groups (5, then "Show all (N)").
  - **Buttons:** "Change settings" (opens the sheet), "Reboot now" and "Reboot in the next window" (open the dialog).
  - **The sheet:**
    - mode radios A / B / C, each with one line of what it does;
    - window day checkboxes, the start time, the length (a select from 60 to 360 in steps of 30);
    - grace days (1–90);
    - updates (security / all);
    - Save. A 400 shows the reason id in words, a 409 the off text.
  - **The dialog** says what will happen:
    - "The server reboots now, after a core backup, if no Portcullis operation is running. Sign-in is down until it is back." (for a non-core server, "Its apps are down until it is back.");
    - the 24 h rule (U1): "Host care reboots a server at most once in 24 hours. If it rebooted in the last 24 hours, this request waits until then (a reboot now stays valid for 6 hours, one for the window until that window ends)." When the status's `reboot.last` is by `hostcare` and its `at` is less than 24 h old, the dialog names the time the request can run;
    - a stale warning when stale;
    - then the fresh sign-in.
  - **Off:** the one line of the Global Constraints, no buttons.
  - Every control has an accessible name.

- [ ] **Step 1: Write the failing Playwright tests** (`host-care.spec.ts`, using `routeHostCare` and `routeServers` from the servers fixtures):
  - `host care off shows one line per server and no buttons`;
  - `scheduled reboot shows time, zone and announcement`;
  - `postponed shows reason`;
  - `hold shows clear-hold command`;
  - `save settings sends the strict body` (assert the PUT body equals exactly `{mode, window: {days, start, minutes}, grace_days, updates}`);
  - `shows pending settings`;
  - `reboot now goes through fresh sign-in` (the fixture answers 403 `fresh_auth_required` first, then 202 after the popup stub);
  - `reboot warns when stale`;
  - `reboot dialog names the 24 h limit` (U1: a fixture with `reboot.last.at` 3 h ago shows the earliest run time);
  - `read-only while impersonating`;
  - `host_care_phone_no_horizontal_scroll` (`many_groups`, phone project, `expectNoHorizontalScroll`);
  - `no a11y violations` (`expectNoA11yViolations`).
- [ ] **Step 2: Build and run them, and see them fail**

Run: `cd ui && npm run build && cd e2e && npx playwright test host-care.spec.ts`
Expected: FAIL (no section).

- [ ] **Step 3: Implement the components.**
- [ ] **Step 4: Run them, the lint and the typecheck**

Run: `cd ui && npm run typecheck && npm run lint && npm test && npm run build && cd e2e && npx playwright test host-care.spec.ts`
Expected: all pass, on every project.

- [ ] **Step 5: Commit** — `git commit -m "feat(ui): Host care section per server on the doctor page"`

### Task 7: CI, docs pointer, PR

**Files:**
- Modify: whatever the Hub's `build.yml` `ui` / `test` jobs need, if anything (new specs are picked up by `testMatch`), and the Hub's CHANGELOG / README pointer, if the Hub keeps one.

- [ ] **Step 1: Run the full Hub checks**

Run: `go vet ./... && go test -race ./... && cd ui && npm run typecheck && npm run lint && npm test && npm run build && cd e2e && npx playwright test`
Expected: all pass.

- [ ] **Step 2: Push, open the PR, and run the Hub CI** — `gh workflow run build.yml --ref feat/host-care-hub` — green.
- [ ] **Step 3: Add the Hub e2e scenarios on core.** Once plan 02's `e2e_hostcare.py` exists on core main, add `hc_hub_settings` and `hc_hub_reboot_request` on a core branch `feat/host-care-hub` (same-named, so core CI builds this Hub):
  - `hc_hub_settings`: as the CI admin through the Hub API, save mode A with a window, and see the host apply it within one run (`settings.source` `hub`, seq matches);
  - `hc_hub_reboot_request`: a `reboot_window` request with the fresh-auth proof made the way `e2e_servers.py`'s fresh sign-ins are. The request is written **inside the current window**. Before it, the scenario saves a daily window that opened 5 min ago (by hostcare's clock) for 120 min. §21.4 keeps a `reboot_window` valid until the end of the first window that starts after its `at`, and from inside a window that is the next day's. A request written outside the window would have expired by the time the clock moves 24 h on. It runs after plan 02's reboot scenarios, so first (U1) the status shows `postponed.reason` `rate_limited` with `reboot.request.state` `accepted` and no reboot; then the clock offset file moves hostcare's clock 24 h on, into the next day's window (the first window that starts after the request's `at`, so the request is still valid) → a reboot in the window, `reboot.request.state` `done`, never `expired`.

Run: `gh workflow run ci.yml --ref feat/host-care-hub -f runner=builder -f jobs=e2e-hostcare-vm -f scenarios=hc_hub_settings,hc_hub_reboot_request` in core.
Expected: green on both VMs.

## Self-review notes (planner)

- **Coverage.**
  - The running-operations file: Task 2.
  - The settings and request writer (admin-only, audited, fresh sign-in for reboots, strictly bounded): Tasks 3–4.
  - Reading the status: Task 2.
  - The Next.js section per server with Playwright: Tasks 5–6.
  - "Off" is one line: Tasks 5–6.
  - Kernel groups with severity, the other checks, scheduled / postponed: Task 6.
- **Planner's calls in this plan:**
  - the section lives on the doctor page, since the spec says "health/doctor page", and there is no standalone server page in the new UI;
  - running-ops are published only while `hostcare-data/hub` is mounted, i.e. while host care is on (user ruling 2026-12-28, U3, replacing "also while off"); at most 256 ops (§21.5; FR9's 255 superseded by U4);
  - the OOM container id is shown as its first 12 characters;
  - no MCP tool for host care in this version (a reboot is disruptive; it can be added later through the confirmation flow);
  - host-care findings are not doctor findings. The section is the surface, and alerts go through Alertmanager. That avoids a second alert path.
