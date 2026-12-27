# Host care — plan set index

**Spec (binding, approved by the user 2026-12-27):** `docs/superpowers/specs/2026-12-27-host-care-design.md` on core branch `design/host-care`. Its "Main's calls" sections bind too. The contract plan (00) wins over every other plan where they differ; the spec wins over the contract.

**What ships, in one version (user ruling 2026-12-27: everything at once):** an opt-in `hostcare` one-shot Rust binary run as root, carried three ways:
- by the `portcullis-host.timer` system unit on a single server or primary (`./portcullis host enable`);
- by the same timer on a multi-server worker, with settings and status carried by the worker agent;
- by `nodeagent` on Kubernetes nodes, with settings and status carried by nodeadm.

It installs OS updates with the distribution's tools, reboots by policy (A / B / C) with a 24 h announcement, a backup and an operation check, reports health, and alerts through the monitoring profile.

## Plans

| # | File | Repo(s) | Branch | Worktree |
|---|------|---------|--------|----------|
| 00 | `2026-12-27-host-care-00-contract.md` | docs, core, Hub | `feat/host-care-contract` in all three | `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-host-care-contract/`, `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-contract/`, `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-contract/` |
| 01 | `2026-12-27-host-care-01-core-hostcare.md` | core | `feat/host-care-hostcare` | `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-hostcare/` |
| 02 | `2026-12-27-host-care-02-core-cli.md` | core | `feat/host-care-cli` | `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-cli/` |
| 03 | `2026-12-27-host-care-03-hub.md` | Hub; plus two core e2e scenarios on a same-named core branch (the core compose bind and `stack_prepare` dirs are plan 02's) | `feat/host-care-hub` | `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-hub/`, `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-hub/` |
| 04 | `2026-12-27-host-care-04-workers.md` | Hub + core | `feat/host-care-workers` in both | `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-workers/`, `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-workers/` |
| 05 | `2026-12-27-host-care-05-kubernetes.md` | core + Hub | `feat/host-care-kubernetes` in both | `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-kubernetes/`, `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-host-care-kubernetes/` |
| 06 | `2026-12-27-host-care-06-docs.md` | docs | `feat/host-care-docs` | `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-host-care-docs/` |

Core CI builds the Hub from a same-named Hub branch (`.github/actions/hub-image`), so a plan that touches both repos uses the same branch name in both.

## Order and dependencies

```
00 contract ──┬── 01 hostcare (core) ──┬── 02 CLI (core) ──┬── 05 kubernetes (core + Hub)
              │                        │                   │
              ├── 03 Hub ──────────────┴── 04 workers ─────┘
              │
              └── 06 docs (starts after 00; finishes last)
```

- **00 merges first, in all three repos.** Nothing else starts before the docs contract section §21 and the shared vectors are on main.
- **Once 00 is merged, these run in parallel:** 01, 03 and 06 (06 writes its pages from the contract and restates the real `--help` output at the end).
- **02** starts when 01 is merged. It needs the binary, its image and its exit codes. Its `hc_hub_*` e2e scenarios also need 03 on Hub main, or the same-named Hub branch. Run them last in 02, or move them to the final e2e if 03 isn't merged yet.
- **03** doesn't need the core bind to merge. The Hub treats a missing `/project/hostcare-data/` as "host care is off". The bind lands with 02.
- **04** starts when 01 and 03 are merged. Its Hub half needs 03's `internal/hostcare` package and section, and its core half needs 02's `host.sh`. Its agent half (Hub repo, `internal/agent`) needs only 00, so an implementer may start that half as soon as 00 merges.
- **05** starts when 02 and 03 are merged. Its nodeadm half (core `nodeadm/`) needs only 00 and 01, so it may start as soon as 01 merges.
- **06** is merged last, after 02–05, so its `cli.md` sections restate the final `--help` texts.

Per the standing ruling (parallelize lanes), each plan runs in its own worktree. A dependent plan starts when its real prerequisite merges, not when the whole previous wave does.

## Global rules for every plan (copy into every implementer brief)

- **Folders.**
  - Worktrees go in `/Volumes/workspace/portcullis/worktrees/<repo>/<branch with / as ->/`.
  - Scratch goes in `/Volumes/workspace/portcullis/tmp/` only, emptied when the task ends.
  - Drafts go in `/Volumes/workspace/portcullis/drafts/`.
  - Nothing new in `~` or at the top of `/Volumes/workspace`.
  - Keep at least 20 GB free on `/Volumes/workspace`.
- **rm.** Only with literal absolute paths, one per call, never inside an ssh string. Use Edit/Write for files, not inline scripts.
- **Git.** Never bare `git stash` (`git stash list` only).
- **Crates.** Never resolve crates.io from an implementer session (no `cargo add` / `update` / `search` / `generate-lockfile`). The controller resolves the crates listed in plan 01's "Crates to resolve".
- **Fail closed everywhere.** An unreadable, oversized, stale or malformed file means "do nothing", "postpone" or "unknown", never "go ahead".
- **Secrets never on argv, in logs, audit, errors or CI output.** No back-compat or migration code.
- **The test server** is handled by the main session only.
  - It always runs with `ACME_STAGING=true`.
  - Never touch its LLDAP `admin` user.
  - Never test outbound port 25.
- **The old Hub `web/` UI is frozen.** Hub UI work goes in `ui/apps/hub` only.
- **Every merge** follows the auto-merge ruling: green and reviewed PRs merge without asking. Destructive or security actions still ask.

## Final cross-repo e2e (the proof of the whole version)

Run it after 01–05 are merged on main in every repo, before 06 merges. Use `workflow_dispatch` on core `main` with `-f runner=builder` and the same-named branches gone (published `edge` Hub image).

1. **`e2e-hostcare-vm`** (plan 02's job, extended by plan 04), on the HA test VMs vm1 and vm2 (Ubuntu 24.04, Docker; user ruling 2026-12-27: no new VMs, no new IAM policy):
   - vm1 gets a fresh single-server install (`ACME_STAGING=true`), which turns into a primary with vm2 joined as a worker.
   - Scenarios `hc_enable_restore`, `hc_reboot_window`, `hc_backup_failed_postponed`, `hc_ops_running_postponed`, `hc_boot_hold`, `hc_old_kernels`, `hc_hub_settings`, `hc_hub_reboot_request` and `hc_worker_*`.
   - The job shares the HA job's concurrency group `e2e-ha-vm-test-vms`.
   - Its `putback` must report both VMs identical to their `before` snapshot.
2. **`e2e-ha-vm` with `-f scenarios=ha_vm_hostcare_enable,ha_vm_hostcare_reboot_one_at_a_time,ha_vm_hostcare_install_host,ha_vm_hostcare_disable`** (plan 05), on fresh VMs (`vm_base=fresh`). Its host-care put-back is identical on all four VMs.
3. **A plain `e2e-ha-vm` run** (`vm_base=fresh`, all scenarios) after 1 and 2, green: the HA drills are unharmed.
4. **Hub `test` job** (Playwright `host-care.spec.ts`) green on Hub main.
5. **Promtool.** core unit-tests' `promtool test rules` covers every host-care alert.
6. **The manual release gate on Fedora with SELinux enforcing** (rootless Podman), as plan 02 Task 9 adds it to core `CLAUDE.md`'s release gate. It is done by hand before a release; CI has no Fedora run (user ruling 2026-12-27).

Then the main session runs the manual test-server check:
- `ACME_STAGING=true`;
- enable with mode B first, then C;
- watch one reboot through the Hub.

The test server's 28 unused kernels must be down to the keep set after the first run. The user decides when to switch the test server to mode C.

## Rulings (2026-12-27, after the plans were written)

- **Main's ruling: the units run the root-owned binary.** `portcullis-host.service` and the other units run `/usr/local/lib/portcullis/hostcare`, not `./portcullis host run`, because root never runs the operator-writable checkout. The spec's timer line was updated to match, in the same commit as this ruling.
- **User ruling: the test VMs.**
  - No new VMs and no new IAM policy: the host-care VM e2e reuses the HA test VMs (`pc-ha-vm*`, Ubuntu 24.04).
  - It shares their concurrency group `e2e-ha-vm-test-vms` and never leaves them changed for the HA drills: exact put-back, the existing reset, the golden restore as the fallback, else a dirty marker the HA job refuses (plan 02 Task 7).
  - There is no Fedora run in CI. Fedora with SELinux enforcing is in the manual release gate (plan 02 Task 9).
- **User ruling: the public `portcullis-node` router** goes from 9 to 14 paths exactly as plan 05 and contract §21.17 list. Accepted.
- **Main's ruling: no k3d-side test of nodeagent's loop.** HA VM plus unit coverage is accepted (plan 05).

## Planner's calls and open questions

Each plan marks its gaps "Planner's call" inline. The final report of the planning session lists them all, with the questions left for the user.
