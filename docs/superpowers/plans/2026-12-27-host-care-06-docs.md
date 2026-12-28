# Host care — 06 Docs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Document host care on the docs site: the pages the spec lists, the pointers from the pages that describe servers, Kubernetes, HA and CI, and a last pass that holds the contract text (§21, plan 00) to what plans 01–05 shipped.

**Architecture:** Docs only, no code. Each page states what the merged code does; a statement is taken from the real `--help` output, the alert rules, the openapi file or the contract, never from this plan's paraphrase. One home per fact:
- the `./portcullis host` commands live in `cli.md`;
- metrics and alerts in `monitoring.md`;
- the Hub section in `hub.md`;
- root, the units and the file interface in `hardening.md`.

Other pages link to those homes.

**Tech Stack:** Zensical (`zensical build --strict`), Markdown, awesome-nav `.nav.yml`.

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md` ("Docs"). **Contract:** plan 00 §21 (already merged by plan 00). **Depends on:** 01–05 merged. The pages restate merged behaviour, so this plan runs last. Task 1 may be drafted after 02, then re-checked.

**Repo / branch / worktree:** docs repo `porelli/portcullis-docs`, branch `feat/host-care-docs`, worktree `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-host-care-docs/` (`git worktree add … -b feat/host-care-docs origin/main` from `/Volumes/workspace/portcullis/portcullis-docs`).

## Global Constraints

- **Name the command fully.** Always write `./portcullis host …`. The Hub's Go CLI has `portcullis host enroll` (SSH), so a bare `portcullis host` is ambiguous. `tests`: Task 5's grep.
- **No placeholder secrets, no real addresses or hostnames** of the test server or the EC2 VMs; examples use `example.org` and the documentation ranges.
- **Never suggest touching the LLDAP `admin` user.** Never suggest outbound port 25. Test-server examples say `ACME_STAGING=true`.
- **Host care is optional.** Every page says Portcullis runs the same with it off, and nothing in core depends on it (spec anti-goal).
- **The main headings stay as they are** (core pointer files link to them). New sections only, and no page is renamed.
- **Plain language** (the docs repo's CLAUDE.md style): short sentences, a table where it compares things, no marketing words.

## Review Focus

- **A reader on Kubernetes** who runs `./portcullis host enable` on a node that isn't the install host, or expects per-server settings. The CLI page and the Kubernetes page must both say: settings are cluster-wide, it runs from the install host, only on/off is per node. Check: Task 2 step 2's cross-read.
- **A reader expecting host care to reboot at once** after an upgrade needing it. The window, the backup gate, the running-ops postpone, the one-reboot-per-24-h limit and grace (mode C) must all be on the CLI page's "When it reboots" list, in the order of §21.12. Check: Task 1 step 2.
- **A reader whose host was already set up** with unattended-upgrades or dnf-automatic. `disable` restores the prior state exactly; files changed by hand while it was on are kept and named. This goes in `cli.md` and in `hardening.md`. Check: Task 1 step 3.
- **The hold after an unhealthy boot.** A reader must find how to see it and lift it (`./portcullis host clear-hold`, CLI-only), both from the Hub page's text and from the alert's runbook line. Check: Task 3 step 2.
- **Wrong names.** A metric or alert name that differs from `monitoring/prometheus/alerts.yml` on core main. Check: Task 3 step 1's diff.

---

### Task 1: `cli.md` — the `host` command

**Files:**
- Modify: `docs/operations/cli.md`:
  - the "Command overview" table gets a row group **Host care** with `host enable`, `host disable`, `host status`, `host run`, `host reboot` and `host clear-hold`;
  - a new `## Host care` section before `## Kubernetes`, with one `###` per subcommand (anchors `#host-enable` …).

- [ ] **Step 1: Restate the real `--help`.** Run `./portcullis host --help` and `./portcullis host <sub> --help` on core main (from a core worktree, no `.env` needed). Copy the synopsis and every option. The window grammar `<days>@HH:MM[+min]`, its 60–360 min bounds and the default `sun@03:00+120` come from that output, not from this plan.
- [ ] **Step 2: Write the section.** It has an intro and six subsections.

  **The intro covers:**
  - what host care does (security updates, old kernels, reboots in a window, a hold after a bad boot);
  - that it is off by default and optional;
  - the three carriers (primary/single, worker, Kubernetes node) as a table: where it runs, who triggers it, where settings come from;
  - "When it reboots": the §21.12 order (the window; the core backup first when the host holds the core; no running Portcullis operation; at most one automatic reboot per 24 h; mode A/B/C and grace).

  **`### host enable`:**
  - what changes on the host, per distro family (apt's drop-in and needrestart; dnf4 and dnf5 automatic);
  - the runtime-package hold;
  - the four systemd units;
  - root via sudo, or the printed commands.

  **`### host disable`:** the exact restore, and hand-changed files kept and named.

  **`### host status`:** the Host block in `./portcullis status`, which never changes its exit code, and `--json`.

  **`### host run`, `### host reboot` (`--at window|now`), `### host clear-hold`.** On a Kubernetes node other than the install host, the hold is lifted with `sudo /usr/local/lib/portcullis/hostcare clear-hold --actor <you>`, the same text as the alert.

  **The Kubernetes part:**
  - from the install host only;
  - cluster-wide settings;
  - `--node <id>` on/off;
  - one node at a time;
  - a single-node cluster reboots without a drain, and sign-in is down meanwhile.

  **The worker part:** run on the worker, settings from the Hub through the agent.
- [ ] **Step 3: Verify.** Run `zensical build --strict` in the docs worktree. Expected: no warnings. Then `grep -n "portcullis host" docs/operations/cli.md | grep -v "\./portcullis host"` must print nothing except the SSH `portcullis host enroll` lines.
- [ ] **Step 4: Commit.** `git commit -m "docs(cli): ./portcullis host — host care"`

### Task 2: Servers, Kubernetes, HA and the Hub page

**Files:**
- Modify:
  - `docs/operations/hub.md`: a `### Host care` subsection under `## Doctor` (the section lives on the doctor page, per server). It covers:
    - the per-server card, read-only for non-admins;
    - the settings sheet (admin, audited; on Kubernetes "every node");
    - "Reboot now" / "in the next window" (a fresh sign-in, audited);
    - the hold banner, pointing to `./portcullis host clear-hold`;
    - the off state's text, pointing to `./portcullis host enable`;
    - what the Hub can't do (no shell, no package names, no arbitrary commands): a bounded file interface, linking `hardening.md#host-care`.
  - `docs/operations/servers.md`: a short `### Host care on worker servers` under `## Monitoring and status`. It says enable runs on the worker, and the agent carries settings, status and requests; then link to `cli.md#host-care`.
  - `docs/operations/kubernetes.md`: `### Host care` under `## Day to day`. It covers nodeagent running hostcare, `join.sh --hostcare` staging the binary (downloaded and checked once) for `nodeagent hostcare enable` to check again and install, cluster-wide settings and the install host; then link.
  - `docs/operations/high-availability.md`: under `## Operations`, next to the maintenance text, one paragraph. Host-care reboots use the node maintenance route with one more rule: one node at a time, and nodeadm's existing refusals (quorum, DB upgrade, below 3 servers) are never confirmed by host care. An admin's `./portcullis ha maintenance` is unchanged.

- [ ] **Step 1: Write the four sections.** Take the wording of UI strings from the Hub's `ui/apps/hub/lib/host-care/model.ts` on main, verbatim.
- [ ] **Step 2: Cross-read.** Grep the four pages plus `cli.md` for "cluster-wide", "install host" and "one node at a time". Each Kubernetes statement must agree with `cli.md`'s.
- [ ] **Step 3: Run `zensical build --strict`, then commit.** `git commit -m "docs: host care in the Hub, servers, Kubernetes and HA pages"`

### Task 3: `monitoring.md` and `hardening.md`

**Files:**
- Modify:
  - `docs/operations/monitoring.md`:
    - under `## What is scraped`, the textfile `host.prom` on a primary, the agent's `/metrics` through job `link` for workers, and nodeadm's `:9105` for nodes;
    - a `### Host care alerts` under `## Alerts`: a table of the 13 alerts, each with its expression's meaning, its `for`, and a one-line "what to do";
    - the metric families with their labels.
  - `docs/operations/hardening.md`: a new `## Host care` section before `## Domains service`. It covers:
    - what runs as root (`/usr/local/lib/portcullis/hostcare`, root-owned 0755, one-shot, never a daemon, no network; on Kubernetes nodeagent, already root);
    - the units;
    - the bounded file interface as a table of each file (§21.1): writer, reader, mode, size cap, strict schema;
    - what a compromised Hub can do: change the settings within bounds, ask for a reboot, report ops. It can't run a command, name a package or touch another file;
    - the node-identity routes ("a node speaks only for itself");
    - the backup gate;
    - prior-state restore;
    - the SELinux and rootless Podman notes (the bind `hostcare-data/hub`).

- [ ] **Step 1: Diff the names.** Run `git -C /Volumes/workspace/portcullis/portcullis show origin/main:monitoring/prometheus/alerts.yml | grep -o 'alert: PortcullisHost[A-Za-z]*' | sort`, and the same over the new monitoring section. Expected: identical lists (13). Do the same for `portcullis_host_` metric names against core `hostcare/testdata/contract/metrics_golden.prom`.
- [ ] **Step 2: Link the hold.** The `PortcullisHostRebootHold` alert's line names `./portcullis host clear-hold`. The `PortcullisHostCareStale` line names `./portcullis host status`.
- [ ] **Step 3: Run `zensical build --strict`, then commit.** `git commit -m "docs: host care metrics, alerts and hardening"`

### Task 4: `testing.md`, the contract pass, the PR

**Files:**
- Modify:
  - `docs/operations/testing.md`, under `## Core CI`, covering:
    - the `hostcare-rust` job;
    - the vectors-match check;
    - `e2e-hostcare-vm`: the HA test VMs vm1 / vm2, the shared group `e2e-ha-vm-test-vms`, freeze (the archive pin and the `pc-hc-e2e` fixture repo), putback and the prior-check compare, the dirty marker, and the scenarios;
    - the manual Fedora / SELinux release-gate items for host care (no Fedora run in CI);
    - the new e2e-ha-k3d and e2e-ha-vm scenarios;
    - the e2e-servers-podman `hostcare_worker_carrier`.
    - Under `## Hub CI`: the Playwright `host-care.spec.ts`.
  - `docs/guides/integration-contracts.md` §21: only corrections, if a merged plan changed a name. Each correction is listed in the PR body with the PR that changed it.

- [ ] **Step 1: Write `testing.md`.** Restate it from core `.github/workflows/ci.yml` and the scripts on main: job names and inputs exactly.
- [ ] **Step 2: The contract pass.** For each §21 table row (files, routes, kinds, exit codes), check the merged code: grep core `hostcare/src`, `nodeadm/hostcare.go`, `scripts/lib/host.sh`, and Hub `internal/hostcare`, `internal/agent/hostcare.go`, `internal/nodeagent/host/hostcare.go`, `api/openapi.yaml`. Expected: every name found. Fix §21 where the code is the approved behaviour; a contract row the code lacks is a bug in the plan that owns it, reported, not papered over.
- [ ] **Step 3: Run the global check.** `grep -rn "portcullis host" docs | grep -v "\./portcullis host" | grep -v "host enroll"` must print nothing. Then run `zensical build --strict`.
- [ ] **Step 4: Commit and open the PR.** `git commit -m "docs: host care CI and contract pass"`, then the PR. Merge after review (the auto-merge rule for green, reviewed PRs).

## Self-review notes (planner)

- **Coverage:** the spec's four pages are Tasks 1 and 3, plus `hub.md` in Task 2. The contract text is plan 00, re-checked in Task 4. `testing.md` is required by core's CLAUDE.md.
- **Planner's calls:**
  - no new standalone page: the four homes the spec names, plus short sections in servers, Kubernetes, HA and testing that link to them;
  - the Hub section is documented under `## Doctor`, where plan 03 puts it.
