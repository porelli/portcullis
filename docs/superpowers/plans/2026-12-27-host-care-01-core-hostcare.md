# Host care — 01 The `hostcare` crate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `hostcare/`, a one-shot static Rust binary that does host care's checks, safe fixes, distro configuration with exact restore, and the reboot decision and execution (contract §21.12–21.14). It comes with its CI job and image hardening like the other Rust crates.

**Architecture:**
- **Pure core.** The decision (`decide`), the window maths (`window`), the documents (`docs`) and the kernel classifier (`kernel`) are pure modules, tested without a host.
- **One host seam.** Everything that touches the host goes through `trait Sys`: files under a root prefix, commands, clock, boot id, uid, flock and reboot. `RealSys` is the only implementation outside tests. Tests use `FakeSys`, with recorded command outputs captured from real distributions.
- **Distro adapters.** `AptAdapter` and `DnfAdapter` (dnf4 / dnf5 variants) implement `trait Adapter`.
- **Orchestration.** `run.rs` performs §21.12's run step by step. `main.rs` maps subcommands to exit codes.

**Tech Stack:** Rust 1.100.1 (group-gate's channel), serde + serde_json, jiff (time zones from the system tzdb), sha2, base64, regex, rustix (openat / flock / uname), lexopt (argv), tempfile (tests only).

**Spec:** `docs/superpowers/specs/2026-12-27-host-care-design.md`. **Contract:** plan `2026-12-27-host-care-00-contract.md` §21 (merged into the docs repo as `docs/guides/integration-contracts.md` §21). The contract wins over this plan. Copy the crate shape from `forwarder/` (Cargo.toml, Dockerfile, `rust-toolchain.toml`, CI job `forwarder-rust`).

**Repo / branch / worktree:** core `porelli/portcullis`, branch `feat/host-care-hostcare`, worktree `/Volumes/workspace/portcullis/worktrees/portcullis/feat-host-care-hostcare/` (from `origin/main` after plan 00 merged).

## Global Constraints

- **Contract §21 is the interface.** Names, bounds, enums, paths, modes and exit codes come verbatim from it.
- **Lints.** `hostcare/Cargo.toml`'s `[lints]` equals `.github/ci/rust-lints.toml` (`rust-hardening.sh lints hostcare`). The release profile has `overflow-checks = true` and `panic = "unwind"`. cargo-deny runs with the repo-root `deny.toml`. `rust-toolchain.toml` is byte-identical to group-gate's.
- **`test-hooks`** is a feature that is a `compile_error!` without `debug_assertions` (enroll's `lib.rs` shape). The release image never has it.
- **Never a daemon, never the network.** No socket of any kind is opened. A source check (test `no_network.rs`) greps `src/` for `std::net`, `TcpStream`, `UdpSocket`, `UnixStream` and `reqwest`, and fails on any hit.
- **Commands.**
  - Every external command runs by absolute path, with an emptied environment plus `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`, `LANG=C` (and `DEBIAN_FRONTEND=noninteractive` for apt).
  - Each has a timeout and an output cap (`Cmd` in `exec.rs`).
  - No command line is ever built from a string an input file supplied. Input files give enums and numbers only.
- **Root never runs the operator's code.** Every `./portcullis` call goes through `runuser -u <operator> --`.
- **Fail closed.** Unknown, unreadable or invalid input means report only and never reboot.
- **Panics.** `main` wraps the run in `catch_unwind`. A panic writes status check `run` warning "hostcare stopped unexpectedly" and exits 1, never rebooting.
- **No crates.io resolution in implementer sessions.** The controller resolves "Crates to resolve" first and commits `Cargo.lock`.

## Crates to resolve (controller, before Task 1)

| Crate | Features | Why |
|---|---|---|
| `serde` | `derive` | documents |
| `serde_json` | — | documents, strict decode via `serde_json::Deserializer` + `deny_unknown_fields` |
| `jiff` | `std`, `tz-system`, `tzdb-zoneinfo` | the server's time zone, DST rules (§21.11) |
| `sha2` | — | kernel group ids, prior.json |
| `base64` | — | prior.json file contents |
| `regex` | `std`, `unicode-perl` off | kernel patterns, apt/dnf output parsing |
| `rustix` | `fs`, `process`, `system` | `openat` with `O_NOFOLLOW`, `flock`, `fstat`, `uname`, `geteuid` (no unsafe in this crate) |
| `lexopt` | — | argv |
| `tempfile` (dev) | — | tests |

The licences must pass `deny.toml` (jiff is `Unlicense OR MIT`: MIT is allowed). Resolve them with `cargo generate-lockfile` in the controller session only, and commit `hostcare/Cargo.lock`.

## Review Focus

- **The newest installed kernel is older than the running one.** This happens on a host that booted a kernel later uninstalled, or a hand-built one. The keep set must still hold the running kernel, and nothing is removed when the running kernel isn't an installed package. Test `keep_set_running_not_installed` (Task 8).
- **A symlink planted in an input or output directory by the container side** (`hostcare-data/hub/settings.json` → `/etc/shadow`, or `monitoring/textfile` → `/etc`). Every read refuses it and every write refuses it. Tests `read_input_refuses_symlink`, `write_refuses_symlinked_dir` (Task 4).
- **An apt or dnf command that hangs** (a lock held by a stuck `apt-daily-upgrade`). A command timeout must end the step as a failure, and the run still writes the status. Test `apt_lock_timeout_postpones` (Task 8, `FakeSys` with a command that exceeds its timeout).
- **The clock jumps backwards past the announcement** (NTP correction after boot): `now < announced_at`. The 24 h rule must count from `announced_at` without underflow, and the reboot never moves earlier. Test `clock_backwards_keeps_schedule` (Task 3).
- **Kernel log lines in a different format on another kernel version** (e.g. an `EXT4-fs error` vs `Remounting filesystem read-only`). Unknown lines at priority ≤ err are counted in no group and ignored, never crash. Each category matches at least two real variants. Test `classifier_variants` (Task 9) with lines from Debian 12/13, Ubuntu 24.04 and Fedora kernels.

---

## File structure

```
hostcare/
  Cargo.toml  Cargo.lock  rust-toolchain.toml  Dockerfile  .dockerignore  SECURITY.md
  src/
    main.rs        argv → subcommand → exit code (§21.14)
    lib.rs         module list; test-hooks compile_error guard
    docs.rs        §21.2–21.7 types + strict decoders + the status writer type
    window.rs      §21.11
    decide.rs      §21.12 pure decision
    safefs.rs      openat chain, read_input, write_atomic
    sys.rs         trait Sys, RealSys, Cmd/Output
    exec.rs        command runner: env, timeout, caps
    distro.rs      os-release → Distro; supported list
    eol.rs         the shipped EOL table
    adapter.rs     trait Adapter; runtime package list
    apt.rs         Debian/Ubuntu adapter
    dnf.rs         Fedora/RHEL adapter (dnf4, dnf5)
    kernel.rs      journal → events → groups (§21.6)
    checks.rs      the nine checks
    prior.rs       prior.json record / restore (§21.9)
    state.rs       state.json (§21.8)
    run.rs         one run, post-boot, request, clear-hold, enable, disable
    metrics.rs     host.prom (§21.10)
    fakesys.rs     #[cfg(any(test, feature = "test-hooks"))] FakeSys
  tests/
    vectors.rs     the contract vectors (hostcare/testdata/contract/)
    fixtures/<distro>/<command>.txt   recorded outputs
    run_e2e.rs     the binary under test-hooks against a temp root
    no_network.rs  the source check
```

---

### Task 1: Crate skeleton, image, CI job

**Files:**
- Create: `hostcare/Cargo.toml`, `hostcare/rust-toolchain.toml` (a byte copy of `group-gate/rust-toolchain.toml`), `hostcare/src/{main.rs,lib.rs}`, `hostcare/Dockerfile`, `hostcare/.dockerignore`, `hostcare/SECURITY.md`, `.github/ci/hostcare-image.sh`
- Modify:
  - `.github/workflows/ci.yml`: new job `hostcare-rust`, the `jobs-input` job list, the builder `runs-on` shape;
  - `tests/lint_rust_ci.sh`: `need hostcare-rust …` lines for clippy, lints, deny, the image check;
  - `.github/ci/rust-toolchains-match.sh`: include hostcare;
  - `.github/ci/rust-image-files.py` + `tests/test_rust_image_files.py`: a `none` runtime for images that are never run;
  - `.github/dependabot.yml`: add `/hostcare` to the cargo entry and `hostcare/Dockerfile` to the docker entry's `builders` group;
  - `.gitignore`: `hostcare/target/`.
- Test: `tests/test_rust_image_files.py` (new cases), `tests/lint_rust_ci.sh`

**Interfaces:**
- Produces:
  - **The image `portcullis-hostcare`**: `FROM scratch`, the files exactly `/hostcare-linux-amd64` and `/hostcare-linux-arm64` (root `0:0`, `0555`, static musl, full RELRO, NX stack), `ENTRYPOINT ["/hostcare-linux-amd64"]` (only so `docker create` works; it is never run as a service). The builder is group-gate's pinned rust alpine digest, `FROM --platform=$BUILDPLATFORM`, cross-compiling the other triple (never QEMU).
  - **Build arg `HOSTCARE_TEST_BUILD`** (`0` default; `1` = `cargo build --locked --features test-hooks`, the debug profile, for CI's VM jobs only).
  - **CI job `hostcare-rust`:** `.github/ci/rust-crate-check.sh hostcare`, the hardening steps, `docker build`, `bash .github/ci/hostcare-image.sh portcullis-hostcare:test`.

- [ ] **Step 1: Write the failing image test.** In `tests/test_rust_image_files.py`, add `test_none_runtime_two_binaries_ok` and `test_none_runtime_extra_file_fails` (a third file `/etc/passwd` → fail "unexpected file"), both on synthetic `docker save` tars like the existing cases.
- [ ] **Step 2: Run it and see it fail**

Run: `python3 tests/test_rust_image_files.py`
Expected: FAIL (unknown runtime `none`).

- [ ] **Step 3: Implement.**
  - **`rust-image-files.py`:** runtime `none` takes `--also <path>` (repeatable). It accepts exactly the binaries given, no `/data`, no USER requirement, each binary root-owned `0555` and checked by `check_elf`.
  - **The crate:** `main.rs` answers `version` with `hostcare <CARGO_PKG_VERSION>`, everything else exits 2 with `usage: hostcare <version|check-host|enable|disable|run|post-boot|request|clear-hold|status> [--config PATH]`.
  - **`lib.rs`:** the guard.
- [ ] **Step 4: Run the checks**

Run: `python3 tests/test_rust_image_files.py && bash .github/ci/rust-crate-check.sh hostcare && bash .github/ci/rust-hardening.sh lints hostcare && cd hostcare && docker build -t portcullis-hostcare:test . && cd .. && bash .github/ci/hostcare-image.sh portcullis-hostcare:test && bash tests/lint_rust_ci.sh`
Expected: every command exits 0. The image check prints `hostcare image ok: /hostcare-linux-amd64 /hostcare-linux-arm64`.

- [ ] **Step 5: Commit**

```bash
git add hostcare .github tests/test_rust_image_files.py tests/lint_rust_ci.sh .gitignore
git commit -m "feat(hostcare): crate skeleton, scratch image with both static binaries, CI job hostcare-rust"
```

### Task 2: Contract documents and strict decoding

**Files:**
- Create: `hostcare/src/docs.rs`, `hostcare/tests/vectors.rs`
- Test: `hostcare/tests/vectors.rs` (reads `../hostcare/testdata/contract/*.json` from plan 00)

**Interfaces:**
- Produces (all `#[serde(deny_unknown_fields)]`, no `Option` for keys the contract requires; `null` only where the contract allows it):
  - `pub enum DocError { BadUtf8, UnknownKey, DuplicateKey, MissingKey, NullKey, TrailingData, TooLarge, BadVersion, BadTime, Future, Stale, Field(&'static str) }`. Its `fn id(&self) -> &'static str` returns the contract reason ids (`bad_utf8`, `unknown_key`, …, `bad_time`, `future`, `stale`, and `bad_<leaf key>` via `Field`). FR2: `bad_time` is only a malformed time; the clock checks are `future` / `stale`.
  - `pub fn decode<T: Doc>(bytes: &[u8], now: Timestamp) -> Result<T, DocError>`. It follows the vectors README's check order: the cap (`T::CAP`, trailing whitespace counted), then a duplicate-key-aware parse (decode into `serde_json::Value` with a duplicate-detecting visitor, then into `T`; serde_json's invalid-UTF-8 and lone-surrogate errors map to `bad_utf8`; whitespace after the value is accepted, any other byte is `trailing_data`), the key checks, `v`, `T::validate()`, the cross-field checks, then `T::clock(now)` (request `at`, running-ops `written_at`).
  - **Reader value rules (FR6, every document):** times exactly `YYYY-MM-DDTHH:MM:SSZ` with a valid date (else `bad_time`); `os.eol_date` exactly `YYYY-MM-DD` or null (`bad_eol_date`); integers are JSON integers without a fraction or an exponent, 0 … 2^53 − 1 unless tighter (`1.0`, `1e3` → `bad_<leaf key>`, or the document's own id such as `bad_grace`); `checks[].value` a finite number or null; the status string patterns of §21.6. A test `integer_with_fraction_or_exponent_refused` covers `seq: 1.0` and `minutes: 1e2`.
  - `pub trait Doc: DeserializeOwned { const CAP: usize; fn validate(&self) -> Result<(), DocError>; fn clock(&self, now: Timestamp) -> Result<(), DocError> { Ok(()) } }`.
  - Types: `Config` (8 KiB; `operator { user, uid, gid, home, runtime_dir }` and `checkout` required when `holds_core` or `carrier` = `worker`, else null, FR1 / FR9), `Settings` (4 KiB), `Window { days: Vec<Weekday>, start: HhMm, minutes: u16 }`, `Mode { A, B, C }`, `Updates { Security, All }`, `Request` (1 KiB), `RunningOps` (64 KiB) with `fn is_fresh(&self, now: Timestamp) -> Freshness` (`Fresh` / `Stale` / `Future`), `Maintenance` (1 KiB), `Status` (64 KiB, serialised compactly; `fn to_bytes(&self) -> Result<Vec<u8>, DocError>` refuses > 65 536).
  - `pub fn settings_apply(last: Option<&StoredSettings>, s: &Settings) -> Result<Apply, DocError>`: `Apply::New` when `seq` > the last applied seq; `Apply::Same` (accepted silently, nothing changes, no refusal) when `seq` ≤ it and the content (`mode`, `window` with sorted days, `grace_days`, `updates`) equals the stored settings'; else `Err(Field("seq_not_newer"))` (FR9).
  - `pub fn redact_sample(line: &str) -> String`: printable ASCII only, hex runs of 8+ (optionally `0x`-prefixed) → `…`, ≤ 200 chars.

- [ ] **Step 1: Write the failing test.**

```rust
#[test]
fn contract_vectors() {
    for file in ["settings", "request", "running_ops", "status"] {
        for case in load(file) {
            let got = decode_case(file, &case, case.now); // dispatch by file; the case's `now` for the clock checks
            assert_eq!(got.is_ok(), case.valid, "{file}/{}", case.name);
            if let (Err(e), Some(why)) = (&got, &case.why) { assert_eq!(e.id(), why, "{file}/{}", case.name); }
        }
    }
}
#[test]
fn redact_strips_addresses() {
    assert_eq!(redact_sample("segfault at 7f3a1b2c3d4e ip 00005589aabbccdd sp 0x00007ffd11223344"),
               "segfault at … ip … sp …");
}
#[test]
fn status_cap_is_64k() { /* a Status padded to 65 537 bytes → to_bytes() Err(TooLarge) */ }
#[test]
fn settings_same_seq_same_content_accepted_silently() { /* seq 7 stored, the same file again → Apply::Same */ }
#[test]
fn settings_lower_seq_other_content_seq_not_newer() { /* seq 7 stored, seq 6 with another mode → seq_not_newer */ }
#[test]
fn config_worker_requires_checkout_and_operator() { /* FR1: carrier worker, checkout null → Err; operator.home relative → Err */ }
```

- [ ] **Step 2: Run it and see it fail**

Run: `cd hostcare && cargo test --locked --test vectors`
Expected: FAIL to compile (`docs` missing).

- [ ] **Step 3: Implement `docs.rs`** per the Interfaces block.
- [ ] **Step 4: Run it and see it pass**

Run: `cd hostcare && cargo test --locked --test vectors`
Expected: PASS, every vector case.

- [ ] **Step 5: Commit**

```bash
git add hostcare/src/docs.rs hostcare/src/lib.rs hostcare/tests/vectors.rs
git commit -m "feat(hostcare): contract §21 documents with strict decoding, the shared vectors"
```

### Task 3: Window maths and the pure decision

**Files:**
- Create: `hostcare/src/window.rs`, `hostcare/src/decide.rs`
- Test: `hostcare/tests/vectors.rs` (window cases), unit tests in `decide.rs` (`#[cfg(test)] mod tests` with `#![allow]` of the test-relaxed lints)

**Interfaces:**
- Consumes: `docs::{Settings, Window, Mode, Request, RunningOps, Maintenance}`.
- Produces:
  - `pub fn next_window(w: &Window, tz: &jiff::tz::TimeZone, now: Timestamp) -> Span2 { start: Timestamp, end: Timestamp }`: the first window whose end is after `now` (§21.11, the DST rules).
  - `pub struct Facts { reboot_reasons: Vec<Reason>, since: Option<Timestamp>, ops: OpsState, cli_lock_held: bool, nodeadm_busy: bool, maintenance: Option<Maintenance>, carrier: Carrier, holds_core: bool, backup_age: Option<Duration> }`, with `pub enum OpsState { None, Running, Stale }`.
  - `pub struct Memory { announced_at: Option<Timestamp>, last_reboot: Option<Timestamp>, hold: Option<Hold>, seen_requests: Vec<String>, pending_request: Option<(Request, RequestOrigin)> }` (the slice of `state.json` that `decide` reads), with `pub enum RequestOrigin { File, Cli }`. **User ruling 2026-12-28 (U1):** `last_reboot` is the time of every reboot `hostcare` started, of any kind (automatic, a §21.4 file request, a CLI request). The 24 h limit (§21.12 step 2) applies to automatic reboots and to `File` requests (written by the Hub, the agent or nodeagent: postponed `rate_limited`, the request stays `accepted` until it runs or expires). A `Cli` request (`hostcare request`, from `./portcullis host reboot`) is never limited, but its reboot still sets `last_reboot`, so a later automatic or file-requested reboot waits 24 h after it. Every other safety step applies to all of them.
  - `pub fn decide(m: &Memory, s: Option<&Settings>, f: &Facts, tz: &TimeZone, now: Timestamp) -> Plan`.
  - `pub enum Plan { Nothing { scheduled: Option<Scheduled> }, Postpone { scheduled: Scheduled, reason: PostponeReason, text: String, until: Option<Timestamp> }, WantMaintenance { scheduled: Scheduled }, Backup { scheduled: Scheduled }, Reboot { scheduled: Scheduled, install_runtime: bool } }`.
  - `Scheduled { at, kind: Auto|Requested, announced_at, sign_in_down: bool }`. `sign_in_down` is true when `holds_core`, or on a `solo` maintenance.
  - The `PostponeReason` variants are exactly the contract's `reason` ids.

The order of the checks is §21.12 steps 1–5, then 6–9 (contract after plan 00's final review: 6 list the containers, 7 runtime packages, 8 check §21.5 / maintenance again (FR4), 9 marker, status, reboot). Step 2 (the rate limit) skips `Cli` requests only (U1). `decide` is called again after each acting step (backup done → `Reboot`). `Backup` is returned only when `holds_core` and `backup_age` is `None` or ≥ 2 h on kubernetes (on primary and worker, always before the reboot in the same run).

- [ ] **Step 1: Write the failing tests** (in `decide.rs`). Each test builds `Memory` / `Facts` / `Settings` with a helper, picks a fixed `now` and checks the `Plan`:
  - `mode_c_due_first_window_after_grace`: since Mon 2027-01-04 10:00 UTC, grace 14, window sun 03:00+120 UTC → `scheduled.at` = 2027-01-24T03:00Z. At 2027-01-24T03:10Z with nothing running → `Backup`.
  - `mode_c_announced_at_first_run_seen` (FR3, replaces `mode_c_announced_from_since`): `announced_at` = the first run that saw a reboot reason under mode C with valid settings, never `since`. `scheduled.at` = the first window start ≥ max(`since + grace_days`, `announced_at + 24 h`).
  - `mode_c_late_announcement_waits_24h` (FR3): `since` 30 days ago (the reason was pending before mode C was set), settings switched to C on Sat 2027-01-09 04:00 with window sun 03:00 → `announced_at` = that run, `at` = 2027-01-17T03:00Z (the 10th is only 23 h after the announcement).
  - `mode_a_waits_24h_after_announcement`: announced Sat 2027-01-09 04:00, window sun 03:00 → the 10th is too early (23 h) → `at` = 2027-01-17T03:00Z.
  - `mode_b_never_schedules`: `Plan::Nothing { scheduled: None }` for 100 days.
  - `postpone_operation_running` / `postpone_ops_stale` / `postpone_cli_lock` / `postpone_nodeadm_busy`: `until` = the next window start.
  - `outside_window_does_nothing`: due, but now is 1 min after the window end → `Nothing` with `scheduled` set to the next window.
  - `window_ended_mid_steps`: `Backup` at 04:58 of a 03:00+120 window finishing at 05:01 → the next `decide` returns `Postpone(window_ended)`.
  - `hold_blocks_requests_too`: a `reboot_now` request with a hold set → `Postpone`, text "a boot-loop hold is set: sudo ./portcullis host clear-hold".
  - `rate_limit_24h`: last reboot 23 h ago, an automatic reboot due → `Postpone(rate_limited)`.
  - `file_request_rate_limited` (U1): a `reboot_now` from the request file, last reboot 23 h ago → `Postpone(rate_limited)`, the request still `accepted`; at 24 h 1 min (still within its 6 h) → `Backup`.
  - `cli_request_never_rate_limited` (U1): a `Cli` `reboot_now`, last reboot 1 h ago → `Backup`.
  - `cli_reboot_time_limits_next_auto` (U1): `last_reboot` set by a CLI reboot 23 h ago, an automatic reboot due → `Postpone(rate_limited)`.
  - `cli_request_still_needs_safety_steps` (U1): a `Cli` request with a hold set → `Postpone(hold)`; with ops running → `Postpone(operation_running)`.
  - `request_now_skips_announcement`: a `reboot_now` → `Backup` at once, `kind` `Requested`.
  - `request_now_expires_after_6h` and `request_window_expires_after_window`.
  - `no_settings_never_reboots`: `s = None` → `Nothing { scheduled: None }`, even with a request.
  - `kubernetes_needs_grant`: due on kubernetes, no maintenance file → `WantMaintenance`; refused → `Postpone(maintenance_refused)`; granted, `until` passed → `WantMaintenance` again.
  - `kubernetes_cli_request_still_needs_grant` (controller ruling P3, 2026-12-28): a `Cli` `reboot_now` on kubernetes, last reboot 1 h ago → not `Postpone(rate_limited)` (hostcare's 24 h limit never applies to it), but `WantMaintenance`; with nodeadm's `outside_window` / `rate_limited` refusal in `maintenance.json` → `Postpone(maintenance_refused)`.
  - `kubernetes_backup_before_window`: `holds_core`, backup age 3 h → `Backup` before `WantMaintenance`.
  - `runtime_packages_count_as_pending`: reasons `[RuntimePackages]` only → scheduled like a reboot; the `Reboot` has `install_runtime: true`.
  - `clock_backwards_keeps_schedule`: `now` = `announced_at` − 2 h → `scheduled.at` unchanged; no arithmetic overflow (the lints enforce checked maths).
- [ ] **Step 2: Run them and see them fail**

Run: `cd hostcare && cargo test --locked decide`
Expected: FAIL to compile.

- [ ] **Step 3: Implement `window.rs` and `decide.rs`.** Use jiff `Zoned` for local times. For a DST gap, `start` resolves with `Disambiguation::Later`; for a fold, with `Earlier`.
- [ ] **Step 4: Run them and the window vectors**

Run: `cd hostcare && cargo test --locked decide && cargo test --locked --test vectors`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add hostcare/src/window.rs hostcare/src/decide.rs hostcare/tests/vectors.rs
git commit -m "feat(hostcare): window maths and the pure reboot decision (§21.11, §21.12)"
```

### Task 4: The host seam and safe files

**Files:**
- Create: `hostcare/src/sys.rs`, `hostcare/src/exec.rs`, `hostcare/src/safefs.rs`, `hostcare/src/fakesys.rs`
- Test: unit tests in `safefs.rs` and `exec.rs`

**Interfaces:**
- Produces:
  - `pub trait Sys`:
    - `fn root(&self) -> &Path` (`/`, or a temp root under test-hooks);
    - `fn now(&self) -> Timestamp`;
    - `fn boot_id(&self) -> Result<String>` (`/proc/sys/kernel/random/boot_id`);
    - `fn euid(&self) -> u32`;
    - `fn run(&self, cmd: &Cmd) -> Result<Output, ExecError>`;
    - `fn reboot(&self) -> Result<()>`;
    - `fn statvfs(&self, path: &Path) -> Result<Space>`;
    - `fn uname_release(&self) -> Result<String>`.
  - `pub struct Cmd { prog: &'static str /* absolute */, args: Vec<OsString>, stdin: Option<Vec<u8>>, timeout: Duration, out_cap: usize, env_extra: Vec<(&'static str, OsString)>, as_user: Option<User> }`. `as_user` prefixes `/usr/sbin/runuser -u <user> --`. An `Output { status: i32, stdout: Vec<u8>, stderr: Vec<u8>, truncated: bool }`.
  - `pub enum ExecError { NotFound, Timeout, Spawn }`. On timeout the child gets SIGTERM, then SIGKILL after 10 s.
  - `safefs`:
    - `pub fn open_dir(sys: &dyn Sys, path: &Path) -> Result<Dir, FsError>` walks from `sys.root()` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` per component (rustix `openat`);
    - `pub fn read_input<T: Doc>(dir: &Dir, name: &str, writer_uid: u32) -> Result<T, InputError>` (§21.1's rule; `InputError::{Missing, Owner, Mode, NotRegular, TooLarge, Doc(DocError)}`);
    - `pub fn write_atomic(dir: &Dir, name: &str, bytes: &[u8], mode: u32, uid: u32, gid: u32) -> Result<(), FsError>` (temp `.<name>.tmp-<pid>` `O_EXCL|O_NOFOLLOW`, fchown, fchmod, fsync, `renameat`, fsync dir);
    - `pub fn remove(dir: &Dir, name: &str)` (`unlinkat`, a missing file is ok);
    - `pub fn refused_why(e: &InputError) -> &'static str` (§21.3, R15): `TooLarge` → `too_large`; `Owner`, `Mode`, `NotRegular` → `owner`; an open or read failure (a symlink included) → `unreadable`; `Doc(seq_not_newer)` → `seq_not_newer`; every other `Doc` id → `invalid`.
  - `RealSys` (the only non-test implementation) and `FakeSys` (`#[cfg(any(test, feature = "test-hooks"))]`). `FakeSys` serves commands from a map `(prog, args) → Output | Timeout`, records calls, uses a settable clock and records `reboot()` calls.
  - Under `test-hooks`:
    - `RealSys` reads `HOSTCARE_TEST_ROOT` (prefix);
    - `HOSTCARE_TEST_CLOCK_OFFSET_FILE` (an integer of seconds added to the clock);
    - `HOSTCARE_TEST_REBOOT_FILE` (append a line instead of `systemctl reboot`);
    - `HOSTCARE_TEST_EUID`.

- [ ] **Step 1: Write the failing tests:**
  - `read_input_refuses_symlink`: a tempdir with `settings.json` → a symlink to a valid file → `InputError::NotRegular`.
  - `read_input_refuses_wrong_owner`: needs root; skipped unless euid 0 (CI's unit run is not root, so this case runs in `run_e2e.rs` under `sudo` in Task 12).
  - `read_input_refuses_group_write`: mode `0660` → `Mode`.
  - `write_refuses_symlinked_dir`: `out` is a symlink to another dir → `open_dir` Err.
  - `write_atomic_leaves_no_temp_on_error`.
  - `exec_timeout_kills`: `/bin/sleep 5` with a 200 ms timeout → `Timeout` within 11 s.
  - `exec_env_is_clean`: `/usr/bin/env` prints only the fixed variables.
  - `refused_why_maps_reader_outcomes`: one case per mapping row.
- [ ] **Step 2: Run them and see them fail** — `cd hostcare && cargo test --locked safefs exec` — FAIL.
- [ ] **Step 3: Implement** per the Interfaces block.
- [ ] **Step 4: Run them and see them pass** — the same command — PASS.
- [ ] **Step 5: Commit**

```bash
git add hostcare/src/{sys,exec,safefs,fakesys}.rs hostcare/src/lib.rs
git commit -m "feat(hostcare): the Sys seam, clean command runner, symlink-proof file access"
```

### Task 5: Distribution detection and the end-of-life table

**Files:**
- Create: `hostcare/src/distro.rs`, `hostcare/src/eol.rs`
- Test: unit tests in both

**Interfaces:**
- Produces:
  - `pub struct Distro { family: Family, id: String, version_id: String, pretty_name: String, dnf5: bool }`.
  - `pub fn detect(sys: &dyn Sys) -> Result<Distro, Unsupported>` reads `<root>/etc/os-release`. Supported:
    - `debian` 12, 13;
    - `ubuntu` 24.04, 26.04;
    - `fedora` with a version listed in the EOL table as current;
    - `rhel`, `almalinux`, `rocky` with major 9 or 10 (family `rhel`).
  - `pub struct Unsupported(pub String)` is the reason text `check-host` prints, e.g. `unsupported: centos 9 (host care supports Debian 12/13, Ubuntu 24.04/26.04, Fedora 44/45, RHEL-family 9/10)`. The list in the text is generated from the table.
  - `dnf5` = `/usr/bin/dnf5` exists.
  - `pub fn eol(d: &Distro) -> Option<EolEntry { date: jiff::civil::Date, next_step: &'static str }>` and `pub fn eol_state(e, now) -> EolState` (`soon` ≤ 90 days).

**The table** is `const` data in `eol.rs`, one row per supported release. The implementer fills in the dates from each distribution's published support page at implementation time, and writes each source URL in a comment next to the row:
- **Debian:** the Debian LTS end date. Planner's call: LTS security updates arrive through the same security archive, so LTS end is the date the host stops getting security updates.
- **Ubuntu:** the end of standard support.
- **Fedora:** the release's published EOL.
- **RHEL-family:** the end of RHEL's Maintenance Support.

The Fedora rows hold exactly the two current releases. A release past its EOL stays in the table as `past`, so it reports instead of refusing on an existing host. `enable` refuses only versions not in the table.

- [ ] **Step 1: Write the failing tests:**
  - `detect_each_supported` (fixtures `tests/fixtures/os-release/<id>-<ver>`, copied from the official images);
  - `detect_refuses_centos_stream`;
  - `detect_refuses_debian_11`;
  - `eol_soon_at_89_days`;
  - `table_has_two_fedora_current`;
  - `table_dates_parse`;
  - `table_newest_eol_in_future` (fails the build once the table is stale for every row, a reminder to refresh it each release).
- [ ] **Step 2: Run them and see them fail** — `cargo test --locked distro eol` — FAIL.
- [ ] **Step 3: Implement**, the table with its source comments.
- [ ] **Step 4: Run them and see them pass** — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): distribution detection and the shipped end-of-life table"`

### Task 6: Recorded command outputs (fixtures)

**Files:**
- Create: `hostcare/tests/fixtures/{debian-12,debian-13,ubuntu-24.04,ubuntu-26.04,fedora-<n>,fedora-<n+1>,almalinux-9,almalinux-10}/*.txt` and `hostcare/tests/fixtures/README.md` (how each was captured, the image digest and the date)
- Create: `hostcare/tests/fixtures/capture.sh`: a script that captures them. It is a test tool, not a CLI script (repo rule: no standalone scripts in the CLI). It lives under `tests/` and runs nothing as root on the host, only `docker run --rm` of the pinned official images.

**Interfaces:**
- Produces the outputs Tasks 7–8 parse, per distribution:
  - apt: `apt-get -s -o Debug::NoLocking=1 dist-upgrade`, `apt-cache policy <pkg>`, `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 'linux-image-*'`, `needrestart -b`, `systemctl is-enabled <unit>`, `systemctl show -p Result,ExecMainExitTimestamp apt-daily-upgrade.service`;
  - dnf: `dnf -q check-update`, `dnf -q updateinfo list --updates --security` (dnf4) / `dnf -q advisory list --updates --security` (dnf5), `rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'`, `dnf needs-restarting -r` (exit and text);
  - both: `journalctl -k -p err -o json --after-cursor <c>` (synthetic, from the classifier lines of Task 9), `systemctl --failed --plain --no-legend`, `timedatectl show -p NTPSynchronized`, `chronyc -n tracking`.
- The image refs are pinned `tag@sha256` (fully qualified, `tests/lint_images.sh` scans `tests/`).

- [ ] **Step 1: Capture.**

Run: `bash hostcare/tests/fixtures/capture.sh /Volumes/workspace/portcullis/tmp/hc-fixtures` on the builder. Then copy the reviewed outputs into `hostcare/tests/fixtures/` with Edit/Write. Strip host names and any address with Edit.
Expected: one directory per distribution, each file non-empty.

- [ ] **Step 2: Lint images**

Run: `bash tests/lint_images.sh`
Expected: exit 0.

- [ ] **Step 3: Commit** — `git commit -m "test(hostcare): recorded apt/dnf/systemd outputs of every supported distribution"`

### Task 7: Adapters — facts and configuration (apt, dnf)

**Files:**
- Create: `hostcare/src/adapter.rs`, `hostcare/src/apt.rs`, `hostcare/src/dnf.rs`
- Test: unit tests against the Task 6 fixtures via `FakeSys`

**Interfaces:**
- Produces `pub trait Adapter`:
  - `fn tool(&self) -> Tool` (`UnattendedUpgrades` / `DnfAutomatic`);
  - `fn missing_packages(&self, sys) -> Result<Vec<&'static str>>` (Debian/Ubuntu: `unattended-upgrades`, `needrestart`; Fedora dnf5: `dnf5-plugin-automatic`; dnf4: `dnf-automatic`);
  - `fn install(&self, sys, pkgs: &[&str]) -> Result<()>`, `fn remove(&self, sys, pkgs: &[String]) -> Result<()>`;
  - `fn managed_files(&self) -> Vec<ManagedFile { path: &'static str, content: fn(&Settings) -> Vec<u8> }>`;
  - `fn units(&self) -> Vec<&'static str>`;
  - `fn pending(&self, sys) -> Result<Pending { security: u32, other: u32, held: Vec<Held> }>`;
  - `fn reboot_facts(&self, sys) -> Result<RebootFacts { reasons: Vec<Reason>, services: Vec<String>, running_kernel: String, newest_kernel: String, since_hint: Option<Timestamp> }>`;
  - `fn kernels(&self, sys) -> Result<Vec<Kernel { version: String, packages: Vec<String> }>>`;
  - `fn auto_last_run(&self, sys) -> Result<AutoRun { at: Option<Timestamp>, ok: Option<bool> }>`;
  - `fn install_runtime(&self, sys, held: &[Held]) -> Result<()>`;
  - `fn clean_cache(&self, sys) -> Result<u64 /* freed bytes */>`.
- `pub const RUNTIME_PACKAGES: &[&str]` = contract §21.12's list (with `*` only where the distro names variants: `docker-ce*` is not used; the exact names are listed).
- `pub fn adapter_for(d: &Distro) -> Box<dyn Adapter>`.

**apt's managed files:**
- **`/etc/apt/apt.conf.d/52portcullis-hostcare`** (after `20auto-upgrades` and `50unattended-upgrades`; later files win for scalars):
  - `APT::Periodic::Update-Package-Lists "1"; APT::Periodic::Unattended-Upgrade "1";`
  - for `security`: `#clear Unattended-Upgrade::Origins-Pattern;` then exactly the distribution's security patterns:
    - Debian: `"origin=Debian,codename=${distro_codename}-security,label=Debian-Security"`;
    - Ubuntu: `"origin=Ubuntu,archive=${distro_codename}-security"` and the ESM security archives;
  - for `all`: `#clear` then the distribution's own default patterns, plus `-updates`;
  - `Unattended-Upgrade::Package-Blacklist` with each runtime package as an anchored regex `"^docker-ce$";` and so on;
  - `Unattended-Upgrade::Automatic-Reboot "false";`
  - `Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";` (hostcare does the kernels itself).
- **`/etc/needrestart/conf.d/50-portcullis-hostcare.conf`:** `$nrconf{restart} = 'l';` and `$nrconf{kernelhints} = 0;`.
- **Units:** `apt-daily.timer`, `apt-daily-upgrade.timer`.

**dnf's managed files:**
- **dnf4** (RHEL family): `/etc/dnf/automatic.conf`, an edit of the existing file. The bytes are recorded by `prior.json`, and hostcare writes the whole file from its own template:
  - `[commands] upgrade_type = security|default`, `download_updates = yes`, `apply_updates = yes`, `reboot = never`;
  - `[emitters] emit_via = stdio`;
  - `[base] excludepkgs = <runtime packages>`.
  - Unit: `dnf-automatic.timer`.
- **dnf5** (Fedora): `/etc/dnf/dnf5-plugins/automatic.conf` (a drop-in over `/usr/share/dnf5/dnf5-plugins/automatic.conf`) with the same keys. Unit: `dnf5-automatic.timer` if present, else `dnf-automatic.timer` (read from `systemctl list-unit-files`).

The implementer verifies these unit names on the fixtures' images and records them in `dnf.rs` comments.

**Planner's call: hostcare never edits a distribution file when a drop-in can override it.** Where it must (dnf4's single file), it rewrites the whole file and restores the recorded bytes on `disable`.

- [ ] **Step 1: Write the failing tests:**
  - per family: `pending_counts_security` (Debian 13 fixture: N security, M other; a `docker-ce` line counts as `held`, never as other);
  - `reboot_facts_reboot_required_file`, `reboot_facts_kernel_mismatch`, `reboot_facts_needrestart_services` (`NEEDRESTART-SVC` lines), `dnf_needs_restarting_exit1`;
  - `managed_file_security_has_clear_and_blacklist` (a golden file under `tests/golden/apt-52-security.conf`), `managed_file_all`, `dnf4_automatic_conf_golden`, `dnf5_dropin_golden`;
  - `apt_lock_timeout_postpones`: the `apt-get -s` command times out → `pending` Err(`Timeout`).
- [ ] **Step 2: Run them and see them fail** — `cargo test --locked apt dnf` — FAIL.
- [ ] **Step 3: Implement** per the Interfaces block and the managed-file rules.
- [ ] **Step 4: Run them and see them pass** — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): apt and dnf adapters (facts, managed config, runtime-package hold)"`

### Task 8: Safe fixes — old kernels and the package cache

**Files:**
- Modify: `hostcare/src/adapter.rs` (`pub fn keep_set(kernels: &[Kernel], running: &str) -> KeepSet`), `apt.rs`, `dnf.rs` (`remove_kernels`)
- Test: unit tests in `adapter.rs`

**Interfaces:**
- Produces:
  - `pub enum KeepSet { Remove(Vec<Kernel>), NothingUnknownRunning }`. It keeps the running kernel, the newest installed kernel and the newest one older than the running kernel (contract §21.12, planner's call).
  - Versions compare by the distribution's rule: apt via `dpkg --compare-versions` run through `Sys`, rpm via `rpmdev-vercmp` semantics implemented in `adapter.rs` (`rpmvercmp` port, unit-tested on its known pairs).
  - `pub fn remove_kernels(&self, sys, k: &[Kernel]) -> Result<u32>`:
    - apt: `apt-get purge -y` with the image, modules and modules-extra packages of each version, by exact name;
    - dnf: `dnf remove -y kernel-core-<v> kernel-modules-<v> kernel-modules-core-<v> kernel-<v>`.

- [ ] **Step 1: Write the failing tests:**
  - `keep_set_test_server_case`: running `6.12.74`, installed 6.12.74, 6.12.73, 6.12.72 and 28 newer up to `7.2.12` → keep {6.12.74, 6.12.73, 7.2.12}, remove 28;
  - `keep_set_running_not_installed` → `NothingUnknownRunning`;
  - `keep_set_three_or_fewer_removes_nothing`;
  - `rpmvercmp_pairs` (`1.0` < `1.0.1`, `2.0~rc1` < `2.0`, `1.0a` > `1.0`);
  - `apt_purge_uses_exact_names` (`FakeSys` records the argv; no globbing, no `autoremove`).
- [ ] **Step 2: Run them and see them fail** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass** — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): old-kernel removal (running + newest + one previous kept) and cache clean"`

### Task 9: The kernel-error classifier

**Files:**
- Create: `hostcare/src/kernel.rs`
- Create: `hostcare/tests/fixtures/kernel/*.jsonl` (`journalctl -o json` lines: `MESSAGE`, `PRIORITY`, `__CURSOR`, `__REALTIME_TIMESTAMP`)
- Test: unit tests in `kernel.rs`

**Interfaces:**
- Produces:
  - `pub fn read_events(sys, cursor: Option<&str>) -> Result<(Vec<Event>, Option<String>)>`. It runs `journalctl -k -p err -o json --no-pager [--after-cursor C | --since -1h]`, with a 30 s timeout and a 4 MiB cap. Lines that aren't JSON objects are skipped. On the first run (no cursor) it reads the last 24 h.
  - `pub fn classify(msg: &str) -> Option<(Category, Subject, Option<ContainerId>)>`.
  - `pub fn merge(groups: &mut Vec<Group>, events: &[Event], now: Timestamp)`: the 30-day expiry, the segfault 24 h counting for severity, and the caps (50 in the status, 500 in state).

**Patterns** (anchored regexes; at least these, each matching two real kernel variants):

| Category | Patterns | Subject |
|---|---|---|
| `io_error` | `I/O error, dev (\S+),`; `blk_update_request: I/O error, dev (\S+)`; `nvme(\d+)n\d+: .*(I/O|timeout|Abort)`; `ata\d+(\.\d+)?: (failed command|exception Emask)`; `Buffer I/O error on dev (\S+)` | the device |
| `fs_readonly` | `EXT4-fs \((\S+)\): Remounting filesystem read-only`; `EXT4-fs error \(device (\S+)\).*`; `XFS \((\S+)\): .*(Corruption|shutdown)`; `BTRFS: error \(device (\S+)\).*forced readonly`; `(\S+): Remounting filesystem read-only` | the device |
| `oom_kill` | `Out of memory: Killed process \d+ \((\S+)\)`; `oom-kill:.*task_memcg=(\S+),task=(\S+)` | the task name |
| `machine_check` | `mce: \[Hardware Error\]`; `Machine check events logged`; `EDAC .* (CE|UE) ` | the CPU or memory controller, e.g. `CPU 3` / `mc0` |
| `segfault` | `(\S+)\[\d+\]: segfault at` | the process name |

**The OOM container id** comes from `task_memcg`:
- `docker-<64hex>.scope`;
- `libpod-<64hex>.scope`;
- `cri-containerd-<64hex>.scope`;
- `crio-<64hex>.scope`.

The id only. Mapping it to an instance is the Hub's job (plan 03). hostcare never asks a container engine.

- [ ] **Step 1: Write the failing tests:**
  - `classifier_variants` (every fixture line to its expected category and subject, two per category, from Debian 12/13, Ubuntu 24.04 and Fedora kernels);
  - `oom_container_id_docker_and_podman`;
  - `unknown_err_line_ignored`;
  - `merge_groups_repeats` (12 io_error lines on nvme0n1 over 3 days → one group, count 12, first/last);
  - `segfault_note_then_warning_at_5_in_24h`;
  - `groups_expire_after_30_days`;
  - `status_cap_50_newest_with_dropped`;
  - `sample_redacted`.
- [ ] **Step 2: Run them and see them fail** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass** — PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): kernel-error classifier with grouping, severities and redaction"`

### Task 10: The checks

**Files:**
- Create: `hostcare/src/checks.rs`
- Test: unit tests

**Interfaces:**
- Produces `pub fn checks(sys, cfg: &Config, d: &Distro, f: &CheckInputs) -> Vec<Check>`. It returns exactly the nine ids in the contract order, with §21.6's thresholds. `disk_data` uses `/var/lib/docker` (docker), the operator's `~/.local/share/containers` (podman, from `operator.uid`'s home in `/etc/passwd`), or `/var/lib/rancher` (kubernetes). `time_sync` copies `status_clock_synced`'s order: `timedatectl show -p NTPSynchronized --value` = `yes`, else `chronyc -n tracking`'s `System time` offset < 5 s, else unknown → note.

- [ ] **Step 1: Write the failing tests:**
  - `disk_thresholds` (11 % ok, 9.9 % warning, 2.9 % critical);
  - `boot_space_both_rules` (25 % with 90 MiB free → critical);
  - `time_sync_chrony_fallback`;
  - `failed_units_names_five`;
  - `reboot_pending_mode_b_overdue_warning`;
  - `updates_tool_48h`;
  - `checks_order_and_set`.
- [ ] **Step 2–4:** fail, implement, pass (`cargo test --locked checks`).
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): disk, /boot, time sync, failed units, EOL, reboot-pending, updates-tool checks"`

### Task 11: prior.json — enable and disable

**Files:**
- Create: `hostcare/src/prior.rs`
- Modify: `hostcare/src/run.rs` (`pub fn enable`, `pub fn disable`)
- Test: unit tests with `FakeSys` and a temp root

**Interfaces:**
- Consumes: `Adapter::{managed_files, units, missing_packages, install, remove}`.
- Produces:
  - `pub fn record(sys, a: &dyn Adapter) -> Result<Prior>`;
  - `pub fn restore(sys, a: &dyn Adapter, p: &Prior) -> Result<()>`;
  - `pub fn enable(sys, cfg, settings: Option<Settings>) -> Result<(), EnableError>`, where `EnableError::{Unsupported(String), Failed(String)}`;
  - `pub fn disable(sys, cfg) -> Result<()>`.

**`enable` order:**
1. `check-host`;
2. take the run lock;
3. if no `prior.json`: record and write it (before anything changes);
4. install the missing tooling and add it to `packages_installed`;
5. write the managed files (`0644` `0:0`);
6. `systemctl enable --now` the units;
7. store the settings (source `cli`);
8. one `run`.

On any failure in steps 4–6, it restores from the record it just wrote, removes `prior.json`, and exits 1.

**`disable` order:**
1. take the lock;
2. read `prior.json` (missing or invalid → exit 1, nothing changed, `prior.json` never removed). For an invalid one, stderr is the fix-by-hand message the carriers pass through: "prior.json is invalid (<file>: <bad field>): fix /var/lib/portcullis-hostcare/prior.json by hand (or put back a copy of it), then run the disable again; nothing was changed";
3. restore files (bytes, mode, owner; `existed: false` → unlink);
4. units (`systemctl enable|disable|mask|unmask` and `start|stop` to the recorded state);
5. remove `packages_installed`;
6. remove `host.prom`; then `<in>` and `<out>` with everything in them (`status.json`, `settings.json`, `request.json`, `running-ops.json`, `maintenance.json`, and anything else found there), and on a primary their parent `<root>/hostcare-data/` too (§21.14, §21.1, §21.15); **last** the whole state dir `/var/lib/portcullis-hostcare/` (`state.json` and anything else in it first, `prior.json` the last file removed, then the directory). So an interrupted disable always leaves `prior.json` while anything else of host care is left, and a re-run runs `hostcare disable` again; a state dir without `prior.json` only ever means a hand-made state (the carriers' warning case). Each removal goes through a directory descriptor (`openat` `O_DIRECTORY|O_NOFOLLOW`, `unlinkat`): no symlink is followed, and a symlinked entry is unlinked, never its target. The primary's parent is removed only when it is the common parent of `<in>` and `<out>` and is named `hostcare-data`; anything else is left alone and named on stderr. A directory that turns out non-empty at its `unlinkat` (`ENOTEMPTY`: a writer added a file meanwhile; on a worker the agent can) is emptied again and retried, up to 5 times 1 s apart, then the disable fails (exit 1, the directory named). On a primary the Hub is stopped writing before `disable` runs (plan 02); on kubernetes nodeagent holds its lock (plan 05).

**A failure in steps 3–6** (U-round) doesn't roll back. It exits 1, and stderr says what was done and what is left. For example: "disable stopped at step 4 (systemctl unmask apt-daily-upgrade.timer: <error>): restored 2 of 2 files; left: units, packages, host.prom, <in>, <out>, the state dir; prior.json is kept: fix the cause and run the disable again". `prior.json` is still there, because it is removed last. So a re-run starts from step 2 again and carries on from what is left. Each step is idempotent against the record: a file already equal to its recorded bytes, mode and owner is left alone (an `existed: false` file already gone is fine), a unit already in its recorded state gets no call, a recorded package that is no longer installed is skipped, and a removal finds nothing. A re-run after any partial disable ends in the same state as one disable that never failed.

`hostcare disable` never removes its own binary, `config.json` or the units, on any carrier (T-round ruling, contract §21.14): the carrier removes them in its step 6 once the tree is gone. On kubernetes that is nodeagent (plan 05: the binary is on a node only while host care is on there, P5).

The carriers make the input and output directories (user ruling 2026-12-28, U3), and `hostcare disable` removes them (step 6, §21.14: off means nothing host-care related is left). On a primary that means `<root>/hostcare-data/`, on a worker `worker-data/hostcare/`, on kubernetes nodeagent's host-care directory. A carrier removes a leftover tree itself, without following symlinks and never across a mount, only when `prior.json` is absent (`! -e && ! -L`; a dangling or non-regular `prior.json` is not absent: it goes to `hostcare disable`, which refuses it as invalid). A tree still there after a successful `hostcare disable` is never removed by the carrier: its gone-check fails (exit 1, the path named). A present `prior.json` with a missing binary or config is never a reason to skip `hostcare disable`: the carrier puts them back (the binary rebuilt or, on kubernetes, re-downloaded with enable's pin and check; the config regenerated) and runs it, or stops (R-round, S-round). A state dir without `prior.json` is removed by the carrier with a "not restored" warning. No state dir means an earlier disable succeeded: no warning. Before removing, the carrier stops the writer it can: the primary's Hub is recreated without its overlay; on kubernetes nodeagent holds its lock. The worker's agent is not stopped, so a removal there retries `ENOTEMPTY` a bounded number of times. The carrier removes its config, binary and units only once the tree is gone (controller ruling I1: plans 02, 04 and 05). `hostcare` never creates `<in>` or `<out>`: a missing one fails the run (exit 1, stderr names it, no reboot), and nothing is created in its place. Test `run_missing_in_dir_creates_nothing` (Task 12).

- [ ] **Step 1: Write the failing tests:**
  - `enable_then_disable_restores_bytes` (a temp root with a pre-existing `20auto-upgrades` and `50unattended-upgrades` of known bytes and `apt-daily-upgrade.timer` `disabled` → after enable and disable, every file's sha256, mode and owner equal, the unit `disabled` again, the `FakeSys` call log has `apt-get purge -y unattended-upgrades` only when it was installed by enable);
  - `enable_twice_keeps_first_record`;
  - `enable_failure_rolls_back`;
  - `disable_without_prior_refuses_and_changes_nothing`;
  - `dnf4_conf_restored_exactly`;
  - `disable_never_removes_binary_or_config` (T-round: on every carrier, kubernetes included, the temp root's `/usr/local/lib/portcullis/hostcare` and `config.json` are still there after the disable);
  - `disable_removes_in_out_and_hostcare_data` (§21.14: a primary temp root with every file of §21.1 in `<in>` / `<out>`, `running-ops.json` and `maintenance.json` included → no `hostcare-data/` left);
  - `disable_worker_removes_in_out` (the worker's `worker-data/hostcare/` gone, `worker-data/` kept);
  - `disable_never_follows_symlinks` (a symlink in `<in>` pointing at a file outside: the link gone, its target unchanged);
  - `disable_retries_enotempty_bounded` (a `FakeSys` that adds a file to `<in>` once → removed on retry; one that keeps adding → exit 1 after 5 tries);
  - `disable_invalid_prior_names_field` (an invalid `prior.json` → exit 1, stderr is the fix-by-hand message naming the file and the bad field, nothing changed, `prior.json` kept);
  - `disable_removes_whole_state_dir` (a stray file in `/var/lib/portcullis-hostcare/` → gone with the dir);
  - `disable_partial_failure_reports_and_rerun_continues` (U-round: a `FakeSys` that fails the first `systemctl unmask` → exit 1, stderr names step 4, the files restored and what is left, `prior.json` kept; a second disable with the fault gone makes no file write for the already-restored files, finishes, and leaves the same end state, by sha256, mode, owner and unit states, as a clean disable on a copy of the starting root; a fault injected in step 5 and one in step 6 (`ENOTEMPTY` past the retries) likewise);
  - `disable_state_dir_last_prior_last_file` (the `FakeSys` call log: `host.prom`, then `<in>` / `<out>` (and `hostcare-data/`), then the state dir's other files, `prior.json`, the state dir; an `ENOTEMPTY` failure in `<in>` leaves `prior.json` in place).
- [ ] **Step 2–4:** fail, implement, pass (`cargo test --locked prior enable disable`).
- [ ] **Step 5: Commit** — `git commit -m "feat(hostcare): prior-state record and exact restore (enable / disable)"`

### Task 12: The run, post-boot, request, clear-hold; status and metrics

**Files:**
- Create: `hostcare/src/state.rs`, `hostcare/src/run.rs` (the rest), `hostcare/src/metrics.rs`
- Modify: `hostcare/src/main.rs` (every subcommand and exit code of §21.14)
- Create: `hostcare/tests/run_e2e.rs` (the built binary with `--features test-hooks`, a temp root and `HOSTCARE_TEST_*`; fake commands are executables written into `<root>/usr/bin/` by the test)
- Test: `run_e2e.rs`, unit tests in `metrics.rs`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `pub fn run(sys, cfg) -> Result<RunOutcome>`. It follows §21.12 "Every run" with `decide` between steps.
    - It takes `/run/portcullis-hostcare.lock` (flock, non-blocking → exit 6).
    - On primary and worker, before the backup and reboot, it takes the CLI lock: `flock(LOCK_EX|LOCK_NB)` on `cfg.lock_file`. It opens the file `O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW` mode `0644` and `fchown`s to the operator only a file it created this way (FR9). On `EEXIST` it reopens `O_RDWR|O_NOFOLLOW` and never `fchown`s (ledger ruling). It holds the lock until exit or reboot.
    - **The running-ops file → facts.** Missing, unreadable, invalid, `stale` or `future` → `ops_file_stale`; valid and fresh with ops → `operation_running`. On kubernetes, an op `{"op_id": "0000000000000000", "op": "cluster_busy", "key": "_nodeadm"}` is reported as `nodeadm_busy` (user ruling 2026-12-28, U4: nodeagent writes it from nodeadm's `busy`), any other op as `operation_running`.
    - **Post-boot health per carrier** (§21.13): primary `<as operator> <checkout>/portcullis status --json`; worker `<as operator> <checkout>/portcullis worker status --json`, exit 0 and the agent `ready` (FR1: as the operator through `runuser`, `HOME=<operator.home>`, never as root); kubernetes the `--health` argument.
    - The backup is `Cmd { prog: "/usr/sbin/runuser", … }` per §21.12 step 4. Its output goes to the journal only (hostcare's stderr) and is never copied into the status.
  - `pub fn post_boot(sys, cfg, health: Option<Health>) -> Result<()>` (§21.13: a 15 min wait, polling the health command every 30 s).
  - **Main's call (test-server finding 2026-12-27).** On 2026-12-27 an `apt dist-upgrade` upgraded docker-ce, which stopped the daemon mid-run. After the reboot the Hub and 3 app containers stayed `Exited (255)` despite `restart: unless-stopped`, and hub.<d> showed the VPN-only fallback page. So, per contract §21.8 / §21.12 / §21.13 (primary and worker; never kubernetes):
    - The reboot marker records the operator engine's running containers whose restart policy is `unless-stopped` or `always`. They are listed as the operator at §21.12 step 6, before the runtime-package install (step 7), so an engine upgrade can't hide them. They are written into the marker at step 9. A failed listing, or more than 512 containers, postpones with `container_list_failed`.
    - The re-check polls every 30 s. A container counts as up only when `State.Running` is true, `State.Restarting` is false, and its health is `healthy` when it has a healthcheck, so a crash-looping container never passes.
    - When both the status command and recorded containers fail, the hold's `why` names the containers first.
    - Post-boot health also needs every recorded container running (and healthy if it has a healthcheck). A recorded container that exists but isn't running is started once as the operator, then re-checked within the 15 min.
    - Missing or still down means unhealthy: the hold is set and `why` names them. Started ones are named in `reboot.last.detail`.
    - Never start a container that wasn't running before, or one with another restart policy.
    - Tests: `marker_records_restart_policy_containers`, `container_list_failed_postpones`, `post_boot_starts_exited_recorded_container`, `post_boot_recorded_container_still_down_sets_hold`, `post_boot_never_starts_unrecorded_container`.
  - `pub fn request(sys, cfg, kind, actor) -> Result<()>` (stored in state with `RequestOrigin::Cli`: never rate-limited, U1), `pub fn clear_hold(sys, cfg, actor) -> Result<()>`.
  - `pub fn render_metrics(s: &Status, with_server_label: bool) -> String` (§21.10's families). hostcare writes it only on a primary, to `textfile_dir/host.prom`, with `server="primary"`.
  - Planner's call: the worker agent (plan 04) and nodeadm (plan 05) render the same families from the status document themselves. Nothing root-written is served as metrics text. All three renderers must equal the shared golden `hostcare/testdata/contract/metrics_golden.prom` (plan 00), rendered from the full status vector.

- [ ] **Step 1: Write the failing end-to-end tests:**
  - `run_reports_only_without_settings` (no settings → status `settings.source` `none`, no reboot line in `HOSTCARE_TEST_REBOOT_FILE`, no fix commands run);
  - `run_mode_c_reboots_in_window_with_backup` (clock in the window, a reboot reason, empty fresh ops → the fake `runuser` was called with `portcullis backup` and `PORTCULLIS_LOCKED=1`, then a reboot line, then the marker in state);
  - `backup_failed_postpones` (fake backup exits 1 → status `postponed.reason` `backup_failed`, no reboot);
  - `stale_ops_postpones`;
  - `cli_lock_held_postpones` (the test holds the flock);
  - `post_boot_healthy_clears_marker`;
  - `post_boot_unhealthy_sets_hold` (fake status exits 1 for 15 fake minutes);
  - `marker_without_post_boot_handled_by_run`;
  - `reboot_did_not_happen_after_1h`;
  - `request_file_acted_once`;
  - `clear_hold_records_actor`;
  - `kubernetes_wants_then_reboots_on_grant`;
  - `status_never_exceeds_64k` (500 groups in state);
  - `exit_codes` (not root → 4 via `HOSTCARE_TEST_EUID=1000`; bad config → 5; lock held → 6; usage → 2);
  - `read_input_refuses_wrong_owner` (runs only when the test process is root; CI runs `run_e2e.rs` once more under `sudo -E` in the `hostcare-rust` job).
  - `lock_file_created_and_chowned` and `lock_file_existing_never_chowned` (root only, like the case above: a pre-existing lock file owned by another uid keeps its owner; a symlinked one is refused).
  - `ops_started_during_backup_postpones` (FR4, step 8): the fake backup writes a non-empty `running-ops.json` → `operation_running`, no marker, no reboot line.
  - `kubernetes_grant_expired_before_marker` (FR4): `maintenance.json`'s `until` passes during the run → `maintenance_refused`, no reboot.
  - `cluster_busy_op_postpones_nodeadm_busy` (U4).
  - `run_missing_in_dir_creates_nothing` (U3).
  - `file_request_waits_rate_limit` and `cli_request_reboots_within_24h` (U1, end to end: the clock offset file puts the last reboot 2 h back).
  - `post_boot_worker_runs_worker_status_as_operator` (FR1: the fake `runuser` records `-u pc -- env -i … HOME=/home/pc … /srv/portcullis/portcullis worker status --json`; root never runs it).
  - In `metrics.rs`: `metrics_match_contract_golden`. It renders the full status vector with `with_server_label = false` and compares it byte for byte with `hostcare/testdata/contract/metrics_golden.prom`. It also renders with `true` and checks every line carries `server="primary"`. `metrics_match_contract_golden_none` (FR7) does the same for the source-`none` case against `metrics_golden_none.prom`.
- [ ] **Step 2: Run them and see them fail**

Run: `cd hostcare && cargo test --locked --features test-hooks --test run_e2e`
Expected: FAIL.

- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass**

Run: `cd hostcare && cargo test --locked --features test-hooks && sudo -E env "PATH=$PATH" cargo test --locked --features test-hooks --test run_e2e read_input_refuses_wrong_owner`
Expected: PASS.

- [ ] **Step 5: Add the `sudo -E` step to `hostcare-rust`** ("Owner checks as root (tests/run_e2e.rs)"), push, and run CI

Run: `gh workflow run ci.yml --ref feat/host-care-hostcare -f jobs=hostcare-rust,unit-tests`
Expected: green.

- [ ] **Step 6: Commit** — `git commit -m "feat(hostcare): the run, post-boot check, requests, hold, status and metrics (§21.12–21.14)"`

### Task 13: SECURITY.md, CHANGELOG, final checks

**Files:**
- Modify: `hostcare/SECURITY.md` (what runs as root and why; the input rules; the command list; no network; the test-hooks guard), `CHANGELOG.md` (`Unreleased`: "hostcare binary (host care, not wired yet)"), `CLAUDE.md` (a Key Files row for `hostcare/` and the `hostcare-rust` job in Testing, one paragraph each)

- [ ] **Step 1: Run every check**

Run: `bash .github/ci/rust-crate-check.sh hostcare && bash .github/ci/rust-hardening.sh deny hostcare && bash .github/ci/rust-hardening.sh lints hostcare && bash tests/lint_rust_ci.sh && bash tests/lint_images.sh && shellcheck -S warning .github/ci/*.sh hostcare/tests/fixtures/capture.sh`
Expected: all exit 0.

- [ ] **Step 2: Commit and open the PR** — `git commit -m "docs(hostcare): SECURITY.md, CLAUDE.md rows, CHANGELOG"`. The PR is titled "hostcare: the host-care binary (contract §21)".

## Self-review notes (planner)

- **Coverage.**
  - Spec goals 1–5: Tasks 7–10, 12.
  - The decision and its safety: Task 3 and Task 12.
  - Kernel matching: Task 9.
  - EOL offline: Task 5.
  - Prior state and exact restore: Task 11.
  - Hardening: Tasks 1 and 13.
- **Planner's calls in this plan:**
  - enable and disable distro configuration live in the Rust binary, not in bash. One adapter serves all three carriers, including Kubernetes nodes, which have no checkout. Plan 02 wires it and proves it on VMs.
  - Debian EOL = the LTS end;
  - CentOS Stream is unsupported;
  - the OOM container id is reported raw, and the Hub maps it;
  - drop-ins over edits, with the whole dnf4 `automatic.conf` rewritten;
  - each carrier renders its metrics itself from the status, against one shared golden file;
  - the test-hooks env names.
- **Rulings carried (after plan 00's reviews):** FR1 (worker checkout and operator; the worker health as the operator), FR2 (`bad_time` vs `future` / `stale`), FR3 (mode C announcement), FR4 (step 8 re-check), FR6 (reader value rules, `bad_utf8`), FR7 (`metrics_golden_none.prom`), FR9 (`operator.home`, same-content settings, the lock file, `sign_in_down`), the lock-file `EEXIST` ruling, MC1 / MC2 (Task 12); user rulings 2026-12-28 U1 (Hub-relayed requests rate-limited, CLI requests not but recorded), U3 (`hostcare` never creates its directories), U4 (`cluster_busy` → `nodeadm_busy`); controller rulings P3 (a CLI reboot on kubernetes still waits for nodeadm's grant; hostcare's own 24 h limit never applies) and P5 (the binary on a kubernetes node only while on; T-round: nodeagent removes it in its step 6, `hostcare disable` never unlinks itself); T-round: the state dir goes last, `prior.json` its last file. FR8's `running_ops: null` and FR9's 255-op cap with `nodeadm_lock` are superseded by U4: hostcare sees only the `cluster_busy` op.
