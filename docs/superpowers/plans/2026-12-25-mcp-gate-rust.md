# mcp-gate in Rust — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Go `mcp-gate/` (the AI gateway: token checks, population, identity injection, tool policy and confirmations, the companions bridge, the aggregate, the Portcullis proxy, the access log and log port, the subcommands) with a Rust binary whose externally visible behaviour is identical. The proof is the 160 ported Go tests, Go-oracle vectors, a live differential harness (proof bar B, one recorded deny-side class), a passive Phase A shadow plus a ≥ 3 day canary on the test server. Then the cut-over and the Go deletion land in the same PR.

**Architecture:** One binary crate in `mcp-gate/`, with modules that mirror the Go packages (spec table "Crate layout"). The reachable subset of go-sdk v1.9.1 is hand-ported as the crate module `mcpsdk` (M1, user ruling Q1). Go-semantics code another crate can use goes into `rust-shared/gocompat` and is byte-copied into `mcp-gate/rust-vendor/gocompat/` (and the forwarder's and enroll's copies): the JSON modes (stdlib / segmentio / jose16), the gob subset, strconv, base64 variants, Go folding, `rand.Text`, the HTTP server's streaming, and the HTTP client moved out of enroll (M23). The decision types carry the checks: `authz::check` → `Decision::Allowed(Admitted)` (private fields), `identity::Headers` only from `identity::compute`, `CanonArgs` only from `canon::arguments`, `Reservation` a must-use guard.

**Tech Stack:** Rust 1.100.1 (enroll's channel and builder digest), tokio, socket2, p256/ecdsa (ES256), rsa 0.10 (RS256 verify), sha2 0.11, hmac 0.13, x25519-dalek 3, chacha20poly1305 0.11 + hkdf 0.13 (user ruling Q2), zeroize, getrandom, regex through gocompat. The harness is Python 3 stdlib plus `tests/e2e/mcpclient` (Go, go-sdk) as the independent client. The oracle is in-package Go `oracle_*_test.go` files.

**Spec:** `docs/superpowers/specs/2026-12-25-mcp-gate-rust-design.md` (approved 2026-12-25, rulings M1–M26, classes E1–E8, reviewed exceptions R1–R5, user rulings Q1–Q6 at its end). Read it whole before your task; it wins over this plan. Stage 2's spec `docs/superpowers/specs/2026-12-22-rust-stage2-design.md` holds the shared rules it cites (D3, D4, D7, D16, D21). Patterns to copy:
- `enroll/` (done, on main): `PORTING.md`, `src/lib.rs`'s `test-hooks` `compile_error` guard, `tests/diff_fixed.rs`, `Dockerfile`, CI job `enroll-rust`, `.github/ci/enroll-image.sh`.
- `group-gate/fuzz/` (the fuzz crate, seeds, regressions, `tests/fuzz_regressions.rs`).
- The wg plan on `feat/rust-wg` (`docs/superpowers/plans/2026-12-23-rust-wg.md`): the oracle frame (Task 2), the harness (Task 19), the cut-over, shadow, export and delete tasks (21–24), and `wg/Go.Dockerfile` + `Go.Dockerfile.dockerignore`.

## Global Constraints

- **Behaviour** is what `mcp-gate/**/*.go` and go-sdk v1.9.1 / go-oidc v3.22.0 / go-jose v4.1.9 / filippo.io/age v1.4.0 / gowebpki/jcs v1.0.2 / x/time v0.16.0 / x/sync v0.25.0 do today (D16: the code is the spec; module sources under `$(go env GOMODCACHE)`, `cd mcp-gate && go mod download` fetches them). The only differences allowed:
  - the deny-side class E1–E8, each pinned under `mcp-gate/tests/vectors/accepted/`;
  - the reviewed exceptions R1–R5 (user rulings Q3, Q6).
- **Go is frozen (M4, the user's rule).** The Go mcp-gate gets no fixes, no refactors and no clock hooks (M13). The only Go files added are `oracle_*_test.go` and `oracle_frame_test.go` files, deleted with the Go code. A porting issue becomes a Rust deny-side class. **Any case where Rust would allow what Go denies, or any change to an allow, stops and goes to the controller**, who sends it to the main session.
- **Proof bar B (M2, spec "Allow and deny").** Every allow is equal byte for byte: answers, SSE event sequences, upstream / Hub / JWKS transcripts, access-log lines, state changes. A deny-side difference counts only when both sides refuse (or Go fails and Rust refuses), only the status, body text, JSON-RPC code or the `deny:<x>` reason label differs, every side effect is identical, and it is listed in `PORTING.md` and pinned.
- **Non-deterministic values (D3)** compare by shape and effect; Rust picks deterministically (sorted, first in key order). The list is the spec's.
- **Image.** `portcullis-mcp-gate`, `/usr/local/bin/mcp-gate`, `ENV PATH=/usr/local/bin`, `USER 10005:10005`, `EXPOSE 8080`, `VOLUME /data`, `/data` `10005:10001` `0750` (copied as an empty directory), `HEALTHCHECK … CMD ["mcp-gate", "healthcheck"]`, `ENTRYPOINT ["mcp-gate"]`, `FROM scratch`, static musl, cross-compiled `--platform=$BUILDPLATFORM` (never QEMU), builder `docker.io/library/rust:1.100.1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32` (enroll's). No shell, no CA bundle (M17). `rust-toolchain.toml` byte-identical to enroll's.
- **Lints and profile.** `mcp-gate/Cargo.toml`'s `[lints]` equals `.github/ci/rust-lints.toml` (`rust-hardening.sh lints mcp-gate`), plus a crate-level `clippy.toml` `disallowed-methods` for `str::to_lowercase`, `str::to_uppercase`, `char::to_lowercase`, `char::to_uppercase` and `eq_ignore_ascii_case` (M26: folding only through `gocompat::strings`). Release: `overflow-checks = true`, `panic = "unwind"`. cargo-deny with the repo-root `deny.toml`.
- **Test features.** `test-hooks` (timeouts matching Go's test `var` overrides: `bodyReadTimeout`, `logDeadline`, the injected clock for unit tests) is a `compile_error!` in release builds (enroll's `lib.rs` shape). A `shadow` feature exists only on the shadow branch.
- **Texts.** Every refusal, usage and stderr line is verbatim Go (M10): `http.Error`'s `text/plain; charset=utf-8` + `X-Content-Type-Options: nosniff` + trailing `\n`, Go's `%q` (`gocompat::strconv::quote`), `log` lines as `mcp-gate: …` with Go's timestamp prefix (`gocompat::log`).
- **Secrets** (bearer tokens, decrypted credentials and caller secrets, the Hub secret, the age identity, tool arguments and results) never appear in argv, logs, the access log (beyond Go's redacted form), errors, `Debug`, diff reports, shadow output or CI output. They live in `Zeroizing` buffers whose `Debug`/`Display` print `<redacted>`. Every fixture secret embeds `RDSECRET<n>`; the secret scans fail on any marker out of place.
- **Fail closed. Panics never crash the gate (E1):** every request of the main listener and the log port runs under `catch_unwind` → `500 internal error\n` + `ERROR: request handler panicked (<route>)`; every long-lived task is supervised (restart, same line); a poisoned mutex answers 503 except on the metadata path.
- **Threads (M14):** tokio workers min(CPUs, 8), `max_blocking_threads` 16.
- **Repo and lane rules for every agent:**
  - work only in `/Volumes/workspace/portcullis/worktrees/portcullis/feat-rust-mcp-gate/` (branch `feat/rust-mcp-gate`); the Hub side only in `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-rust-mcp-gate/`; the docs side only in `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-rust-mcp-gate/`;
  - never edit the main checkouts under `/Volumes/workspace/portcullis/{portcullis,portcullis-hub,portcullis-templates,portcullis-docs}` or another lane's worktree;
  - `CARGO_TARGET_DIR=/Volumes/workspace/portcullis/tmp/mcp-gate-lane/target` for every cargo command (one target dir for the lane); scratch files in `/Volumes/workspace/portcullis/tmp/mcp-gate-lane/`;
  - **one heavy build at a time across lanes** (a release or image build, the harness, a full `cargo test` of the crate, `docker build`): take the lock with `mkdir /Volumes/workspace/portcullis/tmp/wg-heavy.lock` (if it exists, wait and retry; never remove a lock you didn't take), release it with `rmdir /Volumes/workspace/portcullis/tmp/wg-heavy.lock` in its own call; never chain `mkdir lock && …; rmdir lock`;
  - keep ≥ 20 GiB free on `/Volumes/workspace` (`df -g /Volumes/workspace`);
  - file edits with Edit/Write only (no sed / perl / python / heredoc edits); never bare `git stash`; `rm` only with literal absolute paths, one per call, never inside ssh strings;
  - **never resolve crates.io** (no `cargo add` / `update` / `generate-lockfile` / `search`, no build that would need a lock change): stop and send the controller the exact `Cargo.toml` change; the main session resolves it in the pinned rust image and commits only the Cargo files;
  - never weaken access control; never name the private repo, the AWS profile or the account id; no back-compat code; no outgoing connection that might look suspicious (no port 25);
  - never touch the test server, the shadow or the canary (the main session does).

## Rulings (planner's calls; cost if wrong in brackets)

- **MG1 Base and gocompat.** `feat/rust-mcp-gate` starts from `origin/main` (enroll's gocompat is there). Its first commit cherry-picks the spec and this plan (`docs: mcp-gate Rust design and plan`).
  - gocompat edits are commits titled `gocompat(mcp-gate): …` that touch only `rust-shared/gocompat/**`, each followed by `mcp-gate: resync gocompat copies` (every copy: `forwarder/`, `enroll/`, `mcp-gate/rust-vendor/gocompat/`; `bash .github/ci/gocompat-copies.sh` green). They are additive: a new item, or an option whose `Default` is today's behaviour, so forwarder's and enroll's vectors stay unchanged and their jobs green.
  - The enroll client move (M23) is the one non-additive edit: it changes enroll's code on this branch, proven by enroll's `tests/diff_fixed.rs`.
  - wg's port (`feat/rust-wg`) is in its shadow phase and merges first (spec precondition). When it merges, the controller rebases `feat/rust-mcp-gate` onto main: `rust-shared/gocompat` takes main's tree, then the `gocompat(mcp-gate):` commits are re-applied on top, then the copies are resynced, then every Rust job runs again.

  [A conflict-heavy rebase, resolved by the controller.]
- **MG2 Oracle frame without a shared Go package.** The spec allows only test files in Go. So each package with generators gets `oracle_frame_test.go`, a byte-identical copy of the frame (`writeVectors(t, name string, v any)`, the env gates `MCP_GATE_ORACLE_OUT=<dir>` / `MCP_GATE_ORACLE_CHECK=1`, the seed `MCP_GATE_DIFF_SEED`, default 1, printed), and its generators in `oracle_<area>_test.go`. `.github/ci/mcp-gate-oracle-frame.sh` fails when the copies differ. Vectors are stable JSON (sorted keys, 2-space indent, trailing `\n`) in `mcp-gate/tests/vectors/oracle/<name>.json`, or in `rust-shared/gocompat/tests/vectors/<x>.json` for `gocompat/<x>` (owner `mcp-gate` added to `tests/vectors/OWNERS` and `gocompat-vector-owners.sh`). Check mode regenerates into a temp dir and compares byte for byte. Clock-dependent functions get their time passed in by the generator (the unexported functions that take `now`); where Go reads `time.Now` inside, the generator records the class only.

  [A duplicated 40-line frame; the CI check keeps it honest.]
- **MG3 One crate resolution up front.** Task 1 declares every dependency the whole port needs (table below) in `mcp-gate/Cargo.toml` and `mcp-gate/fuzz/Cargo.toml`. The controller sends both to the main session once. A later need is a new message, never an implementer's resolution.

  [A second round-trip to main.]
- **MG4 JSON modes (M9).** `gocompat::json` gains `DecodeOpts::{segmentio, jose16}` modes beside today's stdlib default. Every call site in the crate names its mode in a comment and in PORTING's "JSON call sites" table. go-sdk's segmentio decode reads only the first value and ignores trailing bytes (`go-sdk/internal/json/json.go:73-84`), with `DontMatchCaseInsensitiveStructFields`, `UseNumber` where the SDK sets it, and max depth 1000.

  [An allow-side parse difference: the `jsonrpc_decode` differential fuzzer and the oracle catch it.]
- **MG5 The SDK port is staged first** (spec risk 1): Tasks 13–15 come right after the gocompat and leaf tasks, so their size shows early. `mcp-gate/PORTING.md` "go-sdk reachability" lists each go-sdk v1.9.1 function ported (file:line → Rust path) and each one left out with its reason. `.github/ci/mcp-gate-sdk-reach.sh` runs `golang.org/x/tools/cmd/callgraph` (`-algo vta`, version pinned as `CALLGRAPH_VERSION` in `.github/ci/rust-tools.env`, run with `go run …@$CALLGRAPH_VERSION`) from the gate's `main` and fails on a reachable `github.com/modelcontextprotocol/go-sdk/...` function missing from the table. It runs in `unit-tests` while Go exists.

  [A reachable SDK path left unported: an allow-side harness diff.]
- **MG6 Crypto.** JOSE verify (M5) with `rsa` 0.10 (`RsaPublicKey::new_with_max_size` at Go's effective bound from the oracle, E checked to [2, 2³¹ − 1] first, ≥ 2048 bits for RS256) and `p256`/`ecdsa` (high-S accepted as Go does). age (M6) with `x25519-dalek`, `hkdf` and `chacha20poly1305`. If the main session reports that `chacha20poly1305` 0.11 or `hkdf` 0.13 can't be resolved, the AEAD falls back to ring's `CHACHA20_POLY1305` and HKDF to `ring::hkdf` (user ruling Q2); the age module's interface doesn't change.

  [A crypto swap inside one module.]
- **MG7 The harness runs stock binaries.** Go from `mcp-gate/Go.Dockerfile` (today's Dockerfile content moved, with `Go.Dockerfile.dockerignore`), Rust from the crate's `Dockerfile`, one after the other, same scenario, same fixtures, same scripted fakes, in containers on one docker network with the production names (`keycloak`, `hub`, `portcullis-mcp-<i>--<c>`) as network aliases. Each `mcp-gate-diff` matrix leg ≤ 10 minutes, then a merge job.

  [A leg over budget: split its scenario group.]
- **MG8 The Hub side (spec "Ported unit tests").** The shared canon vectors and the access-log wire-form vectors become byte-compared files. The Hub PR (porelli/portcullis-hub, branch `feat/rust-mcp-gate`, the same name so CI pairs them) adds the Hub's tests over them and repoints its "see mcp-gate" comments. The core CI step "Shared mcp-gate vectors match the Hub" compares all five files (the two contract files, signin, canon, access-log wire) with the same-named Hub branch, else main.

  [A Hub/gate digest drift: e2e-ai's `companion_confirmation` catches it late.]
- **MG9 Task order.** The cut-over wiring (Task 23) comes before the shadow (Task 24), so the shadow runs the image that ships. The export (Task 25) and the deletion (Task 26) follow a clean Phase A tally and canary. The controller opens the core PR (Task 27) but neither merges it nor opens it as ready without telling the main session.

  [none]
- **MG10 Dependabot freeze first (Task 0)** as its own small PR on main (spec "Constraints"), because Dependabot reads only main's config. It merges green under the standing auto-merge ruling, and the controller tells the main session.

  [A gomod bump of the frozen Go merging mid-port: the oracle and harness would compare against a moved target.]

## Crates (Task 1 declares them; the main session resolves)

Pins already in enroll / wg / gocompat are reused exactly.

| Crate | Pin | Use |
|---|---|---|
| gocompat | path `rust-vendor/gocompat`, feature `x509` | Go semantics; x5c parsing |
| tokio | `1.54.2` like enroll (its lock holds 1.55.0) (`rt-multi-thread`, `net`, `time`, `sync`, `macros`, `io-util`, `signal`, `fs`) | runtime |
| socket2 | `0.6.7` (`all`) | listeners |
| zeroize | `1.9.1` like enroll / gocompat | secrets |
| getrandom | `=0.4.4` | session ids, gate states, `rand.Text`, keygen |
| p256 | `=0.14.0` (`ecdsa`, `std`, no default) | ES256 |
| ecdsa | `=0.17.1` | ES256 |
| rsa | `=0.10.0` (`std`, no default) | RS256 verify |
| sha2 | `=0.11.3` | digests, HKDF, JWS |
| hmac | `=0.13.0` | age header MAC |
| x25519-dalek | `=3.0.0` (`static_secrets`) | age X25519 |
| chacha20poly1305 | `0.11` (exact pin by the resolver; `alloc`, no default) | age stanza + STREAM (Q2) |
| hkdf | `0.13` (exact pin by the resolver) | age keys (Q2) |
| dev: serde_json | `=1.0.157` | vectors |
| dev: hex | `=0.4.3` | vectors |
| dev: flate2 | `=1.1.11` (`rust_backend`, no default) | D21 compressed vectors |
| dev: tokio | `=1.55.0` (`test-util`) | paused time |
| fuzz: libfuzzer-sys | group-gate's `0.4.13` | fuzz crate |

## Review Focus

The spec's "Left to the builder" list, each pinned by a named test in its owning task:

1. **Session hijack across persons:** person B sends person A's `Mcp-Session-Id` (same resource, other resource, aggregate). Expected: Go's 404 from B's own handler, nothing forwarded, A's session intact (Task 17 `session_id_of_other_person_404`).
2. **The `uniqueFoldedKeys` / segmentio differential:** `tools/call` params with `Arguments` vs `arguments`, `AΣ`/`aσ` folds, a key folding to an SDK field name. Expected: Go's −32600 refusal; R5 decoys refused on the three other checked fields (Task 9 `call_params_fold_vectors`, `r5_decoy_keys_refused`).
3. **Canon bytes = forwarded bytes = hashed bytes:** one `CanonArgs` value feeds the upstream body, `args_sha256`, the confirmation digest and preview (Task 9 `canon_args_single_source` compile-fail doc test; Task 17 `forwarded_arguments_are_canon_bytes`).
4. **The identity header allowlist:** a client-sent `X-Forwarded-User`, `X-Portcullis-*`, `Cookie`, `Authorization`, a header with CR/LF or a non-token name coming from a Hub file. Expected: only the allowlist plus the computed identity reaches the companion; Go's refusal of invalid header values (Task 16 `identity_headers_allowlist_only`, Task 4 `client_refuses_what_go_refuses`).
5. **A leaver mid-stream:** a person removed from the population while an SSE result streams and while a `tools/call` waits for an elicitation. Expected: Go's close and refusal at the transport, no further upstream request (Task 17 `leaver_mid_stream_cut`).
6. **G28 under a stuck writer:** the access-log writer blocked > 5 s and failing. Expected: `503 deny:unloggable`, no forward, the slot released on every path, Healthy false after 30 s (Task 10 `reserve_refused_when_stuck`, Task 19 `tools_call_unloggable_never_forwarded`).
7. **Gob cursors:** a client cursor that is valid gob for another type, has wire-type redefinitions, huge lengths, or trailing bytes. Expected: Go's accept or refusal and its error text echoing the cursor (Task 3 `gob_page_token_vectors`; a Go-accept / Rust-refuse case stops at the controller).
8. **The JWKS replacement after rotation:** a key removed from the set stops verifying at the next refresh; a failed fetch keeps the old set; unknown kids within 60 s don't refetch (Task 7 `keyset_transcripts_match_go`).
9. **A mint singleflight under cancel:** the first caller of a (resource, user) mint disconnects while 63 others wait. Expected: exactly one mint, the others get its result (Task 16 `mint_singleflight_survives_first_cancel`).
10. **Gate-state replay:** a `portcullis-gate:` state used twice, by another person, after 10 min, past 4096 / 16 per person. Expected: Go's refusal each time, exactly one continue (Task 16 `gate_state_single_use_32_retries`).

---

### Task 0: Freeze the Go gate's Go dependencies (PR on main)

**Files:** Modify `.github/dependabot.yml` on a branch `deps/freeze-mcp-gate-gomod` off `origin/main` (worktree `/Volumes/workspace/portcullis/worktrees/portcullis/deps-freeze-mcp-gate-gomod/`).

- [ ] **Step 1:** Add an `ignore` for every direct and indirect dependency of `mcp-gate/go.mod` to the gomod update entry for `/mcp-gate`, scoped so `tests/e2e/mcpclient` keeps its updates if Dependabot allows that per directory (if it can't be scoped, mcpclient freezes too and the PR body says so). A comment names this plan and "remove in the Go deletion commit".
- [ ] **Step 2:** Validate: `ruby -ryaml -e 'YAML.load_file(".github/dependabot.yml")'` exits 0, and the repo's own dependabot checks in `tests/` (if any) PASS. Push with `git push -u git@github.com:porelli/portcullis.git deps/freeze-mcp-gate-gomod`, open the PR (`gh pr create`), close the open `dependabot/go_modules/mcp-gate/…` PR with a comment pointing at it. Merge when green (standing auto-merge ruling) and tell the main session.

### Task 1: Branch, crate scaffold, CI job, Go.Dockerfile, PORTING skeleton

**Files:**
- Create: `mcp-gate/Cargo.toml` (MG3 table; `[lints]` = `.github/ci/rust-lints.toml`; features `test-hooks`), `mcp-gate/clippy.toml` (M26 `disallowed-methods`), `mcp-gate/rust-toolchain.toml` (enroll's bytes), `mcp-gate/src/{main,lib}.rs`, `mcp-gate/rust-vendor/gocompat/` (copy), `mcp-gate/fuzz/Cargo.toml` (group-gate's shape, no targets yet), `mcp-gate/Dockerfile.rust`, `mcp-gate/.dockerignore` (`target/`, `fuzz/target/`, `*.go`, `go.mod`, `go.sum`, `internal/`, `tests/`), `mcp-gate/Go.Dockerfile` (= today's `mcp-gate/Dockerfile`), `mcp-gate/Go.Dockerfile.dockerignore`, `mcp-gate/PORTING.md`, `.github/ci/mcp-gate-image.sh <image>`.
- `PORTING.md` holds: `| Go | Rust | Tests |`; `| Go test | Rust test |` with all 160 `func Test…` and every `t.Run` subtest name, Rust column `TODO`; sections "gocompat base", "JSON call sites", "go-sdk reachability", "Deny-side classes" (E1–E8 pre-registered), "Reviewed exceptions" (R1–R5 with the user's rulings), "Performance", "Shadow".
- `mcp-gate-image.sh` checks: User `10005:10005`, Entrypoint `["mcp-gate"]`, `PATH=/usr/local/bin`, Healthcheck `["CMD","mcp-gate","healthcheck"]` with the Go Dockerfile's interval/timeout/start-period, ExposedPorts `8080/tcp`, Volumes `/data`, files exactly `/usr/local/bin/mcp-gate` + `/data` (`drwxr-x--- 10005/10001`).
- Modify: `.github/workflows/ci.yml` (job `mcp-gate-rust` in `enroll-rust`'s shape: `rust-toolchain.sh mcp-gate`, cargo cache keyed on `mcp-gate/Cargo.lock`, `rust-crate-check.sh rust-shared/gocompat --all-features`, `rust-hardening.sh clippy|lints|install-deny|deny mcp-gate`, `rust-hardening.sh locks`, `rust-crate-check.sh mcp-gate`, `porting-go-tests.sh mcp-gate`, `rust-toolchains-match.sh`, `gocompat-copies.sh`, the `Dockerfile.rust` build with BuildKit and buildah, `mcp-gate-image.sh`, `rust-image-check.sh portcullis-mcp-gate:test 10005:10005 /usr/local/bin/mcp-gate /data`; the builder-switchable `runs-on` shape; `timeout-minutes`), `jobs-input`'s names, `tests/lint_rust_ci.sh` (`need mcp-gate-rust …`), the one-rust-builder check (add `mcp-gate/Dockerfile.rust`), `GO_DFS` (`mcp-gate/Dockerfile` → `mcp-gate/Go.Dockerfile`), every CI build of the Go image (build-and-test, e2e-ai and the others: `file: mcp-gate/Go.Dockerfile` until Task 23), `.github/dependabot.yml` (cargo `/mcp-gate`, `/mcp-gate/fuzz` with `allow: dependency-type: all`), `.github/ci/rust-hardening.sh locks` (add the crate).

**Interfaces:**
- Produces: crate `mcp_gate` (lib + `[[bin]] name = "mcp-gate"`) with stub modules `cli`, `server`, `authz`, `jose`, `config`, `age`, `signin`, `meta`, `canon`, `confirm`, `limits`, `accesslog`, `logport`, `hubapi`, `portcullis`, `bridge`, `aggregate`, `mcpsdk`, `singleflight`, `supervise`, `secret`.

- [ ] **Step 1:** Create the worktree (`git worktree add -b feat/rust-mcp-gate /Volumes/workspace/portcullis/worktrees/portcullis/feat-rust-mcp-gate origin/main`), cherry-pick the spec and plan commits as one docs commit. Write `Cargo.toml` and `fuzz/Cargo.toml`; the controller sends them to main and waits for the lock commits (MG3).
- [ ] **Step 2:** Test `cli_usage_exit_2` (`mcp-gate frob` → stderr exactly `usage: mcp-gate [serve|keygen|healthcheck]\n`, exit 2). Run it, watch it FAIL; implement the argv dispatch skeleton (no args = serve); PASS.
- [ ] **Step 3:** `Dockerfile.rust` (enroll's shape; `/data` as `COPY --from=build --chown=10005:10001 --chmod=0750 /data /data`); `mcp-gate-image.sh` PASS on BuildKit and buildah. `Go.Dockerfile` builds the same Go image as today (`docker build -f mcp-gate/Go.Dockerfile mcp-gate`).
- [ ] **Step 4:** CI job; `actionlint`, `bash tests/lint_rust_ci.sh`, `bash .github/ci/gocompat-copies.sh`, `bash .github/ci/rust-toolchains-match.sh` PASS. Commit `mcp-gate: rust crate scaffold, CI job and image`.

### Task 2: Go oracle frame and the SDK reachability check (Go test files only)

**Files:** Create `mcp-gate/internal/<pkg>/oracle_frame_test.go` for every package that will hold generators (MG2), `mcp-gate/oracle_frame_test.go` (package main), `.github/ci/mcp-gate-oracle-frame.sh`, `.github/ci/mcp-gate-sdk-reach.sh` (MG5). Modify `rust-shared/gocompat/tests/vectors/OWNERS`, `.github/ci/gocompat-vector-owners.sh` (owner `mcp-gate`), `.github/ci/rust-tools.env` (`CALLGRAPH_VERSION`), `.github/workflows/ci.yml` (unit-tests' mcp-gate step adds `MCP_GATE_ORACLE_CHECK=1 go test -run 'TestOracle' ./...`, `mcp-gate-oracle-frame.sh`, `mcp-gate-sdk-reach.sh`).

**Interfaces:**
- Produces: `writeVectors(t *testing.T, name string, v any)` in every frame copy; generators are `func TestOracle<Area>(t *testing.T)` and skip unless the env gate is set.

- [ ] **Step 1:** A `version` generator in package main. Check mode PASSES; a hand-edited vector byte FAILS; a differing frame copy FAILS `mcp-gate-oracle-frame.sh`. `go test -race ./...` still shows the 160 tests passing. `mcp-gate-sdk-reach.sh` against an empty table lists the reachable go-sdk functions and FAILS (expected until Task 15; it runs in report-only mode, `MCP_GATE_SDK_REACH_STRICT` unset, until then). Commit `mcp-gate: Go oracle frame and the go-sdk reachability check (test files only)`.

### Task 3: gocompat — JSON modes, gob, strconv, base64, folding, rand.Text

**Files:** Modify `rust-shared/gocompat/src/json/{decode,encode,mod}.rs`, `src/strconv.rs`, `src/base64.rs`, `src/strings.rs`, `src/gotime.rs`; create `src/gob.rs`, `src/rand_text.rs`; tests and vectors `gocompat/json_segmentio.json`, `gocompat/json_jose16.json`, `gocompat/json_stdlib_mcp.json`, `gocompat/gob_page_token.json`, `gocompat/strconv_float.json`, `gocompat/quote.json`, `gocompat/base64_mcp.json`, `gocompat/fold.json` (owner `mcp-gate`; generators in `mcp-gate/oracle_gocompat_test.go`). Each item is its own `gocompat(mcp-gate):` commit plus a resync (MG1).

**Interfaces (each additive):**
- `json::DecodeOpts { mode: Mode::{Stdlib (default), Segmentio, Jose16}, use_number, max_depth }`; segmentio decodes the first value and accepts trailing bytes; jose16 is case-sensitive and refuses duplicate keys with go-jose's text.
- `json::valid(&[u8]) -> bool`; `RawMessage` round-trip; `marshal_indent`; `DecodeError::UnmarshalType { field, .. }` with Go's `Field` path text; `Decoder::token()` / `more()` over the shape walker as `checkShape` and `uniqueFoldedKeys` use them.
- `gob::decode_page_token(&[u8]) -> Result<String, GobError>` and `gob::encode_page_token(&str) -> Vec<u8>`: exactly the bytes and acceptance of `gob.NewDecoder(…).Decode(&pageToken{})` / `Encode`, wire type definitions included; `GobError::text()` = Go's `err.Error()`.
- `strconv::{format_float(f64, fmt: u8, prec: i32, bits: u32) -> String, quote(&str) -> String}` where missing.
- `base64::{RAW_URL_LENIENT (non-zero trailing bits accepted), URL_PADDED}` engines, CR/LF skipping on every decoder, `std_encode`.
- `strings::{to_lower_simple, equal_fold}` audited to Go's rune-by-rune simple mapping (`AΣ` → `aσ`), `strings::to_lower_str` documented as that.
- `rand_text::text() -> Result<String, RngError>` (Go 1.24 `rand.Text`: 26 base32 characters of 16 random bytes).

- [ ] **Step 1:** Oracle generators: the three JSON modes over one mutation corpus (case variants, duplicates, trailing data, depth 999/1000/1001 and 10000/10001, numbers, invalid UTF-8, BOMs, `\u` surrogates) → value or error text; gob page tokens (valid, other types, wire-type redefinitions, huge counts, truncations, trailing bytes, 3000 seeded mutations) → accept + `LastUID` or error text; floats (RFC 8785 corpus, 2⁵³ ± k, subnormals, `-0`) in `'g'/'e'/'f'`, `-1`; `%q` over every rune class; base64 corpora with trailing bits and CR/LF; fold over all of Unicode's simple mappings.
- [ ] **Step 2:** Rust tests `json_segmentio_vectors`, `json_jose16_vectors`, `json_stdlib_mcp_vectors`, `gob_page_token_vectors` (Review Focus 7), `strconv_float_vectors`, `quote_vectors`, `base64_mcp_vectors`, `fold_vectors`, `rand_text_shape`. Run → FAIL. Implement. PASS. forwarder's and enroll's tests stay green. Commit per item.

### Task 4: gocompat — the HTTP client moves out of enroll, gains streaming, pooling and header validation (M23)

**Files:** Move `enroll/src/goclient.rs` into `rust-shared/gocompat/src/http/client/{mod,transport,request,response,resolve}.rs`; modify `enroll/src/*` to use it; tests `rust-shared/gocompat/tests/http_client.rs`, vector `gocompat/http_client_mcp.json` (oracle: a Go `http.Client` with the gate's transports — `Proxy: nil`, dial 5 s, `DisableCompression`, `MaxIdleConns`, `IdleConnTimeout`, `ResponseHeaderTimeout`, `CheckRedirect = ErrUseLastResponse` — against a recording raw server: request bytes, header order, `Content-Length` vs chunked, the refusal of invalid header names and values, redirects, streaming bodies).

**Interfaces:**
- `http::client::{Client::new(ClientConfig), Client::send(Request) -> Result<Response, ClientError>}`; `Response::body: BodyStream` (`async fn next_chunk`), `ClientError::text()` = Go's `err.Error()` where it is printed; `ClientConfig` defaults = enroll's current behaviour, so enroll's call sites pass `ClientConfig::default()` plus what they set today.
- `http::header::valid_field_value(&[u8]) -> bool`, `valid_field_name` (Go's `httpguts`), used by the client before writing.
- Resolution by M25: `tokio::net::lookup_host`, the first address dialled in Go's order.

- [ ] **Step 1:** Rust tests `http_client_mcp_vectors`, `client_refuses_what_go_refuses` (Review Focus 4: every byte 0x00–0xff in a value and a name), `request_write_order_matches_go`, `no_redirect_followed`, `streaming_body_chunk_by_chunk`, `idle_pool_reuse_and_expiry`. Run → FAIL. Implement. PASS.
- [ ] **Step 2:** enroll on the moved client: `cd enroll && cargo test --locked` including `tests/diff_fixed.rs` (heavy: take the lock) PASS unchanged. Commit `gocompat(mcp-gate): Go's HTTP client in gocompat (moved from enroll)` and `enroll: use gocompat's HTTP client`, plus a resync.

### Task 5: gocompat — HTTP server streaming

**Files:** Modify `rust-shared/gocompat/src/http/server/{mod,response,conn_io,body}.rs`; tests; vector `gocompat/http_server_stream.json` (oracle: Go handlers that write headers then `Flush`, write before/after the 2048-byte buffer, set `ResponseController.SetReadDeadline`, wait on `Context().Done()`, over raw clients that read slowly or disconnect).

**Interfaces (additive):**
- `ResponseWriter::flush()` with Go's framing (chunked once flushed before a `Content-Length`, the header snapshot at the first write), `ResponseWriter::set_read_deadline(Option<Instant>)`, `Request::client_gone() -> impl Future` (Go's `Context().Done()` on disconnect), `Config::max_connections: Option<usize>` (E6: `Some(8192)` for the gate, `None` = today).

- [ ] **Step 1:** Rust tests `http_server_stream_vectors`, `flush_before_length_is_chunked`, `header_snapshot_at_first_write`, `read_deadline_408_path`, `disconnect_signals_handler`, `connection_cap_e6`. Run → FAIL. Implement. PASS. enroll's server vectors unchanged. Commit `gocompat(mcp-gate): streaming responses, read deadlines and disconnects` + resync.

### Task 6: age — X25519 decrypt, armor, bech32, keygen (`keygen --out`, Q5)

**Files:** Create `mcp-gate/src/age/{mod,armor,header,stream,bech32,x25519,keygen}.rs`, `mcp-gate/tests/age.rs`, vectors `oracle/age_decrypt.json`, `oracle/age_identity.json`, `mcp-gate/tests/vectors/cctv/` (the C2SP age testkit as data, with its BSD-3-Clause `LICENSE`), Go generator `mcp-gate/internal/config/oracle_age_test.go` (filippo.io/age v1.4.0: `ParseIdentities`, `armor.NewReader`, `Decrypt`).

**Interfaces:**
- `age::parse_identities(&[u8]) -> Result<Identity, AgeError>` (exactly one X25519 identity, else Go's `not exactly one X25519 identity` text at the call site), `age::decrypt_armored(&Identity, &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>, AgeError>` (the gate flattens errors to "cannot decrypt"), `age::keygen(now: SystemTime) -> Result<KeygenOutput, RngError>` with `KeygenOutput::{text() -> Zeroizing<String>, public() -> String}` (the three lines of the spec), `cli` `keygen --out <path>` (atomic: temp in the same dir, 0600, rename; nothing on stdout; refuses an existing path's symlink).

- [ ] **Step 1:** Oracle: CCTV vectors; armor variants (line lengths, CRLF, whitespace, trailing data); identity files (comments, blank lines, case, several identities, non-X25519 kinds); low-order shares; scrypt stanzas; the 64 KiB bound ± 1 → Go's accept + plaintext sha256, or error class.
- [ ] **Step 2:** Rust tests `age_cctv_vectors`, `age_decrypt_vectors`, `age_identity_vectors`, `keygen_lines_match_go_grep` (the two `scripts/lib/mcpgate.sh` regexes), `keygen_out_atomic_0600`, `identity_never_in_debug`. Run → FAIL. Implement (MG6). PASS. Commit `mcp-gate: age X25519 decrypt and keygen`.

### Task 7: jose and the keyset (M5)

**Files:** Create `mcp-gate/src/jose/{mod,jws,jwk,claims,verify}.rs`, `mcp-gate/src/authz/keyset.rs`, `mcp-gate/tests/jose.rs`, vectors `oracle/jws.json`, `oracle/jwks.json`, `oracle/claims.json`, `oracle/keyset.json`, Go generator `mcp-gate/internal/authz/oracle_jose_test.go` (fixture RSA 1024–16384-bit and P-256 keys generated by the generator from the seed and committed as vectors with their keys).

**Interfaces:**
- `jose::parse_compact(&[u8]) -> Result<Jws, String>` (jose16 headers), `jose::parse_jwks(&[u8]) -> Result<KeySet, String>` (stdlib container, jose16 per key, x5c through `gocompat::x509`), `jose::verify(&Jws, &KeySet) -> Result<Vec<u8>, String>` (RS256 / ES256 only), `jose::claims(&[u8]) -> Result<Claims, String>` (stdlib, the gate's struct plus go-oidc's distributed-claims refusal).
- `keyset::KeySet::{new(url, client, clock), verify(token, now) -> Result<Payload, VerifyError>}` with the 60 s / 5 s throttle, 10 min max age, single flight, replacement on success, keep on failure, 1 MiB / 10 s bounds.

- [ ] **Step 1:** Oracle per the spec's JOSE / JWKS lists (alg forms, `crit`, `b64`, `jwk`, duplicates, base64 trailing bits, claim types, `aud` forms, times, `act`/`pc_imp`, `amr`, signatures incl. high-S and r/s bounds, RSA sizes and exponents, every kty, EC off-curve, x5c match / mismatch, one bad key in a set, private keys) and keyset sequences under an injected clock → verdicts and fetch transcripts.
- [ ] **Step 2:** Rust tests `jws_vectors`, `jwks_vectors`, `claims_vectors`, `rsa_exponent_bound_before_crate`, `keyset_transcripts_match_go` (Review Focus 8), `jwks_refresh_race_one_fetch` (stress: 64 unknown-kid verifies → one fetch). Measure RS256-2048 verify CPU against Go's (`cargo bench`-free: a timed loop in an ignored test, release build, under the lock) and record it in PORTING "Performance"; a > 2× miss goes to the controller (spec fallback needs a ruling). Run → FAIL. Implement. PASS. Commit `mcp-gate: JOSE verify and the JWKS keyset`.

### Task 8: config — the three files, strict shape, credentials, attributes, the store; signin

**Files:** Create `mcp-gate/src/config/{mod,file,shape,validate,creds,attrs,store}.rs`, `mcp-gate/src/signin.rs`, tests `mcp-gate/tests/{config,signin,store}.rs`, shared vectors `mcp-gate/tests/vectors/contract/{mcp-gate.json,mcp-credentials.json}` and `mcp-gate/tests/vectors/signin_vectors.json` (byte copies of `internal/config/testdata/*` and `internal/signin/testdata/signin_vectors.json`; the core CI byte-compare step repoints to them), oracle vectors `oracle/config_file.json`, `oracle/creds_file.json`, `oracle/user_attributes.json`, `oracle/signin_rule.json`, generators in `internal/config/oracle_config_test.go`, `internal/signin/oracle_signin_test.go`.

**Interfaces:**
- `config::parse_gate(&[u8]) -> Result<GateFile, String>`, `config::parse_creds(&[u8], &GateFile, &Identity) -> Result<Creds, String>`, `config::parse_attrs(&[u8]) -> AttrHeaders` (a bad file = none, with `build()`'s stderr line), `Snapshot { off, err: Option<String>, resources, index, creds, attrs, stamp }`, `store::Store::{open(dir, identity) -> Result<Store, String>, current() -> Arc<Snapshot>, run(every)}` (stat by dev/inode/size/mtime ns with `metadata()`, never `symlink_metadata()`), `signin::{Rule::parse, Rule::satisfied(&Methods) -> bool, token_methods(amr, methods) -> Methods, key(methods) -> String}`.

- [ ] **Step 1:** Port every Go test of `internal/config` and `internal/signin` (PORTING names). Oracle per the spec's "Config" list (every key dropped / typed wrong / nulled / case-folded / duplicated, every rule ± 1, `UnmarshalTypeError` texts, the decrypt-only-what-Go-decrypts rule, plaintext refusals).
- [ ] **Step 2:** Rust tests `config_file_vectors`, `creds_file_vectors`, `user_attributes_vectors`, `signin_rule_vectors`, `signin_hub_vectors`, `store_symlink_stamp_follows`, `err_drops_last_good_and_logs_once`, `creds_errors_never_echo_plaintext`. Run → FAIL. Implement. PASS. Commit `mcp-gate: config store, credentials, attributes and sign-in rules`.

### Task 9: authz, meta, canon, confirm digests

**Files:** Create `mcp-gate/src/authz/{mod,target,check,protocol}.rs`, `mcp-gate/src/{meta,canon,confirm}.rs`, tests `mcp-gate/tests/{authz,protocol,meta,canon,confirm}.rs`, vectors `oracle/{target,normalize_host,authz_check,protocol,call_params,canon,confirm_preview}.json` and the shared `mcp-gate/tests/vectors/shared/canon_vectors.json` (MG8), generators in `internal/authz/oracle_authz_test.go`, `internal/canon/oracle_canon_test.go`, `internal/confirm/oracle_confirm_test.go`, `internal/mcpsdk/oracle_sdk_test.go` (`Name`, `InitializeVersion`, `CallParams`).

**Interfaces:**
- `authz::target(&Request) -> Result<Target, ()>`, `authz::normalize_host(&str) -> String`, `authz::check(&Request, &Snapshot, &KeySet, now) -> Decision` where `Decision::{Allowed(Admitted), Refused(Refusal { status, reason: DenyReason, message, www_authenticate: Option<String>, user, client })}`; `Admitted` exposes `user()`, `client()`, `resource()`, `methods()`, `token()` (zeroized) and has no public constructor.
- `authz::check_protocol(headers, body, method) -> Result<ProtoInfo, ProtoRefusal>` with Go's three codes and `%q` messages, plus R5 (`ProtoRefusal::DecoyKey` → 400 `deny:protocol`, its own message pinned under `accepted/`).
- `meta::answer(&Request, &Snapshot) -> Answer`.
- `canon::arguments(&[u8]) -> Result<CanonArgs, CanonError>`; `CanonArgs::{bytes(), sha256_hex()}`, no other constructor.
- `confirm::{args_digest(&CanonArgs) -> String, preview(&CanonArgs) -> Result<String, TooLong>}`.

- [ ] **Step 1:** Port every Go test of `internal/authz`, `internal/meta`, `internal/canon`, `internal/confirm` (digest and preview parts). Oracle per the spec's "canon", "Protocol" and "Policy and names" lists (`Target`, `NormalizeHost`, `Check` over token corpora × snapshots with an injected now, CheckProtocol over headers × bodies × versions, `CallParams` fold corpus).
- [ ] **Step 2:** Rust tests `target_vectors`, `normalize_host_vectors`, `authz_check_vectors`, `www_authenticate_exact`, `protocol_vectors`, `call_params_fold_vectors` and `r5_decoy_keys_refused` (Review Focus 2), `canon_vectors` (RFC 8785 + hostile corpus; `canon(canon(x)) == canon(x)`), `canon_args_single_source` (Review Focus 3, compile-fail doc test), `confirm_preview_vectors`, `admitted_has_no_public_constructor` (compile-fail doc test). Run → FAIL. Implement. PASS. Commit `mcp-gate: authz, protocol checks, metadata, canon and confirmation digests`.

### Task 10: limits, access log, log port

**Files:** Create `mcp-gate/src/limits/{mod,window,rate,inflight}.rs`, `mcp-gate/src/accesslog/{mod,log,read,cursor,wire}.rs`, `mcp-gate/src/logport.rs`, tests `mcp-gate/tests/{limits,accesslog,logport}.rs`, vectors `oracle/{limits_seq,rate_limiter,line_encode,read_pages,log_query}.json` and the shared `mcp-gate/tests/vectors/shared/accesslog_wire.json` (MG8), generators in `internal/limits/oracle_limits_test.go`, `internal/accesslog/oracle_accesslog_test.go`, `oracle_logport_test.go` (package main).

**Interfaces:**
- `limits::{Limits::allow(user, resource, tool_call, now) -> Result<(), RetryAfter>, allow_mint, rate::Limiter (x/time/rate v0.16.0: float tokens, `reserve_n`, `cancel_at`), InFlight::{admit(user, content_length) -> Result<Charge, InFlightRefusal>, Charge::shrink(real)}}` (3× rule, 64 KiB minimum, 6 per person, 512 MiB, 2 s wait).
- `accesslog::{Log::open(dir) -> Result<Log, String>, write(Line), write_low(Line), reserve() -> Result<Reservation, Unloggable>, healthy()}`; `Reservation` is `#[must_use]`, writes or releases on drop; `Line` with the contract's key order, redaction against the snapshot's secrets, 512-byte UTF-8-boundary clips; `read::{read(path, from, cursor, limit) -> Page, parse_cursor, parse_line}`; pruning at 90 days by atomic rewrite; `.gen` tokens.
- `logport::serve(addr, log)`: 4 slots, 30 s clamp, no keep-alive, the three timeouts, 16 KiB headers, one read at a time.

- [ ] **Step 1:** Port every Go test of `internal/limits`, `internal/accesslog` and `logport_test.go`. Oracle per the spec's "Limits" and "Access log" lists.
- [ ] **Step 2:** Rust tests `limits_seq_vectors`, `rate_limiter_vectors`, `inflight_budget_concurrent_admits` (stress), `line_encode_vectors`, `accesslog_wire_shared`, `read_pages_vectors`, `log_query_vectors`, `reserve_refused_when_stuck` (Review Focus 6, test-hooks deadline), `reservation_released_on_every_path`, `fifth_logport_connection_waits`. Run → FAIL. Implement (file I/O on the blocking pool). PASS. Commit `mcp-gate: limits, access log and log port`.

### Task 11: hubapi and singleflight

**Files:** Create `mcp-gate/src/{hubapi,singleflight}.rs`, `mcp-gate/tests/{hubapi,singleflight}.rs`, vector `oracle/hubapi_answers.json` (generator `internal/hubapi/oracle_hubapi_test.go`: every answer body / status / header shape through the Go client's decoders).

**Interfaces:**
- `hubapi::Client::{new(url, secret) -> Result<Client, String>, credentials(req) -> Result<MintOutcome, HubError>, create_confirmation(req), consume(req)}` (strict JSON ≤ 64 KiB, 25 s, no redirect, no proxy; `HubError::Unavailable` for every unlisted case).
- `singleflight::Group<K, V>::do_chan(key, f) -> Receiver<Shared<V>>` (x/sync v0.25.0 `DoChan`: the flight survives its first caller's cancel).

- [ ] **Step 1:** Port every Go test of `internal/hubapi`. Rust tests `hubapi_answer_vectors`, `secret_header_never_logged`, `do_chan_survives_first_cancel`, `do_chan_64_callers_one_call`. Run → FAIL. Implement on Task 4's client. PASS. Commit `mcp-gate: Hub internal API client and singleflight`.

### Task 12: the Portcullis proxy

**Files:** Create `mcp-gate/src/portcullis.rs`, `mcp-gate/tests/portcullis.rs`, vector `oracle/portcullis_proxy.json` (generator `internal/portcullis/oracle_proxy_test.go`: a Go `portcullis.Hub` against a recording raw fake Hub; requests with every header class, answers with every header, unknown lengths past 16 MiB, redirects, `Set-Cookie`, slow streams).

**Interfaces:**
- `portcullis::Hub::{new(url, secret), serve(admitted: &Admitted, req, w, kind) -> ProxyOutcome { upstream_status, decision }, people() -> PeopleClient}` (`people` is wired in Task 18).

- [ ] **Step 1:** Port every Go test of `internal/portcullis` except the `People` client's. Rust tests `portcullis_proxy_vectors`, `request_headers_allowlist`, `answer_headers_allowlist`, `copy_bounded_after_2xx_logged_allow`, `gate_request_header_never_reaches_hub` (M11). Run → FAIL. Implement (streamed through Task 5's flush). PASS. Commit `mcp-gate: the Portcullis resources proxy`.

### Task 13: mcpsdk part 1 — JSON-RPC, protocol types, SSE framing, cursors

**Files:** Create `mcp-gate/src/mcpsdk/{mod,jsonrpc,protocol,sse,cursor}.rs`, tests `mcp-gate/tests/mcpsdk_wire.rs`, vectors `oracle/{jsonrpc_decode,protocol_encode,sse_frames,cursor}.json` (generator `internal/mcpsdk/oracle_sdk_test.go`, calling go-sdk's exported API and, through its encoded output, its unexported framing).

**Interfaces:**
- `jsonrpc::{decode_message(&[u8]) -> Result<Message, JsonRpcError>, encode(&Message) -> Vec<u8>, Id}` (segmentio mode, depth 1000; encode with HTML escaping).
- `protocol::*` (every param and result type the gate touches: initialize, tools / resources / prompts lists and calls, elicitation (form, url), `InputRequired` / `NeedsInput` / `InputRequests` (SEP-2322), `_meta`, notifications), with Go's field order and `omitempty`.
- `sse::{write_event(&mut Vec<u8>, &Event), Parser::{new(max_event: usize), push(&[u8]) -> Vec<Result<Event, SseError>>}}`.
- `cursor::{encode(uid) -> String, decode(&str) -> Result<String, String>}` (gob + padded URL base64; the error echoes the cursor).

- [ ] **Step 1:** Fill PORTING's reachability table for these files. Rust tests `jsonrpc_decode_vectors`, `protocol_encode_vectors`, `sse_frames_vectors`, `cursor_vectors`, `sse_event_cap_is_result_plus_1mib`. Run → FAIL. Implement. PASS. Commit `mcp-gate: go-sdk port — JSON-RPC, protocol types, SSE, cursors`.

### Task 14: mcpsdk part 2 — server, streamable server, RequireBearerToken

**Files:** Create `mcp-gate/src/mcpsdk/{server,features,streamable_server,auth}.rs`, tests `mcp-gate/tests/mcpsdk_server.rs`, vector `oracle/streamable_server.json` (generator: a go-sdk `Server` + `StreamableHTTPHandler` with the gate's options — stateful with `SessionTimeout` 10 min and `MaxRequestBodyBytes` 8 MiB, local-host protection off, and the stateless one — behind `auth.RequireBearerToken` with a fixed verifier, driven by raw HTTP scripts in each of the three versions: initialize, initialized, ping, `server/discover`, `subscriptions/listen`, lists with pagination, a tool call, `ss.Elicit`, the GET stream, DELETE, unknown ids, wrong binding, oversize bodies → status, headers, body or SSE events with ids masked by D3).

**Interfaces:**
- `server::{Server::new(Implementation, ServerOptions), Server::add_tool(Tool, handler) -> Result<(), AddToolError>` (go-sdk's refusals), `add_prompt`, `add_resource`, `remove_*`, `ServerSession::{elicit(params, timeout), id()}`, the receiving middleware chain `Middleware = Arc<dyn Fn(Method, Request, Next) -> BoxFuture<Result>>`, the 10 ms `list_changed` debounce}`.
- `streamable_server::{Handler::new(get_server, HandlerOptions { stateless, session_timeout, max_body, … }), Handler::serve(req, w, token_info)}`; sessions bound to `TokenInfo.user_id`.
- `auth::require_bearer_token(verifier, inner)` (its 401 / 403 answers and headers).

- [ ] **Step 1:** Fill the reachability table. Rust tests `streamable_server_vectors`, `session_bound_to_user_id`, `unknown_session_404`, `stateless_2026_07_28`, `list_changed_debounced_10ms`, `add_tool_refusals_match_go`, `seventeen_initializes_keep_16` (stress), `elicit_times_out_60s` (paused time). Run → FAIL. Implement. PASS. Commit `mcp-gate: go-sdk port — server, streamable HTTP server, bearer auth`.

### Task 15: mcpsdk part 3 — client and streamable client

**Files:** Create `mcp-gate/src/mcpsdk/{client,streamable_client}.rs`, tests `mcp-gate/tests/mcpsdk_client.rs`, vector `oracle/streamable_client.json` (generator: a go-sdk `Client` with the gate's options — capabilities `elicitation.form` + `elicitation.url` only, multi-round-trip off, `ToolListChanged`, the receiving middleware refusing sampling and roots — over `StreamableClientTransport` with `MaxEventSize`, against a recording raw fake server scripting JSON / SSE answers, the GET stream, disconnects for reconnects with `Last-Event-ID`, redirects, malformed frames → the exact request transcript and the client's results / errors).

**Interfaces:**
- `client::{Client::new(Implementation, ClientOptions), Client::connect(transport, version) -> Result<ClientSession, ClientError>, ClientSession::{call_tool, list_tools, list_resources, list_resource_templates, read_resource, list_prompts, get_prompt, close}}`; `ClientOptions { elicitation_handler, on_tool_list_changed, middleware }`.
- `streamable_client::Transport::new(url, http: gocompat::http::client::Client, max_event_size)` (go-sdk's retry count and backoff, DELETE on close).

- [ ] **Step 1:** Fill the reachability table; set `MCP_GATE_SDK_REACH_STRICT=1` in CI (MG5). Rust tests `streamable_client_vectors`, `reconnect_with_last_event_id`, `no_redirect`, `sampling_and_roots_declined_32601`, `delete_on_close`, `max_event_size_enforced`. Run → FAIL. Implement. PASS. `mcp-gate-sdk-reach.sh` strict PASS. Commit `mcp-gate: go-sdk port — client and streamable HTTP client`.

### Task 16: bridge part 1 — policy, gate states, identity, upstream links

**Files:** Create `mcp-gate/src/bridge/{mod,policy,gatestate,identity,upstream}.rs`, tests `mcp-gate/tests/{bridge_policy,bridge_identity,bridge_upstream}.rs`, vectors `oracle/{policy,filter_tools,call_decision,url_elicitation,identity_headers}.json` (generator `internal/bridge/oracle_bridge_test.go`).

**Interfaces:**
- `policy::{valid_tool_name, matches(glob, name, args_method) -> bool, filter_tools(tools, &Policy, annotations) -> Vec<Tool>, call_decision(&Policy, name, &CanonArgs, annotations) -> CallDecision}` (folding through `gocompat::strings`, M26).
- `gatestate::States::{put(kind, user, data, now) -> Result<String, Full>, take(id, user, now) -> Option<State>}` (10 min, single use, 4096 / 16 per person).
- `identity::{compute(&Snapshot, &Admitted-derived key, resource) -> Result<Headers, IdentityError>, Transport::new(resource_url, snapshot_source, minter)}` (re-reads resource and membership per request, the header allowlist, `User-Agent: portcullis-mcp-gate`, empty `Host` override, `Set-Cookie` stripped, 16 MiB bounds, the DELETE-after-leave identity in memory); `Headers` has no public constructor.
- app_token minting: one `singleflight` flight per (resource, user), ≤ 20 s, then the 250 ms file poll; the six mint outcomes with their texts.
- `upstream::Link::{connect(url, transport, version) -> Result<Link, LinkError>, fingerprint()}` with the in-band elicitation routing to the newest in-flight downstream request (60 s).

- [ ] **Step 1:** Port `policy_test.go` and the identity / upstream tests of `internal/bridge` (PORTING names). Rust tests `policy_vectors`, `filter_tools_vectors`, `call_decision_vectors`, `url_elicitation_vectors`, `identity_headers_vectors`, `identity_headers_allowlist_only` (Review Focus 4), `mint_singleflight_survives_first_cancel` (Review Focus 9), `sixty_four_first_calls_one_mint` (stress), `gate_state_single_use_32_retries` (Review Focus 10, stress), `colon_in_basic_user_refused`, `headers_has_no_public_constructor` (compile-fail doc test). Run → FAIL. Implement. PASS. Commit `mcp-gate: bridge policy, gate states, identity and upstream links`.

### Task 17: bridge part 2 — serve, forward, dispatch, callTool, failure, reconcile

**Files:** Create `mcp-gate/src/bridge/{serve,forward,dispatch,call,failure,reconcile}.rs`, tests `mcp-gate/tests/{bridge,bridge_confirm}.rs`, support fakes `mcp-gate/tests/support/{fake_companion,fake_hub,jwks}.rs`.

**Interfaces:**
- `bridge::Bridge::{new(store, hub, limits, log), serve_resource(admitted: Admitted, req, w) -> Vec<Event>, forward(...) (used by the aggregate), reconcile(&Snapshot), run(every)}`; `Event` carries everything the access-log line needs, built from `CanonArgs`.

- [ ] **Step 1:** Port the rest of `internal/bridge`'s tests (`bridge_test.go`, `bridge_3b_test.go`, `bridge_4_test.go`). Rust tests `session_id_of_other_person_404` (Review Focus 1), `sixteen_sessions_per_key_evicts_oldest`, `forwarded_arguments_are_canon_bytes` (Review Focus 3), `leaver_mid_stream_cut` (Review Focus 5), `reconcile_races_in_flight_call` (stress), `dispatch_field_lists_exact`, `confirmation_by_version_and_capability`, `input_rounds_capped`, `upstream_jsonrpc_error_is_allow_side`, `failure_texts_verbatim`, `set_cookie_dropped`. Run → FAIL. Implement. PASS. Commit `mcp-gate: the companions bridge`.

### Task 18: the aggregate

**Files:** Create `mcp-gate/src/aggregate/{mod,serve,names,refresh,route}.rs`, tests `mcp-gate/tests/aggregate.rs`, vector `oracle/tool_names.json` (generator `internal/aggregate/oracle_aggregate_test.go`: `ToolName` and the collision table over seeded names, case folds, the 64-character edge).

**Interfaces:**
- `aggregate::Aggregate::{new(bridge, hub_people, store, limits), serve(admitted: Admitted, req, w) -> Vec<Event>, reconcile(&Snapshot), run(every)}`; `names::{tool_name(instance, tool) -> String, Table::build(entries) -> Table}`; the People client of Task 12 wired here (no elicitation capability).

- [ ] **Step 1:** Port every Go test of `internal/aggregate` and `gate_aggregate_test.go`. Rust tests `tool_names_vectors`, `collisions_drop_both`, `fanout_4_within_30s`, `list_bounds_pages_items_bytes`, `cache_60s_and_expiring`, `list_changed_after_registry_change`, `per_upstream_limits_in_band`, `gob_cursor_from_client`, `leaver_names_pruned_at_once`, `access_lines_multiset_per_request` (D3). Run → FAIL. Implement. PASS. Commit `mcp-gate: the aggregate`.

### Task 19: server, main, startup, supervisors

**Files:** Create `mcp-gate/src/{server,cli,supervise,secret}.rs` (fill), tests `mcp-gate/tests/{gate,gate_confirm,main,stress,secrets}.rs`.

**Interfaces:**
- `cli::run(args, env: &dyn Fn(&str) -> Option<OsString>) -> i32`; `server::start(cfg: Config, hooks: Hooks) -> Result<State, StartError>` in the pinned order (identity, Hub secret, `hubapi::Client::new`, `Store::open`, the access log, `portcullis::Hub::new`, the tasks, then the log-port value, then `listening on` before the bind); `server::serve_with(state, listeners) -> JoinHandle<()>` (used by `diff_fixed.rs`); `server::handle(req, w)` = the pipeline stages 1–11 as one function each; `supervise::spawn(task, f)`.
- R1–R4: an `https://` JWKS / Hub URL, a host name in either listen value, a non-UTF-8 env value (never printed) refuse to start; `MCPGODEBUG` / `GODEBUG` are never read.
- SIGTERM / SIGINT: 10 s graceful shutdown.

- [ ] **Step 1:** Port `gate_test.go`, `gate_confirm_test.go`, `main_test.go`. Rust tests `startup_order_and_texts` (each refusal → stderr, exit 1), `listening_printed_before_bind`, `r1_https_urls_refused`, `r2_listen_hostname_refused`, `r3_non_utf8_env_refused_unprinted`, `r4_godebug_ignored`, `pipeline_order_vectors`, `fallback_decision_table`, `tools_call_unloggable_never_forwarded` (Review Focus 6), `handler_panic_500_e1` (with the reserved slot filled `deny:internal`), `task_panic_restarts`, `poisoned_mutex_503_except_meta`, `healthcheck_follows_redirect_and_prints_4096`, `no_secret_markers_anywhere` (RDSECRET through every path; stderr, access log, answers scanned; the CI grep `eyJ|AGE-SECRET-KEY|_oauth2_proxy`), `worker_threads_capped`. Run → FAIL. Implement. PASS.
- [ ] **Step 2:** PORTING complete: every Go test mapped, `PORTING_STRICT=1 porting-go-tests.sh mcp-gate` green, CI switched to strict. Commit `mcp-gate: the server, startup and supervisors`.

### Task 20: fuzz targets

**Files:** Create `mcp-gate/fuzz/src/harness.rs`, `mcp-gate/fuzz/fuzz_targets/<target>.rs` for the spec's 19 targets, `mcp-gate/fuzz/make_seeds.py`, `mcp-gate/fuzz/seeds/<target>/`, `mcp-gate/tests/fuzz_regressions.rs`; Go differential runner `mcp-gate/oracle_fuzzdiff_test.go` (reads a corpus dir, writes Go's accept / refuse + output bytes) and `.github/ci/mcp-gate-fuzz-diff.sh` for the ⇄ targets. Modify ci.yml (job `mcp-gate-fuzz`: `rust-hardening.sh install-fuzz` + `fuzz mcp-gate 30`, then the differential on the produced corpus while Go exists), `tests/lint_rust_ci.sh`.

- [ ] **Step 1:** Rust tests `fuzz_bins_equal_targets`, `seeds_are_make_seeds_output` (`rust-hardening.sh seeds`), `regressions_replay`. Run → FAIL. Implement. PASS. A differential mismatch on an allow (Go accepts, Rust refuses or other bytes) stops at the controller. Commit `mcp-gate: fuzz targets and the Go differential`.

### Task 21: the Hub side of the shared vectors (Hub PR)

**Files (porelli/portcullis-hub, worktree `/Volumes/workspace/portcullis/worktrees/portcullis-hub/feat-rust-mcp-gate/`, branch `feat/rust-mcp-gate` off its `origin/main`):** byte copies of `canon_vectors.json` and `accesslog_wire.json` under the Hub's `internal/mcpsdk/testdata/` and `internal/aigate/testdata/` (the implementer finds the exact packages that hold `canon.go` and the access-log reader), the Hub tests over them, the comments that said "see mcp-gate" repointed to the Rust paths. Core: `.github/workflows/ci.yml` "Shared mcp-gate vectors match the Hub" compares the five files (MG8).

- [ ] **Step 1:** Hub `go test ./...` PASS; push `git push -u git@github.com:porelli/portcullis-hub.git feat/rust-mcp-gate`, open the Hub PR (draft). Core unit-tests' compare step PASS against it. Commit (core) `ci: compare mcp-gate's shared canon and access-log vectors with the Hub`.

### Task 22: the differential harness (`mcp-gate-diff`) and the performance group

**Files:** Create `tests/mcp_gate_diff/{run.py,net.py,fake_jwks.py,fake_companion.py,fake_hub.py,clients.py,scenarios/*.py,fixtures.py,compare.py,perf.py,test_harness.py}`, `mcp-gate/tests/vectors/accepted/README.md`, `mcp-gate/tests/diff_fixed.rs` (skips while the export is absent), the committed fixtures `tests/mcp_gate_diff/fixtures/` (the age key, the Go-encrypted credentials, the JWT corpora with their keys, from a Go generator `mcp-gate/oracle_fixtures_test.go`; never regenerated). Modify `.github/workflows/ci.yml` (job `mcp-gate-diff`: a matrix by scenario group, each ≤ 10 min, builds `Go.Dockerfile` and `Dockerfile.rust`, runs `run.py --group <g> --seed "$GITHUB_RUN_ID" --report … --export …`; a merge job; artifacts always, never transcripts; `timeout-minutes`).

**Interfaces:**
- Produces: `run.py` exit 0 = proof bar B met. Reports hold no secret values. The export is `{run_id, seed, steps: [{t, input, answer, sse, transcripts: {jwks, hub, companions}, files, stderr}], counts}`.

- [ ] **Step 1:** Fakes and clients per the spec's "Fakes" and "Clients" (raw HTTP with a socket mode; `tests/e2e/mcpclient` for whole flows in every version, token from the corpus).
- [ ] **Step 2:** Scenarios per the spec's list, grouped (pipeline refusals; protocol; companions; confirmations; aggregate; Portcullis proxy; G28 and in-flight; config reloads; log port; start-up; perf).
- [ ] **Step 3:** Comparison per the spec's "What is compared" (SSE as event sequences with the streaming proof, D3 masks, timing classes with bands). Accepted cases come only from `accepted/`; a new deny-side case, or a pinned case turning into an allow, fails. The secret scan runs over both sides' stderr, the access logs, the reports, the export and stdout.
- [ ] **Step 4:** `test_harness.py` with fake binaries: differ on an allow → fail; on a pinned deny case → pass; on an unpinned one → fail; leak a marker → fail.
- [ ] **Step 5:** The `perf` group: the spec's table on the runner in the production container shape; the floor (memory ≤ Go's per row and < 800 MiB in the budget row; CPU ≤ 2× Go's, p99 ≤ 2×; first SSE event ≤ Go's + 5 ms). A miss stops at the controller. Results into PORTING "Performance". `mcp-gate-rust` and `mcp-gate-diff` green. Commit `mcp-gate: differential harness, performance group and replay test`.

### Task 23: cut-over wiring

**Files:**
- Replace `mcp-gate/Dockerfile` with `Dockerfile.rust`'s content and delete `Dockerfile.rust` (`Go.Dockerfile` stays for the harness until Task 26; CI's e2e image builds go back to `mcp-gate/Dockerfile`).
- Modify:
  - `docker-compose.yml` (drop `GOMEMLIMIT`), `charts/portcullis/templates/mcp-gate.yaml` (drop its env entry), `tests/k8s_parity.py` / deltas following;
  - `scripts/lib/kube.sh` `_kube_keygen` for mcp-gate (Q5): an init container runs `mcp-gate keygen --out /k/key` into the memory emptyDir, a pinned `portcullis-pyhelper` container in the same pod idles and serves the read (`exec cat /k/key`, never `kubectl logs`); domains keeps its path; `tests/test_shell_libs.sh` follows;
  - `.github/ci/build-and-test-mcp-gate.sh`: `id -G` → `Groups:` of `/proc/<State.Pid>/status` on the runner; `cat /etc/hosts`, `wget …/certs`, `nslookup` → a pinned curl / busybox container with `--network container:<cid>` (and `docker inspect .HostConfig.ExtraHosts` if the helper doesn't see the pins); `sh -c 'touch /x'` → `.HostConfig.ReadonlyRootfs` plus a `--volumes-from` write attempt;
  - every other hit of `git grep -nE "exec[^|]*mcp-gate" -- .github scripts tests charts` that runs anything but the binary; `tests/test_cli.sh`: nothing but `mcp-gate <subcommand>` is exec'd into the gate;
  - `.github/ci/container-specs/mcp-gate.json` plus a `rust-hardening.sh container … mcp-gate` step in build-and-test;
  - the "one golang builder digest" check keeps domains (and mailctl / mail-fake), `GO_DFS` keeps `mcp-gate/Go.Dockerfile` until Task 26;
  - `charts/portcullis/values.yaml` `memoryPeakMi.mcp-gate` stays until the canary's re-measure (Task 24 step 4);
  - `CLAUDE.md` (the mcp-gate notes and the unit-tests line).
- [ ] **Step 1:** Write the `tests/test_cli.sh`, `tests/test_shell_libs.sh` and `tests/test_rust_container_check.sh` assertions first; run them → FAIL. Implement. Run `bash tests/test_cli.sh`, `bash tests/test_shell_libs.sh`, the runnable parts of `unit-tests-kube-static.sh`, `docker compose … config -q`, shellcheck and actionlint → PASS.
- [ ] **Step 2:** Push. Full CI green: build-and-test, e2e-ai, e2e-podman, e2e-k3s (`mcp_companion`), e2e-ha-k3d run the Rust gate. Rerun only for a known external flake (port 443, rate limits: read the logs, `gh run rerun <id> --failed`). Commit `mcp-gate: cut over to the Rust binary`.

### Task 24: shadow Phase A and the canary (branch `shadow/mcp-gate-rust` only)

**Files (shadow branch only):** `mcp-gate/src/shadow/{mod,mirror,docs,predict,match_log,replay_meta}.rs` behind the `shadow` feature (which compiles out the Hub client, the upstream transports, the access-log writer and minting), the `mcp-gate shadow` subcommand, `mcp-gate/tests/shadow.rs`, `tests/shadow/mcp-gate-canary.sh`. The compose override, the Traefik mirroring file and the commands go into the controller's message to main, never into a branch.

- [ ] **Step 1:** `mcp-gate shadow` per the spec's Phase A: documents on every stamp change compared with Go's outcome (from `docker compose logs -f mcp-gate` piped in); mirrored requests on `:8081` in the gate's netns, answered 204, each predicted line matched to Go's `access.jsonl` (read-only) by (user, client, resource, method, tool, args_sha256) within ± 2 s; the metadata replay to `127.0.0.1:8080`. Output only `SHADOW-DIFF {json}` (the spec's fields, sha256 of values) and `shadow: ` counters; inconclusive classes counted apart.
- [ ] **Step 2:** Tests `shadow_sends_nothing_but_jwks`, `shadow_writes_nothing`, `shadow_diff_line_has_no_secrets`, `prediction_matches_recorded_go_lines` (from Task 22's runs).
- [ ] **Step 3:** The canary script `tests/shadow/mcp-gate-canary.sh`: `./portcullis status` clean (no `mcp_gate.refusing`), a `tests/e2e/mcpclient` run with a test person's token (0600 temp file, never printed): list, call, one confirmation, the aggregate; prints one JSON line.
- [ ] **Step 4:** Push the shadow branch (`git push -u git@github.com:porelli/portcullis.git shadow/mcp-gate-rust`). The controller sends main: (1) the Phase A deploy (compose override with `network_mode: container:mcp-gate`, the read-only mounts of Q4, the Traefik mirroring file for the three MCP routers at 100 % with `maxBodySize` 8 MiB + 1, the log follower), ≈ 1 week; (2) the reading text; (3) the removal; then (4) Phase B (the branch's Rust image as `mcp-gate` for ≥ 3 days, the Go image tag kept locally, rollback `compose up -d mcp-gate`, the canary script daily, the Hub's AI tab, a real AI client session) and the `docker stats` peak for `memoryPeakMi`. The controller waits. Every diff is classified; an allow-side one becomes a fix on `feat/rust-mcp-gate` with a test (or goes to main if Rust would allow), then the shadow branch is rebased and redeployed. The tally goes into PORTING and the PR.

### Task 25: export the last green run (second-to-last commit)

- [ ] **Step 1:** After a clean Phase A tally and canary and green CI on the cut-over head: set `memoryPeakMi.mcp-gate` from the canary and k3d figures (the higher, values.yaml method). Put that run's `mcp-gate-diff` exports at `mcp-gate/tests/vectors/diff_fixed.json.gz` (≤ 25 MiB, D21; the 16 MiB-result scenarios as seed + sha256), set the literals in `diff_fixed.rs` (run id, counts, sha256). `cargo test --locked` PASSES (heavy: the lock). Commit exactly `mcp-gate: export the diff harness's last green run`.

### Task 26: delete the Go code (last commit)

- [ ] **Step 1:** Delete `mcp-gate/*.go`, `go.mod`, `go.sum`, `internal/`, `Go.Dockerfile`, `Go.Dockerfile.dockerignore` (the oracle files with them), `tests/mcp_gate_diff/` (its fixtures and the `diff_fixed.rs` inputs stay under `mcp-gate/tests/`), the `mcp-gate-diff` jobs and the fuzz differential step, the unit-tests Go steps, `mcp-gate-oracle-frame.sh`, `mcp-gate-sdk-reach.sh`, `CALLGRAPH_VERSION`, `GO_DFS` / the Go cache key entries, `/mcp-gate` from the gomod Dependabot entry and Task 0's `ignore` rules (the docker entry keeps `/mcp-gate`; `tests/e2e/mcpclient` keeps its gomod line), the `porting-go-tests.sh mcp-gate` call. PORTING's tables are frozen; `CLAUDE.md` follows.
- [ ] **Step 2:** `git grep -n "mcp-gate/.*\.go\|go test.*mcp-gate\|mcp-gate/go\." -- .github CLAUDE.md` shows nothing; `cargo test --locked` PASSES. Commit exactly `mcp-gate: delete the Go code`. Push. Full CI green on this commit.

### Task 27: docs PR and the core PR

**Files (porelli/portcullis-docs, worktree `/Volumes/workspace/portcullis/worktrees/portcullis-docs/feat-rust-mcp-gate/`, branch `feat/rust-mcp-gate` off its `origin/main`):** contract §15 intro (the Rust service, the hand-ported SDK), `docs/operations/hardening.md` (the mcp-gate row: scratch, no CA bundle, the healthcheck, E6's cap), `docs/operations/testing.md` (`mcp-gate-rust`, `mcp-gate-fuzz`, the vectors, `diff_fixed.rs`, the accepted cases), `docs/operations/ai.md` (`GOMEMLIMIT` gone), `docs/operations/cli.md` if `_kube_keygen`'s change shows there.

- [ ] **Step 1:** Push the docs branch and open its PR. Open the core PR (`gh pr create -R porelli/portcullis`, draft) with the PORTING link, the accepted-case list, R1–R5 with the user's rulings, the shadow tally, the performance table, and the Hub and docs PR links. Tell the main session; do not mark it ready or merge it without the main session's go-ahead (MG9).
