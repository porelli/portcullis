# group-gate in Rust — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `group-gate/group-gate.py` with a Rust binary whose externally visible behaviour is identical, proven by ported tests, Python-generated oracle vectors, a differential harness (pass bar B) and a shadow run, then cut over in one core PR.

**Architecture:** One binary crate in `group-gate/` (modules mirror the Python sections; every public Python function gets a Rust function of the same snake_case name in the matching module). Pure functions are pinned by JSON vectors that a Python script generates by importing `group-gate.py`; the HTTP layer only serialises one `Decision` enum. A stdlib-Python harness runs both gates on one fixture tree and compares every answer and log line.

**Tech Stack:** Rust stable (pinned builder by digest + `rust-toolchain.toml`), tokio, hyper 1 (server + http CRL client), serde/serde_json, regex, x509-parser + ring (or aws-lc-rs) for the leaf signature check, base64, jiff (or time), ipnet, a Prometheus text writer (hand-rolled to keep the exact output). Harness: Python 3 stdlib only.

**Spec:** `docs/superpowers/specs/2026-12-17-group-gate-rust-design.md` (branch `design/group-gate-rust`). Read it first; it wins over this plan.

## Global Constraints

- Behaviour = what `group-gate.py` does today (`POLICY_VERSION = 7`), not its docstring. A code path that looks like a security bug: stop and raise it to the user before porting.
- Anti-goal: no input Python denies may be allowed by Rust. Fail closed everywhere; no start-up/loading more permissive than Python.
- Image name `portcullis-group-gate`, uid:gid 10003:10003 (+ group 10001 via compose), `/data` 10003:10001 0750, read-only root FS, tmpfs /tmp, port 8080, `/healthz`, optional `GATE_LOG_PORT`.
- Build: pinned Rust builder `tag@sha256`, `Cargo.lock` committed, `cargo build --locked --release --target x86_64-unknown-linux-musl` (and aarch64 for the published multi-arch image), static binary in a `scratch` final image.
- Release profile: `overflow-checks = true`, `panic = "unwind"` (catch_unwind must work).
- `[lints.clippy]` deny in non-test code: `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `todo`, `unimplemented`; `[lints.rust] unsafe_code = "forbid"`.
- Log lines verbatim (same text, level words, field order); timestamps may differ only in format the harness normalises.
- No secret (token, cookie, certificate body, CRL bytes) in logs, metrics, diff reports, CI output or shadow logs.
- Metric names unchanged: `group_gate_requests_total`, `group_gate_denials_total`, `group_gate_stepups_total`, `group_gate_policy_load_errors_total`, `group_gate_crl_fetch_failures_total`, `group_gate_opened_log_failures_total` (same labels); one new counter `group_gate_panics_total`.
- No contract, policy-format or Hub change. No page redesign.
- Repo rules: edit with Edit/Write; `rm` only with literal absolute paths, one per call, none in ssh strings; never bare `git stash`; never touch the main checkouts (work in `/Volumes/workspace/portcullis/wt-gate-rs`, branch `feat/group-gate-rust` off `origin/main`); secrets never on argv.
- Pass bar (option B) exactly as the spec's "Proof of equality" §2.

## Rulings (planner's calls; ledger them, cost if wrong in brackets)

- R1 The design doc's counts are stale: the Python suite has **247** tests (`tests/test_group_gate.py`, 22 classes). All 247 are mapped. [none]
- R2 The healthcheck runs `python3` (`docker-compose.yml:1005`, chart `group-gate.yaml:15`); a `scratch` image has no shell, so the binary gets `group-gate healthcheck` (GET `http://127.0.0.1:8080/healthz`, 3 s, exit 0 on 200 else 1) and compose uses `test: ["CMD", "/usr/local/bin/group-gate", "healthcheck"]`; the chart follows (k8s_parity K17). This is the only compose/chart change besides the image. [a probe wording change]
- R3 `.github/ci/build-and-test-mail-service.sh:282` runs `smtp.py` in the group-gate image → the pyhelper image. [one CI line]
- R4 Oracle vectors: `tests/gate_diff/oracle.py` imports `group-gate.py` (same loader as `tests/test_group_gate.py`) and writes `group-gate/tests/vectors/*.json`; Rust tests read them; CI runs `oracle.py --check` while the Python gate exists. After the follow-up deletion the vectors stay as fixed expectations. [none]
- R5 The harness is a stdlib Python driver (no hypothesis: not in hashed deps); generated cases use `random.Random(seed)`, seed = `GATE_DIFF_SEED` (CI: the run id), printed; 5000 generated requests per run cap, budget ≤ 5 min.
- R6 HTTP server limits stricter than Python's `ThreadingHTTPServer` (which has none): 1024 concurrent connections, 10 s header read timeout, 64 KiB header block, 100 headers, HTTP/1.1 only, any body → ignored and not read past 0 bytes. The harness never compares connection-level behaviour. [a client far past these limits gets a closed connection instead of a slow answer]
- R7 Response headers compared by the harness: all except `Date`, `Server`, `Connection`, `Keep-Alive`. Rust sends no `Server` header.
- R8 A panic in decision code → `catch_unwind` → 500, body `internal error\n`, `text/plain; charset=utf-8`, `group_gate_panics_total` +1, one log line `ERROR: request handler panicked (<endpoint>)` — never the panic message (it may hold input). Python's equivalent (exception → connection closed) is in the accepted class.
- R9 CRL URLs: only `http://` is supported (compose and chart use `http://vault:8200/...`); any other scheme refuses to start with `ERROR: GATE_CRL_URLS: only http:// URLs are supported`. Recorded in the PR as a start-up difference (stricter). [an https CRL config, which no install has, stops starting]
- R10 One feature branch `feat/group-gate-rust`, one PR. The shadow build lives on `shadow/group-gate-rust` = feature branch + one commit, never merged.
- R11 Binary path `/usr/local/bin/group-gate`; no args = serve; subcommands `healthcheck`, `policy-version`, `policy-check <file>`; unknown subcommand → exit 2 with usage on stderr.
- R12 `policy-check <file>` prints exactly what `status.sh:581`'s snippet prints: the JSON `version` value as Python would `print()` it (an int → `7`, a string → the string, missing key → `None`), `missing` for a missing file, `unreadable` for any other error.
- R13 The Python gate moves to `tests/gate_diff/python/` (`group-gate.py` + `requirements.txt`) in the cut-over task; `tests/test_group_gate.py` keeps running against it (it guards the oracle) until the follow-up PR deletes both.

## Review Focus

1. Host header with trailing dot / port / mixed case / IDN-looking labels on an app host → same deny/allow as Python (Task 3 `hosts_vectors` + Task 15 generators).
2. Overlong or duplicated identity headers (`X-Auth-Request-Preferred-Username` twice, 8 KiB value, non-UTF-8 bytes) → deny, never allow with the first copy (Task 11 test `duplicate_username_header_denies`, Task 15 generator `dup_headers`).
3. Policy file replaced mid-request / partially written (truncated JSON) → `PolicyUnavailable` deny, metric +1, next good file recovers (Task 5 `truncated_policy_denies_then_recovers`).
4. CRL server slow or returning 1 GB → fetch times out at 5 s / caps body at 16 MiB, certificates stop counting after the 1 h staleness rule, requests keep being answered (Task 9 `crl_body_cap` + `crl_slow_server_does_not_block_requests`).
5. Opened-log disk full / dir unwritable → request still answered as Python answers it, `group_gate_opened_log_failures_total` +1, no hang (Task 12 `unwritable_dir_counts_failure_without_blocking`).

---

### Task 1: Crate, toolchain, lints, image build, CI job

**Files:**
- Create: `group-gate/Cargo.toml`, `group-gate/Cargo.lock`, `group-gate/rust-toolchain.toml`, `group-gate/src/main.rs`, `group-gate/src/lib.rs`, `group-gate/Dockerfile.rust`, `group-gate/PORTING.md`, `group-gate/.dockerignore`
- Modify: `.github/workflows/ci.yml` (new job `gate-rust`, add to `jobs-input`'s known names), `.github/dependabot.yml` (cargo `/group-gate`)

**Interfaces:**
- Produces: library crate `group_gate` (modules added by later tasks), binary `group-gate`; `PORTING.md` table header `| Python | Rust | Tests |` that every later task appends to.

- [ ] Step 1: `cargo new --lib` layout with `[[bin]] name = "group-gate"`, the Global Constraints' profile and lints; `main.rs` parses R11's subcommands (all but usage return exit 2 "not yet implemented" until their task).
- [ ] Step 2: test `cli_unknown_subcommand_exits_2` (`assert_cmd`-style via `std::process::Command` on `env!("CARGO_BIN_EXE_group-gate")`): `frob` → exit 2, stderr contains `usage: group-gate`.
- [ ] Step 3: `Dockerfile.rust`: builder `docker.io/library/rust:<current stable>-alpine<ver>@sha256:<index digest>` (look the digest up from the registry), `cargo build --locked --release`; final `FROM scratch`, `COPY --from=build --chown=10003:10001 --chmod=0750` an empty dir to `/data`, binary to `/usr/local/bin/group-gate`, `USER 10003:10003`, `EXPOSE 8080`, `CMD ["/usr/local/bin/group-gate"]`. Build it with both `docker build` and `podman build` locally on the builder (datablind) — both must succeed.
- [ ] Step 4: CI job `gate-rust` (builder-switchable `runs-on` shape from CLAUDE.md, setup cache guarded): `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, the image build. Run `actionlint`.
- [ ] Step 5: commit `group-gate: rust crate scaffold, lints, image, CI job`.

### Task 2: config — env, start-up refusals

**Files:** Create `group-gate/src/config.rs`, `group-gate/tests/config.rs`, vectors `group-gate/tests/vectors/startup.json` (via Task 2's part of `tests/gate_diff/oracle.py`; create the oracle script here with a `startup` generator).

**Interfaces:**
- Produces: `pub struct Config { … every GATE_* + PORTCULLIS_DOMAIN … }`; `pub fn Config::from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, StartupProblem>`; `pub struct StartupProblem(pub String)` whose `.0` is Python `startup_problem()`'s exact message.

- [ ] Step 1: oracle generator `startup`: for each env case (old `GATE_CRL_URL`/`GATE_DELTA_CRL_URL` set, missing/invalid `PORTCULLIS_DOMAIN`, malformed `GATE_LOG_PORT`, bad `GATE_VPN_MODE` / `GATE_VPN_PUBLIC_ENROL`, malformed CIDRs in `GATE_CORE_SUBNETS`, plus every case in `GateTest`/`LogPortTest`/`VpnTest` that exercises start-up) record `startup_problem()`'s return (None or text) and the parsed values Python derives.
- [ ] Step 2: Rust test `startup_matches_oracle` iterates the vectors: same None/message, same parsed values; plus R9's https case expecting the R9 message.
- [ ] Step 3: implement; port every module-level `os.environ` read (lines ~200–345) with the same defaults.
- [ ] Step 4: `cargo test --test config` PASS; append PORTING rows; commit.

### Task 3: hosts and map.conf

**Files:** Create `group-gate/src/hosts.rs`, `group-gate/tests/hosts.rs`, vectors `hosts.json`.

**Interfaces:**
- Produces: `valid_hostname(&str) -> bool`, `normalize_host(&str) -> Option<String>`, `core_hosts(domain) -> BTreeSet<String>`, `gated_core_hosts(domain)`, `load_static_map(path, env_map: Option<&str>) -> Result<BTreeMap<String,String>, PolicyError>`, `build_group_map(...)`, `pub const ANY_SIGNED_IN: &str` (Python's `*` constant), `RESERVED_GROUP`, `DENY_USERS`.

- [ ] Step 1: oracle `hosts`: `valid_hostname` / `normalize_host` over a fixed corpus (≥ 300 strings: ports, trailing dots, `\n` suffix, uppercase, 253/254 chars, wildcards, IPs, unicode) and `load_static_map` over `group-gate/group-gate-map.conf` + malformed variants.
- [ ] Step 2: Rust test `hosts_vectors`; port `PolicyHostsTest`'s host-only cases.
- [ ] Step 3: implement with `regex` anchored as `^…$` on the whole input and an explicit check that the input has no `\n` (Python uses `fullmatch`).
- [ ] Step 4: PASS; PORTING rows; commit.

### Task 4: sign-in methods and compiled rules

**Files:** Create `group-gate/src/rules.rs`, `group-gate/tests/rules.rs`, vectors `rules.json`.

**Interfaces:**
- Produces: `enum Method { Password, Totp, PasskeySynced, BrowserCert, PasskeyDevice, SecurityKey, YubikeyCert }` (canonical order, `fn id(&self) -> &'static str`, `fn from_amr(&str) -> Option<Method>`, `fn strength_tenths`); `struct MethodSet(u8)`; `enum Rule { Method(Method), Any(Vec<Rule>), All(Vec<Rule>) }`; `validate_rule(&serde_json::Value) -> Result<Rule, String>` (Python's exact message strings, limits `RULE_MAX_DEPTH=4`, `RULE_MAX_ITEMS=8`, `RULE_MAX_LEAVES=48`, the totp-alone refusal); `rule_satisfied(&Rule, MethodSet) -> bool`; `alternatives(&Rule) -> Vec<MethodSet>`; `session_methods(amr: &[String]) -> MethodSet`; `held_cert_methods(...)`; `choose_stepup(...)` (same signature shape as Python, returning `Option<String>` pc_method); `pub const STEPUP_METHODS: &[&str]`.

- [ ] Step 1: oracle `rules`: every rule from `SigninV6Test`, `SigninPart2Test`, `tests/signin_vectors.json`, plus 2000 generated rule trees (seeded, depth ≤ 5, items ≤ 9, valid and invalid) × 20 method sets → `validate_rule` result/message, `rule_satisfied`, `alternatives`, `choose_stepup`.
- [ ] Step 2: Rust tests `rules_vectors`, `signin_vectors_json` (reads `tests/signin_vectors.json` directly), and `stepup_methods_match_oauth2_proxy_allowlist` (reads `../oauth2-proxy/alpha.yaml`, dev-dependency a maintained YAML crate, asserts `loginURLParameters` allow list == `STEPUP_METHODS` — the check moved from `tests/test_group_gate.py`).
- [ ] Step 3: implement; JSON number/bool/string type checks exactly as Python's `isinstance` checks (note `bool` is not an int in the rule checks only if Python makes it so — follow the code).
- [ ] Step 4: PASS; PORTING rows; commit.

### Task 5: policy document, portal apps, expiring, host kinds

**Files:** Create `group-gate/src/policy.rs`, `group-gate/tests/policy.rs`, vectors `policy.json`.

**Interfaces:**
- Consumes: Task 3 hosts, Task 4 rules.
- Produces: `pub const POLICY_VERSION: u32 = 7`; `pub struct Policy` (constructible only through `validate_policy_doc`); `pub enum PolicyState { Ready(Arc<Policy>), Unavailable(&'static str /* log reason */) }`; `validate_policy_doc(&serde_json::Value, ...) -> Result<Policy, String>`; `load_policy_file(path, now) -> PolicyState` (with mtime/size cache like Python's reload logic); `extra_domains(&Policy)`, `host_kind(...)`, `expiring_entries`, `expired_groups`, `load_portal_apps`, `rule_for_host`.

- [ ] Step 1: oracle `policy`: every policy doc in `PolicyHostsTest`, `PolicyExpiringTest`, `SigninV6Test`, `BrandingTest` + 500 seeded mutations of a full v7 doc (drop a required key, add an unknown key, wrong types, version 6/8/"7"/missing) → accept/refuse + message + derived maps.
- [ ] Step 2: Rust tests `policy_vectors`, `truncated_policy_denies_then_recovers` (write half a valid file → `Unavailable`, counter +1 via the metrics hook from Task 13 — stub a counter trait here; write the full file → `Ready`).
- [ ] Step 3: implement; the request path may only reach an allow with `&Policy` from `PolicyState::Ready`.
- [ ] Step 4: PASS; PORTING rows; commit.

### Task 6: paths

**Files:** Create `group-gate/src/paths.rs`, tests, vectors `paths.json`.

**Interfaces:**
- Produces: `normalize_path_candidates(raw: &str) -> Result<Vec<String>, PathError>`, `signin_path(&str) -> bool`, `path_rules_for(...)`, `required_path_groups(...)`, `PathError` with Python's messages.

- [ ] Step 1: oracle `paths`: `PathGroupsTest` + `PathFragmentTest` inputs + 5000 seeded paths built from an alphabet of `/ . .. %2e %2E %2f %2F %5c \ ; ? # %00 %25 // unicode` → candidates or error, and required groups for a fixed policy.
- [ ] Step 2: Rust test `paths_vectors`; port the two classes' path-only cases.
- [ ] Step 3: implement percent-decoding byte-exactly as Python's `urllib.parse.unquote` does (invalid sequences kept literally, UTF-8 errors replaced per Python's `errors='replace'` — check the call site's arguments and match them).
- [ ] Step 4: PASS; PORTING; commit.

### Task 7: public guard

**Files:** Create `group-gate/src/public_guard.rs`, tests, vectors `public_guard.json`.

**Interfaces:**
- Produces: `PublicConfig`, `public_config_for(...)`, `php_var_name(&str) -> String`, `credential_problem(...) -> Option<CredentialError>`, `public_path_allowed(...)`, `public_guard_check(...)`, `log_uri(&str) -> String`.

- [ ] Step 1: oracle `public_guard`: `PhpVarNameTest`, `PublicGuardTest` inputs + seeded query strings/headers/cookies with credential-looking names in every PHP-mangled spelling → each function's output.
- [ ] Step 2: Rust test `public_guard_vectors`; `log_uri_never_contains_query_values` (property over the vectors: no input query value of ≥ 4 chars appears in the output).
- [ ] Step 3: implement; PASS; PORTING; commit.

### Task 8: user attributes, VPN document, impersonation

**Files:** Create `group-gate/src/attributes.rs`, `group-gate/src/vpn.rs`, `group-gate/src/impersonation.rs`, tests, vectors `attributes.json`, `vpn.json`, `impersonation.json`.

**Interfaces:**
- Produces: `parse_user_attributes(...)`, `user_attribute_headers(...) -> Vec<(String,String)>`, `attr_encode`; `parse_vpn_doc(...)`, `vpn_doc_valid`, `load_vpn_file`, `vpn_device`, `client_address`, `core_class`, `vpn_mode_from_env`, `vpn_binding`, `vpn_check`; `parse_impersonation_doc`, `load_impersonation_file`, `live_impersonation`, `impersonation_claims`, `valid_username`, `valid_reason`. Every function that reads the clock takes `now: f64` (unix seconds) as a parameter.

- [ ] Step 1: oracle generators for all three (from `VpnTest`, `ImpersonationTest`, `SettingsTest`-style attribute docs in `GateTest`, and `tests/vpn_json_vectors.json`), with `now` fixed in each vector.
- [ ] Step 2: Rust tests `attributes_vectors`, `vpn_vectors`, `vpn_json_vectors_shared` (reads `tests/vpn_json_vectors.json`), `impersonation_vectors`.
- [ ] Step 3: implement (`VPN_MAX_STALE_SPAN = 1800.0`, `VPN_MAX_VALID_AHEAD = 3900`, `VPN_MAX_CLOCK_SKEW = 120`; floats compared exactly as Python does); PASS; PORTING; commit.

### Task 9: certificates, revocation, CRLs

**Files:** Create `group-gate/src/certs.rs`, `group-gate/src/crl.rs`, tests, vectors `certs.json`; test fixtures generated by the oracle into `group-gate/tests/fixtures/pki/` (CA, intermediates, leaves good/expired/wrong-CA/revoked, CRLs full+delta) using the `cryptography` package from the Python venv.

**Interfaces:**
- Produces: `forwarded_leaf(headers) -> Option<Leaf>`, `leaf_cert_cn`, `leaf_method(...) -> Option<Method>`, `cert_method`, `leaf_user`, `bound_cert_method`, `ca_certificate`, `parse_hex_serial`, `format_serial`, `load_revoked_file`, `parse_crl(bytes) -> Result<CrlInfo, RevocationError>` (signature NOT verified — spec ruling), `CrlSource`, `CrlCache { fn revoked_serials(&self, now) -> Option<&BTreeSet<BigSerial>>; fn ready(&self) -> bool }`, `crl_coverage_problems`, `warn_crl_coverage`.

- [ ] Step 1: oracle `certs`: for every fixture leaf × header encoding (`pem: true` URL-escaped PEM, garbage, two certs, wrong CA, CN ≠ user, expired, not yet valid) → each function's output; CRL parse results incl. a delta.
- [ ] Step 2: Rust tests `certs_vectors`, port `RevocationUnitTest`, `MtlsBindingTest`, `DeltaCrlTest`, `ReadyCrl` cases; `crl_body_cap` (a test HTTP server streaming 1 GB → fetch fails ≤ 5 s, `group_gate_crl_fetch_failures_total` +1, previous list kept); `crl_slow_server_does_not_block_requests` (fetch running on its own task; a decision call meanwhile returns within 50 ms).
- [ ] Step 3: implement: hyper http client, 5 s timeout, 16 MiB body cap; the leaf-against-CA check verifies the signature with ring/aws-lc-rs over the same algorithms Python's `cryptography` accepts for these CAs (EC P-256/384, RSA ≥ 2048 PKCS#1 v1.5 and PSS — enumerate from the code, refuse others).
- [ ] Step 4: PASS; PORTING; commit.

### Task 10: session, identity headers, step-up URLs

**Files:** Create `group-gate/src/session.rs`, tests, vectors `session.json`.

**Interfaces:**
- Produces: `decode_jwt_payload(&str) -> Option<serde_json::Map>` (no signature check, exactly Python's PyJWT `verify_signature: False` acceptance — enumerate what PyJWT rejects even then: segment count, base64 padding rules, non-object payload, header `alg` handling — and match it), `session_username(...)`, `identity_headers(...) -> Vec<(String,String)>`, `return_path(...)`, `stepup_url(...)`, `signin_page_url`, `sign_out_url`, `signed_out_url`, `signout_origins`, `signout_refusal`, `log_session_id`.

- [ ] Step 1: oracle `session`: `JwtClaimsTest` tokens + 2000 seeded malformed tokens (bad padding, extra segments, JSON arrays, huge exp, non-string amr) → decode result; `return_path` / `stepup_url` over `SigninPart2Test` + seeded rd paths (`//`, `\`, `%5c`, > 2048 bytes).
- [ ] Step 2: Rust tests `session_vectors`, `jwt_payload_secret_never_logged` (decode errors carry no token text).
- [ ] Step 3: implement; PASS; PORTING; commit.

### Task 11: pages

**Files:** Create `group-gate/src/pages.rs`, `group-gate/src/pages/*.html` (if templates are kept as include_str!), tests, vectors `pages.json` (rendered bytes + their CSP hashes).

**Interfaces:**
- Produces: `render_portal`, `render_site_bar`, `render_stepup_page`, `render_certificate_page`, `render_needs_page`, `render_ended_page`, `render_signout_page`, `render_signin_unavailable_page`, `render_signed_out_page`, `render_vpn_page`, `render_banner`, `signout_form`, `_methods_html`, `app_name`, `_svg_url` — each `-> String`, byte-identical to Python's for the same inputs.

- [ ] Step 1: oracle `pages`: every page for every input combination used in `BrandingTest`, `SignOutTest`, `SigninPart2Test`, `ImpersonationTest`, `VpnTest`, plus HTML-hostile inputs (`<script>`, quotes, `&`, RTL, emoji, 4 KiB names) → bytes (base64 in JSON).
- [ ] Step 2: Rust test `pages_byte_identical` (assert_eq on bytes, print a diff of the first differing 200 bytes); `pages_escape_hostile_input`.
- [ ] Step 3: implement escaping exactly as Python's `html.escape(s, quote=True)` (`& < > " '` → `&amp; &lt; &gt; &quot; &#x27;`); PASS; PORTING; commit.

### Task 12: opened log and the log port

**Files:** Create `group-gate/src/opened_log.rs`, `group-gate/src/log_server.rs`, tests.

**Interfaces:**
- Produces: `OpenedLog::start(dir, gid, prune_days, metrics) -> OpenedLog`, `fn record(&self, entry: OpenedEntry)` (non-blocking, bounded queue; dedup per (session, host) per day as Python), `fn flush(&self, timeout: Duration) -> bool`; `LogServer::serve(addr, dir)` with `parse_rfc3339`, `encode_cursor`, `decode_cursor`, `log_query`, `CursorExpired` → same HTTP answers as `LogHandler`.

- [ ] Step 1: port `LogPortTest` and the opened-log cases of `GateTest` (file names `YYYY-MM-DD.jsonl`, dir 2770 group 10001, files 0640, JSON field order, pruning, cursor round-trip, expired cursor answer).
- [ ] Step 2: `unwritable_dir_counts_failure_without_blocking` (dir mode 0500 → `record` returns at once, counter +1 within 1 s, `flush(5s)` returns).
- [ ] Step 3: implement on a dedicated std thread with a bounded channel; PASS; PORTING; commit.

### Task 13: metrics

**Files:** Create `group-gate/src/metrics.rs`, tests.

**Interfaces:**
- Produces: `Metrics` with the six existing counters + `group_gate_panics_total`; `fn render(&self) -> String` byte-identical to Python's `/metrics` text for the same counts (label order, HELP/TYPE lines, sort order).

- [ ] Step 1: port `MetricsTest`; add `metrics_text_matches_python` from an oracle vector (Python `Metrics` with scripted increments → text).
- [ ] Step 2: implement with atomics; PASS; PORTING; commit.

### Task 14: server, endpoints, Decision, subcommands

**Files:** Create `group-gate/src/decision.rs`, `group-gate/src/handler.rs`, `group-gate/src/server.rs`; modify `group-gate/src/main.rs`; tests `group-gate/tests/handler.rs`.

**Interfaces:**
- Consumes: everything above.
- Produces: `enum Decision { Allow { headers: Vec<(String,String)> }, Deny { status: u16, headers: Vec<(String,String)>, body: String }, Redirect { status: u16, location: String, headers, body }, Plain { status, content_type, body } /* healthz, metrics */ }`; `fn decide(req: &GateRequest, st: &State, now: f64) -> Decision` — one function per Python `Handler` method (`_portal`, `_public_guard`, `_signin_check`, `_vpn_gate`, `_signout_guard`, `_vpn_required_page`, …) with the same names; routing exactly as `do_GET` lines ~4349–4400; `GateRequest { method, path, headers: Vec<(String, Vec<u8>)> }` keeps duplicate headers and raw bytes.

- [ ] Step 1: port every remaining `GateTest`, `RevocationGateTest`, `SigninV6Test`, `SigninPart2Test`, `ImpersonationTest`, `BrandingTest`, `SignOutTest`, `VpnTest` request-level case as `decide()` tests; add `duplicate_username_header_denies` (two `X-Auth-Request-Preferred-Username` values → whatever Python does with `self.headers.get` — check: it returns the first; if Python allows with the first copy, raise to the user before porting, per Global Constraints) and `non_utf8_username_denies`.
- [ ] Step 2: `panic_becomes_500` (a test-only feature flag `panic-probe` makes one endpoint panic → R8's answer, counter +1, server still answers the next request).
- [ ] Step 3: implement `server.rs` with R6's limits; `catch_unwind(AssertUnwindSafe(|| decide(..)))`; the opened-log record and metrics after the decision exactly where Python does them.
- [ ] Step 4: subcommands R11/R12 + tests `cli_policy_version_prints_7`, `cli_policy_check_{int,string,missing_key,missing_file,garbage}`, `cli_healthcheck_{ok,down}`.
- [ ] Step 5: `cargo test` all PASS; clippy clean; PORTING complete (every Python function and all 247 tests mapped — CI step `PORTING.md` check: a script lists `def test_` names and fails on any not in the table); commit.

### Task 15: differential harness

**Files:** Create `tests/gate_diff/run.py`, `tests/gate_diff/fixtures.py`, `tests/gate_diff/scenarios.py`, `tests/gate_diff/generators.py`, `tests/gate_diff/accepted/README.md`, `tests/gate_diff/test_harness.py` (self-test); modify `.github/workflows/ci.yml` (job `gate-diff`, needs the `gate-rust` binary artifact + the gg venv).

**Interfaces:**
- Consumes: the Rust binary (path in `GATE_RUST_BIN`), the Python gate (`GATE_PY` path, venv interpreter `GATE_PY_INTERP`).
- Produces: exit 0 = pass bar met; report `gate-diff-report.json` (no request bodies, header values hashed sha256) uploaded as an artifact.

- [ ] Step 1: `fixtures.py` builds one temp tree (map.conf, v7 policy, attributes, vpn.json, impersonation.json, CA files, revoked file, a stdlib HTTP server serving the CRLs, opened dir) with every timestamp relative to `now` and ≥ 60 s from any boundary.
- [ ] Step 2: `run.py` starts both gates on free ports with the same env, waits for `/healthz`, sends each request sequentially to both (raw `http.client`, duplicate headers preserved), compares status / R7 headers / body bytes / the log lines emitted for that request (timestamps normalised; background lines compared as a set at the end) / `/metrics` at the end.
- [ ] Step 3: classify each difference per the pass bar: allow-side → fail; deny-side → look up `accepted/<sha256 of canonical request>.json` (`{request_summary, python:{status, body_sha256}, rust:{status, body_sha256}, reason}`): present and equal → pass; absent → fail and write the candidate file to the report dir for a human to review.
- [ ] Step 4: secret scan: every token/cookie/cert in fixtures and generators embeds `GDSECRET<n>`; fail if the string appears in either gate's logs, `/metrics`, or the report.
- [ ] Step 5: `scenarios.py` = all 247 Python tests' request-level cases as HTTP requests + `tests/signin_vectors.json`; `generators.py` = R5 generators: hosts, paths, tokens/amr mixes, cert headers, credential headers/cookies/queries, `dup_headers`, and seeded mutated policy/attributes/vpn docs (each restarts both gates on the mutated file and compares load outcome + one request).
- [ ] Step 6: `test_harness.py`: feeding a deliberately different fake "Rust" (a tiny stdlib server) makes `run.py` fail on an allow-side difference, pass on a recorded accepted case, fail on an unrecorded one, fail on a planted secret in its log.
- [ ] Step 7: CI job `gate-diff` green; commit.

### Task 16: pyhelper image and moving the Python helpers

**Files:** Create `pyhelper/Dockerfile`; modify `docker-compose.yml` (service `pyhelper`: `build: ./pyhelper`, image `portcullis-pyhelper`, `profiles: [tools]`, `network_mode: none`, read-only, `cap_drop: ALL`, no-new-privileges, mem/pids limits like dns-tool), `scripts/lib/backup.sh` (`_py_image` → pyhelper), `scripts/lib/kube.sh:1970`, `scripts/lib/ha.sh:379,413`, `scripts/lib/lldap_convert.sh:316` (`_kube_image_of pyhelper`), `.github/ci/build-and-test-mail-service.sh:282` (R3), `scripts/gen-images-yaml.py` (CORE_BUILT), `charts/portcullis/images.yaml`/`images.json` (regenerated), `.github/workflows/images.yml` (build + publish), `docker-compose.podman-selinux.yml` only if a bind is added (none expected), chart/parity deltas following dns-tool's precedent, `tests/test_cli.sh` (`CORE_SERVICE_NAMES`).

**Interfaces:**
- Produces: image `portcullis-pyhelper` (FROM the gate's current pinned `python:3.15.2-alpine3.24@sha256:0f95…46dd`, no pip packages, no `/data` or `/vol` in the image, no ENTRYPOINT, CMD `["python3"]`).

- [ ] Step 1: tests first: `tests/test_cli.sh` / `tests/test_shell_libs.sh` assertions that `_py_image` names the pyhelper service and that no script runs `python3` in the group-gate image (`git grep` check in test_cli.sh: no `group-gate` image/pod next to `python3 -c`).
- [ ] Step 2: implement the moves; run `bash tests/test_cli.sh`, `bash tests/test_shell_libs.sh`, shellcheck, `docker compose … config -q` with a generated .env, the kube static checks (`.github/ci/unit-tests-kube-static.sh`).
- [ ] Step 3: commit `pyhelper: python helpers leave the group-gate image`.

### Task 17: cut-over wiring

**Files:** Move `group-gate/group-gate.py` + `group-gate/requirements.txt` → `tests/gate_diff/python/` (R13; update `tests/test_group_gate.py`'s loader path, CI unit-tests venv path, `tests/gate_diff/oracle.py` path); replace `group-gate/Dockerfile` with `Dockerfile.rust`'s content; modify `docker-compose.yml:1005` (R2), `charts/portcullis/templates/group-gate.yaml:15` (R2), `scripts/lib/status.sh:578-588` (`want` from `rt_exec group-gate -- /usr/local/bin/group-gate policy-version`, `got` from `… policy-check /hub-data/group-gate-policy.json`), `.github/dependabot.yml` (drop pip `/group-gate`, keep cargo; add pip `/tests/gate_diff/python` until the follow-up), ci.yml e2e-signin's `cryptography` install → `tests/e2e/requirements-signin.txt` (hashed, `--only-binary=:all:`, cryptography + cffi + pycparser pins copied from the old requirements), the requirements-pin check at ci.yml:535 → the new paths, every ci.yml `tags: portcullis-group-gate` buildx step (now the Rust Dockerfile; add Rust build cache keyed on Cargo.lock, push-only saves), `CLAUDE.md` (unit-tests line: `cd group-gate && cargo test --locked`; the backup helpers' image; the harness).

- [ ] Step 1: tests first: `tests/test_cli.sh` checks for the new healthcheck array and `policy-version`/`policy-check` calls in status.sh; `tests/k8s_parity.py` passes with the new probe.
- [ ] Step 2: implement; run all local suites from CLAUDE.md's unit-test list that touch these files; push; full CI green on the branch (all e2e jobs: they exercise the Rust gate end to end); re-run only external-fault failures (ghcr rate limits, port-443 runner fault).
- [ ] Step 3: commit `group-gate: cut over to the Rust gate`.

### Task 18: shadow run on the test server (branch `shadow/group-gate-rust`, never merged)

**Files (shadow branch only):** `group-gate/src/shadow.rs`; `docker-compose.shadow.yml` (on the test server only, not committed to the feature branch): service `group-gate-py` (the Python image built from `tests/gate_diff/python/`, same env/volumes/networks as group-gate, no Traefik labels), `group-gate` gets `GATE_SHADOW_UPSTREAM=http://group-gate-py:8080`.

- [ ] Step 1: shadow mode: compute Rust's `Decision`, forward the identical request (raw headers) to the upstream, return the upstream's answer byte for byte, emit one stderr line `SHADOW-DIFF {json}` per difference with only endpoint, host, `log_uri(path)`, both statuses, differing header names, sha256 of differing values and bodies; Rust writes no opened log in shadow mode. Test `shadow_returns_upstream_answer` and `shadow_diff_line_has_no_secrets` (planted `GDSECRET`).
- [ ] Step 2: deploy on the test server (ssh as in the memory notes; ACME_STAGING=true stays; never touch LLDAP `admin`), confirm both healthy, sign in through two apps and people.<d>.
- [ ] Step 3: daily for ~7 days: `docker compose logs group-gate | grep -c SHADOW-DIFF`, classify each line against the pass bar; an allow-side diff stops the run and becomes a Rust fix on the feature branch (re-deploy the shadow branch rebased on it).
- [ ] Step 4: tear down the shadow override, restore the normal stack, record the tally in the PR.

### Task 19: docs, PR, merge

**Files:** docs repo (worktree off origin/main, same branch name): `docs/operations/hardening.md` (group-gate row: Rust, scratch image, no shell, healthcheck subcommand; pyhelper row), `docs/operations/testing.md` (`gate-rust`, `gate-diff`, oracle, accepted cases), `docs/operations/backups.md` (helpers run in `portcullis-pyhelper`), `docs/operations/monitoring.md` (`group_gate_panics_total`), the contract only if a docstring/contract mismatch was found (per the "code is the spec" ruling — note each in the PR).

- [ ] Step 1: write the docs; open both PRs; PR body has the PORTING table link, the accepted-cases list (each with input summary, both answers, reason), R9's start-up difference, the shadow tally.
- [ ] Step 2: whole-branch review (most capable model), fix, CI green, ask the user before merging; merge docs + core; deploy to the test server (`./portcullis upgrade`), check `status` clean and a sign-in through an app.

### Task 20: follow-up PR — delete the Python gate

**Files:** delete `tests/gate_diff/python/`, `tests/test_group_gate.py`, `tests/gate_diff/oracle.py`, `run.py`'s Python-side start; turn `generators.py` + `scenarios.py` into Rust tests against the committed vectors and recorded answers (`group-gate/tests/diff_fixed.rs`); drop the gg venv from CI unit-tests and the Dependabot pip entry; CLAUDE.md + testing.md.

- [ ] Step 1: tests: `diff_fixed.rs` reproduces every recorded answer of the last green harness run (export it first: `run.py --export group-gate/tests/vectors/diff_fixed.json`).
- [ ] Step 2: delete, CI green, PR, ask before merging.
