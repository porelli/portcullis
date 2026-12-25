# enroll in Rust — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Go `enroll/` (setup links, the `portcullis-invite` OIDC provider, YubiKey / browser / node / SSH certificates through Vault, revocation) with a Rust binary whose externally visible behaviour is identical, proven by the 60 ported Go tests, Go-oracle vectors, a differential harness against a real Vault and recording fakes (proof bar B) and a tee shadow on the test server, then cut over and delete the Go code in the same PR.

**Architecture:** One binary crate in `enroll/`; modules mirror the Go files (design table "enroll → Modules"). Go-semantics pieces (JSON, net/http answers, strings/unicode, time, url, html escaping, pem, x509 acceptance, ssh authorized-key text) go into `rust-shared/gocompat` (canonical, byte-copied into `enroll/rust-vendor/gocompat/`, the forwarder PR's convention). Every handler returns one `Answer`; signing is reachable only with an `Authorized<…>` bearer proof plus a validated request type built by the Go-order checks.

**Tech Stack:** Rust 1.100.1 (group-gate's channel and builder digest), tokio, hyper 1 + hyper-util (HTTP/1.1 server and client), serde_json (output/tests only), `ldap3`, RustCrypto `der` / `x509-cert` / `pem-rfc7468` / `p256` / `p384` / `ecdsa` / `rsa` (verify only) / `ed25519-dalek` / `sha1` / `sha2` / `hmac` / `pkcs5` / `aes` / `cbc`, `ssh-key`, `base64`, `zeroize` / `secrecy`, `regex`. Harness: Python 3 stdlib (+ the pinned compose Vault image in dev mode). Oracle: Go in-package `oracle_test.go`.

**Spec:** `docs/superpowers/specs/2026-12-22-rust-stage2-design.md` — sections "Shared conventions", "Library choices", "`gocompat` contents", "enroll", "Allow and deny", "Proof of equality", "Shadow run → enroll", "Cut-over", "Panics and hangs", "Container hardening", rulings D3–D16, D21–D24. It wins over this plan. The forwarder plan (`2026-12-22-rust-forwarder.md`) set up the conventions this plan reuses (gocompat copy check, toolchain check, `porting-go-tests.sh`, `<comp>-rust` / `<comp>-diff` jobs, `diff_fixed.rs`).

## Global Constraints

- Behaviour = what `enroll/*.go` and `enroll/web/invite.html` do today (D16: the code is the spec). A path that looks like a security bug: stop and raise it to the controller (who raises it to the user) before porting it.
- Proof bar B (D4): an allow = any answer < 400, or any side effect (a Vault / LDAP / Keycloak call, a change of invites, redemptions, codes, rate-limit counters, the browser-certificate lock). Allows must be equal including headers and log lines; never accept an allow-side diff. A deny-side difference is accepted only when both deny (or Go fails and Rust denies), only status/body/page/label differ, side effects are identical, and it is pinned under `enroll/tests/vectors/accepted/`.
- Non-deterministic values (D3: tokens, keys, ECDSA signatures, salts, IVs, map orders, times) compare by shape and by their effect on later steps, never by value; Rust picks deterministically (sorted).
- Image `portcullis-enroll`, binary `/usr/local/bin/enroll`, `ENV PATH=/usr/local/bin`, `USER 10002:10002`, `EXPOSE 8443`, `ENTRYPOINT ["enroll"]`, `FROM scratch`, static musl, cross-compiled (`--platform=$BUILDPLATFORM`, never QEMU), builder `docker.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0`; `rust-toolchain.toml` byte-identical to group-gate's.
- Lints and profile exactly group-gate's (clippy deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `todo`, `unimplemented`; `unsafe_code = "forbid"`; release `overflow-checks = true`, `panic = "unwind"`; `test-hooks` feature refused in release builds).
- Listeners: `LISTEN_ADDR` (`:8443`, `/healthz` + `/invite/*` behind CrossOriginProtection), `INVITE_OIDC_ADDR` (`:8445`), `:8444` (Hub bearer API), `127.0.0.1:8446` (`POST /internal/invites` only); `ReadHeaderTimeout` 10 s on each; a bind failure is `log.Fatal` with Go's text. D12 (recorded, never compared): ≤ 1024 concurrent connections per listener, 60 s idle keep-alive timeout.
- Env, defaults and texts verbatim from `loadConfig` and its helpers (fact sheet `.superpowers/sdd/enroll-factsheet.md` in the forwarder worktree, copied into the enroll workspace; the Go code wins over it). D13: only the documented env is read; `VAULT_TOKEN`, `VAULT_NAMESPACE` and every other `VAULT_*` beyond `VAULT_ADDR`, `VAULT_APPROLE_MOUNT` and the AppRole files are ignored (recorded).
- Log lines (Go `log` format `2006/01/02 15:04:05 msg`, UTC, stderr) verbatim (D14); never a token, cookie, code, link, CSR, certificate, key, `.p12`, password, bearer or secret-id in a log, error, metric or answer except the one-time 201 bodies.
- Secrets in `Zeroizing` / `secrecy` buffers; 201 bodies zeroised after writing; a late result past `withDeadline` zeroised.
- Panics: every request handler under `catch_unwind` → 500 `internal error\n` + `ERROR: request handler panicked (<route>)`, never the message; Go's panic sites (`randomToken`, `newBrowserPassword` RNG failure) become 500/503 (D23, recorded deny-side). enroll gets no metrics endpoint (D24).
- Healthcheck (D11): `enroll healthcheck` (GET `http://127.0.0.1:8443/healthz`, 3 s, exit 0 on 200, else 1) replaces `wget` in compose and `charts/portcullis/templates/enroll.yaml`.
- Shadow runs (D10) are done by the main session on the test server, never by an implementer or the controller: never touch the LLDAP `admin` user; `ACME_STAGING=true` always.
- Repo rules for every agent: work only in `/Volumes/workspace/portcullis/wt-rust-enroll` (branch `feat/rust-enroll`); never edit the main checkouts under `/Volumes/workspace/portcullis/{portcullis,portcullis-hub,portcullis-templates,portcullis-docs}`; `rm` only with literal absolute paths, one per call, never in ssh strings; never bare `git stash`; secrets never on argv, in logs, the audit, errors or CI output; never weaken access control, fail closed; never name the private repo, the AWS profile or the account id; no back-compat or migrations; no outgoing connection that might look suspicious (no port 25).

## Rulings (planner's calls; cost if wrong in brackets)

- E1 **Base.** `feat/rust-enroll` starts from `origin/main` once the forwarder PR is merged, else from `feat/rust-forwarder`'s head (it needs `rust-shared/gocompat`, the copy check and the scripts); rebased onto main when the forwarder merges. [a rebase]
- E2 **The 60 Go tests** (no `t.Run` subtests today) are mapped one-to-one in `enroll/PORTING.md`; `TestLiveSSHVault` becomes `tests/live_ssh_vault.rs` gated on `PORTCULLIS_VAULT_LIVE_ADDR` / `PORTCULLIS_VAULT_LIVE_TOKEN` (the same env), run by CI's "enroll SSH against a real Vault" step, which must grep `test live_ssh_vault ... ok`. [a CI edit]
- E3 **The `diffharness` build tag** adds one file, `enroll/diffharness.go` (`//go:build diffharness`), whose `init()` points the existing `now` hooks at a clock read from the file named by `ENROLL_DIFF_CLOCK_FILE` (RFC 3339 nano, re-read per call). Production Go is untouched. The Rust side has the same hook behind `test-hooks`. [harness rework]
- E3a **Amendment (found in Task 2):** the existing hooks are per-instance (`Config.now` via `cfg.clock()`, `inviteService.now`, `vaultAuth.now`, all defaulting to `time.Now` at construction) and `keycloakClient` calls `time.Now()` directly, so a build-tag file cannot reach them. Production Go gets one behaviour-identical change: a package-level `var clockNow = time.Now` used as the default at those four sites (the fallback in `cfg.clock()`, the `now:` fields set at construction, the keycloak token cache's two calls); no signature changes. `diffharness.go`'s `init()` sets `clockNow` to the file clock. Every other line of production Go stays as it is. [one var in code deleted at Task 23]
- E4 **Vault client** = typed calls over the hyper client reproducing `hashicorp/vault/api` v1.23.0's observable requests: LIST as `GET ?list=true`, `X-Vault-Token` / `X-Vault-Request: true`, JSON bodies, a 404 read = no secret, `ResponseError` text, and `DefaultConfig`'s retry policy (go-retryablehttp max retries, min/max wait, `CheckRetry`, backoff; `Timeout`) — the implementer reads every value from the module source (`$(go env GOMODCACHE)/github.com/hashicorp/vault/api@v1.23.0` and go-retryablehttp's pinned version) and records each with its file:line in PORTING.md. Jitter is D3 (the retry count and statuses compare exactly; the wait as a window). [a transcript diff caught by the harness]
- E5 **Keycloak client** reproduces gocloak v14.0.4 / resty's requests (token endpoint form body, user lookup, `GET` / `PUT users/{id}` bodies as gocloak sends them), resty's 15 s timeout and the one 30 s context, no retries, the token cache, the secret file re-read per token request — all from the module source, file:line in PORTING.md. [as E4]
- E6 **LDAP** through `ldap3` (simple bind, search). The harness's fake LDAP records each decoded request (bind DN, password presence, base, scope, deref, size/time limits, typesOnly, filter as its canonical string, attributes in order, controls); go-ldap v3.4.15's values for every field are pinned by the transcript, including `EscapeFilter` / `EscapeDN` output. If `ldap3` cannot send a field Go sends, stop and report to the controller before going on. [a transcript difference to adjudicate]
- E7 **HTTP serving.** hyper 1 HTTP/1.1 only (Go's servers here never speak h2c). `gocompat::http` owns Go's answers (ServeMux 1.22 matching, 301 path cleaning, `404 page not found\n`, 405 with `Allow`, `http.Error`, `http.Redirect`, `SetCookie`, cookie parsing, `ParseForm` 10 MiB, `MaxBytesReader` → 413, `CrossOriginProtection` texts, `MaxHeaderBytes` 1 MiB + 4096 slack → 431, header canonicalisation). Response header set and order equal Go's for the same answer except `Date`; Rust emits no header Go doesn't; `Content-Length` vs chunked follows Go's rule (one write of ≤ 2048 bytes before the handler returns → `Content-Length`, else chunked; `Content-Type` sniffed only where Go sniffs). [header diffs, deny- or allow-side; the harness pins them]
- E7a **Amendment (found in Task 6):** hyper 1's HTTP/1 server parser cannot be made to equal Go's acceptance set (it serves requests Go refuses: CR/LF before the request line, extra CR/LF after a POST, chunk sizes of 16+ hex digits; and refuses requests Go serves: HTTP/1.2-1.9, `"<>` and invalid UTF-8 in the target, folded headers, Transfer-Encoding on HTTP/1.0, targets past 65534 bytes; its own 400s carry other headers). Under D5 (acceptance sets are Go-semantics ports) and D4 (a Go allow answered by a Rust deny is not an accepted class for enroll), the server side is a line-by-line port of Go 1.27.4's HTTP/1 server (`conn.serve`, `readRequest`, `net/textproto`, the chunked reader, `chunkWriter` / `response`, keep-alive and close rules) into `gocompat::http::server` on tokio. hyper stays for the Vault and Keycloak clients only. Task 6 splits: 6a router, answers, cookies, form, CrossOriginProtection, sniffing, limits; 6b the HTTP/1 server port and the enroll server shell. [a larger port, proved by the raw-request corpus]
- E7b **Shipped 6a API (supersedes the Task 6 interface line):** Go 1.27's mux redirects with **307** (`findHandler`, server.go:2747/2763/2772), not 301. `Mux::route(method, request_uri, &Url, host, proto_at_least_11) -> Routed::{Match, Answer}`; `cop::check -> Result<(), &str>` + `cop::refusal`; `cookie::{cookie, set_cookie}`; `form::parse_form` (+ `MaxBytesReader`); `limits::{INITIAL_READ_LIMIT, …}`; `Answer.status == 0` means 200.
- E8 **JWKS key and id_token** follow go-jose v4.1.9: the JWS protected header bytes and the JWKS member order exactly as go-jose marshals them, confirmed from a Go oracle vector, never from memory. ECDSA signatures are D3 (verified with that side's JWKS). [an allow-side diff on the token endpoint]
- E9 **PKCS#12** hand-built with `der` + `pkcs5` + `hmac`/`sha2` mirroring go-pkcs12 v0.8.0 `Modern2023` (PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC, iteration counts and salt lengths from its source, the bag order and attributes exactly as go-pkcs12 writes them). A crate (`p12-keystore`) only if its ASN.1 tree equals Go's with salts / IVs / ciphertexts / MACs masked. [browser certificates fail to import]
- E10 **CSR signature verification** is exactly Go 1.27's `CheckSignature` table for CSRs (RSA PKCS#1 v1.5 and PSS, ECDSA P-256/P-384/P-521, Ed25519, with Go's hash and SHA-1 rules and RSA key-size bounds: the 1024-bit floor, no ceiling) — the implementer pins each entry and bound from `crypto/x509` and `crypto/rsa` source with file:line. Anything else refuses. Since the coordinator ruling of 2026-12-22 (option A) Go's `validateCSR` itself refuses every other key type (P-224, ML-DSA, DSA, unknown) before the signature, so enroll's CSR decisions are exactly Go's with no exception; gocompat's `check_signature` refuses the P-224 and ML-DSA signatures Go verifies (a deny-side class no enroll path reaches; enroll/PORTING.md, Task 12 ruling). Pinned by oracle vectors of every algorithm × key size × a broken signature. [a CSR Go refuses gets signed: allow-side]
- E11 **Shadow.** The shadow code lives only on `shadow/enroll-rust` (= `feat/rust-enroll` + one commit, never merged). The controller messages the main session with the exact deploy steps and the reading instructions, then waits; it never deploys itself.
- E12 **Task order** puts the cut-over wiring (Task 20) before the shadow (Task 21), so the shadow runs the image that will ship; the export (Task 22) and the deletion (Task 23) come after a clean shadow tally.
- E13 **`LLDAP_BIND_PASSWORD` default** stays Go's `changeme` (compose always sets it; D16). The PR lists "refuse a missing bind password" as a parked follow-up, not changed in the port.

## Review Focus

1. 64 concurrent `POST /invite/{token}` with one token → exactly one 303, 63 refusals, the rate-limit counter as Go's for that IP (Task 10 `redeem_single_use_under_64_concurrent_posts`).
2. A user promoted into `lldap_admin` between authorize and token (API invite) → the token request fails as Go's (`invalid_grant`), that user's API invites, redemptions and codes cancelled, Go's log line (Task 10 `promotion_between_authorize_and_token_cancels`).
3. A CSR that Go refuses and `x509-cert` accepts (non-minimal lengths, duplicate CN, an unknown critical extension, trailing bytes, a CN with odd string types) → refused with Go's text (Task 12 `csr_hostile_corpus_matches_go`).
4. Vault answering a certificate for another key or CN, with extra SANs, or a `ca_chain` in another order → Go's refusal, nothing returned to the Hub, the late `.p12` zeroised (Task 14 `vault_lies_are_refused`, Task 15 `browser_cert_vault_lies`).
5. The 15 s deadline racing a successful browser-certificate issue → the Hub gets Go's 503, the late result is zeroised, the lock released, the active count consistent (Task 15 `deadline_races_successful_issue`).
6. Usernames under Unicode folding (`ADMİN`, `ſam`, `K` U+212A, NBSP, U+2010 hyphen) through `actionUser`, `reservedUser`, `protectedCertName` → Go's exact outcome (Task 3 `unicode_tables_vectors`, Task 13 `action_user_folding_vectors`).

---

### Task 1: Crate, CI job, PORTING skeleton

**Files:**
- Create: `enroll/Cargo.toml`, `enroll/Cargo.lock`, `enroll/rust-toolchain.toml`, `enroll/src/{main,lib}.rs`, `enroll/rust-vendor/gocompat/` (byte copy), `enroll/Dockerfile.rust`, `enroll/.dockerignore` (excludes `target/`, `*.go`, `go.mod`, `go.sum`, `tests/`), `enroll/PORTING.md` (`| Go | Rust | Tests |` and `| Go test | Rust test |` with all 60 Go tests listed, Rust column `TODO` until their task), `.github/ci/enroll-image.sh <image>` (User 10002:10002, Entrypoint `["enroll"]`, `PATH=/usr/local/bin` in Env, filesystem = `/usr/local/bin/enroll` only)
- Modify: `.github/workflows/ci.yml` (job `enroll-rust`: the `forwarder-rust` shape for `enroll/` — fmt, clippy, test, `Dockerfile.rust` build, `enroll-image.sh`), the pinned-builder check (add `enroll/Dockerfile.rust`), `.github/dependabot.yml` (cargo `/enroll`)

**Interfaces:**
- Produces: crate `enroll` (lib + `[[bin]] name = "enroll"`), `gocompat` path dependency, `pub mod` stubs `config`, `vault_auth`, `vault`, `ldap`, `keycloak`, `invite`, `certapi`, `browsercert`, `self_renew` (Go `self.go`), `nodes`, `ssh`, `csr`, `pages`, `server`, `cli`, `answer`.

- [ ] **Step 1:** test `cli_usage_exit_2` (`enroll frob` → exit 2 with Go's usage text). Run → FAIL; implement the argv dispatch skeleton (`invite`, `healthcheck`, no args = serve); PASS.
- [ ] **Step 2:** `Dockerfile.rust` (forwarder's shape; `/usr/local/bin/enroll`, `ENV PATH=/usr/local/bin`, `USER 10002:10002`, `EXPOSE 8443`, `ENTRYPOINT ["enroll"]`; no `HEALTHCHECK` instruction — compose and the chart carry it, Task 20).
- [ ] **Step 3:** CI job; `actionlint`, `bash .github/ci/gocompat-copies.sh`, `bash .github/ci/rust-toolchains-match.sh` pass; commit `enroll: rust crate scaffold, CI job and image`.

### Task 2: Go oracle and the diffharness clock

**Files:** Create `enroll/oracle_test.go` (`TestOracle`, gated by `ENROLL_ORACLE_OUT=<dir>` / `ENROLL_ORACLE_CHECK=1`, seeded by `ENROLL_DIFF_SEED` default 1; this task adds the frame and one generator `version`), `enroll/diffharness.go` (E3), `enroll/diffharness_test.go` (`//go:build diffharness`, `TestDiffharnessClock`); modify `.github/workflows/ci.yml` (unit-tests' enroll step adds `ENROLL_ORACLE_CHECK=1 go test -run TestOracle ./...` and `go vet -tags diffharness ./...`; `enroll-rust` runs `.github/ci/porting-go-tests.sh enroll`).

**Interfaces:**
- Produces: `writeVectors(t, name string, v any)` → `enroll/tests/vectors/<name>.json`, or `rust-shared/gocompat/tests/vectors/<x>.json` for `name = "gocompat/<x>"`; stable JSON (sorted keys, 2-space indent, trailing `\n`); check mode regenerates into a temp dir and compares byte for byte.

- [ ] **Step 1:** check mode PASS on the frame; one hand-edited vector byte → FAIL; `TestDiffharnessClock` PASS under the tag; commit `enroll: Go oracle frame and the diffharness clock`.

### Task 3: gocompat strings, unicode, strconv, time, base64, subtle

**Files:** Create `rust-shared/gocompat/src/{strings,unicode,unicode_tables,strconv,gotime,base64,subtle}.rs`, tests, vectors `gocompat/strings.json`, `gocompat/unicode_tables.json`, `gocompat/strconv.json`, `gocompat/time.json`, `gocompat/base64.json`, `gocompat/subtle.json`; modify `enroll/oracle_test.go`, the vendored copies.

**Interfaces:**
- Produces: `strings::{trim_space, equal_fold, to_lower, fields, cut, cut_prefix, split, contains_any}` (exactly the ones enroll calls — grep the Go); `unicode::{is_control, is_space, is_letter, is_digit, simple_fold}` over `unicode_tables.rs`, generated once by the oracle from Go 1.27's tables and fixed data afterwards; `strconv::{atoi, parse_int}` with Go's `NumError` texts; `gotime::{parse_duration, format_rfc3339, format_rfc3339_nano, parse_rfc3339}` plus every other layout enroll formats (grep `Format(`); `base64::{std_decode, std_encode, url_nopad_encode, raw_url_decode}` as enroll uses them; `subtle::constant_time_compare(a, b) -> bool`.

- [ ] **Step 1:** oracle generators: the fold / lower / trim / fields family over every rune Go folds specially (`unicode.CaseOrbit`, `ſ`, `K`, `İ`, `ı`, NBSP, U+2028, invalid UTF-8) + 5000 seeded strings; `ParseDuration` over 3000 seeded strings + overflow; RFC 3339 parse / format; `Atoi` / `ParseInt`; base64 variants with CR/LF/padding; `ConstantTimeCompare` length cases.
- [ ] **Step 2:** Rust tests `unicode_tables_vectors`, `strings_vectors`, `parse_duration_vectors`, `rfc3339_vectors`, `strconv_vectors`, `base64_vectors`, `subtle_vectors` → FAIL; implement; PASS; refresh vendored copies; PORTING rows; commit `gocompat: strings, unicode tables, strconv, time, base64, subtle`.

### Task 4: gocompat json

**Files:** Create `rust-shared/gocompat/src/json/{mod,decode,encode,value}.rs`, tests, vectors `gocompat/json_decode.json`, `gocompat/json_encode.json`.

**Interfaces:**
- Produces: `json::Value` (numbers kept as literal text); `json::Decoder::new(bytes, DecodeOpts { disallow_unknown_fields })` with `decode_into<T: GoDecode>(&mut self) -> Result<T, DecodeError>` and `more(&self) -> bool`; `trait GoDecode` generated by the macro `go_struct! { Name { field: Type => "jsonName", … } }` with encoding/json's rules (case-insensitive field match incl. Unicode folding, last duplicate wins, `null` = no change for non-pointers, `Option<T>` for pointers, ints refuse `1.0` / `1e2` / out of range, invalid UTF-8 → U+FFFD, nesting limit 10000); `DecodeError::text()` = Go's `err.Error()` exactly; `json::Encoder` (`SetEscapeHTML` default on: `<`, `>`, `&`, U+2028, U+2029), structs in field order with `omitempty`, maps with sorted keys, `[]byte` as std base64, times as RFC 3339 nano, `Encode`'s trailing `\n`.

- [ ] **Step 1:** oracle generators over every request struct enroll decodes (list them from the `json.NewDecoder` / `decodeAction` call sites) × 4000 seeded mutations (folded keys, duplicates, nulls, number forms, invalid UTF-8 and escapes, depth near 10000, trailing data, truncation at every byte of one valid body) → Go's decoded value or error text; encoder vectors for every response struct enroll writes.
- [ ] **Step 2:** Rust tests `json_decode_vectors`, `json_encode_vectors`, `json_depth_limit` → FAIL; implement; PASS; commit `gocompat: Go encoding/json decode and encode`.

### Task 5: gocompat url, html escaping, pem, regexp

**Files:** Create `rust-shared/gocompat/src/{url,html,pem,regexp}.rs`, tests, vectors `gocompat/url.json`, `gocompat/html_escape.json`, `gocompat/pem.json`.

**Interfaces:**
- Produces: `url::{parse_query, Values, Values::encode, query_escape, path_escape, parse}` (Go's `url.Parse` fields `validLanding` and the OIDC handlers read); `html::{escape_text, escape_attr, escape_url}` (html/template's escapers for the contexts `invite.html` uses — the implementer lists each `{{…}}` site's context in a comment); `pem::decode(bytes) -> Option<(Block, &[u8])>` (`encoding/pem.Decode`: leading garbage, headers, rest); `regexp::Pattern` wrapping `regex::bytes::Regex` built only from `&'static str`, one test per enroll pattern proving Go semantics on it.

- [ ] **Step 1:** oracle generators (seeded query strings and landing URLs; every `invite.html` context × hostile strings; PEM framings); Rust tests `url_vectors`, `html_escape_vectors`, `pem_vectors`, `regexp_patterns_match_go` → FAIL; implement; PASS; commit `gocompat: url, html escaping, pem, regexp`.

### Task 6: gocompat http and the server shell

**Files:** Create `rust-shared/gocompat/src/http/{mod,mux,answer,cookie,form,cop,limits}.rs`, `enroll/src/server.rs` (shell only: bind, D12 limits, `ReadHeaderTimeout`, `catch_unwind`), tests `rust-shared/gocompat/tests/http.rs`, `enroll/tests/server_shell.rs`, vectors `gocompat/http_*.json`.

**Interfaces:**
- Produces: `http::Mux` (`handle(pattern, RouteId)` with Go 1.22 pattern syntax; `route(method, raw_path, host) -> Routed` = `Match { route, wildcards }` | `Redirect301(String)` | `NotFound` | `MethodNotAllowed { allow: Vec<String> }`); `http::Answer { status: u16, headers: Vec<(String, Vec<u8>)>, body: Body }` with `Body::{Plain(Vec<u8>), Secret(Zeroizing<Vec<u8>>)}`; `http::{error, redirect, not_found}`; `cookie::{parse_cookies, SetCookie::to_header}`; `form::parse_urlencoded(body, max)`; `cop::check(method, headers) -> Result<(), Answer>`; `limits::{MAX_HEADER_BYTES, header_too_large}`; `enroll::server::serve(listener, handler, ServeOpts)`.

- [ ] **Step 1:** oracle: a Go `httptest` server per enroll mux (built from enroll's own mux constructors with stub services) answering a raw-request corpus (`..`, `//`, `%2F`, `%2e`, trailing slashes, `HEAD`, unknown methods, `Sec-Fetch-Site` / `Origin` / `Host` mixes, oversize header blocks, odd cookies, urlencoded bodies up to and past 10 MiB) → status, headers without `Date`, body.
- [ ] **Step 2:** Rust tests `mux_vectors`, `cop_vectors`, `cookie_vectors`, `form_vectors`, `header_limit_vectors`, `panic_becomes_500_and_server_keeps_serving` (test-hooks panic route), `read_header_timeout_10s`, `connection_cap_1024` (test-hooks cap override), `idle_keepalive_60s` → FAIL; implement; PASS; commit `gocompat: net/http answers; enroll server shell`.

### Task 7: config, start-up, CLI, healthcheck

**Files:** Create `enroll/src/{config,cli}.rs`, `enroll/tests/{config,cli}.rs`, vectors `startup.json`, `cli_invite.json`; modify `enroll/src/main.rs`, `enroll/oracle_test.go`.

**Interfaces:**
- Produces: `pub struct Config` (every field of Go's `Config` and `loadConfig`'s locals; secrets as `SecretString`); `pub fn load(get: &dyn Fn(&str) -> Option<String>, read_file: &dyn Fn(&Path) -> io::Result<Vec<u8>>) -> Result<(Config, Vec<String> /* start-up log lines */), StartupError>`; `read_secret_file`, `read_invite_secret`, `protected_group_set`; `cli::run_invite(args: &[String], post: &dyn Fn(&[u8]) -> io::Result<(u16, Vec<u8>)>) -> i32` (Go `flag` rules; never sends `authenticator`); `cli::healthcheck() -> i32` (D11).

- [ ] **Step 1:** oracle `startup` (derived values and log lines for env / file cases: missing, short, unreadable secret files, every default) and `cli_invite` (200 argv shapes incl. `-h`, unknown flags, `--`, repeats, `-ttl=v`) → vectors.
- [ ] **Step 2:** Rust tests `startup_vectors`, `cli_invite_vectors`, `cli_never_sends_authenticator` (the Go test's port), `healthcheck_ok_and_down` → FAIL; implement; PASS; PORTING rows; commit `enroll: config, start-up lines, CLI invite and healthcheck`.

### Task 8: Vault client and AppRole auth

**Files:** Create `enroll/src/{vault,vault_auth}.rs`, `enroll/tests/vault.rs`, `enroll/tests/support/fake_vault.rs`; modify `enroll/oracle_test.go` (generator `vault_transcript`: vault/api against a recording `httptest` server for each call shape enroll makes — read, 404 read, list, write, delete, 403, 5xx / 412 / 429 sequences, a reset — recording method, path, query, headers present, body bytes, attempts, the returned error text).

**Interfaces:**
- Produces: `pub struct Vault` with `read`, `list`, `write`, `delete` (each `&Token`, a deadline, `-> Result<Option<Secret>, VaultError>`); `Secret { data: json::Value, lease_duration, renewable, auth: Option<Auth> }`; `VaultError::text()` = vault/api's error string; `pub struct VaultAuth::new(addr, mount, role_id_file, secret_id_file, clock)` with `client(force)` and `do_op(f)` (Go's re-login margin, files re-read per login, 403 retry once with its log line, never `VAULT_TOKEN`).

- [ ] **Step 1:** port `TestVaultAuthCachesTokenAndRelogsBeforeExpiry`, `TestVaultAuthRetriesOnForbidden`, `TestVaultAuthNoCredentialsNoFallback`, `TestVaultClientIgnoresEnvToken`; `vault_transcript_vectors` → FAIL; implement (E4); PASS; PORTING rows with E4's file:line values; commit `enroll: Vault client and AppRole auth as vault/api`.

### Task 9: LDAP and Keycloak clients

**Files:** Create `enroll/src/{ldap,keycloak}.rs`, `enroll/tests/{ldap,keycloak}.rs`, `enroll/tests/support/fake_ldap.rs` (BER bind / search / unbind over TCP, recorded transcript, case-insensitive `uid` like LLDAP); modify `enroll/oracle_test.go` (generators `ldap_transcript` with hostile usernames `*`, `(`, `)`, `\`, NUL, `,`, `+`, `=`, non-ASCII, and `keycloak_transcript`).

**Interfaces:**
- Produces: `pub struct Directory` with `get_user(&str) -> Result<User, LdapError>` (`LdapError::NoUser` for Go's `errNoUser`), `user_groups`, `existing_user`; `User { username, email, given_name, sn }`; `pub struct Keycloak` with `require_passkey(&str)`, `require_totp(&str)` and the token cache; errors as Go's texts. Traits `UserLookup` and `RequireActions` (the Go fakes' shapes) for Task 10.

- [ ] **Step 1:** port `TestKeycloakRequirePasskey`, `TestKeycloakBadSecret`, `TestKeycloakRequireTotp`; `ldap_transcript_vectors`, `keycloak_transcript_vectors` → FAIL; implement (E5, E6); PASS; commit `enroll: LDAP and Keycloak clients as go-ldap and gocloak`.

### Task 10: invite state machine, rate limit, OIDC token and JWKS

**Files:** Create `enroll/src/invite/{mod,state,oidc,jwks,rate}.rs`, `enroll/tests/invite.rs`; modify `enroll/oracle_test.go` (generators `jose` for a fixed key, `valid_landing`, `client_ip`).

**Interfaces:**
- Consumes: Tasks 3–6, Task 9's traits.
- Produces: `pub struct InviteService` (Go `inviteService`: `create`, `show`, `redeem`, `authorize`, `token`, `jwks`, `check_not_protected`, `cancel_api`, `limited`, `fail`, `gc`), each handler returning `Answer`; `random_token(n) -> Result<String, RngError>` (D23); `client_ip(headers, remote) -> String` exactly Go's rule; the constants from the Go file verbatim (TTLs, rate limits, token pattern).

- [ ] **Step 1:** port `TestInviteFullFlow`, `TestInviteExpiryAndLanding`, `TestInviteKeycloakDownKeepsTheLink`, `TestInviteAPIRefusesAdministrators`, `TestProtectedGroupsFromTheMap`, `TestInviteAPIRecheckAfterPromotion`, `TestRedeemAddsTotpAfterPasskey`, `TestInviteAPIAuthAndProtectedAccounts`, `TestCreateAuthenticatorStrictBody`; add `redeem_single_use_under_64_concurrent_posts`, `promotion_between_authorize_and_token_cancels`, `jwks_and_jws_header_match_go_jose`, `valid_landing_vectors`, `client_ip_vectors`, `rate_limit_matches_go`, `no_secret_in_invite_logs`.
- [ ] **Step 2:** run → FAIL; implement (Go's lock scope and order of Keycloak actions, consume, cookie); PASS; PORTING; commit `enroll: setup links, OIDC token and JWKS`.

### Task 11: the invite page

**Files:** Create `enroll/src/pages.rs` (`include_str!("../web/invite.html")`, a hand port of exactly the template actions it uses), `enroll/tests/pages.rs`, vectors `pages.json` (oracle: Go's render for every data map the handlers pass — list them from the page call sites — × hostile strings in every field).

**Interfaces:**
- Produces: `pub fn render_invite(data: &PageData) -> Vec<u8>` byte-identical to Go's; `PageData` with exactly the Go keys.

- [ ] **Step 1:** `pages_byte_identical` (prints the first differing 200 bytes) → FAIL; implement with Task 5's escapers; PASS; commit `enroll: invite page rendered as html/template`.

### Task 12: CSR and x509 acceptance

**Files:** Create `rust-shared/gocompat/src/x509/{mod,csr,cert,sig}.rs`, `enroll/src/csr.rs`, `enroll/tests/csr.rs`, vectors `gocompat/x509_csr.json`, `gocompat/x509_cert.json`, `validate_csr.json`; oracle generator `x509` (a hostile corpus built in Go: every key type / size of E10, every signature algorithm, string types, duplicate attributes / extensions, unknown critical extensions, odd serials, non-minimal and indefinite lengths, truncation at 50 positions, trailing bytes, PEM framings → Go's parse / `CheckSignature` outcome and `validateCSR`'s result).

**Interfaces:**
- Produces: `gocompat::x509::{parse_csr(der) -> Result<Csr, String>, Csr::check_signature, parse_certificate, Cert::check_signature_from}` exposing the fields enroll reads (subject RDNs, SANs, extensions with criticality, SPKI bytes, key type / curve / size, validity, `IsCA`, `ExtKeyUsage`, raw issuer); `enroll::csr::{validate_csr, client_leaf, revocation_state, issued_by, same_key}` with Go's texts.

- [ ] **Step 1:** port `TestValidateCSR`, `TestSignedKeyMatchesCSR`; add `csr_hostile_corpus_matches_go`, `x509_csr_vectors`, `x509_cert_vectors`, `signature_table_exactly_go` → FAIL; implement (structure via `der` / `x509-cert`, acceptance by gocompat's own Go-order checks, verification per E10); PASS; commit `gocompat: x509 CSR and certificate acceptance as crypto/x509`.

### Task 13: certificate API frame and the listing

**Files:** Create `enroll/src/{certapi,answer}.rs`, `enroll/tests/certapi.rs`; modify `enroll/oracle_test.go` (generators `action_user` over Task 3's Unicode corpus, `clip_text`).

**Interfaces:**
- Produces: `pub struct Authorized<B>` constructible only by `api_authorized(headers, secret) -> Result<Authorized<HubBearer>, Answer>` (Go's prefix cut + constant-time compare, 401 text and log line) and `node_authorized` (Task 16); `decode_action<T: GoDecode>(body, max) -> Result<T, Answer>`; `action_user`; `with_deadline<T: Zeroize>(fut) -> Result<T, Answer>` (15 s, late result zeroised, Go's 503 text); `clip_text`; `action_failed`; `write_created`; `handle_certificates` (both mounts, Go's order, fail closed 503, 15 s).

- [ ] **Step 1:** port `TestCertAPINeedsBearer`, `TestCertAPIStrictBodies`, `TestCertAPIUnwired503`, `TestCertAPIStatuses`, `TestCertAPIDeadline`, `TestCertAPIProtectedNames`, `TestCertAPIUserGrammar`, `TestInternalCertificatesNeedsBearer`, `TestInternalCertificatesLists`, `TestInternalCertificatesDeadline`, `TestCertificatesBothMountsKinds`; add `action_user_folding_vectors` → FAIL; implement; PASS; commit `enroll: certificate API frame and the certificates listing`.

### Task 14: YubiKey issue, renew and revoke

**Files:** Create `enroll/src/self_renew.rs`, extend `enroll/src/certapi.rs`, `enroll/tests/yubikey.rs`.

**Interfaces:**
- Produces: `issue_yubikey_cert`, `renew_yubikey_cert`, `sign_yubikey`, `parse_presented`, `ca_cert`, `revoke_cert`, `vault_serial`, `lookup_issued`, `check_renewal` — every check in Go's order with Go's texts.

- [ ] **Step 1:** port `TestYubiKeyIssueValidatesCSR`, `TestRenewRefusesBrowserLeaf`, `TestRenewUsesPresentedCert`, `TestRenewChecksPresented`, `TestRenewRefusalNoEcho`, `TestRevokeFindsMountAndOwner`, `TestVaultSerial`; add `vault_lies_are_refused`, `revoke_already_revoked_matches_go`, `crl_rotate_failure_matches_go` → FAIL; implement; PASS; commit `enroll: YubiKey certificates and revocation`.

### Task 15: browser certificates and the .p12

**Files:** Create `enroll/src/{browsercert,pkcs12}.rs`, `enroll/tests/browsercert.rs`, vectors `pkcs12_tree.json` (oracle: go-pkcs12 `Modern2023.Encode` of a fixed key / cert / chain / password → ASN.1 tree with salts, IVs, ciphertexts, MACs masked, plus parameters), `browser_password.json` (alphabet, length, grouping).

**Interfaces:**
- Produces: `issue_browser_cert(...) -> Result<BrowserCertResult, Answer>` (Go's order: days vs `CERT_TTL` and `max_days`, `max_active` default and bounds, the one-slot lock honouring the deadline, the user exists, the active count, P-256 key + CSR, the Vault sign call as Go sends it, the answer checked); `new_browser_password() -> Result<SecretString, RngError>`; `pkcs12::encode_modern2023(key, cert, chain, password) -> Zeroizing<Vec<u8>>` (E9); `browser_filename(user, now)`; `BrowserCertResult::clear`.

- [ ] **Step 1:** port `TestBrowserCertP12Decodes`, `TestBrowserCertPasswordShape`, `TestBrowserCertTTLCeiling`, `TestBrowserCertMaxActive`, `TestBrowserCertMaxActiveConcurrent`, `TestBrowserCertSecretsNeverLogged`, `TestParseVaultDuration`, `TestBrowserFilename`; add `pkcs12_tree_matches_go` (and the Rust `.p12` decodes with a dev-dependency or OpenSSL 3 — record which), `browser_cert_vault_lies`, `deadline_races_successful_issue` → FAIL; implement; PASS; commit `enroll: browser certificates and PKCS#12 Modern2023`.

### Task 16: node certificates

**Files:** Create `enroll/src/nodes.rs`, `enroll/tests/nodes.rs`, vectors `nodes.json` (oracle `checkNodeRequest` over every role × CN case × CSR shape incl. a raw SAN extension and an RSA key).

**Interfaces:**
- Produces: `node_authorized(headers, cfg) -> Result<Authorized<NodeBearer>, Answer>` (Go's two bearers and their equality rule), `check_node_request`, `sign_node_cert`, `revoke_node_cert`, `nodeadm_may_hold` — Go's order and texts.

- [ ] **Step 1:** port `TestNodeSignRoleAndCN`, `TestNodeRevoke`, `TestNodeadmBearer`; add `node_request_vectors`, `bearer_matrix_before_vault` (every refusal with zero Vault calls in the fake's transcript) → FAIL; implement; PASS; commit `enroll: node certificates`.

### Task 17: SSH roles and certificates

**Files:** Create `rust-shared/gocompat/src/ssh.rs` (x/crypto/ssh `ParseAuthorizedKey` acceptance and `MarshalAuthorizedKey` text), `enroll/src/ssh.rs`, `enroll/tests/ssh.rs` (reads `enroll/testdata/ssh_vectors.json`; CI's byte-copy check with the Hub stays), `enroll/tests/live_ssh_vault.rs` (E2), vectors `gocompat/ssh_authorized_key.json`, `gocompat/netip_prefix.json`.

**Interfaces:**
- Produces: every function of `ssh.go` under its Go name in snake case (`ssh_round_role_ttl`, `valid_ssh_host_group`, `valid_ssh_extensions`, `valid_ssh_host_principal`, `check_role`, `ssh_role_write`, `ssh_role_read`, `parse_ssh_key`, `check_user_sign`, `check_host_sign`, `check_signed_cert`, `put_ssh_role`, `delete_ssh_role`, `list_ssh_roles`, `ssh_sign`, `sign_ssh_user`, `sign_ssh_host`, `ssh_ca`), Go's limits and texts; gocompat netip gains `parse_prefix`, `Prefix::masked`.

- [ ] **Step 1:** port `TestSSHVectors`, `TestSSHRoutesNeedBearer`, `TestSSHRoleBodyChecks`, `TestSSHSignRefusals`, `TestSSHRoleStringEncoding`, `TestSSHUserSignChecksVaultsAnswer`, `TestSSHHostSignCertType`, `TestSSHCAProblems`, `TestSSHSignLogsNoKey`, `TestSSHRoleMaxPrincipalsFits`, `TestLiveSSHVault`; add `authorized_key_vectors`, `netip_prefix_vectors` → FAIL; implement; PASS; CI's live step also runs `cargo test --locked --test live_ssh_vault -- --nocapture` and greps its `ok`; commit `enroll: SSH roles and certificates`.

### Task 18: the four listeners and their routes

**Files:** Modify `enroll/src/{server,main}.rs`, `enroll/src/invite/mod.rs`; create `enroll/tests/{routes,stress}.rs`.

**Interfaces:**
- Produces: `server::start_state(cfg: Config) -> Result<State, StartupError>` and `server::serve_with(state, listeners: Listeners) -> JoinHandle<()>` (used by `diff_fixed.rs`); the four muxes exactly as Go registers them; CrossOriginProtection only where Go wraps it; a bind failure → Go's `log.Fatal` text, exit 1.

- [ ] **Step 1:** port `TestPublicMuxOnlyInvite`; add `routes_match_go` (every route × method × listener against Task 6's vectors on the real muxes), `browser_lock_under_deadline`, `cap_under_concurrent_accept` → FAIL; implement; PASS; PORTING complete (every Go function and all 60 tests mapped; `porting-go-tests.sh enroll` green); commit `enroll: the four listeners and their routes`.

### Task 19: the differential harness

**Files:** Create `tests/enroll_diff/{run.py,fixtures.py,fake_vault.py,fake_ldap.py,fake_keycloak.py,scenarios.py,generators.py,test_harness.py}`, `enroll/tests/vectors/accepted/README.md`, `enroll/tests/diff_fixed.rs` (skips while `diff_fixed.json` is absent), `enroll/tests/support/` replay fakes; modify `.github/workflows/ci.yml` (job `enroll-diff`: Go `go build -tags diffharness`, Rust `cargo build --locked --features test-hooks` (debug profile: release refuses the feature), the pinned compose Vault image in dev mode initialised with the CLI's own Vault / PKI / SSH setup functions and the real `vault/policies/enroll.hcl` through a small driver script — never a hand-copied policy —, the self-test, `run.py --seed "$GITHUB_RUN_ID" --report … --export …`, artifact `enroll-diff` always, `timeout-minutes` on job and run step).

**Interfaces:**
- Produces: `run.py` exit 0 = proof bar B met; the report (no secret values: secret-bearing headers and bodies as sha256) and the export (`{run_id, seed, steps: [{clock, listener, request, rust: {status, headers, body (secret fields as shapes), transcript: {vault, ldap, keycloak}, logs}}], counts}`).

- [ ] **Step 1:** fixtures and fakes: a fresh real Vault per side; the fault-injecting fake Vault (403 re-login, 5xx sequences, slow past 15 s, hostile answers: wrong CN, other key, missing `revocation_time`, odd `ca_chain`, extra SANs); the recording fake LDAP (stdlib BER; a membership flipping between steps); the recording fake Keycloak. Every fixture secret embeds `RDSECRET<n>`.
- [ ] **Step 2:** scenarios: every Go test's request-level case over HTTP, the whole flows with each side's own random values (invite → show → redeem → authorize → token; certificate issue → list → revoke; node sign → revoke; SSH role → sign), the `.p12` structure check (masked tree equal; decodes in OpenSSL 3 to the same key / cert / chain), the id_token check (header and claims bytes equal; the signature verifies with that side's JWKS); generators: seeded hostile bodies, Task 12's CSR corpus, folded usernames, query strings, cookies, form bodies, CrossOriginProtection header mixes.
- [ ] **Step 3:** comparison per step: status, headers but `Date`, body (D3 fields by shape and effect), the three transcripts, every log line (timestamp normalised); D4 classification; accepted cases only from `enroll/tests/vectors/accepted/` (input summary, both answers, why Rust's is right); a new deny-side class or a pinned case whose Rust answer turns into an allow fails the run; the secret scan over both sides' logs, the report, the export and run.py's stdout.
- [ ] **Step 4:** `test_harness.py` (a fake Rust that differs on an allow → fail; on a pinned deny-side case → pass; on an unpinned one → fail; leaks a marker → fail); `diff_fixed.rs` developed against a local export (replays through `start_state` + `serve_with` on real sockets with the recorded clock and the Rust replay fakes, every recorded item back exactly, the secret scan; run id and counts become literals in Task 22).
- [ ] **Step 5:** `enroll-rust` and `enroll-diff` green in CI; commit `enroll: differential harness and replay test`.

### Task 20: cut-over wiring

**Files:** Replace `enroll/Dockerfile` with `Dockerfile.rust`'s content (delete `Dockerfile.rust`); modify `docker-compose.yml` (enroll `healthcheck.test: ["CMD", "/usr/local/bin/enroll", "healthcheck"]`), `charts/portcullis/templates/enroll.yaml` (the same probe), `tests/k8s_parity.py` / `tests/k8s_parity_deltas.yaml` only as the probe mapping needs, `.github/ci/build-and-test-sign-flows-setup-links-invite.sh` (the JWKS read through a pinned curl container on the `portcullis` network instead of `exec enroll wget`), every other place `git grep -nE "exec[^|]*enroll" -- .github scripts tests charts` finds running anything but `enroll …` in the image, `tests/test_cli.sh` (a check that nothing execs a non-`enroll` command into enroll), every ci.yml build step for `portcullis-enroll` (Rust cache keyed on `enroll/Cargo.lock`, push-only saves), `CLAUDE.md` (the unit-tests line and the enroll notes).

- [ ] **Step 1:** tests first: the `tests/test_cli.sh` and `tests/k8s_parity.py` assertions for the new probe; implement; `bash tests/test_cli.sh`, `bash tests/test_shell_libs.sh`, the runnable parts of `.github/ci/unit-tests-kube-static.sh`, `docker compose … config -q` with a generated `.env`, shellcheck, actionlint.
- [ ] **Step 2:** push; full CI green (every e2e job runs the Rust enroll end to end); rerun once only for a known external flake; commit `enroll: cut over to the Rust binary`.

### Task 21: shadow mode (branch `shadow/enroll-rust` only) and the shadow run

**Files (shadow branch only):** `enroll/src/shadow.rs`, its wiring in `main.rs` behind `ENROLL_SHADOW_UPSTREAM`, `enroll/tests/shadow.rs`; the compose override text goes in the controller's message to main, never into the feature branch.

- [ ] **Step 1:** shadow mode per the design's "Shadow run → enroll": Rust as `enroll` forwards every request byte for byte to `enroll-go` and returns Go's answer exactly; read-only endpoints run for real; mutating endpoints run validate-only behind a `ShadowBackend` wrapper that refuses every mutating backend call (Vault sign / revoke / write / delete / rotate, Keycloak updates), with a test; Go's random values and outcomes adopted (token from the 201 `url`, cookie from `Set-Cookie`, code from `Location`, expiries, the Keycloak outcome); Rust writes no state; it logs only `SHADOW-DIFF {json}` lines (endpoint, port, redacted path, both statuses, differing header names, sha256 of differing values / bodies) and its own lines prefixed `shadow: `. Tests `shadow_returns_upstream_answer`, `shadow_never_calls_a_mutating_backend`, `shadow_diff_line_has_no_secrets` (planted `RDSECRET`).
- [ ] **Step 2:** push the shadow branch (`git push -u git@github.com:porelli/portcullis.git shadow/enroll-rust`); the controller sends main the deploy text (build the shadow image; the override with `enroll-go` = the Go image from `origin/main`, the same env / volumes / networks, no Traefik labels on `enroll-go`; Keycloak, the Hub and Traefik keep talking to `enroll`; `./portcullis invite` runs against `enroll-go` during the shadow; `ACME_STAGING=true`; never the LLDAP `admin` user; how to put the normal stack back) and the reading text (`docker compose logs enroll | grep SHADOW-DIFF`, D4 classes; an allow-side line stops the run), then waits.
- [ ] **Step 3:** each reported diff is classified; an allow-side one becomes a fix on `feat/rust-enroll` (with a test), the shadow branch is rebased and main asked to redeploy; the tally (requests per endpoint, diffs per class) goes into PORTING.md and the PR.

### Task 22: export the diff harness's last green run (second-to-last commit)

- [ ] **Step 1:** after a clean shadow tally and green CI on the cut-over head, download that run's `enroll-diff` artifact, put the export at `enroll/tests/vectors/diff_fixed.json` (≤ 25 MiB; compress only if needed, with a dev-dependency), set the literals in `diff_fixed.rs` (run id, counts) and the PORTING header paragraph; `cargo test --locked` PASS; commit exactly `enroll: export the diff harness's last green run`.

### Task 23: delete the Go code (last commit)

- [ ] **Step 1:** delete `enroll/*.go`, `go.mod`, `go.sum` (incl. `oracle_test.go`, `diffharness*.go`), `tests/enroll_diff/` (record in PORTING.md that `diff_fixed.rs` needs none of it), the `enroll-diff` job, unit-tests' enroll Go steps (the live SSH step runs only the Rust test), enroll from `GO_DFS`, the golang-builder uniformity check and the Go cache key, the Dependabot gomod `/enroll` entry, the `porting-go-tests.sh enroll` call; PORTING tables frozen; CLAUDE.md follows.
- [ ] **Step 2:** `git grep -n enroll -- .github CLAUDE.md` shows no Go-side reference; `cargo test --locked` PASS; commit exactly `enroll: delete the Go code`; push; full CI green on this commit.

### Task 24: docs PR and the core PR

**Files (docs repo, worktree `/Volumes/workspace/portcullis/wt-docs-rust-enroll`, branch `feat/rust-enroll` off `origin/main`):** `docs/operations/hardening.md` (enroll row: Rust, scratch, the healthcheck subcommand, D12's limits), `docs/operations/testing.md` (`enroll-rust`, the vectors, `diff_fixed.rs`, the accepted cases, the live SSH step), the contract only where it says Go or where D16 found a doc / code mismatch (each noted in the PR).

- [ ] **Step 1:** docs PR (`git push -u git@github.com:porelli/portcullis-docs.git feat/rust-enroll`, `gh pr create -R porelli/portcullis-docs`); core PR (`gh pr create -R porelli/portcullis`) with the PORTING link, every accepted deny-side case (input, both answers, why), D12 / D13 / D23 / E13, the shadow tally, the docs PR link. Do not merge.
