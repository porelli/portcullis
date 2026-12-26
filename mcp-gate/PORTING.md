# mcp-gate — Go to Rust port

This document tracks the port of the Go `mcp-gate/` component to Rust (spec `docs/superpowers/specs/2026-12-25-mcp-gate-rust-design.md`, plan `docs/superpowers/plans/2026-12-25-mcp-gate-rust.md`). The Go code is the spec (D16) and is frozen (M4): it gets no fixes, refactors or clock hooks; the only Go files added are the oracle generators (`oracle_*_test.go`, `oracle_frame_test.go`), deleted with the Go code. The Rust crate lives beside the Go code until the cut-over (Task 23) and the deletion (Task 26).

Proof bar B (M2): every allow is equal byte for byte (answers, SSE event sequences, upstream / Hub / JWKS transcripts, access-log lines, state changes). A difference is allowed only on the deny side (both refuse, only the status, body text, JSON-RPC code or `deny:<x>` label differs, side effects identical), listed under "Deny-side classes" and pinned under `tests/vectors/accepted/`, or as one of the reviewed exceptions R1–R6.

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `main` (main.go): argv dispatch — `os.Args[1]` when present, else `serve`; `serve` / `keygen` / `healthcheck`, anything else the usage line on stderr and exit 2 | `src/main.rs` `main`, `cli::command`, `cli::USAGE`, `cli::keygen` (serve and healthcheck: not ported yet, exit 1) | `cli::tests::command_dispatch`, `tests/cli.rs::cli_usage_exit_2` |
| main.go `keygen`: `age.GenerateX25519Identity()`, `fmt.Printf("# created: %s\n# public key: %s\n%s\n", …)` on stdout (later arguments ignored) | `age::keygen(now) -> Result<KeygenOutput, RngError>` (`text()` / `public()`, `Debug` redacted), `cli::keygen`. Rust addition (user ruling Q5): `keygen --out <path>` writes the same text to a new 0600 temp file in the path's directory (`.<name>.tmp-<16 hex>`, `create_new`, mode set explicitly, fsync) renamed over the path, nothing on stdout; refused (exit 1, `mcp-gate: keygen: <path>: …`, never the key) when the path exists and isn't a regular file (a symlink included) or the directory is missing (a failure after the temp file exists — the second check or the rename — removes it). Bare `keygen` prints to stdout; any other argument list after `keygen` — anything but exactly `--out <path>` at argv[2..4] with a non-empty path not starting with `-`: an extra positional, `--out` without a path, `--out=…`, `-out`, a second `--out` — prints the usage line and exits 2 with nothing on stdout (Go would print the key on stdout). An RNG failure exits 1 (E2). The callers (`scripts/lib/mcpgate.sh` `_mcpgate_keygen_docker`, `scripts/lib/kube.sh` `_kube_keygen`) still use stdout: Task 23 moves `_kube_keygen` to `--out` | `tests/age.rs` `keygen_lines_match_go_grep`, `keygen_out_atomic_0600`, `identity_never_in_debug`; `cli::tests::keygen_out_argv`, `cli::tests::write_atomic_cleans_up_after_late_failure` (a test hook puts a directory at the target before the second check, then a non-empty one before the rename: an error, no `.age.key.tmp-*` left) |
| main.go: `env`, `serve`, `healthcheck`, `loadIdentity`, the hub secret, signals, start-up refusals | `cli`, `server` | TODO |
| main.go `newServer`, `newHandler`; gate.go | `server` | TODO |
| logport.go | `logport` | TODO |
| internal/authz keyset.go (`keySet`, `jwksClient`, the JWKS fetch) and what it and Check call of go-jose v4.1.9 (`ParseSigned` compact form with [RS256, ES256], `JSONWebKey.UnmarshalJSON`, `JSONWebKeySet`, `IsPublic` / `Valid`, `Verify`) and go-oidc v3.22.0 (`Verify`'s claims decode, distributed claims, issuer check) | `authz::keyset` (`KeySet::new(url, fetch, clock, log)`, `verify(token)` — the clock is injected, no `now` argument —, `Fetch` / `Answer`, `answer_to_keys`, `http_fetch`, `REFRESH_EVERY` / `REFRESH_EMPTY` / `KEY_MAX_AGE` / `JWKS_MAX_BYTES` / `JWKS_TIMEOUT`); `jose` (`parse_compact`, `parse_jwks`, `verify` / `verify_key`, `id_token`, `check_issuer`, `gate_claims`, `claims`). RS256 through the `rsa` crate (feature `pkcs1v15`, no new crate: Cargo.lock unchanged) after Go's own key checks (2048–4096 bits, odd n, odd 2 ≤ e ≤ 2^31 − 1); ES256 through `p256` (high-S accepted as Go). The signature check runs outside the key set's lock (an `Arc` of the set taken under it, as Go's `find` unlocks before `jws.Verify`). The fetch runs on its own task (Go: `context.WithoutCancel`), its end applied by a drop guard on every exit: a panicking or cancelled fetch is a failed fetch (the flight cleared, its waiters woken, `mcp-gate: JWKS fetch failed: the JWKS fetch did not finish (panicked or cancelled)`; Go has no such case — its panic kills the process). A gzip body (the fetcher asks for gzip as Go's transport does) is decompressed as it streams, so the 1 MiB + 1 read bound holds on the decompressed bytes and stops the compressed read too (Go's `io.LimitReader` over the gzipReader). Fetch-failure log texts can differ from Go's: Go's url.Error may carry a `(Client.Timeout exceeded …)` suffix where Rust says `context deadline exceeded` (both timers are 10 s; Go's winner can vary), and the text for a JWKS URL `url.Parse` refuses is not compared (the URL is the gate's own configuration, never a request's). A gzip JWKS body that decompresses past 1 MiB + 1 and has a bad trailer or corrupt data inside the last ≤ 32 KiB inflate chunk read logs the gzip / flate text (`gzip: invalid checksum`, `flate: corrupt input …`) where Go logs `key set too large` (Rust inflates up to a chunk past the limit before it stops); both refuse the fetch and keep the old set. The `N` of `flate: corrupt input before offset N` is miniz's `total_in` (input consumed by the inflater), where Go's compress/flate reports its `roffset`: the two can differ for the same corrupt stream (text only, both refuse) | `tests/jose.rs` `jwks_vectors`, `jws_vectors`, `claims_vectors`, `rsa_exponent_bound_before_crate`, `keyset_transcripts_match_go`, `jwks_refresh_race_one_fetch`, `jwks_http_fetcher`, `jwks_gzip_body_bounded`, `keyset_fetch_panic_is_a_failed_fetch`, `jose_accepted_pins`; `authz::keyset::tests::verify_runs_without_the_lock`; rust-shared/gocompat/tests/http_client.rs `gzip_bomb_stops_at_the_callers_limit`, `gzip_streamed_equals_whole` |
| internal/authz (authz.go Check, protocol.go) | `authz` | TODO |
| internal/config (config.go, store.go, strict.go, attrs.go) | `config` (Task 8): `parse_gate(&[u8]) -> Result<GateFile, String>` = `DecodeFile` (`GateFile::{file, encode, resources, lookup}`, `Res::{path, metadata_url, allows_client, member}` = the resource's `path` / `pop` and its methods); `decode_cred_file` = `DecodeCredFile`, `CredFile::encode`; `parse_creds(&[u8], &GateFile, Option<&Identity>) -> Result<Creds, String>` = `loadCreds` after the read (the identity is an `Option`, as Go's nil `age.Identity`: the Go tests run without one; production always passes one); `parse_attributes(&[u8], &Log)` = `ParseAttributes`, `parse_attrs` = build()'s attribute step (None with `mcp-gate: ignoring user-attributes.json: <err> (no attribute headers)`); `store::{build, Store::{open, open_with_log, current, poll, run(every)}, Snapshot}` (`Snapshot` keeps Go's fields: `err`, `off`, `file: Option<GateFile>` — the resources and their index —, `creds`, `secrets`, `attrs`; no stamp: the stamps are the store's); `normalize_host(&[u8])`, `valid_hostname`, `valid_username`; `Cred` (`Display` / `Debug` = Go's `String` / `GoString`), `CredKey`, `Secret` (`crate::secret`: `Zeroizing<String>`, `<redacted>`). Modules `file` (wire types via `go_struct!`, `Time`, `decodeStrict`, `encode`), `shape` (`checkShape` / `object` over static type descriptors), `validate`, `creds`, `attrs`, `store`. Stamps: `std::fs::metadata` (stat, symlinks followed), never `symlink_metadata`. D3 (Go map order): checkShape's missing fields name the first in struct order, `limits` walks in struct order, `people` / attrs maps in key order — each one of Go's outcomes (the oracle records the sets). config.go's short ASCII-class regexps (`hostLabel`, `idShape`, `credID`, `headerTok`, `usernameR`, attrs.go's three) are byte checks; `upstreamR` / `originR` (leftmost-first groups) go through `gocompat::regexp`. The store polls on the blocking pool (`run` = Go's 1 s ticker, first poll one interval after open); a poisoned lock keeps the last whole `Arc<Snapshot>` (a writer only swaps whole snapshots) | `tests/config.rs` `config_file_vectors`, `creds_file_vectors`, `user_attributes_vectors` + the Go-test ports; `tests/store.rs` `store_build_vectors`, `store_symlink_stamp_follows`, `err_drops_last_good_and_logs_once`, `creds_errors_never_echo_plaintext`, `open_refuses_a_missing_dir` + the Go-test ports |
| filippo.io/age v1.4.0 as the gate uses it: `ParseIdentities` + loadIdentity's exactly-one-X25519 check (parse.go, x25519.go, internal/bech32; bufio.Scanner's 64 KiB line, the 16 MiB file), `armor.NewReader` (armor.go), `Decrypt` with one identity (age.go `decryptHdr` / `multiUnwrap`, primitives.go, internal/format, internal/stream) read through store.go's `io.LimitReader(maxSecretBytes+1)` | `age::parse_identities(&[u8]) -> Result<Identity, AgeError>` (`ErrorKind::NotExactlyOne` / `NotX25519` = loadIdentity's two texts), `age::decrypt_armored(&Identity, &[u8], max)` and `age::decrypt` (unarmored) `-> Result<Zeroizing<Vec<u8>>, AgeError>` (`Display` "cannot decrypt"; `kind()` = the oracle's class); modules `armor`, `bech32`, `header`, `stream`, `x25519`, `keygen`. The outcome is ported, not Go's lazy reading: every input Go accepts is read to its end, so eager decoding accepts the same set with the same plaintext (an armored refusal may be another class: Go's header parse can fail before its armor reader reaches a later armor fault; both "cannot decrypt"). The plaintext checks (empty, control characters, UTF-8) stay the config's (Task 8). An scrypt stanza is skipped like any non-X25519 stanza, as Go's X25519 identity does (so a file with scrypt and X25519 stanzas is accepted, unlike the testkit's multi-identity expectation). Wiping: the scalar, the HKDF outputs (wrap key, file key, MAC and payload keys) and the plaintext are `Zeroizing`; the AEAD keys are built in a `Zeroizing<Key>` (`age::chacha`) and `ChaCha20Poly1305` wipes its own copy on drop (the crate's `zeroize` feature), `StaticSecret` / `SharedSecret` on drop (x25519-dalek). Still not wiped, for want of an API (no new dependency): the by-value `[u8; 32]` temporary of `StaticSecret::from(**scalar)` (x25519-dalek takes only an owned array), the key moved by value inside `KeyInit::new`, and the internal states of `Hkdf` / `Hmac<Sha256>` (hkdf 0.13 / hmac 0.13 hold the PRK and the keyed pads without zeroize-on-drop) | `tests/age.rs` `key_types_zeroize_on_drop` (compile-time: `ZeroizeOnDrop` on the cipher and the x25519 secrets, `Zeroize` on `Key`), `age_identity_vectors` (51 files), `age_decrypt_vectors` (113 cases: armor, stanzas, low-order / high-bit shares, the 129-argument, 1024-stanza and 2 MiB header bounds, 64 KiB ± 1; refusal classes compared on unarmored inputs), `age_cctv_vectors` (the 147 C2SP testkit files of `tests/vectors/cctv/`, each X25519 identity alone, against Go's record and the testkit's own payload hash) |
| internal/signin (rule.go) | `signin` (Task 8): `Rule` is an enum (`Leaf(String)` / `Group { op: Op, items }`), so Go's malformed nodes (a leaf with items, a group with a leaf or another op) can't be built — `UnmarshalJSON` never makes them either, and only Go's own code could; `Rule::{parse (UnmarshalJSON), marshal, validate (Validate), leaves, satisfied, alternatives, needs_certificate}`; `Methods` = Go's `map[string]bool` of method ids as a 7-bit set (bit i = `METHODS[i]`, Go's `set`), `token_methods`, `key`, `from_key`, `known`, `amr_methods` (rule_test.go's helper: the amr table alone); `Rule` implements `GoDecode` (its `UnmarshalJSON` as a method error) / `GoEncode` for the config's field | `tests/signin.rs` `signin_rule_vectors`, `signin_hub_vectors` + the Go-test ports |
| internal/meta (meta.go) | `meta` | TODO |
| internal/canon (canon.go) | `canon` | TODO |
| internal/confirm (confirm.go, digest.go) | `confirm` | TODO |
| internal/limits (limits.go, inflight.go) | `limits` | TODO |
| internal/accesslog (log.go, read.go) | `accesslog` | TODO |
| internal/hubapi (client.go) | `hubapi` | TODO |
| internal/portcullis (proxy.go) | `portcullis` | TODO |
| internal/bridge (bridge.go, gatestate.go, identity.go, policy.go, upstream.go) | `bridge` | TODO |
| internal/aggregate (aggregate.go, names.go) | `aggregate` | TODO |
| internal/mcpsdk (sdk.go, bridge.go) and go-sdk v1.9.1's reachable subset (M1) | `mcpsdk` | TODO |
| x/sync v0.25.0 singleflight | `singleflight` | TODO |
| (new) supervised long-lived tasks (E1) | `supervise` | TODO |
| (new) secrets in `Zeroizing` buffers, `<redacted>` Debug / Display | `secret` | PARTIAL (Task 8): `Secret` (a `Zeroizing<String>`, `expose`, Debug / Display `<redacted>`) holds the decrypted credentials of `config::Creds`; the other secrets (hub secret, age identity, minted tokens) move here with their tasks |

## gocompat base

`mcp-gate/rust-vendor/gocompat/` is a byte copy of `rust-shared/gocompat/` as of `origin/main` `1dac22ed` (its last change: `f491a934`, enroll's plan 10c), excluding `tests/`, `target/` and `Cargo.lock` (`.github/ci/gocompat-copies.sh`). Additions for mcp-gate are commits titled `gocompat(mcp-gate): …` touching only `rust-shared/gocompat/**`, each followed by `mcp-gate: resync gocompat copies` (MG1); they are additive, so forwarder's and enroll's vectors stay unchanged. Case folding goes only through `gocompat::strings` (M26): `clippy.toml` refuses `str` / `char` `to_lowercase` / `to_uppercase` and every `eq_ignore_ascii_case` in the crate.

| gocompat addition | Commit | Used by |
|---|---|---|
| `gob::decode_page_token(&[u8]) -> Result<Vec<u8>, GobError>` / `encode_page_token(&str) -> Vec<u8>` (the uid is bytes: a Go string holds any bytes; `GobError::text()` / `text_bytes()` = `err.Error()`, `is_go_panic()` (E1), `is_budget()` past `WORK_BUDGET` 2^24 compile steps, past `MAX_VALUE_NESTING` 10,000 nested values or past 2^24 empty map pairs (R6); the text echoes cursor bytes (struct names): never logged or sent, Task 13 answers Go's invalid params only; the uid is returned as `Vec<u8>`, not `String` (accepted 2026-12-25): Task 13's cursor type wraps it) | `gocompat(mcp-gate): gob page tokens` | the aggregate's list cursors (Task 13) |
| `strconv::format_float(f64, fmt: u8, prec: i32, bits: u32) -> String` (Go `FormatFloat`, every format and precision; `bits` 32 = `float32(f)`; Rust's exact digits, a shortest-digit tie broken to even as Go does) | `gocompat(mcp-gate): strconv FormatFloat, Quote vectors` | JCS numbers (`jcs.NumberToJSON`: `'e'` / `'f'`, -1, 64; Task 9 canon) |
| `strconv::quote(&str)` / `quote_bytes(&[u8])` / `quote_rune(char)` (existing; now pinned by mcp-gate's `quote` vector = Go `%q`) | `gocompat(mcp-gate): strconv FormatFloat, Quote vectors` | `%q` in the protocol errors, config error texts and log lines |
| `base64::RAW_URL_LENIENT` (= `Encoding::RAW_URL`, Go `RawURLEncoding`: non-zero trailing bits accepted; `.strict()` = `RawURLEncoding.Strict()`) and `base64::URL_PADDED` (= `Encoding::URL`, Go `URLEncoding`); CR / LF skipped by every decoder and `std_encode` (both existing), all pinned by mcp-gate's `base64_mcp` vector | `gocompat(mcp-gate): base64 RAW_URL_LENIENT, URL_PADDED` | JWS segments and JWK fields (go-jose / go-oidc, Task 7), go-sdk's padded cursor (Task 13), the log cursor (`RawURLEncoding` encode, `.Strict()` decode; Task 10), age (`RawStdEncoding.Strict()`, Task 6), Basic auth (`std_encode`, Task 16) |
| `strings::to_lower_simple(char) -> char` (Go `unicode.ToLower`, the rune-level simple mapping); `strings::to_lower` / `to_lower_str` (Go `strings.ToLower`: rune by rune, `AΣ` → `aσ`, never Rust's full mapping) and `equal_fold` (Go `strings.EqualFold`), existing, audited against Go 1.27.5's source and documented; all pinned by mcp-gate's `fold` vector | `gocompat(mcp-gate): strings to_lower_simple, fold audit` | every fold site (M26): the policy globs, attribute header and user keys, `uniqueFoldedKeys` / the SDK field names, the aggregate's names and delegates, usernames, the `Bearer` scheme (`equal_fold`), content types |
| `rand_text::text(fill: impl FnOnce(&mut [u8; 26]) -> Result<(), RngError>) -> Result<String, RngError>` (Go `crypto/rand.Text`: 26 bytes, each `base32alphabet[b % 32]`; the CSPRNG is the caller's `fill` — gocompat has none and adds no dependency —, mcp-gate passes `getrandom`; `RngError` = E2's 503; the raw bytes zeroed) | `gocompat(mcp-gate): rand_text` | session ids (Task 14), gate states (Task 16), `X-Portcullis-Gate-Request` (Task 16) |
| `gotime::Time::is_zero()` (Go `t.IsZero()`: 0001-01-01T00:00:00Z whatever the zone). The rest of the gate's time use exists: `parse_rfc3339` / `parse_rfc3339_nano`, `format_rfc3339` / `_nano` of `t.UTC()`, the `unix` / `nsec` / `offset` fields (`Unix()`, `Nanosecond()`); `Truncate(time.Second).Add(time.Second)` is `unix + 1, nsec 0`. The chain is pinned by mcp-gate's `time_mcp` vector. No other time formatting or parsing is reachable: the keygen header, the access-log `time`, seekTime's key and `Cred`'s `String()` all format UTC RFC3339; token `exp` / `iat` / `nbf` are JSON numbers (go-jose `jwt.NumericDate`, compared with the leeway, never formatted; go-oidc runs with `SkipExpiryCheck`) | `gocompat(mcp-gate): gotime IsZero` | the log port's `from` (Task 10), the access log's read / seek / line time (Task 10), the config's minted_at (Task 8), hubapi's expires_at (Task 11), keygen's `# created:` (Task 6) |
| `http::client` (feature `http-client`; moved from enroll's `goclient`, enroll now uses it): `Client::new(ClientConfig { name, service, dial_timeout, keep_alive, disable_compression, max_idle_conns, max_idle_conns_per_host (0 = Go's 2), idle_conn_timeout, response_header_timeout })` (`ClientConfig::default()` = enroll's Vault transport), `Client::send(Request, deadline)` with `Request.body: Body` naming Go's construction: `None` (nil / NoBody), `InMemory` (NewRequest with a bytes / strings reader: GetBody, empty = NoBody; hubapi), `Opaque` (a known `ContentLength`, no GetBody; empty = `outgoingLength()` -1, chunked or probed like `Unknown`) and `Unknown` (`ContentLength` -1, no GetBody). **Task 15's `Hub.Serve` port must pass `Body::Opaque`**: proxy.go hands NewRequestWithContext the gate's `io.NopCloser(bytes.NewReader(body))` and copies `ContentLength`, so Go never retries or follows a 307 / 308 for anything it forwards, an empty GET / DELETE included (`nopcloser_*` cases). (No redirect followed = `ErrUseLastResponse`; a 301–303 Location is parsed, and so is a 307 / 308 one unless the body has no GetBody (`Opaque` / `Unknown`): redirectBehavior returns that response as it is; on a pooled connection the server dropped, `shouldRetryRequest`: re-sent once on a new connection only for a rewindable body (`None` / `InMemory`) and, past the write, a replayable request (GET / HEAD / OPTIONS / TRACE or an `Idempotency-Key` / `X-Idempotency-Key` header, the key as given); Go's write order, chunked framing and the GET-family 1-byte probe; `Accept-Encoding: gzip` and gunzip only without `disable_compression`; Go's MaxIdleConns oldest-evicted / per-host newest-dropped pool), `Response { status, status_text, content_length, header, body: BodyStream }` with `BodyStream::next_chunk` (streaming; an error repeats on later calls) / `read_all`, `ClientError::text()` (Go's `*url.Error` text; `Deadline` for the caller's own context text), and `http::header::{valid_field_name, valid_field_value}` (ungated; httpguts). Every header name / value Go's transport refuses — plain and secret slots, every byte 0x00–0xff — is refused with Go's text before dialing. Pinned by mcp-gate's `http_client_mcp` vector (`TestOracleGocompatHTTPClient`: the proxy / bridge / hubapi transports, 1422 cases incl. five 256-byte header sweeps, the four body kinds (proxy.go's NopCloser as `nopcloser`), the retry and redirect shapes, the 10 MiB header limit, chunk-size / non-data limits and a closed-port dial, whose errno text is compared only up to `connect: ` because it is the OS's). enroll change: its old client let CR / LF through in secret header slots (Go refuses them); now refused | `gocompat(mcp-gate): Go's HTTP client in gocompat (moved from enroll)` | the proxy and bridge upstreams (Tasks 15–16), hubapi (Task 11), healthcheck |
| `http::server` streaming: `Body::writer() -> ResponseWriter` (Go's `http.ResponseWriter` during the handler: `header()`, `write_header(code)`, `write(&[u8]) -> Result<usize, WriteError>`, `flush()` = `http.Flusher` / `FlushError`, `set_read_deadline(Option<Instant>)` = `ResponseController.SetReadDeadline`; `WriteError::{BodyNotAllowed, ContentLength, Hijacked, Conn, Panicked}`, `text()` = Go's error texts for the first three); Go's framing: the 2048-byte buffer, chunked once flushed before a length, the header snapshot at the first write (later header changes count only as trailers), `conn.bufw`'s 4 KiB flushes, an invalid code = Go's panic (logged, nothing more sent); `Body::read_timed_out()` (`net.Error.Timeout()` of the last body read: main.go's 408); `Request::client_gone()` (`Context().Done()`: the background read's EOF / error, or a read deadline the handler set after the body's end). Fix to the existing background read: it now clears the read deadline when it starts, as `startBackgroundRead` does (before, the request's `ReadTimeout` also cancelled the context, which Go never does); `Config::max_conns`: `max_conns: Some(8192)` is the plan's `max_connections` (E6, ruled: this field, no second one; enroll builds `Config` without `..`), wired by the server task, not yet by `mcp-gate/src`; its permit travels with the socket and is released when it closes. A failed body write closes the socket at once while the handler runs on (chunkWriter.Write's `rwc.Close()`), releasing the slot; later reads and writes fail with `use of closed network connection`; every panic path ends with finalFlush; body reads fail after the emulated WriteHeader panic (no `100 Continue`). Pinned by mcp-gate's `http_server_stream` vector (`TestOracleGocompatHTTPServerStream`, 75 cases incl. `log_write_timeout_closes`, replayed on tokio's paused clock) | `gocompat(mcp-gate): streaming responses, read deadlines and disconnects`, `gocompat(mcp-gate): a failed body write closes the socket at once, releasing its slot` | the main and log servers (Tasks 10, 15–17): the streamed MCP answers, the 408 body read, the log port's follow |

## JSON call sites

Every JSON decode or encode in the crate names its mode (M9, MG4) in a comment and here: `stdlib` (encoding/json: the claims, hubapi, `CallParams`, the config typed decode, the keyset container, `mcpsdk.Name`, `InitializeVersion`, the `_meta` check, the `InputRequired` round trip), `segmentio` (go-sdk's `internal/json`: exact keys, first value only, trailing bytes accepted, max depth 1000), `jose16` (go-jose's Go 1.6 fork: case-sensitive, duplicates refused; JWKs and JWS headers).

| Rust call site | Mode | Go call site |
|---|---|---|
| `jose::parse_jwks` (`RawSet`) | stdlib | keyset.go `fetch`: `json.Unmarshal(b, &set)` into `jose.JSONWebKeySet` |
| `jwk::JwkElem::decode_go` → `parse_jwk` (`RawJwk`) | jose16 | go-jose jwk.go `JSONWebKey.UnmarshalJSON`: `json.Unmarshal(data, &raw)` |
| `jwk::B64::decode_jose16` | jose16 | go-jose encoding.go `byteBuffer.UnmarshalJSON` |
| `jws::parse_compact` (protected header) | jose16 | go-jose jws.go `parseSignedCompact` → `json.Unmarshal(rawProtected, &protected)` (`rawHeader`) |
| `jws::member_string`, the x5c / other members, `crit`, `b64` | jose16 | go-jose shared.go `rawHeader.getString` / `sanitized` / `getCritical` / `getB64` |
| `claims::id_token` (`RawIdToken`, `ClaimSource`) | stdlib | go-oidc verify.go `json.Unmarshal(payload, &token)` |
| `claims::OidcAudience`, `claims::json_number` (`JsonTime`) | stdlib | go-oidc oidc.go `audience.UnmarshalJSON`, `jsonTime.UnmarshalJSON` |
| `claims::gate_claims` (`RawClaims`), `claims::Amr` | stdlib | authz.go `idt.Claims(&c)`, `amr.UnmarshalJSON` |
| `claims::JwtAudience` | jose16 | go-jose jwt/claims.go `Audience.UnmarshalJSON` |
| `claims::NumericDate` | none (`strconv.ParseFloat` of the bytes) | go-jose jwt/claims.go `NumericDate.UnmarshalJSON` |
| `config::file::decode_strict` (`json::valid`, then `unmarshal_bytes` into `File` / `CredFile`) | stdlib | strict.go `decodeStrict`: `json.Valid(b)`, `json.Unmarshal(b, v)` (`UnmarshalTypeError.Field` → `<Field>: wrong type`) |
| `config::shape::object` (`Decoder::token`, `decode_raw`) | stdlib | strict.go `object`: `json.NewDecoder`, `Token`, `Decode(&json.RawMessage)` |
| `config::shape::check` (`Slice<RawMessage>`) | stdlib | strict.go `checkShape`: `json.Unmarshal(raw, &[]json.RawMessage)` |
| `config::Time::parse_json` / `Time::decode_go` | stdlib | config.go `Time.UnmarshalJSON`: `json.Unmarshal(b, &s)` |
| `config::file::encode` (`marshal_indent`, `Time::encode_go`) | stdlib | config.go `encode`: `json.MarshalIndent(v, "", "  ")` (time.Time's `MarshalJSON`) |
| `config::parse_attributes` (`Doc`) | stdlib | attrs.go `ParseAttributes`: `json.Unmarshal(b, &doc)` |
| `signin::Rule::parse` (`Decoder::use_number`, `token`) | stdlib | rule.go `UnmarshalJSON` / `decodeRule`: `json.NewDecoder`, `UseNumber`, `Token` |
| `signin::Rule::encode_go` / `marshal` | stdlib | rule.go `MarshalJSON` (`json.Marshal` of the leaf / `{op, items}`) |

## go-sdk reachability

Each go-sdk v1.9.1 function reachable from the gate's `main` (MG5; `.github/ci/mcp-gate-sdk-reach.sh`, callgraph `-algo vta` at `CALLGRAPH_VERSION` in `.github/ci/rust-tools.env`, walked from the gate's `main` and `init`) is ported (Rust path) or left out with its reason.

Row format (the script parses it): `| <file>:<line> | `<function>` | <Rust path> | <left out because> |`, exactly one of the last two cells filled. `<file>:<line>` is the function's declaration relative to the go-sdk module root (`mcp/server.go:123`); `<function>` is its SSA name with `github.com/modelcontextprotocol/go-sdk/` dropped (`(*mcp.Server).AddTool`, a closure `mcp.NewServer$1`, a generic function by its origin, no type arguments); synthetic wrappers are not listed. The script prints a missing function as a row to paste, a row with neither or both cells filled, and a row no longer reachable. It is report-only (exit 0) until Task 15 sets `MCP_GATE_SDK_REACH_STRICT=1` in CI, when any of these fails.

| file:line | function | Rust | Left out because |
|---|---|---|---|
| (none yet) | | | |

## Go test → Rust test mapping

All 160 `func Test…` of `mcp-gate/**/*_test.go` (157 names: `TestConfirmationShape` is in three packages and `TestConfirmRateLimit` in two, one row each covering every package) and their two literal `t.Run` subtests, plus the oracle generators `TestOracle<Area>` (`oracle_<area>_test.go`, ruling MG2), each a row whose Rust cell is `none: an oracle generator …` (`.github/ci/porting-go-tests.sh` skips only the exact name `TestOracle`). The Rust cell is `TODO` until the test is ported. The table-driven subtests with non-literal names are listed after the table.

| Go test | Rust test | Go file |
|---------|-----------|---------|
| `TestOracleVersion` | none: an oracle generator (the frame's own `version` vector, Task 2), not a behaviour test; deleted with the Go code | oracle_version_test.go |
| `TestOracleGocompatJSON` | none: an oracle generator (gocompat's `json_segmentio` / `json_jose16` / `json_stdlib_mcp` vectors, replayed by rust-shared/gocompat/tests/json_modes.rs; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGobPageToken` | none: an oracle generator (gocompat's `gob_page_token` vector: go-sdk's decodeCursor / encodeCursor by go:linkname over 3520 cursors plus 21 large generated ones (recipe, length, FNV-1a 64: compile work, compile depth across the memo, value nesting, empty map pairs), replayed by rust-shared/gocompat/tests/gob.rs `gob_page_token_vectors`; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGocompatStrconv` | none: an oracle generator (gocompat's `strconv_float` vector: FormatFloat on 12,831 float64 bit patterns — RFC 8785 Appendix B, 2^53 ± k, powers of ten and neighbours, subnormals, float32 edges, ties, seeded random — in 13 formats at prec -1 and, for the 2,831 hand cases and 600 random ones, at 139 fixed precisions; and its `quote` vector: Quote = `%q` over IsPrint's 741 ranges, 11,060 strings (every boundary rune, escapes, invalid UTF-8, seeded random), plus QuoteRune on 4,385 runes; replayed by rust-shared/gocompat/tests/strconv_mcp.rs `strconv_float_vectors` / `quote_vectors`; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGocompatBase64` | none: an oracle generator (gocompat's `base64_mcp` vector: DecodeString on 4,119 inputs — valid encodings, every symbol as the last of a 2- / 3-symbol tail, CR / LF / CRLF at every position, padding and garbage errors, 3000 seeded mutations — and EncodeToString on 245, over Std / URL / RawStd / RawURL and each Strict(); replayed by rust-shared/gocompat/tests/base64_mcp.rs `base64_mcp_vectors`; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGocompatFold` | none: an oracle generator (gocompat's `fold` vector: unicode.ToLower / ToUpper / SimpleFold of the 2,996 runes with a mapping (every other rune maps to itself), and strings.ToLower / EqualFold on 24,212 pairs — every fold-orbit pair alone and in context, each rune against its lower / upper case, AΣ / aσ, final sigma, Kelvin, long s, dotted i, ß, invalid UTF-8, 3000 seeded case variants; replayed by rust-shared/gocompat/tests/fold.rs `fold_vectors`; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGocompatTime` | none: an oracle generator (gocompat's `time_mcp` vector: time.Parse RFC3339Nano and RFC3339 on 3,553 inputs — the zero time in every spelling, year 0 / 1 / 9999 edges with offsets, fractions, leap seconds, seeded valid times and mutations — with Unix(), Nanosecond(), the zone offset, IsZero(), accesslog.Read's round-up to the next second and the UTC RFC3339 / RFC3339Nano texts; replayed by rust-shared/gocompat/tests/time_mcp.rs `time_mcp_vectors`; Task 3), not a behaviour test; deleted with the Go code | oracle_gocompat_test.go |
| `TestOracleGocompatHTTPClient` | none: an oracle generator (gocompat's `http_client_mcp` vector: Go's http.Client with the gate's transports — proxy.go's, bridge.go's and hubapi/client.go's, value for value, plus hubapi's with a 300 ms ResponseHeaderTimeout — and CheckRedirect = ErrUseLastResponse, against a recording raw server, on 1,366 cases: the request bytes (Host, User-Agent, Content-Length vs chunked and the GET / DELETE body probe, sorted headers, trimmed values, the excluded keys, no Accept-Encoding under DisableCompression), the refusal of every byte 0x00–0xff in a header name and in a value (Review Focus 4), redirects returned unfollowed, the response framings and their faults, 1xx answers, ResponseHeaderTimeout and connection reuse; replayed by rust-shared/gocompat/tests/http_client.rs `http_client_mcp_vectors`; Task 4), not a behaviour test; deleted with the Go code | oracle_httpclient_test.go |
| `TestOracleGocompatHTTPServerStream` | none: an oracle generator (gocompat's `http_server_stream` vector: Go's net/http server built by the gate's own `newServer` and `newLogServer` + `newBoundedListener`, on 75 cases of a scripted handler — header Set / Add / Del, WriteHeader, Write, Flush (http.Flusher), ResponseController.SetReadDeadline, io.ReadAll, main.go's body read with its 408, Context().Done() against a timer, http.Error — over a raw client that writes steps (bytes, a half-close, a close), reads slowly or not and snapshots what it has read at set times: the bytes on the wire (Date by shape), how the read ended, the snapshot counts and the handler's events (Write result classes, read counts and timeout class, Done or timer); Flush's chunked framing, the 2048-byte buffer, conn.bufw's 4 KiB flushes, the header snapshot and trailers, HEAD / 204 / 304 / HTTP/1.0 / 100-continue, the read deadline cleared by the background read, disconnects, a write timeout closing the socket while the handler runs (whether the client's read had ended at each snapshot; only the answer's head where the OS's buffers decide the rest); replayed by rust-shared/gocompat/tests/http_server_stream.rs `http_server_stream_vectors` on tokio's paused clock; Task 5), not a behaviour test; deleted with the Go code | oracle_httpstream_test.go |
| `TestOracleAge` | none: an oracle generator (mcp-gate's `age_identity` vector: loadIdentity's class and recipient over 51 identity files — comments, blank lines, CR / CRLF, case, several identities, a hybrid one, malformed Bech32, the scanner's 64 KiB line and the 16 MiB file edges; and its `age_decrypt.json.gz` vector: 113 age files built from seeded randomness with x/crypto's primitives — armor variants, stanza variants, low-order and high-bit shares, header bounds, 64 KiB ± 1 —, Go's accept + plaintext sha256 or refusal class, armored ones also through store.go's real `decrypt`, plus every C2SP testkit file of tests/vectors/cctv/ with each X25519 identity alone; replayed by tests/age.rs `age_identity_vectors` / `age_decrypt_vectors` / `age_cctv_vectors`; Task 6), not a behaviour test; deleted with the Go code | internal/config/oracle_age_test.go |
| `TestOracleJOSE` | none: an oracle generator (mcp-gate's `jose_keys` vector: the 15 fixture RSA keys, 1024–16384 bits and exponents 3 … 2^61 − 1, made once with MCP_GATE_ORACLE_KEYGEN=1 by a seeded prime search, test-only, RDSECRET1; `jwks`: 231 key-set answers through keySet.fetch — the stdlib container, every kty, use / alg, RSA sizes / exponents / private keys valid and not, EC lengths and off-curve points, OKP, oct, AKP, x5c / x5t / x5t#S256 / x5u, duplicates, one bad key, the 1 MiB bound — the kept keys and keySet.find per kid × alg; `jws`: 165 compact tokens through VerifySignature on a loaded set (alg forms, kid, crit, b64, jwk, x5c, duplicate / case-variant header keys, base64 trailing bits, RS256 over every size and exponent, ES256 high-S and r / s at 0 and ≥ n) and go-oidc's Verify as Check configures it; `claims`: 223 payloads through go-oidc's Verify and the gate's claims decode; `keyset`: 16 VerifySignature transcripts (68 steps) under an injected clock with a scripted fetcher — fetches, results, log lines; replayed by tests/jose.rs; Task 7), not a behaviour test; deleted with the Go code | internal/authz/oracle_jose_test.go |
| `TestOracleConfig` | none: an oracle generator (mcp-gate's `config_file.json.gz` vector: DecodeFile + Encode + each resource's Path on 3,376 gate files (251 accepted) — mutations of the shared vector's members and values, every validation rule's edges, JSON shape faults; the 5 cases with several Go outcomes (map order, D3) run 1,000 times and their sorted outcome sets recorded — plus NormalizeHost / ValidHostname / ValidUsername on 67 hosts; `creds_file.json.gz`: DecodeCredFile + Encode on 299 files (20 accepted) and 76 store builds (build() over the three files with the gate's identity, another or none; ciphertexts of seeded age files; plaintext refusals; plaintexts recorded as sha256 only, RDSECRET6; the attribute step and its log lines); `user_attributes.json.gz`: ParseAttributes on 142 documents (3 with several outcomes), the log lines and Headers; replayed by tests/config.rs `config_file_vectors` / `creds_file_vectors` / `user_attributes_vectors` and tests/store.rs `store_build_vectors`; Task 8), not a behaviour test; deleted with the Go code | internal/config/oracle_config_test.go |
| `TestOracleSignin` | none: an oracle generator (mcp-gate's `signin_rule.json.gz` vector: UnmarshalJSON on 459 rule texts, hand-written and seeded (275 decode errors, 55 that Validate accepts), then Marshal, Validate, Leaves, Alternatives, NeedsCertificate and Satisfied over all 128 method sets; TokenMethods on 207 cases; Key / FromKey on 13 keys; replayed by tests/signin.rs `signin_rule_vectors`; Task 8), not a behaviour test; deleted with the Go code | internal/signin/oracle_signin_test.go |
| `TestPortcullisThroughGate` | TODO | gate_aggregate_test.go |
| `TestPortcullisLimits` | TODO | gate_aggregate_test.go |
| `TestAggregateThroughGate` | TODO | gate_aggregate_test.go |
| `TestConfirmationIDLogged` | TODO | gate_aggregate_test.go |
| `TestConfirmationShape` | TODO | gate_confirm_test.go, internal/bridge/bridge_4_test.go, internal/confirm/confirm_test.go |
| `TestConfirmRateLimit` | TODO | gate_confirm_test.go, internal/confirm/confirm_test.go |
| `TestGateEndToEnd` | TODO | gate_test.go |
| `TestGateHubFailClosed` | TODO | gate_test.go |
| `TestUnloggableToolCallRefused` | TODO | gate_test.go |
| `TestLimitsHTTP` | TODO | gate_test.go |
| `TestRequestIDNotForgeable` | TODO | gate_test.go |
| `TestRefusalFloodKeepsRoomForCalls` | TODO | gate_test.go |
| `TestParseCallStrict` | TODO | gate_test.go |
| `TestFallbackDecision` | TODO | gate_test.go |
| `TestToolCallLineReservedBeforeForwarding` | TODO | gate_test.go |
| `TestParallelMaxBodiesBounded` | TODO | gate_test.go |
| `TestAccessLogLine` | TODO | internal/accesslog/log_test.go |
| `TestFileMode` | TODO | internal/accesslog/log_test.go |
| `TestRedactThenClip` | TODO | internal/accesslog/log_test.go |
| `TestPrune` | TODO | internal/accesslog/log_test.go |
| `TestUnhealthyAfterFailing` | TODO | internal/accesslog/log_test.go |
| `TestQueueFull` | TODO | internal/accesslog/log_test.go |
| `TestLowPriorityKeepsRoom` | TODO | internal/accesslog/log_test.go |
| `TestConfirmationIDKey` | TODO | internal/accesslog/log_test.go |
| `TestReservationNeverDropped` | TODO | internal/accesslog/log_test.go |
| `TestReserveRefusedWhileWriterFailsOrStalls` | TODO | internal/accesslog/log_test.go |
| `TestSeekTimeIsLogarithmic` | TODO | internal/accesslog/read_test.go |
| `TestReadPagesAndCursor` | TODO | internal/accesslog/read_test.go |
| `TestCursorExpiresOnEveryRewrite` | TODO | internal/accesslog/read_test.go |
| `TestPruneRenewsTheGeneration` | TODO | internal/accesslog/read_test.go |
| `TestParseCursor` | TODO | internal/accesslog/read_test.go |
| `TestToolNames` | TODO | internal/aggregate/aggregate_test.go |
| `TestNameTableCollisions` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateList` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateDropsAppOnPopulationChange` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregatePerUpstreamRule` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateUpstreamDown` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateCallRouting` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateFanout` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateNeverHasAdminTools` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateNamesNotSpoofable` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregatePerUpstreamLimits` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateRefusals` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateClientPerUpstream` | TODO | internal/aggregate/aggregate_test.go |
| `TestForwardChecksClient` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateListSizeBounded` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateDroppedToolIsUnknown` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateHubRPCError` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateExpiringPerUpstream` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateExpiringDropsCachedList` | TODO | internal/aggregate/aggregate_test.go |
| `TestAggregateReconcileDropsByClient` | TODO | internal/aggregate/aggregate_test.go |
| `TestTokenMatrix` | TODO | internal/authz/authz_test.go |
| `TestAIClientNotOnAdminResource` | TODO | internal/authz/authz_test.go |
| `TestUnknownKidThrottled` | PARTIAL (Check's 401 lands with Check): the keyset part by tests/jose.rs `keyset_transcripts_match_go` (`unknown_kid_throttled_60s`, `unknown_kid_after_throttle_fetches`, `before_first_success_5s`) and `jwks_refresh_race_one_fetch` (64 unknown-kid verifies, one fetch) | internal/authz/authz_test.go |
| `TestRemovedKeyDropped` | PARTIAL (Check's 401 lands with Check): the keyset part by `keyset_transcripts_match_go` (`rotation_key_removed_at_refresh`, `stale_failed_fetch_keeps_set`, `stale_bad_set_keeps_set`) | internal/authz/authz_test.go |
| `TestJWKSOnlyPublicSigningKeys` | PARTIAL (Check's 401 lands with Check): the key filter by `jwks_vectors` (oct / private / encryption keys dropped, `find` per kid × alg) and `jws_vectors` (HS256 refused) | internal/authz/authz_test.go |
| `TestFromHTTPHostOnly` | TODO | internal/authz/authz_test.go |
| `TestQueryTokenAndKidConfusion` | TODO | internal/authz/authz_test.go |
| `TestJWKSRedirectRefused` | PARTIAL (Check's 401 and the caller's-client variant land with Check / the server): the fetcher by `jwks_http_fetcher` (a 302 never followed → `HTTP 302`, a bad Location's Go text, the 1 MiB bound, the request line and Accept) and `keyset_transcripts_match_go` (`redirect_and_statuses`) | internal/authz/authz_test.go |
| `TestRequestTargetStrict` | TODO | internal/authz/authz_test.go |
| `TestUsernameASCIIOnly` | TODO | internal/authz/authz_test.go |
| `TestTokenNeverCountsCertificates` | TODO | internal/authz/authz_test.go |
| `TestPopulationBeforeSignInRule` | TODO | internal/authz/authz_test.go |
| `TestImpersonatedTokenRefused` | TODO | internal/authz/authz_test.go |
| `TestProtocolVersions` | TODO | internal/authz/protocol_test.go |
| `TestHeaderBodyMismatch` | TODO | internal/authz/protocol_test.go |
| `TestConfirmOutcomeDecision` | TODO | internal/bridge/bridge_3b_test.go |
| `TestMintRateLimited` | TODO | internal/bridge/bridge_3b_test.go |
| `TestEventRequestID` | TODO | internal/bridge/bridge_3b_test.go |
| `TestForwardsCanonicalArguments` | TODO | internal/bridge/bridge_3b_test.go |
| `TestConfirmContinuation` | TODO | internal/bridge/bridge_4_test.go |
| `TestGateStateExpiry` | TODO | internal/bridge/bridge_4_test.go |
| `TestGateStatePerUserCap` | TODO | internal/bridge/bridge_4_test.go |
| `TestGateStateStoreFull` | TODO | internal/bridge/bridge_4_test.go |
| `TestElicitWait` | TODO | internal/bridge/bridge_4_test.go |
| `TestContinuationLogsConfirmation` | TODO | internal/bridge/bridge_4_test.go |
| `TestIdentityAppToken` | TODO | internal/bridge/bridge_test.go |
| `TestIdentityHeaders` | TODO | internal/bridge/bridge_test.go |
| `TestClientHeadersNeverForwarded` | TODO | internal/bridge/bridge_test.go |
| `TestNoCredentialNeverAnonymous` | TODO | internal/bridge/bridge_test.go |
| `TestMintNoAccount` | TODO | internal/bridge/bridge_test.go |
| `TestMintWaitSharedPerPerson` | TODO | internal/bridge/bridge_test.go |
| `TestToolFilterThroughGate` | TODO | internal/bridge/bridge_test.go |
| `TestAnnotationAddsConfirmThroughGate` | TODO | internal/bridge/bridge_test.go |
| `TestServerToClientRequests` | TODO | internal/bridge/bridge_test.go |
| `TestServerToClientRequestsMultiRoundTrip` | TODO | internal/bridge/bridge_test.go |
| `TestSessionsBoundToPerson` | TODO | internal/bridge/bridge_test.go |
| `TestUpstreamProtocolNegotiation` | TODO | internal/bridge/bridge_test.go |
| `TestLeaverPooledSessionClosed` | TODO | internal/bridge/bridge_test.go |
| `TestResultTooLargeAndTimeout` | TODO | internal/bridge/bridge_test.go |
| `TestServeResourceRefusals` | TODO | internal/bridge/bridge_test.go |
| `TestDestructiveMapBounded` | TODO | internal/bridge/bridge_test.go |
| `TestInputRoundCapped` | TODO | internal/bridge/bridge_test.go |
| `TestDownstreamSessionsCapped` | TODO | internal/bridge/bridge_test.go |
| `TestTransportExactUpstreamPath` | TODO | internal/bridge/bridge_test.go |
| `TestMatch` | TODO | internal/bridge/policy_test.go |
| `TestToolFilter` | TODO | internal/bridge/policy_test.go |
| `TestStarMethodMatchesMissing` | TODO | internal/bridge/policy_test.go |
| `TestAnnotationAddsConfirmNeverRemoves` | TODO | internal/bridge/policy_test.go |
| `TestURLElicitationHosts` | TODO | internal/bridge/policy_test.go |
| `TestSameMeaningSameBytes` | TODO | internal/canon/canon_test.go |
| `TestRefusesWhatCantRoundTrip` | TODO | internal/canon/canon_test.go |
| `TestVectorRoundTrip` | tests/config.rs `vector_round_trip` | internal/config/config_test.go |
| `TestStrictDecodeRefuses` | tests/config.rs `strict_decode_refuses` (the gate-file cases) | internal/config/config_test.go |
| `TestStrictDecodeRefuses/creds/` | tests/config.rs `strict_decode_refuses` (the `creds/` cases, through `decode_cred_file`) | internal/config/config_test.go (`t.Run("creds/"+name, …)`: the literal prefix is the listed name) |
| `TestCompanionNeverOnFixedCoreHost` | tests/config.rs `companion_never_on_fixed_core_host` | internal/config/config_test.go |
| `TestConfigMissingVsCorrupt` | tests/store.rs `config_missing_vs_corrupt` | internal/config/config_test.go |
| `TestReloadSameSizeSameSecond` | tests/store.rs `reload_same_size_same_second` | internal/config/config_test.go |
| `TestPollRuns` | tests/store.rs `poll_runs` (`Store::run` on tokio's real clock) | internal/config/config_test.go |
| `TestCredentialsDecrypted` | tests/store.rs `credentials_decrypted` | internal/config/config_test.go |
| `TestCredentialForUnknownResourceIgnored` | tests/store.rs `credential_for_unknown_resource_ignored` | internal/config/config_test.go |
| `TestResourceLookupNormalised` | tests/config.rs `resource_lookup_normalised` | internal/config/config_test.go |
| `TestResourceMembership` | tests/config.rs `resource_membership` | internal/config/config_test.go |
| `TestAttributes` | tests/config.rs `attributes` (parse and headers) and tests/store.rs `store_attributes` (through the store) | internal/config/config_test.go |
| `TestValidUsernameMatchesHub` | tests/config.rs `valid_username_matches_hub` | internal/config/config_test.go |
| `TestConfigV2Strict` | tests/config.rs `config_v2_strict` (the refusals) | internal/config/config_test.go |
| `TestConfigV2Strict/ok/` | tests/config.rs `config_v2_strict` (the `ok/` cases) | internal/config/config_test.go (`t.Run("ok/"+name, …)`: the literal prefix is the listed name) |
| `TestConfigRefusesCodeOnlyRule` | tests/config.rs `config_refuses_code_only_rule` | internal/config/config_test.go |
| `TestRuleDecodeErrorNamesPath` | tests/config.rs `rule_decode_error_names_path` | internal/config/config_test.go |
| `TestArgsDigestCanonical` | TODO | internal/confirm/confirm_test.go |
| `TestPreview` | TODO | internal/confirm/confirm_test.go |
| `TestConfirmBinding` | TODO | internal/confirm/confirm_test.go |
| `TestConfirmFailClosed` | TODO | internal/confirm/confirm_test.go |
| `TestConfirmTooLong` | TODO | internal/confirm/confirm_test.go |
| `TestConfirmNotConfirmable` | TODO | internal/confirm/confirm_test.go |
| `TestConfirmElicitationAnswer` | TODO | internal/confirm/confirm_test.go |
| `TestConsumedConfirmationID` | TODO | internal/confirm/confirm_test.go |
| `TestMint` | TODO | internal/hubapi/client_test.go |
| `TestFailClosed` | TODO | internal/hubapi/client_test.go |
| `TestNewRefuses` | TODO | internal/hubapi/client_test.go |
| `TestCreateConfirmation` | TODO | internal/hubapi/client_test.go |
| `TestConsumeConfirmation` | TODO | internal/hubapi/client_test.go |
| `TestInFlightCaps` | TODO | internal/limits/inflight_test.go |
| `TestResourcePerMinute` | TODO | internal/limits/limits_test.go |
| `TestBurst` | TODO | internal/limits/limits_test.go |
| `TestToolCallsPerMinute` | TODO | internal/limits/limits_test.go |
| `TestPersonAcrossResources` | TODO | internal/limits/limits_test.go |
| `TestRefusalConsumesNothing` | TODO | internal/limits/limits_test.go |
| `TestConfirmAndMint` | TODO | internal/limits/limits_test.go |
| `TestLimitsFollowTheFile` | TODO | internal/limits/limits_test.go |
| `TestSweepForgetsIdle` | TODO | internal/limits/limits_test.go |
| `TestConcurrent` | TODO | internal/limits/limits_test.go |
| `TestProtectedResourceMetadata` | TODO | internal/meta/meta_test.go |
| `TestPortcullisProxy` | TODO | internal/portcullis/proxy_test.go |
| `TestPortcullisProxyFailures` | TODO | internal/portcullis/proxy_test.go |
| `TestPeopleSession` | TODO | internal/portcullis/proxy_test.go |
| `TestRuleSharedVectors` | tests/signin.rs `signin_hub_vectors` | internal/signin/rule_test.go |
| `TestTokenMethodsDropCertificates` | tests/signin.rs `token_methods_drop_certificates` | internal/signin/rule_test.go |
| `TestTokenMethodsCountsTOTP` | tests/signin.rs `token_methods_counts_totp` | internal/signin/rule_test.go |
| `TestValidateRejectsCodeOnly` | tests/signin.rs `validate_rejects_code_only` | internal/signin/rule_test.go |
| `TestMethodsFitTheSet` | tests/signin.rs `methods_fit_the_set` (and src/signin.rs's unit test of the same name) | internal/signin/rule_test.go |
| `TestAccessLogEndpoint` | TODO | logport_test.go |
| `TestLogPortBounds` | TODO | logport_test.go |
| `TestLogSlotHeldUntilWritten` | TODO | logport_test.go |
| `TestHandler` | TODO | main_test.go |
| `TestHubSecretLength` | TODO | main_test.go |
| `TestBodyReadDeadline` | TODO | main_test.go |
| `TestServerTimeouts` | TODO | main_test.go |
| `TestAllowedCompanionForwarded` | TODO | main_test.go |

**Table-driven subtests (non-literal `t.Run` names).** `porting-go-tests.sh` can't list these; each case is ported with its parent's row, case for case:
- `TestGateHubFailClosed` (gate_test.go:537): `down`, `wrong secret`;
- `TestAggregateList` (internal/aggregate/aggregate_test.go:471): `2025-11-25`, `2026-07-28`;
- `TestAggregateDropsAppOnPopulationChange` (internal/aggregate/aggregate_test.go:516): `2025-11-25`, `2026-07-28`;
- `TestClientHeadersNeverForwarded` (internal/bridge/bridge_test.go:540): `app_token`, `identity_headers`;
- `TestTokenMatrix` (internal/authz/authz_test.go:254), `TestPopulationBeforeSignInRule` (:676), `TestImpersonatedTokenRefused` (:721): every `name` of the case table above each;
- `TestStrictDecodeRefuses` (internal/config/config_test.go:96) and `TestConfigV2Strict` (:582): every key of the case map above each (and the `creds/` / `ok/` loops listed in the table).

## Deny-side classes

Pre-registered (spec "Expected deny-side classes"); each gets its pinned vectors under `tests/vectors/accepted/` and a README row when its task lands. The builder adds what the harness finds. None changes an allow.

1. **E1 Handler panics.** Go's `net/http` recovers a handler panic and aborts the connection (no answer); a panicking goroutine crashes the process. Rust answers `500 internal error\n` with `ERROR: request handler panicked (<route>)`, writes no access-log line (as Go) except a reserved `tools/call` slot, filled with `deny:internal` (the one line-count exception); background tasks are supervised (restart, same line); a poisoned mutex answers 503 except on the read-only metadata path. Pins: `tests/vectors/accepted/gob_go_panic_ign_struct_overflow.json` (the gob cursor panic below; replayed by rust-shared/gocompat/tests/gob.rs `gob_accepted_pins`); the handler-panic and supervision pins land with their tasks (the server's handlers, `supervise`).
   - **Gob cursor panic** (Task 3): a list cursor whose ignored struct skips its field number past int64 makes encoding/gob's `ignoreStruct` index with a negative number (`runtime error: index out of range [-9223372036854775808]`). go-sdk decodes cursors inside a jsonrpc2 handler goroutine (`internal/jsonrpc2/conn.go` `handleAsync`) and nothing recovers there (the gate's only `recover()` is the aggregate's registry `add()`), so Go's whole gate process dies — not just the connection: net/http's handler recover does not cover that goroutine. (The Go process likely exits on it: read from the code and the oracle's `gob.Decode` panic, still unconfirmed against a live gate.) Rust returns Go's panic text as an error (`GobError::is_go_panic()`), and the list is refused as invalid params (Task 13). Go mcp-gate stays frozen: no Go fix. Pinned by `tests/vectors/accepted/gob_go_panic_ign_struct_overflow.json` and rust-shared/gocompat/tests/gob.rs `gob_go_panic_rust_refuses`.
2. **E2 RNG failure.** Go 1.24+ `crypto/rand` is fatal; Rust's `rand.Text` callers answer 503 (session create, gate state, request id) and `keygen` exits 1. Pins: TODO.
3. **E3 Upstream protocol faults** (malformed SSE, an unknown JSON-RPC id, a non-JSON body with a JSON content type, an event over `MaxEventSize`): both refuse; only the reason label (`deny:upstream` / `deny:timeout` / `deny:too_large`) and the person's text may differ; the upstream transcript up to the fault matches. Pins: TODO.
4. **E4 Hub faults** refused at different points by hubapi's strict decoder and Rust's: both `hub_unavailable`, only the timing class differs. Pins: TODO.
5. **E5 Client disconnects mid-request:** Go's `deny:client_gone` vs Rust seeing it earlier or later around the upstream call; transcripts equal up to the cancel, a call already sent upstream logged identically. Pins: TODO.
6. **E6 Connection-level limits, stricter than Go:** the main listener caps at 8192 concurrent connections (Go: none); below the cap, Go's behaviour. Never compared by the harness. The cap is gocompat's `Config::max_conns`: `max_conns: Some(8192)` is the plan's `max_connections` (ruled 2026-12-25: no second field). Pins: rust-shared/gocompat/tests/http_server_stream.rs `connection_cap_e6` (over the cap a connection waits in the listen backlog until one closes; `None` serves every one at once) and `write_failure_closes_and_frees_the_slot` (a slot comes back when the socket closes, at chunkWriter's `rwc.Close()` too, as the log port's `slotConn.Close` releases it); the gate's own `Some(8192)` is wired, and pinned, by the server task (nothing in `mcp-gate/src` passes it yet).
7. **E7 go-sdk SSE writer timing:** Go may coalesce two events into one write; event-sequence comparison (M12) hides it; recorded only if it shows.
8. **E8 Name-resolution error texts:** Go's resolver and musl `getaddrinfo` word the `upstream error: <err>` stderr line differently; decision, transcript and access-log line identical (M25). Pins: TODO.

## Reviewed exceptions

Go allows, Rust refuses; each unreachable in shipped configs. User rulings 2026-12-25 ("yes to all"): **Q3** — start-up strictness R1–R4 as recommended (same as enroll's 2026-12-22 ruling); **Q6** — Rust refuses case-insensitive decoy keys (R5, a deny-only reviewed exception).

- **R1** (M17): an `https://` `MCP_GATE_JWKS_URL` or `MCP_GATE_HUB_URL` is refused at start. No TLS stack, no CA bundle in the image.
- **R2:** a host name (not an IP or an empty host) in `MCP_GATE_LISTEN` or `MCP_GATE_LOG_LISTEN` is refused at start (Go would resolve it).
- **R3:** a non-UTF-8 env value is refused at start, the value never printed.
- **R4:** `MCPGODEBUG` and `GODEBUG` are ignored (Go would change go-sdk or runtime behaviour on them).
- **R5:** a request whose checked fields hold a case-folded decoy key is refused 400 `deny:protocol`: `protocolVersion` in initialize, `_meta` / `protocolVersion`, and `name` / `uri` under `Mcp-Name` (Go's stdlib check and the SDK's segmentio decode would read different values). Each case pinned under `tests/vectors/accepted/`.
- **R6** (ruled by the main session 2026-12-25 (deny-side: Rust refuses what Go accepts)): a list cursor whose gob type compilation takes more than 2^24 steps (`gocompat::gob::WORK_BUDGET`) is refused (`GobError::is_budget()`); Go accepts it after seconds of CPU. Option 2: chains and trees of distinct types compile in linear work (a memo of each self-contained subtree's height), so Go's long-but-linear shapes are accepted with Go's result — 5800 fields over a slice chain (Go 1.38 s of CPU) and 9999 (Go 4.4 s), `gob_5800_field_chain_accepted` —; only super-linear shapes reach the budget: 3500 fields each reaching one shared 3500-deep chain (Go accepts in 1.49 s), `gob_budget_refused_r6` and `tests/vectors/accepted/gob_budget_shared_chain.json`. No shipped client sends such a cursor (the gate makes every cursor itself with `encode_page_token`). Compile depth stays Go's exactly across the memo (the 10000 limit is decoder-wide, so a remembered height is checked at the depth it is reused at): the oracle's generated memo_root / memo_kids (k = 4997–4999) and submin_kids / submin_root (k = 9987–9990) cases flip where Go does, `gob_memo_depth_edges_match_go`.
  The same ruling covers two runtime bounds (fix round 2, rulings by the main session 2026-12-25; every refusal `is_budget()`, texts `gob: gocompat: …`, never sent):
  - **Value nesting:** more than 10,000 nested composite values (`gocompat::gob::MAX_VALUE_NESTING`: slices, arrays, maps, structs) under one ignored field are refused with `gob: gocompat: value nesting too deep`. Go recurses on its goroutine stack and has no bound: measured on go1.27.5 by the reviewer, 1,000,000 levels (1,000,055 bytes) are accepted with 474 MB RSS, and 3,000,000 / 6,000,000 levels (~3 / 6 MB, under the 8 MiB request cap once base64url-encoded) die with `fatal error: stack overflow` (the whole process). So Rust refusing from 10,001 up to Go's crash point is deny-side, and from there Go crashes. Edges: 10,000 accepted as Go, 10,001 refused (Go accepts in 0.3 ms), 3,000,000 refused quickly, `gob_value_nesting_edge`. Pins: `tests/vectors/accepted/gob_nesting_10001.json`, `gob_nesting_3000000.json`.
  - **Empty map pairs:** a map whose key and element are ignored structs reads nothing per pair at the end of the buffer, so Go loops through the whole count (1e7 in 81 ms, 2^24 in 0.14 s, 2^62 for ever). Rust charges those pairs at once to a counter of its own (not the compile steps), so exactly 2^24 per cursor are accepted (as Go) and one more is refused with `gob: gocompat: empty map pairs budget exceeded`; pairs that read input are bounded by it, and slices and arrays check the buffer per element (Go too). Edges: the oracle's 1e7 case and 2^24 accepted, 2^24 + 1 refused (Go accepts), 2^62 refused at once, `gob_map_pairs_edge`. Pins: `tests/vectors/accepted/gob_map_pairs_2p24_plus1.json`, `gob_map_pairs_2p62.json`.
  Every gob pin is replayed by rust-shared/gocompat/tests/gob.rs `gob_accepted_pins` (the cursor or the recipe's length and FNV-1a 64, then Rust's refusal kind and text); the recipes of the 3,000,000-level and 2^62 pins are not in the oracle vector (Go would die or never finish), but their builder is the one checked against Go's bytes for the 10,001 / 2^24 + 1 cases.
- **R7** (Task 7, deny-side, accepted by the main session 2026-12-25): a JWKS whose first decode fault is an ML-DSA (AKP) key with a `priv` seed of the right length (32 bytes) and a `pub` of the right length. Go (go-jose mldsa.go `mldsaParseJWK` 204–247, called from jwk.go:295) derives the public key from the seed with crypto/mldsa and compares it with `pub`:
  - a matching pair: the AKP private key is decoded, then dropped by keyset.go's `IsPublic` filter, and the set's other public keys replace the old set;
  - a mismatch: `Unmarshal` fails, the old set stays, and Go logs `mcp-gate: JWKS fetch failed: not a JWK set`.

  Rust has no ML-DSA in the lock and can't tell the two apart: in both cases the EMPTY set replaces the old one (`jose::parse_jwks`, `ERR_MLDSA_UNCHECKED`), nothing verifies (`unknown kid`) until the next refresh, and no log line is written. Only the first decode fault counts: a set with a later fault after the AKP key (Go refuses it even for a matching pair) is empty in Rust too, deny-side; a saved type error BEFORE it (`{"keys":5,"keys":[<akp private>]}`) is Rust's first error, so Rust refuses the set as Go does (`not a JWK set`, the old set kept; the oracle's `akp_private_after_type_error`, equal, no pin). So Rust never keeps a key Go dropped nor gains one Go refused. Keycloak never publishes private keys; only a broken or hostile JWKS endpoint reaches it. The matching pair alone (`akp_private_ok`) is Go's outcome exactly (no key kept either way). Pins: `tests/vectors/accepted/jose_akp_private_seed_mismatch.json`, `jose_akp_private_ok_beside_rsa.json`, `jose_akp_private_mismatch_beside_rsa.json` (the oracle's jwks.json cases of those names), replayed by tests/jose.rs `jose_accepted_pins`.
- **R9** (Task 7, unreachable): `jose::parse_compact` refuses any byte outside `[A-Za-z0-9_.-]` (`gocompat: only the compact JWS form is supported`), where go-jose's `ParseSigned` strips whitespace and parses the JSON serialization of a token starting with `{`. authz.go's `compactJWS` check (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`) refuses those tokens before `VerifySignature`, so no request reaches the difference; the oracle's jws vectors are all `compactJWS` tokens (the generator checks it).

## Performance

The harness's `perf` scenario group, both images in the same container shape (`mem_limit: 1g`, `pids_limit: 256`, read-only), cgroup `memory.peak` / `memory.current` and `cpu.stat`. Floor: Rust's peak RSS at most Go's in every row and below 800 MiB in the budget row; CPU per request at most 2× Go's (p99 too); time to first SSE event at most Go's + 5 ms. A miss goes to the user before merge.

| Scenario | Measured | Go | Rust |
|---|---|---|---|
| idle, 30 s after start | RSS | TODO | TODO |
| metadata GET; 401 without a token; a 403 by population | CPU per request, p50/p99 | TODO | TODO |
| RS256 and ES256 verify on an allowed `tools/list` through a companion | CPU per request, p99, throughput at 16 / 64 concurrent | TODO | TODO |
| `tools/call` with an 8 MiB body; a 16 MiB JSON result; a 16 MiB SSE event; 100 × 64 KiB SSE events | peak RSS, time to first event | TODO | TODO |
| 6 × 8 MiB POSTs from one person; then the 512 MiB budget filled by many people | peak RSS, the 503 timing | TODO | TODO |
| the aggregate with 20 upstreams × 1000 tools and 4-way fan-out | refresh time, peak RSS | TODO | TODO |
| 200 people × 16 sessions × 2 companions open (idle SSE GET streams) | RSS, file descriptors, threads | TODO | TODO |

RS256-2048 verify alone (Task 7, 2026-12-25, Apple M4 Pro, one thread, under the lane's heavy lock): `parse_compact` + `verify` of jws.json's `rs256_r1` against its set, 20,000 iterations after 1,000 warm-up — Go `BenchmarkOracleJOSEVerifyRS256` (`go test -run '^$' -bench BenchmarkOracleJOSEVerifyRS256 -benchtime 20000x -count 3 ./internal/authz/`, go1.27.5: `jose.ParseSigned` + `Verify`) 24.8 / 23.4 / 23.4 µs/op; Rust tests/jose.rs `rs256_timing` (`CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo test --locked --release --test jose -- --ignored --nocapture rs256_timing`: the crate's `test-hooks` dev feature refuses a build without debug assertions) 41.4 / 41.2 / 41.4 µs/op — 1.77× Go, inside the 2× floor. The gap is likely the `rsa` crate's `BoxedUint` modexp against Go's assembly bignum (not profiled); the request-level row above stays to be measured by the harness.

## Shadow

On the test server only, from `shadow/mcp-gate-rust` (the feature branch + one commit, never merged) with a test-server-only `docker-compose.shadow.yml`; diff records hold only hashes and field names, never secrets. User ruling **Q4** (2026-12-25): Phase A may receive the Traefik mirror (bearer tokens included), read `age.key`, `hub_data` and the access log read-only and share mcp-gate's network namespace, for about a week, removed afterwards.

- **Phase A (passive, ~1 week):** not started.
- **Phase B (canary, ≥ 3 days):** not started.
