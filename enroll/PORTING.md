# enroll — Go to Rust port

This document tracks the port of the Go `enroll/` component to Rust (plan `docs/superpowers/plans/2026-12-22-rust-enroll.md`; the Go code is the spec, D16). The Rust crate lives beside the Go code until the cut-over (Task 20) and the deletion (Task 23).

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `main` (main.go): argv dispatch — `os.Args[1] == "invite"` → `runInviteCommand`, else serve; `os.Args` as bytes | `src/main.rs` `main` (`OsStringExt::into_vec`), `cli::command` | `cli::tests::command_dispatch`, `tests/cli.rs::cli_usage_exit_2` |
| `enroll healthcheck` (D11, new: replaces the image's `wget`): GET `http://127.0.0.1:8443/healthz`, 3 s, exit 0 on 200 only, silent | `cli::healthcheck` → `cli::healthcheck_at` (group-gate's shape; a read interrupted by a signal is retried) | `tests/cli.rs::healthcheck_ok_and_down` |
| `runInviteCommand`, `inviteCommandBody` (invite.go:871-910): the user before / after the flags, `flag.FlagSet("invite", ContinueOnError)` (`-ttl`, `-landing`; `parseOne`'s `-x`, `--x`, `-x=v`, `--`, `-h` / `-help` / `-h=v`), the usage line, exit 2; `http.Post` to 127.0.0.1:8446 (Go's request line and headers), the body printed and exit 0 on 201, `invite refused: <body>` exit 1, `enroll is not running in this container: <Post error>` exit 1 | `cli::parse_invite_args`, `cli::invite_command_body` (gocompat json, never `authenticator`), `cli::run_invite` / `run_invite_io`, `cli::post_to` / `post_local` (Content-Length, chunked and close-delimited bodies, 1xx skipped, the 201 body in `Zeroizing`) | `tests/cli.rs::{cli_usage_exit_2, cli_invite_vectors, cli_never_sends_authenticator, post_to_sends_gos_request_and_reads_every_framing, cli_refused_is_gos_text}` (vectors `cli_invite.json`) |
| `loadConfig`, `envOr`, `readSecretFile`, `readInviteSecret`, `protectedGroupSet` (main.go:75-101, 204-214; invite.go:913-947), main's env and secret reads and its start-up lines (main.go:523-553, 580-581), `os.ReadFile`'s `*PathError` texts | `config::{load, Config, Config::ready_lines, read_secret_file, read_invite_secret, protected_group_set, read_file, path_error_text, env_get}` (secrets as `SecretBytes` = `Zeroizing<Vec<u8>>`, redacted Debug) | `tests/config.rs::{startup_vectors, non_utf8_env_refuses_to_start, secrets_never_in_debug_and_only_documented_env, protected_groups_from_the_map}` (vectors `startup.json`; the Vault line in between is Task 8's) |
| `vaultAuth` (vault_auth.go), vault/api v1.23.0 | `vault_auth`, `vault` | TODO (Task 8) |
| `getUser`, `userGroups`, `existingUser` (main.go), go-ldap v3.4.15 | `ldap` | TODO (Task 9) |
| keycloak.go (gocloak v14.0.4) | `keycloak` | TODO (Task 9) |
| invite.go: state machine, rate limit, OIDC token / JWKS, the invite API | `invite` | TODO (Task 10) |
| `web/invite.html` (html/template) | `pages` | TODO (Task 11) |
| `validateCSR`, `clientLeaf`, `revocationState`, `issuedBy`, `sameKey` | `csr`, `gocompat::x509` | TODO (Task 12) |
| certapi.go: action decoding, `actionUser`, `withDeadline`, `actionFailed`, `clipText` | `certapi` | TODO (Task 13) |
| self.go: `checkRenewal`, `lookupIssued`, `vaultSerial` | `self_renew` | TODO (Task 14) |
| browsercert.go (go-pkcs12 v0.8.0 `Modern2023`) | `browsercert` | TODO (Task 15) |
| nodes.go | `nodes` | TODO (Task 16) |
| ssh.go | `ssh`, `gocompat::ssh` | TODO (Task 17) |
| net/http answers, `CrossOriginProtection`, the 1.22 `ServeMux`, cookies, `ParseForm` (Task 6a); Go's HTTP/1 server — `conn.serve`, `readRequest`, `readTransfer`, chunked / limited bodies, expect-continue, `chunkWriter.writeHeader`, `finishRequest`, the accept loop (server.go:1953, :1028, :1309, :1718, :3533; transfer.go; internal/chunked.go; textproto) — and the listeners' shell (main.go:556-589: bind, `ReadHeaderTimeout`, cross-origin protection before the public mux, D12's limits, the panic guard) (Task 6b); the routes' wiring (Task 18) | `gocompat::http`, `gocompat::http::server`, `server` | `gocompat tests/http.rs::*`, `gocompat tests/http_server.rs::{server_vectors, status_zero_is_200, options_star_never_reaches_the_handler, invalid_content_length_logged_in_go_format}`, `tests/server_shell.rs::*`; the routes TODO (Task 18) |
| `strings.TrimSpace` (strings.go:1089), `EqualFold` (:1185), `ToLower` (:708, `Map` :513), `Fields` (:365), `FieldsFunc` (:422; enroll's `r == ',' \|\| r == ' '`), `Cut` / `CutPrefix` (stringslite), `Split` (:342, `genSplit` :274, `explode` :23), `ContainsAny` (:67, `IndexAny` :184, `IndexRune` :110), on bytes as Go strings are (`utf8.DecodeRune` :151, `DecodeLastRune` :247) | `gocompat::strings`, `gocompat::utf8` | `gocompat tests/strings.rs::strings_vectors`, `str_wrappers` |
| `unicode.ToLower` / `ToUpper` / `SimpleFold` (letter.go:242, :231, :313), `IsSpace` (graphic.go:126), `IsControl` (graphic.go:69) over Go 1.27's tables (Unicode 17.0.0: `CaseRanges`, `caseOrbit`, `asciiFold`, `White_Space`) | `gocompat::unicode`, `gocompat::unicode_tables` (generated once by the oracle) | `gocompat tests/unicode.rs::unicode_tables_vectors` (every entry, every rune) |
| `strconv.ParseInt` / `ParseUint` / `Atoi` (number.go:118–146, internal/strconv/atoi.go:58, :172, :215, `underscoreOK` :240), `NumError` (number.go:252), `Quote` of invalid UTF-8 (quote.go:41) | `gocompat::strconv::{parse_int, parse_uint, atoi, NumError, quote_bytes}` | `gocompat tests/strconv_parse.rs::strconv_vectors` |
| `time.ParseDuration` (format.go:1634), `time.Parse(RFC3339 \| RFC3339Nano)` (format.go:1026: `parseRFC3339` format_rfc3339.go:90, then `parse` format.go:1051), `Format` in UTC with `RFC3339`, `RFC3339Nano`, `"20060102"`, `"2006-01-02 15:04 MST"` (format_rfc3339.go:19, format.go:667; time.go's absolute-day calendar over all int64 seconds) | `gocompat::gotime` | `gocompat tests/gotime.rs::{parse_duration_vectors, rfc3339_vectors, format_vectors}` |
| `base64.StdEncoding` / `URLEncoding` / `RawStdEncoding` / `RawURLEncoding` (+ `Strict()`) `EncodeToString` / `DecodeString` (base64.go:147, `decodeQuantum` :294, `CorruptInputError` :286) | `gocompat::base64` | `gocompat tests/base64.rs::{base64_vectors, named_wrappers}` |
| `subtle.ConstantTimeCompare` (crypto/subtle/constant_time.go) | `gocompat::subtle::constant_time_compare` | `gocompat tests/subtle.rs::subtle_vectors` |
| `url.Parse` (url.go:399, `parse` :432, `parseAuthority` :512, `parseHost` :549 with `urlstrictcolons` on, `setPath` :660, `setFragment` :727; `Hostname` / `Port` :1193 / :1201) as `validLanding` reads it (invite.go:222), `ParseQuery` (:952, `parseQuery` :979, 10000-parameter cap) as `r.URL.Query()` (invite.go:567) and `ParseForm` use it, `Values.Encode` (:1015; invite.go:548, :605), `QueryEscape` / `PathEscape` (:186 / :192), the escape table (encoding_table.go); `netip.ParseAddr` on bytes for the bracketed host | `gocompat::url`, `gocompat::netip::parse_addr_bytes` | `gocompat tests/url.rs::{url_vectors, values_get_first}` (url_vectors also replays `validLanding` on every parsed URL for two domains) |
| html/template's escaping of `web/invite.html`: four outputs, all HTML text → `_html_template_htmlescaper` alone (escape.go:252; `htmlEscaper` html.go:45, `htmlReplacer` :144, `htmlReplacementTable` :55), `{{if .Error}}` unescaped | `gocompat::html::escape_text` (Task 11 renders the page with it) | `gocompat tests/html_escape.rs::html_escape_vectors` (the oracle checks the escaped tree's pipelines first) |
| `pem.Decode` (pem.go:89; browsercert.go:330, :351, :366, certapi.go:141, :167, main.go:367, :440, nodes.go:123, self.go:65, :104), `pem.EncodeToMemory` (:329; browsercert.go:225, certapi.go:132, nodes.go:182, :185) | `gocompat::pem` | `gocompat tests/pem.rs::pem_vectors` |
| the twelve `regexp.MustCompile` patterns (browsercert.go:124, :256; certapi.go:61, :266; invite.go:101; nodes.go:66, :75; ssh.go:65, :68–71) with `MatchString`, `FindStringSubmatch`, `ReplaceAllString(…, "-")` | `gocompat::regexp::Pattern` over the constants in `browsercert`, `certapi`, `invite`, `nodes`, `ssh` | `tests/regexp.rs::regexp_patterns_match_go`, `gocompat tests/regexp.rs::pattern_defaults` |

## Go test → Rust test mapping

All 60 `func Test…` of `enroll/*_test.go`, Task 2's three oracle / diffharness tests, Task 3's two oracle routing tests and Task 7's oracle subprocess helper (no `t.Run` subtests today, ruling E2). The Rust cell names the task that ports it until it is ported.

| Go test | Rust test |
|---------|-----------|
| `TestBrowserCertP12Decodes` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertPasswordShape` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertTTLCeiling` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertMaxActive` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertMaxActiveConcurrent` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertSecretsNeverLogged` | TODO (Task 15; `browsercert_test.go`) |
| `TestParseVaultDuration` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserFilename` | TODO (Task 15; `browsercert_test.go`) |
| `TestCertAPINeedsBearer` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIStrictBodies` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIUnwired503` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIStatuses` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIDeadline` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIProtectedNames` | TODO (Task 13; `certapi_test.go`) |
| `TestRenewRefusesBrowserLeaf` | TODO (Task 14; `certapi_test.go`) |
| `TestRenewUsesPresentedCert` | TODO (Task 14; `certapi_test.go`) |
| `TestYubiKeyIssueValidatesCSR` | TODO (Task 14; `certapi_test.go`) |
| `TestRenewChecksPresented` | TODO (Task 14; `certapi_test.go`) |
| `TestRevokeFindsMountAndOwner` | TODO (Task 14; `certapi_test.go`) |
| `TestCertificatesBothMountsKinds` | TODO (Task 13; `certapi_test.go`) |
| `TestPublicMuxOnlyInvite` | TODO (Task 18; `certapi_test.go`) |
| `TestCertAPIUserGrammar` | TODO (Task 13; `certapi_test.go`) |
| `TestSignedKeyMatchesCSR` | TODO (Task 12; `certapi_test.go`) |
| `TestRenewRefusalNoEcho` | TODO (Task 14; `certapi_test.go`) |
| `TestInviteAPIAuthAndProtectedAccounts` | TODO (Task 10; `invite_test.go`) |
| `TestInviteFullFlow` | TODO (Task 10; `invite_test.go`) |
| `TestInviteExpiryAndLanding` | TODO (Task 10; `invite_test.go`) |
| `TestInviteKeycloakDownKeepsTheLink` | TODO (Task 10; `invite_test.go`) |
| `TestInviteAPIRefusesAdministrators` | TODO (Task 10; `invite_test.go`) |
| `TestProtectedGroupsFromTheMap` | `tests/config.rs::protected_groups_from_the_map` |
| `TestInviteAPIRecheckAfterPromotion` | TODO (Task 10; `invite_test.go`) |
| `TestCreateAuthenticatorStrictBody` | TODO (Task 10; `invite_test.go`) |
| `TestRedeemAddsTotpAfterPasskey` | TODO (Task 10; `invite_test.go`) |
| `TestCLINeverAuthenticator` | `tests/cli.rs::cli_never_sends_authenticator` (the CLI body); its loopback-API half (`authenticator` refused on the local listener, `errAuthenticatorCLI`, the 503 without `requireTotp`) TODO (Task 10) |
| `TestKeycloakRequirePasskey` | TODO (Task 9; `keycloak_test.go`) |
| `TestKeycloakBadSecret` | TODO (Task 9; `keycloak_test.go`) |
| `TestKeycloakRequireTotp` | TODO (Task 9; `keycloak_test.go`) |
| `TestValidateCSR` | TODO (Task 12; `main_test.go`) |
| `TestInternalCertificatesNeedsBearer` | TODO (Task 13; `main_test.go`) |
| `TestInternalCertificatesLists` | TODO (Task 13; `main_test.go`) |
| `TestInternalCertificatesDeadline` | TODO (Task 13; `main_test.go`) |
| `TestNodeSignRoleAndCN` | TODO (Task 16; `nodes_test.go`) |
| `TestNodeRevoke` | TODO (Task 16; `nodes_test.go`) |
| `TestNodeadmBearer` | TODO (Task 16; `nodes_test.go`) |
| `TestVaultSerial` | TODO (Task 14; `self_test.go`) |
| `TestLiveSSHVault` | TODO (Task 17; `ssh_live_test.go`) |
| `TestSSHVectors` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoutesNeedBearer` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleBodyChecks` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHSignRefusals` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleStringEncoding` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHUserSignChecksVaultsAnswer` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHHostSignCertType` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHCAProblems` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHSignLogsNoKey` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleMaxPrincipalsFits` | TODO (Task 17; `ssh_test.go`) |
| `TestVaultAuthCachesTokenAndRelogsBeforeExpiry` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultAuthRetriesOnForbidden` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultAuthNoCredentialsNoFallback` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultClientIgnoresEnvToken` | TODO (Task 8; `vault_auth_test.go`) |
| `TestStableJSON` | `rust-shared/gocompat/tests/vector_reader.rs::stable_json_reader` (the vector reader reads the oracle's stable JSON; `missing_vector_file_fails`, `zero_vectors_fail`) |
| `TestOracleOutTempDirLeavesSharedAlone` | none: a Go-only check of the oracle's routing (an OUT run into a temp dir writes nothing under `../rust-shared`), deleted with the Go code (Task 3) |
| `TestOracleOutRefusesSharedDir` | none: a Go-only check of the oracle's routing (`ENROLL_ORACLE_OUT=../rust-shared` refused), deleted with the Go code (Task 3) |
| `TestOracleStartupMain` | none: the startup oracle's subprocess (Go's real `main()` under a case's env, skipped unless `ENROLL_ORACLE_MAIN=1`), deleted with the Go code (Task 7); its output is `startup.json`, replayed by `tests/config.rs::startup_vectors` |
| `TestDiffharnessClock` | TODO (Task 19; the `test-hooks` file clock reaches every clock hook, `diffharness_test.go`) |
| `TestDiffharnessClockFatal` | TODO (Task 19; a missing or malformed `test-hooks` clock file is fatal, `diffharness_test.go`) |

`.github/ci/porting-go-tests.sh enroll` checks this table (every Go test has a row with a non-empty Rust cell).

## Rulings

- **Config, start-up, CLI, healthcheck (Task 7).** `config::load` reads exactly Go's 17 env names (D13; `secrets_never_in_debug_and_only_documented_env` lists them), an empty value is unset (`envOr`), nothing is trimmed, and the files in Go's order (client secret, API secret, the group-gate map, nodeadm), returning main's WARNING lines; the Vault line (Task 8) and the two ready lines (`Config::ready_lines`) follow it. Secret files are bytes (`strings.TrimSpace` over Go's Unicode spaces, length in bytes, invalid UTF-8 kept); paths are concatenated as Go concatenates strings (`$DIR/s/` gives `$DIR/s//invite-client-secret`); errors are Go's `*PathError` (`open` / `read` + gocompat's errno text), nodeadm silent only on ENOENT (`os.IsNotExist`). `startup.json` (33 cases) comes from Go's real `main()` as a subprocess (`TestOracleStartupMain`) plus the derived values from Go's own functions in-process; the oracle needs a non-root user (mode 000) and free :8443-8446 (`preconditionSkip`, fatal under REQUIRE). `cli_invite.json`: `runInviteCommand` itself on 200 argv shapes against a recording server on 127.0.0.1:8446 (Go's request: `POST /internal/invites`, Host, `User-Agent: Go-http-client/1.1`, Content-Length, `Content-Type: application/json`, `Accept-Encoding: gzip`) and the refused text. Recorded strictness (D13 class): an env value Go uses as a string that is not UTF-8 refuses to start (`<KEY> is not valid UTF-8`, exit 1, never the value); `LLDAP_BIND_PASSWORD` and `INVITE_PROTECTED_GROUPS` stay bytes. Not pinned by a vector (the CLI's own listener never produces them): Go's client following a redirect, decompressing gzip, and its texts for a connection broken after connect (`EOF`, malformed answer) — the port's texts for those are best-effort. The healthcheck is D11's (no Go counterpart).

- **`enroll <anything else>` serves, as Go.** main.go dispatches on `os.Args[1] == "invite"` only and starts the server for any other argv, so `enroll frob` is not a usage error; the Rust dispatch keeps that (`cli::command` → `Command::Serve`). The only usage texts are `runInviteCommand`'s (`usage: enroll invite <user> [-ttl 24h] [-landing https://...]`) and Go `flag`'s; `cli_usage_exit_2` pins them. `enroll healthcheck` is D11's recorded addition (Go would serve).
- **Image (Task 1).** `enroll/Dockerfile.rust`: group-gate / forwarder's cross-compiling shape, `FROM scratch`, `/usr/local/bin/enroll` alone, `ENV PATH=/usr/local/bin`, `USER 10002:10002`, `EXPOSE 8443`, `ENTRYPOINT ["enroll"]`, no `HEALTHCHECK` (compose and the chart carry it, Task 20); `.github/ci/enroll-image.sh` checks it (CI `enroll-rust`). Its ignore file is `enroll/Dockerfile.rust.dockerignore`, not `.dockerignore`: `enroll/` is still the Go image's context, which copies `*.go`, `go.mod` and `go.sum`.
- **gocompat strings / unicode / strconv / time / base64 / subtle (Task 3).** Exactly what enroll calls, on bytes (a Go string may hold invalid UTF-8; an invalid byte is `RuneError` of width 1, ported from `unicode/utf8`, never Rust's lossy decoding). `strings.HasPrefix` / `HasSuffix` / `TrimPrefix` / `Join` / `TrimRight(base, "/")` (one ASCII byte: `trimRightByte`) are not ported: Rust's `starts_with` / `ends_with` / `strip_prefix` / `join` / `trim_end_matches('/')` are the same byte operations. `unicode.IsLetter` / `IsDigit` are not ported (enroll never calls them, so their tables aren't carried); `strings.Fields` and `strconv.Atoi` are (cheap, named by the plan). Go quirks kept and pinned: `EqualFold` equals any two invalid bytes (both `RuneError`) and an invalid byte to U+FFFD — harmless for enroll's comparisons with ASCII names; `ToLower` writes every invalid byte as U+FFFD and lowers `İ` (U+0130) to `i`; `ParseDuration`'s uint64 sum wraps (`9223372036854775808ns9223372036854775808ns` = 0, as Go); `ParseInt(s, 10, 1)` of `-2` is `-1` with no error (Go goes on with `ParseUint`'s clamped value); `time.Parse(RFC3339)` falls back to Go's general parser, so `2006-01-02T1:04:05Z`, a `,` fraction and offsets up to `+24:60` parse. `ParseInt`'s value on a range error and `DecodeString`'s partial output on an error are not returned (no caller reads them). The Unicode tables are Go 1.27's (Unicode 17.0.0), generated once by the oracle (`ENROLL_UNICODE_TABLES_RS`, header of `unicode_tables.rs`) and checked entry by entry and over every rune by `unicode_tables_vectors`.
- **Shared vector ownership (Task 3).** `rust-shared/gocompat/tests/vectors/OWNERS` names the oracle of each file (`forwarder` / `enroll`, `host=linux/<arch>` for the per-architecture errno files). Both oracles fail on a file they write that isn't theirs; their CHECK fails on a file of theirs (for the host) they didn't write; `.github/ci/gocompat-vector-owners.sh` (run by `gocompat-copies.sh`) fails on a file without an owner or an owner line without a file.
- **Go's HTTP/1 server (Task 6b; rulings E7 / E7a / E7b).** `gocompat::http::server` is Go 1.27.4's server ported on tokio sockets, no hyper: the connection's reader stack (connReader's 1 MiB + 4096 read limit, which counts socket reads only — bytes already buffered with the previous request and the background read's byte are free, so `limits::head_fits` is exact only for a connection's first head —, bufio's 4096-byte buffer, textproto), the request and body readers, the response writer (the handler's 2048-byte buffer, the automatic Content-Length, chunking, sniffing, `Connection: close` rules), `finishRequest`'s discard of an unread body (up to 256 KiB), `closeWriteAndWait`, the background read that cancels the request context (polled before the handler in every round: Go starts it before ServeHTTP), `OPTIONS *` answered by `globalOptionsHandler` before any handler, and the accept loop's backoff. The request side zeroes its buffers (the connection's 4 KiB read buffer, the discard buffer, `read_all`'s buffers and result, `parse_form`'s read); `read_all` reads in Go's sizes, size-class rounding included. A handler returns its whole `Reply` (an `Answer` plus its `Write` sizes; status 0 = 200) after reading the body; the server replays it as Go's handler wrote it. `http_server.json` (1,558 raw-request vectors from real Go servers per enroll listener, `enroll/oracle_server_test.go`: U1-U8, pipelining, keep-alive, chunked bodies with 16 and 17 hex digits and chunk sizes at and past 2^62 (chunked.go's excess check wraps in int64; so does the port), bad CL / TE and their other forms, Expect, HEAD, OPTIONS \*, oversize and pipelined heads, header and trailer counts at 500 / 501, folding, versions, bare CR / LF, every byte 0x00-0xff in a header name, a header value, a method, a target and a Host, body limits, answers) must match byte for byte (Date by its shape) with the same close behaviour. Deny-side classes, recorded: a handler panic (the shell answers 500 and closes; Go closes with no answer); a status outside 100-999 (Go panics in `WriteHeader`; Rust closes with no answer and logs without Go's stack); names and named ports other than `http` in a listen address are refused, never resolved. Not ported (enroll uses none): TLS, HTTP/2, Hijack, Flush, `ReadTimeout` / `WriteTimeout`, Shutdown, ConnState.
- **The listeners' shell (Task 6b, D12).** `server::ServeOpts::go()`: `ReadHeaderTimeout` 10 s (Go's), at most 1024 open connections per listener and a 60 s idle keep-alive (D12; Go has neither: recorded, never compared). `ListenerHandler` runs cross-origin protection before the mux on the public listener (a cross-origin POST /healthz is 403, not 405) and every route under a `catch_unwind` guard: 500 `internal error\n` with `Connection: close`, the log line `ERROR: request handler panicked (<pattern>)` through `gocompat::log` in Go's format, never the panic's message (a panic hook keeps it off stderr too), and the server keeps serving. `bind` makes the socket as forwarder's listen.rs (Go's Linux socket) and returns `log.Fatal`'s text. The response buffers are zeroed as they empty (`Body::Secret` answers leave no copy in the server).
- **gocompat url / html / pem / regexp (Task 5).** Exactly what enroll uses, on bytes. `url`: GODEBUG is never read (D13), so `urlstrictcolons` is on (a `go 1.27` module's default: a second colon in an http(s) host fails to parse) and `ParseQuery`'s cap is the default 10000 parameters (over it: no values, Go's error). `ParseQuery`'s error is Go's (a later semicolon error overwrites an earlier unescape error), though `r.URL.Query()` drops it. The bracketed-host check needs `netip.ParseAddr` over a Go string's bytes (an unescaped zone may hold any byte ≥ 0x80): `gocompat::netip::parse_addr_bytes`, with `parse_addr` now a wrapper over it (the forwarder's netip vectors still pass). Go quirks kept and pinned (`url.json`, each also replayed through `validLanding` for `example.com` and `sky.example`): `https://example.com:` (empty port) is a valid landing; `https://S\u212AY.example` is valid for `sky.example` (`strings.ToLower` folds the Kelvin sign; browsers' IDNA maps it to `k` too, so it lands on the same host); `\` anywhere in an authority is refused (invalid userinfo / host character), so every browser `\`-as-`/` confusion fails closed. `html`: invite.html's four outputs are all HTML text, so only `htmlEscaper` (the text chain) is ported; `escape_attr` / `escape_url` of the plan's interface list are not, since no site uses them (a new site fails the oracle's escaped-tree check). `pem`: `encode_to_memory` is ported too (enroll calls `EncodeToMemory` at four sites). `regexp`: `Pattern::new` takes a `&'static str` only; each pattern's Rust constant is Go's source verbatim except `filenameUnsafe`, written `(?-u:[^a-z0-9._-])+` so its negated class matches invalid bytes as Go's rune class does (the verbatim class mismatches 561 vectors). No pattern has `.`, so `(?s)` is moot; `(?m)` on fails 9000 vectors.
