# wg — Go to Rust port

This document tracks the port of the Go `wg/` service to Rust (plan
`docs/superpowers/plans/2026-12-23-rust-wg.md`; the Go code is the spec, D16).
The Rust crate lives beside the Go code until the cut-over; the tables below
are filled in task by task.

## gocompat base (G0)

`rust-shared/gocompat/`, `forwarder/rust-vendor/gocompat/` and
`wg/rust-vendor/gocompat/` are enroll's tree at **G0 = `d0b9f85a`** ("enroll:
Task 17 review fixes"), imported byte for byte (`git show
d0b9f85a:rust-shared/gocompat`; commit `gocompat: import enroll's tree at
d0b9f85a`). `.github/ci/gocompat-copies.sh` keeps the copies identical.

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `main` (main.go): `os.Exit(cli(os.Args[1:], …))`, `os.Args` as bytes | `src/main.rs` `main` (`OsStringExt::into_vec`), `cli::run` | `tests/cli.rs::cli_usage_exit_2` |
| `cli` (main.go): the `usage` text, help, the unknown-command refusal | `cli::run`, `cli::USAGE` (Task 1); the subcommands fail closed until Task 7 | `tests/cli.rs::cli_usage_exit_2` |
| `loadConfig`, `edgeLimits`, `linkConfig` (main.go) | `config` — TODO (Task 7) | |
| internal/vpndoc (`ParseAt` / `Parse`, `checkShape`, `validate`, `ParseKey`, `Load`, `Device`, `ProviderOf`, `ProviderByID`, `Fresh`, `Valid`, `BuiltinPeers`, `Watcher`; the package-global `reserved` + `Reserve` → the value `Reserved::new(core)`; `Parse`'s clock → the caller's `now`) | `vpndoc` (`parse_at`, `parse_key`, `load`, `Doc`, `Provider`, `Reserved`, `Watcher`), `watch` (`Stamp::of`, `run`: Go's `statStamp` + the poll loop, shared with linkdoc in Task 6) | `tests/vpndoc.rs`, `tests/watch.rs`; vectors `vpndoc_parse.json` (7354 cases), `vpndoc_lookup.json` (256 documents) from `internal/vpndoc/oracle_test.go`; deny-side `accepted/vpndoc_trailing_close.json` (21 cases), `accepted/vpndoc_duplicate_key_bytes.json` (18 cases) |
| internal/linkdoc (`Parse`, `checkShape`, `validate`, `parseKey`, `Load`, `PeerByID`, `PeerByAddr`, `RelayByToken`, `Peer.Key` / `Addr`, `PeerAddr`, `ValidInstance`, `IDRe`, `InstanceRe`, `tokenRe`, `TokenSHA256`, `Watcher`, the constants; `Subnet` / `LinkAddr` → `subnet()` / `link_addr()`) | `linkdoc` (`parse`, `load`, `Doc`, `Peer`, `Relay`, `peer_addr`, `valid_id`, `valid_instance`, `valid_token_hash`, `token_sha256`, `Watcher`, `VERSION`, `SUBNET`, `LINK_ADDR`, `MAX_PEERS`, `MAX_RELAYS`, `MAX_SIZE`, …), `watch` | `tests/linkdoc.rs`; vectors `linkdoc_parse.json` (7070 cases), `linkdoc_patterns.json` (1823 strings, 270 addresses) from `internal/linkdoc/oracle_test.go`; deny-side `accepted/linkdoc_trailing_close.json` (20 cases) |
| internal/status | `status` — TODO (Task 7) | |
| internal/tunnel | `tunnel` — TODO (keys Task 7, device loop Task 8) | |
| (wireguard-go's netstack) | `netstack` — TODO (Task 9) | |
| internal/edge, `edgeListeners` (main.go) | `edge`, `edge_listeners` — TODO (Task 10) | |
| internal/people | `people` — TODO (Task 11) | |
| internal/resolver (miekg/dns) | `resolver`, `goport` — TODO (Tasks 12, 13) | |
| metrics (main.go, client_golang) | `metrics`, `goport` — TODO (Task 14) | |
| internal/link, link_role.go | `link` — TODO (Tasks 15, 16) | |
| statusport.go | `statusport` — TODO (Task 17) | |
| `serve`, `build` (main.go) | `serve`, `supervise` — TODO (Task 18) | |

## Go test → Rust test mapping

Every Go test of `wg/` (recursively: `.github/ci/porting-go-tests.sh wg`), the
Rust column `TODO` until its task ports it.

| Go test | Rust test |
|---------|-----------|
| `TestDiffharnessClock` | n/a: diffharness hook test |
| `TestDiffharnessClockFatal` | n/a: diffharness hook test |
| `TestOracleInPackage` | n/a: oracle helper not linked into the binary |
| `TestEdgeAcceptRules` | TODO |
| `TestEdgeBuiltinHandle` | TODO |
| `TestEdgeGatewayClaimsBuiltinAddress` | TODO |
| `TestEdgeNoDocDeniesAll` | TODO |
| `TestEdgeCaps` | TODO |
| `TestEdgeConcurrentClose` | TODO |
| `TestEdgeDocNilClosesAll` | TODO |
| `TestEdgeIdleDeadline` | TODO |
| `TestEdgeLifetimeCap` | TODO |
| `TestEdgePressureEvictsHeaviestIdle` | TODO |
| `TestEdgeReassignedAddressCloses` | TODO |
| `TestEdgeReboundClosesOldIngress` | TODO |
| `TestEdgeRevokedMidConnection` | TODO |
| `TestEdgeRunTicks` | TODO |
| `TestEdgeStaleByClockCloses` | TODO |
| `TestEdgeUserCap` | TODO |
| `TestEdgeValidConnectionStaysOpen` | TODO |
| `TestEdgeValidUntilClosesAndRejects` | TODO |
| `TestAgentMetricsRelabelled` | TODO |
| `TestBadDocMeansNoPeers` | TODO |
| `TestControlConnectRules` | TODO |
| `TestDataConnectRules` | TODO |
| `TestDrainTimeoutEndsHalfClosedStream` | TODO |
| `TestLinkRoleIsolated` | TODO |
| `TestLinkZeroNetstackListeners` | TODO |
| `TestNoNetstackListenCalls` | TODO |
| `TestPerPeerCapsDontStarveOthers` | TODO |
| `TestPerPeerDataCap` | TODO |
| `TestReloadDropsPeers` | TODO |
| `TestRevokeClosesOpenStreams` | TODO |
| `TestSeparateStreamCaps` | TODO |
| `TestWorkerCantReachWorkerThroughLink` | TODO |
| `TestErrorsCarryNoValues` | `tests/linkdoc.rs::test_errors_carry_no_values` (+ the RDSECRET markers at every value) |
| `TestInstanceIDsHubAccepts` | `tests/linkdoc.rs::test_instance_ids_hub_accepts` |
| `TestLinkDocVectors` | `tests/linkdoc.rs::test_link_doc_vectors` (+ `linkdoc_parse_vectors`, `linkdoc_patterns_vectors`, `deny_side_trailing_close_pinned`) |
| `TestLookups` | `tests/linkdoc.rs::test_lookups` (Go's nil-`*Doc` lookups have no Rust value to call them on: an absent document is `Option<Doc>`'s None) |
| `TestReasons` | `tests/linkdoc.rs::test_reasons` (+ `load_missing_unreadable_and_too_large`) |
| `TestExpiredPeerDroppedByClock` | TODO |
| `TestLoadKey` | TODO |
| `TestPeersDroppedAtValidUntil` | TODO |
| `TestPeopleHTTPRedirect` | TODO |
| `TestPeopleRoleSyncsPeers` | TODO |
| `TestCIUpstream` | TODO |
| `TestForwarder` | TODO |
| `TestRewriteCNAMEChain` | TODO |
| `TestRewriteNilUpstream` | TODO |
| `TestRewriteTable` | TODO |
| `TestCheckDir` | TODO |
| `TestStatusDocument` | TODO |
| `TestKeys` | TODO |
| `TestSyncPeersDiff` | TODO |
| `TestTunnelRoundTrip` | TODO |
| `TestTwoStacksIsolated` | TODO |
| `TestHubAlignedRules` | `tests/vpndoc.rs::test_hub_aligned_rules` |
| `TestMain` | n/a: Go's `testing.M` entry (pins vpndoc's clock for its tests), no behaviour of its own; the Rust tests pass the clock (Task 5) |
| `TestParseRefusals` | `tests/vpndoc.rs::test_parse_refusals` |
| `TestProviderFromIngress` | `tests/vpndoc.rs::test_provider_from_ingress` |
| `TestProviderOf` | `tests/vpndoc.rs::test_provider_of` |
| `TestReservedRanges` | `tests/vpndoc.rs::test_reserved_ranges` |
| `TestSourceRules` | `tests/vpndoc.rs::test_source_rules` |
| `TestStaleAfterRules` | `tests/vpndoc.rs::test_stale_after_rules` |
| `TestVectors` | `tests/vpndoc.rs::test_vectors` (+ `vpndoc_parse_vectors`, `vpndoc_lookup_vectors`, `deny_side_classes_pinned`, `errors_name_paths_never_values`) |
| `TestWatcher` | vpndoc's: `tests/watch.rs::test_watcher` (+ `stamp_missing_error_and_change`, `run_first_poll_and_changes_only`); linkdoc's: `tests/linkdoc.rs::test_watcher` |
| `TestGenkeyTLSAndLinkCSR` | TODO |
| `TestHealthcheckAndStatus` | TODO |
| `TestLinkRoleStatus` | TODO |
| `TestLoadConfig` | TODO |
| `TestLoadConfigLink` | TODO |
| `TestLoadConfigPodMode` | TODO |
| `TestMainUsage` | PARTIAL (Task 7: the subcommands' argv checks, keypair, genkey) `tests/cli.rs::cli_usage_exit_2` |
| `TestMetricsAddr` | TODO |
| `TestServeEndToEnd` | TODO |
| `TestStatusEndpoint` | TODO |
| `TestStatusPortBounds` | TODO |

## Noise layer

The WireGuard noise layer is Mullvad's GotaTun (`gotatun` `=0.11.0`, only
`noise::Tunn`, ring backend, no `device` feature; ruling D1 / W4). The
evidence for the choice and the interop proof are recorded here in Task 8.

## Deny-side classes

The differences accepted as deny-side (spec "Allow and deny": Rust refuses
where Go refuses, with identical side effects; W2: a stricter deny where Go
accepts, controller ruling) are listed here as each task records them.

- **`vpndoc-trailing-close`** (Task 5 fix round 1, controller ruling
  2026-12-23).
  - *Input:* a vpn.json document followed, after JSON whitespace, by a `}`
    or `]` (anything may come after it: `doc}`, `doc]]`, `doc\n]`, `doc]x`,
    `doc}{}`, `doc]\xff`).
  - *Go:* `Decoder.More` is false before `}` / `]`, so Go doesn't say
    "trailing data" and goes on to `validate`: it accepts the document (or
    gives its validate / clock-bound error).
  - *Rust:* refuses it as `vpn.json: trailing data` (Go's own text for
    trailing data), after Go's `More` check and before `validate`
    (`vpndoc::parse_at`: a `token()` after `More` must be `io.EOF`). A
    shape or decode error comes first, as Go's.
  - *Why:* the Hub writes one JSON value; bytes after it mean a corrupt or
    foreign file, and the edge and the people role must fail closed (no
    device, no peer) rather than admit from it. Same shape as
    `linkdoc-trailing-close`.
  - *Pinned:* `tests/vectors/accepted/vpndoc_trailing_close.json`, 21
    cases of `vpndoc_parse.json` (12 Go accepts, 9 Go validate errors).
- **`vpndoc-duplicate-key-bytes`** (Task 5 fix round 1, controller ruling
  2026-12-23).
  - *Input:* two built-in peers whose `public_key` strings differ (only by
    CR / LF, which Go's base64 decoder skips: `"…\n…"`, `"…\r\n…"`,
    `"…=\r"`) but decode to the same 32 bytes.
  - *Go:* the duplicate check compares the strings, so Go accepts (or
    refuses later in `validate`, e.g. a later peer's address or a provider
    rule).
  - *Rust:* compares the decoded keys and refuses the whole document at the
    second peer: `vpn.json: builtin.peers[<i>].public_key: duplicate key`
    (Go's text for an identical string; a path, no value). Equal strings
    are equal bytes, so every case Go refuses as a duplicate is refused at
    the same index with the same text.
  - *Why:* one WireGuard key on two addresses / devices is a routing and
    identity ambiguity (which peer a handshake is, which address it may
    use); the whole file is refused as any invalid vpn.json.
  - *Pinned:* `tests/vectors/accepted/vpndoc_duplicate_key_bytes.json`, 18
    cases of `vpndoc_parse.json` (7 Go accepts, 11 Go later errors); the 14
    documents of `vpndoc_lookup.json` that hold such peers are refused too
    (`vpndoc_lookup_vectors` requires each to be a pinned input).
- Both classes: `tests/vpndoc.rs::vpndoc_parse_vectors` requires the cases
  where Rust differs from Go to be exactly the pinned ones, each of its
  class (an independent check of the input) and with the pinned answers;
  `deny_side_classes_pinned` replays them; `test_vectors` requires every
  Hub document (`tests/vpn_json_vectors.json`) to get exactly Go's answer
  and document (none is touched).

- **`linkdoc-trailing-close`** (Task 6, controller ruling 2026-12-23).
  - *Input:* a link.json document followed, after JSON whitespace, by a `}`
    or `]` (anything may come after it: `doc}`, `doc]]`, `doc\n]`, `doc]x`,
    `doc}{}`).
  - *Go:* `Decoder.More` is false before `}` / `]`, so Go doesn't say
    "trailing data" and goes on to `validate`: it accepts the document (or
    gives its validate error).
  - *Rust:* refuses it as `link.json: trailing data` (Go's own text for
    trailing data), after Go's `More` check and before `validate`: only the
    end of the input ends the document (`linkdoc::parse`, a `token()` after
    `More` must be `io.EOF`). A shape or decode error comes first, as Go's.
  - *Why:* the Hub writes one JSON value; bytes after it mean a corrupt or
    foreign file, and the link role must fail closed (no peers) rather than
    admit worker servers from it.
  - *Pinned:* `tests/vectors/accepted/linkdoc_trailing_close.json`, 20
    cases of `linkdoc_parse.json` (11 Go accepts, 9 Go validate errors);
    `tests/linkdoc.rs::linkdoc_parse_vectors` requires the cases where Rust
    differs from Go to be exactly these, each of the class and with the
    pinned answers; `deny_side_trailing_close_pinned` replays them; no Hub
    vector (`tests/link_json_vectors.json`) is touched
    (`test_link_doc_vectors`: every one gets exactly Go's answer).

Not tightened (controller ruling 2026-12-23, Go already refuses or the
ruling says keep): two link.json peers whose keys decode to the same 32
bytes (CR / LF inside the base64) — Go's duplicate check compares the
decoded keys, so Go refuses (`peers[1].public_key: duplicate key`;
`key/same-bytes-newline`, `key/same-bytes-crlf`); relay token hashes are
matched by `^[0-9a-f]{64}$`, so no two strings name one hash. A
`written_at` with a `,5` fraction is accepted as Go accepts it; one with
JSON escapes is refused as Go refuses it (linkdoc's `checkShape` calls
`time.Time.UnmarshalJSON` directly, which doesn't unescape).

## Cross-reader differences

Where wg's Go reader (internal/vpndoc) and the shared vector file's
expectation disagree (`tests/vpn_json_vectors.json`, a byte copy of the
Hub's; its `want` is the Hub reader's error text or `ok`). Pre-existing,
not part of the port: the Rust reader follows Go. `tests/vpndoc.rs::
test_vectors` pins both lists, so a new difference fails.

- **Decisions (accept / refuse, allow / deny, peers): none.** All 63
  vectors agree.
- **Texts only** (both refuse; Go's error doesn't contain the Hub's
  `want`):

  | Vector | `want` (Hub) | Go's error |
  |--------|--------------|------------|
  | unknown top-level key | `unknown field` | `vpn.json: $: unknown key "extra"` |
  | unknown device key | `unknown field` | `vpn.json: $.devices[0]: unknown key "owner"` |
  | missing builtin with a builtin provider | `missing builtin` | `vpn.json: providers: builtin provider without a builtin section` |
  | device of an unknown provider | `unknown provider` | `vpn.json: devices[2].provider: not a provider of the file` |
  | not JSON | `unexpected EOF` | `vpn.json: $: malformed object` |
  | hook provider without stale_after | `no stale_after` | `vpn.json: providers[1]: a hook provider needs refreshed_at and stale_after` |
  | hook provider with a null stale_after | `no stale_after` | `vpn.json: providers[1]: a hook provider needs refreshed_at and stale_after` |
  | stale_after not after refreshed_at | `not after` | `vpn.json: providers[1].stale_after: not within 30m0s after refreshed_at` |
  | hook stale window over 30 min | `30 min` | `vpn.json: providers[1].stale_after: not within 30m0s after refreshed_at` |

Go accepts a time with JSON escapes (`"2026-11-13T11\u003a00:00Z"`) or a
comma before the fraction (`…:00,5Z`): Go 1.27's jsonv2-backed decode
unquotes the string and uses `time.Parse(RFC3339)` (`time/valid_until/…`).
Kept as Go has it (controller ruling 2026-12-23). The two other Go
acceptances found in Task 5 (same-bytes peer keys, a trailing `}` / `]`)
are refused in Rust: deny-side classes `vpndoc-duplicate-key-bytes` and
`vpndoc-trailing-close` above.

### link.json (internal/linkdoc, Task 6)

Where wg's Go reader (internal/linkdoc) and `tests/link_json_vectors.json`
(a byte copy of the Hub's `internal/linkdoc/testdata/`; `valid`, and
`error` = a substring of the Hub reader's error) disagree. Pre-existing,
not part of the port: the Rust reader follows Go (plus the deny-side class
above, which no vector touches). `tests/linkdoc.rs::test_link_doc_vectors`
pins the list, so a new difference fails.

- **Decisions: none.** All 98 vectors agree on `valid`.
- **Texts only** (both refuse; Go's error doesn't contain the Hub's
  `error`; Go's own `TestLinkDocVectors` checks only the refusal): 68 of the
  88 refusals. The Hub's texts are worded differently throughout, e.g.
  `unknown field "extra"` / Go `link.json: $: unknown key "extra"`,
  `missing field "peers"` / `$: missing key "peers"`, `version 2: only
  version 1` / `version 2, want 1`, `wrong type` / `$.version: not an
  integer`, `does not decode` / `$.written_at: not an RFC 3339 time` or
  `peers[0].ip: not a worker address (10.214.0.0/24 .10–.250)`, `peers[0]:
  id is not a server id` / `peers[0].id: not a server id`, `peers[1]:
  duplicate peer id` / `peers[1].id: duplicate id`, `more than 250 peers` /
  `peers: more than 250`, `relays[0]: token_sha256 must be 64 lower-case
  hex digits` / `relays[0].token_sha256: not 64 lowercase hex digits`, `not
  valid JSON` / `$: malformed object` or `$: not an object`. The full list
  is `TEXT_DIFFERENCES` in `tests/linkdoc.rs`.
- **Vector "peer id trailing hyphen"** (`nas-`): the Hub refuses the id;
  Go's `IDRe` (`^[a-z][a-z0-9-]{0,30}$`) accepts it, and Go refuses this
  vector only because its relay names `nas` (`relays[0].server: not a ready
  peer`). Go accepts a peer id with a trailing or doubled hyphen
  (`id2/w-`, `id2/w--1` in `linkdoc_parse.json`): allow side, ported as is,
  raised to the controller.
- **Vector "top-level null"**: Go's test turns the document `null` into the
  empty input (`json.Unmarshal(null, &asString)` succeeds and leaves `""`),
  so it parses `""` (`$: not an object`); the Rust test does the same.

Go oddities where Go accepts (allow side, ported exactly, pinned in
`linkdoc_parse.json`):

- server ids with a trailing or doubled hyphen (above);
- `written_at` forms Go 1.27's `Time.UnmarshalJSON` takes (strict RFC 3339
  checks are off): a one-digit hour (`T1:00:00Z`), a `,5` fraction, more
  than nine fraction digits, `+00:00` / `-00:00` as UTC, year `0000`, and
  `0001-01-01T00:00:00.000000001Z` (not zero);
- with several keys of one object missing, Go's error names one picked by
  map order (random). The oracle records the smallest of 200 runs; Rust
  names the alphabetically first (D3: Rust's order is sorted);
  `missing/subnet,peers` → `$: missing key "peers"`.

## Transport class

The recorded transport-class differences (spec "Proof of equality": the
handshake under-load threshold and the rate limiter differ between
wireguard-go and the noise crate; Rust never delivers a packet Go drops) are
listed here in Task 8. None yet.

## Recorded differences

- **D12** Stricter connection limits: people TCP sockets capped at
  `MaxPerProvider` + 64, link dials at `MaxControlStreams + MaxDataStreams +
  2000`; every listener has `ReadHeaderTimeout` 10 s. Go has none. (Tasks 9,
  10, 15.)
- **D23** Go's panic sites (RNG failure, `PublicKeyOf`) become errors,
  recorded as deny-side. (Task 7.)
- **D24** One new metric, `wg_panics_total{task}`, from the supervisors and
  the handlers' `catch_unwind`; absent from Go's vectors. (Tasks 14, 18.)

## Known gaps

- The arm64 image (`aarch64-unknown-linux-musl`) is a static non-PIE executable (no code ASLR: rustc's target lacks static-pie, which `x86_64-unknown-linux-musl` has). The same holds for group-gate and the forwarder; it is scheduled as a shared hardening item after the port (an arm64 image check in CI, then a static-pie fix). wg's arm64 build stays as group-gate's.
