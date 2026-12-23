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
| internal/vpndoc | `vpndoc`, `watch` — TODO (Task 5) | |
| internal/linkdoc | `linkdoc` — TODO (Task 6) | |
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
| `TestErrorsCarryNoValues` | TODO |
| `TestInstanceIDsHubAccepts` | TODO |
| `TestLinkDocVectors` | TODO |
| `TestLookups` | TODO |
| `TestReasons` | TODO |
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
| `TestHubAlignedRules` | TODO |
| `TestMain` | n/a: Go's `testing.M` entry (pins vpndoc's clock for its tests), no behaviour of its own; the Rust tests pass the clock (Task 5) |
| `TestParseRefusals` | TODO |
| `TestProviderFromIngress` | TODO |
| `TestProviderOf` | TODO |
| `TestReservedRanges` | TODO |
| `TestSourceRules` | TODO |
| `TestStaleAfterRules` | TODO |
| `TestVectors` | TODO |
| `TestWatcher` | TODO (Task 5 vpndoc, Task 6 linkdoc: two Go tests of that name) |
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
where Go refuses, with identical side effects) are listed here as each task
records them. None yet.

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
