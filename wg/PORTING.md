# wg — Go to Rust port

This document tracks the port of the Go `wg/` service to Rust (plan
`docs/superpowers/plans/2026-12-23-rust-wg.md`; the Go code was the spec,
D16). The Rust crate lived beside the Go code until the cut-over (Task 21)
and the deletion (Task 24).

**The Go wg is gone (plan Task 24).** The last commit of the port deleted the
Go wg kept as the oracle (`*.go`, `internal/`, `go.mod`, `go.sum`: the
service, its `*_test.go`, the vector generators `oracle_test.go` / `TestOracle`
and the in-package oracles, `internal/oracle`, `diffharness.go` /
`diffharness_test.go` and W3's clock variables) and everything that only ran or
checked it: the harness-only Go image `Go.Dockerfile` with its
`Go.Dockerfile.dockerignore`, the differential harness `tests/wg_diff/`
(`run.py`, `net.py`, `scenarios.py`, `generators.py`, the fakes, the
wireguard-go + gVisor peer `peer/`, `go_expected.json`, its self-test
`test_harness.py`) and the protocol replay `tests/wg_replay/` (`run.py`,
`kernel_wg.py`, `scenarios.py`, `perf.py`, its self-test `test_replay.py`) —
deleted rather than kept with a replay-only mode, since `tests/diff_fixed.rs`
and `tests/replay_tunnel.rs` replay the committed exports themselves —, CI's
`wg-diff` and `wg-replay` jobs with `.github/ci/wg-diff.sh` and
`.github/ci/wg-replay.sh`, unit-tests' wg Go step (`go mod verify`, `go vet`
with and without `-tags diffharness`, the `WG_ORACLE_CHECK` oracle check, the
diffharness clock test, gofmt, the CGO-free build, `go test -race`), wg's
entries in the Go cache key, the Dependabot gomod list (`/wg`,
`/tests/wg_diff/peer`), `GO_DFS` and the base-image pin list, the Go patterns
of `wg/.dockerignore`, and the `porting-go-tests.sh --strict wg` call — with
it `.github/ci/porting-go-tests.sh` itself, whose last port this was. The
saturation run (`tests/saturation.rs`, SAT_MODE=all under `--memory 128m`)
moved, not deleted: it is wg-rust's last step (`wg-rust.sh saturation`, run
even after an earlier failure). The perf comparison (`perf.py`) needed the Go
wg and went with it; its last numbers stay below. Every mention of them below
is history; the tables are frozen. What they proved stays pinned in Rust:
- the oracle vectors, `tests/vectors/*.json` / `*.json.gz` (MANIFEST.json) and
  wg's files in `rust-shared/gocompat/tests/vectors/` (byte-copied into
  `rust-vendor/gocompat/`), are fixed expectations now: nothing regenerates
  or re-checks them against Go, a change to one is a reviewed behaviour
  change;
- `tests/vectors/diff_fixed.json` and `tests/vectors/replay_tunnel.json`, the
  exports of the harnesses' last green CI run (52069943079, below), are fixed
  expectations too: `tests/diff_fixed.rs` and `tests/replay_tunnel.rs` always
  replay exactly those files (the local-export overrides `WG_DIFF_FIXED` and
  `WG_REPLAY_TUNNEL` went with the harness jobs) and pin their run id, counts
  and sha256. They need neither `tests/wg_diff/` nor `tests/wg_replay/`: the
  exports carry every set-up, step and recorded answer, the fakes
  (`tests/support/fake_dns.rs`, the fake Traefik) and the raw clients
  (`tests/support/rawip.rs`) are the tests' own, and the only outside client
  is `tests/e2e/vpn-client` (Go, kept: the e2e jobs' WireGuard client), which
  CI wg-rust's `wg-rust.sh replay` builds with setup-go;
- the ported Go tests stay as the Rust tests the table below names.

## Shadow and canary (Task 22)

The Rust wg ran beside, then instead of, the Go wg on the test server before
the Go code was deleted. The shadow code (`wg shadow`, `wg shadow-tap`, the
compose overlay) lived on a branch that is never merged.

- **Phase A, passive shadow: 7 h, 0 disagreements.** The Rust `wg shadow`
  ran next to the live Go wg (read-only mounts, no keys, its own metrics
  network) and compared, every round, both sides' answers on each vpn.json /
  link.json version the Hub published (accept or refuse, and the text), their
  `/metrics` families and their status documents; the tap compared the edge
  decisions on the traffic it captured in Go wg's network namespace. Final
  reading: up 7 h, every vpn.json version (the last, 42) accepted by both and
  agreeing, metrics and status comparisons all agreeing, tap counters
  `builtin.agree_forwarded` 2 and `proxy_header.agrees` 2, no diff line in
  either log. The link role was off on both sides (no worker on the test
  server).
- **Phase B, canary: switched 2026-12-25 22:34Z, ended 2026-12-27 06:10Z
  (~31.6 h).** The Rust image served the test server's wg (Go kept as an image
  to switch back to). 4 readings of the canary check (handshake, people
  resolver A and AAAA, people GET, HTTP on 80; link skipped: no worker
  joined), 0 failures, 0 restarts, `oom` false, peak memory ~4.3 MiB of the
  128 MiB limit, `status` clean at each reading.
- **The canary ended early by the user's ruling (2026-12-27)**, instead of
  the plan's ≥ 3 days: "we can switch the Rust wg canary earlier. We don't
  have other hosts to properly test the shadow mode". So the canary proved
  ~31.6 h on one host with the link role off, not the 3 days the spec gated
  the deletion on.

## gocompat base (G0)

`rust-shared/gocompat/`, `forwarder/rust-vendor/gocompat/` and
`wg/rust-vendor/gocompat/` were enroll's tree at **G0 = `d0b9f85a`** ("enroll:
Task 17 review fixes"), imported byte for byte (`git show
d0b9f85a:rust-shared/gocompat`; commit `gocompat: import enroll's tree at
d0b9f85a`). After the main merge (`fcb4c4ec`) the vendored copies are main's
`rust-shared/gocompat` tree plus wg's `Send` bound on `proxyproto_read`'s
sink (`84b38984`: the edge reads headers in spawned tasks).
`.github/ci/gocompat-copies.sh` keeps the copies identical.

`rust-shared/gocompat/tests/http_server_wg.rs` (`http_server_wg_vectors`,
the vector from `gocompat_http_oracle_test.go`, not regenerated) compares
when a connection ended against Go's whole seconds (`secs`, the floor of
Go's elapsed time) exactly, on tokio's paused test clock (fix F7b; wall
time flaked under load, amd64 under QEMU: 11 for Go's 10, then 3 runs in
33 with a 2 s window): every vector runs on one current-thread runtime
started paused (tokio `test-util`, a dev-dependency feature, no new
crate), with each server's deadlines and its client's step delays and
read deadline on that clock. A blocking pacer holds auto-advance off for
the whole run; a ticker advances 10 ms per pacer beat (1 ms real) after 32
scheduler rounds (`yield_now`: counted, not timed). So a deadline ends the
connection at its configured instant (measured exactly: 10 s, 5 s, 1.5 s,
2 s, 10.5 s) whatever the host's load. The floor of those virtual seconds
must equal `secs`: a timeout firing early (by 10 ms or more), late, of the
wrong kind or never ("open", `secs` = −1) fails, naming the vector, the
measured and the expected window. One runtime for all the vectors, not one
each: 115 ticking runtimes burned about 15 s of CPU under amd64 emulation
and starved the real-clock tests in the same file.

## Vector storage (D21)

Spec D21 caps a crate's vectors at 25 MiB (26 214 400 bytes). At
`4e4bad70` `wg/tests/vectors` held **39 720 754 bytes** (43 files); now it
holds **7 035 575 bytes** (44 files, about 6.8 MiB). Rebased onto
`f1137575` (Task 11's three people vectors, all under 1 MiB, plain):
39 817 948 bytes (46 files) before compression, **7 132 780 bytes** (47
files) after. Compression is a storage change only: no vector was
regenerated.

- Every vector over 1 MiB (`oracle.GzipOver`) is stored as
  `<name>.json.gz` instead of `<name>.json` (never both): `config`,
  `dns_codec`, `expfmt_parse`, `linkdoc_parse`, `prom_expose`,
  `reachability_surface`, `vpndoc_lookup`, `vpndoc_parse`. `accepted/`
  pins stay plain (small, reviewed by hand).
- The gzip is `oracle.GzipVector` (wg/internal/oracle, Go's stdlib
  `compress/gzip`): one member, level 9, mtime 0, no name / comment /
  extra, OS 255, so the same bytes on every run. The `.gz` files were made
  once by `TestOracleGzipCommitted` (`WG_ORACLE_GZIP_COMMITTED=1`, from
  the committed bytes), which also wrote `tests/vectors/MANIFEST.json`:
  each `.gz`'s sha256 and length of the uncompressed original, equal to
  `git show 4e4bad70:wg/tests/vectors/<name>.json`.
- The oracle frame: OUT writes a wg vector over 1 MiB as that `.gz` and
  removes the plain copy (and the other way round); CHECK compares the
  decompressed content only and fails on the wrong form for the size, on
  both forms, or on a `.gz` that isn't one gzip member with nothing after
  it. It never compares the compressed bytes (controller ruling
  2026-12-24): a Go toolchain bump whose `compress/flate` encodes
  differently must not fail CHECK while the content is unchanged; the
  content is proven by the decompressed comparison, MANIFEST.json and
  `vectors_manifest`. A re-encoding (e.g. `gzip -n -9`) of the same
  content passes CHECK; altered content fails it.
- The Rust side: every vector test loads through
  `tests/support/vectors.rs` (`bytes(name)`: `.json` or `.json.gz`
  decompressed with flate2, a strict single member with the oracle's
  header; both present panics). `tests/vectors_manifest.rs`:
  `vectors_manifest` (each `.gz` decompresses to its MANIFEST sha256 and
  length; an entry without a file, a `.gz` without an entry, a `.json`
  beside its `.json.gz`, a `.gz` under `accepted/` or a plain vector over
  1 MiB fails) and `vectors_budget` (the directory, recursive, ≤ 25 MiB).
- Write mode stays deterministic for a given toolchain (level 9, mtime 0,
  no name); a regeneration under a newer Go may produce other `.gz` bytes
  for the same content, which is a storage-only diff.

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `main` (main.go): `os.Exit(cli(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))`, `os.Args` as bytes | `src/main.rs` `main` (`OsStringExt::into_vec`; a non-UTF-8 WG_* value refused for the env-reading commands, class `env-non-utf8`), `cli::run` | `tests/cli.rs::cli_usage_exit_2`, `cli_unknown_command_quotes_invalid_utf8`, `env_non_utf8_refused`, `env_non_utf8_pinned`, `binary_qr_and_keypair`; deny-side `accepted/env_non_utf8.json` (5 cases) |
| `cli` (main.go): usage, help, `genkey`, `genkey-tls`, `link-csr`, `keypair`, `qr`, `healthcheck`, `status`, `providers`, `run`'s config refusals, `run` itself (`signal.NotifyContext` + `serve`); `envOr`, `genkey`, `providers` | `cli::run(args, stdin, stdout, stderr, getenv)`, `cli::USAGE`, `cli::MAX_QR`; `run` with a valid config = `serve_until_signal` (Task 18: a multi-thread runtime, SIGTERM / SIGINT → exit 0, a start error → `wg: <error>` exit 1, wg's silent panic hook) | `tests/cli.rs` (`cli_vectors`, `main_usage`, `healthcheck_and_status`, `genkey_writes_in_place_same_inode`, `keypair_never_logs`); vectors `cli.json` (210 cases) from `cli_oracle_test.go`; deny-side `accepted/cli_qr_too_long.json` (2 cases) |
| `genkeyTLS`, `linkCSR`, `LinkCN` (link_role.go); `x509.MarshalPKCS8PrivateKey` (P-256), `x509.ParsePKCS8PrivateKey` + `parseECPrivateKey` (their acceptance), the `encoding/asn1` subset they use, `CreateCertificateRequest` (CN only) | `cli` (`genkey_tls`, `link_csr`), `goport::pkcs8` (`marshal_p256`, `pem_private_key`, `parse` → `Parsed`), `goport::asn1`, `goport::csr` (`tbs`, `link_csr`, `LINK_CN`, `SIG_ALG`) | `tests/cli.rs` (`linkcsr_key_vectors`: 508 key files, `pkcs8_bytes_match_go`: 10 scalars, `link_csr_structure_matches_go`, `genkey_tls_and_link_csr`); deny-side `accepted/linkcsr_rsa_text.json` (3 cases) |
| qrterminal `GenerateHalfBlock` + rsc.io/qr `Encode` (one segment, smallest version, level L, mask 0) | `goport::qr` (`half_block`, `modules`) on the `qrcode` crate's codewords / canvas | `tests/cli.rs` (`cli_vectors`: byte-identical to Go's output, `qr_decodes_to_input`: rqrr decodes every output) |
| `clockNow` (main.go), diffharness.go's file clock | `clock` (`now`, test-hooks `set`, diffharness `WG_DIFF_CLOCK_FILE`; `to_system_time`, `sub_ns` = Go `Time.Sub`) | `tests/cli.rs::cli_vectors` (the pinned clock) |
| `loadConfig`, `edgeLimits`, `linkConfig`, `metricsAddr`, `metricsNever`, `localAddrs`, `lookupIPs` (main.go); `resolver.Upstreams`; edge's `Default*` | `config` (`load`, `Config`, `metrics_addr`, `metrics_never`, `is_local_addr` = unicast + `/proc/net/fib_trie` local + W13's bind probe, `is_unicast`, `fib_trie_local`, `lookup_ipv4`), `resolver::upstreams`, `edge::DEFAULT_*` | `tests/config.rs` (`config_vectors`, `metrics_addr_vectors`, `load_config`, `load_config_pod_mode`, `load_config_link`, `metrics_addr_rules`, `metrics_bind_probe`, `fib_trie_local_addresses`); vectors `config.json` (3000 environments), `metrics_addr.json` (800 cases) |
| internal/vpndoc (`ParseAt` / `Parse`, `checkShape`, `validate`, `ParseKey`, `Load`, `Device`, `ProviderOf`, `ProviderByID`, `Fresh`, `Valid`, `BuiltinPeers`, `Watcher`; the package-global `reserved` + `Reserve` → the value `Reserved::new(core)`; `Parse`'s clock → the caller's `now`) | `vpndoc` (`parse_at`, `parse_key`, `load`, `Doc`, `Provider`, `Reserved`, `Watcher`), `watch` (`Stamp::of`, `run`: Go's `statStamp` + the poll loop, shared with linkdoc in Task 6) | `tests/vpndoc.rs`, `tests/watch.rs`; vectors `vpndoc_parse.json` (7354 cases), `vpndoc_lookup.json` (256 documents) from `internal/vpndoc/oracle_test.go`; deny-side `accepted/vpndoc_trailing_close.json` (21 cases), `accepted/vpndoc_duplicate_key_bytes.json` (18 cases) |
| internal/linkdoc (`Parse`, `checkShape`, `validate`, `parseKey`, `Load`, `PeerByID`, `PeerByAddr`, `RelayByToken`, `Peer.Key` / `Addr`, `PeerAddr`, `ValidInstance`, `IDRe`, `InstanceRe`, `tokenRe`, `TokenSHA256`, `Watcher`, the constants; `Subnet` / `LinkAddr` → `subnet()` / `link_addr()`) | `linkdoc` (`parse`, `load`, `Doc`, `Peer`, `Relay`, `peer_addr`, `valid_id`, `valid_instance`, `valid_token_hash`, `token_sha256`, `Watcher`, `VERSION`, `SUBNET`, `LINK_ADDR`, `MAX_PEERS`, `MAX_RELAYS`, `MAX_SIZE`, …), `watch` | `tests/linkdoc.rs`; vectors `linkdoc_parse.json` (7070 cases), `linkdoc_patterns.json` (1823 strings, 270 addresses) from `internal/linkdoc/oracle_test.go`; deny-side `accepted/linkdoc_trailing_close.json` (20 cases) |
| internal/status (`Write`, `Read`, `CheckDir`, `Run`, `Version`, `Interval`, `MaxAge`, `SharedGID`, the document types; `Time.MarshalJSON`'s strict RFC 3339) | `status` (`write`, `document`, `read`, `parse`, `check_dir`, `run`, `marshal_time`, `Doc`, `Role`, `People`, `Peer`, `Link`, `LinkPeer`, `VERSION`, `INTERVAL`, `MAX_AGE_NS`, `SHARED_GID`) | `tests/status.rs` (`status_json_vectors`, `status_document`, `check_dir`, `people_peers_sorted_by_public_key`, `write_error_texts`); vectors `status_json.json` (400 writes, 648 reads) |
| internal/tunnel: `GenerateKey`, `PublicKeyOf`, `KeyString` | `tunnel::{generate_key, clamp, public_key_of, key_string, RngError, KeyError}` (`PublicKeyOf`'s panic → `KeyError`, D23) | `tests/cli.rs::tunnel_keys`, `keypair_never_logs`, `cli_vectors` (keypair / genkey shapes); `tests/tunnel.rs::test_keys` |
| internal/tunnel: `Config`, `PeerConfig`, `Stack`, `New`, `SyncPeers` (+ `resyncLocked`: our sync can't fail half-way, so there is nothing to resync), `Handshakes`, `PeerStat`, `PeerStats`, `PublicKey`, `Close`; wireguard-go's `device` + `conn.NewDefaultBind` under them (W5, table "Device loop" below) | `tunnel::{Stack, StackConfig, PeerConfig, PeerInfo, PeerStat, Packets}` (`Stack::{new, sync_peers, handshakes, peer_stats, peers, public_key, address, listen_port, packets, close}`), `tunnel::{route_inbound, route_outbound, truncate_to_second, bind_pair_with, open_udp, message_type, Bound, Family, OpenError}`, `tunnel::{HandshakeLoad, Ratelimiter, UNDER_LOAD_MESSAGES}` (wireguard-go's `IsUnderLoad` and ratelimiter package); files `src/tunnel/{device,peers,ratelimit,routing,stats}.rs`. Go's IPv4 and port-range refusals in `New` / `SyncPeers` are the types (`Ipv4Addr`, `u16`). `ListenTCP` / `ListenUDP` / `DialTCP` / `Net`: Task 9 on `packets()` | `tests/tunnel.rs` (25 tests); the client `tests/support/client.rs` (the same noise crate: a cross-check, not an independent client) |
| internal/tunnel: `ListenTCP`, `ListenUDP`, `DialTCP`, `Net` (tunnel.go:277-294) on wireguard-go's `tun/netstack` (`CreateNetTUN`, tun.go:55-109: gVisor with IPv4 + IPv6, TCP / UDP / ICMPv4 / ICMPv6, the address as a full-length prefix, a default route, SACK on; `ListenTCPAddrPort` / `DialContextTCPAddrPort` / `ListenUDPAddrPort`, tun.go:208-263) and gVisor's gonet (`TCPConn`, `TCPListener` with backlog 4096, gonet.go:73/:94; `CloseWrite` = `Shutdown(ShutdownWrite)`, gonet.go:437; no `SetLinger`, gonet.go:346-462) | `netstack::{Net, NetConfig, NetError, TunnelListener, TunnelStream, TunnelUdp, DialError}`, `Stack::{attach_netstack, listen_tcp, listen_udp, dial_tcp, mtu}` (W6, W7); files `src/netstack/{mod,iface,tcp,udp,pool,reasm,closing}.rs`: one smoltcp `Interface` per role (`Medium::Ip`, the `/32`, no route, no `any_ip`), the inbound filter (IPv4 to the own address only, no IGMP / ICMPv6, no SYN/ACK/RST-less TCP segment), gVisor's ICMP error limiter (stack/icmp_rate_limit.go:25-29, ipv4.go:1847-1860 / :1966), the listening pool (8 per port, topped up after every packet, half-open limits, the D12 cap and buffer budget), 16 KiB buffers (link dials 8 KiB), IP fragmentation up to 8192 bytes and reassembly (one incomplete datagram per source, four in all, 4 s, poisoned keys 30 s, bounded per peer), every packet with IP options dropped, every TCP fragment dropped, the close-with-unread reset, the reset of data after a full close, dial failure on ICMP unreachable, no start without randomness. Go's `Net()` (the clients' DNS / HTTP) is `dial_tcp` / `listen_udp` | `tests/netstack.rs` (`test_tunnel_round_trip`, `test_two_stacks_isolated`, `surface_matches_go_people`, `surface_matches_go_link`, `mss_is_mtu_minus_40`, `ipv6_dropped`, `listen_pool_absorbs_syn_burst_64`, `close_write_sends_fin`, `one_mib_round_trip_each_role`, `socket_cap_d12`, and fix round 1's 17: budget, close reset / FIN, timeout without RST, UDP 4096 both ways, reassembly slots, split header, half-open flood / per port / expiry, each `DialError`, device gone, ICMP limiter; fix round 2's 8: reassembly flood, reassembly beyond 8192 bytes, half-open per source over ports, no randomness, listener-close reset through the filter, data after close, out of window after close, and the ICMP limiter's fixed-clock unit test; fix round 3: `fragment_validity_follows_gvisor`, `reassembly_past_65515_never_panics`, `reasm::tests::{holes_follow_gvisor, ranges_counts_separate_data}`, the surface test's canary re-probe of answers Go gave and Rust didn't and its canary after the named probes (failing as "transport lost" when the tunnel or the netstack is gone); fix round 4: `fragment_past_bound_poisons_key`, `fourth_range_poisons_key`, `source_limit_poisons_key`, `timed_out_key_is_tombstoned`, `ip_options_dropped`, `fragment_with_ip_options_poisons_key`, `poison_flood_never_blocks_other_peers`, `reasm::tests::{poison_lasts_30s_and_renews, expired_slot_becomes_tombstone, full_source_is_blocked, one_peer_flood_never_fills_table, full_table_blocks_only_the_new_source, blocks_past_the_exact_table_use_buckets, refuse_poisons}`, and the surface test failing on any answer it can't credit to a probe); vector `reachability_surface.json` from `internal/tunnel/oracle_test.go` (wireguard-go client on a channel TUN against a Go `Stack` per role: every TCP / UDP port, every IP protocol and ICMP type, 156 named probes) |
| internal/edge (`New`, `Limits`, `Run`, `Revalidate`, `ServeProvider`, `serveGateway`, `Handle`, `forward`, `reject`, `relieve`, `takeProvider` / `takeClient` / `takeUser`, `session`, `recheck`, `splice`, `bufConn`, `Reasons`, `CloseReasons`, `Default*`), `edgeListeners` (main.go) | `edge` (`Edge`, `Limits` (`from_config`), `DocSource`, `Clock`, `EdgeCounters` (metrics.rs: the one declaration of Go's three vectors), `run`, `revalidate`, `relieve`, `serve_provider`, `handle`, `sessions`), `edge::admit` (`admit`, `gateway_ingress`, `header_client`, `Admission`, `SessionFacts` — private fields, `admit` its only constructor —, `Ingress`, `Reason`), `edge::recheck` (`recheck`, `CloseReason`), `edge::caps` (RAII `Held`, `heaviest`; Rust only: `per_provider_user_cap`, `Caps::take_provider_user`, Task 10S), `edge::session`, `edge::splice` (`dial_traefik(&SessionFacts, …)` and `write_header` pub(crate), `Splice`, `SPLICE_BUFFER`), `edge::budget` (Rust only: `Budget` (`admit`), the `Ledger` (`take`, `release`), `Caps`, `Kind`, `PersonKey`, `Tenant`, RAII `Slot`, `EDGE_SPLICE_BUDGET`, `SLOT_BYTES`, `PROVIDER_RESERVE`, `RESERVE_PROVIDERS`, `PERSON_SHARE`, `PROVIDER_SHARE`), `edge::headers` (Rust only: `HeaderPool` (`acquire`, `acquire_entered`, `try_take`), RAII `Permit`, `Wait`, `Counts`, `HeaderStage` (`try_enter`), RAII `Entry`, `HEADER_BUFFER`, `HEADER_POOL`, `HEADER_RESERVE`, `HEADER_RESERVE_PROVIDERS`, `HEADER_STAGE_CAP`, `HEADER_STAGE_RESERVE`; `Limits::header_pool`, `Limits::header_stage`), `splice::go_keepalive`, test-hooks `edge::hooks::{gateway_bytes, frame_sizes}` (the fuzz target; the memory sum's sizes) and `Edge::{set_header_hook, set_socket_hook, set_header_hold}`; `edge_listeners` (`EdgeListeners::{new, sync, err, open}`) | `tests/edge.rs` (`edge_admission_vectors`: 111 cases of Go's oracle `internal/edge/oracle_test.go`, outcome, reason, close kind, Traefik's header and payload, reply, document reads; `proxy_header_split_at_every_byte`, `doc_replaced_mid_admission`, `dial_failure_uncounted`, `gateway_reject_is_rst`, `tunnel_reject_rst_with_unread_fin_after_read`, `caps_under_concurrent_accept`, `splice_32k_half_close`, `edge_listeners_follow_the_document`, the edge_test.go ports), `tests/edge_recheck.rs` (recheck_test.go's ports, `pressure_tie_break_matches_go`, `closed_counted_before_close`), `tests/edge_budget.rs` (the session buffer slots: the reserves, pressure and shares, the `busy` refusal, the built-in path), `tests/edge_headers.rs` (the header pool: the bound, the reserve, `slow_header` at the timeout, the hand-off; the header stage's cap: `busy` past it, the reserve, the bound, the count back on every path, the `edge_header_stage_cap.json` pin; TCP_NODELAY and keepalive on both legs), `tests/edge_memory.rs` (the futures' sizes pinned; the ignored Linux RSS measurement), `tests/edge_user_cap.rs` (Task 10S: the per-(provider, user) share of the user cap, Go's global cap across providers, the count back on every path, the `edge_user_cap_per_provider.json` pin), `tests/edge_duplex.rs` (no circular wait), `tests/edge_count_order.rs` (N2: no close counted before `accepted`; m2: relief sees only accepted sessions), `edge::splice::tests`, `edge::budget::tests` (incl. the seeded simulation), `edge::headers::tests`, `netstack::pool::tests::sockets_send_without_nagle`, the compile-fail doc tests `traefik_reachable_only_through_admit` (src/edge/admit.rs), fuzz target `edge_inbound`; vector `edge_admission.json` |
| internal/people (`LoadKey`, `Role`, `NewRole`, `SetDoc`, `Tick`, `fail`, `applyLocked`, `Run`, `Status`, `Peers`, `Count`, `RedirectHandler`, `Serve`) | `people` (`load_key` → `Option<Zeroizing<[u8; 32]>>`, `Role::{new, set_doc, tick, run, status, peers, count, serve, serve_with}`, `redirect_answer`, `redirect_handler`, `http_options`, `READ_HEADER_TIMEOUT`, `IDLE_TIMEOUT`, test-hooks `PANIC_HOST`; `run(every)` ends when dropped, where Go's ends with ctx; `serve` is generic over `dns_server::Handler`, where Go takes a `dns.Handler`: the resolver's trait returns `impl Future`, so it isn't object-safe) | `tests/people.rs` (the five people_test.go ports, `redirect_vectors`, `apply_failure_texts_verbatim`, `peers_sorted_no_endpoint_and_handshake`), `tests/people_serve.rs` (`serve_vectors`, `panic_in_redirect_handler_500_and_counted`), fuzz target `people_http`; vectors `people_redirect.json`, `people_apply.json`, `people_serve.json` |
| miekg/dns v1.1.74, the subset internal/resolver uses (D19, hand port, section "DNS codec" below): `Msg` (`Unpack`, `Pack` / `PackBuffer` with and without compression, `Len`, `Copy`, `SetQuestion`, `SetReply`, `SetRcode`, `IsEdns0`, `IsTsig`, `Truncate`), `MsgHdr`, `Question`, `RR_Header`, every `TypeToRR` type (80, generated unpack / pack / len), RFC 3597 unknown types, `OPT` + every EDNS0 option, SVCB / HTTPS values, APL, NSEC bitmaps, `RR.String()` / `OPT`'s pseudosection, `Fqdn` / `IsFqdn` | `goport::dns` (`Msg`, `MsgHdr`, `Question`, `Rr` = `Typed { spec, fields }` / `Unknown`, `RrHeader`, `TypeSpec` + `TYPES`, `Kind`, `Val`, `Opt`, `EdnsOpt`, `SvcbKv`, `AplPrefix`, `fqdn`, `is_fqdn`); files `src/goport/dns/{mod,msg,rr,rdata,compress,string,truncate,edns}.rs` | `tests/dns_codec.rs` (`dns_codec_vectors`, `dns_string_vectors`, `hickory_parses_every_emitted_message`); vectors `dns_codec.json` (4819 messages: unpack, header, sections, EDNS, Len, pack, Copy, compressed pack, repack, Truncate at 0 / 511 / 512 / 513 / 1232 / 4096 and random sizes; + 34 SetQuestion and 279 SetRcode rows), `dns_string.json` (1942 messages' `String()`) from `internal/resolver/oracle_test.go`; fuzz target `dns_codec` |
| internal/resolver (`Rewriter`, `InScope`, `Rewrite`, `rewriteSection`, `Forwarder`, `Exchange`, `ServeDNS`, `ServerAddrs` with `Get` / `Refresh` / `Run`); miekg/dns v1.1.74's server (`ServeUDP` / `ServeTCP` loops, `serveDNS`, `DefaultMsgAcceptFunc`, `SetRcodeFormatError`, `WriteMsg`) and client (`Client.ExchangeContext` with `Timeout`, UDP / TCP, id matching, TSIG without secrets) as the resolver runs them | `resolver` (`Rewriter`, `Forwarder`, `RewriterFn`, `udp_size`, `ServerAddrs`, `EVERY`, `RETRY`, `BUDGET`, `DEFAULT_TIMEOUT`; `dns_server` = `resolver::server`: `serve_udp`, `serve_tcp`, `Handler`, `PacketConn` / `Listener` (tunnel and tokio sockets), `accept`, `request`, `reply_bytes`, `handle`; `resolver::client::exchange`), `goport::dns::{raw_header, RawHeader, write_msg_no_secret}`; files `src/resolver/{mod,rewrite,forward,client,server,server_addrs}.rs`, `src/goport/dns/tsig.rs` (section "People resolver" below) | `tests/resolver.rs` (`resolver_rewrite_vectors`, `truncate_at_boundary_vectors`, `resolver_server_vectors`, `budget_10s_3s_per_exchange`, `tcp_query_cap_128`, `tcp_read_and_idle_timeouts`, `accept_before_unpack_and_formerr_from_partial`, `dns_over_the_tunnel`, `tsig_then_rrsig_skips_truncation`, `serve_udp_waits_for_in_flight_answers`); vectors `resolver_rewrite.json` (515 rewrites over 6 configurations, 110 at truncation boundaries, 120 `InScope` names), `resolver_server.json` (194 server cases on real sockets, 16 at a time) from `internal/resolver/resolver_oracle_test.go`; fuzz target `resolver_inbound` |
| metrics (main.go:593-602, 701-727, `serveMetrics` main.go:752; edge.New's and link.New's vectors, internal/link/metrics.go's descriptors); client_golang v1.25.0 `Registry` (`Register`, `Gather`, `processMetric`, `checkSuffixCollisions`, `checkMetricConsistency`, `NormalizeMetricFamilies`, `safeCollect`, `MultiError`), `Gatherers`, `CounterVec` / `GaugeVec` / `Gauge` / `NewConstMetric` / `NewDesc`; promhttp `HandlerFor(…, ContinueOnError)`; common v0.74.0 expfmt (`NegotiateAccept`, `FormatType`, `ToEscapingScheme`, `NewEncoder`, `MetricFamilyToText`, `EscapeMetricFamily`); goautoneg `ParseAccept` (Go's `sort.Sort`, `ParseFloat(q, 32)`); gddo `NegotiateContentEncoding`; protobuf-go binary / prototext / compact text of client_model | `metrics` (`Metrics`, `LinkMetrics`, `ServeHooks`, `serve`, `serve_with`, `serve_listener`, `METRICS_TRIES`, `METRICS_RETRY`), `goport::prom` (`Registry`, `Collector`, `Gatherer`, `Gatherers`, `CounterVec`, `GaugeVec`, `Gauge`, `ConstMetric`, `Desc`, `Family`, `handler`; `negotiate`, `expose`, `proto`, `gzip`, `sort` = Go's pdqsort) | `tests/metrics.rs` (`prom_expose_vectors`: 2488 answers — 17 cases' requests with status, header map, write sizes and body, 1500 negotiated Content-Types, 800 Content-Encodings —, `no_go_or_process_series`, `metrics_off_line_after_30_tries`, `metrics_route_only_get_metrics`, `collector_panic_is_an_error_not_a_crash`, `register_refuses_duplicates`); unit tests `negotiate::parse_float32_go_grammar`, `expose::format_float_is_go_g`, `expose::bufio_write_sizes`; vector `prom_expose.json` (`prom_oracle_test.go`) |
| internal/link/metrics.go: `AgentGatherer` (`Gather`, `scrape`, `tlsConfig`, `getClientCertificate`, `merge` / relabel, the `wg_link_agent_scrape_ok` family, `maxAgentBody` / `maxAgentFamilies` / `maxAgentMetrics`, the 5 s timeout); the parts of Go 1.27.4 it runs: `http.Transport` (one `DisableKeepAlives` GET, no redirects, its `Accept-Encoding` line left out: `DisableCompression`'s request), `http.ReadResponse` / `readTransfer` / the chunked reader / `bufio.Reader`, crypto/tls's client with `x509.Certificate.Verify` and `CertPool.AppendCertsFromPEM`; common v0.74.0 `expfmt.TextParser` (`TextToMetricFamilies`, UTF8Validation) | `link::agent` (`AgentGatherer { link, cert_file, key_file, ca_file, timeout }` implementing `prom::Gatherer`, `AgentLink`, `scrape`, `gather::request_bytes`, `tls::load` (rustls 0.23 / ring, TLS 1.3 only, no resumption, no ALPN), `GoVerifier` = `x509::chain` (a strict DER parser accepting a subset of Go's `ParseCertificate`, Go's path rules, then webpki on exactly that path), `GoClientCert`, `TlsStream`), `goport::http1` (`read_response`, `read_agent_body` (identity bodies only), `BufReader`, `Body`, `Header` indexed by key), `goport::expfmt::parse_text` / `parse_text_limited` (`gather::parse_agent`, `AGENT_LIMITS`), `goport::pkcs8::parse_sec1` (Task 16) | `tests/agent.rs` (`expfmt_parse_vectors`, `agent_response_framing_vectors`, `agent_tls_vectors`, `request_bytes_match_go_transport`, `agent_gather_vectors`, `agent_forgery_vectors`, `agent_metrics_relabelled`, `files_reread_every_gather`, `live_must_be_applied_doc_same_value`, `parser_panic_body_refused`, `gather_on_current_thread_runtime_fails_closed`, `many_labels_parse_in_linear_time`, `agent_label_cap_128`, `caps_checked_while_parsing`, `big_head_reads_in_linear_time`, `header_index_keeps_arrival_order`, `content_encoding_refused`), `tests/agent_alloc.rs` (`capped_parse_peak_memory`); vectors `expfmt_parse.json` (4190 cases), `agent_tls.json` (100 cases), `agent_gather.json` (102 gather cases, 450 framing) from `internal/link/oracle_test.go`; deny-side `accepted/expfmt_help_not_utf8.json` (2), `accepted/agent_body_*.json` (6), `accepted/agent_tls_*.json` (20) |
| internal/link (the rest: link.go `New`, `Reload`, `CloseAll`, `Status`, `OpenStreams`, `Peers`, `newStreamLocked`, the caps and `Default*`, `peerConfigs`; connect.go `ServeControl`, `ServeData`, `handleControl`, `handleData`, `splice`, `reject`, `ParseRelayTarget`, `serviceRe`; stream.go `stream`, `attach`, `close`, `allowedBy`; metrics.go's `Collectors` / peer collector), link_role.go (`startLinkRole`, `loadLinkKey`, the watcher, the listeners' retry, `status`) | `link` (`Link`, `Limits`, `LinkStack` (implemented by `tunnel::Stack`), `UpStream`, `UpDial`, `DocSource`, `server_options`, `BufferedUp`; files `src/link/{mod,connect,stream,target}.rs`), `link::parse_relay_target` → `Preamble`, `link::control_target`, `link_role` (`start`, `start_with`, `LinkConfig`, `LinkRole::{status, link, gatherer, close}`, `load_link_key`); `TunnelStream::{poll_peek, consume, poll_send_space}` for the zero-copy splice | `tests/link.rs` (the 14 Go tests below, `link_connect_vectors`, `reload_racing_connects_no_survivor`, `preamble_write_deadline_10s`, `hijack_forwards_buffered_bytes`, `panic_in_handler_500_and_counted`, `dial_failure_is_502`, `link_peers_have_no_endpoint_or_keepalive`, `link_role_listen_errors`, the ignored `per_stream_overhead`), `tests/agent.rs::agent_metrics_relabelled`; vector `link_connect.json` (12 document variants, 223 cases) from `internal/link/oracle_test.go`; no deny-side class |
| statusport.go (`statusPath`, `statusMax`, `statusMaxConns`, `statusDeadline`, `newStatusServer`, `serveStatusPort`, `boundedListener` / `slotConn`, `statusHandler`, `readStatus`) | `statusport` (`STATUS_PATH`, `STATUS_MAX`, `STATUS_MAX_CONNS`, `STATUS_DEADLINE`, `options` = gocompat `ServerOptions` with `max_conns` 4 and `per_conn_deadline` (the bounded listener and its clamp, G-W1), `serve`, `serve_with`, `serve_listener`, `handler`, `read_status`, `StatusReadError`) (section "Status port" below) | `tests/statusport.rs` (`status_endpoint`, `status_port_bounds`, `statusport_vectors`, `fifth_connection_waits_for_a_slot`, `read_status_states`); vector `statusport.json` (97 cases: the request corpus and 17 file states, `statusport_oracle_test.go`); the server's mechanics in gocompat's `http_server_wg.json` "status" / "status_short" cases |
| `serve`, its `build` closure, `onDoc`, the people forwarder and the goroutines it starts, `b2f`, `newEdgeListeners` (main.go) | `serve` (`start_state`, `serve_with`, `Hooks` (`production`), `Listeners`, `State::{build, on_doc, metrics, edge, people_stack, link_role, doc}`, `b2f`; `EdgeListeners::new` / `close` (async), test-hooks `Edge::panic_accept_next`), `supervise` (Rust only, D24: `spawn`, `guard`, `catch`, `note`, `Tripwire`, `spawn_watched`, `Counted` / `rethrow_counted`, `RESTART_DELAY`); `LinkRole::{failed, stack, restart, start_error}`, `link_role::Registration` (one registration across restarts), `Stack::{wire, failed}`; section "Serve and supervisors (Task 18)" | `tests/serve.rs` (`serve_end_to_end`, `build_matches_go_status_json`, `panic_in_handler_500_and_counted`, `panic_in_task_restarts`, `netstack_panic_restarts_role`, `rebuild_takes_the_newest_document`, `link_netstack_panic_restarts_role`, `sigterm_exits_zero`, `no_secret_markers_anywhere`; fix round 1: `panic_in_spawn_closure_restarts`, `people_rebuild_retries_quietly`, `link_restart_retries_until_it_works`), `tests/edge.rs::edge_listener_panic_rebinds`, `tests/stress.rs` (`repeated_netstack_panics_restart_cleanly`); vector `serve_status.json` (19 cases, `serve_oracle_test.go`: Go's real `serve`, the `status.json` after each step) |
| (none: Go has no process-wide memory bound) | `governor` (Rust only, Task M: `Governor`, `Charge`, `Role`, `Config`, `GOVERNOR_BUDGET` and the floors / costs; charged in `netstack::Inner::new_tcp` → `add_tcp_sized`, `link::connect::splice`, the edge's stage / permit / session) (section "Memory governor (Task M)") | `governor::tests` (9), `tests/governor.rs`, `tests/netstack.rs::governor_refused_counts_admissions_not_packets`, `tests/link.rs::governor_charges_each_stream_and_refuses_as_dial`, `tests/serve.rs::serve_roles_share_one_governor`, the ignored container runs in `tests/saturation.rs`; deny-side `accepted/process_memory_budget.json` |
| Helpers not named above: edge.go `addrPortOf`, `dropClient` / `dropProvider` / `dropUser`, `Sessions`; vpndoc.go `SetClock`, `serverAddr`, `SubnetPrefix`, `Prefixes`, `contains`, `indexOf`; tunnel.go `parsePeers`; resolver.go `isServer`; link.go `docsLocked`; connect.go `closeWrite`, `parseRelayTarget`; metrics.go `Describe`, `forgedServer`; link_role.go `setLnErr`; statusport.go `slotConn.SetDeadline` / `SetWriteDeadline`; diffharness.go `diffClock`; internal/oracle (`WriteVectors`, `vectorPath`, `committedPath`, `decodeVector`, `stableJSON`, `vectorDiffNames`) | the accepted stream's `SocketAddr` (no conversion); `edge::caps::Held`'s drop; `Edge::sessions`; the caller's `now` (no global clock, see vpndoc above); `vpndoc::server_addr`, `Builtin::subnet_prefix`, `Provider::{prefixes, contains}`, `indexOf` = the shape check's key lookup in `vpndoc`; none (`Stack::peers` reads the peer table, no `IpcGet` text); `resolver::rewrite`'s `is_server`; `Link::docs`; the splice's `shutdown` (`netstack::tcp` `close_write`); `link::parse_relay_target`; `SwapCollector` / the peer collector's `describe`; `link::agent::gather::forged_server`; `link_role`'s `set_ln_err`; gocompat `per_conn_deadline` (G-W1); `clock::diff_clock`; n/a: the oracle frame is Go test tooling (the Rust side reads vectors through `tests/support`) | the rows above |

## Go test → Rust test mapping

While Go existed, CI checked this table: `.github/ci/porting-go-tests.sh
--strict wg` (job `wg-rust`) listed every Go test of `wg/` (recursively)
but `TestOracle` and failed on one without a row with a non-empty Rust cell
or with a TODO / PARTIAL one. Frozen with the Go code's deletion (Task 24);
the script went with it.

| Go test | Rust test |
|---------|-----------|
| `TestDiffharnessClock` | n/a: diffharness hook test |
| `TestDiffharnessClockFatal` | n/a: diffharness hook test |
| `TestOracleInPackage` | n/a: oracle helper not linked into the binary |
| `TestOracleGzipCommitted` | n/a: D21's one-shot storage tool (skipped unless `WG_ORACLE_GZIP_COMMITTED=1`); its output is checked by `tests/vectors_manifest.rs::vectors_manifest` |
| `TestEdgeAcceptRules` | `tests/edge.rs::test_edge_accept_rules` |
| `TestEdgeBuiltinHandle` | `tests/edge.rs::test_edge_builtin_handle` |
| `TestEdgeGatewayClaimsBuiltinAddress` | `tests/edge.rs::test_edge_gateway_claims_builtin_address` |
| `TestEdgeNoDocDeniesAll` | `tests/edge.rs::test_edge_no_doc_denies_all` |
| `TestEdgeCaps` | `tests/edge.rs::test_edge_caps` |
| `TestEdgeConcurrentClose` | `tests/edge_recheck.rs::test_edge_concurrent_close` |
| `TestEdgeDocNilClosesAll` | `tests/edge_recheck.rs::test_edge_doc_nil_closes_all` |
| `TestEdgeIdleDeadline` | `tests/edge_recheck.rs::test_edge_idle_deadline` |
| `TestEdgeLifetimeCap` | `tests/edge_recheck.rs::test_edge_lifetime_cap` |
| `TestEdgePressureEvictsHeaviestIdle` | `tests/edge_recheck.rs::test_edge_pressure_evicts_heaviest_idle` |
| `TestEdgeReassignedAddressCloses` | `tests/edge_recheck.rs::test_edge_reassigned_address_closes` |
| `TestEdgeReboundClosesOldIngress` | `tests/edge_recheck.rs::test_edge_rebound_closes_old_ingress` |
| `TestEdgeRevokedMidConnection` | `tests/edge_recheck.rs::test_edge_revoked_mid_connection` |
| `TestEdgeRunTicks` | `tests/edge_recheck.rs::test_edge_run_ticks` |
| `TestEdgeStaleByClockCloses` | `tests/edge_recheck.rs::test_edge_stale_by_clock_closes` |
| `TestEdgeUserCap` | `tests/edge.rs::test_edge_user_cap` |
| `TestEdgeValidConnectionStaysOpen` | `tests/edge_recheck.rs::test_edge_valid_connection_stays_open` |
| `TestEdgeValidUntilClosesAndRejects` | `tests/edge_recheck.rs::test_edge_valid_until_closes_and_rejects` |
| `TestAgentMetricsRelabelled` | `tests/agent.rs::agent_metrics_relabelled`: the gatherer on a real `link::Link` (a stack whose dials reach the TCP test agents), the Link's `collectors()` registered with the role's registry: relabelling, the forged `server` series dropped, only `portcullis_agent_*` kept (and, past Go, host care's `portcullis_host_*`: ruling R19 of host-care plan 04, a host series with any `server` label dropped — `agent_host_families_relabelled`; the fixed vectors hold no host family, so they're unchanged), `wg_link_agent_scrape_ok`, and `wg_link_peer_handshake_age_seconds{server=a}`, `wg_link_peer_ready{server=a} 1` (+ `agent_gather_vectors`, `agent_forgery_vectors`) |
| `TestBadDocMeansNoPeers` | `tests/link.rs::bad_doc_means_no_peers` (+ `link_connect_vectors`' live_nil / none / cur_refused variants) |
| `TestControlConnectRules` | `tests/link.rs::control_connect_rules` (+ `link_connect_vectors`) |
| `TestDataConnectRules` | `tests/link.rs::data_connect_rules` (+ `link_connect_vectors`) |
| `TestDrainTimeoutEndsHalfClosedStream` | `tests/link.rs::drain_timeout_ends_half_closed_stream` |
| `TestLinkRoleIsolated` | `tests/link.rs::link_role_isolated` |
| `TestLinkZeroNetstackListeners` | `tests/link.rs::link_zero_netstack_listeners` |
| `TestNoNetstackListenCalls` | `tests/link.rs::no_netstack_listen_calls` (a source scan of `src/link_role.rs` and `src/link/**`) |
| `TestPerPeerCapsDontStarveOthers` | `tests/link.rs::per_peer_caps_dont_starve_others` |
| `TestPerPeerDataCap` | `tests/link.rs::per_peer_data_cap` |
| `TestReloadDropsPeers` | `tests/link.rs::reload_drops_peers` (+ `link_peers_have_no_endpoint_or_keepalive`) |
| `TestRevokeClosesOpenStreams` | `tests/link.rs::revoke_closes_open_streams` (+ `reload_racing_connects_no_survivor`) |
| `TestSeparateStreamCaps` | `tests/link.rs::separate_stream_caps` |
| `TestWorkerCantReachWorkerThroughLink` | `tests/link.rs::worker_cant_reach_worker_through_link` |
| `TestErrorsCarryNoValues` | `tests/linkdoc.rs::test_errors_carry_no_values` (+ the RDSECRET markers at every value) |
| `TestInstanceIDsHubAccepts` | `tests/linkdoc.rs::test_instance_ids_hub_accepts` |
| `TestLinkDocVectors` | `tests/linkdoc.rs::test_link_doc_vectors` (+ `linkdoc_parse_vectors`, `linkdoc_patterns_vectors`, `deny_side_trailing_close_pinned`) |
| `TestLookups` | `tests/linkdoc.rs::test_lookups` (Go's nil-`*Doc` lookups have no Rust value to call them on: an absent document is `Option<Doc>`'s None) |
| `TestReasons` | `tests/linkdoc.rs::test_reasons` (+ `load_missing_unreadable_and_too_large`) |
| `TestExpiredPeerDroppedByClock` | `tests/people.rs::test_expired_peer_dropped_by_clock` |
| `TestLoadKey` | `tests/people.rs::test_load_key` (+ Unicode spaces, a CR / LF inside the key, a whitespace-only file, a directory) |
| `TestPeersDroppedAtValidUntil` | `tests/people.rs::test_peers_dropped_at_valid_until` (+ `apply_failure_texts_verbatim`) |
| `TestPeopleHTTPRedirect` | `tests/people.rs::test_people_http_redirect` (+ the handler's own refusals, `redirect_vectors`) |
| `TestPeopleRoleSyncsPeers` | `tests/people.rs::test_people_role_syncs_peers` (+ `apply_failure_texts_verbatim`, `peers_sorted_no_endpoint_and_handshake`) |
| `TestCIUpstream` | `tests/resolver.rs::test_ci_upstream` (+ `resolver_server_vectors`' `rewrite/*` cases) |
| `TestForwarder` | `tests/resolver.rs::test_forwarder` (+ `resolver_server_vectors`, `budget_10s_3s_per_exchange`) |
| `TestRewriteCNAMEChain` | `tests/resolver.rs::test_rewrite_cname_chain` |
| `TestRewriteNilUpstream` | `tests/resolver.rs::test_rewrite_nil_upstream` |
| `TestRewriteTable` | `tests/resolver.rs::test_rewrite_table` (+ `resolver_rewrite_vectors`, `truncate_at_boundary_vectors`) |
| `TestCheckDir` | `tests/status.rs::check_dir` |
| `TestStatusDocument` | `tests/status.rs::status_document` (+ `status_json_vectors`, `people_peers_sorted_by_public_key`) |
| `TestKeys` | `tests/tunnel.rs::test_keys` (+ `tests/cli.rs::tunnel_keys`); `New`'s IPv6 refusal can't be built in Rust (`StackConfig::address` is an `Ipv4Addr`) |
| `TestSyncPeersDiff` | `tests/tunnel.rs::test_sync_peers_diff` (stack level, raw IP packets on `packets()`; + `removed_peer_session_gone`, `unchanged_peer_keeps_session`, `address_change_keeps_session`, `own_key_refused_before_change`) |
| `TestTunnelRoundTrip` | `tests/netstack.rs::test_tunnel_round_trip` |
| `TestTwoStacksIsolated` | `tests/netstack.rs::test_two_stacks_isolated` |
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
| `TestGenkeyTLSAndLinkCSR` | `tests/cli.rs::genkey_tls_and_link_csr` (+ `linkcsr_key_vectors`, `pkcs8_bytes_match_go`, `link_csr_structure_matches_go`) |
| `TestHealthcheckAndStatus` | `tests/cli.rs::healthcheck_and_status` (+ `cli_vectors`' status-file cases on the pinned clock) |
| `TestLinkRoleStatus` | `tests/link.rs::link_role_status` (+ `link_role_listen_errors`: D3's first listener error) |
| `TestLoadConfig` | `tests/config.rs::load_config` (+ `config_vectors`) |
| `TestLoadConfigLink` | `tests/config.rs::load_config_link` |
| `TestLoadConfigPodMode` | `tests/config.rs::load_config_pod_mode` |
| `TestMainUsage` | `tests/cli.rs::main_usage` (+ `cli_usage_exit_2`, `cli_vectors`, `qr_decodes_to_input`, `genkey_writes_in_place_same_inode`, `keypair_never_logs`) |
| `TestMetricsAddr` | `tests/config.rs::metrics_addr_rules` (+ `metrics_addr_vectors`, `metrics_bind_probe`) |
| `TestServeEndToEnd` | `tests/serve.rs::serve_end_to_end` (+ `build_matches_go_status_json`, `sigterm_exits_zero`) |
| `TestStatusEndpoint` | `tests/statusport.rs::status_endpoint` (+ `statusport_vectors`, `read_status_states`) |
| `TestStatusPortBounds` | `tests/statusport.rs::status_port_bounds` (+ `fifth_connection_waits_for_a_slot`) |

## Noise layer

The WireGuard noise layer is Mullvad's GotaTun (`gotatun` `=0.11.0`, only
`noise::Tunn`, ring backend, no `device` feature; ruling D1 / W4). The
evidence for the choice and the interop proof are recorded here in Task 8.

What the device uses of it (Task 8, `src/tunnel/device.rs`): `Tunn::new`
(one per peer: a clone of the stack's `StaticSecret`, the peer's key, no
PSK, the keepalive, the device's shared `IndexTable` and `RateLimiter`),
`handle_incoming_packet`, `handle_outgoing_packet`, `get_queued_packets`,
`update_timers`, `set_persistent_keepalive`, `persistent_keepalive`;
`rate_limiter::RateLimiter::{new, verify_packet, try_reset_count}` as two
limiters (fix round 1): `normal` with limit `u64::MAX` (mac1 only, it
never asks for a cookie; the Tunns get this one) and `strict` with limit 0
(mac1 + mac2: every message without a valid mac2 gets a cookie reply),
the device choosing between them by its own load signal
(`src/tunnel/ratelimit.rs`; see "Device loop");
`handshake::parse_handshake_anon` (an initiation names its peer);
`index_table::IndexTable::{from_os_rng, in_use}`; `packet::{Packet,
WgKind}`. Not used: the crate's `Tunn` byte counters and
`time_since_last_handshake` (wireguard-go counts and stamps elsewhere; see
"Device loop"), its `device` / `tun` / `udp` modules.

### Device loop (W5): wireguard-go behaviours ported

wireguard-go `v0.0.0-20261024220952-b3bc704ef0ee` (wg/go.mod).

| Behaviour | wireguard-go | Rust | Test |
|-----------|--------------|------|------|
| Bind: `udp4` `:<port>` then `udp6` on the port IPv4 got (IPV6_V6ONLY), EAFNOSUPPORT from either family tolerated, any other error refuses, none at all = EAFNOSUPPORT, port 0 retries an IPv6 EADDRINUSE ≤ 100 times; a refused IPv4 leaves IPv6 on port 0 (ported as is) | conn/bind_std.go:122-138 (`listenNet`), :140-199 (`Open`); device/device.go:471-494 (`BindUpdate`), :171-175 (`upLocked`); tunnel.go:110-113 (`tunnel: up: %w`) | `open_udp`, `bind_pair_with`, `Stack::new` | `ipv6_bind_failure_tolerated` |
| Socket options: SO_BROADCAST on udp4 (Go net's `setDefaultSockopts`), 7 MiB SO_RCVBUF / SO_SNDBUF best effort | conn/controlfns_linux.go:55-56, controlfns.go `socketBufferSize` | `open_udp` | — |
| Only EAFNOSUPPORT is tolerated: the plan's "EADDRNOTAVAIL" isn't in the pinned code, so it refuses as Go | bind_std.go:160, :171 | `bind_pair_with` | `ipv6_bind_failure_tolerated` (EACCES refuses) |
| Peer lookup: an initiation by the key it carries, everything else by our receiver index | noise-protocol.go `ConsumeMessageInitiation` / `ConsumeMessageResponse`, device/indextable.go | `Shared::incoming` (`parse_handshake_anon`, `Table::by_idx`) | every test |
| Message shape before anything else: the whole 4-byte little-endian type exactly 1 / 2 / 3 / 4 (the reserved bytes zero) and the exact size 148 / 92 / 64, a transport message ≥ 32; else dropped (the noise crate reads only the first byte, and a data message's header isn't authenticated, so a set reserved byte would otherwise decrypt) | receive.go:129-208; noise-protocol.go:56-59, :64-68 | `message_type`, `Shared::incoming` | `reserved_type_bytes_dropped` |
| mac1 check before any peer state; under load (device-wide, below) an initiation / response needs a valid mac2, else a cookie reply goes back; a valid mac2 then needs a token of its source address's bucket (20/s, burst 5), else dropped | receive.go:325-339 (`CheckMAC2` → `SendHandshakeCookie`, then `rate.limiter.Allow`); device.go `SendHandshakeCookie` | `Shared::verify` (`normal` / `strict` `RateLimiter::verify_packet`, `Ratelimiter::allow`) | `under_load_requires_cookie`, `under_load_bucket_caps_a_source` |
| Under load: device-wide (no source address in it), on until a second after it was last detected; every handshake-typed message (initiation, response, cookie reply, before mac1) counts, as each fills Go's handshake queue (threshold: transport class `handshake-under-load`) | device.go:217-227 (`IsUnderLoad`), constants.go:38 (`UnderLoadAfterTime`), receive.go:211-220 (the enqueue) | `ratelimit::HandshakeLoad` (its own mutex, outside the table's) | `handshake_load_device_wide`, `under_load_requires_cookie` (spread sources) |
| The per-address token bucket: 20 per second, burst 5, a new entry starts at `maxTokens - packetCost` and allows, refill by the elapsed nanoseconds capped at the burst, allow while tokens > cost; the collector drops entries untouched for more than 1 s, once a second | ratelimiter/ratelimiter.go:15-19, :64-82, :84-97, :99-137 | `ratelimit::Ratelimiter::{allow, cleanup}` (collector from `timer_loop`, every `CLEANUP_EVERY`) | `test_ratelimiter` (ratelimiter_test.go `TestRatelimiter`, ported) |
| Handshake flood: an initiation consumed within `HandshakeInitationRate` (20 ms, `time.Since(last) <= rate`) of the peer's last consumed one is dropped; the time is set only when an initiation is consumed (after it authenticated) | noise-protocol.go:405-416, :431-432; constants.go:25 | `Peer::last_init`, `Shared::incoming` (checked before the Tunn; set on its `WriteToNetwork`) | `handshake_flood_dropped` |
| Session age: a data message under a receiver index whose session began more than `RejectAfterTime` (180 s) ago is dropped; a session begins when we send our response, or when we consume the response to our initiation | receive.go:164; constants.go:22; noise-protocol.go `BeginSymmetricSession` | `IdxEntry::created`, `Shared::incoming` (the noise crate's own expiry runs on whole-second timers, so up to ~1.25 s later) | `old_session_data_dropped` (test hook `Stack::age_sessions`) |
| Endpoint set only by a consumed initiation, a consumed response, or a data message that decrypted and passed the replay filter | receive.go:374, :401, :459, :515 | `Shared::incoming` | `roam_on_authenticated_only` |
| rx = a consumed initiation's / response's length, each authenticated data message whole (`len(plaintext) + MinMessageSize`, keepalives included, before the source check) | receive.go:377, :404, :463, :513 | `Counters::add_rx` | `peer_stats_byte_counts` |
| tx = every datagram sent to the peer that went out (initiations, responses, keepalives, data) | peer.go:116-143 (`SendBuffers`) | `Shared::send_all`, `Counters::add_tx` | `peer_stats_byte_counts` |
| Last handshake: the initiator when the response is consumed, the responder when the first message of the session the peer started decrypts (`keypairs.next`); wall time; the readers truncate it to the second | receive.go:421, :458-460, timers.go:177-184 (`lastHandshakeNano`); uapi.go:113-117; people.go:162, link.go:197 | `Peer::{last_handshake, unconfirmed}`, `stats::truncate_to_second` (the stack returns it truncated) | `handshake_time_truncated_wall` |
| Waiting packets sent once the session is confirmed | receive.go:461 (`SendStagedPackets`) | `get_queued_packets` after a decrypted message | — |
| Inbound cryptokey routing: IPv4 only, header + total length checks, cut to the total length, source = the peer's `/32`; IPv6 (no IPv6 allowed IP) and other versions dropped | receive.go:466-499 | `route_inbound` | `cryptokey_routing_drops_spoofed_sources`, `routing_rules_match_wireguard_go` |
| Outbound: IPv4 with a whole header → the peer whose `/32` is the destination, else dropped; IPv6 / other / empty dropped | send.go:244-274 | `route_outbound`, `Shared::outgoing` | `outbound_without_peer_dropped`, `routing_rules_match_wireguard_go` |
| SyncPeers: refusals (duplicate key or address, the own key) before any change, in Go's order; removed peers lose their sessions at once; unchanged peers untouched; a changed peer updated in place: `replace_allowed_ips` + `allowed_ip`, `endpoint=` only when given, `persistent_keepalive_interval` only when > 0 | tunnel.go:121-175; uapi.go:317-324 (`remove`), :340-348, :350-361, :363-371; device.go:129-136 (`removePeerLocked`) | `peers::validate`, `Table::sync` | `test_sync_peers_diff`, `removed_peer_session_gone`, `unchanged_peer_keeps_session`, `address_change_keeps_session`, `own_key_refused_before_change` |
| A peer with a keepalive switched on sends one at once (an initiation without a session) | uapi.go:258-270 (`pkaOn`) | gotatun's keepalive-due on the next 250 ms tick | `handshake_time_truncated_wall` (the dialling stack) |
| Timers every 250 ms (rekey, keepalives, retransmits, expiry), the rate limiters' counts reset, stale indices dropped | timers.go (per-peer timers) | `timer_loop` → `Tunn::update_timers`, `try_reset_count` (both limiters), `by_idx.retain(in_use)` | `handshake_time_truncated_wall` |
| The keepalive a peer reports is the one in effect: a sync with keepalive 0 writes no line, so the old interval stays (and `peers()` shows it) | uapi.go:258-270; tunnel.go:121-175 | `Stack::peers` (`Tunn::persistent_keepalive`) | `peers_report_keepalive_in_effect` |
| Close closes the bind: when `close` returns, the UDP port is free (the loops are stopped and awaited, the sockets dropped); dropping the stack aborts the loops and drops the sockets as they unwind | device.go:370-395 (`Close` → `downLocked` → `closeBindLocked`, :425-435, which waits for the receive loops); conn/bind_std.go:301 (`Close`) | `Stack::close` (async), `Drop for Stack` | `close_releases_port` |

## DNS codec (miekg/dns subset, Task 12)

Ruling D19: the resolver keeps miekg/dns v1.1.74's wire behaviour, so
`goport::dns` is a hand port of the subset it uses, not hickory. The
proof is byte equality with miekg on the in-package oracle's vectors,
error texts included (`tests/dns_codec.rs`); no deny-side class was
needed (none recorded below).

- **Shape.** Every `TypeToRR` type is `Rr::Typed`: a `&'static TypeSpec`
  (code, name, field list of `Kind`s, `rr::TYPES` — zmsg.go / ztypes.go's
  generated unpack / pack / len driven by one table) and its field values
  (`Val`); any other type is `Rr::Unknown` (RFC 3597 rdata). Embedded Go
  types (SIG = RRSIG, KEY / CDNSKEY = DNSKEY, CDS / DLV = DS, NXT = NSEC,
  HTTPS = SVCB) share the parent's `String()` / length and keep their own
  name in errors.
- **Go behaviours kept.** The generated unpackers' `OUTER.Field: %w`
  error wrapping (none on size-* fields) and their early return when the
  rdata ends after a non-slice field (`Rr::is_partial`: the rest stay
  zero; an empty rdata is a zero-valued record), `Msg.Unpack`'s partial
  result (a failing section is nil and later sections are skipped), the
  pack buffer of uncompressed `Len()` + 1 bytes, the compression map only
  with `Compress` and compressible types, the OPT extended rcode,
  `Truncate`'s TSIG skip, 512 floor, OPT popped and re-added last, and its
  signed size arithmetic (`size - Len(OPT)` can go below the header),
  `String()` of every type (TimeToString's `mod` is 0 for every uint32
  at any clock past 1970, so it is the plain conversion, no clock read;
  base32hex without padding, `net.IP.String`, LOC, APL, SVCB values,
  every EDNS0 option and OPT's pseudosection).
- **Differences, none on the wire.** `Msg::pack` takes `&self`: Go's `Pack`
  also writes the extended rcode into the OPT TTL; the port computes it
  while packing (`set_extended_rcode` is Go's side effect when wanted).
  Go strings of arbitrary bytes are `Vec<u8>`; `Rr::string_bytes` is Go's
  `String()` byte for byte, `Rr::string` its lossy UTF-8 form.
  `SetQuestion`'s random id comes from getrandom (the vectors fix it).
- **hickory cross-check.** hickory-proto =0.26.4 (dev-dependency only)
  parses every message the port packs from the vectors (pack, compressed,
  truncated to 512 / 1232; `hickory_parses_every_emitted_message`) and
  from the fuzz seeds / regressions (`fuzz_regressions.rs`), except the
  reasons `tests/support/dns_hickory.rs` lists, where hickory is stricter
  than miekg. Counts on the vectors (refused, parsed anyway), 19212
  messages: partial rdata (852, 1848), empty rdata outside UPDATE
  (244, 0), meta type 0 / 251–254 as a record (64, 44), rdata hickory
  validates — NAPTR flags, CSYNC reserved bits, SVCB / HTTPS values, CAA
  grammar — (120, 292), SIG / TSIG placement (60, 0), OPT placement
  (48, 0). Every one of these is Go's own output byte for byte.

## People resolver (internal/resolver, Task 13)

The resolver is internal/resolver plus the parts of miekg/dns v1.1.74 it
runs: the server loops (server.go) and the client (client.go). The proof
is byte equality with Go on two in-package oracle vector files:

- **`resolver_rewrite.json`** (`Rewrite` / `InScope`, no network): 6
  Rewriter configurations (several domains, mixed case and trailing dots,
  "." and "" as domains, v4-mapped and IPv6 server addresses, none), 120
  `InScope` names, 515 (query, upstream) pairs (random records of every
  section, RRSIG / SIG, A / AAAA at the server, duplicates, empty rdata,
  extended rcodes, TSIG, nil upstream) with Go's packed answer (or its
  sha256 above 1300 bytes, or the pack error) and, where it differs, the
  answer truncated to the query's UDP size; 110 of them are sized to
  land on the truncation boundary (EDNS 0 / 1232 / 4096, the length ± 1).
- **`resolver_server.json`** (the Forwarder behind miekg's server, on
  loopback sockets, 16 cases at a time on both sides: each exchange has
  200 ms): 194 cases, each a list of client sends (UDP / TCP
  frames, cut and pipelined frames, gaps, FIN) against fake upstreams
  scripted per query (raw bytes, a reply with the question spliced in,
  silence, a dead port, TC then a TCP answer): what every upstream got,
  every reply byte for byte and how the connection ended. Covered:
  rewrites, SERVFAIL / REFUSED / NXDOMAIN / FORMERR / NOTIMP from
  upstream and the fall-through order, extended rcodes 16 / 18, wrong ids,
  short and garbage replies, replies over the read buffer, TSIG replies
  and queries (TSIG error BADSIG / BADKEY sends the unsigned record,
  anything else is "no secrets defined" and nothing is sent, the 4096-byte
  TSIG buffer overflowing), the accept rules (QR, every opcode, each
  count, the header alone, 11 bytes), unpack failures (FORMERR from the
  partial request), the UDP truncation boundaries and their TCP
  fall-back, TCP timeouts (2 s first read, 8 s idle), the 128-query cap
  and 60 seeded mutations. The timed cases (the 10 s budget with 3 s per
  exchange, the TCP timeouts) are compared in whole seconds.

Review Focus items the vectors pin (Task 12 review MUST items):

- **Accept before unpack.** `dns::raw_header` reads only the 12-byte
  header (`unpackMsgHdr`); `dns_server::accept` is `DefaultMsgAcceptFunc`
  on it, so nothing past the header is parsed for a refused message, and
  a refusal is built from the header alone (`Msg::unpack_partial` of the
  first 12 bytes = Go's `req.setHdr(dh)`).
- **FORMERR from the partial result.** An accepted message that fails to
  unpack is answered from `unpack_partial`'s message as Go's
  `SetRcodeFormatError(req)` (no `SetReply`: the question and RD / CD /
  … kept, opcode 0, QR set, AA and Z cleared, sections emptied); NOTIMP
  keeps the opcode. `accept_before_unpack_and_formerr_from_partial` and
  the `accept/*`, `unpack/*` vector cases.
- **Extended rcode.** `Msg::pack` takes `&self` (section "DNS codec"):
  the extended rcode is computed while packing, so every answer packs to
  Go's bytes without `set_extended_rcode`; the `upstream/ext_rcode_*` and
  `forward/query_ext_rcode` cases compare them.

Go behaviours kept:

- **Server.** UDP datagrams read into 512 bytes (longer ones cut), < 12
  bytes dropped, one task each; TCP: one task per connection, 2 s for the
  first frame then 8 s, 128 frames then close, a 0-length frame read (and
  counted) but unanswered, a write error ignored; `Pack` errors and TCP
  answers over 65535 bytes write nothing; a read error that Go 1.27 calls
  `Temporary()` (`syscall.Errno`: EINTR, EMFILE, ENFILE, EAGAIN,
  ETIMEDOUT) is skipped, any other ends the server; an accept error also
  skips ECONNRESET / ECONNABORTED (`net.OpError`, accept only). A server
  that returns first waits for its datagrams / connections in flight
  (Go's `wg.Wait()`; a `JoinSet`, `serve_udp_waits_for_in_flight_answers`);
  dropping the serve future aborts them instead.
- **Forwarder.** The Rewriter is taken per query, a query without exactly
  one question gets FORMERR (`SetRcode`), each upstream over UDP then TCP
  on TC, SERVFAIL / REFUSED go on to the next upstream, none left =
  SERVFAIL; a 10 s budget per request, 3 s per exchange (`Timeout`
  overrides the dial, read and write timeouts; the deadline is the
  earlier of now + 3 s and the budget); UDP answers truncated to
  max(512, the request's EDNS size).
- **Client.** Connected UDP socket (only the upstream's datagrams), read
  buffer max(512, EDNS size when ≥ 512), mismatched ids skipped, the first
  read error / short read / unpack error ends the exchange; TCP length
  framing and `ErrId`; a reply ending in TSIG fails (no secret); a query
  ending in TSIG is written as Go's `WriteMsg` without secrets
  (`dns::write_msg_no_secret`, `src/goport/dns/tsig.rs`): the TSIG is
  taken off the query for good (the next upstream gets it unsigned too),
  BADSIG / BADKEY errors send the record with an empty MAC, any other
  value is `ErrSecret` before anything is sent.
- **Rewriter.** `fold` (ToLower, one trailing dot), names in scope at or
  below a domain, the answer's id = the query's, AD cleared, `*RRSIG`
  dropped (SIG kept: its own Go type), answer A records at a server
  address (compared unmapped) → the tunnel address, answer AAAA at the
  server dropped, every section deduplicated by `String()`.
- **ServerAddrs.** A then AAAA through the first upstream that answers
  NOERROR (even empty), A unmapped and AAAA kept as given, a failure keeps
  the last list; `run` refreshes every 300 s, every 10 s while empty.

Differences: an IPv6 upstream's zone is looked up in
`/sys/class/net/<zone>/ifindex` (Go: the interface table; the same index)
and `resolver::upstreams` keeps Go's `[]string` (the brief's
`Vec<SocketAddr>` would drop zones). Over the tunnel, a UDP answer
longer than `UDP_MAX_PAYLOAD` (8164 bytes: an EDNS size above that and an
upstream answer that big, or the TSIG shape below) is not sent, where
Go's gVisor sends up to
65507: class `netstack-udp-max-payload` (section "Transport class"), on
the deny side (no answer at all, never a different one). No resolver-level
deny-side class was needed.

**Amplification shape, kept as Go (review M4).** An upstream answer whose
additional section ends [TSIG, RRSIG] for a name in scope: the client
takes it (its last record isn't a TSIG), the Rewriter drops the RRSIG,
the TSIG is then last and `Truncate` leaves a TSIG-signed message alone.
So a query without EDNS can get a UDP answer as large as the upstream's
TCP answer after a TC: 3082 bytes for a 29-byte query in
`tsig_rrsig/udp_untruncated` (resolver_server.json), and the
`tsig_rrsig/in_scope` / `out_of_scope` rewrites (out of scope the RRSIG
stays last and the answer is truncated); `tsig_then_rrsig_skips_truncation`.
It needs the upstream (the configured resolver, or whoever answers its
TCP) to send that shape. Over the tunnel Rust sends at most 8164 bytes
(above: nothing past that), Go up to 65507. Parity is kept; a fix (drop
TSIG records too, or truncate regardless) is a behaviour change for Go
and Rust together, for after the port.

## Agent metrics (Task 16)

The link role's `AgentGatherer` scrapes every ready worker's agent
(`https://<id>.node.portcullis.internal:7443/v1/metrics` through the
link tunnel) on each /metrics request. The request bytes are Go's
Transport's without its `Accept-Encoding: gzip` line, i.e. a Go
Transport with `DisableCompression` (`request_bytes_match_go_transport`:
Go's recorded head with exactly that line removed, SNI
`<id>.node.portcullis.internal`, no ALPN).

- **No compression (fix round 1, coordinator ruling: prefer libraries,
  no hand-rolled decompressor on a remote-input path).** The scrape asks
  for none and `read_agent_body` refuses any Content-Encoding but absent
  or `identity` (deny side, `agent-content-encoding`). The Hub's agent
  serves `promhttp.HandlerFor(reg, HandlerOpts{})` (client_golang
  v1.25.0), which compresses only when the request's Accept-Encoding
  asks, so a real agent answers identity. **Scope cut:** the hand-ported
  inflate (`goport::flate`) is gone, and with it the oracle's gzip (806)
  and deflate (1506) vector lists, its 29 gzip gather cases (forgery and
  plain) and the 156 framing cases with a Content-Encoding header; every
  remaining case is byte-identical to the previous vectors (framing
  606 → 450, an in-order subset). New gather cases `encoding_identity`
  (equal to Go), `encoding_br`, `encoding_gzip` and
  `agents_merge_identity`; `agents_merge` (agent b answers gzip) stays and
  is pinned.
- **Input bounds, Rust vs Go.**

  | Bound | Go | Rust |
  |---|---|---|
  | body read | `LimitReader(4 MiB + 1)` after gunzip, over 4 MiB refused | `MAX_AGENT_BODY` 4 MiB, the same, checked while reading (identity only). Effective threshold under the governor (`agent-scrape-memory`): with the pool idle any body up to 4 MiB within the caps is read and served; refused only when the link role can't take its charges (256 KiB TLS, the 4 MiB body, the 48 MiB parse, then its families plus about 2 × its longest encoded body for the hand-off: 36 MB measured for a 4 MiB body of 20 000 series) beside what the other roles hold |
  | response head, 1xx included | 10 MiB (`MaxResponseHeaderBytes` default) | `MAX_HEAD` 1 MiB (deny side, `agent-http-head-1mib`); header fields indexed by key (linear) |
  | 1xx responses | no count cap (their bytes count toward the head limit) | the same |
  | chunk-size line | 4096 bytes, at most 16 hex digits, Go's wrapping size check | the same |
  | families / series per agent | 2000 / 20000, checked after the whole body is parsed | the same outcome (`MAX_AGENT_FAMILIES`, `MAX_AGENT_METRICS`), checked while parsing: a family counts at its first series (Go drops a family without one), every new series counts, a summary / histogram line reusing a series' labels doesn't; the parse stops at the first one past a cap |
  | labels per series | none | `MAX_AGENT_LABELS` 128 (deny side, `agent-labels-128`) |
  | label pairs per body | none | `MAX_AGENT_LABEL_PAIRS` 131 072 over all its series (deny side, `agent-label-pairs`) |
  | time per scrape | 5 s (`http.Client.Timeout`), every scrape started at once | `AGENT_TIMEOUT` 5 s from the gather's start over dial, handshake, the wait for a place, head, body and parse, every scrape started at once: the whole gather ends within it (the parse runs in `spawn_blocking`, so a slow parse can't stall the runtime; `agent-scrape-memory`) |
  | intermediates the server sends | Go's path builder (no fixed cap) | `MAX_INTERMEDIATES` 4, one candidate per issuer name (deny side, `agent-tls-chain-extra`) |

- **Linear parse.** The duplicate-label check is an incremental set (Go's
  is quadratic, Go-side notes); `many_labels_parse_in_linear_time` parses
  a 4 MiB single series of ~400k labels uncapped and capped within 2 s in
  debug, `big_head_reads_in_linear_time` a 1 MiB head of distinct keys,
  `tests/agent_alloc.rs` measures the capped parse's peak memory on 4 MiB
  bodies (Linux: `VmHWM` reset through `/proc/self/clear_refs`; the crate
  forbids `unsafe`, so no counting allocator): bound 48 MiB, worst
  measured 32 MiB (a body of ~230k TYPE-only families, which Go keeps
  too until it drops them at the end), the uncapped series body 336 MiB
  against 4 MiB capped. Final review 2 A-M1 added the densest bodies
  (many labels on many series, `agent-label-pairs`): measured on the
  Linux suite, and their `families_bytes` checked under the bound on
  every platform.
- **Non-IPv4 peers.** linkdoc accepts only an unzoned IPv4 worker address
  (Go linkdoc.go:174's check), so a ready peer always has one; `gather`
  still gives a peer without one `scrape_ok` 0 rather than skipping it.
- **Client certificate choice.** `GoClientCert` sends the link cert when
  the server's CertificateRequest names its issuer (or names none), as
  Go's `getClientCertificate`; it doesn't run Go's
  `SupportsCertificate` signature-scheme check: the key is P-256 (other
  keys give no config, `agent-tls-client-key`) and rustls signs only with
  a scheme the server offered, else the handshake fails (fail closed).
- **Key file.** Every PEM block of the key file is held in `Zeroizing`
  buffers, not only the key's. The DER copy handed to rustls
  (`PrivateKeyDer`) is zeroed as soon as `any_supported_type` has parsed
  it (pki-types' `Zeroize`, already in the lock through rustls' `std`).
  Residual: ring keeps its own parsed form of the key (the scalar, and
  for Ed25519 the seed) inside the signing key for the process's life,
  not zeroed on drop; rustls offers no way around it. The link role's
  and the people role's WireGuard keys are read and decoded only into
  zeroed buffers (`people::read_secret`, `people::decode_secret_key`).
- **TLS equal-or-stricter.** Go's checks (validity of every certificate
  with the anchor's, CA + keyCertSign on issuers, path length, the
  server EKU rule, Go's `matchHostnames`) run on the one path
  `x509::chain` builds; then webpki verifies that path with only that
  anchor and exactly those intermediates, plus the server name. A server
  certificate passes only when both Go's rules and webpki's pass, so
  Rust accepts nothing Go refuses (`agent_tls_vectors`: no case looser).
- **Float → uint64.** A summary / histogram count is Go's `uint64(f)`;
  its result for NaN, ±Inf, ≤ -1 or ≥ 2^64 depends on GOARCH.
  `expfmt::go_f64_to_u64` is amd64's (CVTTSD2SI, the 2^63 split); the
  oracle leaves such inputs out so the committed vectors are the same on
  amd64 and arm64.
- **P3b (the "read tcp ->:" error text).** Not observable: `Gather`
  discards every scrape error (only `wg_link_agent_scrape_ok` 0 is
  exposed) and nothing logs it, in Go and in Rust.
- **Runtime.** `gather` runs the scrapes with `block_in_place` on a
  multi-thread tokio runtime; on a current-thread runtime it returns no
  family (fail closed: `gather_on_current_thread_runtime_fails_closed`).
- **Gaps.** None left: `TestAgentMetricsRelabelled`'s `wg_link_peer_*`
  checks run on Task 15's Link collectors (`agent_metrics_relabelled`).

## Link role (Task 15)

internal/link's CONNECT proxy (the Hub's control CONNECTs to a worker's
agent on :7443, the relays' data CONNECTs to an instance's service
through the worker's :7000) and link_role.go, on gocompat's `http.Server`
(G-W1: `serve`, `ReadHeaderTimeout` 10 s, `MaxHeaderBytes` 16 KiB, the
discarding ErrorLog) and its hijack (G-W2: `Body::hijack`).

- **The vector.** `link_connect.json` (`internal/link/oracle_test.go`
  `link_connect`, `WG_ORACLE_CHECK` / `REQUIRE`): a Go `Link` on a real
  stack with three recording agents (w1 .10 and w2 .11 on :7443 and
  :7000, w4 .13 on :7443 only, w3 a key only), 12 document variants
  (base, a copy, cur rotated, live rotated / rekeyed / moved / renamed /
  relay moved / w2 ready, live nil, none, cur and live with w3's key =
  link's: the refused update) and 223 raw requests (methods, every target shape,
  bearer shapes, header padding to 20 KiB, payload after the head).
  Recorded per case: the bytes the client reads to EOF (Date masked), the
  close kind, the rejected counter that moved, and what each agent got.
  `link_connect_vectors` replays it on real Rust stacks: every case
  equal, so no deny-side class and no pin.
- **Pointer vs value.** Go's `*rl != *rc` / `p.Key() != q.Key()` are value
  comparisons (`Relay`'s and the key's `PartialEq`); the stream's
  `allowedBy` is Go's value checks on the stream's own fields. No Go
  pointer comparison is ported (Go has none on this path).
- **Link peers.** `PeerConfig { public_key, ip, endpoint: None,
  keepalive: 0 }` (Go `peerConfigs`: `{PublicKey, IP}`): the workers dial
  link, link never dials them and keeps no session alive
  (`link_peers_have_no_endpoint_or_keepalive`).
- **Synchronous revoke.** `reload` removes and closes every stream the
  new document no longer allows before it returns (each stream's two
  connections are dropped under its own mutex; lock order: link state →
  stream → netstack). `reload_racing_connects_no_survivor`: 1000 rounds
  of a control and a data CONNECT racing a revoking reload; after each
  reload `open_streams()` is 0, every client connection ends within 5 s,
  and no byte sent after the reload reaches an agent. A CONNECT admitted
  before the sweep whose dial is still running is closed by it and
  refused at its `attach` (Go's `revoked`); one after it is judged on
  the new document.
- **P3a (hijack deadlines).** gocompat's hijacked stream drops the
  server's `per_conn_deadline` clamp; link's server has
  `per_conn_deadline: None` and Go clears the deadlines after
  `Hijack()`, so the spliced stream has no deadline in either. The data
  preamble's write keeps Go's 10 s deadline
  (`PREAMBLE_WRITE_TIMEOUT`; `preamble_write_deadline_10s`: a tunnel side
  that never takes it answers 502 `dial` at 10 s on a paused clock;
  mutation 5 s → "answered after 5s").
- **Hijack's buffered bytes.** What the server read past the request head
  goes to the worker first, after link's preamble (Go `brw.Reader`):
  `hijack_forwards_buffered_bytes` (2.1 KB sent with the head, both
  paths; mutation "buffered dropped" fails it and `link_connect_vectors`).
- **Zero persistent buffers.** The splice copies through an 8 KiB stack
  buffer per poll (peek the tunnel side, write the client, consume; read
  the client up to the tunnel's free send space), 16 rounds then a yield;
  only what a write didn't take is held until it is written: the
  hijack's buffered bytes (at most the server's 4 KiB reader), then a
  short or pending write's rest of one read (≤ 8 KiB, `CHUNK`; the read
  is bounded by the tunnel's free send space, so the tunnel takes less
  only when its space shrank meanwhile). So at most 8 KiB a
  stream, client → tunnel only (review fix round 1: the text said 4 KiB;
  the code is kept and the text corrected). Go's `io.Copy` keeps 32 KiB a
  direction.
- **D3 (listener errors).** link_role keeps the listeners' errors in a
  map; `status` names the smallest key's (`control` before `data`), Go's
  map iteration names either (`link_role_listen_errors`; mutation
  `next_back` → the data error).
- **D24.** A panic in a CONNECT handler answers 500 `internal error\n`
  with `Connection: close`, logs `wg: ERROR: request handler panicked
  (link control|data)` and counts `wg_panics_total{task="link_control"}`
  / `"link_data"` once `count_panics_in` got the registry (link_role does);
  Go's server would recover and close. The hijacked part runs under
  `catch_unwind` too and ends the stream. `panic_in_handler_500_and_counted`
  (test-hooks trigger `panic_next_request`).
- **Mutation checks** (each reverted; RED evidence in the task report):
  the revoke sweep removed → `revoke_closes_open_streams`,
  `bad_doc_means_no_peers`, `reload_racing_connects_no_survivor`; the
  control port check loosened → `control_connect_rules` (`CONNECT
  10.214.0.10:7000` answered 200) and 18 vector cases; `other_instance`
  removed → `data_connect_rules` and the fuzz seeds; the per-peer cap
  removed → both per-peer tests; the drain timeout ×100 →
  `drain_timeout_ends_half_closed_stream`; the key comparison dropped,
  `rl != rc` weakened to the instance, a second bearer accepted → 15
  vector cases (`live_rekeyed`, `live_renamed`, `two_headers`); the peer
  collector left out of `collectors()` → `agent_metrics_relabelled`; the
  panic count dropped → `panic_in_handler_500_and_counted`; keepalive 25
  → `link_peers_have_no_endpoint_or_keepalive`.
- **Not bounded (as in Go).** The CONNECT listeners take any number of
  connections; a connection still reading its request head holds its
  buffers (the head is capped at `MaxHeaderBytes`) until
  `ReadHeaderTimeout`. Only the
  link's internal networks (the Hub's `portcullis-link`, the relays'
  `portcullis-link-data`) reach them. Shutdown (`LinkRole` dropped /
  `close`) ends the listeners and every stream, but a connection still
  reading a head ends at its 10 s timeout.

## Status port (Task 17)

- **Server.** `newStatusServer` + `newBoundedListener` are gocompat's
  server with `statusport::options(deadline)`: ReadHeaderTimeout 5 s,
  ReadTimeout 10 s, WriteTimeout 30 s, MaxHeaderBytes 16 KiB, keep-alives
  off, `max_conns` 4 (the permit is taken before `accept`, as Go's slot
  before `Listener.Accept`, and released when the connection is closed,
  `slotConn.Close`) and `per_conn_deadline` (every deadline clamped to
  the accept time + 30 s, `slotConn.clamp`). No gocompat change: G-W1
  already had both (Task 3), pinned by `http_server_wg.json`'s "status"
  and "status_short" cases. `serve` listens with `metrics::listen` (Go's
  `net.Listen` texts) and logs Go's three lines (`wg: status port: <err>`,
  `wg: status port on <addr> (GET /v1/status)`, Serve's error). Ending it
  on shutdown (`srv.Close` on ctx) is the caller's: Task 18's serve runs
  it as the supervised task `status_port` and aborts it (its listener
  closed) at shutdown.
- **Handler.** Go's order: `Cache-Control: no-store` always; a method
  other than `GET` → 405 `method not allowed` with `Allow: GET`; a path
  other than `/v1/status`, a raw (escaped) path or a query → 404 (an empty
  `?` passes, as Go's `RawQuery` is empty); then the read: ENOENT → 503
  `no status yet`, any other failure → 500 `the status can't be read`,
  else 200 `application/json` with `Content-Length`.
- **`read_status`.** `open(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`
  (std adds O_CLOEXEC, as Go), fstat of the opened file (regular only),
  at most 4 MiB + 1 read. The crate has no libc dependency (none may be
  added: Cargo.lock) and forbids unsafe, so `O_NOFOLLOW` / `O_NONBLOCK`
  are the kernel's values per target (Linux x86_64 0o400000 / aarch64
  0o100000, `O_NONBLOCK` 0o4000; macOS 0x100 / 0x4) and any other target
  is a `compile_error!`. A wrong value fails the vectors' symlink cases
  and `read_status_states` (a FIFO must not block): proven on macOS and
  x86_64 in CI; aarch64 checked locally (Alpine arm64) (
  the mutation with `O_NOFOLLOW` dropped fails `state_symlink` and
  `state_symlink_dangling`).
- **Vector states** (`statusport.json`): absent (the file, its parent), a
  parent that is a file (ENOTDIR → 500), empty, a document, binary bytes,
  unreadable (mode 0: the generator needs a non-root user, the Rust replay
  skips that case as root), a symlink (to a file, dangling, to a
  directory), a FIFO, a unix socket, a directory, `/dev/null`, and 4 MiB −
  1 / 4 MiB (200) / 4 MiB + 1 (500); each with GET and HEAD. Bodies over
  16 KiB are stored as sha256 + length.
- **Equal throughout.** Every case is byte-equal (Date lines masked) with
  the same connection end: no deny-side class and no pin.
- **D24.** The read runs in `spawn_blocking` and the checks before it
  under `catch_unwind`: a panic answers 500 `internal error\n` with
  `Cache-Control: no-store` (Go's handler sets it first), logs `wg:
  ERROR: request handler panicked (/v1/status)` and counts
  `wg_panics_total{task="statusport"}` when `serve_with` got the registry
  (Go's server would close the connection; spec "Panics and hangs").
  `serve(addr, file)` counts nothing; the daemon uses `serve_with(…,
  Some(metrics))` (Task 18: `serve::run`'s `status_port` task; the
  daemon-level `tests/serve.rs::panic_in_handler_500_and_counted` scrapes
  the count). Pinned by `panic_in_handler_500_and_counted`
  through the test-hooks trigger (`PANIC_FILE_NAME`: a status file of
  that name panics in the read; absent without test-hooks).
- **Settings and timing pinned.** `options_are_go_new_status_server`
  compares `options()`'s Debug with Go's newStatusServer /
  newBoundedListener values; `stalled_header_ends_at_its_deadline` shows
  the clamp (1.5 s deadline: ends in 1.5–3 s) and ReadHeaderTimeout (30 s
  deadline: ends in 5–7 s). Mutations: a 7 s header timeout fails both,
  `per_conn_deadline` dropped fails both and five vector cases.

## People role (internal/people, Task 11)

- **Oracle.** `wg/internal/people/oracle_test.go` (in-package, listed in
  `oracle_test.go`'s `oracleInPackage`) writes three vectors:
  `people_redirect.json` (135 raw requests to Go's `RedirectHandler`
  behind an `http.Server` with Serve's settings on loopback: the bytes
  out, Date lines masked, and the end eof / reset / open after 800 ms),
  `people_apply.json` (23 cases, 48 steps of SetDoc / Tick / Status on a
  stack with a fixed key: the status and the configured peers after
  each), `people_serve.json` (Serve with each listener taken, ctx ended,
  the stack closed under it).
- **Apply.** Go's order and texts verbatim (`apply_failure_texts_verbatim`
  requires all eight): `vpn.json: not read yet` (before any document),
  the document's error or `vpn.json: unavailable`, `vpn.json: past
  valid_until (the Hub hasn't republished it)`, built-in off = no peers
  and ok, `vpn.json: builtin.server_public_key isn't this server's key`
  (a string comparison: a key string with CR / LF is refused although it
  decodes to the stack's key — Go's too), `vpn.json: builtin.subnet isn't
  this server's subnet`, then SyncPeers' own `tunnel: duplicate peer key
  or address` / `tunnel: a peer has the stack's own key` (whichever peer
  comes first). Every failure removes every peer (`; removing the peers
  failed` appended if that fails). Go's SyncPeers also refuses a non-IPv4
  address in the same pass; vpndoc admits only IPv4, so the replica of
  that pass in `peer_configs` never fires. The server's peers have no
  endpoint and no keepalive (Go passes neither;
  `peers_sorted_no_endpoint_and_handshake`); `peers()` is sorted by key
  (D18), the handshake truncated to the second.
- **:80.** `serve_conn` (G-W1) per accepted `TunnelStream`, with
  `http_options()` = Go's `http.Server{ReadHeaderTimeout: 10s,
  IdleTimeout: 30s}` (no connection cap, as Go's). The handler splits the
  port off with a byte port of `net.SplitHostPort` (Request.Host may be
  any bytes) and refuses an empty host or one with `/`, `\`, `@` or a
  space (`no host`, 400); over the wire Go's server already refuses those
  characters as a malformed Host, so only the empty host reaches it
  (`redirect_vectors`). The handler also refuses, with the same `no
  host` 400, a target whose RequestURI doesn't start with exactly one
  `/` (deny-side class `people-redirect-target`: Go put such target
  bytes into the Location's authority). 129 of the 135 cases are
  byte-equal with the same ends; the 6 others are that class's pins.
- **Serve.** Listens 443, 80, 53/tcp, 53/udp in Go's order; a failure
  returns `people: listening on <port> failed` with the earlier listeners
  dropped (closed), the others free (`serve_vectors`). On ctx's end
  everything is aborted and dropped, Ok. A stack closed under it:
  gVisor's `Accept` error never matches `net.ErrClosed`, so Go's 443 loop
  sleeps 50 ms and retries until ctx ends (it never returns `people: the
  443 listener closed`) — Rust does the same; Go's other servers end with
  `people: http: accept tcp 10.213.0.1:80: endpoint is in invalid state`,
  `people: dns/tcp: accept tcp 10.213.0.1:53: endpoint is in invalid
  state`, `people: dns/udp: EOF` (only while ctx isn't done), which Rust
  writes as fixed texts with the listener's address (gVisor's wording;
  the netstack's errors say `netstack: closed`). A 443 connection goes
  to `Edge::handle(stream, "builtin", client)` in its own task, which ctx
  doesn't end (Go's `go e.Handle`).
- **D24.** The redirect runs under `catch_unwind`: a panic answers 500
  `internal error\n`, logs `wg: ERROR: request handler panicked (people
  :80)` and counts `wg_panics_total{task="people_http"}` when
  `serve_with` got the registry (`serve` counts nothing). Pinned by
  `panic_in_redirect_handler_500_and_counted` through the test-hooks Host
  `PANIC_HOST` (absent without test-hooks); the server answers the next
  connection.

## Serve and supervisors (Task 18)

- **Wiring (`serve::start_state`, Go `serve` before its goroutines).**
  Go's order: the reserved ranges (`WG_CORE_SUBNETS`), the registry and
  the edge with its counters (`edge.New`), `SetMode`, the edge listeners
  on `WG_EDGE_ADDR`, then the people role when `WG_PEOPLE=on`
  (`people.LoadKey`: empty = role off, as Go; an error = the role's
  status error, `peopleOn` true; else `tunnel.Up` + `NewRole` with MTU
  1280 on `WG_PORT`), then `startLinkRole`. A start error (`tunnel: up:
  …`) is the people role's status error, as Go's `fail` (vector case
  `people_port_busy`).
- **Tasks (`serve::serve_with`, Go's goroutines).** The vpn.json watcher
  (`vpndoc.Watcher.Run` every 2 s, `onDoc`: the edge, the edge listeners,
  the people role's `SetDoc`; Go's `vpndoc.Load` reads `time.Now`, so the
  watcher passes `SystemTime::now`, while the edge, the people role,
  `build` and the status's `written` read `clockNow` = `Hooks::now`),
  `e.Run(2 s)`, the people role's `Run(1 s)`, the resolver's server
  addresses and `Serve` (with the forwarder: domains = `WG_DOMAIN` + the
  built-in's, the current server addresses, the people address), the
  link role's tasks, `serveMetrics`, the status port when
  `WG_STATUS_LISTEN` is set, and `status.Run(10 s)` (the status directory
  checked first, Go's warning line). The watcher's first load waits for
  the status writer's first build (Go's order: `status.Run`'s first write
  runs on `serve`'s own goroutine, and every edge start of the fixed
  export has that build without the document, so no `wg_provider_stale`
  family; two tokio tasks would race, and under load the watcher, spawned
  first, delivered before it: flaky-tests A 65). Shutdown (Go's ctx): every task
  ended, the edge listeners closed, then `LinkRole::close().await` and
  the people stack's `close().await` (the UDP ports are free when the
  handle completes: `serve_end_to_end`).
- **`State::build` = Go's `build` closure.** The listener retry first
  (a document present and a failed edge listener → `sync` again), then
  edge (no document → the watcher's last error; past `valid_until` → Go's
  text; else the listeners' error, D3's smallest provider id), the
  providers' stale gauge, `wg_role_up{role}`, people (the key's error or
  the role's status, the peers, the peer gauge) and link (`status()`).
  `build_matches_go_status_json` replays `serve_status.json`: 19 cases of
  Go's real `serve` (documents, keys, ports and listeners failing and
  recovering), each step's `status.json` with the ports and the clock
  normalised; Rust writes the same JSON byte for byte. `people_port_busy`
  runs on Linux only (gocompat's errno texts are Linux's; macOS's
  EADDRINUSE is another number).
- **Supervisors (D24, Rust only; Go's process dies on these panics).**
  `supervise::spawn(task, metrics, f)`: `f()` and its future run under
  `catch_unwind` (a panic while `f` builds the future included:
  `panic_in_spawn_closure_restarts`, review fix round 1); a panic logs `wg: ERROR: task panicked (<task>)` (never the message),
  counts `wg_panics_total{task}` and runs `f()` again after
  `RESTART_DELAY` (1 s); a normal return ends it. `supervise::guard`
  does the same for one connection without a restart. A role's tunnel
  loops and netstack run under `spawn_watched`: the first panic trips the
  stack's `Tripwire` with its task name; `people_unit` / `link_unit` log
  and count it (`people_netstack`, …), close the role (its tasks ended,
  `Stack::close`), wait 1 s and build it again from its key, port and
  settings (people: the current document applied; link: the same
  `Registration`, so the registry's collectors stay registered once and
  follow the new link: `link_netstack_panic_restarts_role`). While a
  rebuild fails (its UDP port taken meanwhile, …), the role's status
  shows its error and it is retried every second; the error is logged on
  the first failure and whenever its text changes, not on every try
  (review fix round 1: `people_rebuild_retries_quietly`,
  `link_restart_retries_until_it_works`). Both roles rebuild from the key
  read at the start, kept in memory (`Zeroizing`): the people role's
  `People::key`, the link role's `RoleInner::key`; a link restart never
  reads link.key again (fix round 1, I1: before it, a failed link restart
  was a role without settings, so it was never tried again — dead until
  the process restarted — and a restart re-read link.key). A first
  start's error is Go's: never retried (Go's role stays failed until the
  process restarts). People serve (Task 11's carry): the :80 accept loop and
  the DNS tcp / udp servers run in its `JoinSet`; one ending by a panic
  is logged and counted by its own name, the other listeners stop and the
  outer `people_serve` restarts them all (the panic is rethrown as
  `Counted`, so it isn't counted twice); each :80 connection and each
  port-443 `edge.handle` runs under `guard`.
- **A rebuilt people role gets the newest document (security fix).**
  Lock order `people` before `doc`: `on_doc` stores the document and
  hands it to the role under the `people` lock, and `people_unit` reads
  the document for a rebuilt role, applies it and installs the role under
  that lock. A document stored meanwhile waits for the lock and reaches
  the installed role; before the fix it could go to no role while the
  rebuilt one kept the older document, so a revoked device stayed
  admitted until the next document (fail open). Go has no such window:
  its role is never rebuilt (the process dies on a panic) and its one
  watcher goroutine hands every document to the one role. The edge and
  the resolver read the shared document on each use and the link role's
  restart loads link.json itself (its own watcher), so neither keeps a
  copy that could go stale. `rebuild_takes_the_newest_document`
  (test-hooks `State::set_rebuild_hook`: a newer document — device d1
  re-keyed — handed to `on_doc` (test-hooks `State::inject_doc`) from
  another thread between the read and
  the install; the rebuilt role must end with only the new key). RED
  under the old ordering (the document read and applied before the
  lock): the rebuilt role keeps the revoked key.
- **The edge listeners never follow an older document (Rust-only
  tightening).** Go's `build` reads the document, releases it and then
  retries the failed binds with that copy, so a newer document synced by
  `onDoc` in between can be overwritten by the older one until the next
  document (availability only: the gateway stage re-checks every
  connection against the current document). Rust syncs under the `doc`
  lock in both places (`on_doc` and `build`'s retry; lock order
  `people`, `doc`, the listeners' own), so the listeners always follow
  the current document. Nothing Go accepts is refused.
- **A provider listener's accept loop (fix round 1).** It runs under
  `supervise::catch`: a panic is logged and counted
  (`edge_provider_listen`), the listener is dropped, and the provider
  leaves `open` with Go's bind error text (`edge: listening on port <n>
  for <id> failed`), so the edge's status shows it and `build`'s retry
  binds the port again (`edge_listener_panic_rebinds`; a newer bind of
  the same provider is never removed by an older loop's panic).
  `EdgeListeners::close` is async: it aborts every accept loop and
  awaits it, so every listener is dropped when shutdown goes on.
- **`wg_panics_total{task}` labels** (each a fixed `&'static str`):
  handlers (Tasks 14–17): `metrics`, `statusport`, `people_http`,
  `link_control`, `link_data`; connections: `edge_conn`,
  `people_http_conn`, `people_edge`; people serve: `people_http_accept`,
  `people_dns_tcp`, `people_dns_udp`, `people_dns` (one query's handler),
  `people_serve`; roles: `people_netstack`, `people_tunnel_recv`,
  `people_tunnel_send`, `people_tunnel_timers`, `people_stack` (any
  other inner task of the stack; `link_stack` likewise), `people_tick`, `people_unit`, `link_netstack`,
  `link_tunnel_recv`, `link_tunnel_send`, `link_tunnel_timers`,
  `link_stack`, `link_reload`, `link_watcher`, `link_control_listen`,
  `link_data_listen`, `link_unit`; serve: `vpn_watcher`, `edge_recheck`,
  `server_addrs`, `metrics_server`, `status_port`, `status_writer`;
  `edge_provider_listen` (a provider listener's accept loop); `serve`
  (the serve task itself, `wg run`).
- **`wg run` (cli.rs `serve_until_signal`).** Go's `signal.NotifyContext
  (SIGTERM, SIGINT)`: either signal ends the run with exit 0
  (`sigterm_exits_zero`, the real binary); the runtime is shut down with
  a 1 s grace for connections still open. A silent panic hook (D24). The
  serve task itself ending by a panic (a bug: everything inside it is
  supervised) logs `wg: ERROR: task panicked (serve)`, counts it and
  exits 1 (fix round 1; Go's process would die with exit 2).
- **Test-only hooks.** `Hooks { now, status_every, watch_every }`
  (production: `clock::now`, 10 s, 2 s) and `Listeners::metrics` (a
  listener already bound) are the tests' timing and port; under
  `test-hooks` `Stack::panic_netstack_next` makes the netstack's next
  poll panic and `Edge::panic_accept_next` a provider listener's next
  accept. None changes what production does.
- **Secrets.** `no_secret_markers_anywhere` runs keys and document values
  marked `RDSECRET` through every input (people.key, link.key,
  link-tls.key, vpn.json, link.json, a data CONNECT's bearer token) and
  finds none in the log, `/metrics` or `status.json`; nor any real
  private key's base64. status.json (written every 100 ms there) is
  sampled every 50 ms while each document is current, and once at the
  end of each part, so most writes are read, not provably every one.
  Part B (fix round 1) also loads a real agent TLS key: a ready peer in
  link.json and `WG_LINK_TLS_KEY` / `WG_LINK_TLS_CERT` / `WG_LINK_CA` set
  to the agent vectors' client key, certificate and CA, so a `/metrics`
  scrape loads link-tls.key (its `wg_link_agent_scrape_ok{server="w1"}
  0` shows the TLS configuration loaded and the agent tried); none of
  the key's base64 lines appears. vpndoc's errors name unknown object
  keys, as Go's, so markers are only values there.
- **Tests.** `tests/serve.rs` (above), `tests/stress.rs::
  repeated_netstack_panics_restart_cleanly` (five restarts in a row:
  same key and port, every replaced stack freed, five lines and counts,
  serving at the end). RED: the tests didn't compile against the base
  (no `start_state`, `serve_with`, `Hooks`, `Listeners`, `State`,
  `supervise::spawn`). Mutations, each reverted: no listener retry in
  `build` (`build_matches_go_status_json` fails at `listener_retry`
  step 1), the status port without the registry (`panic_in_handler_…`
  fails), no restart after a panic in `supervise::spawn`
  (`panic_in_task_restarts`: 1 run, not 3), `people_unit` ending after a
  trip (`netstack_panic_restarts_role` times out), the link role not
  stored after its restart (`link_netstack_panic_restarts_role`), the old
  stack not closed (`repeated_…`: the port stays held, no new stack), the
  key file's text in `load_key`'s error (`no_secret_markers_anywhere`).
  Fix round 1: `link_restart_retries_until_it_works` RED against the
  round's base code (the restart re-read the emptied link.key: "link: no
  key", never recovering) and with a failed restart kept without its
  settings (times out: the role never runs again); one log line per try
  instead of per error text (link: 4 lines, not 1;
  `people_rebuild_retries_quietly`: 4, not 1); `panic_in_spawn_closure_
  restarts` RED against the base (the JoinError of the panic in `f`); the
  panicked accept loop's entry kept (`edge_listener_panic_rebinds`: no
  error). Surviving: `close` aborting without awaiting the loops (an
  aborted idle accept loop ends before the next connect can tell).

## Memory governor (Task M)

Rust only (Go has no process-wide bound: it grows until the container's
limit OOM-kills it). User rulings: `mem_limit` stays 128 MiB, never
raised; the link alone reaches about 3072 streams and the people netstack
alone its 40 MiB while the others are idle; only simultaneous saturation
may be refused. Module `wg::governor` (`src/governor.rs`); the trims that
made it fit are in "Edge memory", *Task M trims*.

- **Budget arithmetic** (the constants, checked by `const` asserts when
  the crate builds):
  - `GOVERNOR_BUDGET` = 128 MiB − `BASELINE` 8.125 MiB (Task 18 (a), all
    three roles up and idle: 8.11 MiB, rounded up) − `HEADROOM` 12 MiB
    (allocator rounding of touched buffers, fragmentation, kernel socket
    queues the model doesn't see) = **107.875 MiB**.
  - Floors: link `LINK_FLOOR` 8 MiB (349 streams: the Hub's 256 control
    streams always fit), people `PEOPLE_FLOOR` 16 MiB, edge `EDGE_FLOOR`
    21.5 MiB with `EDGE_RESERVE` 19.84 MiB inside it (16 session slots ×
    48 providers × 18 816 B + 16 header-stage places × 47 ports × 5 632 B
    + 8 header permits × 47 × 5 632 B). The rest is the shared `POOL`:
    107.875 − 45.5 = **62.375 MiB**; one edge provider's `POOL_SHARE` =
    a third of it (20.79 MiB) under pressure (fix round 1, I1: a quarter
    refused a lone provider at about 976 sessions while the link held
    1 030 streams, below Go's per-provider cap of 1 024 with half the
    budget free). `const` asserts: `PROVIDER_CAP_SESSIONS` (1 024, tied to
    `edge::DEFAULT_MAX_PER_PROVIDER`) × 18 816 B ≤ `POOL_SHARE` + the
    provider's 16 reserved sessions, and fits beside another role holding
    half the pool.
  - Costs (measured after the trims, release, the pinned image, alone
    under `--memory 128m`, minus the test side's kernel sockets):
    `LINK_STREAM_COST` 6 592 B (a spliced link stream outside the
    netstack), `NETSTACK_SOCKET_COST` 1 024 B on top of a netstack TCP
    socket's two buffers (charged at their nominal size), so a link
    stream is `LINK_STREAM_CHARGE` = 6 592 + 1 024 + 2 × 8 KiB = 24 000 B;
    `EDGE_SESSION_COST` 10 624 B (measured 10 570) + the slot's 8 KiB =
    `EDGE_SESSION_CHARGE` 18 816 B; `HEADER_STAGE_COST` 5 632 B
    (measured 5 597); `HEADER_PERMIT_COST` = the 4 096-byte reader + the
    boxed `read_header` frame (1 472 B, rounded to 1 536).
  - Each role alone at every one of its own bounds fits in its floor + the
    pool: `LINK_FULL` = 3 072 × 24 000 B = 70.31 MiB ≤ 70.375;
    `PEOPLE_FULL` = 40 MiB + 1 280 sockets × 1 024 B + the adaptive RX's
    2 MiB boost budget = 43.25 MiB ≤ 78.375 (41.25 MiB before Task ARX;
    the socket count = the budget / `netstack::POOL_SOCKET_BYTES`, so
    smaller buffers raise it; a compile-time assert holds that count's
    buffers within the budget);
    `EDGE_FULL` = 2 816 sessions × 18 816 B + 2 048 × 5 632 B + 1 024 ×
    5 632 B = 67.03 MiB ≤ 83.875. All three at once (178.6 MiB of
    charges) don't: that is what it refuses.
- **Adaptive people RX (Task ARX, user ruling (c), 2026-12-25).** The
  people netstack's receive buffer adapts to the room left: a socket's
  RX is `PEOPLE_RX_LARGE` (64 KiB − 1 = 65 535 B) when there is room,
  16 KiB under pressure; its TX stays 16 KiB; link and edge don't adapt
  (link dials stay `LINK_DIAL_BUFFER` 8 KiB: `NetConfig::link` has no
  boost). Why: CI wg-replay's bulk up through the people netstack was
  37–39 % of Go's at 16 KiB (floor 50 %); the 64/64 KiB experiment
  (51738817636) reached 60 %.
  - *The rule.* The size is decided once, where the socket is made
    (`netstack::Inner::new_tcp`: the listen pool's refill in
    `Pool::upkeep`, so an accepted connection keeps its listener's size,
    and a dial): large when the cap, the 40 MiB buffer budget and the
    boost budget take the large socket now and the governor is at ease
    with it (`Charge::would_fit_at_ease`: it fits and the shared pool
    stays at most half taken, the fairness rule's pressure threshold;
    checked, nothing counted) and, for a listener, fewer than
    `pool::POOL_LARGE` (2) of its port's idle listeners are large; else
    16 KiB. The large charge itself is made uncounted: when it fails
    after the check (another role took the pool in between, the
    governor's lock isn't the stack's; fix round 1, I1) the socket is
    made at 16 KiB, so the large RX never refuses where 16 KiB fits
    (`a_lost_race_for_the_boost_falls_back_to_16_kib`). When 16 KiB
    doesn't fit either, the existing refusal, unchanged (the buffer
    budget's, or the governor's, counted only for an admission as
    before). smoltcp fixes the buffers at `tcp::Socket::new`, so a live
    socket is never resized.
  - *Charging.* Every byte at its actual size: the 16 KiB RX + 16 KiB TX
    of every socket to `PEOPLE_BUFFER_BUDGET` (unchanged), a large RX's
    other `PEOPLE_RX_BOOST` = 49 151 B to the separate
    `PEOPLE_RX_BOOST_BUDGET` (2 MiB), the whole socket (81 919 B +
    `NETSTACK_SOCKET_COST`) to the governor's people lease;
    `remove_tcp` gives back exactly what was taken, once (`boosted`
    holds the large sockets' handles: the handle leaves it there and
    nowhere else).
  - *Capacity.* Large sockets never take the 16 KiB sockets' capacity:
    the base budget still allows 1 280 sockets (40 MiB / 32 KiB) whatever
    their size, the socket cap, `ESTABLISHED_PER_SOURCE`, the half-open
    limits and `pending_limit` (the base budget's quarter / 32 KiB, 320,
    or the cap's quarter) are unchanged. Listening sockets made large wait
    charged at that size: after every upkeep at most `POOL_LARGE` (2) of
    a port's at most `POOL` (8) idle listeners (the others 16 KiB, so
    idle listeners hold at most 2 × 49 151 B of boost a port; a SYN takes
    one, the refill makes a large one again while there is room), within
    the boost budget; under pressure they come up at 16 KiB. smoltcp puts
    a socket reset during its handshake back to listening, on top of its
    refill, so `Pool::upkeep` removes the surplus idle listeners (a large
    one past `POOL_LARGE`, any past `POOL`) silently, each charge back
    once in `remove_tcp`, nothing counted as a refusal (fix round 2, N1;
    before, a port could keep idle listeners past `POOL` that way;
    `tests/netstack.rs::reset_handshakes_never_pile_up_idle_listeners`:
    four cycles of 8 SYNs then 8 RSTs, the port's charge back to 2 large +
    6 small listeners each time). The shedding goes by the pool's list
    order, so a port can for a moment hold 8 idle listeners at 16 KiB and
    no large one (the large ones shed as surplus past `POOL` before a
    small one), until a SYN takes one and the refill makes a large one
    again: throughput only, the bound holds. Once the governor's pool is
    more than half taken every new people socket is 16 KiB (the brief's
    first rule, large whenever the lease fits, cut the people sessions of
    the local `SAT_MODE=all` run from 394 to 154: large sockets spent the
    bytes of the small ones). Large sockets made before the pressure keep
    their bytes until they close (at most 42, the boost budget): under
    simultaneous saturation that is the bounded displacement below
    (*Accepted capacity displacement*). The people role alone at every
    bound stays within half the pool (27.25 of 31.19 MiB, a const
    assert), so on its own it never makes the pressure: with the other
    roles idle a freed large RX is large again.
  - *One source.* One device can take every large RX (its 256
    established sockets, or half-open ones, are more than 42), and the
    rest of the people then get 16 KiB until those sockets close, time
    out or are reset (a reset half-open one back to listening is removed
    past the port's `POOL_LARGE`, so the boost comes back). A per-source cap on the boost isn't possible: the size is fixed
    when the listener is made, before any SYN says where it comes from
    (smoltcp's listener is the connection). It costs the others
    throughput only, never memory, since every byte stays within the
    boost budget.
  - *The window.* smoltcp's window shift is `bits(capacity) − 16`: 0 up
    to 65 535 B, 1 at 65 536. At 65 535 the shift stays 0 even to a peer
    offering window scaling, so every advertised window is the raw
    16-bit field `closing.rs` reads (R7's reset of data after a full
    close unchanged) and it reaches 65 535
    (`tests/netstack.rs::people_rx_window_reaches_64_kib`: the SYN-ACK
    advertises 65 535 with wscale 0, an ACK with 1 000 bytes unread
    64 535; 16 384 at 16 KiB under pressure). A const assert keeps
    `PEOPLE_RX_LARGE` < 65 536.
  - *Worst case* (const asserts in `governor.rs`): 1 280 sockets × (32 KiB
    + 1 024 B) + 42 (`PEOPLE_BOOSTED` = 2 MiB / 49 151 B) × 49 151 B =
    43.22 MiB ≤ `PEOPLE_FULL` 43.25 MiB ≤ `PEOPLE_FLOOR` + `POOL`
    78.375 MiB, with at least 16 MiB to spare (35.1 MiB); the people
    role at `PEOPLE_FULL` still leaves the pool room for one edge
    provider at Go's per-provider cap (27.25 MiB of pool + 1 024 × 18 816
    B = 45.6 MiB ≤ the pool + the edge's free floor, 64.0 MiB; above a
    20.4 MiB boost budget that assert fails); and its pool part, 27.25
    MiB, is within half the pool (31.19 MiB). 128 MiB, `GOVERNOR_BUDGET`
    and the floors are unchanged.
  - *Boost size.* 2 MiB (fix round 1, I2; 8 MiB before): 42 large
    windows at once, still more than the concurrent bulk transfers of
    wg-replay's perf (1 and 8 streams); pinned at most 2 MiB by a const
    assert in `governor.rs` (more changes the accepted displacement below
    and needs a new ruling) and by the pin's `people_rx_boost_budget`
    (`the_pin_holds_the_governor_constants` fails on any change of
    either).
  - *Saturation* (local, Docker Desktop arm64, `wg-replay.sh
    saturation`, `SAT_MODE=all` under `--memory 128m`; CI x86 is the
    authority): every run `oom_kill 0`, PASS, every role still serving
    and every charge back. Since Task 24 the same run is CI wg-rust's
    last step, `wg-rust.sh saturation` (Rust only, unchanged: the pinned
    builder image, server alone under `--memory 128m --memory-swap 128m`,
    `oom_kill 0` and `SAT server PASS` required).

    | code | memory.peak (MiB) | people sessions admitted (443 + 80) | link streams | people governor refusals |
    |---|---|---|---|---|
    | base (1e0afbab), 3 runs | 77.26, 77.30, 76.45 | 394, 307, 308 | 438, 439, 438 | 0, 711, 0 |
    | large whenever the lease fits, 16 MiB | 72.23 | 154 | 286 | 1 983 |
    | at ease only, 16 MiB, 2 runs | 68.63, 69.24 | 234, 240 | 320, 349 | 1 473, 1 599 |
    | at ease only, 8 MiB | 70.74 | 234 | 357 | 1 254 |
    | at ease, 2 MiB, 2 large listeners a port (shipped, fix round 1), 2 runs | 74.94, 75.30 | 274, 306 | 410, 422 | 810, 835 |

    Under all three roles at once the people role holds the boost it
    took before the pressure (43.63–43.93 MiB charged at the peak against
    base's 43.25; 45.2–45.4 at 8 MiB), so the pool has that much less
    for the others: at 2 MiB locally the people sessions are at or just
    under base's lowest run (274, 306 against 307–394) and the link
    streams 16–29 (4–6 %) under base's 438–439, which is the 0.4–0.7 MiB
    of live boost at 24 000 B a stream. Go has no bound there at all
    (OOM-killed).
  - *Accepted capacity displacement* (a bounded capacity class; the
    coordinator's ruling (a), 2026-12-25: accepted, inside base's own
    spread). Under simultaneous saturation of all three roles, the large
    RXs made before the pressure stay alive into it, so the shared pool
    holds at most `PEOPLE_RX_BOOST_BUDGET` (2 MiB = 2 097 152 B) less for
    the 16 KiB sockets and the other roles: at most 2 097 152 /
    `LINK_STREAM_CHARGE` 24 000 B = 87 link streams, or 2 097 152 /
    (`POOL_SOCKET_BYTES` 32 768 + `NETSTACK_SOCKET_COST` 1 024 = 33 792
    B) = 62 people sockets, fewer than without the boost. Nothing else
    changes: the people role alone still reaches its 1 280 sockets
    (`the_boost_runs_out_before_the_capacity_does`), the per-source 256
    (`ESTABLISHED_PER_SOURCE`) and every other cap are unchanged, and
    every byte is charged within the budgets, so nothing can overrun
    (`oom_kill` 0 in every run). CI x86 (`wg-replay` saturation,
    `SAT_MODE=all`, `--memory 128m`):

    | run | people sessions admitted (443 / 80) | link at the peak | people governor refusals | people bytes at the peak | memory.peak (MiB) | oom_kill |
    |---|---|---|---|---|---|---|
    | base 51749090068 | 308 (144 / 164) | 10 392 000 B = 433 streams | 0 | 43 253 760 | 76.93 | 0 |
    | base 51761543725 attempt 1 | 180 (0 / 180) | 10 512 000 B = 438 streams | 0 | 43 253 760 | 74.17 | 0 |
    | base 51761543725 attempt 2 | 308 (144 / 164) | 10 512 000 B = 438 streams | 0 | 43 253 760 | 74.40 | 0 |
    | 2 MiB, 81e87fa2, 51820467843 | 152 (0 / 152) | 9 840 000 B = 410 streams | 816 | 43 932 630 | 74.79 | 0 |

    The 2 MiB run's people sessions (152) are inside base's own spread
    (180–308) and its link streams 23–28 under base's 433–438, within the
    87 bound; its people bytes at the peak are 678 870 B over base's
    (the live boost, about 28 link streams' worth).
  - *Go:* gVisor's TCP receive buffer starts at 1 MiB and auto-tunes
    (tcp/protocol.go:50 `DefaultReceiveBufferSize` 1 MiB, :53
    `MaxBufferSize` 4 MiB, :587 `moderateReceiveBuffer: true`;
    wireguard-go's netstack only turns SACK on) with window scaling; it
    has no budget. Rust's large RX is still far smaller, so
    this is no deny-side change (same caps; the only fallback is the
    size) and no allow-side one.
  - *Tests:* `netstack::adaptive_rx` (the sizes; with headroom 2 of a
    port's 8 listeners large and charged at their size, the others
    16 KiB, a second port its own 2; under pressure 16 KiB, then the
    existing refusal; a lost race for the large charge made at 16 KiB,
    nothing refused or counted; the boost budget running out at 42,
    16 KiB sockets up to 1 280, the 1 281st refused at the buffer
    budget, small ones freed coming back at 16 KiB, five large freed
    giving back exactly their bytes and the next five large again; the
    governor's pressure keeping new sockets small; the pending limit
    unchanged; link never adapts),
    `governor::tests::would_fit_at_ease_is_within_half_the_pool`,
    `tests/governor.rs::a_people_dial_adapts_its_receive_buffer`, the
    window test above, `reset_handshakes_never_pile_up_idle_listeners`
    (the surplus listeners), and the pin's `people_rx_boost` /
    `people_rx_boost_budget` constants and its
    `people_alone_40_mib_and_its_rx_boost` case (1 280 sockets + 42
    boosts on the production governor, never refused).
- **Charge points** (each before the item is used; a `Charge` gives it
  back on drop — every exit path, an unwind and a dropped future
  included):
  - netstack (people and link): `netstack::Inner::new_tcp` →
    `add_tcp_sized`, the single chokepoint every dial and accept goes
    through (Task ARX: it also picks the people RX size), grows the stack's lease
    (`Governor::lease(role)`, held by the stack, given to
    `Net::attach_packets_governed` / `Stack::attach_netstack_governed`) by
    the socket's buffers + `NETSTACK_SOCKET_COST` after the stack's own
    cap and budget; `remove_tcp` shrinks it; a dropped stack gives back
    what it held (`serve_roles_share_one_governor`: after a people
    netstack panic and its rebuild, the people bytes are what they were);
  - link CONNECT: `link::connect::splice` charges `LINK_STREAM_COST`
    (Role::Link, no tenant) into the stream's `Guard` before the dial;
  - edge, gateway path: `HEADER_STAGE_COST` after the header stage's
    place (`stage.reserved()`: from the provider's reserve), then
    `HEADER_PERMIT_COST` after the permit, then `EDGE_SESSION_CHARGE`
    after the session slot (`slot.reserved()`), tenant = the provider;
    held in `Entry` / `Permit` / `Guards` and dropped with them; the
    built-in path (`handle`) charges the session the same way with
    provider "builtin".
  - The ledger: a charge takes the role's reserve first (only if the
    admission came from a reserve), then the rest of its floor, then the
    pool — by the role's totals, not per charge (fix round 1, minor 3: a
    role's pool use is `max(0, its bytes outside the reserve − its free
    floor)`, so bytes given back from the floor move the role's pool bytes
    back into it; before, a charge kept the part it was first given and up
    to a role's free floor of pool bytes could stay taken while the floor
    sat empty — `a_freed_floor_takes_the_roles_pool_bytes_back`, RED on
    the old ledger). Under pressure (the pool more than half taken after
    the charge) an edge provider's bytes outside its reserves stay ≤
    `POOL_SHARE` + the edge's free floor (1.66 MiB). The link and the
    people role are one tenant each, bounded by their own budgets; the
    per-(provider, user), per-user, per-client, per-person and per-peer
    caps work unchanged inside it.
- **Fail closed.** A refused charge (the pool spent, a share reached, an
  overflow in `checked_add`, a poisoned ledger lock — every later charge
  refused, `a_poisoned_ledger_refuses`) is counted and the role refuses
  as at its own bound (deny-side class `process-memory-budget`): the
  header stage and the header permit `reject` `busy` with a reset, the
  session `busy` with a plain close (both before the dial, nothing to
  Traefik), the link CONNECT `502` with `rejected{path,dial}` before its
  dial, a netstack dial `DialError::Refused` at once and, on a
  listener, no listening socket refilled (`netstack::pool`: a SYN finds no
  free one, as at the stack's own budget). Only admissions are counted
  (fix round 1, minor 2): a dial, and a SYN's refill when it finds no
  listening socket; the listen pools' upkeep after every packet asks
  `Inner::fits_tcp` (`Charge::would_fit`, changing and counting nothing)
  before it builds a socket, so a governor out of room neither allocates
  a socket per packet nor counts one
  (`tests/netstack.rs::governor_refused_counts_admissions_not_packets`:
  200 echo requests count 0, the third SYN on two listening sockets 1;
  RED with the upkeep counted: 206).
- **Metrics** (`Governor::collector`, registered by `serve::start_state`
  on the process's registry: `Metrics::new`'s pinned family list is
  unchanged): `wg_governor_bytes{role}` (gauge), `wg_governor_shared_bytes`
  (gauge), `wg_governor_refused_total{role}` (counter), role ∈ link,
  people, edge. Go has no such families: the differential harness
  (`tests/wg_diff/run.py` `RUST_ONLY_FAMILIES`, these three exact names)
  leaves them out of `metrics_delta`; a refusal still differs in the
  step's outcome (`busy`).
- **Wiring.** One `Governor` per process (`serve::start_state`): the edge
  (`Edge::with_governor`), the people netstack (`people_stack` and its
  rebuild in `people_unit`), the link role (`link_role::start_governed` →
  the link netstack's lease and `Link::set_governor`, kept across the
  role's restarts). The governed constructors take the governor (or the
  lease) as a required argument (`link_role::start_governed` /
  `start_with_governor`: `Arc<Governor>`; `Stack::attach_netstack_governed`
  / `Net::attach_packets_governed`: a `Charge`); the ungoverned
  `link_role::start` / `start_with` and `attach_netstack` /
  `attach_packets` exist only under `cfg(any(test, feature =
  "test-hooks"))` (fix round 1, minor 4), so no release build can make an
  ungoverned role.
- **Tests.** `governor::tests` (the production numbers, floors kept
  whatever the others take, a provider bounded in the pool under
  pressure, charges and refunds balance — grow / shrink / drop, unwind
  included —, an overflow refuses, a poisoned ledger refuses; fix round
  1: a provider at Go's cap fits beside half the pool, a freed floor
  takes the role's pool bytes back, `would_fit` changes and counts
  nothing);
  `tests/governor.rs` (the pin, its stale check, and each role alone at
  every bound through the cost model: link 3 072 streams, the people
  netstack's 40 MiB, the edge's 2 816 sessions + 2 048 at the stage + 1 024
  permits, never refused); `tests/link.rs::governor_charges_each_stream_and_refuses_as_dial`;
  `tests/serve.rs::serve_roles_share_one_governor` (one governor in the
  edge, the link and the people netstack; its families on `/metrics`;
  the people bytes the same after a netstack panic's rebuild). REDs by
  mutation, each reverted (no `MUTANT` left): the refund leaked
  (`Charge::drop` releasing nothing: 4 of the 6 unit tests,
  `deny_side_process_memory_budget_pinned` — "every charge back" — and
  the link test fail), the link stream's charge skipped (the link test
  fails), a provider draining the pool (no share check:
  `a_provider_is_bounded_in_the_pool_under_pressure` fails); fix round 1:
  `POOL_SHARE` back to `POOL / 4` (the `const` assert fails the build;
  with it disabled, `a_provider_at_gos_cap_fits_beside_half_the_pool` and
  the pin's `one_provider_at_1024_sessions_while_the_link_holds_half_the_pool`
  fail at session 961, and the stale-pin check). (The unit
  tests were written with the module, not seen failing before it
  compiled; the mutations are their RED evidence.)
- **Container runs** (`tests/saturation.rs`, ignored, two tests: the
  server alone in `--rm --network none --memory 128m --memory-swap 128m`,
  the load in a second container on `--network container:<server>`, so
  its memory and sockets are its own cgroup's; the release build with
  debug assertions in the pinned image; the command in the file's docs).
  `SAT_FILL` 16 KiB: every admitted stream gets 16 KiB written from each
  end and never read. Every run: `memory.events` `oom 0 oom_kill 0`,
  every attempt ended in its role's form, the process served each role
  afterwards (a link CONNECT 200, a people redirect, an edge session),
  every charge back (`wg_governor_shared_bytes` 0, link / edge 0). The
  code after fix round 1 (`POOL / 3`, the per-role pool, refusals counted
  per admission):

  | Run | Admitted | Refused | `wg_governor_bytes` at the peak | governor refused | memory.peak |
  |---|---|---|---|---|---|
  | link alone | 3 072 streams (27 resets at the load's own worker, its 8 listening sockets, retried) | — | link 73 728 000 = `LINK_FULL` | 0 | 84.74 MiB |
  | people alone | 1 001 sessions on 443 + 271 on 80 (the rest of the 1 280 sockets listening) | 168 dials at the netstack's own 40 MiB | people 43 253 760 = `PEOPLE_FULL` | 0 | 58.77 MiB |
  | edge alone | 2 800 hook + 16 built-in sessions = 2 816; 2 048 at the header stage | 20 sessions `busy` FIN (the slots), 20 at the stage RST (its cap) | edge 70 287 360 = `EDGE_FULL` | 0 | 55.65 MiB |
  | all three, each past its bounds (3 300 CONNECTs, 1 100 + 400 people, 47 × 64 sessions, 47 × 47 stallers) | 564 streams, 136 + 116 people, 2 680 sessions, 380 at the stage | 2 736 × 502 `dial`; 924 people sessions FIN + 324 dials; 328 sessions FIN; 1 829 stage RST | edge 57 266 176, link 13 536 000, people 40 212 480; pool 65 399 552 of 65 404 928 | link 2 704, people 928, edge 1 829 | 80.81 MiB |

- **Not covered: the kernel's socket queues.** The governor charges
  wg's own state and buffers; the kernel's send and receive queues of
  wg's own TCP sockets are charged to the same cgroup and grow when a
  peer keeps writing into a stream whose other end doesn't read: the
  receive queue up to the autotuned `tcp_rmem[2]`, the send queue up to
  `tcp_wmem[2]`. The vectors: on the link, the Hub's and the relays'
  CONNECT connections (both directions: the Hub or a relay uploading
  into a worker that doesn't read, a worker sending to a Hub or relay
  that doesn't read); on the edge, a gateway that doesn't read its
  downloads (wg's send queue toward it grows toward `tcp_wmem[2]`) and
  Traefik's side. The kernel's floors are small (`SOCK_MIN_RCVBUF` about
  2.3 KB, `SOCK_MIN_SNDBUF` about 4.6 KB), but a capped socket still
  holds one tail segment of up to the size goal (64 KiB on loopback)
  past `TCP_NOTSENT_LOWAT`. With `SAT_FILL` 256 KiB (the load writing
  256 KiB into each admitted stream from both ends, reading nothing) the
  link alone was OOM-killed (exit 137): at 1 000 streams
  `memory.current` reached 105.6 MiB, 83.6 MiB of it `sock`, within a
  second; the run of all three roles with that fill was killed too. Go
  has the same queues (and gVisor's larger buffers), so this is no
  allow-side difference from Go. Fix round 1 tried the ruled mitigation
  (SO_RCVBUF + TCP_NOTSENT_LOWAT 8 KiB on the link's accepted sockets and
  the Traefik dials, TCP_NOTSENT_LOWAT 16 KiB on gateway connections,
  not charged): the link alone at 3 072 streams and all three roles were
  still OOM-killed at 256 KiB (the link: `sock` 85.8 MiB, `anon`
  31.7 MiB at the kill; per socket a median send queue of 49.7 KiB — the
  tail segment — and receive queue of 4 KiB), and the edge's local bulk
  echo fell from about 1 050 to 550 MiB/s, so it is not shipped.
  **Ruling (coordinator, 2026-12-25): a documented residual.** The
  kernel socket queues are not charged to the governor. Re-measured on
  2026-12-25 (Task ARX, local Docker Desktop arm64, `SAT_MODE=link`,
  `SAT_FILL` 262 144, 3 072 streams, 128m): with the mitigation patch
  rebased the link alone was still OOM-killed (137) after about 8 s at
  `sock` 86.7 MiB (`memory.current` 127.9 MiB); without it, killed
  within about 1 s (`sock` 61.3 MiB at the last sample). The patch's
  clamp only delays the kill and costs throughput (the edge echo −48 %;
  locally on perf.py bulk down −5 %, 8 streams −3 %, p99 +10 %), so it
  is not shipped. Parked for the hardening stage: charge the kernel
  socket queues to the governor (sampled per socket) and refuse a link
  stream that doesn't fit, instead of clamping. Go parity is reasoned,
  not measured: the saturation harness runs the Rust `serve` in its own
  process (the edge caps raised by env, the link's limits by
  `Link::set_limits`, its own link.json and keys in the shared `/x`), so
  Go's image can't stand in for it without a second load harness for
  Go's link configuration; Go's link CONNECTs use the same kernel TCP
  sockets toward the Hub, relays and Traefik, with the same queues
  (and gVisor's larger buffers on the tunnel side), and Go has no
  bound at all, so it would be killed there too.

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
  - *People role (Task 11):* Go's Role refuses such a document anyway:
    SyncPeers gets the same 32 bytes twice, "tunnel: duplicate peer key
    or address", every peer removed (people_apply.json:
    `crlf_duplicate_key`, `lf_duplicate_key_reordered`,
    `duplicate_before_own_key`, `own_key_before_duplicate`), so both end
    with no peer and the role not ok; only the status text differs (the
    parser's). One case is a Rust refusal of a Go allow:
    `crlf_duplicate_one_expired`, where Go's Role admits the remaining
    peer once the other's `expires` passed and Rust keeps the whole
    document refused until the Hub rewrites it — this class's input,
    nothing new. `apply_failure_texts_verbatim` replays every case twice,
    every step (ticks included): Go's Role on Go's document (parsed with
    a placeholder key, the CR / LF string put back: the role then does
    exactly Go's, checked against every recorded step) and the daemon's
    path (Rust's parser at the step's time, a refused document set as no
    document with the parser's text). The steps where the daemon's path
    differs from Go must be exactly the 8 pinned in
    `accepted/vpndoc_duplicate_key_bytes.json` `people_apply`, with
    those answers (5 cases; `crlf_duplicate_one_expired`'s tick at
    5000 ms and set at 6000 ms are the Go allows: ok with the peer
    configured, where Rust is not ok, the parser's text, no peer); every
    refused document must pass the class's own input check
    (`has_crlf_duplicate_key`, written apart from vpndoc), and a
    differing step may only be not ok with no peer. Mutation check
    (reverted): vpndoc's duplicate check on the key strings, as Go's →
    "the daemon path's differences from Go must be exactly the pinned
    steps" (none left).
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

- **`qr-too-long`** (Task 7, D23).
  - *Input:* `wg qr` with 1–4096 bytes that no version-40 QR code holds at
    level L in rsc.io/qr's one-segment encoding (e.g. 2954 or 4096 bytes
    of `x`).
  - *Go:* `qr.Encode` fails and qrterminal dereferences the nil code: a
    runtime panic (exit 2, a goroutine trace on stderr, nothing on stdout).
  - *Rust:* `wg qr: the text is too long for a QR code`, exit 2, nothing
    on stdout.
  - *Why:* no panics (spec "Panics and hangs"); same exit code, no output.
  - *Pinned:* `tests/vectors/accepted/cli_qr_too_long.json` (2 cases);
    `tests/cli.rs::cli_vectors` requires Go's panics to be exactly these.
- **`linkcsr-rsa-text`** (Task 7).
  - *Input:* `wg link-csr` with a PRIVATE KEY block whose PKCS#8 envelope
    parses and names rsaEncryption but whose PKCS#1 key Go's
    `ParsePKCS1PrivateKey` refuses.
  - *Go:* "the TLS key file holds no PKCS#8 key (run wg genkey-tls)".
  - *Rust:* "the TLS key isn't a P-256 key" (Go's RSA parser and key
    validation aren't ported: any RSA envelope is "another key type").
    Both exit 1 with nothing on stdout: refused either way, only the text
    differs. Every other key type (ECDSA P-224/256/384/521, Ed25519,
    X25519, ML-DSA-44/65/87) follows Go's checks exactly, and only a P-256
    key Go accepts gets a CSR.
  - *Pinned:* `tests/vectors/accepted/linkcsr_rsa_text.json` (3 cases);
    `tests/cli.rs::linkcsr_key_vectors` requires every differing case to
    be pinned.
- **`env-non-utf8`** (Task 7).
  - *Input:* a WG_* environment variable whose value isn't UTF-8, with
    `link-csr`, `healthcheck`, `status`, `providers` or `run`.
  - *Go:* uses the bytes and may succeed: a non-UTF-8 path is just a path
    (`healthcheck`, `status`, `providers`, `link-csr` read it), and `run`
    with a non-UTF-8 `WG_DOMAIN` in an otherwise valid configuration
    starts the service (recorded by running the Go binary).
  - *Rust:* refuses any non-UTF-8 WG_* value at start, exit 2,
    `wg: <name> must be valid UTF-8`, nothing on stdout, before the command
    runs (the config and paths are `String`s). The other commands don't
    read the environment and run as Go's.
  - *Why:* stricter than Go (Rust refuses what Go accepts), a deny-side
    class by the controller's ruling (2026-12-23); compose and the chart
    only ever set ASCII values, so no real deployment reaches it.
  - *Pinned:* `tests/vectors/accepted/env_non_utf8.json` (5 cases, one per
    env-reading command, with Go's recorded outcome), replayed on the
    binary by `tests/cli.rs::env_non_utf8_pinned` (which also requires
    every `cli::ENV_COMMANDS` entry to be pinned); `env_non_utf8_refused`
    checks the commands that don't read the environment still run.
- **`keypair-public-key`** (Task 7, D23): Go's `PublicKeyOf` panics on a
  low-order X25519 result; Rust returns `KeyError` ("wg keypair: deriving
  the public key failed", exit 1). Unreachable with a clamped key (the
  base point has prime order; X25519 clamps every key), so no input is
  refused. Pinned (final review C-I1):
  `tests/vectors/accepted/keypair_public_key.json` (no refused case; 4
  `not_refused` scalars with Go's public keys), replayed by
  `tests/cli.rs::deny_side_keypair_public_key_pinned`.

Task 16 (agent metrics). Each class only makes Rust scrape fewer agents
or read fewer families than Go: `agent_tls_vectors` fails on any case
where Rust's outcome ranks above Go's (`no_config` < `fail` < `ok`; looser
is critical), and the gather / forgery tests fail unless every line of a
pinned Rust body is a line of Go's body or a `wg_link_agent_scrape_ok`
line saying 0 where Go says 1. Every class is checked against its pins
(the cases that differ must be exactly the pinned ones, with the pinned
answers; a stale pin fails).

- **`expfmt-help-not-utf8`** (Task 16).
  - *Input:* a text whose `# HELP` text isn't UTF-8.
  - *Go:* `TextParser` with UTF8Validation checks names and label values
    only; it keeps the HELP bytes as they are.
  - *Rust:* `expfmt::parse_text` refuses the whole text,
    `expfmt: a HELP text is not UTF-8` (`HELP_NOT_UTF8`).
  - *Why:* Rust's `Family::help` is a `String`, and re-exposing a remote
    server's invalid bytes on the link's /metrics is not wanted.
  - *Pinned:* `tests/vectors/accepted/expfmt_help_not_utf8.json` (2 cases
    of `expfmt_parse.json`).
- **`agent-body-help-not-utf8`** (Task 16): the same input in an agent's
  body. Go re-exposes the family with the raw bytes; Rust refuses that
  agent's scrape (`wg_link_agent_scrape_ok` 0, none of its families).
  *Pinned:* `accepted/agent_body_help_not_utf8.json` (1 case:
  `forgery_help_not_utf8`).
- **`agent-body-parser-panic`** (Task 16, no oracle case: Go can't record
  it). A body Go's parser panics on (a nil map write in `startLabelValue`:
  expfmt_parse's "P" cases, e.g. a summary family named inside braces
  after a TYPE line that never reset `currentLabels`) kills the Go
  process: the scrape goroutine has no `recover`. Rust returns
  `expfmt::PANIC` as an error and refuses that agent's scrape.
  `expfmt_parse_vectors` requires Rust's `PANIC` exactly where Go
  panics (`corpus 56`, `corpus 57`; not pinned: both answers are "P");
  `tests/agent.rs::parser_panic_body_refused` scrapes one, read from its
  pin `tests/vectors/accepted/agent_parser_panic.json` (final review
  C-I1). See "Go-side notes".
- **`agent-http-head-1mib`** (Task 16).
  - *Input:* an agent response whose head (status line and headers,
    1xx responses included) is over 1 MiB.
  - *Go:* the Transport reads up to `MaxResponseHeaderBytes`' default,
    10 MiB.
  - *Rust:* `http1::MAX_HEAD` = 1 MiB; past it the scrape is refused
    (`wg_link_agent_scrape_ok` 0).
  - *Why:* a bound 10× smaller on memory per scrape; an agent's head is
    a few hundred bytes.
  - *Pinned:* `accepted/agent_body_http_head_1mib.json` (2 cases:
    `http_headers_2mib`, `http_line_1mib`).
- **`agent-content-encoding`** (Task 16 fix round 1, coordinator ruling).
  - *Input:* an agent answer with a Content-Encoding other than
    `identity` (gzip, br, an empty value, a list such as
    `identity, gzip`, or a second field).
  - *Go:* the Transport asked for gzip, so it decodes a gzip body; any
    other encoding is passed through and parsed as text.
  - *Rust:* the scrape asks for no compression and refuses such an answer
    (`http1::identity_encoding`; `wg_link_agent_scrape_ok` 0).
  - *Why:* no decompressor on a remote-input path (prefer libraries; the
    hand-ported inflate is gone). The Hub's agent (promhttp) compresses
    only when asked, so it always answers identity here.
  - *Pinned:* `accepted/agent_body_content_encoding.json` (3 cases:
    `encoding_br`, `encoding_gzip`, `agents_merge`);
    `tests/agent.rs::content_encoding_refused`.
- **`agent-labels-128`** (Task 16 fix round 1).
  - *Input:* an agent series with more than 128 label pairs
    (`quantile` / `le` aren't pairs).
  - *Go:* no cap.
  - *Rust:* `MAX_AGENT_LABELS` = 128; the parse stops at the 129th with
    `expfmt::TOO_MANY_LABELS` and the agent's scrape is refused.
  - *Why:* bounds the parse's work and memory per series. The Hub's agent
    publishes at most 2 labels a series (`portcullis_agent_info{version,
    runtime}`, `portcullis_agent_container_unhealthy{app,service}`) and
    the link adds `server`, so 128 is far above any real series.
  - *Pinned:* no oracle case has more than 128 labels (every case's
    outcome is Go's); `tests/vectors/accepted/agent_labels_128.json` (129
    pairs, with and without a quantile; `not_refused`: 128), replayed by
    `tests/agent.rs::agent_label_cap_128`, and the `agent_body` fuzz seeds
    (128 pass, 129 refused).
- **`agent-tls-eku-any`** (Task 16): a server leaf or intermediate whose
  only EKU is anyExtendedKeyUsage. Go's `Verify` counts it as
  serverAuth; webpki needs serverAuth, so the handshake fails. *Pinned:*
  `accepted/agent_tls_eku_any.json` (`eku_any`, `intermediate_eku_any`).
- **`agent-tls-leaf-is-ca`** (Task 16): a server leaf with
  basicConstraints cA=true. Go accepts it; webpki refuses a CA as the end
  entity. *Pinned:* `accepted/agent_tls_leaf_is_ca.json`.
- **`agent-tls-leaf-in-pool`** (Task 16 fix round 1): the CA file holds
  the server's own leaf (alone or next to the node CA). Go's `Verify`
  takes a pool member as a trust anchor, so the chain is the leaf alone
  and it passes; `x509::chain` follows Go and picks that chain first, and
  webpki never verifies a leaf as its own anchor, so the handshake fails.
  The link CA file is the node CA only. *Pinned:*
  `accepted/agent_tls_leaf_in_pool.json` (`files_ca_with_leaf`,
  `files_ca_leaf_only`).
- **`agent-tls-chain-extra`** (Task 16): the server sends a certificate
  that isn't on the verified path. Go ignores it; `x509::chain` requires
  every sent certificate on the one path (and exactly one candidate per
  issuer name, at most `MAX_INTERMEDIATES` = 4), so the handshake fails.
  *Pinned:* `accepted/agent_tls_chain_extra.json`
  (`chain_unrelated_extra`).
- **`agent-tls-algorithms`** (Task 16): P-521 keys, RSA keys under 2048
  bits and ECDSA-with-SHA-512 signatures. Go accepts them; rustls / ring
  (webpki) doesn't: a server certificate using one fails, a CA file
  holding such a root loads no config (nothing scraped). Portcullis's
  node CA and certificates are P-256. *Pinned:*
  `accepted/agent_tls_algorithms.json` (5 cases).
- **`agent-tls-kx-groups`** (Task 16): a server that accepts only P-521
  or only an ML-KEM hybrid key exchange. Go's client offers them; rustls
  with ring offers X25519, P-256 and P-384, so the handshake fails.
  *Pinned:* `accepted/agent_tls_kx_groups.json` (`params_p521`,
  `params_mlkem`).
- **`agent-tls-name-constraints`** (Task 16): a CA certificate with
  nameConstraints (also policyMappings, inhibitAnyPolicy and the other
  path-shaping 2.5.29.x extensions; policyConstraints is allowed on the
  anchor). Go applies them; Rust's strict parser refuses such a CA file
  (no config: nothing scraped), also where Go then fails the name.
  *Pinned:* `accepted/agent_tls_name_constraints.json` (4 cases: 2 Go
  ok, 2 Go fail).
- **`agent-tls-client-key`** (Task 16): an RSA (PKCS#8 or PKCS#1) or
  P-521 link client key. Go loads it; Rust refuses (Go's RSA parsing
  isn't ported, ring can't sign with P-521): no config. `wg link-csr`
  makes P-256 keys only. *Pinned:* `accepted/agent_tls_client_key.json`
  (3 cases).

Task 10 (the edge):

- **`edge-stale-ingress`** (Task 10, security review fix): a gateway
  connection whose document is replaced between the PROXY header read and
  `forward` (the two document reads) so that the listener's provider is
  re-slotted to another edge port or its gateway moved.
  - *Go:* checks the port and gateway only against the first document;
    `forward` checks the second for expiry, ranges, freshness and the
    device map only, so it admits on the old ingress and the next
    `Revalidate` closes it (`rebound`), after bytes reached Traefik.
  - *Rust:* `admit` runs `gateway_ingress` again against the document it
    was handed (after Go's own checks, so every Go reject keeps its label):
    `wrong_port` / `wrong_gateway`, a plain close (FIN) like `forward`'s
    other rejects, nothing reaches Traefik. A provider removed stays Go's
    `outside_ranges`; a change that leaves this provider's port and
    gateway alone (`replaced_reassigned`) still admits. Also, once a
    session is registered `forward` reads the document once more and runs
    `recheck` on it before the PROXY header is written to Traefik (fix
    round 1, M3: the dial and the header write are split): a change
    landing during the dial is closed (`closed{rebound}` etc., counted
    after `accepted` as before) and Traefik sees a connection that closes
    with no byte. A failed header write is still uncounted, as Go's. That
    third read is why the replay allows Go's `doc_reads` + 1 on admitted
    cases.
  - *Why:* stricter than Go (never admits what Go rejects); a provider
    moved or removed must not keep its old listener for even one
    connection.
  - *Pinned:* `tests/vectors/accepted/edge_stale_ingress.json`
    (`replaced_reslotted` → `wrong_port`, `replaced_gateway_moved` →
    `wrong_gateway`, Go's recorded outcome `admit` with each), replayed by
    `tests/edge.rs::edge_admission_vectors` (which requires every pinned
    case to be met); `stale_ingress_refused_after_header` and
    `swap_during_dial_closes_before_splice`; fuzz target `edge_inbound`'s
    `swap` byte. The other 109 cases of `edge_admission.json` match Go's
    outcome, reason, close kind, header, payload and reply exactly.
  - *Counts (fix round 2, N2):* the session is in the table while its
    header goes out, before `accepted` is counted; a close landing then
    (this recheck, or a `Revalidate` / relief running meanwhile) is kept
    by the session (`Session::close_for`) and counted only after
    `accepted` (`Session::accept`), and dropped uncounted when the header
    write fails: Go's counts in every interleaving (Go registers the
    session after the header write, so it counts nothing before
    `accepted` and nothing for a failed write). A session closed before
    its header gets none (M3) but is counted `accepted` + `closed{r}`, as
    Go's would be after its next `Revalidate`. Tests
    `tests/edge_count_order.rs` (`close_during_header_counts_after_accepted`,
    `close_during_failed_header_counts_nothing`, driven by the test-hooks
    header hook). Relief likewise (fix round 5, m2): `relieve` picks the
    heaviest user and its victims among *accepted* sessions only
    (`Session::is_accepted`), Go's table; a session still in its header
    write is neither counted toward its user nor closed
    (`relief_sees_only_accepted_sessions`; RED before: bob's two
    not-yet-accepted sessions made him the heaviest, alice's idle one
    stayed open).
- **`edge-session-buffers`** (Task 10 fix round 3, Alternative A,
  "Edge memory"): a connection that passed every Go check (the user cap
  last) when the edge's session buffer budget has no slot for it.
  - *Go:* admits it (two 32 KiB buffers more, no bound).
  - *Rust:* rejects it `busy` (Go's label, counted
    `rejected{provider,busy}`), a plain close like `forward`'s other
    rejects, before the dial: nothing reaches Traefik. Only then: with
    its provider's reserve spent (16 slots), every shared slot taken
    (2048), or under pressure (1024 shared taken) its provider at 512
    shared slots or its person at 128. At the default caps a provider
    alone is refused only past Go's own provider cap (it reaches 1040),
    and a person alone only past Go's user cap (144 > 128): this needs
    several providers' sessions together.
  - *Never:* an admitted session is never delayed, made to give a buffer
    back or closed for memory (no wait, no yield, no eviction), so every
    `pressure` close is Go's `relieve`'s. Fix round 2's
    `edge-buffer-pressure` class (closes for buffers) is gone.
  - *Pinned:* `tests/vectors/accepted/edge_session_buffers.json` (final
    review C-I1: the slots, sources and answers the tests below read),
    `tests/edge_budget.rs`
    (`a_spent_budget_refuses_busy_until_a_session_ends`,
    `a_budget_without_slots_refuses_every_session`,
    `a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full`),
    `edge::budget::tests`. Go's 111 admission cases still match
    (`edge_admission_vectors`, default budget).
- **`edge-header-pool`** (Task 10 fix round 4, I1, "Edge memory"): a
  gateway connection that passed Go's accept-stage checks (the provider
  cap's `busy`, `no_doc`, `wrong_port`, `wrong_gateway`) when the header
  readers' pool (`HEADER_POOL` 1024 permits of 4096 bytes, a reserve of
  `HEADER_RESERVE` 8 per edge provider, 648 shared) has no permit for it.
  - *Go:* allocates its 4096-byte bufio reader at once and reads the
    header within the header timeout (bounded only by the provider cap:
    4 MiB a full provider, 188 MiB with all 47 edge ports full).
  - *Rust:* the connection waits for a permit holding no reader (FIFO,
    per provider and overall, one waiter woken per freed permit), inside
    the same deadline as Go's read (it starts where Go's
    `SetReadDeadline` does, after the gateway checks; the wait and the
    read share it). No permit by the deadline: rejected `slow_header`
    (Go's label, counted `rejected{provider,slow_header}`), an RST as
    Go's `slow_header` on its TCPConn; a permit late in the deadline
    leaves less of it for the read, so a header that arrives later than
    that is `slow_header` too. Nothing reaches Traefik either way. The
    permit is held until the session has its buffer slot (or the
    connection ends), so the header's leftover is always covered.
  - *Never:* nothing waits before `accept` (Go's accept-stage `busy` is
    unchanged: a connection Go refuses `busy` is never admitted later out
    of the backlog); the built-in path (`handle`) reads no header and
    takes no permit; a connection with a permit is as Go's.
  - *How narrow:* every connection has the same timeout and the queue is
    FIFO, so every permit holder ahead of a waiter reaches its deadline
    first: a waiter is handed a permit before its own deadline unless a
    holder keeps it past that (only a holder past its header, for the
    instant to its slot) or more than 47 providers hold permits (the hard
    bound). A provider holding fewer than 8 header-stage connections is
    never made to wait (its reserve), however others flood the pool.
  - *Pinned:* `tests/vectors/accepted/edge_header_pool.json` (final
    review C-I1: the pool sizes, timeouts, stallers and counts the tests
    below read), `tests/edge_headers.rs`
    (`a_header_flood_never_passes_the_pool`,
    `a_provider_holding_nothing_gets_its_header_reserve`,
    `a_permit_wait_ends_slow_header_at_the_timeout` — through the test
    hook `Edge::set_header_hold`, which keeps a permit past its header so
    a holder outlasts a waiter —, `a_freed_permit_admits_the_waiter`),
    `edge::headers::tests` (`never_past_the_pool_and_the_reserve_holds`,
    `k_releases_wake_k_waiters_oldest_first`,
    `a_reserve_permit_stays_with_its_provider`,
    `a_wait_ends_at_the_deadline`,
    `past_47_providers_the_hard_bound_holds`). Go's 111 admission cases
    still match (`edge_admission_vectors`, default pool). REDs: against
    762e31bc the new tests don't compile (no pool, no hooks); by mutation,
    each reverted: no pool (every take admitted: the flood, reserve,
    timeout and hand-off integration tests fail), no reserve (the reserve
    integration test, the flood test and three unit tests fail), the
    newest waiter served first (`k_releases_wake_k_waiters_oldest_first`
    fails).
  - *The hard bound's refill (fix round 5, m1):* a freed reserve permit
    nobody of its own provider waits for goes back to the pool, which then
    serves the oldest waiter if it can take a permit, else the oldest
    waiter whose provider is below its reserve (a scan of the waiting
    providers, only at the hard bound), so a head whose reserve is spent
    with the shared permits gone never blocks a waiter that could take
    its own reserve (`the_hard_bound_refill_passes_a_head_that_cannot_take`;
    RED before: that waiter waited on).
- **`edge-header-stage-cap`** (Task 10 fix round 5, C1, controller
  ruling; "Edge memory"): a gateway connection that passed Go's provider
  cap (`busy`) when the header stage has no place for it. The header
  stage is every connection waiting for a header permit or holding one:
  counted from right after `take_provider` succeeds until its header
  permit goes back (or the connection ends before), as an RAII `Entry` of
  `edge::headers::HeaderStage` that moves into the permit
  (`HeaderPool::acquire_entered`). `HEADER_STAGE_CAP` 2048 places in all
  (a hard bound), a reserve of `HEADER_STAGE_RESERVE` 16 for each of the
  47 edge providers (752), taken first; the other 1296 shared, drawn on
  only once a provider's own reserve is spent (the header pool's shape and
  code: `headers::Counts`). A provider below its reserve is always
  admitted, with at most 47 providers at the stage. `Limits::header_stage`
  sets the cap (0 = the default).
  - *Go:* has no such bound: it reads the connection's header within the
    header timeout (bounded only by the provider cap: 47 × 1024 at the
    stage), and admits it when the header and document allow.
  - *Rust:* a non-waiting try right after `take_provider`, before the
    first document read and the port / gateway checks; without a place
    the connection is rejected `busy` (Go's accept-stage label, counted
    `rejected{provider,busy}`) with SO_LINGER 0 (an RST, Go's close kind
    at the accept stage), at once: nothing waits, nothing is read,
    nothing reaches Traefik, the stage's count is unchanged. Go's
    provider-cap `busy` and `relieve` are exactly as before. With the
    stage full, a connection Go would refuse later as `no_doc`,
    `wrong_port` or `wrong_gateway` is refused `busy` here (both
    refuse; only the label and its counter differ), and a stage `busy`
    can't be told apart from the provider cap's in the metrics.
  - *How narrow:* only a provider with more than 16 connections at the
    header stage while the 1296 shared places are taken (or more than 47
    providers at the stage at once: the hard bound) is refused; with the
    5 s header timeout a gateway that sends its header holds a place for
    an instant, so this needs gateways holding connections without
    headers.
  - *Pinned:* `tests/vectors/accepted/edge_header_stage_cap.json` (two
    refused cases, Go's outcome `admit`; two `not_refused` boundary cases
    admitted as Go's), replayed by
    `tests/edge_headers.rs::deny_side_header_stage_cap_pinned`;
    `tests/edge_headers.rs`
    (`a_header_stage_flood_is_refused_busy_another_provider_gets_in`,
    `the_header_stage_never_passes_its_cap`,
    `the_header_stage_count_returns_on_every_path` — refused, the read
    and the wait timed out, a header error, a header read (the place goes
    back with the permit, the session still open) —), and
    `support::edge::wait_idle` requires the stage's count and entries at
    0 after every edge test; `edge::headers::tests` (`the_default_stage`,
    `the_stage_never_passes_its_cap_and_the_reserve_holds` — at most 2048
    at every step, one provider 16 + 1296, 46 more 16 each, the 48th
    provider refused at the hard bound —,
    `the_stage_entry_rides_with_the_permit`). Go's 111 admission cases
    still match (`edge_admission_vectors`, default cap). REDs by mutation,
    each reverted (a grep shows no `MUTANT` left): no cap (every try
    admitted: `the_stage_never_passes_its_cap_and_the_reserve_holds` and
    the four integration tests above fail), no reserve (`the_default_stage`,
    that unit test and the same four integration tests fail), the place
    never given back (two unit tests and all nine `edge_headers` tests
    fail, through `wait_idle`).
- **`edge-user-cap-per-provider`** (Task 10S, security finding MEDIUM,
  controller ruling 2026-12-24): a connection that passed every Go check,
  Go's user cap included, when its user already holds this provider's
  share of that cap. Go's `MaxPerUser` (edge.go:67, `perUser`,
  `takeUser(dev.User)` at :453) counts one person's admitted connections
  across *all* providers, so a hostile or compromised gateway could open
  connections from its own ranges that the document maps to user X's
  devices on that provider, fill X's 128 and lock X out through every
  other provider (the cross-tenant class of the buffer budget's
  `(provider, person)` key).
  - *Go:* admits it (X below `MaxPerUser`, the device below
    `MaxPerClient`). Go's global per-user cap is kept exactly as Go has it
    (unchanged key, limit and order): removing or re-keying it would
    admit what Go refuses.
  - *Rust:* inside it, `edge::caps` counts X's admitted connections per
    `(provider, user)` (RAII `Held`, `Caps::take_provider_user`), taken
    right after `take_user` succeeds and dropped with it; the limit is
    `per_provider_user_cap(user, client)` = `max(user / 2, min(client,
    user))` of the effective caps (after `capOr`'s defaults): 64 at the
    defaults (128 / 32). Past it: rejected `busy`, the label and close Go
    uses for its user cap (a plain close after the header, counted
    `rejected{provider,busy}`), before the buffer slot and the dial:
    nothing reaches Traefik. Every other refusal keeps Go's order.
  - *Why that formula (controller ruling, option 2):* the share is never
    below one client address's own cap, so it never refuses before a
    single device could; with Go's `TestEdgeUserCap` (`MaxPerUser` 2, the
    default client cap) it equals the user cap and no share applies, so
    every ported Go test and vector keeps Go's exact behaviour
    (`test_edge_user_cap` is unchanged). A provider is limited only where
    the user cap leaves room for a real share.
  - *How narrow:* only a user holding more than the share through one
    provider is refused; at the defaults that is a person with more than
    64 connections through one VPN provider, against any single hostile
    provider X keeps at least 64 through the others, and with one
    provider X sees exactly Go's behaviour up to 64. The share applies
    to the built-in people path too: `handle()` goes through `forward`
    with provider "builtin", which counts as a provider like any other,
    so at the defaults a person who uses only the built-in stack gets 64
    connections where Go gives 128 (part of this deny-side class: Rust
    refuses `busy` where Go admits, nothing reaches Traefik).
  - *Residual:* under a small configured cap one provider can still take
    `min(client, user)` of a user's connections (all of it when the client
    cap equals the user cap); two or more hostile providers that each hold
    a device of X can together still take X's whole cap.
  - *Pinned:* `tests/vectors/accepted/edge_user_cap_per_provider.json`
    (two refused cases with Go's outcome `admit`, at the defaults and at
    user 8 / client 2; three `not_refused` boundary cases, Go's
    `TestEdgeUserCap` shape among them), replayed by
    `tests/edge_user_cap.rs::deny_side_user_cap_per_provider_pinned`,
    which also fails on a stale pin (a case's `sub_cap` not the edge's)
    and checks Go's outcome against Go's caps; `tests/edge_user_cap.rs`
    (`the_sub_cap_formula`, `one_provider_takes_at_most_its_share_of_a_user`
    — hs 64, hs's next refused `busy` FIN, tm still 64 more —,
    `the_global_cap_still_holds_across_providers` — hs 64 + tm 64 = 128,
    yy refused as Go; the same at user 8 / client 2 —,
    `the_provider_user_count_returns_on_every_path` — refused at the
    share, an ended session, refused for a buffer slot, a dial failure);
    `edge::caps::tests::provider_user_counts_per_pair`;
    `support::edge::wait_idle` requires the table empty after every edge
    test (a failed header write, a close during the header write and
    relief through `edge_count_order`). Go's 111 admission cases still
    match. REDs: the new tests don't compile against 76d5b44c; with the
    table but not wired into `forward`, four of the five integration tests
    fail; by mutation, each reverted (a grep shows no `MUTANT` left): no
    sub-cap (`plimit = i64::MAX`: the same four fail), keyed by user alone
    (one provider key for all: the same four fail, tm's first refused),
    a plain half (`max(user / 2, 1)`: `the_sub_cap_formula`, the pin's
    stale check and the ported `test_edge_user_cap` fail), the count never
    given back (the four, the unit test and all four `edge_count_order`
    tests fail through `wait_idle`). The fuzz target `edge_inbound`
    admits one connection per input and models no cap, so it is unchanged.

- **`process-memory-budget`** (Task M, the user's rulings on D12: the
  128 MiB limit kept, a process-wide governor; section "Memory governor
  (Task M)").
  - *Input:* any admission — an edge connection at the header stage, its
    header permit, its session; a link CONNECT; a people or link netstack
    dial or accept — while the process-wide budget has no room for its
    charge: its role's floor spent and the shared pool spent (or, for an
    edge provider under pressure, its pool share held — never below Go's
    per-provider cap), an overflow, or a
    poisoned ledger.
  - *Go:* admits it (no process-wide bound; each role only has its own
    caps) and grows; with every role saturated at once the 128 MiB limit
    OOM-kills the process, which drops every connection of every role.
  - *Rust:* refuses it as its role does at its own bound, counted in
    `wg_governor_refused_total{role}`: header stage and permit `busy`
    reset; session `busy` plain close; link CONNECT `502`
    (`rejected{path,dial}`) before the dial; netstack `DialError::Refused`
    / no listening socket refilled. Nothing reaches Traefik or the peer for a
    refused item. Each role alone still reaches every one of its own
    bounds (`not_refused`).
  - *Why:* the user's ruling — only simultaneous saturation may be
    refused, and refusing some new connections beats an OOM kill of all.
  - *Pinned:* `tests/vectors/accepted/process_memory_budget.json` (the
    governor's 20 constants; 6 refused cases with Go's outcome `admit`,
    each giving its role exactly the named costs as room: edge stage,
    permit, session, link CONNECT, link and people netstack; 6
    `not_refused`: an edge session and a netstack socket with room, the
    link alone at 3 072 streams, the people netstack alone at 40 MiB,
    the edge alone at every bound with its tenant counts, one provider at
    Go's 1 024 sessions while the link holds its floor and half the pool),
    replayed by
    `tests/governor.rs` (`deny_side_process_memory_budget_pinned`;
    `the_pin_holds_the_governor_constants` fails on a stale pin) and
    `tests/link.rs::governor_charges_each_stream_and_refuses_as_dial`.
- **`agent-scrape-memory`** (final review B-I1, controller ruling
  2026-12-24; final review 2 A-I1 / A-I2).
  - *Input:* an agent scrape while the governor has no room for its
    charge (role link): `AGENT_HANDSHAKE_CHARGE` (256 KiB, the TLS state)
    before the dial, `MAX_AGENT_BODY` (4 MiB) once the handshake is done,
    then `AGENT_PARSE_BOUND` (48 MiB, `tests/agent_alloc.rs`'s measured
    `BOUND`) before the parse; the merge's headroom before the agents'
    families are merged and their hand-off after it; two workers that
    complete the handshake and then stall.
  - *Go:* scrapes every ready peer at once, each body up to 4 MiB plus a
    parse of up to ~32-48 MiB, all uncharged; two Prometheus jobs gather
    at once; the merged families and the encoded `/metrics` text are
    uncharged too.
  - *Rust:* one gather in flight (a concurrent `/metrics` waits for it and
    gets its families: no observable change). Every scrape starts at once
    and the whole gather has one deadline, `AGENT_TIMEOUT` (5 s) from its
    start, as Go's `Client.Timeout` on scrapes started together: a gather
    never takes longer than that plus the merge, whatever the hanging or
    powered-off workers (A-I2, parked P-FR5: with places taken before the
    timeout started, three hanging workers held wg's `/metrics` past
    Prometheus' 10 s scrape timeout). Dials and handshakes hold only their
    TLS charge and run in parallel as Go's; a scrape takes a place (at
    most 2 reading a body, `MAX_AGENT_SCRAPES`) once its handshake is
    done, one parse at a time. A scrape still waiting at the deadline (for
    its dial, its handshake, a place or the parse) fails: scrape_ok 0. So
    two workers that complete the handshake and then never answer hold
    both places until the deadline, and the other agents of that gather
    get scrape_ok 0 (fail closed; Go would read them). A refused charge
    fails that agent's scrape for this gather:
    `wg_link_agent_scrape_ok{server} 0` (the TLS charge refused: no dial;
    the body's: no body read). After the parse the charge shrinks to the
    parsed families' estimated size (`families_bytes`: capacities, each
    allocation as glibc's allocator holds it, at least 32 bytes). Before
    the merge its headroom (each series' `server` pair, the lists'
    appends, the dry run's scratch) is charged; after it every charge is
    set to the merged families' size plus the hand-off (re-review I1:
    from the body's exact length, never an estimate from the bodies):
    `Gatherers`' merged copy; the body, whose length `len` is the longest
    any negotiable format and escaping makes of these families
    (`expose::encoded_lens`, a dry run counting `encode`'s very writes,
    no body built), and its gzip copy (`gzip::bound(len)` + the
    compressor's 512 KiB) and write sizes; one metric's message at a
    time, and a family's escaped copy only when an escaping changes it.
    So that this is what `/metrics` really holds, `prom::handler` now
    reserves its body at the negotiated format's exact length
    (`expose::encoded_len`) and its write sizes at
    `expose::writes_bound`, gzip reserves its output at `gzip::bound`
    (no Vec grows by doubling), `encode` works on the family itself
    unless an escaping changes it, and both protobuf forms stream into
    the body (never a family's whole message apart; same bytes, same
    writes). That is about 2 × the longest encoded body (prototext,
    up to ~6 × the text for short labels) plus the families and
    `Gatherers`' slots: measured on the macOS workstation
    (`max_legal_body_scraped_with_an_idle_pool`), the families with
    their hand-off held 36.0 MB for 20 000 series of ~200 bytes, 19.5
    MB for 2000 families with ~2 KiB of HELP and 37.7 MB for 20 000
    series of six short labels, of the link's 70.4 MiB (the
    first fix's 16 × estimate refused the first two; its 5 × bound with
    doubling Vecs held 70.5 MB for the first). The charges travel with the families
    in `Gathered::hold` through `Gatherers` until `prom::handler` has
    encoded the body (A-I1: they were given back at the merge). A
    `/metrics` that joined the gather in flight takes the shared families
    as their last holder, else its copy is charged first (refused: every
    agent's scrape_ok 0). A refused merge or hand-off charge fails only
    the agents that don't fit (re-review I1 (b)): the largest agent (its
    families' charge, then its body's length) is dropped, its series
    removed and its charge given back, its scrape_ok 0, and the charge is
    tried again with the others; nothing left to drop: every agent's
    scrape_ok 0 (the `scrape_ok` family alone, uncharged). Effective
    threshold: with the pool idle, a single agent's body up to
    `MAX_AGENT_BODY` within every cap (20 000 series of ~200 bytes, or
    2000 families with ~2 KiB of HELP) is scraped and served; an agent
    fails at the merge only when the link role can't take its families
    and their hand-off beside what the other roles hold (a busy pool).
    The TLS charge is an upper estimate, not a measurement (re-review M1:
    the allocator peak needs Linux, not measurable on the macOS
    workstation): rustls' deframer joining a 64 KiB handshake message (a
    doubling Vec, up to 192 KiB while it moves), its owned copy of the
    server's chain (64 KiB), its 16 KiB plaintext limit, `TlsStream`'s
    18 KiB record buffer and the reader: 256 KiB, twice the 128 KiB
    before, so a rogue worker's largest Certificate message stays
    charged. The scrape's charges travel
    in the parse's blocking task, so they come back when it ends on every
    path (success, error, timeout, a panic in the parser); the parse
    place is given back only after the charge is down to the families
    (round 2: it was given back first, so the next agent's 48 MiB parse
    bound was often refused beside the last one's: with three good
    agents the second and third got scrape_ok 0;
    `parses_one_after_another_all_fit`). Residual: the
    encoded body itself, once the handler has returned it, is written to
    Prometheus uncharged (it is at most the text the charge covered).
  - *Why:* fail closed on memory under the 128 MiB limit. Ruling on the
    split charge (the fixer's, within B-I1): two whole charges (2 × 52.25
    MiB) never fit the link floor + pool (8 + 62.375 MiB), so charging the
    whole 52 MiB before each scrape would refuse every second agent of a
    gather; the TLS charge first, the body's and the parse's after, one
    parse at a time, keeps every byte charged before it is used and lets
    two scrapes (56.5 MiB) run.
  - *Pinned:* `tests/vectors/accepted/agent_scrape_memory.json` (5
    refused cases: the TLS charge refused, no dial; the body charge
    refused after the handshake; the parse charge refused after the body;
    the merge's hand-off refused under a busy pool (the test hook
    `gather::set_merge_pressure` leaves 64 KiB free during the merge);
    two workers stalling after the handshake while the good agent's dial
    starts 300 ms late: every agent 0 at the deadline, the governor
    refusing nothing; `not_refused`: two TLS states, two bodies and one
    parse fit; a legal 4 MiB body of 20 000 series or of 2000 HELP texts
    with the production link floor and pool idle), replayed by
    `tests/agent.rs::deny_side_agent_scrape_memory_pinned`;
    `max_legal_body_scraped_with_an_idle_pool` (both 4 MiB shapes with
    `Governor::new()`: scrape_ok 1, and `/metrics` in prototext gzipped
    with nothing refused), `merge_refusal_fails_only_the_largest` (4 MiB
    free during the merge: the 2 MiB agent 0 and its series gone, the two
    small ones 1; all 1 without the pressure); `expose`'s unit tests
    `encoded_lens_bound_encode` (the dry run against `encode` for every
    format and escaping: never less, exact for text and prototext) and
    `protobuf_streamed_as_built`;
    `scrape_charges_held_and_refunded_on_every_path` (hanging dials hold
    only their TLS charge and end at the deadline; three agents hanging
    after the handshake hold at most 2 × (TLS + body) + TLS and end at the
    same deadline; 0 after a success, a failed handshake, a parser panic
    through the test hook `gather::set_parse_panic`, timeouts),
    `hanging_workers_never_stall_the_gather` (five workers whose dials
    never complete and one good one: the gather ends within
    `AGENT_TIMEOUT` + 0.8 s, the good one scrape_ok 1),
    `agent_charge_held_until_encoded` (the link role's use stays > 0
    through `Gatherers` and the encoding, 0 once the `Gathered` is
    dropped and after `prom::handler`), `joined_gathers_hold_their_own_charge`
    and `concurrent_gathers_share_one_flight`.
- **`agent-label-pairs`** (final review 2 A-M1).
  - *Input:* an agent body whose series hold more than 131 072 label
    pairs together (counted when a series is new; `quantile` / `le`
    aren't pairs, and a summary / histogram line reusing a series adds
    none).
  - *Go:* no cap.
  - *Rust:* `MAX_AGENT_LABEL_PAIRS` = 131 072; the parse stops at the
    series past it with `expfmt::TOO_MANY_LABEL_PAIRS` and the agent's
    scrape is refused.
  - *Why:* without it the densest bodies within the other caps (19 000
    series × 30 short labels, 4 700 × 128) fit 4 MiB and keep about 50-70
    MiB of parsed families, past `AGENT_PARSE_BOUND` (48 MiB), so the
    parse charge would under-cover them. The Hub's agent puts at most 2
    labels on a series, so its 20 000 series hold at most 40 000.
  - *Pinned:* `tests/vectors/accepted/agent_label_pairs.json` (1 025 ×
    128 and 4 370 × 30 refused; `not_refused`: 1 024 × 128 and 4 369 ×
    30), replayed by `tests/agent.rs::agent_label_pair_cap`;
    `tests/agent_alloc.rs` measures the densest bodies (both refused
    shapes up to the refusal, and the densest within every cap: 1 024 ×
    128, 4 369 × 30, 20 000 × 6) under the bound and checks their
    `families_bytes` under it on every platform.
- **`resolver-inflight-cap`** (final review B-I2, controller ruling
  2026-12-24).
  - *Input:* a UDP query to the people resolver while 256 queries are in
    flight (`UDP_INFLIGHT`), or 32 from its source address
    (`UDP_INFLIGHT_PER_SOURCE`, by IP); and an upstream UDP answer over
    4096 bytes (`UDP_READ_CAP`).
  - *Go:* a goroutine per datagram without bound, each holding a host UDP
    socket and a read buffer of the client's EDNS size (up to 65535) for
    the upstream's timeout (6-10 s); the upstream's UDP answer is read
    whole.
  - *Rust:* past either cap the datagram is dropped unread (no answer, a
    lost packet to the client); the place (`InflightPermit`) comes back
    when the query's task ends on any path. The upstream read buffer is
    at most 4096 bytes (+1 to see a longer one): a longer UDP answer is
    asked again of the same upstream over TCP, the existing truncation
    retry (`client::UDP_OVER_CAP`); the answer is the same when the
    upstream speaks TCP, SERVFAIL where it doesn't (Go answers from the
    UDP read): the same class. An upstream UDP datagram over 4096 bytes
    ends the UDP wait before the id match (`src/resolver/client.rs`
    172-174), so even a reply with another id starts the TCP retry,
    where Go would keep waiting for the matching id: only the retry or
    the deny side.
  - *Why:* bounds the resolver's memory, sockets and tasks per client
    and in all.
  - *Pinned:* `tests/vectors/accepted/resolver_inflight_cap.json` (2
    refused cases: one source past 32, every source past 256;
    `not_refused`: a second source while the first is capped, one source
    at 32), replayed by
    `tests/resolver.rs::deny_side_resolver_inflight_cap_pinned`;
    `inflight_places_back_on_every_path` (answer, upstream error, upstream
    timeout, a panicking handler) and
    `upstream_udp_answer_over_4096_retried_over_tcp`.
- **`people-per-source-cap`** (security review 2026-12-24, approved by
  main).
  - *Input:* a SYN to an open port of the people netstack from a tunnel
    source address that already holds 256 accepted TCP sockets
    (`netstack::ESTABLISHED_PER_SOURCE`) counted with its half-open
    ones: every socket past its SYN from that IPv4 address, all its
    ports together (established, in a listener's accept queue, accepted,
    closing or orphaned) until the socket is freed.
  - *Go:* no per-source bound (gVisor under wireguard-go): only the
    stack's total, so one device can hold every people socket (about
    1280 within the 40 MiB buffer budget) and starve the others; the SYN
    gets its SYN-ACK.
  - *Rust:* the SYN is answered at once with an RST+ACK (sequence 0,
    acknowledging the SYN, as a closed port's: the client's connect
    fails "connection refused", never a timeout), counted in
    `wg_netstack_refused_total{reason="per_source"}` (Rust-only, absent
    until a refusal; in run.py's and `tests/diff_fixed.rs`'s
    `RUST_ONLY_FAMILIES`). The half-open sockets count too, so no
    completed handshake passes the cap; a retransmitted SYN of a
    connection a socket already holds is dropped as before, never reset.
    A socket is counted when it leaves the listening pool past its
    handshake (`Inner::count_accepted`) and given back exactly once when
    it is freed (`Inner::remove_tcp`, the one place a TCP socket goes).
    The link role has no such cap (`NetConfig::per_source` None). The
    two maps behind it are bounded by the socket cap (an entry per live
    socket) and ride in `NETSTACK_SOCKET_COST`'s margin, like the
    wakers' entries.
  - *Why:* one device can't starve the other devices of the people
    netstack's sockets (Go has no such guard).
  - *Cost if wrong:* a device that legitimately holds more than 256
    concurrent connections to the people server (all its ports
    together) gets its next ones refused until some close.
  - *Pinned:* `tests/vectors/accepted/people_per_source_cap.json` (1
    refused case: one source past 256; `not_refused`: one source at
    256, a second source while the first is capped, one freed socket
    admitting exactly one more, the link role uncapped), replayed by
    `tests/netstack.rs::deny_side_people_per_source_cap_pinned` (the
    RST's form and the counter too);
    `per_source_cap_refuses_a_tunnel_dial_at_once` (through a real
    tunnel: the 257th dial `DialError::Refused` in under 1 s, another
    device admitted meanwhile, a closed connection admitting exactly one
    more). The saturation run (`tests/saturation.rs`) spreads its people
    load over 8 client devices (at most 188 each) so that none reaches
    the cap, and checks the people server after the release from a ninth
    device that carried no load (the loaded devices' closing sockets
    count until freed).
- **`people-redirect-target`** (fuzz finding, CI run 52174520776
  `wg-fuzz` `people_http`; ruling by main 2026-12-27).
  - *Input:* a request to the people role's :80 with a valid Host whose
    target's RequestURI doesn't start with exactly one `/`: an opaque
    absolute-form target (`http:a@b`, `mailto:a@b`, `http:opaque`,
    `http:.evil.example/`), the asterisk form `*` outside `OPTIONS`, or
    a path starting with `//` (`//evil.example/`, `///x`).
  - *Go:* `RedirectHandler` answered 308 to `"https://" + host +
    r.URL.RequestURI()`, so the target's bytes joined the Location's
    authority: `https://app.example.orga@b` (userinfo: an open redirect
    to `b`), `https://app.example.orgopaque` / `https://app.example.org*`
    (an extended host name; `http:.evil.example/` gives
    `https://<host>.evil.example/`), or made a `//` path
    (`https://app.example.org//evil.example/`). The fuzz crash was
    `GET http:@@@…//a…/abs?q` with `Host: x` →
    `https://x@@@…`.
  - *Rust:* `redirect_answer` refuses it with the handler's own 400 `no
    host\n` (text/plain, nosniff, the connection kept open: Go's answer
    to an empty Host) unless the RequestURI starts with `/` followed by
    the end, `?` or a byte other than `/` (`origin_path`). Targets Go's
    server refuses itself (`p`, `?x`, `@evil.example/x`, `\\evil`, an
    empty target) keep Go's server 400; absolute-form targets with their
    own authority (`target_abs*`: the URL's host replaces Host, as the
    client could set Host itself) stay as recorded.
  - *Why:* every redirect wg emits is `https://<validated host>` and a
    path that starts with exactly one `/`, never an authority holding
    request-target bytes or a scheme-relative-shaped path. Browsers
    never send such targets to an origin server, so no browser request
    changes.
  - *Pinned:* `tests/vectors/accepted/people_redirect_target.json`, 6
    cases of `people_redirect.json` (`target_star`,
    `target_double_slash`, `target_triple_slash`, `target_opaque`,
    `target_opaque_at`, `target_mailto`; the vector file is unchanged),
    replayed by `tests/people.rs::redirect_vectors` (each pinned case
    gives exactly the pinned Rust answer, Go's answer as pinned, every
    other case Go's); `redirect_target_is_origin_safe` (the shapes above,
    `http://other.example/x` and `/x?q`); the crash input in
    `fuzz/regressions/people_http/`, and the fuzz check now requires the
    Location's authority to be a host the client sent (port dropped)
    followed by the end, `?` or a path not starting with `//`.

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
listed here. Each delivers or answers no more than Go.

- **`outbound-no-endpoint`** (Task 8). A packet from the netstack to a
  peer that has no endpoint yet (a server peer before its first
  handshake). *Go:* stages it (≤ `QueueStagedSize` = 128,
  queueconstants_default.go:13), builds an initiation that can't be sent
  ("no known endpoint for peer", peer.go:128; logged by send.go:135), and
  sends the staged packets once the peer has handshaken in
  (receive.go:461). *Rust:* drops the packet and builds no initiation
  (W5); the netstack's own retransmission covers TCP. Less delivered,
  nothing opened; the wire is the same until the peer's first handshake.
  `no_initiation_without_endpoint`.
- **`handshake-under-load`** (Task 8, rewritten in fix round 1 as a
  stricter port, controller ruling: deny-side allowed). What is the same
  as Go: the signal is device-wide (no source address in it) and holds for
  `UnderLoadAfterTime` (1 s) after it was last detected (device.go:217-227);
  under load an initiation / response without a valid mac2 gets a cookie
  reply and nothing else (receive.go:325-330), one with a valid mac2 then
  needs a token of its source address's ratelimiter.go bucket (20/s, burst
  5, the 1 s collector; receive.go:333-337), ported exactly
  (`ratelimit::Ratelimiter`, `test_ratelimiter`); cookie replies are never
  mac2-checked; the order (mac1, then load → mac2 → bucket, then the flood
  check) is Go's. Every remaining difference:
  1. *Threshold.* Go: the handshake queue holds ≥ `QueueHandshakeSize / 8`
     = 128 waiting messages (a depth: it depends on how fast its handshake
     workers drain it, one per CPU). Rust has no queue (each datagram is
     handled as it arrives), so the same 128 is a rate: 128 handshake-typed
     messages within a fixed one-second window (`UNDER_LOAD_MESSAGES`).
     What the fixed window guarantees: the window starts at the first
     message after the previous one ended, and the device is under load
     from the 128th message counted in one window (and for 1 s after).
     So a sustained rate of 128 or more per second always trips it within
     its first window; a burst that straddles a window's end can carry up
     to 2 × 127 = 254 messages within one second without tripping (127 at
     the end of one window, 127 at the start of the next). It is not "at
     least as early" as Go in every case: Go trips on queue depth (128
     waiting), which on a fast host means more than 128 per second and on
     a slow host fewer; either may trip first. Both then refuse only by
     asking for a cookie, which a real peer answers at once.
  2. *What counts.* As in Go's queue: every datagram of type 1 / 2 / 3 with
     its exact size, before mac1 (Go enqueues before `CheckMAC1`). Go's
     full queue also drops (receive.go:211-220, `default:`); Rust drops
     nothing for fullness (no queue).
  3. *The cookie.* gotatun's: a random secret per limiter (the `strict`
     one), the cookie keyed on the source IP and port and a time counter
     that changes every 128 s from the device's start (`COOKIE_REFRESH`);
     Go's secret is replaced lazily when older than 120 s
     (`CookieRefreshTime`, cookie.go:90, :126). A cookie made just before
     gotatun's counter changes is refused once (the peer gets a new cookie
     reply): a deny, never an accept Go refuses. The wire format of the
     reply (XChaCha20-Poly1305, mac1 as AD) is the protocol's.
  4. *Bucket key.* The source `IpAddr` (an IPv6 address whole; our udp6
     socket is V6ONLY, so no v4-mapped form appears); Go's is
     `netip.Addr` of the endpoint, the same.
  5. *Collector cadence.* Go runs it every second while the table is
     non-empty; Rust every `CLEANUP_EVERY` (1 s) from the 250 ms timer
     loop. Same rule (`now - last > 1 s` removed); an entry idle that long
     has refilled to the full burst anyway, so its removal changes no
     answer.
  6. *Bounds (M6).* Both gotatun limiters keep a per-source-IP count of
     mac1-valid handshake messages (`normal` too: its limit `u64::MAX`
     never asks for a cookie but still counts); each map holds at most the
     addresses that sent a mac1-valid initiation / response in the current
     second and is emptied by `try_reset_count` once a second (from the
     timer loop). mac1 needs only our public key, so spoofed sources can
     fill it within a second, bounded by the datagrams that arrive in that
     second (Go's ratelimiter table has the same exposure, bounded the same
     way, under load only). Our bucket holds only addresses that sent a
     valid mac2 under load (they received our cookie, so they own the
     address and port), removed after 1 s idle.
  `under_load_requires_cookie`, `under_load_bucket_caps_a_source`,
  `handshake_load_device_wide`; the replay's load case (Task 20) checks no
  crash and cookie replies.
- **`no-sticky-source`** (Task 8). wireguard-go sets IP_PKTINFO /
  IPV6_RECVPKTINFO (controlfns_linux.go) and answers from the address a
  packet came to; Rust's replies leave by the routing table. The same on a
  single-address container interface (compose, the chart).
- **`device-log-lines`** (Task 8). wireguard-go's own logger
  (`device.NewLogger(LogLevelError, "wireguard: ")`, tunnel.go:100) writes
  `wireguard: ERROR: …` lines (e.g. send.go:135 "Failed to send handshake
  initiation: no known endpoint for peer", device.go:173 "Unable to update
  bind"). They aren't `wg:` lines (D14 is about those) and carry no
  secret; the Rust device writes no log line.
- **`queue-sizes`** (Task 8, corrected in fix round 1). The device ↔
  netstack queues are bounded tokio channels of 1024 packets each way.
  `Packets::rx` (decrypted, toward the netstack): the device puts with
  `try_send`, so a full queue drops the packet (as a full TUN queue
  does). It is full by bytes too (final review A-I1, fail closed on
  memory): at most `1024 × (MTU + 64)` bytes of queued packets, i.e.
  1,376,256 bytes on the people stack (MTU 1280) and 1,478,656 on the link
  (MTU 1380); a packet that would pass it drops the same way, and the
  bytes come back when the netstack takes the packet (`InboundRx`; test
  `tunnel.rs::inbound_queue_bounded_by_bytes`). Go's channel is bounded by
  count only, so an authenticated peer could queue ~64 MiB of ~64 KiB
  packets there; the byte bound is this class's "full queue".
  `Packets::tx` (toward the device): a bounded channel, so the
  device never drops there itself; the sender chooses: `send().await`
  waits for room (backpressure), `try_send` returns `Full`. **Contract
  for Task 9:** the netstack's output must never block its own poll loop
  on the device: send with `try_send` and treat `Full` as a dropped packet
  (TCP retransmits), as wireguard-go's full per-peer staged / outbound
  queues drop; awaiting is allowed only from a task that can stall
  without holding the netstack. wireguard-go's per-peer queues and its TUN
  batch sizes differ. Drops only.
- **`bind-port-eafnosupport`** (Task 8, M4). When IPv6's socket fails with
  EAFNOSUPPORT, Go's `Open` returns the port of the last `listenNet`
  call, 0 (bind_std.go:125/:135 `listenNet` returns 0 with its error,
:165 the failed IPv6 call, :198 the return), which
  `BindUpdate` stores as the device's port (device.go:490), while
  `bind_pair_with` returns the IPv4 socket's bound port. Unobservable: the
  sockets are the same, Go would use the stored port only on a later
  `BindUpdate` (a `listen_port=` line or a down/up; `SyncPeers` writes
  peer lines only and nothing downs a stack), and tunnel.go's three
  `IpcGet` readers (:181, :247, :266) read peer lines only.
- **Reachability surface** (Task 9, W6). `reachability_surface.json`
  holds Go's answer to every probe; `tests/netstack.rs::surface_matches_go_*`
  replays them against the Rust stack. Every TCP and UDP port 1–65535,
  every IP protocol and every ICMP type answer exactly as Go (SYN-ACK
  with MSS = MTU − 40 on the people ports 53 / 80 / 443, RST+ACK on every
  other port, ICMP 3/3 on every closed UDP port, 3/2 on every protocol
  but IGMP and 58, an echo reply to type 8 only). Rust answers fewer in
  the named probes below (each in the test's `FEWER` list, which fails
  when an entry goes stale); none opens anything:
  - **`reachability-own-address-only`**: an echo request to
    255.255.255.255 or 224.0.0.1. *Go:* answers from its address (gVisor
    accepts the limited broadcast and all-systems group, ipv4/icmp.go:374-394).
    *Rust:* only packets to the stack's own address reach the interface
    (`iface::admit`). `echo_broadcast`, `echo_all_systems`.
  - **`reachability-port-zero`**: a SYN or datagram to port 0, a SYN from
    port 0. *Go:* RST+ACK / ICMP 3/3 / (people 443) a SYN-ACK. *Rust:*
    smoltcp drops them as unaddressable. `syn_port0`, `udp_port0`,
    `syn_from_port0_443`.
  - **`reachability-syn-fin`**: SYN+FIN. *Go:* treated as a SYN (SYN-ACK
    on an open port, RST+ACK on a closed one). *Rust:* smoltcp rejects
    the flag combination. `tcp_synfin_443`, `tcp_synfin_9`.
  - **`reachability-no-ack-segment`**: a segment with none of SYN, ACK,
    RST (FIN alone, no flag, FIN+PSH+URG). *Go:* RST+ACK on a closed port
    (RFC 793), silent on a listening one. *Rust:* dropped before the
    interface, because smoltcp's reset to it lacks the ACK flag (a
    different answer, not allowed). `tcp_fin_9`, `tcp_null_9`,
    `tcp_xmas_9`, and on link (no listener) the same to 443.
  - **`reachability-split-tcp-header`** (deny side, fix round 1, RFC
    1858): a TCP first fragment too short to hold the flags (fewer than
    14 TCP bytes) and a TCP fragment at offset 1 (byte 8, which smoltcp's
    reassembly would let overwrite the flags) are dropped before the
    interface, so the no-ACK filter and the SYN admission (duplicate
    4-tuple, half-open limits) always read the header that is
    reassembled. *Go:* reassembles the tiny first fragment (SYN-ACK on
    443, RST+ACK on 9) and refuses the overlapping fragment itself
    (silent, as Rust). `syn_tiny_first_fragment_443`,
    `fin_tiny_first_fragment_9` (Rust silent); `syn_overlap_flags_443`,
    `fin_overlap_flags_9` (both silent); `tcp_split_header_fragments_dropped`.
  - **`reachability-tcp-fragments`** (deny side, fix round 2 R3, stricter
    than ruled): every fragmented TCP segment (protocol 6 with MF or an
    offset) is dropped before the interface (`iface::tcp_fragment`), a
    first fragment holding the whole header included, so the no-ACK
    filter and the SYN admission never depend on reassembly, and a
    dropped SYN's other fragments can't hold the source's one reassembly
    (below). *Go:* reassembles them (`syn_fragments_443`: SYN-ACK on
    people, RST+ACK on link; `syn_fragments_9`: RST+ACK). *Rust:* silent
    (`syn_fragments_443`, `syn_fragments_9`, and the two tiny first
    fragments above); `tcp_split_header_fragments_dropped`. No TCP stack
    fragments its own segments (MSS = MTU − 40), so only a forged or
    misrouted segment is lost.
  - **`reachability-reassembly-per-source`** (deny side, fix round 2 R1):
    smoltcp has four reassembly slots for the whole stack
    (`reassembly-buffer-count-4`), so `netstack::reasm` tracks every
    incomplete datagram (source, protocol, IP id) the way smoltcp does and
    drops a fragment that would start a second incomplete datagram for its
    source, or a fifth for the stack; a datagram is forgotten when
    complete or after the reassembly timeout, set to 4 s on the interface
    (`REASSEMBLY_TIMEOUT`, `set_reassembly_timeout`; smoltcp's default is
    60 s, gVisor's 30 s). A fragment smoltcp would refuse (bad header or
    checksum, non-unicast source) is dropped here first. *Go:* no
    per-source limit (gVisor's reassembler holds up to 4 MiB of fragments
    from anyone, 30 s). *Rust:* one incomplete datagram per source and
    four in all, for 4 s at most, so one peer flooding first fragments
    with new ids can't keep another's fragmented datagram from being
    reassembled (`reassembly_flood_one_per_source`,
    `reassembly_not_held_by_one_peer`). Since fix round 4 (G1) a fragment
    refused by these limits poisons its key (below), as does a slot that
    times out incomplete. The consequence, stated plainly: a source that
    lost a fragment of one datagram, or sent an invalid fragment sequence
    (below), gets no other fragmented datagram through for up to 4 s, and
    that datagram's IP id stays refused for 30 s after its last fragment;
    a source with 16 such keys at once (or one needing a tombstone while
    the table is full) gets no new fragmented datagram through until
    30 s after its last refused fragment, its open one going on; no other
    source is affected (G5); unfragmented packets are unaffected. The surface
    test waits out the 4 s gap before each fragment probe that follows a
    silent one, so every fragment probe is compared with Go
    (`echo_fragment_duplicated` is answered as Go again).
  - **Fragment validity** (fix round 3 F1; before it Rust reassembled
    what gVisor drops, the Critical class). smoltcp reassembles anything
    that fills a datagram, an overlapping fragment overwriting what it
    covers. `netstack::reasm` now runs every fragment through a port of
    gVisor's reassembler (gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c,
    pkg/tcpip/network) and passes smoltcp only what gVisor takes into an
    empty hole. Wherever Rust refuses a fragment gVisor would keep, the
    key is *poisoned* (fix round 4 G1; see "Poisoned keys" below), never
    the fragment dropped alone, because gVisor still holding it can
    release later where Rust would complete:
    - a fragment without payload (ipv4/ipv4.go:1235-1241) or past
      `header.IPv4MaximumPayloadSize`, offset + size > 65536
      (ipv4.go:1255-1259; the constant is 65536 in the pinned gVisor,
      header/ipv4.go:136, not 65535 − 20 = 65515 as the round 3 finding
      assumed): dropped alone, as gVisor drops it before any reassembler
      state. **Rust's bound is 65515** all the same, whatever the
      fragments' IHL (`reasm::MAX_PAYLOAD`, stricter): a fragment ending
      in 65516–65536, which gVisor keeps, poisons its key (G1 a; before
      round 4 it was dropped alone, and gVisor's then non-final hole let
      Rust complete what gVisor releases: `*_fragment_past_bound`). A
      reassembled payload of
      65516 or more made *smoltcp panic* building its answer
      (wire/ipv4.rs:594, `header_len as u16 + payload_len as u16`
      overflows; `overflow-checks` is on in release too) — the port
      unreachable error of a UDP datagram to a closed port, the protocol
      unreachable error, the echo reply — which killed the netstack task
      (every later packet unanswered). That was a remote crash of the
      Rust netstack before round 3 (it had no payload bound at all); now
      no fragment ending past 65515 reaches smoltcp
      (`reassembly_past_65515_never_panics`, RED with 65536: the panic).
      So `udp_fragment_near_max_9` (65520 bytes) is silent where Go
      answers ICMP 3/3: FEWER, deny side. Go itself crashes on the echo
      case (see "Go-side notes"). The vector probes ICMP only past 65536
      (`echo_fragment_over_max`) and UDP also at 65520;
    - a non-final fragment whose size isn't a multiple of 8
      (internal/fragmentation/fragmentation.go:172-175): dropped before
      any reassembler, as gVisor;
    - a fragment that only partly fits a hole (reassembler.go:93-96,
      `ErrFragmentOverlap`), a last fragment conflicting with the known
      end or inside a non-final hole (:97-102, `ErrFragmentConflict`), or
      one beyond the end (:157-160): gVisor releases the whole reassembly
      (fragmentation.go:201-208). smoltcp still holds the earlier
      fragments, so Rust *poisons* the key instead. Stricter than Go,
      which would start a new reassembly for a later fragment of that id:
      Go answers `*_final_conflict` only because its probe is sent twice
      (the oracle's one retry of a silent probe), the first fragment left
      from the first attempt completing with the second attempt's last
      fragment; Rust's poisoned key drops the retry (FEWER, both roles);
    - a fragment inside a filled hole, an exact or contained duplicate
      (reassembler.go:106-110): ignored, the first copy wins, as gVisor
      (smoltcp would keep the last);
    - a fragment that would make a fourth separate data range: the key
      is poisoned (`MAX_RANGES` = 3, deliberately one below smoltcp's
      `ASSEMBLER_MAX_SEGMENT_COUNT` = 4, past which smoltcp silently loses
      a range; stricter than Go, which has no range limit; G1 b, before
      round 4 dropped alone: `*_fragment_fourth_range`).
    Probes (both roles, ICMP echo and UDP to the closed port 9):
    `*_overlap`, `*_odd_size`, `*_over_max`, `*_duplicate_differs`,
    `*_contained_differs`, `*_final_conflict`, `udp_fragment_near_max_9`,
    and round 4's `*_past_bound`, `*_fourth_range`, `*_options_overlap`,
    `fragment_source_limit`, `udp_fragment_timed_out_9`;
    `fragment_validity_follows_gvisor`,
    `reassembly_past_65515_never_panics` (UDP, echo and protocol 99 at
    65515 / 65516 / 65536, each on a fresh stack, which must still
    answer an echo afterwards),
    `reasm::tests::holes_follow_gvisor`.
  - **Poisoned keys** (fix round 4 G1, deny side; before it Rust dropped
    such fragments alone, the Critical class: deterministic single-peer
    sequences that gVisor releases but Rust completed). A poisoned key
    (source, protocol, IP id) has every fragment dropped until 30 s
    (gVisor's `ReassembleTimeout`, ipv4.go:48) after the last fragment of
    it that was refused; each refused fragment renews it (gVisor would
    start a new reassembler with it). A key is poisoned when gVisor
    releases its reassembly (overlap, conflict, beyond the end), and
    whenever Rust refuses a fragment gVisor keeps: an end in 65516–65536
    (G1 a), a fourth range (G1 b), the per-source or slot limit (G1 c), a
    fragment with IP options (`reachability-ip-options`, G2:
    `iface::ip_options_to` + `Reassembly::refuse`); and a slot that times
    out incomplete under Rust's 4 s becomes a tombstone until 30 s after
    its end (G1 d: gVisor keeps it 30 s). Poisoned keys without a slot
    are tombstones, bounded **per peer** (fix round 4 G5):
    - *The source is the peer.* The device hands the netstack a decrypted
      packet only when its source is the sending peer's one allowed `/32`
      (`routing::route_inbound`, receive.go:466-499), and `peers::validate`
      refuses two peers with one address, so a peer can't vary its source
      and per source = per WireGuard peer; nothing needs threading
      through.
    - *Bounds.* `TOMBS_PER_SOURCE` 16 tombstones per source,
      `TOMBS_TOTAL` 256 in all, `BLOCKED_SOURCES` 1024 exact blocks (the
      link role has at most `linkdoc::MAX_PEERS`, 250), then
      `BLOCK_BUCKETS` 1024 hashed blocks; timeouts: poison and blocks 30 s
      after their last refused fragment (`POISON_TTL_US`), slots 4 s
      (`REASSEMBLY_TIMEOUT`), an expired slot a tombstone until 30 s after
      its end.
    - *Overflow blocks only its own source.* A key that can't get a
      tombstone (its source has 16, or the table is full) blocks its own
      source: the source's tombstones fold into the block, whose deadline
      is the latest of them, so a flooding peer holds at most 16
      tombstones and then one block, never the table. A blocked source
      has every fragment of a new key dropped, each renewing its block
      (needed: gVisor would hold each); its open, unpoisoned slot goes on
      (smoltcp and gVisor hold the same fragments for it). There is no
      all-sources state: when the table is full (16 peers each holding
      16), only the next source to need a tombstone is blocked, other
      sources' fragments and tracked keys are kept and renew nothing, and
      the table empties 30 s after its owners' last refusals. Before G5 a
      full table dropped every fragment from anyone and any fragment
      renewed it (an all-peer denial a few peers could hold).
    - *Never full.* Past 1024 blocked sources at once (four times the
      link role's peer limit; the people role's devices are bounded by
      the directory, not here) a block lands in one of 1024 buckets by a per-stack keyed hash
      (std `RandomState`) of the source: an innocent source in the same
      bucket is refused new keys too (deny side); a peer can't choose its
      source nor learn the key to aim at another.
    - All of it is deny side and never forgets a poisoned key early, so
      Rust still never completes a datagram gVisor releases. Memory: 256
      tombstones and 1024 blocks as B-tree entries plus 8 KiB of buckets,
      under 48 KiB per stack, next to the four slots' 256 KiB below and the
      D12 budgets (people 40 MiB, link 48 MiB): the 128 MiB ruling is
      unaffected.

    Tests: `fragment_past_bound_poisons_key`,
    `fourth_range_poisons_key`, `source_limit_poisons_key`,
    `timed_out_key_is_tombstoned`, `fragment_with_ip_options_poisons_key`,
    `poison_flood_never_blocks_other_peers` (G5: 20 flooding sources, 40
    refused keys each; three other peers' fragmented echoes answered, a
    flooder's own new key not), `reassembly_flood_one_per_source` (the
    flooder's 16 refused keys block it until 30 s after its last
    fragment), `reasm::tests::{poison_lasts_30s_and_renews,
    expired_slot_becomes_tombstone, full_source_is_blocked,
    one_peer_flood_never_fills_table, full_table_blocks_only_the_new_source,
    blocks_past_the_exact_table_use_buckets, refuse_poisons}` (injected
    clock, no sleeps).
  - Why Rust never completes a datagram gVisor releases: for every key,
    either the fragments smoltcp got are exactly those gVisor's
    reassembler took (and nothing gVisor holds for the key was refused),
    so smoltcp completes exactly when gVisor does; or the key is
    poisoned until 30 s after its last refused fragment, which outlives
    any gVisor reassembler holding something Rust doesn't (it lives at
    most 30 s from its first fragment), and Rust completes nothing for
    it. A fragment `iface::admit` drops for any other reason (TCP, IGMP /
    ICMPv6, another destination) belongs to a key no fragment of which
    ever reaches smoltcp. The one thing not followed: gVisor evicts
    reassemblies by memory across all peers (fragmentation.go:217-225,
    `HighFragThreshold` 4 MiB down to `LowFragThreshold` 3 MiB), which
    depends on other peers' traffic, so equality is required only for
    deterministic single-peer sequences.
  - What matches Go in the vector, and what is stricter: in-order,
    reversed, small (8-byte), 3000-byte and duplicated fragments are
    reassembled and answered as Go (`echo_fragments_2`,
    `echo_fragments_reversed`, `echo_fragments_small`,
    `echo_fragments_3000`, `echo_fragment_duplicated`, `udp_fragments_*`),
    the invalid sequences above are silent as in Go, and of two keys of
    one source the one gVisor completes is answered as Go
    (`fragment_source_limit`). Stricter (deny side, each FEWER-pinned
    where the vector shows it): TCP fragments
    (`reachability-tcp-fragments`), fragments with IP options
    (`reachability-ip-options`), one incomplete datagram per source and
    four in all, a 4 s slot (30 s tombstone) instead of a 30 s
    reassembly, poisoned keys where gVisor starts afresh
    (`*_final_conflict`), at most 3 separate ranges, 65515 bytes instead
    of 65536 (`udp_fragment_near_max_9`). With smoltcp's `alloc` feature
    (on through `std`) a reassembly buffer is a `Vec` that grows to the
    datagram (`reassembly-buffer-size-8192` is only its initial size;
    smoltcp itself has no cap): the 65515 rule bounds one slot's buffer
    at 65515 bytes of payload (under 64 KiB; the IP header isn't held),
    so at most four such buffers, under 256 KiB, per stack
    (`reassembly_beyond_8192` delivers 12000 bytes); a UDP socket's
    16 KiB receive buffer caps what is delivered.
  - **`reachability-ip-options`** (deny side, fix round 4 G2): every
    inbound IPv4 packet with options (IHL > 5), fragments included, is
    dropped before the interface (`iface::admit`); a fragment's key is
    poisoned (above). *Go:* gVisor checks the options on fragments
    (ipv4.go:1243-1253) and on local delivery (`processIPOptions`):
    valid ones are processed and the packet answered, a malformed one is
    dropped or answered with an ICMP parameter problem. *Rust:* smoltcp
    ignores options, so it could answer where gVisor is silent or sends
    a parameter problem; dropping them all answers nothing.
    `echo_ip_options`, `syn_ip_options_443` and the round 4 probes
    `echo_ip_options_{bad_length,bad_pointer,unknown}`,
    `udp_ip_options_9`, `echo_fragments_ip_options` are silent in Rust
    (FEWER where Go answers); `ip_options_dropped`,
    `fragment_with_ip_options_poisons_key`. No peer's stack sends IP
    options on its own traffic.
- **`netstack-listen-pool`** (Task 9; half-open limits deny side, fix
  round 1). gVisor queues up to 4096 handshakes per listener
  (gonet.go:73) and answers with SYN cookies once that fills, so no peer
  can hold another's handshakes; smoltcp has no backlog or cookies, so
  each open port keeps 8 listening sockets, topped up after every inbound
  packet, all within the D12 cap, and the half-open sockets are bounded:
  at most 16 per source address over all the stack's listening ports
  together (fix round 2 R2: counted on the `Net`, `Inner::syn_room`) and
  64 per port (`HALF_OPEN_PER_SOURCE`, `HALF_OPEN_PER_PORT`), each
  forgotten silently after 8 s
  (`HALF_OPEN_TIMEOUT`; gVisor retries its SYN-ACK for minutes), and every
  pool's listening + half-open sockets together within a quarter of the
  cap and of the buffer budget (the rest stays for established
  connections and dials). A SYN past a limit, at the cap, or whose
  4-tuple already has a socket (smoltcp would otherwise open a second
  one) is dropped, never reset (the one exception: the people stack's
  per-source cap on accepted sockets, `people-per-source-cap`, answers
  an RST). So a burst of more than 16 SYNs from one
  address waits for the client's retransmission (1 s) where Go answers at
  once. `listen_pool_absorbs_syn_burst_64`,
  `listen_pool_absorbs_16_without_retransmission`,
  `half_open_flood_does_not_block_other_peer`, `half_open_per_port_64`,
  `half_open_per_source_all_ports`, `half_open_expires_silently`,
  `socket_cap_d12`. Residual (fix round 2 R8, recorded, not fixed): four
  source addresses together can fill one port's 64 half-open sockets and
  renew them every 8 s, so a fifth peer's SYNs to that port wait for its
  retransmissions while they keep it up (gVisor's SYN cookies have no
  such limit); other ports and established connections are unaffected,
  and a peer's own address is fixed by its tunnel's allowed IP.
- **`netstack-timers`** (Task 9, corrected in fix round 1). smoltcp's TCP
  timers differ from gVisor's: a connection whose retransmissions go
  unanswered is given up after 120 s (gVisor: 15 retries, snd.go:51; 6
  SYN retries, protocol.go:69), silently as gVisor's `ErrTimeout`
  (connect.go:1076-1077: the RST smoltcp would send then is dropped,
  `tcp_timeout_sends_no_rst`). Idle connections (fix
  wg-idle-tcp-keepalive, core #263): smoltcp 0.14 aborts a socket at its
  timeout without a packet from the peer even with nothing to send,
  which cut synchronous Hub-to-agent calls silent for over 120 s;
  gVisor's endpoints have keep-alive off
  (`SocketOptions().GetKeepAlive()`, connect.go:1351 / :1398) and no
  user timeout, so in Go an idle connection lives until it is closed.
  Every socket (`pool::new_socket`) now has keep-alive `TCP_KEEP_ALIVE`
  15 s with the 120 s timeout: a live idle peer answers each probe and
  the connection lives on, as Go's; a peer that answers nothing for 120
  s is aborted then (silently, as above), where Go would keep it forever
  (so a VPN client asleep for over 120 s, e.g. a phone, loses an idle
  connection Go would have kept). The probes are traffic Go never sends:
  each idle connection sends a one-byte probe (SND.NXT - 1) every 15 s
  and answers the peer's with an ACK, so about two packets each way per
  15 s, which also keeps the WireGuard session busy. Liveness only, no
  access decision: Rust accepts nothing Go refuses, and the probes go
  only to the peer of an open connection.
  `netstack_idle::{idle_connection_outlives_the_tcp_timeout,
  dead_peer_is_given_up_at_the_tcp_timeout}` (both fail without
  keep-alive), `pool::tests::sockets_keep_alive_within_the_timeout`.
  A closed socket the peer never finishes is forgotten after 60 s
  (gVisor's linger, protocol.go:57); TIME-WAIT is
  smoltcp's 10 s. Fewer delivered only. A stream's `close` is a FIN, or,
  with received data unread, a reset (RST+ACK, unsent data discarded) as
  gVisor (endpoint.go:2550-2551, connect.go:1070-1093);
  `close_with_unread_data_resets`, `close_after_reading_sends_fin`.
  (Task 10's edge `reject` after an accept with the ClientHello unread is
  therefore an RST on the wire, as in Go.) After a full close (fix round
  2 R7) a segment bringing data past what was received resets the
  connection as gVisor (rcv.go:358-450 `handleRcvdSegmentClosing`:
  FinWait1 / FinWait2 / Closing / LastAck, RST+ACK at `RcvNxt`; also a
  FIN not at `RcvNxt` in FinWait2), where smoltcp would acknowledge it:
  `netstack::closing` follows the ACK number, window and highest sequence
  number smoltcp sent for each socket closed with a FIN and makes
  gVisor's checks in gVisor's order before smoltcp sees the segment (out
  of window → smoltcp's ACK; Closing / LastAck past `RcvNxt` → dropped;
  an ACK of unsent data → smoltcp's ACK); `data_after_close_resets`,
  `out_of_window_after_close_is_acked`. Not covered: TIME-WAIT (gVisor's
  `handleTimeWaitSegments` acknowledges or resets; smoltcp acknowledges)
  and a segment before smoltcp sent anything for the closed socket (its
  FIN goes out in the same poll); in both nothing is delivered: the
  socket has no reader.
- **`netstack-dial-errors`** (fix round 1). `DialError::Timeout` (no
  answer before the deadline), `Refused` (an RST, the D12 cap or buffer
  budget, or an ICMP destination unreachable), `Cancelled` (the netstack
  closed). gVisor fails a connecting endpoint on ICMP destination
  unreachable, every code but fragmentation needed (ipv4/icmp.go:470-500,
  tcp endpoint.go:2918 / :2964-2974), with a distinct error per code
  (net / host unreachable, refused, ...); Rust maps them all to
  `Refused` (the message differs, the outcome is the same), and only
  when the quote names the dial's 4-tuple AND its SYN's sequence number
  (gVisor checks the 4-tuple only: Rust fails fewer dials on a forged
  ICMP). A failed dial (timeout, ICMP, cancel) forgets its socket
  silently, as gVisor's `handshakeFailed` (endpoint.go:1138; smoltcp's
  abort would send an RST). `dial_timeout_is_silent`,
  `dial_refused_by_rst`, `dial_refused_by_icmp_unreachable`,
  `dial_cancelled_by_close`.
- **`netstack-udp-max-payload`** (fix round 1). `TunnelUdp::send_to`
  refuses a datagram over `UDP_MAX_PAYLOAD` (8164 bytes: smoltcp's 8192-byte
  fragmentation buffer) with `InvalidInput`; gVisor sends up to 65507.
  Fewer delivered, reported instead of dropped after `Ok`.
- **`netstack-rst-on-listener-close`** (Task 9). Closing a listener
  resets its queued, unaccepted connections (as gVisor) and forgets its
  half-open ones silently (their next segment gets smoltcp's RST). The
  reset passes the egress RST filter (`Inner::aborting`):
  `listener_close_resets_queue_through_filter` (fix round 2 R5).
  Residual (R8, recorded): an `aborting` key whose RST smoltcp never sent
  (the socket swept first) stays, so one later RST on a reused 4-tuple —
  smoltcp's 120 s timeout reset, which Go never sends — could pass once
  (bounded to one RST per stale key, for a connection the peer reopened
  on the same ports; nothing is opened or delivered).
- **`netstack-no-randomness`** (fix round 2 R4, deny side, with D23).
  The interface's seed (every TCP initial sequence number, the ephemeral
  port start) comes from `getrandom`; when it fails `Net::attach_packets`
  and `Stack::attach_netstack` return `NetError::NoRandomness` ("netstack:
  no randomness for TCP sequence numbers (getrandom failed); not
  starting") and the stack's packets stay untaken. Go's RNG failures
  panic (D23). `no_randomness_refuses_to_start` (test-hooks
  `netstack::fail_randomness`).
- **`netstack-monotonic-clock`** (fix round 3 F4). smoltcp's own
  `Instant::now()` follows the wall clock (`SystemTime`), so a backward
  step would stretch held reassembly slots and TCP timers (a forward one
  would cut them short). The netstack feeds smoltcp a monotonic clock
  instead: `std::time::Instant` elapsed since the netstack started, plus
  1 s (`mod.rs` `smol_now`); the half-open expiry, the orphan linger and
  the ICMP limiter were already monotonic. gVisor's timers are monotonic
  too (`tcpip.MonotonicTime`). No vector answer changes. Residual: none
  in the netstack; a wall-clock step still moves the `handshakes` times
  (as in Go, which reports wall-clock times).
- **`netstack-tcp-timestamps`** (Task 20, found by the protocol replay).
  gVisor negotiates the TCP timestamps option (RFC 7323) on the
  connections it accepts and dials; smoltcp, as the netstack configures
  it, sends none. Both advertise the same MSS option (the role's MTU − 40:
  1240 on the people role at MTU 1280), so the peer's effective MSS
  (`TCP_MAXSEG`, which subtracts the option bytes) is 1228 against Go and
  1240 against Rust, on the people role's listeners and on wg's dials
  through the link tunnel (the worker's listener sees it). Every segment
  still fits the MTU (1240 + 40 = 1280); the same connections open, the
  same bytes arrive and end the same way; RTT measurement and PAWS on
  these tunnel-internal connections are smoltcp's (no timestamps), so
  nothing is opened or delivered that Go drops. Pinned in
  `tests/vectors/accepted/replay.json` (`mtu_people` `mss_*`, `link`'s
  kernel-worker steps; field `mss` only). Enabling smoltcp's timestamps
  (`set_tsval_generator`) would close it; left as recorded.
- **`metrics-plain-tcp`** (Task 14). The metrics listener is a plain TCP
  socket (SO_REUSEADDR, backlog capped by the kernel's somaxconn); Go
  1.27's `net.Listen` asks Linux for MPTCP first and falls back to TCP.
  Prometheus connects with plain TCP either way; an MPTCP client gets
  plain TCP here.

## Recorded differences

- **D12** Stricter connection limits: people TCP sockets capped at
  `MaxPerProvider` + 64, link dials at `MaxControlStreams + MaxDataStreams +
  2000`; every listener has `ReadHeaderTimeout` 10 s. Go has none. (Tasks 9,
  10, 15.) Task 9: `NetConfig::people` / `NetConfig::link` count every TCP
  socket of the stack (pools, accepted, dialled, closing); at the cap a
  SYN to an open port is dropped and a dial is `DialError::Refused`
  (`socket_cap_d12`). Fix round 1 adds a buffer budget, stricter than Go
  (which has none): every TCP socket's buffers are charged to
  `NetConfig::buffer_budget` (refunded when the socket goes; an orphan
  keeps its charge until swept), and at the budget a SYN is dropped and a
  dial is `Refused`, as at the cap. people: `PEOPLE_BUFFER_BUDGET` 40 MiB
  (the cap of 1088 × 32 KiB = 34 MiB fits it: the cap binds first).
  link: dials of 8 KiB each way (`LINK_DIAL_BUFFER`) within the 48 MiB
  budget `LINK_BUFFER_BUDGET` (= `LINK_TUNNEL_SOCKETS` × 16 KiB), so up to
  3072 dials, fewer while the pools and accepted connections hold
  sockets: those are 16 KiB each way (32 KiB a socket) and charged to the
  same 48 MiB. Below Go's documented 8192 data streams and the link cap of
  10448 (user-approved 2026-12-23, relayed by the controller).
  `buffer_budget_refuses_dials`. Task 10 fix round 1: the edge's splice
  buffers share one budget, `EDGE_SPLICE_BUDGET` 16 MiB (Go: unbounded).
  Task 15: link's `Limits` keep Go's caps (256 control, 8192 data, 32 /
  1024 per peer); a CONNECT past the netstack's dial budget is refused at
  its dial (502 `dial`, Go would have dialled), so at most about 3072
  streams are spliced at once. Per stream, outside the netstack's
  buffers: `per_stream_overhead` (ignored, Linux, run by hand in the
  pinned rust image, debug build) measured **8626 bytes of RSS per idle
  spliced control stream** (2000 streams on top of 200, RSS 9.6 → 26.9
  MB; the figure includes the test's own client sockets in the same
  process and the server connection's task and reader, no copy buffer:
  the splice holds none between polls). At 3072 streams that is about
  25 MiB besides the 48 MiB link budget; the 128 MiB ruling is
  unchanged.
  Fix round 3 (Alternative A): the budget is 22 MiB of session slots, two
  4 KiB buffers each, taken at admission with a reserve per provider;
  a session without a slot is refused `busy` (deny-side class
  `edge-session-buffers`), an admitted one never waits or closes for
  memory (Recorded differences, Task 10, "Edge memory"). Fix round 4: the
  gateway connections' 4096-byte header readers come from a pool of 1024
  permits (4 MiB; 8 reserved per edge provider), a connection without one
  waits inside its header deadline and is `slow_header` at it (deny-side
  class `edge-header-pool`). Fix round 5: at most 2048 connections at the
  header stage (16 reserved per edge provider), refused `busy` at once
  past it (deny-side class `edge-header-stage-cap`), so the waiters'
  per-connection state is bounded too (≈ 3 MiB). Task 10S: the edge's
  per-(provider, user) cap table (deny-side class
  `edge-user-cap-per-provider`) holds at most one entry per admitted
  session, so it is bounded by the sessions, which the caps above already
  bound.
- **D23** Go's panic sites (RNG failure, `PublicKeyOf`) become errors,
  recorded as deny-side. (Task 7: `tunnel::KeyError`, classes
  `keypair-public-key` and `qr-too-long` above.)
- **D18** `status.json`'s people peers are written sorted by public key
  (bytes; Go writes the role's map order, of which this is one).
  `status::document`; `tests/status.rs::people_peers_sorted_by_public_key`.
  The oracle sorts its peers the same way, so `status_json.json` compares
  byte for byte. Link peers keep the caller's order (Task 15 gives it).
- **D17** `wg qr` must decode to its input with qrterminal's rendering:
  the port is in fact byte-identical to Go's output on every vector input
  (`cli_vectors`), and `qr_decodes_to_input` decodes every output with
  rqrr.
- **Task 7, status.json:** a failed `close(2)` of the temp file isn't
  observed (Rust drops the `File`; Go's `f.Close()` error would skip the
  rename). The rename still happens only after a complete write and
  fchmod. Write's error texts are Go's (`createtemp <dir>/.status-*.json:
  …`, `write …`, `chmod …`, `rename <tmp> <path>: …`) with Linux errno
  texts; only `on_err` sees them.
- **Task 7, link-csr's signature:** RFC 6979 (deterministic) ECDSA where
  Go's is randomised; both verify against the same TBS, which is Go's byte
  for byte (`link_csr_structure_matches_go`).
- **Task 7, `WG_METRICS` lookups** (W13, D13): `config::lookup_ipv4` is
  `tokio::net::lookup_host` (5 s); its errors are "lookup <h>: no such
  host" / "lookup <h>: i/o timeout", not Go's resolver texts, and a
  name's addresses come from the system resolver as Go's cgo-less
  resolver would read /etc/hosts and the DNS. Every error refuses the
  start alike. `config::is_local_addr` stands for Go's
  `net.InterfaceAddrs` list without walking the interfaces (no netlink
  crate, `unsafe` forbidden): the address must be unicast (never 0.0.0.0,
  multicast or 255.255.255.255), a `/32 host LOCAL` entry of
  `/proc/net/fib_trie` (the kernel's local route for each interface
  address; a subnet broadcast is `link BROADCAST` and refused), and pass
  W13's bind probe (UDP, port 0). A bind probe alone accepted the
  unspecified, multicast and broadcast addresses Go refuses (review fix
  round 1: `WG_METRICS=0.0.0.0:9100` would have served /metrics on every
  interface). Stricter than Go only where the local table and the
  interface list could differ (an address on a down interface, whose
  local route the kernel removes; no /proc: nothing is local): refused,
  never accepted. `tests/config.rs::metrics_bind_probe`,
  `fib_trie_local_addresses`; `metrics_addr.json` has Go's refusal of
  0.0.0.0, 224.0.0.1, 255.255.255.255 and a subnet broadcast.
- **Task 7, `run`:** the refusal texts and exit 2 of an invalid
  configuration are Go's (`cli_vectors`). Task 18 replaced Task 7's
  interim refusal of a valid one ("wg: run: not ported yet") with
  `serve` (section "Serve and supervisors (Task 18)").
- **Task 7, the diffharness clock** is read only when a command asks for
  the time (`clock::now`), but its absence is fatal at start as in Go's
  `init` (`main.rs`).
- **Task 8, the stack's API:** `Stack::handshakes` / `peer_stats` return
  the handshake already truncated to the second (Go returns nanoseconds;
  its every reader truncates, people.go:162, link.go:197, so the values
  the service uses are equal) and can't fail (Go's "tunnel: device state
  unreadable" has no Rust source). `Stack::new` refuses outside a tokio
  runtime ("tunnel: up: no runtime", after the bind, so Go's bind errors
  come first); `MTU` 0 means 1280 as Go's `<= 0`. `peers()`,
  `listen_port()` and `address()` are new read-only accessors (Go's tests
  read `IpcGet`); none carries a secret; `peers()`' keepalive is the one in
  effect (what `IpcGet` would show). `Stack::close` is `async` (Go's
  `Close` blocks until the receive loops are gone, closeBindLocked's
  `stopping.Wait()`; Rust awaits the aborted loops the same way), and
  `Stack::age_sessions` exists only with the `test-hooks` feature.
- **D24** One new metric, `wg_panics_total{task}`, from the supervisors and
  the handlers' `catch_unwind`; absent from Go's vectors. (Tasks 14, 18.)
  Task 14: `Metrics::panics` (help "Panics wg recovered from, by task.",
  registered last, no child until `Metrics::panicked(task)`, so the family
  is absent until a panic: `no_go_or_process_series`). A panic under the
  `/metrics` handler answers 500 `internal error\n` (`http.Error`'s
  headers), logs `wg: ERROR: request handler panicked (/metrics)` and
  counts `task="metrics"`; Go's server would recover it and close the
  connection without an answer (`metrics_route_only_get_metrics`). The
  panic message never reaches the log or the answer. Task 18: `wg run`
  installs a panic hook that prints nothing, so the message doesn't
  reach stderr either (the other commands keep Rust's default hook: they
  have no supervisor to log a line). Task 18's supervisors add the task
  labels of "Serve and supervisors (Task 18)".
  Task 15: the CONNECT handlers count `task="link_control"` /
  `"link_data"` (PORTING "Link role (Task 15)").
- **Task 14, `/metrics`:**
  - Collectors are gathered in registration order, one after the other;
    Go runs them on goroutines in no fixed order. The families served are
    the same for consistent collectors (Go sorts them); only which of two
    conflicting collectors wins (and the order of the errors) can differ,
    and Go's own answer varies there.
  - A panicking collector gives Go's two errors (`safeCollect`'s and its
    invalid metric's), but their text is `prometheus collector panic
    recovered` alone: Go's adds the collector's type, the panic value and
    a stack trace (`collector_panic_is_an_error_not_a_crash`).
  - Go panics on a counter `Add` of a negative value and on a
    `WithLabelValues` with the wrong number of values (programming errors
    that would kill wg); here those calls change nothing.
  - Error texts that embed a `*dto.Metric` (`%s`: compact prototext) are
    rendered without protobuf-go's random extra spaces (detrand). Those
    texts only reach an answer when no family is left (the 500 body); the
    vectors' 500 bodies carry none.
  - D3: the gzip bytes are flate2's (the decompressed body is Go's); the
    protobuf text formats are Go's with runs of spaces collapsed
    (protobuf-go's detrand adds a space at some separators, per binary,
    and changes their write sizes: the vector keeps only the write count
    for them); the binary delimited format is Go's byte for byte, NaN bits
    included (Go's `math.NaN()` is 0x7FF8000000000001).
  - Counters keep a creation time for the protobuf formats (Go's
    `created_timestamp`, the wall clock at the child's creation); the
    vectors make protobuf requests only where no counter vector has a
    child.
  - `prom::handler(gatherer, header, raw_query) -> Reply` stands for the
    plan's `handler(gatherer, req) -> Answer`: the mux route gives it the
    request's header and raw query, and `Reply::writes` carries the write
    sizes the server replays.
  - `serve_with` runs the lookup only once `host:port` and the port parse
    (Go's lookup is inside `metricsAddr`, after both), and sleeps 2 s after
    every failed try, the last included, as Go's loop does before its
    `wg: metrics off: …` line.
- **Task 10, the edge:**
  - How a reject closes follows Go's code, not the spec's one line
    ("rejects use SO_LINGER 0"). Go's `reject` lingers only when the
    connection has `SetLinger`: a gateway connection is a `*net.TCPConn`
    until its header is read (busy, no_doc, wrong_port, wrong_gateway,
    slow_header, no_header, a TCPv6 header's outside_ranges: SO_LINGER 0,
    an RST), and Go's `bufConn` after it, which embeds the `net.Conn`
    interface and so has no `SetLinger`: every reject in `forward` (no_doc,
    expired, outside_ranges, stale, not_in_map, the client and user caps)
    is a plain close, a FIN, or the kernel's RST when the client's bytes
    are unread. A tunnel stream has no `SetLinger` (gonet, W7): its close
    is an RST with unread data and a FIN otherwise. The oracle records the
    close kind of every case and the vector holds it (`close`); mutation
    check: forward's rejects through SO_LINGER 0 → "14 of 111 cases
    differ".
  - A document replaced between the two reads: Go checks the second only
    in `forward` (expiry, ranges, freshness, the device map), never the
    port or gateway again, so it admits a provider re-slotted or a gateway
    moved on the old ingress; Rust refuses those two (deny-side class
    `edge-stale-ingress` above) and admits `replaced_reassigned` as Go
    does. Mutation checks: the first document reused → "55 of 111 cases
    differ" and `doc_replaced_mid_admission` fails; admit's second
    `gateway_ingress` off → "2 of 111 cases differ" (the pinned ones).
  - A session's lifetime is max(wall-clock age, monotonic age): with the
    clock source moved back (the diffharness clock, a test clock) a session
    still closes no later than Go-prod's monotonic `time.Since(started)`;
    with the clock moved forward, earlier (stricter, never longer).
  - Same as Go, noted because it looks odd: `relieve`'s threshold
    `n*100 > limit*pct` uses Go's wrapping int64 arithmetic, so with a
    provider cap past ~9.2e16 (main.go accepts any positive int) the
    product wraps and the edge relieves exactly when Go does.
  - In tests, an accept-stage reject (SO_LINGER 0) can reset the client's
    connect before it returns on Linux; the tests count that as the
    reject (`connect_edge`), as the oracle does.
  - A gateway connection already reset when `serve_gateway` asks for its
    peer address (`peer_addr()` fails: the client gave up while the
    accept queue was long) is refused `wrong_gateway` at the gateway
    stage; Go caches `RemoteAddr` at accept and would most likely refuse
    it `no_header` (the header read fails). Both refuse it; only the
    label differs (fix round 1, M1). Likewise a failed `local_addr()`
    there becomes port 0, so the label is `wrong_port` where Go would
    most likely say `no_header`; both refuse (fix round 5, m4).
  - `Run(every)` clamps `every` to at least 1 ms, and an interval past the
    clock's range never ticks; Go's `time.NewTicker` panics on a
    non-positive interval (main.go passes a constant).
  - `EdgeListeners::err` returns the smallest provider id's error, Go a
    random one (map range, D3).
  - A panic inside one connection's task ends that task (its connection
    closes by unwinding, its caps and session entry released by their
    guards). Task 18: each connection task runs under
    `supervise::guard("edge_conn")`, so the panic is logged once (`wg:
    ERROR: task panicked (edge_conn)`) and counted
    `wg_panics_total{task="edge_conn"}` once the daemon gave the edge its
    registry (`Edge::count_panics_in`); the listener keeps accepting.
  - **Edge memory (worst case).** Go copies each direction of a session
    through a 32 KiB buffer (`io.CopyBuffer`) for its whole life, without
    a bound: 64 KiB per session, 64 MiB a full provider, about 3 GiB with
    all 48 providers full (47 edge ports, 9001–9047, and the built-in
    people sessions, at Go's 1024 each), so one full provider plus the
    people netstack already passed the 128 MiB limit (an OOM kill of wg,
    every VPN connection with it). Rust bounds it at admission (fix round
    3, the coordinator's direction after the security review: Alternative
    A, decided in the last round of this subsystem):
    - *Slots:* a session is admitted only with a slot of
      `EDGE_SPLICE_BUDGET` (22 MiB) = `N` = 2816 slots of `SLOT_BYTES` =
      2 × `SPLICE_BUFFER` (4 KiB a direction), taken after Go's user cap
      and before the dial (`budget::Budget::admit`, RAII `Slot`, held by
      `forward` until the session ends, also when its task unwinds), and
      refused `busy` when none is left (deny side,
      `edge-session-buffers`). Each direction allocates its own 4 KiB
      when it polls its source and frees it when a read finds nothing,
      so an idle session holds no buffer; nothing is lent or given back
      mid-session.
    - *Reserves:* each provider has `R` = min(`PROVIDER_RESERVE`, `N` /
      (2 × `RESERVE_PROVIDERS`)) = 16 slots of its own
      (`RESERVE_PROVIDERS` = 48, one document's providers); the other
      `S` = `N` − 48 `R` = 2048 are shared. A session takes from its
      provider's reserve first.
    - *Pressure and shares:* under pressure (at least `S / 2` = 1024
      shared slots taken) a shared slot goes only to a session whose
      provider holds fewer than `Cv` = max(`S / PROVIDER_SHARE`, 1) = 512
      shared slots and whose person (`PersonKey`, below) fewer than `Cp`
      = max(`S / PERSON_SHARE`, 1) = 128. Without pressure the shares
      never apply (the coordinator's amendment (1)).
    - *Properties* (each decision O(1) under one lock, `Ledger::take` /
      `release`; checked by `the_budget_keeps_its_rules_in_seeded_runs`,
      seeded runs over shapes up to 2816 slots and 60 providers — the
      default 2816 shape with 2, 48 and 60 providers, 3 runs × 9000 steps
      each —, half the takes biased to two providers and two people and
      filled in waves, so the default shapes reach pressure, both shares
      and the hard bound (fix round 4: the run counts each, and fails
      unless every one was reached; last run: pressure 58 490 takes,
      refused at a provider's share 14 159, at a person's 16 195 (the
      ledger alone, without Go's user cap in front, M1 below), at `N`
      3 414, a reserve take at `N` 626), against its own model's counts
      and each property checked as its own implication, not by restating
      `take`): (i) at most `N` slots,
      so at most `N` × 8 KiB = 22 MiB of session buffers; (ii) without
      pressure no session is refused, except at `N`, which with at most
      48 providers can't be reached without pressure; (iii) under
      pressure a session is refused only when its provider's reserve is
      spent and every shared slot is taken or its provider or person is
      at its share; (iv) with at most 48 providers holding slots, a
      provider holding fewer than `R` sessions is always admitted,
      however the others fill the shared slots (the security review's
      finding 1); (v) a provider holds at most `R` + max(`S / 2`, `Cv`)
      = 1040 slots; (vi) every count returns to 0. An admitted session
      is never delayed, made to give anything back or closed for memory:
      no wait, no yield, no eviction.
    - *Rust ≤ Go on admits:* every Rust-only refusal is
      `edge-session-buffers`, after every Go check. At the default caps a
      provider alone reaches 1040 sessions, past Go's own provider cap
      (1024), and a person alone `R` + `Cp` = 144, past Go's user cap
      (128), so a refusal Go doesn't make needs several providers'
      sessions together (more than 1024 shared slots taken).
    - *The design (the coordinator's amendment (2) and the security
      review of the lending design):*
      - *A, small buffers + admit-time caps under pressure (chosen):* the
        bound is paid at admission, so nothing is lent, nothing can be
        held back from others and nothing needs taking back. Its cost is
        a refusal Go doesn't make, only when the edge holds more than
        about 2800 sessions across providers (Go's caps allow 49 152;
        at 8 KiB a session that is 384 MiB, so some refusal below Go's
        caps is unavoidable inside 128 MiB without lending).
      - *B, lending with yields (75188fb9's queue and relief, then the
        lend-or-floor pool of this round's first draft, never pushed):*
        no refusal, but a provider or
        person over its share had to give buffers back. The security
        review found two holes in it: at-share holders filling the pool
        lock out a provider holding none (finding 1: two providers at
        `B / 2` each, nobody "over"), and a direction blocked on a write
        never reaches a buffer boundary, so it never yields (finding 2:
        an attacker's stalled reader keeps its lease). Fixing them needs
        a reserve and an eviction timeout with its close class: the
        machinery the earlier rounds removed.
      - Per finding: *finding 1* can't arise in A as described: a
        provider holding nothing takes its reserve, which no other
        provider's sessions can use
        (`a_provider_with_nothing_is_admitted_however_the_others_fill`,
        `a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full`;
        RED with no reserve). *Finding 2* can't arise: there is no lease;
        a write-blocked session holds its own two buffers, paid for by its
        slot at admission, and keeps nothing anyone else could get
        (`a_write_blocked_session_holds_only_its_own_slot`). The round-3
        review's I1–I5 and M1–M3, M5 (the queue, grants, relief, the
        holder table scans) stay closed by the machinery's removal, M6 by
        reading the caps outside the lock, M4 by the leftover below.
    - *Throughput (measured, `edge::splice::tests::splice_throughput`,
      ignored, opt-level 3, loopback TCP through the real splice, macOS
      dev host under other load, two runs each; the 8 and 32 KiB rows
      with `SPLICE_BUFFER` set to that size for the measurement):* one
      stream: 4 KiB ≈ 1900–2200 MB/s, 8 KiB ≈ 2500–2800, 32 KiB (Go's
      size) ≈ 5500–6600; 16 streams in all: 4 KiB ≈ 3000–3100, 8 KiB ≈
      5000–5100, 32 KiB ≈ 6400–7100. 4 KiB moves about 15 Gbit/s per
      session on loopback, far past any uplink a VPN gateway sits behind;
      8 KiB would halve the sessions the budget admits (1408, fewer than
      Go's one-provider cap after the reserves). Linux (fix round 4, M4:
      7.0 aarch64, `--rm --network none` container, opt-level 3, two
      rounds; MB/s and CPU s per GB moved, from `/proc/self/stat`): one
      stream, 4 KiB 1709 / 1904 (0.58 / 0.73 CPU s/GB), 32 KiB 2269 /
      1838 (0.46 / 0.82); 16 streams, 4 KiB 2875 / 6652 (0.88 / 0.55),
      32 KiB 1825 / 2052 (0.70 / 0.81). Keeping a direction's freed 4 KiB
      buffer while idle: one stream 1763 / 1880 (0.60 / 0.76), 16 streams
      5305 / 6100 (0.61 / 0.58), within the runs' noise of freeing it, so
      no churn shows and the buffer is still freed while idle
      (`an_idle_direction_holds_no_buffer` unchanged). 32 KiB isn't faster
      on this host.
    - *TCP_NODELAY (fix round 4, M3):* Go's `net` sets `TCP_NODELAY` on
      every `TCPConn`, accepted and dialled, so the edge's accepted
      gateway stream and its Traefik dial set it too
      (`both_tcp_legs_are_nodelay`, through the test-hooks socket hook;
      RED before: both false). gVisor's TCP has delay (Nagle) off unless
      `TCPDelayEnabled` is set (endpoint.go:902-905), which wireguard-go's
      netstack never sets, so every smoltcp socket is made with Nagle off
      (`netstack::pool::new_socket`,
      `netstack::pool::tests::sockets_send_without_nagle`; RED before).
    - *TCP keepalive (fix round 5, I1):* since Go 1.23 every `TCPConn`
      `net.Listen` accepts or `net.Dialer` dials with a zero `KeepAlive`
      / `KeepAliveConfig` (`newTCPConn`) gets SO_KEEPALIVE with idle
      15 s, interval 15 s, count 9, so both kernel legs set the same
      (`splice::go_keepalive`, socket2's `set_tcp_keepalive`, the error
      ignored as Go's): a dead peer closes in about 2.5 min, as Go's,
      not after the 1 h idle timeout with its caps and slot held.
      `both_tcp_legs_are_nodelay` asserts SO_KEEPALIVE and the three
      values on both legs (RED before: off, with the host's defaults,
      macOS's 7200 s / 75 s / 8). The tunnel side needs nothing: gVisor's keepalive is off by
      default and gonet never enables it.
    - *Residual (recorded):* sessions that stall (a peer that reads
      nothing) keep their slots until they end (idle 1 h, lifetime), as
      in Go, where they also live on; each holds only its own slot. With
      more than 48 providers holding slots at once (sessions of providers
      a reload removed, until their recheck closes them) the reserves can
      exceed their share of `N` and the hard bound may refuse a reserve
      take; likewise a provider id the document reuses while the old
      provider's sessions still hold that id's reserve: the new provider
      gets only shared slots until they end (both pinned as refusals,
      `past_48_providers_or_a_reused_id_a_reserve_can_be_refused`; the
      simulation's 60-provider shapes reach it, `reserve_refused_hard`).
      Every such refusal is still `busy` after every Go check. A person's
      sessions on its provider's reserve don't count toward its share.
    - *The person's share at the defaults (M1, recorded):* `Cp` = 128
      never binds at the default caps: Go's user cap (`takeUser`,
      `MaxPerUser` 128, checked first) already keeps a person below 128
      sessions across every provider, so its shared slots under one
      provider never reach 128. It binds only with `max_per_user` raised
      past `Cp`; `PERSON_SHARE` is kept as is (not lowered: that would
      add refusals Go doesn't make for one provider's people).
    - *The person's key (fix round 2, kept):* a person is keyed as
      (provider, person) (`budget::PersonKey`), not the person alone:
      the person is the device map's `user` (`SessionFacts::user`, set
      by `admit` from `Doc::device(provider, …)`'s `user`), and the Hub
      fills a hook provider's map from that provider's own identity hook
      (`runVPNProvider`, internal/hub/vpn_providers.go: the hook's
      `owner`, lowercased for `username` owners or looked up as a
      Keycloak id for `oidc_sub`, kept when it is ANY enabled VPN
      person, `vpnUserOK` — the VPN users group is server-wide, not per
      provider). So a provider (or a compromised gateway's hook) can
      name another provider's people; keyed on the person alone its
      sessions would fill their share (a cross-tenant denial of
      service). Keyed with the provider, a session is charged only
      within the provider it was admitted through, so provider A can
      never produce provider B's key under pressure
      (`a_provider_never_spends_another_providers_person`). Go's
      connection cap per user (`takeUser`) keys on the user alone and is
      kept as Go's (keying it per provider would admit what Go refuses).
      The person's and the provider's counts and the global ones are
      checked and charged under one lock (`budget::Ledger::take`); the
      RAII `Slot` gives them back under the same lock, also when a task
      unwinds (`a_slot_goes_back_on_drop_and_unwind`).
    - *Activity:* every read with bytes records activity, as Go's reads
      do (more, smaller reads: the same instants of activity).
    - *Logged:* one line at the first refusal, then at most one a minute
      ("wg: edge: session buffers under pressure, a session refused busy
      (2816 sessions of 2 x 4 KiB: 16 per provider reserved, 2048 shared;
      under pressure a provider's share 512, a person's 128)"). The
      refusal is counted on Go's `rejected{provider,busy}`; no new
      metric.
    - *Header readers (fix round 4, I1; deny side `edge-header-pool`):*
      a gateway connection's 4096-byte reader (Go's bufio size, kept for
      the byte-exact leftover) is allocated only with a permit of
      `edge::headers::HeaderPool`: `HEADER_POOL` 1024 permits (4 MiB), a
      reserve of `HEADER_RESERVE` 8 for each of `HEADER_RESERVE_PROVIDERS`
      47 edge providers (one document's edge ports, 9001–9047), 648
      shared, the pool's size a hard bound. The permit is taken after
      Go's accept-stage checks and before the reader exists, never before
      `accept`; a connection without one waits holding only its small
      future (FIFO overall and per provider; each freed permit wakes one
      waiter: a reserve permit its provider's oldest, a shared one the
      oldest overall; O(log n) per event, `BTreeMap` / `BTreeSet` of the
      waiters), inside the header deadline, and is `slow_header` at it.
      The task's larger part (the reader, the session) is boxed after
      the permit, so a waiting connection is the 424-byte
      `serve_gateway` future (`tests/edge_memory.rs::frame_sizes_are_pinned`,
      debug: `read_header` 1136, `handle` 1000, the session 216, the
      facts 96, a cap guard 40, a slot 48, a permit 32). Before fix round
      4 they were bounded only by the provider cap: 4 MiB a full
      provider, 188 MiB with all 47 edge ports full of connections
      stalling their header (M5: 47 ports, not 48).
    - *Per-connection overhead (measured, `tests/edge_memory.rs::per_connection_rss`,
      ignored, Linux 7.0 aarch64 in a `--rm --network none` container,
      debug build, the process's RSS from `/proc/self/statm`):* 1548 B
      for a connection waiting for a header permit (4000 of them: its
      task, future, socket registration and the provider-cap entry) and
      3277 B for an idle admitted session (1000: both sockets, the
      session entry, the caps, the splice task, no buffer while idle).
      Kernel socket memory isn't in these numbers (under cgroup v2 it is
      charged to wg's cgroup: at least a few KiB a socket while idle).
      Task 10S's per-(provider, user) cap table adds about one small
      entry per admitted session (bounded by the sessions, D12), on top
      of the 3277 B measured before Task 10S (not re-measured).
    - *The sum:* people netstack 40 MiB (`PEOPLE_BUFFER_BUDGET`) + link
      netstack 48 MiB (`LINK_BUFFER_BUDGET`, 3072 sockets) + the edge's
      session buffers 22 MiB (2816 × 8 KiB) + the header readers 4 MiB
      (1024 × 4 KiB) = 114 MiB of byte budgets. The per-connection state
      is bounded too since fix round 5 (C1): at most 2816 admitted
      sessions × 3277 B ≈ 9 MiB, and at most `HEADER_STAGE_CAP` 2048
      header-stage connections × 1548 B ≈ 3 MiB (deny-side class
      `edge-header-stage-cap`; it replaces fix round 4's "≈ 71 MiB with
      all 47 edge ports full", which had no bound but the provider caps),
      plus the boxed `read_header` frame of at most 1024 permit holders
      (1136 B each, from the pinned sizes, not measured) ≈ 1.1 MiB. That
      is ≈ 127 MiB in the worst case, **which leaves about 1 MiB of the
      128 MiB limit for the process baseline** (binary, tokio, the tunnel;
      not measured yet: the daemon is assembled in Tasks 14–18) — not
      enough for a baseline of several MiB — **and nothing for kernel
      socket memory**, which isn't in the measured numbers: under
      cgroup v2 it is charged to wg's cgroup, at least a few KiB a socket
      while idle, and the worst case holds 2048 header-stage sockets and
      2816 × 2 session sockets. The 128 MiB limit is a user ruling and is
      not raised; the final fit is checked in Tasks 18 / 20, which
      rebalance the budgets if needed (shrinking the people netstack's
      40 MiB is allowed). This round changes no other budget. Go in the
      same case: unbounded (a 4 KiB reader and a goroutine stack, ≥ 8 KiB,
      for each of up to 48 128 header-stage connections alone, ≥ 560 MiB).
    - *The fit, measured (Task 18 step 3; NEEDS_RULING, nothing changed).*
      Release builds in the pinned rust image (`rust@sha256:68c96a48…`),
      run alone in `docker run --rm --network none --memory 128m
      --ulimit nofile=65536` (memory.max 134217728), cgroup v2
      `memory.current` / `memory.stat` and RSS
      (`tests/support/cgroup.rs`). The production binary for (a); the
      test binaries in the release profile with debug assertions on
      (test-hooks refuses a build without them) for the rest:
      `tests/stress.rs::memory_fit` (a, d),
      `tests/link.rs::per_stream_overhead` (b),
      `tests/edge_memory.rs::per_connection_rss` (c), all `#[ignore]`,
      printing `MEASURE` lines. Idle only: no data queued anywhere.
      - (a) `wg run` idle with all three roles (people key, link key,
        both documents missing, metrics on): the container at 8.11 MiB
        (8 503 296 B; the shell and the binary's page cache included),
        wg's RSS 4.37 MiB, anon 1.0 MiB, kernel 1.2 MiB, sock 0. The
        in-process serve (test binary) adds 2.4 MiB to its harness.
        The exact run (fix round 1: recorded so it can be repeated):
        `cargo build --release --locked --offline --bin wg` in the image,
        the binary copied to `<out>/wg-release`, then `docker run --rm
        --network none --memory 128m --ulimit nofile=65536 -v
        <out>:/out:ro rust@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0
        sh -c '…'` with, inside: `mkdir -p /tmp/wgrun`, `/out/wg-release
        genkey /tmp/wgrun/people.key`, the same for `link.key`, then
        `WG_VPN_FILE=/tmp/wgrun/vpn.json WG_STATUS_FILE=/tmp/wgrun/status.json
        WG_PEOPLE_KEY=/tmp/wgrun/people.key WG_PEOPLE=on WG_PORT=51820
        WG_VPN_ADDR=127.0.0.1 WG_EDGE_ADDR=127.0.0.2 WG_TRAEFIK=127.0.0.1:1
        WG_DNS_UPSTREAM=127.0.0.1:1 WG_DOMAIN=example.org
        WG_METRICS=127.0.0.1:9586 WG_LINK=on WG_LINK_KEY=/tmp/wgrun/link.key
        WG_LINK_FILE=/tmp/wgrun/link.json WG_LINK_PORT=51821
        WG_LINK_CONTROL_ADDR=192.0.2.1:3128 WG_LINK_DATA_ADDR=192.0.2.2:3129
        /out/wg-release run &`, `sleep 8`, then
        `cat /sys/fs/cgroup/memory.current` (the 8.11 MiB) and
        `/proc/<pid>/statm`'s second field × 4096 (the RSS; that image's
        page size is 4 KiB), `memory.stat`'s anon / kernel / sock, and
        `kill -TERM` (exit 0). The test binaries' RSS reads VmRSS from
        `/proc/self/status` (fix round 1; it was statm × 4096 before,
        the same on that 4 KiB-page host).
      - (d) an idle loopback TCP socket: 3 800 B of `memory.current`,
        3 764 B of it kernel (slab), sock 0 (4 000 sockets).
      - (b) an idle spliced link stream: 16 699 B with two sockets (the
        test's client end is in-process), anon 8 626 B (as Task 15's
        debug figure); one socket on wg's side in production: 12 899 B.
      - (c) a header-stage connection (waiting for a permit): 10 755 B
        with two sockets, anon 3 039 B; production (one socket) 6 955 B.
        An idle admitted edge session: 23 929 B with four sockets
        (client, accepted, the dial, the fake Traefik's end) and 4 096 B
        of sock (the PROXY header queued unread at the fake Traefik);
        wg's own two sockets in production: 12 233 B. Its 8 KiB slot
        isn't allocated while idle (anon 5 022 B), so the 22 MiB of
        slots below come on top when the sessions move data.
      - *The worst case, all bounds full at once:* byte budgets 114 MiB
        (people 40 + link 48 + edge slots 22 + header pool 4) + link
        streams 3 072 × 12 899 B = 37.8 MiB + edge sessions 2 816 ×
        12 233 B = 32.9 MiB + header stage 2 048 × 6 955 B = 13.6 MiB +
        the permit holders' `read_header` frames 1.1 MiB + baseline
        8.1 MiB = **207.5 MiB**, against 120 MiB (the target) and
        128 MiB (the limit). Not counted, unmeasured: the kernel's
        receive / send queues of non-idle sockets (cgroup `sock`, bounded
        by the kernel's `tcp_rmem` / `tcp_wmem`, not by any wg budget:
        a splice waiting on its peer leaves the data there).
      - *No rebalance inside the allowed moves fits.* Fixed by the
        rules: link 48 MiB + 37.8 MiB (3 072 sockets kept) + the
        baseline 8.1 MiB = 93.9 MiB; the people netstack at its floor
        16 MiB → 109.9 MiB, leaving 10.1 MiB for the whole edge. The
        edge's floor with 16 reserved per provider: 16 × 48 = 768
        sessions × (8 KiB slot + 12 233 B) = 15.0 MiB, + the header
        stage's reserve 16 × 47 = 752 × 6 955 B = 5.0 MiB, + the header
        pool's reserve 8 × 47 × 4 KiB = 1.5 MiB = 21.5 MiB. Minimum
        total **131.4 MiB** > 128 MiB. The user's ruling is needed on
        something outside these moves (fewer link sockets, fewer
        reserved providers or a smaller reserve, cutting per-connection
        state such as the ~8 KiB a spliced link stream keeps outside
        the netstack, or the limit).
    - *Task M trims (no behaviour change; the ruling: the limit stays,
      a process-wide governor, section "Memory governor (Task M)").*
      Three cuts of per-connection state, then (b) and (c) re-measured
      the same way (the same image, release + debug assertions, alone
      under `--memory 128m`; before = Task M's re-run of the Task 18
      tests at f279699b, beside Task 18's own figures):
      1. *A spliced link stream's task.* The CONNECT handler's hijack
         used to await the whole splice, so the server's connection task
         (its `serve_io` frame, the request, the connection's reader
         state) lived as long as the stream. The hijack now spawns the
         splice as its own task and returns at once; the connection task
         ends there (`link::connect::splice`; the stream, its guard and
         its counts are as before — `revoke_during_established_write_ends_it`
         now also requires the connection task to end at the hijack).
      2. *`supervise::guard` boxes its future once.* As an `async fn`
         over `catch` it kept the guarded future up to three times over
         in the task (its argument, `catch`'s argument and `catch`'s
         pinned copy): an accepted edge session's task measured 3 224 B
         in the release build. It is now a plain fn: the future boxed
         once, polled in place under `catch_unwind` (a panic still logged
         and counted once, the future dropped first). Every guarded task
         gains (the edge's connections, the people edge and per-listener
         connections).
      3. *An accepted edge session runs in its own task* on the gateway
         path (`Spliced::run`, `edge_conn`-guarded: the session's
         streams, its leftover and its guards — table entry, slot, caps,
         dropped in the old order), so the connection's task with its
         `serve_gateway` frame (528 B) and the boxed `read_header` one
         (1 472 B) ends at the accept; the built-in path (`handle`)
         still awaits it. The header stage and pool share the
         listener's `Arc<str>` instead of copying the provider's name per
         connection. `hooks::frame_sizes` adds `spliced` (32 B, the task)
         and `spliced_run` (1 048 B, its boxed future), pinned by
         `frame_sizes_are_pinned`.

      | Measured (per item) | before: current / anon | after: current / anon | production after (wg's own sockets only) |
      |---|---|---|---|
      | (b) link stream, 2 sockets | 16 732 / 8 626 B (Task 18: 16 699) | 10 392 / 2 560 B | 6 592 B (− the client's 3 800 B socket; was 12 899) |
      | (c) header-stage connection, 2 sockets | 10 666 / 3 038 B (Task 18: 10 755) | 9 397 / 1 712 B | 5 597 B (was 6 955) |
      | (c) idle edge session, 4 sockets + 4 096 B sock | 24 838 / 5 022 B (Task 18: 23 929) | 22 266 / 2 904 B | 10 570 B (− 2 × 3 800 and the queued header; was 12 233) |
      | (a) idle, all three roles (in-process) | 8.07 MiB | 7.35 MiB | |
      | (d) idle TCP socket | 3 799 B | 3 865 B | |

      (An intermediate step, the session's splice working on its
      struct in place instead of moving the fields out, measured 828 B
      more a session — musl's size classes — and was dropped.) The
      worst case of the list above with these figures: link streams
      3 072 × 6 592 B = 19.3 MiB (was 37.8), edge sessions 2 816 ×
      10 570 B = 28.4 MiB (was 32.9), the header stage 2 048 × 5 597 B
      = 10.9 MiB (was 13.6): still past 128 MiB with every byte budget
      full at once, which is what the governor refuses.
    - Tests: `tests/edge_budget.rs`
      (`without_pressure_a_person_and_a_provider_go_past_their_shares`,
      `a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full`,
      `a_write_blocked_session_holds_only_its_own_slot`,
      `a_spent_budget_refuses_busy_until_a_session_ends`,
      `a_budget_without_slots_refuses_every_session`,
      `the_built_in_path_refuses_busy_without_a_slot` (fix round 4: the
      built-in path through `handle` and a `TunnelStream`); every `busy`
      refusal's close is pinned as a FIN (`refused_at`); each ends with
      the sessions, caps, slots and the budget's per-tenant entries at 0
      — `support::edge::wait_idle` also requires 0 slots, 0 header
      permits and 0 waiters —, and none closes a session for `pressure`,
      `idle` or `lifetime`), the slots back at 0 after a dial failure
      (`tests/edge.rs::dial_failure_uncounted`), a failed header write
      (`tests/edge_count_order.rs::a_failed_header_write_gives_its_slot_back`)
      and a closed failed header (`close_during_failed_header_counts_nothing`),
      `tests/edge_duplex.rs::full_duplex_sessions_never_wait_on_each_other`,
      `edge::splice::tests` (`pending_is_spliced_whole`,
      `the_bytes_go_through_whole`, `an_idle_direction_holds_no_buffer`,
      the ignored `splice_throughput`) and `edge::budget::tests` (the
      default sizes, `without_pressure_the_shares_never_apply` — a
      provider alone reaches 1040 —, `under_pressure_only_within_the_shares`,
      `a_provider_with_nothing_is_admitted_however_the_others_fill`,
      `a_provider_never_spends_another_providers_person`,
      `a_budget_without_slots_admits_nothing`,
      `a_slot_goes_back_on_drop_and_unwind` and the seeded simulation
      above). REDs by mutation, each reverted: the shares applied without
      pressure (four unit tests and three integration tests fail), no
      reserve (four unit tests and the finding-1 integration test fail),
      no refusal at admission (the three `busy` integration tests fail).
      Fix round 4's simulation REDs: the shares applied without pressure
      (`the_budget_keeps_its_rules_in_seeded_runs` fails with three other
      unit tests), the person share dropped (it fails with two others).
    - The header reader's leftover (≤ 4096 bytes) is spliced as its own
      exact-size buffer, never truncated (M4).

## Go-side notes

Observations about the Go wg made while porting (no Go fix: user ruling
2026-12-23; reporting upstream is the user's call).

- **A remote crash of the Go wg** (Task 9 fix round 3, recorded in round
  4): gVisor reassembles a fragmented ICMP echo request of 65516–65536
  bytes of payload (its bound is `header.IPv4MaximumPayloadSize` = 65536,
  ipv4.go:1255-1259) and then panics building the reply at
  ipv4/icmp.go:451 ("expected to parse IPv4 header we just created"): the
  reply's total length overflows 16 bits. One fragmented echo from any
  peer of a role crashes the Go wg. The range is likely wider when the
  request carries IP options, since the reply copies them (a longer
  header, so a shorter payload already overflows); not probed. Rust never
  reassembles past 65515 bytes and drops every packet with options
  (`reachability-ip-options`), so it answers neither. The vector probes
  ICMP only past 65536 for that reason.
- **A worker can crash the Go wg on the primary** (Task 16): the link
  role's /metrics scrape parses each agent's body with expfmt's
  `TextParser`, which panics (a nil map write in `startLabelValue`) on
  e.g. `# TYPE s summary\n# TYPE g gauge\n{"s",b="1"} 1\n`. The scrape
  goroutine has no `recover`, so one worker's agent (compromised or
  buggy) answering such a body kills the whole wg process (every role)
  at the next Prometheus scrape. Rust refuses that agent's scrape
  (`agent-body-parser-panic`).
- Go re-exposes an agent's HELP text with invalid UTF-8 bytes on the
  primary's /metrics (`agent-body-help-not-utf8`; Rust refuses).
- **Go's agent parse is quadratic and unbounded while it runs** (Task 16
  fix round 1): `TextParser`'s duplicate-label check scans the labels
  read so far for every new label (O(labels²) on one series: a 4 MiB
  body of ~400k labels takes a long time), and `maxAgentFamilies` /
  `maxAgentMetrics` are checked only after the whole body is parsed, so
  one agent's 4 MiB body can build ~1M series in memory first. Rust's
  check is linear, it caps labels at 128 and checks the family / series
  caps while it parses (same outcome).
- gVisor evicts reassemblies by memory across all peers
  (fragmentation.go:217-225, 4 MiB high, 3 MiB low), so its reassembly
  outcome can depend on other peers' traffic; the Rust equivalence
  ("Poisoned keys" above) is required only for deterministic single-peer
  sequences.

## Fuzzing

wg's row of group-gate/SECURITY.md's hardening table (wg has no
SECURITY.md of its own until the port ends):

| Defence | What it stops | Where | Checked by |
|---|---|---|---|
| Fuzzing | crashes, hangs and invariant breaks on the remote-input paths (tunnel datagrams, tunnel IP packets, DNS messages, agent metrics responses, a gateway's edge stream, link's CONNECT requests) | `fuzz/` (cargo-fuzz targets, seeds, harness) | CI `wg-fuzz` (60 s a target); `cargo test` replays seeds and regressions (`tests/fuzz_regressions.rs`); CI `wg-rust` "Hardening": fuzz lock and seeds |

`fuzz/` is group-gate's shape: a cargo-fuzz crate with its own workspace
and Cargo.lock, thin targets around `fuzz/src/harness.rs` (its module docs
give each target's input encoding and invariants), seeds from
`fuzz/make_seeds.py` (stdlib only, deterministic, ≤ 40 files a target,
≤ 8 KiB each; `rust-hardening.sh seeds wg` compares them with its output),
crash inputs kept in `fuzz/regressions/<target>/` with their fix, builds
with debug assertions (`cargo fuzz … -a`; the `test-hooks` feature the
harness needs is refused in an optimised build without them).

| Target | Input | Invariants checked besides "no panic / overflow / hang" |
|---|---|---|
| `netstack_inbound` | a program of IPv4 packets (raw, built, fragment sequences of one datagram, TCP segments that track the connection, ICMP quoting a dial's SYN) fed through `Inner::step` — `iface::admit` → `reasm` → smoltcp ingress → the egress poll — on a people (1280, cap 128) or link (1380, cap 2032) stack, with accepts, reads, writes, closes, half-closes, dials, UDP reads and echoes, listener closes, and the clock moved by the input (`netstack::hooks`: `Net::manual`, `manual_step`, `manual_advance`, `manual_counts`) | reassembly: ≤ 4 slots, ≤ 1 incomplete datagram per source, ≤ 256 tombstones and ≤ 16 per source, ≤ 1024 exact blocks, 0 or 1024 buckets; ≤ the D12 socket cap and buffer budget; whatever reaches smoltcp is IPv4 without options to the stack's own address, never a TCP fragment, IGMP or ICMPv6, and never a datagram past 65515 bytes of payload (F6); everything sent is from the stack's address; an egress RST only for a connection the stack aborted, one each; a UDP datagram read is within the bound |
| `tunnel_inbound` | a program of UDP datagrams at the WireGuard socket (raw, valid shapes with junk, a gotatun client's initiations and data messages with byte patches, replays, floods that put the device under load) through the device's receive path (`tunnel::DeviceProbe`: `Shared::incoming` without a socket), plus netstack packets out, timers, aged sessions and peer re-syncs; the client answers what the device sends it | answers go only to the datagram's sender and are well-formed WireGuard messages; a datagram failing receive.go's shape check gets nothing, delivers nothing, moves no endpoint; only the client peer's endpoint moves, by an initiation, a response or a transport message, to the sender; every delivered packet is IPv4, cut to its total length, from the client peer's own address (cryptokey routing); a netstack packet goes only to the endpoint of the peer whose address is its destination; `sync_peers` refuses exactly the duplicate |
| `dns_codec` | `flags` u8 (bit 0: compress), `size` u16, then a DNS message through `goport::dns` (Task 12): unpack (with Go's partial result on an error), every record's `String()`, pack, `Copy`, unpack of the packed bytes, `Truncate(size)` | an unpack error leaves a message that packs or refuses without panicking; `Copy` equals the message; the packed message is ≤ `Len()` + 1 bytes (Go's buffer); unless a record ended early (`is_partial`) or holds an octet string with a backslash (both unstable in Go too), the packed message unpacks and packs to the same bytes; `Truncate` leaves a TSIG-signed message alone, a message that fits unchanged and uncompressed, and otherwise only drops records (each section a prefix, the OPT record moved last), sets TC when it drops one, and packs to ≤ `max(size, 512)` bytes unless only the question and OPT are left. On stable, `tests/fuzz_regressions.rs` `dns_codec_outputs_parse_with_hickory` also has hickory-proto parse every message it packs from the seeds and regressions (the fuzz lock has no hickory) |
| `resolver_inbound` | `flags` u8 (bit 0: TCP, bit 1: an upstream reply follows), `qlen` u16, a request of `qlen` bytes, then the upstream's reply, through `resolver::dns_server::request` (Task 13: raw header, accept rules, unpack) and the Rewriter (example.org, team-b.test; server 203.0.113.10 / 2001:db8::10), truncation and `reply_bytes` | only a message without a header or with QR set goes unanswered; a refusal has the request's id, QR, FORMERR or NOTIMP, AA and Z clear and no records; a served request had an accepted header (≤ 1 answer, ≤ 1 authority, ≤ 2 additional; no question only for miekg's "Qdcount is a lie" at the 12-byte end); the answer has the request's id, is SERVFAIL without an upstream and the upstream's unchanged outside the domains; inside them no AD, no RRSIG, no answer A / AAAA at a server address (v4-mapped included) and no duplicate in a section; a UDP answer packs to ≤ max(512, EDNS size) unless only question and OPT are left or it is TSIG-signed |
| `agent_body` | `flags` u8 (bits 0–5: read size, 0 = 4096; bit 6: a second agent reads the same response; bit 7: a third agent failed), then an agent's raw response after the scrape's request, through `link::agent::gather::read_agent` (Task 16: `http1::read_agent_body` (identity only), `gather::parse_agent` with the caps) and `merge` | a read holds ≤ 2000 families, ≤ 20000 series and ≤ 128 labels a series; the merge starts with `wg_link_agent_scrape_ok`, one series per agent in order, 1 exactly for those read; every other family is `portcullis_agent_*`, not empty, sorted and unique; every series has exactly one `server` label, an agent that was read, labels sorted; no agent has more series in a family than it gave without a `server` label naming another (mutation check: the forged-series filter removed → "2 series of a, it gave 1" on a seed); every merged series' labels other than `server` are exactly a label set its agent gave in that family; a family's merged type is the first type any agent read gave it (fix round 1) |
| `edge_inbound` | a selector (the listener's provider, a wrong port or gateway, four clocks, no document at either read) and the bytes a gateway sends, through `serve_gateway`'s checks in its order (`edge::hooks::gateway_bytes` calls `serve_gateway`'s own stage functions, `gateway_stage` → the PROXY header through the same 4096-byte reader → `header_stage` → `ingress_of` → the second document → `admit`; only the socket plumbing — the caps, the header timeout, the reject's close — stays outside) against a fixed document of two hook providers | an admission is exactly one of the document's devices of the listener's own provider, unexpired, at a clock where the document is valid and the provider fresh, with that device's id and user and the listener's port and gateway as its ingress (written independently of `admit`); nothing passes the gateway stage with a wrong port, gateway or no document, and nothing is read before it; every reject is a reason of its stage; the reader takes at most 4096 bytes and what it buffered past the header is the stream's next bytes |
| `link_connect` | a selector (control or data path; the live and applied documents: both, no live, live without w3, none applied) and up to 4096 bytes a client sends on one connection, through gocompat's `serve_conn` and link's real handler (`Link::handler`) over a fake stack whose dials reach in-memory recording agents, against a fixed document (w1 ready, w2 enrolling, w3 ready; relays gitea and gitea-b on w1, app on w3) | a 200 only for a request starting `CONNECT ` with both documents present, exactly one dial; a control dial only to a listed peer's :7443 (never w3 when the live document lacks it); a data dial only to the relay's server's :7000, the agent's first line exactly the preamble `{"instance","service","port"}` with `I.S.relay:P` and `Bearer <I's token>` in the input and a service matching Go's `serviceRe` (written independently); every byte an agent got past the preamble is a suffix of the input (the hijack's buffered bytes, then the rest, in order); nothing but a preamble without a 200; no stream left once the connection is done |
| `people_http` | `sel` u8 (bits 0–5: read size, 0 = 4096), then the bytes a client sends to the people role's :80 (the stream ends after them), through G-W1 `serve_conn` with `people::http_options()` (ReadHeaderTimeout 10 s, IdleTimeout 30 s) and `people::redirect_handler` on an in-memory stream | every answer's status is one the server may give (100, 200 for `OPTIONS *` with no body, 308, 400, 417, 431, 501, 505; 500 only with the test-hooks panic Host in the input); a 308 has one `Location` = `https://` + a host that is not empty (not `/` or `?` next), its authority (up to the first `/` or `?`) a host the client sent (a Host value, obs-fold continuation lines unfolded as Go's textproto does, or a request target's host, its port dropped) without `@`, `\`, space or a control byte, followed by the end, `?` or a path not starting with `//` (class `people-redirect-target`), no body, `Content-Length` 0 or none (HEAD); the handler's 400 is `no host\n` as text/plain with nosniff; nothing follows an answer with `Connection: close`, and such an answer without a length has no `HTTP/1.` anywhere in its body (Go's closing bodies are fixed texts without a trailing CRLF, so a response after one would follow it directly); no header line holds a CR; an ended in-memory connection never waits (5 s bound) |

- **Valid shapes.** The tunnel seeds can't hold a fixed valid initiation
  usefully (a stdlib-only make_seeds.py has no X25519 / ChaCha20-Poly1305,
  and the device's responder ephemeral and indices are random, so a
  recorded exchange wouldn't replay). Instead the harness's client (the
  first peer's fixed key, gotatun's `Tunn`) makes them: operation 1 is a
  MAC-valid initiation, operation 2 a data message on the session, each
  with optional byte patches (a patch in mac2 keeps mac1 valid). The
  device's randomness (ephemerals, indices) makes `tunnel_inbound` not
  fully deterministic; the netstack's seed is fixed (`SEED`), so its
  sequence numbers replay.
- **The expected panic.** libfuzzer-sys's panic hook aborts on every
  panic, a caught one too, so `people_http`'s test-hooks Host (D24: the
  handler's `catch_unwind` answers 500) was a "deadly signal" under
  libFuzzer (CI run 52211744960). The harness wraps that hook once, on
  the first input (`QUIET_TEST_HOOK_PANIC`): exactly the `&'static str`
  payload `people::PANIC_MESSAGE` raised in `src/people.rs` is ignored,
  every other panic goes to libFuzzer's hook and aborts. Once, never
  swapped per input: the hook is process-wide and cargo test runs the
  targets on parallel threads. `tests/fuzz_panic_hook.rs` (a binary of
  its own) installs a recording hook first, as libFuzzer does, and
  requires no people_http seed or regression to reach it, and any other
  panic to.
- **Reach.** `tests/fuzz_regressions.rs` `seeds_reach_every_path` requires
  the seeds together to reach fragments fed to smoltcp, UDP reads,
  accepts, dials, aborted-connection RSTs, handshake responses, cookie
  replies under load, delivered packets and data sent, DNS messages
  repacked to the same bytes and truncations that dropped a record,
  resolver refusals, served requests and A records rewritten, so a
  format change can't leave the corpus stopping at the first checks.
  `resolver_inbound` (Task 13): the Rewriter's RRSIG drop removed →
  "RRSIG kept"; the harness's own first guess that every served request
  has one question failed on a seed (miekg's "Qdcount is a lie": a
  12-byte message with qdcount 1 unpacks with no question and no error,
  and Go serves it — the Forwarder answers FORMERR), so the invariant
  follows Go. Its accept rules, scope match and UDP size are the
  harness's own (from Go's code, review M1), not calls into the port:
  `accept` admitting qd = 2 → "served a refused header" on a seed.
  Mutation checks made while writing it (each reverted): the egress RST
  filter removed → "egress RST … never aborted"; the 65515 bound loosened
  → "fed a fragment ending at 65528"; the inbound source check removed →
  "delivered from a spoofed source". `dns_codec` (Task 12): Truncate's TC
  for dropped answers removed → "records dropped without TC" (and
  `dns_codec_vectors`); the OPT record put back first → "OPT not kept
  last"; Truncate's loop allowed 64 bytes over → "truncated to 1292 bytes,
  more than 1232"; compression pointers 4 bytes off → "packed message
  doesn't unpack", `dns_codec_outputs_parse_with_hickory`,
  `hickory_parses_every_emitted_message` (805 refusals) and
  `dns_codec_vectors`. Before CI's cargo-fuzz runs, 4,000,000 random
  mutations (byte sets, bit flips, cuts, inserts, deletions, splices) of
  the seeds and the 4819 vector messages through `harness::dns_codec` on
  stable (a throwaway test, removed) found no invariant break and no
  hickory refusal outside the exemptions.
- **Not reached.** Wall-clock timers (the ICMP limiter, the half-open
  8 s and orphan 60 s timeouts) don't follow the moved clock; dials never
  time out (their timer runtime is never driven).
  `resolver_inbound` stops before the network: the upstream exchange
  (sockets, timeouts) is the vectors' (`resolver_server_vectors`).
  `edge_inbound` covers the decisions, not the sockets: the caps, the
  header timeout, the splice and the close kinds are `tests/edge.rs`'s
  (the stream never stalls, so slow_header is never reached).
  `people_http` covers one connection's bytes through `serve_conn`, not
  the role's listeners or the 443 hand-off to the edge
  (`tests/people_serve.rs`, the edge's own tests); its stream never
  stalls, so ReadHeaderTimeout and IdleTimeout are never reached (the
  vectors' `stall_*` cases are `redirect_vectors`').
  `link_connect` stops at 4096 bytes, so the header cap's 431 is
  `link_connect_vectors`' (Link below).
- **People (Task 11).** Seeds: 28 requests (hosts with and without
  ports, IPv6, an empty host and `:80` — the handler's `no host` —,
  characters Go's server refuses as a malformed Host first, absolute-form,
  `OPTIONS *`, HEAD, HTTP/1.0 and 2.0, pipelining with a refusal in the
  middle, a body, 100-continue, chunked and an unknown transfer coding,
  `Connection: close` then another request, a large header, a duplicate
  or folded Host, garbage, a cut request, leading CRLFs, an opaque
  target). `seeds_reach_every_path` also requires a redirect, a `no host`
  and a server refusal (`people_redirects`, `people_no_host`,
  `people_refused`). Mutation check (reverted): the handler's empty-host
  check removed → "a redirect without a host: https:///p/q?z=1" on a
  seed. Not run under libFuzzer locally (no cargo-fuzz here): CI
  `wg-fuzz` runs it 60 s like the others.
- **Edge (Task 10).** Seeds: 31 programs (each provider, wrong port and
  gateway, the four clocks, no document at each read, v1 / LOCAL / TCPv6
  / UDP headers, TLVs, truncated and non-PROXY streams, a payload past the
  reader's buffer). `seeds_reach_every_path` also requires an edge header
  read and an admission (`edge_headers`, `edge_admitted`). Mutation check
  (reverted): the port check removed from `gateway_ingress` → "past the
  gateway checks with a wrong port / gateway / no doc". The target builds
  with the pinned nightly; it was not run under libFuzzer locally
  (cargo-fuzz isn't installed here): CI `wg-fuzz` runs it 60 s like the
  others (`cargo fuzz list`).
- **Link (Task 15).** Seeds: 39 programs (control: each peer, w3 with and
  without the live document, no live document, nothing applied, wrong
  port / address / zero-padded / IPv6-mapped / name targets, GET, a Host
  unlike the target, a payload of every byte, HTTP/1.0 with bare LFs, a
  cut head, HTTP/2.0, empty; data: each token, w3's relay with and
  without the live document, another instance's token, no / unknown /
  two bearers, Basic, bad ports / services / instances, a dotted
  service, a worker address, a fake preamble in the payload, POST).
  `seeds_reach_every_path` also requires a CONNECT answered, refused,
  spliced, and a data preamble (`link_requests`, `link_rejected`,
  `link_spliced`, `link_preambles`). Inputs are cut at 4096 bytes: the
  16 KiB header cap's 431 path sleeps 500 ms (Go's `handleReadError`
  pause), too slow for fuzzing; `link_connect_vectors` covers it (20 KiB
  pads). The fuzz crate's tokio gains `io-util` (a feature of the same
  pin, no lock change). Mutation check (reverted): `other_instance`
  removed → "gitea-b spliced without its token" on a seed. Like edge, the
  target builds (clippy on the fuzz crate) but was not run under
  libFuzzer locally.
- **Locks.** `fuzz/Cargo.lock` was resolved offline from wg's lock
  (`cargo metadata --offline` on a copy of ../Cargo.lock): it adds only
  libfuzzer-sys 0.4.13, arbitrary 1.5.0 and jobserver 0.1.36 (group-gate's
  fuzz lock's versions; getrandom 0.4.4 was then the fuzz-only range; wg itself moved to it later). The
  dev-dependencies' windows-link 0.100.0 is kept through a
  `cfg(any())` dependency (never built) so `rust-hardening.sh locks wg`
  finds every version of ../Cargo.lock.
- **Test hooks in wg** (feature `test-hooks`, refused in release builds):
  `netstack::hooks` records what a manually driven stack fed, sent and
  aborted (an `Option` field of `Inner`, None outside `Net::manual`), and
  `tunnel::DeviceProbe` builds the device's shared state without sockets,
  and `edge::hooks::gateway_bytes` runs `serve_gateway`'s checks on
  in-memory bytes (the same functions; no socket, cap or splice).
  Production paths only moved: `Net::shared_with_seed` and
  `Shared::new` / `Shared::sync_peers` are the old bodies of `with_seed`,
  `Stack::new` and `Stack::sync_peers`.

## Known gaps

- (Task 7) Secret copies not zeroed: x25519-dalek takes the private
  scalar by value (`x25519(k, basepoint)`), so `public_key_of` leaves an
  unzeroed stack copy, and gocompat's `pem::decode` returns the DER in a
  plain `Vec` (link-csr wraps it in `Zeroizing` at once, but the decoder's
  own intermediate buffers aren't zeroed). Task 8: the device holds the
  key in one x25519-dalek `StaticSecret` (zeroed on drop; no `Debug`) and
  the `Tunn`s hold its clones (zeroed on drop too); `StackConfig`'s
  `Zeroizing` buffer is dropped as soon as the secret exists. The one
  remaining copy is the by-value `StaticSecret::from([u8; 32])` (x25519
  has no constructor from a reference), a stack temporary per `Stack::new`,
  as `public_key_of`'s. Not closable without `unsafe` (forbidden); kept as
  a known gap. Task 11: `people::load_key` reads the file into a
  `Zeroizing` buffer that grows by copying (never `Vec`'s reallocation),
  decodes with gocompat's `decode_string` (it reserves `len · 3 / 4`, so
  the output never reallocates) and wraps a successful result in
  `Zeroizing` before copying it into the returned `Zeroizing<[u8; 32]>`.
  Residual: `decode_string` builds a plain `Vec` and returns it only on
  success; on a decode error (a file that isn't valid base64) that `Vec`,
  holding the bytes decoded before the bad quantum, is dropped unzeroed,
  and the decoder's per-quantum stack temporary (`dbuf`, 4 decoded
  sextets) is never zeroed either. Closing it needs a gocompat decoder
  into a caller-owned buffer; not done in Task 11.
- (Task 7) `genkey` / `genkey-tls` drop the key `File` without checking
  close(2), where Go returns `f.Close()`'s error (exit 1). The write and
  fchmod are checked; only a deferred write-back error at close would go
  unreported (as the status.json close note under Recorded differences).
- (Task 9, for Task 13) smoltcp fragments IP packets of up to 8192 bytes
  (`fragmentation-buffer-size-8192`) and reassembles up to 65515 bytes of
  payload (the pinned gVisor: 65536; past 65515 smoltcp panicked answering,
  fix round 3) (the `alloc` buffers grow; four datagrams at once with
  `reassembly-buffer-count-4`, one per source, 4 s, gVisor's fragment
  rules, poisoned keys for 30 s; fix rounds 1 to 4),
  so a 4096-byte EDNS answer is delivered (`udp_4096_fragmented_both_ways`)
  and a UDP socket's 16 KiB receive buffer caps a reassembled datagram.
  gVisor sends up to 65535; `TunnelUdp::send_to` refuses a datagram over `UDP_MAX_PAYLOAD`
  (8164 bytes) with `InvalidInput` instead of accepting what smoltcp
  would drop (class `netstack-udp-max-payload`).

- The arm64 image (`aarch64-unknown-linux-musl`) is a static non-PIE executable (no code ASLR: rustc's target lacks static-pie, which `x86_64-unknown-linux-musl` has). The same holds for group-gate and the forwarder; it is scheduled as a shared hardening item after the port (an arm64 image check in CI, then a static-pie fix). wg's arm64 build stays as group-gate's.

## Differential harness (Task 19)

History: the harness, its job and script were deleted with the Go wg (Task
24); only `tests/diff_fixed.rs` and its committed export remain.

`tests/wg_diff/` (CI job `wg-diff`, `.github/ci/wg-diff.sh`): proof bar B
while the Go wg exists. The Go wg (`-tags diffharness`) and the Rust wg
(`--features diffharness`, debug) run one after the other on the same
scripted scenarios, each in its own work dir with the file clock
`WG_DIFF_CLOCK_FILE` and every key / bearer marked `RDSECRET<n>`.

- **Networks.** `net.py up` (sudo) puts every compose address on `lo` as
  a /32 (portcullis-vpn wg .3, gateways .16–.18, a non-gateway .40;
  vpn-edge Traefik .66 / wg .67; link Hub .82 / wg .83:3128; link-data wg
  .130:3129, a relay .161; wg-egress 172.30.99.2 with the DNS fake .53;
  metrics 172.30.98.2:9100). Sources are bound per role, so wg's own
  source checks (the gateway, the edge address Traefik sees) are the real
  ones; no Docker network is needed. Fakes: Traefik (records the PROXY
  header and bytes, answers `pong:`), the DNS upstream (UDP + TCP, a fixed
  zone), the WireGuard peers (`tests/wg_diff/peer`: wireguard-go + gVisor
  netstack, the people clients and the workers, whose :7443 is a TLS 1.3
  agent and :7000 the data port).
- **Scenarios** (`scenarios.py`): edge_admission's generator (one
  scenario per document; PROXY corpora, caps, close timing), the PROXY
  corpus, gateways, caps, pressure, rechecks (immediate / within the 2 s
  recheck / at 5 s), documents written mid-flight, the slow header, the
  people role (DNS by bytes over UDP and TCP, :80, the built-in edge
  path, an expired and an unknown peer), link.control / link.data
  CONNECT corpora with a worker removed under an open stream, agent
  forgery (`fake_agent.agent_corpus`), the status port's bounds (pod
  mode). `/metrics` after every step; `status.json` on the `status`
  steps (it is written every 10 s).
- **D3 note (ruling, fix round 1): status.json is compared on status
  steps, one in every scenario at least, before stop.** `scenarios()`
  appends `final_status` to every scenario that doesn't already end
  with a status step (`test_scenarios_build` holds it).
- **Comparison** (`run.py`, D4 per component, D3 by shape): outcome,
  Traefik's bytes, worker preambles and agent requests, the DNS upstream's
  bytes (id masked), the /metrics change (numeric, so an earlier pinned
  count doesn't carry; HELP / TYPE only in the start step's full set; the
  status build's gauges `wg_role_up`, `wg_provider_stale`,
  `wg_people_peers` only on `status` steps, since they change at the
  10 s build; not in the start step's set, whose first build may run
  before every role is up: the first status step compares their values
  from an empty base), `status.json` (times and the per-peer `rx` / `tx`
  byte counters by shape, peers sorted, D18), log
  lines (stamp off; the start lines as a set). D3 shapes: the `Date`
  header, the tunnel client's source port in the PROXY header, handshake
  times / byte counters (a histogram's `_count` / `_bucket` stay
  numeric). An allow is any connection reaching Traefik (header or not),
  a worker preamble, a 200 CONNECT, a resolver answer, a document taken,
  an agent's series exposed. CRITICAL, checked before any pin (a pin
  never accepts one): Rust allowing what Go denies; a held connection
  closing later than Go's or still open where Go's ended (its class is
  `open` while open); a `held_send` step, or an `edge` / `connect` step
  that holds its connection, ending open on Rust's side where Go's ended
  (FIN or RST) or never connected (refused, no answer), whatever the
  bytes. A held `connect` that ended at once is still held, with its end,
  so later steps compare it too. A deny-side difference passes only through a
  pin of `tests/vectors/accepted/harness.json` whose class is a **bold**
  entry of this file's "Deny-side classes" section with a row in
  `tests/vectors/accepted/README.md`, for that scenario and step, those
  components and the pinned Rust answer; a pinned step that allows, or a
  pin a full run never uses, fails. `go_normalisations` are
  recorded differences that are no allow or deny (`device-log-lines`:
  wireguard-go's own `ERROR: wireguard:` lines; `agent-content-encoding`:
  Go's `Accept-Encoding: gzip` on the agent scrape), applied to Go's side.
  Pinned today: `edge-user-cap-per-provider` (edge_caps a4_second_device),
  `edge-stale-ingress` (edge_doc_writes rest_of_header, watch_half),
  `vpndoc-trailing-close` (trailing_close, trailing_close_doc,
  status_trailing), `agent-content-encoding` (link_agents_gzip gzip),
  `agent-body-help-not-utf8` (link_agents_help_not_utf8 help_not_utf8).
  A pinned class's aftermath is kept out of later steps by the scenario
  (the case closed at once, last in its scenario, or its own scenario).
- **Secrets.** Every form (raw, hex, base64 / base64url at each
  alignment, the marker alone) of every key and bearer, and each line of
  the TLS keys, is searched in both sides' logs, /metrics, status.json,
  the report, the export and run.py's output; a hit fails the run, the
  report is a stub with the failure kinds only and no export is written.
  A run with any failure writes no export either (a stale one is
  removed). Failures are redacted (every form and the TLS key lines).
  The export replaces secret bytes in actions with `${SECRET<k>}`.
- **Export** `{version, run_id, seed, scenarios, steps:[{scenario,
  profile, step, clock, action, rust:{outcome, traefik_bytes, preamble,
  agent, dns_bytes, metrics_delta, status_json, logs, allow}}], counts}`
  (CI artifact `wg-diff`, gzipped). `tests/diff_fixed.rs` replays it
  in-process (`serve::start_state` + `serve_with`, the recorded clock as
  `Hooks::now` and `Hooks::watch_now`, production intervals) on the same
  addresses with its own Traefik fake and clients, and requires every
  recorded component back. The `people` profile's peers (the wg_diff
  peer: wireguard-go + gVisor) are emulated on raw packets through the
  Rust test client's tunnel (`tests/support/rawip.rs` over
  `tests/support/client.rs`, the peers' keys; the start step's
  handshakes, the UDP / TCP DNS queries, :80, the edge on :443 with
  gVisor's end words: its read deadline is "rst") with the harness's
  fake DNS upstream (`tests/support/fake_dns.rs`, recorded as
  `dns_bytes`); the `link` profile needs the worker peers and fake
  agents and is named, not replayed (Task 20's tunnel replay).
  It always replays the committed `tests/vectors/diff_fixed.json`,
  which must exist (the CI-only override `WG_DIFF_FIXED` went with the
  harness, Task 24).
  It refuses an export whose counts aren't `failures` 0 and `critical` 0,
  and one replaying no scenario; on the committed export (Task 23: CI run
  52069943079, head 78b7004d, plain JSON, 763098 bytes) `EXPECTED_RUN_ID`,
  `EXPECTED_COUNTS` (21 scenarios, 458 steps, 133 allow, 325 deny, 8
  pinned), `EXPECTED_SHA256` and `NOT_REPLAYED` are checked. It replays
  17 scenarios / 382 steps (every edge, pod and people one; people's 64:
  36 DNS queries over UDP, 16 over TCP, 7 :80 requests, 2 edge
  connections, start, status, stop); **structural only** (counted and
  named, never driven: they need the deleted worker peers and fake
  agents, TLS listeners behind each worker's tunnel): `link`,
  `link_agents`, `link_agents_gzip`, `link_agents_help_not_utf8` (76
  steps). It runs in
  CI wg-rust (`wg-rust.sh replay`: net.py's addresses on lo with sudo,
  `WG_REPLAY_REQUIRE=1`, so missing addresses fail instead of skipping;
  elsewhere, macOS included, it checks the export and says it skipped). Its secret scan looks for every form run.py's does
  (raw, hex, base64 / base64url at each alignment of the marker and of
  every key and bearer).
- **`Hooks::watch_now`** (test hook, Task 19): the vpn.json watcher's
  clock as its own hook (Go's `vpndoc.SetClock`: `time.Now` in
  production, the file clock under `diffharness`), so the in-process
  replay gives the watcher the recorded clock. Production is unchanged
  (`SystemTime::now`).

## Protocol replay (Task 20)

History: the replay, its job and script were deleted with the Go wg (Task
24); only `tests/replay_tunnel.rs` and its committed export remain, and the
saturation run moved to wg-rust ("Memory governor (Task M)").

`tests/wg_replay/` (CI job `wg-replay`, `.github/ci/wg-replay.sh`): the
tunnel layer, which can't be byte-replayed (ephemeral keys, TAI64N), is
compared by what independent WireGuard clients observe. Every case runs
first against the Go wg, then against the Rust wg: the production images
(`wg/Dockerfile`, `wg/Dockerfile.rust`), each in `docker run --rm --memory
128m --cap-drop ALL --read-only --security-opt no-new-privileges` on the
harness addresses (`tests/wg_diff/net.py`), real time, a fresh work dir
per case and side.

- **Clients.** `tests/e2e/vpn-client` (wireguard-go + gVisor, a fresh
  device per step: `--probe`, `--dns`), `tests/wg_diff/peer` (the same
  pins as a long-lived device: TCP / UDP, bulk, a link worker with its
  listeners) and kernel WireGuard (`kernel_wg.py`: a network namespace
  per client with a veth to the host on CI — `sudo ip netns`,
  wireguard-tools pinned —, a NET_ADMIN client container locally; wg
  itself never gets a capability). The Rust test client
  (`tests/support/client.rs`) is the cross-check in
  `tests/replay_tunnel.rs`.
- **Cases** (`scenarios.py`): `handshake` (configured / expired /
  unknown keys per client kind, a removed peer silent after the reload),
  `allowed_ip_spoofing` (kernel sources outside the peer's allowed IP,
  rewritten by the namespace's route: TCP, UDP, ICMP silent), the
  reachability surface of both roles (every TCP port, a UDP sample, ICMP,
  other addresses, IPv6), `peer_sync` (an unchanged peer keeps its session
  and open connection across a reload, an address change, a removed
  peer's next handshake dropped; its already-open connection stays open
  for at least the 4 s held step on both sides — Rust matches Go, recorded
  and compared, not asserted as a cut),
  `roaming`, `mtu_people` (the MSS, 1 MiB up and down per client kind),
  `dns` (vpn-client and raw UDP / TCP queries, the upstream's queries),
  `http80`, `handoff443` (the PROXY header Traefik gets: the tunnel
  source, its port exact where the client fixed it), `link` (worker keys,
  control and data CONNECTs to the worker's listeners, 1 MiB both ways,
  a revoke cutting the held streams and the handshake) and `load` (2000
  unauthenticated keys × 2 initiations with a valid mac1: alive, cookie
  replies, nothing delivered, a configured peer still gets through).
- **Comparison** (`run.py`): per step the client's outcome, what the fake
  Traefik got (source, PROXY header with the source port by shape, first
  bytes), the DNS upstream's queries (id masked) and the worker
  listeners' records (first bytes, MSS). Rust allowing what Go denies (a
  handshake answered, a connection made or answered — SYN-ACK, RST, ICMP,
  echo —, a byte delivered, a 200 CONNECT, a held stream still open) is
  CRITICAL, checked first, never pinnable. Otherwise equal, or a pin of
  `tests/vectors/accepted/replay.json` (case, step, components, fields;
  its class bold in "Transport class" above, its README row) with Rust's
  allows a subset of Go's; else a failure. A pin a full run doesn't use
  fails. Recorded: **`netstack-tcp-timestamps`** (the one difference the
  local run found; 10 of 158 steps).
- **Secrets.** Every key and bearer (marked, `generators.secret`) in
  every form is searched in both sides' logs and status.json, the report,
  the export and run.py's output; a hit fails the run and leaves a stub
  report. Keys reach clients on stdin (vpn-client) or 0600 files.
- **Export** `{version 1, run_id, cases:[{case, documents (built at the
  fixed epoch 2026-12-24T00:00:00Z, public keys only), steps:[{step, go,
  rust, class}]}], counts}`, gzipped in the artifact, none from a failed
  run. `tests/replay_tunnel.rs` refuses an export with a failure, a
  CRITICAL or a class that is neither `equal` nor a pin's of
  `accepted/replay.json`, then (on Unix with the harness addresses) per
  case starts the Rust wg in-process at the epoch with run.py's
  environment, fake Traefik and fake DNS upstream (ported from run.py /
  fake_dns.py) and replays the recorded steps against Go's recorded
  outcome, Traefik records and upstream queries (Rust's where the step
  has a pinned transport class) with **`tests/e2e/vpn-client`**
  (`WG_VPN_CLIENT`), then cross-checks each people case's leading
  handshakes with the Rust test client (always the committed
  `tests/vectors/replay_tunnel.json`, which must exist; the CI-only
  override `WG_REPLAY_TUNNEL` went with the replay job, Task 24).
  The committed export (Task 23: CI run 52069943079, plain JSON, 153189
  bytes) is pinned by `EXPECTED_RUN_ID`, `EXPECTED_SHA256`,
  `EXPECTED_COUNTS` (12 cases, 159 steps, 149 equal, 10 transport) and
  the split **`REPLAYED` 101 / `STRUCTURAL` 58** (`plan`, checked on
  every run, macOS included). Driven by vpn-client: the people cases'
  27 `handshake` steps (the kernel and wireguard-go clients' by their
  key: the outcome is only whether wg answers that key; a recorded
  `false` must be vpn-client's own "no handshake within", exit 3, a
  `true` exit 0, so a client failure never passes as wg's silence), the
  vpn-client's 6 `probe` and 8 `dns` steps. Driven on raw packets
  (`tests/support/rawip.rs` through the Rust test client's tunnel, the
  client's key: kernel_wg.py's sockets and the wg_diff peer's gVisor
  reads emulated; after a positive handshake step the client's raw
  device handshakes too; a raw step without a session is the replay's
  `RawFail::NoSession`, never an empty result, and `driven_field_errors`
  — run on every platform before anything starts — parses every driven
  step's fields with the replay's own parsers and requires each raw
  step's client to have a recorded positive handshake before it): the
  kernel client's `udp` 10 and `tcp` 27 (one of each over IPv6, from
  the client's fd00:213:: address), `probe` 11 (TCP connects, UDP datagrams, ICMP
  echo), `route_src` 2 — all of `allowed_ip_spoofing` (spoofed sources
  10.213.0.6, 10.213.0.200, 10.99.0.7: no reply, ICMP silent, nothing
  upstream or at Traefik) — and the peer's `tcp` 7. Also 2 `doc`
  reloads (built at the replay's clock) and 1 `sleep`. **Structural
  only** (records checked by `check_export`, never driven: the deleted
  kernel client's own device state and network namespace, the
  wireguard-go peer's bulk stream, the flood's load): the people
  cases' kernel `hs_time` 5, `tcp` 7 (the 3 MSS reads, 4 after a
  readdr / roam / flood: the state those left isn't replayed), `reset`
  2, `roam` 2, `hold` 2, `bulk` 2, `readdr` 1, `probe` 1 (after a
  roam), the peer's `bulk` 2, `held` 2, `flood` 1, and both link cases
  (`reachability_link`, `link`: 31 steps, the worker listeners and
  link.json's TLS identities). The replay needs
  neither `tests/wg_diff/` nor `tests/wg_replay/`: CI wg-rust's
  `wg-rust.sh replay` builds vpn-client, adds net.py's addresses to lo
  (sudo) and `ip_unprivileged_port_start` 53 for the stage, and sets
  `WG_REPLAY_REQUIRE=1` (a missing address or vpn-client fails).
- **Local run.** Docker Desktop's VM kernel has WireGuard: a holder
  container (NET_ADMIN, the docker socket) runs `net.py up` and the
  replay; each wg runs `--network container:<holder>`, each kernel client
  is its own container on a bridge network routed to the holder
  (`--kernel-mode docker --client-gw`), the work tree a named volume at
  the same path (`--work-volume`).

## Performance: Go vs Rust

History: `perf.py` needed the Go wg and was deleted with it (Task 24); the
numbers below are the last ones.

`tests/wg_replay/perf.py` (CI `wg-replay`, after the replay): both images
on the same runner, both `--memory 128m` (never raised: a miss is a STOP
for the controller, ruling Q2 as overridden), the people tunnel through
the edge to the fake Traefik with the kernel client. Floors: Rust bulk ≥
50 % of Go's each way, Rust p99 ≤ 2 × Go's, `oom_kill` 0, every one of the
1024 edge connections admitted when Go admits them. The step summary and
`wg-replay-perf.json` carry the run's table. When Go itself dies after it
started and handshook (OOM-killed, or gone), every floor Go has no value for is
`no_baseline` (`go_failed: <why>`), neither a pass nor a miss; the exit
code then rests on the floors with a baseline and the Rust absolutes,
which always count: alive, no error, oom_kill 0, all 1024 edge
connections, every bulk run (1 and 8 streams) sha256-verified, the 100
requests without a failure and a p99, all 20 fresh-key handshakes,
startup / idle / peak RSS measured. A Go that never started or never
handshook is a broken harness: exit 2, no measurement.

The reference: CI `wg-replay` on GitHub's x86_64 runners, with the
adaptive people RX (Task ARX at 2 MiB of boost, 81e87fa2, run
51820467843, 2026-12-25), both `--memory 128m`. **Floor held**: Rust
bulk up 58.9 % of Go's (floor 50 %). Marked †: the rows whose Rust
value left the 16 KiB runs' range below; the bulk rows are the RX
change, the others the run's spread.

| metric | Go | Rust |
|---|---|---|
| image size (MB) | 22.74 | 10.16 † |
| startup (s) | 0.05 | 0.05 † |
| idle RSS (MiB) | 6.42 | 2.69 † |
| peak RSS (MiB) | 114.94 (OOM-killed) | 14.39 |
| edge conns admitted | 335 | 1024 |
| CPU, bulk up+down (s) | 1.72 | 1.32 † |
| bulk up, 1 stream (MB/s) | 222.21 | 130.84 † (58.9 %, **floor held**) |
| bulk down, 1 stream (MB/s) | 115.01 | 95.97 † |
| bulk down, 8 streams (MB/s) | 127.66 | 103.04 † |
| p50 / p99, 100 requests (ms) | 0.49 / 0.66 | 0.36 / 0.49 † |
| handshakes/s (fresh keys) | 185.01 | 261.44 † |
| oom_kill | **1** (exit 137) | 0 |

History: the people buffers at 16 KiB each way (W6), three runs,
ranges (51728044586, 51730329200, 51739413015; 2026-12-25, with the
governor, before Task ARX).

| metric | Go | Rust |
|---|---|---|
| image size (MB) | 22.74 | 10.07 |
| startup (s) | 0.06–0.07 | 0.06–0.07 |
| idle RSS (MiB) | 6.0–6.2 | 2.7–2.9 |
| peak RSS (MiB) | 6.2–128 (OOM-killed) | 14.2–14.5 |
| RSS, 1024 edge conns (MiB) | – | 13.9–14.1 |
| edge conns admitted | – (dead) | 1024 |
| CPU, bulk up+down (s) | 2.5–3.7 | 2.5–3.8 |
| bulk up, 1 stream (MB/s) | 124–171 | 46–62 (**floor missed**) |
| bulk down, 1 stream (MB/s) | 0–75 | 36–59 |
| bulk down, 8 streams (MB/s) | 0 (OOM-killed) | 43–66 |
| p50 / p99, 100 requests (ms) | – | 0.43–0.59 / 0.66–0.79 |
| handshakes/s (fresh keys) | – | 164–172 |
| oom_kill | **1** (every run, exit 137) | 0 |

The bulk-up miss is the people netstack's receive window: a measurement
run with the people buffers at 64 KiB each way (51738817636, never
merged) gave Rust 78.6 MB/s against Go's 129.8 (60 %, the floor held)
with bulk down unchanged, at the cost of the socket count in the 40 MiB
budget (1280 at 16 + 16 KiB, 320 at 64 + 64). The user ruled (c)
(2026-12-25): the people RX adapts, 64 KiB − 1 with headroom and 16 KiB
under pressure, the TX stays 16 KiB, the 1280 sockets kept ("Memory
governor (Task M)", *Adaptive people RX*): its CI run is the reference
above, the floor held.

Earlier, local (Docker Desktop arm64, a VM, not the reference, before
the governor): Rust bulk up 89–91 MB/s against Go's 386–392, the same
OOM kill of Go at 128m.

Adaptive RX, local (Docker Desktop arm64, a VM, not the reference;
2026-12-25, `perf.py`, one run for base, two for each adaptive RX size;
the bulk-up floor still missed locally, where Go runs far faster than on
CI's x86; the 2 MiB boost keeps the 8 MiB one's bulk-up gain):

| build | bulk up Rust / Go (MB/s) | bulk down | 8 streams | p99 (ms) | hs/s | peak RSS (MiB) |
|---|---|---|---|---|---|---|
| base (16 KiB RX) | 105.2 / 408.0 (26 %) | 80.0 | 75.0 | 0.42 | 233 | 15.4 |
| adaptive RX, 8 MiB boost | 161.3–184.0 / 403.3–417.6 (39–46 %) | 76.1–79.9 | 72.4–73.3 | 0.43–0.44 | 227–242 | 15.6 |
| adaptive RX, 2 MiB boost (fix round 1), 2 runs | 171.8–181.3 / 408.5 (42 %; Go killed before bulk up in one run) | 71.3–85.6 | 68.2–70.3 | 0.44–0.48 | 229–232 | 15.1–15.5 |

Go's wg was OOM-killed at 128m in every run (exit 137, the engine's
`oom` event), so the floors Go has no value for (p99, edge admitted,
some bulk-down runs) are `no_baseline`, neither a pass nor a miss.
