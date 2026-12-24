# forwarder in Rust — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Go `forwarder/` (PROXY v2 forwarder image `ghcr.io/porelli/portcullis-forwarder`) with a Rust binary whose externally visible behaviour is identical, proven by ported tests, Go-oracle vectors and a differential harness (proof bar B), then cut over and delete the Go code in the same PR. This PR also lands stage 2's shared conventions: `rust-shared/gocompat`, its copy check, the toolchain-equality check, the `<comp>-rust` / `<comp>-diff` CI shape, the Go-oracle pattern and the Rust release path.

**Architecture:** One binary crate in `forwarder/` (modules `config`, `listen`, `forward`, `splice`, `main`). Go-semantics pieces live in the shared crate `rust-shared/gocompat` (byte-copied into `forwarder/rust-vendor/gocompat/`). An in-package Go `oracle_test.go` writes JSON vectors that the Rust tests read; a stdlib-Python harness runs the Go and Rust binaries against a recording fake edge and compares every byte.

**Tech Stack:** Rust 1.100.1 (group-gate's `rust-toolchain.toml` channel and builder digest), tokio (rt-multi-thread, net, time, signal, macros, io-util), socket2 (dual-stack bind, keepalive, nodelay), no HTTP stack. Harness: Python 3 stdlib. Oracle: Go (the forwarder module's own go.mod, go-proxyproto v0.16.0).

**Spec:** `docs/superpowers/specs/2026-12-22-rust-stage2-design.md` (rulings D1–D24 bind; sections "Shared conventions", "forwarder", "Allow and deny", "Proof of equality", "Cut-over and Go removal"). It wins over this plan.

## Global Constraints

- Behaviour = what `forwarder/main.go` does today (the code is the specification, D16), not its comment or the contract.
- Anti-goal: any byte forwarded that Go would not forward, or a byte Go forwards that Rust does not (D4: for the forwarder, *every byte it forwards* is an allow; no accepted class applies to them).
- Image `ghcr.io/porelli/portcullis-forwarder`, binary `/forwarder`, `USER 65534:65534`, `ENTRYPOINT ["/forwarder"]`, `FROM scratch`, static musl binary only; multi-arch linux/amd64 + linux/arm64 cross-compiled (`--platform=$BUILDPLATFORM`, never QEMU); cosign keyless signing unchanged.
- `rust-toolchain.toml` channel `1.100.1`, byte-identical to `group-gate/rust-toolchain.toml`; builder `docker.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0` (group-gate's).
- Lints exactly group-gate's `Cargo.toml`: clippy deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `todo`, `unimplemented`; `[lints.rust] unsafe_code = "forbid"`; release `overflow-checks = true`, `panic = "unwind"`; test-only hooks behind a `test-hooks` feature that release builds refuse (`compile_error!` under `all(feature = "test-hooks", not(debug_assertions))`).
- Start-up texts verbatim (stderr, no timestamp, `fmt.Fprintln`):
  - `forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)` → exit 2
  - `forwarder: FORWARDER_LISTEN must be [<host>]:<port>` → exit 2
  - `forwarder: listen <FORWARDER_LISTEN as given>: <Go's error text>` → exit 1
  - start log (Go `log.Printf`, `YYYY/MM/DD HH:MM:SS ` prefix, UTC, to stderr): `forwarder: <FORWARDER_LISTEN as given> → <edge AddrPort String()> (PROXY v2)`
- `FORWARDER_LISTEN` default `:443`. SIGTERM / SIGINT → exit 0 once the listener is closed; open connections are not waited for (Go's `os.Exit`).
- Per connection: dial the edge over tcp4, 5 s timeout; failure closes the client. PROXY v2 header = go-proxyproto v0.16 `HeaderProxyFromAddrs(2, peer, local).Format()` bytes, written once, before any client byte. Then splice with half-close. Accept errors sleep 50 ms.
- D12: at most 4096 concurrent connections; one over the cap is accepted and closed at once. Never compared by the harness.
- D13: a host name in `FORWARDER_LISTEN` refuses to start (exit 2, the FORWARDER_LISTEN text).
- No secret on argv, in logs or CI output (the forwarder has none; the harness's payloads carry `RDSECRET<n>` markers that must never reach a log line).
- Repo rules for every agent: never edit the main checkouts under `/Volumes/workspace/portcullis/{portcullis,portcullis-hub,portcullis-templates,portcullis-docs}`; work only in `/Volumes/workspace/portcullis/wt-rust-fwd` (branch `feat/rust-forwarder`); `rm` only with literal absolute paths, one per call; never bare `git stash`; never name the private repo, the AWS profile or the account id; no back-compat or migrations; no outgoing connection that might look suspicious (no port 25).

## Rulings (planner's calls; cost if wrong in brackets)

- F1 **Dual-stack listen as Go.** Go's `net.Listen("tcp", addr)` opens an `AF_INET6` socket with `IPV6_V6ONLY=0` when the host is empty, `0.0.0.0` or `::` (wildcards) and IPv6 is available, an `AF_INET` socket for a non-wildcard IPv4 literal, and `AF_INET6` (V6ONLY=1 is *not* set by Go; it sets 0 only for wildcards) for a non-wildcard IPv6 literal. Rust does the same with socket2 (`SO_REUSEADDR` on, as Go sets it; backlog = `/proc/sys/net/core/somaxconn` as Go reads it, default 4096 when unreadable). An accepted IPv4 client on a dual-stack socket arrives as `::ffff:a.b.c.d`; Go's `To4()` makes it IPv4, so the header is TCPv4. [a header family mislabelled → the edge refuses: deny-side, caught by the harness]
- F2 **Ports as Go's `parsePort`, named services refused.** The port part of `FORWARDER_LISTEN` is accepted when empty (= port 0, an ephemeral port, as Go) or all ASCII digits (leading zeros allowed; a value > 65535 is Go's listen error `listen tcp: address <port>: invalid port` → exit 1, from the vectors). Any other port (a service name such as `https`, `+443`) refuses to start with the FORWARDER_LISTEN text, exit 2. Go resolves names through `/etc/services` + its built-in table; no template sets `FORWARDER_LISTEN`. Recorded in PORTING.md and the PR as a D13-class start-up difference. [an operator using `:https` gets exit 2]
- F3 **Host literals.** The host part is accepted when empty or an IP literal by Go's `net.ParseIP` (no leading zeros in IPv4; IPv6 in brackets, as SplitHostPort gives). An IPv6 literal with a zone (`fe80::1%eth0`) refuses to start (exit 2, recorded with F2: Go resolves the zone index by interface name). Everything else is D13's host name. [as F2]
- F4 **Listen error text** is Go's `*net.OpError` text, reproduced by `gocompat::net::listen_error_text(op, addr, syscall, errno)` = `listen tcp <addr>: <syscall>: <errno text>` where `<addr>` is the *resolved* `TCPAddr.String()` (`:443` for an empty host, `0.0.0.0:443`, `[::1]:443`; port normalised, so `:0443` prints `:443`) and `<errno text>` comes from Go's own errno table (`gocompat::syscall::errno_text`, generated once from Go `syscall.Errno(n).Error()` for n = 1..133, fixed data afterwards: musl's `strerror` differs). The oracle pins EADDRINUSE and EACCES cases and the invalid-port case. [a different exit-1 text: both refuse, start-up only]
- F5 **Socket options as Go's defaults**: `TCP_NODELAY` on, keepalive on with idle 15 s, interval 15 s, count 9 (Go 1.23+ `KeepAliveConfig` defaults) on both the accepted and the dialled socket. [different idle-connection detection by middleboxes: wire-level, not compared]
- F6 **Accept errors**: `ECONNABORTED` and `EINTR` retry at once (Go's poller retries them inside `Accept`); every other accept error sleeps 50 ms and continues; a closed listener ends the loop.
- F7 **Splice structure = Go's.** Two tasks per connection; each copies src → dst until EOF or any error, then calls `shutdown(Write)` on dst (errors ignored); after both end, both sockets are closed (dropped). No timeouts, no buffering beyond one read buffer. A failed header write closes both. [different close mechanics, caught by the harness's close-class comparison]
- F8 **Log time zone**: the image has no zoneinfo and no `TZ`, so Go logs UTC; Rust always logs UTC. The harness normalises the timestamp prefix; the format is pinned by a gocompat vector.
- F9 **Oracle placement.** `forwarder/oracle_test.go` (package main, env-gated by `FORWARDER_ORACLE_OUT=<dir>`; with `FORWARDER_ORACLE_CHECK=1` it regenerates into a temp dir and fails on any byte difference with the committed files) writes the forwarder's vectors into `forwarder/tests/vectors/` and the gocompat vectors it owns into `rust-shared/gocompat/tests/vectors/`. Seeded cases use `FORWARDER_DIFF_SEED` (default 1; CI passes its run id and prints it); committed vectors are generated with seed 1. No `diffharness` build tag is needed: the forwarder has no clock and no backend (D7's tag adds nothing here).
- F10 **The e2e-vpn "forwarder in front of the real edge" step** (design: "if cheap") is parked: the harness plus the replay prove every byte, and no template uses the forwarder. Recorded as a parked follow-up in the PR.
- F11 **Design and plans travel with this PR**: the branch carries the design commits and both stage-2 plans (forwarder and enroll), so main gets them with the first merged component.
- F12 **Amendments found while porting (Go 1.27.4 is the spec, D16)**: F1 — Go listens MPTCP first and falls back to TCP (`mptcpsock_linux.go`), sets `IPV6_V6ONLY=0` on every `AF_INET6` socket of network `tcp` (not only wildcards), takes the backlog from Go's `maxListenerBacklog` (`/proc/sys/net/core/somaxconn`, fallback 128) and resolves `::` to `0.0.0.0` in the error address; Rust does all four. F2 — only a port `parse_port` calls a service name refuses (exit 2, recorded); a number by its rules (`+N`, `-0`, the uint32 `n*10` wrap: `:429496730043` listens on 443) listens as Go; an invalid one is Go's listen error, exit 1. Go's errno table is per architecture (arm64 names 133): gocompat keeps one table per `target_arch` (amd64, arm64), each pinned by Go's own vector. Details and file:line in `forwarder/PORTING.md`.

## Review Focus

1. A client that sends bytes and resets (RST) before the edge dial completes → the edge receives the header and whatever Go would deliver, the client side is closed; never a hang (Task 5 `client_reset_before_dial_closes_both`).
2. An edge that accepts and never reads while the client sends 1 MiB → no data loss once the edge reads, no unbounded memory (Task 5 `slow_edge_gets_every_byte`; the harness's `slow_edge` case).
3. An edge whose accept queue is full (dial hangs) → the client is closed at ~5 s, not before 4.5 s and not after 6 s (Task 5 `dial_timeout_closes_client_at_5s`).
4. `FORWARDER_LISTEN` with leading-zero ports (`:0443`), an empty port (`:`), `[::]:443`, `0.0.0.0:443`, `127.000.0.1:443`, `[fe80::1%lo]:443` → exactly Go's outcome or the recorded F2/F3 refusal (Task 4 `listen_vectors`).
5. A dual-stack listener: an IPv4 client → TCPv4 header with 4-byte addresses; an IPv6 client → TCPv6; a v4 source with a v6 destination → TCPv6 with the v4 side as `::ffff:` (Task 3 `header_vectors`, Task 5 `dual_stack_ipv4_client_gets_tcpv4_header`).

---

### Task 1: Crates, toolchain, lints, images, CI shape

**Files:**
- Create: `rust-shared/gocompat/Cargo.toml` (lib `gocompat`, no dependencies), `rust-shared/gocompat/Cargo.lock`, `rust-shared/gocompat/rust-toolchain.toml` (copy of group-gate's), `rust-shared/gocompat/src/lib.rs`, `rust-shared/gocompat/README.md` (one paragraph: canonical source, byte-copied into `<crate>/rust-vendor/gocompat/`, every module pinned by Go-oracle vectors, vectors never regenerated once their Go is gone)
- Create: `forwarder/Cargo.toml`, `forwarder/Cargo.lock`, `forwarder/rust-toolchain.toml`, `forwarder/src/main.rs`, `forwarder/src/lib.rs`, `forwarder/rust-vendor/gocompat/` (byte copy), `forwarder/Dockerfile.rust`, `forwarder/.dockerignore` (excludes `target/`, `*.go`, `go.mod`, `go.sum`, `tests/`), `forwarder/PORTING.md`
- Create: `.github/ci/rust-toolchains-match.sh` (every `rust-toolchain.toml` tracked in the repo is byte-identical; prints the differing paths), `.github/ci/gocompat-copies.sh` (`diff -r` of `rust-shared/gocompat` against every `*/rust-vendor/gocompat`, excluding `target/` and `Cargo.lock`)
- Modify: `.github/workflows/ci.yml` (new job `forwarder-rust`, gate-rust's exact shape: builder-switchable `runs-on`, toolchain from `forwarder/rust-toolchain.toml`, guarded cargo cache keyed on `forwarder/Cargo.lock` + `rust-shared/gocompat/Cargo.lock`, `cargo fmt --check` / `cargo clippy --locked --all-targets -- -D warnings` / `cargo test --locked` in `rust-shared/gocompat` and in `forwarder`, the two scripts above, `docker build -f Dockerfile.rust`, then `.github/ci/forwarder-image.sh portcullis-forwarder:test` (Task 1 creates it: the image's config says `User` = `65534:65534`, `Entrypoint` = `["/forwarder"]`, and the exported filesystem holds exactly `/forwarder`)); the "pinned base images" loop gains `forwarder/Dockerfile.rust`, and a new check there: every Rust Dockerfile (`group-gate/Dockerfile`, `forwarder/Dockerfile.rust`, later the others) pins the same `rust:` builder line.
- Modify: `.github/dependabot.yml` (cargo entries `/forwarder` and `/rust-shared/gocompat`, in the existing cargo group if there is one, else a new one shaped like group-gate's)

**Interfaces:**
- Produces: crate `forwarder` (lib + `[[bin]] name = "forwarder"`, `path = "src/main.rs"`), path dependency `gocompat = { path = "rust-vendor/gocompat" }`; `PORTING.md` with the table header `| Go | Rust | Tests |` and a second table `| Go test | Rust test |`.

- [ ] **Step 1:** test `cli_runs_and_refuses_without_edge` in `forwarder/tests/cli.rs`: run `env!("CARGO_BIN_EXE_forwarder")` with an empty environment → exit 2 and stderr exactly the PORTCULLIS_VPN_EDGE text + `\n` (Task 4 fills the rest of `config`; here `main` may carry only this one check).
- [ ] **Step 2:** run `cargo test --locked` in `forwarder/` → FAIL before the crate exists, PASS after.
- [ ] **Step 3:** `Dockerfile.rust` = group-gate's Dockerfile shape (same builder line, target-triple mapping, cross-only `rust-lld`; install `clang23~23.1` only if `cargo tree` shows a crate that compiles C — record which in a comment), dependencies-first layer copying `Cargo.toml Cargo.lock rust-toolchain.toml vendor/`, then `src/`; final `FROM scratch`, `COPY --from=build /usr/local/bin/forwarder /forwarder`, `USER 65534:65534`, `ENTRYPOINT ["/forwarder"]`, the Go Dockerfile's comment about NET_BIND_SERVICE kept. Build it with `docker build` and `podman build` on the dev machine if available (record which ran in the report).
- [ ] **Step 4:** the CI job, `bash .github/ci/rust-toolchains-match.sh`, `bash .github/ci/gocompat-copies.sh` (both pass; a deliberate one-byte change to the vendored copy makes the second fail — check by hand, then revert), `actionlint`, `shellcheck -S warning` on the new scripts.
- [ ] **Step 5:** commit `forwarder: rust crate scaffold, gocompat, CI job and image`.

### Task 2: Go oracle and gocompat `netip` / `net` / `syscall` / `log`

**Files:**
- Create: `forwarder/oracle_test.go` (F9), `rust-shared/gocompat/src/{netip,net,syscall,log}.rs`, `rust-shared/gocompat/tests/{netip,net,syscall,log}.rs`, vectors `rust-shared/gocompat/tests/vectors/{netip_addrport,net_splithostport,net_parseip,net_parseport,syscall_errno,log_format}.json`
- Modify: the vendored copy (`forwarder/rust-vendor/gocompat/`), `.github/workflows/ci.yml` (unit-tests' forwarder step gains `FORWARDER_ORACLE_CHECK=1 go test -run TestOracle ./...`)

**Interfaces:**
- Produces:
  - `gocompat::netip::AddrPort` (`addr: std::net::IpAddr` plus `zone: Option<String>`, `port: u16`), `pub fn parse_addr_port(s: &str) -> Result<AddrPort, String>` (Go's error text), `AddrPort::is4(&self) -> bool` (true only for a 4-byte address: `::ffff:1.2.3.4` is *not* Is4), `impl Display` = Go `AddrPort.String()`.
  - `gocompat::net::split_host_port(s: &str) -> Result<(String, String), String>` (Go's `*AddrError` text), `pub fn parse_ip(s: &str) -> Option<std::net::IpAddr>` (Go `net.ParseIP`; IPv4-mapped IPv6 returned as `IpAddr::V6`), `pub enum Port { Number(u16), Invalid, Service }` from `pub fn parse_port(s: &str) -> Port` (Go `parsePort`: empty → `Number(0)`, digits with overflow → `Invalid`, anything else → `Service`), `pub fn tcp_addr_string(ip: Option<IpAddr>, port: u16) -> String` (Go `TCPAddr.String()`: no ip → `:443`), `pub fn listen_error_text(addr: &str, syscall: &str, errno: i32) -> String`.
  - `gocompat::syscall::errno_text(errno: i32) -> String` (Go's table; unknown → `errno <n>`).
  - `gocompat::log::line(t: std::time::SystemTime, msg: &str) -> String` (`2006/01/02 15:04:05 ` UTC prefix, `\n` appended unless `msg` ends in one).

- [ ] **Step 1:** write `oracle_test.go` `TestOracle` (skipped unless `FORWARDER_ORACLE_OUT` or `FORWARDER_ORACLE_CHECK` is set). Corpora: for `ParseAddrPort` / `SplitHostPort` / `ParseIP` / `parsePort` (reach the unexported `net.parsePort` behaviour through `net.Listen("tcp", ":"+p)` error texts or reimplement the call through `net.LookupPort` only for the digit cases — record which in a comment) a fixed list (every value in `TestRefusesWithoutEdge`, `1.2.3.4:9001`, `01.2.3.4:9001`, `1.2.3.4:09001`, `1.2.3.4:+1`, `1.2.3.4:65536`, `[::ffff:1.2.3.4]:9001`, `1.2.3.4%eth0:9001`, `[fe80::1%eth0]:1`, `[::]:0`, `:`, `::1`, `[::1]`, `[::1]:`, `a:b:c`, `[1.2.3.4]:80`, empty, whitespace variants, 300-byte inputs) plus 3000 seeded strings from the alphabet `0-9 a f : . [ ] % + - space` (length 0–24); `syscall.Errno(n).Error()` for n = 1..133; `log` lines for three fixed times (via `log.New(&buf, "", log.LstdFlags)` with `time.Local = time.UTC`) and messages with and without a trailing `\n`. Each vector: `{"in": …, "ok": bool, "out"/"err": …}`.
- [ ] **Step 2:** generate: `cd forwarder && FORWARDER_ORACLE_OUT=$PWD go test -run TestOracle ./...`; commit the vectors. `FORWARDER_ORACLE_CHECK=1 go test -run TestOracle ./...` → PASS; editing one vector byte → FAIL.
- [ ] **Step 3:** Rust tests `netip_addrport_vectors`, `split_host_port_vectors`, `parse_ip_vectors`, `parse_port_vectors`, `errno_vectors`, `log_format_vectors` → FAIL.
- [ ] **Step 4:** implement the four modules (hand ports of Go's parsers: `netip.parseIPv4` refuses leading zeros, `parseIPv6` with zones, `ParseAddrPort` splits at the last `:` with `[]` rules; the errno table as a `const` array generated from the vector into `src/syscall_table.rs` once, by a one-off command recorded in its header; never regenerated afterwards). Refresh the vendored copy; `bash .github/ci/gocompat-copies.sh`.
- [ ] **Step 5:** tests PASS, clippy clean; PORTING rows (`netip.ParseAddrPort` → `gocompat::netip::parse_addr_port`, …); commit `gocompat: netip, net, syscall and log ports pinned by the forwarder's Go oracle`.

### Task 3: gocompat `proxyproto` writer

**Files:** Create `rust-shared/gocompat/src/proxyproto.rs`, `rust-shared/gocompat/tests/proxyproto.rs`, vectors `rust-shared/gocompat/tests/vectors/proxyproto_v2_from_addrs.json`; modify `forwarder/oracle_test.go`, the vendored copy.

**Interfaces:**
- Produces: `pub fn header_v2_from_addrs(src: std::net::SocketAddr, dst: std::net::SocketAddr) -> Vec<u8>` (go-proxyproto v0.16 `HeaderProxyFromAddrs(2, *net.TCPAddr, *net.TCPAddr).Format()`: command PROXY `0x21`; TCPv4 `0x11` with 4-byte addresses only when *both* addresses are IPv4 or IPv4-mapped (`Ipv6Addr::to_ipv4_mapped`, Go `To4`); otherwise TCPv6 `0x21` with 16-byte addresses, an IPv4 side written as `::ffff:a.b.c.d`; ports big-endian; no TLVs; scope ids ignored). For TCP addresses Go's `Format` cannot fail, so the function is infallible.

- [ ] **Step 1:** oracle generator `proxyproto_v2_from_addrs`: address pairs from {`10.213.0.5`, `127.0.0.1`, `0.0.0.0`, `255.255.255.255`, `::1`, `::`, `::ffff:10.213.0.5`, `::10.213.0.5` (IPv4-compatible, *not* mapped), `fe80::1%lo`, `2001:db8::1`} × the same set, ports {0, 1, 443, 65535}, built as `*net.TCPAddr{IP: net.ParseIP(…), Port, Zone}` → hex of `Format()`.
- [ ] **Step 2:** Rust test `header_vectors` (each vector's pair as `SocketAddr`, bytes equal) → FAIL; implement; PASS.
- [ ] **Step 3:** test `header_has_no_tlvs_and_exact_length` (TCPv4 length field 12, total 28; TCPv6 length 36, total 52).
- [ ] **Step 4:** refresh the vendored copy; PORTING rows; commit `gocompat: go-proxyproto v2 writer`.

### Task 4: forwarder config and start-up

**Files:** Create `forwarder/src/config.rs`, `forwarder/src/listen.rs`, `forwarder/tests/startup.rs`, vectors `forwarder/tests/vectors/startup.json`; modify `forwarder/src/main.rs`, `forwarder/oracle_test.go`.

**Interfaces:**
- Consumes: Task 2's `parse_addr_port`, `split_host_port`, `parse_ip`, `parse_port`, `tcp_addr_string`, `listen_error_text`, `log::line`.
- Produces: `pub struct Config { pub edge: gocompat::netip::AddrPort, pub listen_raw: String, pub listen: ListenAddr }`; `pub struct ListenAddr { pub ip: Option<std::net::IpAddr>, pub port: u16 }`; `pub enum Startup { Usage(&'static str) /* exit 2, exact text */, Listen(String) /* exit 1, the whole stderr line */ }`; `pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, Startup>`; `pub fn bind(l: &ListenAddr, raw: &str) -> Result<tokio::net::TcpListener, Startup>` (F1 socket family rules, F4 text); `pub const EDGE_USAGE: &str`, `pub const LISTEN_USAGE: &str` (the two exact texts).

- [ ] **Step 1:** oracle generator `startup`: Go `run()` called with a fake getenv for every `PORTCULLIS_VPN_EDGE` value of Task 2's fixed list × `FORWARDER_LISTEN` ∈ {unset, `nonsense`, `:`, `:0443`, `:99999`, `:https`, `+1`, `127.0.0.1:<port in use>`, `127.0.0.1:1` (EACCES as non-root; the generator skips it when run as root and says so), `[::1]:0`, `0.0.0.0:0`, `[::]:0`, `127.000.0.1:0`, `[fe80::1%lo]:0`, `localhost:0`, `a:b:c`}; record `{env, exit, stderr}`. A case that starts serving is recorded as `{"started": true, "log": <the start line without its timestamp>}` and stopped by sending the process SIGTERM via `signal.NotifyContext` (assert run returns 0). Cases whose Go outcome is a host-name resolve or a named port carry `"recorded": "F2"` / `"F3"` / `"D13"` and Rust's expected outcome (exit 2, LISTEN_USAGE).
- [ ] **Step 2:** Rust tests `startup_vectors` (runs the binary per vector with exactly that env, compares exit code and stderr byte for byte; for started cases waits for the start line, compares it after the 20-byte timestamp prefix, sends SIGTERM, expects exit 0), `refuses_without_edge` (the Go test's seven values + `nonsense` listen, same assertions as Go's `TestRefusesWithoutEdge`), `listen_vectors` (Review Focus 4, from the same file) → FAIL.
- [ ] **Step 3:** implement `config`, `listen`, `main` (`#[tokio::main(flavor = "multi_thread")]`, SIGTERM + SIGINT via `tokio::signal::unix`; on a signal: stop accepting, drop the listener, return exit 0 without awaiting connections). Order exactly Go's: edge check, listen default, SplitHostPort, F2/F3/D13 refusals, bind, signal handlers, start log line, serve.
- [ ] **Step 4:** PASS; PORTING rows and the Go-test row `TestRefusesWithoutEdge → tests/startup.rs::refuses_without_edge`; commit `forwarder: config, listen and start-up as Go`.

### Task 5: forward, splice, serve

**Files:** Create `forwarder/src/forward.rs`, `forwarder/src/splice.rs`, `forwarder/src/serve.rs`, `forwarder/tests/forward.rs`; modify `forwarder/src/main.rs`.

**Interfaces:**
- Consumes: Task 3's `header_v2_from_addrs`, Task 4's `Config` / `bind`.
- Produces: `pub async fn serve(ln: tokio::net::TcpListener, edge: std::net::SocketAddrV4, shutdown: impl Future<Output = ()>)`; `pub const MAX_CONNECTIONS: usize = 4096`; `pub const DIAL_TIMEOUT: Duration = 5 s`; `pub const ACCEPT_BACKOFF: Duration = 50 ms`; `pub async fn forward(c: TcpStream, edge: SocketAddrV4)`; `pub async fn splice(a: TcpStream, b: TcpStream)`. Peer and local addresses for the header come from the accepted socket (`peer_addr`, `local_addr`) unchanged; `header_v2_from_addrs` does the To4 mapping.

- [ ] **Step 1:** port the Go tests into `forwarder/tests/forward.rs` with a Rust edge stub that parses the header with its own minimal v2 reader (signature, `0x21`, family, length, addresses): `forwards_with_header` (Go `TestForwardsWithHeader`: version 2, PROXY, TCPv4, source = the client's local address, destination = the forwarder's address, reply `re:hello\n`), `half_close_splice` (Go `TestHalfCloseSplice`: `got request body`), `edge_down_closes_client` (Go `TestEdgeDownClosesClient`: the client's read returns EOF or an error within 10 s).
- [ ] **Step 2:** the Review Focus tests: `client_reset_before_dial_closes_both` (the edge stub delays its accept by 500 ms via a listener it accepts on late; the client writes 4 bytes and closes with `SO_LINGER 0`; the edge then gets the header and reads to EOF or reset within 5 s; the forwarder task count returns to 0 — expose a `test-hooks` counter `serve::open_connections()`), `slow_edge_gets_every_byte` (the edge sleeps 2 s before reading; the client sends 1 MiB of seeded bytes and half-closes; the edge's sha256 equals the client's), `dial_timeout_closes_client_at_5s` (edge = a `listen(0)` socket whose single queue slot is taken by another connection, so SYNs are dropped; the client's read ends between 4.5 s and 6 s), `dual_stack_ipv4_client_gets_tcpv4_header` (forwarder bound by `bind` on `[::]:0`, the client dials `127.0.0.1`: TCPv4 header, source 127.0.0.1; a client on `::1`: TCPv6; skip with a printed reason when the host has no IPv6), `half_close_edge_first` (the edge half-closes first after writing; the client still sends and the edge receives it), `over_cap_connection_closed_at_once` (with `test-hooks` `serve::set_max_connections(2)`: the third concurrent client is closed at once without a dial to the edge — the edge stub counts accepts).
- [ ] **Step 3:** run → FAIL; implement F5 (socket2 on both sockets), F6, F7, D12 (a `tokio::sync::Semaphore` with `try_acquire_owned`; the permit lives as long as the connection task). Every task body returns `()`; no `unwrap` / `expect` / indexing.
- [ ] **Step 4:** `cargo test --locked` PASS (debug build: `test-hooks` is refused in release builds); clippy clean; PORTING rows and Go-test rows; commit `forwarder: forward, splice and serve as Go`.

### Task 6: differential harness, PORTING check, replay test

**Files:**
- Create: `tests/forwarder_diff/run.py` (stdlib only), `tests/forwarder_diff/test_harness.py` (self-test), `tests/forwarder_diff/README.md` (how to run it locally, what it compares), `forwarder/tests/diff_fixed.rs` (the replay, reading `forwarder/tests/vectors/diff_fixed.json`; ignored with a printed reason while that file is absent), `.github/ci/porting-go-tests.sh <dir>` (lists every `func Test…` in `<dir>/*_test.go` except `TestOracle` and every `t.Run("<name>"` as `<Test>/<name with spaces as _>`; fails on any name missing from `<dir>/PORTING.md`'s Go-test table)
- Modify: `.github/workflows/ci.yml` (job `forwarder-diff`: builder-switchable `runs-on`, setup-go from `forwarder/go.mod` with the builder-guarded cache, Rust toolchain as `forwarder-rust`, `go build -o $RUNNER_TEMP/fwd-go .`, `cargo build --locked --release` for `$RUNNER_TEMP/fwd-rust`, the oracle `--check`, `porting-go-tests.sh forwarder`, `python3 tests/forwarder_diff/test_harness.py`, `python3 tests/forwarder_diff/run.py --go … --rust … --seed "$GITHUB_RUN_ID" --report forwarder-diff-report.json --export forwarder-diff-export.json`, upload both files as artifact `forwarder-diff` (always), `timeout-minutes: 10`)

**Interfaces:**
- Consumes: the two binaries (paths as arguments).
- Produces: `run.py` exit 0 = pass bar B met. `forwarder-diff-export.json` = `{"run_id", "seed", "cases": [{"name", "env", "steps": [...], "rust": {"exit", "stderr_lines", "edge_bytes_hex", "client_bytes_hex", "client_close": "eof"|"reset"|"open", "close_class": "immediate"|"5s"|"after_edge"}}], "counts": {...}}` — the Rust side only, with the inputs in order (what `diff_fixed.rs` replays).

- [ ] **Step 1:** `run.py` cases, each run first against Go then against Rust on fresh ports: the startup vectors' env cases (exit, stderr; start line after the timestamp); `ipv4_peer` and `ipv6_peer` (listen `127.0.0.1:P` / `[::1]:P` / `[::]:P` with both client families); `request_response`; `client_half_close_first`; `edge_half_close_first`; `client_reset_mid_stream`; `edge_reset_mid_stream`; `edge_down`; `edge_queue_full` (dial timeout); `slow_edge` (1 MiB, 2 s edge stall); `many_parallel` (64 concurrent connections, each with its own seeded payload); `pipelined_early_bytes` (client bytes sent before the edge accepts). Every payload carries an `RDSECRET<n>` marker. The client binds a known source port per case (so the expected header is computed); the fake edge records the exact bytes received (header + payload) and what it sent.
- [ ] **Step 2:** comparison: per case, the edge bytes must equal *exactly* after substituting each side's known client port in the header (both must also equal the header the harness computes); the client's received bytes equal; close class equal (immediate < 1 s, `5s` in 4.5–6 s, `after_edge`). Any forwarded-byte or allow difference fails (D4: no accepted class for the forwarder); a deny-side difference can only be a start-up case recorded as F2/F3/D13 in `forwarder/tests/vectors/startup.json` (`recorded` field), compared against that record; anything else fails. Secret scan: no `RDSECRET` in either side's stderr, in the report or in run.py's own stdout.
- [ ] **Step 3:** `test_harness.py`: with a fake "Rust" (a tiny Python forwarder written in the self-test) that (a) drops the last byte → `run.py` fails naming the case; (b) writes a TCPv6 header for an IPv4 client → fails; (c) prints a payload line to stderr → the secret scan fails; (d) behaves exactly like Go → passes.
- [ ] **Step 4:** `diff_fixed.rs`: for each exported case, start the Rust binary (the real `main`, `env!("CARGO_BIN_EXE_forwarder")`) with the recorded env, drive the recorded steps with a Rust fake edge and client, and require every recorded Rust item back exactly (exit, stderr lines after the timestamp, edge bytes, client bytes, close class); assert the case count and the run id as literals once the CI export exists (Task 8). Develop it against a local export (`run.py --export /tmp/…`), never committed.
- [ ] **Step 5:** PORTING complete (every Go function and all four Go tests mapped); CI jobs `forwarder-rust` and `forwarder-diff` green on the pushed branch; commit `forwarder: differential harness, PORTING check and replay test`.

### Task 7: cut-over wiring

**Files:**
- Replace: `forwarder/Dockerfile` with `Dockerfile.rust`'s content (delete `Dockerfile.rust`; CI and `.dockerignore` follow)
- Modify: `.github/workflows/forwarder.yml` (test job: the Rust toolchain from `forwarder/rust-toolchain.toml`, `cargo fmt --check`, clippy, `cargo test --locked`; build job: drop `setup-qemu-action`, keep buildx multi-arch `linux/amd64,linux/arm64` (the Dockerfile cross-compiles), cache-from/to keyed on `forwarder/Cargo.lock` with push-only saves; cosign unchanged; trigger `paths` add `rust-shared/gocompat/**`), `.github/workflows/release.yml` (the `forwarder` job: no QEMU, the same build), `.github/workflows/ci.yml` (`forwarder-rust` builds `Dockerfile`), `CLAUDE.md` (the unit-tests line: `cd forwarder && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked` (job `forwarder-rust`), the `forwarder/` repo-layout row: Rust, scratch, D12 cap)

- [ ] **Step 1:** `docker buildx build --platform linux/amd64,linux/arm64 forwarder` locally (or the CI run) succeeds without QEMU; the image check of Task 1 passes on `Dockerfile`.
- [ ] **Step 2:** `actionlint`; push; full CI green on the branch (every job, e2e included); re-run once only a known external flake (port-443 runner fault, ghcr rate limit); investigate anything that repeats.
- [ ] **Step 3:** commit `forwarder: cut over to the Rust binary`.

### Task 8: export the diff harness's last green run (second-to-last commit)

**Files:** Create `forwarder/tests/vectors/diff_fixed.json` (the `forwarder-diff` artifact's export from the green CI run of Task 7's head commit, byte for byte); modify `forwarder/tests/diff_fixed.rs` (literals: the CI run id, the case count, the step count), `forwarder/PORTING.md` (a header paragraph in group-gate's PORTING style: which run, what is pinned).

- [ ] **Step 1:** `gh run download <run id> -R porelli/portcullis -n forwarder-diff`; copy the export into place; check it is ≤ 25 MiB (D21).
- [ ] **Step 2:** `cargo test --locked --test diff_fixed` PASS (no longer ignored).
- [ ] **Step 3:** commit exactly `forwarder: export the diff harness's last green run`.

### Task 9: delete the Go code (last commit)

**Files:** Delete `forwarder/main.go`, `forwarder/main_test.go`, `forwarder/oracle_test.go`, `forwarder/go.mod`, `forwarder/go.sum`, the harness's Go side and its self-test cases that need Go (`run.py` keeps a `--replay-only` mode or is deleted with `test_harness.py`: delete both, since `diff_fixed.rs` replays the export — record the choice in PORTING.md), the `forwarder-diff` job, unit-tests' forwarder Go step, `forwarder/Dockerfile` from the `GO_DFS` list, `forwarder/go.sum` / `forwarder/**/*.go` from the Go cache key, the Dependabot gomod `/forwarder` entry, the `porting-go-tests.sh forwarder` call (the script stays for enroll and wg); `.dockerignore` loses the Go patterns. PORTING.md: the tables frozen, a header saying the Go forwarder is gone and the vectors are fixed expectations. `CLAUDE.md` follows (no `cd forwarder && go vet`).

- [ ] **Step 1:** `git grep -n 'forwarder' -- .github CLAUDE.md` shows no Go-side reference; `cargo test --locked` in `forwarder/` PASS (every vector, `diff_fixed.rs`); `actionlint`.
- [ ] **Step 2:** commit exactly `forwarder: delete the Go code`; push; full CI green on this final commit.

### Task 10: docs PR and the core PR

**Files (docs repo, worktree `/Volumes/workspace/portcullis/wt-docs-rust-fwd`, branch `feat/rust-forwarder` off `origin/main`):** `docs/operations/testing.md` (job `forwarder-rust`, the vectors, `diff_fixed.rs`, the toolchain and gocompat checks; the unit-tests line at :116 no longer says Go for the forwarder), `docs/operations/hardening.md` (the forwarder row at :2116: Rust, `scratch`, no shell, the D12 4096 cap), the contract §16 forwarder paragraph only where it says Go (D16).

- [ ] **Step 1:** write the docs; push with `git push -u git@github.com:porelli/portcullis-docs.git feat/rust-forwarder`; open `gh pr create -R porelli/portcullis-docs`.
- [ ] **Step 2:** core PR `gh pr create -R porelli/portcullis` from `feat/rust-forwarder`: body with the PORTING link, the accepted deny-side classes (none expected for forwarded bytes; the start-up differences F2, F3 and D13 listed with input, both outcomes and why), D12's cap, F10 parked, the docs PR link. Do not merge.
