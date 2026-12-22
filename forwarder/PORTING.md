# Forwarder — Go to Rust port

This document tracks the port of the Go forwarder to Rust.

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `netip.ParseAddrPort` (netip.go:1106, `splitAddrPort` :1078) | `gocompat::netip::parse_addr_port` | `netip_addrport_vectors` |
| `netip.ParseAddr` (netip.go:114, `parseIPv4` :195, `parseIPv4Fields` :154, `parseIPv6` :205) | `gocompat::netip::parse_addr` | `netip_addrport_vectors`, `parse_ip_vectors` |
| `netip.Addr.String` (netip.go:787) / `AddrPort.String` (:1153) | `Display` for `gocompat::netip::{Addr, AddrPort}` | `netip_addrport_vectors` |
| `strconv.Quote` (quote.go:121), `strconv.IsPrint` (:518) | `gocompat::strconv::{quote, is_print}` | `netip_addrport_vectors` (error texts) |
| `net.SplitHostPort` (ipsock.go:165) | `gocompat::net::split_host_port` | `split_host_port_vectors` |
| `net.ParseIP` (ip.go:531) | `gocompat::net::parse_ip` | `parse_ip_vectors` |
| `net.parsePort` (port.go:15) | `gocompat::net::parse_port` | `parse_port_vectors` |
| `net.TCPAddr.String` (tcpsock.go:44) | `gocompat::net::tcp_addr_string` | `startup_vectors`, `listen_vectors` (the listen error texts) |
| `OpError.Error` (net.go:501), `SyscallError.Error` (os/error.go:54) | `gocompat::net::{listen_op_error_text, listen_error_text}` | `listen_error_texts`, `startup_vectors` |
| `syscall.Errno.Error` (zerrors_linux_amd64.go, zerrors_linux_arm64.go) | `gocompat::syscall::errno_text` (the table of `target_arch`) | `errno_vectors_amd64`, `errno_vectors_arm64`, `errno_text_is_the_build_arch_table` |
| `log.LstdFlags` prefix (UTC) | `gocompat::log::line` | `log_format_vectors` |
| `main` (main.go): `os.Exit(run(os.Getenv, os.Stderr))` | `src/main.rs` `main` (`std::process::exit(run().await)`) | `startup_vectors`, the harness's start-up cases, `diff_fixed` |
| `run` (main.go): edge check, listen default, SplitHostPort, start line, signals | `forwarder::config::from_env`, `src/main.rs` `run` | `startup_vectors`, `refuses_without_edge`, the harness's start-up cases |
| `Resolver.internetAddrList` (ipsock.go:249; LookupPort :261, empty host :284, `::` + 0.0.0.0 :293-299), `LookupPort` (lookup.go:415), `first(isIPv4)` (dial.go:910) | `forwarder::config` (`resolve_port`, `resolve_host`) | `startup_vectors`, `listen_vectors` |
| `ListenConfig.Listen` (dial.go:899), `listenMPTCP` (mptcpsock_linux.go:76), `initMPTCPavailable` (:36), `favoriteAddrFamily` (ipsock_posix.go:140), `probe` (ipsock_posix.go:28), `socket` (sock_posix.go:18), `listenStream` (sock_posix.go:147), `setDefaultSockopts` / `setDefaultListenerSockopts` (sockopt_linux.go:12, :26), `ipToSockaddrInet4/6` (ipsock_posix.go:176, :189), `maxListenerBacklog` (sock_linux.go:33) | `forwarder::listen::bind` | `startup_vectors`, `listen_vectors`, `listen_socket_like_go`, `listen::tests` |
| `serve` (main.go): accept loop, stop = listener closed, `time.Sleep(50ms)` on an accept error; `poll.FD.Accept` (internal/poll/fd_unix.go:599: EINTR / ECONNABORTED retried); `netFD.accept` (net/fd_unix.go:148: addresses at accept) | `forwarder::serve::serve`, `ACCEPT_BACKOFF`, `MAX_CONNECTIONS` (D12) | `forwards_with_header`, `client_reset_before_dial_closes_both`, `over_cap_connection_closed_at_once`, `dual_stack_ipv4_client_gets_tcpv4_header` |
| `forward` (main.go): `DialTimeout("tcp4", edge, 5s)`, `doDialTCPProto` / `selfConnect` / `spuriousENOTAVAIL` (tcpsock_posix.go), `HeaderProxyFromAddrs(2, …).WriteTo` (go-proxyproto header.go:77, :231), close both on a failed write | `forwarder::forward::{forward, DIAL_TIMEOUT}` (`forward_from`, `dial`) | `forwards_with_header`, `edge_down_closes_client`, `dial_timeout_closes_client_at_5s`, `client_reset_before_dial_closes_both` |
| `newTCPConn` (tcpsock.go:289), `SetKeepAliveConfig` (tcpsock_unix.go:12), `defaultTCPKeepAlive*` (dial.go:20-27) | `forwarder::forward::tune` | (wire-level, not compared: F5) |
| `splice` / `cp` (main.go): `io.Copy` (io.go `copyBuffer`), `CloseWrite`, close both after both | `forwarder::splice::splice` | `half_close_splice`, `half_close_edge_first`, `slow_edge_gets_every_byte` |

## Go test → Rust test mapping

| Go test | Rust test |
|---------|-----------|
| `TestRefusesWithoutEdge` | `tests/startup.rs::refuses_without_edge` |
| `TestForwardsWithHeader` | `tests/forward.rs::forwards_with_header` |
| `TestHalfCloseSplice` | `tests/forward.rs::half_close_splice` |
| `TestEdgeDownClosesClient` | `tests/forward.rs::edge_down_closes_client` |

CI checks the Go-test table: `.github/ci/porting-go-tests.sh forwarder` (job `forwarder-diff`) lists every `func Test…` of `*_test.go` but `TestOracle` (the vector generator) and every literal `t.Run` subtest, and fails on one without a row here.

## Differential harness and replay

`tests/forwarder_diff/run.py` (CI job `forwarder-diff`, while Go exists; how to run it: `tests/forwarder_diff/README.md`) runs every case against the Go binary, then the Rust one, on fresh loopback ports, and fails on any difference outside the recorded start-up class (proof bar B; D4: every forwarded byte is an allow, no accepted class for them):

- **start-up**: all 1888 env cases of `tests/vectors/startup.json` a process environment can carry (the other 32 hold a NUL: `startup_vectors` checks those through `config::from_env`); exit code, stderr lines with the log stamp checked (UTC, ±120 s) and replaced by `${STAMP}`, stdout empty; Go and Rust must each equal the vector, and each other except the 21 `recorded` cases (F2 / F3 / D13), where Go must give the record's `go` outcome and Rust the top-level refusal.
- **sockets** (19 cases, 82 connections): `request_response`, `client_half_close_first`, `edge_half_close_first`, `client_reset_mid_stream`, `edge_reset_mid_stream`, `edge_down`, `edge_queue_full` (the 5 s dial timeout), `slow_edge` (1 MiB, 2 s stall), `many_parallel` (64 connections), `pipelined_early_bytes` (before the edge accepts), `pipelined_before_dial` (before the dial completes), `ipv4_peer` / `ipv6_peer` against `127.0.0.1`, `[::1]`, `[::]` and an empty host. Per connection: the edge's bytes (the PROXY v2 header equal to the one the harness computes from the client's bound port, then exactly the bytes the client sent), the client's bytes (exactly what the edge sent), the connect result, how each end saw the close (`eof` / `reset` / `open`, none when it didn't look), the close class (`immediate` < 1 s after connecting, `5s` 4.5–6 s, `after_edge` < 1 s after the edge's end; anything else is unclassified and fails) and the edge's accepted-connection count; each must also be the case's expected value.
- **secret scan**: payloads carry `RDSECRET<n>`; it must be on neither side's stderr / stdout, nor in the report, the export or run.py's output (bytes are reported as length + sha256).

`test_harness.py` is its self-test (a Python fake as the Rust side: a dropped last byte, a TCPv6 header for an IPv4 client, a payload on stderr and a lenient start-up each fail; the faithful fake passes; zero cases fails). `tests/diff_fixed.rs` replays an export (`run.py --export`: the Rust side with its inputs in order) through the real binary and requires every recorded item back exactly; the committed export (`tests/vectors/diff_fixed.json`, plan Task 8) pins the CI run id and the counts in `PINNED`. Until then the replay is `#[ignore]`d, and `diff_fixed_json_absent_while_ignored` fails once the file exists while it still is.

The harness found no difference between Go 1.27.4 and the Rust forwarder (local linux/amd64 runs, seeds 1 and 424242; see the CI run for the record).

## Rulings

- **`gocompat::net::parse_ip` returns IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as `IpAddr::V4`.** Go's `net.ParseIP` (ip.go:531, `parseIP` :538) returns the 16-byte form for both, but every consumer the forwarder reaches goes through `To4()` (ip.go:217) and so treats a mapped address as IPv4: `TCPAddr.family()` (tcpsock_posix.go:26, `a.IP.To4() != nil` → `AF_INET`, :30) picks the socket family, `TCPAddr.isWildcard()` (tcpsock.go:55 → `IP.IsUnspecified` ip.go:121, which equals `::ffff:0.0.0.0` to `0.0.0.0`) decides dual-stack, and `IP.String()` (ip.go:300 → `appendTo` :341, "If IPv4, use dotted notation") prints the dotted form in `TCPAddr.String()`. `V4` is the form with the same behaviour; `parse_ip_vectors` checks Go's `String()`, `To16()` and `To4()` bytes for every vector. (Go 1.27.4 line numbers.)
- **`parsePort`'s wrap is kept.** Go's loop (port.go:15) multiplies in `uint32` unchecked and checks only the addition, so a long digit string can wrap to a small port: `:4294967303` listens on 7, `:429496730043` on 443 (pinned in `net_parseport.json`, cross-checked against `net.LookupPort` by the oracle). `gocompat::net::parse_port` wraps the same way.
- **Errno texts per architecture.** Go's `syscall` tables differ between the image's two architectures: `zerrors_linux_arm64.go:1764` has `133: "memory page has hardware error"` (EHWPOISON, :1492), `zerrors_linux_amd64.go` has no text for 133 (`"errno 133"`). The oracle writes `syscall_errno_<GOARCH>.json` (amd64, arm64; a linux host checks only its own GOARCH's file, CI's is amd64; the amd64 file is generated under `docker run --platform linux/amd64`), and gocompat has one table per `target_arch` (x86_64, aarch64; any other is a `compile_error!`).
  The arm64 file is proven locally only (Docker on an arm64 host, `FORWARDER_ORACLE_REQUIRE=1` CHECK); CI's runners are amd64 and check `syscall_errno_amd64.json` alone. The gocompat tests compare both tables with both files on every host.
- **MPTCP first, as Go.** `ListenConfig.Listen` (dial.go:913) listens through `listenMPTCP` by default (`defaultMPTCPEnabledListen = true`, dial.go:32): IPPROTO_MPTCP when `initMPTCPavailable` (mptcpsock_linux.go:36: an MPTCP socket of the IPv4 family, IPv6 without IPv4; EPROTONOSUPPORT / EINVAL = none, anything else = available) says so, plain TCP after any MPTCP error, and the plain attempt's error is the one printed (mptcpsock_linux.go:76-89). `listen::bind` does the same. Go also honours `GODEBUG=multipathtcp=…` (dial.go:42, :100-104), which can turn MPTCP listening off; Rust ignores GODEBUG and always tries MPTCP first. Recorded as environmental: the image sets no GODEBUG and no template sets one for the forwarder.
- **IPV6_V6ONLY=0 on every AF_INET6 listener.** `favoriteAddrFamily` (ipsock_posix.go:140) gives `ipv6only = false` for network "tcp", and `setDefaultSockopts` (sockopt_linux.go:12-18) sets it on every AF_INET6 socket, its error ignored. A wildcard listens on one dual-stack AF_INET6 socket when IPv4-mapped addresses work or IPv4 doesn't (`probe`, ipsock_posix.go:28); a socket bound to a specific IPv6 address then reads V6ONLY=1, set by Linux's bind, for Go's listener too (`listen_socket_like_go`).
- **Backlog as `maxListenerBacklog`** (sock_linux.go:33): the first field of `/proc/sys/net/core/somaxconn`'s first line, Go's `dtoi` (parse.go:130); missing, unreadable, 0, unparsable or ≥ 0xFFFFFF → `syscall.SOMAXCONN` = 128 (zerrors_linux_amd64.go:999, zerrors_linux_arm64.go:1216). Above 65535 `maxAckBacklog` (sock_linux.go:20) caps at 2^32-1 on Linux ≥ 4.1, which a value below 0xFFFFFF never reaches.
- **`::` listens as `0.0.0.0`.** A host of exactly `::` gets `0.0.0.0` appended (ipsock.go:293-299, issue 18806) and `addrs.first(isIPv4)` (dial.go:910) picks it: the family follows 0.0.0.0 and the error text reads `listen tcp 0.0.0.0:443` for `[::]:443` (pinned in `startup.json`). `[::ffff:0.0.0.0]` prints `0.0.0.0` too (`IP.String` of a mapped address).
- **Ports: only a name refuses (F2).** Go checks the port before the host (`internetAddrList`, ipsock.go:261 before :284). `parse_port`'s `Service` (a name `parsePort` would look up) refuses with exit 2 and the FORWARDER_LISTEN text; a value it reads as a number (`+1`, `-0`, the uint32 wrap `:429496730043` → 443) listens exactly as Go; `Invalid` is Go's `listen tcp: address <port>: invalid port`, exit 1 (lookup.go:431).
- **Fail closed in CI.** `FORWARDER_ORACLE_REQUIRE=1` (ci.yml: the oracle CHECK in unit-tests, `cargo test` in forwarder-rust) turns the oracle's host-precondition skips (syscall_errno, startup) and the Rust tests' EACCES skips into failures.
- **SO_REUSEADDR** is set on every listener, as Go's `setDefaultListenerSockopts` (sockopt_linux.go:26-29).
- **Environment bytes.** Go's getenv gives bytes; Rust reads the variables with `var_os` and a lossy UTF-8 conversion. A value that isn't UTF-8 can only fail the checks (U+FFFD is no address, digit or port name), so it is always a refusal. A NUL can't be in a process environment at all: `startup_vectors` checks the 32 NUL vectors through `config::from_env`.
- **Header addresses at accept.** Go's `netFD.accept` (net/fd_unix.go:162-163) records the peer from accept(2) and the local address from getsockname at accept time, and `forward` reads those cached values after the dial. Rust's `serve` takes the peer from `accept` and `local_addr()` right after it and passes both to `forward_from`, never `peer_addr()` after the dial (getpeername fails with ENOTCONN once the client has reset, which Go never sees: `client_reset_before_dial_closes_both` checks the header of a reset client). The public `forward(c, edge)` reads both from `c` on entry.
- **getsockname failing at accept (deny-side, unreachable on Linux).** Go then has a nil `LocalAddr`, and `HeaderProxyFromAddrs` writes a LOCAL / UNSPEC header (header.go:82-133), which an edge may treat as the forwarder's own connection. Rust dials as Go, then closes both without writing a header: it never sends a header without the client's address (fail closed). getsockname on an accepted TCP socket fails only on EBADF / ENOBUFS. Likewise the public `forward(c, edge)` (not used by `serve`) returns at once, without a dial, when `c.peer_addr()` fails, where Go's `forward` would dial and write a LOCAL header for a nil `RemoteAddr`.
- **Dial retries as Go.** `doDialTCPProto` (tcpsock_posix.go) redials up to twice on a self-connect (local = remote address, or an unknown local address) or EADDRNOTAVAIL, inside the one 5 s deadline; `forward::dial` does the same. No MPTCP on the dial side (`defaultMPTCPEnabledDial = false`, dial.go:33).
- **Copies as `io.Copy`, own loop.** `splice::copy` reads into one 32 KiB buffer (io.go `copyBuffer`'s size) and writes it all, ending at EOF or the first read / write error and retrying EINTR (Go's `ignoringEINTRIO`); tokio's `io::copy` is not used (it doesn't retry EINTR). Go's Linux `TCPConn.ReadFrom` moves the bytes with splice(2) through a pipe; the bytes and their order are the same, only the buffering differs (not observable: backpressure in both, `slow_edge_gets_every_byte`).
- **Accept errors (F6).** `io::ErrorKind::ConnectionAborted` / `Interrupted` (ECONNABORTED / EINTR) are retried at once, every other error waits `ACCEPT_BACKOFF` (50 ms); the stop is checked first on every turn (a ready connection after the stop is not accepted: Go's Accept fails on the closed listener).
- **Over the cap (D12, recorded, never compared).** A connection beyond `MAX_CONNECTIONS` (4096) concurrent ones is accepted, given Go's socket options and dropped at once, without a dial. The permit lives in the connection task until both directions ended. `test-hooks`: `serve::set_max_connections` (read when `serve` starts) and `serve::open_connections`.

## Recorded start-up differences (deny-side, F2 / F3 / D13)

Each case is in `tests/vectors/startup.json` with `"recorded"`, Go's own outcome under `"go"` and Rust's refusal (exit 2, `forwarder: FORWARDER_LISTEN must be [<host>]:<port>`) at the top level. Rust never starts where Go refuses. With the edge valid:

| FORWARDER_LISTEN | Rule | Go (linux, non-root, Go's own resolver) |
|---|---|---|
| `:https` | F2 (a port name) | exit 1, `listen tcp :443: bind: permission denied` |
| `[fe80::1%lo]:0` | F3 (a zone) | exit 1, `listen tcp [fe80::1%lo]:0: bind: cannot assign requested address` |
| `[fe80::1%lo]:443` | F3 | exit 1, `listen tcp [fe80::1%lo]:443: bind: permission denied` |
| `[::%lo]:0` | F3 | **starts** (a zoned `::` gets 0.0.0.0 appended) |
| `127.000.0.1:0` | D13 (not a literal: a name) | exit 1, `listen tcp: lookup 127.000.0.1: no such host` |
| `127.000.0.1:443` | D13 | exit 1, `listen tcp: lookup 127.000.0.1: no such host` |
| `localhost:0` | D13 | **starts** (on 127.0.0.1 from /etc/hosts) |

## Harness rulings

- **Close and connect observations.** The export's per-connection lists (`connect`, `edge_bytes_hex`, `client_bytes_hex`, `client_close`, `edge_close`, `close_class`, index = the case's connection number) extend the plan's single fields: a case has up to 64 connections. `client_close` / `edge_close` are null where the step script never reads that end to its close (a client that resets itself, an edge that resets), `close_class` null when the client saw no close. `edge_bytes_hex` has the header's two port fields zeroed after checking they are that run's client and listen ports (ports are fresh per run); everything else is byte for byte.
- **Go toolchain of the harness**: `forwarder-diff` installs `env.GO_VERSION` (1.27.4, D16), not `forwarder/go.mod`'s `go 1.27` (setup-go would take the newest 1.27.x), with `cache: false` like the other Go jobs that aren't unit-tests (nothing written to the Actions cache; the only module, go-proxyproto, is checked by `go mod verify`). Cargo's cache is restore-only (forwarder-rust saves it on main).
- **Start-up cases run one at a time** (`--jobs 1`): a threaded run deadlocked under Docker's amd64 emulation on an arm64 host (every thread parked on a futex, children unreaped); the child's pipes are read with `selectors`, no reader thread.

