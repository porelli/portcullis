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
| `net.TCPAddr.String` (tcpsock.go:44) | `gocompat::net::tcp_addr_string` | (Task 3 start-up tests) |
| `syscall.Errno.Error` (zerrors_linux_amd64.go) | `gocompat::syscall::errno_text` | `errno_vectors` |
| `log.LstdFlags` prefix (UTC) | `gocompat::log::line` | `log_format_vectors` |

## Go test → Rust test mapping

| Go test | Rust test |
|---------|-----------|

## Rulings

- **`gocompat::net::parse_ip` returns IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as `IpAddr::V4`.** Go's `net.ParseIP` (ip.go:531, `parseIP` :538) returns the 16-byte form for both, but every consumer the forwarder reaches goes through `To4()` (ip.go:217) and so treats a mapped address as IPv4: `TCPAddr.family()` (tcpsock_posix.go:26, `a.IP.To4() != nil` → `AF_INET`, :30) picks the socket family, `TCPAddr.isWildcard()` (tcpsock.go:55 → `IP.IsUnspecified` ip.go:121, which equals `::ffff:0.0.0.0` to `0.0.0.0`) decides dual-stack, and `IP.String()` (ip.go:300 → `appendTo` :341, "If IPv4, use dotted notation") prints the dotted form in `TCPAddr.String()`. `V4` is the form with the same behaviour; `parse_ip_vectors` checks Go's `String()`, `To16()` and `To4()` bytes for every vector. (Go 1.27.4 line numbers.)
- **`parsePort`'s wrap is kept.** Go's loop (port.go:15) multiplies in `uint32` unchecked and checks only the addition, so a long digit string can wrap to a small port: `:4294967303` listens on 7, `:429496730043` on 443 (pinned in `net_parseport.json`, cross-checked against `net.LookupPort` by the oracle). `gocompat::net::parse_port` wraps the same way.
