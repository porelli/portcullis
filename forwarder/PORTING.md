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
