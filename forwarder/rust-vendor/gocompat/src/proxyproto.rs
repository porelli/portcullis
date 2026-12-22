//! PROXY protocol v2 header generation, matching go-proxyproto v0.16.0.
//!
//! go-proxyproto: github.com/pires/go-proxyproto@v0.16.0
//!
//! ## References
//! - `HeaderProxyFromAddrs`: header.go:77-141
//! - `Format` for version 2: header.go:241-250, v2.go:228-301
//! - Version + Command: version_cmd.go:14 (PROXY = 0x21)
//! - Family + Protocol: addr_proto.go:9-11 (TCPv4 = 0x11, TCPv6 = 0x21)
//! - Signature: header.go:25 (SIGV2)

use std::net::{IpAddr, SocketAddr};

/// PROXY protocol v2 signature (12 bytes): header.go:25
const SIGV2: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Version 2 + PROXY command: version_cmd.go:14
const VERSION_PROXY: u8 = 0x21;

/// TCPv4 family and protocol: addr_proto.go:9
const TCP_V4: u8 = 0x11;

/// TCPv6 family and protocol: addr_proto.go:11
const TCP_V6: u8 = 0x21;

/// Builds a PROXY protocol v2 header from source and destination socket addresses.
///
/// Matches go-proxyproto v0.16.0's `HeaderProxyFromAddrs(2, src, dst).Format()` for TCP addresses.
///
/// Command is PROXY (0x21). Family and protocol:
/// - TCPv4 (0x11) with 4-byte addresses when **both** src and dst are IPv4 or IPv4-mapped.
/// - TCPv6 (0x21) with 16-byte addresses otherwise (an IPv4 side written as ::ffff:a.b.c.d).
///
/// The header contains no TLVs. Scope IDs (zones) are ignored.
///
/// ## Header format
/// - Signature (12 bytes)
/// - Version + Command (1 byte): 0x21
/// - Family + Protocol (1 byte): 0x11 (TCPv4) or 0x21 (TCPv6)
/// - Length (2 bytes, big-endian): 12 for TCPv4, 36 for TCPv6
/// - Addresses and ports:
///   - TCPv4: src IP (4) + dst IP (4) + src port (2) + dst port (2) = 12 bytes
///   - TCPv6: src IP (16) + dst IP (16) + src port (2) + dst port (2) = 36 bytes
///
/// Total header size: 28 bytes (TCPv4) or 52 bytes (TCPv6).
///
/// ## References
/// - `HeaderProxyFromAddrs`: header.go:77-141 (the both-ends check: lines 98-103)
/// - `formatVersion2`: v2.go:228-301 (addresses: 242-293)
pub fn header_v2_from_addrs(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let src_ip = src.ip();
    let dst_ip = dst.ip();

    // Pick the family from BOTH addresses: use v4 only when both are IPv4 or IPv4-mapped,
    // otherwise fall back to v6 (the v4 side is then serialized as a v4-mapped IPv6).
    // header.go:98-103
    let use_v4 = is_ipv4_or_mapped(src_ip) && is_ipv4_or_mapped(dst_ip);

    let mut buf = Vec::new();

    // Signature (12 bytes): header.go:25, v2.go:230
    buf.extend_from_slice(&SIGV2);

    // Version + Command (1 byte): v2.go:231
    buf.push(VERSION_PROXY);

    // Family + Protocol (1 byte): v2.go:232
    buf.push(if use_v4 { TCP_V4 } else { TCP_V6 });

    if use_v4 {
        // TCPv4: length 12, then 4+4+2+2 bytes: v2.go:242-250, 274-293
        buf.extend_from_slice(&12u16.to_be_bytes());

        // Source address (4 bytes): v2.go:249
        // Safety: use_v4 is true only when both addresses pass is_ipv4_or_mapped
        let src_bytes = to_ipv4_bytes(src_ip).unwrap_or([0; 4]);
        buf.extend_from_slice(&src_bytes);

        // Destination address (4 bytes): v2.go:250
        let dst_bytes = to_ipv4_bytes(dst_ip).unwrap_or([0; 4]);
        buf.extend_from_slice(&dst_bytes);

        // Source port (2 bytes, big-endian): v2.go:287-288
        buf.extend_from_slice(&src.port().to_be_bytes());

        // Destination port (2 bytes, big-endian): v2.go:291-292
        buf.extend_from_slice(&dst.port().to_be_bytes());
    } else {
        // TCPv6: length 36, then 16+16+2+2 bytes: v2.go:252-259, 274-293
        buf.extend_from_slice(&36u16.to_be_bytes());

        // Source address (16 bytes): v2.go:258
        buf.extend_from_slice(&to_ipv6_bytes(src_ip));

        // Destination address (16 bytes): v2.go:259
        buf.extend_from_slice(&to_ipv6_bytes(dst_ip));

        // Source port (2 bytes, big-endian): v2.go:287-288
        buf.extend_from_slice(&src.port().to_be_bytes());

        // Destination port (2 bytes, big-endian): v2.go:291-292
        buf.extend_from_slice(&dst.port().to_be_bytes());
    }

    buf
}

/// Returns `true` if `ip` is IPv4 or IPv4-mapped, matching Go's `To4() != nil`.
///
/// Go's `To4()` is `true` for 4-byte IPs and for `::ffff:a.b.c.d`. It is NOT true
/// for IPv4-compatible `::a.b.c.d`. header.go:99
fn is_ipv4_or_mapped(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

/// Converts an IP to 4 bytes, as Go's `To4()` for TCPv4 addresses.
///
/// For IPv4, returns the 4 bytes. For IPv4-mapped IPv6 (`::ffff:a.b.c.d`), extracts the 4 bytes.
/// Returns None if the IPv6 address is not IPv4-mapped (caller must check with `is_ipv4_or_mapped`).
/// v2.go:249-250
fn to_ipv4_bytes(ip: IpAddr) -> Option<[u8; 4]> {
    match ip {
        IpAddr::V4(v4) => Some(v4.octets()),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| v4.octets()),
    }
}

/// Converts an IP to 16 bytes, as Go's `To16()` for TCPv6 addresses.
///
/// For IPv4, returns the IPv4-mapped form `::ffff:a.b.c.d`. For IPv6, returns the 16 bytes.
/// v2.go:258-259
fn to_ipv6_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}
