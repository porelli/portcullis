//! net — Go 1.27.4 `net` package functions (SplitHostPort, ParseIP,
//! parsePort, TCPAddr.String, the listen error text), ported from
//! `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/` (file:line cited on each).

use std::net::IpAddr;

use crate::netip;

/// Go `AddrError.Error` (net.go:587).
fn addr_error(addr: &str, why: &str) -> String {
    if addr.is_empty() {
        return why.to_string();
    }
    format!("address {addr}: {why}")
}

/// Go `SplitHostPort` (ipsock.go:165).
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    const MISSING_PORT: &str = "missing port in address";
    const TOO_MANY_COLONS: &str = "too many colons in address";
    let (mut j, mut k) = (0usize, 0usize);

    // The port starts after the last colon.
    let Some(i) = hostport.rfind(':') else {
        return Err(addr_error(hostport, MISSING_PORT));
    };

    let host;
    if hostport.starts_with('[') {
        // Expect the first ']' just before the last ':'.
        let Some(end) = hostport.find(']') else {
            return Err(addr_error(hostport, "missing ']' in address"));
        };
        let after = end.saturating_add(1);
        if after == hostport.len() {
            // There can't be a ':' behind the ']' now.
            return Err(addr_error(hostport, MISSING_PORT));
        } else if after != i {
            // Either ']' isn't followed by a colon, or it is
            // followed by a colon that is not the last one.
            if hostport.as_bytes().get(after) == Some(&b':') {
                return Err(addr_error(hostport, TOO_MANY_COLONS));
            }
            return Err(addr_error(hostport, MISSING_PORT));
        }
        host = hostport.get(1..end).unwrap_or("");
        (j, k) = (1, after); // there can't be a '[' resp. ']' before these positions
    } else {
        host = hostport.get(..i).unwrap_or("");
        if host.contains(':') {
            return Err(addr_error(hostport, TOO_MANY_COLONS));
        }
    }
    if hostport.get(j..).unwrap_or("").contains('[') {
        return Err(addr_error(hostport, "unexpected '[' in address"));
    }
    if hostport.get(k..).unwrap_or("").contains(']') {
        return Err(addr_error(hostport, "unexpected ']' in address"));
    }

    let port = hostport.get(i.saturating_add(1)..).unwrap_or("");
    Ok((host.to_string(), port.to_string()))
}

/// Go `net.ParseIP` (ip.go:531 → `parseIP` :538): `netip.ParseAddr`, a
/// zone refused. Go returns 16 bytes for both families; an IPv4 or
/// IPv4-mapped address comes back here as `IpAddr::V4` (what Go's
/// `To4()`, `IP.String` (ip.go:341) and the listen family choice see),
/// every other address as `IpAddr::V6`.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let addr = netip::parse_addr(s).ok()?;
    if addr.zone.is_some() {
        return None;
    }
    match addr.ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Some(IpAddr::V4(v4)),
            None => Some(IpAddr::V6(v6)),
        },
        v4 => Some(v4),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Port {
    Number(u16),
    Invalid,
    Service,
}

/// Go `parsePort` (port.go:15), mapped to `Port`: `needsLookup` →
/// `Service`, a result outside 0..=65535 → `Invalid`.
pub fn parse_port(service: &str) -> Port {
    if service.is_empty() {
        return Port::Number(0);
    }
    const MAX: u32 = u32::MAX;
    const CUTOFF: u32 = 1 << 30;
    let mut s = service.as_bytes();
    let mut neg = false;
    if let Some(rest) = s.strip_prefix(b"+") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix(b"-") {
        neg = true;
        s = rest;
    }
    // Go ranges over runes; any non-digit rune (so any non-ASCII byte)
    // means a lookup, so a byte loop decides the same.
    let mut n: u32 = 0;
    for &d in s {
        if !d.is_ascii_digit() {
            return Port::Service;
        }
        if n >= CUTOFF {
            n = MAX;
            break;
        }
        // Go's uint32 arithmetic wraps: n < 2^30 here, so n*10 can exceed
        // 2^32 and wrap (Go checks only the addition, `nn < n`).
        n = n.wrapping_mul(10);
        let nn = n.wrapping_add(u32::from(d.wrapping_sub(b'0')));
        if nn < n {
            n = MAX;
            break;
        }
        n = nn;
    }
    let port: i64 = if !neg && n >= CUTOFF {
        i64::from(CUTOFF).saturating_sub(1)
    } else if neg && n > CUTOFF {
        i64::from(CUTOFF)
    } else {
        i64::from(n)
    };
    let port = if neg { port.saturating_neg() } else { port };
    match u16::try_from(port) {
        Ok(p) => Port::Number(p),
        Err(_) => Port::Invalid,
    }
}

/// Go `TCPAddr.String` (tcpsock.go:44) without a zone: `ipEmptyString`
/// (ip.go:332) then `JoinHostPort` (ipsock.go:236). No ip → `:443`.
pub fn tcp_addr_string(ip: Option<IpAddr>, port: u16) -> String {
    let host = match ip {
        None => String::new(),
        // IP.appendTo (ip.go:341): an address with a To4 form prints dotted.
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => netip::Addr {
                ip: IpAddr::V4(v4),
                zone: None,
            }
            .to_string(),
            None => netip::Addr {
                ip: IpAddr::V6(v6),
                zone: None,
            }
            .to_string(),
        },
        Some(ip) => netip::Addr { ip, zone: None }.to_string(),
    };
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Go's `*net.OpError` text for a failed `net.Listen("tcp", …)`
/// (`OpError.Error`, net.go:501): `listen tcp <addr>: <err>`, or
/// `listen tcp: <err>` when the error has no address (a resolve error,
/// dial.go:902). `err` is the wrapped error's own text.
pub fn listen_op_error_text(addr: Option<&str>, err: &str) -> String {
    match addr {
        Some(addr) => format!("listen tcp {addr}: {err}"),
        None => format!("listen tcp: {err}"),
    }
}

/// [`listen_op_error_text`] around `os.NewSyscallError(syscall, errno)`
/// (`SyscallError.Error`, os/error.go:54): `listen tcp <addr>: <syscall>:
/// <errno text>`, the errno text from Go's table (`syscall::errno_text`).
pub fn listen_error_text(addr: &str, syscall: &str, errno: i32) -> String {
    listen_op_error_text(
        Some(addr),
        &format!("{syscall}: {}", crate::syscall::errno_text(errno)),
    )
}
