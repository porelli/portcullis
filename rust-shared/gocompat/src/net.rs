//! net — Go net package functions (SplitHostPort, ParseIP, parsePort, etc).
//! Ported from Go 1.27.4

use std::net::IpAddr;

/// split_host_port splits hostport into host and port.
/// Port of Go 1.27.4 net/ipsock.go SplitHostPort.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    // Go's net.SplitHostPort implementation

    if hostport.is_empty() {
        return Err("missing port in address".to_string());
    }

    // Find the last colon
    // For bracketed addresses, only consider ':' after ']'
    let colon_port = if hostport.starts_with('[') {
        hostport.find(']').and_then(|close_bracket| {
            let next_pos = close_bracket.wrapping_add(1);
            if next_pos < hostport.len() && hostport.as_bytes()[next_pos] == b':' {
                Some(next_pos)
            } else {
                None
            }
        })
    } else {
        hostport.rfind(':')
    };

    // Check for missing ']' if it starts with '[' and we found no valid colon
    if hostport.starts_with('[') && colon_port.is_none() {
        // If there's no ':' anywhere, report missing port (not missing ']')
        if !hostport.contains(':') {
            return Err(format!("address {}: missing port in address", hostport));
        }
        // If there's ':' but no ']', report missing ']'
        if hostport.find(']').is_none() {
            return Err(format!("address {}: missing ']' in address", hostport));
        }
        // Otherwise there's ']' but ':' is not right after it - missing port
        return Err(format!("address {}: missing port in address", hostport));
    }

    let Some(colon) = colon_port else {
        return Err(format!("address {}: missing port in address", hostport));
    };

    let host;
    let port;

    if hostport.starts_with('[') {
        // IPv6 literal - we know ']' is at colon - 1
        host = hostport[1..colon.wrapping_sub(1)].to_string();
        port = hostport[colon.wrapping_add(1)..].to_string();

        // Check for unexpected '[' or ']' in the host part
        if host.contains('[') {
            return Err(format!("address {}: unexpected '[' in address", hostport));
        }
        if host.contains(']') {
            return Err(format!("address {}: unexpected ']' in address", hostport));
        }
    } else {
        host = hostport[..colon].to_string();
        port = hostport[colon + 1..].to_string();

        // Check for more colons first - highest priority
        if host.contains(':') {
            return Err(format!("address {}: too many colons in address", hostport));
        }

        // Check for '[' next
        if host.contains('[') || port.contains('[') {
            return Err(format!("address {}: unexpected '[' in address", hostport));
        }

        // Check for ']' last
        if host.contains(']') || port.contains(']') {
            return Err(format!("address {}: unexpected ']' in address", hostport));
        }
    }

    Ok((host, port))
}

pub fn parse_ip(s: &str) -> Option<IpAddr> {
    // Go's net.ParseIP accepts both IPv4 and IPv6, but has stricter rules than Rust's parser
    // For IPv4: no leading zeros allowed, no whitespace
    // For IPv6: standard notation, NO zones (unlike ParseAddr)
    // Go converts IPv4-mapped IPv6 addresses (::ffff:1.2.3.4) to IPv4

    // Reject zones - ParseIP doesn't accept them
    if s.contains('%') {
        return None;
    }

    // Try IPv4 first - check for leading zeros
    if !s.contains(':') {
        // Looks like IPv4
        return parse_ipv4(s);
    }

    // Try IPv6
    let ip = parse_ipv6(s)?;

    // Convert IPv4-mapped IPv6 to IPv4 (Go behavior)
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return Some(IpAddr::V4(v4));
        }
    }

    Some(ip)
}

#[allow(clippy::indexing_slicing)]
fn parse_ipv4(s: &str) -> Option<IpAddr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }

    let mut octets = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        // Reject leading zeros (except "0" itself)
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let Ok(val) = part.parse::<u8>() else {
            return None;
        };
        octets[i] = val;
    }

    Some(IpAddr::V4(std::net::Ipv4Addr::from(octets)))
}

fn parse_ipv6(s: &str) -> Option<IpAddr> {
    // Strip zone if present (e.g., "fe80::1%eth0" -> "fe80::1")
    let s = s.split('%').next()?;

    s.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Port {
    Number(u16),
    Invalid,
    Service,
}

/// parse_port parses a port string following Go's net.parsePort behavior.
/// Ported from $(go env GOROOT)/src/net/port.go (Go 1.26.5).
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::manual_range_contains
)]
pub fn parse_port(service: &str) -> Port {
    if service.is_empty() {
        return Port::Number(0);
    }

    const MAX: u32 = u32::MAX;
    const CUTOFF: u32 = 1 << 30;

    let mut service_bytes = service.as_bytes();
    let mut neg = false;

    if service_bytes[0] == b'+' {
        service_bytes = &service_bytes[1..];
    } else if service_bytes[0] == b'-' {
        neg = true;
        service_bytes = &service_bytes[1..];
    }

    let mut n: u32 = 0;
    for &d in service_bytes {
        if d >= b'0' && d <= b'9' {
            let digit = u32::from(d.wrapping_sub(b'0'));
            if n >= CUTOFF {
                n = MAX;
                break;
            }
            // Use saturating arithmetic to avoid overflow
            n = n.saturating_mul(10);
            let nn = n.saturating_add(digit);
            if nn < n {
                n = MAX;
                break;
            }
            n = nn;
        } else {
            // Contains non-digit, it's a service name
            return Port::Service;
        }
    }

    let port = if !neg && n >= CUTOFF {
        (CUTOFF.wrapping_sub(1)) as i32
    } else if neg && n > CUTOFF {
        CUTOFF as i32
    } else {
        n as i32
    };

    let port = if neg { port.wrapping_neg() } else { port };

    if port < 0 || port > 65535 {
        Port::Invalid
    } else {
        Port::Number(port as u16)
    }
}

pub fn tcp_addr_string(ip: Option<IpAddr>, port: u16) -> String {
    match ip {
        None => format!(":{}", port),
        Some(IpAddr::V4(v4)) => format!("{}:{}", v4, port),
        Some(IpAddr::V6(v6)) => format!("[{}]:{}", v6, port),
    }
}

pub fn listen_error_text(addr: &str, syscall: &str, errno: i32) -> String {
    format!(
        "listen tcp {}: {}: {}",
        addr,
        syscall,
        crate::syscall::errno_text(errno)
    )
}
