//! netip — Go's net/netip.ParseAddrPort behavior.

use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrPort {
    pub addr: IpAddr,
    pub zone: Option<String>,
    pub port: u16,
}

impl AddrPort {
    /// is4 returns true only for a 4-byte IPv4 address.
    /// IPv4-mapped IPv6 addresses (::ffff:1.2.3.4) return false.
    pub fn is4(&self) -> bool {
        matches!(self.addr, IpAddr::V4(_))
    }
}

impl fmt::Display for AddrPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.addr {
            IpAddr::V4(ip) => write!(f, "{}:{}", ip, self.port),
            IpAddr::V6(ip) => {
                if let Some(zone) = &self.zone {
                    write!(f, "[{}%{}]:{}", ip, zone, self.port)
                } else {
                    write!(f, "[{}]:{}", ip, self.port)
                }
            }
        }
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_addr_port(s: &str) -> Result<AddrPort, String> {
    // Port of Go 1.27.4 net/netip/netip.go ParseAddrPort

    // Find last ':'
    let Some(colon_pos) = s.rfind(':') else {
        return Err("not an ip:port".to_string());
    };

    let ip_str = &s[..colon_pos];
    let port_str = &s[colon_pos + 1..];

    if ip_str.is_empty() {
        return Err("no IP".to_string());
    }
    if port_str.is_empty() {
        return Err("no port".to_string());
    }

    let (addr_part, v6) = if ip_str.starts_with('[') {
        if ip_str.len() < 2 || !ip_str.ends_with(']') {
            return Err("missing ]".to_string());
        }
        (&ip_str[1..ip_str.len() - 1], true)
    } else {
        (ip_str, false)
    };

    // Parse the port
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port {:?} parsing {:?}", port_str, s))?;

    // Parse the IP address (parse_ip handles zones internally for display, but we extract zone separately)
    let addr = crate::net::parse_ip(addr_part).ok_or_else(|| {
        // Return ParseAddr error format - parse_ip doesn't give us the error details
        format!("ParseAddr({:?}): invalid IP", addr_part)
    })?;

    // Check v6 flag matches
    if v6 && matches!(addr, std::net::IpAddr::V4(_)) {
        return Err(format!(
            "invalid ip:port {:?}, square brackets can only be used with IPv6 addresses",
            s
        ));
    }
    if !v6 && matches!(addr, std::net::IpAddr::V6(_)) {
        return Err(format!(
            "invalid ip:port {:?}, IPv6 addresses must be surrounded by square brackets",
            s
        ));
    }

    // Extract zone
    let zone = addr_part
        .find('%')
        .map(|pos| addr_part[pos + 1..].to_string());

    Ok(AddrPort { addr, zone, port })
}
