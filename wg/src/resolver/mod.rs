//! internal/resolver: the Rewriter, the Forwarder, the server addresses
//! and the DNS servers (on goport::dns). Ported in Task 13; `upstreams`
//! (resolver.go `Upstreams`) is here for the config (Task 7).

use gocompat::netip::{self, AddrPort};

/// Go `Upstreams(list)`: comma-separated, each trimmed; an `ip:port` as
/// netip's `String()`, a bare IP with port 53; empty items skipped.
pub fn upstreams(list: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for s in list.split(',') {
        let s = gocompat::strings::trim_space_str(s);
        if s.is_empty() {
            continue;
        }
        if let Ok(ap) = netip::parse_addr_port(s) {
            out.push(ap.to_string());
            continue;
        }
        let a = netip::parse_addr(s)
            .map_err(|_| "resolver: an upstream is not an IP address".to_string())?;
        out.push(
            AddrPort {
                addr: a.ip,
                zone: a.zone,
                port: 53,
            }
            .to_string(),
        );
    }
    if out.is_empty() {
        return Err("resolver: no upstream".to_string());
    }
    Ok(out)
}
