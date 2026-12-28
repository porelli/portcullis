//! internal/resolver: the people VPN's forwarding resolver (contract §16,
//! spec §11) on goport::dns: every query goes to the upstream resolvers;
//! for names under the Portcullis domains, answers that point at this
//! server are rewritten (A → the tunnel's own address, AAAA removed).
//!
//! - [`Rewriter`] (`rewrite`), [`Forwarder`] (`forward`), [`ServerAddrs`]
//!   (`server_addrs`): resolver.go;
//! - `client`: the `dns.Client` exchange the Forwarder and ServerAddrs use
//!   (miekg client.go), toward the upstreams on the host network;
//! - [`dns_server`] (`server`): the people role's :53 servers (people.go's
//!   `dns.Server`s, miekg server.go), on the tunnel's netstack;
//! - [`upstreams`]: resolver.go `Upstreams`, for the config (Task 7).

pub mod client;
mod forward;
mod rewrite;
pub mod server;
mod server_addrs;

pub use forward::{udp_size, Forwarder, RewriterFn, BUDGET, DEFAULT_TIMEOUT};
pub use rewrite::Rewriter;
pub use server as dns_server;
pub use server_addrs::{ServerAddrs, EVERY, RETRY};

use gocompat::netip::{self, AddrPort};

/// Go `Upstreams(list)`: comma-separated, each trimmed; an `ip:port` as
/// netip's `String()`, a bare IP with port 53; empty items skipped. The
/// entries stay Go's `host:port` strings (`client` dials them).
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
