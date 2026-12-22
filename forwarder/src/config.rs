//! config — the two variables, checked in Go's order (main.go `run`, then
//! `net.Listen`'s own resolution, go1.27.4 `net/ipsock.go:250`
//! `internetAddrList`): the edge, the listen default, SplitHostPort, the
//! port (LookupPort before the host), the host literal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use gocompat::net::{listen_op_error_text, parse_ip, parse_port, split_host_port, Port};
use gocompat::netip::{parse_addr_port, AddrPort};

/// main.go's text for a bad PORTCULLIS_VPN_EDGE (exit 2), without the
/// newline `fmt.Fprintln` adds.
pub const EDGE_USAGE: &str = "forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)";

/// main.go's text for a FORWARDER_LISTEN SplitHostPort refuses (exit 2),
/// and Rust's for the recorded F2 / F3 / D13 refusals.
pub const LISTEN_USAGE: &str = "forwarder: FORWARDER_LISTEN must be [<host>]:<port>";

/// main.go: an empty FORWARDER_LISTEN listens here.
pub const DEFAULT_LISTEN: &str = ":443";

/// The address Go's `net.Listen("tcp", …)` binds: `ip` None for an empty
/// host (Go's `TCPAddr{}`), an IPv4 / IPv4-mapped literal as `V4`, `::`
/// as `0.0.0.0` (see `resolve_host`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenAddr {
    pub ip: Option<IpAddr>,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub edge: AddrPort,
    /// FORWARDER_LISTEN as given (or the default): the start line and the
    /// listen error text print it.
    pub listen_raw: String,
    pub listen: ListenAddr,
}

/// Why the forwarder doesn't start. Texts carry no trailing newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    /// Exit 2, one of the two usage texts.
    Usage(&'static str),
    /// Exit 1, the whole stderr line `forwarder: listen <raw>: <Go's error>`.
    Listen(String),
}

impl Startup {
    pub fn exit_code(&self) -> i32 {
        match self {
            Startup::Usage(_) => 2,
            Startup::Listen(_) => 1,
        }
    }

    pub fn text(&self) -> &str {
        match self {
            Startup::Usage(t) => t,
            Startup::Listen(t) => t,
        }
    }
}

/// The start-up checks of main.go `run`, with `get` as its getenv (None =
/// unset; Go's getenv gives "" for both).
pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, Startup> {
    // main.go: netip.ParseAddrPort, Is4 (never a mapped address), port ≠ 0.
    let edge_raw = get("PORTCULLIS_VPN_EDGE").unwrap_or_default();
    let edge = match parse_addr_port(&edge_raw) {
        Ok(ap) if ap.is4() && ap.port != 0 => ap,
        _ => return Err(Startup::Usage(EDGE_USAGE)),
    };
    let mut listen_raw = get("FORWARDER_LISTEN").unwrap_or_default();
    if listen_raw.is_empty() {
        listen_raw = DEFAULT_LISTEN.to_string();
    }
    let Ok((host, port)) = split_host_port(&listen_raw) else {
        return Err(Startup::Usage(LISTEN_USAGE));
    };
    // internetAddrList (ipsock.go:256-262): the port is looked up before
    // the host is resolved.
    let port = resolve_port(&listen_raw, &port)?;
    let ip = resolve_host(&host)?;
    Ok(Config {
        edge,
        listen_raw,
        listen: ListenAddr { ip, port },
    })
}

/// Go `Resolver.LookupPort` (lookup.go:415): `parsePort`; a name that needs
/// a lookup is refused (F2: Rust has no services table); a number outside
/// 0..=65535 is Go's `&AddrError{Err: "invalid port", Addr: service}`
/// (lookup.go:431, `AddrError.Error` net.go:587), which `ListenConfig.Listen`
/// wraps as `&OpError{Op: "listen", Net: "tcp", Addr: nil}` (dial.go:902).
/// Every other value parsePort reads as a number (`+1`, `-0`, the uint32
/// wrap) listens as Go.
fn resolve_port(raw: &str, port: &str) -> Result<u16, Startup> {
    match parse_port(port) {
        Port::Number(n) => Ok(n),
        Port::Invalid => Err(Startup::Listen(format!(
            "forwarder: listen {raw}: {}",
            listen_op_error_text(None, &format!("address {port}: invalid port"))
        ))),
        Port::Service => Err(Startup::Usage(LISTEN_USAGE)),
    }
}

/// The host as Go's `internetAddrList` resolves it: empty → no address
/// (ipsock.go:284); an IP literal → itself (lookup.go:310); anything else
/// refused — a zoned literal (F3) and a name (D13), which Go resolves.
/// A host of exactly `::` gets `0.0.0.0` appended (ipsock.go:293-299,
/// issue 18806) and `addrs.first(isIPv4)` (dial.go:910) picks it, so `::`
/// listens (and prints its error) as `0.0.0.0`.
fn resolve_host(host: &str) -> Result<Option<IpAddr>, Startup> {
    if host.is_empty() {
        return Ok(None);
    }
    match parse_ip(host) {
        Some(IpAddr::V6(v6)) if v6 == Ipv6Addr::UNSPECIFIED => {
            Ok(Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
        }
        Some(ip) => Ok(Some(ip)),
        None => Err(Startup::Usage(LISTEN_USAGE)),
    }
}
