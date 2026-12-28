//! The admission decisions (edge.go `serveGateway`'s checks and
//! `forward`'s), as pure functions of the document, the ingress and the
//! clock: Go's order and Go's ten labels.
//!
//! [`SessionFacts`] is the only key to Traefik: its fields are private to
//! this module and [`admit`] is its only constructor, and the dial
//! ([`super::splice::dial_traefik`]) takes one. So no code path reaches
//! Traefik without an `Admission::Admit` (spec "the decision types").
//!
//! `traefik_reachable_only_through_admit` (the compile-fail test): outside
//! the crate there is no way to make one, nor a dial:
//!
//! ```compile_fail,E0451
//! // The facts can't be forged (private fields).
//! let f = wg::edge::SessionFacts {
//!     provider: String::from("hs"),
//!     client: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(100, 64, 0, 7), 1),
//!     ingress: None,
//!     device_id: String::new(),
//!     user: String::new(),
//!     started_ns: 0,
//! };
//! ```
//!
//! ```compile_fail,E0599
//! // The edge has no public dial: Traefik is reached only through
//! // `serve_provider` / `handle`, which run `admit` first.
//! async fn f(e: &wg::edge::Edge) {
//!     let _ = e.dial_traefik().await;
//! }
//! ```
//!
//! ```compile_fail,E0425
//! // Nor does the module.
//! let _ = wg::edge::dial_traefik;
//! ```
//!
//! ```compile_fail,E0603
//! // Nor its private splice module.
//! let _ = wg::edge::splice::dial_traefik;
//! ```
//!
//! What the crate does export compiles (the control for the blocks above):
//!
//! ```
//! use wg::edge::{admit, Admission, Reason};
//! let a = admit(None, "hs", std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(100, 64, 0, 7), 1), None, std::time::SystemTime::UNIX_EPOCH);
//! assert!(matches!(a, Admission::Reject(Reason::NoDoc)));
//! ```

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::SystemTime;

use gocompat::netip::Addr;
use gocompat::proxyproto_read::{Header, Transport};

use crate::vpndoc::{Doc, BUILTIN_ID};

/// Go's rejection reasons (metric label values), in Go's `Reasons` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    WrongPort,
    WrongGateway,
    NoHeader,
    SlowHeader,
    OutsideRanges,
    NotInMap,
    Stale,
    NoDoc,
    /// vpn.json past its valid_until.
    Expired,
    /// The provider's, the user's or the client's connection cap.
    Busy,
}

impl Reason {
    /// Go's `Reasons`.
    pub const ALL: [Reason; 10] = [
        Reason::WrongPort,
        Reason::WrongGateway,
        Reason::NoHeader,
        Reason::SlowHeader,
        Reason::OutsideRanges,
        Reason::NotInMap,
        Reason::Stale,
        Reason::NoDoc,
        Reason::Expired,
        Reason::Busy,
    ];

    /// The label.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::WrongPort => "wrong_port",
            Reason::WrongGateway => "wrong_gateway",
            Reason::NoHeader => "no_header",
            Reason::SlowHeader => "slow_header",
            Reason::OutsideRanges => "outside_ranges",
            Reason::NotInMap => "not_in_map",
            Reason::Stale => "stale",
            Reason::NoDoc => "no_doc",
            Reason::Expired => "expired",
            Reason::Busy => "busy",
        }
    }
}

/// Where a gateway connection came in (Go's `ingress`; `None` for the
/// built-in, which arrives in-process).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ingress {
    /// The TCP peer: the provider's gateway.
    pub gateway: Ipv4Addr,
    /// The local (edge) port.
    pub port: u16,
}

/// The facts a connection was admitted on (Go's `session` fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    provider: String,
    client: SocketAddrV4,
    ingress: Option<Ingress>,
    device_id: String,
    user: String,
    /// The admission time, Unix nanoseconds of the edge's clock.
    started_ns: i64,
}

impl SessionFacts {
    pub fn provider(&self) -> &str {
        &self.provider
    }
    pub fn client(&self) -> SocketAddrV4 {
        self.client
    }
    pub fn ingress(&self) -> Option<Ingress> {
        self.ingress
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn user(&self) -> &str {
        &self.user
    }
    pub fn started_ns(&self) -> i64 {
        self.started_ns
    }
}

/// The admission's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Admit(SessionFacts),
    Reject(Reason),
}

/// `SystemTime` as Unix nanoseconds, saturated to i64 (Go's `UnixNano`).
pub fn unix_ns(t: SystemTime) -> i64 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_nanos())
            .map(|n| n.saturating_neg())
            .unwrap_or(i64::MIN),
    }
}

/// serveGateway's checks before the header, on the first document read:
/// an unknown provider, the built-in one or another edge port is
/// `wrong_port`; a TCP peer other than the provider's gateway (or none
/// readable) is `wrong_gateway`.
pub fn gateway_ingress(
    d: &Doc,
    provider: &str,
    local_port: Option<u16>,
    peer: Option<Ipv4Addr>,
) -> Result<(), Reason> {
    let p = d.provider_by_id(provider);
    let port = local_port.map_or(0, i64::from);
    let Some(p) = p.filter(|p| p.id != BUILTIN_ID && p.edge_port == port) else {
        return Err(Reason::WrongPort);
    };
    match (peer, p.gateway()) {
        (Some(a), Some(g)) if *g == Addr::from4(a.octets()) => Ok(()),
        _ => Err(Reason::WrongGateway),
    }
}

/// serveGateway's checks of the parsed header: v2, PROXY, TCPv4 with
/// addresses, else `no_header` (a TCPv6 one, whatever its version or
/// command: `outside_ranges`). The client is the header's source.
pub fn header_client(h: &Header) -> Result<SocketAddrV4, Reason> {
    if h.version != 2 || !h.command.is_proxy() || h.transport != Transport::TcpV4 {
        if h.transport == Transport::TcpV6 {
            return Err(Reason::OutsideRanges);
        }
        return Err(Reason::NoHeader);
    }
    let Some((src, _)) = h.tcp_addrs() else {
        return Err(Reason::NoHeader);
    };
    // Go's `client.Addr().Unmap()`; a TCPv4 header's source is IPv4, so
    // forward's `Is4` check can't fail after it.
    let ip = match src.ip() {
        std::net::IpAddr::V4(a) => a,
        std::net::IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return Err(Reason::OutsideRanges),
        },
    };
    Ok(SocketAddrV4::new(ip, src.port()))
}

/// forward's document checks, in Go's order: no document (`no_doc`),
/// past valid_until (`expired`), the provider absent or not the owner of
/// the client's address (`outside_ranges`), the map stale (`stale`), no
/// current device (`not_in_map`). Then, stricter than Go (deny-side class
/// `edge-stale-ingress`): a gateway connection's ingress is checked again
/// against THIS document with the accept-time check and labels
/// ([`gateway_ingress`]: `wrong_port` for a re-slotted provider,
/// `wrong_gateway` for a moved gateway; a provider gone is already Go's
/// `outside_ranges` above). Go checks the ingress only
/// against the document read before the header, so a swap while the
/// header is read admits on the old authorization until the next recheck.
pub fn admit(
    d: Option<&Doc>,
    provider: &str,
    client: SocketAddrV4,
    ingress: Option<Ingress>,
    now: SystemTime,
) -> Admission {
    let Some(d) = d else {
        return Admission::Reject(Reason::NoDoc);
    };
    if !d.valid(now) {
        return Admission::Reject(Reason::Expired);
    }
    let a = Addr::from4(client.ip().octets());
    let p = match (d.provider_by_id(provider), d.provider_of(&a)) {
        (Some(p), Some(owner)) if std::ptr::eq(p, owner) => p,
        _ => return Admission::Reject(Reason::OutsideRanges),
    };
    if !p.fresh(now) {
        return Admission::Reject(Reason::Stale);
    }
    let Some(dev) = d.device(provider, &a, now) else {
        return Admission::Reject(Reason::NotInMap);
    };
    if let Some(i) = ingress {
        if let Err(r) = gateway_ingress(d, provider, Some(i.port), Some(i.gateway)) {
            return Admission::Reject(r);
        }
    }
    Admission::Admit(SessionFacts {
        provider: provider.to_string(),
        client,
        ingress,
        device_id: dev.device_id.clone(),
        user: dev.user.clone(),
        started_ns: unix_ns(now),
    })
}
