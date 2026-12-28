//! `Rewriter` (resolver.go): upstream answers for names under the
//! Portcullis domains (the main domain and the enrolled ones) that point at
//! this server are rewritten: A → the tunnel's own address, AAAA → removed
//! (NODATA). Foreign records pass unchanged. A rewritten answer never
//! carries AD and loses its RRSIGs; every section is deduplicated by the
//! records' `String()`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::goport::dns::{Msg, Rr};

/// `RcodeServerFailure`.
const SERVFAIL: u16 = 2;
/// `TypeRRSIG` (only `*dns.RRSIG`: SIG is its own Go type).
const RRSIG: u16 = 46;

/// Go `Rewriter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewriter {
    /// The main domain and the enrolled ones.
    pub domains: Vec<String>,
    /// This server's public addresses (the apex's A / AAAA).
    pub server: Vec<IpAddr>,
    /// The people tunnel's server address.
    pub self_addr: Ipv4Addr,
}

/// Go `fold`: `strings.ToLower`, one trailing dot trimmed.
fn fold(s: &str) -> Vec<u8> {
    let mut l = gocompat::strings::to_lower(s.as_bytes());
    if l.last() == Some(&b'.') {
        l.pop();
    }
    l
}

/// `netip.AddrFromSlice(ip)` then `Unmap` (`None` = not ok).
fn addr_of(ip: &[u8]) -> Option<IpAddr> {
    if let Ok(b) = <[u8; 4]>::try_from(ip) {
        return Some(IpAddr::V4(Ipv4Addr::from(b)));
    }
    let b = <[u8; 16]>::try_from(ip).ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(b)).to_canonical())
}

impl Rewriter {
    /// Go `InScope`: the name is a Portcullis domain or below one.
    pub fn in_scope(&self, name: &str) -> bool {
        let n = fold(name);
        self.domains.iter().any(|d| {
            let d = fold(d);
            if d.is_empty() {
                return false;
            }
            let mut dot = Vec::with_capacity(d.len().saturating_add(1));
            dot.push(b'.');
            dot.extend_from_slice(&d);
            n == d || n.ends_with(&dot)
        })
    }

    /// Go `isServer`.
    fn is_server(&self, ip: &[u8]) -> bool {
        let Some(a) = addr_of(ip) else {
            return false;
        };
        self.server.iter().any(|s| s.to_canonical() == a)
    }

    /// Go `Rewrite`: the answer to `q` from the upstream reply (`None` =
    /// SERVFAIL). Names outside the Portcullis domains pass unchanged.
    pub fn rewrite(&self, q: &Msg, upstream: Option<&Msg>) -> Msg {
        let Some(up) = upstream else {
            return Msg::default().set_rcode(q, SERVFAIL);
        };
        let mut m = up.copy();
        m.hdr.id = q.hdr.id;
        match q.question.as_slice() {
            [one] if self.in_scope(&one.name) => {}
            _ => return m,
        }
        m.hdr.authenticated_data = false;
        m.answer = self.section(&m.answer, true);
        m.ns = self.section(&m.ns, false);
        m.extra = self.section(&m.extra, false);
        m
    }

    /// Go `rewriteSection`.
    fn section(&self, rrs: &[Rr], answer: bool) -> Vec<Rr> {
        let mut out = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for x in rrs {
            if x.spec().is_some_and(|s| s.code == RRSIG) {
                continue;
            }
            let mut x = x.clone();
            if let Some(a) = x.a() {
                if answer && self.is_server(a) {
                    x.set_a(self.self_addr.octets().to_vec());
                }
            } else if let Some(a) = x.aaaa() {
                if answer && self.is_server(a) {
                    continue;
                }
            }
            if seen.insert(x.string_bytes()) {
                out.push(x);
            }
        }
        out
    }
}
