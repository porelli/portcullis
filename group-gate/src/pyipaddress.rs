//! Python's `ipaddress.IPv4Network(text, strict=False)` for text input.
//!
//! Rules (CPython `ipaddress`): at most one '/'; the address is four
//! octets of 1–3 ASCII digits, no leading zero but "0" itself, each ≤ 255;
//! no '/' = /32; the mask is either all ASCII digits (any count up to
//! `int()`'s 4300-digit limit) with value 0–32, or a dotted quad (same
//! octet rules) that is a netmask (ones then zeros; all-zero = /0) or else
//! a hostmask (zeros then ones). Host bits are cleared.

use crate::pynum::INT_MAX_STR_DIGITS;
use std::fmt;

/// An IPv4 network: address with host bits cleared, and prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IPv4Network {
    network: u32,
    prefixlen: u8,
}

fn parse_octet(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s != "0" && s.starts_with('0') {
        return None;
    }
    s.parse::<u8>().ok()
}

fn ip_int_from_string(s: &str) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut octets {
        *slot = parse_octet(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(u32::from_be_bytes(octets))
}

/// `ipaddress.IPv4Address(text)` for a str: the address, None =
/// `AddressValueError` (no '/', four octets as above).
pub fn parse_ipv4_address(text: &str) -> Option<u32> {
    ip_int_from_string(text)
}

/// `str(IPv4Address(n))`: dotted quad.
pub fn ipv4_to_string(n: u32) -> String {
    let [a, b, c, d] = n.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

/// `ipaddress.IPv6Address(text)` for a str succeeds (CPython 3.15's
/// `_split_scope_id` + `_ip_int_from_string`): no '/', an optional
/// `%<zone>` (non-empty, no second '%'), at most 45 code points, 3–9
/// colon-separated parts (an IPv4 dotted quad may end it), at most one
/// `::`, hextets of 1–4 ASCII hex digits. Only validity is needed
/// (`urllib.parse`'s bracketed-host check).
pub fn is_ipv6_address(text: &str) -> bool {
    if text.contains('/') {
        return false;
    }
    let addr = match text.split_once('%') {
        None => text,
        Some((addr, zone)) => {
            if zone.is_empty() || zone.contains('%') {
                return false;
            }
            addr
        }
    };
    ipv6_valid(addr)
}

fn hextet_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ipv6_valid(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 45 {
        return false;
    }
    // ip_str.split(':', maxsplit=9)
    let mut parts: Vec<String> = s.splitn(10, ':').map(str::to_string).collect();
    if parts.len() < 3 {
        return false;
    }
    if parts.last().is_some_and(|p| p.contains('.')) {
        let Some(v4) = parts.pop().and_then(|p| parse_ipv4_address(&p)) else {
            return false;
        };
        parts.push(format!("{:x}", v4 >> 16));
        parts.push(format!("{:x}", v4 & 0xffff));
    }
    let n = parts.len();
    if n > 9 {
        return false;
    }
    let mut skip: Option<usize> = None;
    for (i, p) in parts.iter().enumerate() {
        if i == 0 || i.checked_add(1) == Some(n) || !p.is_empty() {
            continue;
        }
        if skip.is_some() {
            return false;
        }
        skip = Some(i);
    }
    let first_empty = parts.first().is_some_and(|p| p.is_empty());
    let last_empty = parts.last().is_some_and(|p| p.is_empty());
    let (hi, lo) = match skip {
        Some(si) => {
            let mut hi = si;
            let mut lo = n.saturating_sub(si).saturating_sub(1);
            if first_empty {
                hi = hi.saturating_sub(1);
                if hi != 0 {
                    return false;
                }
            }
            if last_empty {
                lo = lo.saturating_sub(1);
                if lo != 0 {
                    return false;
                }
            }
            if hi.saturating_add(lo) >= 8 {
                return false;
            }
            (hi, lo)
        }
        None => {
            if n != 8 || first_empty || last_empty {
                return false;
            }
            (n, 0)
        }
    };
    let head = parts.iter().take(hi);
    let tail = parts.iter().skip(n.saturating_sub(lo));
    head.chain(tail).all(|p| hextet_ok(p))
}

/// `_prefix_from_ip_int`: Some(prefix) when `n` is ones then zeros.
fn prefix_from_ip_int(n: u32) -> Option<u8> {
    let ones = n.leading_ones();
    if ones.checked_add(n.trailing_zeros())? == 32 || n == 0 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

fn prefix_from_prefix_string(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > INT_MAX_STR_DIGITS || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let significant = s.trim_start_matches('0');
    if significant.len() > 2 {
        return None;
    }
    let value = if significant.is_empty() {
        0
    } else {
        significant.parse::<u8>().ok()?
    };
    (value <= 32).then_some(value)
}

fn make_netmask(s: &str) -> Option<u8> {
    if let Some(p) = prefix_from_prefix_string(s) {
        return Some(p);
    }
    let n = ip_int_from_string(s)?;
    prefix_from_ip_int(n).or_else(|| prefix_from_ip_int(!n))
}

fn mask_of(prefixlen: u8) -> u32 {
    // _ALL_ONES ^ (_ALL_ONES >> prefixlen)
    !u32::MAX.checked_shr(u32::from(prefixlen)).unwrap_or(0)
}

impl IPv4Network {
    /// `ipaddress.IPv4Network(text, strict=False)`; None = ValueError.
    pub fn parse_non_strict(text: &str) -> Option<IPv4Network> {
        let mut parts = text.split('/');
        let addr = parts.next()?;
        let mask = parts.next();
        if parts.next().is_some() {
            return None;
        }
        let address = ip_int_from_string(addr)?;
        let prefixlen = match mask {
            Some(m) => make_netmask(m)?,
            None => 32,
        };
        Some(IPv4Network {
            network: address & mask_of(prefixlen),
            prefixlen,
        })
    }

    /// `ipaddress.IPv4Network(text)` (strict=True): None = ValueError
    /// (also host bits set).
    pub fn parse_strict(text: &str) -> Option<IPv4Network> {
        let mut parts = text.split('/');
        let address = ip_int_from_string(parts.next()?)?;
        let net = IPv4Network::parse_non_strict(text)?;
        (net.network == address).then_some(net)
    }

    /// `IPv4Network(n)` for an int in 0–2**32-1: `n/32`.
    pub fn from_int(n: u32) -> IPv4Network {
        IPv4Network {
            network: n,
            prefixlen: 32,
        }
    }

    /// The broadcast address (host bits set).
    pub fn broadcast_address(&self) -> u32 {
        self.network | !mask_of(self.prefixlen)
    }

    /// `self.overlaps(other)`.
    pub fn overlaps(&self, other: &IPv4Network) -> bool {
        self.contains(other.network)
            || self.contains(other.broadcast_address())
            || other.contains(self.network)
            || other.contains(self.broadcast_address())
    }

    /// The network address (host bits cleared).
    pub fn network_address(&self) -> u32 {
        self.network
    }

    /// The prefix length, 0–32.
    pub fn prefixlen(&self) -> u8 {
        self.prefixlen
    }

    /// Whether `addr` is inside the network.
    pub fn contains(&self, addr: u32) -> bool {
        addr & mask_of(self.prefixlen) == self.network
    }
}

impl fmt::Display for IPv4Network {
    /// Python's `str(network)`: `a.b.c.d/p`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.network.to_be_bytes();
        write!(f, "{a}.{b}.{c}.{d}/{}", self.prefixlen)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn matches_python_ipaddress() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/ipv4.json")).unwrap();
        let cases = v.as_array().unwrap();
        assert!(cases.len() > 3000);
        let mut accepted = 0;
        for case in cases {
            let input = case["input"].as_str().unwrap();
            let got = IPv4Network::parse_non_strict(input).map(|n| n.to_string());
            let want = case["network"].as_str().map(str::to_string);
            if want.is_some() {
                accepted += 1;
            }
            assert_eq!(got, want, "IPv4Network({input:?}, strict=False)");
        }
        assert!(accepted > 200, "too few accepted cases: {accepted}");
    }

    #[test]
    fn contains() {
        let n = IPv4Network::parse_non_strict("10.1.2.3/8").unwrap();
        assert!(n.contains(0x0A00_0001));
        assert!(!n.contains(0x0B00_0000));
        assert!(IPv4Network::parse_non_strict("0.0.0.0/0")
            .unwrap()
            .contains(u32::MAX));
    }
}
