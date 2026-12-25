//! netip — Go 1.27.4 `net/netip` parsing and printing, ported line by line
//! from `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/netip/netip.go`
//! (file:line cited on each function), with every error text and in Go's
//! branch order.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::strconv::{quote, quote_bytes};

/// Go `netip.Addr` (valid addresses only: parsing never yields the zero
/// Addr). `zone` is only ever `Some` for IPv6 and never empty (Go
/// `WithZone`, netip.go:491).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub ip: IpAddr,
    pub zone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrPort {
    pub addr: IpAddr,
    pub zone: Option<String>,
    pub port: u16,
}

/// Go `netip.Addr` as [`parse_addr_bytes`] returns it: the zone as the
/// Go string's bytes (never empty when `Some`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddr {
    pub ip: IpAddr,
    pub zone: Option<Vec<u8>>,
}

impl ParsedAddr {
    /// Go `Addr.Is4` (netip.go:460): a 4-byte address only.
    pub fn is4(&self) -> bool {
        matches!(self.ip, IpAddr::V4(_))
    }
}

impl Addr {
    /// Go `Addr.Is4` (netip.go:460): a 4-byte address only.
    pub fn is4(&self) -> bool {
        matches!(self.ip, IpAddr::V4(_))
    }

    /// Go `Addr.Is6` (netip.go:473), any 16-byte address (Is4In6 included).
    pub fn is6(&self) -> bool {
        matches!(self.ip, IpAddr::V6(_))
    }

    /// Go `AddrFrom4` (netip.go:91).
    pub fn from4(a: [u8; 4]) -> Addr {
        Addr {
            ip: IpAddr::V4(Ipv4Addr::from(a)),
            zone: None,
        }
    }

    /// Go `Addr.Is4In6` (netip.go:467): an IPv4-mapped IPv6 address.
    fn is4in6(&self) -> bool {
        match self.ip {
            IpAddr::V6(v6) => u128::from(v6) >> 32 == 0xffff,
            IpAddr::V4(_) => false,
        }
    }

    /// Go `Addr.Unmap` (netip.go:481): an IPv4-mapped IPv6 address as
    /// the IPv4 one (its zone dropped); anything else unchanged.
    pub fn unmap(&self) -> Addr {
        match self.ip {
            IpAddr::V6(v6) if self.is4in6() => Addr {
                ip: IpAddr::V4(Ipv4Addr::from(
                    u32::try_from(u128::from(v6) & 0xffff_ffff).unwrap_or(0),
                )),
                zone: None,
            },
            _ => self.clone(),
        }
    }

    /// Go `Addr.As4` (netip.go:715): the 4 bytes of an IPv4 or an
    /// IPv4-mapped IPv6 address; None where Go panics (any other IPv6).
    pub fn as4(&self) -> Option<[u8; 4]> {
        match self.unmap().ip {
            IpAddr::V4(v4) => Some(v4.octets()),
            IpAddr::V6(_) => None,
        }
    }

    /// Go `Addr.IsLoopback` (netip.go:538): 127.0.0.0/8 (an IPv4-mapped
    /// one too) or ::1 (any zone).
    pub fn is_loopback(&self) -> bool {
        match self.unmap().ip {
            IpAddr::V4(v4) => v4.octets().first() == Some(&127),
            IpAddr::V6(v6) => u128::from(v6) == 1,
        }
    }

    /// Go `Addr.IsUnspecified` (netip.go:670): exactly 0.0.0.0 or :: (no
    /// zone; ::ffff:0.0.0.0 isn't).
    pub fn is_unspecified(&self) -> bool {
        self.zone.is_none()
            && match self.ip {
                IpAddr::V4(v4) => u32::from(v4) == 0,
                IpAddr::V6(v6) => u128::from(v6) == 0,
            }
    }

    /// Go `Addr.Next` (netip.go:745): the next address (the zone kept);
    /// None for Go's zero Addr past 255.255.255.255 / ffff:…:ffff.
    pub fn next(&self) -> Option<Addr> {
        let ip = match self.ip {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4).checked_add(1)?)),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6).checked_add(1)?)),
        };
        Some(Addr {
            ip,
            zone: self.zone.clone(),
        })
    }
}

/// The address with every bit after the first `bits` cleared (IPv4 bits
/// count from the IPv4 address: Go's effectiveBits + 96).
fn mask_ip(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let keep = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(bits)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & keep))
        }
        IpAddr::V6(v6) => {
            let keep = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(bits)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & keep))
        }
    }
}

impl AddrPort {
    /// is4 returns true only for a 4-byte IPv4 address.
    /// IPv4-mapped IPv6 addresses (::ffff:1.2.3.4) return false.
    pub fn is4(&self) -> bool {
        matches!(self.addr, IpAddr::V4(_))
    }
}

/// Go `parseAddrError.Error` (netip.go:146).
fn parse_addr_error(input: &[u8], msg: &str, at: &[u8]) -> String {
    if !at.is_empty() {
        return format!(
            "ParseAddr({}): {} (at {})",
            quote_bytes(input),
            msg,
            quote_bytes(at)
        );
    }
    format!("ParseAddr({}): {}", quote_bytes(input), msg)
}

/// Go `ParseAddr` (netip.go:114).
pub fn parse_addr(s: &str) -> Result<Addr, String> {
    let p = parse_addr_bytes(s.as_bytes())?;
    Ok(Addr {
        ip: p.ip,
        // The zone follows an ASCII '%' in a &str, so it is valid UTF-8.
        zone: p.zone.map(|z| String::from_utf8_lossy(&z).into_owned()),
    })
}

/// Go `ParseAddr` (netip.go:114) of a Go string that may hold invalid
/// UTF-8 (net/url's unescaped host literal): the zone keeps its bytes,
/// the error texts quote them as Go does.
pub fn parse_addr_bytes(s: &[u8]) -> Result<ParsedAddr, String> {
    for &c in s {
        match c {
            b'.' => return parse_ipv4(s),
            b':' => return parse_ipv6(s),
            b'%' => {
                // Assume that this was trying to be an IPv6 address with
                // a zone specifier, but the address is missing.
                return Err(parse_addr_error(s, "missing IPv6 address", b""));
            }
            _ => {}
        }
    }
    Err(parse_addr_error(s, "unable to parse IP", b""))
}

/// Go `parseIPv4Fields` (netip.go:154). Go passes `in[off:end]`; every
/// caller's slice is a `&str` suffix cut at ASCII bytes, so `s` is that
/// slice and `input` is Go's `in` (the whole string, for the error text).
fn parse_ipv4_fields(input: &[u8], s: &[u8]) -> Result<[u8; 4], String> {
    let mut fields = [0u8; 4];
    let b = s;
    let mut val: u32 = 0;
    let mut pos: usize = 0;
    let mut dig_len: u32 = 0; // number of digits in current octet
    for (i, &c) in b.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(parse_addr_error(
                    input,
                    "IPv4 field has octet with leading zero",
                    b"",
                ));
            }
            // val <= 255 here, so neither step saturates.
            val = val
                .saturating_mul(10)
                .saturating_add(u32::from(c.wrapping_sub(b'0')));
            dig_len = dig_len.saturating_add(1);
            if val > 255 {
                return Err(parse_addr_error(input, "IPv4 field has value >255", b""));
            }
        } else if c == b'.' {
            // .1.2.3
            // 1.2.3.
            // 1..2.3
            let last = i.checked_add(1) == Some(b.len());
            let prev_dot = i.checked_sub(1).and_then(|p| b.get(p)) == Some(&b'.');
            if i == 0 || last || prev_dot {
                return Err(parse_addr_error(
                    input,
                    "IPv4 field must have at least one digit",
                    s.get(i..).unwrap_or_default(),
                ));
            }
            // 1.2.3.4.5
            if pos == 3 {
                return Err(parse_addr_error(input, "IPv4 address too long", b""));
            }
            if let Some(f) = fields.get_mut(pos) {
                *f = u8::try_from(val).unwrap_or(u8::MAX);
            }
            pos = pos.saturating_add(1);
            val = 0;
            dig_len = 0;
        } else {
            // Bytes before i are ASCII, so i is a char boundary.
            return Err(parse_addr_error(
                input,
                "unexpected character",
                s.get(i..).unwrap_or_default(),
            ));
        }
    }
    if pos < 3 {
        return Err(parse_addr_error(input, "IPv4 address too short", b""));
    }
    if let Some(f) = fields.get_mut(3) {
        *f = u8::try_from(val).unwrap_or(u8::MAX);
    }
    Ok(fields)
}

/// Go `parseIPv4` (netip.go:195).
fn parse_ipv4(s: &[u8]) -> Result<ParsedAddr, String> {
    let fields = parse_ipv4_fields(s, s)?;
    Ok(ParsedAddr {
        ip: IpAddr::V4(Ipv4Addr::from(fields)),
        zone: None,
    })
}

/// Go `AddrFrom16(ip).WithZone(zone)` (netip.go:101, :491).
fn addr6(ip: [u8; 16], zone: &[u8]) -> ParsedAddr {
    ParsedAddr {
        ip: IpAddr::V6(Ipv6Addr::from(ip)),
        zone: if zone.is_empty() {
            None
        } else {
            Some(zone.to_vec())
        },
    }
}

/// Go `parseIPv6` (netip.go:205).
fn parse_ipv6(input: &[u8]) -> Result<ParsedAddr, String> {
    let mut s = input;

    // Split off the zone right from the start.
    let mut zone: &[u8] = &[];
    if let Some(i) = s.iter().position(|&c| c == b'%') {
        zone = s.get(i.saturating_add(1)..).unwrap_or_default();
        s = s.get(..i).unwrap_or_default();
        if zone.is_empty() {
            // Not allowed to have an empty zone if explicitly specified.
            return Err(parse_addr_error(
                input,
                "zone must be a non-empty string",
                b"",
            ));
        }
    }

    let mut ip = [0u8; 16];
    let mut ellipsis: Option<usize> = None; // position of ellipsis in ip

    // Might have leading ellipsis
    if let Some(rest) = s.strip_prefix(b"::") {
        ellipsis = Some(0);
        s = rest;
        // Might be only ellipsis
        if s.is_empty() {
            return Ok(addr6([0u8; 16], zone));
        }
    }

    // Loop, parsing hex numbers followed by colon.
    let mut i: usize = 0;
    while i < 16 {
        let b = s;
        let mut off: usize = 0;
        let mut acc: u32 = 0;
        while let Some(&c) = b.get(off) {
            let d = match c {
                b'0'..=b'9' => c.wrapping_sub(b'0'),
                b'a'..=b'f' => c.wrapping_sub(b'a').wrapping_add(10),
                b'A'..=b'F' => c.wrapping_sub(b'A').wrapping_add(10),
                _ => break,
            };
            // acc <= 0xffff before this step, so nothing saturates.
            acc = acc.saturating_mul(16).saturating_add(u32::from(d));
            if off > 3 {
                //more than 4 digits in group, fail.
                return Err(parse_addr_error(
                    input,
                    "each group must have 4 or less digits",
                    s,
                ));
            }
            if acc > u32::from(u16::MAX) {
                // Overflow, fail.
                return Err(parse_addr_error(input, "IPv6 field has value >=2^16", s));
            }
            off = off.saturating_add(1);
        }
        if off == 0 {
            // No digits found, fail.
            return Err(parse_addr_error(
                input,
                "each colon-separated field must have at least one digit",
                s,
            ));
        }

        // If followed by dot, might be in trailing IPv4.
        if b.get(off) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                // Not the right place.
                return Err(parse_addr_error(
                    input,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    s,
                ));
            }
            let end4 = i.saturating_add(4);
            if end4 > 16 {
                // Not enough room.
                return Err(parse_addr_error(
                    input,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    s,
                ));
            }
            // Go parses in[end-len(s):end] with end = len(in) minus the
            // zone: that is exactly s (a suffix of the zone-less string).
            let fields = parse_ipv4_fields(input, s)?;
            if let Some(dst) = ip.get_mut(i..end4) {
                dst.copy_from_slice(&fields);
            }
            s = &[];
            i = end4;
            break;
        }

        // Save this 16-bit chunk.
        let [hi, lo] = u16::try_from(acc).unwrap_or(u16::MAX).to_be_bytes();
        if let Some(x) = ip.get_mut(i) {
            *x = hi;
        }
        if let Some(x) = ip.get_mut(i.saturating_add(1)) {
            *x = lo;
        }
        i = i.saturating_add(2);

        // Stop at end of string.
        s = s.get(off..).unwrap_or_default();
        if s.is_empty() {
            break;
        }

        // Otherwise must be followed by colon and more.
        if s.first() != Some(&b':') {
            return Err(parse_addr_error(
                input,
                "unexpected character, want colon",
                s,
            ));
        } else if s.len() == 1 {
            return Err(parse_addr_error(
                input,
                "colon must be followed by more characters",
                s,
            ));
        }
        s = s.get(1..).unwrap_or_default();

        // Look for ellipsis.
        if s.first() == Some(&b':') {
            if ellipsis.is_some() {
                // already have one
                return Err(parse_addr_error(input, "multiple :: in address", s));
            }
            ellipsis = Some(i);
            s = s.get(1..).unwrap_or_default();
            if s.is_empty() {
                // can be at end
                break;
            }
        }
    }

    // Must have used entire string.
    if !s.is_empty() {
        return Err(parse_addr_error(input, "trailing garbage after address", s));
    }

    // If didn't parse enough, expand ellipsis.
    if i < 16 {
        let Some(e) = ellipsis else {
            return Err(parse_addr_error(input, "address string too short", b""));
        };
        let n = 16usize.saturating_sub(i);
        // Go: for j := i - 1; j >= ellipsis; j-- { ip[j+n] = ip[j] }
        for j in (e..i).rev() {
            let v = ip.get(j).copied().unwrap_or(0);
            if let Some(x) = ip.get_mut(j.saturating_add(n)) {
                *x = v;
            }
        }
        // Go: clear(ip[ellipsis : ellipsis+n])
        if let Some(z) = ip.get_mut(e..e.saturating_add(n)) {
            z.fill(0);
        }
    } else if ellipsis.is_some() {
        // Ellipsis must represent at least one 0 group.
        return Err(parse_addr_error(
            input,
            "the :: must expand to at least one field of zeros",
            b"",
        ));
    }
    Ok(addr6(ip, zone))
}

/// Go `splitAddrPort` (netip.go:1078).
fn split_addr_port(s: &str) -> Result<(&str, &str, bool), String> {
    let Some(i) = s.rfind(':') else {
        return Err("not an ip:port".to_string());
    };

    let mut ip = s.get(..i).unwrap_or("");
    let port = s.get(i.saturating_add(1)..).unwrap_or("");
    let mut v6 = false;
    if ip.is_empty() {
        return Err("no IP".to_string());
    }
    if port.is_empty() {
        return Err("no port".to_string());
    }
    if ip.starts_with('[') {
        if ip.len() < 2 || !ip.ends_with(']') {
            return Err("missing ]".to_string());
        }
        ip = ip.get(1..ip.len().saturating_sub(1)).unwrap_or("");
        v6 = true;
    }

    Ok((ip, port, v6))
}

/// Go `strconv.ParseUint(port, 10, 16)` as `ParseAddrPort` uses it: ASCII
/// digits only (base 10 allows no sign and no underscore), value <= 65535.
fn parse_uint16(s: &str) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut n: u16 = 0;
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n
            .checked_mul(10)?
            .checked_add(u16::from(c.wrapping_sub(b'0')))?;
    }
    Some(n)
}

/// Go `ParseAddrPort` (netip.go:1106).
pub fn parse_addr_port(s: &str) -> Result<AddrPort, String> {
    let (ip, port, v6) = split_addr_port(s)?;
    let Some(port16) = parse_uint16(port) else {
        return Err(format!("invalid port {} parsing {}", quote(port), quote(s)));
    };
    let addr = parse_addr(ip)?;
    if v6 && addr.is4() {
        return Err(format!(
            "invalid ip:port {}, square brackets can only be used with IPv6 addresses",
            quote(s)
        ));
    } else if !v6 && addr.is6() {
        return Err(format!(
            "invalid ip:port {}, IPv6 addresses must be surrounded by square brackets",
            quote(s)
        ));
    }
    Ok(AddrPort {
        addr: addr.ip,
        zone: addr.zone,
        port: port16,
    })
}

/// Go `Addr.appendTo4` (netip.go:873); `appendDecimal` (:838) prints the
/// same digits as `{}`.
fn append_to4(out: &mut String, v4: &Ipv4Addr) {
    let [a, b, c, d] = v4.octets();
    out.push_str(&format!("{a}.{b}.{c}.{d}"));
}

fn append_zone(out: &mut String, zone: Option<&str>) {
    if let Some(z) = zone {
        out.push('%');
        out.push_str(z);
    }
}

/// Go `Addr.appendTo4In6` (netip.go:884), `Addr.appendTo6` (:899).
fn append_to6(out: &mut String, v6: &Ipv6Addr, zone: Option<&str>) {
    if let Some(v4) = v6.to_ipv4_mapped() {
        // Is4In6 (netip.go:467)
        out.push_str("::ffff:");
        append_to4(out, &v4);
        append_zone(out, zone);
        return;
    }
    let seg = v6.segments();
    let at = |i: u8| seg.get(usize::from(i)).copied().unwrap_or(0);
    let (mut zero_start, mut zero_end) = (255u8, 255u8);
    for i in 0u8..8 {
        let mut j = i;
        while j < 8 && at(j) == 0 {
            j = j.saturating_add(1);
        }
        let l = j.wrapping_sub(i);
        if l >= 2 && l > zero_end.wrapping_sub(zero_start) {
            zero_start = i;
            zero_end = j;
        }
    }

    let mut i = 0u8;
    while i < 8 {
        if i == zero_start {
            out.push_str("::");
            i = zero_end;
            if i >= 8 {
                break;
            }
        } else if i > 0 {
            out.push(':');
        }
        // appendHex (netip.go:852): lowercase, no leading zeros.
        out.push_str(&format!("{:x}", at(i)));
        i = i.saturating_add(1);
    }
    append_zone(out, zone);
}

/// Go `Addr.String` (netip.go:787) for a valid Addr.
impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        match &self.ip {
            IpAddr::V4(v4) => append_to4(&mut out, v4),
            IpAddr::V6(v6) => append_to6(&mut out, v6, self.zone.as_deref()),
        }
        f.write_str(&out)
    }
}

/// Go `AddrPort.String` (netip.go:1153) for a valid AddrPort.
impl fmt::Display for AddrPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        match &self.addr {
            IpAddr::V4(v4) => append_to4(&mut out, v4),
            IpAddr::V6(v6) => {
                out.push('[');
                append_to6(&mut out, v6, self.zone.as_deref());
                out.push(']');
            }
        }
        out.push(':');
        out.push_str(&self.port.to_string());
        f.write_str(&out)
    }
}

/// Go `netip.Prefix` as [`parse_prefix`] returns it (always valid): the
/// address (never with a zone) and the prefix length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    pub addr: IpAddr,
    pub bits: u8,
}

/// Go `parsePrefixError.Error` (netip.go:1347).
fn parse_prefix_error(input: &str, msg: &str) -> String {
    format!("netip.ParsePrefix({}): {}", quote(input), msg)
}

/// Go `ParsePrefix` (netip.go:1358).
pub fn parse_prefix(s: &str) -> Result<Prefix, String> {
    let Some(i) = s.as_bytes().iter().rposition(|&c| c == b'/') else {
        return Err(parse_prefix_error(s, "no '/'"));
    };
    let ip = parse_addr(s.get(..i).unwrap_or_default()).map_err(|e| parse_prefix_error(s, &e))?;
    // IPv6 zones are not allowed: https://go.dev/issue/51899
    if ip.is6() && ip.zone.is_some() {
        return Err(parse_prefix_error(
            s,
            "IPv6 zones cannot be present in a prefix",
        ));
    }
    let bits_str = s.get(i.saturating_add(1)..).unwrap_or_default();
    let bad = || parse_prefix_error(s, &format!("bad bits after slash: {}", quote(bits_str)));
    // strconv.Atoi accepts a leading sign and leading zeroes, but we don't want that.
    let b = bits_str.as_bytes();
    if b.len() > 1 && b.first().is_some_and(|&c| !(b'1'..=b'9').contains(&c)) {
        return Err(bad());
    }
    let bits = crate::strconv::atoi(b).map_err(|_| bad())?;
    let max_bits = if ip.is6() { 128 } else { 32 };
    if !(0..=max_bits).contains(&bits) {
        return Err(parse_prefix_error(s, "prefix length out of range"));
    }
    Ok(Prefix {
        addr: ip.ip,
        bits: u8::try_from(bits).unwrap_or(0),
    })
}

impl Prefix {
    /// Go `Prefix.Bits` (netip.go:1310).
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Go `Prefix.Addr` (netip.go:1305): the address as given (not
    /// masked), never with a zone.
    pub fn addr(&self) -> Addr {
        Addr {
            ip: self.addr,
            zone: None,
        }
    }

    /// Go `Prefix.Contains` (netip.go:1419): `ip` is of the prefix's
    /// family (an IPv4-mapped address is IPv6), has no zone and shares
    /// its first `bits` bits (the prefix's address need not be masked).
    pub fn contains(&self, ip: &Addr) -> bool {
        if ip.zone.is_some() {
            return false;
        }
        match (self.addr, ip.ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask_ip(self.addr, self.bits) == mask_ip(ip.ip, self.bits)
            }
            _ => false,
        }
    }

    /// Go `Prefix.Overlaps` (netip.go:1449): both of one family (an
    /// IPv4-mapped prefix is IPv6) and equal in their shorter length.
    pub fn overlaps(&self, o: &Prefix) -> bool {
        if self == o {
            return true;
        }
        let min_bits = match (self.addr, o.addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                self.bits.min(o.bits)
            }
            _ => return false,
        };
        if min_bits == 0 {
            return true;
        }
        mask_ip(self.addr, min_bits) == mask_ip(o.addr, min_bits)
    }

    /// Go `Prefix.Masked` (netip.go:1407) through `Addr.Prefix` (:679):
    /// every bit after the first `bits` cleared (IPv4 bits count from
    /// the IPv4 address, a 4in6 address's from its 16 bytes).
    pub fn masked(&self) -> Prefix {
        let keep = |octets: &mut [u8], bits: u8| {
            let mut left = u32::from(bits);
            for o in octets.iter_mut() {
                if left >= 8 {
                    left = left.saturating_sub(8);
                } else {
                    let mask = 0xffu8.checked_shl(8u32.saturating_sub(left)).unwrap_or(0);
                    *o &= mask;
                    left = 0;
                }
            }
        };
        let addr = match self.addr {
            IpAddr::V4(v4) => {
                let mut o = v4.octets();
                keep(&mut o, self.bits);
                IpAddr::V4(Ipv4Addr::from(o))
            }
            IpAddr::V6(v6) => {
                let mut o = v6.octets();
                keep(&mut o, self.bits);
                IpAddr::V6(Ipv6Addr::from(o))
            }
        };
        Prefix {
            addr,
            bits: self.bits,
        }
    }
}

/// Go `Prefix.String` (netip.go:1580) for a valid Prefix.
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        match &self.addr {
            IpAddr::V4(v4) => append_to4(&mut out, v4),
            IpAddr::V6(v6) => append_to6(&mut out, v6, None),
        }
        out.push('/');
        out.push_str(&self.bits.to_string());
        f.write_str(&out)
    }
}
