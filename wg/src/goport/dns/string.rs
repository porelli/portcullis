//! Every record's `String()` (types.go, svcb.go, edns.go, tsig.go of
//! miekg/dns v1.1.74) as Go's exact bytes, and the name tables it uses
//! (generated from the module with a throwaway Go program: `TypeToString`,
//! the `ClassToString` entries that aren't also type names,
//! `AlgorithmToString`, `HashToString`, `CertTypeToString`,
//! `ExtendedErrorCodeToString`).

use std::net::Ipv6Addr;

use gocompat::netip::Addr;

use super::add;
use super::compress::{escape_byte, next_byte, sprint_name};
use super::edns::{EdnsOpt, Opt};
use super::rdata::{to4, AplPrefix, SvcbKv};
use super::rr::{Rr, RrHeader, Val};

pub(crate) fn type_to_string(t: u16) -> Option<&'static str> {
    Some(match t {
        0 => "None",
        1 => "A",
        2 => "NS",
        3 => "MD",
        4 => "MF",
        5 => "CNAME",
        6 => "SOA",
        7 => "MB",
        8 => "MG",
        9 => "MR",
        10 => "NULL",
        12 => "PTR",
        13 => "HINFO",
        14 => "MINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        19 => "X25",
        20 => "ISDN",
        21 => "RT",
        23 => "NSAP-PTR",
        24 => "SIG",
        25 => "KEY",
        26 => "PX",
        27 => "GPOS",
        28 => "AAAA",
        29 => "LOC",
        30 => "NXT",
        31 => "EID",
        32 => "NIMLOC",
        33 => "SRV",
        34 => "ATMA",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        39 => "DNAME",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        56 => "NINFO",
        57 => "RKEY",
        58 => "TALINK",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        100 => "UINFO",
        101 => "UID",
        102 => "GID",
        103 => "UNSPEC",
        104 => "NID",
        105 => "L32",
        106 => "L64",
        107 => "LP",
        108 => "EUI48",
        109 => "EUI64",
        128 => "NXNAME",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        253 => "MAILB",
        254 => "MAILA",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        258 => "AVC",
        260 => "AMTRELAY",
        261 => "RESINFO",
        32768 => "TA",
        32769 => "DLV",
        65535 => "Reserved",
        _ => return None,
    })
}

/// `Class.String`'s mnemonics (ANY is also a type name: never used).
fn class_to_string(c: u16) -> Option<&'static str> {
    Some(match c {
        1 => "IN",
        2 => "CS",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        _ => return None,
    })
}

pub(crate) fn algorithm_to_string(a: u8) -> Option<&'static str> {
    Some(match a {
        1 => "RSAMD5",
        2 => "DH",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        252 => "INDIRECT",
        253 => "PRIVATEDNS",
        254 => "PRIVATEOID",
        _ => return None,
    })
}

pub(crate) fn hash_to_string(a: u8) -> Option<&'static str> {
    Some(match a {
        1 => "SHA1",
        2 => "SHA256",
        3 => "GOST94",
        4 => "SHA384",
        5 => "SHA512",
        _ => return None,
    })
}

fn cert_type_to_string(t: u16) -> Option<&'static str> {
    Some(match t {
        1 => "PKIX",
        2 => "SPKI",
        3 => "PGP",
        4 => "IPIX",
        5 => "ISPKI",
        6 => "IPGP",
        7 => "ACPKIX",
        8 => "IACPKIX",
        253 => "URI",
        254 => "OID",
        _ => return None,
    })
}

pub(crate) fn ede_to_string(c: u16) -> Option<&'static str> {
    Some(match c {
        0 => "Other",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        25 => "Signature Expired Before Valid",
        26 => "Too Early",
        27 => "Unsupported NSEC3 Iterations Value",
        28 => "Unable To Conform To Policy",
        29 => "Synthesized",
        30 => "Invalid Query Type",
        _ => return None,
    })
}

/// `Type(t).String()`.
fn type_string(t: u16) -> String {
    match type_to_string(t) {
        Some(s) => s.to_string(),
        None => format!("TYPE{t}"),
    }
}

/// `Class(c).String()`.
fn class_string(c: u16) -> String {
    match class_to_string(c) {
        Some(s) => s.to_string(),
        None => format!("CLASS{c}"),
    }
}

/// Go `net.IP.String`.
pub(crate) fn go_ip_string(ip: &[u8]) -> String {
    if ip.is_empty() {
        return "<nil>".to_string();
    }
    if let Some(v4) = to4(ip) {
        return Addr::from4(v4).to_string();
    }
    match <[u8; 16]>::try_from(ip) {
        Ok(b) => Addr {
            ip: Ipv6Addr::from(b).into(),
            zone: None,
        }
        .to_string(),
        Err(_) => format!("?{}", super::rdata::hex_encode(ip)),
    }
}

/// `RR_Header.String`.
fn hdr_string(h: &RrHeader) -> Vec<u8> {
    let mut s = Vec::new();
    if h.rrtype == 41 {
        s.push(b';');
    }
    s.extend_from_slice(&sprint_name(&h.name));
    s.extend_from_slice(
        format!(
            "\t{}\t{}\t{}\t",
            h.ttl,
            class_string(h.class),
            type_string(h.rrtype)
        )
        .as_bytes(),
    );
    s
}

/// `writeTXTStringByte`.
fn write_txt_byte(out: &mut Vec<u8>, b: u8) {
    if b == b'"' || b == b'\\' {
        out.push(b'\\');
        out.push(b);
    } else if !(b' '..=b'~').contains(&b) {
        out.extend_from_slice(&escape_byte(b));
    } else {
        out.push(b);
    }
}

/// `sprintTxt`.
fn sprint_txt<S: AsRef<[u8]>>(txt: &[S]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, s) in txt.iter().enumerate() {
        let s = s.as_ref();
        if i > 0 {
            out.extend_from_slice(b" \"");
        } else {
            out.push(b'"');
        }
        let mut j = 0usize;
        while j < s.len() {
            let (b, n) = next_byte(s, j);
            if n == 0 {
                break;
            }
            write_txt_byte(&mut out, b);
            j = add(j, n);
        }
        out.push(b'"');
    }
    out
}

/// `sprintTxtOctet`.
fn sprint_txt_octet(s: &[u8]) -> Vec<u8> {
    let mut out = vec![b'"'];
    let mut i = 0usize;
    while i < s.len() {
        if add(i, 1) < s.len() && s.get(i) == Some(&b'\\') && s.get(add(i, 1)) == Some(&b'.') {
            out.extend_from_slice(b"\\.");
            i = add(i, 2);
            continue;
        }
        let (b, n) = next_byte(s, i);
        if n == 0 {
            i = add(i, 1);
        } else {
            write_txt_byte(&mut out, b);
        }
        i = add(i, n);
    }
    out.push(b'"');
    out
}

/// Days since 1970-01-01 → (year, month, day) (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    // doe < 146097, so none of this can overflow (Hinnant's
    // civil_from_days).
    let yoe = doe
        .wrapping_sub(doe / 1460)
        .wrapping_add(doe / 36_524)
        .wrapping_sub(doe / 146_096)
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.wrapping_sub(
        yoe.wrapping_mul(365)
            .wrapping_add(yoe / 4)
            .wrapping_sub(yoe / 100),
    );
    let mp = doy.wrapping_mul(5).wrapping_add(2) / 153;
    let d = doy
        .wrapping_sub(mp.wrapping_mul(153).wrapping_add(2) / 5)
        .wrapping_add(1);
    let m = if mp < 10 {
        mp.wrapping_add(3)
    } else {
        mp.wrapping_sub(9)
    };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// `time.Unix(t, 0).UTC().Format("20060102150405")` for t ≥ 0.
fn time_string(t: u64) -> String {
    let t = i64::try_from(t).unwrap_or(i64::MAX);
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}{mo:02}{d:02}{:02}{:02}{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// `cmToM`.
fn cm_to_m(x: u8) -> String {
    let mut m = (x & 0xf0) >> 4;
    let mut e = x & 0x0f;
    if e < 2 {
        if e == 1 {
            m = m.wrapping_mul(10);
        }
        return format!("0.{m:02}");
    }
    let mut s = m.to_string();
    while e > 2 {
        s.push('0');
        e = e.wrapping_sub(1);
    }
    s
}

const LOC_EQUATOR: u32 = 1 << 31;
const LOC_HOURS: u32 = 60 * 1000;
const LOC_DEGREES: u32 = 60 * LOC_HOURS;
const LOC_ALTITUDEBASE: f64 = 100_000.0;

fn loc_coord(v: u32, pos: &str, neg: &str) -> String {
    let (mut v, dir) = if v > LOC_EQUATOR {
        (v.wrapping_sub(LOC_EQUATOR), pos)
    } else {
        (LOC_EQUATOR.wrapping_sub(v), neg)
    };
    let h = v / LOC_DEGREES;
    v %= LOC_DEGREES;
    let m = v / LOC_HOURS;
    v %= LOC_HOURS;
    format!("{h:02} {m:02} {:.3} {dir} ", f64::from(v) / 1000.0)
}

/// `strings.Join(sx, " ")` of `splitN(s, n)`.
fn split_n_join(s: &str, n: usize) -> String {
    let b = s.as_bytes();
    if b.len() < n {
        return s.to_string();
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    let (mut p, mut i) = (0usize, n);
    loop {
        if i <= b.len() {
            parts.push(b.get(p..i).unwrap_or_default());
        } else {
            parts.push(b.get(p..).unwrap_or_default());
            break;
        }
        p = add(p, n);
        i = add(i, n);
    }
    String::from_utf8_lossy(&parts.join(&b' ')).into_owned()
}

fn apl_str(p: &AplPrefix) -> String {
    let mut s = String::new();
    if p.negation {
        s.push('!');
    }
    match p.ip.len() {
        4 => s.push('1'),
        16 => s.push('2'),
        _ => {}
    }
    s.push(':');
    match p.ip.len() {
        4 => s.push_str(&go_ip_string(&p.ip)),
        16 => {
            if to4(&p.ip).is_some() {
                s.push_str("::ffff:");
            }
            s.push_str(&go_ip_string(&p.ip));
        }
        _ => {}
    }
    s.push('/');
    s.push_str(&p.prefix.to_string());
    s
}

/// `SVCBKey.String`.
fn svcb_key_string(k: u16) -> String {
    match k {
        0 => "mandatory".to_string(),
        1 => "alpn".to_string(),
        2 => "no-default-alpn".to_string(),
        3 => "port".to_string(),
        4 => "ipv4hint".to_string(),
        5 => "ech".to_string(),
        6 => "ipv6hint".to_string(),
        7 => "dohpath".to_string(),
        8 => "ohttp".to_string(),
        65535 => String::new(),
        k => format!("key{k}"),
    }
}

/// `svcbParamToStr`.
fn svcb_param_to_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &e in s {
        if (b' '..=b'~').contains(&e) {
            if matches!(e, b'"' | b';' | b' ' | b'\\') {
                out.push(b'\\');
            }
            out.push(e);
        } else {
            out.extend_from_slice(&escape_byte(e));
        }
    }
    out
}

/// A value's `String()`.
fn svcb_value_string(kv: &SvcbKv) -> Vec<u8> {
    match kv {
        SvcbKv::Mandatory(codes) => codes
            .iter()
            .map(|c| svcb_key_string(*c))
            .collect::<Vec<_>>()
            .join(",")
            .into_bytes(),
        SvcbKv::Alpn(alpn) => {
            let mut out = Vec::new();
            for (i, a) in alpn.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                for &e in a {
                    if !(b' '..=b'~').contains(&e) {
                        out.extend_from_slice(&escape_byte(e));
                        continue;
                    }
                    match e {
                        b'"' | b';' | b' ' => {
                            out.push(b'\\');
                            out.push(e);
                        }
                        b',' => out.extend_from_slice(b"\\\\\\044"),
                        b'\\' => out.extend_from_slice(b"\\\\\\092"),
                        _ => out.push(e),
                    }
                }
            }
            out
        }
        SvcbKv::NoDefaultAlpn | SvcbKv::Ohttp => Vec::new(),
        SvcbKv::Port(p) => p.to_string().into_bytes(),
        SvcbKv::Ipv4Hint(h) => h
            .iter()
            .map(|a| go_ip_string(a))
            .collect::<Vec<_>>()
            .join(",")
            .into_bytes(),
        SvcbKv::Ech(b) => gocompat::base64::std_encode(b).into_bytes(),
        SvcbKv::Ipv6Hint(h) => {
            if h.iter().any(|a| to4(a).is_some()) {
                return b"<nil>".to_vec();
            }
            h.iter()
                .map(|a| go_ip_string(a))
                .collect::<Vec<_>>()
                .join(",")
                .into_bytes()
        }
        SvcbKv::DohPath(b) | SvcbKv::Local { data: b, .. } => svcb_param_to_str(b),
    }
}

/// Typed field access for the String functions.
struct F<'a>(&'a [Val]);

impl F<'_> {
    fn n(&self, i: usize) -> u64 {
        match self.0.get(i) {
            Some(Val::N(n)) => *n,
            _ => 0,
        }
    }

    fn s(&self, i: usize) -> &str {
        match self.0.get(i) {
            Some(Val::S(s)) => s,
            _ => "",
        }
    }

    fn b(&self, i: usize) -> &[u8] {
        match self.0.get(i) {
            Some(Val::B(b) | Val::Ip(b)) => b,
            _ => &[],
        }
    }

    fn l(&self, i: usize) -> &[String] {
        match self.0.get(i) {
            Some(Val::L(l)) => l,
            _ => &[],
        }
    }

    fn t(&self, i: usize) -> &[u16] {
        match self.0.get(i) {
            Some(Val::T(t)) => t,
            _ => &[],
        }
    }

    fn name(&self, i: usize) -> Vec<u8> {
        sprint_name(self.s(i))
    }

    fn types(&self, i: usize) -> String {
        self.t(i)
            .iter()
            .map(|t| format!(" {}", type_string(*t)))
            .collect()
    }
}

fn u8_of(n: u64) -> u8 {
    u8::try_from(n).unwrap_or(0)
}

fn u16_of(n: u64) -> u16 {
    u16::try_from(n).unwrap_or(0)
}

impl Rr {
    /// Go's `String()`: the exact bytes (the dedup key).
    pub fn string_bytes(&self) -> Vec<u8> {
        let (hdr, spec, fields) = match self {
            Rr::Unknown { hdr, rdata } => {
                let mut s = sprint_name(&hdr.name);
                s.extend_from_slice(
                    format!(
                        "\t{}\tCLASS{}\tTYPE{}\t\\# {} {rdata}",
                        hdr.ttl,
                        hdr.class,
                        hdr.rrtype,
                        rdata.len() / 2
                    )
                    .as_bytes(),
                );
                return s;
            }
            Rr::Typed {
                hdr, spec, fields, ..
            } => (hdr, spec, fields),
        };
        let f = F(fields);
        let mut s = hdr_string(hdr);
        let sp = |s: &mut Vec<u8>| s.push(b' ');
        match spec.code {
            255 | 128 => {}
            10 => {
                let mut o = vec![b';'];
                o.append(&mut s);
                o.extend_from_slice(f.b(0));
                return o;
            }
            2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 23 | 39 => s.extend(f.name(0)),
            13 | 20 => s.extend(sprint_txt(&[f.s(0), f.s(1)])),
            100 => s.extend(sprint_txt(&[f.s(0)])),
            14 | 17 | 58 => {
                s.extend(f.name(0));
                sp(&mut s);
                s.extend(f.name(1));
            }
            15 | 18 | 21 | 36 | 107 => {
                s.extend(format!("{} ", f.n(0)).bytes());
                s.extend(f.name(1));
            }
            19 => s.extend_from_slice(f.s(0).as_bytes()),
            6 => {
                s.extend(f.name(0));
                sp(&mut s);
                s.extend(f.name(1));
                s.extend(
                    format!(" {} {} {} {} {}", f.n(2), f.n(3), f.n(4), f.n(5), f.n(6)).bytes(),
                );
            }
            16 | 99 | 258 | 261 | 56 => s.extend(sprint_txt(f.l(0))),
            33 => {
                s.extend(format!("{} {} {} ", f.n(0), f.n(1), f.n(2)).bytes());
                s.extend(f.name(3));
            }
            35 => s.extend(
                format!(
                    "{} {} \"{}\" \"{}\" \"{}\" {}",
                    f.n(0),
                    f.n(1),
                    f.s(2),
                    f.s(3),
                    f.s(4),
                    f.s(5)
                )
                .bytes(),
            ),
            37 => {
                let ct = match cert_type_to_string(u16_of(f.n(0))) {
                    Some(x) => x.to_string(),
                    None => f.n(0).to_string(),
                };
                let alg = match algorithm_to_string(u8_of(f.n(2))) {
                    Some(x) => x.to_string(),
                    None => f.n(2).to_string(),
                };
                s.extend(format!("{ct} {} {alg} {}", f.n(1), f.s(3)).bytes());
            }
            1 => {
                if !f.b(0).is_empty() {
                    s.extend(go_ip_string(f.b(0)).bytes());
                }
            }
            28 => {
                let a = f.b(0);
                if !a.is_empty() {
                    if to4(a).is_some() {
                        s.extend_from_slice(b"::ffff:");
                    }
                    s.extend(go_ip_string(a).bytes());
                }
            }
            26 => {
                s.extend(format!("{} ", f.n(0)).bytes());
                s.extend(f.name(1));
                sp(&mut s);
                s.extend(f.name(2));
            }
            27 => s.extend(format!("{} {} {}", f.s(0), f.s(1), f.s(2)).bytes()),
            29 => {
                let lat = u32::try_from(f.n(4)).unwrap_or(0);
                let lon = u32::try_from(f.n(5)).unwrap_or(0);
                let alt_raw = u32::try_from(f.n(6)).unwrap_or(0);
                s.extend(loc_coord(lat, "N", "S").bytes());
                s.extend(loc_coord(lon, "E", "W").bytes());
                let alt = f64::from(alt_raw) / 100.0 - LOC_ALTITUDEBASE;
                if alt_raw % 100 != 0 {
                    s.extend(format!("{alt:.2}m ").bytes());
                } else {
                    s.extend(format!("{alt:.0}m ").bytes());
                }
                s.extend(
                    format!(
                        "{}m {}m {}m",
                        cm_to_m(u8_of(f.n(1))),
                        cm_to_m(u8_of(f.n(2))),
                        cm_to_m(u8_of(f.n(3)))
                    )
                    .bytes(),
                );
            }
            24 | 46 => {
                s.extend(
                    format!(
                        "{} {} {} {} {} {} {} ",
                        type_string(u16_of(f.n(0))),
                        f.n(1),
                        f.n(2),
                        f.n(3),
                        time_string(f.n(4)),
                        time_string(f.n(5)),
                        f.n(6)
                    )
                    .bytes(),
                );
                s.extend(f.name(7));
                sp(&mut s);
                s.extend_from_slice(f.s(8).as_bytes());
            }
            30 | 47 => {
                s.extend(f.name(0));
                s.extend(f.types(1).bytes());
            }
            43 | 59 | 32768 | 32769 => s.extend(
                format!(
                    "{} {} {} {}",
                    f.n(0),
                    f.n(1),
                    f.n(2),
                    f.s(3).to_ascii_uppercase()
                )
                .bytes(),
            ),
            44 => {
                s.extend(format!("{} {} {}", f.n(0), f.n(1), f.s(2).to_ascii_uppercase()).bytes())
            }
            25 | 48 | 57 | 60 => {
                s.extend(format!("{} {} {} {}", f.n(0), f.n(1), f.n(2), f.s(3)).bytes())
            }
            45 => {
                let gw = match f.n(1) {
                    1 | 2 => go_ip_string(f.b(3)),
                    3 => f.s(4).to_string(),
                    _ => ".".to_string(),
                };
                s.extend(format!("{} {} {} {gw} {}", f.n(0), f.n(1), f.n(2), f.s(5)).bytes());
            }
            260 => {
                let gt = f.n(1);
                let gw = match gt & 0x7f {
                    1 | 2 => go_ip_string(f.b(2)),
                    3 => f.s(3).to_string(),
                    _ => ".".to_string(),
                };
                let d = if gt & 0x80 != 0 { "1" } else { "0" };
                s.extend(format!("{} {d} {} {gw}", f.n(0), gt & 0x7f).bytes());
            }
            50 => {
                s.extend(
                    format!(
                        "{} {} {} {} {}",
                        f.n(0),
                        f.n(1),
                        f.n(2),
                        salt_string(f.s(4)),
                        f.s(6)
                    )
                    .bytes(),
                );
                s.extend(f.types(7).bytes());
            }
            51 => s.extend(
                format!("{} {} {} {}", f.n(0), f.n(1), f.n(2), salt_string(f.s(4))).bytes(),
            ),
            249 => {
                let mut o = vec![b';'];
                o.append(&mut s);
                o.extend(
                    format!(
                        " {} {} {} {} {} {} {} {} {}",
                        f.s(0),
                        time_string(f.n(1)),
                        time_string(f.n(2)),
                        f.n(3),
                        f.n(4),
                        f.n(5),
                        f.s(6),
                        f.n(7),
                        f.s(8)
                    )
                    .bytes(),
                );
                return o;
            }
            250 => {
                let mut o = b"\n;; TSIG PSEUDOSECTION:\n; ".to_vec();
                o.append(&mut s);
                o.extend(
                    format!(
                        " {} {} {} {} {} {} {} {} {}",
                        f.s(0),
                        time_string(f.n(1)),
                        f.n(2),
                        f.n(3),
                        f.s(4).to_ascii_uppercase(),
                        f.n(5),
                        f.n(6),
                        f.n(7),
                        f.s(8)
                    )
                    .bytes(),
                );
                return o;
            }
            256 => {
                s.extend(format!("{} {} ", f.n(0), f.n(1)).bytes());
                s.extend(sprint_txt_octet(f.b(2)));
            }
            257 => {
                s.extend(format!("{} {} ", f.n(0), f.s(1)).bytes());
                s.extend(sprint_txt_octet(f.b(2)));
            }
            49 | 61 => s.extend_from_slice(f.s(0).as_bytes()),
            52 => s.extend(format!("{} {} {} {}", f.n(0), f.n(1), f.n(2), f.s(3)).bytes()),
            53 => s.extend(
                format!(
                    "{} {} {} {}",
                    f.n(0),
                    f.n(1),
                    f.n(2),
                    split_n_join(f.s(3), 1024)
                )
                .bytes(),
            ),
            55 => {
                s.extend(format!("{} {} {}", f.n(1), f.s(3), f.s(4)).bytes());
                for d in f.l(5) {
                    sp(&mut s);
                    s.extend(sprint_name(d));
                }
            }
            104 => {
                let node = format!("{:016x}", f.n(1));
                s.extend(format!("{} {}", f.n(0), colon4(&node)).bytes());
            }
            105 => {
                s.extend(f.n(0).to_string().bytes());
                if !f.b(1).is_empty() {
                    s.extend(format!(" {}", go_ip_string(f.b(1))).bytes());
                }
            }
            106 => {
                let node = format!("{:016X}", f.n(1));
                s.extend(format!("{} {}", f.n(0), colon4(&node)).bytes());
            }
            108 => s.extend(eui(format!("{:012x}", f.n(0))).bytes()),
            109 => s.extend(eui(format!("{:016x}", f.n(0))).bytes()),
            101 | 102 => s.extend(f.n(0).to_string().bytes()),
            31 | 32 => s.extend(f.s(0).to_ascii_uppercase().bytes()),
            62 => {
                s.extend(format!("{} {}", f.n(0), f.n(1)).bytes());
                s.extend(f.types(2).bytes());
            }
            63 => s.extend(format!("{} {} {} {}", f.n(0), f.n(1), f.n(2), f.s(3)).bytes()),
            42 => {
                if let Some(Val::Ap(ps)) = fields.first() {
                    let parts: Vec<String> = ps.iter().map(apl_str).collect();
                    s.extend(parts.join(" ").bytes());
                }
            }
            64 | 65 => {
                s.extend(format!("{} ", f.n(0)).bytes());
                s.extend(f.name(1));
                if let Some(Val::P(kvs)) = fields.get(2) {
                    for kv in kvs {
                        s.extend(format!(" {}=\"", svcb_key_string(kv.key())).bytes());
                        s.extend(svcb_value_string(kv));
                        s.push(b'"');
                    }
                }
            }
            41 => {
                let options: &[EdnsOpt] = match fields.first() {
                    Some(Val::O(o)) => o,
                    _ => &[],
                };
                return Opt { hdr, options }.string_bytes();
            }
            // Every TypeToRR entry has an arm above.
            _ => {}
        }
        s
    }

    /// `String()` as text (lossy where Go's bytes aren't UTF-8).
    pub fn string(&self) -> String {
        String::from_utf8_lossy(&self.string_bytes()).into_owned()
    }
}

/// `saltToString`.
fn salt_string(s: &str) -> String {
    if s.is_empty() {
        "-".to_string()
    } else {
        s.to_ascii_uppercase()
    }
}

/// `xxxx:xxxx:xxxx:xxxx` of 16 hex digits.
fn colon4(node: &str) -> String {
    let b = node.as_bytes();
    let parts: Vec<&[u8]> = b.chunks(4).take(4).collect();
    String::from_utf8_lossy(&parts.join(&b':')).into_owned()
}

/// `euiToString`: dashes between byte pairs.
fn eui(hex: String) -> String {
    let parts: Vec<&[u8]> = hex.as_bytes().chunks(2).collect();
    String::from_utf8_lossy(&parts.join(&b'-')).into_owned()
}
