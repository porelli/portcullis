//! Extension value parsers: parser.go's SAN, key usage, basic
//! constraints, EKU, policies and name constraints parsers, with
//! `domainNameValid` (parser.go:1378), `isIA5String` (x509.go:1285),
//! `newOIDFromDER` (oid.go:33) and verify.go's `parseRFC2821Mailbox`.

use super::cbs::{self, Cbs};
use super::{ext_key_usage_from_oid, BitString, Oid};
use crate::strconv::quote_bytes;

/// The SAN values `parseSANExtension` collects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sans {
    pub(crate) dns: Vec<String>,
    pub(crate) email: Vec<String>,
    pub(crate) ip: Vec<Vec<u8>>,
    /// The URIs' raw text (Go keeps `*url.URL`s; only their count and
    /// acceptance matter here).
    pub(crate) uris: Vec<String>,
}

/// `isIA5String`: every rune ≤ 0x7f, which for bytes means ASCII.
pub(crate) fn is_ia5(s: &[u8]) -> Result<(), String> {
    if s.is_ascii() {
        Ok(())
    } else {
        Err(format!(
            "x509: {} cannot be encoded as an IA5String",
            quote_bytes(s)
        ))
    }
}

/// An ASCII byte string as a Rust string (callers checked IA5 first).
fn ascii(s: &[u8]) -> String {
    s.iter().map(|&b| char::from(b)).collect()
}

/// `domainNameValid` (parser.go:1378).
pub(crate) fn domain_name_valid(s: &[u8], constraint: bool) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.last() == Some(&b'.') {
        return false;
    }
    let s = if constraint && s.first() == Some(&b'.') {
        s.get(1..).unwrap_or_default()
    } else {
        s
    };
    let mut label_len = 0usize;
    for &c in s {
        if !(33..=126).contains(&c) {
            return false;
        }
        if c == b'.' {
            if label_len == 0 {
                return false;
            }
            label_len = 0;
        } else {
            label_len = label_len.saturating_add(1);
        }
    }
    label_len != 0
}

/// `parseRFC2821Mailbox` (verify.go:267): whether it parses.
pub(crate) fn rfc2821_mailbox_ok(input: &[u8]) -> bool {
    let mut inp = input;
    let Some(&first) = inp.first() else {
        return false;
    };
    let mut local: Vec<u8> = Vec::new();
    if first == b'"' {
        inp = inp.get(1..).unwrap_or_default();
        loop {
            let Some((&c, rest)) = inp.split_first() else {
                return false;
            };
            inp = rest;
            if c == b'"' {
                break;
            }
            if c == b'\\' {
                let Some((&n, rest)) = inp.split_first() else {
                    return false;
                };
                if n == 11 || n == 12 || (1..=9).contains(&n) || (14..=127).contains(&n) {
                    local.push(n);
                    inp = rest;
                } else {
                    return false;
                }
            } else if c == 11
                || c == 12
                || c == 32
                || c == 33
                || c == 127
                || (1..=8).contains(&c)
                || (14..=31).contains(&c)
                || (35..=91).contains(&c)
                || (93..=126).contains(&c)
            {
                local.push(c);
            } else {
                return false;
            }
        }
    } else {
        while let Some(&c) = inp.first() {
            if c == b'\\' {
                inp = inp.get(1..).unwrap_or_default();
                let Some(&n) = inp.first() else {
                    return false;
                };
                local.push(n);
                inp = inp.get(1..).unwrap_or_default();
            } else if c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&c) {
                local.push(c);
                inp = inp.get(1..).unwrap_or_default();
            } else {
                break;
            }
        }
        if local.is_empty() {
            return false;
        }
        if local.first() == Some(&b'.')
            || local.last() == Some(&b'.')
            || local.windows(2).any(|w| w == b"..")
        {
            return false;
        }
    }
    let Some((&at, rest)) = inp.split_first() else {
        return false;
    };
    if at != b'@' {
        return false;
    }
    domain_name_valid(rest, false) && !rest.contains(&b'@')
}

/// `net.IP(b).To4() != nil` for a 16-byte address.
fn is_v4_mapped(b: &[u8]) -> bool {
    b.len() == 16
        && b.get(..10).is_some_and(|z| z.iter().all(|&x| x == 0))
        && b.get(10) == Some(&0xff)
        && b.get(11) == Some(&0xff)
}

/// `forEachSAN` + `parseSANExtension` (parser.go:452-520).
pub(crate) fn parse_san(der: &[u8]) -> Result<Sans, String> {
    let mut der = Cbs(der);
    let Some(seq) = der.read_asn1(cbs::SEQUENCE) else {
        return Err("x509: invalid subject alternative names".into());
    };
    let mut seq = Cbs(seq);
    let mut out = Sans::default();
    while !seq.empty() {
        let Some((tag, data)) = seq.read_any_asn1() else {
            return Err("x509: invalid subject alternative name".into());
        };
        match tag ^ 0x80 {
            1 => {
                if is_ia5(data).is_err() {
                    return Err("x509: SAN rfc822Name is malformed".into());
                }
                out.email.push(ascii(data));
            }
            2 => {
                if is_ia5(data).is_err() {
                    return Err("x509: SAN dNSName is malformed".into());
                }
                out.dns.push(ascii(data));
            }
            6 => {
                if is_ia5(data).is_err() {
                    return Err("x509: SAN uniformResourceIdentifier is malformed".into());
                }
                let uri = crate::url::parse(data)
                    .map_err(|e| format!("x509: cannot parse URI {}: {e}", quote_bytes(data)))?;
                if !uri.host.is_empty() && !domain_name_valid(&uri.host, false) {
                    return Err(format!(
                        "x509: cannot parse URI {}: invalid domain",
                        quote_bytes(data)
                    ));
                }
                out.uris.push(ascii(data));
            }
            7 => match data.len() {
                16 => {
                    if is_v4_mapped(data) {
                        return Err("x509: SAN iPAddress contains IPv4-mapped IPv6 address".into());
                    }
                    out.ip.push(data.to_vec());
                }
                4 => out.ip.push(data.to_vec()),
                n => return Err(format!("x509: cannot parse IP address of length {n}")),
            },
            _ => {}
        }
    }
    Ok(out)
}

/// `parseKeyUsageExtension` (parser.go:410).
pub(crate) fn parse_key_usage(der: &[u8]) -> Result<i32, String> {
    let mut der = Cbs(der);
    let Some(bits) = der.read_bit_string() else {
        return Err("x509: invalid key usage".into());
    };
    Ok(key_usage_bits(&bits))
}

fn key_usage_bits(bits: &BitString) -> i32 {
    let mut usage = 0i32;
    for i in 0..9usize {
        if bits.at(i) != 0 {
            usage |= 1i32.checked_shl(u32::try_from(i).unwrap_or(0)).unwrap_or(0);
        }
    }
    usage
}

/// `parseBasicConstraintsExtension` (parser.go:425): (isCA, maxPathLen).
pub(crate) fn parse_basic_constraints(der: &[u8]) -> Result<(bool, i64), String> {
    const E: &str = "x509: invalid basic constraints";
    let mut der = Cbs(der);
    let Some(seq) = der.read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut der = Cbs(seq);
    let mut is_ca = false;
    if der.peek(cbs::BOOLEAN) {
        is_ca = der.read_boolean().ok_or_else(|| E.to_owned())?;
    }
    let mut max_path_len = -1i64;
    if der.peek(cbs::INTEGER) {
        let mpl = der.read_uint64().ok_or_else(|| E.to_owned())?;
        max_path_len = i64::try_from(mpl).map_err(|_| E.to_owned())?;
    }
    Ok((is_ca, max_path_len))
}

/// `parseExtKeyUsageExtension` (parser.go:539): known and unknown usages.
pub(crate) fn parse_ext_key_usage(der: &[u8]) -> Result<(Vec<i32>, Vec<Oid>), String> {
    const E: &str = "x509: invalid extended key usages";
    let mut der = Cbs(der);
    let Some(seq) = der.read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut der = Cbs(seq);
    let (mut known, mut unknown) = (Vec::new(), Vec::new());
    while !der.empty() {
        let oid = der.read_oid().ok_or_else(|| E.to_owned())?;
        match ext_key_usage_from_oid(&oid) {
            Some(e) => known.push(e),
            None => unknown.push(oid),
        }
    }
    Ok((known, unknown))
}

/// `newOIDFromDER` (oid.go:33).
fn oid_from_der_ok(der: &[u8]) -> bool {
    if der.last().is_none_or(|b| b & 0x80 != 0) {
        return false;
    }
    let mut start = 0usize;
    for (i, &v) in der.iter().enumerate() {
        if i == start && v == 0x80 {
            return false;
        }
        if v & 0x80 == 0 {
            start = i.saturating_add(1);
        }
    }
    true
}

/// `parseCertificatePoliciesExtension` (parser.go:556): the policies'
/// OID contents.
pub(crate) fn parse_policies(der: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const E: &str = "x509: invalid certificate policies";
    let mut der = Cbs(der);
    let Some(seq) = der.read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut der = Cbs(seq);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut seen: std::collections::BTreeSet<&[u8]> = std::collections::BTreeSet::new();
    while !der.empty() {
        let Some(cp) = der.read_asn1(cbs::SEQUENCE) else {
            return Err(E.into());
        };
        let Some(oid) = Cbs(cp).read_asn1(cbs::OBJECT_IDENTIFIER) else {
            return Err(E.into());
        };
        if !seen.insert(oid) {
            return Err(E.into());
        }
        if !oid_from_der_ok(oid) {
            return Err(E.into());
        }
        out.push(oid.to_vec());
    }
    Ok(out)
}

/// `isValidIPMask` (parser.go:583).
fn valid_ip_mask(mask: &[u8]) -> bool {
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero {
            if b != 0 {
                return false;
            }
            continue;
        }
        match b {
            0x00 | 0x80 | 0xc0 | 0xe0 | 0xf0 | 0xf8 | 0xfc | 0xfe => seen_zero = true,
            0xff => {}
            _ => return false,
        }
    }
    true
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `getValues` of `parseNameConstraintsExtension` (parser.go:638): whether
/// an unhandled name form was seen.
fn constraint_values(subtrees: &[u8]) -> Result<bool, String> {
    let mut subtrees = Cbs(subtrees);
    let mut unhandled = false;
    while !subtrees.empty() {
        let Some(seq) = subtrees.read_asn1(cbs::SEQUENCE) else {
            return Err("x509: invalid NameConstraints extension".into());
        };
        let Some((tag, value)) = Cbs(seq).read_any_asn1() else {
            return Err("x509: invalid NameConstraints extension".into());
        };
        match tag {
            0x82 => {
                is_ia5(value).map_err(|e| format!("x509: invalid constraint value: {e}"))?;
                if !domain_name_valid(value, true) {
                    return Err(format!(
                        "x509: failed to parse dnsName constraint {}",
                        quote_bytes(value)
                    ));
                }
            }
            0x87 => {
                let (ip, mask) = match value.len() {
                    8 => value.split_at(4),
                    32 => value.split_at(16),
                    l => return Err(format!("x509: IP constraint contained value of length {l}")),
                };
                if !valid_ip_mask(mask) {
                    return Err(format!(
                        "x509: IP constraint contained invalid mask {}",
                        hex(mask)
                    ));
                }
                if is_v4_mapped(ip) {
                    return Err("x509: IP constraint contained IPv4-mapped IPv6 address".into());
                }
            }
            0x81 => {
                is_ia5(value).map_err(|e| format!("x509: invalid constraint value: {e}"))?;
                let ok = if value.contains(&b'@') {
                    rfc2821_mailbox_ok(value)
                } else {
                    domain_name_valid(value, true)
                };
                if !ok {
                    return Err(format!(
                        "x509: failed to parse rfc822Name constraint {}",
                        quote_bytes(value)
                    ));
                }
            }
            0x86 => {
                is_ia5(value).map_err(|e| format!("x509: invalid constraint value: {e}"))?;
                if crate::net::parse_ip(&ascii(value)).is_some() {
                    return Err(format!(
                        "x509: failed to parse URI constraint {}: cannot be IP address",
                        quote_bytes(value)
                    ));
                }
                if !domain_name_valid(value, true) {
                    return Err(format!(
                        "x509: failed to parse URI constraint {}",
                        quote_bytes(value)
                    ));
                }
            }
            _ => unhandled = true,
        }
    }
    Ok(unhandled)
}

/// `parseNameConstraintsExtension` (parser.go:606): whether the extension
/// counts as unhandled.
pub(crate) fn parse_name_constraints(value: &[u8]) -> Result<bool, String> {
    const E: &str = "x509: invalid NameConstraints extension";
    let mut outer = Cbs(value);
    let Some(top) = outer.read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    if !outer.empty() {
        return Err(E.into());
    }
    let mut top = Cbs(top);
    let permitted = top
        .read_optional(cbs::context_constructed(0))
        .ok_or_else(|| E.to_owned())?;
    let excluded = top
        .read_optional(cbs::context_constructed(1))
        .ok_or_else(|| E.to_owned())?;
    if !top.empty() {
        return Err(E.into());
    }
    let p = permitted.unwrap_or_default();
    let x = excluded.unwrap_or_default();
    if (permitted.is_none() && excluded.is_none()) || (p.is_empty() && x.is_empty()) {
        return Err("x509: empty name constraints extension".into());
    }
    let u1 = constraint_values(p)?;
    let u2 = constraint_values(x)?;
    Ok(u1 || u2)
}
