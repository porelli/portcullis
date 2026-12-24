//! Content negotiation as promhttp does it at client_golang v1.25.0 /
//! common v0.74.0:
//!
//! - [`negotiate`]: `expfmt.NegotiateAccept(h, DefaultAcceptedFormats()...)`
//!   (encode.go) over munnerz/goautoneg's `ParseAccept` (its `sort.Sort`
//!   with a Less that is no strict weak order: Go's own pdqsort, and
//!   `strconv.ParseFloat(q, 32)` with Go's grammar: hex floats,
//!   underscores, inf / nan spellings);
//! - [`Format`]'s `FormatType` and `ToEscapingScheme` (expfmt.go);
//! - [`content_encoding`]: client_golang's vendored gddo
//!   `httputil.NegotiateContentEncoding` and `header.ParseAccept`.
//!
//! Header values are Go strings: bytes, not necessarily UTF-8.

use std::collections::BTreeMap;

use super::sort;

/// expfmt's formats (expfmt.go).
pub const FMT_TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";
pub const FMT_TEXT_1_0_0: &str = "text/plain; version=1.0.0; charset=utf-8";
pub const FMT_PROTO_DELIM: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";
pub const FMT_PROTO_TEXT: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=text";
pub const FMT_PROTO_COMPACT: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=compact-text";

/// `defaultAcceptedFormats` (encode.go), in preference order.
const ACCEPTED: [&str; 5] = [
    FMT_PROTO_DELIM,
    FMT_PROTO_TEXT,
    FMT_PROTO_COMPACT,
    FMT_TEXT,
    FMT_TEXT_1_0_0,
];

/// `model.EscapingScheme`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escaping {
    /// `NoEscaping` ("allow-utf-8").
    None,
    /// `UnderscoreEscaping` ("underscores"), `model.NameEscapingScheme`.
    Underscores,
    /// `DotsEscaping` ("dots").
    Dots,
    /// `ValueEncodingEscaping` ("values").
    Values,
}

impl Escaping {
    fn from_value(v: &[u8]) -> Option<Escaping> {
        match v {
            b"allow-utf-8" => Some(Escaping::None),
            b"underscores" => Some(Escaping::Underscores),
            b"dots" => Some(Escaping::Dots),
            b"values" => Some(Escaping::Values),
            _ => None,
        }
    }
}

/// expfmt `FormatType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatType {
    Unknown,
    ProtoCompact,
    ProtoDelim,
    ProtoText,
    TextPlain,
    OpenMetrics,
}

/// Go `strings.TrimSpace` (ASCII whitespace; enough for these strings,
/// which are expfmt's own formats plus an escaping term).
fn trim_space(s: &str) -> &str {
    gocompat::strings::trim_space_str(s)
}

/// `Format.FormatType()` (expfmt.go).
pub fn format_type(f: &str) -> FormatType {
    let toks: Vec<&str> = f.split(';').collect();
    let mut params: BTreeMap<&str, &str> = BTreeMap::new();
    for t in toks.iter().skip(1) {
        let args: Vec<&str> = t.split('=').collect();
        if let [k, v] = args.as_slice() {
            params.insert(trim_space(k), trim_space(v));
        }
    }
    let p = |k: &str| params.get(k).copied().unwrap_or("");
    match trim_space(toks.first().copied().unwrap_or("")) {
        "application/vnd.google.protobuf" => {
            if p("proto") != "io.prometheus.client.MetricFamily" {
                return FormatType::Unknown;
            }
            match p("encoding") {
                "delimited" => FormatType::ProtoDelim,
                "text" => FormatType::ProtoText,
                "compact-text" => FormatType::ProtoCompact,
                _ => FormatType::Unknown,
            }
        }
        "application/openmetrics-text" => {
            if p("charset") != "utf-8" {
                return FormatType::Unknown;
            }
            FormatType::OpenMetrics
        }
        "text/plain" => match params.get("version") {
            None => FormatType::TextPlain,
            Some(&"0.0.4") | Some(&"1.0.0") => FormatType::TextPlain,
            Some(_) => FormatType::Unknown,
        },
        _ => FormatType::Unknown,
    }
}

/// `Format.ToEscapingScheme()` (expfmt.go): the first `escaping=` term,
/// `NameEscapingScheme` when absent or unknown.
pub fn escaping(f: &str) -> Escaping {
    for p in f.split(';') {
        let toks: Vec<&str> = p.split('=').collect();
        if let [k, v] = toks.as_slice() {
            if trim_space(k) == "escaping" {
                return Escaping::from_value(trim_space(v).as_bytes())
                    .unwrap_or(Escaping::Underscores);
            }
        }
    }
    Escaping::Underscores
}

/// One goautoneg `Accept` clause.
#[derive(Debug, Clone)]
struct Accept {
    typ: Vec<u8>,
    sub: Vec<u8>,
    q: f64,
    params: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Accept {
    fn param(&self, k: &[u8]) -> &[u8] {
        self.params.get(k).map(Vec::as_slice).unwrap_or_default()
    }
}

/// goautoneg `nextSplitElement` (a one-byte separator).
fn next_split(s: &[u8], sep: u8) -> (&[u8], &[u8]) {
    match s.iter().position(|&c| c == sep) {
        Some(i) => (
            s.get(..i).unwrap_or_default(),
            s.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (s, &[]),
    }
}

/// `strings.TrimFunc(s, r == ' ')`.
fn trim_spaces(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| c != b' ').unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&c| c != b' ')
        .map_or(start, |e| e.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// goautoneg `ParseAccept` (sorted by its `acceptSlice.Less`).
fn parse_accept(header: &[u8]) -> Vec<Accept> {
    let mut out = Vec::new();
    let mut remaining = header;
    while !remaining.is_empty() {
        let (part, rest) = next_split(remaining, b',');
        remaining = rest;
        let part = trim_spaces(part);
        let mut a = Accept {
            typ: Vec::new(),
            sub: Vec::new(),
            q: 1.0,
            params: BTreeMap::new(),
        };
        let (sp, mut remaining_part) = next_split(part, b';');
        let (sp0, sp_remaining) = next_split(sp, b'/');
        a.typ = trim_spaces(sp0).to_vec();
        if sp_remaining.is_empty() {
            if a.typ == b"*" {
                a.sub = b"*".to_vec();
            } else {
                continue;
            }
        } else {
            let (sp1, sp_rem) = next_split(sp_remaining, b'/');
            if !sp_rem.is_empty() {
                continue;
            }
            a.sub = trim_spaces(sp1).to_vec();
        }
        while !remaining_part.is_empty() {
            let (sp, rest) = next_split(remaining_part, b';');
            remaining_part = rest;
            let (sp0, sp_rem) = next_split(sp, b'=');
            if sp_rem.is_empty() {
                continue;
            }
            let (sp1, sp_rem) = next_split(sp_rem, b'=');
            if !sp_rem.is_empty() {
                continue;
            }
            let token = trim_spaces(sp0);
            if token == b"q" {
                a.q = parse_float32(sp1);
            } else {
                a.params.insert(token.to_vec(), trim_spaces(sp1).to_vec());
            }
        }
        out.push(a);
    }
    sort::sort(&mut out, |ai, aj| {
        if ai.q > aj.q {
            return true;
        }
        if ai.typ != b"*" && aj.typ == b"*" {
            return true;
        }
        ai.sub != b"*" && aj.sub == b"*"
    });
    out
}

/// expfmt `matchFormat(ac, f)`.
fn match_format(ac: &Accept, f: &str) -> bool {
    let Some(target) = parse_accept(f.as_bytes()).into_iter().next() else {
        return false;
    };
    if ac.typ != b"*" && ac.typ != target.typ {
        return false;
    }
    if ac.sub != b"*" && ac.sub != target.sub {
        return false;
    }
    let mut ac_version = ac.param(b"version");
    if ac_version.is_empty() && ac.typ == b"application" && ac.sub == b"openmetrics-text" {
        ac_version = b"0.0.1";
    }
    if ac_version.is_empty() && ac.typ == b"text" && ac.sub == b"plain" {
        ac_version = b"0.0.4";
    }
    for (k, v) in &target.params {
        if k == b"charset" {
            continue;
        }
        let ac_val = if k == b"version" {
            ac_version
        } else {
            ac.param(k)
        };
        if ac_val != v.as_slice() {
            return false;
        }
    }
    true
}

/// expfmt `escapingFor(ac, f)` (no OpenMetrics 2.0 among the accepted).
fn escaping_for(ac: &Accept) -> String {
    let p = ac.param(b"escaping");
    match Escaping::from_value(p) {
        Some(_) => format!("; escaping={}", String::from_utf8_lossy(p)),
        None => "; escaping=underscores".to_string(),
    }
}

/// `expfmt.NegotiateAccept(h, DefaultAcceptedFormats()...)` for the
/// request's `Header.Get("Accept")`: the Content-Type promhttp sets.
pub fn negotiate(accept: &[u8]) -> String {
    for ac in parse_accept(accept) {
        for f in ACCEPTED {
            if match_format(&ac, f) {
                return format!("{f}{}", escaping_for(&ac));
            }
        }
    }
    format!("{FMT_TEXT}; escaping=underscores")
}

/// gddo `header.ParseAccept`'s octet classes.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_token(c: u8) -> bool {
    c < 128 && c > 31 && c != 127 && !b" \t\"(),/:;<=>?@[]\\{}".contains(&c)
}

fn skip_space(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    s.get(i..).unwrap_or_default()
}

/// gddo `expectQuality` (Go int arithmetic wraps; d can reach 0).
fn expect_quality(s: &[u8]) -> (f64, &[u8]) {
    let q = match s.first() {
        None => return (-1.0, &[]),
        Some(b'0') => 0.0,
        Some(b'1') => 1.0,
        Some(_) => return (-1.0, &[]),
    };
    let s = s.get(1..).unwrap_or_default();
    let Some(s) = s.strip_prefix(b".") else {
        return (q, s);
    };
    let mut n: i64 = 0;
    let mut d: i64 = 1;
    let mut i = 0;
    while let Some(&b) = s.get(i) {
        if !b.is_ascii_digit() {
            break;
        }
        n = n
            .wrapping_mul(10)
            .wrapping_add(i64::from(b.wrapping_sub(b'0')));
        d = d.wrapping_mul(10);
        i = i.saturating_add(1);
    }
    (
        q + i64_to_f64(n) / i64_to_f64(d),
        s.get(i..).unwrap_or_default(),
    )
}

/// Go `float64(int)`.
#[allow(clippy::as_conversions)]
pub(crate) fn i64_to_f64(v: i64) -> f64 {
    v as f64
}

/// gddo `header.ParseAccept(h, "Accept-Encoding")` over every value.
fn parse_accept_encoding(values: &[Vec<u8>]) -> Vec<(Vec<u8>, f64)> {
    let mut specs = Vec::new();
    'lines: for v in values {
        let mut s = v.as_slice();
        loop {
            let i = s
                .iter()
                .position(|&c| !is_token(c) && c != b'/')
                .unwrap_or(s.len());
            let value = s.get(..i).unwrap_or_default().to_vec();
            s = s.get(i..).unwrap_or_default();
            if value.is_empty() {
                continue 'lines;
            }
            let mut q = 1.0;
            s = skip_space(s);
            if let Some(rest) = s.strip_prefix(b";") {
                s = skip_space(rest);
                let Some(rest) = s.strip_prefix(b"q=") else {
                    continue 'lines;
                };
                let (qq, rest) = expect_quality(rest);
                q = qq;
                s = rest;
                if q < 0.0 {
                    continue 'lines;
                }
            }
            specs.push((value, q));
            s = skip_space(s);
            let Some(rest) = s.strip_prefix(b",") else {
                continue 'lines;
            };
            s = skip_space(rest);
        }
    }
    specs
}

/// gddo `NegotiateContentEncoding(r, offers)`: "" when the best is q=0
/// (promhttp then falls back to identity).
pub fn content_encoding(values: &[Vec<u8>], offers: &[&'static str]) -> &'static str {
    let mut best = "identity";
    let mut best_q = -1.0;
    let specs = parse_accept_encoding(values);
    for &offer in offers {
        for (v, q) in &specs {
            if *q > best_q && (v.as_slice() == b"*" || v.as_slice() == offer.as_bytes()) {
                best_q = *q;
                best = offer;
            }
        }
    }
    if best_q == 0.0 {
        return "";
    }
    best
}

/// `strconv.ParseFloat(s, 32)` as goautoneg uses it (`a.Q, _ = …`): the
/// float32 value widened; a syntax error gives 0, an overflow ±Inf.
pub fn parse_float32(s: &[u8]) -> f64 {
    if let Some((v, n)) = special(s) {
        return if n == s.len() { v } else { 0.0 };
    }
    let Some(r) = read_float(s) else {
        return 0.0;
    };
    if r.n != s.len() {
        return 0.0;
    }
    if r.hex {
        return atof_hex32(r.mantissa, r.exp, r.neg, r.trunc);
    }
    // Decimal: Go's result is the correctly rounded float32, as Rust's.
    let text: String = s
        .iter()
        .filter(|&&c| c != b'_')
        .map(|&c| char::from(c))
        .collect();
    text.parse::<f32>().map(f64::from).unwrap_or(0.0)
}

/// Go `special(s)`: inf / infinity (signed) and nan, case-insensitive.
fn special(s: &[u8]) -> Option<(f64, usize)> {
    let prefix_len = |s: &[u8], p: &[u8]| {
        s.iter()
            .zip(p)
            .take_while(|(c, p)| c.to_ascii_lowercase() == **p)
            .count()
    };
    let (sign, nsign, rest): (f64, usize, &[u8]) = match s.first()? {
        b'+' => (1.0, 1, s.get(1..)?),
        b'-' => (-1.0, 1, s.get(1..)?),
        b'i' | b'I' => (1.0, 0, s),
        b'n' | b'N' => {
            return (prefix_len(s, b"nan") == 3).then_some((f64::NAN, 3));
        }
        _ => return None,
    };
    let mut n = prefix_len(rest, b"infinity");
    if 3 < n && n < 8 {
        n = 3;
    }
    if n == 3 || n == 8 {
        return Some((sign * f64::INFINITY, nsign.saturating_add(n)));
    }
    None
}

struct ReadFloat {
    mantissa: u64,
    exp: i64,
    neg: bool,
    trunc: bool,
    hex: bool,
    n: usize,
}

/// Go `lower(c)`.
fn lower(c: u8) -> u8 {
    c | (b'x' - b'X')
}

/// Go `readFloat(s)` (internal/strconv/atof.go); None = !ok.
#[allow(clippy::arithmetic_side_effects)]
fn read_float(s: &[u8]) -> Option<ReadFloat> {
    let at = |i: usize| s.get(i).copied();
    let mut underscores = false;
    let mut i = 0usize;
    let mut neg = false;
    match at(i)? {
        b'+' => i += 1,
        b'-' => {
            i += 1;
            neg = true;
        }
        _ => {}
    }
    let mut base: u64 = 10;
    let mut max_mant_digits = 19;
    let mut exp_char = b'e';
    let mut hex = false;
    if i + 2 < s.len() && at(i) == Some(b'0') && at(i + 1).map(lower) == Some(b'x') {
        base = 16;
        max_mant_digits = 16;
        i += 2;
        exp_char = b'p';
        hex = true;
    }
    let (mut sawdot, mut sawdigits) = (false, false);
    let (mut nd, mut nd_mant, mut dp): (i64, i64, i64) = (0, 0, 0);
    let mut mantissa: u64 = 0;
    let mut trunc = false;
    while let Some(c) = at(i) {
        if c == b'_' {
            underscores = true;
        } else if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            dp = nd;
        } else if c.is_ascii_digit() {
            sawdigits = true;
            if c == b'0' && nd == 0 {
                dp -= 1;
                i += 1;
                continue;
            }
            nd += 1;
            if nd_mant < max_mant_digits {
                mantissa = mantissa
                    .wrapping_mul(base)
                    .wrapping_add(u64::from(c - b'0'));
                nd_mant += 1;
            } else if c != b'0' {
                trunc = true;
            }
        } else if base == 16 && (b'a'..=b'f').contains(&lower(c)) {
            sawdigits = true;
            nd += 1;
            if nd_mant < max_mant_digits {
                mantissa = mantissa
                    .wrapping_mul(16)
                    .wrapping_add(u64::from(lower(c) - b'a' + 10));
                nd_mant += 1;
            } else {
                trunc = true;
            }
        } else {
            break;
        }
        i += 1;
    }
    if !sawdigits {
        return None;
    }
    if !sawdot {
        dp = nd;
    }
    if base == 16 {
        dp *= 4;
        nd_mant *= 4;
    }
    if at(i).map(lower) == Some(exp_char) {
        i += 1;
        let c = at(i)?;
        let mut esign = 1;
        if c == b'+' {
            i += 1;
        } else if c == b'-' {
            i += 1;
            esign = -1;
        }
        if !at(i)?.is_ascii_digit() {
            return None;
        }
        let mut e: i64 = 0;
        while let Some(c) = at(i) {
            if c == b'_' {
                underscores = true;
            } else if c.is_ascii_digit() {
                if e < 10000 {
                    e = e * 10 + i64::from(c - b'0');
                }
            } else {
                break;
            }
            i += 1;
        }
        dp += e * esign;
    } else if base == 16 {
        return None;
    }
    let exp = if mantissa != 0 { dp - nd_mant } else { 0 };
    if underscores && !underscore_ok(s.get(..i).unwrap_or_default()) {
        return None;
    }
    Some(ReadFloat {
        mantissa,
        exp,
        neg,
        trunc,
        hex,
        n: i,
    })
}

/// Go `underscoreOK(s)` (internal/strconv/atoi.go).
fn underscore_ok(s: &[u8]) -> bool {
    let mut saw = b'^';
    let mut s = s;
    if let Some(&c) = s.first() {
        if c == b'-' || c == b'+' {
            s = s.get(1..).unwrap_or_default();
        }
    }
    let mut hex = false;
    let mut i = 0;
    if s.len() >= 2
        && s.first() == Some(&b'0')
        && s.get(1)
            .is_some_and(|&c| matches!(lower(c), b'b' | b'o' | b'x'))
    {
        i = 2;
        saw = b'0';
        hex = s.get(1).map(|&c| lower(c)) == Some(b'x');
    }
    while let Some(&c) = s.get(i) {
        i = i.saturating_add(1);
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&lower(c))) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// Go `atofHex(s, &float32info, mantissa, exp, neg, trunc)`: the value
/// (±Inf on overflow, as Go returns it with its range error).
#[allow(clippy::arithmetic_side_effects)]
fn atof_hex32(mut mantissa: u64, exp: i64, neg: bool, trunc: bool) -> f64 {
    const MANTBITS: u32 = 23;
    const EXPBITS: u32 = 8;
    const BIAS: i64 = -127;
    let max_exp: i64 = (1i64 << EXPBITS) + BIAS - 2;
    let min_exp: i64 = BIAS + 1;
    let mut exp = exp + i64::from(MANTBITS);
    while mantissa != 0 && mantissa >> (MANTBITS + 2) == 0 {
        mantissa <<= 1;
        exp -= 1;
    }
    if trunc {
        mantissa |= 1;
    }
    while mantissa >> (1 + MANTBITS + 2) != 0 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }
    while mantissa > 1 && exp < min_exp - 2 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }
    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp += 2;
    if round == 3 {
        mantissa += 1;
        if mantissa == 1 << (1 + MANTBITS) {
            mantissa >>= 1;
            exp += 1;
        }
    }
    if mantissa >> MANTBITS == 0 {
        exp = BIAS;
    }
    if exp > max_exp {
        mantissa = 1 << MANTBITS;
        exp = max_exp + 1;
    }
    let mut bits = mantissa & ((1 << MANTBITS) - 1);
    let e = u64::try_from((exp - BIAS) & ((1 << EXPBITS) - 1)).unwrap_or(0);
    bits |= e << MANTBITS;
    if neg {
        bits |= 1 << MANTBITS << EXPBITS;
    }
    f64::from(f32::from_bits(u32::try_from(bits).unwrap_or(0)))
}

#[cfg(test)]
#[allow(clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn parse_float32_go_grammar() {
        for (s, want) in [
            ("0.5", 0.5),
            ("1", 1.0),
            ("0x1p-1", 0.5),
            ("0X1.8P-1", 0.75),
            ("0x_1p-2", 0.25),
            ("0x1_0p-5", 0.5),
            ("1_0", 10.0),
            ("1__0", 0.0),
            ("_1", 0.0),
            ("0x1p", 0.0),
            ("abc", 0.0),
            (" 0.5", 0.0),
            ("+inf", f64::INFINITY),
            ("-Infinity", f64::NEG_INFINITY),
            ("infin", 0.0),
            ("+nan", 0.0),
            ("1e40", f64::INFINITY),
            ("1e-50", 0.0),
            (".5", 0.5),
            ("5.", 5.0),
            ("", 0.0),
        ] {
            let got = parse_float32(s.as_bytes());
            assert!(got == want, "{s}: {got} want {want}");
        }
        assert!(parse_float32(b"nan").is_nan());
        assert!(parse_float32(b"NaN").is_nan());
    }
}
