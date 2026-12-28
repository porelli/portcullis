//! internal/canon: canonical tool arguments (RFC 8785 JCS, gowebpki/jcs
//! v1.0.2) after canon.go's strict check.
//!
//! [`arguments`] is the only way to a [`CanonArgs`]: a confirmation's
//! digest and preview ([`crate::confirm`]) and the forwarded body all
//! come from one canonical form, byte-equal to Go's (the Hub checks the
//! digest).
//!
//! JSON mode (PORTING "JSON call sites"): the check is an `encoding/json`
//! `Decoder` token walk with `UseNumber` ([`gocompat::json::Decoder`]);
//! the canonical form is jcs's own parser, ported here.

use std::collections::BTreeSet;

use gocompat::json::{DecodeError, DecodeOpts, Decoder, Token};
use gocompat::{strconv, strings, utf8};
use sha2::{Digest, Sha256};

const MAX_DEPTH: usize = 64;
const MAX_NUMBER_LEN: usize = 40;
const MAX_EXPONENT: i64 = 350;
/// 2^53 − 1.
const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;

/// canon.go's `ErrArguments`: the arguments can't be passed on unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonError;

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("arguments can't be passed on unchanged")
    }
}

impl std::error::Error for CanonError {}

/// Canonical arguments: made only by [`arguments`]. Shared, never
/// changed: a clone (the event's copy, the confirmation's) is the same
/// bytes, not another copy of a large call's arguments (Task 22 round 5).
#[derive(Clone, PartialEq, Eq)]
pub struct CanonArgs(std::sync::Arc<Vec<u8>>);

impl std::fmt::Debug for CanonArgs {
    // The arguments may carry what a person typed: never in Debug.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CanonArgs({} bytes)", self.0.len())
    }
}

impl CanonArgs {
    /// The canonical bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Lowercase hex of the canonical bytes' SHA-256.
    pub fn sha256_hex(&self) -> String {
        hex_lower(&Sha256::digest(self.0.as_slice()))
    }
}

/// `canon_args_single_source` (Review Focus 3): a [`CanonArgs`] comes
/// only from [`arguments`]. Each block below must fail to compile.
///
/// The field is private:
/// ```compile_fail,E0423
/// let _ = mcp_gate::canon::CanonArgs(b"{}".to_vec());
/// ```
/// No `Default`:
/// ```compile_fail,E0599
/// let _ = mcp_gate::canon::CanonArgs::default();
/// ```
/// No conversion from bytes:
/// ```compile_fail,E0277
/// let _: mcp_gate::canon::CanonArgs = b"{}".to_vec().into();
/// ```
/// No way to change the bytes:
/// ```compile_fail,E0616
/// let mut a = mcp_gate::canon::arguments(b"{}").unwrap();
/// a.0.push(b' ');
/// ```
/// The way in:
/// ```
/// let a = mcp_gate::canon::arguments(br#"{"b":1,"a":2}"#).unwrap();
/// assert_eq!(a.bytes(), br#"{"a":2,"b":1}"#);
/// ```
#[cfg(doctest)]
pub mod canon_args_single_source {}

pub(crate) fn hex_lower(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for &c in b {
        s.push(char::from(
            HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(c & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

/// `Arguments`: absent, empty or `null` arguments are `{}`; otherwise one
/// JSON object, valid UTF-8, without repeated keys, at most 64 deep, whose
/// numbers keep their exact value as float64s within ±(2^53 − 1); then
/// its JCS form, which must not hold U+2028 / U+2029.
pub fn arguments(raw: &[u8]) -> Result<CanonArgs, CanonError> {
    let t = strings::trim_space(raw);
    if t.is_empty() || t == b"null" {
        return Ok(CanonArgs(std::sync::Arc::new(b"{}".to_vec())));
    }
    if t.first() != Some(&b'{') || std::str::from_utf8(t).is_err() {
        return Err(CanonError);
    }
    check(t)?;
    let c = jcs::transform(t).map_err(|_| CanonError)?;
    let s = std::str::from_utf8(&c).map_err(|_| CanonError)?;
    if s.contains('\u{2028}') || s.contains('\u{2029}') {
        return Err(CanonError);
    }
    Ok(CanonArgs(std::sync::Arc::new(c)))
}

fn check(b: &[u8]) -> Result<(), CanonError> {
    let mut dec = Decoder::new(b, DecodeOpts::default());
    dec.use_number();
    value(&mut dec, 0)?;
    match dec.token() {
        Err(DecodeError::Eof) => Ok(()),
        _ => Err(CanonError),
    }
}

/// canon.go's `value`. Recursion is bounded by [`MAX_DEPTH`].
fn value(dec: &mut Decoder<'_>, depth: usize) -> Result<(), CanonError> {
    if depth > MAX_DEPTH {
        return Err(CanonError);
    }
    let next = depth.checked_add(1).ok_or(CanonError)?;
    match dec.token().map_err(|_| CanonError)? {
        Token::Delim('{') => {
            // A set, as Go's map: linear in the keys.
            let mut seen: BTreeSet<String> = BTreeSet::new();
            while dec.more() {
                let key = match dec.token() {
                    Ok(Token::String(k)) => k,
                    _ => return Err(CanonError),
                };
                if !seen.insert(key) {
                    return Err(CanonError);
                }
                value(dec, next)?;
            }
            close(dec)
        }
        Token::Delim('[') => {
            while dec.more() {
                value(dec, next)?;
            }
            close(dec)
        }
        Token::Delim(_) => Err(CanonError),
        Token::JsonNumber(n) => number(n.as_str()),
        _ => Ok(()),
    }
}

fn close(dec: &mut Decoder<'_>) -> Result<(), CanonError> {
    dec.token().map(|_| ()).map_err(|_| CanonError)
}

/// canon.go's `number`: short, a bounded exponent, a finite float64 within
/// the safe integers, and the same exact value as its JCS text.
fn number(s: &str) -> Result<(), CanonError> {
    if s.len() > MAX_NUMBER_LEN {
        return Err(CanonError);
    }
    if let Some(i) = s.find(['e', 'E']) {
        let rest = s
            .get(i.checked_add(1).ok_or(CanonError)?..)
            .ok_or(CanonError)?;
        let rest = rest.strip_prefix('+').unwrap_or(rest);
        let e = strconv::atoi(rest.as_bytes()).map_err(|_| CanonError)?;
        if !(-MAX_EXPONENT..=MAX_EXPONENT).contains(&e) {
            return Err(CanonError);
        }
    }
    let f: f64 = s.parse().map_err(|_| CanonError)?;
    if !f.is_finite() || f.abs() > MAX_SAFE_INT {
        return Err(CanonError);
    }
    let text = jcs::number_to_json(f).map_err(|_| CanonError)?;
    match (Decimal::parse(s), Decimal::parse(&text)) {
        (Some(a), Some(b)) if a == b => Ok(()),
        _ => Err(CanonError),
    }
}

/// An exact decimal (`big.Rat`'s value of a JSON number): zero, or a
/// sign, significant digits without leading or trailing zeros, and a
/// power of ten.
#[derive(Debug, PartialEq, Eq)]
enum Decimal {
    Zero,
    NonZero {
        neg: bool,
        digits: Vec<u8>,
        exp: i64,
    },
}

impl Decimal {
    fn parse(s: &str) -> Option<Decimal> {
        let (neg, s) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (mant, exp) = match s.find(['e', 'E']) {
            Some(i) => {
                let e = s.get(i.checked_add(1)?..)?;
                let e = e.strip_prefix('+').unwrap_or(e);
                (s.get(..i)?, e.parse::<i64>().ok()?)
            }
            None => (s, 0),
        };
        let (int, frac) = match mant.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mant, ""),
        };
        if int.is_empty() || !int.bytes().chain(frac.bytes()).all(|c| c.is_ascii_digit()) {
            return None;
        }
        let mut exp = exp.checked_sub(i64::try_from(frac.len()).ok()?)?;
        let all: Vec<u8> = int.bytes().chain(frac.bytes()).collect();
        let start = all.iter().position(|&c| c != b'0');
        let Some(start) = start else {
            return Some(Decimal::Zero);
        };
        let mut digits: Vec<u8> = all.get(start..)?.to_vec();
        while digits.last() == Some(&b'0') {
            digits.pop();
            exp = exp.checked_add(1)?;
        }
        Some(Decimal::NonZero { neg, digits, exp })
    }
}

/// gowebpki/jcs v1.0.2 (jcs.go, es6numfmt.go). Only reached after
/// [`check`] (so at most 65 levels deep; jcs's own limit is 10000).
mod jcs {
    use super::{strconv, utf8};

    const MAX_NESTING_DEPTH: usize = 10000;

    #[derive(Debug)]
    pub struct JcsError;

    enum Node {
        Scalar(Vec<u8>),
        Array(Vec<Node>),
        Object(Vec<(Vec<u8>, Vec<u16>, Node)>),
    }

    /// `NumberToJSON`: ES6 number formatting.
    pub fn number_to_json(f: f64) -> Result<String, JcsError> {
        if !f.is_finite() {
            return Err(JcsError);
        }
        if f == 0.0 {
            return Ok("0".to_string());
        }
        let (sign, f) = if f < 0.0 { ("-", -f) } else { ("", f) };
        let format = if (1e-6..1e21).contains(&f) {
            b'f'
        } else {
            b'e'
        };
        let mut s = strconv::format_float(f, format, -1, 64);
        if let Some(e) = s.find('e') {
            let at = e.checked_add(2).ok_or(JcsError)?;
            if s.as_bytes().get(at) == Some(&b'0') {
                s.remove(at);
            }
        }
        Ok(format!("{sign}{s}"))
    }

    struct Parser<'a> {
        data: &'a [u8],
        index: usize,
        depth: usize,
    }

    /// `Transform`.
    pub fn transform(data: &[u8]) -> Result<Vec<u8>, JcsError> {
        let mut p = Parser {
            data,
            index: 0,
            depth: 0,
        };
        p.scan()?;
        p.back();
        let root = p.parse_element()?;
        while let Some(&c) = p.data.get(p.index) {
            if !is_white_space(c) {
                return Err(JcsError);
            }
            p.index = p.index.saturating_add(1);
        }
        let mut out = Vec::with_capacity(data.len());
        write_node(&mut out, &root);
        Ok(out)
    }

    fn write_node(out: &mut Vec<u8>, n: &Node) {
        match n {
            Node::Array(elements) => {
                out.push(b'[');
                for (i, e) in elements.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_node(out, e);
                }
                out.push(b']');
            }
            Node::Object(members) => {
                out.push(b'{');
                for (i, (name, _, v)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    decorate_string(out, name);
                    out.push(b':');
                    write_node(out, v);
                }
                out.push(b'}');
            }
            Node::Scalar(text) => out.extend_from_slice(text),
        }
    }

    fn is_white_space(c: u8) -> bool {
        c == 0x20 || c == 0x0a || c == 0x0d || c == 0x09
    }

    /// `decorateString`: `\\ " \b \f \n \r \t` escaped, other controls as
    /// `\u00xx`, every other byte as it is.
    fn decorate_string(out: &mut Vec<u8>, raw: &[u8]) {
        out.push(b'"');
        for &c in raw {
            let esc = match c {
                b'\\' => Some(b'\\'),
                b'"' => Some(b'"'),
                0x08 => Some(b'b'),
                0x0c => Some(b'f'),
                b'\n' => Some(b'n'),
                b'\r' => Some(b'r'),
                b'\t' => Some(b't'),
                _ => None,
            };
            if let Some(e) = esc {
                out.push(b'\\');
                out.push(e);
            } else if c < 0x20 {
                out.extend_from_slice(format!("\\u{c:04x}").as_bytes());
            } else {
                out.push(c);
            }
        }
        out.push(b'"');
    }

    fn parse_literal(value: &[u8]) -> Result<Vec<u8>, JcsError> {
        if value == b"true" || value == b"false" || value == b"null" {
            return Ok(value.to_vec());
        }
        if !number_pattern(value) {
            return Err(JcsError);
        }
        let s = std::str::from_utf8(value).map_err(|_| JcsError)?;
        let f: f64 = s.parse().map_err(|_| JcsError)?;
        if !f.is_finite() {
            return Err(JcsError);
        }
        number_to_json(f).map(String::into_bytes)
    }

    /// `^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`.
    fn number_pattern(v: &[u8]) -> bool {
        let mut i = 0usize;
        let at = |i: usize| v.get(i).copied();
        let digits = |mut i: usize| {
            let start = i;
            while at(i).is_some_and(|c| c.is_ascii_digit()) {
                i = i.saturating_add(1);
            }
            (i, i > start)
        };
        if at(i) == Some(b'-') {
            i = 1;
        }
        match at(i) {
            Some(b'0') => i = i.saturating_add(1),
            Some(b'1'..=b'9') => i = digits(i).0,
            _ => return false,
        }
        if at(i) == Some(b'.') {
            let (j, ok) = digits(i.saturating_add(1));
            if !ok {
                return false;
            }
            i = j;
        }
        if matches!(at(i), Some(b'e' | b'E')) {
            i = i.saturating_add(1);
            if matches!(at(i), Some(b'+' | b'-')) {
                i = i.saturating_add(1);
            }
            let (j, ok) = digits(i);
            if !ok {
                return false;
            }
            i = j;
        }
        i == v.len()
    }

    impl Parser<'_> {
        fn back(&mut self) {
            self.index = self.index.saturating_sub(1);
        }

        fn next_char(&mut self) -> Result<u8, JcsError> {
            let c = *self.data.get(self.index).ok_or(JcsError)?;
            if c > 0x7f {
                return Err(JcsError);
            }
            self.index = self.index.saturating_add(1);
            Ok(c)
        }

        fn scan(&mut self) -> Result<u8, JcsError> {
            loop {
                let c = self.next_char()?;
                if !is_white_space(c) {
                    return Ok(c);
                }
            }
        }

        fn scan_for(&mut self, expected: u8) -> Result<(), JcsError> {
            if self.scan()? == expected {
                Ok(())
            } else {
                Err(JcsError)
            }
        }

        fn peek(&mut self) -> Result<u8, JcsError> {
            let c = self.scan()?;
            self.back();
            Ok(c)
        }

        fn get_u_escape(&mut self) -> Result<u32, JcsError> {
            let start = self.index;
            for _ in 0..4 {
                self.next_char()?;
            }
            let hex = self.data.get(start..self.index).ok_or(JcsError)?;
            let v = strconv::parse_uint(hex, 16, 64).map_err(|_| JcsError)?;
            u32::try_from(v).map_err(|_| JcsError)
        }

        fn parse_quoted_string(&mut self) -> Result<Vec<u8>, JcsError> {
            let mut raw = Vec::new();
            loop {
                let c = *self.data.get(self.index).ok_or(JcsError)?;
                self.index = self.index.saturating_add(1);
                if c == b'"' {
                    break;
                }
                if c < b' ' {
                    return Err(JcsError);
                } else if c == b'\\' {
                    let c = self.next_char()?;
                    match c {
                        b'u' => {
                            let first = self.get_u_escape()?;
                            let r = if (0xD800..=0xDFFF).contains(&first) {
                                if first > 0xDBFF {
                                    return Err(JcsError);
                                }
                                let backslash = self.next_char()?;
                                let u = self.next_char()?;
                                if backslash != b'\\' || u != b'u' {
                                    return Err(JcsError);
                                }
                                let low = self.get_u_escape()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JcsError);
                                }
                                let hi = first.checked_sub(0xD800).ok_or(JcsError)?;
                                let lo = low.checked_sub(0xDC00).ok_or(JcsError)?;
                                let cp = hi
                                    .checked_shl(10)
                                    .and_then(|h| h.checked_add(lo))
                                    .and_then(|v| v.checked_add(0x10000))
                                    .ok_or(JcsError)?;
                                char::from_u32(cp).ok_or(JcsError)?
                            } else {
                                // Go's WriteRune of a non-surrogate code
                                // unit below 0x10000: always a valid rune.
                                char::from_u32(first).ok_or(JcsError)?
                            };
                            let mut buf = [0u8; 4];
                            raw.extend_from_slice(r.encode_utf8(&mut buf).as_bytes());
                        }
                        b'/' => raw.push(b'/'),
                        b'\\' => raw.push(b'\\'),
                        b'"' => raw.push(b'"'),
                        b'b' => raw.push(0x08),
                        b'f' => raw.push(0x0c),
                        b'n' => raw.push(b'\n'),
                        b'r' => raw.push(b'\r'),
                        b't' => raw.push(b'\t'),
                        _ => return Err(JcsError),
                    }
                } else if c < 0x80 {
                    raw.push(c);
                } else {
                    self.back();
                    let rest = self.data.get(self.index..).ok_or(JcsError)?;
                    let (r, size) = utf8::decode_rune(rest);
                    if r == utf8::RUNE_ERROR && size <= 1 {
                        return Err(JcsError);
                    }
                    let end = self.index.checked_add(size).ok_or(JcsError)?;
                    raw.extend_from_slice(self.data.get(self.index..end).ok_or(JcsError)?);
                    self.index = end;
                }
            }
            Ok(raw)
        }

        fn parse_simple_type(&mut self) -> Result<Node, JcsError> {
            let mut token = Vec::new();
            self.back();
            while self.index < self.data.len() {
                let c = self.next_char()?;
                if c == b',' || c == b']' || c == b'}' || is_white_space(c) {
                    self.back();
                    break;
                }
                token.push(c);
            }
            if token.is_empty() {
                return Err(JcsError);
            }
            parse_literal(&token).map(Node::Scalar)
        }

        fn parse_element(&mut self) -> Result<Node, JcsError> {
            match self.scan()? {
                b'{' => self.parse_object(),
                b'"' => {
                    let s = self.parse_quoted_string()?;
                    let mut out = Vec::with_capacity(s.len().saturating_add(2));
                    decorate_string(&mut out, &s);
                    Ok(Node::Scalar(out))
                }
                b'[' => self.parse_array(),
                _ => self.parse_simple_type(),
            }
        }

        fn enter(&mut self) -> Result<(), JcsError> {
            self.depth = self.depth.saturating_add(1);
            if self.depth > MAX_NESTING_DEPTH {
                return Err(JcsError);
            }
            Ok(())
        }

        fn parse_array(&mut self) -> Result<Node, JcsError> {
            self.enter()?;
            let mut elements = Vec::new();
            let mut next = false;
            loop {
                if self.peek()? == b']' {
                    self.index = self.index.saturating_add(1);
                    break;
                }
                if next {
                    self.scan_for(b',')?;
                } else {
                    next = true;
                }
                elements.push(self.parse_element()?);
            }
            self.depth = self.depth.saturating_sub(1);
            Ok(Node::Array(elements))
        }

        fn parse_object(&mut self) -> Result<Node, JcsError> {
            self.enter()?;
            let mut members: Vec<(Vec<u8>, Vec<u16>, Node)> = Vec::new();
            let mut next = false;
            loop {
                if self.peek()? == b'}' {
                    self.index = self.index.saturating_add(1);
                    break;
                }
                if next {
                    self.scan_for(b',')?;
                }
                next = true;
                self.scan_for(b'"')?;
                let name = self.parse_quoted_string()?;
                // utf16.Encode([]rune(name)): name is valid UTF-8 here
                // (checked byte by byte above).
                let key: Vec<u16> = String::from_utf8_lossy(&name).encode_utf16().collect();
                self.scan_for(b':')?;
                let v = self.parse_element()?;
                members.push((name, key, v));
            }
            members.sort_by(|a, b| a.1.cmp(&b.1));
            if members.windows(2).any(|w| match w {
                [a, b] => a.1 == b.1,
                _ => false,
            }) {
                return Err(JcsError);
            }
            self.depth = self.depth.saturating_sub(1);
            Ok(Node::Object(members))
        }
    }
}
