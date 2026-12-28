//! The segmentio mode: go-sdk v1.9.1's `internal/json` (json.go) over
//! segmentio/encoding v0.5.4's `json` (parse.go, decode.go, json.go), as
//! every go-sdk decode runs it: [`unmarshal`] is internal/json's
//! `unmarshal` — `checkMaxDepth` over the whole input (the bytes after
//! the first value included), `Parse` of the first value into a
//! `RawMessage` (trailing bytes ignored), on a syntax error the
//! `Decoder`'s error instead (its 32 KiB read windows), then `Parse` of
//! that value into the target with `DontMatchCaseInsensitiveStructFields`
//! and, with `use_number`, `UseNumber`.
//!
//! segmentio never sets an error's `Offset` (always 0 in Go), so every
//! error here has [`NO_OFFSET`]: `DecodeError::offset` is `None`.
//!
//! Error texts are segmentio's: `json: <msg>: <up to 32 bytes of the input
//! at the error>`, type errors quote those bytes (`strconv.Quote`) and
//! accumulate the container types in `UnmarshalTypeError.Struct`. A text
//! holding invalid UTF-8 (the quoted input) is kept as Go writes it when
//! it encodes the string: each invalid byte U+FFFD.
//!
//! The parser is iterative; the typed decode recurses only through the
//! Go type's own nesting (`any` values are built iteratively).

use super::decode::{DecodeError, GoDecode, NO_OFFSET};
use super::value::{GoMap, Number, Slice, Value};
use super::wire::{add, plain_run, Quote, SegString, Stops};
use std::collections::BTreeMap;

/// go-sdk's `defaultMaxDepth` (internal/json/json.go:20).
pub const DEFAULT_MAX_DEPTH: usize = 1000;

fn at(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied()
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// `skipSpaces` from `i`.
fn skip_spaces(b: &[u8], i: usize) -> usize {
    let mut i = i;
    while at(b, i).is_some_and(is_space) {
        i = add(i, 1);
    }
    i
}

/// Go's conversion of a byte string to valid UTF-8 as `encoding/json`
/// writes it (each byte of an invalid sequence one U+FFFD).
pub(crate) fn go_lossy(b: &[u8]) -> String {
    let mut out = Vec::with_capacity(b.len());
    lossy_into(&mut out, b);
    // Valid by construction (valid runs and encoded runes only).
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// [`go_lossy`]'s bytes appended to `out`. A run std's `from_utf8` takes
/// as valid is copied whole: Go's `utf8.DecodeRune` and std accept the
/// same encodings (no surrogates, overlongs or runes past U+10FFFF), so
/// Go decodes that run to the same runes. At the first byte std refuses,
/// Go's rule decides (`decode_rune`: U+FFFD and one byte for any invalid
/// or cut-short sequence), and the scan goes on after it.
fn lossy_into(out: &mut Vec<u8>, b: &[u8]) {
    let mut rest = b;
    loop {
        match std::str::from_utf8(rest) {
            Ok(_) => {
                out.extend_from_slice(rest);
                return;
            }
            Err(e) => {
                let (ok, bad) = rest
                    .split_at_checked(e.valid_up_to())
                    .unwrap_or((rest, &[]));
                out.extend_from_slice(ok);
                if bad.is_empty() {
                    return;
                }
                let (r, w) = crate::utf8::decode_rune(bad);
                let mut tmp = [0u8; 4];
                out.extend_from_slice(r.encode_utf8(&mut tmp).as_bytes());
                rest = bad.get(w.max(1)..).unwrap_or_default();
            }
        }
    }
}

/// The original [`go_lossy`], one `decode_rune` per rune: the test oracle.
#[cfg(test)]
pub(crate) fn go_lossy_bytewise(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut rest = b;
    while !rest.is_empty() {
        let (r, w) = crate::utf8::decode_rune(rest);
        out.push(r);
        rest = rest.get(w.max(1)..).unwrap_or_default();
    }
    out
}

/// [`exceeds_depth`]'s runs outside a string end at a quote or a bracket.
struct DepthOutside;
impl Stops for DepthOutside {
    const EQ: &'static [u8] = b"\"{[]}";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// ... and inside one at a quote or a backslash.
struct DepthInside;
impl Stops for DepthInside {
    const EQ: &'static [u8] = b"\"\\";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// [`go_unquote`]'s plain runs end at a backslash.
struct Backslash;
impl Stops for Backslash {
    const EQ: &'static [u8] = b"\\";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// fmt's `%c` of a byte: the rune U+00XX.
fn pc(c: u8) -> String {
    char::from(c).to_string()
}

/// `prefix(b)` (codec.go:1035).
fn prefix(b: &[u8]) -> Vec<u8> {
    match b.get(..32) {
        Some(p) if b.len() >= 32 => {
            let mut v = p.to_vec();
            v.extend_from_slice(b"...");
            v
        }
        _ => b.to_vec(),
    }
}

/// `syntaxError(b, msg)`'s text (codec.go:1012), as bytes.
fn syntax_text(b: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut v = b"json: ".to_vec();
    v.extend_from_slice(msg);
    v.extend_from_slice(b": ");
    v.extend_from_slice(&prefix(b));
    v
}

fn syntax(buf: &[u8], i: usize, msg: &str) -> DecodeError {
    syntax_raw(buf, i, msg.as_bytes())
}

fn syntax_raw(buf: &[u8], i: usize, msg: &[u8]) -> DecodeError {
    DecodeError::Syntax {
        msg: go_lossy(&syntax_text(buf.get(i..).unwrap_or_default(), msg)),
        offset: NO_OFFSET,
    }
}

fn ueof(buf: &[u8], i: usize) -> DecodeError {
    syntax(buf, i, "unexpected end of JSON input")
}

/// An `UnmarshalTypeError` with no struct or field yet.
fn type_err(value: String, go_type: &str) -> DecodeError {
    DecodeError::Type {
        value,
        go_type: go_type.to_string(),
        offset: NO_OFFSET,
        struct_name: String::new(),
        field: String::new(),
    }
}

/// `unmarshalTypeError(b, t)`: `strconv.Quote(prefix(b))`.
fn quoted_type_err(b: &[u8], go_type: &str) -> DecodeError {
    type_err(crate::strconv::quote_bytes(&prefix(b)), go_type)
}

/// A container's wrapping of an inner `UnmarshalTypeError`
/// (`e.Struct = <typ> + e.Struct`, `e.Field = prependField(key, ...)`).
fn wrap(e: DecodeError, typ: &str, key: &str) -> DecodeError {
    match e {
        DecodeError::Type {
            value,
            go_type,
            offset,
            struct_name,
            field,
        } => DecodeError::Type {
            value,
            go_type,
            offset,
            struct_name: format!("{typ}{struct_name}"),
            field: if field.is_empty() {
                key.to_string()
            } else {
                format!("{key}.{field}")
            },
        },
        e => e,
    }
}

/// A parse failure: the error and where Go's remaining input `r` starts
/// (`buf.len()` = empty, which the `Decoder` reads as "needs more").
type PErr = (DecodeError, usize);

/// `parseNull` / `parseTrue` / `parseFalse` (parse.go:256-286).
fn parse_lit(buf: &[u8], i: usize, lit: &[u8]) -> Result<usize, PErr> {
    let b = buf.get(i..).unwrap_or_default();
    if b.starts_with(lit) {
        return Ok(add(i, lit.len()));
    }
    if b.len() < lit.len() {
        return Err((ueof(buf, i), buf.len()));
    }
    let msg = format!(
        "expected '{}' but found invalid token",
        String::from_utf8_lossy(lit)
    );
    Err((syntax(buf, i, &msg), i))
}

/// `parseNumber` (parse.go:288).
fn parse_number(buf: &[u8], i: usize) -> Result<usize, PErr> {
    let b = buf.get(i..).unwrap_or_default();
    let n = b.len();
    let end = buf.len();
    if n == 0 {
        return Err((ueof(buf, i), i));
    }
    let mut k = 0usize;
    if at(b, 0) == Some(b'-') {
        k = 1;
    }
    if k == n {
        return Err((syntax(buf, i, "missing number value after sign"), add(i, k)));
    }
    let c = at(b, k).unwrap_or(0);
    if !is_digit(c) {
        let msg = format!("expected digit but got '{}'", pc(c));
        return Err((syntax(buf, i, &msg), add(i, k)));
    }
    if c == b'0' {
        k = add(k, 1);
        match at(b, k) {
            Some(b'.' | b'e' | b'E') => {}
            _ => return Ok(add(i, k)),
        }
    }
    while at(b, k).is_some_and(is_digit) {
        k = add(k, 1);
    }
    if at(b, k) == Some(b'.') {
        k = add(k, 1);
        let start = k;
        while let Some(c) = at(b, k) {
            if !is_digit(c) {
                if k == start {
                    let msg = format!("expected digit but found '{}'", pc(c));
                    return Err((syntax(buf, i, &msg), add(i, k)));
                }
                break;
            }
            k = add(k, 1);
        }
        if k == start {
            return Err((syntax(buf, i, "expected decimal part after '.'"), add(i, k)));
        }
    }
    if matches!(at(b, k), Some(b'e' | b'E')) {
        k = add(k, 1);
        if matches!(at(b, k), Some(b'+' | b'-')) {
            k = add(k, 1);
        }
        if k == n {
            return Err((syntax(buf, i, "missing exponent in number"), add(i, k)));
        }
        let start = k;
        while let Some(c) = at(b, k) {
            if !is_digit(c) {
                if k == start {
                    // Go leaves r nil here.
                    let msg = format!("expected digit but found '{}'", pc(c));
                    return Err((syntax(buf, i, &msg), end));
                }
                break;
            }
            k = add(k, 1);
        }
    }
    Ok(add(i, k))
}

/// `parseUintHex` (parse.go:206) of the 4 bytes `h`: the hex digits it
/// read, or its error text.
fn parse_uint_hex4(h: &[u8]) -> Result<usize, Vec<u8>> {
    let mut count = 0usize;
    for (i, &c) in h.iter().enumerate() {
        if !c.is_ascii_hexdigit() {
            if i == 0 {
                let msg = format!("expected hexadecimal digit but found '{}'", pc(c));
                return Err(syntax_text(h, msg.as_bytes()));
            }
            break;
        }
        count = add(count, 1);
    }
    Ok(count)
}

/// `parseUnicode` (parse.go:396) at `j`: the code point and its 4 bytes,
/// or the error and the bytes Go skips.
fn parse_unicode(buf: &[u8], j: usize) -> Result<(u32, usize), (DecodeError, usize)> {
    let b = buf.get(j..).unwrap_or_default();
    let Some(h) = b.get(..4) else {
        return Err((
            syntax(buf, j, "unicode code point must have at least 4 characters"),
            b.len(),
        ));
    };
    match parse_uint_hex4(h) {
        Err(inner) => {
            let mut msg = b"parsing unicode code point: ".to_vec();
            msg.extend_from_slice(&inner);
            Err((syntax_raw(buf, j, &msg), 4))
        }
        Ok(4) => {
            let s = std::str::from_utf8(h).unwrap_or("0");
            Ok((u32::from_str_radix(s, 16).unwrap_or(0), 4))
        }
        Ok(_) => Err((syntax(buf, j, "invalid unicode code point"), 4)),
    }
}

/// `ascii.ValidPrint`: every byte in 0x20..=0x7e (the oracle's fast
/// path).
#[cfg(test)]
fn valid_print(b: &[u8]) -> bool {
    b.iter().all(|&c| (0x20..=0x7e).contains(&c))
}

/// `parseString` (parse.go:412): the end of the string at `i`.
///
/// Go's fast path (the bytes before the first quote hold no backslash and
/// are `ascii.ValidPrint`) ends where its loop would, so one pass up to
/// the first quote, backslash or control: a quote ends the string.
/// Otherwise, as in Go, no quote anywhere after it is the missing-quote
/// error (before any escape error), and Go's loop runs from that byte on
/// (it passes the bytes before it unchanged), skipping plain runs the
/// same way.
fn parse_string(buf: &[u8], i: usize) -> Result<usize, PErr> {
    let b = buf.get(i..).unwrap_or_default();
    let end = buf.len();
    if b.len() < 2 {
        return Err((ueof(buf, i), end));
    }
    if at(b, 0) != Some(b'"') {
        return Err((
            syntax(buf, i, "expected '\"' at the beginning of a string value"),
            i,
        ));
    }
    let first = plain_run::<SegString>(b, 1);
    if at(b, first) == Some(b'"') {
        return Ok(add(add(i, first), 1));
    }
    if plain_run::<Quote>(b, first) >= b.len() {
        return Err((
            syntax(buf, i, "missing '\"' at the end of a string value"),
            end,
        ));
    }
    let mut k = first;
    loop {
        k = plain_run::<SegString>(b, k);
        let Some(c) = at(b, k) else {
            break;
        };
        match c {
            b'\\' => {
                k = add(k, 1);
                if let Some(e) = at(b, k) {
                    match e {
                        b'"' | b'\\' | b'/' | b'n' | b'r' | b't' | b'f' | b'b' => {}
                        b'u' => match parse_unicode(buf, add(add(i, k), 1)) {
                            Err((e, skip)) => return Err((e, add(add(add(i, k), 1), skip))),
                            Ok((_, w)) => k = add(k, w),
                        },
                        _ => {
                            let msg =
                                format!("invalid character '{}' in string escape code", pc(e));
                            return Err((syntax(buf, i, &msg), i));
                        }
                    }
                }
            }
            b'"' => return Ok(add(add(i, k), 1)),
            c if c < 0x20 => {
                let msg = format!("invalid character '{}' in string escape code", pc(c));
                return Err((syntax(buf, i, &msg), i));
            }
            _ => {}
        }
        k = add(k, 1);
    }
    Err((
        syntax(buf, i, "missing '\"' at the end of a string value"),
        end,
    ))
}

/// [`parse_string`] byte by byte, as it was before [`plain_run`]: the
/// oracle of the equivalence tests.
#[cfg(test)]
fn parse_string_bytewise(buf: &[u8], i: usize) -> Result<usize, PErr> {
    let b = buf.get(i..).unwrap_or_default();
    let end = buf.len();
    if b.len() < 2 {
        return Err((ueof(buf, i), end));
    }
    if at(b, 0) != Some(b'"') {
        return Err((
            syntax(buf, i, "expected '\"' at the beginning of a string value"),
            i,
        ));
    }
    let Some(q) = b
        .get(1..)
        .unwrap_or_default()
        .iter()
        .position(|&c| c == b'"')
    else {
        return Err((
            syntax(buf, i, "missing '\"' at the end of a string value"),
            end,
        ));
    };
    let n = add(q, 2);
    let inner = b.get(1..n.saturating_sub(1)).unwrap_or_default();
    if !inner.contains(&b'\\') && valid_print(inner) {
        return Ok(add(i, n));
    }
    let mut k = 1usize;
    while let Some(c) = at(b, k) {
        match c {
            b'\\' => {
                k = add(k, 1);
                if let Some(e) = at(b, k) {
                    match e {
                        b'"' | b'\\' | b'/' | b'n' | b'r' | b't' | b'f' | b'b' => {}
                        b'u' => match parse_unicode(buf, add(add(i, k), 1)) {
                            Err((e, skip)) => return Err((e, add(add(add(i, k), 1), skip))),
                            Ok((_, w)) => k = add(k, w),
                        },
                        _ => {
                            let msg =
                                format!("invalid character '{}' in string escape code", pc(e));
                            return Err((syntax(buf, i, &msg), i));
                        }
                    }
                }
            }
            b'"' => return Ok(add(add(i, k), 1)),
            c if c < 0x20 => {
                let msg = format!("invalid character '{}' in string escape code", pc(c));
                return Err((syntax(buf, i, &msg), i));
            }
            _ => {}
        }
        k = add(k, 1);
    }
    Err((
        syntax(buf, i, "missing '\"' at the end of a string value"),
        end,
    ))
}

enum Frame {
    Obj(usize),
    Arr(usize),
}

/// `parseValue` (parse.go:695) at `i` (iterative): the end of the value.
pub(crate) fn parse_value(buf: &[u8], i: usize) -> Result<usize, PErr> {
    let end = buf.len();
    let mut stack: Vec<Frame> = Vec::new();
    let mut p = i;
    'value: loop {
        let opened = match at(buf, p) {
            None => return Err((ueof(buf, p), p)),
            Some(c @ (b'{' | b'[')) => {
                if end.saturating_sub(p) < 2 {
                    return Err((ueof(buf, p), end));
                }
                stack.push(if c == b'{' {
                    Frame::Obj(0)
                } else {
                    Frame::Arr(0)
                });
                p = add(p, 1);
                true
            }
            Some(b'"') => {
                p = parse_string(buf, p)?;
                false
            }
            Some(b'n') => {
                p = parse_lit(buf, p, b"null")?;
                false
            }
            Some(b't') => {
                p = parse_lit(buf, p, b"true")?;
                false
            }
            Some(b'f') => {
                p = parse_lit(buf, p, b"false")?;
                false
            }
            Some(b'-' | b'0'..=b'9') => {
                p = parse_number(buf, p)?;
                false
            }
            Some(c) => {
                let msg = format!(
                    "invalid character '{}' looking for beginning of value",
                    pc(c)
                );
                return Err((syntax(buf, p, &msg), p));
            }
        };
        let mut count_it = !opened;
        loop {
            let Some(top) = stack.last_mut() else {
                return Ok(p);
            };
            let count = match top {
                Frame::Obj(n) | Frame::Arr(n) => {
                    if count_it {
                        *n = add(*n, 1);
                    }
                    *n
                }
            };
            let is_obj = matches!(top, Frame::Obj(_));
            p = skip_spaces(buf, p);
            let close = if is_obj { b'}' } else { b']' };
            match at(buf, p) {
                None => {
                    let msg = if is_obj {
                        "cannot decode object from empty input"
                    } else {
                        "missing closing ']' after array value"
                    };
                    return Err((syntax(buf, p, msg), p));
                }
                Some(c) if c == close => {
                    stack.pop();
                    p = add(p, 1);
                    count_it = true;
                    continue;
                }
                Some(c) => {
                    if count != 0 {
                        if c != b',' {
                            let msg = if is_obj {
                                format!(
                                    "expected ',' after object field value but found '{}'",
                                    pc(c)
                                )
                            } else {
                                format!("expected ',' after array element but found '{}'", pc(c))
                            };
                            return Err((syntax(buf, p, &msg), p));
                        }
                        p = skip_spaces(buf, add(p, 1));
                        match at(buf, p) {
                            None => return Err((ueof(buf, p), p)),
                            Some(c) if c == close => {
                                return Err((
                                    syntax(buf, p, "unexpected trailing comma after object field"),
                                    p,
                                ))
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            if is_obj {
                p = skip_spaces(buf, parse_string(buf, p)?);
                match at(buf, p) {
                    None => {
                        return Err((syntax(buf, p, "unexpected EOF after object field key"), p))
                    }
                    Some(b':') => {}
                    Some(c) => {
                        let msg =
                            format!("expected ':' after object field key but found '{}'", pc(c));
                        return Err((syntax(buf, p, &msg), p));
                    }
                }
                p = skip_spaces(buf, add(p, 1));
            }
            continue 'value;
        }
    }
}

/// `utf16.DecodeRune`.
fn utf16_decode(r1: u32, r2: u32) -> Option<u32> {
    if (0xd800..0xdc00).contains(&r1) && (0xdc00..0xe000).contains(&r2) {
        Some(((r1.wrapping_sub(0xd800)) << 10 | r2.wrapping_sub(0xdc00)).wrapping_add(0x10000))
    } else {
        None
    }
}

fn push_rune(out: &mut Vec<u8>, r: u32) {
    let c = char::from_u32(r).unwrap_or(char::REPLACEMENT_CHARACTER);
    let mut tmp = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
}

fn hex4(s: &[u8]) -> Option<u32> {
    let h = s.get(..4)?;
    if !h.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
}

/// The string of a valid quoted JSON string as segmentio
/// (`parseStringUnquote`, parse.go:474) and go-jose's Go 1.6 fork
/// (`unquoteBytes`) both unquote it: invalid UTF-8 one U+FFFD per byte,
/// a surrogate pair joined, a lone surrogate U+FFFD (the next escape then
/// read on its own).
pub(crate) fn go_unquote(quoted: &[u8]) -> String {
    unquote_with(quoted, |r| plain_run::<Backslash>(r, 0), lossy_into)
}

/// The original [`go_unquote`] (a byte-by-byte search for the backslash,
/// the per-rune [`go_lossy_bytewise`]): the test oracle.
#[cfg(test)]
pub(crate) fn go_unquote_bytewise(quoted: &[u8]) -> String {
    unquote_with(
        quoted,
        |r| r.iter().position(|&c| c == b'\\').unwrap_or(r.len()),
        |out, b| out.extend_from_slice(go_lossy_bytewise(b).as_bytes()),
    )
}

/// [`go_unquote`]'s escapes, with the backslash search (`find`: the
/// first backslash's index, the length when there is none) and the
/// lossy copy of the plain runs (`lossy`) given.
fn unquote_with(
    quoted: &[u8],
    find: impl Fn(&[u8]) -> usize,
    lossy: impl Fn(&mut Vec<u8>, &[u8]),
) -> String {
    let s = quoted
        .get(1..quoted.len().saturating_sub(1))
        .unwrap_or_default();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut rest = s;
    loop {
        let i = find(rest);
        if i >= rest.len() {
            lossy(&mut out, rest);
            break;
        }
        lossy(&mut out, rest.get(..i).unwrap_or_default());
        rest = rest.get(add(i, 1)..).unwrap_or_default();
        let Some(&c) = rest.first() else {
            break;
        };
        let simple = match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'u' => {
                rest = rest.get(1..).unwrap_or_default();
                let mut r1 = hex4(rest).unwrap_or(0xfffd);
                rest = rest.get(4..).unwrap_or_default();
                if (0xd800..0xe000).contains(&r1) {
                    if rest.starts_with(b"\\u") {
                        let r2 = hex4(rest.get(2..).unwrap_or_default()).unwrap_or(0xfffd);
                        match utf16_decode(r1, r2) {
                            Some(r) => {
                                r1 = r;
                                rest = rest.get(6..).unwrap_or_default();
                            }
                            None => r1 = 0xfffd,
                        }
                    } else {
                        r1 = 0xfffd;
                    }
                }
                push_rune(&mut out, r1);
                continue;
            }
            c => c,
        };
        out.push(simple);
        rest = rest.get(1..).unwrap_or_default();
    }
    String::from_utf8(out).unwrap_or_else(|e| go_lossy(e.as_bytes()))
}

/// go-sdk's `checkMaxDepth` (json.go:89): the nesting over the whole
/// input exceeds `max`. The same state machine as the byte-by-byte
/// original ([`exceeds_depth_bytewise`]), each run between the bytes it
/// acts on skipped a word at a time: outside a string a quote or a
/// bracket ends it, inside one a quote or a backslash (which takes the
/// byte after it, whatever it is).
pub(crate) fn exceeds_depth(data: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut i = 0usize;
    loop {
        i = plain_run::<DepthOutside>(data, i);
        let Some(c) = at(data, i) else {
            return false;
        };
        i = add(i, 1);
        match c {
            b'"' => loop {
                i = plain_run::<DepthInside>(data, i);
                match at(data, i) {
                    None => return false,
                    Some(b'"') => {
                        i = add(i, 1);
                        break;
                    }
                    // A backslash and the byte it escapes.
                    Some(_) => i = add(i, 2),
                }
            },
            b'{' | b'[' => {
                depth = add(depth, 1);
                if depth > max {
                    return true;
                }
            }
            _ => depth = depth.saturating_sub(1),
        }
    }
}

/// The original [`exceeds_depth`], one byte at a time: the test oracle.
#[cfg(test)]
pub(crate) fn exceeds_depth_bytewise(data: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = add(depth, 1);
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// segmentio's `Decoder.readValue` (json.go:392) over a `bytes.Reader`
/// of `data`: 32 KiB windows (doubled while less than 4 KiB is free);
/// a parse error that stops before the window's end is the error, one at
/// its end reads more; at the end of the input `io.ErrUnexpectedEOF`
/// (bytes left) or `io.EOF`. A value that parses inside a window is the
/// value (its span in `data`).
fn decoder_read_value(data: &[u8]) -> Result<(usize, usize), DecodeError> {
    let mut have_buf = false;
    let mut cap = 0usize;
    let mut be = 0usize; // the buffer's end in data
    let mut rs = 0usize; // remain's start (remain = data[rs..be])
    let mut eof = false;
    loop {
        if rs < be {
            let window = data.get(..be).unwrap_or_default();
            match parse_value(window, rs) {
                Ok(e) => return Ok((rs, e)),
                Err((e, rest)) => {
                    if rest < be {
                        return Err(e);
                    }
                }
            }
        }
        if eof {
            return Err(if rs < be {
                DecodeError::UnexpectedEof
            } else {
                DecodeError::Eof
            });
        }
        let bs = if have_buf {
            rs
        } else {
            have_buf = true;
            cap = 32768;
            be
        };
        let len = be.saturating_sub(bs);
        if cap.saturating_sub(len) < 4096 {
            cap = cap.saturating_mul(2);
        }
        let n = cap.saturating_sub(len).min(data.len().saturating_sub(be));
        be = add(be, n);
        if n == 0 {
            eof = true;
        }
        rs = skip_spaces(data.get(..be).unwrap_or_default(), bs);
    }
}

/// go-sdk's `internal/json.unmarshal(data, v, useNumber)` with
/// `checkMaxDepth`'s bound `max_depth`.
pub(crate) fn unmarshal<T: GoDecode>(
    data: &[u8],
    v: &mut T,
    use_number: bool,
    max_depth: usize,
) -> Result<(), DecodeError> {
    if exceeds_depth(data, max_depth) {
        return Err(DecodeError::Other(format!(
            "json: exceeded maximum nesting depth of {max_depth}"
        )));
    }
    let s = skip_spaces(data, 0);
    let (a, b) = match parse_value(data, s) {
        Ok(e) => (s, e),
        Err(_) => decoder_read_value(data)?,
    };
    let mut d = SegDecoder {
        b: data.get(a..b).unwrap_or_default(),
        pos: 0,
        use_number,
    };
    v.decode_segmentio(&mut d)
}

/// The typed decode of segmentio's `Parse(value, v, flags)` over one
/// syntactically valid value: a cursor, `UseNumber`. Each `decode_*`
/// is the codec of a Go type (decode.go); an error stops the decode.
pub struct SegDecoder<'b> {
    b: &'b [u8],
    pos: usize,
    use_number: bool,
}

impl<'b> SegDecoder<'b> {
    fn rest(&self) -> &'b [u8] {
        self.b.get(self.pos..).unwrap_or_default()
    }

    fn has_null(&self) -> bool {
        self.rest().starts_with(b"null")
    }

    fn skip(&mut self) {
        self.pos = skip_spaces(self.b, self.pos);
    }

    /// `inputError(b, t)` (decode.go:1515).
    fn input_error(&self, go_type: &str) -> DecodeError {
        let b = self.rest();
        if b.is_empty() {
            return ueof(self.b, self.pos);
        }
        if let Err((e, _)) = parse_value(self.b, self.pos) {
            return e;
        }
        quoted_type_err(b, go_type)
    }

    /// The end of the (valid) value here.
    fn value_end(&self) -> Result<usize, DecodeError> {
        parse_value(self.b, self.pos).map_err(|(e, _)| e)
    }

    /// `decodeString` (decode.go:284): `None` for `null` (left as is).
    fn string(&mut self) -> Result<Option<String>, DecodeError> {
        if self.has_null() {
            self.pos = add(self.pos, 4);
            return Ok(None);
        }
        if self.rest().first() != Some(&b'"') {
            return Err(self.input_error("string"));
        }
        let end = parse_string(self.b, self.pos).map_err(|(e, _)| e)?;
        let s = go_unquote(self.b.get(self.pos..end).unwrap_or_default());
        self.pos = end;
        Ok(Some(s))
    }

    /// `parseInt` (parse.go:76) into a Go signed integer named `go_type`.
    fn int(&mut self, go_type: &str) -> Result<i64, DecodeError> {
        let b = self.rest();
        if b.is_empty() {
            return Err(syntax(
                self.b,
                self.pos,
                "cannot decode integer from an empty input",
            ));
        }
        let overflow = || {
            type_err(
                format!("number {} overflows", go_lossy(&prefix(b))),
                go_type,
            )
        };
        let mut value: i64 = 0;
        let mut count = 0usize;
        if at(b, 0) == Some(b'-') {
            const LIM: i64 = i64::MIN / 10;
            if b.len() == 1 {
                return Err(syntax(self.b, self.pos, "cannot decode integer from '-'"));
            }
            if b.len() > 2 && at(b, 1) == Some(b'0') && at(b, 2).is_some_and(is_digit) {
                return Err(syntax(
                    self.b,
                    self.pos,
                    "invalid leading character '0' in integer",
                ));
            }
            for &c in b.get(1..).unwrap_or_default() {
                if !is_digit(c) {
                    if count == 0 {
                        return Err(self.input_error(go_type));
                    }
                    break;
                }
                if value < LIM {
                    return Err(overflow());
                }
                value = value.wrapping_mul(10);
                let x = i64::from(c.wrapping_sub(b'0'));
                if value < i64::MIN.wrapping_add(x) {
                    return Err(overflow());
                }
                value = value.wrapping_sub(x);
                count = add(count, 1);
            }
            count = add(count, 1);
        } else {
            if b.len() > 1 && at(b, 0) == Some(b'0') && at(b, 1).is_some_and(is_digit) {
                return Err(syntax(
                    self.b,
                    self.pos,
                    "invalid leading character '0' in integer",
                ));
            }
            while let Some(c) = at(b, count).filter(|&c| is_digit(c)) {
                let x = i64::from(c.wrapping_sub(b'0'));
                let next = value.wrapping_mul(10).wrapping_add(x);
                if next < value {
                    return Err(overflow());
                }
                value = next;
                count = add(count, 1);
            }
            if count == 0 {
                return Err(self.input_error(go_type));
            }
        }
        if matches!(at(b, count), Some(b'.' | b'e' | b'E')) {
            let v = match parse_number(self.b, self.pos) {
                Ok(e) => self.b.get(self.pos..e).unwrap_or_default(),
                Err(_) => b.get(..add(count, 1)).unwrap_or_default(),
            };
            return Err(quoted_type_err(v, go_type));
        }
        self.pos = add(self.pos, count);
        Ok(value)
    }

    /// `decodeInt` / `decodeInt64` / `decodeInt32` (decode.go:49-130):
    /// `None` for `null`; `bits` < 64 checks the range.
    fn signed(&mut self, go_type: &str, bits: u32) -> Result<Option<i64>, DecodeError> {
        if self.has_null() {
            self.pos = add(self.pos, 4);
            return Ok(None);
        }
        let b = self.rest();
        let v = self.int(go_type)?;
        if bits < 64 {
            // Only int32 is narrower here.
            if i32::try_from(v).is_err() {
                return Err(type_err(
                    format!("number {} overflows", go_lossy(&prefix(b))),
                    go_type,
                ));
            }
        }
        Ok(Some(v))
    }

    /// `decodeBool` (decode.go:31): `None` for `null`.
    fn boolean(&mut self) -> Result<Option<bool>, DecodeError> {
        let b = self.rest();
        let (v, n) = if b.starts_with(b"true") {
            (Some(true), 4)
        } else if b.starts_with(b"false") {
            (Some(false), 5)
        } else if b.starts_with(b"null") {
            (None, 4)
        } else {
            return Err(self.input_error("bool"));
        };
        self.pos = add(self.pos, n);
        Ok(v)
    }

    /// `decodeRawMessage` (decode.go:1426).
    fn raw(&mut self) -> Result<Vec<u8>, DecodeError> {
        match parse_value(self.b, self.pos) {
            Ok(e) => {
                let v = self.b.get(self.pos..e).unwrap_or_default().to_vec();
                self.pos = e;
                Ok(v)
            }
            Err(_) => Err(self.input_error("jsontext.Value")),
        }
    }

    /// `decodeInterface` (decode.go:1267) of an empty interface, built
    /// iteratively; `number_text` = json.Number (UseNumber) instead of
    /// float64.
    fn any(&mut self, number_text: bool) -> Result<Value, DecodeError> {
        enum F {
            Obj(BTreeMap<String, Value>, String),
            Arr(Vec<Value>),
        }
        let mut stack: Vec<F> = Vec::new();
        loop {
            self.skip();
            let start = self.pos;
            let v = match self.rest().first().copied() {
                Some(b'{') => {
                    stack.push(F::Obj(BTreeMap::new(), String::new()));
                    self.pos = add(self.pos, 1);
                    None
                }
                Some(b'[') => {
                    stack.push(F::Arr(Vec::new()));
                    self.pos = add(self.pos, 1);
                    None
                }
                Some(b'"') => {
                    let e = self.value_end()?;
                    self.pos = e;
                    Some(Value::String(go_unquote(
                        self.b.get(start..e).unwrap_or_default(),
                    )))
                }
                Some(b'n') => {
                    self.pos = add(self.pos, 4);
                    Some(Value::Null)
                }
                Some(b't') => {
                    self.pos = add(self.pos, 4);
                    Some(Value::Bool(true))
                }
                Some(b'f') => {
                    self.pos = add(self.pos, 5);
                    Some(Value::Bool(false))
                }
                _ => {
                    let e = self.value_end()?;
                    let text = self.b.get(start..e).unwrap_or_default();
                    if !number_text && !float_ok(text) {
                        // decodeFloat64 → inputError(v, float64): v is the
                        // number alone.
                        let mut err = quoted_type_err(text, "float64");
                        for f in stack.iter().rev() {
                            err = match f {
                                F::Obj(_, k) => wrap(err, "map[string]interface {}", k),
                                F::Arr(a) => wrap(err, "[]interface {}", &a.len().to_string()),
                            };
                        }
                        return Err(err);
                    }
                    self.pos = e;
                    Some(Value::Number(Number::from_valid(go_lossy(text))))
                }
            };
            let mut v = v;
            loop {
                if let Some(val) = v.take() {
                    match stack.last_mut() {
                        None => return Ok(val),
                        Some(F::Arr(a)) => a.push(val),
                        Some(F::Obj(m, k)) => {
                            m.insert(std::mem::take(k), val);
                        }
                    }
                }
                self.skip();
                match (stack.last_mut(), self.rest().first().copied()) {
                    (None, _) => return Ok(Value::Null),
                    (Some(F::Obj(..)), Some(b'}')) | (Some(F::Arr(_)), Some(b']')) => {
                        self.pos = add(self.pos, 1);
                        v = match stack.pop() {
                            Some(F::Obj(m, _)) => Some(Value::Object(m)),
                            Some(F::Arr(a)) => Some(Value::Array(a)),
                            None => None,
                        };
                        continue;
                    }
                    (Some(top), c) => {
                        if c == Some(b',') {
                            self.pos = add(self.pos, 1);
                            self.skip();
                        }
                        if let F::Obj(_, k) = top {
                            let e = parse_string(self.b, self.pos).map_err(|(e, _)| e)?;
                            *k = go_unquote(self.b.get(self.pos..e).unwrap_or_default());
                            self.pos = skip_spaces(self.b, e);
                            if self.rest().first() == Some(&b':') {
                                self.pos = add(self.pos, 1);
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    /// `decodeStruct` (decode.go:1138) of the Go struct `go_type` with
    /// the fields' JSON tags: names match exactly
    /// (`DontMatchCaseInsensitiveStructFields`), unknown names are
    /// skipped, a repeated name decodes into the field again.
    pub fn decode_struct(
        &mut self,
        go_type: &str,
        tags: &[&'static str],
        mut field: impl FnMut(&mut Self, &'static str) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        if self.has_null() {
            self.pos = add(self.pos, 4);
            return Ok(());
        }
        let b = self.rest();
        if b.len() < 2 || b.first() != Some(&b'{') {
            return Err(self.input_error(go_type));
        }
        self.pos = add(self.pos, 1);
        let mut i = 0usize;
        loop {
            self.skip();
            if self.rest().first() == Some(&b'}') {
                self.pos = add(self.pos, 1);
                return Ok(());
            }
            if i != 0 {
                match self.rest().first() {
                    None => {
                        return Err(syntax(
                            self.b,
                            self.pos,
                            "unexpected end of JSON input after object field value",
                        ))
                    }
                    Some(b',') => {}
                    Some(&c) => {
                        let msg = format!(
                            "expected ',' after object field value but found '{}'",
                            pc(c)
                        );
                        return Err(syntax(self.b, self.pos, &msg));
                    }
                }
                self.pos = skip_spaces(self.b, add(self.pos, 1));
            }
            i = add(i, 1);
            if self.has_null() {
                return Err(syntax(
                    self.b,
                    self.pos,
                    "cannot decode object key string from 'null' value",
                ));
            }
            let e = parse_string(self.b, self.pos).map_err(|(e, _)| e)?;
            let key = go_unquote(self.b.get(self.pos..e).unwrap_or_default());
            self.pos = skip_spaces(self.b, e);
            match self.rest().first() {
                None => {
                    return Err(syntax(
                        self.b,
                        self.pos,
                        "unexpected end of JSON input after object field key",
                    ))
                }
                Some(b':') => {}
                Some(&c) => {
                    let msg = format!("expected ':' after object field key but found '{}'", pc(c));
                    return Err(syntax(self.b, self.pos, &msg));
                }
            }
            self.pos = skip_spaces(self.b, add(self.pos, 1));
            let tag = tags
                .iter()
                .copied()
                .find(|t| t.split(',').next().unwrap_or_default() == key);
            match tag {
                None => self.pos = self.value_end()?,
                Some(tag) => field(self, tag).map_err(|e| wrap(e, go_type, &key))?,
            }
        }
    }

    /// `decodeMap` and its `map[string]X` fast paths (decode.go:647-1136)
    /// into `m`, each value a fresh `V`.
    fn map<V: GoDecode + Default>(
        &mut self,
        m: &mut Option<BTreeMap<String, V>>,
    ) -> Result<(), DecodeError> {
        let vt = V::go_type();
        let typ = format!("map[string]{vt}");
        if self.has_null() {
            *m = None;
            self.pos = add(self.pos, 4);
            return Ok(());
        }
        let b = self.rest();
        if b.len() < 2 || b.first() != Some(&b'{') {
            return Err(self.input_error(&typ));
        }
        let (wrap_head, wrap_tail) = match vt.as_str() {
            "interface {}" | "jsontext.Value" => (typ.clone(), ""),
            "string" | "[]string" | "bool" => ("map[string]string".to_string(), ""),
            _ => (format!("{typ}{{"), "}"),
        };
        let map = m.get_or_insert_with(BTreeMap::new);
        self.pos = add(self.pos, 1);
        let mut i = 0usize;
        loop {
            self.skip();
            if self.rest().first() == Some(&b'}') {
                self.pos = add(self.pos, 1);
                return Ok(());
            }
            if i != 0 {
                match self.rest().first() {
                    None => {
                        return Err(syntax(
                            self.b,
                            self.pos,
                            "unexpected end of JSON input after object field value",
                        ))
                    }
                    Some(b',') => {}
                    Some(&c) => {
                        let msg = format!(
                            "expected ',' after object field value but found '{}'",
                            pc(c)
                        );
                        return Err(syntax(self.b, self.pos, &msg));
                    }
                }
                self.pos = skip_spaces(self.b, add(self.pos, 1));
            }
            if self.has_null() {
                return Err(syntax(
                    self.b,
                    self.pos,
                    "cannot decode object key string from 'null' value",
                ));
            }
            let key = self.string()?.unwrap_or_default();
            self.skip();
            match self.rest().first() {
                None => {
                    return Err(syntax(
                        self.b,
                        self.pos,
                        "unexpected end of JSON input after object field key",
                    ))
                }
                Some(b':') => {}
                Some(&c) => {
                    let msg = format!("expected ':' after object field key but found '{}'", pc(c));
                    return Err(syntax(self.b, self.pos, &msg));
                }
            }
            self.pos = skip_spaces(self.b, add(self.pos, 1));
            let mut v = V::default();
            if let Err(e) = v.decode_segmentio(self) {
                return Err(match wrap(e, &wrap_head, &key) {
                    DecodeError::Type {
                        value,
                        go_type,
                        offset,
                        struct_name,
                        field,
                    } if !wrap_tail.is_empty() => DecodeError::Type {
                        value,
                        go_type,
                        offset,
                        struct_name: format!("{struct_name}{wrap_tail}"),
                        field,
                    },
                    e => e,
                });
            }
            map.insert(key, v);
            i = add(i, 1);
        }
    }
}

/// `strconv.ParseFloat(s, 64)` succeeds (out of range is its error).
fn float_ok(text: &[u8]) -> bool {
    std::str::from_utf8(text)
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .is_some_and(f64::is_finite)
}

pub(crate) fn decode_string(s: &mut String, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
    if let Some(v) = d.string()? {
        *s = v;
    }
    Ok(())
}

pub(crate) fn decode_signed(
    d: &mut SegDecoder<'_>,
    go_type: &str,
    bits: u32,
) -> Result<Option<i64>, DecodeError> {
    d.signed(go_type, bits)
}

pub(crate) fn decode_bool(b: &mut bool, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
    if let Some(v) = d.boolean()? {
        *b = v;
    }
    Ok(())
}

pub(crate) fn decode_raw(d: &mut SegDecoder<'_>) -> Result<Vec<u8>, DecodeError> {
    d.raw()
}

/// `decodeInterface` into `any`: json.Number with `UseNumber`, else
/// float64.
pub(crate) fn decode_any(d: &mut SegDecoder<'_>, number_text: bool) -> Result<Value, DecodeError> {
    let use_number = d.use_number;
    d.any(number_text || use_number)
}

/// `decodePointer` (decode.go:1248).
pub(crate) fn decode_option<T: GoDecode + Default>(
    o: &mut Option<T>,
    d: &mut SegDecoder<'_>,
) -> Result<(), DecodeError> {
    if d.has_null() {
        if let Some(inner) = o.as_mut() {
            if T::go_type().starts_with('*') {
                return inner.decode_segmentio(d);
            }
        }
        *o = None;
        d.pos = add(d.pos, 4);
        return Ok(());
    }
    o.get_or_insert_with(T::default).decode_segmentio(d)
}

/// `decodeSlice` (decode.go:570): `null` = nil, the elements decoded into
/// the backing array (new ones zero, its capacity 10 then doubled), an
/// empty array a non-nil empty slice.
pub(crate) fn decode_slice<T: GoDecode + Default>(
    s: &mut Slice<T>,
    d: &mut SegDecoder<'_>,
) -> Result<(), DecodeError> {
    let typ = format!("[]{}", T::go_type());
    if d.has_null() {
        *s = Slice::nil();
        d.pos = add(d.pos, 4);
        return Ok(());
    }
    let b = d.rest();
    if b.len() < 2 || b.first() != Some(&b'[') {
        return Err(d.input_error(&typ));
    }
    d.pos = add(d.pos, 1);
    let mut n = 0usize;
    loop {
        d.skip();
        if d.rest().first() == Some(&b']') {
            d.pos = add(d.pos, 1);
            s.seg_finish(n);
            return Ok(());
        }
        if n != 0 {
            match d.rest().first() {
                None => return Err(syntax(d.b, d.pos, "unexpected EOF after array element")),
                Some(b',') => {}
                Some(&c) => {
                    let msg = format!("expected ',' after array element but found '{}'", pc(c));
                    return Err(syntax(d.b, d.pos, &msg));
                }
            }
            d.pos = skip_spaces(d.b, add(d.pos, 1));
        }
        s.seg_slot(n);
        if let Some(slot) = s.slot_mut(n) {
            slot.decode_segmentio(d)
                .map_err(|e| wrap(e, &typ, &n.to_string()))?;
        }
        n = add(n, 1);
    }
}

pub(crate) fn decode_map<V: GoDecode + Default>(
    m: &mut GoMap<V>,
    d: &mut SegDecoder<'_>,
) -> Result<(), DecodeError> {
    d.map(&mut m.0)
}

/// The error of a type the segmentio mode has no codec for.
pub(crate) fn unsupported() -> DecodeError {
    DecodeError::Other("gocompat: this Go type has no segmentio decode".to_string())
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    /// `parse_string` = its byte-by-byte original (the end, or the error
    /// with its text and skip) on every equivalence input as a string's
    /// contents: closed, unclosed, after a prefix and with bytes after it.
    #[test]
    fn parse_string_matches_bytewise() {
        super::super::wire::equiv::inputs(|s| {
            for (pre, close, post) in [
                (&b""[..], true, &b""[..]),
                (b"", false, b""),
                (b"[1,", true, b",\"x\"]"),
                (b"{\"k\":", false, b"\"tail"),
                (b"  ", true, b"\\\""),
            ] {
                let mut buf = pre.to_vec();
                buf.push(b'"');
                buf.extend_from_slice(s);
                if close {
                    buf.push(b'"');
                }
                buf.extend_from_slice(post);
                for i in [pre.len(), pre.len().saturating_add(1)] {
                    assert_eq!(
                        parse_string(&buf, i),
                        parse_string_bytewise(&buf, i),
                        "{buf:?} {i}"
                    );
                }
            }
        });
    }

    /// UTF-8 sequences at the decoders' edges, each also tried cut short:
    /// encoded surrogates, overlongs, the last valid rune and past it,
    /// bytes that never start one, lone continuations, valid neighbours.
    const UTF8_SEQS: &[&[u8]] = &[
        &[0xed, 0xa0, 0x80],
        &[0xed, 0xbf, 0xbf],
        &[0xed, 0x9f, 0xbf],
        &[0xc0, 0x80],
        &[0xc1, 0xbf],
        &[0xc2, 0x80],
        &[0xe0, 0x80, 0x80],
        &[0xe0, 0x9f, 0xbf],
        &[0xe0, 0xa0, 0x80],
        &[0xf0, 0x80, 0x80, 0x80],
        &[0xf0, 0x8f, 0xbf, 0xbf],
        &[0xf0, 0x90, 0x80, 0x80],
        &[0xf1, 0x80, 0x80, 0x80],
        &[0xf3, 0xbf, 0xbf, 0xbf],
        &[0xf4, 0x8f, 0xbf, 0xbf],
        &[0xf4, 0x90, 0x80, 0x80],
        &[0xe2, 0x41],
        &[0xf0, 0x90, 0x41],
        &[0xf5, 0x80, 0x80, 0x80],
        &[0xf8, 0x88, 0x80, 0x80, 0x80],
        &[0xfe],
        &[0xff],
        &[0x80],
        &[0xbf],
        &[0xe2, 0x80, 0xa8],
        &[0xc3, 0xa9],
        &[0xf0, 0x9f, 0x98, 0x80],
    ];

    /// The bytes `exceeds_depth` and `go_unquote` act on.
    const DEPTH_SPECIALS: &[u8] = b"\"\\{}[]u";

    /// Every input of these tests: wire's equivalence inputs, then every
    /// UTF-8 edge sequence (whole and cut) and depth special at every
    /// offset of plain inputs of lengths 0..=64 (every run boundary mod 8
    /// and the chunk ends; a sequence placed near the end is cut there
    /// too), every string over two small alphabets, and long random
    /// strings of brackets, strings, escapes and edge sequences.
    fn seg_inputs(mut f: impl FnMut(&[u8])) {
        super::super::wire::equiv::inputs(&mut f);
        for len in 0..=64usize {
            let base = vec![b'a'; len];
            for p in 0..len {
                for seq in UTF8_SEQS {
                    for cut in 1..=seq.len() {
                        let mut v = base.clone();
                        for (k, &c) in seq.iter().take(cut).enumerate() {
                            if let Some(b) = v.get_mut(p + k) {
                                *b = c;
                            }
                        }
                        f(&v);
                    }
                }
                for &s in DEPTH_SPECIALS {
                    let mut v = base.clone();
                    v[p] = s;
                    f(&v);
                }
            }
        }
        for (alpha, max) in [
            (&b"{[]}\"\\a"[..], 7usize),
            (&[0xed, 0xa0, 0x80, 0xc0, 0xf4, 0x90, b'a', b'\\'][..], 6),
        ] {
            for len in 0..=max {
                let mut idx = vec![0usize; len];
                loop {
                    let v: Vec<u8> = idx.iter().map(|&k| alpha[k]).collect();
                    f(&v);
                    let mut k = 0;
                    while k < len {
                        idx[k] += 1;
                        if idx[k] < alpha.len() {
                            break;
                        }
                        idx[k] = 0;
                        k += 1;
                    }
                    if k == len {
                        break;
                    }
                }
            }
        }
        let mut rng = super::super::wire::equiv::Rng::new();
        for n in 0..2000usize {
            let len = rng.below(if n % 10 == 0 { 20_000 } else { 600 });
            let dense = n % 2 == 0;
            let mut v = Vec::with_capacity(len);
            while v.len() < len {
                match rng.below(if dense { 3 } else { 50 }) {
                    0 => v.push(DEPTH_SPECIALS[rng.below(DEPTH_SPECIALS.len())]),
                    1 => v.extend_from_slice(UTF8_SEQS[rng.below(UTF8_SEQS.len())]),
                    _ => v.push(b'a' + (rng.below(26) as u8)),
                }
            }
            f(&v);
        }
    }

    /// The deepest nesting the original state machine reaches.
    fn peak_depth(data: &[u8]) -> usize {
        let (mut d, mut peak, mut in_s, mut esc) = (0usize, 0usize, false, false);
        for &b in data {
            if in_s {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_s = false;
                }
                continue;
            }
            match b {
                b'"' => in_s = true,
                b'{' | b'[' => {
                    d += 1;
                    peak = peak.max(d);
                }
                b'}' | b']' => d = d.saturating_sub(1),
                _ => {}
            }
        }
        peak
    }

    fn depth_case(data: &[u8]) {
        let peak = peak_depth(data);
        for max in [0, 1, 2, peak.saturating_sub(1), peak, peak + 1, 1000] {
            assert_eq!(
                exceeds_depth(data, max),
                exceeds_depth_bytewise(data, max),
                "{data:?} max {max}"
            );
        }
    }

    /// `exceeds_depth` = its byte-by-byte original on every input, at the
    /// limits 0..=2, the input's own peak and one either side, and 1000.
    #[test]
    fn exceeds_depth_matches_bytewise() {
        let mut n = 0usize;
        seg_inputs(|v| {
            depth_case(v);
            n += 1;
        });
        assert!(n > 1_000_000, "{n} inputs");
    }

    /// Nesting around the limit with brackets inside strings, escaped
    /// quotes and backslashes, an unclosed string and a trailing
    /// backslash, behind prefixes of 0..=16 bytes (every word offset), and
    /// go-sdk's own limit (1000) crossed by one.
    #[test]
    fn exceeds_depth_boundaries() {
        let strs: [&[u8]; 6] = [
            b"\"[{\"",
            b"\"\\\"[[\"",
            b"\"\\\\\"[",
            b"\"a\\\\\\\"]]\"",
            b"\"[[[",
            b"\"\\",
        ];
        for k in 0..=12usize {
            for s in strs {
                for pre in 0..=16usize {
                    for open in *b"[{" {
                        let mut v = vec![b' '; pre];
                        v.extend(std::iter::repeat_n(open, k));
                        v.extend_from_slice(s);
                        v.extend(std::iter::repeat_n(open, 2));
                        v.extend(std::iter::repeat_n(b']', k + 2));
                        depth_case(&v);
                    }
                }
            }
        }
        // A string cut after its backslash at the input's end, at every
        // word offset.
        for pre in 0..=16usize {
            for lead in [&b""[..], b"[", b"{\"k\":"] {
                let mut v = vec![b'a'; pre];
                v.extend_from_slice(lead);
                v.extend_from_slice(b"\"\\");
                depth_case(&v);
            }
        }
        for k in [999usize, 1000, 1001] {
            for s in strs {
                let mut v = b"\"{{\\\"[\"".to_vec();
                v.extend(std::iter::repeat_n(b'[', k));
                v.extend_from_slice(s);
                depth_case(&v);
                let mut w = std::iter::repeat_n(b'{', k).collect::<Vec<u8>>();
                w.extend(std::iter::repeat_n(b'}', k));
                w.extend_from_slice(s);
                w.extend(std::iter::repeat_n(b'[', 3));
                depth_case(&w);
            }
        }
    }

    /// `go_lossy` and `go_unquote` = their originals on every input (the
    /// latter on the input quoted, and with a prefix of escapes, so runs
    /// start at every offset after an escape too).
    #[test]
    fn lossy_and_unquote_match_bytewise() {
        let mut n = 0usize;
        seg_inputs(|v| {
            assert_eq!(go_lossy(v), go_lossy_bytewise(v), "{v:?}");
            for pre in [&b""[..], b"\\n", b"\\u00e9x", b"\\ud83d\\ude00\\"] {
                let mut q = b"\"".to_vec();
                q.extend_from_slice(pre);
                q.extend_from_slice(v);
                q.push(b'"');
                assert_eq!(go_unquote(&q), go_unquote_bytewise(&q), "{q:?}");
            }
            n += 1;
        });
        assert!(n > 1_000_000, "{n} inputs");
    }
}
