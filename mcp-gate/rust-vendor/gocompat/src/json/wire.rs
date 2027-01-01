//! The lexical layer: Go 1.27.4's `encoding/json/internal/jsonwire`
//! (`decode.go`, `encode.go`, `wire.go`), the functions the decoder and
//! encoder call. Every function works on the part of the input that is
//! buffered (`b`), as Go's resumable functions do.

use crate::utf8;

/// A position past `n` bytes (positions never get near `usize::MAX`: they
/// index a buffer).
pub(crate) fn add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

fn at(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied()
}

fn tail(b: &[u8], i: usize) -> &[u8] {
    b.get(i..).unwrap_or_default()
}

/// A lexical error: `io.ErrUnexpectedEOF` (the buffer ended, maybe more
/// input would help), an `InvalidTextError`, or `errMaxDepth`
/// (jsontext/state.go:46). The decoder adds its read errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WireError {
    UnexpectedEof,
    Text(InvalidText),
    MaxDepth,
}

/// Go `jsonwire.InvalidTextError` (wire.go:141).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidText {
    pub label: &'static str,
    pub what: Vec<u8>,
    pub where_: String,
}

impl InvalidText {
    /// `InvalidTextError.Error` (wire.go:147).
    pub fn text(&self) -> String {
        let need_escape = utf8::runes(&self.what).any(|(_, r)| {
            r == '`'
                || r == utf8::RUNE_ERROR
                || crate::unicode::is_space(r)
                || !crate::strconv::is_print(r)
        });
        let what = if utf8::rune_count(&self.what) == 1 {
            quote_rune_bytes(&self.what)
        } else if need_escape {
            crate::strconv::quote_bytes(&self.what)
        } else {
            format!("`{}`", String::from_utf8_lossy(&self.what))
        };
        let s = format!("invalid {} {} {}", self.label, what, self.where_);
        match s.strip_suffix(' ') {
            Some(t) => t.to_string(),
            None => s,
        }
    }
}

/// Go `jsonwire.QuoteRune` (wire.go:62): an invalid byte as `'\xNN'`, a
/// rune as `strconv.QuoteRune`.
pub(crate) fn quote_rune_bytes(b: &[u8]) -> String {
    let (r, n) = utf8::decode_rune(b);
    if r == utf8::RUNE_ERROR && n == 1 {
        return format!("'\\x{:x}'", b.first().copied().unwrap_or(0));
    }
    crate::strconv::quote_rune(r)
}

/// Go `NewInvalidCharacterError` (wire.go:129): the first rune of `prefix`.
pub(crate) fn invalid_character(prefix: &[u8], where_: &str) -> WireError {
    let (_, n) = utf8::decode_rune(prefix);
    WireError::Text(InvalidText {
        label: "character",
        what: prefix.get(..n).unwrap_or_default().to_vec(),
        where_: where_.to_string(),
    })
}

/// Go `NewInvalidEscapeSequenceError` (wire.go:134).
pub(crate) fn invalid_escape(what: &[u8]) -> WireError {
    let label = if what.len() > 6 {
        "surrogate pair"
    } else {
        "escape sequence"
    };
    WireError::Text(InvalidText {
        label,
        what: what.to_vec(),
        where_: "in string".to_string(),
    })
}

/// Go `escapeASCII` (encode.go:21): the ASCII bytes a string must escape.
pub(crate) fn escape_ascii(c: u8) -> bool {
    c < 0x20 || matches!(c, b'"' | b'&' | b'<' | b'>' | b'\\')
}

/// 0x01 in every byte of a word.
const LO: u64 = 0x0101_0101_0101_0101;
/// 0x80 in every byte of a word.
const HI: u64 = 0x8080_8080_8080_8080;

/// The high bit set in each byte of `x` below `n` (`n` <= 0x80), and
/// maybe in bytes above such a byte (the borrow runs upwards), never in
/// a byte below the first one under `n`: its lowest set bit marks the
/// first byte below `n`.
#[inline(always)]
fn below(x: u64, n: u8) -> u64 {
    x.wrapping_sub(LO.wrapping_mul(u64::from(n))) & !x & HI
}

/// The bytes that end a run for [`plain_run`]: those equal to one of
/// `EQ`, the controls (< 0x20) when `CONTROLS`, the bytes >= 0x80 when
/// `HIGH`. Constants, so each set's word test is unrolled.
pub(crate) trait Stops {
    const EQ: &'static [u8];
    const CONTROLS: bool;
    const HIGH: bool;

    /// The byte ends a run. (A fold, not `contains`: that is a memchr
    /// call per byte; this unrolls over the constant set.)
    #[inline(always)]
    fn hit(c: u8) -> bool {
        Self::EQ.iter().fold(false, |a, &e| a | (e == c))
            || (Self::CONTROLS && c < 0x20)
            || (Self::HIGH && c >= 0x80)
    }

    /// The high bit of each of the eight bytes of `x` (little-endian)
    /// that ends a run, maybe of bytes above one; the lowest set bit is
    /// the first such byte, 0 when there is none.
    #[inline(always)]
    fn mask(x: u64) -> u64 {
        let mut m = 0u64;
        for &e in Self::EQ {
            m |= below(x ^ LO.wrapping_mul(u64::from(e)), 1);
        }
        if Self::CONTROLS {
            m |= below(x, 0x20);
        }
        if Self::HIGH {
            m |= x & HI;
        }
        m
    }
}

/// [`append_quote`] / [`quote_len`]'s bytes written one for one end at
/// these (HTML-safe).
pub(crate) struct QuoteHtml;
impl Stops for QuoteHtml {
    const EQ: &'static [u8] = b"\"\\<>&";
    const CONTROLS: bool = true;
    const HIGH: bool = true;
}

/// The same with `SetEscapeHTML(false)`.
pub(crate) struct QuoteNoHtml;
impl Stops for QuoteNoHtml {
    const EQ: &'static [u8] = b"\"\\";
    const CONTROLS: bool = true;
    const HIGH: bool = true;
}

/// The bytes inside a string that encode.rs's `compact_raw` doesn't copy
/// without a look: the quote, the backslash, `<` `>` `&` and 0xe2
/// (U+2028 / U+2029 start with it).
pub(crate) struct RawHtml;
impl Stops for RawHtml {
    const EQ: &'static [u8] = b"\"\\<>&\xe2";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// The same with `SetEscapeHTML(false)`.
pub(crate) struct RawNoHtml;
impl Stops for RawNoHtml {
    const EQ: &'static [u8] = b"\"\\\xe2";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// The bytes seg.rs's `parse_string` loop acts on: a quote, a backslash,
/// a control (every other byte, 0x7f and up included, passes it as it
/// is).
pub(crate) struct SegString;
impl Stops for SegString {
    const EQ: &'static [u8] = b"\"\\";
    const CONTROLS: bool = true;
    const HIGH: bool = false;
}

/// A quote alone.
pub(crate) struct Quote;
impl Stops for Quote {
    const EQ: &'static [u8] = b"\"";
    const CONTROLS: bool = false;
    const HIGH: bool = false;
}

/// The index of the first byte at or after `from` that ends a run (see
/// [`Stops`]), `b.len()` (or `from` past it) when none does: the first
/// eight bytes one by one (a short run, as in dense escaped text, ends
/// there), then eight bytes a step, the stop's place in its word from
/// the word's mask, the last bytes one by one.
#[inline]
pub(crate) fn plain_run<S: Stops>(b: &[u8], from: usize) -> usize {
    let rest = tail(b, from);
    let (head, rest) = rest.split_at_checked(8).unwrap_or((rest, &[]));
    if let Some(p) = head.iter().position(|&c| S::hit(c)) {
        return add(from, p);
    }
    let mut off = add(from, head.len());
    for w in rest.as_chunks::<8>().0 {
        let m = S::mask(u64::from_le_bytes(*w));
        if m != 0 {
            match usize::try_from(m.trailing_zeros() / 8) {
                Ok(k) => return add(off, k),
                Err(_) => break,
            }
        }
        off = add(off, 8);
    }
    tail(b, off)
        .iter()
        .position(|&c| S::hit(c))
        .map_or(b.len().max(from), |p| add(off, p))
}

/// [`plain_run`] over the quoting stops of `html`.
#[inline]
fn quote_run(src: &[u8], from: usize, html: bool) -> usize {
    if html {
        plain_run::<QuoteHtml>(src, from)
    } else {
        plain_run::<QuoteNoHtml>(src, from)
    }
}

/// Go `ConsumeWhitespace` (decode.go:33).
pub(crate) fn consume_whitespace(b: &[u8]) -> usize {
    b.iter()
        .take_while(|&&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .count()
}

/// Go `ConsumeNull` / `ConsumeFalse` / `ConsumeTrue` (decode.go:43-75).
pub(crate) fn consume_exact(b: &[u8], lit: &[u8]) -> usize {
    if b.starts_with(lit) {
        lit.len()
    } else {
        0
    }
}

/// Go `ConsumeLiteral` (decode.go:76).
pub(crate) fn consume_literal(b: &[u8], lit: &[u8]) -> (usize, Result<(), WireError>) {
    for (i, (&c, &l)) in b.iter().zip(lit.iter()).enumerate() {
        if c != l {
            let where_ = format!(
                "in literal {} (expecting {})",
                String::from_utf8_lossy(lit),
                crate::strconv::quote_rune(char::from(l))
            );
            return (i, Err(invalid_character(tail(b, i), &where_)));
        }
    }
    if b.len() < lit.len() {
        return (b.len(), Err(WireError::UnexpectedEof));
    }
    (lit.len(), Ok(()))
}

/// Go `ConsumeSimpleString` (decode.go:97): the length of a string without
/// escapes or non-ASCII, or 0.
pub(crate) fn consume_simple_string(b: &[u8]) -> usize {
    if at(b, 0) != Some(b'"') {
        return 0;
    }
    let mut n = 1usize;
    while let Some(c) = at(b, n) {
        if c >= utf8::RUNE_SELF || escape_ascii(c) {
            break;
        }
        n = add(n, 1);
    }
    if at(b, n) == Some(b'"') {
        return add(n, 1);
    }
    0
}

fn parse_hex_u16(b: &[u8]) -> Option<u16> {
    if b.len() != 4 {
        return None;
    }
    let mut v: u16 = 0;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => c.wrapping_sub(b'0'),
            b'a'..=b'f' => c.wrapping_sub(b'a').wrapping_add(10),
            b'A'..=b'F' => c.wrapping_sub(b'A').wrapping_add(10),
            _ => return None,
        };
        v = v.wrapping_mul(16).wrapping_add(u16::from(d));
    }
    Some(v)
}

/// Go `hasEscapedUTF16Prefix` (decode.go:390).
fn has_escaped_utf16_prefix(b: &[u8], lower_surrogate_half: bool) -> bool {
    for (i, &c) in b.iter().enumerate() {
        let hex = c.is_ascii_hexdigit();
        let bad = match i {
            0 => c != b'\\',
            1 => c != b'u',
            2 => (lower_surrogate_half && c != b'd' && c != b'D') || !hex,
            3 => {
                (lower_surrogate_half && !(b'c'..=b'f').contains(&c) && !(b'C'..=b'F').contains(&c))
                    || !hex
            }
            4 | 5 => !hex,
            _ => false,
        };
        if bad {
            return false;
        }
    }
    true
}

fn is_surrogate(r: u32) -> bool {
    (0xD800..0xE000).contains(&r)
}

/// Go `utf16.DecodeRune`: the pair's rune, or `RuneError`.
fn decode_surrogates(r1: u32, r2: u32) -> char {
    if (0xD800..0xDC00).contains(&r1) && (0xDC00..0xE000).contains(&r2) {
        let v = ((r1.wrapping_sub(0xD800)) << 10 | r2.wrapping_sub(0xDC00)).wrapping_add(0x10000);
        return char::from_u32(v).unwrap_or(utf8::RUNE_ERROR);
    }
    utf8::RUNE_ERROR
}

/// Go `ConsumeStringResumable` (decode.go:123) with `validateUTF8 =
/// false` (v1's AllowInvalidUTF8): `(n, result)`; on `UnexpectedEof` `n`
/// is the offset to resume from.
pub(crate) fn consume_string_resumable(b: &[u8], resume: usize) -> (usize, Result<(), WireError>) {
    let mut n = resume;
    if resume == 0 {
        match at(b, 0) {
            None => return (n, Err(WireError::UnexpectedEof)),
            Some(b'"') => n = 1,
            Some(_) => {
                return (
                    n,
                    Err(invalid_character(b, "at start of string (expecting '\"')")),
                )
            }
        }
    }
    while n < b.len() {
        while let Some(c) = at(b, n) {
            if (b' '..utf8::RUNE_SELF).contains(&c) && c != b'\\' && c != b'"' {
                n = add(n, 1);
            } else {
                break;
            }
        }
        let Some(c) = at(b, n) else {
            return (n, Err(WireError::UnexpectedEof));
        };
        if c == b'"' {
            return (add(n, 1), Ok(()));
        }
        let (r, rn) = utf8::decode_rune(tail(b, n));
        if rn > 1 {
            n = add(n, rn);
        } else if r == '\\' {
            let resume_at = n;
            let Some(e) = at(b, add(n, 1)) else {
                return (resume_at, Err(WireError::UnexpectedEof));
            };
            match e {
                b'/' | b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => n = add(n, 2),
                b'u' => {
                    if b.len() < add(n, 6) {
                        if has_escaped_utf16_prefix(tail(b, n), false) {
                            return (resume_at, Err(WireError::UnexpectedEof));
                        }
                        return (n, Err(invalid_escape(tail(b, n))));
                    }
                    let esc = b.get(n..add(n, 6)).unwrap_or_default();
                    if parse_hex_u16(esc.get(2..6).unwrap_or_default()).is_none() {
                        return (n, Err(invalid_escape(esc)));
                    }
                    // validateUTF8 is off: surrogates are not checked here.
                    n = add(n, 6);
                }
                _ => {
                    return (
                        n,
                        Err(invalid_escape(b.get(n..add(n, 2)).unwrap_or_default())),
                    )
                }
            }
        } else if r == utf8::RUNE_ERROR {
            if !utf8::full_rune(tail(b, n)) {
                return (n, Err(WireError::UnexpectedEof));
            }
            n = add(n, 1);
        } else if u32::from(r) < 0x20 {
            return (
                n,
                Err(invalid_character(
                    tail(b, n),
                    "in string (expecting non-control character)",
                )),
            );
        } else {
            // Go panics ("BUG: unhandled character"); unreachable: every
            // other byte was consumed above.
            n = add(n, 1);
        }
    }
    (n, Err(WireError::UnexpectedEof))
}

/// Go `AppendUnquote` (decode.go:257): the unquoted string, invalid UTF-8
/// and lone surrogates as U+FFFD. The error is dropped (`UnquoteMayCopy`,
/// decode.go:413).
pub(crate) fn unquote(src: &[u8]) -> Vec<u8> {
    let mut dst: Vec<u8> = Vec::with_capacity(src.len());
    if at(src, 0) != Some(b'"') {
        return dst;
    }
    let (mut i, mut n) = (1usize, 1usize);
    let push = |dst: &mut Vec<u8>, from: usize, to: usize| {
        dst.extend_from_slice(src.get(from..to).unwrap_or_default())
    };
    while n < src.len() {
        while let Some(c) = at(src, n) {
            if (b' '..utf8::RUNE_SELF).contains(&c) && c != b'\\' && c != b'"' {
                n = add(n, 1);
            } else {
                break;
            }
        }
        let Some(c) = at(src, n) else {
            push(&mut dst, i, n);
            return dst;
        };
        if c == b'"' {
            push(&mut dst, i, n);
            return dst;
        }
        let (r, rn) = utf8::decode_rune(tail(src, n));
        if rn > 1 {
            n = add(n, rn);
        } else if r == '\\' {
            push(&mut dst, i, n);
            let Some(e) = at(src, add(n, 1)) else {
                return dst;
            };
            match e {
                b'"' | b'\\' | b'/' => {
                    dst.push(e);
                    n = add(n, 2);
                }
                b'b' | b'f' | b'n' | b'r' | b't' => {
                    dst.push(match e {
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        _ => b'\t',
                    });
                    n = add(n, 2);
                }
                b'u' => {
                    let Some(v1) = src.get(add(n, 2)..add(n, 6)).and_then(parse_hex_u16) else {
                        return dst;
                    };
                    n = add(n, 6);
                    let mut r = char::from_u32(u32::from(v1));
                    if is_surrogate(u32::from(v1)) {
                        r = Some(utf8::RUNE_ERROR);
                        let next = src.get(n..add(n, 6));
                        if let Some(next) = next {
                            if next.first() == Some(&b'\\') && next.get(1) == Some(&b'u') {
                                if let Some(v2) = next.get(2..6).and_then(parse_hex_u16) {
                                    let d = decode_surrogates(u32::from(v1), u32::from(v2));
                                    if d != utf8::RUNE_ERROR {
                                        r = Some(d);
                                        n = add(n, 6);
                                    }
                                }
                            }
                        } else if has_escaped_utf16_prefix(tail(src, n), true) {
                            utf8::append_rune(&mut dst, utf8::RUNE_ERROR);
                            return dst;
                        }
                    }
                    utf8::append_rune(&mut dst, r.unwrap_or(utf8::RUNE_ERROR));
                }
                _ => return dst,
            }
            i = n;
        } else if r == utf8::RUNE_ERROR {
            push(&mut dst, i, n);
            if !utf8::full_rune(tail(src, n)) {
                return dst;
            }
            utf8::append_rune(&mut dst, utf8::RUNE_ERROR);
            n = add(n, rn);
            i = n;
        } else {
            // A control character (Go returns an error).
            push(&mut dst, i, n);
            return dst;
        }
    }
    push(&mut dst, i, n);
    dst
}

/// Go `ConsumeSimpleNumber` (decode.go:426).
pub(crate) fn consume_simple_number(b: &[u8]) -> usize {
    let mut n = 1usize;
    match at(b, 0) {
        None => return 0,
        Some(b'0') => {}
        Some(b'1'..=b'9') => {
            while at(b, n).is_some_and(|c| c.is_ascii_digit()) {
                n = add(n, 1);
            }
        }
        Some(_) => return 0,
    }
    match at(b, n) {
        None => n,
        Some(b'.' | b'e' | b'E') => 0,
        Some(_) => n,
    }
}

/// Go `ConsumeNumberState` (decode.go:446).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NumState {
    Init,
    BeforeInteger,
    WithinInteger,
    BeforeFractional,
    WithinFractional,
    BeforeExponent,
    WithinExponent,
}

fn digits(b: &[u8], mut n: usize) -> usize {
    while at(b, n).is_some_and(|c| c.is_ascii_digit()) {
        n = add(n, 1);
    }
    n
}

/// Go `ConsumeNumberResumable` (decode.go:472).
pub(crate) fn consume_number_resumable(
    b: &[u8],
    resume: usize,
    state: NumState,
) -> (usize, NumState, Result<(), WireError>) {
    let mut n = resume;
    let mut state = state;
    #[derive(PartialEq)]
    enum Go {
        Integer,
        Fractional,
        Exponent,
    }
    let mut start = Go::Integer;
    if state > NumState::Init {
        if matches!(
            state,
            NumState::WithinInteger | NumState::WithinFractional | NumState::WithinExponent
        ) {
            n = digits(b, n);
            if n >= b.len() {
                return (n, state, Ok(()));
            }
            state = match state {
                NumState::WithinInteger => NumState::BeforeFractional,
                NumState::WithinFractional => NumState::BeforeExponent,
                _ => NumState::Init, // past the exponent: done
            };
        }
        match state {
            NumState::BeforeInteger => start = Go::Integer,
            NumState::BeforeFractional => start = Go::Fractional,
            NumState::BeforeExponent => start = Go::Exponent,
            _ => return (n, state, Ok(())),
        }
    }
    if start == Go::Integer {
        let resume_at = n;
        if at(b, 0) == Some(b'-') {
            n = add(n, 1);
        }
        match at(b, n) {
            None => {
                return (
                    resume_at,
                    NumState::BeforeInteger,
                    Err(WireError::UnexpectedEof),
                )
            }
            Some(b'0') => {
                n = add(n, 1);
                state = NumState::BeforeFractional;
            }
            Some(b'1'..=b'9') => {
                n = digits(b, add(n, 1));
                state = NumState::WithinInteger;
            }
            Some(_) => {
                return (
                    n,
                    state,
                    Err(invalid_character(tail(b, n), "in number (expecting digit)")),
                )
            }
        }
        start = Go::Fractional;
    }
    if start == Go::Fractional {
        if at(b, n) == Some(b'.') {
            let resume_at = n;
            n = add(n, 1);
            match at(b, n) {
                None => {
                    return (
                        resume_at,
                        NumState::BeforeFractional,
                        Err(WireError::UnexpectedEof),
                    )
                }
                Some(b'0'..=b'9') => n = add(n, 1),
                Some(_) => {
                    return (
                        n,
                        state,
                        Err(invalid_character(tail(b, n), "in number (expecting digit)")),
                    )
                }
            }
            n = digits(b, n);
            state = NumState::WithinFractional;
        }
        start = Go::Exponent;
    }
    if start == Go::Exponent && matches!(at(b, n), Some(b'e' | b'E')) {
        let resume_at = n;
        n = add(n, 1);
        if matches!(at(b, n), Some(b'-' | b'+')) {
            n = add(n, 1);
        }
        match at(b, n) {
            None => {
                return (
                    resume_at,
                    NumState::BeforeExponent,
                    Err(WireError::UnexpectedEof),
                )
            }
            Some(b'0'..=b'9') => n = add(n, 1),
            Some(_) => {
                return (
                    n,
                    state,
                    Err(invalid_character(tail(b, n), "in number (expecting digit)")),
                )
            }
        }
        n = digits(b, n);
        state = NumState::WithinExponent;
    }
    (n, state, Ok(()))
}

/// Go `ParseUint` (decode.go:593): `(value, ok)`, `(u64::MAX, false)` on
/// overflow.
pub(crate) fn parse_uint(b: &[u8]) -> (u64, bool) {
    const UNSAFE_WIDTH: usize = 20;
    let mut v: u64 = 0;
    let mut n = 0usize;
    while let Some(c) = at(b, n) {
        if !c.is_ascii_digit() {
            break;
        }
        v = v
            .wrapping_mul(10)
            .wrapping_add(u64::from(c.wrapping_sub(b'0')));
        n = add(n, 1);
    }
    if n == 0 || b.len() != n || (at(b, 0) == Some(b'0') && b != b"0") {
        return (0, false);
    }
    if n >= UNSAFE_WIDTH
        && (at(b, 0) != Some(b'1') || v < 10_000_000_000_000_000_000 || n > UNSAFE_WIDTH)
    {
        return (u64::MAX, false);
    }
    (v, true)
}

/// Go `AppendQuote` (encode.go:65) with v1's flags: EscapeForHTML (when
/// `html`; `Encoder.SetEscapeHTML(false)` turns only it off), EscapeForJS,
/// AllowInvalidUTF8 (each invalid byte becomes U+FFFD).
pub(crate) fn append_quote(dst: &mut Vec<u8>, src: &[u8], html: bool) {
    dst.reserve(add(src.len(), 2));
    dst.push(b'"');
    let (mut i, mut n) = (0usize, 0usize);
    loop {
        // The bytes the loop below would pass over one by one.
        n = quote_run(src, n, html);
        let Some(c) = at(src, n) else {
            break;
        };
        if c < utf8::RUNE_SELF {
            n = add(n, 1);
            if !escape_ascii(c) || (!html && matches!(c, b'&' | b'<' | b'>')) {
                continue;
            }
            dst.extend_from_slice(src.get(i..n.saturating_sub(1)).unwrap_or_default());
            append_escaped_ascii(dst, c);
            i = n;
            continue;
        }
        let (r, rn) = utf8::decode_rune(tail(src, n));
        n = add(n, rn);
        if r != utf8::RUNE_ERROR && r != '\u{2028}' && r != '\u{2029}' {
            continue;
        }
        if r == utf8::RUNE_ERROR && rn == 1 {
            dst.extend_from_slice(src.get(i..n.saturating_sub(rn)).unwrap_or_default());
            dst.extend_from_slice("\u{FFFD}".as_bytes());
            i = n;
        } else if r == '\u{2028}' || r == '\u{2029}' {
            dst.extend_from_slice(src.get(i..n.saturating_sub(rn)).unwrap_or_default());
            append_escaped_utf16(dst, u32::from(r));
            i = n;
        }
    }
    dst.extend_from_slice(src.get(i..n).unwrap_or_default());
    dst.push(b'"');
}

/// [`append_quote`] byte by byte, as it was before [`plain_run`]: the
/// oracle of the equivalence tests.
#[cfg(test)]
pub(crate) fn append_quote_bytewise(dst: &mut Vec<u8>, src: &[u8], html: bool) {
    dst.reserve(add(src.len(), 2));
    dst.push(b'"');
    let (mut i, mut n) = (0usize, 0usize);
    while let Some(c) = at(src, n) {
        if c < utf8::RUNE_SELF {
            n = add(n, 1);
            if !escape_ascii(c) || (!html && matches!(c, b'&' | b'<' | b'>')) {
                continue;
            }
            dst.extend_from_slice(src.get(i..n.saturating_sub(1)).unwrap_or_default());
            append_escaped_ascii(dst, c);
            i = n;
            continue;
        }
        let (r, rn) = utf8::decode_rune(tail(src, n));
        n = add(n, rn);
        if r != utf8::RUNE_ERROR && r != '\u{2028}' && r != '\u{2029}' {
            continue;
        }
        if r == utf8::RUNE_ERROR && rn == 1 {
            dst.extend_from_slice(src.get(i..n.saturating_sub(rn)).unwrap_or_default());
            dst.extend_from_slice("\u{FFFD}".as_bytes());
            i = n;
        } else if r == '\u{2028}' || r == '\u{2029}' {
            dst.extend_from_slice(src.get(i..n.saturating_sub(rn)).unwrap_or_default());
            append_escaped_utf16(dst, u32::from(r));
            i = n;
        }
    }
    dst.extend_from_slice(src.get(i..n).unwrap_or_default());
    dst.push(b'"');
}

/// The length [`append_quote`] appends for `src` (the quotes included),
/// so a buffer can grow once by exactly that.
pub(crate) fn quote_len(src: &[u8], html: bool) -> usize {
    let mut out = 2usize;
    let mut n = 0usize;
    loop {
        // The bytes written one for one.
        let r = quote_run(src, n, html);
        out = add(out, r.saturating_sub(n));
        n = r;
        let Some(c) = at(src, n) else {
            break;
        };
        if c < utf8::RUNE_SELF {
            n = add(n, 1);
            if !escape_ascii(c) || (!html && matches!(c, b'&' | b'<' | b'>')) {
                out = add(out, 1);
                continue;
            }
            let w = match c {
                b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 2,
                _ => 6,
            };
            out = add(out, w);
            continue;
        }
        let (r, rn) = utf8::decode_rune(tail(src, n));
        n = add(n, rn);
        out = add(
            out,
            if r == utf8::RUNE_ERROR && rn == 1 {
                "\u{FFFD}".len()
            } else if r == '\u{2028}' || r == '\u{2029}' {
                6
            } else {
                rn
            },
        );
    }
    out
}

/// [`quote_len`] byte by byte, as it was before [`plain_run`]: the oracle
/// of the equivalence tests.
#[cfg(test)]
pub(crate) fn quote_len_bytewise(src: &[u8], html: bool) -> usize {
    let mut out = 2usize;
    let mut n = 0usize;
    while let Some(c) = at(src, n) {
        if c < utf8::RUNE_SELF {
            n = add(n, 1);
            if !escape_ascii(c) || (!html && matches!(c, b'&' | b'<' | b'>')) {
                out = add(out, 1);
                continue;
            }
            let w = match c {
                b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 2,
                _ => 6,
            };
            out = add(out, w);
            continue;
        }
        let (r, rn) = utf8::decode_rune(tail(src, n));
        n = add(n, rn);
        out = add(
            out,
            if r == utf8::RUNE_ERROR && rn == 1 {
                "\u{FFFD}".len()
            } else if r == '\u{2028}' || r == '\u{2029}' {
                6
            } else {
                rn
            },
        );
    }
    out
}

/// Go `appendEscapedASCII` (encode.go:112).
fn append_escaped_ascii(dst: &mut Vec<u8>, c: u8) {
    match c {
        b'"' | b'\\' => dst.extend_from_slice(&[b'\\', c]),
        0x08 => dst.extend_from_slice(b"\\b"),
        0x0c => dst.extend_from_slice(b"\\f"),
        b'\n' => dst.extend_from_slice(b"\\n"),
        b'\r' => dst.extend_from_slice(b"\\r"),
        b'\t' => dst.extend_from_slice(b"\\t"),
        _ => append_escaped_utf16(dst, u32::from(c)),
    }
}

/// Go `appendEscapedUTF16` (encode.go:142).
fn append_escaped_utf16(dst: &mut Vec<u8>, x: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    dst.extend_from_slice(b"\\u");
    for shift in [12u32, 8, 4, 0] {
        let d = usize::try_from((x >> shift) & 0xf).unwrap_or(0);
        dst.push(HEX.get(d).copied().unwrap_or(b'0'));
    }
}

/// Go `jsontext.Kind.normalize` (token.go:694): the kind of a value
/// starting with `c`, 0 when none.
pub(crate) fn kind(c: u8) -> u8 {
    match c {
        b'n' | b'f' | b't' | b'"' | b'{' | b'}' | b'[' | b']' => c,
        b'-' | b'0'..=b'9' => b'0',
        _ => 0,
    }
}

/// The syntax error message as v1 reports it (`transformSyntacticError`,
/// v2_scanner.go:56): " (expecting ...)" cut unless in a literal, then
/// `syntaxErrorReplacer` (v2_scanner.go:85).
pub(crate) fn v1_message(msg: &str) -> String {
    let mut msg = msg.to_string();
    if let Some(i) = msg.find(" (expecting") {
        if !msg.contains(" in literal") {
            msg.truncate(i);
        }
    }
    const PAIRS: [(&str, &str); 5] = [
        ("object name", "object key"),
        ("at start of value", "looking for beginning of value"),
        (
            "at start of string",
            "looking for beginning of object key string",
        ),
        ("after object value", "after object key:value pair"),
        ("in number", "in numeric literal"),
    ];
    // strings.Replacer: at each position the first pattern (in argument
    // order) that matches; no overlaps.
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg.as_str();
    'outer: while !rest.is_empty() {
        for (old, new) in PAIRS {
            if let Some(r) = rest.strip_prefix(old) {
                out.push_str(new);
                rest = r;
                continue 'outer;
            }
        }
        let mut chars = rest.chars();
        if let Some(c) = chars.next() {
            out.push(c);
        }
        rest = chars.as_str();
    }
    out
}

/// The inputs of the [`plain_run`] equivalence tests (here, in
/// encode.rs and seg.rs): every helper that skips runs against its
/// byte-by-byte original on the same bytes. Fixed seed, no dependency.
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]
pub(crate) mod equiv {
    /// The bytes some helper treats apart: quote, backslash, `<` `>` `&`,
    /// the controls' edges and the escapes' letters, 0x7e / 0x7f, the
    /// U+2028 / U+2029 bytes, other UTF-8 and invalid bytes.
    pub(crate) const SPECIALS: &[u8] = &[
        b'"', b'\\', b'<', b'>', b'&', 0x00, 0x08, 0x0c, b'\n', b'\r', b'\t', 0x1f, 0x20, 0x7e,
        0x7f, 0x80, 0xa8, 0xa9, 0xc3, 0xe2, 0xf0, 0xff, b'/', b'u', b'n', b'0', b'd', b'8',
    ];

    /// xorshift64 (Marsaglia), a fixed seed.
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn new() -> Self {
            Rng(0x9e37_79b9_7f4a_7c15)
        }
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        /// 0..n.
        pub(crate) fn below(&mut self, n: usize) -> usize {
            (self.next() % (n.max(1) as u64)) as usize
        }
    }

    /// Every input: calls `f` on each.
    pub(crate) fn inputs(mut f: impl FnMut(&[u8])) {
        // Lengths 0..=64: plain bytes with one special at every offset
        // (every run boundary mod 8 and at each word's end), and with the
        // U+2028 / U+2029 sequences, whole or cut short, at every offset
        // (cut at the input's end too).
        let seqs: [&[u8]; 6] = [
            &[0xe2],
            &[0xe2, 0x80],
            &[0xe2, 0x80, 0xa8],
            &[0xe2, 0x80, 0xa9],
            &[0xe2, 0x80, 0x41],
            &[0xe2, 0x81, 0xa8],
        ];
        for len in 0..=64usize {
            let base = vec![b'a'; len];
            f(&base);
            for p in 0..len {
                for &s in SPECIALS {
                    let mut v = base.clone();
                    v[p] = s;
                    f(&v);
                }
                for seq in seqs {
                    let mut v = base.clone();
                    for (k, &c) in seq.iter().enumerate() {
                        if let Some(b) = v.get_mut(p + k) {
                            *b = c;
                        }
                    }
                    f(&v);
                }
            }
            // Two specials: a quote or backslash then another special at
            // every later offset.
            for p in 0..len.min(17) {
                for q in p + 1..len {
                    for (a, b) in [b'\\', b'"', 0xe2].into_iter().zip([b'"', b'\\', 0x80]) {
                        let mut v = base.clone();
                        v[p] = a;
                        v[q] = b;
                        f(&v);
                    }
                }
            }
        }
        // Every string over small alphabets.
        for (alpha, max) in [
            (&b"a\"\\"[..], 9usize),
            (&b"a\\u0"[..], 7),
            (&[b'a', 0xe2, 0x80, 0xa8, b'"'][..], 6),
            (&[b'<', 0x01, 0xff, b'"', b'\\'][..], 6),
        ] {
            for len in 0..=max {
                let mut idx = vec![0usize; len];
                loop {
                    let v: Vec<u8> = idx.iter().map(|&k| alpha[k]).collect();
                    f(&v);
                    let mut k = 0;
                    loop {
                        if k == len {
                            break;
                        }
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
        // Long random strings: long plain runs (ASCII and multi-byte)
        // with rare specials, and dense ones.
        let mut rng = Rng::new();
        for n in 0..3000usize {
            let len = rng.below(if n % 10 == 0 { 20_000 } else { 600 });
            let dense = n % 3 == 0;
            let mut v = Vec::with_capacity(len);
            while v.len() < len {
                match rng.below(if dense { 4 } else { 60 }) {
                    0 => v.push(SPECIALS[rng.below(SPECIALS.len())]),
                    1 => v.extend_from_slice("\u{2028}".as_bytes()),
                    2 => v.extend_from_slice("\u{e9}\u{2029}".as_bytes()),
                    3 => v.extend_from_slice(b"\\u00e9"),
                    _ => v.push(b'a' + (rng.below(26) as u8)),
                }
            }
            f(&v);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::as_conversions
)]
mod tests {
    use super::*;

    /// No stop at all.
    struct NoStops;
    impl Stops for NoStops {
        const EQ: &'static [u8] = b"";
        const CONTROLS: bool = false;
        const HIGH: bool = false;
    }

    /// `S::hit` as written out per set, independent of the trait's code.
    fn spelled<S: Stops>(c: u8) -> bool {
        S::EQ.contains(&c) || (S::CONTROLS && c <= 0x1f) || (S::HIGH && c > 0x7f)
    }

    fn first_stop<S: Stops>(s: &[u8], from: usize) -> usize {
        s.iter()
            .enumerate()
            .skip(from)
            .find(|&(_, &c)| spelled::<S>(c))
            .map_or(s.len().max(from), |(k, _)| k)
    }

    fn run_case<S: Stops>(s: &[u8], froms: &[usize]) {
        for &from in froms {
            assert_eq!(
                plain_run::<S>(s, from),
                first_stop::<S>(s, from),
                "{s:?} {from} {:?}",
                S::EQ
            );
        }
    }

    /// `plain_run` = the first stop found byte by byte, for every stop
    /// set, from every offset mod 8 (and two words in), the input's end
    /// and past it.
    #[test]
    fn plain_run_is_the_first_stop() {
        let mut count = 0usize;
        equiv::inputs(|s| {
            let mut froms: Vec<usize> = (0..=17).collect();
            froms.extend([s.len() / 2, s.len().saturating_sub(1), s.len(), s.len() + 1]);
            run_case::<QuoteHtml>(s, &froms);
            run_case::<QuoteNoHtml>(s, &froms);
            run_case::<RawHtml>(s, &froms);
            run_case::<RawNoHtml>(s, &froms);
            run_case::<SegString>(s, &froms);
            run_case::<Quote>(s, &froms);
            run_case::<NoStops>(s, &froms);
            count += 1;
        });
        assert!(count > 200_000, "{count}");
    }

    fn word_case<S: Stops>() {
        for c in 0..=255u8 {
            assert_eq!(S::hit(c), spelled::<S>(c), "{c} {:?}", S::EQ);
            for lane in 0..8 {
                for fill in 0..=255u8 {
                    let mut w = [fill; 8];
                    w[lane] = c;
                    let m = S::mask(u64::from_le_bytes(w));
                    let first = w.iter().position(|&b| spelled::<S>(b));
                    match first {
                        None => assert_eq!(m, 0, "{w:?} {:?}", S::EQ),
                        Some(k) => {
                            assert_eq!(m.trailing_zeros() / 8, k as u32, "{w:?} {:?}", S::EQ)
                        }
                    }
                }
            }
        }
    }

    /// A word's mask: 0 exactly when no byte stops, else its lowest bit
    /// in the first stop's byte, for every byte value at every lane next
    /// to every other value (the borrow).
    #[test]
    fn word_mask_every_byte_and_lane() {
        word_case::<QuoteHtml>();
        word_case::<QuoteNoHtml>();
        word_case::<RawHtml>();
        word_case::<RawNoHtml>();
        word_case::<SegString>();
        word_case::<Quote>();
        word_case::<NoStops>();
    }

    /// `quote_len` / `append_quote` = their byte-by-byte originals, both
    /// modes, every input.
    #[test]
    fn quote_matches_bytewise() {
        equiv::inputs(|s| {
            for html in [true, false] {
                let mut want = b"prefix".to_vec();
                append_quote_bytewise(&mut want, s, html);
                let mut got = b"prefix".to_vec();
                append_quote(&mut got, s, html);
                assert_eq!(got, want, "{s:?} {html}");
                assert_eq!(quote_len(s, html), quote_len_bytewise(s, html), "{s:?}");
                assert_eq!(quote_len(s, html), want.len() - 6, "{s:?} {html}");
            }
        });
    }
}
