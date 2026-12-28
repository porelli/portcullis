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
