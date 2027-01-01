//! strconv — Go's `strconv` (Go 1.27.4): `Quote` (used by the error texts of
//! `net/netip` that quote their input, and `NumError`), `ParseInt`, `ParseUint`, `Atoi`,
//! and `FormatFloat` (mcp-gate: JCS numbers, `jcs.NumberToJSON`).

mod tables {
    include!("strconv_isprint.rs");
}

const LOWERHEX: &[u8; 16] = b"0123456789abcdef";

/// Go `strconv.Quote` (`src/strconv/quote.go:121`, via `quoteWith` :23 and
/// `appendQuotedWith` :31). A Rust `&str` is always valid UTF-8, so Go's
/// `width == 1 && r == utf8.RuneError` branch (a lone invalid byte, :41)
/// cannot happen here.
pub fn quote(s: &str) -> String {
    let mut buf = String::with_capacity(s.len().saturating_add(2));
    buf.push('"');
    for r in s.chars() {
        append_escaped_rune(&mut buf, r, '"');
    }
    buf.push('"');
    buf
}

fn push_hex_digit(buf: &mut String, nibble: u32) {
    let idx = usize::try_from(nibble & 0xf).unwrap_or(0);
    if let Some(&c) = LOWERHEX.get(idx) {
        buf.push(char::from(c));
    }
}

/// Go `appendEscapedRune` (`src/strconv/quote.go:64`) with
/// `ASCIIonly = false`, `graphicOnly = false`.
fn append_escaped_rune(buf: &mut String, r: char, quote: char) {
    if r == quote || r == '\\' {
        // always backslashed
        buf.push('\\');
        buf.push(r);
        return;
    }
    if is_print(r) {
        buf.push(r);
        return;
    }
    let code = u32::from(r);
    match r {
        '\u{07}' => buf.push_str("\\a"),
        '\u{08}' => buf.push_str("\\b"),
        '\u{0c}' => buf.push_str("\\f"),
        '\n' => buf.push_str("\\n"),
        '\r' => buf.push_str("\\r"),
        '\t' => buf.push_str("\\t"),
        '\u{0b}' => buf.push_str("\\v"),
        _ => {
            if code < 0x20 || code == 0x7f {
                buf.push_str("\\x");
                push_hex_digit(buf, code >> 4);
                push_hex_digit(buf, code);
            } else if code < 0x10000 {
                // A Rust char is always a valid rune, so Go's
                // `!utf8.ValidRune(r)` case (:105) cannot happen.
                buf.push_str("\\u");
                for shift in [12u32, 8, 4, 0] {
                    push_hex_digit(buf, code >> shift);
                }
            } else {
                buf.push_str("\\U");
                for shift in [28u32, 24, 20, 16, 12, 8, 4, 0] {
                    push_hex_digit(buf, code >> shift);
                }
            }
        }
    }
}

/// Go `strconv.QuoteRune` (`src/strconv/quote.go:163`, via `quoteRuneWith`
/// :27): `r` in single quotes, escaped as [`quote`] escapes it (a Rust
/// `char` is always a valid rune, so Go's `RuneError` substitution can't
/// apply).
pub fn quote_rune(r: char) -> String {
    let mut buf = String::with_capacity(8);
    buf.push('\'');
    append_escaped_rune(&mut buf, r, '\'');
    buf.push('\'');
    buf
}

/// Go `bsearch` (`src/strconv/quote.go:495`): the first index `i` with
/// `s[i] >= v`, and whether `s[i] == v`.
fn bsearch<T: Copy + Ord>(s: &[T], v: T) -> (usize, bool) {
    let i = s.partition_point(|&e| e < v);
    (i, s.get(i) == Some(&v))
}

/// Go `strconv.IsPrint` (`src/strconv/quote.go:518`).
pub fn is_print(r: char) -> bool {
    let r = u32::from(r);
    // Fast check for Latin-1
    if r <= 0xFF {
        if (0x20..=0x7E).contains(&r) {
            // All the ASCII is printable from space through DEL-1.
            return true;
        }
        if (0xA1..=0xFF).contains(&r) {
            // Similarly for ¡ through ÿ...
            return r != 0xAD; // ...except for the bizarre soft hyphen.
        }
        return false;
    }

    if let Ok(rr) = u16::try_from(r) {
        let (i, _) = bsearch(tables::IS_PRINT16, rr);
        if !in_pair(tables::IS_PRINT16, i, rr) {
            return false;
        }
        let (_, found) = bsearch(tables::IS_NOT_PRINT16, rr);
        return !found;
    }

    let (i, _) = bsearch(tables::IS_PRINT32, r);
    if !in_pair(tables::IS_PRINT32, i, r) {
        return false;
    }
    if r >= 0x20000 {
        return true;
    }
    let Ok(low) = u16::try_from(r.wrapping_sub(0x10000)) else {
        return false;
    };
    let (_, found) = bsearch(tables::IS_NOT_PRINT32, low);
    !found
}

/// Go's `i >= len(isPrint) || rr < isPrint[i&^1] || isPrint[i|1] < rr`
/// negated (`src/strconv/quote.go:542`).
fn in_pair<T: Copy + Ord>(table: &[T], i: usize, rr: T) -> bool {
    match (table.get(i & !1), table.get(i | 1)) {
        (Some(&lo), Some(&hi)) if i < table.len() => lo <= rr && rr <= hi,
        _ => false,
    }
}

/// Go `strconv.Quote` of a Go string that may hold invalid UTF-8
/// (`appendQuotedWith`, quote.go:31): each byte of an invalid sequence is
/// `\xNN` (quote.go:41), everything else as [`quote`].
pub fn quote_bytes(s: &[u8]) -> String {
    let mut buf = String::with_capacity(s.len().saturating_add(2));
    buf.push('"');
    let mut rest = s;
    while !rest.is_empty() {
        let (r, width) = crate::utf8::decode_rune(rest);
        if width == 1 && r == crate::utf8::RUNE_ERROR {
            buf.push_str("\\x");
            let b = rest.first().copied().unwrap_or(0);
            push_hex_digit(&mut buf, u32::from(b >> 4));
            push_hex_digit(&mut buf, u32::from(b));
        } else {
            append_escaped_rune(&mut buf, r, '"');
        }
        rest = rest.get(width.max(1)..).unwrap_or_default();
    }
    buf.push('"');
    buf
}

/// The reason of a [`NumError`] (`internal/strconv/atoi.go` `Error`, and
/// `strconv/number.go:280` `baseError` / `bitSizeError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumErrorKind {
    /// `value out of range`
    Range,
    /// `invalid syntax`
    Syntax,
    /// `invalid base <base>`
    Base(i64),
    /// `invalid bit size <bitSize>`
    BitSize(i64),
}

/// Go `strconv.NumError` (number.go:252): `strconv.<Func>: parsing
/// <Quote(Num)>: <Err>`. Go also returns a value with ErrRange (the
/// clamped bound); no caller here reads it, so it isn't kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumError {
    /// The failing function (`ParseInt`, `ParseUint`, `Atoi`).
    pub func: &'static str,
    /// The input.
    pub num: Vec<u8>,
    /// The reason.
    pub kind: NumErrorKind,
}

impl std::fmt::Display for NumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "strconv.{}: parsing {}: ",
            self.func,
            quote_bytes(&self.num)
        )?;
        match self.kind {
            NumErrorKind::Range => f.write_str("value out of range"),
            NumErrorKind::Syntax => f.write_str("invalid syntax"),
            NumErrorKind::Base(b) => write!(f, "invalid base {b}"),
            NumErrorKind::BitSize(b) => write!(f, "invalid bit size {b}"),
        }
    }
}

impl std::error::Error for NumError {}

/// Go `strconv.IntSize` on the image's 64-bit targets.
const INT_SIZE: i64 = 64;

/// Go `lower` (atoi.go:16).
fn lower(c: u8) -> u8 {
    c | 0x20 // 'x' - 'X'
}

/// Go `internal/strconv.ParseUint` (atoi.go:58) without the NumError
/// wrapping.
fn parse_uint_kind(s: &[u8], base: i64, bit_size: i64) -> Result<u64, NumErrorKind> {
    if s.is_empty() {
        return Err(NumErrorKind::Syntax);
    }
    let base0 = base == 0;
    let s0 = s;
    let mut s = s;
    let base: u64 = match base {
        2..=36 => base.unsigned_abs(),
        0 => {
            // Look for octal, hex prefix.
            let mut b = 10;
            if s.first() == Some(&b'0') {
                let c1 = s.get(1).copied().map(lower);
                if s.len() >= 3 && c1 == Some(b'b') {
                    b = 2;
                    s = s.get(2..).unwrap_or_default();
                } else if s.len() >= 3 && c1 == Some(b'o') {
                    b = 8;
                    s = s.get(2..).unwrap_or_default();
                } else if s.len() >= 3 && c1 == Some(b'x') {
                    b = 16;
                    s = s.get(2..).unwrap_or_default();
                } else {
                    b = 8;
                    s = s.get(1..).unwrap_or_default();
                }
            }
            b
        }
        _ => return Err(NumErrorKind::Base(base)),
    };
    let bit_size = match bit_size {
        0 => INT_SIZE,
        1..=64 => bit_size,
        _ => return Err(NumErrorKind::BitSize(bit_size)),
    };
    // Cutoff is the smallest number such that cutoff*base > maxUint64.
    let cutoff = u64::MAX.checked_div(base).unwrap_or(0).saturating_add(1);
    let max_val: u64 = if bit_size == 64 {
        u64::MAX
    } else {
        (1u64 << bit_size).wrapping_sub(1)
    };
    let mut underscores = false;
    let mut n: u64 = 0;
    for &c in s {
        let d: u8 = if c == b'_' && base0 {
            underscores = true;
            continue;
        } else if c.is_ascii_digit() {
            c.wrapping_sub(b'0')
        } else if lower(c).is_ascii_lowercase() {
            lower(c).wrapping_sub(b'a').wrapping_add(10)
        } else {
            return Err(NumErrorKind::Syntax);
        };
        if u64::from(d) >= base {
            return Err(NumErrorKind::Syntax);
        }
        if n >= cutoff {
            // n*base overflows
            return Err(NumErrorKind::Range);
        }
        n = n.wrapping_mul(base);
        let n1 = n.wrapping_add(u64::from(d));
        if n1 < n || n1 > max_val {
            // n+d overflows
            return Err(NumErrorKind::Range);
        }
        n = n1;
    }
    if underscores && !underscore_ok(s0) {
        return Err(NumErrorKind::Syntax);
    }
    Ok(n)
}

/// Go `strconv.ParseUint` (number.go:118).
pub fn parse_uint(s: &[u8], base: i64, bit_size: i64) -> Result<u64, NumError> {
    parse_uint_kind(s, base, bit_size).map_err(|kind| NumError {
        func: "ParseUint",
        num: s.to_vec(),
        kind,
    })
}

/// Go `internal/strconv.ParseInt` (atoi.go:172).
fn parse_int_kind(s: &[u8], base: i64, bit_size: i64) -> Result<i64, NumErrorKind> {
    let Some(&c0) = s.first() else {
        return Err(NumErrorKind::Syntax);
    };
    // Pick off leading sign.
    let (neg, rest) = match c0 {
        b'+' => (false, s.get(1..).unwrap_or_default()),
        b'-' => (true, s.get(1..).unwrap_or_default()),
        _ => (false, s),
    };
    // Convert unsigned and check range.
    let bit_size = if bit_size == 0 { INT_SIZE } else { bit_size };
    let un = match parse_uint_kind(rest, base, bit_size) {
        Ok(v) => v,
        // Go goes on with ParseUint's clamped value (maxVal): for bit size
        // 1, "-2" then parses as -1 with no error (atoi.go:189).
        Err(NumErrorKind::Range) => {
            if bit_size == 64 {
                u64::MAX
            } else {
                (1u64 << bit_size.clamp(1, 63)).wrapping_sub(1)
            }
        }
        Err(e) => return Err(e),
    };
    let shift = u32::try_from(bit_size.saturating_sub(1)).unwrap_or(63);
    let cutoff: u64 = 1u64 << shift.min(63);
    if !neg && un >= cutoff {
        return Err(NumErrorKind::Range);
    }
    if neg && un > cutoff {
        return Err(NumErrorKind::Range);
    }
    // un <= cutoff <= 1<<63: -int64(un) wraps only at 1<<63 = MinInt64.
    let n = un.cast_signed();
    Ok(if neg { n.wrapping_neg() } else { n })
}

/// Go `strconv.ParseInt` (number.go:137).
pub fn parse_int(s: &[u8], base: i64, bit_size: i64) -> Result<i64, NumError> {
    parse_int_kind(s, base, bit_size).map_err(|kind| NumError {
        func: "ParseInt",
        num: s.to_vec(),
        kind,
    })
}

/// Go `strconv.Atoi` (number.go:146, atoi.go:215; IntSize 64): the
/// small-integer fast path, else `ParseInt(s, 10, 0)`, with "Atoi" as the
/// error's function.
pub fn atoi(s: &[u8]) -> Result<i64, NumError> {
    let err = |kind| NumError {
        func: "Atoi",
        num: s.to_vec(),
        kind,
    };
    if !s.is_empty() && s.len() < 19 {
        // Fast path for small integers that fit int type.
        let mut digits = s;
        if let Some(b'-' | b'+') = s.first() {
            digits = s.get(1..).unwrap_or_default();
            if digits.is_empty() {
                return Err(err(NumErrorKind::Syntax));
            }
        }
        let mut n: i64 = 0;
        for &ch in digits {
            let d = ch.wrapping_sub(b'0');
            if d > 9 {
                return Err(err(NumErrorKind::Syntax));
            }
            // At most 18 digits: no overflow.
            n = n.wrapping_mul(10).wrapping_add(i64::from(d));
        }
        if s.first() == Some(&b'-') {
            n = n.wrapping_neg();
        }
        return Ok(n);
    }
    // Slow path for invalid, big, or underscored integers.
    parse_int_kind(s, 10, 0).map_err(err)
}

/// Go `underscoreOK` (atoi.go:240).
fn underscore_ok(s: &[u8]) -> bool {
    // saw tracks the last character (class) we saw: ^ for beginning of
    // number, 0 for a digit or base prefix, _ for an underscore, ! for
    // none of the above.
    let mut saw = b'^';
    let mut i = 0usize;
    let mut s = s;
    // Optional sign.
    if let Some(b'-' | b'+') = s.first() {
        s = s.get(1..).unwrap_or_default();
    }
    // Optional base prefix.
    let mut hex = false;
    if s.len() >= 2
        && s.first() == Some(&b'0')
        && s.get(1)
            .is_some_and(|&c| matches!(lower(c), b'b' | b'o' | b'x'))
    {
        i = 2;
        saw = b'0'; // base prefix counts as a digit for "underscore as digit separator"
        hex = s.get(1).is_some_and(|&c| lower(c) == b'x');
    }
    // Number proper.
    for &c in s.get(i..).unwrap_or_default() {
        // Digits are always okay.
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&lower(c))) {
            saw = b'0';
            continue;
        }
        // Underscore must follow digit.
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        // Underscore must also be followed by digit.
        if saw == b'_' {
            return false;
        }
        // Saw non-digit, non-underscore.
        saw = b'!';
    }
    saw != b'_'
}

// ------------------------------------------------------------ FormatFloat

const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";

/// Go `strconv.FormatFloat(f, fmt, prec, bitSize)`
/// (`src/internal/strconv/ftoa.go:59`, `ftoa64` / `ftoa32`, `fmtEFG`
/// :358, `fmtB`, `fmtX`): every format Go has (`'b'`, `'e'`, `'E'`,
/// `'f'`, `'g'`, `'G'`, `'x'`, `'X'`; any other byte is Go's `%<fmt>`),
/// any precision (-1 = the shortest digits that read back as `f`).
///
/// `bits` 32 formats `float32(f)` (rounded to nearest even, as Go's
/// conversion); every other value formats the float64, where Go panics
/// on anything but 64 (callers pass the constant). A non-ASCII `fmt` is a
/// raw byte in Go's string, which a `String` can't hold: callers pass an
/// ASCII constant.
///
/// The decimal digits come from Rust's float formatting, which is exact:
/// `{:e}` gives the shortest digits closest to the value (Go's
/// `shortFloat`), `{:.N}` / `{:.Ne}` the correctly rounded digits, ties
/// to even (Go's `fixedWidthFloat` and `decimal.Round`); the layout is
/// Go's `fmtEFG` verbatim. Pinned on every format by
/// `tests/vectors/strconv_float.json.gz`.
pub fn format_float(f: f64, fmt: u8, prec: i32, bits: u32) -> String {
    let prec = i64::from(prec);
    if f.is_nan() {
        return "NaN".to_owned();
    }
    let (b, exp_bits, mant_bits, bias, short_f32) = if bits == 32 {
        let g = to_f32(f);
        (u64::from(g.to_bits()), 8u32, 23u32, -127i64, Some(g))
    } else {
        (f.to_bits(), 11u32, 52u32, -1023i64, None)
    };
    let neg = b >> exp_bits.saturating_add(mant_bits) != 0;
    let exp_mask = (1u64 << exp_bits).wrapping_sub(1);
    let mut exp = (b >> mant_bits) & exp_mask;
    let mut mant = b & (1u64 << mant_bits).wrapping_sub(1);
    if exp == exp_mask {
        if mant != 0 {
            return "NaN".to_owned();
        }
        return if neg { "-Inf" } else { "+Inf" }.to_owned();
    }
    if exp == 0 {
        exp = 1;
    } else {
        mant |= 1u64 << mant_bits;
    }
    let exp = i64::try_from(exp).unwrap_or(0).saturating_add(bias);

    // Pick off easy binary, hex formats.
    if fmt == b'b' {
        return fmt_b(neg, mant, exp.saturating_sub(i64::from(mant_bits)));
    }
    if fmt == b'x' || fmt == b'X' {
        return fmt_x(prec, fmt, neg, mant, exp, mant_bits);
    }

    // Pick off zero.
    if mant == 0 {
        return fmt_efg(neg, &[], 0, prec, fmt, prec < 0);
    }

    // The magnitude, as the float type Go formats.
    let mag = |spec: FloatText| -> String {
        match short_f32 {
            Some(g) => spec.render_f32(g.abs()),
            None => spec.render_f64(f.abs()),
        }
    };

    // Negative precision means "only as much as needed to be exact."
    if prec < 0 {
        // Rust's shortest digits break a tie between two candidates
        // upwards (1424953923781206.25 → …206.3), Go's to the closest,
        // then even (…206.2, RFC 8785 Appendix B). The correctly rounded
        // value at the same length is Go's choice whenever it reads back
        // as f; else (an asymmetric interval at a power of two) the
        // shortest candidate is the only one.
        let shortest = mag(FloatText::Shortest);
        let (short_digits, _) = sci_digits(&shortest);
        let rounded = mag(FloatText::Exp(len_i64(&short_digits).saturating_sub(1)));
        let reads_back = match short_f32 {
            Some(g) => rounded.parse::<f32>().ok() == Some(g.abs()),
            None => rounded.parse::<f64>().ok() == Some(f.abs()),
        };
        let (digits, dp) = sci_digits(if reads_back { &rounded } else { &shortest });
        let nd = len_i64(&digits);
        // Precision for shortest representation mode.
        let prec = match fmt {
            b'e' | b'E' => nd.saturating_sub(1).max(0),
            b'f' => nd.saturating_sub(dp).max(0),
            b'g' | b'G' => nd,
            _ => prec,
        };
        return fmt_efg(neg, &digits, dp, prec, fmt, true);
    }

    let (digits, dp, prec) = match fmt {
        b'e' | b'E' => {
            let (d, dp) = sci_digits(&mag(FloatText::Exp(prec)));
            (d, dp, prec)
        }
        b'f' => {
            let (d, dp) = fixed_digits(&mag(FloatText::Fixed(prec)));
            (d, dp, prec)
        }
        b'g' | b'G' => {
            let prec = if prec == 0 { 1 } else { prec };
            let (d, dp) = sci_digits(&mag(FloatText::Exp(prec.saturating_sub(1))));
            (d, dp, prec)
        }
        // Invalid mode: fmtEFG's "%<fmt>".
        _ => return unknown_format(fmt),
    };
    fmt_efg(neg, &digits, dp, prec, fmt, false)
}

/// Go `float32(f)` for a finite or infinite `f` (round to nearest even,
/// overflow to ±Inf). `{:.767e}` is `f`'s exact decimal value (a float64
/// has at most 767 significant digits), and Rust's parse rounds an exact
/// decimal correctly, so this is the IEEE conversion without an `as`.
fn to_f32(f: f64) -> f32 {
    format!("{f:.767e}").parse::<f32>().unwrap_or(f32::NAN)
}

/// Which of Rust's (exact) float texts gives the digits.
#[derive(Clone, Copy)]
enum FloatText {
    /// `{:e}`: the shortest digits that parse back to the value.
    Shortest,
    /// `{:.Ne}`: N + 1 significant digits, correctly rounded.
    Exp(i64),
    /// `{:.N}`: N digits after the point, correctly rounded.
    Fixed(i64),
}

impl FloatText {
    fn render_f64(self, v: f64) -> String {
        match self {
            FloatText::Shortest => format!("{v:e}"),
            FloatText::Exp(p) => format!("{v:.*e}", usize::try_from(p).unwrap_or(0)),
            FloatText::Fixed(p) => format!("{v:.*}", usize::try_from(p).unwrap_or(0)),
        }
    }

    fn render_f32(self, v: f32) -> String {
        match self {
            FloatText::Shortest => format!("{v:e}"),
            FloatText::Exp(p) => format!("{v:.*e}", usize::try_from(p).unwrap_or(0)),
            FloatText::Fixed(p) => format!("{v:.*}", usize::try_from(p).unwrap_or(0)),
        }
    }
}

fn len_i64<T>(s: &[T]) -> i64 {
    i64::try_from(s.len()).unwrap_or(i64::MAX)
}

/// Go's decimal digits without trailing zeros (`decimal.trim`), and an
/// empty list for zero (dp 0), as `setDigits` / `decimal` hold them.
fn trimmed(mut d: Vec<u8>, dp: i64) -> (Vec<u8>, i64) {
    while d.last() == Some(&b'0') {
        d.pop();
    }
    if d.is_empty() {
        return (d, 0);
    }
    (d, dp)
}

/// The digits and decimal point of Rust's `d.ddde±x` text: value =
/// 0.digits × 10^dp.
fn sci_digits(s: &str) -> (Vec<u8>, i64) {
    let (m, e) = s.split_once('e').unwrap_or((s, "0"));
    let exp: i64 = e.parse().unwrap_or(0);
    let d: Vec<u8> = m.bytes().filter(u8::is_ascii_digit).collect();
    trimmed(d, exp.saturating_add(1))
}

/// The digits and decimal point of Rust's `ddd.ddd` text.
fn fixed_digits(s: &str) -> (Vec<u8>, i64) {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    let all: Vec<u8> = int.bytes().chain(frac.bytes()).collect();
    let lead = all.iter().take_while(|&&c| c == b'0').count();
    let dp = len_i64(int.as_bytes()).saturating_sub(i64::try_from(lead).unwrap_or(0));
    trimmed(all.get(lead..).unwrap_or_default().to_vec(), dp)
}

fn unknown_format(fmt: u8) -> String {
    let mut out = String::with_capacity(2);
    out.push('%');
    out.push(char::from(fmt));
    out
}

fn push_zeros(dst: &mut String, n: i64) {
    for _ in 0..n.max(0) {
        dst.push('0');
    }
}

fn push_digits(dst: &mut String, s: &[u8], from: i64, to: i64) {
    let (Ok(a), Ok(b)) = (usize::try_from(from), usize::try_from(to)) else {
        return;
    };
    for &c in s.get(a..b).unwrap_or_default() {
        dst.push(char::from(c));
    }
}

/// Go `fmtEFG` (ftoa.go:358): `s` holds the digits (nd = its length),
/// value = 0.s × 10^dp.
fn fmt_efg(neg: bool, s: &[u8], dp: i64, mut prec: i64, mut fmt: u8, shortest: bool) -> String {
    let nd = len_i64(s);
    if fmt == b'g' || fmt == b'G' {
        // trailing fractional zeros in 'e' form will be trimmed.
        let mut eprec = prec;
        if eprec > nd && nd >= dp {
            eprec = nd;
        }
        // %e is used if the exponent from the conversion
        // is less than -4 or greater than or equal to the precision.
        // if precision was the shortest possible, use precision 6 for this decision.
        if shortest {
            eprec = 6;
        }
        let exp = dp.saturating_sub(1);
        if exp < -4 || exp >= eprec {
            if prec > nd {
                prec = nd;
            }
            prec = prec.saturating_sub(1);
            fmt = if fmt == b'g' { b'e' } else { b'E' };
        } else {
            if prec > dp {
                prec = nd;
            }
            prec = prec.saturating_sub(dp).max(0);
            fmt = b'f';
        }
    }

    let mut dst = String::new();
    match fmt {
        b'e' | b'E' => {
            // %e: -d.ddddde±dd
            if neg {
                dst.push('-');
            }
            // first digit
            dst.push(char::from(s.first().copied().unwrap_or(b'0')));
            // .moredigits
            if prec > 0 {
                dst.push('.');
                let mut i = 1i64;
                let m = nd.min(prec.saturating_add(1));
                if i < m {
                    push_digits(&mut dst, s, i, m);
                    i = m;
                }
                push_zeros(&mut dst, prec.saturating_add(1).saturating_sub(i));
            }
            // e±
            dst.push(char::from(fmt));
            let mut exp = dp.saturating_sub(1);
            if nd == 0 {
                // special case: 0 has exponent 0
                exp = 0;
            }
            if exp < 0 {
                dst.push('-');
                exp = exp.saturating_neg();
            } else {
                dst.push('+');
            }
            // dd or ddd
            if exp < 10 {
                dst.push('0');
            }
            dst.push_str(&exp.to_string());
            dst
        }
        b'f' => {
            // %f: -ddddddd.ddddd
            if neg {
                dst.push('-');
            }
            // integer, padded with zeros as needed.
            if dp > 0 {
                let m = nd.min(dp);
                push_digits(&mut dst, s, 0, m);
                push_zeros(&mut dst, dp.saturating_sub(m));
            } else {
                dst.push('0');
            }
            // fraction
            if prec > 0 {
                dst.push('.');
                let lz = prec.min(dp.saturating_neg().max(0)); // leading zeros
                let off = dp.saturating_add(lz);
                let m = prec.saturating_sub(lz).min(nd.saturating_sub(off).max(0)); // middle digits
                let tz = prec.saturating_sub(lz).saturating_sub(m).max(0); // trailing zeros
                push_zeros(&mut dst, lz);
                push_digits(&mut dst, s, off, off.saturating_add(m));
                push_zeros(&mut dst, tz);
            }
            dst
        }
        // unknown format
        _ => unknown_format(fmt),
    }
}

/// Go `fmtB` (ftoa.go:478): -ddddddddp±ddd.
fn fmt_b(neg: bool, mant: u64, exp: i64) -> String {
    let sign = if neg { "-" } else { "" };
    let esign = if exp >= 0 { "+" } else { "" };
    format!("{sign}{mant}p{esign}{exp}")
}

/// Go `fmtX` (ftoa.go:491): -0x1.yyyyyyyyp±ddd or -0x0p+0.
fn fmt_x(prec: i64, fmt: u8, neg: bool, mut mant: u64, mut exp: i64, mant_bits: u32) -> String {
    if mant == 0 {
        exp = 0;
    }

    // Shift digits so leading 1 (if any) is at bit 1<<60.
    mant <<= 60u32.saturating_sub(mant_bits);
    while mant != 0 && mant & (1u64 << 60) == 0 {
        mant <<= 1;
        exp = exp.saturating_sub(1);
    }

    // Round if requested.
    if (0..15).contains(&prec) {
        let shift = u32::try_from(prec.saturating_mul(4)).unwrap_or(0);
        let extra = (mant << shift) & ((1u64 << 60).wrapping_sub(1));
        mant >>= 60u32.saturating_sub(shift);
        if extra | (mant & 1) > 1u64 << 59 {
            mant = mant.wrapping_add(1);
        }
        mant <<= 60u32.saturating_sub(shift);
        if mant & (1u64 << 61) != 0 {
            // Wrapped around.
            mant >>= 1;
            exp = exp.saturating_add(1);
        }
    }

    let hex = if fmt == b'X' { UPPERHEX } else { LOWERHEX };
    let hexdigit = |m: u64| -> char {
        char::from(
            hex.get(usize::try_from((m >> 60) & 15).unwrap_or(0))
                .copied()
                .unwrap_or(b'0'),
        )
    };

    // sign, 0x, leading digit
    let mut dst = String::new();
    if neg {
        dst.push('-');
    }
    dst.push('0');
    dst.push(char::from(fmt));
    dst.push(if (mant >> 60) & 1 == 1 { '1' } else { '0' });

    // .fraction
    mant <<= 4; // remove leading 0 or 1
    if prec < 0 && mant != 0 {
        dst.push('.');
        while mant != 0 {
            dst.push(hexdigit(mant));
            mant <<= 4;
        }
    } else if prec > 0 {
        dst.push('.');
        for _ in 0..prec {
            dst.push(hexdigit(mant));
            mant <<= 4;
        }
    }

    // p±
    dst.push(if fmt == b'X' { 'P' } else { 'p' });
    if exp < 0 {
        dst.push('-');
        exp = exp.saturating_neg();
    } else {
        dst.push('+');
    }

    // dd or ddd or dddd
    if exp < 10 {
        dst.push('0');
    }
    dst.push_str(&exp.to_string());
    dst
}
