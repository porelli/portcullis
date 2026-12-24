//! strconv — Go's `strconv.Quote` (Go 1.27.4), used by the error texts of
//! `net/netip` that quote their input.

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
