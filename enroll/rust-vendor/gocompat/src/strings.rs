//! strings — the Go 1.27.4 `strings` functions enroll calls
//! (`src/strings/strings.go`), on bytes: a Go string may hold invalid
//! UTF-8, which decodes as `RuneError` of width 1 (`crate::utf8`). The
//! `_str` forms are for callers that hold a `&str`. Case folding
//! ([`to_lower_simple`], [`to_lower`], [`to_lower_str`], [`equal_fold`]) is
//! Go's rune-by-rune simple mapping, mcp-gate's only fold path (M26).
//!
//! `HasPrefix`, `HasSuffix`, `TrimPrefix`, `Join` and `TrimRight(s, "/")`
//! (a one-ASCII-byte cutset, `trimRightByte`) are byte operations that
//! Rust's `starts_with` / `ends_with` / `strip_prefix` / `join` /
//! `trim_end_matches('/')` do identically, so they are not ported.

use crate::unicode;
use crate::utf8::{self, RUNE_ERROR, RUNE_SELF};

/// Go `asciiSpace` (strings.go:358).
fn ascii_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ')
}

/// Go `strings.TrimSpace` (strings.go:1089).
pub fn trim_space(s: &[u8]) -> &[u8] {
    // Fast path for ASCII: look for the first ASCII non-space byte.
    for (lo, &c) in s.iter().enumerate() {
        if c >= RUNE_SELF {
            // If we run into a non-ASCII byte, fall back to the slower
            // unicode-aware method on the remaining bytes.
            return trim_func(s.get(lo..).unwrap_or_default(), unicode::is_space);
        }
        if ascii_space(c) {
            continue;
        }
        let s = s.get(lo..).unwrap_or_default();
        // Now look for the first ASCII non-space byte from the end.
        for hi in (0..s.len()).rev() {
            let c = s.get(hi).copied().unwrap_or(0);
            let upto = s.get(..=hi).unwrap_or_default();
            if c >= RUNE_SELF {
                return trim_right_func(upto, unicode::is_space);
            }
            if !ascii_space(c) {
                return upto;
            }
        }
    }
    &[]
}

/// Go `strings.TrimSpace` for a `&str` (the result is a sub-slice on rune
/// boundaries, so it stays valid UTF-8).
pub fn trim_space_str(s: &str) -> &str {
    std::str::from_utf8(trim_space(s.as_bytes())).unwrap_or_default()
}

/// Go `indexFunc` (strings.go:910).
fn index_func(s: &[u8], f: impl Fn(char) -> bool, truth: bool) -> Option<usize> {
    utf8::runes(s).find(|&(_, r)| f(r) == truth).map(|(i, _)| i)
}

/// Go `lastIndexFunc` (strings.go:922).
fn last_index_func(s: &[u8], f: impl Fn(char) -> bool, truth: bool) -> Option<usize> {
    let mut i = s.len();
    while i > 0 {
        let (r, size) = utf8::decode_last_rune(s.get(..i).unwrap_or_default());
        i = i.saturating_sub(size);
        if f(r) == truth {
            return Some(i);
        }
    }
    None
}

/// Go `TrimLeftFunc` (strings.go:868).
pub fn trim_left_func(s: &[u8], f: impl Fn(char) -> bool) -> &[u8] {
    match index_func(s, f, false) {
        Some(i) => s.get(i..).unwrap_or_default(),
        None => &[],
    }
}

/// Go `TrimRightFunc` (strings.go:878).
fn trim_right_func(s: &[u8], f: impl Fn(char) -> bool) -> &[u8] {
    let end = match last_index_func(s, f, false) {
        Some(i) => {
            let (_, wid) = utf8::decode_rune(s.get(i..).unwrap_or_default());
            i.saturating_add(wid)
        }
        None => 0,
    };
    s.get(..end).unwrap_or_default()
}

/// Go `TrimFunc` (strings.go:891).
fn trim_func(s: &[u8], f: impl Fn(char) -> bool + Copy) -> &[u8] {
    trim_right_func(trim_left_func(s, f), f)
}

/// Go `unicode.ToLower(r)` (letter.go:279): the rune's simple lower-case
/// mapping over Go's tables (`AΣ` → `aσ` rune by rune), never Rust's
/// `char::to_lowercase`, whose full mapping can yield several chars
/// (`İ` → `i̇`) and whose Unicode version differs. The one rune-level
/// lower-case of the fold sites (mcp-gate's clippy.toml refuses Rust's).
pub fn to_lower_simple(r: char) -> char {
    unicode::to_lower(r)
}

/// Go `strings.ToLower` (strings.go:708): ASCII-only input lowers bytes;
/// otherwise `Map(unicode.ToLower, s)`, which writes every invalid byte as
/// U+FFFD. Rune by rune with [`to_lower_simple`]: no context (a final
/// `Σ` is `σ`, not `ς`) and never a longer expansion (`İ` → `i`), unlike
/// Rust's `str::to_lowercase`. Pinned over every rune with a mapping by
/// mcp-gate's `fold` vector.
pub fn to_lower(s: &[u8]) -> Vec<u8> {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    map(unicode::to_lower, s)
}

/// Go `strings.ToLower` for a `&str`: [`to_lower`]'s rune-by-rune simple
/// mapping (`"AΣ"` → `"aσ"`), which is what every Go fold site computes;
/// never `str::to_lowercase` (full, context-sensitive mapping: `"aς"`).
pub fn to_lower_str(s: &str) -> String {
    let out = to_lower(s.as_bytes());
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Go `strings.Map` (strings.go:513) for a mapping that never drops a
/// rune: each rune mapped, an invalid byte becomes U+FFFD (Go's first loop
/// leaves a valid input unchanged, which yields the same bytes).
fn map(mapping: impl Fn(char) -> char, s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for (_, c) in utf8::runes(s) {
        let r = mapping(c);
        if r < char::from(RUNE_SELF) {
            out.push(u8::try_from(u32::from(r)).unwrap_or(b'?'));
        } else {
            utf8::append_rune(&mut out, r);
        }
    }
    out
}

/// Go `strings.Fields` (strings.go:365): split around runs of
/// `unicode.IsSpace` (an invalid byte is not a space).
pub fn fields(s: &[u8]) -> Vec<&[u8]> {
    if !s.is_ascii() {
        // Some runes in the input string are not ASCII.
        return fields_func(s, unicode::is_space);
    }
    // ASCII fast path
    s.split(|&c| ascii_space(c))
        .filter(|f| !f.is_empty())
        .collect()
}

/// Go `strings.FieldsFunc` (strings.go:422).
pub fn fields_func(s: &[u8], f: impl Fn(char) -> bool) -> Vec<&[u8]> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (end, r) in utf8::runes(s) {
        if f(r) {
            if let Some(st) = start.take() {
                spans.push((st, end));
            }
        } else if start.is_none() {
            start = Some(end);
        }
    }
    // Last field might end at EOF.
    if let Some(st) = start {
        spans.push((st, s.len()));
    }
    spans
        .into_iter()
        .map(|(a, b)| s.get(a..b).unwrap_or_default())
        .collect()
}

/// Go `strings.EqualFold` (strings.go:1185): equal under simple Unicode
/// case folding (`unicode.SimpleFold` orbits, rune by rune: `K` = `k` =
/// U+212A, `σ` = `ς` = `Σ`, but `ß` ≠ `ss`). Two invalid bytes both decode
/// as `RuneError`, so they are equal to each other and to U+FFFD, as in Go.
/// Audited line by line against Go 1.27.5's source and pinned by
/// mcp-gate's `fold` vector (every orbit pair, seeded strings).
pub fn equal_fold(s: &[u8], t: &[u8]) -> bool {
    // ASCII fast path
    let n = s.len().min(t.len());
    let mut i = 0;
    let mut unicode_at = None;
    while i < n {
        let (mut sr, mut tr) = (
            s.get(i).copied().unwrap_or(0),
            t.get(i).copied().unwrap_or(0),
        );
        if (sr | tr) >= RUNE_SELF {
            unicode_at = Some(i);
            break;
        }
        i = i.saturating_add(1);
        // Easy case.
        if tr == sr {
            continue;
        }
        // Make sr < tr to simplify what follows.
        if tr < sr {
            std::mem::swap(&mut tr, &mut sr);
        }
        // ASCII only, sr/tr must be upper/lower case
        if sr.is_ascii_uppercase() && tr == sr.to_ascii_lowercase() {
            continue;
        }
        return false;
    }
    let Some(i) = unicode_at else {
        // Check if we've exhausted both strings.
        return s.len() == t.len();
    };

    let s = s.get(i..).unwrap_or_default();
    let mut t = t.get(i..).unwrap_or_default();
    for (_, sr0) in utf8::runes(s) {
        // If t is exhausted the strings are not equal.
        if t.is_empty() {
            return false;
        }
        // Extract first rune from second string.
        let (tr0, size) = utf8::decode_rune(t);
        t = t.get(size..).unwrap_or_default();

        // Easy case.
        if tr0 == sr0 {
            continue;
        }
        // Make sr < tr to simplify what follows.
        let (sr, tr) = if tr0 < sr0 { (tr0, sr0) } else { (sr0, tr0) };
        // Fast check for ASCII.
        if tr < char::from(RUNE_SELF) {
            // ASCII only, sr/tr must be upper/lower case
            if sr.is_ascii_uppercase() && tr == sr.to_ascii_lowercase() {
                continue;
            }
            return false;
        }
        // General case. SimpleFold(x) returns the next equivalent rune > x
        // or wraps around to smaller values.
        let mut r = unicode::simple_fold(sr);
        while r != sr && r < tr {
            r = unicode::simple_fold(r);
        }
        if r == tr {
            continue;
        }
        return false;
    }
    // First string is empty, so check if the second one is also empty.
    t.is_empty()
}

/// Go `strings.Index` (stringslite.Index): the first index of `sep` in
/// `s`; 0 for an empty `sep`.
pub fn index(s: &[u8], sep: &[u8]) -> Option<usize> {
    if sep.is_empty() {
        return Some(0);
    }
    s.windows(sep.len()).position(|w| w == sep)
}

/// Go `strings.Cut` (stringslite.Cut): the text before and after the first
/// `sep`, and whether it was found (else `(s, "", false)`).
pub fn cut<'a>(s: &'a [u8], sep: &[u8]) -> (&'a [u8], &'a [u8], bool) {
    match index(s, sep) {
        Some(i) => (
            s.get(..i).unwrap_or_default(),
            s.get(i.saturating_add(sep.len())..).unwrap_or_default(),
            true,
        ),
        None => (s, &[], false),
    }
}

/// Go `strings.CutPrefix` (stringslite.CutPrefix).
pub fn cut_prefix<'a>(s: &'a [u8], prefix: &[u8]) -> (&'a [u8], bool) {
    match s.strip_prefix(prefix) {
        Some(rest) => (rest, true),
        None => (s, false),
    }
}

/// Go `strings.Split` (strings.go:342, `genSplit` :274 with n = -1): every
/// non-overlapping `sep` left to right; an empty `sep` splits after each
/// UTF-8 sequence (`explode` :23, an invalid byte alone).
pub fn split<'a>(s: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    if sep.is_empty() {
        let mut out = Vec::new();
        let mut rest = s;
        while !rest.is_empty() {
            let (_, size) = utf8::decode_rune(rest);
            let (a, b) = rest.split_at(size.min(rest.len()));
            out.push(a);
            rest = b;
        }
        return out;
    }
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(m) = index(rest, sep) {
        out.push(rest.get(..m).unwrap_or_default());
        rest = rest.get(m.saturating_add(sep.len())..).unwrap_or_default();
    }
    out.push(rest);
    out
}

/// Go `strings.IndexRune` (strings.go:110).
fn index_rune(s: &[u8], r: char) -> Option<usize> {
    if r < char::from(RUNE_SELF) {
        let b = u8::try_from(u32::from(r)).ok()?;
        return s.iter().position(|&c| c == b);
    }
    if r == RUNE_ERROR {
        return utf8::runes(s)
            .find(|&(_, c)| c == RUNE_ERROR)
            .map(|(i, _)| i);
    }
    let mut tmp = [0u8; 4];
    index(s, r.encode_utf8(&mut tmp).as_bytes())
}

/// Go `strings.ContainsAny` (strings.go:67 → `IndexAny` :184).
pub fn contains_any(s: &[u8], chars: &[u8]) -> bool {
    if chars.is_empty() {
        // Avoid scanning all of s.
        return false;
    }
    if let [c] = chars {
        // Avoid scanning all of s.
        let r = if *c >= RUNE_SELF {
            RUNE_ERROR
        } else {
            char::from(*c)
        };
        return index_rune(s, r).is_some();
    }
    // shouldUseASCIISet(len(s)) && makeASCIISet(chars): bytes of s.
    if s.len() > 8 && chars.is_ascii() {
        return s.iter().any(|c| chars.contains(c));
    }
    utf8::runes(s).any(|(_, c)| index_rune(chars, c).is_some())
}
