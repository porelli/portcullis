//! utf8 — Go's `unicode/utf8` decoding (Go 1.27.4), which the strings
//! functions run on: a Go string is bytes, and an invalid byte decodes as
//! `RuneError` (U+FFFD) of width 1 (`src/unicode/utf8/utf8.go`).

/// Go `utf8.RuneError`.
pub const RUNE_ERROR: char = '\u{FFFD}';
/// Go `utf8.RuneSelf`.
pub const RUNE_SELF: u8 = 0x80;

const LOCB: u8 = 0b1000_0000;
const HICB: u8 = 0b1011_1111;

// Go's `first` table classes (utf8.go:61): xx invalid, as ASCII, sN =
// (accept range index << 4) | size.
const XX: u8 = 0xF1;
const AS: u8 = 0xF0;
const S1: u8 = 0x02;
const S2: u8 = 0x13;
const S3: u8 = 0x03;
const S4: u8 = 0x23;
const S5: u8 = 0x34;
const S6: u8 = 0x04;
const S7: u8 = 0x44;

/// Go `first[b]` (utf8.go:61).
fn first(b: u8) -> u8 {
    match b {
        0x00..=0x7F => AS,
        0x80..=0xC1 => XX,
        0xC2..=0xDF => S1,
        0xE0 => S2,
        0xE1..=0xEC | 0xEE..=0xEF => S3,
        0xED => S4,
        0xF0 => S5,
        0xF1..=0xF3 => S6,
        0xF4 => S7,
        0xF5..=0xFF => XX,
    }
}

/// Go `acceptRanges[i]` (utf8.go:91).
fn accept_range(i: u8) -> (u8, u8) {
    match i {
        1 => (0xA0, HICB),
        2 => (LOCB, 0x9F),
        3 => (0x90, HICB),
        4 => (LOCB, 0x8F),
        _ => (LOCB, HICB),
    }
}

fn rune(v: u32) -> char {
    char::from_u32(v).unwrap_or(RUNE_ERROR)
}

/// Go `utf8.DecodeRune` / `DecodeRuneInString` (utf8.go:151, :199): the
/// first rune of `p` and its width; `(RuneError, 0)` for an empty `p`,
/// `(RuneError, 1)` for an invalid or truncated encoding.
pub fn decode_rune(p: &[u8]) -> (char, usize) {
    let Some(&p0) = p.first() else {
        return (RUNE_ERROR, 0);
    };
    let x = first(p0);
    if x >= AS {
        // ASCII or invalid (utf8.go:170).
        if x == AS {
            return (char::from(p0), 1);
        }
        return (RUNE_ERROR, 1);
    }
    let sz = usize::from(x & 7);
    let (lo, hi) = accept_range(x >> 4);
    if p.len() < sz {
        return (RUNE_ERROR, 1);
    }
    let b1 = p.get(1).copied().unwrap_or(0);
    if b1 < lo || hi < b1 {
        return (RUNE_ERROR, 1);
    }
    if sz <= 2 {
        return (rune((u32::from(p0 & 0x1F) << 6) | u32::from(b1 & 0x3F)), 2);
    }
    let b2 = p.get(2).copied().unwrap_or(0);
    if !(LOCB..=HICB).contains(&b2) {
        return (RUNE_ERROR, 1);
    }
    if sz <= 3 {
        return (
            rune((u32::from(p0 & 0x0F) << 12) | (u32::from(b1 & 0x3F) << 6) | u32::from(b2 & 0x3F)),
            3,
        );
    }
    let b3 = p.get(3).copied().unwrap_or(0);
    if !(LOCB..=HICB).contains(&b3) {
        return (RUNE_ERROR, 1);
    }
    (
        rune(
            (u32::from(p0 & 0x07) << 18)
                | (u32::from(b1 & 0x3F) << 12)
                | (u32::from(b2 & 0x3F) << 6)
                | u32::from(b3 & 0x3F),
        ),
        4,
    )
}

/// Go `utf8.FullRune` (utf8.go:110): whether `p` begins with a full UTF-8
/// encoding of a rune (an invalid encoding counts as full: it decodes as
/// a width-1 `RuneError`).
pub fn full_rune(p: &[u8]) -> bool {
    let Some(&p0) = p.first() else {
        return false;
    };
    let x = first(p0);
    let n = p.len();
    if n >= usize::from(x & 7) {
        // ASCII, invalid or valid.
        return true;
    }
    // Must be short or invalid.
    let (lo, hi) = accept_range(x >> 4);
    if let Some(&b1) = p.get(1) {
        if b1 < lo || hi < b1 {
            return true;
        }
    }
    if let Some(&b2) = p.get(2) {
        if !(LOCB..=HICB).contains(&b2) {
            return true;
        }
    }
    false
}

/// Go `utf8.RuneCount` (utf8.go:434): the number of runes in `p`, each
/// invalid byte counting as one.
pub fn rune_count(p: &[u8]) -> usize {
    runes(p).count()
}

/// Go `utf8.RuneStart` (utf8.go:437).
fn rune_start(b: u8) -> bool {
    b & 0xC0 != 0x80
}

/// Go `utf8.DecodeLastRune` / `DecodeLastRuneInString` (utf8.go:247,
/// :287): the last rune of `p` and its width.
pub fn decode_last_rune(p: &[u8]) -> (char, usize) {
    let end = p.len();
    let Some(&last) = p.last() else {
        return (RUNE_ERROR, 0);
    };
    if last < RUNE_SELF {
        return (char::from(last), 1);
    }
    // lim := max(end-UTFMax, 0); for start--; start >= lim; start--
    let lim = end.saturating_sub(4);
    let mut start = end.saturating_sub(1);
    let mut found = false;
    while start > lim {
        start = start.saturating_sub(1);
        if p.get(start).is_some_and(|&b| rune_start(b)) {
            found = true;
            break;
        }
    }
    if !found {
        // Go's loop leaves start = lim-1 (then max(start, 0)).
        start = lim.saturating_sub(1);
    }
    let tail = p.get(start..).unwrap_or_default();
    let (r, size) = decode_rune(tail);
    if start.checked_add(size) != Some(end) {
        return (RUNE_ERROR, 1);
    }
    (r, size)
}

/// Go's `for i, r := range s`: each rune with its byte offset.
pub fn runes(s: &[u8]) -> Runes<'_> {
    Runes { s, i: 0 }
}

/// The iterator of [`runes`].
pub struct Runes<'a> {
    s: &'a [u8],
    i: usize,
}

impl Iterator for Runes<'_> {
    type Item = (usize, char);

    fn next(&mut self) -> Option<(usize, char)> {
        let rest = self.s.get(self.i..)?;
        if rest.is_empty() {
            return None;
        }
        let (r, size) = decode_rune(rest);
        let at = self.i;
        self.i = self.i.saturating_add(size.max(1));
        Some((at, r))
    }
}

/// Go `utf8.AppendRune` / `WriteRune` for a valid rune.
pub fn append_rune(buf: &mut Vec<u8>, r: char) {
    let mut tmp = [0u8; 4];
    buf.extend_from_slice(r.encode_utf8(&mut tmp).as_bytes());
}
