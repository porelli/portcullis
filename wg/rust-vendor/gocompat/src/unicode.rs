//! unicode — Go's `unicode` package (Go 1.27.4, `src/unicode/letter.go`,
//! `graphic.go`) over Go's own tables (`unicode_tables.rs`), never Rust's:
//! the two Unicode versions differ.

use crate::unicode_tables::{
    ASCII_FOLD, CASE_ORBIT, CASE_RANGES, UPPER_LOWER, WHITE_SPACE_LATIN_OFFSET, WHITE_SPACE_R16,
    WHITE_SPACE_R32,
};

const MAX_ASCII: u32 = 0x7F;
const MAX_LATIN1: u32 = 0xFF;
/// Go `linearMax` (letter.go:84).
const LINEAR_MAX: usize = 18;

const UPPER_CASE: usize = 0;
const LOWER_CASE: usize = 1;

fn rune(v: i64) -> char {
    u32::try_from(v)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or(crate::utf8::RUNE_ERROR)
}

/// Go `lookupCaseRange` (letter.go:190).
fn lookup_case_range(r: u32) -> Option<&'static (u32, u32, [i32; 3])> {
    let i = CASE_RANGES.partition_point(|cr| cr.1 < r);
    CASE_RANGES.get(i).filter(|cr| cr.0 <= r && r <= cr.1)
}

/// Go `convertCase` (letter.go:208).
fn convert_case(case: usize, r: u32, cr: &(u32, u32, [i32; 3])) -> char {
    let delta = cr.2.get(case).copied().unwrap_or(0);
    let (lo, r64) = (i64::from(cr.0), i64::from(r));
    if delta == UPPER_LOWER {
        // In an Upper-Lower sequence, which always starts with an
        // UpperCase letter, the real deltas always look like
        // {0, 1, 0} / {-1, 0, -1}: rune(cr.Lo) + ((r-rune(cr.Lo))&^1 | rune(_case&1)).
        let off = (r64.saturating_sub(lo) & !1) | i64::try_from(case & 1).unwrap_or(0);
        return rune(lo.saturating_add(off));
    }
    rune(r64.saturating_add(i64::from(delta)))
}

/// Go `unicode.To` over `CaseRanges` (letter.go:226).
fn to(case: usize, r: char) -> char {
    match lookup_case_range(u32::from(r)) {
        Some(cr) => convert_case(case, u32::from(r), cr),
        None => r,
    }
}

/// Go `unicode.ToUpper` (letter.go:231).
pub fn to_upper(r: char) -> char {
    if u32::from(r) <= MAX_ASCII {
        return r.to_ascii_uppercase();
    }
    to(UPPER_CASE, r)
}

/// Go `unicode.ToLower` (letter.go:242).
pub fn to_lower(r: char) -> char {
    if u32::from(r) <= MAX_ASCII {
        return r.to_ascii_lowercase();
    }
    to(LOWER_CASE, r)
}

/// Go `unicode.SimpleFold` (letter.go:313): the smallest rune > r in r's
/// simple case-folding orbit, else the smallest rune >= 0.
pub fn simple_fold(r: char) -> char {
    let code = u32::from(r);
    if let Some(&f) = usize::try_from(code).ok().and_then(|i| ASCII_FOLD.get(i)) {
        return char::from_u32(u32::from(f)).unwrap_or(r);
    }
    // Consult caseOrbit table for special cases.
    if let Ok(c16) = u16::try_from(code) {
        let lo = CASE_ORBIT.partition_point(|p| p.0 < c16);
        if let Some(p) = CASE_ORBIT.get(lo).filter(|p| p.0 == c16) {
            return char::from_u32(u32::from(p.1)).unwrap_or(r);
        }
    }
    // No folding specified. This is a one- or two-element equivalence
    // class containing rune and ToLower(rune) and ToUpper(rune) if they
    // are different from rune.
    if let Some(cr) = lookup_case_range(code) {
        let l = convert_case(LOWER_CASE, code, cr);
        if l != r {
            return l;
        }
        return convert_case(UPPER_CASE, code, cr);
    }
    r
}

/// Go `is16` (letter.go:94).
fn is16(ranges: &[(u16, u16, u16)], r: u16) -> bool {
    if ranges.len() <= LINEAR_MAX || u32::from(r) <= MAX_LATIN1 {
        for &(lo, hi, stride) in ranges {
            if r < lo {
                return false;
            }
            if r <= hi {
                return stride == 1 || r.wrapping_sub(lo).checked_rem(stride) == Some(0);
            }
        }
        return false;
    }
    let i = ranges.partition_point(|x| x.1 < r);
    match ranges.get(i) {
        Some(&(lo, hi, stride)) if lo <= r && r <= hi => {
            stride == 1 || r.wrapping_sub(lo).checked_rem(stride) == Some(0)
        }
        _ => false,
    }
}

/// Go `is32` (letter.go:127).
fn is32(ranges: &[(u32, u32, u32)], r: u32) -> bool {
    if ranges.len() <= LINEAR_MAX {
        for &(lo, hi, stride) in ranges {
            if r < lo {
                return false;
            }
            if r <= hi {
                return stride == 1 || r.wrapping_sub(lo).checked_rem(stride) == Some(0);
            }
        }
        return false;
    }
    let i = ranges.partition_point(|x| x.1 < r);
    match ranges.get(i) {
        Some(&(lo, hi, stride)) if lo <= r && r <= hi => {
            stride == 1 || r.wrapping_sub(lo).checked_rem(stride) == Some(0)
        }
        _ => false,
    }
}

/// Go `isExcludingLatin(White_Space, r)` (letter.go:170).
fn white_space_excluding_latin(r: u32) -> bool {
    let r16 = WHITE_SPACE_R16;
    if let Some(last) = r16.last() {
        if r16.len() > WHITE_SPACE_LATIN_OFFSET && r <= u32::from(last.1) {
            let rest = r16.get(WHITE_SPACE_LATIN_OFFSET..).unwrap_or_default();
            return u16::try_from(r).is_ok_and(|r| is16(rest, r));
        }
    }
    match WHITE_SPACE_R32.first() {
        Some(first) if r >= first.0 => is32(WHITE_SPACE_R32, r),
        _ => false,
    }
}

/// Go `unicode.IsSpace` (graphic.go:126): '\t', '\n', '\v', '\f', '\r',
/// ' ', U+0085 (NEL), U+00A0 (NBSP) in Latin-1, else White_Space.
pub fn is_space(r: char) -> bool {
    let code = u32::from(r);
    if code <= MAX_LATIN1 {
        return matches!(code, 0x09..=0x0D | 0x20 | 0x85 | 0xA0);
    }
    white_space_excluding_latin(code)
}

/// Go `unicode.IsControl` (graphic.go:69): `properties[r]&pC` for Latin-1
/// (C0 0x00–0x1F and DEL + C1 0x7F–0x9F), false above it.
pub fn is_control(r: char) -> bool {
    matches!(u32::from(r), 0x00..=0x1F | 0x7F..=0x9F)
}
