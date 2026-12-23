//! asn1time — cryptobyte's `ReadASN1UTCTime` / `ReadASN1GeneralizedTime`
//! (x/crypto cryptobyte/asn1.go:492, :513): `time.Parse` with the layouts
//! `060102150405Z0700` (then `0601021504Z0700`) / `20060102150405Z0700`,
//! accepted only when `Format` gives the input back, UTCTime years ≥ 2050
//! moved back 100 years (`AddDate(-100, 0, 0)`).
//!
//! The round trip makes the accepted set exactly the canonical strings:
//! the digits of a valid date and time (month 01–12, day within the
//! month, hour 00–23, minute and second 00–59), then `Z`, or `+hhmm` /
//! `-hhmm` with hh ≤ 24 and mm ≤ 59 and a non-zero offset (Parse takes
//! hh ≤ 24 and mm ≤ 60; Format writes a zero offset as `Z` and 60 minutes
//! as the next hour). A first-layout UTCTime that parses but doesn't
//! round-trip is refused without trying the second layout, as in Go; a
//! string canonical for the second layout never parses with the first
//! (its seconds position holds `Z`, `+` or `-`).

use crate::gotime::{date_unix, days_in, Time};

fn digits(b: &[u8]) -> Option<i64> {
    let mut v: i64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v
            .checked_mul(10)?
            .checked_add(i64::from(c.wrapping_sub(b'0')))?;
    }
    Some(v)
}

/// The zone of `Z0700` after a canonical round trip: the offset in
/// seconds east of UTC.
fn zone(rest: &[u8]) -> Option<i32> {
    match rest {
        [b'Z'] => Some(0),
        [sign @ (b'+' | b'-'), hh @ ..] if hh.len() == 4 => {
            let h = digits(hh.get(..2)?)?;
            let m = digits(hh.get(2..)?)?;
            if h > 24 || m > 59 {
                return None;
            }
            let off = h.checked_mul(3600)?.checked_add(m.checked_mul(60)?)?;
            if off == 0 {
                return None;
            }
            let off = i32::try_from(off).ok()?;
            Some(if *sign == b'-' {
                off.checked_neg()?
            } else {
                off
            })
        }
        _ => None,
    }
}

/// A canonical `year month day hour minute [second] zone`, `ylen` digits
/// of year (2: the 1969–2068 window of `06`), `with_seconds`.
fn canonical(
    s: &[u8],
    ylen: usize,
    with_seconds: bool,
) -> Option<(i64, i64, i64, i64, i64, i64, i32)> {
    let n = ylen.checked_add(if with_seconds { 10 } else { 8 })?;
    let head = s.get(..n)?;
    let mut year = digits(head.get(..ylen)?)?;
    if ylen == 2 {
        year = if year >= 69 {
            year.checked_add(1900)?
        } else {
            year.checked_add(2000)?
        };
    }
    let at = |i: usize| -> Option<i64> {
        let a = ylen.checked_add(i.checked_mul(2)?)?;
        digits(head.get(a..a.checked_add(2)?)?)
    };
    let month = at(0)?;
    let day = at(1)?;
    let hour = at(2)?;
    let min = at(3)?;
    let sec = if with_seconds { at(4)? } else { 0 };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in(month, year)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let off = zone(s.get(n..)?)?;
    Some((year, month, day, hour, min, sec, off))
}

fn instant(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64, off: i32) -> Time {
    let unix = date_unix(year, month, day, hour, min, sec).wrapping_sub(i64::from(off));
    Time {
        unix,
        nsec: 0,
        offset: off,
    }
}

/// UTCTime contents to the instant, `None` where cryptobyte refuses.
pub(crate) fn utc_time(s: &[u8]) -> Option<Time> {
    let (mut y, mo, d, h, mi, se, off) =
        canonical(s, 2, true).or_else(|| canonical(s, 2, false))?;
    if y >= 2050 {
        y = y.checked_sub(100)?;
    }
    Some(instant(y, mo, d, h, mi, se, off))
}

/// GeneralizedTime contents to the instant.
pub(crate) fn generalized_time(s: &[u8]) -> Option<Time> {
    let (y, mo, d, h, mi, se, off) = canonical(s, 4, true)?;
    Some(instant(y, mo, d, h, mi, se, off))
}
