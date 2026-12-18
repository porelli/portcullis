//! group-gate.py's `_parse_rfc3339()` (~1039): `_RFC3339_RE.fullmatch`,
//! then `datetime.datetime.fromisoformat(text).timestamp()` with CPython
//! 3.15's checks in its order and its exact `ValueError` texts.
//!
//! `\d` in a `str` pattern is any Unicode decimal digit (`str.isdecimal`,
//! `pyunicode::py_decimal`); `fromisoformat` then reads ASCII digits only
//! (`Invalid isoformat string: …` otherwise).

use crate::pyfmt::py_repr_str;
use crate::pyunicode::py_decimal;

/// The regex's "not an RFC 3339 timestamp" text.
pub const NOT_RFC3339: &str = "not an RFC 3339 timestamp with an offset";

fn is_py_digit(c: char) -> bool {
    c.is_ascii_digit() || py_decimal(c).is_some()
}

/// `_RFC3339_RE.fullmatch(value)`:
/// `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})`.
fn rfc3339_shape(c: &[char]) -> bool {
    let digit = |i: usize| c.get(i).is_some_and(|&ch| is_py_digit(ch));
    let lit = |i: usize, ch: char| c.get(i) == Some(&ch);
    let head = [
        'd', 'd', 'd', 'd', '-', 'd', 'd', '-', 'd', 'd', 'T', 'd', 'd', ':', 'd', 'd', ':', 'd',
        'd',
    ];
    for (i, &p) in head.iter().enumerate() {
        let ok = if p == 'd' { digit(i) } else { lit(i, p) };
        if !ok {
            return false;
        }
    }
    let mut i = head.len();
    if lit(i, '.') {
        let start = i.saturating_add(1);
        let mut end = start;
        while digit(end) && end.saturating_sub(start) < 9 {
            end = end.saturating_add(1);
        }
        if end == start {
            return false;
        }
        i = end;
    }
    let rest = c.get(i..).unwrap_or_default();
    match rest {
        ['Z'] => true,
        [s, a, b, ':', d, e] if (*s == '+' || *s == '-') => {
            [*a, *b, *d, *e].iter().all(|&ch| is_py_digit(ch))
        }
        _ => false,
    }
}

fn ascii_num(c: &[char]) -> Option<i64> {
    let mut v: i64 = 0;
    for &ch in c {
        let d = ch.to_digit(10).filter(|_| ch.is_ascii_digit())?;
        v = v.checked_mul(10)?.checked_add(i64::from(d))?;
    }
    Some(v)
}

fn is_leap(y: i64) -> bool {
    y.rem_euclid(4) == 0 && (y.rem_euclid(100) != 0 || y.rem_euclid(400) == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days from 1970-01-01 to y-m-d (proleptic Gregorian; valid fields).
pub(crate) fn days_from_epoch(y: i64, m: i64, d: i64) -> Option<i64> {
    let y1 = y.checked_sub(1)?;
    let mut days = y1
        .checked_mul(365)?
        .checked_add(y1.checked_div(4)?)?
        .checked_sub(y1.checked_div(100)?)?
        .checked_add(y1.checked_div(400)?)?;
    for mm in 1..m {
        days = days.checked_add(days_in_month(y, mm))?;
    }
    // date(1970, 1, 1).toordinal() - 1 = 719162 days before it.
    days.checked_add(d)?.checked_sub(1)?.checked_sub(719_162)
}

/// `micros / 10**6` correctly rounded (Python's int true division): the
/// exact decimal text parsed by Rust's correctly rounded `f64` parser.
fn micros_to_seconds(micros: i128) -> f64 {
    let sign = if micros < 0 { "-" } else { "" };
    let abs = micros.unsigned_abs();
    let secs = abs.checked_div(1_000_000).unwrap_or_default();
    let frac = abs.checked_rem(1_000_000).unwrap_or_default();
    // Never fails; -inf would make every membership expired (fail closed).
    format!("{sign}{secs}.{frac:06}")
        .parse()
        .unwrap_or(f64::NEG_INFINITY)
}

/// `datetime.datetime.fromisoformat(text).timestamp()` for a text of the
/// shape `_parse_rfc3339` builds (`YYYY-MM-DDTHH:MM:SS[.f{1,6}]±HH:MM`).
fn fromisoformat_timestamp(text: &str) -> Result<f64, String> {
    let c: Vec<char> = text.chars().collect();
    let invalid = || format!("Invalid isoformat string: {}", py_repr_str(text));
    let field = |a: usize, b: usize| c.get(a..b).and_then(ascii_num);
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        field(0, 4),
        field(5, 7),
        field(8, 10),
        field(11, 13),
        field(14, 16),
        field(17, 19),
    ) else {
        return Err(invalid());
    };
    let mut i = 19;
    let mut micro: i64 = 0;
    if c.get(i) == Some(&'.') {
        let start = i.saturating_add(1);
        let mut end = start;
        while c.get(end).is_some_and(|ch| ch.is_ascii_digit()) {
            end = end.saturating_add(1);
        }
        let n = end.saturating_sub(start);
        if n == 0 || n > 6 {
            return Err(invalid());
        }
        let digits = field(start, end).ok_or_else(invalid)?;
        micro = (n..6)
            .try_fold(digits, |v, _| v.checked_mul(10))
            .ok_or_else(invalid)?;
        i = end;
    }
    let tz = c.get(i..).unwrap_or_default();
    let (sign, tzh, tzm) = match tz {
        [s, ..] if tz.len() == 6 && (*s == '+' || *s == '-') && tz.get(3) == Some(&':') => {
            let tzh = tz.get(1..3).and_then(ascii_num).ok_or_else(invalid)?;
            let tzm = tz.get(4..6).and_then(ascii_num).ok_or_else(invalid)?;
            (if *s == '-' { -1i64 } else { 1 }, tzh, tzm)
        }
        _ => return Err(invalid()),
    };
    if tzh > 23 {
        return Err(format!("hour must be in 0..23, not {tzh}"));
    }
    if tzm > 59 {
        return Err(format!("minute must be in 0..59, not {tzm}"));
    }
    let (mut year, mut month, mut day, mut hour) = (year, month, day, hour);
    if hour == 24 && (1..=12).contains(&month) && (1..=days_in_month(year, month)).contains(&day) {
        if minute != 0 || second != 0 || micro != 0 {
            return Err("minute, second, and microsecond must be 0 when hour is 24".to_string());
        }
        hour = 0;
        day = day.saturating_add(1);
        if day > days_in_month(year, month) {
            day = 1;
            month = month.saturating_add(1);
            if month > 12 {
                month = 1;
                year = year.saturating_add(1);
            }
        }
    }
    if !(1..=9999).contains(&year) {
        return Err(format!("year must be in 1..9999, not {year}"));
    }
    if !(1..=12).contains(&month) {
        return Err(format!("month must be in 1..12, not {month}"));
    }
    let dim = days_in_month(year, month);
    if !(1..=dim).contains(&day) {
        return Err(format!(
            "day {day} must be in range 1..{dim} for month {month} in year {year}"
        ));
    }
    if !(0..=23).contains(&hour) {
        return Err(format!("hour must be in 0..23, not {hour}"));
    }
    if !(0..=59).contains(&minute) {
        return Err(format!("minute must be in 0..59, not {minute}"));
    }
    if !(0..=59).contains(&second) {
        return Err(format!("second must be in 0..59, not {second}"));
    }
    let secs = days_from_epoch(year, month, day)
        .and_then(|d| d.checked_mul(86_400))
        .and_then(|s| s.checked_add(hour.checked_mul(3600)?))
        .and_then(|s| s.checked_add(minute.checked_mul(60)?))
        .and_then(|s| s.checked_add(second))
        .and_then(|s| {
            s.checked_sub(
                sign.checked_mul(tzh.checked_mul(3600)?.checked_add(tzm.checked_mul(60)?)?)?,
            )
        })
        .ok_or_else(invalid)?;
    let micros = i128::from(secs)
        .checked_mul(1_000_000)
        .and_then(|m| m.checked_add(i128::from(micro)))
        .ok_or_else(invalid)?;
    Ok(micros_to_seconds(micros))
}

/// `_parse_rfc3339(value)` for a string: epoch seconds, or the
/// `ValueError`'s text.
pub fn parse_rfc3339(value: &str) -> Result<f64, String> {
    let chars: Vec<char> = value.chars().collect();
    if !rfc3339_shape(&chars) {
        return Err(NOT_RFC3339.to_string());
    }
    // text = value[:-1] + "+00:00" if value.endswith("Z") else value
    let mut text = match value.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => value.to_string(),
    };
    // frac = re.search(r"\.(\d+)", text); > 6 digits → keep the first 6
    // (text.replace: every occurrence; the shape has one '.').
    if let Some(dot) = text.find('.') {
        let digits: String = text
            .get(dot.saturating_add(1)..)
            .unwrap_or_default()
            .chars()
            .take_while(|&ch| is_py_digit(ch))
            .collect();
        if digits.chars().count() > 6 {
            let kept: String = digits.chars().take(6).collect();
            text = text.replace(&format!(".{digits}"), &format!(".{kept}"));
        }
    }
    fromisoformat_timestamp(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(parse_rfc3339("2030-01-01T00:00:00Z"), Ok(1893456000.0));
        assert_eq!(parse_rfc3339("1969-12-31T23:59:59.999999Z"), Ok(-1e-06));
        assert_eq!(parse_rfc3339("2030-12-31T24:00:00Z"), Ok(1924992000.0));
        assert_eq!(
            parse_rfc3339("2030-02-30T00:00:00Z"),
            Err("day 30 must be in range 1..28 for month 2 in year 2030".to_string())
        );
        assert_eq!(
            parse_rfc3339("2030-01-01t00:00:00Z"),
            Err(NOT_RFC3339.to_string())
        );
    }
}
