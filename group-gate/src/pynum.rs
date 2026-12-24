//! Python's `int(str)` and `float(str)`: exactly the text they accept.
//!
//! CPython first maps the text to ASCII
//! (`_PyUnicode_TransformDecimalAndSpaceToASCII`): ASCII is kept as is,
//! other whitespace becomes ' ', other decimal digits their ASCII digit,
//! anything else ends the text with '?'. Then only C `isspace` (space, \t,
//! \n, \v, \f, \r) is stripped, so U+001C..U+001F make the text invalid
//! here although `str.strip()` removes them. Underscores are allowed only
//! between two digits. `int()` refuses more than 4300 digits
//! (`sys.get_int_max_str_digits()`'s default).

use crate::pyunicode::{py_decimal, py_isspace};

/// `int()` refuses a text with more digits than this (CPython's default limit).
pub const INT_MAX_STR_DIGITS: usize = 4300;

/// A value Python's `int()` returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PyInt {
    /// The value, when it fits an i128.
    Small(i128),
    /// Valid, but outside i128 (Python has no bound).
    Big,
}

fn c_isspace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

fn to_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if u32::from(c) < 127 {
            out.push(c);
        } else if py_isspace(c) {
            out.push(' ');
        } else if let Some(d) = py_decimal(c).and_then(|d| char::from_digit(d, 10)) {
            out.push(d);
        } else {
            out.push('?');
            break;
        }
    }
    out
}

/// Python's `int(s)` (base 10); None = ValueError.
pub fn py_int(s: &str) -> Option<PyInt> {
    let ascii = to_ascii(s);
    let t = ascii.trim_matches(c_isspace);
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let mut value: Option<i128> = Some(0);
    let mut count: usize = 0;
    let mut last_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !last_digit {
                return None;
            }
            last_digit = false;
        } else {
            let d = c.to_digit(10)?;
            count = count.checked_add(1)?;
            value = value
                .and_then(|v| v.checked_mul(10))
                .and_then(|v| v.checked_add(i128::from(d)));
            last_digit = true;
        }
    }
    if !last_digit || count > INT_MAX_STR_DIGITS {
        return None;
    }
    let value = if negative {
        value.and_then(|v| v.checked_neg())
    } else {
        value
    };
    Some(value.map_or(PyInt::Big, PyInt::Small))
}

fn all_digits(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

/// Python's `float(s)`; None = ValueError.
pub fn py_float(s: &str) -> Option<f64> {
    let mut ascii = to_ascii(s);
    if ascii.contains('_') {
        // _Py_string_to_number_with_underscores: '_' only between digits.
        let mut kept = String::with_capacity(ascii.len());
        let mut prev = '\0';
        for c in ascii.chars() {
            if c == '_' {
                if !prev.is_ascii_digit() {
                    return None;
                }
            } else {
                if prev == '_' && !c.is_ascii_digit() {
                    return None;
                }
                kept.push(c);
            }
            prev = c;
        }
        if prev == '_' {
            return None;
        }
        ascii = kept;
    }
    let t = ascii.trim_matches(c_isspace);
    let (negative, body) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let word = body.to_ascii_lowercase();
    if word == "inf" || word == "infinity" {
        return Some(if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        });
    }
    if word == "nan" {
        return Some(if negative {
            f64::NAN.copysign(-1.0)
        } else {
            f64::NAN
        });
    }
    // digits [. digits] | . digits, then an optional exponent.
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(i) => (body.get(..i)?, Some(body.get(i..)?.get(1..)?)),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    if !all_digits(int_part)
        || !all_digits(frac_part)
        || (int_part.is_empty() && frac_part.is_empty())
    {
        return None;
    }
    if let Some(e) = exponent {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.is_empty() || !all_digits(e) {
            return None;
        }
    }
    t.parse::<f64>().ok()
}

/// Python's `int(s, 16)` (any size; base 16 has no digit limit); None =
/// ValueError. After the ASCII transform and the C-space strip: an
/// optional sign, an optional `0x` / `0X` prefix that one `_` may
/// follow, then hex digits with single `_` between them.
pub fn py_int_hex(s: &str) -> Option<num_bigint::BigInt> {
    let ascii = to_ascii(s);
    let t = ascii.trim_matches(c_isspace);
    let (negative, body) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let body = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        Some(rest) => rest.strip_prefix('_').unwrap_or(rest),
        None => body,
    };
    let mut digits: Vec<u8> = Vec::with_capacity(body.len());
    let mut last_digit = false;
    for c in body.chars() {
        if c == '_' {
            if !last_digit {
                return None;
            }
            last_digit = false;
        } else {
            let d = c.to_digit(16)?;
            digits.push(u8::try_from(d).ok()?);
            last_digit = true;
        }
    }
    if !last_digit {
        return None;
    }
    let magnitude = num_bigint::BigUint::from_radix_be(&digits, 16)?;
    let sign = if negative {
        num_bigint::Sign::Minus
    } else {
        num_bigint::Sign::Plus
    };
    Some(num_bigint::BigInt::from_biguint(sign, magnitude))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]
    use super::*;
    use crate::pyfmt::py_float_repr;

    #[test]
    fn int_and_float_match_python() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/pynum.json")).unwrap();
        let cases = v.as_array().unwrap();
        assert!(cases.len() > 3000);
        for case in cases {
            let input = case["input"].as_str().unwrap();
            let want_int = case["int"].as_str();
            match (py_int(input), want_int) {
                (None, None) => {}
                (Some(PyInt::Small(n)), Some(w)) => assert_eq!(n.to_string(), w, "int {input:?}"),
                // Beyond i128: Python's repr has more digits than i128 holds.
                (Some(PyInt::Big), Some(w)) => {
                    assert!(w.trim_start_matches('-').len() >= 39, "int {input:?}")
                }
                (got, want) => panic!("int({input:?}): got {got:?}, Python {want:?}"),
            }
            let want_float = case["float"].as_str();
            match (py_float(input), want_float) {
                (None, None) => {}
                (Some(f), Some(w)) => assert_eq!(py_float_repr(f), w, "float {input:?}"),
                (got, want) => panic!("float({input:?}): got {got:?}, Python {want:?}"),
            }
        }
    }
}
