//! Python's `str.strip()`, `str.split()`, `str.lower()` and the digit
//! mapping `int()` / `float()` apply, over tables generated from the
//! Python the gate runs on (`src/pyunicode_tables.rs`).
//!
//! Rust's own `trim()` / `split_whitespace()` / `to_lowercase()` differ:
//! they miss U+001C..U+001F, and Rust's Unicode version is not Python's
//! (some case pairs differ).

use crate::pyunicode_tables::{CASED, CASE_IGNORABLE, DECIMAL_RUNS, LOWER, SPACE};
use std::cmp::Ordering;

fn in_ranges(ranges: &[(u32, u32)], cp: u32) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if cp < start {
                Ordering::Greater
            } else if cp > end {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Python's `str.isspace()` for one character (what `strip()` / `split()` use).
pub fn py_isspace(c: char) -> bool {
    SPACE.binary_search(&u32::from(c)).is_ok()
}

/// Python's `str.strip()` (no argument).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// Python's `str.split()` (no argument): runs of whitespace separate, no empty items.
pub fn py_split(s: &str) -> Vec<&str> {
    s.split(py_isspace)
        .filter(|part| !part.is_empty())
        .collect()
}

/// The digit value `int()` / `float()` read for a non-ASCII character
/// (`_PyUnicode_TransformDecimalAndSpaceToASCII`), or None.
pub fn py_decimal(c: char) -> Option<u32> {
    let cp = u32::from(c);
    let i = DECIMAL_RUNS
        .binary_search_by(|&(start, end, _)| {
            if cp < start {
                Ordering::Greater
            } else if cp > end {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .ok()?;
    let &(start, _, first) = DECIMAL_RUNS.get(i)?;
    first.checked_add(cp.checked_sub(start)?)
}

fn is_cased(c: char) -> bool {
    in_ranges(CASED, u32::from(c))
}

fn is_case_ignorable(c: char) -> bool {
    in_ranges(CASE_IGNORABLE, u32::from(c))
}

/// CPython's `handle_capital_sigma`: U+03A3 at `i` is final when a cased
/// character precedes it (skipping case-ignorable ones) and none follows.
fn final_sigma(chars: &[char], i: usize) -> bool {
    let before = chars.get(..i).unwrap_or(&[]);
    let preceded = before
        .iter()
        .rev()
        .find(|c| !is_case_ignorable(**c))
        .is_some_and(|c| is_cased(*c));
    if !preceded {
        return false;
    }
    let after = i.checked_add(1).and_then(|j| chars.get(j..)).unwrap_or(&[]);
    !after
        .iter()
        .find(|c| !is_case_ignorable(**c))
        .is_some_and(|c| is_cased(*c))
}

/// Python's `str.lower()`.
pub fn py_lower(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '\u{3A3}' {
            out.push(if final_sigma(&chars, i) {
                '\u{3C2}'
            } else {
                '\u{3C3}'
            });
            continue;
        }
        match LOWER.binary_search_by_key(&u32::from(c), |&(cp, _)| cp) {
            Ok(j) => match LOWER.get(j) {
                Some(&(_, mapped)) => out.push_str(mapped),
                None => out.push(c),
            },
            Err(_) => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn whitespace_includes_separators() {
        for c in [
            '\x1c', '\x1d', '\x1e', '\x1f', ' ', '\t', '\u{85}', '\u{3000}',
        ] {
            assert!(py_isspace(c), "{c:?}");
        }
        for c in ['a', '0', '\u{200b}', '\u{feff}', '\u{180e}'] {
            assert!(!py_isspace(c), "{c:?}");
        }
        assert_eq!(py_strip("\x1cportcullis-hub"), "portcullis-hub");
        assert_eq!(py_split("a\x1cb"), vec!["a", "b"]);
    }

    #[test]
    fn strip_split_lower_match_python() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/pyunicode.json")).unwrap();
        let strip_split = v["strip_split"].as_array().unwrap();
        assert!(strip_split.len() > 300);
        for case in strip_split {
            let input = case["input"].as_str().unwrap();
            assert_eq!(
                py_strip(input),
                case["strip"].as_str().unwrap(),
                "{input:?}"
            );
            let split: Vec<&str> = case["split"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            assert_eq!(py_split(input), split, "{input:?}");
        }
        let lower = v["lower"].as_array().unwrap();
        assert!(lower.len() > 500);
        for case in lower {
            let input = case["input"].as_str().unwrap();
            assert_eq!(
                py_lower(input),
                case["lower"].as_str().unwrap(),
                "{input:?}"
            );
        }
    }

    #[test]
    fn decimal_digits() {
        assert_eq!(py_decimal('\u{0665}'), Some(5));
        assert_eq!(py_decimal('\u{ff10}'), Some(0));
        assert_eq!(py_decimal('\u{1d7d8}'), Some(0));
        assert_eq!(py_decimal('\u{b2}'), None);
        assert_eq!(py_decimal('a'), None);
    }
}
