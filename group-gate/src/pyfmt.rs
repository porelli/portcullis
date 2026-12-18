//! Python-compatible formatting functions.
//!
//! This module provides formatting functions that match Python's output exactly,
//! used for byte-identical comparison with the Python implementation.

use crate::pyprintable::is_non_printable;

/// Format a string in Python's repr() style.
///
/// Python's str repr rules:
/// - Choose quote: `'` unless the string contains `'` and not `"`
/// - Escape `\\`, the chosen quote, `\n`, `\r`, and `\t`
/// - Other non-printable characters become `\xNN`, `\uNNNN` or `\UNNNNNNNN`
/// - "Printable" follows Python's `str.isprintable()`
///
/// Examples:
/// - "hello" → "'hello'"
/// - "it's" → `"it's"`
/// - "say \"hi\"" → `'say "hi"'`
/// - "both'\"" → `'both\'"'`
/// - "line\nbreak" → `'line\nbreak'`
pub fn py_repr_str(s: &str) -> String {
    // Choose quote: ' unless the string contains ' and not "
    let has_single = s.contains('\'');
    let has_double = s.contains('"');
    let quote = if has_single && !has_double { '"' } else { '\'' };

    let mut result = String::new();
    result.push(quote);

    for c in s.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            q if q == quote => {
                result.push('\\');
                result.push(q);
            }
            c if is_non_printable(c) => {
                let cp = c as u32;
                if cp <= 0xFF {
                    result.push_str(&format!("\\x{:02x}", cp));
                } else if cp <= 0xFFFF {
                    result.push_str(&format!("\\u{:04x}", cp));
                } else {
                    result.push_str(&format!("\\U{:08x}", cp));
                }
            }
            c => result.push(c),
        }
    }

    result.push(quote);
    result
}

/// Format a list of strings in Python's repr() style.
///
/// Examples:
/// - `["a", "b"]` → `"['a', 'b']"`
/// - `[]` → `"[]"`
pub fn py_repr_list(items: &[&str]) -> String {
    let mut result = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            result.push_str(", ");
        }
        result.push_str(&py_repr_str(item));
    }
    result.push(']');
    result
}

/// `repr(x)` of the Python value `json.loads` gives for a JSON value:
/// `None`, `True` / `False`, an int's digits, `py_float_repr` for a float,
/// `py_repr_str`, `[a, b]` and `{'k': v}` (keys in the map's order).
///
/// Iterative (an explicit stack), so any nesting depth is safe.
///
/// Numbers: `py_number_repr` (serde_json keeps the JSON text,
/// `arbitrary_precision`).
pub fn py_repr_value(value: &serde_json::Value) -> String {
    use serde_json::Value;

    enum Work<'a> {
        Val(&'a Value),
        Key(&'a str),
        Text(&'static str),
    }

    let mut out = String::new();
    let mut stack = vec![Work::Val(value)];
    while let Some(work) = stack.pop() {
        match work {
            Work::Text(t) => out.push_str(t),
            Work::Key(k) => {
                out.push_str(&py_repr_str(k));
                out.push_str(": ");
            }
            Work::Val(v) => match v {
                Value::Null => out.push_str("None"),
                Value::Bool(true) => out.push_str("True"),
                Value::Bool(false) => out.push_str("False"),
                Value::Number(n) => out.push_str(&py_number_repr(n)),
                Value::String(s) => out.push_str(&py_repr_str(s)),
                Value::Array(items) => {
                    out.push('[');
                    stack.push(Work::Text("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Work::Val(item));
                        if i > 0 {
                            stack.push(Work::Text(", "));
                        }
                    }
                }
                Value::Object(map) => {
                    out.push('{');
                    stack.push(Work::Text("}"));
                    for (i, (k, item)) in map.iter().enumerate().rev() {
                        stack.push(Work::Val(item));
                        stack.push(Work::Key(k));
                        if i > 0 {
                            stack.push(Work::Text(", "));
                        }
                    }
                }
            },
        }
    }
    out
}

/// True when a JSON number's text is an integer (no fraction, no
/// exponent): `json.loads` gives a Python `int`, else a `float`.
pub fn py_number_is_int(n: &serde_json::Number) -> bool {
    !n.as_str().contains(['.', 'e', 'E'])
}

/// `repr()` of the Python number `json.loads` gives for a JSON number
/// (serde_json keeps its text, `arbitrary_precision`): an int prints its
/// digits in full (JSON ints are canonical except `-0`, which is `0`); a
/// float is `float(text)` (correctly rounded, `1e400` = `inf`) through
/// `py_float_repr`.
pub fn py_number_repr(n: &serde_json::Number) -> String {
    let text = n.as_str();
    if py_number_is_int(n) {
        if text == "-0" {
            "0".to_string()
        } else {
            text.to_string()
        }
    } else {
        // Rust's f64 parse accepts every JSON float text and rounds
        // correctly (overflow → ±inf, underflow → ±0.0), as float() does.
        match text.parse::<f64>() {
            Ok(f) => py_float_repr(f),
            Err(_) => text.to_string(),
        }
    }
}

/// Format an Option<&str> in Python's repr() style.
///
/// Examples:
/// - `Some("hello")` → `"'hello'"`
/// - `None` → `"None"`
pub fn py_repr_opt(opt: Option<&str>) -> String {
    match opt {
        Some(s) => py_repr_str(s),
        None => "None".to_string(),
    }
}

/// Format a float in Python's repr() style.
///
/// Python uses format 'r' (repr style 'short'): shortest round-trip representation.
/// Rules:
/// - Exponential notation when exponent e < -4 or e >= 16
/// - Format: mantissa + 'e' + sign + at least 2 digits (e.g., '1e-05', '1e+16')
/// - Otherwise plain positional with '.0' for integral values
///
/// Examples:
/// - 0.1 → "0.1"
/// - -1.0 → "-1.0"
/// - 1e-05 → "1e-05"
/// - 1e+16 → "1e+16"
/// - inf → "inf"
/// - -inf → "-inf"
/// - nan → "nan"
pub fn py_float_repr(value: f64) -> String {
    // Special values
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_positive() {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }

    // Handle -0.0 specially
    if value == 0.0 && value.is_sign_negative() {
        return "-0.0".to_string();
    }

    let abs_val = value.abs();

    // Determine if we need exponential notation: e < -4 or e >= 16
    // where e is the decimal exponent (position of the most significant digit)
    // Python's rule: use exponential if abs(value) < 1e-4 or abs(value) >= 1e16
    let needs_exponential = if abs_val == 0.0 {
        false
    } else {
        abs_val < 1e-4 || abs_val >= 1e16
    };

    if needs_exponential {
        // Format in exponential notation with Python's rules
        // Use Rust's {:e} first to get the shortest representation
        let shortest = format!("{:e}", value);

        // Parse to get mantissa and exponent
        // Rust format: "1.23e-4" or "1.23e4"
        if let Some(e_pos) = shortest.find('e') {
            let mantissa_str = &shortest[..e_pos];
            let exp_start = e_pos.saturating_add(1);
            let _exp_str = &shortest[exp_start..];

            // Count digits in mantissa (for precision)
            // Format: "d.ddd" or "-d.ddd", count digits after decimal point
            let mantissa_digits = if let Some(dot_pos) = mantissa_str.find('.') {
                mantissa_str.len().saturating_sub(dot_pos).saturating_sub(1)
            } else {
                0
            };

            // Re-format with fixed precision to get correct rounding (half-to-even)
            // This handles the case where the value is exactly halfway between two representations
            let formatted_precise = format!("{:.*e}", mantissa_digits, value);

            // Parse again to reformat exponent with Python's rules
            if let Some(e_pos2) = formatted_precise.find('e') {
                let mantissa = &formatted_precise[..e_pos2];
                let exp_start2 = e_pos2.saturating_add(1);
                let exp_str2 = &formatted_precise[exp_start2..];
                let exp2: i32 = exp_str2.parse().unwrap_or(0);

                // Reformat with Python's rules: explicit sign and at least 2 digits
                let exp_sign = if exp2 >= 0 { "+" } else { "-" };
                let exp_abs = exp2.abs();
                let exp_formatted = if exp_abs < 10 {
                    format!("{}{:02}", exp_sign, exp_abs)
                } else {
                    format!("{}{}", exp_sign, exp_abs)
                };

                format!("{}e{}", mantissa, exp_formatted)
            } else {
                formatted_precise
            }
        } else {
            // Shouldn't happen, but fallback
            shortest
        }
    } else {
        // Plain positional notation
        // First get the shortest representation to know the digit count
        let shortest = format!("{}", value);

        // Count fractional digits (after decimal point)
        let fractional_digits = if let Some(dot_pos) = shortest.find('.') {
            shortest.len().saturating_sub(dot_pos).saturating_sub(1)
        } else {
            0
        };

        // Re-format with fixed precision to get correct rounding (half-to-even)
        // This fixes the issue where values > 2^50 can be halfway between two representations
        let formatted = if fractional_digits > 0 {
            format!("{:.*}", fractional_digits, value)
        } else {
            format!("{}", value)
        };

        // Python always includes .0 for integral values in normal range
        if value == value.trunc() && !formatted.contains('.') {
            format!("{}.0", formatted)
        } else {
            formatted
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::float_cmp,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn test_py_float_repr_from_oracle() {
        // Load oracle vectors and test every value/repr pair
        let vectors_json = include_str!("../tests/vectors/metrics.json");
        let vectors: serde_json::Value =
            serde_json::from_str(vectors_json).expect("Failed to parse metrics.json");

        let py_float_repr_vec = &vectors["py_float_repr"];
        let values = py_float_repr_vec["values"]
            .as_array()
            .expect("values should be array");
        let reprs = py_float_repr_vec["reprs"]
            .as_array()
            .expect("reprs should be array");

        assert_eq!(values.len(), reprs.len(), "values and reprs must match");

        for (value_json, repr_json) in values.iter().zip(reprs.iter()) {
            // Parse value: either a number or a special string ("inf", "-inf", "nan")
            let value = if let Some(num) = value_json.as_f64() {
                num
            } else if let Some(s) = value_json.as_str() {
                match s {
                    "inf" => f64::INFINITY,
                    "-inf" => f64::NEG_INFINITY,
                    "nan" => f64::NAN,
                    _ => panic!("Unknown special value string: {}", s),
                }
            } else {
                panic!("value should be f64 or special string");
            };

            let expected = repr_json.as_str().expect("repr should be string");
            let actual = py_float_repr(value);

            // Special handling for NaN (NaN != NaN)
            if expected == "nan" {
                assert_eq!(actual, "nan", "py_float_repr(nan) should produce 'nan'");
            } else {
                assert_eq!(
                    actual, expected,
                    "py_float_repr({}) should produce '{}', got '{}'",
                    value, expected, actual
                );
            }
        }
    }

    #[test]
    fn test_py_float_repr_property() {
        // Property test for half-to-even rounding with large values
        // Uses bit patterns to avoid decimal round-trip issues
        let vectors_json = include_str!("../tests/vectors/metrics.json");
        let vectors: serde_json::Value =
            serde_json::from_str(vectors_json).expect("Failed to parse metrics.json");

        let property_vec = vectors["py_float_repr_property"]
            .as_array()
            .expect("py_float_repr_property should be array");

        let mut failures = Vec::new();

        for (i, test_case) in property_vec.iter().enumerate() {
            let bits = test_case["bits"].as_u64().expect("bits should be u64");
            let expected = test_case["repr"].as_str().expect("repr should be string");

            // Convert bit pattern to f64
            let value = f64::from_bits(bits);

            let actual = py_float_repr(value);

            if actual != expected {
                failures.push(format!(
                    "Case {}: bits={:#018x} value={} expected='{}' got='{}'",
                    i, bits, value, expected, actual
                ));
            }
        }

        if !failures.is_empty() {
            panic!(
                "Property test failed with {} mismatches:\n{}",
                failures.len(),
                failures.join("\n")
            );
        }
    }

    #[test]
    fn test_py_repr_str_from_oracle() {
        // Load oracle vectors and test py_repr_str
        let vectors_json = include_str!("../tests/vectors/py_repr.json");
        let vectors: serde_json::Value =
            serde_json::from_str(vectors_json).expect("Failed to parse py_repr.json");

        let str_cases = vectors["str_cases"]
            .as_array()
            .expect("str_cases should be array");

        for (i, case) in str_cases.iter().enumerate() {
            if case.get("input").and_then(|v| v.as_str()).is_none() {
                // Skip None case
                continue;
            }

            let input = case["input"].as_str().expect("input should be string");
            let expected = case["py_repr_str"]
                .as_str()
                .expect("py_repr_str should be string");

            let actual = py_repr_str(input);

            assert_eq!(
                actual, expected,
                "Case {}: py_repr_str({:?}) should produce {:?}, got {:?}",
                i, input, expected, actual
            );

            // Test py_repr_opt with Some
            let expected_opt = case["py_repr_opt_some"]
                .as_str()
                .expect("py_repr_opt_some should be string");
            let actual_opt = py_repr_opt(Some(input));
            assert_eq!(
                actual_opt, expected_opt,
                "Case {}: py_repr_opt(Some({:?})) should produce {:?}, got {:?}",
                i, input, expected_opt, actual_opt
            );
        }
    }

    #[test]
    fn test_py_repr_opt_none() {
        assert_eq!(py_repr_opt(None), "None");
    }

    #[test]
    fn test_py_repr_list_from_oracle() {
        // Load oracle vectors and test py_repr_list
        let vectors_json = include_str!("../tests/vectors/py_repr.json");
        let vectors: serde_json::Value =
            serde_json::from_str(vectors_json).expect("Failed to parse py_repr.json");

        let list_cases = vectors["list_cases"]
            .as_array()
            .expect("list_cases should be array");

        for (i, case) in list_cases.iter().enumerate() {
            let input = case["input"].as_array().expect("input should be array");
            let input_strs: Vec<&str> = input
                .iter()
                .map(|v| v.as_str().expect("list item should be string"))
                .collect();

            let expected = case["output"].as_str().expect("output should be string");

            let actual = py_repr_list(&input_strs);

            assert_eq!(
                actual, expected,
                "Case {}: py_repr_list({:?}) should produce {:?}, got {:?}",
                i, input_strs, expected, actual
            );
        }
    }
}
