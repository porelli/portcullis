//! Python-compatible formatting functions.
//!
//! This module provides formatting functions that match Python's output exactly,
//! used for byte-identical comparison with the Python implementation.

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
        // Use Rust's {:e} and then reformat to match Python
        let formatted = format!("{:e}", value);

        // Parse the Rust format: mantissa + 'e' + exponent
        // Rust format: "1.23e-4" or "1.23e4"
        if let Some(e_pos) = formatted.find('e') {
            let mantissa = &formatted[..e_pos];
            let exp_start = e_pos.saturating_add(1);
            let exp_str = &formatted[exp_start..];
            let exp: i32 = exp_str.parse().unwrap_or(0);

            // Reformat with Python's rules: explicit sign and at least 2 digits
            let exp_sign = if exp >= 0 { "+" } else { "-" };
            let exp_abs = exp.abs();
            let exp_formatted = if exp_abs < 10 {
                format!("{}{:02}", exp_sign, exp_abs)
            } else {
                format!("{}{}", exp_sign, exp_abs)
            };

            format!("{}e{}", mantissa, exp_formatted)
        } else {
            // Shouldn't happen, but fallback
            formatted
        }
    } else {
        // Plain positional notation
        let formatted = format!("{}", value);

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
}
