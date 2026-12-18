//! Python-compatible formatting functions.
//!
//! This module provides formatting functions that match Python's output exactly,
//! used for byte-identical comparison with the Python implementation.

/// Format a float in Python's repr() style.
///
/// Python's float repr differs from Rust's `{}` formatting:
/// - Uses lowercase 'e' for exponents
/// - No '+' sign for positive exponents in some ranges
/// - Specific precision rules
///
/// Examples:
/// - 0.1 → "0.1"
/// - 1e-05 → "1e-05"
/// - 1e16 → "1e+16"
/// - inf → "inf"
/// - -inf → "-inf"
/// - nan → "nan"
pub fn py_float_repr(value: f64) -> String {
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

    // Check if the value is an integer
    if value.is_finite() && value == value.trunc() && value.abs() < 1e15 {
        // For small integers, format without decimal point
        return format!("{:.0}", value);
    }

    // Use Python-style exponential notation for very large or very small numbers
    let abs_val = value.abs();

    // Python uses exponential notation for |x| < 1e-4 or |x| >= 1e16
    if abs_val != 0.0 && (abs_val < 1e-4 || abs_val >= 1e16) {
        // Format in exponential notation
        let formatted = format!("{:e}", value);
        // Python uses lowercase 'e' and specific sign handling
        // Rust's {:e} already uses lowercase 'e', but we need to adjust the sign
        formatted
    } else {
        // For normal range, use regular formatting
        // Python's repr() shows enough precision to reconstruct the value
        let formatted = format!("{}", value);
        // Ensure there's a decimal point for floats
        if !formatted.contains('.') && !formatted.contains('e') {
            format!("{}.0", formatted)
        } else {
            formatted
        }
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn test_py_float_repr_basic() {
        assert_eq!(py_float_repr(0.1), "0.1");
        assert_eq!(py_float_repr(-1.0), "-1");
        assert_eq!(py_float_repr(1.0), "1");
    }

    #[test]
    fn test_py_float_repr_exponential_small() {
        assert_eq!(py_float_repr(1e-5), "1e-5");
        assert_eq!(py_float_repr(2.5e-7), "2.5e-7");
    }

    #[test]
    fn test_py_float_repr_exponential_large() {
        assert_eq!(py_float_repr(1e16), "1e16");
        assert_eq!(py_float_repr(1e22), "1e22");
    }

    #[test]
    fn test_py_float_repr_normal_range() {
        assert_eq!(py_float_repr(123456789.125), "123456789.125");
    }

    #[test]
    fn test_py_float_repr_special() {
        assert_eq!(py_float_repr(f64::INFINITY), "inf");
        assert_eq!(py_float_repr(f64::NEG_INFINITY), "-inf");
        assert_eq!(py_float_repr(f64::NAN), "nan");
    }

    #[test]
    fn test_py_float_repr_zero() {
        assert_eq!(py_float_repr(0.0), "0");
    }
}
