//! subtle — Go's `crypto/subtle.ConstantTimeCompare` (Go 1.27.4,
//! `crypto/internal/fips140/subtle`): 1 (true) iff the slices have the same
//! length and contents, in time that depends on the length only. A
//! length difference returns at once, as Go's does.

/// Go `subtle.ConstantTimeCompare(a, b) == 1`.
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut v = 0u8;
    for (x, y) in a.iter().zip(b) {
        v |= x ^ y;
    }
    // Go ConstantTimeByteEq(v, 0): no data-dependent branch on v.
    std::hint::black_box(v) == 0
}
