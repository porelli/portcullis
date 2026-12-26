//! internal/confirm (digest.go): a confirmation's arguments digest and
//! preview, both from the one canonical form ([`crate::canon::CanonArgs`]).
//! The confirmation flow itself lands with its task.

use crate::canon::CanonArgs;

/// digest.go's `maxPreview`: 4 KiB.
const MAX_PREVIEW: usize = 4 << 10;

/// digest.go's `ErrTooLong`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("these arguments are too long to confirm safely")
    }
}

impl std::error::Error for TooLong {}

/// `ArgsDigest`: lowercase hex of the canonical arguments' SHA-256 (the
/// access log's `args_sha256`, the Hub's confirmation key).
pub fn args_digest(args: &CanonArgs) -> String {
    args.sha256_hex()
}

/// `Preview`: the whole canonical text, or [`TooLong`] past 4 KiB; never
/// clipped (a clipped preview could hide what runs).
pub fn preview(args: &CanonArgs) -> Result<String, TooLong> {
    if args.bytes().len() > MAX_PREVIEW {
        return Err(TooLong);
    }
    String::from_utf8(args.bytes().to_vec()).map_err(|_| TooLong)
}
