//! rand_text — Go's `crypto/rand.Text` (Go 1.24+; Go 1.27.5
//! `src/crypto/rand/text.go`): 26 random bytes, each mapped to
//! `base32alphabet[b % 32]` (RFC 4648's alphabet; 32 divides 256, so every
//! symbol is equally likely: 26 × 5 = 130 bits).
//!
//! gocompat has no random source of its own (it adds no dependency for
//! one): the caller passes its CSPRNG as `fill` (mcp-gate: `getrandom`).
//! Go's `crypto/rand` crashes the process when the source fails; here the
//! failure is the caller's [`RngError`] (spec E2: the callers answer 503,
//! `keygen` exits 1).

use std::fmt;

use zeroize::Zeroizing;

/// Go's `⌈log₃₂ 2¹²⁸⌉ = 26` characters.
pub const LEN: usize = 26;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The random source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("random source failed")
    }
}

impl std::error::Error for RngError {}

/// Go `rand.Text()`: `fill` writes [`LEN`] random bytes, each becomes
/// `base32alphabet[b % 32]`. The raw bytes are zeroed afterwards; the text
/// is the caller's to protect (a session id, a gate state).
pub fn text(fill: impl FnOnce(&mut [u8; LEN]) -> Result<(), RngError>) -> Result<String, RngError> {
    let mut src = Zeroizing::new([0u8; LEN]);
    fill(&mut src)?;
    let mut out = String::with_capacity(LEN);
    for &b in src.iter() {
        let sym = BASE32_ALPHABET
            .get(usize::from(b % 32))
            .copied()
            .unwrap_or(b'A');
        out.push(char::from(sym));
    }
    Ok(out)
}
