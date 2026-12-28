//! internal/tunnel's keys: `GenerateKey`, `PublicKeyOf`, `KeyString`
//! (tunnel.go). Private keys live in `Zeroizing` buffers. A bare
//! `Zeroizing<[u8; 32]>`'s `Debug` prints the bytes, so no caller may
//! format a key; the error types carry no key bytes.

use std::fmt;

use zeroize::Zeroizing;

/// The system's random source failed (Go: `rand.Read`'s error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no randomness")
    }
}

/// `PublicKeyOf` failed: X25519 with the base point gave the all-zero
/// (low-order) result. Go panics there; Rust returns this (D23, a recorded
/// deny-side error). A clamped scalar never gets here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deriving the public key failed")
    }
}

/// Go `GenerateKey`: 32 random bytes, clamped as WireGuard (and Go) do.
pub fn generate_key() -> Result<Zeroizing<[u8; 32]>, RngError> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(k.as_mut_slice()).map_err(|_| RngError)?;
    clamp(&mut k);
    Ok(k)
}

/// Go's clamp: `k[0] &= 248; k[31] = (k[31] & 127) | 64`.
pub fn clamp(k: &mut [u8; 32]) {
    let [first, .., last] = k;
    *first &= 248;
    *last = (*last & 127) | 64;
}

/// Go `PublicKeyOf` (curve25519.X25519 with the base point).
pub fn public_key_of(private: &[u8; 32]) -> Result<[u8; 32], KeyError> {
    let p = x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES);
    // Go's X25519 refuses an all-zero output (subtle.ConstantTimeCompare).
    if p.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(KeyError);
    }
    Ok(p)
}

/// Go `KeyString`: standard base64 (44 characters).
pub fn key_string(k: &[u8; 32]) -> String {
    gocompat::base64::std_encode(k)
}
