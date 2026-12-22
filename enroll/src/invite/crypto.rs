//! crypto — the invite service's one crypto seam: SHA-256 (the state
//! maps' keys, PKCE S256), `crypto/rand` (tokens, cookies, codes, the
//! key id) and the ES256 key (the id_token's signature, the JWKS key).
//!
//! The design's library table fills it with RustCrypto (`p256` +
//! `ecdsa`, `sha2`, `getrandom`); until those crates are approved this
//! module holds only the trait, and nothing in the crate implements it
//! (no hand-rolled crypto). The JOSE framing around it (go-jose's header,
//! payload encoding, compact serialisation, JWKS member order) is plain
//! code in oidc.rs / jwks.rs and proven on Go's vectors.

use zeroize::Zeroizing;

/// `crypto/rand.Read` failed: Go's `randomToken` panics there (D23: the
/// request is answered as a recovered panic, never with a weak token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

/// Signing failed (go-jose's `Serialize` error: Go answers the token
/// request 500 `server_error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignError;

/// The crypto the invite service needs. One implementation per process:
/// it owns the P-256 key made at start (Go `ecdsa.GenerateKey(P256,
/// rand.Reader)`, invite.go:194).
pub trait InviteCrypto: Send + Sync {
    /// SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
    /// Fills `buf` from the OS CSPRNG.
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), RngError>;
    /// The ES256 signature of `signing_input` (SHA-256, then ECDSA P-256)
    /// as JWS sends it: r ‖ s, each 32 bytes big-endian.
    fn sign_es256(&self, signing_input: &[u8]) -> Result<[u8; 64], SignError>;
    /// The public key's affine coordinates, 32 bytes big-endian each.
    fn public_xy(&self) -> ([u8; 32], [u8; 32]);
}

/// Go `randomToken(n)` (invite.go:207): n bytes from the CSPRNG,
/// base64url without padding. Zeroizing: every caller's value is a
/// secret (a setup-link token, a cookie, a code, an access token) but
/// the key id.
pub fn random_token(c: &dyn InviteCrypto, n: usize) -> Result<Zeroizing<String>, RngError> {
    let mut b = Zeroizing::new(vec![0u8; n]);
    c.fill_random(&mut b)?;
    Ok(Zeroizing::new(gocompat::base64::url_nopad_encode(&b)))
}
