//! crypto — the invite service's one crypto seam: SHA-256 (the state
//! maps' keys, PKCE S256), `crypto/rand` (tokens, cookies, codes, the
//! key id) and the ES256 key (the id_token's signature, the JWKS key).
//!
//! The design's library table fills it with RustCrypto: [`RustCrypto`]
//! (`p256` + `ecdsa`, `sha2`, `getrandom`) is the one implementation in
//! the crate (no hand-rolled crypto). The JOSE framing around it
//! (go-jose's header, payload encoding, compact serialisation, JWKS
//! member order) is plain code in oidc.rs / jwks.rs and proven on Go's
//! vectors.

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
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

/// How many candidate scalars `RustCrypto::keygen` draws before
/// it gives up: a uniform 32-byte value is outside [1, n) with
/// probability below 2^-32, so this bound is only ever reached by a
/// broken source, which then fails closed.
const KEYGEN_TRIES: usize = 64;

/// The invite service's crypto over RustCrypto: SHA-256 (`sha2`), the OS
/// CSPRNG (`getrandom`) and one P-256 key made at start (`p256`), as Go's
/// `newInviteService` makes its `ecdsa.GenerateKey(P256, rand.Reader)`.
///
/// No `Debug` and no accessor for the scalar: the key never reaches a
/// log or an error. `SigningKey` zeroes its scalar on drop (`ecdsa`'s
/// `ZeroizeOnDrop`); the candidate bytes it is made from sit in
/// `Zeroizing` buffers.
pub struct RustCrypto {
    key: SigningKey,
}

/// getrandom into `buf` (Go `rand.Read`); any failure is an [`RngError`].
fn os_random(buf: &mut [u8]) -> Result<(), RngError> {
    getrandom::getrandom(buf).map_err(|_| RngError)
}

impl RustCrypto {
    /// A fresh key from the OS CSPRNG (production). A failed read means
    /// no service (Go: `newInviteService` returns the error and main
    /// stops), never a weak key.
    pub fn generate() -> Result<RustCrypto, RngError> {
        RustCrypto::keygen(&mut os_random)
    }

    /// [`RustCrypto::generate`] with the random source given (test hook).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn generate_with(
        fill: &mut dyn FnMut(&mut [u8]) -> Result<(), RngError>,
    ) -> Result<RustCrypto, RngError> {
        RustCrypto::keygen(fill)
    }

    /// The key whose scalar is `d` (test hook: the replay of the Go
    /// oracle's fixed test key, vectors `jose.json`).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn from_scalar(d: &[u8; 32]) -> Option<RustCrypto> {
        RustCrypto::with_scalar(d)
    }

    /// Rejection sampling of a 32-byte big-endian scalar in [1, n): a
    /// value outside is drawn again, up to [`KEYGEN_TRIES`] times.
    fn keygen(
        fill: &mut dyn FnMut(&mut [u8]) -> Result<(), RngError>,
    ) -> Result<RustCrypto, RngError> {
        for _ in 0..KEYGEN_TRIES {
            let mut d = Zeroizing::new([0u8; 32]);
            fill(&mut d[..])?;
            if let Some(c) = RustCrypto::with_scalar(&d) {
                return Ok(c);
            }
        }
        Err(RngError)
    }

    /// The key whose scalar is `d` (32 bytes big-endian), or None when
    /// `d` is 0 or not below the group order. `d` is borrowed as the
    /// curve's `FieldBytes` in place (no unzeroed copy of the scalar).
    fn with_scalar(d: &[u8; 32]) -> Option<RustCrypto> {
        let fb: &p256::FieldBytes = d.into();
        let key = SigningKey::from_bytes(fb).ok()?;
        Some(RustCrypto { key })
    }
}

impl InviteCrypto for RustCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), RngError> {
        os_random(buf)
    }

    /// ES256 (RFC 7518 §3.4): ECDSA P-256 over SHA-256 of the input, r ‖ s
    /// as two 32-byte big-endian halves. The nonce is RFC 6979's
    /// deterministic one (`ecdsa`'s `Signer`); Go's is hedged random.
    /// Signatures are compared by shape and verified, never by bytes
    /// (D3), so the difference is not on the wire's contract.
    fn sign_es256(&self, signing_input: &[u8]) -> Result<[u8; 64], SignError> {
        let sig: Signature = self.key.try_sign(signing_input).map_err(|_| SignError)?;
        Ok(sig.to_bytes().into())
    }

    /// The public point's affine x and y, each the curve's fixed 32
    /// bytes, leading zeros kept (go-jose's `newFixedSizeBuffer`).
    fn public_xy(&self) -> ([u8; 32], [u8; 32]) {
        let p = self.key.verifying_key().to_encoded_point(false);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        // An uncompressed point of a valid key always has both; a missing
        // one stays zero and no verifier accepts it (fail closed).
        if let Some(px) = p.x() {
            x.copy_from_slice(px);
        }
        if let Some(py) = p.y() {
            y.copy_from_slice(py);
        }
        (x, y)
    }
}
