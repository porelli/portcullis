//! age — filippo.io/age v1.4.0 as the gate uses it (design M6, MG6):
//! main.go `loadIdentity` ([`parse_identities`]: `age.ParseIdentities`,
//! exactly one `*age.X25519Identity`), store.go `decrypt`
//! ([`decrypt_armored`]: `armor.NewReader`, `age.Decrypt` with that one
//! identity, at most `max` plaintext bytes) and `mcp-gate keygen`
//! ([`keygen`]: `age.GenerateX25519Identity`). Hand-ported: the armor
//! ([`armor`]), the header grammar ([`header`]), STREAM ([`stream`]), the
//! X25519 recipient ([`x25519`]) and age's own Bech32 ([`bech32`]); the
//! primitives are x25519-dalek, hkdf, hmac and chacha20poly1305.
//!
//! Only the gate's outcome is ported, not Go's lazy reading: Go's readers
//! stop at the first error or at `max + 1` plaintext bytes, and every path
//! it accepts reads the input to its end, so decoding the armor first and
//! the payload chunk by chunk accepts exactly what Go accepts, with the
//! same plaintext. Pinned by the oracle (`internal/config/oracle_age_test.go`:
//! `age_identity`, `age_decrypt`, and the C2SP testkit under
//! `tests/vectors/cctv/`).
//!
//! Secrets (the identity's scalar, file keys, derived keys, plaintexts)
//! stay in zeroed buffers and never reach an error, `Debug` or `Display`.

mod armor;
mod bech32;
mod header;
mod keygen;
mod stream;
mod x25519;

use std::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub use keygen::{keygen, KeygenOutput};
pub use x25519::Identity;

/// Go's `privateKeySizeLimit` (parse.go): a longer identity file fails.
const IDENTITY_FILE_LIMIT: usize = 1 << 24;
/// bufio.Scanner's `MaxScanTokenSize`: a line with its `\n` in 64 KiB.
const SCAN_WINDOW: usize = 64 << 10;
/// age's `streamNonceSize`.
const NONCE_SIZE: usize = 16;

/// What failed. The gate prints only [`AgeError`]'s `Display`: "cannot
/// decrypt" for every decrypt kind, loadIdentity's two texts for the
/// identity kinds. The decrypt kinds are the oracle's classes (Go's
/// testkit's: armor, header, no match, HMAC, payload) plus the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// `armor.Error`.
    Armor,
    /// The header doesn't parse, a stanza is malformed, the nonce is short.
    Header,
    /// `NoIdentityMatchError`: no stanza opens with the identity.
    NoMatch,
    /// "bad header MAC".
    HeaderMac,
    /// A STREAM chunk fails, is missing or is followed by data.
    Payload,
    /// More than `max` plaintext bytes (store.go's `maxSecretBytes`).
    TooLarge,
    /// loadIdentity's `not exactly one X25519 identity`: a parse error, no
    /// identity, or several.
    NotExactlyOne,
    /// loadIdentity's `not an X25519 identity`: one identity of another
    /// kind (a hybrid `AGE-SECRET-KEY-PQ-1…`).
    NotX25519,
}

/// An age failure: a kind, never input or secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeError(ErrorKind);

impl AgeError {
    pub(crate) fn new(kind: ErrorKind) -> AgeError {
        AgeError(kind)
    }

    /// The failure's class (tests and the oracle comparison).
    pub fn kind(&self) -> ErrorKind {
        self.0
    }
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            // main.go prefixes both with "age identity <path>: ".
            ErrorKind::NotExactlyOne => "not exactly one X25519 identity",
            ErrorKind::NotX25519 => "not an X25519 identity",
            // store.go flattens every decrypt failure.
            _ => "cannot decrypt",
        })
    }
}

impl std::error::Error for AgeError {}

fn err<T>(kind: ErrorKind) -> Result<T, AgeError> {
    Err(AgeError::new(kind))
}

/// One parsed identity line (parse.go `parseIdentity`).
enum Parsed {
    X25519(Identity),
    Other,
}

/// main.go `loadIdentity` after the read: `age.ParseIdentities(b)` must
/// give exactly one identity, and it must be X25519. Lines are
/// bufio.Scanner's (`\n`, one trailing `\r` dropped, at most 64 KiB with
/// the `\n`); empty lines and lines starting with `#` are skipped
/// (comments unchecked); any other line must be UTF-8 and an
/// `AGE-SECRET-KEY-1…` or `AGE-SECRET-KEY-PQ-1…` identity; a file over
/// 16 MiB fails.
pub fn parse_identities(b: &[u8]) -> Result<Identity, AgeError> {
    const NOT_ONE: ErrorKind = ErrorKind::NotExactlyOne;
    if b.len() > IDENTITY_FILE_LIMIT {
        return err(NOT_ONE);
    }
    let mut ids: Vec<Parsed> = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let window = rest.get(..SCAN_WINDOW.min(rest.len())).unwrap_or_default();
        let (token, advance) = match window.iter().position(|&c| c == b'\n') {
            Some(i) => (rest.get(..i).unwrap_or_default(), i.saturating_add(1)),
            // A full window without a newline: bufio.ErrTooLong.
            None if rest.len() >= SCAN_WINDOW => return err(NOT_ONE),
            None => (rest, rest.len()),
        };
        rest = rest.get(advance..).unwrap_or_default();
        let line = token.strip_suffix(b"\r").unwrap_or(token);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if std::str::from_utf8(line).is_err() {
            return err(NOT_ONE);
        }
        ids.push(parse_identity(line)?);
    }
    if ids.len() != 1 {
        return err(NOT_ONE);
    }
    match ids.pop() {
        Some(Parsed::X25519(id)) => Ok(id),
        Some(Parsed::Other) => err(ErrorKind::NotX25519),
        None => err(NOT_ONE),
    }
}

/// parse.go `parseIdentity`: `ParseX25519Identity` / `ParseHybridIdentity`
/// by prefix. A hybrid identity is valid when its Bech32 decodes under its
/// type to 32 bytes (hpke's `NewPrivateKey` can't fail then); its key is
/// not kept.
fn parse_identity(line: &[u8]) -> Result<Parsed, AgeError> {
    const NOT_ONE: ErrorKind = ErrorKind::NotExactlyOne;
    if line.starts_with(b"AGE-SECRET-KEY-1") {
        let (hrp, data) = bech32::decode(line).or_else(|()| err(NOT_ONE))?;
        if hrp != b"AGE-SECRET-KEY-" {
            return err(NOT_ONE);
        }
        let mut scalar = Zeroizing::new([0u8; 32]);
        if data.len() != scalar.len() {
            return err(NOT_ONE);
        }
        scalar.copy_from_slice(&data);
        return Ok(Parsed::X25519(Identity::from_scalar(&scalar)));
    }
    if line.starts_with(b"AGE-SECRET-KEY-PQ-1") {
        let (hrp, data) = bech32::decode(line).or_else(|()| err(NOT_ONE))?;
        if hrp != b"AGE-SECRET-KEY-PQ-" || data.len() != 32 {
            return err(NOT_ONE);
        }
        return Ok(Parsed::Other);
    }
    err(NOT_ONE)
}

/// store.go `decrypt` up to the plaintext checks: `age.Decrypt(armor.
/// NewReader(armored), id)` and `io.ReadAll(io.LimitReader(r, max+1))`,
/// refused past `max` bytes. The caller checks the plaintext (empty,
/// control characters, UTF-8) and flattens every error to
/// "cannot decrypt".
pub fn decrypt_armored(
    id: &Identity,
    armored: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let file = armor::decode(armored)?;
    decrypt(id, &file, max)
}

/// `age.Decrypt(file, id)` on an unarmored file, at most `max` plaintext
/// bytes (the C2SP testkit's binary vectors; `decrypt_armored`'s core).
pub fn decrypt(id: &Identity, file: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let (hdr, payload) = header::parse(file)?;
    let file_key = id.unwrap(&hdr.stanzas)?;
    // age.go decryptHdr: the MAC over the re-marshalled header.
    let mac_key = hkdf32(file_key.as_slice(), None, b"header")?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key.as_slice())
        .or_else(|_| err(ErrorKind::Header))?;
    mac.update(&hdr.marshal_without_mac());
    if mac.verify_slice(&hdr.mac).is_err() {
        return err(ErrorKind::HeaderMac);
    }
    let (nonce, chunks) = match (payload.get(..NONCE_SIZE), payload.get(NONCE_SIZE..)) {
        (Some(n), Some(c)) => (n, c),
        // "failed to read nonce": a Decrypt error.
        _ => return err(ErrorKind::Header),
    };
    let key = hkdf32(file_key.as_slice(), Some(nonce), b"payload")?;
    stream::decrypt(&key, chunks, max)
}

/// ChaCha20-Poly1305 keyed from `key` with no plain copy of it in this
/// frame: the `Key` array is built in a `Zeroizing`, and the cipher wipes
/// its own copy on drop (chacha20poly1305's `zeroize` feature). Still not
/// wiped: whatever `KeyInit::new`'s by-value move of the key leaves on
/// its stack (PORTING.md, age row).
fn chacha(key: &[u8; 32]) -> chacha20poly1305::ChaCha20Poly1305 {
    let mut k = Zeroizing::new(chacha20poly1305::Key::default());
    k.copy_from_slice(key);
    <chacha20poly1305::ChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(&k)
}

/// HKDF-SHA256 to 32 bytes (Go `hkdf.New(sha256.New, ikm, salt, info)`;
/// a nil salt is HashLen zeros in both).
fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, AgeError> {
    let mut okm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, okm.as_mut_slice())
        .or_else(|_| err(ErrorKind::Header))?;
    Ok(okm)
}
