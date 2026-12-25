//! x25519.go: the X25519 identity and its stanza unwrap (age v1.4.0).

use std::fmt;

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::header::{decode_b64, Stanza};
use super::{bech32, err, hkdf32, ErrorKind};
use crate::age::AgeError;

const LABEL: &[u8] = b"age-encryption.org/v1/X25519";
/// age's `fileKeySize`.
const FILE_KEY_SIZE: usize = 16;
/// chacha20poly1305's `Overhead`.
const TAG_SIZE: usize = 16;

/// An age X25519 identity (`*age.X25519Identity`): the raw scalar as
/// written (x25519-dalek clamps when it multiplies, as Go's X25519 does)
/// and its public key. Never printed: `Debug` is `<redacted>`.
pub struct Identity {
    secret: StaticSecret,
    public: [u8; 32],
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(<redacted>)")
    }
}

impl Identity {
    /// Go `newX25519IdentityFromScalar`.
    pub(super) fn from_scalar(scalar: &Zeroizing<[u8; 32]>) -> Identity {
        let secret = StaticSecret::from(**scalar);
        let public = PublicKey::from(&secret).to_bytes();
        Identity { secret, public }
    }

    /// Go `X25519Identity.Recipient().String()`: `age1…`.
    pub fn recipient(&self) -> String {
        bech32::encode("age", &self.public)
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default()
    }

    /// Go `X25519Identity.String()`: `AGE-SECRET-KEY-1…` (keygen only).
    pub(super) fn secret_string(&self) -> Option<Zeroizing<String>> {
        bech32::encode("AGE-SECRET-KEY-", self.secret.as_bytes()).ok()
    }

    /// age.go `multiUnwrap` over x25519.go `unwrap`, stanza by stanza in
    /// order: another type is skipped, a malformed X25519 stanza (argument
    /// count, share encoding or length, a low-order share, a body that
    /// isn't 32 bytes) is fatal, one that doesn't open is skipped; none
    /// opening is no match.
    pub(super) fn unwrap(&self, stanzas: &[Stanza]) -> Result<Zeroizing<[u8; 16]>, AgeError> {
        for s in stanzas {
            if s.typ != b"X25519" {
                continue;
            }
            let [arg] = s.args.as_slice() else {
                return err(ErrorKind::Header);
            };
            let share = decode_b64(arg)?;
            let share: [u8; 32] = share
                .as_slice()
                .try_into()
                .or_else(|_| err(ErrorKind::Header))?;
            let shared = self.secret.diffie_hellman(&PublicKey::from(share));
            // curve25519.X25519's all-zero output refusal.
            if !shared.was_contributory() {
                return err(ErrorKind::Header);
            }
            let mut salt = [0u8; 64];
            let (a, b) = salt.split_at_mut(32);
            a.copy_from_slice(&share);
            b.copy_from_slice(&self.public);
            let wrap = hkdf32(shared.as_bytes(), Some(&salt), LABEL)?;
            // primitives.go aeadDecrypt: the size first ("incorrect file key
            // size", fatal), then Open (a failure is ErrIncorrectIdentity).
            let Some((ct, tag)) = s.body.split_at_checked(FILE_KEY_SIZE) else {
                return err(ErrorKind::Header);
            };
            if tag.len() != TAG_SIZE {
                return err(ErrorKind::Header);
            }
            let aead = ChaCha20Poly1305::new(&Key::from(*wrap));
            let tag = Tag::try_from(tag).or_else(|_| err(ErrorKind::Header))?;
            let mut file_key = Zeroizing::new([0u8; FILE_KEY_SIZE]);
            file_key.copy_from_slice(ct);
            let opened = aead.decrypt_inout_detached(
                &Nonce::from([0u8; 12]),
                &[],
                file_key.as_mut_slice().into(),
                &tag,
            );
            if opened.is_ok() {
                return Ok(file_key);
            }
        }
        err(ErrorKind::NoMatch)
    }
}
