//! store.go `loadCreds` / `decrypt` and the credential types.
//!
//! Decrypt only what Go decrypts: an active credential of a companion
//! the gate file lists, a caller secret of an identity_headers companion.
//! Everything else (revoking entries, unknown resources) is never opened,
//! so a ciphertext Go ignores can't refuse the file here.

use std::collections::BTreeMap;
use std::fmt;

use gocompat::gotime;
use zeroize::{Zeroize, Zeroizing};

use super::file::CredFile;
use super::validate::{has_control, GateFile};
use super::KIND_COMPANION;
use crate::age::{self, Identity};
use crate::secret::Secret;

/// A decrypted credential or caller secret is at most this long.
pub const MAX_SECRET_BYTES: usize = 64 << 10;

/// Identifies a per-person credential.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredKey {
    pub instance: String,
    pub companion: String,
    pub user: String,
}

/// A decrypted, active credential. Its secret never prints.
#[derive(Clone)]
pub struct Cred {
    pub id: String,
    pub minted_at: gotime::Time,
    pub secret: Secret,
}

impl fmt::Display for Cred {
    /// Go's `Cred.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{ID:{} MintedAt:{} Secret:<redacted>}}",
            self.id,
            gotime::format_rfc3339(self.minted_at)
        )
    }
}

impl fmt::Debug for Cred {
    /// Go's `Cred.GoString`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config.Cred{self}")
    }
}

/// The decrypted contents of mcp-credentials.json for one gate file.
#[derive(Debug, Clone, Default)]
pub struct Creds {
    /// Active credentials of companions in the gate file.
    pub creds: BTreeMap<CredKey, Cred>,
    /// Caller secrets by ref (`<instance>/<companion>`) of
    /// identity_headers companions in the gate file.
    pub secrets: BTreeMap<String, Secret>,
}

/// The operator's way out, appended to a credential's decrypt error (the
/// Hub re-encrypts caller secrets to a new recipient, never credentials).
const LOST_KEY: &str = " (not encrypted to this gate's age.key: secrets/mcp-gate/age.key lost or replaced? restore it from a backup, or switch each app_token companion off and on in the Hub, which drops its credentials)";

/// `DecodeCredFile`: decode and validate mcp-credentials.json strictly.
/// Errors name fields and entry indexes, never values.
pub fn decode_cred_file(b: &[u8]) -> Result<CredFile, String> {
    let c: CredFile = super::file::decode_strict(b, &super::shape::CRED_FILE)?;
    super::validate::validate_creds(&c)?;
    Ok(c)
}

/// `loadCreds` after the read: decode the file and decrypt what the gate
/// file uses. `ident` None (no age.key) refuses any entry it would open.
pub fn parse_creds(b: &[u8], gate: &GateFile, ident: Option<&Identity>) -> Result<Creds, String> {
    let cf = decode_cred_file(b)?;
    let mut companions: BTreeMap<(&str, &str), &super::file::Resource> = BTreeMap::new();
    for r in gate.file().resources.as_slice() {
        if r.kind == KIND_COMPANION {
            companions.insert((r.instance.as_str(), r.companion.as_str()), r);
        }
    }
    let mut out = Creds::default();
    for (i, e) in cf.credentials.as_slice().iter().enumerate() {
        if !companions.contains_key(&(e.instance.as_str(), e.companion.as_str()))
            || e.state != "active"
        {
            continue; // no such resource: ignored; revoking: never used
        }
        let secret =
            decrypt(&e.age, ident).map_err(|err| format!("credentials[{i}]: {err}{LOST_KEY}"))?;
        out.creds.insert(
            CredKey {
                instance: e.instance.clone(),
                companion: e.companion.clone(),
                user: e.user.clone(),
            },
            Cred {
                id: e.id.clone(),
                minted_at: e.minted_at.0,
                secret,
            },
        );
    }
    for (i, e) in cf.caller_secrets.as_slice().iter().enumerate() {
        let (inst, co) = e.r#ref.split_once('/').unwrap_or((e.r#ref.as_str(), ""));
        match companions.get(&(inst, co)) {
            Some(r) if r.identity.mode == "identity_headers" => {}
            _ => continue,
        }
        let secret = decrypt(&e.age, ident).map_err(|err| format!("caller_secrets[{i}]: {err}"))?;
        out.secrets.insert(e.r#ref.clone(), secret);
    }
    Ok(out)
}

/// `decrypt`: an armored age ciphertext to the gate's identity. Errors
/// never carry the ciphertext or the plaintext.
fn decrypt(armored: &str, ident: Option<&Identity>) -> Result<Secret, &'static str> {
    let Some(id) = ident else {
        return Err("cannot decrypt (no identity)");
    };
    let mut pt = age::decrypt_armored(id, armored.as_bytes(), MAX_SECRET_BYTES)
        .map_err(|_| "cannot decrypt")?;
    const BAD: &str = "decrypted value is empty or has control characters";
    let bytes = std::mem::take(&mut *pt);
    let s = match String::from_utf8(bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            e.into_bytes().zeroize();
            return Err(BAD);
        }
    };
    // A credential goes into a header: no CR/LF, no NUL.
    if s.is_empty() || has_control(&s) {
        return Err(BAD);
    }
    Ok(Secret::new(s))
}
