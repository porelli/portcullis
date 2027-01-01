//! go-jose v4.1.9's `JSONWebSignature.Verify(key)` → `DetachedVerify`
//! (signing.go) for one RS256 or ES256 key: the protected header's `crit`
//! check, `computeAuthData` (the protected header and the payload
//! re-encoded as RawURL base64, or the payload as it is when `b64` is
//! false), then `rsa.VerifyPKCS1v15` / `ecdsa.Verify`. Every
//! verification failure is go-jose's `ErrCryptoFailure`.

use ecdsa::signature::hazmat::PrehashVerifier;
use gocompat::base64;
use rsa::Pkcs1v15Sign;
use sha2::{Digest, Sha256};

use super::jwk::{Jwk, Key, KeySet};
use super::jws::Jws;

/// go-jose's `ErrCryptoFailure`.
pub const ERR_CRYPTO: &str = "go-jose/go-jose: error in cryptographic primitive";

/// keyset.go's answer when no key fits the header.
pub const ERR_UNKNOWN_KID: &str = "unknown kid";

/// `computeAuthData`.
fn auth_data(jws: &Jws) -> Vec<u8> {
    let mut out = base64::url_nopad_encode(&jws.protected).into_bytes();
    out.push(b'.');
    if jws.b64 {
        out.extend_from_slice(base64::url_nopad_encode(jws.payload()).as_bytes());
    } else {
        out.extend_from_slice(jws.payload());
    }
    out
}

/// `jws.Verify(key)`: the payload, or Go's error text.
pub fn verify_key(jws: &Jws, key: &Jwk) -> Result<Vec<u8>, String> {
    jws.crit.clone()?;
    let digest = Sha256::digest(auth_data(jws));
    let ok = match (&key.key, jws.alg()) {
        (Key::Rsa(r), "RS256") => r.verifier.as_ref().is_some_and(|pk| {
            pk.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &jws.signature)
                .is_ok()
        }),
        (Key::Ec(e), "ES256") => {
            // ecdsa.Verify on (r, s) from 2 × 32 bytes: each in [1, n − 1];
            // high S verifies (Go has no low-S rule).
            match (&e.verifier, jws.signature.len()) {
                (Some(vk), 64) => match p256::ecdsa::Signature::from_slice(&jws.signature) {
                    Ok(sig) => vk.verify_prehash(&digest, &sig).is_ok(),
                    Err(_) => false,
                },
                _ => false,
            }
        }
        _ => false,
    };
    if ok {
        Ok(jws.payload().to_vec())
    } else {
        Err(ERR_CRYPTO.to_string())
    }
}

/// keyset.go's `find` then `jws.Verify(key)`, or "unknown kid".
pub fn verify(jws: &Jws, set: &KeySet) -> Result<Vec<u8>, String> {
    match set.find(jws.kid(), jws.alg()) {
        Some(k) => verify_key(jws, k),
        None => Err(ERR_UNKNOWN_KID.to_string()),
    }
}
