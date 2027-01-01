//! go-jose v4.1.9's compact JWS parse as keyset.go and go-oidc call it:
//! `ParseSigned(raw, [RS256, ES256])` → `parseSignedCompact` →
//! `rawJSONWebSignature.sanitized` (jws.go), with the protected header
//! decoded by go-jose's own JSON (`rawHeader` = `map[HeaderKey]*json.RawMessage`,
//! duplicate members refused, `null` members skipped).
//!
//! Deny-side (PORTING "Reviewed exceptions" R9): the JSON serialisation
//! (`{` first) and whitespace inside the token (Go strips it) are
//! refused; both are unreachable after Check's `compactJWS` pattern
//! (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).

use std::fmt;

use gocompat::base64;
use gocompat::json::{self, Any, GoMap, RawMessage, Slice};
use zeroize::Zeroizing;

use super::jwk::{parse_chain, parse_jwk, Parsed, JOSE16};

/// go-jose's `ErrUnsupportedCriticalHeader`.
pub(crate) const ERR_CRIT: &str = "go-jose/go-jose: unsupported critical header";

/// A parsed compact JWS with one signature: what `Verify` needs.
pub struct Jws {
    kid: String,
    alg: String,
    /// The decoded protected header (its RawURL form is the signing
    /// input's first part).
    pub(crate) protected: Vec<u8>,
    pub(crate) payload: Zeroizing<Vec<u8>>,
    pub(crate) signature: Vec<u8>,
    /// `checkSupportedCritical` on the protected header (its error text).
    pub(crate) crit: Result<(), String>,
    /// `getB64` (an unreadable `b64` counts as true).
    pub(crate) b64: bool,
}

impl fmt::Debug for Jws {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The token's parts never print.
        f.debug_struct("Jws")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Jws {
    /// The header's `kid` ("" when missing or null).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The signature algorithm: "RS256" or "ES256".
    pub fn alg(&self) -> &str {
        &self.alg
    }

    /// `UnsafePayloadWithoutVerification`.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

fn compact_alphabet(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')
}

/// A header member as go-jose's `json.Unmarshal(*v, &s)` reads a string.
fn member_string(raw: &[u8]) -> Result<String, String> {
    let mut s = String::new();
    // jose16: go-jose's json.Unmarshal of a header member.
    json::unmarshal_opts(raw, &mut s, JOSE16).map_err(|e| e.text())?;
    Ok(s)
}

/// `ParseSigned(raw, [RS256, ES256])` for the compact form.
pub fn parse_compact(input: &[u8]) -> Result<Jws, String> {
    if input.is_empty() {
        return Err("go-jose/go-jose: empty input".into());
    }
    if !input.iter().all(|&c| compact_alphabet(c)) {
        return Err("gocompat: only the compact JWS form is supported".into());
    }
    let mut parts = input.split(|&c| c == b'.');
    let (Some(prot), Some(claims), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("go-jose/go-jose: compact JWS format must have three parts".into());
    };
    let dec = |p: &[u8]| {
        base64::RAW_URL_LENIENT
            .decode_string(p)
            .map_err(|e| e.to_string())
    };
    let protected = dec(prot)?;
    let payload = Zeroizing::new(dec(claims)?);
    let signature = dec(sig)?;
    // parseProtectedHeader: empty = no protected header (then no alg).
    if protected.is_empty() {
        return Err("go-jose/go-jose: unexpected signature algorithm".into());
    }
    let mut header: GoMap<Option<RawMessage>> = GoMap(None);
    // jose16: rawHeader (go-jose's json.Unmarshal).
    json::unmarshal_opts(&protected, &mut header, JOSE16)
        .map_err(|_| "go-jose/go-jose: invalid protected header".to_string())?;
    let Some(header) = header.0 else {
        return Err("go-jose/go-jose: invalid protected header".into());
    };
    let get = |k: &str| {
        header
            .get(k)
            .and_then(|v| v.as_ref())
            .map(RawMessage::bytes)
    };
    // getSignatureAlgorithm: getString (an unreadable value is "").
    let alg = get("alg")
        .and_then(|raw| member_string(raw).ok())
        .unwrap_or_default();
    if alg != "RS256" && alg != "ES256" {
        return Err("go-jose/go-jose: unexpected signature algorithm".into());
    }
    // rawHeader.sanitized over every non-null member.
    let mut kid = String::new();
    for (k, v) in &header {
        let Some(v) = v else { continue };
        let raw = v.bytes();
        match k.as_str() {
            "jwk" => match parse_jwk(raw, false) {
                Ok(Parsed::Public(_)) => {}
                // A private embedded key is refused (never reached:
                // allowPrivate=false refuses its members first).
                Ok(Parsed::Private) => {
                    return Err("go-jose/go-jose: invalid embedded jwk, must be public key".into())
                }
                Err(_) => return Err("failed to unmarshal JWK".into()),
            },
            "kid" => kid = member_string(raw)?,
            "alg" | "nonce" => {
                member_string(raw)?;
            }
            "x5c" => {
                let mut c: Slice<String> = Slice::from_vec(Vec::new());
                // jose16: the x5c member.
                json::unmarshal_opts(raw, &mut c, JOSE16).map_err(|e| e.text())?;
                parse_chain(c.as_slice())?;
            }
            _ => {
                let mut any = Any::default();
                // jose16: any other member into interface{}.
                json::unmarshal_opts(raw, &mut any, JOSE16).map_err(|e| e.text())?;
            }
        }
    }
    // checkSupportedCritical(["b64"]): getCritical's error as it is.
    let crit = match get("crit") {
        None => Ok(()),
        Some(raw) => {
            let mut q: Slice<String> = Slice::nil();
            // jose16: getCritical's json.Unmarshal.
            match json::unmarshal_opts(raw, &mut q, JOSE16) {
                Err(e) => Err(e.text()),
                Ok(()) if q.as_slice().iter().all(|n| n == "b64") => Ok(()),
                Ok(()) => Err(ERR_CRIT.to_string()),
            }
        }
    };
    let b64 = match get("b64") {
        None => true,
        Some(raw) => {
            let mut b = false;
            // jose16: the b64 member (an unreadable one counts as true).
            match json::unmarshal_opts(raw, &mut b, JOSE16) {
                Ok(()) => b,
                Err(_) => true,
            }
        }
    };
    Ok(Jws {
        kid,
        alg,
        protected,
        payload,
        signature,
        crit,
        b64,
    })
}
