//! oidc — the id_token (invite.go:697-727) as go-jose v4.1.9 builds it,
//! and the token endpoint's JSON answers.
//!
//! `jwt.Signed(signer).Claims(claims).Serialize()`:
//! - the protected header is `json.Marshal` of a map (sorted keys):
//!   `{"alg":"ES256","kid":"<kid>","typ":"JWT"}`;
//! - the payload is go-jose's own `json.Marshal` fork (go-jose/v4/json)
//!   of the claims map: sorted keys, int64 numbers, and its string
//!   escaping ([`jose_quote`]);
//! - the compact form is base64url (no padding) of header, payload and
//!   the r ‖ s signature over `header.payload`, joined by dots.

use gocompat::json::{marshal, GoStr};
use zeroize::Zeroizing;

use super::crypto::{InviteCrypto, SignError};

/// go-jose's fork of encoding/json `encodeState.string` with HTML
/// escaping on (go-jose/v4/json/encode.go): `<`, `>`, `&` and control
/// bytes other than `\n`, `\r`, `\t` as `\u00XX` (lowercase hex; no
/// `\b` / `\f` short forms, unlike Go 1.22+'s stdlib), `"` and `\`
/// backslashed, invalid UTF-8 as `\ufffd`, U+2028 / U+2029 escaped, DEL
/// and every other rune kept.
pub fn jose_quote(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(s.len().saturating_add(2));
    out.push(b'"');
    let mut rest = s;
    while let Some(&b) = rest.first() {
        if b < 0x80 {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                b'<' | b'>' | b'&' | 0x00..=0x1f => {
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
                    out.push(HEX.get(usize::from(b & 0xf)).copied().unwrap_or(b'0'));
                }
                _ => out.push(b),
            }
            rest = rest.get(1..).unwrap_or_default();
            continue;
        }
        let (r, w) = gocompat::utf8::decode_rune(rest);
        let w = w.max(1);
        if r == char::REPLACEMENT_CHARACTER && w == 1 {
            out.extend_from_slice(b"\\ufffd");
        } else if r == '\u{2028}' || r == '\u{2029}' {
            out.extend_from_slice(if r == '\u{2028}' {
                b"\\u2028"
            } else {
                b"\\u2029"
            });
        } else {
            out.extend_from_slice(rest.get(..w).unwrap_or_default());
        }
        rest = rest.get(w..).unwrap_or_default();
    }
    out.push(b'"');
    out
}

/// The id_token's claims (invite.go:698).
#[derive(Debug, Clone)]
pub struct Claims<'a> {
    pub issuer: &'a [u8],
    pub user: &'a [u8],
    pub audience: &'a [u8],
    pub now: i64,
    pub ttl_secs: i64,
    /// Empty = no `nonce` claim.
    pub nonce: &'a [u8],
}

/// The protected header (`json.Marshal` of go-jose's header map).
pub fn jws_header(kid: &[u8]) -> Vec<u8> {
    let mut b = b"{\"alg\":\"ES256\",\"kid\":".to_vec();
    b.extend_from_slice(&marshal(&GoStr(kid)));
    b.extend_from_slice(b",\"typ\":\"JWT\"}");
    b
}

/// The payload: the claims map in sorted key order.
pub fn jws_payload(c: &Claims<'_>) -> Vec<u8> {
    let exp = c.now.saturating_add(c.ttl_secs);
    let mut members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"aud", jose_quote(c.audience)),
        (b"auth_time", c.now.to_string().into_bytes()),
        (b"exp", exp.to_string().into_bytes()),
        (b"iat", c.now.to_string().into_bytes()),
        (b"iss", jose_quote(c.issuer)),
    ];
    if !c.nonce.is_empty() {
        members.push((b"nonce", jose_quote(c.nonce)));
    }
    members.push((b"preferred_username", jose_quote(c.user)));
    members.push((b"sub", jose_quote(c.user)));
    let mut b = vec![b'{'];
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        b.extend_from_slice(&jose_quote(k));
        b.push(b':');
        b.extend_from_slice(v);
    }
    b.push(b'}');
    b
}

/// `header.payload`, both base64url without padding: the signing input.
pub fn signing_input(header: &[u8], payload: &[u8]) -> String {
    let mut s = gocompat::base64::url_nopad_encode(header);
    s.push('.');
    s.push_str(&gocompat::base64::url_nopad_encode(payload));
    s
}

/// The compact id_token.
pub fn id_token(
    crypto: &dyn InviteCrypto,
    kid: &[u8],
    claims: &Claims<'_>,
) -> Result<Zeroizing<String>, SignError> {
    let input = signing_input(&jws_header(kid), &jws_payload(claims));
    let sig = crypto.sign_es256(input.as_bytes())?;
    let mut t = Zeroizing::new(input);
    t.push('.');
    t.push_str(&gocompat::base64::url_nopad_encode(&sig));
    Ok(t)
}

/// Go `oidcError`'s body: `{"error":"<code>"}` and Encode's newline.
pub fn error_body(code: &[u8]) -> Vec<u8> {
    let mut b = b"{\"error\":".to_vec();
    b.extend_from_slice(&marshal(&GoStr(code)));
    b.extend_from_slice(b"}\n");
    b
}

/// The token answer's body (Encode of a map: sorted keys).
pub fn token_body(access_token: &str, id_token: &str) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(Vec::with_capacity(
        access_token
            .len()
            .saturating_add(id_token.len())
            .saturating_add(96),
    ));
    b.extend_from_slice(b"{\"access_token\":");
    b.extend_from_slice(&Zeroizing::new(marshal(&GoStr(access_token.as_bytes()))));
    b.extend_from_slice(b",\"expires_in\":60,\"id_token\":");
    b.extend_from_slice(&Zeroizing::new(marshal(&GoStr(id_token.as_bytes()))));
    b.extend_from_slice(b",\"token_type\":\"Bearer\"}\n");
    b
}
