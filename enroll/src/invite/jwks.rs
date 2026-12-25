//! jwks — `GET /oidc/jwks` (invite.go:730): go-jose's `JSONWebKeySet`
//! of the one EC key as `json.NewEncoder(w).Encode` writes it. go-jose's
//! `rawJSONWebKey` member order for an EC public key (jwk.go): use, kty,
//! kid, crv, alg, x, y; x and y base64url (no padding) of the 32-byte
//! big-endian coordinates (`newFixedSizeBuffer`, P-256's size).

use gocompat::http::{Answer, Body, Header};
use gocompat::json::{marshal, GoStr};

/// The JWKS body for the key `(x, y)` named `kid`, with Encode's
/// newline.
pub fn jwks_body(kid: &[u8], x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let x = gocompat::base64::url_nopad_encode(x);
    let y = gocompat::base64::url_nopad_encode(y);
    let members: [(&[u8], &[u8]); 7] = [
        (b"use", b"sig"),
        (b"kty", b"EC"),
        (b"kid", kid),
        (b"crv", b"P-256"),
        (b"alg", b"ES256"),
        (b"x", x.as_bytes()),
        (b"y", y.as_bytes()),
    ];
    let mut b = b"{\"keys\":[{".to_vec();
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        b.extend_from_slice(&marshal(&GoStr(k)));
        b.push(b':');
        b.extend_from_slice(&marshal(&GoStr(v)));
    }
    b.extend_from_slice(b"}]}\n");
    b
}

/// The answer of `GET /oidc/jwks` (status 0: Go never calls
/// WriteHeader, 200).
pub fn jwks_answer(kid: &[u8], x: &[u8; 32], y: &[u8; 32]) -> Answer {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    Answer {
        status: 0,
        header,
        body: Body::Plain(jwks_body(kid, x, y)),
    }
}
