//! JOSE as the gate uses it: go-jose v4.1.9's compact JWS parse
//! (`ParseSigned` / `ParseSignedCompact` with RS256 and ES256 allowed),
//! `JSONWebKey` / `JSONWebKeySet` unmarshal, `JSONWebSignature.Verify`
//! with one key, and go-oidc v3.22.0's `IDTokenVerifier.Verify` claim
//! checks plus the gate's `claims` decode (authz.go).
//!
//! Every JSON decode names its mode (PORTING "JSON call sites"): the
//! protected header, its members, the JWKs inside a set and `jwt.Audience`
//! are go-jose's Go 1.6 fork ([`gocompat::json::Mode::Jose16`]); the set's
//! container, go-oidc's `idToken` and the gate's `claims` are
//! `encoding/json` ([`gocompat::json::Mode::Stdlib`]).
//!
//! Secrets: a token's parts and a JWK's private members never reach
//! `Debug`, `Display`, a log line or an error text (private members are
//! held in `Zeroizing` buffers and dropped once checked).

mod claims;
mod jwk;
mod jws;
mod verify;

pub use claims::{check_issuer, claims, gate_claims, id_token, Claims, IdToken};
pub use jwk::{parse_jwks, EcKey, Jwk, Key, KeySet, RsaKey};
pub use jws::{parse_compact, Jws};
pub use verify::{verify, verify_key, ERR_CRYPTO, ERR_UNKNOWN_KID};
