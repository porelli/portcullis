//! The token's claims: go-oidc v3.22.0's `IDTokenVerifier.Verify` after
//! the signature (verify.go: `json.Unmarshal(payload, &idToken)`, the
//! distributed claims, the issuer check; the gate sets
//! `SkipClientIDCheck` and `SkipExpiryCheck`), then the gate's
//! `idt.Claims(&c)` into authz.go's `claims`. Both decodes are
//! `encoding/json` (stdlib); `jwt.Audience`'s own `UnmarshalJSON` is
//! go-jose's (jose16).

use std::fmt;

use gocompat::json::{self, Any, GoDecode, GoMap, Number, RawMessage, Slice, Unmarshaler, Value};

use super::jwk::JOSE16;

/// A value's bytes as a method's `UnmarshalJSON(b)` receives them.
fn raw_value(u: &mut Unmarshaler<'_>) -> Vec<u8> {
    let mut raw = RawMessage::default();
    raw.decode_go(u);
    raw.0.unwrap_or_default()
}

/// go-oidc's `audience` (`*audience` method): a string, else `[]string`.
#[derive(Default)]
struct OidcAudience(Vec<String>);

impl GoDecode for OidcAudience {
    fn go_type() -> String {
        "oidc.audience".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let raw = raw_value(u);
        let mut s = String::new();
        // stdlib: go-oidc's json.Unmarshal(b, &s), then (&auds).
        if json::unmarshal_bytes(&raw, &mut s).is_ok() {
            self.0 = vec![s];
            return;
        }
        let mut auds: Slice<String> = Slice::nil();
        match json::unmarshal_bytes(&raw, &mut auds) {
            Ok(()) => self.0 = auds.into_vec(),
            Err(e) => u.method_error(e.text()),
        }
    }
}

/// go-oidc's `jsonTime` (`*jsonTime` method): a `json.Number`, then
/// `Int64()`, else `Float64()`. Only its errors matter here (the gate
/// skips the expiry check).
#[derive(Default)]
struct JsonTime;

/// `json.Unmarshal(b, &n)` into a `json.Number`.
fn json_number(raw: &[u8]) -> Result<String, String> {
    match raw.first() {
        Some(b'n') => Ok(String::new()),
        Some(b'"') => {
            let mut s = String::new();
            // stdlib: go-oidc's json.Unmarshal(b, &n) of a JSON string.
            json::unmarshal_bytes(raw, &mut s).map_err(|e| e.text())?;
            if Number::new(&s).is_some() {
                Ok(s)
            } else {
                // Go puts the raw bytes in the text; where it is written
                // (encoding/json) each byte of an invalid sequence is one
                // U+FFFD, not from_utf8_lossy's one per maximal subpart.
                Err(format!(
                    "json: cannot unmarshal string {} into Go value of type json.Number: invalid syntax",
                    crate::mcpsdk::server::go_lossy(raw)
                ))
            }
        }
        Some(b't' | b'f') => {
            Err("json: cannot unmarshal bool into Go value of type json.Number".into())
        }
        Some(b'{') => Err("json: cannot unmarshal object into Go value of type json.Number".into()),
        Some(b'[') => Err("json: cannot unmarshal array into Go value of type json.Number".into()),
        _ => Ok(String::from_utf8_lossy(raw).into_owned()),
    }
}

/// Go `strconv.ParseFloat(s, 64)` on a JSON number literal or "": the
/// value, or Go's error text.
fn parse_float(s: &str) -> Result<f64, String> {
    let q = gocompat::strconv::quote(s);
    match s.parse::<f64>() {
        Ok(f) if f.is_finite() && !s.is_empty() => Ok(f),
        Ok(_) => Err(format!(
            "strconv.ParseFloat: parsing {q}: value out of range"
        )),
        Err(_) => Err(format!("strconv.ParseFloat: parsing {q}: invalid syntax")),
    }
}

impl GoDecode for JsonTime {
    fn go_type() -> String {
        "oidc.jsonTime".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let raw = raw_value(u);
        let n = match json_number(&raw) {
            Ok(n) => n,
            Err(e) => return u.method_error(e),
        };
        if gocompat::strconv::parse_int(n.as_bytes(), 10, 64).is_ok() {
            return;
        }
        if let Err(e) = parse_float(&n) {
            u.method_error(e);
        }
    }
}

gocompat::go_struct! {
    decode:
    /// go-oidc's `claimSource`.
    #[derive(Default)]
    struct ClaimSource: "oidc.claimSource", "claimSource" {
        endpoint: String => "endpoint",
        access_token: String => "access_token",
    }
}

gocompat::go_struct! {
    decode:
    /// go-oidc's `idToken` (encoding/json).
    #[derive(Default)]
    struct RawIdToken: "oidc.idToken", "idToken" {
        iss: String => "iss",
        sub: String => "sub",
        aud: OidcAudience => "aud",
        exp: JsonTime => "exp",
        iat: JsonTime => "iat",
        nbf: Option<JsonTime> => "nbf",
        nonce: String => "nonce",
        at_hash: String => "at_hash",
        claim_names: GoMap<String> => "_claim_names",
        claim_sources: GoMap<ClaimSource> => "_claim_sources",
    }
}

/// What the gate reads of go-oidc's `IDToken`.
pub struct IdToken {
    pub iss: String,
}

impl fmt::Debug for IdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdToken").field("iss", &self.iss).finish()
    }
}

/// `Verify` past `verifyJWT`: the claims decode and the distributed
/// claims (`_claim_names` → `_claim_sources`). The issuer check is
/// [`check_issuer`].
pub fn id_token(payload: &[u8]) -> Result<IdToken, String> {
    let mut t = RawIdToken::default();
    // stdlib: go-oidc's json.Unmarshal(payload, &token).
    json::unmarshal_bytes(payload, &mut t)
        .map_err(|e| format!("oidc: failed to unmarshal claims: {}", e.text()))?;
    // Go ranges over a map (random order); a token with both kinds of
    // fault gets either text there, the first in key order here.
    if let Some(names) = &t.claim_names.0 {
        for src in names.values() {
            if src.is_empty() {
                return Err("oidc: failed to obtain source from claim name".into());
            }
            if t.claim_sources.get(src).is_none() {
                return Err("oidc: source does not exist".into());
            }
        }
    }
    Ok(IdToken { iss: t.iss })
}

/// go-oidc's issuer check (Google's scheme-less issuer allowed only for
/// Google).
pub fn check_issuer(expected: &str, got: &str) -> Result<(), String> {
    if got == expected
        || (expected == "https://accounts.google.com" && got == "accounts.google.com")
    {
        return Ok(());
    }
    Err(format!(
        "oidc: id token issued by a different provider, expected {} got {}",
        gocompat::strconv::quote(expected),
        gocompat::strconv::quote(got)
    ))
}

/// go-jose's `jwt.Audience` (`*Audience` method, go-jose's JSON): a
/// string, or an array of strings.
#[derive(Default)]
struct JwtAudience(Option<Vec<String>>);

const ERR_AUDIENCE: &str =
    "go-jose/go-jose/jwt: expected string or array value to unmarshal to Audience";

impl GoDecode for JwtAudience {
    fn go_type() -> String {
        "jwt.Audience".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let raw = raw_value(u);
        let mut v = Any::default();
        // jose16: go-jose's json.Unmarshal(b, &v) into interface{}.
        if let Err(e) = json::unmarshal_opts(&raw, &mut v, JOSE16) {
            return u.method_error(e.text());
        }
        match &v.0 {
            Value::String(s) => self.0 = Some(vec![s.clone()]),
            Value::Array(a) => {
                let mut out = Vec::with_capacity(a.len());
                for e in a {
                    match e {
                        Value::String(s) => out.push(s.clone()),
                        _ => return u.method_error(ERR_AUDIENCE.into()),
                    }
                }
                self.0 = Some(out);
            }
            _ => u.method_error(ERR_AUDIENCE.into()),
        }
    }
}

/// go-jose's `*jwt.NumericDate` (`strconv.ParseFloat` of the raw bytes,
/// |f| < 2^62, then `int64(f)`).
#[derive(Default)]
struct NumericDate(i64);

const ERR_NUMERIC_DATE: &str =
    "go-jose/go-jose/jwt: expected number value to unmarshal NumericDate";

/// 2^62 (go-jose's `maxNumericDate`).
const MAX_NUMERIC_DATE: f64 = 4_611_686_018_427_387_904.0;

impl GoDecode for NumericDate {
    fn go_type() -> String {
        "jwt.NumericDate".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let raw = raw_value(u);
        let s = String::from_utf8_lossy(&raw);
        // ParseFloat of the raw bytes: only a JSON number literal parses.
        let numeric = raw
            .first()
            .is_some_and(|c| *c == b'-' || c.is_ascii_digit());
        let f = match (numeric, s.parse::<f64>()) {
            (true, Ok(f)) if f.is_finite() => f,
            _ => return u.method_error(ERR_NUMERIC_DATE.into()),
        };
        if f >= MAX_NUMERIC_DATE || f <= -MAX_NUMERIC_DATE {
            return u.method_error(ERR_NUMERIC_DATE.into());
        }
        // int64(f): truncation toward zero (|f| < 2^62 is exact as text).
        match format!("{:.0}", f.trunc()).parse::<i64>() {
            Ok(v) => self.0 = v,
            Err(_) => u.method_error(ERR_NUMERIC_DATE.into()),
        }
    }
}

/// authz.go's `amr` (`*amr` method): `[]string`, nil on any error.
#[derive(Default)]
struct Amr(Option<Vec<String>>);

impl GoDecode for Amr {
    fn go_type() -> String {
        "authz.amr".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let raw = raw_value(u);
        let mut list: Slice<String> = Slice::nil();
        // stdlib: authz.go's json.Unmarshal(b, &list).
        self.0 = match json::unmarshal_bytes(&raw, &mut list) {
            Ok(()) if !list.is_nil() => Some(list.into_vec()),
            _ => None,
        };
    }
}

gocompat::go_struct! {
    decode:
    /// authz.go's `claims` (encoding/json).
    #[derive(Default)]
    struct RawClaims: "authz.claims", "claims" {
        typ: String => "typ",
        azp: String => "azp",
        aud: JwtAudience => "aud",
        scope: String => "scope",
        amr: Amr => "amr",
        preferred_username: String => "preferred_username",
        exp: Option<NumericDate> => "exp",
        nbf: Option<NumericDate> => "nbf",
        iat: Option<NumericDate> => "iat",
        // json.RawMessage: the exact bytes, a literal `null` kept.
        act: RawMessage => "act",
        pc_imp: RawMessage => "pc_imp",
    }
}

/// authz.go's `claims` after the decode. The values come from a verified
/// token; `Debug` prints the shape only.
#[derive(Default)]
pub struct Claims {
    pub typ: String,
    pub azp: String,
    /// `jwt.Audience` (nil when absent).
    pub aud: Option<Vec<String>>,
    pub scope: String,
    pub amr: Option<Vec<String>>,
    pub preferred_username: String,
    /// `*jwt.NumericDate` as Unix seconds.
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    /// The raw `act` / `pc_imp` values (presence refuses the token).
    pub act: Option<Vec<u8>>,
    pub pc_imp: Option<Vec<u8>>,
}

impl fmt::Debug for Claims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Claims")
            .field("typ", &self.typ)
            .field("act", &self.act.is_some())
            .field("pc_imp", &self.pc_imp.is_some())
            .finish_non_exhaustive()
    }
}

/// `idt.Claims(&c)`: encoding/json into authz.go's `claims`.
pub fn gate_claims(payload: &[u8]) -> Result<Claims, String> {
    let mut c = RawClaims::default();
    // stdlib: json.Unmarshal(t.claims, v).
    json::unmarshal_bytes(payload, &mut c).map_err(|e| e.text())?;
    Ok(Claims {
        typ: c.typ,
        azp: c.azp,
        aud: c.aud.0,
        scope: c.scope,
        amr: c.amr.0,
        preferred_username: c.preferred_username,
        exp: c.exp.map(|d| d.0),
        nbf: c.nbf.map(|d| d.0),
        iat: c.iat.map(|d| d.0),
        act: c.act.0,
        pc_imp: c.pc_imp.0,
    })
}

/// [`id_token`] then [`gate_claims`]: the payload of a verified token as
/// Check reads it (the issuer is [`check_issuer`]'s).
pub fn claims(payload: &[u8]) -> Result<Claims, String> {
    id_token(payload)?;
    gate_claims(payload)
}
