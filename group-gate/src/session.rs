//! Session claims, identity headers, step-up and sign-out URLs
//! (group-gate.py ~814–885, 2992, 3455–3550, 3586, 3880–3930):
//! `decode_jwt_payload`, `log_session_id`, `session_username`,
//! `identity_headers`, `return_path`, `stepup_url`, `signin_page_url`,
//! `sign_out_url`, `signed_out_url`, `signout_origins`, `signout_refusal`.
//!
//! Headers are the request's list as `public_guard` documents it (arrival
//! order, duplicates kept, each value the latin-1 decoding of its bytes);
//! `headers.get(name)` = the first value whose name `str.lower()`s to
//! `name.lower()`, `get_all` = every such value. Values returned here are
//! the same latin-1 `char`s, sent back as one byte each.
//!
//! **`decode_jwt_payload` = PyJWT 2.15.1's `jwt.decode(token,
//! options={"verify_signature": False})`**, every refusal of that path
//! (`PyJWTError` → `{}`) ported:
//!
//! - `token.encode("utf-8")`; `rsplit(b".", 1)` then `split(b".", 1)`:
//!   fewer than two dots = "Not enough segments" (more dots end up in the
//!   payload segment, which then fails the alphabet check);
//! - each segment (`_decode_base64url_segment`): at most two trailing `=`,
//!   and with any `=` the whole segment a multiple of 4; the rest only
//!   `[A-Za-z0-9_-]` (no `+` `/`, whitespace or non-ASCII) and not of
//!   length 1 mod 4; decoded and re-encoded it must be the same text (no
//!   stray trailing bits);
//! - the header: `json.loads(bytes)` (any error → `{}`), a dict; `alg` is
//!   never looked at (missing, `none`, any value pass: no verification);
//!   `kid`, when present, a str; `crit`, when present, a non-empty list of
//!   str, each `b64` and present as a key; `b64` exactly `false` →
//!   always `{}` here (the payload segment must be empty, then either
//!   `crit` lacks `b64` or no `detached_payload` is given — both raise);
//! - the payload segment decoded the same way, then the crypto segment;
//! - the payload: `json.loads(bytes)` (`ValueError` / `RecursionError` →
//!   `{}`), a dict; no claim is validated (every `verify_*` is off).
//!
//! `json.loads(bytes)` is `pyjson::py_json_loads_bytes_marked`
//! (encoding detection, `surrogatepass`). Where Python returns claims this
//! gate can't hold (NaN / Infinity, a lone surrogate, nesting past 127 —
//! pyjson's Unsupported class) the answer is `Err(ClaimsUnreadable)`,
//! which the caller must turn into a DENY, never into "no claims": `{}`
//! would serve a token carrying `act` / `pc_imp` as the plain user.
//! `Ok({})` exactly where Python returns `{}`, with one recorded deny-side
//! difference: a header object pyjson refuses (NaN / Infinity / deep) whose
//! token Python would refuse later for its `kid` / `crit` / `b64` is Err
//! too (a header holding only lone surrogates is exact: they are never
//! compared with `kid` / `crit` / `b64`).

use crate::hosts::valid_hostname;
use crate::pyjson::{py_json_loads_bytes_marked, JsonError, PyMap, PyValue};
use crate::pyunicode::{py_lower, py_strip};
use crate::rules::STEPUP_METHODS;
use std::collections::BTreeSet;
use std::fmt;

/// The token's claims (or header) are a JSON value json.loads accepts
/// and this gate can't hold. Carries no token text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimsUnreadable;

impl fmt::Display for ClaimsUnreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the access token holds JSON json.loads accepts and this gate does not \
             (NaN / Infinity, a lone surrogate or nesting past 127)",
        )
    }
}

impl std::error::Error for ClaimsUnreadable {}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_value(c: u8) -> Option<u32> {
    B64URL
        .iter()
        .position(|&a| a == c)
        .and_then(|i| u32::try_from(i).ok())
}

/// `base64url_decode` of a text of the alphabet whose length isn't 1 mod 4
/// (the caller checked both).
fn b64url_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in s {
        acc = (acc << 6) | b64url_value(b)?;
        bits = bits.checked_add(6)?;
        if bits >= 8 {
            bits = bits.checked_sub(8)?;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1u32 << bits).checked_sub(1)?;
        }
    }
    Some(out)
}

/// `base64url_encode`: urlsafe base64 without `=`.
fn b64url_encode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
    let sym = |v: u32| B64URL.get(usize::try_from(v & 63).unwrap_or(0)).copied();
    for chunk in raw.chunks(3) {
        let mut n: u32 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            n |= u32::from(b) << (16u32.saturating_sub(8u32.saturating_mul(i as u32)));
        }
        let count = chunk.len().saturating_add(1);
        for i in 0..count {
            let shift = 18u32.saturating_sub(6u32.saturating_mul(i as u32));
            if let Some(c) = sym(n >> shift) {
                out.push(c);
            }
        }
    }
    out
}

/// `PyJWS._decode_base64url_segment(segment, name)`: None = DecodeError.
fn b64_segment(segment: &[u8]) -> Option<Vec<u8>> {
    let mut stripped = segment;
    let mut padding: u32 = 0;
    while let Some(rest) = stripped.strip_suffix(b"=") {
        stripped = rest;
        padding = padding.saturating_add(1);
        if padding > 2 {
            return None;
        }
    }
    if padding > 0 && !segment.len().is_multiple_of(4) {
        return None;
    }
    if stripped.len() % 4 == 1 || !stripped.iter().all(|c| B64URL.contains(c)) {
        return None;
    }
    let decoded = b64url_decode(stripped)?;
    (b64url_encode(&decoded) == stripped).then_some(decoded)
}

/// JSON's whitespace before the first value (`WHITESPACE`): an accepted
/// text whose first other character is `{` is an object.
fn starts_object(text: &[u8]) -> bool {
    text.iter()
        .find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(&b'{')
}

/// What PyJWS made of the header.
enum Header {
    Known(PyMap),
    /// A dict json.loads accepts, pyjson refuses: its keys are unknown.
    Unknown,
}

/// `PyJWS._validate_headers(header)` (+ `b64` exactly false, which always
/// fails on this path): true = PyJWT would go on.
fn header_ok(h: &PyMap) -> bool {
    if let Some(kid) = h.get("kid") {
        if kid.as_str().is_none() {
            return false;
        }
    }
    if let Some(crit) = h.get("crit") {
        let Some(list) = crit.as_array().filter(|l| !l.is_empty()) else {
            return false;
        };
        for ext in list {
            let Some(e) = ext.as_str() else {
                return false;
            };
            if e != "b64" || !h.contains_key(e) {
                return false;
            }
        }
    }
    h.get("b64") != Some(&PyValue::Bool(false))
}

/// `decode_jwt_payload(token)`: the claims PyJWT returns without
/// verification; `Ok(empty)` where Python returns `{}`; Err where Python
/// returns claims this gate can't hold (the caller denies).
pub fn decode_jwt_payload(token: &str) -> Result<PyMap, ClaimsUnreadable> {
    let none = || Ok(PyMap::new());
    let b = token.as_bytes();
    let Some(last) = b.iter().rposition(|&c| c == b'.') else {
        return none();
    };
    let (signing_input, crypto) = (
        b.get(..last).unwrap_or_default(),
        b.get(last.saturating_add(1)..).unwrap_or_default(),
    );
    let Some(first) = signing_input.iter().position(|&c| c == b'.') else {
        return none();
    };
    let header_seg = signing_input.get(..first).unwrap_or_default();
    let payload_seg = signing_input
        .get(first.saturating_add(1)..)
        .unwrap_or_default();
    let Some(header_data) = b64_segment(header_seg) else {
        return none();
    };
    let header = match py_json_loads_bytes_marked(&header_data) {
        Err(JsonError::Python(_)) => return none(),
        Err(JsonError::Unsupported(_)) if !starts_object(&header_data) => return none(),
        Err(JsonError::Unsupported(_)) => Header::Unknown,
        // Surrogates (as U+FFFD) never meet `kid` / `crit` / `b64`'s tests.
        Ok(v) => match v.value {
            PyValue::Object(m) => Header::Known(m),
            _ => return none(),
        },
    };
    let b64_false =
        matches!(&header, Header::Known(h) if h.get("b64") == Some(&PyValue::Bool(false)));
    if b64_false {
        // The payload segment must be empty, then decode_complete raises
        // (crit without b64, or no detached_payload): `{}` either way.
        return none();
    }
    // An Unknown header with b64 false would refuse a non-empty payload
    // segment and every empty one: `{}` too unless everything below holds.
    let Some(payload) = b64_segment(payload_seg) else {
        return none();
    };
    if b64_segment(crypto).is_none() {
        return none();
    }
    if let Header::Known(h) = &header {
        if !header_ok(h) {
            return none();
        }
    } else if payload_seg.is_empty() {
        return none();
    }
    let claims = match py_json_loads_bytes_marked(&payload) {
        Err(JsonError::Python(_)) => return none(),
        Err(JsonError::Unsupported(_)) if !starts_object(&payload) => return none(),
        Err(JsonError::Unsupported(_)) => return Err(ClaimsUnreadable),
        Ok(v) => match v.value {
            PyValue::Object(_) if v.surrogates => return Err(ClaimsUnreadable),
            PyValue::Object(m) => m,
            _ => return none(),
        },
    };
    match header {
        Header::Known(_) => Ok(claims),
        Header::Unknown => Err(ClaimsUnreadable),
    }
}

/// `log_session_id(claims, user)`: the token's `sid` (stripped), else
/// `<user.lower()>@<auth_time>` for an int `auth_time` (not a bool), else "".
pub fn log_session_id(claims: &PyMap, user: &str) -> String {
    if let Some(PyValue::String(sid)) = claims.get("sid") {
        let s = py_strip(sid);
        if !s.is_empty() {
            return s.to_string();
        }
    }
    match claims.get("auth_time") {
        Some(PyValue::Int(t)) if !user.is_empty() => format!("{}@{t}", py_lower(user)),
        _ => String::new(),
    }
}

// ── Headers ──────────────────────────────────────────────────────────

/// `headers.get(name)`: the first value under `name` (any case).
fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let want = py_lower(name);
    headers
        .iter()
        .find(|(k, _)| py_lower(k) == want)
        .map(|(_, v)| v.as_str())
}

/// `_header_values(headers, name)` = `headers.get_all(name)`.
pub fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    let want = py_lower(name);
    headers
        .iter()
        .filter(|(k, _)| py_lower(k) == want)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// `USERNAME_HEADER`: the one header the signed-in username is read from.
pub const USERNAME_HEADER: &str = "X-Auth-Request-Preferred-Username";
/// `TOKEN_HEADERS`.
pub const TOKEN_HEADERS: [&str; 2] = ["Authorization", "X-Forwarded-Access-Token"];

/// `session_username(headers)`: the stripped username, "" when missing
/// (the caller denies).
pub fn session_username(headers: &[(String, String)]) -> &str {
    py_strip(header_get(headers, USERNAME_HEADER).unwrap_or_default())
}

/// `identity_headers(headers, groups, omit_tokens)`: the allow's identity
/// headers in Python's dict order. The user only from USERNAME_HEADER,
/// never the email or Keycloak's id.
pub fn identity_headers(
    headers: &[(String, String)],
    groups: Option<&str>,
    omit_tokens: bool,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let user = session_username(headers);
    let email = py_strip(header_get(headers, "X-Auth-Request-Email").unwrap_or_default());
    let groups =
        groups.unwrap_or_else(|| header_get(headers, "X-Auth-Request-Groups").unwrap_or_default());
    let mut push = |k: &str, v: &str| out.push((k.to_string(), v.to_string()));
    if !user.is_empty() {
        push("X-Forwarded-User", user);
        push("X-Auth-Request-User", user);
        push(USERNAME_HEADER, user);
    }
    if !email.is_empty() {
        push("X-Forwarded-Email", email);
        push("X-Auth-Request-Email", email);
    }
    if !groups.is_empty() {
        push("X-Auth-Request-Groups", groups);
    }
    if !omit_tokens {
        for name in TOKEN_HEADERS {
            if let Some(v) = header_get(headers, name).filter(|v| !v.is_empty()) {
                push(name, v);
            }
        }
    }
    out
}

// ── Step-up ──────────────────────────────────────────────────────────

/// `RETURN_PATH_MAX`.
pub const RETURN_PATH_MAX: usize = 2048;

/// `return_path(raw_uri, method)`: the X-Forwarded-Uri when a GET and
/// plainly a same-host path (starts with `/` not `//`, no `\` or `%5c` in
/// any case, every char 0x21–0x7e, ≤ 2048 bytes), else "/".
pub fn return_path<'a>(raw_uri: &'a str, method: &str) -> &'a str {
    let uri = raw_uri;
    if method != "GET" || !uri.starts_with('/') || uri.starts_with("//") {
        return "/";
    }
    if uri.contains('\\') || uri.to_ascii_lowercase().contains("%5c") {
        return "/";
    }
    if uri.chars().any(|c| !('\x21'..='\x7e').contains(&c)) || uri.len() > RETURN_PATH_MAX {
        return "/";
    }
    uri
}

/// `ValueError(f"not a step-up method: {method!r}")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotStepupMethod(pub String);

impl fmt::Display for NotStepupMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not a step-up method: {}",
            crate::pyfmt::py_repr_str(&self.0)
        )
    }
}

impl std::error::Error for NotStepupMethod {}

/// `urllib.parse.quote_plus(s, safe='')` on a str (UTF-8).
fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `urllib.parse.urlencode({"pc_method": method, "rd": rd})`.
fn stepup_query(method: &str, rd: &str) -> String {
    format!("pc_method={}&rd={}", quote_plus(method), quote_plus(rd))
}

/// `stepup_url(host, method, extra, path)` with `DOMAIN` = `domain`:
/// Err for a method outside `STEPUP_METHODS` (Python's ValueError).
pub fn stepup_url(
    domain: &str,
    host: &str,
    method: &str,
    extra: bool,
    path: &str,
) -> Result<String, NotStepupMethod> {
    if !STEPUP_METHODS.contains(&method) {
        return Err(NotStepupMethod(method.to_string()));
    }
    if extra {
        return Ok(format!(
            "https://{host}/oauth2/start?{}",
            stepup_query(method, path)
        ));
    }
    let query = stepup_query(method, &format!("https://{host}{path}"));
    Ok(format!("https://auth.{domain}/oauth2/start?{query}"))
}

/// `signin_page_url(domain)`.
pub fn signin_page_url(domain: &str) -> String {
    format!("https://people.{domain}/signin")
}

// ── Sign-out ─────────────────────────────────────────────────────────

/// `SIGNOUT_PATH`, `SIGNOUT_GUARD_PATH`, `SIGNED_OUT_PATH`.
pub const SIGNOUT_PATH: &str = "/oauth2/sign_out";
pub const SIGNOUT_GUARD_PATH: &str = "/signout-guard";
pub const SIGNED_OUT_PATH: &str = "/signed-out";

/// `sign_out_url(domain)`.
pub fn sign_out_url(domain: &str) -> String {
    format!("https://auth.{domain}{SIGNOUT_PATH}")
}

/// `signed_out_url(domain)`.
pub fn signed_out_url(domain: &str) -> String {
    format!("https://{domain}{SIGNED_OUT_PATH}")
}

/// `signout_origins(domain)`.
pub fn signout_origins(domain: &str) -> BTreeSet<String> {
    [
        domain.to_string(),
        format!("hub.{domain}"),
        format!("people.{domain}"),
        format!("auth.{domain}"),
    ]
    .into_iter()
    .map(|h| format!("https://{h}"))
    .collect()
}

/// `s[:16]` in code points.
fn first16(s: &str) -> String {
    s.chars().take(16).collect()
}

/// `signout_refusal(method, raw_uri, headers, domain)`: None = this POST
/// may sign the browser out, else why not (logged, never shown).
pub fn signout_refusal(
    method: &str,
    raw_uri: &str,
    headers: &[(String, String)],
    domain: &str,
) -> Option<String> {
    if !valid_hostname(domain) {
        return Some("PORTCULLIS_DOMAIN is not a valid hostname".to_string());
    }
    if method != "POST" {
        let m = first16(method);
        return Some(format!("method {}", if m.is_empty() { "-" } else { &m }));
    }
    if raw_uri != SIGNOUT_PATH {
        return Some(format!("a path or query other than {SIGNOUT_PATH}"));
    }
    let cts = header_values(headers, "Content-Type");
    if cts.len() > 1 {
        return Some("more than one Content-Type".to_string());
    }
    if let Some(ct) = cts.first() {
        let main = ct.split_once(';').map_or(*ct, |(a, _)| a);
        if py_lower(py_strip(main)) != "text/plain" {
            return Some("Content-Type isn't text/plain".to_string());
        }
    }
    let sites: Vec<String> = header_values(headers, "Sec-Fetch-Site")
        .into_iter()
        .map(|v| py_lower(py_strip(v)))
        .collect();
    let origins: Vec<&str> = header_values(headers, "Origin")
        .into_iter()
        .map(py_strip)
        .collect();
    if sites.len() > 1 || origins.len() > 1 {
        return Some("more than one Sec-Fetch-Site or Origin".to_string());
    }
    let site = sites.first().map_or("", String::as_str);
    let origin = origins.first().copied().unwrap_or_default();
    if site == "same-origin" {
        return None;
    }
    if !site.is_empty() && site != "same-site" {
        return Some(format!("Sec-Fetch-Site {}", first16(site)));
    }
    if !signout_origins(domain).contains(origin) {
        return Some("an Origin that isn't a Portcullis page's".to_string());
    }
    None
}
