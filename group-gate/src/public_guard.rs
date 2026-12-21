//! The public guard (group-gate.py ~1430–1722): `PublicConfig`,
//! `public_config_for`, `php_var_name`, `CredentialError`,
//! `_name_candidates`, `credential_problem`, `_static_ok`,
//! `public_path_allowed`, `public_guard_check`, `log_uri`.
//!
//! **Header interface (Task 14).** `headers` is the request's header list
//! in arrival order, duplicates kept, exactly as Python's
//! `http.client.HTTPMessage` holds it (`self.headers._headers`): each name
//! and value is the latin-1 decoding of the raw bytes (one `char` per
//! byte, U+0000–U+00FF), the value as `email`'s compat32 parser stores it.
//! `headers.keys()` = every name in order; `headers.get_all("Cookie")` =
//! the values whose name `str.lower()`s to `cookie`. The raw request URI
//! (`X-Forwarded-Uri`) is a latin-1 `&str` too (missing header = `""`).

use crate::hosts::core_hosts;
use crate::paths::{normalize_path_candidates, py_unquote, DecodeErrors};
use crate::policy::{Policy, PUBLIC_GUARD_VERSION};
use crate::policy_error::PolicyError;
use crate::pyfmt::{py_repr_list, py_repr_str, py_repr_value};
use crate::pyjson::PyValue;
use crate::pyre::{self, PyPattern, PyReError};
use crate::pyunicode::{py_lower, py_strip};
use std::collections::BTreeSet;
use std::fmt;

/// `PUBLIC_MATCHES`.
pub const PUBLIC_MATCHES: [&str; 3] = ["prefix", "exact", "static"];
/// `PUBLIC_KEYS`.
pub const PUBLIC_KEYS: [&str; 6] = [
    "paths",
    "token_pattern",
    "static_extensions",
    "credential_headers",
    "credential_cookies",
    "credential_query",
];
/// `ALWAYS_CREDENTIAL_HEADERS`.
pub const ALWAYS_CREDENTIAL_HEADERS: [&str; 2] = ["authorization", "proxy-authorization"];
const PUBLIC_TOKEN: &str = "{token}";

/// A published path's `match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicMatch {
    Prefix,
    Exact,
    Static,
}

impl PublicMatch {
    fn from_str(s: &str) -> Option<PublicMatch> {
        match s {
            "prefix" => Some(PublicMatch::Prefix),
            "exact" => Some(PublicMatch::Exact),
            "static" => Some(PublicMatch::Static),
            _ => None,
        }
    }
}

/// `PublicConfig`: a host's validated `public_paths` entry.
#[derive(Debug, Clone)]
pub struct PublicConfig {
    /// `[(path, match)]` in document order.
    pub paths: Vec<(String, PublicMatch)>,
    /// `re.compile(token_pattern)` when a path has `{token}`, else `None`.
    pub token_re: Option<PyPattern>,
    /// `static_extensions`.
    pub exts: Vec<String>,
    /// Normalised header names (lower, `_` → `-`) + the two always ones.
    pub headers: BTreeSet<String>,
    /// `php_var_name(name).lower()` of each `credential_cookies` name.
    pub cookies: BTreeSet<String>,
    /// Same for `credential_query`.
    pub query: BTreeSet<String>,
}

// ── Character classes of the module's regexes (all ASCII, no flags) ──

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-')
}

/// `_TOKEN_CHARS_RE.fullmatch(s)`: `[A-Za-z0-9._~-]{1,128}`.
fn token_chars(s: &str) -> bool {
    let n = s.chars().count();
    (1..=128).contains(&n) && s.chars().all(token_char)
}

/// `_LOG_SEG_RE.fullmatch(s)`: `[A-Za-z0-9._~-]{1,40}`.
fn log_seg(s: &str) -> bool {
    let n = s.chars().count();
    (1..=40).contains(&n) && s.chars().all(token_char)
}

/// `_PUBLIC_PATH_RE.fullmatch(p)`: `(/([A-Za-z0-9._~-]+|\{token\}))+`.
fn public_path_re(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else {
        return false;
    };
    rest.split('/')
        .all(|seg| seg == PUBLIC_TOKEN || (!seg.is_empty() && seg.chars().all(token_char)))
}

/// `_NAME_RE`: `[A-Za-z0-9_.-]{1,64}`.
fn name_re(s: &str) -> bool {
    let n = s.chars().count();
    (1..=64).contains(&n)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `_HEADER_NAME_RE`: `[A-Za-z][A-Za-z0-9_-]{0,63}`.
fn header_name_re(s: &str) -> bool {
    let mut it = s.chars();
    let Some(first) = it.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && s.chars().count() <= 64
        && it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// `_EXT_RE`: `[a-z0-9]{1,8}`.
fn ext_re(s: &str) -> bool {
    let n = s.chars().count();
    (1..=8).contains(&n)
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

// ── public_config_for ────────────────────────────────────────────────

fn perr(text: String) -> PolicyError {
    PolicyError::Python(text)
}

/// `_str_list(entry, key, rx, sub)`.
fn str_list<'a>(
    entry: &'a crate::pyjson::PyMap,
    key: &str,
    rx: fn(&str) -> bool,
    host: &str,
) -> Result<Vec<&'a str>, PolicyError> {
    let bad = || {
        perr(format!(
            "public_paths[{}].{key} is not a list of valid names",
            py_repr_str(host)
        ))
    };
    match entry.get(key) {
        None => Ok(Vec::new()),
        Some(PyValue::Array(items)) => items
            .iter()
            .map(|x| match x {
                PyValue::String(s) if rx(s) => Ok(s.as_str()),
                _ => Err(bad()),
            })
            .collect(),
        Some(_) => Err(bad()),
    }
}

/// `public_config_for(policy_doc, host)` on a validated policy.
pub fn public_config_for(policy: &Policy, host: &str) -> Result<Option<PublicConfig>, PolicyError> {
    public_config_for_doc(policy.doc(), policy.domain(), host)
}

/// `public_config_for(policy_doc, host)` on any parsed document (`domain`
/// = `DOMAIN`, for `core_hosts()`). A document that isn't an object
/// answers like a missing `version` (Python would raise
/// `AttributeError`; every real caller passes a validated object).
pub fn public_config_for_doc(
    doc: &PyValue,
    domain: &str,
    host: &str,
) -> Result<Option<PublicConfig>, PolicyError> {
    let map = doc.as_object();
    let version = map.and_then(|m| m.get("version"));
    let want = PUBLIC_GUARD_VERSION.to_string();
    if !matches!(version, Some(PyValue::Int(t)) if *t == want) {
        return Err(perr(format!(
            "public guard needs policy file version {PUBLIC_GUARD_VERSION}, got {}",
            version.map_or_else(|| "None".to_string(), py_repr_value)
        )));
    }
    let pp = match map.and_then(|m| m.get("public_paths")) {
        None | Some(PyValue::Null) => return Ok(None),
        Some(PyValue::Object(pp)) => pp,
        Some(_) => return Err(perr("'public_paths' is not an object".to_string())),
    };
    if core_hosts(domain).contains(host) {
        return Ok(None);
    }
    let h = py_repr_str(host);
    let entry = match pp.get(host) {
        None | Some(PyValue::Null) => return Ok(None),
        Some(PyValue::Object(e)) => e,
        Some(_) => return Err(perr(format!("public_paths[{h}] is not an object"))),
    };
    let mut unknown: Vec<&str> = entry
        .keys()
        .map(String::as_str)
        .filter(|k| !PUBLIC_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        unknown.dedup();
        return Err(perr(format!(
            "public_paths[{h}] has unknown keys {}",
            py_repr_list(&unknown)
        )));
    }
    let raw_paths = match entry.get("paths") {
        Some(PyValue::Array(a)) if !a.is_empty() => a,
        _ => return Err(perr(format!("public_paths[{h}].paths is empty"))),
    };
    let mut paths = Vec::with_capacity(raw_paths.len());
    let mut has_token = false;
    for p in raw_paths {
        let shape_ok = match p {
            PyValue::Object(m) => m.len() == 2 && m.contains_key("path") && m.contains_key("match"),
            _ => false,
        };
        let (PyValue::Object(m), true) = (p, shape_ok) else {
            return Err(perr(format!(
                "public_paths[{h}] has a malformed path entry {}",
                py_repr_value(p)
            )));
        };
        let path_v = m.get("path").unwrap_or(&PyValue::Null);
        let match_v = m.get("match").unwrap_or(&PyValue::Null);
        let path = match path_v {
            PyValue::String(s) if public_path_re(s) => Some(s.as_str()),
            _ => None,
        };
        let pmatch = match match_v {
            PyValue::String(s) => PublicMatch::from_str(s),
            _ => None,
        };
        let (Some(path), Some(pmatch)) = (path, pmatch) else {
            return Err(perr(format!(
                "public_paths[{h}] has an invalid path {} / match {}",
                py_repr_value(path_v),
                py_repr_value(match_v)
            )));
        };
        let segs: Vec<&str> = path.split('/').skip(1).collect();
        let tokens = segs.iter().filter(|s| **s == PUBLIC_TOKEN).count();
        if segs.iter().any(|s| *s == "." || s.contains(".."))
            || tokens > 1
            || (pmatch != PublicMatch::Prefix && tokens > 0)
        {
            return Err(perr(format!(
                "public_paths[{h}] has an invalid path {}",
                py_repr_str(path)
            )));
        }
        has_token = has_token || tokens > 0;
        paths.push((path.to_string(), pmatch));
    }
    let pat = match entry.get("token_pattern") {
        None => "",
        Some(PyValue::String(s)) => s.as_str(),
        Some(_) => {
            return Err(perr(format!(
                "public_paths[{h}].token_pattern is not a string"
            )))
        }
    };
    let mut token_re = None;
    if has_token {
        if !(pat.starts_with('^') && pat.ends_with('$')) {
            return Err(perr(format!(
                "public_paths[{h}].token_pattern must be anchored"
            )));
        }
        token_re = Some(pyre::compile(pat).map_err(|e| match e {
            PyReError::Python(text) => perr(format!("public_paths[{h}].token_pattern: {text}")),
            PyReError::Overflow => PolicyError::TokenPattern {
                host: host.to_string(),
                reason: "the repetition number is too large (Python raises OverflowError)",
            },
            PyReError::Unsupported(what) => PolicyError::TokenPattern {
                host: host.to_string(),
                reason: what,
            },
        })?);
    }
    let exts: Vec<String> = str_list(entry, "static_extensions", ext_re, host)?
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut headers: BTreeSet<String> =
        str_list(entry, "credential_headers", header_name_re, host)?
            .into_iter()
            .map(|n| n.to_ascii_lowercase().replace('_', "-"))
            .collect();
    headers.extend(ALWAYS_CREDENTIAL_HEADERS.iter().map(|s| s.to_string()));
    let cookies = str_list(entry, "credential_cookies", name_re, host)?
        .into_iter()
        .map(|n| php_var_name(n).to_ascii_lowercase())
        .collect();
    let query = str_list(entry, "credential_query", name_re, host)?
        .into_iter()
        .map(|n| php_var_name(n).to_ascii_lowercase())
        .collect();
    Ok(Some(PublicConfig {
        paths,
        token_re,
        exts,
        headers,
        cookies,
        query,
    }))
}

// ── php_var_name ─────────────────────────────────────────────────────

/// `php_var_name(name)` (bytes → bytes in Python; every caller's bytes are
/// UTF-8, and the mangling only touches ASCII bytes, so `&str` → `String`):
/// cut at the first NUL, leading spaces dropped, `' '` / `'.'` → `_` up to
/// the first `[`; a `[` followed (after one optional ASCII whitespace
/// byte) by a `]` somewhere ends the name; a `[` without one becomes `_`
/// and every `' '`, `'.'`, `'['` after it becomes `_` too.
pub fn php_var_name(name: &str) -> String {
    let name = name.split('\0').next().unwrap_or("");
    let name = name.trim_start_matches(' ');
    let mut out = String::with_capacity(name.len());
    for (i, c) in name.char_indices() {
        match c {
            ' ' | '.' => out.push('_'),
            '[' => {
                let rest = name.get(i.saturating_add(1)..).unwrap_or("");
                // bytes.isspace(): b' \t\n\r\x0b\x0c'.
                let after = match rest.as_bytes().first() {
                    Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) => rest.get(1..).unwrap_or(""),
                    _ => rest,
                };
                if after.contains(']') {
                    return out;
                }
                out.push('_');
                out.extend(rest.chars().map(|ch| match ch {
                    ' ' | '.' | '[' => '_',
                    other => other,
                }));
                return out;
            }
            other => out.push(other),
        }
    }
    out
}

// ── credential_problem ───────────────────────────────────────────────

/// Why a public request carries a credential (`credential_problem`'s
/// answer and `CredentialError`). `Display` = Python's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    /// `credential header {name}` (the name as sent, no repr).
    Header(String),
    /// `credential cookie {name!r}`.
    Cookie(String),
    /// `credential query parameter {name!r}`.
    Query(String),
    /// `name {raw!r} is not valid UTF-8`.
    NotUtf8(String),
    /// `name {raw!r} contains control characters`.
    Control(String),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CredentialError::Header(n) => write!(f, "credential header {n}"),
            CredentialError::Cookie(n) => write!(f, "credential cookie {}", py_repr_str(n)),
            CredentialError::Query(n) => {
                write!(f, "credential query parameter {}", py_repr_str(n))
            }
            CredentialError::NotUtf8(n) => write!(f, "name {} is not valid UTF-8", py_repr_str(n)),
            CredentialError::Control(n) => {
                write!(f, "name {} contains control characters", py_repr_str(n))
            }
        }
    }
}

impl std::error::Error for CredentialError {}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// `urllib.parse.unquote_to_bytes(s)` (on the UTF-8 encoding of `s`).
fn unquote_to_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut pieces = s.as_bytes().split(|&b| b == b'%');
    if let Some(first) = pieces.next() {
        out.extend_from_slice(first);
    }
    for item in pieces {
        match (
            item.first().copied().and_then(hex_value),
            item.get(1).copied().and_then(hex_value),
        ) {
            (Some(hi), Some(lo)) => {
                out.push(hi.wrapping_mul(16).wrapping_add(lo));
                out.extend_from_slice(item.get(2..).unwrap_or(&[]));
            }
            _ => {
                out.push(b'%');
                out.extend_from_slice(item);
            }
        }
    }
    out
}

/// `bytes.strip()` (ASCII whitespace) on a `str` of valid UTF-8.
fn bytes_strip(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// `_name_candidates(raw, url_decoded)`: for the raw name and its `+` →
/// space, percent-decoded form (both always), refused when not UTF-8 or
/// holding a control byte; else `php_var_name(f).lower()` and
/// `f.strip().lower()` (bytes: ASCII-only lowering).
fn name_candidates(raw: &str) -> Result<[String; 4], CredentialError> {
    let decoded = unquote_to_bytes(&raw.replace('+', " "));
    let mut out: [String; 4] = Default::default();
    let forms: [Result<&str, ()>; 2] = [Ok(raw), std::str::from_utf8(&decoded).map_err(|_| ())];
    for (i, form) in forms.into_iter().enumerate() {
        let f = form.map_err(|()| CredentialError::NotUtf8(raw.to_string()))?;
        if f.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(CredentialError::Control(raw.to_string()));
        }
        let slot = i.saturating_mul(2);
        if let Some(s) = out.get_mut(slot) {
            *s = php_var_name(f).to_ascii_lowercase();
        }
        if let Some(s) = out.get_mut(slot.saturating_add(1)) {
            *s = bytes_strip(f).to_ascii_lowercase();
        }
    }
    Ok(out)
}

fn any_in(set: &BTreeSet<String>, names: &[String; 4]) -> bool {
    names.iter().any(|n| set.contains(n))
}

/// `credential_problem(cfg, headers, raw_uri)`: why the request carries a
/// credential, or `None`. Headers first (every name, in order), then each
/// `Cookie` header split on `;` and `,`, then the query (everything after
/// the first `?`) split on `&` and `;`.
pub fn credential_problem(
    cfg: &PublicConfig,
    headers: &[(String, String)],
    raw_uri: &str,
) -> Option<CredentialError> {
    for (name, _) in headers {
        if cfg
            .headers
            .contains(&py_lower(py_strip(name)).replace('_', "-"))
        {
            return Some(CredentialError::Header(name.clone()));
        }
    }
    credential_names(cfg, headers, raw_uri).err()
}

fn credential_names(
    cfg: &PublicConfig,
    headers: &[(String, String)],
    raw_uri: &str,
) -> Result<(), CredentialError> {
    for (name, value) in headers {
        if py_lower(name) != "cookie" {
            continue;
        }
        for part in value.split([';', ',']) {
            let name = part
                .split('=')
                .next()
                .unwrap_or("")
                .trim_start_matches([' ', '\t', '\r', '\n', '\x0b', '\x0c']);
            if name.is_empty() {
                continue;
            }
            if any_in(&cfg.cookies, &name_candidates(name)?) {
                return Err(CredentialError::Cookie(name.to_string()));
            }
        }
    }
    let query = raw_uri.split_once('?').map_or("", |(_, q)| q);
    for part in query.split(['&', ';']) {
        let name = part.split('=').next().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if any_in(&cfg.query, &name_candidates(name)?) {
            return Err(CredentialError::Query(name.to_string()));
        }
    }
    Ok(())
}

// ── public_path_allowed ──────────────────────────────────────────────

/// `[A-Za-z0-9_~@+-]`.
fn static_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '~' | '@' | '+' | '-')
}

/// `_static_ok(path, prefix, exts)`.
fn static_ok(path: &str, prefix: &str, exts: &[String]) -> bool {
    if exts.is_empty() {
        return false;
    }
    let Some(rest) = path.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    let (dirs, file) = match rest.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, rest),
    };
    if let Some(dirs) = dirs {
        if dirs
            .split('/')
            .any(|d| d.is_empty() || !d.chars().all(static_char))
        {
            return false;
        }
    }
    // [A-Za-z0-9_~@+-][A-Za-z0-9._~@+-]*\.([A-Za-z0-9]+): the extension
    // is what follows the last '.', the stem is non-empty.
    let Some((stem, ext)) = file.rsplit_once('.') else {
        return false;
    };
    let mut stem_chars = stem.chars();
    let first_ok = stem_chars.next().is_some_and(static_char);
    first_ok
        && stem_chars.all(|c| c == '.' || static_char(c))
        && !ext.is_empty()
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
        && exts.iter().any(|e| e == ext)
}

/// `public_path_allowed(cfg, path)`: is a normalised path inside one of
/// the published patterns.
pub fn public_path_allowed(cfg: &PublicConfig, path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').skip(1).collect();
    for (pattern, pmatch) in &cfg.paths {
        if *pmatch == PublicMatch::Static {
            if static_ok(path, pattern, &cfg.exts) {
                return true;
            }
            continue;
        }
        let psegs: Vec<&str> = pattern.split('/').skip(1).collect();
        if segs.len() < psegs.len() || (*pmatch == PublicMatch::Exact && segs.len() != psegs.len())
        {
            continue;
        }
        let ok = psegs.iter().zip(segs.iter()).all(|(ps, s)| {
            if *ps == PUBLIC_TOKEN {
                cfg.token_re
                    .as_ref()
                    .is_some_and(|re| token_chars(s) && *s != "." && *s != ".." && re.fullmatch(s))
            } else {
                ps == s
            }
        });
        if ok {
            return true;
        }
    }
    false
}

// ── public_guard_check ───────────────────────────────────────────────

/// `re.search(r"%(2[fF]|5[cC]|00|23)", raw_path)`.
fn has_bad_escape(raw_path: &str) -> bool {
    raw_path.as_bytes().windows(3).any(|w| {
        matches!(
            w,
            [b'%', b'2', b'f' | b'F']
                | [b'%', b'5', b'c' | b'C']
                | [b'%', b'0', b'0']
                | [b'%', b'2', b'3']
        )
    })
}

/// `public_guard_check(policy_doc, host, headers, raw_uri)`: `None` to
/// allow the public request, else the reason to deny.
pub fn public_guard_check(
    policy: &Policy,
    host: &str,
    headers: &[(String, String)],
    raw_uri: &str,
) -> Option<String> {
    public_guard_check_doc(policy.doc(), policy.domain(), host, headers, raw_uri)
}

/// `public_guard_check` on any parsed document (see `public_config_for_doc`).
pub fn public_guard_check_doc(
    doc: &PyValue,
    domain: &str,
    host: &str,
    headers: &[(String, String)],
    raw_uri: &str,
) -> Option<String> {
    let cfg = match public_config_for_doc(doc, domain, host) {
        Err(e) => return Some(format!("policy: {e}")),
        Ok(None) => return Some("no public exception for this host".to_string()),
        Ok(Some(cfg)) => cfg,
    };
    if raw_uri.contains('#') {
        return Some("path: '#' in the request URI".to_string());
    }
    let raw_path = raw_uri.split('?').next().unwrap_or("");
    if has_bad_escape(raw_path) {
        return Some("path: encoded slash, backslash, NUL or '#'".to_string());
    }
    let candidates = match normalize_path_candidates(raw_uri) {
        Err(e) => return Some(format!("path: {e}")),
        Ok(c) => c,
    };
    if candidates.iter().any(|c| !public_path_allowed(&cfg, c)) {
        return Some("path is not public".to_string());
    }
    credential_problem(&cfg, headers, raw_uri).map(|e| e.to_string())
}

// ── log_uri ──────────────────────────────────────────────────────────

/// `log_uri(raw_uri, cfg)`: a request URI for logs, never holding a
/// token, query value, cookie or credential. Path segments are masked
/// `<token>` where a published `{token}` sits, when not
/// `[A-Za-z0-9._~-]{1,40}`, longer than 16, holding a digit, or (with a
/// config) matched by `token_pattern` at 6+ characters; query parameters
/// by name only (`<name>` unless `[A-Za-z0-9._~-]{1,40}`), the first 20,
/// then `&…`.
pub fn log_uri(raw_uri: &str, cfg: Option<&PublicConfig>) -> String {
    let (path, query) = raw_uri.split_once('?').unwrap_or((raw_uri, ""));
    let path = path.split('#').next().unwrap_or("");
    // unquote(errors='replace') never fails.
    let path =
        py_unquote(path, DecodeErrors::Replace).unwrap_or_else(|_| "<undecodable>".to_string());
    let segs: Vec<&str> = path.split('/').skip(1).collect();
    let mut token_slots: BTreeSet<usize> = BTreeSet::new();
    if let Some(cfg) = cfg {
        for (pattern, _) in &cfg.paths {
            let psegs: Vec<&str> = pattern.split('/').skip(1).collect();
            if let Some(idx) = psegs.iter().position(|s| *s == PUBLIC_TOKEN) {
                if segs.len() > idx && segs.get(..idx) == psegs.get(..idx) {
                    token_slots.insert(idx);
                }
            }
        }
    }
    let token_re = cfg.and_then(|c| c.token_re.as_ref());
    let out: Vec<&str> = segs
        .iter()
        .enumerate()
        .map(|(i, seg)| {
            let opaque = token_slots.contains(&i)
                || !log_seg(seg)
                || seg.chars().count() > 16
                || seg.chars().any(|c| c.is_ascii_digit())
                || token_re.is_some_and(|re| re.fullmatch(seg) && seg.chars().count() >= 6);
            if opaque && !seg.is_empty() {
                "<token>"
            } else {
                seg
            }
        })
        .collect();
    let mut logged = format!("/{}", out.join("/"));
    if !query.is_empty() {
        let names: Vec<&str> = query
            .split(['&', ';'])
            .map(|part| part.split('=').next().unwrap_or(""))
            .filter(|n| !n.is_empty())
            .map(|n| if log_seg(n) { n } else { "<name>" })
            .collect();
        logged.push('?');
        logged.push_str(&names.iter().take(20).copied().collect::<Vec<_>>().join("&"));
        if names.len() > 20 {
            logged.push_str("&…");
        }
    }
    logged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn php_mangling_suite() {
        for (raw, want) in [
            ("nc_token", "nc_token"),
            ("nc.token", "nc_token"),
            ("nc token", "nc_token"),
            (" nc_token", "nc_token"),
            ("   nc.token", "nc_token"),
            ("nc[token", "nc_token"),
            ("nc[to.ken", "nc_to_ken"),
            ("nc[to[ken", "nc_to_ken"),
            ("nc_token[]", "nc_token"),
            ("nc_token[x]", "nc_token"),
            ("nc_token[ ]", "nc_token"),
            ("nc_token[x][y]", "nc_token"),
            ("nc_token\0junk", "nc_token"),
            ("nc+token", "nc+token"),
            ("", ""),
        ] {
            assert_eq!(php_var_name(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn bad_escapes() {
        assert!(has_bad_escape("/a%2Fb"));
        assert!(has_bad_escape("/a%5cb"));
        assert!(has_bad_escape("/a%00"));
        assert!(has_bad_escape("/a%23"));
        assert!(!has_bad_escape("/a%2e%5d"));
    }
}
