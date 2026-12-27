//! Request paths and path rules (group-gate.py ~1248–1425):
//! `_normalize_prefix`, `path_rules_for`, `PathError`,
//! `_resolve_dot_segments`, `normalize_path_candidates`, the Sign-in paths
//! (`SIGNIN_*`, `signin_path`), `_prefix_matches`, `required_path_groups`,
//! and `urllib.parse.unquote` (CPython 3.15.2, the production image) as `py_unquote`.

use crate::hosts::{core_hosts, valid_hostname, ANY_SIGNED_IN};
use crate::policy::Policy;
use crate::policy_error::PolicyError;
use crate::pyfmt::{py_repr_str, py_repr_value};
use crate::pyjson::PyValue;
use crate::pyunicode::{py_lower, py_strip};
use std::fmt;
use std::string::FromUtf8Error;

/// `PathError`: the request path is ambiguous — deny. `Display` = Python's
/// `str(e)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// `'#' in the request URI`
    Fragment,
    /// `path is not valid UTF-8 after decoding`
    NotUtf8,
    /// `encoded slash/backslash/NUL after decoding`
    EncodedSeparator,
    /// `encoded '#' in the path`
    EncodedFragment,
    /// `control character in path`
    Control,
    /// `control character after repeated decoding`
    ControlRepeated,
    /// `path still percent-encoded after repeated decoding`
    StillEncoded,
    /// `encoded '#', '?' or DEL after repeated decoding`
    DelimiterRepeated,
    /// `path is not valid UTF-8 after repeated decoding`
    NotUtf8Repeated,
}

impl PathError {
    pub fn as_str(self) -> &'static str {
        match self {
            PathError::Fragment => "'#' in the request URI",
            PathError::NotUtf8 => "path is not valid UTF-8 after decoding",
            PathError::EncodedSeparator => "encoded slash/backslash/NUL after decoding",
            PathError::EncodedFragment => "encoded '#' in the path",
            PathError::Control => "control character in path",
            PathError::ControlRepeated => "control character after repeated decoding",
            PathError::StillEncoded => "path still percent-encoded after repeated decoding",
            PathError::DelimiterRepeated => "encoded '#', '?' or DEL after repeated decoding",
            PathError::NotUtf8Repeated => "path is not valid UTF-8 after repeated decoding",
        }
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for PathError {}

// ── urllib.parse.unquote ─────────────────────────────────────────────

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// `_unquote_impl` on an ASCII run: split on `%`; a piece starting with
/// two hex digits gives that byte and the rest, any other piece stays
/// literal with its `%`.
fn unquote_bytes(run: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(run.len());
    let mut pieces = run.as_bytes().split(|&b| b == b'%');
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

/// The `errors=` argument of a `str.decode('utf-8', …)` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeErrors {
    /// `errors='strict'`: invalid UTF-8 raises.
    Strict,
    /// `errors='replace'` (unquote's default): each maximal invalid
    /// subpart becomes U+FFFD (CPython's decoder and
    /// `String::from_utf8_lossy` follow the same Unicode policy; proved by
    /// the `utf8` vectors).
    Replace,
}

/// `urllib.parse.unquote(s, errors=…)` (encoding utf-8). `Err` = the
/// strict decode's `UnicodeDecodeError`.
///
/// CPython 3.15.2: no `%` → `s` unchanged; else `_generate_unquoted_parts`:
/// maximal runs of ASCII characters are unquoted to bytes and decoded on
/// their own, non-ASCII characters pass through as they are.
pub fn py_unquote(s: &str, errors: DecodeErrors) -> Result<String, FromUtf8Error> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while !rest.is_empty() {
        let ascii_len = rest.bytes().take_while(u8::is_ascii).count();
        let (run, tail) = rest.split_at(ascii_len);
        if !run.is_empty() {
            let bytes = unquote_bytes(run);
            match errors {
                DecodeErrors::Strict => {
                    out.push_str(&String::from_utf8(bytes)?);
                }
                DecodeErrors::Replace => out.push_str(&String::from_utf8_lossy(&bytes)),
            }
        }
        let non_len = tail
            .char_indices()
            .find(|(_, c)| c.is_ascii())
            .map_or(tail.len(), |(i, _)| i);
        let (non, after) = tail.split_at(non_len);
        out.push_str(non);
        rest = after;
    }
    Ok(out)
}

// ── Small regex equivalents ──────────────────────────────────────────

/// `re.search(r"%(2[fF]|5[cC]|00)", s)` (with_nul) or
/// `re.search(r"%(2[fF]|5[cC])", s)` (`_ENCODED_SEPARATOR_RE`).
fn has_encoded_separator(s: &str, with_nul: bool) -> bool {
    s.as_bytes().windows(3).any(|w| match w {
        [b'%', b'2', b'f' | b'F'] | [b'%', b'5', b'c' | b'C'] => true,
        [b'%', b'0', b'0'] => with_nul,
        _ => false,
    })
}

/// `_PCT_RE.search(s)`: `%[0-9A-Fa-f]{2}`.
fn has_pct_escape(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| matches!(w, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
}

/// `re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*://[^/]*(/.*)?", path)`:
/// None = no match, Some(group 1 or "/").
fn absolute_form_path(path: &str) -> Option<&str> {
    let mut chars = path.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return None,
    }
    let scheme_end = path
        .char_indices()
        .skip(1)
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
        .map_or(path.len(), |(i, _)| i);
    let after = path.get(scheme_end..)?.strip_prefix("://")?;
    match after.find('/') {
        None => Some("/"),
        Some(i) => {
            let tail = after.get(i..)?;
            // `.` matches anything but "\n".
            if tail.contains('\n') {
                None
            } else {
                Some(tail)
            }
        }
    }
}

/// `re.sub(r";[^/]*", "", f)`.
fn strip_params(f: &str) -> String {
    let mut out = String::with_capacity(f.len());
    let mut skipping = false;
    for c in f.chars() {
        if c == ';' {
            skipping = true;
        } else if c == '/' {
            skipping = false;
            out.push(c);
        } else if !skipping {
            out.push(c);
        }
    }
    out
}

// ── Normalisation ────────────────────────────────────────────────────

/// `_resolve_dot_segments(path)`: RFC 3986 remove_dot_segments on an
/// absolute path, plus `//` collapsing.
pub fn resolve_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    for seg in segments.iter().skip(1) {
        match *seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let last = segments.last().copied().unwrap_or("");
    let trailing = path.ends_with('/') || last == "." || last == "..";
    let mut result = String::from("/");
    result.push_str(&out.join("/"));
    if trailing && result != "/" {
        result.push('/');
    }
    result
}

/// `normalize_path_candidates(raw_uri)`: the normalised forms of
/// X-Forwarded-Uri's path (the first = query stripped, decoded once, dot
/// segments resolved), or the PathError Python raises. A missing header
/// is `""` (Python: `raw_uri or "/"`). Since #164 the fully decoded form
/// is refused when still percent-encoded, or when the repeated decoding
/// produced a '#', a '?' (more than once-decoded has), DEL or U+FFFD; and
/// each form also yields a candidate cut at its first '?' / '#'.
pub fn normalize_path_candidates(raw: &str) -> Result<Vec<String>, PathError> {
    let uri = if raw.is_empty() { "/" } else { raw };
    if uri.contains('#') {
        return Err(PathError::Fragment);
    }
    let first = uri.split('?').next().unwrap_or("");
    let path: String = if first.starts_with('/') {
        first.to_string()
    } else {
        match absolute_form_path(first) {
            Some(p) => p.to_string(),
            None => format!("/{first}"),
        }
    };
    let once = py_unquote(&path, DecodeErrors::Strict).map_err(|_| PathError::NotUtf8)?;
    if has_encoded_separator(&once, true) {
        return Err(PathError::EncodedSeparator);
    }
    if once.contains('#') {
        return Err(PathError::EncodedFragment);
    }
    if once.chars().any(|c| u32::from(c) < 0x20 || c == '\u{7f}') {
        return Err(PathError::Control);
    }
    let mut full = once.clone();
    for _ in 0..3 {
        if !has_pct_escape(&full) {
            break;
        }
        // errors='replace' never fails; fail closed if it somehow did.
        full = py_unquote(&full, DecodeErrors::Replace).map_err(|_| PathError::NotUtf8)?;
    }
    if full.chars().any(|c| u32::from(c) < 0x20) {
        return Err(PathError::ControlRepeated);
    }
    if has_pct_escape(&full) {
        return Err(PathError::StillEncoded);
    }
    let count = |s: &str, c: char| s.chars().filter(|&x| x == c).count();
    if full.contains('#') || full.contains('\u{7f}') || count(&full, '?') > count(&once, '?') {
        return Err(PathError::DelimiterRepeated);
    }
    if count(&full, '\u{fffd}') > count(&once, '\u{fffd}') {
        return Err(PathError::NotUtf8Repeated);
    }
    let mut forms = vec![once, full];
    let backslash: Vec<String> = forms.iter().map(|f| f.replace('\\', "/")).collect();
    forms.extend(backslash);
    let params: Vec<String> = forms.iter().map(|f| strip_params(f)).collect();
    forms.extend(params);
    // `re.split(r"[?#]", f, maxsplit=1)[0]` for every form holding '?' or '#'.
    let cut: Vec<String> = forms
        .iter()
        .filter_map(|f| {
            f.find(['?', '#'])
                .map(|i| f.get(..i).unwrap_or("").to_string())
        })
        .collect();
    forms.extend(cut);
    let mut out: Vec<String> = Vec::new();
    for f in &forms {
        let n = if f.starts_with('/') {
            resolve_dot_segments(f)
        } else {
            resolve_dot_segments(&format!("/{f}"))
        };
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

// ── Sign-in paths ────────────────────────────────────────────────────

/// `SIGNIN_EXACT`.
pub const SIGNIN_EXACT: [&str; 2] = ["/signin", "/api/me/signin"];
/// The new UI's Sign-in page (contract §4 "Sign-in paths of the new UI"):
/// the page, its RSC payloads, the two `<head>` scripts and `/api/session`.
pub const SIGNIN_NEW_UI_EXACT: [&str; 7] = [
    "/signin/",
    "/signin/index.txt",
    "/signin/__next._tree.txt",
    "/signin/__next.signin.__PAGE__.txt",
    "/theme-init.js",
    "/freshauth-callback.js",
    "/api/session",
];
/// `SIGNIN_IMPERSONATION_EXACT`, with the new UI's Stop page (contract §4).
pub const SIGNIN_IMPERSONATION_EXACT: [&str; 7] = [
    "/impersonation/stop",
    "/api/me/impersonation",
    "/api/me/impersonation/stop",
    "/impersonation/stop/",
    "/impersonation/stop/index.txt",
    "/impersonation/stop/__next._tree.txt",
    "/impersonation/stop/__next.impersonation.stop.__PAGE__.txt",
];
/// `SIGNIN_PREFIXES`, with the new UI's static export (contract §4).
pub const SIGNIN_PREFIXES: [&str; 3] = ["/api/me/signin/", "/static/", "/_next/static/"];

/// `signin_path(host, raw_path, impersonated)` with the module's DOMAIN
/// (`Config::domain`; `DOMAIN_OK` = `valid_hostname(domain)`). A missing
/// header is `""`.
pub fn signin_path(domain: &str, host: &str, raw_path: &str, impersonated: bool) -> bool {
    if !valid_hostname(domain) || host != format!("people.{domain}") {
        return false;
    }
    let path = raw_path.split('?').next().unwrap_or("");
    if path.contains('\\') || has_encoded_separator(path, false) {
        return false;
    }
    let Ok(candidates) = normalize_path_candidates(raw_path) else {
        return false;
    };
    !candidates.is_empty()
        && candidates.iter().all(|c| {
            SIGNIN_EXACT.contains(&c.as_str())
                || SIGNIN_NEW_UI_EXACT.contains(&c.as_str())
                || (impersonated && SIGNIN_IMPERSONATION_EXACT.contains(&c.as_str()))
                || SIGNIN_PREFIXES
                    .iter()
                    .any(|p| c.starts_with(p) && c.len() > p.len())
        })
}

// ── Path rules ───────────────────────────────────────────────────────

/// `_normalize_prefix(prefix)`.
pub fn normalize_prefix(prefix: &str) -> String {
    let p = format!("/{}", py_strip(prefix).trim_start_matches('/'));
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        "/".to_string()
    } else {
        p.to_string()
    }
}

/// `path_rules_for(policy_doc, host)`: `[(prefix, group)]` for the host
/// (exact key), or the PolicyError Python raises. Core hosts never take
/// rules from the Hub file (one log line, Python's `print`).
pub fn path_rules_for(
    policy: &Policy,
    host: &str,
    log: &mut dyn FnMut(String),
) -> Result<Vec<(String, String)>, PolicyError> {
    let pg = match policy.doc() {
        PyValue::Object(doc) => doc.get("path_groups"),
        _ => None,
    };
    let pg = match pg {
        None | Some(PyValue::Null) => return Ok(Vec::new()),
        Some(PyValue::Object(m)) => m,
        Some(_) => {
            return Err(PolicyError::Python(
                "'path_groups' is not an object".to_string(),
            ))
        }
    };
    let rules_raw = match pg.get(host) {
        None | Some(PyValue::Null) => return Ok(Vec::new()),
        Some(v) => v,
    };
    if core_hosts(policy.domain()).contains(host) {
        log(format!(
            "group-gate: ignoring policy-file path_groups for core host {}",
            py_repr_str(host)
        ));
        return Ok(Vec::new());
    }
    let PyValue::Array(items) = rules_raw else {
        return Err(PolicyError::Python(format!(
            "path_groups for {} is not a list",
            py_repr_str(host)
        )));
    };
    let mut rules = Vec::with_capacity(items.len());
    for rule in items {
        let PyValue::Object(rule) = rule else {
            return Err(PolicyError::Python(format!(
                "path_groups rule for {} is not an object",
                py_repr_str(host)
            )));
        };
        let prefix = rule.get("prefix");
        let group = rule.get("group");
        let prefix = match prefix {
            Some(PyValue::String(p)) if py_strip(p).starts_with('/') => p,
            _ => {
                return Err(PolicyError::Python(format!(
                    "path_groups rule for {} has an invalid prefix {}",
                    py_repr_str(host),
                    py_repr_value(prefix.unwrap_or(&PyValue::Null))
                )))
            }
        };
        let group = match group {
            Some(PyValue::String(g)) if !py_strip(g).is_empty() && py_strip(g) != ANY_SIGNED_IN => {
                g
            }
            _ => {
                return Err(PolicyError::Python(format!(
                    "path_groups rule for {} has an invalid group {}",
                    py_repr_str(host),
                    py_repr_value(group.unwrap_or(&PyValue::Null))
                )))
            }
        };
        let padded = format!("{prefix}/");
        if prefix.contains(['%', '?', '#', '\\', '\0'])
            || padded.contains("/./")
            || padded.contains("/../")
        {
            return Err(PolicyError::Python(format!(
                "path_groups prefix {} for {} is not a normalised path",
                py_repr_str(prefix),
                py_repr_str(host)
            )));
        }
        rules.push((normalize_prefix(prefix), py_strip(group).to_string()));
    }
    Ok(rules)
}

/// `_prefix_matches(path, prefix)`: segment-boundary prefix match.
fn prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `required_path_groups(rules, candidates)`: for every candidate, matched
/// case-sensitively and then after `str.lower()`, the group of the longest
/// matching prefix (length in code points, the first on a tie); distinct
/// groups in first-seen order.
pub fn required_path_groups(rules: &[(String, String)], candidates: &[String]) -> Vec<String> {
    let lowered: Vec<(String, &str)> = rules
        .iter()
        .map(|(p, g)| (py_lower(p), g.as_str()))
        .collect();
    let mut needed: Vec<String> = Vec::new();
    for path in candidates {
        let lower_path = py_lower(path);
        for fold in [false, true] {
            let p: &str = if fold { &lower_path } else { path };
            let mut best: Option<(usize, &str)> = None;
            for (i, (prefix, group)) in rules.iter().enumerate() {
                let pf: &str = if fold {
                    lowered.get(i).map_or(prefix.as_str(), |l| l.0.as_str())
                } else {
                    prefix
                };
                if prefix_matches(p, pf) {
                    let len = pf.chars().count();
                    if best.is_none_or(|(blen, _)| len > blen) {
                        best = Some((len, group));
                    }
                }
            }
            if let Some((_, group)) = best {
                if !needed.iter().any(|n| n == group) {
                    needed.push(group.to_string());
                }
            }
        }
    }
    needed
}
