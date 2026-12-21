//! `urllib.parse.urlsplit(url)` (CPython 3.15.2 — the production image —, str input,
//! `missing_as_none` False) as far as group-gate reads it: `scheme`,
//! `netloc`, `username`, `hostname`, `path`, `query`, `fragment`, and
//! every `ValueError` it raises.
//!
//! - leading C0 controls and spaces stripped, every `\t` `\r` `\n` removed;
//! - a scheme = up to the first `:` when that is past position 0, the
//!   first character an ASCII letter and every character in
//!   `scheme_chars` (lowercased);
//! - a netloc after `//`, up to the first `/` `?` `#`;
//! - ValueError: one bracket without the other; with both,
//!   `_check_bracketed_netloc` (data before `[` or between `]` and `:`,
//!   a bracketed host that is neither IPvFuture `v<hex>.<any>` nor an IPv6
//!   address — an IPv4 one is refused too); a non-ASCII netloc whose NFKC
//!   form holds `/` `?` `#` `@` `:` (`_checknetloc`). NFKC is exact here
//!   per character: no composition ever produces or absorbs one of those
//!   ASCII characters, so the netloc fails exactly when (with `@ : # ?`
//!   removed) it holds one of the 19 code points of `NFKC_NETLOC` (Unicode
//!   17.0.0, Python 3.15.2; pinned by `pages.json`).

use crate::pyipaddress::{is_ipv6_address, parse_ipv4_address};
use crate::pyunicode::py_lower;

/// The code points whose NFKC form contains `/` `?` `#` `@` or `:`
/// (`unicodedata.normalize('NFKC', c)`, Unicode 17.0.0).
pub const NFKC_NETLOC: [u32; 19] = [
    0x2047, 0x2048, 0x2049, 0x2100, 0x2101, 0x2105, 0x2106, 0x2a74, 0xfe13, 0xfe16, 0xfe55, 0xfe56,
    0xfe5f, 0xfe6b, 0xff03, 0xff0f, 0xff1a, 0xff1f, 0xff20,
];

/// `urlsplit` raised ValueError.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlValueError;

/// The parts of a split URL group-gate reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitUrl {
    pub scheme: String,
    pub netloc: String,
    /// `.path` (the log port's `parts.path`).
    pub path: String,
    /// `.query` ("" when there is no `?`).
    pub query: String,
    /// `.fragment` ("" when there is no `#`).
    pub fragment: String,
}

fn scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// `str.rpartition('@')[2]`.
fn after_last_at(s: &str) -> &str {
    s.rsplit_once('@').map_or(s, |(_, h)| h)
}

/// `str.partition(sep)[0]`.
fn before(s: &str, sep: char) -> &str {
    s.split_once(sep).map_or(s, |(b, _)| b)
}

/// `_check_bracketed_host(hostname)`.
fn bracketed_host_ok(h: &str) -> bool {
    if let Some(rest) = h.strip_prefix(['v', 'V']) {
        // \A[vV][a-fA-F0-9]+\..+\z (no `\n` can be left in a netloc)
        let hex = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        let Some(after) = rest.get(hex..) else {
            return false;
        };
        return hex > 0
            && after
                .strip_prefix('.')
                .is_some_and(|tail| !tail.is_empty() && !tail.contains('\n'));
    }
    parse_ipv4_address(h).is_none() && is_ipv6_address(h)
}

/// `_check_bracketed_netloc(netloc)`.
fn bracketed_netloc_ok(netloc: &str) -> bool {
    let hp = after_last_at(netloc);
    let hostname = match hp.split_once('[') {
        Some((before_bracket, bracketed)) => {
            if !before_bracket.is_empty() {
                return false;
            }
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !port.is_empty() && !port.starts_with(':') {
                return false;
            }
            host
        }
        None => before(hp, ':'),
    };
    bracketed_host_ok(hostname)
}

/// `_checknetloc(netloc)`.
fn netloc_nfkc_ok(netloc: &str) -> bool {
    netloc.is_ascii()
        || !netloc
            .chars()
            .filter(|c| !matches!(c, '@' | ':' | '#' | '?'))
            .any(|c| NFKC_NETLOC.contains(&u32::from(c)))
}

/// `urllib.parse.urlsplit(url)`.
pub fn urlsplit(url: &str) -> Result<SplitUrl, UrlValueError> {
    let url: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut rest: &str = &url;
    let mut scheme = String::new();
    if let Some(i) = url.find(':') {
        let head = url.get(..i).unwrap_or("");
        if i > 0
            && head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && head.chars().all(scheme_char)
        {
            scheme = head.to_ascii_lowercase();
            rest = url.get(i.saturating_add(1)..).unwrap_or("");
        }
    }
    let mut netloc = String::new();
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = after.get(..end).unwrap_or("").to_string();
        rest = after.get(end..).unwrap_or("");
        let open = netloc.contains('[');
        let close = netloc.contains(']');
        if open != close {
            return Err(UrlValueError);
        }
        if open && !bracketed_netloc_ok(&netloc) {
            return Err(UrlValueError);
        }
    }
    // url.split('#', 1), then url.split('?', 1).
    let (before_fragment, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (path, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    if !netloc_nfkc_ok(&netloc) {
        return Err(UrlValueError);
    }
    Ok(SplitUrl {
        scheme,
        netloc,
        path: path.to_string(),
        query: query.to_string(),
        fragment: fragment.to_string(),
    })
}

impl SplitUrl {
    /// `.username`.
    pub fn username(&self) -> Option<&str> {
        self.netloc
            .rsplit_once('@')
            .map(|(userinfo, _)| before(userinfo, ':'))
    }

    /// `.hostname`: None when empty; the part before a `%` lowercased
    /// (`str.lower()`), a zone kept as is.
    pub fn hostname(&self) -> Option<String> {
        let hostinfo = after_last_at(&self.netloc);
        let host = match hostinfo.split_once('[') {
            Some((_, bracketed)) => before(bracketed, ']'),
            None => before(hostinfo, ':'),
        };
        if host.is_empty() {
            return None;
        }
        Some(match host.split_once('%') {
            Some((h, zone)) => format!("{}%{zone}", py_lower(h)),
            None => py_lower(host),
        })
    }
}
