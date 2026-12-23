//! cookie — Go 1.27.4's cookie reading (`Request.Cookie`, `readCookies`)
//! and `Cookie.String` (the `Set-Cookie` value), ported from
//! net/http/cookie.go.
//!
//! `Cookie.Expires` is not ported (enroll sets `MaxAge` only), nor the
//! `httpcookiemaxnum` GODEBUG (the default limit, 3000, applies). The
//! lines Go writes with `log.Printf` while sanitising come back from
//! [`Cookie::string`] for the caller to log.

use super::{is_token, Header};
use crate::strconv::{quote_bytes, quote_rune};

/// Go `SameSite` (cookie.go:54); `Unset` is Go's zero value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    #[default]
    Unset,
    Default,
    Lax,
    Strict,
    None,
}

/// Go `http.Cookie` (cookie.go:26) without `Expires`, `RawExpires` and
/// `Raw`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookie {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub quoted: bool,
    pub path: Vec<u8>,
    pub domain: Vec<u8>,
    /// Go `MaxAge`: 0 = no Max-Age attribute, < 0 = `Max-Age=0`.
    pub max_age: i64,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub partitioned: bool,
}

/// Go `defaultCookieMaxNum` (cookie.go:71).
const DEFAULT_COOKIE_MAX_NUM: usize = 3000;

/// Go `textproto.TrimString` (textproto.go:127): ASCII space, tab, CR,
/// LF trimmed.
pub fn trim_string(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let s = s.get(start..).unwrap_or_default();
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(0, |i| i.saturating_add(1));
    s.get(..end).unwrap_or_default()
}

/// Go `validCookieValueByte` (cookie.go:517).
fn valid_cookie_value_byte(b: u8) -> bool {
    (0x20..0x7f).contains(&b) && b != b'"' && b != b';' && b != b'\\'
}

/// Go `validCookiePathByte` (cookie.go:527).
fn valid_cookie_path_byte(b: u8) -> bool {
    (0x20..0x7f).contains(&b) && b != b';'
}

/// Go `parseCookieValue` (cookie.go:562).
fn parse_cookie_value(raw: &[u8], allow_double_quote: bool) -> Option<(Vec<u8>, bool)> {
    let mut raw = raw;
    let mut quoted = false;
    // Strip the quotes, if present.
    if allow_double_quote
        && raw.len() > 1
        && raw.first() == Some(&b'"')
        && raw.last() == Some(&b'"')
    {
        raw = raw.get(1..raw.len().saturating_sub(1)).unwrap_or_default();
        quoted = true;
    }
    if raw.iter().all(|&c| valid_cookie_value_byte(c)) {
        Some((raw.to_vec(), quoted))
    } else {
        None
    }
}

/// Go `readCookies` (cookie.go:370): the cookies of the `Cookie` header
/// lines, only those named `filter` unless it is empty.
pub fn read_cookies(h: &Header, filter: &[u8]) -> Vec<Cookie> {
    let Some(lines) = h.get_raw(b"Cookie") else {
        return Vec::new();
    };
    if lines.is_empty() {
        return Vec::new();
    }
    let cookie_count = lines.iter().fold(0usize, |n, line| {
        n.saturating_add(line.iter().filter(|&&c| c == b';').count())
            .saturating_add(1)
    });
    if cookie_count > DEFAULT_COOKIE_MAX_NUM {
        return Vec::new();
    }
    let mut cookies = Vec::new();
    for line in lines {
        let mut line = trim_string(line);
        while !line.is_empty() {
            // continue since we have rest
            let (part, rest) = match line.iter().position(|&c| c == b';') {
                Some(i) => (
                    line.get(..i).unwrap_or_default(),
                    line.get(i.saturating_add(1)..).unwrap_or_default(),
                ),
                None => (line, <&[u8]>::default()),
            };
            line = rest;
            let part = trim_string(part);
            if part.is_empty() {
                continue;
            }
            let (name, val) = match part.iter().position(|&c| c == b'=') {
                Some(i) => (
                    part.get(..i).unwrap_or_default(),
                    part.get(i.saturating_add(1)..).unwrap_or_default(),
                ),
                None => (part, <&[u8]>::default()),
            };
            let name = trim_string(name);
            if !is_token(name) {
                continue;
            }
            if !filter.is_empty() && filter != name {
                continue;
            }
            let Some((value, quoted)) = parse_cookie_value(val, true) else {
                continue;
            };
            cookies.push(Cookie {
                name: name.to_vec(),
                value,
                quoted,
                ..Cookie::default()
            });
        }
    }
    cookies
}

/// Go `Request.Cookies` (request.go:433).
pub fn cookies(h: &Header) -> Vec<Cookie> {
    read_cookies(h, b"")
}

/// Go `Request.Cookie` (request.go:453): the first cookie named `name`
/// (`None` = `ErrNoCookie`).
pub fn cookie(h: &Header, name: &[u8]) -> Option<Cookie> {
    if name.is_empty() {
        return None;
    }
    read_cookies(h, name).into_iter().next()
}

/// Go `isCookieDomainName` (cookie.go:436).
fn is_cookie_domain_name(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let s = s.strip_prefix(b".").unwrap_or(s);
    let mut last = b'.';
    let mut ok = false; // Ok once we've seen a letter.
    let mut partlen = 0usize;
    for &c in s {
        if c.is_ascii_alphabetic() {
            // No '_' allowed here (in contrast to package net).
            ok = true;
            partlen = partlen.saturating_add(1);
        } else if c.is_ascii_digit() {
            // fine
            partlen = partlen.saturating_add(1);
        } else if c == b'-' {
            // Byte before dash cannot be dot.
            if last == b'.' {
                return false;
            }
            partlen = partlen.saturating_add(1);
        } else if c == b'.' {
            // Byte before dot cannot be dot, dash.
            if last == b'.' || last == b'-' {
                return false;
            }
            if partlen > 63 || partlen == 0 {
                return false;
            }
            partlen = 0;
        } else {
            return false;
        }
        last = c;
    }
    if last == b'-' || partlen > 63 {
        return false;
    }
    ok
}

/// Go `validCookieDomain` (cookie.go:417): a domain name, or an IPv4
/// address (`net.ParseIP` and no colon).
fn valid_cookie_domain(v: &[u8]) -> bool {
    if is_cookie_domain_name(v) {
        return true;
    }
    match std::str::from_utf8(v) {
        Ok(s) => crate::net::parse_ip(s).is_some() && !s.contains(':'),
        Err(_) => false,
    }
}

/// Go `sanitizeOrWarn` (cookie.go:531): the bytes `valid` keeps, and the
/// log line for the first invalid one.
fn sanitize_or_warn(
    field_name: &str,
    valid: fn(u8) -> bool,
    v: &[u8],
    logs: &mut Vec<String>,
) -> Vec<u8> {
    match v.iter().find(|&&c| !valid(c)) {
        None => v.to_vec(),
        Some(&bad) => {
            logs.push(format!(
                "net/http: invalid byte {} in {field_name}; dropping invalid bytes",
                quote_rune(char::from(bad))
            ));
            v.iter().copied().filter(|&c| valid(c)).collect()
        }
    }
}

/// Go `sanitizeCookieValue` (cookie.go:509).
fn sanitize_cookie_value(v: &[u8], quoted: bool, logs: &mut Vec<String>) -> Vec<u8> {
    let v = sanitize_or_warn("Cookie.Value", valid_cookie_value_byte, v, logs);
    if v.iter().any(|&c| c == b' ' || c == b',') || quoted {
        let mut out = Vec::with_capacity(v.len().saturating_add(2));
        out.push(b'"');
        out.extend_from_slice(&v);
        out.push(b'"');
        return out;
    }
    v
}

impl Cookie {
    /// Go `Cookie.String` (cookie.go:260): the `Set-Cookie` value (empty
    /// for an invalid name: `http.SetCookie` then adds no header), and
    /// the lines Go logs while building it.
    pub fn string(&self) -> (Vec<u8>, Vec<String>) {
        let mut logs = Vec::new();
        if !is_token(&self.name) {
            return (Vec::new(), logs);
        }
        let mut b = Vec::with_capacity(
            self.name
                .len()
                .saturating_add(self.value.len())
                .saturating_add(self.domain.len())
                .saturating_add(self.path.len())
                .saturating_add(110),
        );
        b.extend_from_slice(&self.name);
        b.push(b'=');
        b.extend_from_slice(&sanitize_cookie_value(&self.value, self.quoted, &mut logs));
        if !self.path.is_empty() {
            b.extend_from_slice(b"; Path=");
            b.extend_from_slice(&sanitize_or_warn(
                "Cookie.Path",
                valid_cookie_path_byte,
                &self.path,
                &mut logs,
            ));
        }
        if !self.domain.is_empty() {
            if valid_cookie_domain(&self.domain) {
                // A c.Domain containing illegal characters is not
                // sanitized but simply dropped which turns the cookie
                // into a host-only cookie. A leading dot is okay but
                // won't be sent.
                let d = self.domain.strip_prefix(b".").unwrap_or(&self.domain);
                b.extend_from_slice(b"; Domain=");
                b.extend_from_slice(d);
            } else {
                logs.push(format!(
                    "net/http: invalid Cookie.Domain {}; dropping domain attribute",
                    quote_bytes(&self.domain)
                ));
            }
        }
        if self.max_age > 0 {
            b.extend_from_slice(b"; Max-Age=");
            b.extend_from_slice(self.max_age.to_string().as_bytes());
        } else if self.max_age < 0 {
            b.extend_from_slice(b"; Max-Age=0");
        }
        if self.http_only {
            b.extend_from_slice(b"; HttpOnly");
        }
        if self.secure {
            b.extend_from_slice(b"; Secure");
        }
        match self.same_site {
            SameSite::Unset | SameSite::Default => {
                // Skip, default mode is obtained by not emitting the
                // attribute.
            }
            SameSite::None => b.extend_from_slice(b"; SameSite=None"),
            SameSite::Lax => b.extend_from_slice(b"; SameSite=Lax"),
            SameSite::Strict => b.extend_from_slice(b"; SameSite=Strict"),
        }
        if self.partitioned {
            b.extend_from_slice(b"; Partitioned");
        }
        (b, logs)
    }
}

/// Go `http.SetCookie` (cookie.go:250): adds `Set-Cookie` to `header`
/// unless the cookie's string is empty; returns the log lines.
pub fn set_cookie(header: &mut Header, c: &Cookie) -> Vec<String> {
    let (v, logs) = c.string();
    if !v.is_empty() {
        header.add(b"Set-Cookie", &v);
    }
    logs
}
