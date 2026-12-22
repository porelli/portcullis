//! url — Go 1.27.4 `net/url` as enroll uses it, ported line by line from
//! `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/url/url.go` (file:line on
//! each function): `Parse` (validLanding, invite.go:222), `ParseQuery`
//! (`r.URL.Query()`, invite.go:567, and `ParseForm`), `Values.Encode`
//! (invite.go:548, :605), `QueryEscape`, `PathEscape`.
//!
//! Everything is on bytes: a Go string may hold invalid UTF-8.
//!
//! GODEBUG is never read (D13): the behaviour is the default of a `go 1.27`
//! module, `urlstrictcolons` on (no second colon in an http(s) host,
//! url.go:621) and `urlmaxqueryparams` unset (at most 10000 parameters,
//! url.go:963).

use std::collections::BTreeMap;

use crate::netip;
use crate::strconv::quote_bytes;

/// Go's `encoding` modes (encoding_table.go:9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";

/// Go `ishex` (url.go:58; the table's hexChar bit, gen_encoding_table.go:236).
pub fn ishex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// Go `unhex` (url.go:63); precondition `ishex(c)`.
fn unhex(c: u8) -> u8 {
    // 9*(c>>6) + (c & 15): at most 9 + 15.
    (c >> 6).wrapping_mul(9).wrapping_add(c & 15)
}

/// Go `shouldEscape` (url.go:80), whose table is generated from the
/// reference function ported here (gen_encoding_table.go:152); the test
/// compares it with Go's table for all 256 bytes and every mode.
pub fn should_escape(c: u8, mode: Mode) -> bool {
    // §2.3 Unreserved characters (alphanum)
    if c.is_ascii_alphanumeric() {
        return false;
    }

    if mode == Mode::Host || mode == Mode::Zone {
        // §3.2.2 Host allows sub-delims, ':' (port), '[' ']' (ipv6), and
        // '<' '>' '"' (Parse rejects them escaped).
        if matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        ) {
            return false;
        }
    }

    match c {
        b'-' | b'_' | b'.' | b'~' => return false, // §2.3 (mark)
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => {
            // §2.2 Reserved characters
            match mode {
                Mode::Path => return c == b'?',
                Mode::PathSegment => return c == b'/' || c == b';' || c == b',' || c == b'?',
                Mode::UserPassword => return c == b'@' || c == b'/' || c == b'?' || c == b':',
                Mode::QueryComponent => return true,
                Mode::Fragment => return false,
                Mode::Host | Mode::Zone => {}
            }
        }
        _ => {}
    }

    if mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*') {
        return false;
    }

    // Everything else must be escaped.
    true
}

/// Go's unescape / host errors (url.go:67 `EscapeError`, :73
/// `InvalidHostError`) and the plain `errors.New` texts.
fn escape_error(s: &[u8]) -> String {
    format!("invalid URL escape {}", quote_bytes(s))
}

fn invalid_host_error(s: &[u8]) -> String {
    format!("invalid character {} in host name", quote_bytes(s))
}

/// Go `unescape` (url.go:106).
pub fn unescape(s: &[u8], mode: Mode) -> Result<Vec<u8>, String> {
    // Count %, check that they're well-formed.
    let mut n: usize = 0;
    let mut has_plus = false;
    let mut i: usize = 0;
    while let Some(&c) = s.get(i) {
        match c {
            b'%' => {
                n = n.saturating_add(1);
                let c1 = s.get(i.saturating_add(1)).copied();
                let c2 = s.get(i.saturating_add(2)).copied();
                let (Some(c1), Some(c2)) = (c1, c2) else {
                    let rest = s.get(i..).unwrap_or_default();
                    return Err(escape_error(rest.get(..3).unwrap_or(rest)));
                };
                if !ishex(c1) || !ishex(c2) {
                    let rest = s.get(i..).unwrap_or_default();
                    return Err(escape_error(rest.get(..3).unwrap_or(rest)));
                }
                let esc = s.get(i..i.saturating_add(3)).unwrap_or_default();
                // RFC 3986 §3.2.2: in the host only non-ASCII bytes may be
                // %-encoded, plus %25 (RFC 6874 zones).
                if mode == Mode::Host && unhex(c1) < 8 && esc != b"%25" {
                    return Err(escape_error(esc));
                }
                if mode == Mode::Zone {
                    let v = (unhex(c1) << 4) | unhex(c2);
                    if esc != b"%25" && v != b' ' && should_escape(v, Mode::Host) {
                        return Err(escape_error(esc));
                    }
                }
                i = i.saturating_add(3);
            }
            b'+' => {
                has_plus = mode == Mode::QueryComponent;
                i = i.saturating_add(1);
            }
            _ => {
                if (mode == Mode::Host || mode == Mode::Zone) && c < 0x80 && should_escape(c, mode)
                {
                    return Err(invalid_host_error(s.get(i..=i).unwrap_or_default()));
                }
                i = i.saturating_add(1);
            }
        }
    }

    if n == 0 && !has_plus {
        return Ok(s.to_vec());
    }

    let unescaped_plus_sign = if mode == Mode::QueryComponent {
        b' '
    } else {
        b'+'
    };
    let mut t = Vec::with_capacity(s.len());
    let mut i: usize = 0;
    while let Some(&c) = s.get(i) {
        match c {
            b'%' => {
                // Established above: two hex digits follow.
                let c1 = s.get(i.saturating_add(1)).copied().unwrap_or(b'0');
                let c2 = s.get(i.saturating_add(2)).copied().unwrap_or(b'0');
                t.push((unhex(c1) << 4) | unhex(c2));
                i = i.saturating_add(2);
            }
            b'+' => t.push(unescaped_plus_sign),
            _ => t.push(c),
        }
        i = i.saturating_add(1);
    }
    Ok(t)
}

/// Go `QueryUnescape` (url.go:89).
pub fn query_unescape(s: &[u8]) -> Result<Vec<u8>, String> {
    unescape(s, Mode::QueryComponent)
}

/// Go `escape` (url.go:196).
pub fn escape(s: &[u8], mode: Mode) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if c == b' ' && mode == Mode::QueryComponent {
            out.push(b'+');
        } else if should_escape(c, mode) {
            out.push(b'%');
            out.push(UPPERHEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            out.push(UPPERHEX.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
        } else {
            out.push(c);
        }
    }
    out
}

/// Go `QueryEscape` (url.go:186).
pub fn query_escape(s: &[u8]) -> Vec<u8> {
    escape(s, Mode::QueryComponent)
}

/// Go `PathEscape` (url.go:192).
pub fn path_escape(s: &[u8]) -> Vec<u8> {
    escape(s, Mode::PathSegment)
}

/// Go `Userinfo` (url.go:331).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Userinfo {
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub password_set: bool,
}

/// Go `url.URL` (url.go:276), every field `Parse` sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: Vec<u8>,
    pub opaque: Vec<u8>,
    pub user: Option<Userinfo>,
    pub host: Vec<u8>,
    pub path: Vec<u8>,
    pub raw_path: Vec<u8>,
    pub force_query: bool,
    pub raw_query: Vec<u8>,
    pub fragment: Vec<u8>,
    pub raw_fragment: Vec<u8>,
    pub omit_host: bool,
}

impl Url {
    /// Go `URL.Hostname` (url.go:1193).
    pub fn hostname(&self) -> &[u8] {
        split_host_port(&self.host).0
    }

    /// Go `URL.Port` (url.go:1201).
    pub fn port(&self) -> &[u8] {
        split_host_port(&self.host).1
    }

    /// Go `URL.Query` (url.go:1164): the parse error is dropped.
    pub fn query(&self) -> Values {
        parse_query(&self.raw_query).0
    }
}

/// Go `splitHostPort` (url.go:1209).
fn split_host_port(host_port: &[u8]) -> (&[u8], &[u8]) {
    let mut host = host_port;
    let mut port: &[u8] = &[];

    if let Some(colon) = host.iter().rposition(|&c| c == b':') {
        if valid_optional_port(host.get(colon..).unwrap_or_default()) {
            port = host.get(colon.saturating_add(1)..).unwrap_or_default();
            host = host.get(..colon).unwrap_or_default();
        }
    }

    // Go: HasPrefix(host, "[") && HasSuffix(host, "]"), which a one-byte
    // host can't meet.
    if host.len() >= 2 && host.first() == Some(&b'[') && host.last() == Some(&b']') {
        host = host
            .get(1..host.len().saturating_sub(1))
            .unwrap_or_default();
    }
    (host, port)
}

/// Go `validOptionalPort` (url.go:762): "" or `^:\d*$`.
fn valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((&b':', rest)) => rest.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

/// Go `getScheme` (url.go:369).
fn get_scheme(raw: &[u8]) -> Result<(&[u8], &[u8]), String> {
    for (i, &c) in raw.iter().enumerate() {
        if c.is_ascii_alphabetic() {
            // do nothing
        } else if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'.' {
            if i == 0 {
                return Ok((&[], raw));
            }
        } else if c == b':' {
            if i == 0 {
                return Err("missing protocol scheme".to_string());
            }
            return Ok((
                raw.get(..i).unwrap_or_default(),
                raw.get(i.saturating_add(1)..).unwrap_or_default(),
            ));
        } else {
            // an invalid character: no valid scheme
            return Ok((&[], raw));
        }
    }
    Ok((&[], raw))
}

/// Go `stringContainsCTLByte` (url.go:1317).
fn contains_ctl_byte(s: &[u8]) -> bool {
    s.iter().any(|&b| b < b' ' || b == 0x7f)
}

/// Go's `*url.Error` text (url.go:40): `<op> "<url>": <err>`.
fn url_error(op: &str, url: &[u8], err: &str) -> String {
    format!("{} {}: {}", op, quote_bytes(url), err)
}

fn cut(s: &[u8], sep: u8) -> (&[u8], &[u8], bool) {
    match s.iter().position(|&c| c == sep) {
        Some(i) => (
            s.get(..i).unwrap_or_default(),
            s.get(i.saturating_add(1)..).unwrap_or_default(),
            true,
        ),
        None => (s, &[], false),
    }
}

/// Go `url.Parse` (url.go:399). The error is Go's `*url.Error` text.
pub fn parse(raw: &[u8]) -> Result<Url, String> {
    // Cut off #frag
    let (u, frag, _) = cut(raw, b'#');
    let mut url = parse_inner(u, false).map_err(|e| url_error("parse", u, &e))?;
    if frag.is_empty() {
        return Ok(url);
    }
    url.set_fragment(frag)
        .map_err(|e| url_error("parse", raw, &e))?;
    Ok(url)
}

/// Go `url.ParseRequestURI` (url.go:420): no fragment cut, the request
/// form of `parse`. The error is Go's `*url.Error` text.
pub fn parse_request_uri(raw: &[u8]) -> Result<Url, String> {
    parse_inner(raw, true).map_err(|e| url_error("parse", raw, &e))
}

/// Go `PathUnescape` (url.go:100).
pub fn path_unescape(s: &[u8]) -> Result<Vec<u8>, String> {
    unescape(s, Mode::PathSegment)
}

/// Go `validEncoded` (url.go:703).
fn valid_encoded(s: &[u8], mode: Mode) -> bool {
    s.iter().all(|&c| match c {
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
        | b'@' => true,
        b'[' | b']' => true,
        b'%' => true,
        _ => !should_escape(c, mode),
    })
}

impl Url {
    /// Go `URL.EscapedPath` (url.go:687).
    pub fn escaped_path(&self) -> Vec<u8> {
        if !self.raw_path.is_empty() && valid_encoded(&self.raw_path, Mode::Path) {
            if let Ok(p) = unescape(&self.raw_path, Mode::Path) {
                if p == self.path {
                    return self.raw_path.clone();
                }
            }
        }
        if self.path == b"*" {
            return b"*".to_vec(); // don't escape (Issue 11202)
        }
        escape(&self.path, Mode::Path)
    }

    /// Go `URL.String` (url.go:798) for a URL without a scheme, opaque
    /// part, userinfo, host or fragment (the mux's `urlFromEscaped`); any
    /// other URL is `None` (not ported).
    pub fn path_query_string(&self) -> Option<Vec<u8>> {
        if !self.scheme.is_empty()
            || !self.opaque.is_empty()
            || self.user.is_some()
            || !self.host.is_empty()
            || !self.fragment.is_empty()
        {
            return None;
        }
        let mut buf = Vec::new();
        let path = self.escaped_path();
        // buf is empty here: a first segment with a colon gets "./".
        let (segment, _, _) = cut(&path, b'/');
        if segment.contains(&b':') {
            buf.extend_from_slice(b"./");
        }
        buf.extend_from_slice(&path);
        if self.force_query || !self.raw_query.is_empty() {
            buf.push(b'?');
            buf.extend_from_slice(&self.raw_query);
        }
        Some(buf)
    }
}

/// Go `urlFromEscaped` (net/http server.go:2832): Path unescaped from the
/// escaped path (left as is on an error), RawPath = escaped, RawQuery.
pub fn url_from_escaped(escaped: &[u8], raw_query: &[u8]) -> Url {
    let path = path_unescape(escaped).unwrap_or_else(|_| escaped.to_vec());
    Url {
        path,
        raw_path: escaped.to_vec(),
        raw_query: raw_query.to_vec(),
        ..Url::default()
    }
}

/// Go `parse` (url.go:432).
fn parse_inner(raw: &[u8], via_request: bool) -> Result<Url, String> {
    if contains_ctl_byte(raw) {
        return Err("net/url: invalid control character in URL".to_string());
    }

    if raw.is_empty() && via_request {
        return Err("empty url".to_string());
    }
    let mut url = Url::default();

    if raw == b"*" {
        url.path = b"*".to_vec();
        return Ok(url);
    }

    // Split off possible leading "http:", "mailto:", etc.
    let (scheme, mut rest) = get_scheme(raw)?;
    url.scheme = scheme.to_ascii_lowercase();

    let qcount = rest.iter().filter(|&&c| c == b'?').count();
    if rest.last() == Some(&b'?') && qcount == 1 {
        url.force_query = true;
        rest = rest.get(..rest.len().saturating_sub(1)).unwrap_or_default();
    } else {
        let (r, q, _) = cut(rest, b'?');
        url.raw_query = q.to_vec();
        rest = r;
    }

    if !rest.starts_with(b"/") {
        if !url.scheme.is_empty() {
            // We consider rootless paths per RFC 3986 as opaque.
            url.opaque = rest.to_vec();
            return Ok(url);
        }
        if via_request {
            return Err("invalid URI for request".to_string());
        }

        // Avoid confusion with malformed schemes, like cache_object:foo/bar
        // (golang.org/issue/16822): no colon in the first segment.
        let (segment, _, _) = cut(rest, b'/');
        if segment.contains(&b':') {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
    }

    if (!url.scheme.is_empty() || !via_request && !rest.starts_with(b"///"))
        && rest.starts_with(b"//")
    {
        let mut authority = rest.get(2..).unwrap_or_default();
        rest = &[];
        if let Some(i) = authority.iter().position(|&c| c == b'/') {
            rest = authority.get(i..).unwrap_or_default();
            authority = authority.get(..i).unwrap_or_default();
        }
        let (user, host) = parse_authority(&url.scheme, authority)?;
        url.user = user;
        url.host = host;
    } else if !url.scheme.is_empty() && rest.starts_with(b"/") {
        // OmitHost: an empty authority (golang.org/issue/46059).
        url.omit_host = true;
    }

    url.set_path(rest)?;
    Ok(url)
}

/// Go `parseAuthority` (url.go:512).
fn parse_authority(scheme: &[u8], authority: &[u8]) -> Result<(Option<Userinfo>, Vec<u8>), String> {
    let at = authority.iter().rposition(|&c| c == b'@');
    let host = match at {
        None => parse_host(scheme, authority)?,
        Some(i) => parse_host(
            scheme,
            authority.get(i.saturating_add(1)..).unwrap_or_default(),
        )?,
    };
    let Some(i) = at else {
        return Ok((None, host));
    };
    let userinfo = authority.get(..i).unwrap_or_default();
    if !valid_userinfo(userinfo) {
        return Err("net/url: invalid userinfo".to_string());
    }
    let user = if !userinfo.contains(&b':') {
        Userinfo {
            username: unescape(userinfo, Mode::UserPassword)?,
            password: Vec::new(),
            password_set: false,
        }
    } else {
        let (username, password, _) = cut(userinfo, b':');
        let username = unescape(username, Mode::UserPassword)?;
        let password = unescape(password, Mode::UserPassword)?;
        Userinfo {
            username,
            password,
            password_set: true,
        }
    };
    Ok((Some(user), host))
}

/// Go `parseHost` (url.go:549).
fn parse_host(scheme: &[u8], host: &[u8]) -> Result<Vec<u8>, String> {
    let open = host.iter().rposition(|&c| c == b'[');
    if let Some(o) = open {
        if o > 0 {
            return Err("invalid IP-literal".to_string());
        }
        // An IP-Literal (RFC 3986, RFC 6874): "[fe80::1%25en0]:80".
        let Some(close) = host.iter().rposition(|&c| c == b']') else {
            return Err("missing ']' in host".to_string());
        };

        let colon_port = host.get(close.saturating_add(1)..).unwrap_or_default();
        if !valid_optional_port(colon_port) {
            return Err(format!(
                "invalid port {} after host",
                quote_bytes(colon_port)
            ));
        }
        let unescaped_colon_port = unescape(colon_port, Mode::Host)?;

        // Go: host[openBracketIdx+1 : closeBracketIdx]; a ']' before the
        // '[' at 0 is impossible (o == 0), so 1 <= close + 0 here.
        let hostname = host.get(1..close).unwrap_or_default();
        let unescaped_hostname = match find(hostname, b"%25") {
            Some(zone_idx) => {
                let mut h = unescape(hostname.get(..zone_idx).unwrap_or_default(), Mode::Host)?;
                let z = unescape(hostname.get(zone_idx..).unwrap_or_default(), Mode::Zone)?;
                h.extend_from_slice(&z);
                h
            }
            None => unescape(hostname, Mode::Host)?,
        };

        // Only a valid IPv6 address may be in brackets (IPv4-mapped ones
        // included).
        let addr = netip::parse_addr_bytes(&unescaped_hostname)
            .map_err(|e| format!("invalid host: {e}"))?;
        if addr.is4() {
            return Err("invalid IP-literal".to_string());
        }
        let mut out = Vec::with_capacity(host.len());
        out.push(b'[');
        out.extend_from_slice(&unescaped_hostname);
        out.push(b']');
        out.extend_from_slice(&unescaped_colon_port);
        return Ok(out);
    } else if let Some(mut i) = host.iter().position(|&c| c == b':') {
        let last_colon = host.iter().rposition(|&c| c == b':').unwrap_or(i);
        if last_colon != i {
            // urlstrictcolons (default on in a go 1.27 module): http and
            // https keep the first colon (go.dev/issue/75223, 78077).
            if scheme != b"http" && scheme != b"https" {
                i = last_colon;
            }
        }
        let colon_port = host.get(i..).unwrap_or_default();
        if !valid_optional_port(colon_port) {
            return Err(format!(
                "invalid port {} after host",
                quote_bytes(colon_port)
            ));
        }
    }

    unescape(host, Mode::Host)
}

fn find(s: &[u8], sep: &[u8]) -> Option<usize> {
    s.windows(sep.len()).position(|w| w == sep)
}

/// Go `validUserinfo` (url.go:1283), over runes: any non-ASCII rune (and
/// an invalid byte, U+FFFD) is refused, so a byte check is the same.
fn valid_userinfo(s: &[u8]) -> bool {
    s.iter().all(|&c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    })
}

impl Url {
    /// Go `URL.setPath` (url.go:660).
    fn set_path(&mut self, p: &[u8]) -> Result<(), String> {
        let path = unescape(p, Mode::Path)?;
        self.raw_path = if escape(&path, Mode::Path) == p {
            Vec::new()
        } else {
            p.to_vec()
        };
        self.path = path;
        Ok(())
    }

    /// Go `URL.setFragment` (url.go:727).
    fn set_fragment(&mut self, f: &[u8]) -> Result<(), String> {
        let frag = unescape(f, Mode::Fragment)?;
        self.raw_fragment = if escape(&frag, Mode::Fragment) == f {
            Vec::new()
        } else {
            f.to_vec()
        };
        self.fragment = frag;
        Ok(())
    }
}

/// Go `url.Values` (url.go:892): keys sort as Go's `slices.Sort` of
/// strings does (bytewise), which `Encode` relies on.
pub type Values = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

/// Go `Values.Get` (url.go:898): the first value, or empty.
pub fn values_get<'a>(v: &'a Values, key: &[u8]) -> &'a [u8] {
    v.get(key)
        .and_then(|vs| vs.first())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Go `defaultMaxParams` (url.go:961).
const DEFAULT_MAX_PARAMS: usize = 10000;

/// Go `ParseQuery` (url.go:952, `parseQuery` :979): every valid pair, and
/// the error Go returns (the last semicolon error, else the first
/// unescape error).
pub fn parse_query(query: &[u8]) -> (Values, Option<String>) {
    let mut m = Values::new();
    let params = query
        .iter()
        .filter(|&&c| c == b'&')
        .count()
        .saturating_add(1);
    if params > DEFAULT_MAX_PARAMS {
        return (
            m,
            Some("number of URL query parameters exceeded limit".to_string()),
        );
    }
    let mut err: Option<String> = None;
    let mut query = query;
    while !query.is_empty() {
        let (key, rest, _) = cut(query, b'&');
        query = rest;
        if key.contains(&b';') {
            err = Some("invalid semicolon separator in query".to_string());
            continue;
        }
        if key.is_empty() {
            continue;
        }
        let (key, value, _) = cut(key, b'=');
        let key = match query_unescape(key) {
            Ok(k) => k,
            Err(e1) => {
                if err.is_none() {
                    err = Some(e1);
                }
                continue;
            }
        };
        let value = match query_unescape(value) {
            Ok(v) => v,
            Err(e1) => {
                if err.is_none() {
                    err = Some(e1);
                }
                continue;
            }
        };
        m.entry(key).or_default().push(value);
    }
    (m, err)
}

/// Go `Values.Encode` (url.go:1015): sorted by key, `QueryEscape`d.
pub fn encode(v: &Values) -> Vec<u8> {
    let mut buf = Vec::new();
    for (k, vs) in v {
        let key_escaped = query_escape(k);
        for value in vs {
            if !buf.is_empty() {
                buf.push(b'&');
            }
            buf.extend_from_slice(&key_escaped);
            buf.push(b'=');
            buf.extend_from_slice(&query_escape(value));
        }
    }
    buf
}
