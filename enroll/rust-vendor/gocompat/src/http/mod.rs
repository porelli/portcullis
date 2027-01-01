//! http — Go 1.27.4 `net/http`'s handler-side pieces as pure functions,
//! ported from `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/http/`
//! (file:line cited on each): the header map and its key canonicalisation,
//! `StatusText`, the answers a handler writes (`Error`, `NotFound`,
//! `Redirect`), and in the submodules the 1.22 `ServeMux` ([`mux`]),
//! `CrossOriginProtection` ([`cop`]), cookies ([`cookie`]), form parsing
//! and `BasicAuth` ([`form`]), `MaxBytesReader` / `LimitReader`
//! ([`io`]), `DetectContentType` ([`sniff`]) and the server's header
//! limits ([`limits`]).
//!
//! Nothing here touches a socket: the HTTP/1 server itself is a separate
//! port (enroll Task 6b). An [`Answer`] is what a Go handler leaves in its
//! `ResponseWriter` (status, header map, body) before the server's write
//! rules (Date, Content-Length, sniffed Content-Type) apply.

use std::collections::BTreeMap;
use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "http-client")]
pub mod client;
pub mod cookie;
pub mod cop;
pub mod form;
pub mod header;
pub mod io;
pub mod limits;
pub mod mux;
pub mod server;
pub mod sniff;

/// Go `validHeaderFieldByte` (net/textproto/reader.go:693): RFC 7230
/// `tchar`. Go's `httpguts.isTokenTable` (httplex.go:15), which
/// `http.isToken` uses, is the same set.
pub fn valid_header_field_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Go `http.isToken` (http.go:140) = `httpguts.ValidHeaderFieldName`
/// (httplex.go:196): non-empty, every byte a `tchar`.
pub fn is_token(v: &[u8]) -> bool {
    !v.is_empty() && v.iter().all(|&c| valid_header_field_byte(c))
}

/// Go `canonicalMIMEHeaderKey` (net/textproto/reader.go:757): the key
/// canonicalised and whether it looks like a header key at all (`false`:
/// a byte that is neither a `tchar` nor a space, or empty). A key with a
/// space comes back unchanged with `true` (go.dev/issue/34540). Go's
/// interning of common keys returns the same bytes.
pub fn canonical_mime_header_key_checked(a: &[u8]) -> (Vec<u8>, bool) {
    if a.is_empty() {
        return (Vec::new(), false);
    }
    let mut no_canon = false;
    for &c in a {
        if valid_header_field_byte(c) {
            continue;
        }
        if c == b' ' {
            no_canon = true;
            continue;
        }
        return (a.to_vec(), false);
    }
    if no_canon {
        return (a.to_vec(), true);
    }
    let mut out = Vec::with_capacity(a.len());
    let mut upper = true;
    for &c in a {
        let c = if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        };
        out.push(c);
        upper = c == b'-';
    }
    (out, true)
}

/// Go `textproto.CanonicalMIMEHeaderKey` (reader.go:662), which is also
/// `http.CanonicalHeaderKey` (header.go:234).
pub fn canonical_mime_header_key(s: &[u8]) -> Vec<u8> {
    // Quick check for canonical encoding.
    let mut upper = true;
    for &c in s {
        if !valid_header_field_byte(c) {
            return s.to_vec();
        }
        if (upper && c.is_ascii_lowercase()) || (!upper && c.is_ascii_uppercase()) {
            return canonical_mime_header_key_checked(s).0;
        }
        upper = c == b'-';
    }
    s.to_vec()
}

/// Go `http.Header` (header.go:24): canonical key → values. Keys iterate
/// in bytewise order, which is the order Go's `Header.Write` sorts them
/// into (`sortedKeyValues`). `Debug` shows the keys only: values can hold
/// credentials (a bearer, a cookie, a code in a Location), so every value
/// is zeroed when the map is dropped and when `set`, `del` or
/// `insert_raw` replace it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Header(BTreeMap<Vec<u8>, Vec<Vec<u8>>>);

/// Zeroes every value of `vs` (its bytes and spare capacity).
fn zeroize_values(vs: &mut [Vec<u8>]) {
    for v in vs.iter_mut() {
        v.zeroize();
    }
}

impl Zeroize for Header {
    /// Every value zeroed, then the map emptied.
    fn zeroize(&mut self) {
        for vs in self.0.values_mut() {
            zeroize_values(vs);
        }
        self.0.clear();
    }
}

impl Drop for Header {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Header {}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.keys().map(|k| String::from_utf8_lossy(k)))
            .finish()
    }
}

impl Header {
    pub fn new() -> Self {
        Self::default()
    }

    /// Go `Header.Get` (header.go:49): the first value of the canonical
    /// key, or empty.
    pub fn get(&self, key: &[u8]) -> &[u8] {
        self.values(key)
            .first()
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Go `Header.Values` (header.go:58).
    pub fn values(&self, key: &[u8]) -> &[Vec<u8>] {
        self.0
            .get(&canonical_mime_header_key(key))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Go `Header.Set` (header.go:39).
    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        if let Some(mut old) = self
            .0
            .insert(canonical_mime_header_key(key), vec![value.to_vec()])
        {
            zeroize_values(&mut old);
        }
    }

    /// Go `Header.Add` (header.go:30).
    pub fn add(&mut self, key: &[u8], value: &[u8]) {
        self.add_raw(canonical_mime_header_key(key), value.to_vec());
    }

    /// Go `Header.Del` (header.go:80).
    pub fn del(&mut self, key: &[u8]) {
        if let Some(mut old) = self.0.remove(&canonical_mime_header_key(key)) {
            zeroize_values(&mut old);
        }
    }

    /// Go `h[key]` with the key as given (no canonicalisation).
    pub fn get_raw(&self, key: &[u8]) -> Option<&[Vec<u8>]> {
        self.0.get(key).map(Vec::as_slice)
    }

    /// Go `h[key] = values` with the key as given.
    pub fn insert_raw(&mut self, key: Vec<u8>, values: Vec<Vec<u8>>) {
        if let Some(mut old) = self.0.insert(key, values) {
            zeroize_values(&mut old);
        }
    }

    /// Go `_, ok := h[key]` with the key as given.
    pub fn contains_raw(&self, key: &[u8]) -> bool {
        self.0.contains_key(key)
    }

    /// Go `h[key] = append(h[key], value)` with the key as given.
    pub fn add_raw(&mut self, key: Vec<u8>, value: Vec<u8>) {
        // A growth of the list moves the values' (pointer, length) slots
        // only, never their bytes.
        self.0.entry(key).or_default().push(value);
    }

    /// Go `delete(h, key)` with the key as given; the values it held.
    pub fn remove_raw(&mut self, key: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.0.remove(key)
    }

    /// Every key and its values, in bytewise key order.
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Vec<Vec<u8>>)> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Go `StatusText` (status.go:81): the text of every code Go knows, else
/// empty.
pub fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

/// An answer's body. `Secret` holds bytes that must not outlive the
/// answer (a token, a private key): its buffer is zeroed on drop and on
/// every growth. `Debug` shows the length only.
#[derive(Clone)]
pub enum Body {
    Plain(Vec<u8>),
    Secret(Zeroizing<Vec<u8>>),
}

impl Default for Body {
    fn default() -> Self {
        Body::Plain(Vec::new())
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Body::Plain(b) => write!(f, "Plain({} bytes)", b.len()),
            Body::Secret(b) => write!(f, "Secret({} bytes)", b.len()),
        }
    }
}

impl Body {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Body::Plain(b) => b,
            Body::Secret(b) => b,
        }
    }

    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Appends `p` (a handler's `Write`). A secret body moves into a new
    /// zeroizing buffer when it has to grow, so no reallocation leaves a
    /// copy behind.
    pub fn write(&mut self, p: &[u8]) {
        match self {
            Body::Plain(b) => b.extend_from_slice(p),
            Body::Secret(b) => {
                let need = b.len().saturating_add(p.len());
                if need > b.capacity() {
                    let mut grown = Zeroizing::new(Vec::with_capacity(need));
                    grown.extend_from_slice(b);
                    grown.extend_from_slice(p);
                    *b = grown;
                } else {
                    b.extend_from_slice(p);
                }
            }
        }
    }
}

/// What a Go handler leaves in its `ResponseWriter`: the first status, the
/// header map and the body.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub header: Header,
    pub body: Body,
}

/// Go `http.Error` (server.go:2377) on a writer whose header map is
/// `header`: Content-Length deleted, Content-Type `text/plain;
/// charset=utf-8`, `X-Content-Type-Options: nosniff`, the body `error`
/// and a newline (`fmt.Fprintln`).
pub fn error(mut header: Header, error: &[u8], code: u16) -> Answer {
    header.del(b"Content-Length");
    header.set(b"Content-Type", b"text/plain; charset=utf-8");
    header.set(b"X-Content-Type-Options", b"nosniff");
    let mut body = Vec::with_capacity(error.len().saturating_add(1));
    body.extend_from_slice(error);
    body.push(b'\n');
    Answer {
        status: code,
        header,
        body: Body::Plain(body),
    }
}

/// Go `http.NotFound` (server.go:2398).
pub fn not_found() -> Answer {
    error(Header::new(), b"404 page not found", 404)
}

/// Go `path.Clean` (path/path.go:72).
pub fn path_clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path.first() == Some(&b'/');
    let n = path.len();
    let at = |i: usize| path.get(i).copied();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.push(b'/');
        (r, dotdot) = (1, 1);
    }
    while r < n {
        let next = r.saturating_add(1);
        let next2 = r.saturating_add(2);
        if at(r) == Some(b'/') {
            // empty path element
            r = next;
        } else if at(r) == Some(b'.') && (next == n || at(next) == Some(b'/')) {
            // . element
            r = next;
        } else if at(r) == Some(b'.')
            && at(next) == Some(b'.')
            && (next2 == n || at(next2) == Some(b'/'))
        {
            // .. element: remove to last /
            r = next2;
            if out.len() > dotdot {
                let mut c = out.pop();
                while out.len() > dotdot && c != Some(b'/') {
                    c = out.pop();
                }
            } else if !rooted {
                // cannot backtrack, but not rooted, so append .. element.
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            // real path element.
            // add slash if needed
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            // copy element
            while let Some(c) = at(r) {
                if c == b'/' {
                    break;
                }
                out.push(c);
                r = r.saturating_add(1);
            }
        }
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

/// Go `path.Split` (path/path.go:145): everything up to and including the
/// last slash, and the rest.
pub fn path_split(path: &[u8]) -> (&[u8], &[u8]) {
    let i = path
        .iter()
        .rposition(|&c| c == b'/')
        .map_or(0, |i| i.saturating_add(1));
    path.split_at(i.min(path.len()))
}

/// Go `hexEscapeNonASCII` (http.go:156): every byte ≥ 0x80 as `%` and its
/// lowercase hex (`strconv.AppendInt(b, int64(c), 16)`).
pub fn hex_escape_non_ascii(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut b = Vec::with_capacity(s.len());
    for &c in s {
        if c >= 0x80 {
            b.push(b'%');
            b.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            b.push(HEX.get(usize::from(c & 0x0f)).copied().unwrap_or(b'0'));
        } else {
            b.push(c);
        }
    }
    b
}

/// Go `htmlEscape` (server.go:2508, `htmlReplacer`).
pub fn html_escape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        match c {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&#34;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Go `http.Redirect` (server.go:2443) on a writer whose header map is
/// `header`, for a request with `method` and URL `req_url`: a relative
/// `url` is made absolute against the request's escaped path (cleaned,
/// a trailing slash and the query kept), Location is the URL with
/// non-ASCII bytes hex-escaped, and without a Content-Type already set a
/// GET or HEAD gets `text/html` and a GET the short HTML body.
pub fn redirect(
    mut header: Header,
    method: &[u8],
    req_url: &crate::url::Url,
    url: &[u8],
    code: u16,
) -> Answer {
    let mut url = url.to_vec();
    if let Ok(u) = crate::url::parse(&url) {
        // If url was relative, make its path absolute by combining with
        // request path.
        if u.scheme.is_empty() && u.host.is_empty() {
            let mut oldpath = req_url.escaped_path();
            if oldpath.is_empty() {
                // should not happen, but avoid a crash if it does
                oldpath = b"/".to_vec();
            }
            // no leading http://server
            if url.first() != Some(&b'/') {
                // make relative path absolute
                let (olddir, _) = path_split(&oldpath);
                let mut joined = olddir.to_vec();
                joined.extend_from_slice(&url);
                url = joined;
            }
            let mut query = Vec::new();
            if let Some(i) = url.iter().position(|&c| c == b'?') {
                query = url.split_off(i);
            }
            // clean up but preserve trailing slash
            let trailing = url.ends_with(b"/");
            url = path_clean(&url);
            if trailing && !url.ends_with(b"/") {
                url.push(b'/');
            }
            url.extend_from_slice(&query);
        }
    }

    let had_ct = header.contains_raw(b"Content-Type");
    header.set(b"Location", &hex_escape_non_ascii(&url));
    if !had_ct && (method == b"GET" || method == b"HEAD") {
        header.set(b"Content-Type", b"text/html; charset=utf-8");
    }
    let mut body = Vec::new();
    // Shouldn't send the body for POST or HEAD; that leaves GET.
    if !had_ct && method == b"GET" {
        body.extend_from_slice(b"<a href=\"");
        body.extend_from_slice(&html_escape(&url));
        body.extend_from_slice(b"\">");
        body.extend_from_slice(status_text(code).as_bytes());
        body.extend_from_slice(b"</a>.\n");
        // fmt.Fprintln's newline.
        body.push(b'\n');
    }
    Answer {
        status: code,
        header,
        body: Body::Plain(body),
    }
}
