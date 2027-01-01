//! Reading a request head, ported from Go 1.27.4: `readRequestLimit`
//! (request.go:1098) with `parseRequestLine` (:1037), `ParseHTTPVersion`
//! (:827), `validMethod` (:854) and `badStringError` (:97);
//! `readTransfer` (transfer.go:499) with `parseTransferEncoding` (:639),
//! `fixLength` (:669), `shouldClose` (:756), `fixTrailer` (:775) and
//! `parseContentLength` (:1083); `fixPragmaCacheControl` (response.go:218);
//! and the server's checks after it, `conn.readRequest` (server.go:1028)
//! with `http1ServerSupportsRequest` (:1125) and httpguts'
//! `ValidHostHeader` / `ValidHeaderFieldName` / `ValidHeaderFieldValue`.

use super::body::{BodyState, Chunked, Src};
use super::conn_io::{ConnIo, Ctx, Err};
use crate::http::cookie::trim_string;
use crate::http::{canonical_mime_header_key, is_token, Header};
use crate::strconv::quote_bytes;
use crate::url::Url;

/// A request as a Go handler sees it (`*http.Request`), the body apart
/// (the handler's [`super::Body`]).
#[derive(Debug, Clone)]
pub struct Request {
    pub method: Vec<u8>,
    /// The request target as sent (`RequestURI`).
    pub request_uri: Vec<u8>,
    pub url: Url,
    pub proto: Vec<u8>,
    pub proto_major: u64,
    pub proto_minor: u64,
    /// Without `Host` (server.go:1074).
    pub header: Header,
    /// `Request.Host`: the target's host, else the Host header.
    pub host: Vec<u8>,
    /// -1 = unknown (chunked).
    pub content_length: i64,
    pub transfer_encoding: Vec<Vec<u8>>,
    pub close: bool,
    /// The declared trailer keys (values empty until the body's end:
    /// [`super::Body::trailer`]).
    pub trailer: Option<Header>,
    /// `rwc.RemoteAddr().String()`.
    pub remote_addr: String,
    /// `Request.Context()`.
    pub ctx: Ctx,
}

/// The request target, its URL and its header hold the setup-link token,
/// codes and secrets: they are zeroed when the request is dropped (the
/// header map zeroes its own values).
impl Drop for Request {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.request_uri.zeroize();
        self.url.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for Request {}

impl Request {
    /// Go `<-r.Context().Done()` inside the handler: ready once the
    /// connection is dead. The server's background read (running once the
    /// body was read to its end, or from the start for a request without
    /// one) saw EOF or an error, or its read deadline passed (one the
    /// handler set with [`super::ResponseWriter::set_read_deadline`] after
    /// it started: starting clears the request's), or a write to the
    /// socket failed. A pipelined request's byte doesn't count; a body the
    /// handler didn't read to its end means no background read, as in Go.
    pub fn client_gone(&self) -> impl std::future::Future<Output = ()> + Send + '_ {
        self.ctx.done()
    }

    /// Go `Request.ProtoAtLeast` (request.go:422).
    pub fn proto_at_least(&self, major: u64, minor: u64) -> bool {
        self.proto_major > major || (self.proto_major == major && self.proto_minor >= minor)
    }

    /// Go `Request.expectsContinue` (request.go:1536).
    pub(crate) fn expects_continue(&self) -> bool {
        has_token(self.header.get(b"Expect"), b"100-continue")
    }

    /// Go `Request.wantsHttp10KeepAlive` (request.go:1540).
    pub(crate) fn wants_http10_keep_alive(&self) -> bool {
        if self.proto_major != 1 || self.proto_minor != 0 {
            return false;
        }
        has_token(self.header.get(b"Connection"), b"keep-alive")
    }

    /// Go `Request.wantsClose` (request.go:1547).
    pub(crate) fn wants_close(&self) -> bool {
        if self.close {
            return true;
        }
        has_token(self.header.get(b"Connection"), b"close")
    }

    /// Go `Request.isH2Upgrade` (request.go:534); `header_len` = the
    /// header map's size at the time (Host still in it).
    fn is_h2_upgrade(&self, header_len: usize) -> bool {
        self.method == b"PRI"
            && header_len == 0
            && self.url.path == b"*"
            && self.proto == b"HTTP/2.0"
    }
}

/// Go `badStringError` (request.go:97): `"<what> %q"`.
fn bad_string(what: &str, val: &[u8]) -> Err {
    Err::Text(format!("{what} {}", quote_bytes(val)))
}

/// Go `%q` of a `[]string`: `["a" "b"]`.
fn quote_list(vs: &[Vec<u8>]) -> String {
    let parts: Vec<String> = vs.iter().map(|v| quote_bytes(v)).collect();
    format!("[{}]", parts.join(" "))
}

/// Go `hasToken` (header.go:240): `token` (lowercase) in `v`, ASCII
/// case-insensitive, on space / comma / tab boundaries.
pub(crate) fn has_token(v: &[u8], token: &[u8]) -> bool {
    if token.len() > v.len() || token.is_empty() {
        return false;
    }
    if v == token {
        return true;
    }
    let boundary = |b: u8| b == b' ' || b == b',' || b == b'\t';
    let Some(&t0) = token.first() else {
        return false;
    };
    let last = v.len().saturating_sub(token.len());
    for sp in 0..=last {
        // Check that first character is good.
        let Some(&b) = v.get(sp) else {
            break;
        };
        if b != t0 && (b | 0x20) != t0 {
            continue;
        }
        // Check that start pos is on a valid token boundary.
        if sp > 0 && !v.get(sp.saturating_sub(1)).copied().is_some_and(boundary) {
            continue;
        }
        // Check that end pos is on a valid token boundary.
        let end = sp.saturating_add(token.len());
        if end != v.len() && !v.get(end).copied().is_some_and(boundary) {
            continue;
        }
        if v.get(sp..end)
            .is_some_and(|s| s.eq_ignore_ascii_case(token))
        {
            return true;
        }
    }
    false
}

/// httpguts `headerValueContainsToken` (httplex.go:244).
fn header_value_contains_token(v: &[u8], token: &[u8]) -> bool {
    let trim_ows = |x: &[u8]| -> Vec<u8> {
        let ows = |c: &u8| *c == b' ' || *c == b'\t';
        let s = x.iter().position(|c| !ows(c)).unwrap_or(x.len());
        let x = x.get(s..).unwrap_or_default();
        let e = x
            .iter()
            .rposition(|c| !ows(c))
            .map_or(0, |i| i.saturating_add(1));
        x.get(..e).unwrap_or_default().to_vec()
    };
    // tokenEqual: same length, ASCII only, case-insensitive.
    let token_equal =
        |t1: &[u8]| t1.len() == token.len() && t1.is_ascii() && t1.eq_ignore_ascii_case(token);
    v.split(|&c| c == b',')
        .any(|part| token_equal(&trim_ows(part)))
}

/// httpguts `HeaderValuesContainsToken` (httplex.go:233).
pub(crate) fn header_values_contain_token(values: &[Vec<u8>], token: &[u8]) -> bool {
    values.iter().any(|v| header_value_contains_token(v, token))
}

/// httpguts `ValidHostHeader` (httplex.go:299) with `validHostByte`.
fn valid_host_header(h: &[u8]) -> bool {
    h.iter().all(|&c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'!' | b'$'
                    | b'%'
                    | b'&'
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'-'
                    | b'.'
                    | b':'
                    | b';'
                    | b'='
                    | b'['
                    | b'\''
                    | b']'
                    | b'_'
                    | b'~'
            )
    })
}

/// httpguts `ValidHeaderFieldValue` (httplex.go:332): no CTL but LWS.
fn valid_header_field_value(v: &[u8]) -> bool {
    v.iter()
        .all(|&b| !((b < b' ' || b == 0x7f) && b != b' ' && b != b'\t'))
}

/// Go `ParseHTTPVersion` (request.go:827).
pub(crate) fn parse_http_version(vers: &[u8]) -> Option<(u64, u64)> {
    match vers {
        b"HTTP/1.1" => return Some((1, 1)),
        b"HTTP/1.0" => return Some((1, 0)),
        _ => {}
    }
    if !vers.starts_with(b"HTTP/") || vers.len() != b"HTTP/X.Y".len() {
        return None;
    }
    if vers.get(6) != Some(&b'.') {
        return None;
    }
    let digit = |c: Option<&u8>| -> Option<u64> {
        let c = *c?;
        c.is_ascii_digit().then(|| u64::from(c.wrapping_sub(b'0')))
    };
    Some((digit(vers.get(5))?, digit(vers.get(7))?))
}

/// Go `parseRequestLine` (request.go:1037).
fn parse_request_line(line: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let i = line.iter().position(|&c| c == b' ')?;
    let method = line.get(..i)?;
    let rest = line.get(i.saturating_add(1)..)?;
    let j = rest.iter().position(|&c| c == b' ')?;
    Some((
        method.to_vec(),
        rest.get(..j)?.to_vec(),
        rest.get(j.saturating_add(1)..)?.to_vec(),
    ))
}

/// Go `foreachHeaderElement` (server.go:1594): every non-empty element of
/// a "#rule" list.
pub(crate) fn foreach_header_element(v: &[u8], mut f: impl FnMut(&[u8])) {
    let v = trim_string(v);
    if v.is_empty() {
        return;
    }
    if !v.contains(&b',') {
        f(v);
        return;
    }
    for part in v.split(|&c| c == b',') {
        let part = trim_string(part);
        if !part.is_empty() {
            f(part);
        }
    }
}

/// Go `parseContentLength` (transfer.go:1083) of the first value.
fn parse_content_length(cl: &[Vec<u8>]) -> Result<i64, Err> {
    let Some(first) = cl.first() else {
        return Ok(-1);
    };
    let cl = trim_string(first);
    // The Content-Length must be a valid numeric value.
    if cl.is_empty() {
        return Err(bad_string("invalid empty Content-Length", cl));
    }
    match crate::strconv::parse_uint(cl, 10, 63) {
        Ok(n) => Ok(i64::try_from(n).unwrap_or(i64::MAX)),
        Err(_) => Err(bad_string("bad Content-Length", cl)),
    }
}

/// Go `fixLength` (transfer.go:669) for a request (status 200).
fn fix_length(header: &mut Header, chunked: bool) -> Result<i64, Err> {
    let mut content_lens = header
        .get_raw(b"Content-Length")
        .map(<[Vec<u8>]>::to_vec)
        .unwrap_or_default();

    // Hardening against HTTP request smuggling
    if content_lens.len() > 1 {
        // Per RFC 7230 Section 3.3.2, prevent multiple Content-Length
        // headers if they differ in value. If there are dups of the
        // value, remove the dups. See Issue 16490.
        let first =
            trim_string(content_lens.first().map(Vec::as_slice).unwrap_or_default()).to_vec();
        for ct in content_lens.iter().skip(1) {
            if first.as_slice() != trim_string(ct) {
                return Err(Err::Text(format!(
                    "http: message cannot contain multiple Content-Length headers; got {}",
                    quote_list(&content_lens)
                )));
            }
        }
        // deduplicate Content-Length
        header.del(b"Content-Length");
        header.add(b"Content-Length", &first);
        content_lens = vec![first];
    }

    // Reject requests with invalid Content-Length headers.
    let mut n = -1;
    if !content_lens.is_empty() {
        n = parse_content_length(&content_lens)?;
    }

    // Logic based on Transfer-Encoding
    if chunked {
        header.del(b"Content-Length");
        return Ok(-1);
    }

    // Logic based on Content-Length
    if !content_lens.is_empty() {
        return Ok(n);
    }

    header.del(b"Content-Length");

    // RFC 7230 neither explicitly permits nor forbids an entity-body on
    // a GET request so we permit one if declared, but we default to 0
    // here (not -1 below) if there's no mention of a body.
    Ok(0)
}

/// Go `shouldClose` (transfer.go:756) with `removeCloseHeader` false.
fn should_close(major: u64, minor: u64, header: &Header) -> bool {
    if major < 1 {
        return true;
    }
    let conv = header.get_raw(b"Connection").unwrap_or_default();
    let has_close = header_values_contain_token(conv, b"close");
    if major == 1 && minor == 0 {
        return has_close || !header_values_contain_token(conv, b"keep-alive");
    }
    has_close
}

/// Go `fixTrailer` (transfer.go:775).
fn fix_trailer(
    header: &mut Header,
    chunked: bool,
    max_headers: i64,
) -> Result<Option<Header>, Err> {
    let Some(vv) = header.get_raw(b"Trailer").map(<[Vec<u8>]>::to_vec) else {
        return Ok(None);
    };
    if !chunked {
        // Trailer and no chunking: this is an invalid use case for
        // trailer header. Nevertheless, no error will be returned and we
        // let users decide if this is a valid HTTP message.
        return Ok(None);
    }
    header.del(b"Trailer");
    let mut max_headers = max_headers;
    for v in &vv {
        let commas = v.iter().filter(|&&c| c == b',').count();
        max_headers =
            max_headers.saturating_sub(i64::try_from(commas).unwrap_or(i64::MAX).saturating_add(1));
        if max_headers < 0 {
            return Err(Err::TooLarge);
        }
    }
    let mut trailer = Header::new();
    let mut err: Option<Err> = None;
    for v in &vv {
        foreach_header_element(v, |key| {
            let key = canonical_mime_header_key(key);
            match key.as_slice() {
                b"Transfer-Encoding" | b"Trailer" | b"Content-Length" if err.is_none() => {
                    err = Some(bad_string("bad trailer key", &key));
                    return;
                }
                _ => {}
            }
            trailer.insert_raw(key, Vec::new());
        });
    }
    if let Some(e) = err {
        return Err(e);
    }
    if trailer.is_empty() {
        return Ok(None);
    }
    Ok(Some(trailer))
}

/// What `readRequestLimit` gives the server: the request and its body.
pub(crate) struct ReadRequest {
    pub(crate) req: Request,
    pub(crate) body: Option<BodyState>,
    /// `len(req.Header)` before the server deleted Host (isH2Upgrade).
    pub(crate) h2_upgrade: bool,
}

impl ConnIo {
    /// Go `readRequestLimit` (request.go:1098) on this connection.
    pub(crate) async fn read_request_limit(
        &mut self,
        max_headers: i64,
    ) -> Result<ReadRequest, Err> {
        // First line: GET /index.html HTTP/1.0
        let s = self.read_line_slice(-1).await?;
        // The rest: Go's deferred `if err == io.EOF { err = io.ErrUnexpectedEOF }`.
        self.read_request_rest(&s, max_headers)
            .await
            .map_err(|e| match e {
                Err::Eof => Err::UnexpectedEof,
                e => e,
            })
    }

    async fn read_request_rest(&mut self, s: &[u8], max_headers: i64) -> Result<ReadRequest, Err> {
        let Some((method, request_uri, proto)) = parse_request_line(s) else {
            return Err(bad_string("malformed HTTP request", s));
        };
        let mut request_uri = zeroize::Zeroizing::new(request_uri);
        if !is_token(&method) {
            return Err(bad_string("invalid method", &method));
        }
        let Some((proto_major, proto_minor)) = parse_http_version(&proto) else {
            return Err(bad_string("malformed HTTP version", &proto));
        };

        // CONNECT requests are used two different ways, and neither uses
        // a full URL: "CONNECT www.google.com:443 HTTP/1.1" is just the
        // authority section; net/rpc's "CONNECT /path" is a path.
        let just_authority = method == b"CONNECT" && !request_uri.starts_with(b"/");
        let mut rawurl = request_uri.clone();
        if just_authority {
            rawurl = zeroize::Zeroizing::new([b"http://".as_slice(), &request_uri].concat());
        }
        let mut url = crate::url::parse_request_uri(&rawurl).map_err(Err::Text)?;
        if just_authority {
            // Strip the bogus "http://" back off.
            url.scheme.clear();
        }

        // Subsequent lines: Key: value.
        let mut header = match self.read_mime_header(i64::MAX, max_headers).await {
            Ok(h) => h,
            Err(Err::MessageTooLarge) => return Err(Err::TooLarge),
            Err(e) => return Err(e),
        };
        if header.get_raw(b"Host").is_some_and(|v| v.len() > 1) {
            return Err(Err::Text("too many Host headers".to_string()));
        }

        // RFC 7230, section 5.3: Must treat "GET /index.html HTTP/1.1
        // Host: www.google.com" and "GET http://www.google.com/index.html
        // HTTP/1.1 Host: doesntmatter" the same. In the second case, any
        // Host line is ignored.
        let mut host = url.host.clone();
        if host.is_empty() {
            host = header
                .get_raw(b"Host")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
        }

        // fixPragmaCacheControl (response.go:218).
        let pragma_no_cache = header
            .get_raw(b"Pragma")
            .and_then(|v| v.first())
            .is_some_and(|v| v == b"no-cache");
        if pragma_no_cache && !header.contains_raw(b"Cache-Control") {
            header.insert_raw(b"Cache-Control".to_vec(), vec![b"no-cache".to_vec()]);
        }

        let mut close = should_close(proto_major, proto_minor, &header);

        // readTransfer (transfer.go:499): requests are like responses
        // with status 200 to a GET.
        let (mut t_major, mut t_minor) = (proto_major, proto_minor);
        if t_major == 0 && t_minor == 0 {
            // Default to HTTP/1.1
            (t_major, t_minor) = (1, 1);
        }
        let proto_at_least_11 = t_major > 1 || (t_major == 1 && t_minor >= 1);
        // parseTransferEncoding (transfer.go:639).
        let mut chunked = false;
        if let Some(raw) = header.remove_raw(b"Transfer-Encoding") {
            // Issue 12785; ignore Transfer-Encoding on HTTP/1.0 requests.
            if proto_at_least_11 {
                // Like nginx, we only support a single Transfer-Encoding
                // header field, and only if set to "chunked".
                if raw.len() != 1 {
                    return Err(Err::UnsupportedTe(format!(
                        "too many transfer encodings: {}",
                        quote_list(&raw)
                    )));
                }
                let te = raw.first().map(Vec::as_slice).unwrap_or_default();
                if !te.eq_ignore_ascii_case(b"chunked") {
                    return Err(Err::UnsupportedTe(format!(
                        "unsupported transfer encoding: {}",
                        quote_bytes(te)
                    )));
                }
                chunked = true;
            }
        }
        let real_length = fix_length(&mut header, chunked)?;
        let mut content_length = real_length;
        let trailer = fix_trailer(&mut header, chunked, max_headers)?;

        // Prepare body reader. ContentLength < 0 means chunked encoding
        // or close connection when finished.
        let src = if chunked {
            Some(Src::Chunked(Chunked::default()))
        } else if real_length == 0 {
            None
        } else if real_length > 0 {
            Some(Src::Limited(real_length))
        } else if close {
            // realLength < 0, i.e. "Content-Length" not mentioned in
            // header: close semantics (never for a request: fixLength
            // gives -1 only when chunked).
            Some(Src::Raw)
        } else {
            None
        };
        let transfer_encoding = if chunked {
            vec![b"chunked".to_vec()]
        } else {
            Vec::new()
        };

        let header_len = header.len();
        let mut req = Request {
            method,
            request_uri: std::mem::take(&mut *request_uri),
            url,
            proto,
            proto_major,
            proto_minor,
            header,
            host,
            content_length,
            transfer_encoding,
            close,
            trailer,
            remote_addr: String::new(),
            ctx: Ctx::new(),
        };
        let h2_upgrade = req.is_h2_upgrade(header_len);
        if h2_upgrade {
            // Because it's neither chunked, nor declared:
            content_length = -1;
            // Set Close to ensure that the Server doesn't deal with the
            // connection further if it's not hijacked.
            close = true;
            req.content_length = content_length;
            req.close = close;
        }
        let body =
            src.map(|src| BodyState::new(src, chunked, close, max_headers, req.trailer.clone()));
        Ok(ReadRequest {
            req,
            body,
            h2_upgrade,
        })
    }
}

/// Go `http1ServerSupportsRequest` (server.go:1125).
pub(crate) fn http1_server_supports_request(req: &Request) -> bool {
    if req.proto_major == 1 {
        return true;
    }
    // Accept "PRI * HTTP/2.0" upgrade requests, so Handlers can wire up
    // their own HTTP/2 upgrades.
    req.proto_major == 2 && req.proto_minor == 0 && req.method == b"PRI" && req.request_uri == b"*"
}

/// The checks of `conn.readRequest` after the head is read
/// (server.go:1056-1074): Host, header names and values; Host deleted.
pub(crate) fn server_checks(rr: &mut ReadRequest) -> Result<(), Err> {
    let req = &mut rr.req;
    let hosts = req.header.get_raw(b"Host").map(<[Vec<u8>]>::to_vec);
    let have_host = hosts.as_ref().is_some_and(|h| !h.is_empty());
    if req.proto_at_least(1, 1) && !have_host && !rr.h2_upgrade && req.method != b"CONNECT" {
        return Err(Err::Status(400, "missing required Host header"));
    }
    if let Some(hosts) = &hosts {
        if hosts.len() == 1 && !hosts.first().is_some_and(|h| valid_host_header(h)) {
            return Err(Err::Status(400, "malformed Host header"));
        }
    }
    // Go ranges over the map (random order); textproto already refused
    // every value this could refuse, so only names can fail here.
    for (k, vv) in req.header.iter() {
        if !is_token(k) {
            return Err(Err::Status(400, "invalid header name"));
        }
        if !vv.iter().all(|v| valid_header_field_value(v)) {
            return Err(Err::Status(400, "invalid header value"));
        }
    }
    req.header.remove_raw(b"Host");
    Ok(())
}
