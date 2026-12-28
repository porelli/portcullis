//! The request: Go's `http.Request` as the callers fill it, `Request.write`
//! (request.go) with transfer.go's framing, and `Client.do`'s error
//! wrapping (`url.Error`, `stripPassword`).

use zeroize::Zeroizing;

use super::{push_secret, ClientError};
use crate::http::Header;
use crate::url::Url;

/// One request as Go's http.Request holds it.
pub struct Request {
    /// "GET", "POST", "PUT", "DELETE", ... (a method known only at run time
    /// goes through `Client::send_method`, which doesn't read this one).
    pub method: &'static str,
    /// req.URL.
    pub url: Url,
    /// req.Host (the Host header; empty = the URL's host).
    pub host: Vec<u8>,
    /// Header fields (raw keys, as Go's `h[key]`), written sorted. Never a
    /// secret: the transport refuses [`SECRET_HEADER_KEYS`] here.
    pub header: Header,
    /// The secret header fields (a Vault token, Basic / Bearer
    /// credentials), zeroed on drop; written in Go's sorted position among
    /// `header`'s keys (a key here replaces the same key there).
    pub secret_header: Vec<SecretHeader>,
    /// The body, and how Go's request was given it (its framing, and
    /// whether Go can rewind it for a retry or a 307 / 308).
    pub body: Body,
}

/// Go's `Request.Body` / `ContentLength` / `GetBody` as the caller made
/// them. Every caller names the Go construction it ports.
#[derive(Clone)]
pub enum Body {
    /// `nil` / `http.NoBody`: `outgoingLength()` 0 (`Content-Length: 0`
    /// only for POST / PUT / PATCH).
    None,
    /// `NewRequest` with a `*bytes.Reader` / `*bytes.Buffer` /
    /// `*strings.Reader`: `ContentLength` = its length and `GetBody` set
    /// (rewindable); an empty one is `NoBody`, as [`Body::None`]. enroll,
    /// hubapi (`bytes.NewReader`).
    InMemory(Zeroizing<Vec<u8>>),
    /// Any other reader with `ContentLength` set to its length and no
    /// `GetBody` (never rewound: no retry, no 307 / 308 followed). A
    /// non-empty one is `Content-Length` framed; an empty one is
    /// `outgoingLength()` -1, framed as [`Body::Unknown`]. proxy.go's
    /// `Hub.Serve` (Task 15): `NewRequestWithContext(…, r.Body)` of the
    /// gate's `io.NopCloser(bytes.NewReader(body))`, then
    /// `out.ContentLength = r.ContentLength`.
    Opaque(Zeroizing<Vec<u8>>),
    /// A reader of unknown length (`ContentLength` -1, no `GetBody`):
    /// written chunked, in 32 KiB chunks (io.Copy's buffer), after Go's
    /// one-byte probe for the methods that usually have no body.
    Unknown(Zeroizing<Vec<u8>>),
}

impl Body {
    /// Go `outgoingLength() == 0 || GetBody != nil`: no body, or one Go
    /// can rewind (shouldRetryRequest, isReplayable, redirectBehavior).
    pub fn rewindable(&self) -> bool {
        matches!(self, Body::None | Body::InMemory(_))
    }
}

/// One secret header field: its canonical key and a value that is zeroed
/// on drop (every copy of it is a `Zeroizing` too).
#[derive(Clone)]
pub struct SecretHeader {
    pub key: &'static [u8],
    pub value: Zeroizing<Vec<u8>>,
}

impl SecretHeader {
    /// A field from bytes copied once into an exactly sized buffer.
    pub fn new(key: &'static [u8], value: &[u8]) -> SecretHeader {
        let mut v = Zeroizing::new(Vec::with_capacity(value.len()));
        v.extend_from_slice(value);
        SecretHeader { key, value: v }
    }
}

/// The header keys that only ever go into [`Request::secret_header`].
pub const SECRET_HEADER_KEYS: [&[u8]; 3] =
    [b"Authorization", b"Proxy-Authorization", b"X-Vault-Token"];

/// io.Copy's buffer: the size of each chunk of a chunked body.
const COPY_BUF: usize = 32 * 1024;

/// httpguts validHostByte.
fn valid_host_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!$%&()*+,-.:;=[]_~'".contains(&c)
}

/// http.removeZone.
fn remove_zone(host: &[u8]) -> Vec<u8> {
    if !host.starts_with(b"[") {
        return host.to_vec();
    }
    let Some(i) = host.iter().rposition(|&c| c == b']') else {
        return host.to_vec();
    };
    let Some(j) = host
        .get(..i)
        .and_then(|h| h.iter().rposition(|&c| c == b'%'))
    else {
        return host.to_vec();
    };
    let mut out = host.get(..j).unwrap_or_default().to_vec();
    out.extend_from_slice(host.get(i..).unwrap_or_default());
    out
}

/// textproto.TrimString.
pub(super) fn trim_string(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(start, |i| i.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// How the body goes out (transferWriter).
enum Framing<'a> {
    /// No body, no length header.
    None,
    /// `Content-Length: n`, then the bytes.
    Length(&'a [u8]),
    /// `Transfer-Encoding: chunked`; `probe` = the one-byte first chunk.
    Chunked { body: &'a [u8], probe: bool },
    /// CONNECT of an unknown length: no length header, the bytes as they
    /// are.
    Raw(&'a [u8]),
}

/// requestMethodUsuallyLacksBody (transfer.go): the methods whose
/// unknown-length body Go probes first.
fn usually_lacks_body(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "DELETE" | "OPTIONS" | "PROPFIND" | "SEARCH"
    )
}

fn framing<'a>(req: &'a Request, method: &str) -> Framing<'a> {
    // outgoingLength(): 0, n, or -1 (unknown).
    let unknown = |b: &'a [u8]| {
        if method == "CONNECT" {
            // shouldSendChunkedRequestBody: never for CONNECT; writeBody
            // then copies the body as it is (ContentLength -1): no length,
            // no chunks, nothing for an empty one (transfer.go:184, :373).
            return Framing::Raw(b);
        }
        let probe = usually_lacks_body(method);
        if probe && b.is_empty() {
            // probeRequestBody saw EOF: no body at all.
            Framing::None
        } else {
            Framing::Chunked { body: b, probe }
        }
    };
    match &req.body {
        Body::Opaque(b) | Body::InMemory(b) if !b.is_empty() => Framing::Length(b),
        // ContentLength 0 with a non-nil Body that isn't NoBody.
        Body::Opaque(b) | Body::Unknown(b) => unknown(b),
        // outgoingLength 0 (an empty in-memory reader is NoBody):
        // shouldSendContentLength's methods.
        Body::None | Body::InMemory(_) => {
            if matches!(method, "POST" | "PUT" | "PATCH") {
                Framing::Length(&[])
            } else {
                Framing::None
            }
        }
    }
}

fn put_chunk(put: &mut impl FnMut(&[u8]), data: &[u8]) {
    if data.is_empty() {
        return;
    }
    put(format!("{:x}\r\n", data.len()).as_bytes());
    put(data);
    put(b"\r\n");
}

/// Request.write's bytes (the head, then the body). `name` and `service`
/// word the refusals; `requested_gzip` adds the transport's
/// `Accept-Encoding: gzip`.
#[cfg(test)]
pub(super) fn request_bytes(
    req: &Request,
    name: &str,
    service: &str,
    requested_gzip: bool,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    request_bytes_as(req, req.method, name, service, requested_gzip)
}

/// [`request_bytes`] with the method given apart from `req.method`
/// (which is then not read): [`super::Client::send_method`].
pub(super) fn request_bytes_as(
    req: &Request,
    method: &str,
    name: &str,
    service: &str,
    requested_gzip: bool,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut host = if req.host.is_empty() {
        req.url.host.clone()
    } else {
        req.host.clone()
    };
    if !host.is_ascii() {
        return Err(ClientError::Text(
            format!("{name}: non-ASCII {service} host names are not supported").into_bytes(),
        ));
    }
    if !host.iter().all(|&c| valid_host_byte(c)) {
        host.clear();
    }
    let host = remove_zone(&host);
    let mut ruri = req.url.request_uri();
    if method == "CONNECT" && req.url.path.is_empty() {
        // CONNECT requests normally give just the host and port.
        ruri = if req.url.opaque.is_empty() {
            host.to_vec()
        } else {
            req.url.opaque.clone()
        };
    }
    if ruri.iter().any(|&c| c < 0x20 || c == 0x7f) {
        return Err(ClientError::text_of(
            "net/http: can't write control character in Request.URL",
        ));
    }
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(1024));
    let mut put = |b: &[u8]| push_secret(&mut out, b);
    put(method.as_bytes());
    put(b" ");
    put(&ruri);
    put(b" HTTP/1.1\r\nHost: ");
    put(&host);
    put(b"\r\n");
    // Request.write: a User-Agent header (its first value) replaces Go's
    // default; an empty one sends none.
    let ua: &[u8] = if req.header.contains_raw(b"User-Agent") {
        req.header.get(b"User-Agent")
    } else {
        b"Go-http-client/1.1"
    };
    if !ua.is_empty() {
        let ua: Vec<u8> = ua
            .iter()
            .map(|&c| if c == b'\n' || c == b'\r' { b' ' } else { c })
            .collect();
        put(b"User-Agent: ");
        put(trim_string(&ua));
        put(b"\r\n");
    }
    let framing = framing(req, method);
    match framing {
        Framing::None | Framing::Raw(_) => {}
        Framing::Length(b) => put(format!("Content-Length: {}\r\n", b.len()).as_bytes()),
        Framing::Chunked { .. } => put(b"Transfer-Encoding: chunked\r\n"),
    }
    // Header.writeSubset: sorted keys, newlines to spaces, trimmed. The
    // secret fields merge in at their keys' places.
    let mut fields: Vec<(&[u8], Vec<&[u8]>)> = Vec::new();
    for (k, vals) in req.header.iter() {
        if SECRET_HEADER_KEYS.contains(&k.as_slice()) {
            return Err(ClientError::Text(
                format!("{name}: a secret header field outside the request's secret slots")
                    .into_bytes(),
            ));
        }
        if req.secret_header.iter().any(|h| h.key == k.as_slice()) {
            continue;
        }
        fields.push((k.as_slice(), vals.iter().map(Vec::as_slice).collect()));
    }
    for h in &req.secret_header {
        match fields.iter_mut().find(|(k, _)| *k == h.key) {
            Some((_, vals)) => vals.push(h.value.as_slice()),
            None => fields.push((h.key, vec![h.value.as_slice()])),
        }
    }
    fields.sort_by(|a, b| a.0.cmp(b.0));
    for (k, vals) in fields {
        if matches!(
            k,
            b"Host" | b"User-Agent" | b"Content-Length" | b"Transfer-Encoding" | b"Trailer"
        ) {
            continue;
        }
        for v in vals {
            // The transformed copy is sized once and zeroed (it may be a
            // secret's).
            let mut t: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(v.len()));
            t.extend(
                v.iter()
                    .map(|&c| if c == b'\n' || c == b'\r' { b' ' } else { c }),
            );
            put(k);
            put(b": ");
            put(trim_string(&t));
            put(b"\r\n");
        }
    }
    // The transport's extra header (requestedGzip).
    if requested_gzip {
        put(b"Accept-Encoding: gzip\r\n");
    }
    put(b"\r\n");
    match framing {
        Framing::None => {}
        Framing::Length(b) | Framing::Raw(b) => put(b),
        Framing::Chunked { body, probe } => {
            // The probe's byte is its own first chunk (io.MultiReader of
            // the byte and the rest), then io.Copy's 32 KiB reads.
            let rest = if probe {
                let (first, rest) = body.split_at(body.len().min(1));
                put_chunk(&mut put, first);
                rest
            } else {
                body
            };
            for c in rest.chunks(COPY_BUF) {
                put_chunk(&mut put, c);
            }
            put(b"0\r\n\r\n");
        }
    }
    Ok(out)
}

/// url.Error's Op for a method (`urlErrorOp`).
fn url_error_op(method: &str) -> String {
    let mut chars = method.chars();
    match chars.next() {
        Some(f) => {
            let mut s = f.to_string();
            s.push_str(&chars.as_str().to_ascii_lowercase());
            s
        }
        None => "Get".to_string(),
    }
}

/// stripPassword (client.go:1064).
pub fn strip_password(u: &Url) -> Vec<u8> {
    let s = u.string();
    match &u.user {
        Some(user) if user.password_set => {
            let mut from = user.string();
            from.push(b'@');
            let mut to = user.username.clone();
            to.extend_from_slice(b":***@");
            match crate::strings::index(&s, &from) {
                Some(i) => {
                    let mut out = s.get(..i).unwrap_or_default().to_vec();
                    out.extend_from_slice(&to);
                    out.extend_from_slice(
                        s.get(i.saturating_add(from.len())..).unwrap_or_default(),
                    );
                    out
                }
                None => s,
            }
        }
        _ => s,
    }
}

/// `&url.Error{Op, URL: stripPassword(req.URL), Err}.Error()`.
pub fn url_error(method: &str, u: &Url, err: &[u8]) -> Vec<u8> {
    let mut out = url_error_op(method).into_bytes();
    out.extend_from_slice(b" \"");
    out.extend_from_slice(&strip_password(u));
    out.extend_from_slice(b"\": ");
    out.extend_from_slice(err);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(header: Header, secret_header: Vec<SecretHeader>) -> Request {
        let url = crate::url::parse(b"http://vault:8200/v1/a").unwrap_or_default();
        Request {
            method: "GET",
            host: url.host.clone(),
            url,
            header,
            secret_header,
            body: Body::None,
        }
    }

    /// A secret header value is a `Zeroizing` (type-level: this only
    /// compiles while it is one), and the slot is the only way one goes
    /// out: a plain header map with a secret key is refused.
    #[test]
    #[allow(
        clippy::unreachable,
        reason = "test: a plain secret header must be refused"
    )]
    fn secret_headers_only_in_zeroed_slots() {
        fn zeroed(_: &Zeroizing<Vec<u8>>) {}
        let s = SecretHeader::new(b"X-Vault-Token", b"RDSECRETTOKEN");
        zeroed(&s.value);
        for k in SECRET_HEADER_KEYS {
            let mut h = Header::new();
            h.set(k, b"RDSECRET");
            let Err(ClientError::Text(t)) = request_bytes(&req(h, vec![]), "enroll", "Vault", true)
            else {
                unreachable!("a plain {k:?} was sent");
            };
            assert!(!t.windows(8).any(|w| w == b"RDSECRET"));
        }
    }

    /// The slots are written in Go's sorted position among the keys.
    #[test]
    fn secret_headers_in_sorted_position() {
        let mut h = Header::new();
        h.set(b"X-Vault-Request", b"true");
        h.set(b"Accept", b"*/*");
        let r = req(
            h,
            vec![
                SecretHeader::new(b"X-Vault-Token", b"tok"),
                SecretHeader::new(b"Authorization", b"Basic eDp5"),
            ],
        );
        let b = request_bytes(&r, "enroll", "Vault", true).unwrap_or_default();
        let want = b"GET /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\nAccept: */*\r\nAuthorization: Basic eDp5\r\nX-Vault-Request: true\r\nX-Vault-Token: tok\r\nAccept-Encoding: gzip\r\n\r\n";
        assert_eq!(String::from_utf8_lossy(&b), String::from_utf8_lossy(want));
    }

    /// `request_bytes_as`: the given method frames and writes the request
    /// (Go's transferWriter keys on `t.Method`); `req.method` isn't read.
    #[test]
    fn method_given_apart() {
        let mut r = req(Header::new(), vec![]);
        r.method = "POST";
        let cases: [(&str, &[u8]); 7] = [
            ("FOO", b"FOO /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            ("get", b"get /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            ("DELETE", b"DELETE /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
            ("GET", b"GET /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
            // shouldSendChunkedRequestBody: never for CONNECT.
            ("CONNECT", b"CONNECT /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
            // requestMethodUsuallyLacksBody: probed, empty = no framing.
            ("PROPFIND", b"PROPFIND /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
            ("SEARCH", b"SEARCH /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
        ];
        r.body = Body::Opaque(Zeroizing::new(Vec::new()));
        for (m, want) in cases {
            let b = request_bytes_as(&r, m, "mcp-gate", "Hub", false).unwrap_or_default();
            assert_eq!(
                String::from_utf8_lossy(&b),
                String::from_utf8_lossy(want),
                "{m}"
            );
        }
        // A CONNECT of unknown length: the bytes as they are, no framing;
        // a known length: Content-Length as for any method.
        r.body = Body::Unknown(Zeroizing::new(b"abc".to_vec()));
        let b = request_bytes_as(&r, "CONNECT", "mcp-gate", "Hub", false).unwrap_or_default();
        assert_eq!(
            String::from_utf8_lossy(&b),
            "CONNECT /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\nabc"
        );
        r.body = Body::Opaque(Zeroizing::new(b"abc".to_vec()));
        let b = request_bytes_as(&r, "CONNECT", "mcp-gate", "Hub", false).unwrap_or_default();
        assert_eq!(
            String::from_utf8_lossy(&b),
            "CONNECT /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 3\r\n\r\nabc"
        );
        // An empty path: the request target is the host (request.go:662).
        r.url.path.clear();
        r.url.raw_path.clear();
        r.body = Body::None;
        let b = request_bytes_as(&r, "CONNECT", "mcp-gate", "Hub", false).unwrap_or_default();
        assert_eq!(
            String::from_utf8_lossy(&b),
            "CONNECT vault:8200 HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
    }
}
