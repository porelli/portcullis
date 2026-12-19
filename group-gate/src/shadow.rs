//! Shadow mode (Task 18; branch `shadow/group-gate-rust` only, never
//! merged). With `GATE_SHADOW_UPSTREAM=http://<host>:<port>` the Rust gate
//! decides every request as usual, forwards the identical request (the raw
//! head as the client sent it) to the upstream gate (the Python one),
//! answers with the upstream's answer, and logs one stderr line
//! `SHADOW-DIFF {json}` per request whose answers differ.
//!
//! A diff line holds only the endpoint, the host, `log_uri` of the
//! forwarded URI, the method, both statuses, a direction label, the names of
//! the headers that differ with an HMAC-SHA256 tag of each side's values,
//! and the tag / length of both bodies when they differ — never a token,
//! cookie or certificate. The tags use a per-process random key
//! (`DiffKey`): equal values match within one run, nothing can be reversed.
//!
//! Fail closed: when the upstream can't be reached or its answer can't be
//! read, Rust's own decision is sent only when it is a deny (any non-2xx:
//! Traefik's forwardAuth lets a request through on a 2xx only); a Rust
//! 2xx becomes a 503. So shadow mode can never allow more than both gates
//! would together.

use crate::certs::header;
use crate::decision::{latin1_encode, GateRequest};
use crate::hosts::normalize_host;
use crate::opened_log::{log_field, LogSink};
use crate::public_guard::log_uri;
use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use hyper::{Response, StatusCode};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Connecting to the upstream.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The whole exchange with the upstream.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest upstream answer read (gate pages and /metrics are far smaller).
pub const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// The body of the fail-closed answer.
pub const UNAVAILABLE_BODY: &str = "shadow upstream unavailable\n";

/// The upstream gate's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
}

impl Upstream {
    /// `http://<host>:<port>` with an optional trailing `/`; None otherwise.
    pub fn parse(text: &str) -> Option<Upstream> {
        let rest = text.strip_prefix("http://")?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = rest.rsplit_once(':')?;
        let ok_host = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        let port: u16 = port.parse().ok().filter(|p| *p >= 1)?;
        ok_host.then(|| Upstream {
            host: host.to_string(),
            port,
        })
    }
}

/// Where SHADOW-DIFF and SHADOW-UPSTREAM lines go (stderr in the binary).
pub struct Shadow {
    pub upstream: Upstream,
    pub sink: LogSink,
    pub key: DiffKey,
}

/// The upstream's answer as read off the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// Header lines in order, the name as written, the value untouched.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// The request head in `raw` (the connection's first bytes): every byte up
/// to and including the empty line that ends the header lines. Leading
/// empty lines (which hyper skips) are kept: the request is forwarded as
/// the client sent it. None: no complete head.
pub fn request_head(raw: &[u8]) -> Option<&[u8]> {
    let mut end = 0usize;
    let mut seen_request_line = false;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        if !line.ends_with(b"\n") {
            return None;
        }
        end = end.checked_add(line.len())?;
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
        if bare.is_empty() {
            if seen_request_line {
                return raw.get(..end);
            }
        } else {
            seen_request_line = true;
        }
    }
    None
}

/// Why the upstream gave no usable answer (a fixed word: never input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamError {
    NoHead,
    Connect,
    Timeout,
    Io,
    TooLarge,
    Unparseable,
}

impl UpstreamError {
    pub fn word(self) -> &'static str {
        match self {
            UpstreamError::NoHead => "no_head",
            UpstreamError::Connect => "connect",
            UpstreamError::Timeout => "timeout",
            UpstreamError::Io => "io",
            UpstreamError::TooLarge => "too_large",
            UpstreamError::Unparseable => "unparseable",
        }
    }
}

/// Send `head` to the upstream and read its whole answer (the Python gate
/// is an HTTP/1.0 server: it closes the connection after answering).
/// Blocking (std sockets with deadlines): run it off the async threads.
pub fn fetch(up: &Upstream, head: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let start = Instant::now();
    let deadline = start
        .checked_add(ANSWER_TIMEOUT)
        .ok_or(UpstreamError::Timeout)?;
    let addrs: Vec<_> = (up.host.as_str(), up.port)
        .to_socket_addrs()
        .map_err(|_| UpstreamError::Connect)?
        .collect();
    let mut stream = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or(UpstreamError::Connect)?;
    let left = || -> Result<Duration, UpstreamError> {
        let d = deadline.saturating_duration_since(Instant::now());
        if d.is_zero() {
            Err(UpstreamError::Timeout)
        } else {
            Ok(d)
        }
    };
    s.set_write_timeout(Some(left()?))
        .map_err(|_| UpstreamError::Io)?;
    s.write_all(head).map_err(|_| UpstreamError::Io)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        s.set_read_timeout(Some(left()?))
            .map_err(|_| UpstreamError::Io)?;
        let n = match s.read(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(UpstreamError::Timeout)
            }
            Err(_) => return Err(UpstreamError::Io),
        };
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(buf.get(..n).ok_or(UpstreamError::Io)?);
        if out.len() > MAX_ANSWER {
            return Err(UpstreamError::TooLarge);
        }
    }
}

/// An HTTP/1.x answer: `HTTP/1.x NNN reason`, header lines, an empty line,
/// the body up to the close. None: anything else, a Transfer-Encoding, or
/// a Content-Length that isn't the body's length (a cut answer).
pub fn parse_answer(raw: &[u8]) -> Option<Answer> {
    let mut lines = raw.split_inclusive(|&b| b == b'\n');
    let mut used = 0usize;
    let mut next = |used: &mut usize| -> Option<&[u8]> {
        let line = lines.next()?;
        if !line.ends_with(b"\n") {
            return None;
        }
        *used = used.checked_add(line.len())?;
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        Some(bare.strip_suffix(b"\r").unwrap_or(bare))
    };
    let status_line = std::str::from_utf8(next(&mut used)?).ok()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?;
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code.parse().ok().filter(|c| (100..=599).contains(c))?;
    let mut headers = Vec::new();
    loop {
        let line = next(&mut used)?;
        if line.is_empty() {
            break;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = std::str::from_utf8(line.get(..colon)?).ok()?;
        if name.is_empty() || HeaderName::from_bytes(name.as_bytes()).is_err() {
            return None;
        }
        let value = line.get(colon.checked_add(1)?..)?;
        let start = value
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(value.len());
        let value = value.get(start..)?;
        let stop = value
            .iter()
            .rposition(|&b| b != b' ' && b != b'\t')
            .map_or(0, |i| i.saturating_add(1));
        headers.push((name.to_string(), value.get(..stop)?.to_vec()));
    }
    let body = raw.get(used..)?.to_vec();
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if k.eq_ignore_ascii_case("content-length")
            && std::str::from_utf8(v).ok()?.parse::<usize>().ok()? != body.len()
        {
            return None;
        }
    }
    Some(Answer {
        status,
        headers,
        body,
    })
}

/// Headers hyper sets itself (the framing): never copied from the upstream.
fn framing(name: &str) -> bool {
    [
        "content-length",
        "connection",
        "keep-alive",
        "transfer-encoding",
    ]
    .iter()
    .any(|f| name.eq_ignore_ascii_case(f))
}

/// The upstream's answer for the client: its status, every header line in
/// order but the framing ones, its body byte for byte. None: a line hyper
/// can't carry.
pub fn upstream_response(a: &Answer) -> Option<Response<Full<Bytes>>> {
    let mut resp = Response::new(Full::new(Bytes::from(a.body.clone())));
    *resp.status_mut() = StatusCode::from_u16(a.status).ok()?;
    let map = resp.headers_mut();
    for (k, v) in &a.headers {
        if framing(k) {
            continue;
        }
        let name = HeaderName::from_bytes(k.as_bytes()).ok()?;
        let value = HeaderValue::from_bytes(v).ok()?;
        map.append(name, value);
    }
    Some(resp)
}

/// The fail-closed answer when the upstream gave none: Rust's own decision
/// when it is a deny (non-2xx), else a 503.
pub fn fallback(rust_status: u16, rust: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    if !(200..300).contains(&rust_status) {
        return rust;
    }
    let mut resp = Response::new(Full::new(Bytes::from_static(UNAVAILABLE_BODY.as_bytes())));
    *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// The per-process key the diff lines' value tags are made with (controller
/// ruling: a plain sha256 of a username, group list or email could be
/// reversed by brute force). 32 bytes from the OS RNG at start, never
/// logged, never persisted: tags correlate within one run, never reverse.
pub struct DiffKey(ring::hmac::Key);

impl DiffKey {
    /// A fresh key; None when the OS RNG fails (shadow mode then won't start).
    pub fn generate() -> Option<DiffKey> {
        let rng = ring::rand::SystemRandom::new();
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng)
            .ok()
            .map(DiffKey)
    }

    fn tag(&self, data: &[u8]) -> String {
        let t = ring::hmac::sign(&self.0, data);
        t.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Headers by lowercase name, each name's values in order.
type HeaderView = BTreeMap<String, Vec<Vec<u8>>>;

fn view<'a>(headers: impl Iterator<Item = (&'a str, &'a [u8])>, body_len: usize) -> HeaderView {
    let mut out = HeaderView::new();
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        // R7: Date and Server are the server's, not the gate's; framing
        // only when it says what the body already says.
        if k == "date" || k == "server" || k == "connection" || k == "keep-alive" {
            continue;
        }
        if k == "content-length" && std::str::from_utf8(v).ok() == Some(&body_len.to_string()) {
            continue;
        }
        out.entry(k).or_default().push(v.to_vec());
    }
    out
}

fn values_tag(key: &DiffKey, values: Option<&Vec<Vec<u8>>>) -> Value {
    match values {
        None => Value::Null,
        Some(vs) => Value::String(key.tag(&vs.join(&b"\n"[..]))),
    }
}

/// The SHADOW-DIFF line (without the prefix) for one request, None when
/// both answers are the same. `rust` = Rust's decision as status, headers
/// and body; `py` = the upstream's answer; values only as HMAC tags.
pub fn diff_line(
    key: &DiffKey,
    endpoint: &str,
    req: Option<&GateRequest>,
    rust: &(u16, Vec<(String, String)>, Vec<u8>),
    py: &Answer,
) -> Option<String> {
    let (r_status, r_headers, r_body) = rust;
    let r_encoded: Vec<(String, Vec<u8>)> = r_headers
        .iter()
        .map(|(k, v)| (k.clone(), latin1_encode(v).unwrap_or_default()))
        .collect();
    let rv = view(
        r_encoded.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        r_body.len(),
    );
    let pv = view(
        py.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        py.body.len(),
    );
    let mut names: Vec<&String> = rv.keys().chain(pv.keys()).collect();
    names.sort();
    names.dedup();
    let differing: Vec<Value> = names
        .into_iter()
        .filter(|n| rv.get(*n) != pv.get(*n))
        .map(|n| {
            json!({
                "name": log_field(n, 64),
                "rust_hmac": values_tag(key, rv.get(n)),
                "python_hmac": values_tag(key, pv.get(n)),
            })
        })
        .collect();
    let body_differs = *r_body != py.body;
    if *r_status == py.status && differing.is_empty() && !body_differs {
        return None;
    }
    let allow = |s: u16| (200..300).contains(&s);
    let kind = match (allow(*r_status), allow(py.status)) {
        (true, false) => "rust_allow_python_deny",
        (false, true) => "rust_deny_python_allow",
        (true, true) => "both_allow",
        (false, false) => "both_deny",
    };
    let mut m = request_fields(endpoint, req);
    m.insert("kind".into(), json!(kind));
    m.insert("rust_status".into(), json!(r_status));
    m.insert("python_status".into(), json!(py.status));
    m.insert("headers".into(), Value::Array(differing));
    if body_differs {
        m.insert(
            "body".into(),
            json!({
                "rust_hmac": key.tag(r_body),
                "rust_len": r_body.len(),
                "python_hmac": key.tag(&py.body),
                "python_len": py.body.len(),
            }),
        );
    }
    serde_json::to_string(&Value::Object(m)).ok()
}

/// The request's fields of a diff line: endpoint, method, host, `log_uri`.
fn request_fields(endpoint: &str, req: Option<&GateRequest>) -> Map<String, Value> {
    let decoded = req.map(GateRequest::decoded_headers).unwrap_or_default();
    let host = normalize_host(header(&decoded, "X-Forwarded-Host"));
    let uri = log_uri(header(&decoded, "X-Forwarded-Uri"), None);
    let mut m = Map::new();
    m.insert("endpoint".into(), json!(endpoint));
    m.insert(
        "method".into(),
        json!(req.map_or(String::new(), |r| log_field(&r.method, 16))),
    );
    m.insert("host".into(), json!(log_field(&host, 253)));
    m.insert("uri".into(), json!(log_field(&uri, 512)));
    m
}

/// The SHADOW-DIFF line (without the prefix) when the upstream gave no
/// usable answer (review I1): kind `python_no_answer`, Rust's status
/// whatever it is, `python_status` null, the fixed error word.
pub fn no_answer_line(
    endpoint: &str,
    req: Option<&GateRequest>,
    rust_status: u16,
    error: &str,
) -> Option<String> {
    let mut m = request_fields(endpoint, req);
    m.insert("kind".into(), json!("python_no_answer"));
    m.insert("rust_status".into(), json!(rust_status));
    m.insert("python_status".into(), Value::Null);
    m.insert("error".into(), json!(error));
    serde_json::to_string(&Value::Object(m)).ok()
}

impl Shadow {
    fn no_answer(&self, endpoint: &str, req: Option<&GateRequest>, rust_status: u16, error: &str) {
        (self.sink)(format!(
            "SHADOW-UPSTREAM {}",
            json!({"endpoint": endpoint, "error": error, "rust_status": rust_status})
        ));
        if let Some(line) = no_answer_line(endpoint, req, rust_status, error) {
            (self.sink)(format!("SHADOW-DIFF {line}"));
        }
    }

    /// The answer to one request in shadow mode: the upstream's, with a
    /// SHADOW-DIFF line when it differs from `rust`; fail closed without it.
    pub async fn answer(
        &self,
        raw: &[u8],
        req: Option<&GateRequest>,
        endpoint: &str,
        rust: (u16, Vec<(String, String)>, Vec<u8>),
        rust_response: Response<Full<Bytes>>,
    ) -> Response<Full<Bytes>> {
        let got = match request_head(raw) {
            None => Err(UpstreamError::NoHead),
            Some(head) => {
                let head = head.to_vec();
                let up = self.upstream.clone();
                match tokio::task::spawn_blocking(move || fetch(&up, &head)).await {
                    Err(_) => Err(UpstreamError::Io),
                    Ok(r) => r.and_then(|a| parse_answer(&a).ok_or(UpstreamError::Unparseable)),
                }
            }
        };
        let answer = match got {
            Ok(a) => a,
            Err(e) => {
                self.no_answer(endpoint, req, rust.0, e.word());
                return fallback(rust.0, rust_response);
            }
        };
        match upstream_response(&answer) {
            Some(resp) => {
                if let Some(line) = diff_line(&self.key, endpoint, req, &rust, &answer) {
                    (self.sink)(format!("SHADOW-DIFF {line}"));
                }
                resp
            }
            // An answer that can't be sent is no answer: one
            // python_no_answer line, not a header/body diff as well.
            None => {
                self.no_answer(endpoint, req, rust.0, "unsendable");
                fallback(rust.0, rust_response)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn upstream_parse() {
        assert_eq!(
            Upstream::parse("http://group-gate-py:8080"),
            Some(Upstream {
                host: "group-gate-py".into(),
                port: 8080
            })
        );
        assert!(Upstream::parse("http://x:8080/").is_some());
        for bad in [
            "",
            "https://x:1",
            "http://x",
            "http://:80",
            "http://x:0",
            "http://x:80/p",
            "http://a b:1",
        ] {
            assert_eq!(Upstream::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn head_stops_at_the_empty_line() {
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nBODY";
        assert_eq!(
            request_head(raw).unwrap(),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            request_head(b"\r\nGET / HTTP/1.1\nA: b\n\nx").unwrap(),
            b"\r\nGET / HTTP/1.1\nA: b\n\n"
        );
        assert_eq!(request_head(b"GET / HTTP/1.1\r\nHost: a\r\n"), None);
    }

    #[test]
    fn answer_parse() {
        let a = parse_answer(
            b"HTTP/1.0 403 Forbidden\r\nServer: x\r\nContent-Length: 2\r\nX-A:  v \r\n\r\nno",
        )
        .unwrap();
        assert_eq!(a.status, 403);
        assert_eq!(a.headers[2], ("X-A".to_string(), b"v".to_vec()));
        assert_eq!(a.body, b"no");
        assert_eq!(
            parse_answer(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nno"),
            None
        );
        assert_eq!(
            parse_answer(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            None
        );
        assert_eq!(parse_answer(b"HTTP/1.0 200 OK\r\n"), None);
        assert_eq!(parse_answer(b"garbage\r\n\r\n"), None);
    }

    #[test]
    fn fallback_never_allows() {
        let ok = Response::new(Full::new(Bytes::new()));
        assert_eq!(fallback(200, ok).status(), StatusCode::SERVICE_UNAVAILABLE);
        let mut deny = Response::new(Full::new(Bytes::new()));
        *deny.status_mut() = StatusCode::FORBIDDEN;
        assert_eq!(fallback(403, deny).status(), StatusCode::FORBIDDEN);
        let mut redirect = Response::new(Full::new(Bytes::new()));
        *redirect.status_mut() = StatusCode::FOUND;
        assert_eq!(fallback(302, redirect).status(), StatusCode::FOUND);
    }

    #[test]
    fn same_answers_no_line() {
        let rust = (
            200u16,
            vec![("X-Forwarded-User".to_string(), "alice".to_string())],
            Vec::new(),
        );
        let py = parse_answer(
            b"HTTP/1.0 200 OK\r\nServer: BaseHTTP/0.6 Python/3.15.2\r\nDate: Thu, 18 Dec 2026 10:00:00 GMT\r\nx-forwarded-user: alice\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        let key = DiffKey::generate().unwrap();
        assert_eq!(diff_line(&key, "gate", None, &rust, &py), None);
    }
}
