//! goclient — Go's net/http HTTP/1.x client as vault/api v1.23.0 drives
//! it (ruling E4a: a line-by-line port, not hyper, because the error
//! texts and what is accepted are pinned by the Go oracle's
//! vault_transcript vectors).
//!
//! Ported (Go 1.27.4): `Client.do` / `send` (client.go:609; the Location
//! check before CheckRedirect, `urlErrorOp`, `stripPassword` :1064, Basic
//! auth from the URL's userinfo), `Transport.roundTrip` (transport.go: the
//! scheme / host checks, the idle pool with its 90 s timeout, the
//! reused-connection retry `shouldRetryRequest`, `mapRoundTripError`),
//! `persistConn.readLoop` / `readResponse` (:2454, :2690: the 10 MiB
//! response-header limit, 1xx answers skipped, keep-alive rules, gzip),
//! `Request.write` (request.go), `ReadResponse` (response.go:158),
//! textproto's `readMIMEHeader` (reader.go:523), `readTransfer`
//! (transfer.go:499), the chunked reader (internal/chunked.go) and the
//! body's trailer (transfer.go), over a 4096-byte bufio port.
//!
//! Not ported (refused, deny-side): https (TLS), unix sockets, non-ASCII
//! host names (Go would punycode them) and proxies (vault/api's
//! cleanhttp transport reads HTTP_PROXY; the port reads no environment).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use gocompat::http::Header;
use gocompat::url::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// bufio's default size (transport.go readBufferSize).
const BUF_SIZE: usize = 4096;
/// `DefaultMaxHeaderBytes`-shaped transport limit (10 MiB).
const MAX_RESPONSE_HEADER: i64 = 10 << 20;
/// cleanhttp's `IdleConnTimeout`.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// cleanhttp's dialer `Timeout`.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// An error of the client: the request's context expired, or Go's
/// `err.Error()` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `context deadline exceeded`.
    Deadline,
    /// The error text.
    Text(Vec<u8>),
}

impl Error {
    fn text(s: impl Into<Vec<u8>>) -> Error {
        Error::Text(s.into())
    }
}

/// A bufio read error.
#[derive(Debug, Clone)]
enum RdErr {
    Eof,
    Deadline,
    /// persistConn.Read past the header limit.
    Limit,
    BufferFull,
    Os(String),
}

impl RdErr {
    fn text(&self) -> Vec<u8> {
        match self {
            RdErr::Eof => b"EOF".to_vec(),
            RdErr::Deadline => b"context deadline exceeded".to_vec(),
            RdErr::Limit => {
                format!("read limit of {MAX_RESPONSE_HEADER} bytes exhausted").into_bytes()
            }
            RdErr::BufferFull => b"bufio: buffer full".to_vec(),
            RdErr::Os(t) => t.clone().into_bytes(),
        }
    }
    fn into_err(self) -> Error {
        match self {
            RdErr::Deadline => Error::Deadline,
            e => Error::Text(e.text()),
        }
    }
}

/// io.ErrUnexpectedEOF for io.EOF.
fn no_eof(e: RdErr) -> Error {
    match e {
        RdErr::Eof => Error::text("unexpected EOF"),
        e => e.into_err(),
    }
}

fn os_text(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map(gocompat::syscall::errno_text)
        .unwrap_or_else(|| e.to_string())
}

/// Go's TCPAddr.String for a socket address.
fn addr_text(a: &std::net::SocketAddr) -> String {
    gocompat::net::tcp_addr_string(Some(a.ip()), a.port())
}

/// One TCP connection with Go's bufio.Reader in front of it.
pub struct Conn {
    s: TcpStream,
    local: String,
    peer: String,
    buf: Zeroizing<Vec<u8>>,
    r: usize,
    w: usize,
    err: Option<RdErr>,
    saw_eof: bool,
    limit: i64,
    reused: bool,
    key: Vec<u8>,
}

impl Conn {
    fn new(s: TcpStream, key: Vec<u8>) -> Conn {
        let local = s.local_addr().map(|a| addr_text(&a)).unwrap_or_default();
        let peer = s.peer_addr().map(|a| addr_text(&a)).unwrap_or_default();
        Conn {
            s,
            local,
            peer,
            buf: Zeroizing::new(vec![0u8; BUF_SIZE]),
            r: 0,
            w: 0,
            err: None,
            saw_eof: false,
            limit: i64::MAX,
            reused: false,
            key,
        }
    }

    fn buffered(&self) -> usize {
        self.w.saturating_sub(self.r)
    }

    fn read_op_text(&self, e: &std::io::Error) -> String {
        // net.OpError{Op: "read", Net: "tcp", Source, Addr, Err: SyscallError{"read", errno}}.
        format!(
            "read tcp {}->{}: read: {}",
            self.local,
            self.peer,
            os_text(e)
        )
    }

    /// bufio.Reader.fill: slide, then one read (persistConn.Read's limit).
    async fn fill(&mut self, deadline: Option<Instant>) {
        if self.r > 0 {
            self.buf.copy_within(self.r..self.w, 0);
            self.w = self.w.saturating_sub(self.r);
            self.r = 0;
        }
        if self.limit <= 0 {
            self.err = Some(RdErr::Limit);
            return;
        }
        let room = BUF_SIZE.saturating_sub(self.w);
        let max = usize::try_from(self.limit).map_or(room, |l| room.min(l));
        let w = self.w;
        let end = w.saturating_add(max);
        let Some(dst) = self.buf.get_mut(w..end) else {
            self.err = Some(RdErr::BufferFull);
            return;
        };
        let fut = self.s.read(dst);
        let res = match deadline {
            Some(d) => match tokio::time::timeout_at(d, fut).await {
                Ok(r) => r,
                Err(_) => {
                    self.err = Some(RdErr::Deadline);
                    return;
                }
            },
            None => fut.await,
        };
        match res {
            Ok(0) => {
                self.saw_eof = true;
                self.err = Some(RdErr::Eof);
            }
            Ok(n) => {
                self.w = self.w.saturating_add(n);
                let n64 = i64::try_from(n).unwrap_or(i64::MAX);
                self.limit = self.limit.saturating_sub(n64);
            }
            Err(e) => {
                let t = self.read_op_text(&e);
                self.err = Some(RdErr::Os(t));
            }
        }
    }

    fn read_err(&mut self) -> Option<RdErr> {
        self.err.take()
    }

    fn window(&self) -> &[u8] {
        self.buf.get(self.r..self.w).unwrap_or_default()
    }

    /// bufio.ReadSlice: the bytes up to and including `delim`, or the
    /// bytes so far with the error (BufferFull when 4096 bytes hold none).
    async fn read_slice(
        &mut self,
        delim: u8,
        deadline: Option<Instant>,
    ) -> (Vec<u8>, Option<RdErr>) {
        let mut s = 0usize;
        loop {
            let win = self.window();
            if let Some(i) = win
                .get(s..)
                .and_then(|t| t.iter().position(|&c| c == delim))
            {
                let end = s.saturating_add(i).saturating_add(1);
                let line = win.get(..end).unwrap_or_default().to_vec();
                self.r = self.r.saturating_add(end);
                return (line, None);
            }
            if let Some(e) = self.read_err() {
                let line = self.window().to_vec();
                self.r = self.w;
                return (line, Some(e));
            }
            if self.buffered() >= BUF_SIZE {
                let line = self.window().to_vec();
                self.r = self.w;
                return (line, Some(RdErr::BufferFull));
            }
            s = self.buffered();
            self.fill(deadline).await;
        }
    }

    /// bufio.ReadLine: (line, more) or the error.
    async fn read_line(&mut self, deadline: Option<Instant>) -> Result<(Vec<u8>, bool), RdErr> {
        let (mut line, err) = self.read_slice(b'\n', deadline).await;
        if let Some(RdErr::BufferFull) = err {
            if line.last() == Some(&b'\r') {
                self.r = self.r.saturating_sub(1);
                line.pop();
            }
            return Ok((line, true));
        }
        if line.is_empty() {
            return Err(err.unwrap_or(RdErr::Eof));
        }
        if line.last() == Some(&b'\n') {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        Ok((line, false))
    }

    async fn read_byte(&mut self, deadline: Option<Instant>) -> Result<u8, RdErr> {
        loop {
            if self.r < self.w {
                let c = self.buf.get(self.r).copied().unwrap_or_default();
                self.r = self.r.saturating_add(1);
                return Ok(c);
            }
            if let Some(e) = self.read_err() {
                return Err(e);
            }
            self.fill(deadline).await;
        }
    }

    /// bufio.Peek.
    async fn peek(&mut self, n: usize, deadline: Option<Instant>) -> (Vec<u8>, Option<RdErr>) {
        while self.buffered() < n && self.buffered() < BUF_SIZE && self.err.is_none() {
            self.fill(deadline).await;
        }
        if n > BUF_SIZE {
            return (self.window().to_vec(), Some(RdErr::BufferFull));
        }
        let avail = self.buffered();
        if avail < n {
            let e = self.read_err().unwrap_or(RdErr::BufferFull);
            return (self.window().to_vec(), Some(e));
        }
        (self.window().get(..n).unwrap_or_default().to_vec(), None)
    }

    fn discard(&mut self, n: usize) {
        self.r = self.r.saturating_add(n).min(self.w);
    }

    /// bufio.Read into `out`, at most `max` bytes: Ok(0) never (an error instead).
    async fn read_into(
        &mut self,
        max: usize,
        out: &mut Zeroizing<Vec<u8>>,
        deadline: Option<Instant>,
    ) -> Result<usize, RdErr> {
        loop {
            if self.r < self.w {
                let n = self.buffered().min(max);
                let start = self.r;
                push_secret(
                    out,
                    self.buf
                        .get(start..start.saturating_add(n))
                        .unwrap_or_default(),
                );
                self.r = self.r.saturating_add(n);
                return Ok(n);
            }
            if let Some(e) = self.read_err() {
                return Err(e);
            }
            self.fill(deadline).await;
        }
    }
}

/// Appends to a zeroizing buffer without leaving a copy behind on growth.
pub(crate) fn push_secret(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let need = buf.len().saturating_add(data.len());
    if need > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            need.max(buf.capacity().saturating_mul(2)),
        ));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(data);
}

// ---- textproto

enum TpErr {
    Rd(RdErr),
    Protocol(String),
    TooLarge,
}

impl TpErr {
    fn into_err(self) -> Error {
        match self {
            TpErr::Rd(e) => e.into_err(),
            TpErr::Protocol(t) => Error::Text(t.into_bytes()),
            TpErr::TooLarge => Error::text("message too large"),
        }
    }
}

/// textproto's private `trim` (go1.27.5 net/textproto/reader.go:108):
/// spaces and tabs at both ends, nothing else. A CR left at a line's
/// edge stays, so the key or value check refuses the line as Go does.
fn tp_trim(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(start, |i| i.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// textproto.Reader.readLineSlice.
async fn tp_read_line(c: &mut Conn, lim: i64, deadline: Option<Instant>) -> Result<Vec<u8>, TpErr> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let (l, more) = c.read_line(deadline).await.map_err(TpErr::Rd)?;
        let total = i64::try_from(line.len().saturating_add(l.len())).unwrap_or(i64::MAX);
        if lim >= 0 && total > lim {
            return Err(TpErr::TooLarge);
        }
        line.extend_from_slice(&l);
        if !more {
            return Ok(line);
        }
    }
}

/// textproto.Reader.readContinuedLineSlice with mustHaveFieldNameColon.
async fn tp_read_continued(c: &mut Conn, deadline: Option<Instant>) -> Result<Vec<u8>, TpErr> {
    let line = tp_read_line(c, -1, deadline).await?;
    if line.is_empty() {
        return Ok(line);
    }
    if !line.contains(&b':') {
        return Err(TpErr::Protocol(format!(
            "malformed MIME header: missing colon: {}",
            gocompat::strconv::quote_bytes(&line)
        )));
    }
    let mut buf = tp_trim(&line).to_vec();
    loop {
        // skipSpace.
        let mut n = 0usize;
        loop {
            match c.read_byte(deadline).await {
                Ok(b' ') | Ok(b'\t') => n = n.saturating_add(1),
                Ok(_) => {
                    c.r = c.r.saturating_sub(1);
                    break;
                }
                Err(e) => {
                    // Bufio keeps the error until the next read.
                    c.err = Some(e);
                    break;
                }
            }
        }
        if n == 0 {
            return Ok(buf);
        }
        buf.push(b' ');
        let l = tp_read_line(c, -1, deadline).await?;
        buf.extend_from_slice(tp_trim(&l));
    }
}

fn valid_header_value_byte(c: u8) -> bool {
    // textproto validHeaderValueByte: no CTL but tab, any byte >= 0x80.
    c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80
}

/// textproto readMIMEHeader (no limits but the transport's).
async fn read_mime_header(c: &mut Conn, deadline: Option<Instant>) -> Result<Header, TpErr> {
    let mut m = Header::new();
    let (first, _) = c.peek(1, deadline).await;
    if matches!(first.first(), Some(b' ') | Some(b'\t')) {
        let line = tp_read_line(c, 80, deadline).await?;
        return Err(TpErr::Protocol(format!(
            "malformed MIME header initial line: {}",
            gocompat::strconv::quote_bytes(&line)
        )));
    }
    loop {
        let kv = match tp_read_continued(c, deadline).await {
            Ok(kv) => kv,
            Err(e) => return Err(e),
        };
        if kv.is_empty() {
            return Ok(m);
        }
        let malformed = || {
            TpErr::Protocol(format!(
                "malformed MIME header line: {}",
                gocompat::strconv::quote_bytes(&kv)
            ))
        };
        let (k, v, ok) = gocompat::strings::cut(&kv, b":");
        if !ok {
            return Err(malformed());
        }
        let (key, ok) = gocompat::http::canonical_mime_header_key_checked(k);
        if !ok {
            return Err(malformed());
        }
        if !v.iter().all(|&b| valid_header_value_byte(b)) {
            return Err(malformed());
        }
        let start = v
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(v.len());
        m.add_raw(key, v.get(start..).unwrap_or_default().to_vec());
    }
}

// ---- the response head (ReadResponse + readTransfer)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    None,
    Chunked,
    Limited(u64),
    ToEof,
}

struct Head {
    status: u16,
    /// resp.Status: the status line after the protocol, left-trimmed.
    status_text: Vec<u8>,
    header: Header,
    close: bool,
    kind: BodyKind,
    content_length: i64,
}

fn bad_string(what: &str, val: &[u8]) -> Error {
    Error::Text(format!("{what} {}", gocompat::strconv::quote_bytes(val)).into_bytes())
}

/// httpguts.HeaderValuesContainsToken.
fn values_contain_token(vals: &[Vec<u8>], token: &[u8]) -> bool {
    vals.iter().any(|v| {
        v.split(|&c| c == b',').any(|t| {
            let t = trim_ows(t);
            gocompat::strings::equal_fold(t, token)
        })
    })
}

fn trim_ows(s: &[u8]) -> &[u8] {
    let ows = |c: &u8| *c == b' ' || *c == b'\t';
    let start = s.iter().position(|c| !ows(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !ows(c))
        .map_or(start, |i| i.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// textproto.TrimString (go1.27.5 net/textproto/textproto.go:127):
/// ASCII space (isASCIISpace: SP, HT, LF, CR) at both ends.
fn trim_string(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(start, |i| i.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// http.ParseHTTPVersion.
fn parse_http_version(v: &[u8]) -> Option<(u8, u8)> {
    match v {
        b"HTTP/1.1" => return Some((1, 1)),
        b"HTTP/1.0" => return Some((1, 0)),
        _ => {}
    }
    if v.len() != 8 || !v.starts_with(b"HTTP/") || v.get(6) != Some(&b'.') {
        return None;
    }
    let digit = |c: Option<&u8>| {
        c.filter(|c| c.is_ascii_digit())
            .map(|c| c.wrapping_sub(b'0'))
    };
    Some((digit(v.get(5))?, digit(v.get(7))?))
}

fn parse_content_length(vals: &[Vec<u8>]) -> Result<i64, Error> {
    let Some(first) = vals.first() else {
        return Ok(-1);
    };
    let cl = trim_string(first);
    if cl.is_empty() {
        return Err(bad_string("invalid empty Content-Length", cl));
    }
    match gocompat::strconv::parse_uint(cl, 10, 63) {
        Ok(n) => Ok(i64::try_from(n).unwrap_or(i64::MAX)),
        Err(_) => Err(bad_string("bad Content-Length", cl)),
    }
}

fn body_allowed_for_status(status: u16) -> bool {
    !((100..=199).contains(&status) || status == 204 || status == 304)
}

/// readTransfer for a response to `method`.
fn read_transfer(
    status: u16,
    major: u8,
    minor: u8,
    header: &mut Header,
    method: &[u8],
) -> Result<(BodyKind, bool, i64), Error> {
    // shouldClose(major, minor, header, true).
    let mut close = if major < 1 {
        true
    } else {
        let conv = header.values(b"Connection").to_vec();
        let has_close = values_contain_token(&conv, b"close");
        if major == 1 && minor == 0 {
            has_close || !values_contain_token(&conv, b"keep-alive")
        } else {
            if has_close {
                header.del(b"Connection");
            }
            has_close
        }
    };
    let (major, minor) = if major == 0 && minor == 0 {
        (1, 1)
    } else {
        (major, minor)
    };
    // parseTransferEncoding.
    let mut chunked = false;
    if let Some(raw) = header.remove_raw(b"Transfer-Encoding") {
        if major > 1 || (major == 1 && minor >= 1) {
            if raw.len() != 1 {
                let items: Vec<String> = raw
                    .iter()
                    .map(|v| gocompat::strconv::quote_bytes(v))
                    .collect();
                return Err(Error::Text(
                    format!("too many transfer encodings: [{}]", items.join(" ")).into_bytes(),
                ));
            }
            let te = raw.first().cloned().unwrap_or_default();
            if !gocompat::strings::equal_fold(&te, b"chunked") {
                return Err(bad_string("unsupported transfer encoding:", &te));
            }
            chunked = true;
        }
    }
    // fixLength.
    let mut cls = header.values(b"Content-Length").to_vec();
    if cls.len() > 1 {
        let first = trim_string(cls.first().map(Vec::as_slice).unwrap_or_default()).to_vec();
        if cls
            .iter()
            .skip(1)
            .any(|ct| trim_string(ct) != first.as_slice())
        {
            let items: Vec<String> = cls
                .iter()
                .map(|v| gocompat::strconv::quote_bytes(v))
                .collect();
            return Err(Error::Text(
                format!(
                    "http: message cannot contain multiple Content-Length headers; got [{}]",
                    items.join(" ")
                )
                .into_bytes(),
            ));
        }
        header.del(b"Content-Length");
        header.add_raw(b"Content-Length".to_vec(), first);
        cls = header.values(b"Content-Length").to_vec();
    }
    let mut n = -1i64;
    if !cls.is_empty() {
        n = parse_content_length(&cls)?;
    }
    let real_length = if method == b"HEAD" || status / 100 == 1 || status == 204 || status == 304 {
        0
    } else if chunked {
        header.del(b"Content-Length");
        -1
    } else if !cls.is_empty() {
        n
    } else {
        header.del(b"Content-Length");
        -1
    };
    let content_length = if method == b"HEAD" {
        parse_content_length(&cls)?
    } else {
        real_length
    };
    // fixTrailer.
    if chunked {
        let vv = header.values(b"Trailer").to_vec();
        if !vv.is_empty() {
            header.del(b"Trailer");
            for v in &vv {
                for key in v.split(|&c| c == b',') {
                    let key = trim_ows(key);
                    if key.is_empty() {
                        continue;
                    }
                    let key = gocompat::http::canonical_mime_header_key(key);
                    if matches!(
                        key.as_slice(),
                        b"Transfer-Encoding" | b"Trailer" | b"Content-Length"
                    ) {
                        return Err(bad_string("bad trailer key", &key));
                    }
                }
            }
        }
    }
    if real_length == -1 && !chunked && body_allowed_for_status(status) {
        close = true;
    }
    let kind = if chunked {
        if method == b"HEAD" || !body_allowed_for_status(status) {
            BodyKind::None
        } else {
            BodyKind::Chunked
        }
    } else if real_length == 0 {
        BodyKind::None
    } else if real_length > 0 {
        BodyKind::Limited(u64::try_from(real_length).unwrap_or(0))
    } else if close {
        BodyKind::ToEof
    } else {
        BodyKind::None
    };
    Ok((kind, close, content_length))
}

/// http.ReadResponse.
async fn read_response(
    c: &mut Conn,
    method: &[u8],
    deadline: Option<Instant>,
) -> Result<Head, Error> {
    let line = match tp_read_line(c, -1, deadline).await {
        Ok(l) => l,
        Err(TpErr::Rd(RdErr::Eof)) => return Err(Error::text("unexpected EOF")),
        Err(e) => return Err(e.into_err()),
    };
    let (proto, status, ok) = gocompat::strings::cut(&line, b" ");
    if !ok {
        return Err(bad_string("malformed HTTP response", &line));
    }
    let start = status
        .iter()
        .position(|&b| b != b' ')
        .unwrap_or(status.len());
    let status = status.get(start..).unwrap_or_default();
    let status_text = status.to_vec();
    let (code, _, _) = gocompat::strings::cut(status, b" ");
    if code.len() != 3 {
        return Err(bad_string("malformed HTTP status code", code));
    }
    let status = match gocompat::strconv::atoi(code) {
        Ok(n) if n >= 0 => u16::try_from(n).unwrap_or(u16::MAX),
        _ => return Err(bad_string("malformed HTTP status code", code)),
    };
    let Some((major, minor)) = parse_http_version(proto) else {
        return Err(bad_string("malformed HTTP version", proto));
    };
    let mut header = match read_mime_header(c, deadline).await {
        Ok(h) => h,
        Err(TpErr::Rd(RdErr::Eof)) => return Err(Error::text("unexpected EOF")),
        Err(e) => return Err(e.into_err()),
    };
    let (kind, close, content_length) = read_transfer(status, major, minor, &mut header, method)?;
    Ok(Head {
        status,
        status_text,
        header,
        close,
        kind,
        content_length,
    })
}

// ---- the pool

struct Idle {
    conn: Conn,
    since: Instant,
}

/// Go's http.Transport as cleanhttp.DefaultPooledTransport makes it: one
/// per vault.Client, so one per [`crate::vault::Vault`].
#[derive(Clone)]
pub struct Transport {
    idle: Arc<Mutex<Vec<Idle>>>,
    /// The service its refusals name ("Vault", "Keycloak").
    service: &'static str,
}

impl Default for Transport {
    fn default() -> Self {
        Transport::for_service("Vault")
    }
}

/// `runtime.GOMAXPROCS(0) + 1` (cleanhttp's MaxIdleConnsPerHost).
fn max_idle_per_host() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .saturating_add(1)
}

impl Transport {
    /// A transport whose refusals (https, non-ASCII hosts) name `service`.
    pub fn for_service(service: &'static str) -> Transport {
        Transport {
            idle: Arc::new(Mutex::new(Vec::new())),
            service,
        }
    }

    fn put_idle(&self, conn: Conn) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let same = idle.iter().filter(|i| i.conn.key == conn.key).count();
        if same >= max_idle_per_host() {
            return;
        }
        idle.push(Idle {
            conn,
            since: Instant::now(),
        });
    }

    /// CloseIdleConnections.
    pub fn close_idle(&self) {
        if let Ok(mut idle) = self.idle.lock() {
            idle.clear();
        }
    }

    /// The most recently used live idle connection for `key`. A
    /// connection the server closed, or one with unsolicited bytes
    /// (Go's readLoop logs and drops those), is dropped.
    fn take_idle(&self, key: &[u8]) -> Option<Conn> {
        let Ok(mut idle) = self.idle.lock() else {
            return None;
        };
        let now = Instant::now();
        idle.retain(|i| now.saturating_duration_since(i.since) < IDLE_TIMEOUT);
        while let Some(pos) = idle.iter().rposition(|i| i.conn.key == key) {
            let it = idle.remove(pos);
            let mut conn = it.conn;
            if conn.buffered() > 0 || conn.saw_eof {
                continue;
            }
            let mut probe = [0u8; 1];
            match conn.s.try_read(&mut probe) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    conn.reused = true;
                    return Some(conn);
                }
                _ => continue,
            }
        }
        None
    }

    async fn dial(
        &self,
        host: &[u8],
        port: &[u8],
        key: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Conn, Error> {
        let s = dial_tcp(
            host,
            port,
            key,
            deadline,
            DIAL_TIMEOUT,
            Duration::from_secs(30),
        )
        .await?;
        Ok(Conn::new(s, key.to_vec()))
    }
}

/// Go `net.Dialer{Timeout, KeepAlive}.DialContext("tcp", host:port)`
/// (key = the host:port text Go's errors name): the resolver's
/// addresses in order, the first error kept, TCP_NODELAY and keep-alive
/// set as Go does. An empty host is the local system (Go dials the
/// unspecified address; the error names ":<port>"). Shared by the Vault
/// transport and the LDAP client (ldap.rs, go-ldap's 60 s dialer).
pub(crate) async fn dial_tcp(
    host: &[u8],
    port: &[u8],
    key: &[u8],
    deadline: Option<Instant>,
    timeout: Duration,
    keepalive: Duration,
) -> Result<TcpStream, Error> {
    let host_s = String::from_utf8_lossy(host).into_owned();
    let port_n: u16 = std::str::from_utf8(port)
        .ok()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| {
            Error::Text(
                format!(
                    "dial tcp: address {}: invalid port",
                    String::from_utf8_lossy(key)
                )
                .into_bytes(),
            )
        })?;
    let addrs: Vec<std::net::SocketAddr> = match gocompat::net::parse_ip(&host_s) {
        Some(ip) => vec![std::net::SocketAddr::new(ip, port_n)],
        None if host_s.is_empty() => vec![std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port_n,
        )],
        None => {
            let fut = tokio::net::lookup_host((host_s.as_str(), port_n));
            let res = match deadline {
                Some(d) => tokio::time::timeout_at(d, fut)
                    .await
                    .map_err(|_| Error::Deadline)?,
                None => fut.await,
            };
            match res {
                Ok(a) => a.collect(),
                Err(_) => {
                    return Err(Error::Text(
                        format!(
                            "dial tcp: lookup {host_s} on {}: no such host",
                            resolver_text()
                        )
                        .into_bytes(),
                    ))
                }
            }
        }
    };
    // Go's error names the address it dialed (":<port>" for an empty host).
    let shown = |a: &std::net::SocketAddr| {
        if host_s.is_empty() {
            gocompat::net::tcp_addr_string(None, a.port())
        } else {
            addr_text(a)
        }
    };
    let mut first: Option<Error> = None;
    for a in &addrs {
        let fut = TcpStream::connect(*a);
        let limit = Instant::now().checked_add(timeout);
        let d = match (deadline, limit) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        let res = match d {
            Some(d) => match tokio::time::timeout_at(d, fut).await {
                Ok(r) => r,
                Err(_) => {
                    if deadline.is_some_and(|x| Instant::now() >= x) {
                        return Err(Error::Deadline);
                    }
                    first.get_or_insert(Error::Text(
                        format!("dial tcp {}: i/o timeout", shown(a)).into_bytes(),
                    ));
                    continue;
                }
            },
            None => fut.await,
        };
        match res {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let ka = socket2::TcpKeepalive::new()
                    .with_time(keepalive)
                    .with_interval(Duration::from_secs(15))
                    .with_retries(9);
                let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
                return Ok(s);
            }
            Err(e) => {
                first.get_or_insert(Error::Text(
                    format!("dial tcp {}: connect: {}", shown(a), os_text(&e)).into_bytes(),
                ));
            }
        }
    }
    Err(first.unwrap_or_else(|| {
        Error::Text(format!("dial tcp: lookup {host_s}: no such host").into_bytes())
    }))
}

/// `<first nameserver of /etc/resolv.conf>:53` for Go's lookup error
/// text (127.0.0.1:53 when there is none, as Go's default).
fn resolver_text() -> String {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let ns = conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(str::trim)
        .next()
        .unwrap_or("127.0.0.1");
    match gocompat::net::parse_ip(ns) {
        Some(ip) => gocompat::net::tcp_addr_string(Some(ip), 53),
        None => format!("{ns}:53"),
    }
}

// ---- requests

/// One request as Go's http.Request holds it after vault/api's
/// toRetryableHTTP.
pub struct Request {
    /// "GET", "PUT", "DELETE".
    pub method: &'static str,
    /// req.URL.
    pub url: Url,
    /// req.Host (the Host header).
    pub host: Vec<u8>,
    /// Header fields (canonical keys), written sorted. Never a secret:
    /// [`request_bytes`] refuses [`SECRET_HEADER_KEYS`] here.
    pub header: Header,
    /// The secret header fields (a Vault token, Basic / Bearer
    /// credentials), zeroed on drop; written in Go's sorted position among
    /// `header`'s keys (a key here replaces the same key there).
    pub secret_header: Vec<SecretHeader>,
    /// The body (None = no body).
    pub body: Option<Zeroizing<Vec<u8>>>,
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

/// A response: status, header, its unread body.
pub struct Response {
    pub status: u16,
    /// Go's `resp.Status` ("200 OK", or as the server wrote it).
    pub status_text: Vec<u8>,
    pub header: Header,
    pub body: Body,
}

/// The response body: read whole with [`Body::read_all`], or dropped
/// unread (its connection is then closed, never reused).
pub struct Body {
    kind: BodyKind,
    conn: Option<Conn>,
    gzip: bool,
    alive: bool,
    transport: Transport,
}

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

/// Request.write's bytes (the head, then the body).
fn request_bytes(req: &Request, service: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut host = if req.host.is_empty() {
        req.url.host.clone()
    } else {
        req.host.clone()
    };
    if !host.is_ascii() {
        return Err(Error::Text(
            format!("enroll: non-ASCII {service} host names are not supported").into_bytes(),
        ));
    }
    if !host.iter().all(|&c| valid_host_byte(c)) {
        host.clear();
    }
    let host = remove_zone(&host);
    let ruri = req.url.request_uri();
    if ruri.iter().any(|&c| c < 0x20 || c == 0x7f) {
        return Err(Error::text(
            "net/http: can't write control character in Request.URL",
        ));
    }
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(1024));
    let mut put = |b: &[u8]| push_secret(&mut out, b);
    put(req.method.as_bytes());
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
    if let Some(b) = &req.body {
        put(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    } else if matches!(req.method, "POST" | "PUT" | "PATCH") {
        put(b"Content-Length: 0\r\n");
    }
    // Header.writeSubset: sorted keys, newlines to spaces, trimmed. The
    // secret fields merge in at their keys' places.
    let mut fields: Vec<(&[u8], Vec<&[u8]>)> = Vec::new();
    for (k, vals) in req.header.iter() {
        if SECRET_HEADER_KEYS.contains(&k.as_slice()) {
            return Err(Error::text(
                "enroll: a secret header field outside the request's secret slots",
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
    put(b"Accept-Encoding: gzip\r\n\r\n");
    if let Some(b) = &req.body {
        put(b);
    }
    Ok(out)
}

/// A transport error before or while the request was sent: the error,
/// and whether the reused-connection retry applies.
struct RtFail {
    err: Error,
    retry: bool,
}

impl Transport {
    /// Transport.roundTrip for an http:// request.
    pub async fn round_trip(
        &self,
        req: &Request,
        deadline: Option<Instant>,
    ) -> Result<Response, Error> {
        let scheme = req.url.scheme.as_slice();
        if scheme != b"http" && scheme != b"https" {
            return Err(bad_string("unsupported protocol scheme", scheme));
        }
        if req.url.host.is_empty() {
            return Err(Error::text("http: no Host in request URL"));
        }
        // net/http: invalid header field name / value.
        for (k, vals) in req.header.iter() {
            if k.is_empty() || !k.iter().all(|&c| gocompat::http::is_token(&[c])) {
                return Err(Error::Text(
                    format!(
                        "net/http: invalid header field name {}",
                        gocompat::strconv::quote_bytes(k)
                    )
                    .into_bytes(),
                ));
            }
            for v in vals {
                if v.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f) {
                    return Err(Error::Text(
                        format!(
                            "net/http: invalid header field value for {}",
                            gocompat::strconv::quote_bytes(k)
                        )
                        .into_bytes(),
                    ));
                }
            }
        }
        if scheme == b"https" {
            return Err(Error::Text(
                format!("enroll: https {} addresses are not supported", self.service).into_bytes(),
            ));
        }
        let host = req.url.hostname().to_vec();
        if !host.is_ascii() {
            return Err(Error::Text(
                format!(
                    "enroll: non-ASCII {} host names are not supported",
                    self.service
                )
                .into_bytes(),
            ));
        }
        let port = match req.url.port() {
            b"" => b"80".to_vec(),
            p => p.to_vec(),
        };
        let key = {
            let mut k = scheme.to_vec();
            k.push(b'|');
            if host.contains(&b':') {
                k.push(b'[');
                k.extend_from_slice(&host);
                k.push(b']');
            } else {
                k.extend_from_slice(&host);
            }
            k.push(b':');
            k.extend_from_slice(&port);
            k
        };
        let bytes = request_bytes(req, self.service)?;
        loop {
            let conn = match self.take_idle(&key) {
                Some(c) => c,
                None => self.dial(&host, &port, &key, deadline).await?,
            };
            match self.exchange(conn, req, &bytes, deadline).await {
                Ok(r) => return Ok(r),
                Err(f) if f.retry => continue,
                Err(f) => return Err(f.err),
            }
        }
    }

    /// Writes the request and reads the response head (persistConn.roundTrip + readLoop).
    async fn exchange(
        &self,
        mut c: Conn,
        req: &Request,
        bytes: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Response, RtFail> {
        let reused = c.reused;
        let fail = |err: Error, retry: bool| RtFail { err, retry };
        // The write (writeLoop).
        let mut written = 0usize;
        while written < bytes.len() {
            let chunk = bytes.get(written..).unwrap_or_default();
            let fut = c.s.write(chunk);
            let res = match deadline {
                Some(d) => match tokio::time::timeout_at(d, fut).await {
                    Ok(r) => r,
                    Err(_) => return Err(fail(Error::Deadline, false)),
                },
                None => fut.await,
            };
            match res {
                Ok(0) => break,
                Ok(n) => written = written.saturating_add(n),
                Err(e) => {
                    // nothingWrittenError retries on a reused connection
                    // (retryablehttp always sets GetBody).
                    if written == 0 && reused {
                        return Err(fail(Error::text("write"), true));
                    }
                    let t = format!(
                        "net/http: HTTP/1.x transport connection broken: write tcp {}->{}: write: {}",
                        c.local,
                        c.peer,
                        os_text(&e)
                    );
                    return Err(fail(Error::Text(t.into_bytes()), false));
                }
            }
        }
        // readLoop: Peek(1), then readResponse with the header limit.
        c.limit = MAX_RESPONSE_HEADER;
        let (first, perr) = c.peek(1, deadline).await;
        if first.is_empty() {
            let e = perr.unwrap_or(RdErr::Eof);
            if matches!(e, RdErr::Deadline) {
                return Err(fail(Error::Deadline, false));
            }
            // transportReadFromServerError: replayable requests retry on
            // a reused connection; the error is returned unwrapped.
            let replayable = matches!(req.method, "GET" | "HEAD" | "OPTIONS" | "TRACE");
            if reused && replayable {
                return Err(fail(e.into_err(), true));
            }
            return Err(fail(e.into_err(), false));
        }
        let head = loop {
            match read_response(&mut c, req.method.as_bytes(), deadline).await {
                Ok(h) if (100..=199).contains(&h.status) && h.status != 101 => continue,
                Ok(h) => break h,
                Err(Error::Deadline) => return Err(fail(Error::Deadline, false)),
                Err(e) => {
                    let e = if c.limit <= 0 {
                        Error::Text(
                            format!(
                                "net/http: server response headers exceeded {MAX_RESPONSE_HEADER} bytes; aborted"
                            )
                            .into_bytes(),
                        )
                    } else {
                        e
                    };
                    let Error::Text(t) = e else {
                        return Err(fail(Error::Deadline, false));
                    };
                    let mut msg = b"net/http: HTTP/1.x transport connection broken: ".to_vec();
                    msg.extend_from_slice(&t);
                    return Err(fail(Error::Text(msg), false));
                }
            }
        };
        c.limit = i64::MAX;
        let alive = !(head.close || head.status <= 199);
        let has_body = req.method != "HEAD" && head.content_length != 0;
        let mut header = head.header;
        if !has_body {
            // Pooled before the response is handed over.
            if alive && !c.saw_eof {
                self.put_idle(c);
            }
            return Ok(Response {
                status: head.status,
                status_text: head.status_text.clone(),
                header,
                body: Body {
                    kind: BodyKind::None,
                    conn: None,
                    gzip: false,
                    alive: false,
                    transport: self.clone(),
                },
            });
        }
        let gzip = gocompat::strings::equal_fold(header.get(b"Content-Encoding"), b"gzip");
        if gzip {
            header.del(b"Content-Encoding");
            header.del(b"Content-Length");
        }
        Ok(Response {
            status: head.status,
            status_text: head.status_text,
            header,
            body: Body {
                kind: head.kind,
                conn: Some(c),
                gzip,
                alive,
                transport: self.clone(),
            },
        })
    }
}

impl Body {
    /// Reads the whole body (io.Copy / bytes.Buffer.ReadFrom): the bytes,
    /// or the first error. A clean end puts the connection back.
    pub async fn read_all(
        mut self,
        deadline: Option<Instant>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let Some(mut c) = self.conn.take() else {
            return Ok(out);
        };
        let res = read_raw(&mut c, self.kind, &mut out, deadline).await;
        let reusable = res.is_ok() && self.alive && !c.saw_eof;
        if !self.gzip {
            if reusable {
                self.transport.put_idle(c);
            }
            return res.map(|()| out);
        }
        let tail = res.err();
        if matches!(tail, Some(Error::Deadline)) {
            return Err(Error::Deadline);
        }
        // The gzip reader sits between the caller and bodyEOFSignal: a
        // gunzip error stops the read before the body's EOF, so Go's Close
        // drops the connection. Pooled only after a clean gunzip.
        let plain = gunzip(&out, tail)?;
        if reusable {
            self.transport.put_idle(c);
        }
        Ok(plain)
    }
}

async fn read_raw(
    c: &mut Conn,
    kind: BodyKind,
    out: &mut Zeroizing<Vec<u8>>,
    deadline: Option<Instant>,
) -> Result<(), Error> {
    match kind {
        BodyKind::None => Ok(()),
        BodyKind::Limited(n) => {
            let mut left = n;
            while left > 0 {
                let max = usize::try_from(left).unwrap_or(usize::MAX);
                match c.read_into(max, out, deadline).await {
                    Ok(k) => left = left.saturating_sub(u64::try_from(k).unwrap_or(u64::MAX)),
                    Err(e) => return Err(no_eof(e)),
                }
            }
            Ok(())
        }
        BodyKind::ToEof => loop {
            match c.read_into(usize::MAX, out, deadline).await {
                Ok(_) => {}
                Err(RdErr::Eof) => return Ok(()),
                Err(e) => return Err(e.into_err()),
            }
        },
        BodyKind::Chunked => {
            read_chunked(c, out, deadline).await?;
            read_trailer(c, deadline).await
        }
    }
}

/// internal.chunkedReader over the whole body (io.EOF = Ok).
async fn read_chunked(
    c: &mut Conn,
    out: &mut Zeroizing<Vec<u8>>,
    deadline: Option<Instant>,
) -> Result<(), Error> {
    let mut n: u64 = 0;
    let mut check_end = false;
    let mut excess: i64 = 0;
    loop {
        if check_end {
            let mut two: Vec<u8> = Vec::new();
            while two.len() < 2 {
                match c.read_byte(deadline).await {
                    Ok(b) => two.push(b),
                    Err(e) => return Err(no_eof(e)),
                }
            }
            if two != b"\r\n" {
                return Err(Error::text("malformed chunked encoding"));
            }
            check_end = false;
        }
        if n == 0 {
            // beginChunk.
            let (line, err) = c.read_slice(b'\n', deadline).await;
            if let Some(e) = err {
                return Err(match e {
                    RdErr::Eof => Error::text("unexpected EOF"),
                    RdErr::BufferFull => Error::text("header line too long"),
                    e => e.into_err(),
                });
            }
            let Some(cr) = line.iter().position(|&b| b == b'\r') else {
                return Err(Error::text("chunked line ends with bare LF"));
            };
            if cr != line.len().saturating_sub(2) {
                return Err(Error::text("invalid CR in chunked line"));
            }
            let p = line.get(..cr).unwrap_or_default();
            if p.len() >= BUF_SIZE {
                return Err(Error::text("header line too long"));
            }
            excess =
                excess.wrapping_add(i64::try_from(p.len()).unwrap_or(i64::MAX).wrapping_add(2));
            let mut p = p;
            while let Some((&last, rest)) = p.split_last() {
                if last == b' ' || last == b'\t' {
                    p = rest;
                } else {
                    break;
                }
            }
            let (p, _, _) = gocompat::strings::cut(p, b";");
            if p.is_empty() {
                return Err(Error::text("empty hex number for chunk length"));
            }
            let mut v: u64 = 0;
            for (i, &b) in p.iter().enumerate() {
                let d = match b {
                    b'0'..=b'9' => b.wrapping_sub(b'0'),
                    b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
                    b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
                    _ => return Err(Error::text("invalid byte in chunk length")),
                };
                if i == 16 {
                    return Err(Error::text("http chunk length too large"));
                }
                v = (v << 4) | u64::from(d);
            }
            n = v;
            let n64 = i64::from_ne_bytes(n.to_ne_bytes());
            excess = excess.wrapping_sub(16i64.wrapping_add(n64.wrapping_mul(2)));
            excess = excess.max(0);
            let too_much = excess > 16 * 1024;
            if n == 0 {
                return Ok(());
            }
            if too_much {
                return Err(Error::text("chunked encoding contains too much non-data"));
            }
            continue;
        }
        let max = usize::try_from(n).unwrap_or(usize::MAX);
        match c.read_into(max, out, deadline).await {
            Ok(k) => {
                n = n.saturating_sub(u64::try_from(k).unwrap_or(u64::MAX));
                if n == 0 {
                    check_end = true;
                }
            }
            Err(e) => return Err(no_eof(e)),
        }
    }
}

/// body.readTrailer.
async fn read_trailer(c: &mut Conn, deadline: Option<Instant>) -> Result<(), Error> {
    const TRAILER_EOF: &str = "http: unexpected EOF reading trailer";
    let (buf, err) = c.peek(2, deadline).await;
    if buf == b"\r\n" {
        c.discard(2);
        return Ok(());
    }
    if buf.len() < 2 {
        if matches!(err, Some(RdErr::Deadline)) {
            return Err(Error::Deadline);
        }
        return Err(Error::text(TRAILER_EOF));
    }
    if let Some(e) = err {
        return Err(e.into_err());
    }
    // seeUpcomingDoubleCRLF.
    let mut found = false;
    let mut size = 4usize;
    loop {
        let (b, e) = c.peek(size, deadline).await;
        if b.ends_with(b"\r\n\r\n") {
            found = true;
            break;
        }
        if e.is_some() {
            break;
        }
        size = size.saturating_add(1);
    }
    if !found {
        return Err(Error::text(
            "http: suspiciously long trailer after chunked body",
        ));
    }
    match read_mime_header(c, deadline).await {
        Ok(_) => Ok(()),
        Err(TpErr::Rd(RdErr::Eof)) => Err(Error::text(TRAILER_EOF)),
        Err(e) => Err(e.into_err()),
    }
}

// ---- gzip (compress/gzip.Reader, multistream, over the whole body)

/// Decompresses `data` as Go's gzip.Reader reads a body that ends with
/// `tail` (None = a clean io.EOF).
fn gunzip(data: &[u8], tail: Option<Error>) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    gunzip_into(data, tail, &mut out)?;
    Ok(out)
}

/// [`gunzip`] for a reader that keeps what was decompressed before an
/// error (`io.ReadAll` over Go's gzip.Reader: the bytes, then the error).
/// The partial output after a corrupt stream is best-effort (flate's
/// chunking), never vector-pinned.
pub(crate) fn gunzip_into(
    data: &[u8],
    tail: Option<Error>,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), Error> {
    let mut pos = 0usize;
    // Running out of input: the body's own error, else EOF.
    let short = |tail: &Option<Error>, partial: bool| -> Error {
        match tail {
            Some(e) => e.clone(),
            None if partial => Error::text("unexpected EOF"),
            None => Error::text("EOF"),
        }
    };
    loop {
        // readHeader.
        let rest = data.get(pos..).unwrap_or_default();
        if rest.is_empty() {
            return match tail {
                // The first header's io.EOF ends the body too.
                None => Ok(()),
                Some(e) => Err(e),
            };
        }
        let Some(hdr) = rest.get(..10) else {
            return Err(short(&tail, true));
        };
        if hdr.first() != Some(&0x1f) || hdr.get(1) != Some(&0x8b) || hdr.get(2) != Some(&8) {
            return Err(Error::text("gzip: invalid header"));
        }
        let flg = hdr.get(3).copied().unwrap_or(0);
        let mut digest = flate2::Crc::new();
        digest.update(hdr);
        pos = pos.saturating_add(10);
        if flg & 4 != 0 {
            let Some(x) = data.get(pos..pos.saturating_add(2)) else {
                return Err(short(&tail, true));
            };
            digest.update(x);
            let xlen = usize::from(u16::from_le_bytes([
                x.first().copied().unwrap_or(0),
                x.get(1).copied().unwrap_or(0),
            ]));
            pos = pos.saturating_add(2);
            let Some(extra) = data.get(pos..pos.saturating_add(xlen)) else {
                return Err(short(&tail, true));
            };
            digest.update(extra);
            pos = pos.saturating_add(xlen);
        }
        for flag in [8u8, 16u8] {
            if flg & flag != 0 {
                // readString: at most 512 bytes with the NUL.
                let mut i = 0usize;
                loop {
                    if i >= 512 {
                        return Err(Error::text("gzip: invalid header"));
                    }
                    let Some(&b) = data.get(pos.saturating_add(i)) else {
                        return Err(short(&tail, true));
                    };
                    i = i.saturating_add(1);
                    if b == 0 {
                        break;
                    }
                }
                if let Some(s) = data.get(pos..pos.saturating_add(i)) {
                    digest.update(s);
                }
                pos = pos.saturating_add(i);
            }
        }
        if flg & 2 != 0 {
            let Some(x) = data.get(pos..pos.saturating_add(2)) else {
                return Err(short(&tail, true));
            };
            let want = u16::from_le_bytes([
                x.first().copied().unwrap_or(0),
                x.get(1).copied().unwrap_or(0),
            ]);
            let have = digest.sum().to_le_bytes();
            if want
                != u16::from_le_bytes([
                    have.first().copied().unwrap_or(0),
                    have.get(1).copied().unwrap_or(0),
                ])
            {
                return Err(Error::text("gzip: invalid header"));
            }
            pos = pos.saturating_add(2);
        }
        // The deflate stream.
        let mut z = flate2::Decompress::new(false);
        let mut crc = flate2::Crc::new();
        let mut size: u32 = 0;
        let start_in = pos;
        let mut chunk = Zeroizing::new(vec![0u8; 32 * 1024]);
        loop {
            let input = data.get(pos..).unwrap_or_default();
            let before_in = z.total_in();
            let before_out = z.total_out();
            let st = z.decompress(input, &mut chunk, flate2::FlushDecompress::None);
            let used = usize::try_from(z.total_in().saturating_sub(before_in)).unwrap_or(0);
            let made = usize::try_from(z.total_out().saturating_sub(before_out)).unwrap_or(0);
            pos = pos.saturating_add(used);
            let produced = chunk.get(..made).unwrap_or_default();
            crc.update(produced);
            size = size.wrapping_add(u32::try_from(made).unwrap_or(u32::MAX));
            push_secret(out, produced);
            match st {
                Ok(flate2::Status::StreamEnd) => break,
                Ok(_) => {
                    if used == 0 && made == 0 {
                        // Needs more input than the body holds.
                        return Err(short(&tail, true));
                    }
                }
                Err(_) => {
                    return Err(Error::Text(
                        format!(
                            "flate: corrupt input before offset {}",
                            pos.saturating_sub(start_in)
                        )
                        .into_bytes(),
                    ))
                }
            }
        }
        // The trailer: CRC-32 and size.
        let Some(t) = data.get(pos..pos.saturating_add(8)) else {
            return Err(short(&tail, true));
        };
        let le = |i: usize| {
            u32::from_le_bytes([
                t.get(i).copied().unwrap_or(0),
                t.get(i.saturating_add(1)).copied().unwrap_or(0),
                t.get(i.saturating_add(2)).copied().unwrap_or(0),
                t.get(i.saturating_add(3)).copied().unwrap_or(0),
            ])
        };
        if le(0) != crc.sum() || le(4) != size {
            return Err(Error::text("gzip: invalid checksum"));
        }
        pos = pos.saturating_add(8);
    }
}

// ---- Client.do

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
            match gocompat::strings::index(&s, &from) {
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

/// http.Client.Do with CheckRedirect = ErrUseLastResponse: the request
/// (Basic auth from the URL's userinfo), and for a redirect status with a
/// Location the Location's parse (its error ends the call); the response
/// is returned as it came.
pub async fn client_do(
    t: &Transport,
    mut req: Request,
    deadline: Option<Instant>,
) -> Result<Response, Error> {
    if let Some(u) = &req.url.user {
        let has_auth = !req.header.get(b"Authorization").is_empty()
            || req
                .secret_header
                .iter()
                .any(|h| h.key == b"Authorization" && !h.value.is_empty());
        if !has_auth {
            let mut cred: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            push_secret(&mut cred, &u.username);
            push_secret(&mut cred, b":");
            push_secret(&mut cred, &u.password);
            let encoded = Zeroizing::new(gocompat::base64::std_encode(&cred));
            let mut v: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            push_secret(&mut v, b"Basic ");
            push_secret(&mut v, encoded.as_bytes());
            req.secret_header.retain(|h| h.key != b"Authorization");
            req.secret_header.push(SecretHeader {
                key: b"Authorization",
                value: v,
            });
        }
    }
    let resp = match t.round_trip(&req, deadline).await {
        Ok(r) => r,
        Err(Error::Deadline) => return Err(Error::Deadline),
        Err(Error::Text(e)) => return Err(Error::Text(url_error(req.method, &req.url, &e))),
    };
    if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        let loc = resp.header.get(b"Location").to_vec();
        if !loc.is_empty() {
            if let Err(e) = req.url.parse_ref(&loc) {
                let msg = format!(
                    "failed to parse Location header {}: {e}",
                    gocompat::strconv::quote_bytes(&loc)
                );
                return Err(Error::Text(url_error(req.method, &req.url, msg.as_bytes())));
            }
        }
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(header: Header, secret_header: Vec<SecretHeader>) -> Request {
        let url = gocompat::url::parse(b"http://vault:8200/v1/a").unwrap_or_default();
        Request {
            method: "GET",
            host: url.host.clone(),
            url,
            header,
            secret_header,
            body: None,
        }
    }

    /// textproto's `trim` (header lines) strips SP and HT only; TrimString
    /// (Content-Length, the request writer) strips SP, HT, LF and CR.
    /// No response brings TrimString a CR or LF (validHeaderValueByte
    /// refuses both first), so its CR / LF half is pinned here.
    #[test]
    fn trims_are_gos() {
        let cases: [(&[u8], &[u8], &[u8]); 9] = [
            (b"", b"", b""),
            (b" \t ", b"", b""),
            (b" \tx: y\t ", b"x: y", b"x: y"),
            (b"\rX: y", b"\rX: y", b"X: y"),
            (b"84\r", b"84\r", b"84"),
            (b"\r\n 84 \t\n\r", b"\r\n 84 \t\n\r", b"84"),
            (b" \r84\r ", b"\r84\r", b"84"),
            (b"8\r4", b"8\r4", b"8\r4"),
            (b"\x0b84\x0c", b"\x0b84\x0c", b"\x0b84\x0c"),
        ];
        for (input, trim, trim_str) in cases {
            assert_eq!(tp_trim(input), trim, "trim {input:?}");
            assert_eq!(trim_string(input), trim_str, "TrimString {input:?}");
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
            let Err(Error::Text(t)) = request_bytes(&req(h, vec![]), "Vault") else {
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
        let b = request_bytes(&r, "Vault").unwrap_or_default();
        let want = b"GET /v1/a HTTP/1.1\r\nHost: vault:8200\r\nUser-Agent: Go-http-client/1.1\r\nAccept: */*\r\nAuthorization: Basic eDp5\r\nX-Vault-Request: true\r\nX-Vault-Token: tok\r\nAccept-Encoding: gzip\r\n\r\n";
        assert_eq!(String::from_utf8_lossy(&b), String::from_utf8_lossy(want));
    }
}
