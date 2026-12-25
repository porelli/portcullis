//! The response: `ReadResponse` (response.go) over textproto's
//! `readMIMEHeader`, `readTransfer` (transfer.go), and the body —
//! Content-Length, chunked (internal/chunked.go) with its trailer, or to
//! EOF — read whole or chunk by chunk, gunzipped when the transport asked
//! for gzip.

use tokio::time::Instant;
use zeroize::Zeroizing;

use super::request::trim_string;
use super::transport::{bad_string, no_eof, Client, Conn, RdErr, BUF_SIZE};
use super::{push_secret, ClientError};
use crate::http::Header;

// ---- textproto

enum TpErr {
    Rd(RdErr),
    Protocol(String),
    TooLarge,
}

impl TpErr {
    fn into_err(self) -> ClientError {
        match self {
            TpErr::Rd(e) => e.into_err(),
            TpErr::Protocol(t) => ClientError::Text(t.into_bytes()),
            TpErr::TooLarge => ClientError::text_of("message too large"),
        }
    }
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
            crate::strconv::quote_bytes(&line)
        )));
    }
    let mut buf = trim_string(&line).to_vec();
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
        buf.extend_from_slice(trim_string(&l));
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
            crate::strconv::quote_bytes(&line)
        )));
    }
    loop {
        let kv = tp_read_continued(c, deadline).await?;
        if kv.is_empty() {
            return Ok(m);
        }
        let malformed = || {
            TpErr::Protocol(format!(
                "malformed MIME header line: {}",
                crate::strconv::quote_bytes(&kv)
            ))
        };
        let (k, v, ok) = crate::strings::cut(&kv, b":");
        if !ok {
            return Err(malformed());
        }
        let (key, ok) = crate::http::canonical_mime_header_key_checked(k);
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
pub(super) enum BodyKind {
    None,
    Chunked,
    Limited(u64),
    ToEof,
}

pub(super) struct Head {
    pub(super) status: u16,
    /// resp.Status: the status line after the protocol, left-trimmed.
    pub(super) status_text: Vec<u8>,
    pub(super) header: Header,
    pub(super) close: bool,
    pub(super) kind: BodyKind,
    pub(super) content_length: i64,
}

/// httpguts.HeaderValuesContainsToken.
fn values_contain_token(vals: &[Vec<u8>], token: &[u8]) -> bool {
    vals.iter().any(|v| {
        v.split(|&c| c == b',').any(|t| {
            let t = trim_ows(t);
            crate::strings::equal_fold(t, token)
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

fn parse_content_length(vals: &[Vec<u8>]) -> Result<i64, ClientError> {
    let Some(first) = vals.first() else {
        return Ok(-1);
    };
    let cl = trim_string(first);
    if cl.is_empty() {
        return Err(bad_string("invalid empty Content-Length", cl));
    }
    match crate::strconv::parse_uint(cl, 10, 63) {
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
) -> Result<(BodyKind, bool, i64), ClientError> {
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
                let items: Vec<String> =
                    raw.iter().map(|v| crate::strconv::quote_bytes(v)).collect();
                return Err(ClientError::Text(
                    format!("too many transfer encodings: [{}]", items.join(" ")).into_bytes(),
                ));
            }
            let te = raw.first().cloned().unwrap_or_default();
            if !crate::strings::equal_fold(&te, b"chunked") {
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
            let items: Vec<String> = cls.iter().map(|v| crate::strconv::quote_bytes(v)).collect();
            return Err(ClientError::Text(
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
                    let key = crate::http::canonical_mime_header_key(key);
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
pub(super) async fn read_response(
    c: &mut Conn,
    method: &[u8],
    deadline: Option<Instant>,
) -> Result<Head, ClientError> {
    let line = match tp_read_line(c, -1, deadline).await {
        Ok(l) => l,
        Err(TpErr::Rd(RdErr::Eof)) => return Err(ClientError::text_of("unexpected EOF")),
        Err(e) => return Err(e.into_err()),
    };
    let (proto, status, ok) = crate::strings::cut(&line, b" ");
    if !ok {
        return Err(bad_string("malformed HTTP response", &line));
    }
    let start = status
        .iter()
        .position(|&b| b != b' ')
        .unwrap_or(status.len());
    let status = status.get(start..).unwrap_or_default();
    let status_text = status.to_vec();
    let (code, _, _) = crate::strings::cut(status, b" ");
    if code.len() != 3 {
        return Err(bad_string("malformed HTTP status code", code));
    }
    let status = match crate::strconv::atoi(code) {
        Ok(n) if n >= 0 => u16::try_from(n).unwrap_or(u16::MAX),
        _ => return Err(bad_string("malformed HTTP status code", code)),
    };
    let Some((major, minor)) = parse_http_version(proto) else {
        return Err(bad_string("malformed HTTP version", proto));
    };
    let mut header = match read_mime_header(c, deadline).await {
        Ok(h) => h,
        Err(TpErr::Rd(RdErr::Eof)) => return Err(ClientError::text_of("unexpected EOF")),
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

// ---- the response and its body

/// A response: status, header, its unread body.
pub struct Response {
    pub status: u16,
    /// Go's `resp.Status` ("200 OK", or as the server wrote it).
    pub status_text: Vec<u8>,
    /// Go's `resp.ContentLength` (-1 = unknown: chunked, to EOF, gunzipped).
    pub content_length: i64,
    pub header: Header,
    pub body: BodyStream,
}

/// internal.chunkedReader's state.
#[derive(Default)]
struct Chunked {
    n: u64,
    check_end: bool,
    excess: i64,
}

impl Chunked {
    /// One step: at most one chunk's bytes appended to `out` (Ok(true)),
    /// or Ok(false) at the last chunk (its trailer still unread).
    async fn step(
        &mut self,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        deadline: Option<Instant>,
    ) -> Result<bool, ClientError> {
        loop {
            if self.check_end {
                let mut two: Vec<u8> = Vec::new();
                while two.len() < 2 {
                    match c.read_byte(deadline).await {
                        Ok(b) => two.push(b),
                        Err(e) => return Err(no_eof(e)),
                    }
                }
                if two != b"\r\n" {
                    return Err(ClientError::text_of("malformed chunked encoding"));
                }
                self.check_end = false;
            }
            if self.n == 0 {
                // beginChunk.
                let (line, err) = c.read_slice(b'\n', deadline).await;
                if let Some(e) = err {
                    return Err(match e {
                        RdErr::Eof => ClientError::text_of("unexpected EOF"),
                        RdErr::BufferFull => ClientError::text_of("header line too long"),
                        e => e.into_err(),
                    });
                }
                let Some(cr) = line.iter().position(|&b| b == b'\r') else {
                    return Err(ClientError::text_of("chunked line ends with bare LF"));
                };
                if cr != line.len().saturating_sub(2) {
                    return Err(ClientError::text_of("invalid CR in chunked line"));
                }
                let p = line.get(..cr).unwrap_or_default();
                if p.len() >= BUF_SIZE {
                    return Err(ClientError::text_of("header line too long"));
                }
                self.excess = self
                    .excess
                    .wrapping_add(i64::try_from(p.len()).unwrap_or(i64::MAX).wrapping_add(2));
                let mut p = p;
                while let Some((&last, rest)) = p.split_last() {
                    if last == b' ' || last == b'\t' {
                        p = rest;
                    } else {
                        break;
                    }
                }
                let (p, _, _) = crate::strings::cut(p, b";");
                if p.is_empty() {
                    return Err(ClientError::text_of("empty hex number for chunk length"));
                }
                let mut v: u64 = 0;
                for (i, &b) in p.iter().enumerate() {
                    let d = match b {
                        b'0'..=b'9' => b.wrapping_sub(b'0'),
                        b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
                        b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
                        _ => return Err(ClientError::text_of("invalid byte in chunk length")),
                    };
                    if i == 16 {
                        return Err(ClientError::text_of("http chunk length too large"));
                    }
                    v = (v << 4) | u64::from(d);
                }
                self.n = v;
                let n64 = i64::from_ne_bytes(self.n.to_ne_bytes());
                self.excess = self
                    .excess
                    .wrapping_sub(16i64.wrapping_add(n64.wrapping_mul(2)));
                self.excess = self.excess.max(0);
                let too_much = self.excess > 16 * 1024;
                if self.n == 0 {
                    return Ok(false);
                }
                if too_much {
                    return Err(ClientError::text_of(
                        "chunked encoding contains too much non-data",
                    ));
                }
                continue;
            }
            let max = usize::try_from(self.n).unwrap_or(usize::MAX);
            return match c.read_into(max, out, deadline).await {
                Ok(k) => {
                    self.n = self.n.saturating_sub(u64::try_from(k).unwrap_or(u64::MAX));
                    if self.n == 0 {
                        self.check_end = true;
                    }
                    Ok(true)
                }
                Err(e) => Err(no_eof(e)),
            };
        }
    }
}

/// The response body: read whole with [`BodyStream::read_all`], chunk by
/// chunk with [`BodyStream::next_chunk`], or dropped unread (its
/// connection is then closed, never reused). A body read to its clean end
/// puts the connection back into the pool.
pub struct BodyStream {
    kind: BodyKind,
    conn: Option<Conn>,
    gzip: bool,
    alive: bool,
    client: Client,
    /// Limited: the bytes left.
    left: u64,
    chunked: Chunked,
    done: bool,
    failed: Option<ClientError>,
}

impl BodyStream {
    pub(super) fn new(
        kind: BodyKind,
        conn: Option<Conn>,
        gzip: bool,
        alive: bool,
        client: Client,
    ) -> BodyStream {
        let left = match kind {
            BodyKind::Limited(n) => n,
            _ => 0,
        };
        BodyStream {
            kind,
            conn,
            gzip,
            alive,
            client,
            left,
            chunked: Chunked::default(),
            done: false,
            failed: None,
        }
    }

    /// One read of the raw (still compressed) body into `out`: Ok(true)
    /// with bytes appended, Ok(false) at its clean end (the trailer read).
    async fn raw_step(
        kind: BodyKind,
        left: &mut u64,
        chunked: &mut Chunked,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        deadline: Option<Instant>,
    ) -> Result<bool, ClientError> {
        match kind {
            BodyKind::None => Ok(false),
            BodyKind::Limited(_) => {
                if *left == 0 {
                    return Ok(false);
                }
                let max = usize::try_from(*left).unwrap_or(usize::MAX);
                match c.read_into(max, out, deadline).await {
                    Ok(k) => {
                        *left = left.saturating_sub(u64::try_from(k).unwrap_or(u64::MAX));
                        Ok(true)
                    }
                    Err(e) => Err(no_eof(e)),
                }
            }
            BodyKind::ToEof => match c.read_into(usize::MAX, out, deadline).await {
                Ok(_) => Ok(true),
                Err(RdErr::Eof) => Ok(false),
                Err(e) => Err(e.into_err()),
            },
            BodyKind::Chunked => {
                if chunked.step(c, out, deadline).await? {
                    return Ok(true);
                }
                read_trailer(c, deadline).await?;
                Ok(false)
            }
        }
    }

    /// The whole raw body into `out`.
    async fn raw_all(
        &mut self,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        deadline: Option<Instant>,
    ) -> Result<(), ClientError> {
        while Self::raw_step(
            self.kind,
            &mut self.left,
            &mut self.chunked,
            c,
            out,
            deadline,
        )
        .await?
        {}
        Ok(())
    }

    /// Reads the whole body (io.Copy / bytes.Buffer.ReadFrom): the bytes,
    /// or the first error. A clean end puts the connection back.
    pub async fn read_all(
        mut self,
        deadline: Option<Instant>,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        let Some(mut c) = self.conn.take() else {
            return Ok(out);
        };
        let res = self.raw_all(&mut c, &mut out, deadline).await;
        let reusable = res.is_ok() && self.alive && !c.saw_eof;
        if !self.gzip {
            if reusable {
                self.client.put_idle(c);
            }
            return res.map(|()| out);
        }
        let tail = res.err();
        if matches!(tail, Some(ClientError::Deadline)) {
            return Err(ClientError::Deadline);
        }
        // The gzip reader sits between the caller and bodyEOFSignal: a
        // gunzip error stops the read before the body's EOF, so Go's Close
        // drops the connection. Pooled only after a clean gunzip.
        let plain = gunzip(&out, tail)?;
        if reusable {
            self.client.put_idle(c);
        }
        Ok(plain)
    }

    /// The next bytes of the body as they arrive (one read of the
    /// connection, at most one chunk of a chunked body), `None` at its
    /// clean end; an error is returned again on every later call, as Go's
    /// body does. A Content-Length body is pooled with its last bytes; a
    /// chunked or to-EOF body at the `None`. A gzip body (compression on)
    /// comes whole, decompressed, in one chunk.
    pub async fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.done {
            return Ok(None);
        }
        let Some(mut c) = self.conn.take() else {
            self.done = true;
            return Ok(None);
        };
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if self.gzip {
            let res = self.raw_all(&mut c, &mut out, deadline).await;
            let reusable = res.is_ok() && self.alive && !c.saw_eof;
            let tail = res.err();
            let plain = match tail {
                Some(ClientError::Deadline) => Err(ClientError::Deadline),
                tail => gunzip(&out, tail),
            };
            return match plain {
                Ok(p) => {
                    if reusable {
                        self.client.put_idle(c);
                    }
                    self.done = true;
                    Ok(if p.is_empty() { None } else { Some(p) })
                }
                Err(e) => {
                    self.failed = Some(e.clone());
                    Err(e)
                }
            };
        }
        match Self::raw_step(
            self.kind,
            &mut self.left,
            &mut self.chunked,
            &mut c,
            &mut out,
            deadline,
        )
        .await
        {
            Ok(true) => {
                let last = matches!(self.kind, BodyKind::Limited(_)) && self.left == 0;
                if last {
                    // body.Read returns io.EOF with the last bytes.
                    self.finish(c);
                } else {
                    self.conn = Some(c);
                }
                Ok(Some(out))
            }
            Ok(false) => {
                self.finish(c);
                Ok(None)
            }
            Err(e) => {
                self.failed = Some(e.clone());
                Err(e)
            }
        }
    }

    /// The clean end: pooled when keep-alive.
    fn finish(&mut self, c: Conn) {
        self.done = true;
        if self.alive && !c.saw_eof {
            self.client.put_idle(c);
        }
    }
}

/// body.readTrailer.
async fn read_trailer(c: &mut Conn, deadline: Option<Instant>) -> Result<(), ClientError> {
    const TRAILER_EOF: &str = "http: unexpected EOF reading trailer";
    let (buf, err) = c.peek(2, deadline).await;
    if buf == b"\r\n" {
        c.discard(2);
        return Ok(());
    }
    if buf.len() < 2 {
        if matches!(err, Some(RdErr::Deadline)) {
            return Err(ClientError::Deadline);
        }
        return Err(ClientError::text_of(TRAILER_EOF));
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
        return Err(ClientError::text_of(
            "http: suspiciously long trailer after chunked body",
        ));
    }
    match read_mime_header(c, deadline).await {
        Ok(_) => Ok(()),
        Err(TpErr::Rd(RdErr::Eof)) => Err(ClientError::text_of(TRAILER_EOF)),
        Err(e) => Err(e.into_err()),
    }
}

// ---- gzip (compress/gzip.Reader, multistream, over the whole body)

/// Decompresses `data` as Go's gzip.Reader reads a body that ends with
/// `tail` (None = a clean io.EOF).
fn gunzip(data: &[u8], tail: Option<ClientError>) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    gunzip_into(data, tail, &mut out)?;
    Ok(out)
}

/// [`gunzip`] for a reader that keeps what was decompressed before an
/// error (`io.ReadAll` over Go's gzip.Reader: the bytes, then the error).
/// The partial output after a corrupt stream is best-effort (flate's
/// chunking), never vector-pinned.
pub fn gunzip_into(
    data: &[u8],
    tail: Option<ClientError>,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), ClientError> {
    let mut pos = 0usize;
    // Running out of input: the body's own error, else EOF.
    let short = |tail: &Option<ClientError>, partial: bool| -> ClientError {
        match tail {
            Some(e) => e.clone(),
            None if partial => ClientError::text_of("unexpected EOF"),
            None => ClientError::text_of("EOF"),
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
            return Err(ClientError::text_of("gzip: invalid header"));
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
                        return Err(ClientError::text_of("gzip: invalid header"));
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
                return Err(ClientError::text_of("gzip: invalid header"));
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
                    return Err(ClientError::Text(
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
            return Err(ClientError::text_of("gzip: invalid checksum"));
        }
        pos = pos.saturating_add(8);
    }
}
