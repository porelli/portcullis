//! The response: `ReadResponse` (response.go) over textproto's
//! `readMIMEHeader`, `readTransfer` (transfer.go), and the body —
//! Content-Length, chunked (internal/chunked.go) with its trailer, or to
//! EOF — read whole or chunk by chunk, gunzipped when the transport asked
//! for gzip.

use tokio::time::Instant;
use zeroize::Zeroizing;

use super::gunzip::{Gunzip, Step, OUT_CHUNK};
use super::request::trim_string;
use super::transport::{bad_string, no_eof, Client, Conn, RdErr, BUF_SIZE};
use super::ClientError;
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

/// textproto's private `trim` (go1.27.5 net/textproto/reader.go:108):
/// spaces and tabs at both ends, nothing else. A CR left at a line's edge
/// stays, so the key or value check refuses the line as Go does
/// (`trim_string`, TrimString, also strips CR and LF: Content-Length and
/// the request writer only).
fn tp_trim(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(start, |i| i.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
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
    // fixPragmaCacheControl (response.go:201, :218): a first Pragma value
    // of exactly `no-cache` and no Cache-Control key adds
    // `Cache-Control: no-cache`.
    let pragma_no_cache = header
        .get_raw(b"Pragma")
        .and_then(|v| v.first())
        .is_some_and(|v| v == b"no-cache");
    if pragma_no_cache && !header.contains_raw(b"Cache-Control") {
        header.insert_raw(b"Cache-Control".to_vec(), vec![b"no-cache".to_vec()]);
    }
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
                self.end_chunk(c, deadline).await?;
            }
            if self.n == 0 {
                if self.begin_chunk(c, deadline).await? {
                    return Ok(false);
                }
                continue;
            }
            let max = usize::try_from(self.n).unwrap_or(usize::MAX);
            return self.data(c, out, max, deadline).await.map(|_| true);
        }
    }

    /// chunkedReader.Read(p) with len(p) = `max`: chunk after chunk into
    /// `out` while the next chunk's line is already buffered (Go never
    /// blocks for another chunk once it has bytes). Ok(true) at the last
    /// chunk (its trailer still unread). An error leaves the bytes read
    /// before it in `out` (Go returns them with the error).
    async fn read(
        &mut self,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        max: usize,
        deadline: Option<Instant>,
    ) -> Result<bool, ClientError> {
        let start = out.len();
        loop {
            let got = out.len().saturating_sub(start);
            if self.check_end {
                if got > 0 && c.buffered() < 2 {
                    return Ok(false);
                }
                self.end_chunk(c, deadline).await?;
            }
            if self.n == 0 {
                if got > 0 && !c.line_buffered() {
                    return Ok(false);
                }
                if self.begin_chunk(c, deadline).await? {
                    return Ok(true);
                }
                continue;
            }
            let room = max.saturating_sub(got);
            if room == 0 {
                return Ok(false);
            }
            let k = usize::try_from(self.n).unwrap_or(usize::MAX).min(room);
            self.data(c, out, k, deadline).await?;
        }
    }

    /// The two bytes after a chunk's data.
    async fn end_chunk(
        &mut self,
        c: &mut Conn,
        deadline: Option<Instant>,
    ) -> Result<(), ClientError> {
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
        Ok(())
    }

    /// One read of the current chunk's data, at most `max` bytes.
    async fn data(
        &mut self,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        max: usize,
        deadline: Option<Instant>,
    ) -> Result<usize, ClientError> {
        match c.read_into(max, out, deadline).await {
            Ok(k) => {
                self.n = self.n.saturating_sub(u64::try_from(k).unwrap_or(u64::MAX));
                if self.n == 0 {
                    self.check_end = true;
                }
                Ok(k)
            }
            Err(e) => Err(no_eof(e)),
        }
    }

    /// beginChunk: Ok(true) at the last (zero) chunk.
    async fn begin_chunk(
        &mut self,
        c: &mut Conn,
        deadline: Option<Instant>,
    ) -> Result<bool, ClientError> {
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
            return Ok(true);
        }
        if too_much {
            return Err(ClientError::text_of(
                "chunked encoding contains too much non-data",
            ));
        }
        Ok(false)
    }
}

/// The response body: read whole with [`BodyStream::read_all`], chunk by
/// chunk with [`BodyStream::next_chunk`], or dropped unread (its
/// connection is then closed, never reused). A body read to its clean end
/// puts the connection back into the pool.
pub struct BodyStream {
    kind: BodyKind,
    conn: Option<Conn>,
    /// The gzip reader when the transport asked for gzip and got it.
    gz: Option<Gunzip>,
    /// gzip: the raw body ended (with its error; `None` = clean).
    raw_end: Option<Option<ClientError>>,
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
            gz: gzip.then(Gunzip::new),
            raw_end: None,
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
        if self.gz.is_some() {
            // The gzip reader sits between the caller and bodyEOFSignal: a
            // gunzip error stops the read before the body's EOF, so Go's
            // Close drops the connection. Pooled only after a clean gunzip.
            while !self.gz_read(&mut c, &mut out, usize::MAX, deadline).await? {}
            self.finish(c);
            return Ok(out);
        }
        let res = self.raw_all(&mut c, &mut out, deadline).await;
        let reusable = res.is_ok() && self.alive && !c.saw_eof;
        if reusable {
            self.client.put_idle(c);
        }
        res.map(|()| out)
    }

    /// gzip: decompresses into `out`, at most `max` bytes, reading the raw
    /// body only when the gzip reader needs more. Ok(true) at the clean end
    /// of both; Ok(false) once some bytes were written (or `max` reached).
    /// The raw body's deadline is [`ClientError::Deadline`] as it is.
    async fn gz_read(
        &mut self,
        c: &mut Conn,
        out: &mut Zeroizing<Vec<u8>>,
        max: usize,
        deadline: Option<Instant>,
    ) -> Result<bool, ClientError> {
        let start = out.len();
        loop {
            let Some(gz) = self.gz.as_mut() else {
                return Ok(true);
            };
            let room = max.saturating_sub(out.len().saturating_sub(start));
            match gz.run(self.raw_end.as_ref(), out, room)? {
                Step::End => return Ok(true),
                Step::Full => return Ok(false),
                Step::NeedInput => {}
            }
            if out.len() > start {
                return Ok(false);
            }
            match Self::raw_step(
                self.kind,
                &mut self.left,
                &mut self.chunked,
                c,
                gz.input(),
                deadline,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => self.raw_end = Some(None),
                Err(ClientError::Deadline) => return Err(ClientError::Deadline),
                Err(e) => self.raw_end = Some(Some(e)),
            }
        }
    }

    /// The next bytes of the body as they arrive (one read of the
    /// connection, at most one chunk of a chunked body), `None` at its
    /// clean end; an error is returned again on every later call, as Go's
    /// body does. A Content-Length body is pooled with its last bytes; a
    /// chunked or to-EOF body at the `None`. A gzip body (compression on)
    /// comes decompressed, at most 32 KiB per chunk, the raw body read
    /// only as the gzip reader needs it (so a caller's limit bounds both
    /// sides, as `io.LimitReader` over Go's gzipReader does).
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
        if self.gz.is_some() {
            return match self.gz_read(&mut c, &mut out, OUT_CHUNK, deadline).await {
                Ok(ended) => {
                    if ended {
                        self.finish(c);
                    } else {
                        self.conn = Some(c);
                    }
                    Ok(if out.is_empty() { None } else { Some(out) })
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

    /// Go's `resp.Body.Read(p)` with `len(p) = max` (at least 1): the next
    /// bytes, at most `max`, `None` at the clean end. Unlike
    /// [`BodyStream::next_chunk`] a chunked body gives every chunk whose
    /// line is already buffered in one read (chunkedReader.Read), so a
    /// caller acting on each read (proxy.go's copyBounded: a cut in the
    /// first read is never flushed) sees Go's reads. An error after some
    /// bytes is returned on the next call (Go returns both at once). Go's
    /// bufio reads a `p` of 4 KiB or more straight from the socket when
    /// its buffer is empty; here every read goes through the 4 KiB
    /// buffer, so a read can be shorter than Go's, never longer.
    pub async fn read(
        &mut self,
        max: usize,
        deadline: Option<Instant>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.done {
            return Ok(None);
        }
        let max = max.max(1);
        let Some(mut c) = self.conn.take() else {
            self.done = true;
            return Ok(None);
        };
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if self.gz.is_some() {
            return match self.gz_read(&mut c, &mut out, max, deadline).await {
                Ok(ended) => {
                    if ended {
                        self.finish(c);
                    } else {
                        self.conn = Some(c);
                    }
                    Ok(if out.is_empty() { None } else { Some(out) })
                }
                Err(e) => {
                    self.failed = Some(e.clone());
                    Err(e)
                }
            };
        }
        // Ok(true): the body ended (cleanly) with this read.
        let res: Result<bool, ClientError> = match self.kind {
            BodyKind::None => Ok(true),
            BodyKind::Chunked => match self.chunked.read(&mut c, &mut out, max, deadline).await {
                Ok(true) => read_trailer(&mut c, deadline).await.map(|()| true),
                other => other,
            },
            BodyKind::Limited(_) => {
                if self.left == 0 {
                    Ok(true)
                } else {
                    let k = usize::try_from(self.left).unwrap_or(usize::MAX).min(max);
                    match c.read_into(k, &mut out, deadline).await {
                        Ok(k) => {
                            self.left = self
                                .left
                                .saturating_sub(u64::try_from(k).unwrap_or(u64::MAX));
                            Ok(self.left == 0)
                        }
                        Err(e) => Err(no_eof(e)),
                    }
                }
            }
            BodyKind::ToEof => match c.read_into(max, &mut out, deadline).await {
                Ok(_) => Ok(false),
                Err(RdErr::Eof) => Ok(true),
                Err(e) => Err(e.into_err()),
            },
        };
        match res {
            Ok(true) => self.finish(c),
            Ok(false) => self.conn = Some(c),
            Err(e) => {
                self.failed = Some(e.clone());
                if out.is_empty() {
                    return Err(e);
                }
            }
        }
        Ok(if out.is_empty() { None } else { Some(out) })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// textproto's `trim` (header lines) strips SP and HT only;
    /// TrimString (Content-Length, the request writer) strips SP, HT, LF
    /// and CR. No response brings TrimString a CR or LF
    /// (validHeaderValueByte refuses both first), so its CR / LF half is
    /// pinned here (the cases of enroll's `goclient::tests::trims_are_gos`
    /// on main).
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
}
