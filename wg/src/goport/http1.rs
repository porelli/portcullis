//! Go 1.27.4's HTTP/1 client response path as the agent scrape runs it
//! (`http.Transport` with `DisableKeepAlives`, a GET): `persistConn.
//! readLoop`'s header limit and `Peek(1)`, `readResponse`'s 1xx loop,
//! `http.ReadResponse` (status line, `textproto.ReadMIMEHeader`),
//! `readTransfer` (Transfer-Encoding, Content-Length, trailers,
//! close-delimited bodies), `body.readLocked` and `internal.chunkedReader`
//! (vector `agent_gather.json`'s `framing` list). The scrape asks for no
//! compression (no `Accept-Encoding`, as a Transport with
//! `DisableCompression`), so there is no decompressor here: a response
//! with a Content-Encoding other than identity is refused (coordinator
//! ruling, fix round 1: no hand-rolled decompressor on a remote-input
//! path; deny-side class `agent-content-encoding`).
//!
//! Only the outcome is Go's (a body, or a failure); error texts are this
//! module's (no Go error text of this path reaches a log or a metric: the
//! scrape discards it). Reads go through [`BufReader`], Go's
//! `bufio.Reader` of 4096 bytes, so every limit that depends on its
//! window (a chunk line of 4096 bytes, a trailer that must show its blank
//! line within one buffer) is Go's.
//!
//! Bounds (wg/PORTING.md "Agent scrape bounds"):
//! - response head(s): [`MAX_HEAD`] = 1 MiB through the end of the final
//!   head's blank line (Go: 10 MiB, `maxHeaderResponseSize`); a head
//!   between the two is a deny-side class;
//! - body: the caller's cap (4 MiB, Go's `maxAgentBody`), checked while
//!   reading;
//! - a chunk line: 4096 bytes and 16 hex digits; chunk overhead: Go's
//!   `excess` with its int64 wrapping;
//! - header fields: indexed by key, so a head of many fields is read in
//!   linear time.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

/// Go `bufio.defaultBufSize`, the Transport's read buffer.
pub const BUF_SIZE: usize = 4096;
/// The response head cap (Go: 10 MiB; stricter, a deny-side class).
pub const MAX_HEAD: u64 = 1 << 20;

/// A byte source (`net.Conn.Read`): Ok(0) is EOF.
pub trait Source: Send {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + 'a>>;
}

/// An in-memory source (tests, fuzzing), read `chunk` bytes at a time.
pub struct SliceSource {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl SliceSource {
    pub fn new(data: Vec<u8>, chunk: usize) -> SliceSource {
        SliceSource {
            data,
            pos: 0,
            chunk: chunk.max(1),
        }
    }
}

impl Source for SliceSource {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + 'a>> {
        Box::pin(async move {
            let rest = self.data.get(self.pos..).unwrap_or_default();
            let n = rest.len().min(buf.len()).min(self.chunk);
            if let (Some(dst), Some(src)) = (buf.get_mut(..n), rest.get(..n)) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(n);
            Ok(n)
        })
    }
}

/// A read failure: EOF or another error.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadErr {
    Eof,
    Other(String),
}

impl ReadErr {
    fn text(&self) -> String {
        match self {
            ReadErr::Eof => "EOF".to_string(),
            ReadErr::Other(s) => s.clone(),
        }
    }
}

/// Go `bufio.Reader` (size 4096) over a [`Source`], with the Transport's
/// `persistConn.Read` limit: while `limit` is set, the source is read for
/// at most that many bytes in all, then every read fails.
pub struct BufReader<S> {
    src: S,
    buf: Vec<u8>,
    r: usize,
    w: usize,
    err: Option<ReadErr>,
    limit: Option<u64>,
}

impl<S: Source> BufReader<S> {
    pub fn new(src: S) -> BufReader<S> {
        BufReader {
            src,
            buf: vec![0; BUF_SIZE],
            r: 0,
            w: 0,
            err: None,
            limit: None,
        }
    }

    /// `pc.readLimit` (None: no limit).
    pub fn set_limit(&mut self, limit: Option<u64>) {
        self.limit = limit;
    }

    pub fn buffered(&self) -> usize {
        self.w.saturating_sub(self.r)
    }

    fn window(&self) -> &[u8] {
        self.buf.get(self.r..self.w).unwrap_or_default()
    }

    /// `b.fill()`: slide, then one read (Go retries 100 empty reads; a
    /// source here never returns 0 but at EOF).
    async fn fill(&mut self) {
        if self.r > 0 {
            self.buf.copy_within(self.r..self.w, 0);
            self.w = self.w.saturating_sub(self.r);
            self.r = 0;
        }
        let room = BUF_SIZE.saturating_sub(self.w);
        if room == 0 {
            return;
        }
        let mut want = room;
        if let Some(l) = self.limit {
            if l == 0 {
                self.err = Some(ReadErr::Other("read limit exhausted".to_string()));
                return;
            }
            want = want.min(usize::try_from(l).unwrap_or(usize::MAX));
        }
        let w = self.w;
        let end = w.saturating_add(want);
        let Some(dst) = self.buf.get_mut(w..end) else {
            return;
        };
        match self.src.read(dst).await {
            Ok(0) => self.err = Some(ReadErr::Eof),
            Ok(n) => {
                let n = n.min(want);
                self.w = self.w.saturating_add(n);
                if let Some(l) = self.limit.as_mut() {
                    *l = l.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
                }
            }
            Err(e) => self.err = Some(ReadErr::Other(e)),
        }
    }

    fn read_err(&mut self) -> ReadErr {
        self.err.take().unwrap_or(ReadErr::Eof)
    }

    /// `ReadSlice(delim)`: the bytes through `delim`, or (bytes, error)
    /// with `ErrBufferFull` as `Err(None)`.
    pub async fn read_slice(&mut self, delim: u8) -> (Vec<u8>, Result<(), Option<ReadErr>>) {
        let mut s = 0usize;
        loop {
            let win = self.window();
            if let Some(i) = win
                .get(s..)
                .and_then(|w| w.iter().position(|&c| c == delim))
            {
                let end = s.saturating_add(i).saturating_add(1);
                let line = win.get(..end).unwrap_or_default().to_vec();
                self.r = self.r.saturating_add(end);
                return (line, Ok(()));
            }
            if self.err.is_some() {
                let line = win.to_vec();
                self.r = self.w;
                let e = self.read_err();
                return (line, Err(Some(e)));
            }
            if self.buffered() >= BUF_SIZE {
                let line = win.to_vec();
                self.r = self.w;
                return (line, Err(None));
            }
            s = self.buffered();
            self.fill().await;
        }
    }

    /// `ReadLine`: (line without its `\n` / `\r\n`, more).
    pub async fn read_line(&mut self) -> Result<(Vec<u8>, bool), ReadErr> {
        let (mut line, res) = self.read_slice(b'\n').await;
        match res {
            Err(None) => {
                // A "\r\n" straddling the buffer: the '\r' goes back.
                if line.last() == Some(&b'\r') {
                    line.pop();
                    self.r = self.r.saturating_sub(1);
                }
                Ok((line, true))
            }
            Err(Some(e)) if line.is_empty() => Err(e),
            _ => {
                if line.last() == Some(&b'\n') {
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                }
                Ok((line, false))
            }
        }
    }

    /// `Peek(n)` (n ≤ 4096): the bytes, and whether fewer than n came.
    pub async fn peek(&mut self, n: usize) -> (Vec<u8>, Option<ReadErr>) {
        let n = n.min(BUF_SIZE);
        while self.buffered() < n && self.err.is_none() {
            self.fill().await;
        }
        let win = self.window();
        if win.len() >= n {
            return (win.get(..n).unwrap_or_default().to_vec(), None);
        }
        let out = win.to_vec();
        let e = self.err.clone().unwrap_or(ReadErr::Eof);
        (out, Some(e))
    }

    pub fn discard_buffered(&mut self, n: usize) {
        self.r = self.r.saturating_add(n.min(self.buffered()));
    }

    pub async fn read_byte(&mut self) -> Result<u8, ReadErr> {
        while self.r == self.w {
            if self.err.is_some() {
                return Err(self.read_err());
            }
            self.fill().await;
        }
        let b = self.buf.get(self.r).copied().unwrap_or(0);
        self.r = self.r.saturating_add(1);
        Ok(b)
    }

    /// `Read`: Ok(0) never for a non-empty `p` (EOF is an error).
    pub async fn read(&mut self, p: &mut [u8]) -> Result<usize, ReadErr> {
        if p.is_empty() {
            return Ok(0);
        }
        if self.r == self.w {
            if self.err.is_some() {
                return Err(self.read_err());
            }
            self.fill().await;
            if self.r == self.w {
                return Err(self.read_err());
            }
        }
        let win = self.window();
        let n = win.len().min(p.len());
        if let (Some(d), Some(s)) = (p.get_mut(..n), win.get(..n)) {
            d.copy_from_slice(s);
        }
        self.r = self.r.saturating_add(n);
        Ok(n)
    }

    /// `io.ReadFull`: Eof when nothing came, an error when part did.
    async fn read_full(&mut self, n: usize) -> Result<Vec<u8>, ReadErr> {
        let mut out = vec![0u8; n];
        let mut got = 0usize;
        while got < n {
            match self.read(out.get_mut(got..).unwrap_or_default()).await {
                Ok(k) => got = got.saturating_add(k),
                Err(ReadErr::Eof) if got == 0 => return Err(ReadErr::Eof),
                Err(ReadErr::Eof) => return Err(ReadErr::Other("unexpected EOF".to_string())),
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

/// A response's header: (canonical key, values) in arrival order, indexed
/// by key (a 1 MiB head of distinct keys stays linear).
#[derive(Debug, Default, Clone)]
pub struct Header {
    fields: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    index: HashMap<Vec<u8>, usize>,
}

impl Header {
    /// `Header.Get`: the first value.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.values(key).and_then(|v| v.first()).map(Vec::as_slice)
    }

    pub fn values(&self, key: &[u8]) -> Option<&Vec<Vec<u8>>> {
        let i = *self.index.get(key)?;
        self.fields.get(i).map(|(_, v)| v)
    }

    /// The keys in arrival order.
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.fields.iter().map(|(k, _)| k.as_slice())
    }

    fn add(&mut self, key: Vec<u8>, value: Vec<u8>) {
        if let Some(vs) = self.index.get(&key).and_then(|&i| self.fields.get_mut(i)) {
            vs.1.push(value);
            return;
        }
        self.index.insert(key.clone(), self.fields.len());
        self.fields.push((key, vec![value]));
    }

    fn del(&mut self, key: &[u8]) {
        if self.index.remove(key).is_none() {
            return;
        }
        self.fields.retain(|(k, _)| k.as_slice() != key);
        self.index = self
            .fields
            .iter()
            .enumerate()
            .map(|(i, (k, _))| (k.clone(), i))
            .collect();
    }
}

/// textproto `validHeaderFieldByte`.
fn valid_header_field_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// textproto `validHeaderValueByte`: HTAB, SP, VCHAR and every byte ≥ 0x80.
fn valid_header_value_byte(c: u8) -> bool {
    c == b'\t' || (0x20..=0x7e).contains(&c) || c >= 0x80
}

/// textproto `canonicalMIMEHeaderKey(a)`: (key, ok).
fn canonical_mime_header_key(a: &[u8]) -> (Vec<u8>, bool) {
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

/// http `CanonicalHeaderKey` (textproto `CanonicalMIMEHeaderKey`): the
/// input unchanged when it holds a byte outside the token set.
fn canonical_header_key(s: &[u8]) -> Vec<u8> {
    if s.iter().any(|&c| !valid_header_field_byte(c)) {
        return s.to_vec();
    }
    canonical_mime_header_key(s).0
}

fn trim_ows(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|c| *c != b' ' && *c != b'\t')
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| *c != b' ' && *c != b'\t')
        .map_or(start, |e| e.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// textproto `TrimString` (ASCII space: SP, HT, LF, CR).
fn trim_ascii_space(s: &[u8]) -> &[u8] {
    let sp = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = s.iter().position(|c| !sp(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !sp(c))
        .map_or(start, |e| e.saturating_add(1));
    s.get(start..end.max(start)).unwrap_or_default()
}

/// textproto `readLineSlice(-1)`.
async fn read_line_slice<S: Source>(r: &mut BufReader<S>) -> Result<Vec<u8>, ReadErr> {
    let mut line = Vec::new();
    loop {
        let (l, more) = r.read_line().await?;
        line.extend_from_slice(&l);
        if !more {
            return Ok(line);
        }
    }
}

/// textproto `readContinuedLineSlice(-1, mustHaveFieldNameColon)`.
async fn read_continued_line<S: Source>(r: &mut BufReader<S>) -> Result<Vec<u8>, String> {
    let line = read_line_slice(r).await.map_err(|e| e.text())?;
    if line.is_empty() {
        return Ok(line);
    }
    if !line.contains(&b':') {
        return Err("malformed MIME header: missing colon".to_string());
    }
    let mut buf = trim_ows(&line).to_vec();
    // skipSpace: continuation lines start with SP / HT.
    loop {
        let (p, _) = r.peek(1).await;
        match p.first() {
            Some(b' ' | b'\t') => {}
            _ => break,
        }
        while let (p, None) = r.peek(1).await {
            if matches!(p.first(), Some(b' ' | b'\t')) {
                r.discard_buffered(1);
            } else {
                break;
            }
        }
        buf.push(b' ');
        let l = read_line_slice(r).await.map_err(|e| e.text())?;
        buf.extend_from_slice(trim_ows(&l));
    }
    Ok(buf)
}

/// textproto `ReadMIMEHeader` (no limits: `math.MaxInt64`).
async fn read_mime_header<S: Source>(r: &mut BufReader<S>) -> Result<Header, ReadErr> {
    let mut m = Header::default();
    let (p, _) = r.peek(1).await;
    if matches!(p.first(), Some(b' ' | b'\t')) {
        return Err(ReadErr::Other(
            "malformed MIME header initial line".to_string(),
        ));
    }
    loop {
        let kv = match read_continued_line(r).await {
            Ok(kv) => kv,
            Err(e) => {
                // readContinuedLineSlice's own errors, or the line read's
                // (EOF is reported as such).
                return Err(if e == "EOF" {
                    ReadErr::Eof
                } else {
                    ReadErr::Other(e)
                });
            }
        };
        if kv.is_empty() {
            return Ok(m);
        }
        let Some(colon) = kv.iter().position(|&c| c == b':') else {
            return Err(ReadErr::Other("malformed MIME header line".to_string()));
        };
        let (k, v) = (
            kv.get(..colon).unwrap_or_default(),
            kv.get(colon.saturating_add(1)..).unwrap_or_default(),
        );
        let (key, ok) = canonical_mime_header_key(k);
        if !ok || !v.iter().all(|&c| valid_header_value_byte(c)) {
            return Err(ReadErr::Other("malformed MIME header line".to_string()));
        }
        let start = v
            .iter()
            .position(|c| *c != b' ' && *c != b'\t')
            .unwrap_or(v.len());
        m.add(key, v.get(start..).unwrap_or_default().to_vec());
    }
}

/// How a response's body is framed (`readTransfer`'s `t.Body`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Framing {
    /// `NoBody`.
    None,
    /// `io.LimitReader(r, n)`, n > 0.
    Length(u64),
    /// `internal.NewChunkedReader(r)` and the trailer.
    Chunked,
    /// Close-delimited: the rest of the connection.
    Close,
}

/// A response head (`http.Response` as far as the scrape reads it).
#[derive(Debug, Clone)]
pub struct Response {
    pub status: i64,
    pub proto_major: u64,
    pub proto_minor: u64,
    pub header: Header,
    /// `resp.ContentLength` (-1: unknown).
    pub content_length: i64,
    pub framing: Framing,
}

/// strconv `ParseUint(s, 10, 0)` of one ASCII digit.
fn digit(b: Option<&u8>) -> Option<u64> {
    b.filter(|c| c.is_ascii_digit())
        .map(|c| u64::from(c.saturating_sub(b'0')))
}

/// http `ParseHTTPVersion`.
fn parse_http_version(v: &[u8]) -> Option<(u64, u64)> {
    match v {
        b"HTTP/1.1" => return Some((1, 1)),
        b"HTTP/1.0" => return Some((1, 0)),
        _ => {}
    }
    if !v.starts_with(b"HTTP/") || v.len() != 8 || v.get(6) != Some(&b'.') {
        return None;
    }
    Some((digit(v.get(5))?, digit(v.get(7))?))
}

/// `http.ReadResponse(r, GET)`.
pub async fn read_response<S: Source>(
    r: &mut BufReader<S>,
    method: &str,
) -> Result<Response, String> {
    let line = read_line_slice(r).await.map_err(|e| match e {
        ReadErr::Eof => "unexpected EOF".to_string(),
        ReadErr::Other(s) => s,
    })?;
    let Some(sp) = line.iter().position(|&c| c == b' ') else {
        return Err("malformed HTTP response".to_string());
    };
    let proto = line.get(..sp).unwrap_or_default();
    let rest = line.get(sp.saturating_add(1)..).unwrap_or_default();
    let status_text = rest
        .get(rest.iter().position(|&c| c != b' ').unwrap_or(rest.len())..)
        .unwrap_or_default();
    let code = status_text.split(|&c| c == b' ').next().unwrap_or_default();
    if code.len() != 3 {
        return Err("malformed HTTP status code".to_string());
    }
    let status = match gocompat::strconv::atoi(code) {
        Ok(s) if s >= 0 => s,
        _ => return Err("malformed HTTP status code".to_string()),
    };
    let (proto_major, proto_minor) =
        parse_http_version(proto).ok_or_else(|| "malformed HTTP version".to_string())?;
    let mut header = read_mime_header(r).await.map_err(|e| match e {
        ReadErr::Eof => "unexpected EOF".to_string(),
        ReadErr::Other(s) => s,
    })?;
    let (content_length, framing) =
        read_transfer(&mut header, status, proto_major, proto_minor, method)?;
    Ok(Response {
        status,
        proto_major,
        proto_minor,
        header,
        content_length,
        framing,
    })
}

fn body_allowed_for_status(status: i64) -> bool {
    !((100..=199).contains(&status) || status == 204 || status == 304)
}

/// `readTransfer` for a response to `method` (GET: a body is expected).
fn read_transfer(
    header: &mut Header,
    status: i64,
    major: u64,
    minor: u64,
    method: &str,
) -> Result<(i64, Framing), String> {
    let (major, minor) = if major == 0 && minor == 0 {
        (1, 1)
    } else {
        (major, minor)
    };
    // parseTransferEncoding.
    let mut chunked = false;
    if let Some(raw) = header.values(b"Transfer-Encoding").cloned() {
        header.del(b"Transfer-Encoding");
        if major > 1 || (major == 1 && minor >= 1) {
            if raw.len() != 1 {
                return Err("too many transfer encodings".to_string());
            }
            if !raw
                .first()
                .is_some_and(|v| v.eq_ignore_ascii_case(b"chunked"))
            {
                return Err("unsupported transfer encoding".to_string());
            }
            chunked = true;
        }
    }
    // fixLength.
    let mut lens = header
        .values(b"Content-Length")
        .cloned()
        .unwrap_or_default();
    if lens.len() > 1 {
        let first = trim_ascii_space(lens.first().map(Vec::as_slice).unwrap_or_default()).to_vec();
        if lens
            .iter()
            .skip(1)
            .any(|v| trim_ascii_space(v) != first.as_slice())
        {
            return Err("multiple Content-Length headers".to_string());
        }
        header.del(b"Content-Length");
        header.add(b"Content-Length".to_vec(), first.clone());
        lens = vec![first];
    }
    let mut n: i64 = -1;
    if let Some(cl) = lens.first() {
        let cl = trim_ascii_space(cl);
        if cl.is_empty() {
            return Err("invalid empty Content-Length".to_string());
        }
        let v = gocompat::strconv::parse_uint(cl, 10, 63)
            .map_err(|_| "bad Content-Length".to_string())?;
        n = i64::try_from(v).map_err(|_| "bad Content-Length".to_string())?;
    }
    let real_length: i64 =
        if method == "HEAD" || status / 100 == 1 || status == 204 || status == 304 {
            0
        } else if chunked {
            header.del(b"Content-Length");
            -1
        } else if !lens.is_empty() {
            n
        } else {
            header.del(b"Content-Length");
            -1
        };
    // fixTrailer.
    if chunked {
        if let Some(vv) = header.values(b"Trailer").cloned() {
            header.del(b"Trailer");
            for v in &vv {
                for key in v.split(|&c| c == b',') {
                    let key = trim_ascii_space(key);
                    if key.is_empty() {
                        continue;
                    }
                    let key = canonical_header_key(key);
                    if matches!(
                        key.as_slice(),
                        b"Transfer-Encoding" | b"Trailer" | b"Content-Length"
                    ) {
                        return Err("bad trailer key".to_string());
                    }
                }
            }
        }
    }
    let framing = if chunked {
        if method == "HEAD" || !body_allowed_for_status(status) {
            Framing::None
        } else {
            Framing::Chunked
        }
    } else if real_length == 0 {
        Framing::None
    } else if real_length > 0 {
        Framing::Length(u64::try_from(real_length).unwrap_or(0))
    } else if body_allowed_for_status(status) {
        Framing::Close
    } else {
        Framing::None
    };
    Ok((real_length, framing))
}

/// A response body as `io.ReadAll` drains it (identity framing).
pub struct Body {
    framing: Framing,
    remaining: u64,
    // Chunked state (internal.chunkedReader).
    n: u64,
    check_end: bool,
    excess: i64,
    done: bool,
}

impl Body {
    pub fn new(framing: Framing) -> Body {
        let remaining = match framing {
            Framing::Length(n) => n,
            _ => 0,
        };
        Body {
            framing,
            remaining,
            n: 0,
            check_end: false,
            excess: 0,
            done: matches!(framing, Framing::None),
        }
    }

    /// The next bytes: Ok(empty) at the body's clean end.
    pub async fn next<S: Source>(
        &mut self,
        r: &mut BufReader<S>,
        max: usize,
    ) -> Result<Vec<u8>, String> {
        if self.done {
            return Ok(Vec::new());
        }
        let max = max.clamp(1, BUF_SIZE);
        match self.framing {
            Framing::None => {
                self.done = true;
                Ok(Vec::new())
            }
            Framing::Length(_) => {
                let want = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(max);
                let mut buf = vec![0u8; want];
                match r.read(&mut buf).await {
                    Ok(k) => {
                        buf.truncate(k);
                        self.remaining =
                            self.remaining.saturating_sub(u64::try_from(k).unwrap_or(0));
                        if self.remaining == 0 {
                            self.done = true;
                        }
                        Ok(buf)
                    }
                    Err(ReadErr::Eof) => Err("unexpected EOF in the body".to_string()),
                    Err(e) => Err(e.text()),
                }
            }
            Framing::Close => {
                let mut buf = vec![0u8; max];
                match r.read(&mut buf).await {
                    Ok(k) => {
                        buf.truncate(k);
                        Ok(buf)
                    }
                    Err(ReadErr::Eof) => {
                        self.done = true;
                        Ok(Vec::new())
                    }
                    Err(e) => Err(e.text()),
                }
            }
            Framing::Chunked => self.next_chunked(r, max).await,
        }
    }

    async fn next_chunked<S: Source>(
        &mut self,
        r: &mut BufReader<S>,
        max: usize,
    ) -> Result<Vec<u8>, String> {
        loop {
            if self.check_end {
                match r.read_full(2).await {
                    Ok(b) if b == b"\r\n" => {}
                    Ok(_) => return Err("malformed chunked encoding".to_string()),
                    Err(e) => return Err(format!("chunk footer: {}", e.text())),
                }
                self.check_end = false;
            }
            if self.n == 0 {
                if self.begin_chunk(r).await? {
                    read_trailer(r).await?;
                    self.done = true;
                    return Ok(Vec::new());
                }
                continue;
            }
            let want = usize::try_from(self.n).unwrap_or(usize::MAX).min(max);
            let mut buf = vec![0u8; want];
            match r.read(&mut buf).await {
                Ok(k) => {
                    buf.truncate(k);
                    self.n = self.n.saturating_sub(u64::try_from(k).unwrap_or(0));
                    if self.n == 0 {
                        self.check_end = true;
                    }
                    return Ok(buf);
                }
                Err(ReadErr::Eof) => return Err("unexpected EOF in a chunk".to_string()),
                Err(e) => return Err(e.text()),
            }
        }
    }

    /// `beginChunk`: Ok(true) for the last chunk (size 0).
    async fn begin_chunk<S: Source>(&mut self, r: &mut BufReader<S>) -> Result<bool, String> {
        let (p, res) = r.read_slice(b'\n').await;
        match res {
            Ok(()) => {}
            Err(None) => return Err("chunk line too long".to_string()),
            Err(Some(ReadErr::Eof)) => return Err("unexpected EOF in a chunk line".to_string()),
            Err(Some(e)) => return Err(e.text()),
        }
        match p.iter().position(|&c| c == b'\r') {
            None => return Err("chunked line ends with bare LF".to_string()),
            Some(i) if i != p.len().saturating_sub(2) => {
                return Err("invalid CR in chunked line".to_string())
            }
            Some(_) => {}
        }
        let line = p.get(..p.len().saturating_sub(2)).unwrap_or_default();
        if line.len() >= BUF_SIZE {
            return Err("chunk line too long".to_string());
        }
        let len = i64::try_from(line.len()).unwrap_or(i64::MAX);
        self.excess = self.excess.wrapping_add(len).wrapping_add(2);
        let mut line = line;
        while let Some((&last, rest)) = line.split_last() {
            if last == b' ' || last == b'\t' {
                line = rest;
            } else {
                break;
            }
        }
        let line = line.split(|&c| c == b';').next().unwrap_or_default();
        self.n = parse_hex_uint(line)?;
        // int64(cr.n) and the arithmetic wrap as in Go.
        let n_i = i64::from_ne_bytes(self.n.to_ne_bytes());
        self.excess = self
            .excess
            .wrapping_sub(16i64.wrapping_add(2i64.wrapping_mul(n_i)));
        self.excess = self.excess.max(0);
        if self.excess > 16 * 1024 {
            return Err("chunked encoding contains too much non-data".to_string());
        }
        Ok(self.n == 0)
    }
}

/// internal `parseHexUint`.
fn parse_hex_uint(v: &[u8]) -> Result<u64, String> {
    if v.is_empty() {
        return Err("empty hex number for chunk length".to_string());
    }
    let mut n: u64 = 0;
    for (i, &b) in v.iter().enumerate() {
        let d = match b {
            b'0'..=b'9' => b.saturating_sub(b'0'),
            b'a'..=b'f' => b.saturating_sub(b'a').saturating_add(10),
            b'A'..=b'F' => b.saturating_sub(b'A').saturating_add(10),
            _ => return Err("invalid byte in chunk length".to_string()),
        };
        if i == 16 {
            return Err("http chunk length too large".to_string());
        }
        n = (n << 4) | u64::from(d);
    }
    Ok(n)
}

/// `body.readTrailer`.
async fn read_trailer<S: Source>(r: &mut BufReader<S>) -> Result<(), String> {
    let (buf, err) = r.peek(2).await;
    if buf == b"\r\n" {
        r.discard_buffered(2);
        return Ok(());
    }
    if buf.len() < 2 {
        return Err("unexpected EOF reading trailer".to_string());
    }
    if let Some(e) = err {
        return Err(e.text());
    }
    // seeUpcomingDoubleCRLF: within the buffer's window.
    let mut seen = false;
    let mut size = 4usize;
    loop {
        let (b, e) = r.peek(size).await;
        if b.ends_with(b"\r\n\r\n") {
            seen = true;
            break;
        }
        if e.is_some() || size >= BUF_SIZE {
            // Peek(n > 4096) is ErrBufferFull: the loop ends there.
            break;
        }
        size = size.saturating_add(1);
    }
    if !seen {
        return Err("suspiciously long trailer after chunked body".to_string());
    }
    read_mime_header(r).await.map(|_| ()).map_err(|e| match e {
        ReadErr::Eof => "unexpected EOF reading trailer".to_string(),
        ReadErr::Other(s) => s,
    })
}

/// Polls a future that never waits (a [`SliceSource`] read) to its end:
/// None if it waited.
pub fn run_ready<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

/// Whether a response's Content-Encoding lets the scrape read the body
/// as it is: no Content-Encoding field, or every value `identity`
/// (case-insensitive, surrounding blanks ignored). The scrape asks for
/// no compression, so anything else is refused (deny-side class
/// `agent-content-encoding`: Go hands a body it didn't ask to have
/// compressed to the parser undecoded).
pub fn identity_encoding(h: &Header) -> bool {
    h.values(b"Content-Encoding").is_none_or(|vs| {
        vs.iter()
            .all(|v| v.trim_ascii().eq_ignore_ascii_case(b"identity"))
    })
}

/// What the agent scrape reads after its request (`cl.Do` with a Go
/// Transport that asks for no compression, status 200,
/// `io.ReadAll(io.LimitReader(body, max+1))`): the body, or why not. A
/// Content-Encoding other than identity is refused
/// ([`identity_encoding`]).
pub async fn read_agent_body<S: Source>(
    r: &mut BufReader<S>,
    max: usize,
) -> Result<Vec<u8>, String> {
    r.set_limit(Some(MAX_HEAD));
    let (p, e) = r.peek(1).await;
    if p.is_empty() {
        return Err(e.map_or_else(|| "EOF".to_string(), |e| e.text()));
    }
    let resp = loop {
        let resp = read_response(r, "GET").await?;
        if (100..=199).contains(&resp.status) && resp.status != 101 {
            continue;
        }
        break resp;
    };
    r.set_limit(None);
    if resp.status != 200 {
        return Err(format!("status {}", resp.status));
    }
    if !identity_encoding(&resp.header) {
        return Err("a Content-Encoding the scrape didn't ask for".to_string());
    }
    let mut body = Body::new(resp.framing);
    let mut out = Vec::new();
    loop {
        let chunk = body.next(r, BUF_SIZE).await?;
        if chunk.is_empty() {
            break;
        }
        if out.len().saturating_add(chunk.len()) > max {
            return Err("body too large".to_string());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
