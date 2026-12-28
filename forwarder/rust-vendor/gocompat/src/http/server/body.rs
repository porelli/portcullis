//! A request body, ported from Go 1.27.4: `body` (transfer.go:826) with
//! `readLocked` (:861), `readTrailer` (:931), `Close` (:1003) and
//! `unreadDataSizeLocked` (:997); `internal.chunkedReader`
//! (internal/chunked.go:35) with `readChunkLine` (:136) and `parseHexUint`
//! (:270); `io.LimitedReader` over the connection's bufio reader;
//! `expectContinueReader` (server.go:984). On top: the handler's
//! [`Body`] (`Request.Body`), `io.LimitReader`, `http.MaxBytesReader`
//! and `io.ReadAll` as async readers, and `Request.ParseForm`.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::conn_io::{zeroizing_extend, ConnIo, Err};
use super::request::Request;
use crate::http::io::{ReadError, SliceReader, MAX_BYTES_ERROR};
use crate::http::Header;
use zeroize::Zeroizing;

/// Go `maxPostHandlerReadBytes` (server.go:1161).
pub(crate) const MAX_POST_HANDLER_READ_BYTES: i64 = 256 << 10;

/// Go `internal.maxLineLength` (chunked.go:21).
const MAX_LINE_LENGTH: usize = 4096;

/// Go `ErrBodyReadAfterClose` (transfer.go:846).
pub const ERR_BODY_READ_AFTER_CLOSE: &str = "http: invalid Read on closed Body";

/// Go `chunkedReader` (chunked.go:35).
#[derive(Debug, Default)]
pub(crate) struct Chunked {
    /// unread bytes in chunk
    n: u64,
    err: Option<Err>,
    /// whether need to check for \r\n chunk footer
    check_end: bool,
    /// "excessive" chunk overhead, for malicious sender detection
    excess: i64,
}

/// A body's source (`body.src`).
#[derive(Debug)]
pub(crate) enum Src {
    /// `io.LimitReader(bufr, n)`: N left.
    Limited(i64),
    /// `internal.NewChunkedReader(bufr)`.
    Chunked(Chunked),
    /// `bufr` itself (close-delimited; never a request).
    Raw,
}

/// Go `body` (transfer.go:826).
#[derive(Debug)]
pub(crate) struct BodyState {
    pub(crate) src: Src,
    /// `hdr != nil`: read the trailer at the end (chunked).
    hdr: bool,
    /// is the connection to be closed after reading body?
    closing: bool,
    /// whether Close should stop early (always on the server)
    pub(crate) do_early_close: bool,
    max_trailer_headers: i64,
    pub(crate) saw_eof: bool,
    pub(crate) closed: bool,
    /// Close called and we didn't read to the end of src
    pub(crate) early_close: bool,
    /// `onHitEOF` registered (the server's background read).
    pub(crate) on_hit_eof: bool,
    /// `Request.Trailer`, merged at the end.
    pub(crate) trailer: Option<Header>,
}

impl BodyState {
    pub(crate) fn new(
        src: Src,
        chunked: bool,
        closing: bool,
        max_trailer_headers: i64,
        trailer: Option<Header>,
    ) -> Self {
        BodyState {
            src,
            hdr: chunked,
            closing,
            do_early_close: false,
            max_trailer_headers,
            saw_eof: false,
            closed: false,
            early_close: false,
            on_hit_eof: false,
            trailer,
        }
    }

    /// Go `body.bodyRemains` (transfer.go:1059).
    pub(crate) fn body_remains(&self) -> bool {
        !self.saw_eof
    }

    /// Go `body.unreadDataSizeLocked` (transfer.go:997): -1 = unknown.
    pub(crate) fn unread_data_size(&self) -> i64 {
        match self.src {
            Src::Limited(n) => n,
            _ => -1,
        }
    }
}

/// Go `parseHexUint` (chunked.go:270).
fn parse_hex_uint(v: &[u8]) -> Result<u64, Err> {
    if v.is_empty() {
        return Err(Err::Text("empty hex number for chunk length".to_string()));
    }
    let mut n: u64 = 0;
    for (i, &b) in v.iter().enumerate() {
        let d = match b {
            b'0'..=b'9' => b.wrapping_sub(b'0'),
            b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
            b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
            _ => return Err(Err::Text("invalid byte in chunk length".to_string())),
        };
        if i == 16 {
            return Err(Err::Text("http chunk length too large".to_string()));
        }
        n = (n << 4) | u64::from(d);
    }
    Ok(n)
}

/// Go `trimTrailingWhitespace` (chunked.go:166).
fn trim_trailing_whitespace(mut b: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = b.split_last() {
        if last != b' ' && last != b'\t' {
            break;
        }
        b = rest;
    }
    b
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl ConnIo {
    /// Go `readChunkLine` (chunked.go:136).
    async fn read_chunk_line(&mut self) -> Result<Zeroizing<Vec<u8>>, Err> {
        let (mut p, err) = self.read_slice(b'\n').await;
        if let Some(e) = err {
            // We always know when EOF is coming. If the caller asked for
            // a line, there should be a line.
            return Err(match e {
                Err::Eof => Err::UnexpectedEof,
                Err::BufferFull => Err::Text("header line too long".to_string()),
                e => e,
            });
        }
        // RFC 9112 permits parsers to accept a bare \n as a line
        // ending in headers, but not in chunked encoding lines.
        match p.iter().position(|&c| c == b'\r') {
            None => return Err(Err::Text("chunked line ends with bare LF".to_string())),
            Some(idx) if idx != p.len().saturating_sub(2) => {
                return Err(Err::Text("invalid CR in chunked line".to_string()))
            }
            Some(_) => {}
        }
        let n = p.len().saturating_sub(2);
        p.truncate(n); // trim CRLF
        if p.len() >= MAX_LINE_LENGTH {
            return Err(Err::Text("header line too long".to_string()));
        }
        Ok(p)
    }

    /// Go `chunkedReader.beginChunk` (chunked.go:52).
    async fn begin_chunk(&mut self, cr: &mut Chunked) {
        // chunk-size CRLF
        let line = match self.read_chunk_line().await {
            Ok(l) => l,
            Err(e) => {
                cr.err = Some(e);
                return;
            }
        };
        // Go's int64 arithmetic wraps; so does this (C1: saturating
        // here accepted sizes >= 2^62 that Go refuses).
        cr.excess = cr.excess.wrapping_add(len_i64(line.len()).wrapping_add(2)); // header, plus \r\n after the chunk data
        let line = trim_trailing_whitespace(&line);
        // removeChunkExtension: everything from the first ';'.
        let line = match line.iter().position(|&c| c == b';') {
            Some(i) => line.get(..i).unwrap_or_default(),
            None => line,
        };
        match parse_hex_uint(line) {
            Ok(n) => cr.n = n,
            Err(e) => {
                cr.err = Some(e);
                return;
            }
        }
        // A sender who sends one byte per chunk will send 16 bytes of
        // overhead for every byte of data. Subtract a generous amount
        // for every byte of chunk data, plus 16 bytes of overhead.
        // `cr.excess -= 16 + (2 * int64(cr.n))`: int64(cr.n)
        // reinterprets the bits, and every step wraps.
        let data = i64::from_ne_bytes(cr.n.to_ne_bytes());
        cr.excess = cr
            .excess
            .wrapping_sub(data.wrapping_mul(2).wrapping_add(16));
        cr.excess = cr.excess.max(0);
        if cr.excess > 16 * 1024 {
            cr.err = Some(Err::Text(
                "chunked encoding contains too much non-data".to_string(),
            ));
        }
        if cr.n == 0 {
            cr.err = Some(Err::Eof);
        }
    }

    /// Go `chunkedReader.chunkHeaderAvailable` (chunked.go:84).
    async fn chunk_header_available(&mut self) -> bool {
        let n = self.buffered();
        if n > 0 {
            let (k, _) = self.peek(n).await;
            return self.window(k).contains(&b'\n');
        }
        false
    }

    /// `io.ReadFull(cr.r, cr.buf[:2])` (io.go:353).
    async fn read_full2(&mut self) -> ([u8; 2], Option<Err>) {
        let mut buf = [0u8; 2];
        let mut n = 0usize;
        let mut err = None;
        while n < 2 && err.is_none() {
            let dst = buf.get_mut(n..).unwrap_or_default();
            let (nn, e) = self.read(dst).await;
            n = n.saturating_add(nn);
            err = e;
        }
        if n >= 2 {
            return (buf, None);
        }
        if n > 0 && err == Some(Err::Eof) {
            return (buf, Some(Err::UnexpectedEof));
        }
        (buf, err)
    }

    /// Go `chunkedReader.Read` (chunked.go:93).
    async fn chunked_read(&mut self, cr: &mut Chunked, mut b: &mut [u8]) -> (usize, Option<Err>) {
        let mut n = 0usize;
        while cr.err.is_none() {
            if cr.check_end {
                if n > 0 && self.buffered() < 2 {
                    // We have some data. Return early (per the io.Reader
                    // contract) instead of potentially blocking while
                    // reading more.
                    break;
                }
                let (buf, err) = self.read_full2().await;
                match err {
                    None => {
                        if &buf != b"\r\n" {
                            cr.err = Some(Err::Text("malformed chunked encoding".to_string()));
                            break;
                        }
                    }
                    Some(e) => {
                        cr.err = Some(if e == Err::Eof { Err::UnexpectedEof } else { e });
                        break;
                    }
                }
                cr.check_end = false;
            }
            if cr.n == 0 {
                if n > 0 && !self.chunk_header_available().await {
                    // We've read enough. Don't potentially block reading
                    // a new chunk header.
                    break;
                }
                self.begin_chunk(cr).await;
                continue;
            }
            if b.is_empty() {
                break;
            }
            let want = usize::try_from(cr.n).unwrap_or(usize::MAX).min(b.len());
            let (n0, err) = {
                let rbuf = b.get_mut(..want).unwrap_or_default();
                self.read(rbuf).await
            };
            n = n.saturating_add(n0);
            b = std::mem::take(&mut b).get_mut(n0..).unwrap_or_default();
            cr.n = cr.n.saturating_sub(u64::try_from(n0).unwrap_or(u64::MAX));
            cr.err = err;
            // If we're at the end of a chunk, read the next two bytes to
            // verify they are "\r\n".
            if cr.n == 0 && cr.err.is_none() {
                cr.check_end = true;
            } else if cr.err == Some(Err::Eof) {
                cr.err = Some(Err::UnexpectedEof);
            }
        }
        (n, cr.err.clone())
    }

    /// `b.src.Read(p)`.
    async fn src_read(&mut self, src: &mut Src, p: &mut [u8]) -> (usize, Option<Err>) {
        match src {
            Src::Limited(n) => {
                // io.LimitedReader.Read (io.go:467)
                if *n <= 0 {
                    return (0, Some(Err::Eof));
                }
                let max = usize::try_from(*n).unwrap_or(usize::MAX);
                let p = if p.len() > max {
                    p.get_mut(..max).unwrap_or_default()
                } else {
                    p
                };
                let (k, err) = self.read(p).await;
                *n = n.saturating_sub(len_i64(k));
                (k, err)
            }
            Src::Chunked(cr) => self.chunked_read(cr, p).await,
            Src::Raw => self.read(p).await,
        }
    }

    /// Go `seeUpcomingDoubleCRLF` (transfer.go:914).
    async fn see_upcoming_double_crlf(&mut self) -> bool {
        let mut peek_size = 4usize;
        loop {
            // This loop stops when Peek returns an error, which it does
            // when r's buffer has been filled.
            let (k, err) = self.peek(peek_size).await;
            if self.window(k).ends_with(b"\r\n\r\n") {
                return true;
            }
            if err.is_some() {
                break;
            }
            peek_size = peek_size.saturating_add(1);
        }
        false
    }

    /// Go `body.readTrailer` (transfer.go:931).
    async fn read_trailer(&mut self, st: &mut BodyState) -> Option<Err> {
        // The common case, since nobody uses trailers.
        let (k, err) = self.peek(2).await;
        if self.window(k) == b"\r\n" {
            let _ = self.discard(2).await;
            return None;
        }
        if k < 2 {
            return Some(Err::Text(
                "http: unexpected EOF reading trailer".to_string(),
            ));
        }
        if let Some(e) = err {
            return Some(e);
        }
        // Make sure there's a header terminator coming up, to prevent a
        // DoS with an unbounded size Trailer.
        if !self.see_upcoming_double_crlf().await {
            return Some(Err::Text(
                "http: suspiciously long trailer after chunked body".to_string(),
            ));
        }
        let hdr = match self
            .read_mime_header(i64::MAX, st.max_trailer_headers)
            .await
        {
            Ok(h) => h,
            Err(Err::Eof) => {
                return Some(Err::Text(
                    "http: unexpected EOF reading trailer".to_string(),
                ))
            }
            Err(e) => return Some(e),
        };
        // mergeSetHeader(&rr.Trailer, hdr)
        match &mut st.trailer {
            None => st.trailer = Some(hdr),
            Some(t) => {
                for (k, vv) in hdr.iter() {
                    t.insert_raw(k.clone(), vv.clone());
                }
            }
        }
        None
    }

    /// Go `body.readLocked` (transfer.go:861); true in the third value
    /// when the read hit EOF with `onHitEOF` registered.
    pub(crate) async fn body_read_locked(
        &mut self,
        st: &mut BodyState,
        p: &mut [u8],
    ) -> (usize, Option<Err>, bool) {
        if st.saw_eof {
            return (0, Some(Err::Eof), false);
        }
        let (n, mut err) = self.src_read(&mut st.src, p).await;
        if err == Some(Err::Eof) {
            st.saw_eof = true;
            // Chunked case. Read the trailer.
            if st.hdr {
                if let Some(e) = self.read_trailer(st).await {
                    err = Some(e);
                    // Something went wrong in the trailer, we must not
                    // allow any further reads of any kind to succeed
                    // from body, nor any subsequent requests on the
                    // server connection. See golang.org/issue/12027
                    st.saw_eof = false;
                    st.closed = true;
                }
                st.hdr = false;
            } else if let Src::Limited(left) = st.src {
                // If the server declared the Content-Length, our body is
                // a LimitedReader and we need to check whether this EOF
                // arrived early.
                if left > 0 {
                    err = Some(Err::UnexpectedEof);
                }
            }
        }
        // If we can return an EOF here along with the read data, do so.
        if err.is_none() && n > 0 {
            if let Src::Limited(0) = st.src {
                err = Some(Err::Eof);
                st.saw_eof = true;
            }
        }
        let hit = st.saw_eof && st.on_hit_eof;
        (n, err, hit)
    }

    /// Go `body.Close` (transfer.go:1003); the third value as above.
    pub(crate) async fn body_close(&mut self, st: &mut BodyState) -> (Option<Err>, bool) {
        if st.closed {
            return (None, false);
        }
        let mut err = None;
        let mut hit = false;
        if st.saw_eof {
            // Already saw EOF, so no need going to look for it.
        } else if !st.hdr && st.closing {
            // no trailer and closing the connection next.
            // no point in reading to EOF.
        } else if st.do_early_close {
            // Read up to maxPostHandlerReadBytes bytes of the body,
            // looking for EOF (and trailers), so we can re-use this
            // connection.
            if matches!(st.src, Src::Limited(n) if n > MAX_POST_HANDLER_READ_BYTES) {
                // There was a declared Content-Length, and we have more
                // bytes remaining than our maxPostHandlerReadBytes
                // tolerance. So, give up.
                st.early_close = true;
            } else {
                // io.CopyN(io.Discard, bodyLocked{b}, max+1): Discard's
                // ReadFrom reads 8 KiB at a time.
                let (n, e, h) = self
                    .discard_body(st, MAX_POST_HANDLER_READ_BYTES.saturating_add(1))
                    .await;
                hit = h;
                st.early_close = true;
                if e == Some(Err::Eof) && n <= MAX_POST_HANDLER_READ_BYTES {
                    st.early_close = false;
                    st.saw_eof = true;
                    // Reaching the end of the body is the expected
                    // outcome here, not an error to report to the caller.
                } else {
                    err = e;
                }
            }
        } else {
            // Fully consume the body (io.Copy).
            let (_, e, h) = self.discard_body(st, i64::MAX).await;
            hit = h;
            err = match e {
                Some(Err::Eof) => None,
                e => e,
            };
        }
        st.closed = true;
        (err, hit)
    }

    /// `io.CopyN(io.Discard, bodyLocked{b}, n)` (io.go:363): the count,
    /// `Eof` when fewer than n came, else the read error.
    async fn discard_body(&mut self, st: &mut BodyState, n: i64) -> (i64, Option<Err>, bool) {
        let mut buf = Zeroizing::new(vec![0u8; 8192]);
        let mut written: i64 = 0;
        let mut hit = false;
        let mut err = None;
        while written < n {
            if st.closed {
                err = Some(Err::Text(ERR_BODY_READ_AFTER_CLOSE.to_string()));
                break;
            }
            let room = usize::try_from(n.saturating_sub(written))
                .unwrap_or(usize::MAX)
                .min(buf.len());
            let dst = buf.get_mut(..room).unwrap_or_default();
            let (k, e, h) = self.body_read_locked(st, dst).await;
            hit |= h;
            written = written.saturating_add(len_i64(k));
            if let Some(e) = e {
                err = Some(e);
                break;
            }
        }
        if written == n {
            return (n, None, hit);
        }
        // io.Discard.ReadFrom turns EOF into nil; CopyN then says EOF.
        let err = match err {
            None | Some(Err::Eof) => Some(Err::Eof),
            e => e,
        };
        (written, err, hit)
    }
}

/// Everything about the current request that its body and its response
/// share (Go's `response` fields; response.rs writes the answer).
#[derive(Debug)]
pub(crate) struct Exchange {
    pub(crate) body: Option<BodyState>,
    /// `w.ecReader != nil`, and its `closed`.
    pub(crate) ec: Option<bool>,
    pub(crate) can_write_continue: bool,
    pub(crate) request_body_limit_hit: bool,
    /// Set when the body hit EOF with the background read registered
    /// and no background byte pending (`startBackgroundRead`).
    pub(crate) bg_start: Arc<AtomicBool>,
    pub(crate) resp: super::response::RespState,
    /// The handler hijacked the connection ([`Body::hijack`]).
    pub(crate) hijack: Option<Hijack>,
    /// A read deadline the server loop's background read hasn't picked up
    /// yet (Some(new deadline), None = the zero time): the handler's
    /// `SetReadDeadline` and `startBackgroundRead`'s clear, which reach a
    /// pending background read in Go (it reads the socket's deadline).
    pub(crate) bg_deadline: BgDeadline,
    /// The body's last read failed with an error whose Go `Timeout()` is
    /// true ([`Body::read_timed_out`]).
    pub(crate) last_read_timeout: bool,
    /// [`Body::set_body`]: the bytes the handler's reads return instead
    /// of the request's, and how many were read.
    pub(crate) replaced: Option<(Zeroizing<Vec<u8>>, usize)>,
}

/// See [`Exchange::bg_deadline`].
pub(crate) type BgDeadline = Arc<std::sync::Mutex<Option<Option<tokio::time::Instant>>>>;

/// Hands `d` (the socket's new read deadline) to the background read.
pub(crate) fn post_bg_deadline(cell: &BgDeadline, d: Option<tokio::time::Instant>) {
    let mut g = match cell.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    *g = Some(d);
}

/// A recorded hijack.
pub(crate) struct Hijack(pub(crate) super::HijackFn);

impl std::fmt::Debug for Hijack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hijack")
    }
}

/// The handler's request body (Go `Request.Body`, through the
/// expect-continue wrapper when the request has one).
pub struct Body<'c> {
    pub(crate) io: &'c mut ConnIo,
    pub(crate) ex: &'c mut Exchange,
}

impl std::fmt::Debug for Body<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Body")
    }
}

impl Body<'_> {
    /// Go `Request.Body.Read(p)`.
    pub async fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        let (n, err) = self.read_err(p).await;
        self.ex.last_read_timeout = matches!(err, Some(Err::Net { timeout: true, .. }));
        (n, err.map(|e| e.read_error()))
    }

    /// Whether the last [`Body::read`] failed with an error whose Go
    /// `Timeout()` is true: `errors.As(err, &netErr) && netErr.Timeout()`
    /// on the error a read past the handler's read deadline returns
    /// (`ResponseController.SetReadDeadline`, main.go's 408), or a socket
    /// errno EAGAIN / ETIMEDOUT. Read it right after the read whose error
    /// it classifies (an `io.LimitReader` / `io.ReadAll` around the body
    /// hands that read's error on).
    pub fn read_timed_out(&self) -> bool {
        self.ex.last_read_timeout
    }

    /// [`super::ResponseWriter::write_timed_out`] once the handler's writer
    /// is dropped: a write of this connection stalled past
    /// [`super::ServerOptions::write_stall`] (not a Go API).
    pub fn write_timed_out(&self) -> bool {
        self.io.wtimeout
    }

    /// Go `r.Body = io.NopCloser(bytes.NewReader(b))` in a handler that
    /// read the body itself and hands the request on: every later
    /// [`Body::read`] returns `b` (then `io.EOF`), never the connection's
    /// bytes. The server's own handling of the request body (what it
    /// drains or refuses after the handler) is unchanged, as Go's is: it
    /// keeps the original body.
    pub fn set_body(&mut self, b: Zeroizing<Vec<u8>>) {
        self.ex.replaced = Some((b, 0));
    }

    /// `io.ReadAll(http.MaxBytesReader(w, r.Body, max))` on a body
    /// [`Body::set_body`] replaced and nothing has read yet, when it holds
    /// at most `max` bytes: the same bytes (that read hits neither the
    /// limit nor an error), handed over instead of copied; later reads
    /// return `io.EOF` as after that read. None otherwise (the caller
    /// reads as usual): no replaced body, one already read from, one past
    /// `max`, or after the handler's panic.
    pub fn take_replaced_within(&mut self, max: u64) -> Option<Zeroizing<Vec<u8>>> {
        if self.ex.resp.panicked.is_some() {
            return None;
        }
        let (b, off) = self.ex.replaced.as_mut()?;
        if *off != 0 || u64::try_from(b.len()).ok().is_none_or(|n| n > max) {
            return None;
        }
        Some(std::mem::take(b))
    }

    /// The status a Go `statusWriter` wrapping this request's
    /// `http.ResponseWriter` records: the first `WriteHeader` code, or
    /// 200 at the first `Write` before any, else 0. Only calls made
    /// through [`Body::writer`] count; the handler's [`super::Reply`] is
    /// not written yet.
    pub fn writer_status(&self) -> u16 {
        self.ex.resp.sw_status
    }

    /// Go `http.NewResponseController(w).SetReadDeadline(t)` before the
    /// handler writes anything: [`super::ResponseWriter::set_read_deadline`]
    /// without taking the writer, so the handler's [`super::Reply`] is
    /// still applied as a whole answer.
    pub fn set_read_deadline(&mut self, t: Option<tokio::time::Instant>) {
        if self.ex.resp.panicked.is_some() {
            return;
        }
        self.io.set_read_deadline(t);
        post_bg_deadline(&self.ex.bg_deadline, self.io.cr.deadline);
    }

    /// The handler's `http.ResponseWriter` for an answer it writes as it
    /// goes (Go's `Write`, `Flush`, `ResponseController.SetReadDeadline`).
    /// Once taken, the handler's [`super::Reply`] is the rest of its
    /// answer: its status is a `WriteHeader` call (superfluous once a
    /// header went out), its header entries are set into `w.Header()`
    /// (which only trailers still read), its body more writes;
    /// `whole_body` is ignored.
    pub fn writer(&mut self) -> super::ResponseWriter<'_> {
        self.ex.resp.streamed = true;
        self.io.keep_bufw_flushes();
        super::ResponseWriter::new(&mut *self.io, &mut *self.ex)
    }

    async fn read_err(&mut self, p: &mut [u8]) -> (usize, Option<Err>) {
        // After Go's panic (an invalid WriteHeader code) the handler never
        // runs on in Go: nothing is read, and no 100 Continue goes out.
        if self.ex.resp.panicked.is_some() {
            return (0, Some(Err::Text("http: handler panicked".to_string())));
        }
        // r.Body = io.NopCloser(bytes.NewReader(b)): bytes.Reader.Read.
        if let Some((b, off)) = self.ex.replaced.as_mut() {
            let rest = b.get(*off..).unwrap_or_default();
            if rest.is_empty() {
                return (0, Some(Err::Eof));
            }
            let n = rest.len().min(p.len());
            if let (Some(dst), Some(src)) = (p.get_mut(..n), rest.get(..n)) {
                dst.copy_from_slice(src);
            }
            *off = off.saturating_add(n);
            return (n, None);
        }
        // expectContinueReader.Read (server.go:990)
        if let Some(closed) = self.ex.ec {
            if closed {
                return (0, Some(Err::Text(ERR_BODY_READ_AFTER_CLOSE.to_string())));
            }
            if self.ex.can_write_continue {
                self.io.out_write(b"HTTP/1.1 100 Continue\r\n\r\n");
                self.io.flush().await;
                self.ex.can_write_continue = false;
            }
        }
        let Some(st) = self.ex.body.as_mut() else {
            // NoBody
            return (0, Some(Err::Eof));
        };
        // body.Read (transfer.go:848)
        if st.closed {
            return (0, Some(Err::Text(ERR_BODY_READ_AFTER_CLOSE.to_string())));
        }
        let (n, err, hit) = self.io.body_read_locked(st, p).await;
        if hit {
            start_background_read(self.io, self.ex);
        }
        (n, err)
    }

    /// The trailer after the body's end (`Request.Trailer`).
    pub fn trailer(&self) -> Option<&Header> {
        self.ex.body.as_ref().and_then(|b| b.trailer.as_ref())
    }

    /// Go `response.requestTooLarge` (server.go:566): what a
    /// `MaxBytesReader` on this request calls when its limit is hit.
    pub fn request_too_large(&mut self) {
        self.ex.request_body_limit_hit = true;
    }

    /// Go `w.(http.Hijacker).Hijack()` (server.go:2229, `hijackLocked`
    /// :318), G-W2: once the handler returns, the server writes nothing of
    /// its Reply (Go resets `bufw`), stops the background read and runs
    /// `f` with the connection and the bytes it read past the request;
    /// the connection is `f`'s from then on (the server never closes it).
    /// The request's context stays live until `f` returns, as Go's does
    /// until the hijacking handler returns. A second call is ignored (Go's
    /// second Hijack fails with `ErrHijacked`).
    pub fn hijack(&mut self, f: super::HijackFn) {
        if self.ex.hijack.is_none() {
            self.ex.hijack = Some(Hijack(f));
        }
    }
}

/// `onHitEOF` = `connReader.startBackgroundRead` (server.go:727): only
/// when no background byte is pending; it runs in the server loop, after
/// `cr.rwc.SetReadDeadline(time.Time{})` (the request's read deadline
/// never ends a background read; one the handler sets later does).
pub(crate) fn start_background_read(io: &mut ConnIo, ex: &mut Exchange) {
    if let Some(st) = ex.body.as_mut() {
        if !st.on_hit_eof {
            return;
        }
        st.on_hit_eof = false;
    }
    if io.cr.has_byte.is_none() {
        io.set_read_deadline(None);
        post_bg_deadline(&ex.bg_deadline, io.cr.deadline);
        ex.bg_start.store(true, Ordering::SeqCst);
    }
}

/// Go's `io.Reader` for async sources: a read returns a count and maybe
/// an error (`Eof` included).
pub trait AsyncGoReader: Send {
    fn read<'a>(
        &'a mut self,
        p: &'a mut [u8],
    ) -> impl Future<Output = (usize, Option<ReadError>)> + Send + 'a;
}

impl AsyncGoReader for Body<'_> {
    fn read<'a>(
        &'a mut self,
        p: &'a mut [u8],
    ) -> impl Future<Output = (usize, Option<ReadError>)> + Send + 'a {
        Body::read(self, p)
    }
}

impl<R: AsyncGoReader + ?Sized> AsyncGoReader for &mut R {
    fn read<'a>(
        &'a mut self,
        p: &'a mut [u8],
    ) -> impl Future<Output = (usize, Option<ReadError>)> + Send + 'a {
        (**self).read(p)
    }
}

/// Go `io.LimitReader(r, n)` (io.go:461): reads stop after n bytes
/// (`Eof`); longer input is never an error.
#[derive(Debug)]
pub struct Limit<R> {
    r: R,
    n: u64,
}

impl<R: AsyncGoReader> Limit<R> {
    pub fn new(r: R, n: u64) -> Self {
        Limit { r, n }
    }
}

impl<R: AsyncGoReader> AsyncGoReader for Limit<R> {
    async fn read<'a>(&'a mut self, p: &'a mut [u8]) -> (usize, Option<ReadError>) {
        {
            if self.n == 0 {
                return (0, Some(ReadError::Eof));
            }
            let max = usize::try_from(self.n).unwrap_or(usize::MAX);
            let p = if p.len() > max {
                p.get_mut(..max).unwrap_or_default()
            } else {
                p
            };
            let (n, err) = self.r.read(p).await;
            self.n = self.n.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
            (n, err)
        }
    }
}

/// Go `http.MaxBytesReader(w, r.Body, n)` (request.go:1209) on a
/// request's body: past n bytes the read fails with
/// "http: request body too large" and the server closes the
/// connection after the reply (`requestTooLarge`).
#[derive(Debug)]
pub struct MaxBytes<'b, 'c> {
    body: &'b mut Body<'c>,
    /// max bytes initially, for MaxBytesError
    i: u64,
    /// max bytes remaining
    n: u64,
    /// sticky error
    err: Option<ReadError>,
}

impl<'b, 'c> MaxBytes<'b, 'c> {
    pub fn new(body: &'b mut Body<'c>, n: u64) -> Self {
        MaxBytes {
            body,
            i: n,
            n,
            err: None,
        }
    }

    /// The limit it was made with (Go `MaxBytesError.Limit`).
    pub fn limit(&self) -> u64 {
        self.i
    }
}

impl AsyncGoReader for MaxBytes<'_, '_> {
    async fn read<'a>(&'a mut self, p: &'a mut [u8]) -> (usize, Option<ReadError>) {
        {
            if let Some(e) = &self.err {
                return (0, Some(e.clone()));
            }
            if p.is_empty() {
                return (0, None);
            }
            // If they asked for a 32KB byte read but only 5 bytes are
            // remaining, no need to read 32KB. 6 bytes will answer the
            // question of the whether we hit the limit or go past it.
            let want = usize::try_from(self.n.saturating_add(1)).unwrap_or(usize::MAX);
            let p = if p.len() > want {
                p.get_mut(..want).unwrap_or_default()
            } else {
                p
            };
            let (n, err) = self.body.read(p).await;
            let n64 = u64::try_from(n).unwrap_or(u64::MAX);
            if n64 <= self.n {
                self.n = self.n.saturating_sub(n64);
                self.err = err.clone();
                return (n, err);
            }
            let n = usize::try_from(self.n).unwrap_or(usize::MAX);
            self.n = 0;
            // The server code and client code both use maxBytesReader.
            // This "requestTooLarge" check is only used by the server
            // code.
            self.body.request_too_large();
            let e = ReadError::Other(MAX_BYTES_ERROR.to_string());
            self.err = Some(e.clone());
            (n, Some(e))
        }
    }
}

/// Go `io.ReadAll` (io.go:709): everything until `Eof` (not an error) or
/// the first other error, returned with the bytes read so far. Its read
/// sizes are Go's: a 512-byte slice, then once less than 1/16 of the
/// current slice is left, a new one of `append([]byte(nil),
/// make([]byte, next)...)`'s capacity, `next` = 256, 384, 576, ...
/// rounded up as growslice rounds it ([`go_roundupsize`]). Every buffer
/// is zeroed when it is dropped, the result included.
pub async fn read_all<R: AsyncGoReader + ?Sized>(
    r: &mut R,
) -> (Zeroizing<Vec<u8>>, Option<ReadError>) {
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut cap: usize = 512;
    let mut len: usize = 0;
    let mut next: usize = 256;
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    loop {
        let room = cap.saturating_sub(len);
        if buf.len() < room {
            // The old buffer is zeroed as it drops.
            buf = Zeroizing::new(vec![0u8; room]);
        }
        let dst = buf.get_mut(..room).unwrap_or_default();
        let (n, err) = r.read(dst).await;
        let n = n.min(room);
        zeroizing_extend(&mut out, dst.get(..n).unwrap_or_default());
        len = len.saturating_add(n);
        match err {
            Some(ReadError::Eof) => return (out, None),
            Some(e) => return (out, Some(e)),
            None => {}
        }
        if cap.saturating_sub(len) < cap.checked_div(16).unwrap_or(0) {
            // Move to the next intermediate slice.
            cap = go_roundupsize(next);
            len = 0;
            next = next.saturating_add(next.checked_div(2).unwrap_or(0));
        }
    }
}

/// Go's malloc size classes (internal/runtime/gc/sizeclasses.go
/// `SizeClassToSize`, Go 1.27.4).
const GO_SIZE_CLASSES: [usize; 67] = [
    8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320, 352,
    384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792, 2048,
    2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728,
    10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672,
    32768,
];

/// Go `roundupsize(size, noscan=true)` (runtime/msize.go:16): the
/// capacity growslice gives a byte slice of `size` grown from nil. Up to
/// `maxSmallSize - mallocHeaderSize` (32760) the smallest size class
/// that holds it, past it the next multiple of the 8 KiB page (an
/// overflow keeps `size`).
pub(crate) fn go_roundupsize(size: usize) -> usize {
    const PAGE: usize = 8192;
    if size <= 32768 - 8 {
        return GO_SIZE_CLASSES
            .iter()
            .copied()
            .find(|&c| c >= size)
            .unwrap_or(size);
    }
    match size.checked_add(PAGE - 1) {
        Some(s) => s & !(PAGE - 1),
        None => size,
    }
}

/// A recorded read result replayed to the sync form parser.
struct Replay<'a> {
    data: SliceReader<'a>,
    left: usize,
    err: Option<ReadError>,
}

impl crate::http::io::GoReader for Replay<'_> {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        if self.left == 0 {
            return (0, Some(self.err.clone().unwrap_or(ReadError::Eof)));
        }
        let (n, _) = self.data.read(p);
        self.left = self.left.saturating_sub(n);
        (n, None)
    }
}

/// Go `Request.ParseForm` (request.go:1350) on a request and its body;
/// `max_bytes` Some(n) = the handler set `r.Body = http.MaxBytesReader(w,
/// r.Body, n)` first (Go's 10 MiB cap is then off). The body is read as
/// `parsePostForm` reads it (only for an urlencoded POST / PUT / PATCH),
/// then [`crate::http::form::parse_form`] parses that read.
pub async fn parse_form(
    req: &Request,
    body: &mut Body<'_>,
    max_bytes: Option<u64>,
) -> (crate::http::form::Form, Option<String>) {
    let posts = matches!(req.method.as_slice(), b"POST" | b"PUT" | b"PATCH");
    let mut ct = req.header.get(b"Content-Type").to_vec();
    if ct.is_empty() {
        ct = b"application/octet-stream".to_vec();
    }
    let reads =
        posts && crate::http::form::parse_media_type(&ct).0 == b"application/x-www-form-urlencoded";
    let (data, err) = if !reads {
        (Zeroizing::new(Vec::new()), None)
    } else {
        match max_bytes {
            Some(n) => read_all(&mut MaxBytes::new(body, n)).await,
            // 10 MB is a lot of text.
            None => {
                read_all(&mut Limit::new(
                    &mut *body,
                    crate::http::form::MAX_FORM_SIZE.saturating_add(1),
                ))
                .await
            }
        }
    };
    let mut replay = Replay {
        data: SliceReader::new(&data),
        left: data.len(),
        err,
    };
    crate::http::form::parse_form(
        &req.method,
        &req.header,
        &req.url.raw_query,
        &mut replay,
        max_bytes.is_some(),
    )
}
