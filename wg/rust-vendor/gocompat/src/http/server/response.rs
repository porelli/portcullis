//! Writing a response, ported from Go 1.27.4's net/http/server.go:
//! `response.WriteHeader` (:1198), `response.write` (:1683) through the
//! handler's 2048-byte `bufio.Writer` (`bufferBeforeChunkingSize`,
//! bufio.go:665 `Writer.Write`), `chunkWriter.Write` / `close` (:377,
//! :409), `chunkWriter.writeHeader` (:1309) with `extraHeader` (:1280),
//! `writeStatusLine` (:1614) and `Header.writeSubset` (header.go:190),
//! `response.finishRequest` (:1718), `shouldReuseConnection` (:1750) and
//! `disableWriteContinue` (:578).
//!
//! A handler's [`crate::http::Answer`] is replayed as the Go handler made
//! it: `WriteHeader(status)` (none when the status is 0), then one
//! `Write` per recorded write size, then `finishRequest`.

use std::time::SystemTime;

use zeroize::Zeroizing;

use super::body::{Exchange, MAX_POST_HANDLER_READ_BYTES};
use super::conn_io::{zeroizing_extend, ConnIo};
use super::request::{foreach_header_element, has_token, header_values_contain_token, Request};
use crate::http::cookie::trim_string;
use crate::http::{canonical_mime_header_key, is_token, status_text, Header};

/// Go `bufferBeforeChunkingSize` (server.go:1640).
const BUFFER_BEFORE_CHUNKING_SIZE: usize = 2048;

/// Go `TrailerPrefix` (server.go:525).
const TRAILER_PREFIX: &[u8] = b"Trailer:";

/// The `response` fields of one request.
#[derive(Debug)]
pub(crate) struct RespState {
    method: Vec<u8>,
    is11: bool,
    at_least_10: bool,
    req_content_length: i64,
    pub(crate) wants10_keep_alive: bool,
    pub(crate) wants_close: bool,
    /// `w.conn.server.doKeepAlives()` (true unless the server disabled
    /// keep-alives; set by the server loop).
    pub(crate) keep_alives: bool,
    /// [`super::ServerOptions::shutdown`]: `doKeepAlives` is false once
    /// it is cancelled (read at `WriteHeader`).
    pub(crate) shutdown: Option<super::Ctx>,
    pub(crate) close_after_reply: bool,
    pub(crate) handler_done: bool,
    wrote_header: bool,
    status: u16,
    pub(crate) content_length: i64,
    written: i64,
    pub(crate) handler_header: Header,
    /// `cw.header`: the handler's header as of `WriteHeader`.
    cw_header: Option<Header>,
    cw_wrote_header: bool,
    chunking: bool,
    trailers: Vec<Vec<u8>>,
    /// `w.w`: zeroed as it empties (answer bodies can be secrets).
    wbuf: Zeroizing<Vec<u8>>,
    /// `Reply::whole_body`: `w.w` holds every write until `finishRequest`
    /// (no 2048-byte limit), so the body is framed as a short one is.
    pub(crate) whole_body: bool,
    /// The handler took its [`ResponseWriter`] (`Body::writer`).
    pub(crate) streamed: bool,
    /// The handler's Go panic through its [`ResponseWriter`] (an invalid
    /// `WriteHeader` code): the server logs it and closes, as Go's
    /// recovering `conn.serve` does.
    pub(crate) panicked: Option<String>,
    /// `w.w.err`: `w.w`'s sticky error (a write to the chunkWriter
    /// failed).
    wbuf_err: bool,
    /// A Go `statusWriter`'s `status` around the [`ResponseWriter`]
    /// ([`super::Body::writer_status`]).
    pub(crate) sw_status: u16,
}

impl RespState {
    pub(crate) fn new(req: &Request, h2_upgrade: bool) -> Self {
        RespState {
            method: req.method.clone(),
            is11: req.proto_at_least(1, 1),
            at_least_10: req.proto_at_least(1, 0),
            req_content_length: req.content_length,
            wants10_keep_alive: req.wants_http10_keep_alive(),
            wants_close: req.wants_close(),
            keep_alives: true,
            shutdown: None,
            close_after_reply: h2_upgrade,
            handler_done: false,
            wrote_header: false,
            status: 0,
            content_length: -1,
            written: 0,
            handler_header: Header::new(),
            cw_header: None,
            cw_wrote_header: false,
            chunking: false,
            trailers: Vec::new(),
            wbuf: Zeroizing::new(Vec::with_capacity(BUFFER_BEFORE_CHUNKING_SIZE)),
            whole_body: false,
            streamed: false,
            panicked: None,
            wbuf_err: false,
            sw_status: 0,
        }
    }
}

/// Go `bodyAllowedForStatus` (transfer.go:463).
fn body_allowed_for_status(code: u16) -> bool {
    !((100..=199).contains(&code) || code == 204 || code == 304)
}

/// Go `suppressedHeaders` (server.go:3998).
fn suppressed_headers(code: u16) -> &'static [&'static [u8]] {
    if code == 304 {
        return &[b"Content-Type", b"Content-Length", b"Transfer-Encoding"];
    }
    if !body_allowed_for_status(code) {
        return &[b"Content-Length", b"Transfer-Encoding"];
    }
    &[]
}

/// httpguts `ValidTrailerHeader` (httplex.go:177).
fn valid_trailer_header(name: &[u8]) -> bool {
    let name = canonical_mime_header_key(name);
    const BAD: &[&[u8]] = &[
        b"Authorization",
        b"Cache-Control",
        b"Connection",
        b"Content-Encoding",
        b"Content-Length",
        b"Content-Range",
        b"Content-Type",
        b"Expect",
        b"Host",
        b"Keep-Alive",
        b"Max-Forwards",
        b"Pragma",
        b"Proxy-Authenticate",
        b"Proxy-Authorization",
        b"Proxy-Connection",
        b"Range",
        b"Realm",
        b"Te",
        b"Trailer",
        b"Transfer-Encoding",
        b"Www-Authenticate",
    ];
    !(name.starts_with(b"If-") || BAD.contains(&name.as_slice()))
}

/// The first value under the key as given (Go `Header.get`).
fn hget<'h>(h: &'h Header, key: &[u8]) -> &'h [u8] {
    h.get_raw(key)
        .and_then(|v| v.first())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Go `Header.has` (header.go:62).
fn hhas(h: &Header, key: &[u8]) -> bool {
    h.contains_raw(key)
}

/// Go `writeStatusLine` (server.go:1614).
fn status_line(is11: bool, code: u16) -> Vec<u8> {
    let mut b = if is11 {
        b"HTTP/1.1 ".to_vec()
    } else {
        b"HTTP/1.0 ".to_vec()
    };
    let text = status_text(code);
    if text.is_empty() {
        b.extend_from_slice(format!("{code:03} status code {code}\r\n").as_bytes());
    } else {
        b.extend_from_slice(format!("{code} {text}\r\n").as_bytes());
    }
    b
}

/// Go `Header.writeSubset` (header.go:190): sorted keys, invalid names
/// dropped, CR / LF in values as spaces, values trimmed.
fn write_subset(io: &mut ConnIo, h: &Header, exclude: &[Vec<u8>]) {
    for (k, vv) in h.iter() {
        if exclude.iter().any(|e| e == k) {
            continue;
        }
        if !is_token(k) {
            continue;
        }
        for v in vv {
            let v: Vec<u8> = v
                .iter()
                .map(|&c| if c == b'\r' || c == b'\n' { b' ' } else { c })
                .collect();
            io.out_write(k);
            io.out_write(b": ");
            io.out_write(trim_string(&v));
            io.out_write(b"\r\n");
        }
    }
}

/// Go `extraHeader` (server.go:1262).
#[derive(Default)]
struct ExtraHeader {
    content_type: Vec<u8>,
    connection: Vec<u8>,
    transfer_encoding: Vec<u8>,
    date: Option<Vec<u8>>,
    content_length: Option<Vec<u8>>,
}

impl ExtraHeader {
    fn write(&self, io: &mut ConnIo) {
        if let Some(d) = &self.date {
            io.out_write(b"Date: ");
            io.out_write(d);
            io.out_write(b"\r\n");
        }
        if let Some(cl) = &self.content_length {
            io.out_write(b"Content-Length: ");
            io.out_write(cl);
            io.out_write(b"\r\n");
        }
        for (k, v) in [
            (b"Content-Type".as_slice(), &self.content_type),
            (b"Connection".as_slice(), &self.connection),
            (b"Transfer-Encoding".as_slice(), &self.transfer_encoding),
        ] {
            if !v.is_empty() {
                io.out_write(k);
                io.out_write(b": ");
                io.out_write(v);
                io.out_write(b"\r\n");
            }
        }
    }
}

/// The response writer of one request: the connection and the exchange.
pub(crate) struct W<'a> {
    pub(crate) io: &'a mut ConnIo,
    pub(crate) ex: &'a mut Exchange,
}

impl W<'_> {
    fn r(&mut self) -> &mut RespState {
        &mut self.ex.resp
    }

    /// Go `response.disableWriteContinue` (server.go:578).
    pub(crate) fn disable_write_continue(&mut self, skip_drain: bool) {
        if self.ex.ec.is_none() {
            return;
        }
        if self.ex.can_write_continue {
            self.ex.can_write_continue = false;
            if skip_drain {
                // Make sure that the connection will not be reused by
                // sending "Connection: close" header in the response.
                self.ex.resp.close_after_reply = true;
                // Ensure that the body will not be drained in Close.
                self.ex.ec = Some(true);
            }
        }
    }

    /// Go `response.WriteHeader` (server.go:1198). Codes outside
    /// 100-999 are Go's panic: refused here (the caller closes).
    pub(crate) async fn write_header(&mut self, code: u16) -> Result<(), String> {
        if self.ex.resp.wrote_header {
            self.io.logf("http: superfluous response.WriteHeader call");
            return Ok(());
        }
        if !(100..=999).contains(&code) {
            return Err(format!("invalid WriteHeader code {code}"));
        }
        // Sending a 100 Continue or any non-1XX header disables the
        // automatically-sent 100 Continue from Request.Body.Read. If it
        // is a final response (200 or higher), we skip draining the
        // request body, which the client will never send.
        if code == 100 || code >= 200 {
            self.disable_write_continue(code >= 200);
        }
        // Handle informational headers.
        if (100..=199).contains(&code) && code != 101 {
            let line = status_line(self.ex.resp.is11, code);
            self.io.out_write(&line);
            let h = self.ex.resp.handler_header.clone();
            write_subset(
                self.io,
                &h,
                &[b"Content-Length".to_vec(), b"Transfer-Encoding".to_vec()],
            );
            self.io.out_write(b"\r\n");
            self.io.flush().await;
            return Ok(());
        }
        let r = &mut self.ex.resp;
        r.wrote_header = true;
        r.status = code;
        r.cw_header = Some(r.handler_header.clone());
        let cl = hget(&r.handler_header, b"Content-Length").to_vec();
        if !cl.is_empty() {
            match crate::strconv::parse_int(&cl, 10, 64) {
                Ok(v) if v >= 0 => r.content_length = v,
                _ => {
                    self.io.logf(&format!(
                        "http: invalid Content-Length of {}",
                        crate::strconv::quote_bytes(&cl)
                    ));
                    r.handler_header.del(b"Content-Length");
                }
            }
        }
        Ok(())
    }

    /// Go `response.Write` (server.go:1674) as the server's replay uses
    /// it: the Go error is not needed there.
    pub(crate) async fn write(&mut self, data: &[u8]) -> Result<(), String> {
        self.write_go(data).await.map(|_| ())
    }

    /// Go `response.Write` (server.go:1674): Err = Go's panic (an invalid
    /// implicit `WriteHeader`, never: 200), Ok = Go's `(n, err)`.
    pub(crate) async fn write_go(
        &mut self,
        data: &[u8],
    ) -> Result<Result<usize, WriteError>, String> {
        if self.ex.can_write_continue {
            // Body reader wants to write 100 Continue but hasn't yet.
            // Tell it not to.
            self.disable_write_continue(true);
        }
        if !self.ex.resp.wrote_header {
            self.write_header(200).await?;
        }
        if data.is_empty() {
            return Ok(Ok(0));
        }
        if !body_allowed_for_status(self.ex.resp.status) {
            return Ok(Err(WriteError::BodyNotAllowed));
        }
        let r = self.r();
        r.written = r
            .written
            .saturating_add(i64::try_from(data.len()).unwrap_or(i64::MAX));
        if r.content_length != -1 && r.written > r.content_length {
            return Ok(Err(WriteError::ContentLength));
        }
        // bufio.Writer.Write (bufio.go:665)
        let mut p = data;
        // Reply::whole_body: everything stays buffered until finishRequest
        // (the loop never runs, so nothing reaches the chunkWriter early).
        while !self.ex.resp.whole_body
            && !self.ex.resp.wbuf_err
            && p.len() > BUFFER_BEFORE_CHUNKING_SIZE.saturating_sub(self.ex.resp.wbuf.len())
        {
            let n;
            if self.ex.resp.wbuf.is_empty() {
                // Large write, empty buffer. Write directly from p to
                // avoid copy.
                if !self.cw_write(p).await {
                    self.ex.resp.wbuf_err = true;
                }
                n = p.len();
            } else {
                n = BUFFER_BEFORE_CHUNKING_SIZE.saturating_sub(self.ex.resp.wbuf.len());
                let (head, _) = p.split_at(n.min(p.len()));
                zeroizing_extend(&mut self.ex.resp.wbuf, head);
                self.flush_w().await;
            }
            p = p.get(n..).unwrap_or_default();
        }
        if self.ex.resp.wbuf_err {
            return Ok(Err(WriteError::Conn));
        }
        zeroizing_extend(&mut self.ex.resp.wbuf, p);
        Ok(Ok(data.len()))
    }

    /// `w.w.Flush()`: false once `w.w` holds an error (sticky).
    async fn flush_w(&mut self) -> bool {
        if self.ex.resp.wbuf_err {
            return false;
        }
        if self.ex.resp.wbuf.is_empty() {
            return true;
        }
        let buf = std::mem::replace(
            &mut self.ex.resp.wbuf,
            Zeroizing::new(Vec::with_capacity(BUFFER_BEFORE_CHUNKING_SIZE)),
        );
        if !self.cw_write(&buf).await {
            self.ex.resp.wbuf_err = true;
        }
        // buf drops here, zeroed.
        !self.ex.resp.wbuf_err
    }

    /// Go `chunkWriter.Write` (server.go:377): false = its error (the
    /// connection's write failed).
    async fn cw_write(&mut self, p: &[u8]) -> bool {
        if !self.ex.resp.cw_wrote_header {
            self.cw_write_header(p).await;
        }
        if self.ex.resp.method == b"HEAD" {
            // Eat writes (`len(p), nil`, whatever the head's write did).
            self.io.flush_due().await;
            return true;
        }
        let chunking = self.ex.resp.chunking;
        if chunking {
            self.io.out_write(format!("{:x}\r\n", p.len()).as_bytes());
        }
        self.io.out_write_bytes(p);
        if chunking {
            self.io.out_write(b"\r\n");
        }
        self.io.flush_due().await;
        if self.io.werr {
            // A failed write now, or bufio's sticky error from an earlier
            // one: `cw.res.conn.rwc.Close()`.
            self.io.close_stream();
            return false;
        }
        true
    }

    /// Go `chunkWriter.close` (server.go:409).
    async fn cw_close(&mut self) {
        if !self.ex.resp.cw_wrote_header {
            self.cw_write_header(&[]).await;
        }
        if self.ex.resp.chunking {
            // zero chunk to mark EOF
            self.io.out_write(b"0\r\n");
            if let Some(t) = self.final_trailers() {
                // Header.Write: the same wire form.
                write_subset(self.io, &t, &[]);
            }
            // final blank line after the trailers (whether present or not)
            self.io.out_write(b"\r\n");
        }
        self.io.flush_due().await;
    }

    /// Go `response.FlushError` (server.go:1784) with `chunkWriter.flush`
    /// (:402): the implicit `WriteHeader(200)`, `w.w` to the chunkWriter,
    /// the header if none went out (no body seen: no Content-Length,
    /// chunked on HTTP/1.1), then `conn.bufw` to the socket.
    pub(crate) async fn flush_go(&mut self) -> Result<Result<(), WriteError>, String> {
        if !self.ex.resp.wrote_header {
            self.write_header(200).await?;
        }
        let ok = self.flush_w().await;
        if !self.ex.resp.cw_wrote_header {
            self.cw_write_header(&[]).await;
        }
        self.io.flush().await;
        if !ok || self.io.werr {
            return Ok(Err(WriteError::Conn));
        }
        Ok(Ok(()))
    }

    /// Go `response.finalTrailers` (server.go:531).
    fn final_trailers(&self) -> Option<Header> {
        let r = &self.ex.resp;
        let mut t: Option<Header> = None;
        for (k, vv) in r.handler_header.iter() {
            if let Some(kk) = k.strip_prefix(TRAILER_PREFIX) {
                t.get_or_insert_with(Header::new)
                    .insert_raw(kk.to_vec(), vv.clone());
            }
        }
        for k in &r.trailers {
            let t = t.get_or_insert_with(Header::new);
            for v in r.handler_header.get_raw(k).unwrap_or_default() {
                t.add(k, v);
            }
        }
        t
    }

    /// Go `chunkWriter.writeHeader` (server.go:1309); `p` is the first
    /// chunk of the body.
    async fn cw_write_header(&mut self, p: &[u8]) {
        if self.ex.resp.cw_wrote_header {
            return;
        }
        self.ex.resp.cw_wrote_header = true;
        let is_head = self.ex.resp.method == b"HEAD";
        let is_connect = self.ex.resp.method == b"CONNECT";

        // The header is always owned here: a replayed handler's map is
        // cloned at WriteHeader (Go clones when the handler called
        // Header(); a handler that never did has an empty map, written
        // the same).
        let mut header = self
            .ex
            .resp
            .cw_header
            .take()
            .unwrap_or_else(|| self.ex.resp.handler_header.clone());
        let mut exclude: Vec<Vec<u8>> = Vec::new();
        let mut set = ExtraHeader::default();

        // Don't write out the fake "Trailer:foo" keys. See TrailerPrefix.
        let mut trailers = false;
        for (k, _) in header.iter() {
            if k.starts_with(TRAILER_PREFIX) {
                exclude.push(k.clone());
                trailers = true;
            }
        }
        let mut declared: Vec<Vec<u8>> = Vec::new();
        for v in header.get_raw(b"Trailer").unwrap_or_default() {
            trailers = true;
            foreach_header_element(v, |k| {
                // declareTrailer (server.go:555)
                let k = canonical_mime_header_key(k);
                if valid_trailer_header(&k) {
                    declared.push(k);
                }
            });
        }
        self.ex.resp.trailers.extend(declared);

        let te = hget(&header, b"Transfer-Encoding").to_vec();
        let has_te = !te.is_empty();

        let status = self.ex.resp.status;
        // If the handler is done but never sent a Content-Length
        // response header and this is our first (and last) write, set
        // it, even to zero.
        if self.ex.resp.handler_done
            && !trailers
            && !has_te
            && body_allowed_for_status(status)
            && !hhas(&header, b"Content-Length")
            && (!is_head || !p.is_empty())
        {
            self.ex.resp.content_length = i64::try_from(p.len()).unwrap_or(i64::MAX);
            set.content_length = Some(p.len().to_string().into_bytes());
        }

        // If this was an HTTP/1.0 request with keep-alive and we sent a
        // Content-Length back, we can make this a keep-alive response.
        // Server.doKeepAlives (server.go:3643): off while shutting down.
        let keep_alives = self.ex.resp.keep_alives
            && !self
                .ex
                .resp
                .shutdown
                .as_ref()
                .is_some_and(super::Ctx::is_done);
        if self.ex.resp.wants10_keep_alive && keep_alives {
            let sent_length = !hget(&header, b"Content-Length").is_empty();
            if sent_length && hget(&header, b"Connection") == b"keep-alive" {
                self.ex.resp.close_after_reply = false;
            }
        }

        // Check for an explicit (and valid) Content-Length header.
        let mut has_cl = self.ex.resp.content_length != -1;

        if self.ex.resp.wants10_keep_alive
            && (is_head || has_cl || !body_allowed_for_status(status))
        {
            if !header.contains_raw(b"Connection") {
                set.connection = b"keep-alive".to_vec();
            }
        } else if !self.ex.resp.is11 || self.ex.resp.wants_close {
            self.ex.resp.close_after_reply = true;
        }

        if hget(&header, b"Connection") == b"close" || !keep_alives {
            self.ex.resp.close_after_reply = true;
        }

        // If the client wanted a 100-continue but we never sent it to
        // them (or, more strictly: we never finished reading their
        // request body), don't reuse this connection.
        if self.ex.ec.is_some() && self.ex.body.as_ref().is_some_and(|b| b.body_remains()) {
            self.ex.resp.close_after_reply = true;
        }

        if is_connect {
            // Don't reuse a connection after a CONNECT, even if we reject it.
            self.ex.resp.close_after_reply = true;
        }

        if self.ex.request_body_limit_hit {
            self.ex.resp.close_after_reply = true;
        }

        // Consume the unread body so the next request can be read.
        if self.ex.resp.req_content_length != 0
            && self.ex.body.is_some()
            && !self.ex.resp.close_after_reply
        {
            let mut discard = false;
            let mut too_big = false;
            if let Some(st) = self.ex.body.as_ref() {
                if st.closed {
                    if !st.saw_eof {
                        // Body was closed in handler with non-EOF error.
                        self.ex.resp.close_after_reply = true;
                    }
                } else if st.unread_data_size() >= MAX_POST_HANDLER_READ_BYTES {
                    too_big = true;
                } else {
                    discard = true;
                }
            }
            if discard {
                if let Some(mut st) = self.ex.body.take() {
                    // A background read this would start is aborted by
                    // finishRequest straight after: not started here.
                    let _ = self.io.body_close(&mut st).await;
                    if st.early_close {
                        self.ex.resp.close_after_reply = true;
                    }
                    self.ex.body = Some(st);
                }
            }
            if too_big {
                self.ex.request_body_limit_hit = true;
                header.del(b"Connection");
                set.connection = b"close".to_vec();
            }
        }

        let code = status;
        if body_allowed_for_status(code) {
            // If no content type, apply sniffing algorithm to body.
            let have_type = header.contains_raw(b"Content-Type");
            // If the Content-Encoding was set and is non-blank, we
            // shouldn't sniff the body. See Issue 31753.
            let has_ce = !header.get(b"Content-Encoding").is_empty();
            if !has_ce && !have_type && !has_te && !p.is_empty() {
                set.content_type = crate::http::sniff::detect_content_type(p)
                    .as_bytes()
                    .to_vec();
            }
        } else {
            for k in suppressed_headers(code) {
                header.del(k);
            }
        }

        if !hhas(&header, b"Date") {
            set.date = Some(crate::log::http_date(SystemTime::now()).into_bytes());
        }

        if has_cl && has_te && te != b"identity" {
            self.io.logf(&format!(
                "http: WriteHeader called with both Transfer-Encoding of {} and a Content-Length of {}",
                crate::strconv::quote_bytes(&te),
                self.ex.resp.content_length
            ));
            header.del(b"Content-Length");
            has_cl = false;
        }

        let is_successful_connect = is_connect && (200..300).contains(&code);
        if is_successful_connect {
            // Tunnel established, connection is no longer HTTP.
            header.del(b"Transfer-Encoding");
            header.del(b"Content-Length");
            set.content_length = None;
        } else if is_head || !body_allowed_for_status(code) || code == 204 {
            // Response has no body.
            header.del(b"Transfer-Encoding");
        } else if has_cl {
            // Content-Length has been provided, so no chunking is to be done.
            header.del(b"Transfer-Encoding");
        } else if self.ex.resp.is11 {
            if has_te && te == b"identity" {
                self.ex.resp.chunking = false;
                self.ex.resp.close_after_reply = true;
                header.del(b"Transfer-Encoding");
            } else {
                // HTTP/1.1 or greater: use chunked transfer encoding to
                // avoid closing the connection at EOF.
                self.ex.resp.chunking = true;
                set.transfer_encoding = b"chunked".to_vec();
                if has_te && te == b"chunked" {
                    // We will send the chunked Transfer-Encoding header later.
                    header.del(b"Transfer-Encoding");
                }
            }
        } else {
            // HTTP version < 1.1: cannot do chunked transfer encoding
            // and we don't know the Content-Length so signal EOF by
            // closing connection.
            self.ex.resp.close_after_reply = true;
            header.del(b"Transfer-Encoding"); // in case already set
        }

        // Cannot use Content-Length with non-identity Transfer-Encoding.
        if self.ex.resp.chunking {
            header.del(b"Content-Length");
        }
        if !self.ex.resp.at_least_10 {
            return;
        }

        if self.ex.request_body_limit_hit {
            self.ex.resp.close_after_reply = true;
        }

        // Only override the Connection header if it is not a successful
        // protocol switch response.
        let protocol_switch = code == 101
            && !header.get(b"Upgrade").is_empty()
            && header_values_contain_token(
                header.get_raw(b"Connection").unwrap_or_default(),
                b"Upgrade",
            );
        let del_connection_header = self.ex.resp.close_after_reply
            && (!keep_alives || !has_token(hget(&header, b"Connection"), b"close"))
            && !protocol_switch;
        if del_connection_header {
            header.del(b"Connection");
            if self.ex.resp.is11 && !is_successful_connect {
                set.connection = b"close".to_vec();
            } else {
                set.connection = Vec::new();
            }
        }

        let line = status_line(self.ex.resp.is11, code);
        self.io.out_write(&line);
        write_subset(self.io, &header, &exclude);
        set.write(self.io);
        self.io.out_write(b"\r\n");
        self.ex.resp.cw_header = Some(header);
    }

    /// Go `response.finishRequest` (server.go:1718), with the body's
    /// last Close.
    pub(crate) async fn finish_request(&mut self) -> Result<(), String> {
        self.ex.resp.handler_done = true;
        if !self.ex.resp.wrote_header {
            self.write_header(200).await?;
        }
        self.flush_w().await;
        self.cw_close().await;
        self.io.flush().await;
        // abortPendingRead + registerOnHitEOF(nil): the server loop
        // stopped the background read when the handler returned.
        if let Some(st) = self.ex.body.as_mut() {
            st.on_hit_eof = false;
        }
        if self.ex.can_write_continue {
            self.disable_write_continue(true);
        }
        // Close the body (regardless of w.closeAfterReply) so we can
        // re-use its bufio.Reader later safely.
        if let Some(mut st) = self.ex.body.take() {
            let _ = self.io.body_close(&mut st).await;
            self.ex.body = Some(st);
        }
        Ok(())
    }

    /// Go `response.shouldReuseConnection` (server.go:1750).
    pub(crate) fn should_reuse_connection(&self) -> bool {
        let r = &self.ex.resp;
        if r.close_after_reply || self.ex.request_body_limit_hit {
            return false;
        }
        if r.method != b"HEAD"
            && r.content_length != -1
            && body_allowed_for_status(r.status)
            && r.content_length != r.written
        {
            // Did not write enough. Avoid getting out of sync.
            return false;
        }
        // There was some error writing to the underlying connection
        // during the request, so don't re-use this conn.
        if self.io.werr {
            return false;
        }
        !self.closed_request_body_early()
    }

    /// Go `response.closedRequestBodyEarly` (server.go:1776).
    pub(crate) fn closed_request_body_early(&self) -> bool {
        self.ex.body.as_ref().is_some_and(|b| b.early_close)
    }
}

/// The errors of [`ResponseWriter::write`] / [`ResponseWriter::flush`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// Go `http.ErrBodyNotAllowed` (HEAD aside: a 1xx, 204 or 304 status).
    BodyNotAllowed,
    /// Go `http.ErrContentLength`: more than the declared Content-Length.
    ContentLength,
    /// Go `http.ErrHijacked`.
    Hijacked,
    /// The connection's write failed (Go's `*net.OpError`, sticky).
    Conn,
    /// The handler's earlier call was a Go panic (an invalid
    /// `WriteHeader` code): Go's handler would not have run on; nothing is
    /// written, and the server closes the connection once it returns.
    Panicked,
}

impl WriteError {
    /// Go's `err.Error()` for the first three; the last two are this
    /// port's (Go's carries the socket error's text / is a panic).
    pub fn text(self) -> &'static str {
        match self {
            WriteError::BodyNotAllowed => {
                "http: request method or response status code does not allow body"
            }
            WriteError::ContentLength => "http: wrote more than the declared Content-Length",
            WriteError::Hijacked => "http: connection has been hijacked",
            WriteError::Conn => "http: connection write failed",
            WriteError::Panicked => "http: handler panicked",
        }
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

/// A handler's `http.ResponseWriter` for an answer it writes as it goes
/// ([`super::Body::writer`]): Go's `Header()`, `WriteHeader`, `Write`,
/// `Flush` (`http.Flusher` / `ResponseController.Flush`) and
/// `ResponseController.SetReadDeadline`, on the connection itself, with
/// Go's framing (a Flush before any body: no Content-Length, chunked on
/// HTTP/1.1), the header snapshot at `WriteHeader` (explicit or the first
/// Write's), the 2048-byte `w.w` and `conn.bufw`'s 4 KiB flushes.
pub struct ResponseWriter<'b> {
    w: W<'b>,
}

impl std::fmt::Debug for ResponseWriter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResponseWriter")
    }
}

impl<'b> ResponseWriter<'b> {
    pub(crate) fn new(io: &'b mut ConnIo, ex: &'b mut Exchange) -> Self {
        ResponseWriter { w: W { io, ex } }
    }

    fn panicked(&self) -> bool {
        self.w.ex.resp.panicked.is_some()
    }

    /// Go `w.Header()`: the handler's header map. What is set after the
    /// header went out (`WriteHeader`, explicit or implicit) is not sent,
    /// except trailers (`Trailer:`-prefixed keys, and the keys the
    /// `Trailer` header declared).
    pub fn header(&mut self) -> &mut Header {
        &mut self.w.ex.resp.handler_header
    }

    /// Go `w.WriteHeader(code)` (server.go:1198): a code outside 100-999
    /// is Go's panic (see [`WriteError::Panicked`]).
    pub async fn write_header(&mut self, code: u16) {
        if self.panicked() {
            return;
        }
        if self.w.ex.resp.sw_status == 0 {
            self.w.ex.resp.sw_status = code;
        }
        if self.w.ex.hijack.is_some() {
            self.w
                .io
                .logf("http: response.WriteHeader on hijacked connection");
            return;
        }
        if let Err(msg) = self.w.write_header(code).await {
            self.w.ex.resp.panicked = Some(msg);
        }
    }

    /// Go `w.Write(p)` (server.go:1674): `Ok(len)` or Go's error.
    pub async fn write(&mut self, p: &[u8]) -> Result<usize, WriteError> {
        if self.panicked() {
            return Err(WriteError::Panicked);
        }
        if self.w.ex.resp.sw_status == 0 {
            self.w.ex.resp.sw_status = 200;
        }
        if self.w.ex.hijack.is_some() {
            if !p.is_empty() {
                self.w
                    .io
                    .logf("http: response.Write on hijacked connection");
            }
            return Err(WriteError::Hijacked);
        }
        match self.w.write_go(p).await {
            Ok(r) => r,
            Err(msg) => {
                self.w.ex.resp.panicked = Some(msg);
                Err(WriteError::Panicked)
            }
        }
    }

    /// Go `ResponseController.Flush()` = `response.FlushError`
    /// (server.go:1784); `http.Flusher.Flush()` is the same call with the
    /// error dropped.
    pub async fn flush(&mut self) -> Result<(), WriteError> {
        if self.panicked() {
            return Err(WriteError::Panicked);
        }
        if self.w.ex.hijack.is_some() {
            return Err(WriteError::Hijacked);
        }
        match self.w.flush_go().await {
            Ok(r) => r,
            Err(msg) => {
                self.w.ex.resp.panicked = Some(msg);
                Err(WriteError::Panicked)
            }
        }
    }

    /// Go `ResponseController.SetReadDeadline(t)` =
    /// `c.rwc.SetReadDeadline(t)` (server.go:501; None = the zero time,
    /// no deadline), clamped like every deadline of the connection. It
    /// holds for the handler's next body reads and for a background read
    /// already started (past it, that read fails and cancels the
    /// request's context: [`super::Request::client_gone`]).
    pub fn set_read_deadline(&mut self, t: Option<tokio::time::Instant>) {
        if self.panicked() {
            return;
        }
        self.w.io.set_read_deadline(t);
        super::body::post_bg_deadline(&self.w.ex.bg_deadline, self.w.io.cr.deadline);
    }

    /// Whether a write to the connection failed because it made no
    /// progress for [`super::ServerOptions::write_stall`] (not a Go API;
    /// the connection is then dead, its context cancelled). Read it after
    /// a failed [`ResponseWriter::write`] / [`ResponseWriter::flush`].
    pub fn write_timed_out(&self) -> bool {
        self.w.io.wtimeout
    }
}
