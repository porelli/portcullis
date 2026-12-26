//! Go's `http.Transport` (transport.go) and `http.Client` (client.go): the
//! connection with its bufio reader, the idle pool, `roundTrip` and
//! `Client.do`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::request::{request_bytes_as, Request, SecretHeader};
use super::resolve::{addr_text, dial_tcp, os_text};
use super::response::{read_response, BodyKind, BodyStream, Response};
use super::{push_secret, ClientError};

/// bufio's default size (transport.go readBufferSize).
pub(super) const BUF_SIZE: usize = 4096;
/// `DefaultMaxHeaderBytes`-shaped transport limit (10 MiB).
pub(super) const MAX_RESPONSE_HEADER: i64 = 10 << 20;
/// Go's `errTimeout` (transport.go), for `ResponseHeaderTimeout`.
const RESPONSE_HEADER_TIMEOUT_TEXT: &str = "net/http: timeout awaiting response headers";

/// The transport's settings: Go's `http.Transport` fields the ports use.
/// `Default` is enroll's (vault/api's cleanhttp.DefaultPooledTransport,
/// also its Keycloak transport).
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The component the port's own refusals name ("enroll", "mcp-gate").
    pub name: &'static str,
    /// The service those refusals name ("Vault", "Keycloak").
    pub service: &'static str,
    /// The dialer's `Timeout`.
    pub dial_timeout: Duration,
    /// The dialer's keep-alive idle time (Go `KeepAlive`; Go's default 0
    /// means 15 s).
    pub keep_alive: Duration,
    /// `DisableCompression`: no `Accept-Encoding: gzip`, no gunzip.
    pub disable_compression: bool,
    /// `MaxIdleConns` (0 = no limit): past it the oldest idle connection
    /// is closed.
    pub max_idle_conns: usize,
    /// `MaxIdleConnsPerHost` (0 = Go's `DefaultMaxIdleConnsPerHost`, 2):
    /// past it a returned connection is closed.
    pub max_idle_conns_per_host: usize,
    /// `IdleConnTimeout` (zero = no limit).
    pub idle_conn_timeout: Duration,
    /// `ResponseHeaderTimeout`, from the end of the request's write.
    pub response_header_timeout: Option<Duration>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            name: "enroll",
            service: "Vault",
            dial_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(30),
            disable_compression: false,
            max_idle_conns: 100,
            // `runtime.GOMAXPROCS(0) + 1` (cleanhttp's MaxIdleConnsPerHost).
            max_idle_conns_per_host: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .saturating_add(1),
            idle_conn_timeout: Duration::from_secs(90),
            response_header_timeout: None,
        }
    }
}

/// A bufio read error.
#[derive(Debug, Clone)]
pub(super) enum RdErr {
    Eof,
    Deadline,
    /// persistConn.Read past the header limit.
    Limit,
    BufferFull,
    Os(String),
}

impl RdErr {
    pub(super) fn text(&self) -> Vec<u8> {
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
    pub(super) fn into_err(self) -> ClientError {
        match self {
            RdErr::Deadline => ClientError::Deadline,
            e => ClientError::Text(e.text()),
        }
    }
}

/// io.ErrUnexpectedEOF for io.EOF.
pub(super) fn no_eof(e: RdErr) -> ClientError {
    match e {
        RdErr::Eof => ClientError::text_of("unexpected EOF"),
        e => e.into_err(),
    }
}

/// One TCP connection with Go's bufio.Reader in front of it.
pub(super) struct Conn {
    s: TcpStream,
    local: String,
    peer: String,
    buf: Zeroizing<Vec<u8>>,
    pub(super) r: usize,
    w: usize,
    pub(super) err: Option<RdErr>,
    pub(super) saw_eof: bool,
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

    pub(super) fn buffered(&self) -> usize {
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

    /// chunkedReader.chunkHeaderAvailable: a whole line is buffered.
    pub(super) fn line_buffered(&self) -> bool {
        self.window().contains(&b'\n')
    }

    /// bufio.ReadSlice: the bytes up to and including `delim`, or the
    /// bytes so far with the error (BufferFull when 4096 bytes hold none).
    pub(super) async fn read_slice(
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
    pub(super) async fn read_line(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<(Vec<u8>, bool), RdErr> {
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

    pub(super) async fn read_byte(&mut self, deadline: Option<Instant>) -> Result<u8, RdErr> {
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
    pub(super) async fn peek(
        &mut self,
        n: usize,
        deadline: Option<Instant>,
    ) -> (Vec<u8>, Option<RdErr>) {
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

    pub(super) fn discard(&mut self, n: usize) {
        self.r = self.r.saturating_add(n).min(self.w);
    }

    /// bufio.Read into `out`, at most `max` bytes: Ok(0) never (an error instead).
    pub(super) async fn read_into(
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

struct Idle {
    conn: Conn,
    since: Instant,
}

/// Go's http.Client over its http.Transport: the settings and the idle
/// pool, shared by every clone.
#[derive(Clone)]
pub struct Client {
    cfg: Arc<ClientConfig>,
    idle: Arc<Mutex<Vec<Idle>>>,
}

impl Default for Client {
    fn default() -> Self {
        Client::new(ClientConfig::default())
    }
}

/// A transport error before or while the request was sent: the error,
/// and whether the reused-connection retry applies.
struct RtFail {
    err: ClientError,
    retry: bool,
}

impl Client {
    pub fn new(cfg: ClientConfig) -> Client {
        Client {
            cfg: Arc::new(cfg),
            idle: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    fn per_host(&self) -> usize {
        match self.cfg.max_idle_conns_per_host {
            0 => 2,
            n => n,
        }
    }

    /// Drops the idle connections past `IdleConnTimeout` (Go's idle timer
    /// closes them).
    fn expire(&self, idle: &mut Vec<Idle>) {
        let t = self.cfg.idle_conn_timeout;
        if t.is_zero() {
            return;
        }
        let now = Instant::now();
        idle.retain(|i| now.saturating_duration_since(i.since) < t);
    }

    /// tryPutIdleConn: refused past `MaxIdleConnsPerHost`; past
    /// `MaxIdleConns` the oldest idle connection goes.
    pub(super) fn put_idle(&self, conn: Conn) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        self.expire(&mut idle);
        let same = idle.iter().filter(|i| i.conn.key == conn.key).count();
        if same >= self.per_host() {
            return;
        }
        idle.push(Idle {
            conn,
            since: Instant::now(),
        });
        let max = self.cfg.max_idle_conns;
        if max != 0 && idle.len() > max {
            idle.remove(0);
        }
    }

    /// The number of idle connections (tests).
    pub fn idle_count(&self) -> usize {
        self.idle.lock().map(|i| i.len()).unwrap_or(0)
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
        self.expire(&mut idle);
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
    ) -> Result<Conn, ClientError> {
        let s = dial_tcp(
            host,
            port,
            key,
            deadline,
            self.cfg.dial_timeout,
            self.cfg.keep_alive,
        )
        .await?;
        Ok(Conn::new(s, key.to_vec()))
    }

    /// Transport.roundTrip for an http:// request.
    pub async fn round_trip(
        &self,
        req: &Request,
        deadline: Option<Instant>,
    ) -> Result<Response, ClientError> {
        self.round_trip_as(req.method, req, deadline).await
    }

    /// [`Client::round_trip`] with `method` in place of `req.method`.
    async fn round_trip_as(
        &self,
        method: &str,
        req: &Request,
        deadline: Option<Instant>,
    ) -> Result<Response, ClientError> {
        let scheme = req.url.scheme.as_slice();
        if scheme != b"http" && scheme != b"https" {
            return Err(bad_string("unsupported protocol scheme", scheme));
        }
        // validateHeaders: "net/http: invalid header field name / value".
        // The secret slots are header fields to Go too.
        let secret = req
            .secret_header
            .iter()
            .map(|h| -> (&[u8], &[Vec<u8>]) { (h.key, std::slice::from_ref(&*h.value)) });
        let plain = req
            .header
            .iter()
            .map(|(k, vals)| -> (&[u8], &[Vec<u8>]) { (k.as_slice(), vals.as_slice()) });
        for (k, vals) in plain.chain(secret) {
            if !crate::http::header::valid_field_name(k) {
                return Err(ClientError::Text(
                    format!(
                        "net/http: invalid header field name {}",
                        crate::strconv::quote_bytes(k)
                    )
                    .into_bytes(),
                ));
            }
            if vals
                .iter()
                .any(|v| !crate::http::header::valid_field_value(v))
            {
                return Err(ClientError::Text(
                    format!(
                        "net/http: invalid header field value for {}",
                        crate::strconv::quote_bytes(k)
                    )
                    .into_bytes(),
                ));
            }
        }
        if req.url.host.is_empty() {
            return Err(ClientError::text_of("http: no Host in request URL"));
        }
        let (name, service) = (self.cfg.name, self.cfg.service);
        if scheme == b"https" {
            return Err(ClientError::Text(
                format!("{name}: https {service} addresses are not supported").into_bytes(),
            ));
        }
        let host = req.url.hostname().to_vec();
        if !host.is_ascii() {
            return Err(ClientError::Text(
                format!("{name}: non-ASCII {service} host names are not supported").into_bytes(),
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
        // requestedGzip (persistConn.roundTrip).
        let requested_gzip = !self.cfg.disable_compression
            && req.header.get(b"Accept-Encoding").is_empty()
            && req.header.get(b"Range").is_empty()
            && method != "HEAD";
        let bytes = request_bytes_as(req, method, name, service, requested_gzip)?;
        loop {
            // Transport.roundTrip (transport.go:694): `select { case
            // <-ctx.Done(): return nil, ctx.Err() }` at the top of every
            // pass, before a connection is taken or a byte written. A
            // deadline already passed sends nothing (a write on a pooled
            // connection would otherwise go out before the timer is
            // polled).
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(ClientError::Deadline);
            }
            let conn = match self.take_idle(&key) {
                Some(c) => c,
                None => self.dial(&host, &port, &key, deadline).await?,
            };
            match self
                .exchange(conn, method, req, &bytes, requested_gzip, deadline)
                .await
            {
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
        method: &str,
        req: &Request,
        bytes: &[u8],
        requested_gzip: bool,
        deadline: Option<Instant>,
    ) -> Result<Response, RtFail> {
        let reused = c.reused;
        let fail = |err: ClientError, retry: bool| RtFail { err, retry };
        // The write (writeLoop).
        let mut written = 0usize;
        while written < bytes.len() {
            let chunk = bytes.get(written..).unwrap_or_default();
            let fut = c.s.write(chunk);
            let res = match deadline {
                Some(d) => match tokio::time::timeout_at(d, fut).await {
                    Ok(r) => r,
                    Err(_) => return Err(fail(ClientError::Deadline, false)),
                },
                None => fut.await,
            };
            match res {
                Ok(0) => break,
                Ok(n) => written = written.saturating_add(n),
                Err(e) => {
                    // nothingWrittenError retries on a reused connection
                    // when `outgoingLength() == 0 || GetBody != nil`.
                    if written == 0 && reused && rewindable(req) {
                        return Err(fail(ClientError::text_of("write"), true));
                    }
                    let t = format!(
                        "net/http: HTTP/1.x transport connection broken: write tcp {}->{}: write: {}",
                        c.local,
                        c.peer,
                        os_text(&e)
                    );
                    return Err(fail(ClientError::Text(t.into_bytes()), false));
                }
            }
        }
        // ResponseHeaderTimeout runs from the end of the write.
        let rht = self
            .cfg
            .response_header_timeout
            .and_then(|t| Instant::now().checked_add(t));
        let head_deadline = match (deadline, rht) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        // A head read that timed out: the caller's deadline, or errTimeout.
        let timed_out = || {
            if deadline.is_some_and(|x| Instant::now() >= x) || rht.is_none() {
                ClientError::Deadline
            } else {
                ClientError::text_of(RESPONSE_HEADER_TIMEOUT_TEXT)
            }
        };
        // readLoop: Peek(1), then readResponse with the header limit.
        c.limit = MAX_RESPONSE_HEADER;
        let (first, perr) = c.peek(1, head_deadline).await;
        if first.is_empty() {
            let e = perr.unwrap_or(RdErr::Eof);
            if matches!(e, RdErr::Deadline) {
                return Err(fail(timed_out(), false));
            }
            // transportReadFromServerError: replayable requests retry on
            // a reused connection (errServerClosedIdle on EOF too); the
            // error is returned unwrapped.
            if reused && replayable(req, method) {
                return Err(fail(e.into_err(), true));
            }
            return Err(fail(e.into_err(), false));
        }
        let head = loop {
            match read_response(&mut c, method.as_bytes(), head_deadline).await {
                Ok(h) if (100..=199).contains(&h.status) && h.status != 101 => continue,
                Ok(h) => break h,
                Err(ClientError::Deadline) => return Err(fail(timed_out(), false)),
                Err(e) => {
                    let e = if c.limit <= 0 {
                        ClientError::Text(
                            format!(
                                "net/http: server response headers exceeded {MAX_RESPONSE_HEADER} bytes; aborted"
                            )
                            .into_bytes(),
                        )
                    } else {
                        e
                    };
                    let ClientError::Text(t) = e else {
                        return Err(fail(ClientError::Deadline, false));
                    };
                    let mut msg = b"net/http: HTTP/1.x transport connection broken: ".to_vec();
                    msg.extend_from_slice(&t);
                    return Err(fail(ClientError::Text(msg), false));
                }
            }
        };
        c.limit = i64::MAX;
        // readLoop: never kept alive after a CONNECT (transport.go:2541),
        // whatever its answer.
        let alive = !(head.close || head.status <= 199 || method == "CONNECT");
        let has_body = method != "HEAD" && head.content_length != 0;
        let mut header = head.header;
        let mut content_length = head.content_length;
        if !has_body {
            // Pooled before the response is handed over.
            if alive && !c.saw_eof {
                self.put_idle(c);
            }
            return Ok(Response {
                status: head.status,
                status_text: head.status_text,
                content_length,
                header,
                body: BodyStream::new(BodyKind::None, None, false, false, self.clone()),
            });
        }
        let gzip =
            requested_gzip && crate::strings::equal_fold(header.get(b"Content-Encoding"), b"gzip");
        if gzip {
            header.del(b"Content-Encoding");
            header.del(b"Content-Length");
            content_length = -1;
        }
        Ok(Response {
            status: head.status,
            status_text: head.status_text,
            content_length,
            header,
            body: BodyStream::new(head.kind, Some(c), gzip, alive, self.clone()),
        })
    }

    /// http.Client.Do with CheckRedirect = ErrUseLastResponse: the request
    /// (Basic auth from the URL's userinfo), and for a redirect
    /// redirectBehavior would follow (301–303; 307 / 308 unless the body
    /// can't be rewound) with a Location the Location's parse (its error
    /// ends the call); the
    /// response is returned as it came, never followed. A transport error
    /// comes back as Go's `url.Error` text; the deadline as
    /// [`ClientError::Deadline`].
    pub async fn send(
        &self,
        req: Request,
        deadline: Option<Instant>,
    ) -> Result<Response, ClientError> {
        let method = req.method;
        self.send_as(method, req, deadline).await
    }

    /// [`Client::send`] with a method known only at run time (Go's
    /// `http.NewRequestWithContext(ctx, r.Method, …)` of a request a server
    /// read: proxy.go's `Hub.Serve` forwards any token the gate's server
    /// accepted); `req.method` is not read. A method that isn't a token is
    /// `NewRequest`'s refusal, `net/http: invalid method "<m>"`, and nothing
    /// is sent.
    pub async fn send_method(
        &self,
        method: &str,
        req: Request,
        deadline: Option<Instant>,
    ) -> Result<Response, ClientError> {
        if !crate::http::is_token(method.as_bytes()) {
            return Err(ClientError::Text(
                format!(
                    "net/http: invalid method {}",
                    crate::strconv::quote_bytes(method.as_bytes())
                )
                .into_bytes(),
            ));
        }
        self.send_as(method, req, deadline).await
    }

    async fn send_as(
        &self,
        method: &str,
        mut req: Request,
        deadline: Option<Instant>,
    ) -> Result<Response, ClientError> {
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
                let encoded = Zeroizing::new(crate::base64::std_encode(&cred));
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
        let resp = match self.round_trip_as(method, &req, deadline).await {
            Ok(r) => r,
            Err(ClientError::Deadline) => return Err(ClientError::Deadline),
            Err(ClientError::Text(e)) => {
                return Err(ClientError::Text(super::url_error(method, &req.url, &e)))
            }
        };
        // redirectBehavior: a 307 / 308 for a body without GetBody is
        // returned as it is, its Location never parsed.
        let should_redirect = match resp.status {
            301..=303 => true,
            307 | 308 => rewindable(&req),
            _ => false,
        };
        if should_redirect {
            let loc = resp.header.get(b"Location").to_vec();
            if !loc.is_empty() {
                if let Err(e) = req.url.parse_ref(&loc) {
                    let msg = format!(
                        "failed to parse Location header {}: {e}",
                        crate::strconv::quote_bytes(&loc)
                    );
                    return Err(ClientError::Text(super::url_error(
                        method,
                        &req.url,
                        msg.as_bytes(),
                    )));
                }
            }
        }
        Ok(resp)
    }
}

/// Go `req.outgoingLength() == 0 || req.GetBody != nil` (`Body::rewindable`):
/// `Body::None` and `Body::InMemory` are; `Body::Opaque` (proxy.go's
/// NopCloser) and `Body::Unknown` are not.
fn rewindable(req: &Request) -> bool {
    req.body.rewindable()
}

/// Go `Request.isReplayable`: a rewindable body and an idempotent method,
/// or the `Idempotency-Key` / `X-Idempotency-Key` header (`h.has`: the key
/// as given, any value).
fn replayable(req: &Request, method: &str) -> bool {
    rewindable(req)
        && (matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
            || req.header.contains_raw(b"Idempotency-Key")
            || req.header.contains_raw(b"X-Idempotency-Key"))
}

pub(super) fn bad_string(what: &str, val: &[u8]) -> ClientError {
    ClientError::Text(format!("{what} {}", crate::strconv::quote_bytes(val)).into_bytes())
}
