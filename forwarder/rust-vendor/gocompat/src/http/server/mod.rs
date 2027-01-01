//! Go 1.27.4's HTTP/1 server (net/http/server.go), ported on tokio
//! sockets (plan rulings E7 / E7a / E7b: no hyper server; hyper's
//! acceptance set is not Go's).
//!
//! What is ported, by Go file:line:
//! - `Server.Serve` (server.go:3533): the accept loop with its backoff on
//!   temporary errors and its log line; [`Config::max_conns`] is
//!   x/net `netutil.LimitListener`'s semaphore (a permit before Accept).
//! - `conn.serve` (server.go:1953): `ReadHeaderTimeout` from the
//!   connection's start and again once the next request's first bytes
//!   arrived (`bufr.Peek(4)` under the idle timeout), the error answers
//!   (431, 501, statusError, 400, silent on EOF / net read errors),
//!   `Expect` (100-continue, 417), the background read that cancels the
//!   request context when the client goes away, `finishRequest`,
//!   `shouldReuseConnection` and `closeWriteAndWait` (FIN, 500 ms).
//! - `conn.readRequest` (server.go:1028) and the request reader
//!   (request.rs), the body readers (body.rs), the response writer
//!   (response.rs), the connection's reader stack and contexts
//!   (conn_io.rs) and textproto's header reader (textproto.rs).
//! - `serverHandler.ServeHTTP` (server.go:3430): `OPTIONS *` goes to
//!   `globalOptionsHandler` (server.go:4191), never to the handler.
//!
//! A handler returns its whole answer ([`Reply`]); the server replays it
//! as the Go handler wrote it (`WriteHeader` when the status is not 0,
//! one `Write` per recorded write size). Handlers read the request body
//! (all of it, or what they want) before answering, as enroll's do.
//!
//! wg's servers (G-W1) add the `http.Server` fields of [`ServerOptions`]:
//! `MaxHeaderBytes` (`initialReadLimitSize`, server.go:956),
//! `ReadTimeout` (readRequest's `wholeReqDeadline`, server.go:1033, and
//! the header / idle fallbacks `readHeaderTimeout` / `idleTimeout`,
//! :3772), `WriteTimeout` (the deferred `SetWriteDeadline`, :1038, cleared
//! after `finishRequest`, :2167), `SetKeepAlivesEnabled(false)`
//! (`doKeepAlives`, :1316 / :2179), `ErrorLog` (`Server.logf`, :3811) and
//! wg's status-port listener clamp (`slotConn`, wg/statusport.go:95).
//! [`serve_conn`] serves one connection of any [`Io`] stream (wg's
//! tunnel streams); [`serve`] is the accept loop over TCP.
//!
//! mcp-gate's handlers stream (Task 5): [`Body::writer`] is the handler's
//! [`ResponseWriter`] (`Write`, `Flush`, `ResponseController.
//! SetReadDeadline`, response.rs), [`Body::read_timed_out`] the
//! `net.Error.Timeout()` of a body read, [`Request::client_gone`] its
//! `Context().Done()`; `conn.bufw`'s 4 KiB flushes are kept for them
//! (conn_io.rs). The background read clears the socket's read deadline
//! when it starts (`startBackgroundRead`, server.go:737) and follows one
//! the handler sets later. A failed write of the answer's body closes the
//! socket at once (chunkWriter's `rwc.Close()`), the handler still
//! running. [`Config::max_conns`] is also mcp-gate's E6 cap: `Some(8192)`
//! on the main listener is the plan's `max_connections` (Go has none).
//!
//! Not ported (no server here uses them): TLS, HTTP/2, `Shutdown`,
//! `ConnState` hooks, `ResponseController.SetWriteDeadline` /
//! `EnableFullDuplex`. A handler panic that escapes is logged as `http:
//! panic serving <addr>` without Go's message and stack, and the connection
//! is closed after what Go's `finalFlush` sends (what a streaming handler
//! had written), as Go closes it.

pub mod body;
mod conn_io;
mod request;
mod response;
pub mod textproto;

use std::future::{poll_fn, Future};
use std::io;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

pub use body::{
    parse_form, read_all, AsyncGoReader, Body, Limit, MaxBytes, ERR_BODY_READ_AFTER_CLOSE,
};
pub use conn_io::Ctx;
pub use request::Request;
pub use response::{ResponseWriter, WriteError};

use body::Exchange;
use conn_io::{lock_stream, ConnIo, Err, Shared};
use response::{RespState, W};

use crate::http::limits::{DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADER_VALUE_COUNT};
use crate::http::{Answer, Header};

/// A connection's byte stream (Go's `net.Conn` as the server uses it).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// Go `http.Server.ErrorLog`: nil (the standard logger) or a logger that
/// discards (`log.New(io.Discard, "", 0)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorLog {
    #[default]
    Default,
    Discard,
}

impl ErrorLog {
    /// `Server.logf` (server.go:3811).
    pub fn printf(self, msg: &str) {
        if self == ErrorLog::Default {
            crate::log::printf(msg);
        }
    }
}

/// A server's settings beyond [`Config`] (Go `http.Server` fields wg's
/// servers set; G-W1). `Default` is [`Config`]'s server: none of them.
/// [`Config`] keeps its three fields so that its struct literals stay
/// valid; `From<Config>` gives the rest their defaults.
#[derive(Debug, Clone, Default)]
pub struct ServerOptions {
    pub config: Config,
    /// `MaxHeaderBytes` (None or 0 = `DefaultMaxHeaderBytes`, 1 MiB); the
    /// request head may take it + 4096 bytes off the wire.
    pub max_header_bytes: Option<usize>,
    /// `ReadTimeout` (None = 0: none); also the header and idle timeouts
    /// when those are None.
    pub read_timeout: Option<Duration>,
    /// `WriteTimeout` (None = 0: none).
    pub write_timeout: Option<Duration>,
    /// `SetKeepAlivesEnabled(false)`.
    pub disable_keep_alives: bool,
    /// `ErrorLog`.
    pub error_log: ErrorLog,
    /// wg's status-port listener (statusport.go:61-113): every deadline
    /// of the connection is clamped to this long after its start, and the
    /// wrapped connection has no `CloseWrite` (None = a plain connection).
    pub per_conn_deadline: Option<Duration>,
    /// `Server.Shutdown`'s `inShutdown` (server.go:3093) as a context:
    /// once it is cancelled no connection starts another request (one
    /// still being read, or idle between requests, is closed without an
    /// answer: `closeIdleConns`), and the answer being written carries
    /// `Connection: close` (`doKeepAlives` is false while shutting down).
    /// A handler already running goes on. None = never shut down.
    pub shutdown: Option<Ctx>,
    /// Not a Go field (Go has no such rule; mcp-gate's Task 17W): a write
    /// to the socket that makes no progress for this long fails as a
    /// timeout, like a passed write deadline: the connection's context is
    /// cancelled, the connection closed, and
    /// [`ResponseWriter::write_timed_out`] / [`Body::write_timed_out`] say
    /// so. Progress is a write step completing at the socket (a
    /// `poll_write` accepting bytes, a flush step done), not a byte the
    /// peer read: over TCP the kernel reports the socket writable only
    /// after a large part of its send buffer drained (Linux, default
    /// buffers: about 930 KiB, measured), so a reader slower than about
    /// that step per stall is cut although it reads (at 60 s about
    /// 15.5 KiB/s; Go would serve it). None = no such rule (Go's
    /// behaviour).
    pub write_stall: Option<Duration>,
}

impl From<Config> for ServerOptions {
    fn from(config: Config) -> Self {
        ServerOptions {
            config,
            ..ServerOptions::default()
        }
    }
}

impl ServerOptions {
    /// Go `Server.initialReadLimitSize` (server.go:956).
    fn initial_read_limit(&self) -> i64 {
        let max = match self.max_header_bytes {
            Some(n) if n > 0 => u64::try_from(n).unwrap_or(u64::MAX),
            _ => DEFAULT_MAX_HEADER_BYTES,
        };
        i64::try_from(max.saturating_add(4096)).unwrap_or(i64::MAX)
    }

    /// Go `Server.readHeaderTimeout` (server.go:3779).
    fn read_header_timeout(&self) -> Option<Duration> {
        self.config.read_header_timeout.or(self.read_timeout)
    }

    /// Go `Server.idleTimeout` (server.go:3772).
    fn idle_timeout(&self) -> Option<Duration> {
        self.config.idle_timeout.or(self.read_timeout)
    }

    /// Go `Server.shuttingDown` (server.go:3647).
    fn shutting_down(&self) -> bool {
        self.shutdown.as_ref().is_some_and(Ctx::is_done)
    }

    /// `f`, or None once the server shuts down first (`closeIdleConns`
    /// closing a connection that is between requests).
    async fn unless_shutdown<F: Future>(&self, f: F) -> Option<F::Output> {
        let Some(sd) = self.shutdown.as_ref() else {
            return Some(f.await);
        };
        if sd.is_done() {
            return None;
        }
        tokio::select! {
            biased;
            () = sd.done() => None,
            r = f => Some(r),
        }
    }
}

/// `time.Now().Add(d)` for an optional d (None = the zero time).
fn after(d: Option<Duration>) -> Option<Instant> {
    d.and_then(|d| Instant::now().checked_add(d))
}

/// A handler's answer and how it wrote the body: `writes` = the size of
/// each `Write` call in order (None = one `Write` of the whole body; an
/// empty body then is no `Write`). A status of 0 is Go's handler that
/// never called `WriteHeader`: 200.
///
/// `whole_body` (off by default, Go has no such switch) is an explicit
/// opt-in for answers whose framing must not depend on their size (enroll's
/// invite pages, Plan 10c ruling R4): the handler's writes are kept whole
/// instead of passing through Go's 2048-byte `bufio.Writer`, so the body
/// goes out at `finishRequest` as one piece with the Content-Length Go's
/// server computes for a body of at most 2048 bytes, at that header's
/// position (… Date, Content-Length, Connection), never chunked. Off,
/// nothing changes.
#[derive(Debug, Default)]
pub struct Reply {
    pub answer: Answer,
    pub writes: Option<Vec<usize>>,
    pub whole_body: bool,
}

impl From<Answer> for Reply {
    fn from(answer: Answer) -> Self {
        Reply {
            answer,
            writes: None,
            whole_body: false,
        }
    }
}

/// A handler's future.
pub type HandlerFuture<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;

/// A hijacked connection (G-W2; Go's `Hijacker.Hijack()` results): the
/// stream (`net.Conn`, deadlines cleared) and the bytes the server had
/// already read past the request (`brw.Reader`'s buffered bytes,
/// including the byte a background read took), which come before
/// anything read from `stream`.
pub struct Hijacked {
    pub stream: Box<dyn Io>,
    pub buffered: Vec<u8>,
}

impl std::fmt::Debug for Hijacked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hijacked")
            .field("buffered", &self.buffered.len())
            .finish_non_exhaustive()
    }
}

/// What runs on a hijacked connection: the rest of a Go handler after its
/// `Hijack()` call. See [`Body::hijack`].
pub type HijackFn = Box<dyn FnOnce(Hijacked) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Go's `http.Handler`.
pub trait Handler: Send + Sync + 'static {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a>;
}

/// A server's settings (Go `http.Server` fields).
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// `ReadHeaderTimeout` (None = 0: none).
    pub read_header_timeout: Option<Duration>,
    /// `IdleTimeout` (None = 0: Go falls back to `ReadTimeout`, which
    /// is 0: none).
    pub idle_timeout: Option<Duration>,
    /// Connections open at once (`netutil.LimitListener`; None = no cap):
    /// a permit is taken before each Accept, so a connection over the cap
    /// waits in the listen backlog until one closes; the permit is
    /// released when the socket closes (see `TcpIo`). enroll's D12 (1024),
    /// wg's status port (4), mcp-gate's E6: `max_conns: Some(8192)` on the
    /// main listener is the mcp-gate plan's `max_connections` (ruled: this
    /// field, no second one), a cap Go doesn't have; the gate's server
    /// task wires it.
    pub max_conns: Option<usize>,
}

/// Go `net.Errno.Temporary` (syscall_unix.go:126).
fn errno_temporary(e: i32) -> bool {
    [
        libc_errno::EINTR,
        libc_errno::EMFILE,
        libc_errno::ENFILE,
        libc_errno::EAGAIN,
        libc_errno::ETIMEDOUT,
    ]
    .contains(&e)
}

/// The errno values (Linux / Darwin numbers).
mod libc_errno {
    pub const EINTR: i32 = 4;
    pub const EMFILE: i32 = 24;
    pub const ENFILE: i32 = 23;
    #[cfg(target_os = "linux")]
    pub const EAGAIN: i32 = 11;
    #[cfg(not(target_os = "linux"))]
    pub const EAGAIN: i32 = 35;
    #[cfg(target_os = "linux")]
    pub const ETIMEDOUT: i32 = 110;
    #[cfg(not(target_os = "linux"))]
    pub const ETIMEDOUT: i32 = 60;
    #[cfg(target_os = "linux")]
    pub const ECONNABORTED: i32 = 103;
    #[cfg(not(target_os = "linux"))]
    pub const ECONNABORTED: i32 = 53;
}

/// Go `time.Duration.String` for the accept backoff (5ms .. 1s).
fn backoff_text(d: Duration) -> String {
    if d >= Duration::from_secs(1) {
        return "1s".to_string();
    }
    format!("{}ms", d.as_millis())
}

/// `rwc.LocalAddr().String()` / `RemoteAddr().String()`.
fn addr_text(a: io::Result<std::net::SocketAddr>) -> String {
    match a {
        Ok(a) => crate::net::tcp_addr_string(Some(a.ip()), a.port()),
        Err(_) => String::new(),
    }
}

/// Go `Server.Serve(l)` (server.go:3533): serves until Accept fails with
/// a non-temporary error, which it returns.
/// `cfg` is a [`Config`] or the [`ServerOptions`] of a wg server.
pub async fn serve(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    cfg: impl Into<ServerOptions>,
) -> io::Error {
    let cfg: ServerOptions = cfg.into();
    let laddr = addr_text(listener.local_addr());
    let sem = cfg
        .config
        .max_conns
        .map(|n| Arc::new(tokio::sync::Semaphore::new(n)));
    let mut temp_delay = Duration::ZERO;
    loop {
        let permit = match &sem {
            Some(s) => match cfg.unless_shutdown(s.clone().acquire_owned()).await {
                None => return server_closed(),
                Some(Ok(p)) => Some(p),
                Some(Err(_)) => return io::Error::other("connection limit closed"),
            },
            None => None,
        };
        // Shutdown closes the listeners (server.go:3093): Serve returns
        // ErrServerClosed and the listener is dropped.
        let Some(accepted) = cfg.unless_shutdown(listener.accept()).await else {
            return server_closed();
        };
        let (stream, _) = match accepted {
            Ok(c) => c,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                if errno == libc_errno::ECONNABORTED {
                    // poll.FD.Accept retries it (fd_unix.go:637).
                    continue;
                }
                if errno_temporary(errno) {
                    temp_delay = if temp_delay.is_zero() {
                        Duration::from_millis(5)
                    } else {
                        temp_delay.saturating_mul(2)
                    };
                    temp_delay = temp_delay.min(Duration::from_secs(1));
                    let call = if cfg!(target_os = "linux") {
                        "accept4"
                    } else {
                        "accept"
                    };
                    cfg.error_log.printf(&format!(
                        "http: Accept error: accept tcp {laddr}: {call}: {}; retrying in {}",
                        crate::syscall::errno_text(errno),
                        backoff_text(temp_delay)
                    ));
                    drop(permit);
                    tokio::time::sleep(temp_delay).await;
                    continue;
                }
                return e;
            }
        };
        temp_delay = Duration::ZERO;
        let handler = handler.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            // The permit goes with the socket (TcpIo): released when it
            // closes.
            serve_tcp(stream, permit, handler, &cfg).await;
        });
    }
}

/// Go `ErrServerClosed` (server.go:3198): what [`serve`] returns once
/// [`ServerOptions::shutdown`] is cancelled ([`is_server_closed`]).
#[derive(Debug)]
pub struct ServerClosed;

impl std::fmt::Display for ServerClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("http: Server closed")
    }
}

impl std::error::Error for ServerClosed {}

fn server_closed() -> io::Error {
    io::Error::other(ServerClosed)
}

/// `errors.Is(err, http.ErrServerClosed)`.
pub fn is_server_closed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<ServerClosed>())
}

/// Go `numLeadingCRorLF` (server.go:2240).
fn num_leading_cr_or_lf(v: &[u8]) -> usize {
    v.iter().take_while(|&&b| b == b'\r' || b == b'\n').count()
}

/// Go `isCommonNetReadError` (server.go:1937).
fn is_common_net_read_error(e: &Err) -> bool {
    matches!(e, Err::Eof | Err::Net { .. })
}

/// What the background read saw.
enum Bg {
    Byte(u8),
    Gone,
}

/// `Shutdown(Write)` then Go's `rstAvoidanceDelay` (server.go:1844).
/// Only a connection with `CloseWrite` sends the FIN (`closeWriter`).
async fn close_write_and_wait(io: &mut ConnIo) {
    io.flush().await;
    if io.has_close_write() {
        io.shutdown_write().await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// Go `globalOptionsHandler.ServeHTTP` (server.go:4191).
async fn global_options(req: &Request, body: &mut Body<'_>) -> Reply {
    let mut header = Header::new();
    header.set(b"Content-Length", b"0");
    if req.content_length != 0 {
        // Read up to 4KB of OPTIONS body (as mentioned in the spec as
        // being reserved for future use), but anything over that is
        // considered a waste of server resources (or an attack) and we
        // abort and close the connection, courtesy of MaxBytesReader's
        // EOF behavior. io.Copy(io.Discard, mb): 8 KiB reads.
        let mut mb = MaxBytes::new(body, 4 << 10);
        let mut buf = vec![0u8; 8192];
        loop {
            let (_, err) = mb.read(&mut buf).await;
            if err.is_some() {
                break;
            }
        }
    }
    Reply {
        answer: Answer {
            status: 0,
            header,
            body: crate::http::Body::default(),
        },
        writes: None,
        whole_body: false,
    }
}

/// `serverHandler{srv}.ServeHTTP(w, r)` with the background read
/// running alongside: the handler's Reply, or None when it panicked.
async fn run_handler(
    handler: &dyn Handler,
    req: &Request,
    io: &mut ConnIo,
    ex: &mut Exchange,
    conn_ctx: &Ctx,
) -> (Option<Reply>, Option<Bg>) {
    let stream = io.cr.stream.clone();
    // The socket's read deadline holds for the background read too: past
    // it the read fails and cancels the context (server.go:752). Starting
    // the read clears it (startBackgroundRead); the handler's
    // SetReadDeadline moves it; both come through `bg_cell`.
    let mut bg_deadline = io
        .cr
        .deadline
        .map(|d| Box::pin(tokio::time::sleep_until(d)));
    let bg_cell = ex.bg_deadline.clone();
    let bg_flag: Arc<AtomicBool> = ex.bg_start.clone();
    let mut bg: Option<Bg> = None;
    let mut body = Body { io, ex };
    let options = req.request_uri == b"*" && req.method == b"OPTIONS";
    let mut fut: HandlerFuture<'_> = if options {
        Box::pin(global_options(req, &mut body))
    } else {
        handler.serve(req, &mut body)
    };
    let reply = poll_fn(|cx| {
        // connReader.backgroundRead (server.go:745) runs before the
        // handler in every round: Go starts its goroutine before
        // ServeHTTP.
        let mut bgr = BgRead {
            stream: &stream,
            deadline: &mut bg_deadline,
            cell: &bg_cell,
            flag: &bg_flag,
            bg: &mut bg,
            ctx: conn_ctx,
        };
        bgr.poll(cx);
        match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(Poll::Ready(r)) => return Poll::Ready(Some(r)),
            Ok(Poll::Pending) => {}
            Err(_) => return Poll::Ready(None),
        }
        // And again after it: a handler that read its body to the end
        // in this round (onHitEOF set the flag), or moved the read
        // deadline, and is now waiting must still get the read-readiness
        // and deadline wakes (a no-op once bg is set).
        let mut bgr = BgRead {
            stream: &stream,
            deadline: &mut bg_deadline,
            cell: &bg_cell,
            flag: &bg_flag,
            bg: &mut bg,
            ctx: conn_ctx,
        };
        bgr.poll(cx);
        Poll::Pending
    })
    .await;
    drop(fut);
    (reply, bg)
}

/// The background read's state, borrowed for one round.
struct BgRead<'r> {
    stream: &'r Shared,
    /// The socket's read deadline as the read sees it.
    deadline: &'r mut Option<Pin<Box<tokio::time::Sleep>>>,
    /// A new deadline (see `Exchange::bg_deadline`).
    cell: &'r body::BgDeadline,
    /// Started (`startBackgroundRead`).
    flag: &'r AtomicBool,
    /// What it saw.
    bg: &'r mut Option<Bg>,
    ctx: &'r Ctx,
}

impl BgRead<'_> {
    /// One round of the background read once it has started and until it
    /// has seen something: one byte; EOF or any error cancels the
    /// connection's context, and so does the read deadline passing.
    /// Pending registers the read waker (and the deadline's).
    fn poll(&mut self, cx: &mut std::task::Context<'_>) {
        let moved = match self.cell.lock() {
            Ok(mut g) => g.take(),
            Err(p) => p.into_inner().take(),
        };
        if let Some(d) = moved {
            *self.deadline = d.map(|d| Box::pin(tokio::time::sleep_until(d)));
        }
        if self.bg.is_some() || !self.flag.load(Ordering::SeqCst) {
            return;
        }
        let mut b = [0u8; 1];
        loop {
            let mut rb = ReadBuf::new(&mut b);
            let r = Pin::new(&mut **lock_stream(self.stream)).poll_read(cx, &mut rb);
            match r {
                Poll::Pending => break,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Ok(())) if !rb.filled().is_empty() => {
                    *self.bg = Some(Bg::Byte(b[0]));
                    return;
                }
                // EOF or an error.
                Poll::Ready(_) => {
                    self.ctx.cancel();
                    *self.bg = Some(Bg::Gone);
                    return;
                }
            }
        }
        if let Some(d) = self.deadline.as_mut() {
            if d.as_mut().poll(cx).is_ready() {
                self.ctx.cancel();
                *self.bg = Some(Bg::Gone);
            }
        }
    }
}

/// The body of a Reply split into the handler's writes.
fn segments<'b>(body: &'b [u8], writes: Option<&[usize]>) -> Vec<&'b [u8]> {
    let Some(writes) = writes else {
        if body.is_empty() {
            return Vec::new();
        }
        return vec![body];
    };
    let mut out = Vec::with_capacity(writes.len());
    let mut rest = body;
    for &n in writes {
        let (a, b) = rest.split_at(n.min(rest.len()));
        out.push(a);
        rest = b;
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// Go `conn.serve` (server.go:1953) on one connection.
/// One accepted TCP connection (`Server.Serve`'s `go c.serve(ctx)`).
async fn serve_tcp(
    stream: TcpStream,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    handler: Arc<dyn Handler>,
    cfg: &ServerOptions,
) {
    // newTCPConn (net/tcpsock.go:400): TCP_NODELAY, and the listener's
    // default keep-alive (KeepAliveConfig: 15 s idle, 15 s interval, 9
    // probes; tcpsock.go:213). Errors are ignored, as Go ignores them.
    let _ = stream.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(15))
        .with_retries(9);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&ka);
    let laddr = addr_text(stream.local_addr());
    let raddr = addr_text(stream.peer_addr());
    serve_io(
        Box::new(TcpIo {
            stream,
            _permit: permit,
        }),
        laddr,
        raddr,
        handler,
        cfg,
        Ctx::new(),
    )
    .await;
}

/// A `TcpStream` read with `try_read` after readiness, as a plain
/// `read(2)` loop: tokio's own `poll_read` clears the readiness after a
/// short read, so a FIN that arrived with the request's last bytes would
/// not wake the background read (Go's goroutine sees it at once).
///
/// It carries the connection's [`Config::max_conns`] permit, released when
/// the socket is closed (dropped): at the connection's end, at
/// chunkWriter's `rwc.Close()` while the handler still runs, or by a
/// hijacker (x/net's `limitListenerConn.Close`, the gate's `slotConn.Close`).
struct TcpIo {
    stream: TcpStream,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AsyncRead for TcpIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.stream.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match self.stream.poll_read_ready(cx) {
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for TcpIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// `Shutdown(Write)`.
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Go `conn.serve(ctx)` (server.go:1953) on one connection of any stream
/// (G-W1: people :80 on a tunnel stream): `remote` / `local` are its
/// `RemoteAddr()` / `LocalAddr()`, `ctx` the server's `BaseContext` (the
/// connection's context is its child). Returns when the connection is
/// done: closed (the stream dropped) or hijacked. The stream's
/// `poll_read` must report data or EOF that is already there whenever it
/// is polled (the background read polls it once the request is read; a
/// raw tokio `TcpStream` can miss a FIN that came with the request's last
/// bytes, see `TcpIo`); `poll_shutdown` is the write side's FIN.
pub async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    remote: std::net::SocketAddr,
    local: std::net::SocketAddr,
    h: Arc<dyn Handler>,
    cfg: &ServerOptions,
    ctx: Ctx,
) {
    let laddr = addr_text(Ok(local));
    let raddr = addr_text(Ok(remote));
    serve_io(Box::new(stream), laddr, raddr, h, cfg, ctx).await;
}

/// Go `conn.serve` (server.go:1953) on one connection.
async fn serve_io(
    stream: Box<dyn Io>,
    laddr: String,
    raddr: String,
    handler: Arc<dyn Handler>,
    cfg: &ServerOptions,
    base: Ctx,
) {
    let conn_ctx = base.child();
    let end = after(cfg.per_conn_deadline);
    let mut io = ConnIo::new(
        Shared::new(stream),
        laddr,
        raddr.clone(),
        conn_ctx.clone(),
        end,
        cfg.error_log,
    );
    io.write_stall = cfg.write_stall;
    if let Some(d) = cfg.read_header_timeout() {
        io.set_read_deadline(Instant::now().checked_add(d));
    }
    let mut last_method: Vec<u8> = Vec::new();
    loop {
        // conn.readRequest (server.go:1028)
        let t0 = Instant::now();
        io.cr.set_read_limit(cfg.initial_read_limit());
        if last_method == b"POST" {
            // RFC 7230 section 3 tolerance for old buggy clients.
            let Some((k, _)) = cfg.unless_shutdown(io.peek(4)).await else {
                return;
            };
            let n = num_leading_cr_or_lf(io.window(k));
            let _ = io.discard(n).await;
        }
        let max_headers = i64::try_from(DEFAULT_MAX_HEADER_VALUE_COUNT).unwrap_or(i64::MAX);
        // The connection is StateIdle until its request is read
        // (server.go:2049): a shutdown closes it without an answer.
        let Some(read) = cfg
            .unless_shutdown(io.read_request_limit(max_headers))
            .await
        else {
            return;
        };
        if cfg.shutting_down() {
            return;
        }
        let read = match read {
            Ok(rr) => {
                if !request::http1_server_supports_request(&rr.req) {
                    Err(Err::Status(505, "unsupported protocol version"))
                } else {
                    last_method = rr.req.method.clone();
                    io.cr.set_infinite_read_limit();
                    let mut rr = rr;
                    request::server_checks(&mut rr).map(|()| rr)
                }
            }
            Err(e) => Err(if io.cr.hit_read_limit() {
                Err::TooLarge
            } else {
                e
            }),
        };
        if cfg.write_timeout.is_some() {
            // readRequest's deferred SetWriteDeadline (server.go:1038).
            io.set_write_deadline(after(cfg.write_timeout));
        }
        let mut rr = match read {
            Ok(rr) => rr,
            Err(e) => {
                const HDRS: &str =
                    "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n";
                match &e {
                    Err::TooLarge => {
                        const PUBLIC: &str = "431 Request Header Fields Too Large";
                        io.write_direct(format!("HTTP/1.1 {PUBLIC}{HDRS}{PUBLIC}").as_bytes())
                            .await;
                        close_write_and_wait(&mut io).await;
                    }
                    Err::UnsupportedTe(_) => {
                        io.write_direct(
                            format!(
                                "HTTP/1.1 501 Not Implemented{HDRS}Unsupported transfer encoding"
                            )
                            .as_bytes(),
                        )
                        .await;
                    }
                    e if is_common_net_read_error(e) => {}
                    Err::Status(code, text) => {
                        let st = crate::http::status_text(*code);
                        io.write_direct(
                            format!("HTTP/1.1 {code} {st}: {text}{HDRS}{code} {st}: {text}")
                                .as_bytes(),
                        )
                        .await;
                    }
                    _ => {
                        const PUBLIC: &str = "400 Bad Request";
                        io.write_direct(format!("HTTP/1.1 {PUBLIC}{HDRS}{PUBLIC}").as_bytes())
                            .await;
                    }
                }
                io.flush().await;
                return;
            }
        };
        rr.req.remote_addr = raddr.clone();
        rr.req.ctx = conn_ctx.child();
        if let Some(b) = rr.body.as_mut() {
            b.do_early_close = true;
        }
        // SetReadDeadline(wholeReqDeadline) (server.go:1099).
        io.set_read_deadline(cfg.read_timeout.and_then(|d| t0.checked_add(d)));
        let req = rr.req;
        let mut ex = Exchange {
            body: rr.body,
            ec: None,
            can_write_continue: false,
            request_body_limit_hit: false,
            bg_start: Arc::new(AtomicBool::new(false)),
            resp: RespState::new(&req, rr.h2_upgrade),
            hijack: None,
            bg_deadline: Arc::new(std::sync::Mutex::new(None)),
            last_read_timeout: false,
            replaced: None,
        };
        ex.resp.keep_alives = !cfg.disable_keep_alives;
        ex.resp.shutdown = cfg.shutdown.clone();

        // Expect 100 Continue support
        if req.expects_continue() {
            if req.proto_at_least(1, 1) && req.content_length != 0 {
                // Wrap the Body reader with one that replies on the
                // connection.
                ex.ec = Some(false);
                ex.can_write_continue = true;
            }
        } else if !req.header.get(b"Expect").is_empty() {
            // sendExpectationFailed (server.go:2284)
            let mut w = W {
                io: &mut io,
                ex: &mut ex,
            };
            w.ex.resp.handler_header.set(b"Connection", b"close");
            let _ = w.write_header(417).await;
            let _ = w.finish_request().await;
            io.flush().await;
            return;
        }

        // Start background read, which detects when a client has closed
        // its connection while a request handler is still running.
        match ex.body.as_mut() {
            Some(b) if b.body_remains() => b.on_hit_eof = true,
            _ => {
                if io.cr.has_byte.is_none() {
                    // startBackgroundRead's SetReadDeadline(time.Time{}).
                    io.set_read_deadline(None);
                    ex.bg_start.store(true, Ordering::SeqCst);
                }
            }
        }

        let (reply, bg) = run_handler(handler.as_ref(), &req, &mut io, &mut ex, &conn_ctx).await;
        if let Some(Bg::Byte(b)) = bg {
            io.cr.has_byte = Some(b);
        }
        if let Some(body::Hijack(f)) = ex.hijack.take() {
            // The handler hijacked (G-W2): the background read is stopped
            // (it is polled only with the handler), nothing of the Reply
            // is written, the rest of the handler runs on the connection.
            drop(reply);
            drop(ex);
            let log = io.log;
            let Some((stream, buffered)) = io.into_hijacked() else {
                req.ctx.cancel();
                return;
            };
            let mut fut = f(Hijacked { stream, buffered });
            let ran = poll_fn(|cx| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(Poll::Ready(())) => Poll::Ready(true),
                    Ok(Poll::Pending) => Poll::Pending,
                    Err(_) => Poll::Ready(false),
                }
            })
            .await;
            drop(fut);
            if !ran {
                log.printf(&format!("http: panic serving {raddr}"));
            }
            // w.cancelCtx() once the hijacking handler returned.
            req.ctx.cancel();
            return;
        }
        // w.cancelCtx()
        req.ctx.cancel();
        let streamed = ex.resp.streamed;
        // Every panic path below ends with c.close()'s finalFlush: what
        // conn.bufw holds goes out (for a replayed answer nothing is
        // buffered at those points: a no-op).
        let Some(reply) = reply else {
            io.logf(&format!("http: panic serving {raddr}"));
            io.flush().await;
            return;
        };
        if let Some(msg) = ex.resp.panicked.take() {
            // A Go panic through the ResponseWriter (an invalid
            // WriteHeader code): the rest of the handler never ran in Go.
            drop(reply);
            io.logf(&format!("http: panic serving {raddr}: {msg}"));
            io.flush().await;
            return;
        }

        let mut w = W {
            io: &mut io,
            ex: &mut ex,
        };
        if streamed {
            // The rest of a streaming handler: its header entries set into
            // w.Header() (only trailers still count once the header went
            // out), then WriteHeader and the writes as below.
            for (k, vv) in reply.answer.header.iter() {
                w.ex.resp.handler_header.insert_raw(k.clone(), vv.clone());
            }
        } else {
            // The handler set its headers before WriteHeader; a status of 0
            // is the implicit WriteHeader(200) at the first Write or the end.
            w.ex.resp.handler_header = reply.answer.header.clone();
            w.ex.resp.whole_body = reply.whole_body;
        }
        let mut outcome = Ok(());
        if reply.answer.status != 0 {
            outcome = w.write_header(reply.answer.status).await;
        }
        if outcome.is_ok() {
            for seg in segments(reply.answer.body.as_bytes(), reply.writes.as_deref()) {
                outcome = w.write(seg).await;
                if outcome.is_err() {
                    break;
                }
            }
        }
        drop(reply);
        if let Err(msg) = outcome {
            w.io.logf(&format!("http: panic serving {raddr}: {msg}"));
            w.io.flush().await;
            return;
        }
        if let Err(msg) = w.finish_request().await {
            w.io.logf(&format!("http: panic serving {raddr}: {msg}"));
            w.io.flush().await;
            return;
        }
        // c.rwc.SetWriteDeadline(time.Time{}) (server.go:2167).
        w.io.set_write_deadline(None);
        if !w.should_reuse_connection() {
            if w.ex.request_body_limit_hit || w.closed_request_body_early() {
                close_write_and_wait(&mut io).await;
            }
            return;
        }
        if cfg.disable_keep_alives || cfg.shutting_down() {
            // !doKeepAlives() (server.go:2179).
            return;
        }

        io.set_read_deadline(after(cfg.idle_timeout()));
        // Wait for the connection to become readable again before trying
        // to read the next request. This prevents a ReadHeaderTimeout
        // from starting until the first bytes of the next request have
        // been received.
        let Some((_, err)) = cfg.unless_shutdown(io.peek(4)).await else {
            return;
        };
        if err.is_some() {
            return;
        }
        io.set_read_deadline(after(cfg.read_header_timeout()));
    }
}
