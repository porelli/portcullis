//! The connection's I/O as Go 1.27.4 layers it (server.go:255-310): the
//! `connReader` (server.go:699-845) with its read limit and its one
//! background byte, the `bufio.Reader` over it (bufio/bufio.go:99-446,
//! `defaultBufSize` 4096), the connection's write buffer (`conn.bufw`,
//! `checkConnErrorWriter` server.go:4278), and the connection and request
//! contexts (`context.WithCancel`).
//!
//! The socket is any [`Io`] stream (a tokio `TcpStream`, or wg's tunnel
//! stream through `serve_conn`), shared behind a mutex that is only held
//! within one poll, so the server loop can run Go's background read on it
//! while a handler holds the reader (mod.rs).
//!
//! The deadlines are the socket's (`SetReadDeadline` /
//! `SetWriteDeadline`), with the optional per-connection end that every
//! deadline is clamped to (wg's status port `slotConn.clamp`,
//! statusport.go:101).

use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::Poll;

use tokio::io::ReadBuf;
use tokio::sync::Notify;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use super::{ErrorLog, Io};

/// The connection's stream, shared by the reader stack and the server
/// loop's background read (never locked across an await).
#[derive(Clone)]
pub(crate) struct Shared(pub(crate) Arc<Mutex<Box<dyn Io>>>);

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Shared")
    }
}

impl Shared {
    pub(crate) fn new(s: Box<dyn Io>) -> Self {
        Shared(Arc::new(Mutex::new(s)))
    }
}

/// What a closed connection's stream is ([`ConnIo::close_stream`]): Go's
/// `net.ErrClosed` for every operation.
struct ClosedIo;

fn closed_err() -> io::Error {
    io::Error::other("use of closed network connection")
}

impl tokio::io::AsyncRead for ClosedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(closed_err()))
    }
}

impl tokio::io::AsyncWrite for ClosedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(closed_err()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(closed_err()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(closed_err()))
    }
}

/// The stream, whatever a panic elsewhere left in the mutex.
pub(crate) fn lock_stream(s: &Shared) -> MutexGuard<'_, Box<dyn Io>> {
    match s.0.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// Go `bufio.defaultBufSize` (bufio.go:19): the reader's buffer.
pub(crate) const BUF_SIZE: usize = 4096;

/// Go `maxConsecutiveEmptyReads` (bufio.go:45).
const MAX_CONSECUTIVE_EMPTY_READS: usize = 100;

/// The size of `conn.bufw` (server.go:2060, `4<<10`).
const BUFW_SIZE: usize = 4096;

/// Go `syscall.Errno.Timeout` (syscall_unix.go:138): EAGAIN (=
/// EWOULDBLOCK) and ETIMEDOUT.
fn errno_timeout(e: i32) -> bool {
    #[cfg(target_os = "linux")]
    const T: [i32; 2] = [11, 110];
    #[cfg(not(target_os = "linux"))]
    const T: [i32; 2] = [35, 60];
    T.contains(&e)
}

/// An error from the connection or from the request parser, as the Go
/// value it stands for (the serve loop tells them apart like Go does:
/// `errTooLarge`, `isUnsupportedTEError`, `isCommonNetReadError`,
/// `statusError`). Public as [`super::textproto::Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Err {
    /// `io.EOF`.
    Eof,
    /// `io.ErrUnexpectedEOF`.
    UnexpectedEof,
    /// `bufio.ErrBufferFull`.
    BufferFull,
    /// `io.ErrNoProgress`.
    NoProgress,
    /// A socket read's `*net.OpError` (Op "read"): its text, and whether
    /// it is a timeout (`Timeout()`: the read deadline, or an errno whose
    /// `Errno.Timeout` is true).
    Net { text: String, timeout: bool },
    /// textproto's `errMessageTooLarge` ("message too large").
    MessageTooLarge,
    /// net/http's `errTooLarge` (server.go:1025).
    TooLarge,
    /// `*unsupportedTEError` (transfer.go:623).
    UnsupportedTe(String),
    /// `statusError` (server.go:1922).
    Status(u16, &'static str),
    /// Any other error, by its text.
    Text(String),
}

impl Err {
    /// Go's `err.Error()`.
    pub fn text(&self) -> String {
        match self {
            Err::Eof => "EOF".to_string(),
            Err::UnexpectedEof => "unexpected EOF".to_string(),
            Err::BufferFull => "bufio: buffer full".to_string(),
            Err::NoProgress => "multiple Read calls return no data or error".to_string(),
            Err::Net { text, .. } => text.clone(),
            Err::MessageTooLarge => "message too large".to_string(),
            Err::TooLarge => "http: request too large".to_string(),
            Err::UnsupportedTe(s) => s.clone(),
            Err::Status(code, text) => format!("{}: {text}", crate::http::status_text(*code)),
            Err::Text(s) => s.clone(),
        }
    }

    /// The handler-side read error (`io.EOF` stays `Eof`).
    pub(crate) fn read_error(&self) -> crate::http::io::ReadError {
        match self {
            Err::Eof => crate::http::io::ReadError::Eof,
            e => crate::http::io::ReadError::Other(e.text()),
        }
    }
}

/// A Go `context.Context` made with `WithCancel`: done once cancelled or
/// once its parent is. A request's context (`Request.Context()`) is a
/// child of its connection's (server.go:1076); the connection's is
/// cancelled by any socket read or write error (`handleReadErrorLocked`
/// server.go:809, `checkConnErrorWriter` :4282), the request's also when
/// its handler returns (`w.cancelCtx()` :2169).
#[derive(Clone, Debug)]
pub struct Ctx(Arc<CtxInner>);

#[derive(Debug, Default)]
struct CtxInner {
    done: AtomicBool,
    notify: Notify,
    children: Mutex<Vec<Weak<CtxInner>>>,
}

impl Default for Ctx {
    fn default() -> Self {
        Self::new()
    }
}

impl Ctx {
    /// A new, live context (`context.Background()` + `WithCancel`).
    pub fn new() -> Ctx {
        Ctx(Arc::new(CtxInner::default()))
    }

    /// A child: cancelled with this one (already cancelled if this one
    /// is).
    pub fn child(&self) -> Ctx {
        let c = Ctx::new();
        if self.is_done() {
            c.cancel();
            return c;
        }
        if let Ok(mut kids) = self.0.children.lock() {
            kids.retain(|w| w.strong_count() > 0);
            kids.push(Arc::downgrade(&c.0));
        }
        // A cancel racing the push: cancel the child too.
        if self.is_done() {
            c.cancel();
        }
        c
    }

    /// Go `ctx.Err() != nil`.
    pub fn is_done(&self) -> bool {
        self.0.done.load(Ordering::SeqCst)
    }

    /// Go's `CancelFunc`: idempotent, cancels every child.
    pub fn cancel(&self) {
        cancel_inner(&self.0);
    }

    /// Go `<-ctx.Done()`.
    pub async fn done(&self) {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }
}

fn cancel_inner(inner: &Arc<CtxInner>) {
    if inner.done.swap(true, Ordering::SeqCst) {
        return;
    }
    inner.notify.notify_waiters();
    let kids: Vec<Weak<CtxInner>> = match inner.children.lock() {
        Ok(mut k) => std::mem::take(&mut *k),
        Err(_) => Vec::new(),
    };
    for k in kids {
        if let Some(k) = k.upgrade() {
            cancel_inner(&k);
        }
    }
}

/// Go `connReader` (server.go:699): the socket under the bufio reader,
/// with the request-head read limit and the byte a background read kept.
#[derive(Debug)]
pub(crate) struct ConnReader {
    pub(crate) stream: Shared,
    /// `rwc.LocalAddr().String()` / `RemoteAddr().String()`, for Go's
    /// `*net.OpError` texts.
    laddr: String,
    raddr: String,
    /// bytes remaining (`remain`)
    pub(crate) remain: i64,
    /// `hasByte` / `byteBuf`
    pub(crate) has_byte: Option<u8>,
    /// The socket's read deadline (`SetReadDeadline`; None = zero time).
    pub(crate) deadline: Option<Instant>,
    /// The connection's context (`conn.cancelCtx`).
    pub(crate) ctx: Ctx,
}

impl ConnReader {
    /// Go `setReadLimit` (server.go:795).
    pub(crate) fn set_read_limit(&mut self, remain: i64) {
        self.remain = remain;
    }

    /// Go `setInfiniteReadLimit` (server.go:796).
    pub(crate) fn set_infinite_read_limit(&mut self) {
        self.remain = i64::MAX;
    }

    /// Go `hitReadLimit` (server.go:797).
    pub(crate) fn hit_read_limit(&self) -> bool {
        self.remain <= 0
    }

    fn net_err(&self, why: &str, timeout: bool) -> Err {
        Err::Net {
            text: format!("read tcp {}->{}: {why}", self.laddr, self.raddr),
            timeout,
        }
    }

    fn io_err(&self, e: &io::Error) -> Err {
        match e.raw_os_error() {
            // os.NewSyscallError("read", errno) inside the OpError.
            Some(errno) => self.net_err(
                &format!("read: {}", crate::syscall::errno_text(errno)),
                errno_timeout(errno),
            ),
            None => self.net_err(&e.to_string(), false),
        }
    }

    /// `rwc.Read(p)` (net.go:189): the deadline checked first (Go's
    /// `prepareRead`), then the socket; 0 bytes is `io.EOF` (unwrapped),
    /// an error a `*net.OpError`. `p` is not empty.
    async fn sock_read(&self, p: &mut [u8]) -> (usize, Option<Err>) {
        loop {
            if let Some(d) = self.deadline {
                if Instant::now() >= d {
                    return (0, Some(self.net_err("i/o timeout", true)));
                }
            }
            let read = poll_fn(|cx| {
                let mut g = lock_stream(&self.stream);
                let mut rb = ReadBuf::new(&mut *p);
                match Pin::new(&mut **g).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            });
            let res = match self.deadline {
                Some(d) => match tokio::time::timeout_at(d, read).await {
                    Ok(r) => r,
                    Err(_) => return (0, Some(self.net_err("i/o timeout", true))),
                },
                None => read.await,
            };
            match res {
                Ok(0) => return (0, Some(Err::Eof)),
                Ok(n) => return (n, None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return (0, Some(self.io_err(&e))),
            }
        }
    }

    /// Go `connReader.Read` (server.go:819). The background byte is
    /// handed out without counting against the limit, as Go does.
    pub(crate) async fn read(&mut self, p: &mut [u8]) -> (usize, Option<Err>) {
        if self.hit_read_limit() {
            return (0, Some(Err::Eof));
        }
        if p.is_empty() {
            return (0, None);
        }
        let lim = usize::try_from(self.remain).unwrap_or(usize::MAX);
        let p = if p.len() > lim {
            p.get_mut(..lim).unwrap_or_default()
        } else {
            p
        };
        if let Some(b) = self.has_byte.take() {
            if let Some(first) = p.first_mut() {
                *first = b;
            }
            return (1, None);
        }
        let (n, err) = self.sock_read(p).await;
        if err.is_some() {
            // handleReadErrorLocked (server.go:809): any read error means
            // the connection is dead.
            self.ctx.cancel();
        }
        self.remain = self
            .remain
            .saturating_sub(i64::try_from(n).unwrap_or(i64::MAX));
        (n, err)
    }
}

/// The connection: its reader stack and its write buffer.
#[derive(Debug)]
pub(crate) struct ConnIo {
    pub(crate) cr: ConnReader,
    // bufio.Reader (bufio.go:32)
    // The 4 KiB read buffer: request heads and bodies (secrets) pass
    // through it; zeroed when the connection drops.
    buf: Zeroizing<Vec<u8>>,
    r: usize,
    w: usize,
    err: Option<Err>,
    last_byte: Option<u8>,
    // conn.bufw: zeroed after every flush (answer bodies can be secrets).
    out: Zeroizing<Vec<u8>>,
    /// `conn.bufw`'s 4 KiB flushes kept (a handler that streams,
    /// [`super::ResponseWriter`]): `out` holds what Go's buffer holds plus
    /// the first `due` bytes, which Go's `bufio.Writer` has already handed
    /// to the socket; [`ConnIo::flush_due`] writes them. Off (a replayed
    /// answer), everything goes out at the next flush, as before.
    pub(crate) bufw: bool,
    /// The bytes Go's 4 KiB buffer holds now (`bufw.Buffered()`).
    vb: usize,
    /// How many leading bytes of `out` Go would have written already.
    due: usize,
    /// `conn.werr != nil`: a write to the socket failed.
    pub(crate) werr: bool,
    /// The socket's write deadline (`SetWriteDeadline`; None = zero time).
    write_deadline: Option<Instant>,
    /// [`super::ServerOptions::write_stall`]: how long one write may make
    /// no progress (None = no limit).
    pub(crate) write_stall: Option<std::time::Duration>,
    /// A write to the socket failed because it made no progress for
    /// `write_stall` (then `werr` is set too).
    pub(crate) wtimeout: bool,
    /// The per-connection end every deadline is clamped to (None = no
    /// clamp).
    end: Option<Instant>,
    /// The server's `ErrorLog`.
    pub(crate) log: ErrorLog,
}

impl ConnIo {
    pub(crate) fn new(
        stream: Shared,
        laddr: String,
        raddr: String,
        ctx: Ctx,
        end: Option<Instant>,
        log: ErrorLog,
    ) -> Self {
        ConnIo {
            cr: ConnReader {
                stream,
                laddr,
                raddr,
                remain: 0,
                has_byte: None,
                // boundedListener.Accept's SetDeadline(time.Time{}),
                // clamped (statusport.go:85).
                deadline: end,
                ctx,
            },
            buf: Zeroizing::new(vec![0u8; BUF_SIZE]),
            r: 0,
            w: 0,
            err: None,
            last_byte: None,
            out: Zeroizing::new(Vec::with_capacity(BUF_SIZE)),
            bufw: false,
            vb: 0,
            due: 0,
            werr: false,
            write_deadline: end,
            write_stall: None,
            wtimeout: false,
            end,
            log,
        }
    }

    /// `slotConn.clamp` (statusport.go:101): a zero time or one after the
    /// end is the end.
    fn clamp(&self, t: Option<Instant>) -> Option<Instant> {
        match (t, self.end) {
            (_, None) => t,
            (None, Some(e)) => Some(e),
            (Some(t), Some(e)) => Some(t.min(e)),
        }
    }

    /// `rwc.SetReadDeadline(t)` (None = the zero time).
    pub(crate) fn set_read_deadline(&mut self, t: Option<Instant>) {
        self.cr.deadline = self.clamp(t);
    }

    /// `rwc.SetWriteDeadline(t)` (None = the zero time).
    pub(crate) fn set_write_deadline(&mut self, t: Option<Instant>) {
        self.write_deadline = self.clamp(t);
    }

    /// Whether the connection has the per-connection clamp: wg's status
    /// port wraps its connections (`slotConn`, statusport.go:95), and the
    /// wrapper has no `CloseWrite`, so `closeWriteAndWait` sends no FIN
    /// there.
    pub(crate) fn has_close_write(&self) -> bool {
        self.end.is_none()
    }

    /// `c.server.logf(…)` (server.go:3811): the standard logger, or
    /// nothing with a discarding `ErrorLog`.
    pub(crate) fn logf(&self, msg: &str) {
        self.log.printf(msg);
    }

    /// Go `conn.hijackLocked` (server.go:318) once the background read
    /// stopped: the stream and what the bufio reader holds (its buffered
    /// bytes, then the background byte: `bufr.Peek(Buffered()+1)`). None
    /// when the stream is still shared (never: the server loop holds the
    /// only handle by then).
    pub(crate) fn into_hijacked(mut self) -> Option<(Box<dyn Io>, Vec<u8>)> {
        let mut buffered = self.window(self.buffered()).to_vec();
        if let Some(b) = self.cr.has_byte.take() {
            buffered.push(b);
        }
        let m = Arc::try_unwrap(self.cr.stream.0).ok()?;
        let stream = match m.into_inner() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        Some((stream, buffered))
    }

    /// `Shutdown(Write)` on the socket (`closeWrite`), the error ignored.
    pub(crate) async fn shutdown_write(&mut self) {
        let s = self.cr.stream.clone();
        let _ = poll_fn(|cx| Pin::new(&mut **lock_stream(&s)).poll_shutdown(cx)).await;
    }

    /// `cw.res.conn.rwc.Close()` (chunkWriter.Write's error path,
    /// server.go:388): the socket is closed at once, while the handler may
    /// still run, and every later read or write on it (the background
    /// read's included) fails with `use of closed network connection`.
    /// Dropping the stream also drops what it carries: the listener's
    /// connection permit ([`super::Config::max_conns`]), as the gate's
    /// `slotConn.Close` releases its slot.
    pub(crate) fn close_stream(&mut self) {
        let old = {
            let mut g = lock_stream(&self.cr.stream);
            std::mem::replace(&mut *g, Box::new(ClosedIo))
        };
        drop(old);
    }

    /// Go `Reader.Buffered` (bufio.go:336).
    pub(crate) fn buffered(&self) -> usize {
        self.w.saturating_sub(self.r)
    }

    /// The first `n` buffered bytes (after a `peek`).
    pub(crate) fn window(&self, n: usize) -> &[u8] {
        let end = self.r.saturating_add(n).min(self.w);
        self.buf.get(self.r..end).unwrap_or_default()
    }

    /// Go `Reader.fill` (bufio.go:99).
    async fn fill(&mut self) {
        // Slide existing data to beginning.
        if self.r > 0 {
            self.buf.copy_within(self.r..self.w, 0);
            self.w = self.w.saturating_sub(self.r);
            self.r = 0;
        }
        if self.w >= self.buf.len() {
            // Go panics "bufio: tried to fill full buffer"; every caller
            // checks first.
            return;
        }
        // Read new data: try a limited number of times.
        for _ in 0..MAX_CONSECUTIVE_EMPTY_READS {
            let dst = self.buf.get_mut(self.w..).unwrap_or_default();
            let (n, err) = self.cr.read(dst).await;
            self.w = self.w.saturating_add(n).min(self.buf.len());
            if let Some(e) = err {
                self.err = Some(e);
                return;
            }
            if n > 0 {
                return;
            }
        }
        self.err = Some(Err::NoProgress);
    }

    /// Go `Reader.readErr` (bufio.go:129).
    fn read_err(&mut self) -> Option<Err> {
        self.err.take()
    }

    /// Go `Reader.Peek` (bufio.go:143): how many of the `n` bytes are
    /// buffered (read them with [`ConnIo::window`]) and the error.
    pub(crate) async fn peek(&mut self, n: usize) -> (usize, Option<Err>) {
        self.last_byte = None;
        while self.buffered() < n && self.buffered() < self.buf.len() && self.err.is_none() {
            self.fill().await; // b.w-b.r < len(b.buf) => buffer is not full
        }
        if n > self.buf.len() {
            return (self.buffered(), Some(Err::BufferFull));
        }
        // 0 <= n <= len(b.buf)
        let avail = self.buffered();
        if avail < n {
            // not enough data in buffer
            let err = self.read_err().unwrap_or(Err::BufferFull);
            return (avail, Some(err));
        }
        (n, None)
    }

    /// Go `Reader.Discard` (bufio.go:177).
    pub(crate) async fn discard(&mut self, n: usize) -> (usize, Option<Err>) {
        if n == 0 {
            return (0, None);
        }
        self.last_byte = None;
        let mut remain = n;
        loop {
            let mut skip = self.buffered();
            if skip == 0 {
                self.fill().await;
                skip = self.buffered();
            }
            if skip > remain {
                skip = remain;
            }
            self.r = self.r.saturating_add(skip);
            remain = remain.saturating_sub(skip);
            if remain == 0 {
                return (n, None);
            }
            if self.err.is_some() {
                return (n.saturating_sub(remain), self.read_err());
            }
        }
    }

    /// Go `Reader.Read` (bufio.go:216).
    pub(crate) async fn read(&mut self, p: &mut [u8]) -> (usize, Option<Err>) {
        if p.is_empty() {
            if self.buffered() > 0 {
                return (0, None);
            }
            return (0, self.read_err());
        }
        if self.r == self.w {
            if self.err.is_some() {
                return (0, self.read_err());
            }
            if p.len() >= self.buf.len() {
                // Large read, empty buffer.
                // Read directly into p to avoid copy.
                let (n, err) = self.cr.read(p).await;
                self.err = err;
                if n > 0 {
                    self.last_byte = p.get(n.saturating_sub(1)).copied();
                }
                return (n, self.read_err());
            }
            // One read.
            self.r = 0;
            self.w = 0;
            let (n, err) = self.cr.read(&mut self.buf).await;
            self.err = err;
            if n == 0 {
                return (0, self.read_err());
            }
            self.w = n.min(self.buf.len());
        }
        // copy as much as we can
        let src = self.buf.get(self.r..self.w).unwrap_or_default();
        let n = src.len().min(p.len());
        if let (Some(dst), Some(src)) = (p.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.r = self.r.saturating_add(n);
        self.last_byte = self.buf.get(self.r.saturating_sub(1)).copied();
        (n, None)
    }

    /// Go `Reader.ReadByte` (bufio.go:267).
    pub(crate) async fn read_byte(&mut self) -> Result<u8, Err> {
        while self.r == self.w {
            if self.err.is_some() {
                return Err(self.read_err().unwrap_or(Err::Eof));
            }
            self.fill().await; // buffer is empty
        }
        let c = self.buf.get(self.r).copied().unwrap_or(0);
        self.r = self.r.saturating_add(1);
        self.last_byte = Some(c);
        Ok(c)
    }

    /// Go `Reader.UnreadByte` (bufio.go:286).
    pub(crate) fn unread_byte(&mut self) {
        let Some(c) = self.last_byte else {
            return;
        };
        if self.r == 0 && self.w > 0 {
            return;
        }
        if self.r > 0 {
            self.r = self.r.saturating_sub(1);
        } else {
            // b.r == 0 && b.w == 0
            self.w = 1;
        }
        if let Some(slot) = self.buf.get_mut(self.r) {
            *slot = c;
        }
        self.last_byte = None;
    }

    /// Go `Reader.ReadSlice` (bufio.go:348), the line copied out
    /// (into zeroizing memory: a request line or a header line can hold a
    /// token or a secret).
    pub(crate) async fn read_slice(&mut self, delim: u8) -> (Zeroizing<Vec<u8>>, Option<Err>) {
        let mut s = 0usize; // search start index
        let (line, err);
        loop {
            // Search buffer.
            let from = self.r.saturating_add(s).min(self.w);
            let hay = self.buf.get(from..self.w).unwrap_or_default();
            if let Some(i) = hay.iter().position(|&c| c == delim) {
                let end = from.saturating_add(i).saturating_add(1);
                line = Zeroizing::new(self.buf.get(self.r..end).unwrap_or_default().to_vec());
                self.r = end;
                err = None;
                break;
            }
            // Pending error?
            if self.err.is_some() {
                line = Zeroizing::new(self.buf.get(self.r..self.w).unwrap_or_default().to_vec());
                self.r = self.w;
                err = self.read_err();
                break;
            }
            // Buffer full?
            if self.buffered() >= self.buf.len() {
                self.r = self.w;
                line = Zeroizing::new(self.buf.to_vec());
                err = Some(Err::BufferFull);
                break;
            }
            s = self.w.saturating_sub(self.r); // do not rescan area we scanned before
            self.fill().await; // buffer is not full
        }
        // Handle last byte, if any.
        if let Some(&c) = line.last() {
            self.last_byte = Some(c);
        }
        (line, err)
    }

    /// Go `Reader.ReadLine` (bufio.go:405): the line without its
    /// end-of-line bytes, whether it continues, the error.
    pub(crate) async fn read_line(&mut self) -> (Zeroizing<Vec<u8>>, bool, Option<Err>) {
        let (mut line, err) = self.read_slice(b'\n').await;
        if err == Some(Err::BufferFull) {
            // Handle the case where "\r\n" straddles the buffer.
            if line.last() == Some(&b'\r') {
                // Put the '\r' back on buf and drop it from line.
                // Let the next call to ReadLine check for "\r\n".
                self.r = self.r.saturating_sub(1);
                line.pop();
            }
            return (line, true, None);
        }
        if line.is_empty() {
            return (Zeroizing::new(Vec::new()), false, err);
        }
        if line.last() == Some(&b'\n') {
            let drop = if line.len() > 1 && line.get(line.len().saturating_sub(2)) == Some(&b'\r') {
                2
            } else {
                1
            };
            let n = line.len().saturating_sub(drop);
            line.truncate(n);
        }
        (line, false, None)
    }

    /// `conn.bufw.WriteString` (and the short `Write`s of the head):
    /// buffered until the next flush (dropped once a write failed: bufio's
    /// sticky error). With [`ConnIo::bufw`], Go's `Writer.WriteString`
    /// (bufio.go:745; `checkConnErrorWriter` is no `StringWriter`): the
    /// buffer is filled and flushed 4 KiB at a time.
    pub(crate) fn out_write(&mut self, p: &[u8]) {
        if self.werr {
            return;
        }
        let start = self.out.len();
        zeroizing_extend(&mut self.out, p);
        if self.bufw {
            self.note(start, p.len(), false);
        }
    }

    /// `conn.bufw.Write(p)` of body bytes: as [`ConnIo::out_write`], but
    /// with [`ConnIo::bufw`] Go's `Writer.Write` (bufio.go:665): a write
    /// larger than what is left goes to the socket straight from `p` once
    /// the buffer is empty.
    pub(crate) fn out_write_bytes(&mut self, p: &[u8]) {
        if self.werr {
            return;
        }
        let start = self.out.len();
        zeroizing_extend(&mut self.out, p);
        if self.bufw {
            self.note(start, p.len(), true);
        }
    }

    /// Where Go's 4 KiB `bufio.Writer` flushes for a write of `n` bytes
    /// that now sits at `out[start..]`.
    fn note(&mut self, start: usize, n: usize, direct: bool) {
        let mut pos = start;
        let mut rem = n;
        while rem > BUFW_SIZE.saturating_sub(self.vb) {
            let k = if direct && self.vb == 0 {
                rem
            } else {
                BUFW_SIZE.saturating_sub(self.vb)
            };
            pos = pos.saturating_add(k);
            rem = rem.saturating_sub(k);
            self.vb = 0;
            self.due = pos;
        }
        self.vb = self.vb.saturating_add(rem);
    }

    /// Turns on Go's 4 KiB flushes ([`ConnIo::bufw`]).
    pub(crate) fn keep_bufw_flushes(&mut self) {
        if !self.bufw {
            self.bufw = true;
            self.vb = self.out.len().min(BUFW_SIZE);
            self.due = 0;
        }
    }

    /// Writes the bytes Go's `bufio.Writer` would have handed to the
    /// socket by now (with [`ConnIo::bufw`]; a no-op otherwise), keeping
    /// the rest buffered. Errors as [`ConnIo::flush`].
    pub(crate) async fn flush_due(&mut self) {
        let due = self.due.min(self.out.len());
        self.due = 0;
        if due == 0 {
            return;
        }
        if !self.werr {
            let head = self.out.get(..due).unwrap_or_default();
            let res = write_all(&self.cr.stream, head, self.write_deadline, self.write_stall).await;
            self.write_failed(res);
        }
        if self.werr {
            self.out.zeroize();
            self.out.clear();
            self.vb = 0;
            return;
        }
        let tail = self.out.get(due..).unwrap_or_default();
        let mut rest = Zeroizing::new(Vec::with_capacity(BUF_SIZE.max(tail.len())));
        rest.extend_from_slice(tail);
        // The old buffer, written bytes included, is zeroed as it drops.
        self.out = rest;
    }

    /// `conn.bufw.Flush()` through `checkConnErrorWriter` (server.go:4282):
    /// the first write error is kept and cancels the connection's context.
    /// The buffer is zeroed after the write either way.
    pub(crate) async fn flush(&mut self) {
        if !self.werr && !self.out.is_empty() {
            let res = write_all(
                &self.cr.stream,
                &self.out,
                self.write_deadline,
                self.write_stall,
            )
            .await;
            self.write_failed(res);
        }
        self.out.zeroize();
        self.out.clear();
        self.vb = 0;
        self.due = 0;
    }

    /// A buffered write's outcome: the first error is kept and cancels
    /// the connection's context; a stall ([`WriteFail::Stalled`]) is also
    /// kept as `wtimeout`.
    fn write_failed(&mut self, res: Result<(), WriteFail>) {
        if let Err(e) = res {
            self.werr = true;
            self.wtimeout = matches!(e, WriteFail::Stalled);
            self.cr.ctx.cancel();
        }
    }

    /// `fmt.Fprintf(c.rwc, …)`: straight to the socket, the error ignored.
    pub(crate) async fn write_direct(&mut self, p: &[u8]) {
        let _ = write_all(&self.cr.stream, p, self.write_deadline, self.write_stall).await;
    }
}

/// `b.extend_from_slice(p)` that never leaves a copy behind: a growth
/// moves the bytes into a new zeroizing buffer and the old one is zeroed
/// as it drops. The buffer doubles; a write past the doubling (a whole
/// large body or event at once) gets its room and [`BUF_SIZE`] more, so
/// the short write after it (a chunk's end, an event's blank line) fits
/// instead of copying it all into a buffer twice its size (mcp-gate Task
/// 22 round 5: a 16 MiB result held 16 + 32 MiB there).
pub(crate) fn zeroizing_extend(b: &mut Zeroizing<Vec<u8>>, p: &[u8]) {
    let need = b.len().saturating_add(p.len());
    if need > b.capacity() {
        let doubled = b.capacity().saturating_mul(2);
        let cap = if need > doubled {
            need.saturating_add(BUF_SIZE)
        } else {
            doubled
        };
        let mut grown = Zeroizing::new(Vec::with_capacity(cap));
        grown.extend_from_slice(b);
        grown.extend_from_slice(p);
        *b = grown;
    } else {
        b.extend_from_slice(p);
    }
}

/// Why [`write_all`] failed.
#[derive(Debug)]
pub(crate) enum WriteFail {
    /// The socket's error, or its write deadline passed.
    Io(io::Error),
    /// One step (a write or the flush) made no progress for the stall
    /// limit ([`super::ServerOptions::write_stall`]).
    Stalled,
}

/// Every byte of `p` to the socket (Go's `netFD.Write` loops on short
/// writes), then the stream flushed; past `deadline` (the socket's write
/// deadline) it fails with a timeout, and with `stall` set any one step
/// that accepts no byte (or doesn't finish the flush) for that long fails
/// as [`WriteFail::Stalled`]: each byte accepted starts the wait again.
pub(crate) async fn write_all(
    stream: &Shared,
    p: &[u8],
    deadline: Option<Instant>,
    stall: Option<std::time::Duration>,
) -> Result<(), WriteFail> {
    let timeout = || WriteFail::Io(io::Error::from(io::ErrorKind::TimedOut));
    // Go's prepareWrite: a passed deadline fails before any byte.
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(timeout());
    }
    async fn step<T>(
        stall: Option<std::time::Duration>,
        f: impl Future<Output = io::Result<T>>,
    ) -> Result<T, WriteFail> {
        match stall {
            Some(s) => match tokio::time::timeout(s, f).await {
                Ok(r) => r.map_err(WriteFail::Io),
                Err(_) => Err(WriteFail::Stalled),
            },
            None => f.await.map_err(WriteFail::Io),
        }
    }
    let all = async {
        let mut p = p;
        while !p.is_empty() {
            let n = step(
                stall,
                poll_fn(|cx| Pin::new(&mut **lock_stream(stream)).poll_write(cx, p)),
            )
            .await;
            match n {
                Ok(0) => return Err(WriteFail::Io(io::Error::from(io::ErrorKind::WriteZero))),
                Ok(n) => p = p.get(n..).unwrap_or_default(),
                Err(WriteFail::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        step(
            stall,
            poll_fn(|cx| Pin::new(&mut **lock_stream(stream)).poll_flush(cx)),
        )
        .await
    };
    match deadline {
        Some(d) => tokio::time::timeout_at(d, all)
            .await
            .unwrap_or_else(|_| Err(timeout())),
        None => all.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A large write gets its room and a buffer's worth more, so the short
    /// write after it doesn't grow the buffer again; small writes still
    /// double. The bytes are the plain concatenation either way.
    #[test]
    fn zeroizing_extend_room_after_a_large_write() {
        let big = vec![b'x'; 1 << 20];
        let mut b = Zeroizing::new(Vec::with_capacity(BUF_SIZE));
        zeroizing_extend(&mut b, b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(b.capacity(), BUF_SIZE);
        zeroizing_extend(&mut b, &big);
        let after_big = b.capacity();
        assert_eq!(after_big, 19 + big.len() + BUF_SIZE);
        zeroizing_extend(&mut b, b"\r\n0\r\n\r\n");
        assert_eq!(b.capacity(), after_big, "the trailer fits");
        let mut want = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        want.extend_from_slice(&big);
        want.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(b.as_slice(), want.as_slice());

        let mut s = Zeroizing::new(Vec::with_capacity(8));
        zeroizing_extend(&mut s, b"12345678");
        zeroizing_extend(&mut s, b"9");
        assert_eq!(s.capacity(), 16, "a small write doubles");
        assert_eq!(s.as_slice(), b"123456789");
    }
}
