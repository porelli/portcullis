//! internal/link connect.go: the two CONNECT handlers, `reject` and
//! `splice`.
//!
//! The handler runs Go's handler up to its `Hijack()` call (the checks,
//! the stream's admission, the dial, the data preamble), then hands the
//! rest to the server as the hijack function (G-W2): the 200 line and the
//! copies. A stream is dropped (Go's deferred `l.drop(s)`) by its
//! [`Guard`], wherever the handler or the hijacked part ends — also when
//! the server never runs the hijack, or a future is dropped or panics.
//!
//! D24: a panic in a handler answers 500 `internal error\n`, logs `wg:
//! ERROR: request handler panicked (link <path>)` and counts
//! `wg_panics_total{task="link_<path>"}` (Go's server recovers it and
//! closes the connection without an answer); a panic in the hijacked part
//! logs and counts the same, the connection closed.

use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddrV4;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use gocompat::http::server::{Body, Handler, HandlerFuture, Hijacked, Io, Reply, Request};
use gocompat::http::Header;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, ReadBuf};

use crate::linkdoc;
use crate::netstack::DialError;

use super::stream::{Path, Stream};
use super::{Inner, UpStream, DATA_PORT, PREAMBLE_WRITE_TIMEOUT};

/// The CONNECT answer once the stream is spliced.
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// One copy step's most bytes (a stack buffer of the poll, never kept).
const CHUNK: usize = 8192;
/// Copy steps per direction per poll before yielding.
const ROUNDS: usize = 16;

pub(crate) struct ConnectHandler {
    pub inner: Arc<Inner>,
    pub path: Path,
}

/// D24's `wg_panics_total` task of a path's handler.
fn task(path: Path) -> &'static str {
    match path {
        Path::Control => "link_control",
        Path::Data => "link_data",
    }
}

/// D24's line and count (the handler's or its hijacked part's panic).
fn note_panic(inner: &Inner, path: Path) {
    gocompat::log::printf(&format!(
        "wg: ERROR: request handler panicked (link {})",
        path.as_str()
    ));
    inner.panicked(task(path));
}

/// D24's answer, line and count.
fn panicked(inner: &Inner, path: Path) -> Reply {
    note_panic(inner, path);
    let mut h = Header::new();
    h.set(b"Connection", b"close");
    gocompat::http::error(h, b"internal error", 500).into()
}

/// Polls `fut` with each poll under `catch_unwind` (None: it panicked).
async fn unwind_safe<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(Poll::Ready(r)) => Poll::Ready(Some(r)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(None),
        },
    )
    .await
}

impl Handler for ConnectHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        let inner = self.inner.clone();
        let path = self.path;
        Box::pin(async move {
            match unwind_safe(handle(inner.clone(), path, req, body)).await {
                Some(r) => r,
                None => panicked(&inner, path),
            }
        })
    }
}

#[cfg(feature = "test-hooks")]
#[allow(clippy::panic)]
fn test_hook_panic(inner: &Inner) {
    if inner
        .panic_next
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        panic!("link test hook");
    }
}

#[cfg(not(feature = "test-hooks"))]
fn test_hook_panic(_inner: &Inner) {}

/// Go `reject`: counts `rejected{path,reason}`, `Connection: close`, then
/// `http.Error(w, http.StatusText(code), code)`.
fn reject(inner: &Inner, path: Path, reason: &str, code: u16) -> Reply {
    inner.metrics.rejected.inc(&[path.as_str(), reason]);
    let mut h = Header::new();
    h.set(b"Connection", b"close");
    gocompat::http::error(h, gocompat::http::status_text(code).as_bytes(), code).into()
}

/// What a request was admitted to: its stream, the dial and the preamble.
struct Admitted {
    s: Arc<Stream>,
    to: SocketAddrV4,
    preamble: Option<Vec<u8>>,
}

async fn handle(inner: Arc<Inner>, path: Path, req: &Request, body: &mut Body<'_>) -> Reply {
    test_hook_panic(&inner);
    if req.method != b"CONNECT" {
        return reject(&inner, path, "method", 405);
    }
    let admitted = match path {
        Path::Control => admit_control(&inner, req),
        Path::Data => admit_data(&inner, req),
    };
    match admitted {
        Ok(a) => splice(inner, a, body).await,
        Err(r) => r,
    }
}

/// Go `handleControl` up to its splice.
fn admit_control(inner: &Inner, req: &Request) -> Result<Admitted, Reply> {
    let path = Path::Control;
    let target = std::str::from_utf8(&req.host)
        .ok()
        .and_then(super::control_target);
    let Some((addr, ip)) = target else {
        return Err(reject(inner, path, "target", 403));
    };
    let mut st = inner.lock();
    let live = (inner.doc)();
    let cur = st.cur.clone();
    let p = live.as_deref().and_then(|d| d.peer_by_addr(&addr));
    let q = cur.as_deref().and_then(|d| d.peer_by_addr(&addr));
    let (Some(p), Some(q)) = (p, q) else {
        drop(st);
        return Err(reject(inner, path, "unknown_peer", 403));
    };
    if p.id != q.id || p.key() != q.key() {
        drop(st);
        return Err(reject(inner, path, "unknown_peer", 403));
    }
    let Some(s) = Inner::new_stream_locked(&mut st, path, q, String::new(), String::new()) else {
        drop(st);
        return Err(reject(inner, path, "busy", 503));
    };
    drop(st);
    Ok(Admitted {
        s,
        to: SocketAddrV4::new(ip, super::CONTROL_PORT),
        preamble: None,
    })
}

/// handleData's bearer: exactly one Proxy-Authorization value,
/// `Bearer <token>`, the token non-empty without a space or tab.
fn bearer(req: &Request) -> Option<&[u8]> {
    let auths = req.header.values(b"Proxy-Authorization");
    let [only] = auths else {
        return None;
    };
    let tok = only.strip_prefix(b"Bearer ")?;
    if tok.is_empty() || tok.iter().any(|&b| b == b' ' || b == b'\t') {
        return None;
    }
    Some(tok)
}

/// Go `handleData` up to its splice.
fn admit_data(inner: &Inner, req: &Request) -> Result<Admitted, Reply> {
    let path = Path::Data;
    let Some(tok) = bearer(req) else {
        return Err(reject(inner, path, "no_bearer", 403));
    };
    let pre = std::str::from_utf8(&req.host)
        .ok()
        .and_then(super::parse_relay_target);
    let Some(pre) = pre else {
        return Err(reject(inner, path, "target", 403));
    };
    let sum: [u8; 32] = Sha256::digest(tok).into();
    let sha = linkdoc::token_sha256(&sum);
    let mut st = inner.lock();
    let live = (inner.doc)();
    let cur = st.cur.clone();
    let rl = live.as_deref().and_then(|d| d.relay_by_token(&sha));
    let rc = cur.as_deref().and_then(|d| d.relay_by_token(&sha));
    let (Some(rl), Some(rc)) = (rl, rc) else {
        drop(st);
        return Err(reject(inner, path, "unknown_token", 403));
    };
    if rl != rc {
        drop(st);
        return Err(reject(inner, path, "unknown_token", 403));
    }
    if rc.instance != pre.instance {
        drop(st);
        return Err(reject(inner, path, "other_instance", 403));
    }
    let p = live.as_deref().and_then(|d| d.peer_by_id(&rc.server));
    let q = cur.as_deref().and_then(|d| d.peer_by_id(&rc.server));
    let ok = match (p, q) {
        (Some(p), Some(q)) => {
            p.key() == q.key() && p.addr() == q.addr() && q.state == linkdoc::STATE_READY
        }
        _ => false,
    };
    let q_ip = q
        .and_then(|q| q.addr())
        .and_then(|a| a.as4())
        .map(std::net::Ipv4Addr::from);
    let (Some(q), Some(q_ip), true) = (q, q_ip, ok) else {
        drop(st);
        return Err(reject(inner, path, "server_not_ready", 403));
    };
    let instance = rc.instance.clone();
    let Some(s) = Inner::new_stream_locked(&mut st, path, q, sha, instance) else {
        drop(st);
        return Err(reject(inner, path, "busy", 503));
    };
    drop(st);
    Ok(Admitted {
        s,
        to: SocketAddrV4::new(q_ip, DATA_PORT),
        preamble: Some(pre.line()),
    })
}

/// Go's `defer l.drop(s)`, and the stream's charge with the governor
/// (given back with it).
struct Guard {
    inner: Arc<Inner>,
    s: Arc<Stream>,
    _charge: Option<crate::governor::Charge>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.inner.drop_stream(&self.s);
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "link: stream closed")
}

/// Which of a stream's two connections a write goes to.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// The dial into the tunnel.
    Up,
    /// The hijacked client connection.
    Down,
}

/// Writes `data[*at..]` to `w`, moving `at`.
fn poll_write_rest<W: AsyncWrite + Unpin + ?Sized>(
    cx: &mut Context<'_>,
    w: &mut W,
    data: &[u8],
    at: &mut usize,
) -> Poll<io::Result<()>> {
    while *at < data.len() {
        let rest = data.get(*at..).unwrap_or_default();
        match Pin::new(&mut *w).poll_write(cx, rest) {
            Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(n)) => *at = at.saturating_add(n),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

/// Writes all of `data` to the stream's `slot` connection (an error once
/// the stream is closed). Callers race it against the stream's context:
/// a close drops the connection without waking a pending write.
async fn write_all(s: &Stream, slot: Slot, data: &[u8]) -> io::Result<()> {
    let mut at = 0usize;
    poll_fn(|cx| {
        s.with_conns(|c| match slot {
            Slot::Up => match c.up.as_mut() {
                Some(up) => poll_write_rest(cx, up.as_mut(), data, &mut at),
                None => Poll::Ready(Err(closed())),
            },
            Slot::Down => match c.down.as_mut() {
                Some(down) => poll_write_rest(cx, down.as_mut(), data, &mut at),
                None => Poll::Ready(Err(closed())),
            },
        })
    })
    .await
}

/// [`write_all`] until the stream's context ends (then an error).
async fn write_unless_closed(s: &Stream, slot: Slot, data: &[u8]) -> io::Result<()> {
    tokio::select! {
        biased;
        () = s.ctx.done() => Err(closed()),
        r = write_all(s, slot, data) => r,
    }
}

/// Go `splice` up to `Hijack()`: the dial (bounded by `DialTimeout` and
/// the stream's context), `attach`, the preamble under its 10 s write
/// deadline, then the hijack. Its refusals: `revoked` 403 when the stream
/// was closed meanwhile, `dial` 502.
async fn splice(inner: Arc<Inner>, a: Admitted, body: &mut Body<'_>) -> Reply {
    let Admitted { s, to, preamble } = a;
    let path = s.path;
    let mut guard = Guard {
        inner: inner.clone(),
        s: s.clone(),
        _charge: None,
    };
    // Task M (deny side `process-memory-budget`): the stream's own state
    // is charged with the process-wide governor before the dial (its
    // netstack socket is charged by the netstack); refused as a dial
    // that failed.
    if let Some(g) = inner.governor.get() {
        let cost = crate::governor::LINK_STREAM_COST;
        match g.charge(crate::governor::Role::Link, None, cost, false) {
            Some(c) => guard._charge = Some(c),
            None => return reject(&inner, path, "dial", 502),
        }
    }
    let lim = inner.lock().limits;
    let dial = inner.stack.clone().dial(to, lim.dial_timeout);
    let r = tokio::select! {
        biased;
        () = s.ctx.done() => Err(DialError::Cancelled),
        r = tokio::time::timeout(lim.dial_timeout, dial) => r.unwrap_or(Err(DialError::Timeout)),
    };
    let up = match r {
        Ok(up) => up,
        Err(_) => {
            if s.ctx.is_done() {
                return reject(&inner, path, "revoked", 403);
            }
            return reject(&inner, path, "dial", 502);
        }
    };
    if !s.attach_up(up) {
        return reject(&inner, path, "revoked", 403);
    }
    if let Some(line) = preamble {
        let w = tokio::time::timeout(
            PREAMBLE_WRITE_TIMEOUT,
            write_unless_closed(&s, Slot::Up, &line),
        )
        .await;
        if !matches!(w, Ok(Ok(()))) {
            return reject(&inner, path, "dial", 502);
        }
    }
    let drain = lim.drain_timeout;
    body.hijack(Box::new(move |h: Hijacked| {
        // Task M trim: the spliced part runs in its own task and the
        // hijack returns at once, so the server's connection task (its
        // whole `serve_io` frame, the request, the connection's reader
        // state) ends here instead of living as long as the stream. Only
        // the splice's own state stays (PORTING "Task M").
        tokio::spawn(async move {
            let inner = guard.inner.clone();
            if unwind_safe(hijacked(&guard, h, drain)).await.is_none() {
                note_panic(&inner, path);
            }
            drop(guard);
        });
        let fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(std::future::ready(()));
        fut
    }));
    Reply::default()
}

/// The rest of Go's `splice` after `Hijack()`: `attach(conn)`, the 200
/// line, then the copies until one side ends, then `DrainTimeout` for the
/// other (or the stream's close).
async fn hijacked(guard: &Guard, h: Hijacked, drain: Duration) {
    let s = &guard.s;
    let Hijacked { stream, buffered } = h;
    if !s.attach_down(stream) {
        return;
    }
    if write_unless_closed(s, Slot::Down, ESTABLISHED)
        .await
        .is_err()
    {
        return;
    }
    let mut cp = Copier::new(buffered);
    tokio::select! {
        biased;
        () = s.ctx.done() => return,
        () = poll_fn(|cx| cp.poll(cx, s, 1)) => {}
    }
    // One side ended: the other gets DrainTimeout to finish, then the
    // stream ends (the guard closes both connections): a peer that never
    // closes its side can't hold the slot.
    tokio::select! {
        biased;
        () = s.ctx.done() => {}
        () = poll_fn(|cx| cp.poll(cx, s, 2)) => {}
        () = tokio::time::sleep(drain) => {}
    }
}

/// A copy direction: copying, then `closeWrite` of its destination, then
/// done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dir {
    Copying,
    Closing,
    Done,
}

/// Both copies: tunnel → client (Go `io.Copy(conn, up)`, then
/// `closeWrite(conn)`) and client → tunnel (`io.Copy(up, brw.Reader)`,
/// the hijack's buffered bytes first, then `closeWrite(up)`).
struct Copier {
    /// Bytes for the tunnel not written yet (the hijack's buffered bytes,
    /// or what a short write left).
    pending: Vec<u8>,
    at: usize,
    a: Dir,
    b: Dir,
}

impl Copier {
    fn new(buffered: Vec<u8>) -> Copier {
        Copier {
            pending: buffered,
            at: 0,
            a: Dir::Copying,
            b: Dir::Copying,
        }
    }

    fn done(&self) -> usize {
        usize::from(self.a == Dir::Done).saturating_add(usize::from(self.b == Dir::Done))
    }

    /// Ready once `want` directions are done (or the stream is closed).
    fn poll(&mut self, cx: &mut Context<'_>, s: &Stream, want: usize) -> Poll<()> {
        s.with_conns(|c| {
            let (Some(up), Some(down)) = (c.up.as_mut(), c.down.as_mut()) else {
                return Poll::Ready(());
            };
            if self.a != Dir::Done {
                self.poll_a(cx, up.as_mut(), down.as_mut());
            }
            if self.b != Dir::Done {
                self.poll_b(cx, up.as_mut(), down.as_mut());
            }
            if self.done() >= want {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }

    /// tunnel → client: the tunnel's received bytes are peeked, written,
    /// and dropped from its buffer as far as the client took them.
    fn poll_a(&mut self, cx: &mut Context<'_>, up: &mut dyn UpStream, down: &mut dyn Io) {
        if self.a == Dir::Copying {
            let mut buf = [0u8; CHUNK];
            let mut rounds = 0usize;
            while self.a == Dir::Copying {
                if rounds == ROUNDS {
                    cx.waker().wake_by_ref();
                    return;
                }
                rounds = rounds.saturating_add(1);
                let n = match up.poll_peek(cx, &mut buf) {
                    Poll::Pending => return,
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                        self.a = Dir::Closing;
                        break;
                    }
                    Poll::Ready(Ok(n)) => n,
                };
                let got = buf.get(..n).unwrap_or_default();
                match Pin::new(&mut *down).poll_write(cx, got) {
                    Poll::Pending => return,
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => self.a = Dir::Closing,
                    Poll::Ready(Ok(k)) => up.consume(k.min(n)),
                }
            }
        }
        if self.a == Dir::Closing {
            match Pin::new(&mut *down).poll_shutdown(cx) {
                Poll::Pending => {}
                Poll::Ready(_) => self.a = Dir::Done,
            }
        }
    }

    /// Writes `pending` to the tunnel; false while some of it waits.
    fn flush_pending(&mut self, cx: &mut Context<'_>, up: &mut dyn UpStream) -> Option<bool> {
        while self.at < self.pending.len() {
            let rest = self.pending.get(self.at..).unwrap_or_default();
            match Pin::new(&mut *up).poll_write(cx, rest) {
                Poll::Pending => return Some(false),
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return None,
                Poll::Ready(Ok(k)) => self.at = self.at.saturating_add(k),
            }
        }
        if !self.pending.is_empty() {
            self.pending = Vec::new();
            self.at = 0;
        }
        Some(true)
    }

    /// client → tunnel: reads at most the tunnel's free send space, so
    /// what was read is written whole.
    fn poll_b(&mut self, cx: &mut Context<'_>, up: &mut dyn UpStream, down: &mut dyn Io) {
        if self.b == Dir::Copying {
            let mut buf = [0u8; CHUNK];
            let mut rounds = 0usize;
            while self.b == Dir::Copying {
                match self.flush_pending(cx, up) {
                    None => {
                        self.b = Dir::Closing;
                        break;
                    }
                    Some(false) => return,
                    Some(true) => {}
                }
                if rounds == ROUNDS {
                    cx.waker().wake_by_ref();
                    return;
                }
                rounds = rounds.saturating_add(1);
                // A broken tunnel side ends the copy at the next read (Go:
                // its write fails), not before.
                let space = match up.poll_send_space(cx) {
                    Poll::Pending => return,
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(_)) => 0,
                };
                let want = if space == 0 { 1 } else { space.min(CHUNK) };
                let Some(dst) = buf.get_mut(..want) else {
                    return;
                };
                let mut rb = ReadBuf::new(dst);
                match Pin::new(&mut *down).poll_read(cx, &mut rb) {
                    Poll::Pending => return,
                    Poll::Ready(Err(_)) => self.b = Dir::Closing,
                    Poll::Ready(Ok(())) if rb.filled().is_empty() || space == 0 => {
                        self.b = Dir::Closing;
                    }
                    Poll::Ready(Ok(())) => {
                        let got = rb.filled();
                        match Pin::new(&mut *up).poll_write(cx, got) {
                            Poll::Ready(Ok(k)) if k == got.len() => {}
                            Poll::Ready(Ok(k)) if k > 0 => {
                                self.pending = got.get(k..).unwrap_or_default().to_vec();
                                self.at = 0;
                            }
                            Poll::Ready(_) => self.b = Dir::Closing,
                            Poll::Pending => {
                                self.pending = got.to_vec();
                                self.at = 0;
                            }
                        }
                    }
                }
            }
        }
        if self.b == Dir::Closing {
            match Pin::new(&mut *up).poll_shutdown(cx) {
                Poll::Pending => {}
                Poll::Ready(_) => self.b = Dir::Done,
            }
        }
    }
}
