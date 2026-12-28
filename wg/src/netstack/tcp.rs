//! Tunnel TCP (W7): `TunnelListener` (Go `ListenTCP` + `Accept`),
//! `TunnelStream` (gonet's `TCPConn`: tokio `AsyncRead + AsyncWrite`,
//! `close_write` = `CloseWrite`, a FIN) and the dial.
//!
//! A stream's close is gonet's `TCPConn.Close`: a FIN after what is
//! queued, or, when received data is still unread, a reset (RST+ACK, the
//! unsent data discarded) as gVisor's endpoint.go:2550-2551 /
//! connect.go:1070-1093. gonet has no `SetLinger`. Dropping a stream
//! closes it; the netstack keeps the socket until the close completes or
//! the orphan linger passes. A dial that fails (timeout, ICMP error,
//! cancel) forgets its socket silently: gVisor sends nothing for a
//! connecting endpoint it closes (endpoint.go:1138 `handshakeFailed`).

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self, RecvError, State};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use super::pool::Pool;
use super::{lock, Dial, DialKey, NetError, Shared};

/// Why a dial failed (Go: the context's deadline, a refusal, or the stack
/// going away).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialError {
    /// No answer before the timeout (a destination without a peer, a
    /// silent port).
    Timeout,
    /// An RST answered the SYN, the address is unusable, or the D12 cap
    /// is reached.
    Refused,
    /// The netstack closed (or was never attached) during the dial.
    Cancelled,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DialError::Timeout => "dial: i/o timeout",
            DialError::Refused => "dial: connection refused",
            DialError::Cancelled => "dial: operation was canceled",
        })
    }
}

impl std::error::Error for DialError {}

pub(crate) fn v4(addr: IpAddress) -> Ipv4Addr {
    match addr {
        IpAddress::Ipv4(a) => a,
    }
}

/// Go `ListenTCP(port)`.
pub(crate) fn listen(sh: &Arc<Shared>, port: u16) -> Result<TunnelListener, NetError> {
    let notify = {
        let mut g = lock(&sh.inner);
        if g.closed {
            return Err(NetError::Closed);
        }
        if port == 0 || g.pools.contains_key(&port) {
            return Err(NetError::InUse);
        }
        let mut p = Pool::new();
        let others = g.pending_sockets();
        p.upkeep(&mut g, port, others, false);
        let n = p.notify.clone();
        g.pools.insert(port, p);
        n
    };
    sh.kick();
    Ok(TunnelListener {
        shared: sh.clone(),
        port,
        notify,
    })
}

/// A listening port; dropping it closes the port.
pub struct TunnelListener {
    shared: Arc<Shared>,
    port: u16,
    notify: Arc<Notify>,
}

impl fmt::Debug for TunnelListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelListener")
            .field("addr", &self.local_addr())
            .finish()
    }
}

impl TunnelListener {
    pub fn local_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.shared.addr, self.port)
    }

    /// The next connection whose handshake completed (Err once the
    /// netstack is closed).
    pub async fn accept(&self) -> Result<TunnelStream, NetError> {
        loop {
            let n = self.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            {
                let mut g = lock(&self.shared.inner);
                if g.closed {
                    return Err(NetError::Closed);
                }
                let Some(pool) = g.pools.get_mut(&self.port) else {
                    return Err(NetError::Closed);
                };
                if let Some(h) = pool.ready.pop_front() {
                    let s = g.sockets.get::<tcp::Socket>(h);
                    let peer = s
                        .remote_endpoint()
                        .map(|e| SocketAddrV4::new(v4(e.addr), e.port))
                        .unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
                    return Ok(TunnelStream::new(
                        self.shared.clone(),
                        h,
                        self.local_addr(),
                        peer,
                    ));
                }
            }
            n.await;
        }
    }
}

impl Drop for TunnelListener {
    fn drop(&mut self) {
        let mut g = lock(&self.shared.inner);
        if let Some(p) = g.pools.remove(&self.port) {
            p.shut(&mut g);
        }
        drop(g);
        self.shared.kick();
    }
}

/// A tunnel TCP connection.
pub struct TunnelStream {
    shared: Arc<Shared>,
    handle: Option<SocketHandle>,
    local: SocketAddrV4,
    peer: SocketAddrV4,
}

impl fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelStream")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish()
    }
}

impl TunnelStream {
    fn new(
        shared: Arc<Shared>,
        h: SocketHandle,
        local: SocketAddrV4,
        peer: SocketAddrV4,
    ) -> TunnelStream {
        TunnelStream {
            shared,
            handle: Some(h),
            local,
            peer,
        }
    }

    /// The remote end (Go `RemoteAddr`).
    pub fn peer_addr(&self) -> SocketAddrV4 {
        self.peer
    }

    /// The local end (Go `LocalAddr`).
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local
    }

    /// Go `CloseWrite`: a FIN after what is queued; reading goes on.
    pub fn close_write(&self) {
        if let Some(h) = self.handle {
            let mut g = lock(&self.shared.inner);
            if !g.closed {
                g.sockets.get_mut::<tcp::Socket>(h).close();
            }
            drop(g);
            self.shared.kick();
        }
    }

    /// Go `Close`: a FIN, or a reset when received data is unread; the
    /// stream is gone.
    pub fn close(mut self) {
        self.release();
    }

    fn release(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut g = lock(&self.shared.inner);
            if g.closed {
                g.remove_tcp(h);
            } else {
                let s = g.sockets.get::<tcp::Socket>(h);
                let connected = !matches!(
                    s.state(),
                    State::Closed | State::Listen | State::SynSent | State::SynReceived
                );
                let unread = connected && s.recv_queue() > 0;
                g.orphan(h, unread);
            }
            drop(g);
            self.shared.kick();
        }
    }
}

impl TunnelStream {
    /// The link role's splice (no copy buffer of its own): up to
    /// `buf.len()` received bytes copied into `buf` and left in the
    /// receive buffer; `Ok(0)` is the end of the stream, as `poll_read`.
    pub fn poll_peek(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let Some(h) = self.handle else {
            return Poll::Ready(Err(closed_err()));
        };
        let mut g = lock(&self.shared.inner);
        if g.closed {
            return Poll::Ready(Err(closed_err()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        match s.peek(buf.len()) {
            Ok([]) => {
                s.register_recv_waker(cx.waker());
                keep_waker(&mut g, h, 0, cx.waker());
                Poll::Pending
            }
            Ok(got) => {
                let n = got.len().min(buf.len());
                match (buf.get_mut(..n), got.get(..n)) {
                    (Some(dst), Some(src)) => {
                        dst.copy_from_slice(src);
                        Poll::Ready(Ok(n))
                    }
                    _ => Poll::Ready(Ok(0)),
                }
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(0)),
            Err(RecvError::InvalidState) => {
                if s.state() == State::Closed {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
                } else {
                    Poll::Ready(Ok(0))
                }
            }
        }
    }

    /// Drops the first `n` received bytes (at most what the last
    /// `poll_peek` returned), as a read of them would.
    pub fn consume(&mut self, n: usize) {
        let Some(h) = self.handle else {
            return;
        };
        let mut g = lock(&self.shared.inner);
        if g.closed {
            return;
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        let mut left = n;
        while left > 0 {
            match s.recv(|b| {
                let k = b.len().min(left);
                (k, k)
            }) {
                Ok(0) | Err(_) => break,
                Ok(k) => left = left.saturating_sub(k),
            }
        }
        drop(g);
        // Reading opened the window: the poll loop sends the update.
        self.shared.kick();
    }

    /// The free space of the send buffer (> 0): a `poll_write` of at most
    /// that many bytes takes them all. Errors as `poll_write`.
    pub fn poll_send_space(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(h) = self.handle else {
            return Poll::Ready(Err(closed_err()));
        };
        let mut g = lock(&self.shared.inner);
        if g.closed {
            return Poll::Ready(Err(closed_err()));
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        if !s.may_send() {
            let kind = if s.state() == State::Closed {
                io::ErrorKind::ConnectionReset
            } else {
                io::ErrorKind::BrokenPipe
            };
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        let free = s.send_capacity().saturating_sub(s.send_queue());
        if free == 0 {
            s.register_send_waker(cx.waker());
            keep_waker(&mut g, h, 1, cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(Ok(free))
    }
}

/// Keeps a stream's waker (read = 0, write = 1) for the netstack's stop.
fn keep_waker(g: &mut super::Inner, h: SocketHandle, i: usize, w: &std::task::Waker) {
    let slots = g.wakers.entry(h).or_default();
    if let Some(slot) = slots.get_mut(i) {
        match slot {
            Some(old) if old.will_wake(w) => {}
            _ => *slot = Some(w.clone()),
        }
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        self.release();
    }
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "netstack: closed")
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(h) = self.handle else {
            return Poll::Ready(Err(closed_err()));
        };
        let mut g = lock(&self.shared.inner);
        if g.closed {
            return Poll::Ready(Err(closed_err()));
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match s.recv_slice(buf.initialize_unfilled()) {
            Ok(0) => {
                s.register_recv_waker(cx.waker());
                keep_waker(&mut g, h, 0, cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                buf.advance(n);
                drop(g);
                // Reading opened the window: the poll loop sends the update.
                self.shared.kick();
                Poll::Ready(Ok(()))
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(())),
            Err(RecvError::InvalidState) => {
                if s.state() == State::Closed {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(h) = self.handle else {
            return Poll::Ready(Err(closed_err()));
        };
        let mut g = lock(&self.shared.inner);
        if g.closed {
            return Poll::Ready(Err(closed_err()));
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        if !s.may_send() {
            let kind = if s.state() == State::Closed {
                io::ErrorKind::ConnectionReset
            } else {
                io::ErrorKind::BrokenPipe
            };
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match s.send_slice(data) {
            Ok(0) => {
                s.register_send_waker(cx.waker());
                keep_waker(&mut g, h, 1, cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                drop(g);
                self.shared.kick();
                Poll::Ready(Ok(n))
            }
            Err(_) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// tokio's shutdown = `close_write` (FIN).
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_write();
        Poll::Ready(Ok(()))
    }
}

/// Ends a dial's bookkeeping; removes its socket silently (no RST: a
/// connecting endpoint gVisor closes sends nothing) unless the dial handed
/// it to a stream.
struct DialGuard<'a> {
    shared: &'a Arc<Shared>,
    key: DialKey,
    handle: Option<SocketHandle>,
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        let mut g = lock(&self.shared.inner);
        g.dials.remove(&self.key);
        if let Some(h) = self.handle.take() {
            g.remove_tcp(h);
        }
    }
}

/// Go `DialContextTCPAddrPort` with a deadline `timeout` from now.
pub(crate) async fn dial(
    sh: &Arc<Shared>,
    to: SocketAddrV4,
    timeout: Duration,
) -> Result<TunnelStream, DialError> {
    let (h, local) = {
        let mut g = lock(&sh.inner);
        if g.closed {
            return Err(DialError::Cancelled);
        }
        let port = g.ephemeral_port().ok_or(DialError::Refused)?;
        let size = g.dial_buffer;
        // The adaptive RX (Task ARX): a people dial's RX is large while
        // there is room, as an accepted socket's; a link dial's is fixed.
        let h = g
            .new_tcp(size, size, true, true)
            .ok_or(DialError::Refused)?;
        let remote = IpEndpoint::new((*to.ip()).into(), to.port());
        let local = IpListenEndpoint {
            addr: Some(sh.addr.into()),
            port,
        };
        let inner = &mut *g;
        let cx = inner.iface.context();
        let r = inner
            .sockets
            .get_mut::<tcp::Socket>(h)
            .connect(cx, remote, local);
        if r.is_err() {
            g.remove_tcp(h);
            return Err(DialError::Refused);
        }
        g.dials.insert(
            (port, *to.ip(), to.port()),
            Dial {
                handle: h,
                seq: None,
                waker: None,
                failed: None,
            },
        );
        (h, SocketAddrV4::new(sh.addr, port))
    };
    sh.kick();
    let key: DialKey = (local.port(), *to.ip(), to.port());
    let mut guard = DialGuard {
        shared: sh,
        key,
        handle: Some(h),
    };
    let wait = poll_fn(|cx| {
        let mut g = lock(&sh.inner);
        if g.closed {
            return Poll::Ready(Err(DialError::Cancelled));
        }
        if let Some(d) = g.dials.get_mut(&key) {
            if let Some(e) = d.failed {
                return Poll::Ready(Err(e));
            }
            d.waker = Some(cx.waker().clone());
        }
        let s = g.sockets.get_mut::<tcp::Socket>(h);
        match s.state() {
            State::SynSent | State::SynReceived => {
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
            State::Closed | State::Listen => Poll::Ready(Err(DialError::Refused)),
            _ => Poll::Ready(Ok(())),
        }
    });
    match tokio::time::timeout(timeout, wait).await {
        Ok(Ok(())) => {
            guard.handle = None;
            Ok(TunnelStream::new(sh.clone(), h, local, to))
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(DialError::Timeout),
    }
}
