//! The people role's DNS servers on :53 (people.go `Serve`: a default
//! `dns.Server` per transport, the Forwarder as handler), as miekg/dns
//! v1.1.74's server.go runs them:
//!
//! - UDP: datagrams are read into `UDPSize` = 512 bytes (a longer one is
//!   cut); fewer than 12 bytes are dropped; each datagram is served on its
//!   own task and answered to its sender;
//! - TCP: one task per connection; a 2-byte length and the message, the
//!   first within `ReadTimeout` (2 s), every next one within the idle
//!   timeout (8 s); at most `maxTCPQueries` (128) per connection, then it
//!   is closed; a read error closes it; queries are served in order;
//! - each message (`serveDNS`): the header alone goes through
//!   `DefaultMsgAcceptFunc` before anything else is unpacked — a response
//!   is ignored (no answer), an opcode other than QUERY / NOTIFY gets
//!   NOTIMP, counts other than qd = 1, an ≤ 1, ns ≤ 1, ar ≤ 2 get FORMERR,
//!   both built from the header only; an accepted message that fails to
//!   unpack gets FORMERR built from what was parsed (`SetRcodeFormatError`
//!   on the partial request: rcode 1, opcode 0, QR, AA and Z cleared, the
//!   sections emptied, the question and the other header bits kept);
//! - the answer is `Pack`ed (a pack error, or over 65535 bytes on TCP,
//!   writes nothing); a write error is ignored.
//!
//! The listeners are traits so the servers run on the tunnel's netstack
//! (`TunnelUdp`, `TunnelListener`) and, in tests, on host sockets.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;

use crate::goport::dns::{raw_header, Msg, RawHeader};
use crate::netstack::{TunnelListener, TunnelStream, TunnelUdp};

/// `Server.UDPSize`'s default (`MinMsgSize`): the UDP read buffer.
pub const UDP_SIZE: usize = 512;
/// `dnsTimeout`: the TCP read timeout before the first query.
pub const READ_TIMEOUT: Duration = Duration::from_secs(2);
/// `tcpIdleTimeout`: before every next query on a TCP connection.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(8);
/// `maxTCPQueries`.
pub const MAX_TCP_QUERIES: usize = 128;
/// `MaxMsgSize`.
const MAX_MSG_SIZE: usize = 65535;
/// `headerSize`.
const HEADER_SIZE: usize = 12;

const QR: u16 = 1 << 15;
const OPCODE_QUERY: u16 = 0;
const OPCODE_NOTIFY: u16 = 4;
const FORMERR: u16 = 1;
const NOTIMP: u16 = 4;

/// The handler (`dns.Handler`): the answer to write for an accepted
/// request; `udp` = it came over UDP (`w.RemoteAddr()` is a `*UDPAddr`).
pub trait Handler: Send + Sync + 'static {
    fn serve_dns(&self, req: Msg, udp: bool) -> impl Future<Output = Msg> + Send;
}

/// `MsgAcceptAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Accept,
    Reject,
    Ignore,
    RejectNotImplemented,
}

/// `defaultMsgAcceptFunc`.
pub fn accept(h: &RawHeader) -> Action {
    if h.bits & QR != 0 {
        return Action::Ignore;
    }
    let opcode = h.bits >> 11 & 0xF;
    if opcode != OPCODE_QUERY && opcode != OPCODE_NOTIFY {
        return Action::RejectNotImplemented;
    }
    if h.qdcount != 1 || h.ancount > 1 || h.nscount > 1 || h.arcount > 2 {
        return Action::Reject;
    }
    Action::Accept
}

/// What `serveDNS` does with one message.
#[derive(Debug)]
pub enum Request {
    /// Nothing is written.
    Silent,
    /// The refusal to write (FORMERR / NOTIMP).
    Reply(Msg),
    /// The unpacked request for the handler.
    Serve(Msg),
}

/// The refusal: `SetRcodeFormatError(req)`, Zero cleared, NOTIMP's opcode
/// and rcode, the sections emptied.
fn refusal(mut req: Msg, notimp: bool) -> Msg {
    let opcode = req.hdr.opcode;
    req.hdr.rcode = FORMERR;
    req.hdr.opcode = 0;
    req.hdr.response = true;
    req.hdr.authoritative = false;
    req.hdr.zero = false;
    if notimp {
        req.hdr.opcode = opcode;
        req.hdr.rcode = NOTIMP;
    }
    req.answer.clear();
    req.ns.clear();
    req.extra.clear();
    req
}

/// `serveDNS` up to the handler.
pub fn request(m: &[u8]) -> Request {
    let Some(h) = raw_header(m) else {
        return Request::Silent;
    };
    // The header alone: `req.setHdr(dh)` and nothing else.
    let header_only = || Msg::unpack_partial(m.get(..HEADER_SIZE).unwrap_or_default()).0;
    match accept(&h) {
        Action::Ignore => Request::Silent,
        Action::Reject => Request::Reply(refusal(header_only(), false)),
        Action::RejectNotImplemented => Request::Reply(refusal(header_only(), true)),
        Action::Accept => match Msg::unpack_partial(m) {
            (req, None) => Request::Serve(req),
            (partial, Some(_)) => Request::Reply(refusal(partial, false)),
        },
    }
}

/// `response.WriteMsg`'s bytes (`None` = nothing written).
pub fn reply_bytes(m: &Msg, tcp: bool) -> Option<Vec<u8>> {
    let b = m.pack().ok()?;
    if tcp && b.len() > MAX_MSG_SIZE {
        return None;
    }
    Some(b)
}

/// One message to the bytes written back (`None` = silence).
pub async fn handle<H: Handler>(m: &[u8], h: &H, udp: bool) -> Option<Vec<u8>> {
    let answer = match request(m) {
        Request::Silent => return None,
        Request::Reply(r) => r,
        Request::Serve(req) => h.serve_dns(req, udp).await,
    };
    reply_bytes(&answer, !udp)
}

/// A UDP port the server reads (`net.PacketConn`).
pub trait PacketConn: Send + Sync + 'static {
    /// The next datagram, cut to `buf`.
    fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;
    fn send_to(
        &self,
        data: &[u8],
        to: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send;
}

impl PacketConn for TunnelUdp {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, from) = TunnelUdp::recv_from(self, buf).await?;
        Ok((n, SocketAddr::V4(from)))
    }

    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        match to {
            SocketAddr::V4(a) => TunnelUdp::send_to(self, data, a).await,
            SocketAddr::V6(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "netstack: IPv4 only",
            )),
        }
    }
}

impl PacketConn for tokio::net::UdpSocket {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        tokio::net::UdpSocket::recv_from(self, buf).await
    }

    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        tokio::net::UdpSocket::send_to(self, data, to).await
    }
}

/// Why `accept` failed.
#[derive(Debug)]
pub enum AcceptError {
    /// The listener is gone: the server returns.
    Closed(io::Error),
    /// Go's `Temporary()`: the server goes on.
    Temporary,
}

/// A TCP listener the server accepts on (`net.Listener`).
pub trait Listener: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn accept(&self) -> impl Future<Output = Result<Self::Stream, AcceptError>> + Send;
}

impl Listener for TunnelListener {
    type Stream = TunnelStream;

    async fn accept(&self) -> Result<TunnelStream, AcceptError> {
        TunnelListener::accept(self)
            .await
            .map_err(|e| AcceptError::Closed(io::Error::new(io::ErrorKind::NotConnected, e)))
    }
}

impl Listener for tokio::net::TcpListener {
    type Stream = tokio::net::TcpStream;

    async fn accept(&self) -> Result<tokio::net::TcpStream, AcceptError> {
        match tokio::net::TcpListener::accept(self).await {
            Ok((s, _)) => Ok(s),
            Err(e) if accept_temporary(&e) => {
                tokio::task::yield_now().await;
                Err(AcceptError::Temporary)
            }
            Err(e) => Err(AcceptError::Closed(e)),
        }
    }
}

/// Go 1.27's `Temporary()` of a read error: `syscall.Errno.Temporary` is
/// EINTR, EMFILE, ENFILE or a timeout (EAGAIN / EWOULDBLOCK, ETIMEDOUT);
/// anything else ends the server. The tunnel's port only ever fails
/// closed (`NotConnected`).
fn read_temporary(e: &io::Error) -> bool {
    use io::ErrorKind as K;
    matches!(e.kind(), K::Interrupted | K::WouldBlock | K::TimedOut)
        || matches!(e.raw_os_error(), Some(23 | 24))
}

/// `net.OpError.Temporary` of an accept error: a read's, plus
/// ECONNRESET and ECONNABORTED (only for accept, Go issue 6163).
fn accept_temporary(e: &io::Error) -> bool {
    use io::ErrorKind as K;
    read_temporary(e) || matches!(e.kind(), K::ConnectionReset | K::ConnectionAborted)
}

/// Reaps the tasks that are done (keeps the set small; their results are
/// nothing).
fn reap(set: &mut JoinSet<()>) {
    while set.try_join_next().is_some() {}
}

/// Waits for every task (Go's `defer wg.Wait()`).
async fn drain(mut set: JoinSet<()>) {
    while set.join_next().await.is_some() {}
}

/// UDP queries served at once (final review B-I2, deny-side class
/// `resolver-inflight-cap`): Go spawns a goroutine per datagram without
/// bound; past this a datagram is dropped unread (no answer, a lost
/// packet to the client).
pub const UDP_INFLIGHT: usize = 256;
/// UDP queries at once from one source address (its IP), within
/// [`UDP_INFLIGHT`]: one client can't take every place.
pub const UDP_INFLIGHT_PER_SOURCE: usize = 32;

#[derive(Debug, Default)]
struct InflightState {
    total: usize,
    by_source: std::collections::HashMap<std::net::IpAddr, usize>,
}

/// The UDP queries in flight: [`UDP_INFLIGHT`] in all,
/// [`UDP_INFLIGHT_PER_SOURCE`] per source address. A place is an RAII
/// [`InflightPermit`], given back when the query's task ends on any path
/// (answered, upstream error or timeout, a panic, an abort).
#[derive(Debug)]
pub struct UdpInflight {
    state: std::sync::Mutex<InflightState>,
    total: usize,
    per_source: usize,
}

impl Default for UdpInflight {
    fn default() -> UdpInflight {
        UdpInflight::new(UDP_INFLIGHT, UDP_INFLIGHT_PER_SOURCE)
    }
}

impl UdpInflight {
    /// Other sizes (tests).
    pub fn new(total: usize, per_source: usize) -> UdpInflight {
        UdpInflight {
            state: std::sync::Mutex::new(InflightState::default()),
            total,
            per_source,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, InflightState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A place for a query from `src`, or None (drop the datagram).
    pub fn try_take(self: &Arc<Self>, src: std::net::IpAddr) -> Option<InflightPermit> {
        let mut s = self.state();
        let mine = s.by_source.get(&src).copied().unwrap_or(0);
        if s.total >= self.total || mine >= self.per_source {
            return None;
        }
        s.total = s.total.saturating_add(1);
        s.by_source.insert(src, mine.saturating_add(1));
        Some(InflightPermit {
            of: self.clone(),
            src,
        })
    }

    /// The queries in flight now.
    pub fn in_flight(&self) -> usize {
        self.state().total
    }

    /// The source addresses holding places now.
    pub fn sources(&self) -> usize {
        self.state().by_source.len()
    }
}

/// One UDP query's place (see [`UdpInflight`]).
#[derive(Debug)]
pub struct InflightPermit {
    of: Arc<UdpInflight>,
    src: std::net::IpAddr,
}

impl Drop for InflightPermit {
    fn drop(&mut self) {
        let mut s = self.of.state();
        s.total = s.total.saturating_sub(1);
        let left = s
            .by_source
            .get(&self.src)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        if left == 0 {
            s.by_source.remove(&self.src);
        } else {
            s.by_source.insert(self.src, left);
        }
    }
}

/// `serveUDP` until the port fails (its error), after the datagrams in
/// flight are answered (Go's `wg.Wait()`). Dropping the future aborts
/// them instead. At most [`UDP_INFLIGHT`] queries at once
/// ([`UDP_INFLIGHT_PER_SOURCE`] per source address); past that a datagram
/// is dropped.
pub async fn serve_udp<P: PacketConn, H: Handler>(conn: P, handler: Arc<H>) -> io::Error {
    serve_udp_capped(conn, handler, Arc::new(UdpInflight::default())).await
}

/// [`serve_udp`] within `inflight`.
pub async fn serve_udp_capped<P: PacketConn, H: Handler>(
    conn: P,
    handler: Arc<H>,
    inflight: Arc<UdpInflight>,
) -> io::Error {
    let conn = Arc::new(conn);
    let mut buf = vec![0u8; UDP_SIZE];
    let mut tasks = JoinSet::new();
    loop {
        reap(&mut tasks);
        let (n, from) = match conn.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) if read_temporary(&e) => continue,
            Err(e) => {
                drain(tasks).await;
                return e;
            }
        };
        let Some(m) = buf.get(..n).filter(|m| m.len() >= HEADER_SIZE) else {
            continue;
        };
        let Some(place) = inflight.try_take(from.ip()) else {
            continue;
        };
        let m = m.to_vec();
        let (c, h) = (conn.clone(), handler.clone());
        tasks.spawn(async move {
            let _place = place;
            if let Some(b) = handle(&m, &*h, true).await {
                let _ = c.send_to(&b, from).await;
            }
        });
    }
}

/// `serveTCP` until the listener fails (its error), after its connections
/// end (Go's `wg.Wait()`). Dropping the future aborts them instead.
pub async fn serve_tcp<L: Listener, H: Handler>(listener: L, handler: Arc<H>) -> io::Error {
    let mut tasks = JoinSet::new();
    loop {
        reap(&mut tasks);
        match listener.accept().await {
            Ok(s) => {
                tasks.spawn(serve_tcp_conn(s, handler.clone()));
            }
            Err(AcceptError::Closed(e)) => {
                drain(tasks).await;
                return e;
            }
            Err(AcceptError::Temporary) => {}
        }
    }
}

/// `readTCP`: a 2-byte length and the message.
async fn read_tcp<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Vec<u8>> {
    let mut l = [0u8; 2];
    s.read_exact(&mut l).await?;
    let mut m = vec![0u8; usize::from(u16::from_be_bytes(l))];
    s.read_exact(&mut m).await?;
    Ok(m)
}

/// `serveTCPConn`.
async fn serve_tcp_conn<S, H>(mut s: S, handler: Arc<H>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler,
{
    let mut timeout = READ_TIMEOUT;
    for _ in 0..MAX_TCP_QUERIES {
        let m = match tokio::time::timeout(timeout, read_tcp(&mut s)).await {
            Ok(Ok(m)) => m,
            _ => break,
        };
        if let Some(b) = handle(&m, &*handler, false).await {
            let len = u16::try_from(b.len()).unwrap_or(u16::MAX).to_be_bytes();
            let mut frame = Vec::with_capacity(b.len().saturating_add(2));
            frame.extend_from_slice(&len);
            frame.extend_from_slice(&b);
            // WriteMsg's error is ignored; the next read fails instead.
            let _ = s.write_all(&frame).await;
        }
        timeout = IDLE_TIMEOUT;
    }
    // w.Close(): the stream is closed when dropped.
    let _ = s.flush().await;
}
