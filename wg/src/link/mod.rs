//! internal/link: the link role's CONNECT control and data paths, its
//! streams, caps, drain and reload (Task 15, link.go / connect.go /
//! metrics.go's peer collector) and the agent metrics (Task 16, [`agent`]).
//!
//! The role is a WireGuard server for worker servers whose netstack has
//! zero listeners: it only dials into the tunnel, for two internal
//! clients on their own Docker networks — the Hub's control path (`CONNECT
//! <worker ip>:7443`, [`Link::serve_control`]) and the relays' data path
//! (`CONNECT <instance>.<service>.relay:<port>` with a per-instance bearer,
//! [`Link::serve_data`]; link writes the data preamble itself, so a relay
//! can't name another instance).
//!
//! Peers come from link.json ([`crate::linkdoc`]): every ready or
//! enrolling server, its `/32`, **no endpoint and no keepalive** (Go's
//! `tunnel.PeerConfig{PublicKey, IP}`: workers dial in and keep the NAT
//! open). [`Link::reload`] applies a document: the device's peers become
//! exactly its peers, then every open stream it no longer allows is closed
//! — synchronously: when `reload` returns, the connections of every
//! stream it closed are closed (`stream.rs`). Every CONNECT must be
//! allowed both by the live document ([`DocSource`]) and by the one the
//! last reload applied. A missing or invalid document means no peers and
//! every CONNECT refused.
//!
//! The HTTP servers are gocompat's port of Go's `http.Server` (G-W1) with
//! Go's settings: `ReadHeaderTimeout` 10 s, `MaxHeaderBytes` 16 KiB, the
//! discarding `ErrorLog`, no per-connection deadline. A stream is the
//! handler's hijack (G-W2): gocompat's hijacked stream has its deadlines
//! cleared, as Go's `conn.SetDeadline(time.Time{})` after `Hijack`; the
//! one deadline link sets itself is the preamble's 10 s write deadline
//! ([`PREAMBLE_WRITE_TIMEOUT`]).
//!
//! The splice keeps no copy buffer per stream (Go's `io.Copy`: 32 KiB
//! each way): tunnel → client peeks the tunnel socket's receive buffer and
//! drops what the client connection took ([`UpStream::poll_peek`] /
//! [`UpStream::consume`]); client → tunnel reads at most the tunnel
//! socket's free send space ([`UpStream::poll_send_space`]), so a read is
//! always written whole. The bytes the server read past the request (the
//! hijack's buffered bytes, at most its 4 KiB reader) and a short write's
//! remainder of one read (at most 8 KiB) are held until they are written.

pub mod agent;
mod connect;
mod stream;
mod target;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use gocompat::gotime::Time;
#[cfg(feature = "test-hooks")]
use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

use crate::goport::prom::expose::u64_to_f64;
use crate::goport::prom::negotiate::i64_to_f64;
use crate::goport::prom::{Collector, ConstMetric, Desc, ValueType};
use crate::linkdoc::{self, Doc, Peer};
use crate::metrics::{LinkMetrics, Metrics};
use crate::netstack::{DialError, TunnelStream};
use crate::status::LinkPeer;
use crate::tunnel::{PeerConfig, PeerStat};

pub use agent::CONTROL_PORT;
pub use stream::Path;
pub use target::{control_target, parse_relay_target, Preamble, RELAY_SUFFIX, SERVICE_PATTERN};

use stream::Stream;

/// Go `DataPort`: the agent's data port on a worker's tunnel address.
pub const DATA_PORT: u16 = 7000;
/// Go `MTU` of the link tunnel.
pub const MTU: u16 = 1380;
/// Go `DefaultDialTimeout`.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Go `DefaultMaxControlStreams`.
pub const DEFAULT_MAX_CONTROL_STREAMS: usize = 256;
/// Go `DefaultMaxDataStreams`.
pub const DEFAULT_MAX_DATA_STREAMS: usize = 8192;
/// Go `DefaultMaxControlPerPeer`.
pub const DEFAULT_MAX_CONTROL_PER_PEER: usize = 32;
/// Go `DefaultMaxDataPerPeer`.
pub const DEFAULT_MAX_DATA_PER_PEER: usize = 1024;
/// Go `DefaultDrainTimeout`: after one side of a stream ends, the other
/// gets this long to finish.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// splice's `up.SetWriteDeadline(time.Now().Add(10 * time.Second))` for
/// the data preamble.
pub const PREAMBLE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// serve's `ReadHeaderTimeout`.
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// serve's `MaxHeaderBytes`.
pub const MAX_HEADER_BYTES: usize = 16 << 10;

/// The live document (Go's `doc func() *linkdoc.Doc`; None when missing or
/// invalid).
pub type DocSource = Arc<dyn Fn() -> Option<Arc<Doc>> + Send + Sync>;

/// A dial into the tunnel as the splice uses it: a byte stream with a
/// peek at its receive buffer and its free send space (the netstack's
/// [`TunnelStream`]). `poll_shutdown` is Go's `CloseWrite` (a FIN);
/// dropping it is `Close`.
pub trait UpStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Up to `buf.len()` received bytes copied into `buf`, still unread;
    /// `Ok(0)` = the end of the stream (for a non-empty `buf`).
    fn poll_peek(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    /// Drops the first `n` received bytes (≤ the last peek's count).
    fn consume(&mut self, n: usize);
    /// The free send space (> 0): a write of at most that many bytes is
    /// taken whole.
    fn poll_send_space(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>>;
}

impl UpStream for TunnelStream {
    fn poll_peek(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        TunnelStream::poll_peek(self, cx, buf)
    }
    fn consume(&mut self, n: usize) {
        TunnelStream::consume(self, n);
    }
    fn poll_send_space(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        TunnelStream::poll_send_space(self, cx)
    }
}

/// A dial's future.
pub type UpDial = Pin<Box<dyn Future<Output = Result<Box<dyn UpStream>, DialError>> + Send>>;

/// What link needs of its stack (Go `*tunnel.Stack`): `SyncPeers`,
/// `PeerStats` and `DialTCP`. [`crate::tunnel::Stack`] in the role; tests
/// and the fuzz harness give their own.
pub trait LinkStack: Send + Sync + 'static {
    fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String>;
    fn peer_stats(&self) -> BTreeMap<String, PeerStat>;
    /// A TCP connection to `to` through the tunnel within `timeout`.
    fn dial(self: Arc<Self>, to: SocketAddrV4, timeout: Duration) -> UpDial;
}

impl LinkStack for crate::tunnel::Stack {
    fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String> {
        crate::tunnel::Stack::sync_peers(self, peers)
    }
    fn peer_stats(&self) -> BTreeMap<String, PeerStat> {
        crate::tunnel::Stack::peer_stats(self)
    }
    fn dial(self: Arc<Self>, to: SocketAddrV4, timeout: Duration) -> UpDial {
        Box::pin(async move {
            let s: Box<dyn UpStream> = Box::new(self.dial_tcp(to, timeout).await?);
            Ok(s)
        })
    }
}

/// Go's `Link` fields `DialTimeout`, `MaxControlStreams`, `MaxDataStreams`,
/// `MaxControlPerPeer`, `MaxDataPerPeer`, `DrainTimeout`. Each stream cap
/// is checked on its own: control has capacity data can't use up, and one
/// server's share can't starve the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub dial_timeout: Duration,
    pub max_control_streams: usize,
    pub max_data_streams: usize,
    pub max_control_per_peer: usize,
    pub max_data_per_peer: usize,
    pub drain_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            max_control_streams: DEFAULT_MAX_CONTROL_STREAMS,
            max_data_streams: DEFAULT_MAX_DATA_STREAMS,
            max_control_per_peer: DEFAULT_MAX_CONTROL_PER_PEER,
            max_data_per_peer: DEFAULT_MAX_DATA_PER_PEER,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }
}

/// Go `Link`'s `mu`-guarded fields (and the limits, read under it).
struct State {
    /// The document Reload applied (None: none / failed).
    cur: Option<Arc<Doc>>,
    sync_err: String,
    streams: BTreeMap<u64, Arc<Stream>>,
    next_id: u64,
    limits: Limits,
}

pub(crate) struct Inner {
    stack: Arc<dyn LinkStack>,
    doc: DocSource,
    state: Mutex<State>,
    metrics: LinkMetrics,
    /// D24: where a recovered handler panic is counted.
    panics: OnceLock<Arc<Metrics>>,
    /// Task M: the process-wide memory governor (unset: ungoverned).
    governor: OnceLock<Arc<crate::governor::Governor>>,
    #[cfg(feature = "test-hooks")]
    panic_next: std::sync::atomic::AtomicBool,
}

/// Go `*Link`: the running role (cheap to clone; every clone is the same
/// link).
#[derive(Clone)]
pub struct Link {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("open_streams", &self.open_streams())
            .finish_non_exhaustive()
    }
}

/// Go's `PeerConfig{PublicKey: p.Key(), IP: p.Addr()}`: no endpoint, no
/// keepalive (None when the peer has no IPv4 address, which an accepted
/// document never has).
fn peer_config(p: &Peer) -> Option<PeerConfig> {
    let IpAddr::V4(ip) = p.addr()?.ip else {
        return None;
    };
    Some(PeerConfig {
        public_key: p.key(),
        ip,
        endpoint: None,
        keepalive: 0,
    })
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go `newStreamLocked`: a stream for peer `p` (None when at the global
    /// cap for its kind or at `p`'s own share of it).
    fn new_stream_locked(
        st: &mut State,
        path: Path,
        p: &Peer,
        token: String,
        instance: String,
    ) -> Option<Arc<Stream>> {
        let (mut total, mut mine) = (0usize, 0usize);
        for s in st.streams.values().filter(|s| s.path == path) {
            total = total.saturating_add(1);
            if s.peer_id == p.id {
                mine = mine.saturating_add(1);
            }
        }
        let (lim, per_peer) = match path {
            Path::Control => (
                st.limits.max_control_streams,
                st.limits.max_control_per_peer,
            ),
            Path::Data => (st.limits.max_data_streams, st.limits.max_data_per_peer),
        };
        if total >= lim || mine >= per_peer {
            return None;
        }
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        let s = Arc::new(Stream::new(id, path, p, token, instance));
        st.streams.insert(id, s.clone());
        Some(s)
    }

    /// Go `drop`.
    fn drop_stream(&self, s: &Stream) {
        self.lock().streams.remove(&s.id);
        s.close();
    }

    fn open_streams(&self) -> usize {
        self.lock().streams.len()
    }

    /// Go `Peers`.
    fn peers(&self) -> Vec<LinkPeer> {
        let Some(d) = self.lock().cur.clone() else {
            return Vec::new();
        };
        let st = self.stack.peer_stats();
        d.peers
            .iter()
            .map(|p| {
                let mut lp = LinkPeer {
                    id: p.id.clone(),
                    ip: p.ip.clone(),
                    handshake: None,
                    rx: 0,
                    tx: 0,
                };
                if let Some(s) = st.get(&p.public_key) {
                    lp.handshake = s
                        .handshake
                        .map(|h| Time::from_system_time(crate::tunnel::truncate_to_second(h)));
                    lp.rx = i64::try_from(s.rx).unwrap_or(i64::MAX);
                    lp.tx = i64::try_from(s.tx).unwrap_or(i64::MAX);
                }
                lp
            })
            .collect()
    }

    /// D24: a recovered panic of `task`.
    fn panicked(&self, task: &str) {
        if let Some(m) = self.panics.get() {
            m.panicked(task);
        }
    }
}

impl Link {
    /// Go `New`: wraps a running stack (address `linkdoc::LINK_ADDR`).
    /// `doc` returns the live document; every CONNECT must be allowed both
    /// by it and by the document the last [`Link::reload`] applied (none
    /// yet: every CONNECT refused, status "link.json: not read yet").
    pub fn new(stack: Arc<dyn LinkStack>, doc: DocSource) -> Link {
        Link::with_metrics(stack, doc, LinkMetrics::new())
    }

    /// [`Link::new`] counting on `metrics` (a restarted link role's: the
    /// registered vectors stay the same).
    pub fn with_metrics(stack: Arc<dyn LinkStack>, doc: DocSource, metrics: LinkMetrics) -> Link {
        Link {
            inner: Arc::new(Inner {
                stack,
                doc,
                state: Mutex::new(State {
                    cur: None,
                    sync_err: "link.json: not read yet".to_string(),
                    streams: BTreeMap::new(),
                    next_id: 0,
                    limits: Limits::default(),
                }),
                metrics,
                panics: OnceLock::new(),
                governor: OnceLock::new(),
                #[cfg(feature = "test-hooks")]
                panic_next: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    pub fn limits(&self) -> Limits {
        self.inner.lock().limits
    }

    /// Sets the limits (Go's exported fields; new streams see them).
    pub fn set_limits(&self, l: Limits) {
        self.inner.lock().limits = l;
    }

    /// D24: count recovered handler panics in `m` (`wg_panics_total`,
    /// tasks `link_control` / `link_data`).
    pub fn count_panics_in(&self, m: Arc<Metrics>) {
        let _ = self.inner.panics.set(m);
    }

    /// Task M: every spliced stream is charged
    /// [`crate::governor::LINK_STREAM_COST`] with `g` before its dial
    /// (refused: `dial` 502); set once, before the link serves.
    pub fn set_governor(&self, g: Arc<crate::governor::Governor>) {
        let _ = self.inner.governor.set(g);
    }

    /// The governor it charges (None: ungoverned).
    pub fn governor(&self) -> Option<&Arc<crate::governor::Governor>> {
        self.inner.governor.get()
    }

    /// Go `Reload`: applies `d` (None: no document). The stack's peers
    /// become exactly `d`'s (ready + enrolling, `/32`, no endpoint, no
    /// keepalive), then every open stream `d` no longer allows is closed,
    /// its connections closed before this returns. If the peers can't be
    /// applied the role holds no peers and refuses everything. Ordered:
    /// Go's Watcher calls it from one goroutine, the role from one task.
    pub fn reload(&self, d: Option<Arc<Doc>>) {
        let mut d = d;
        let peers: Option<Vec<PeerConfig>> = match &d {
            None => Some(Vec::new()),
            Some(doc) => doc.peers.iter().map(peer_config).collect(),
        };
        let failed = match peers {
            Some(ps) => self.inner.stack.sync_peers(&ps).is_err(),
            None => true,
        };
        if failed {
            d = None;
            let _ = self.inner.stack.sync_peers(&[]);
        }
        let gone: Vec<Arc<Stream>> = {
            let mut st = self.inner.lock();
            st.cur = d.clone();
            st.sync_err = match (&d, failed) {
                (_, true) => {
                    "link: applying the peers failed; every CONNECT is refused".to_string()
                }
                (None, false) => "link.json: unavailable".to_string(),
                (Some(_), false) => String::new(),
            };
            let ids: Vec<u64> = st
                .streams
                .iter()
                .filter(|(_, s)| !s.allowed_by(d.as_deref()))
                .map(|(&id, _)| id)
                .collect();
            ids.iter().filter_map(|id| st.streams.remove(id)).collect()
        };
        for s in gone {
            self.inner.metrics.closed.inc(&[s.path.as_str()]);
            s.close();
        }
    }

    /// Go `CloseAll`: ends every open stream (shutdown).
    pub fn close_all(&self) {
        let all: Vec<Arc<Stream>> = {
            let mut st = self.inner.lock();
            std::mem::take(&mut st.streams).into_values().collect()
        };
        for s in all {
            s.close();
        }
    }

    /// Go `Status`: ok once a document is applied, else why not.
    pub fn status(&self) -> (bool, String) {
        let st = self.inner.lock();
        (st.sync_err.is_empty(), st.sync_err.clone())
    }

    /// Go `OpenStreams`.
    pub fn open_streams(&self) -> usize {
        self.inner.open_streams()
    }

    /// Go `Peers`: the applied document's peers with their device state.
    pub fn peers(&self) -> Vec<LinkPeer> {
        self.inner.peers()
    }

    /// The live and the applied document (Go `docsLocked`, under the
    /// link's lock).
    pub fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        let st = self.inner.lock();
        ((self.inner.doc)(), st.cur.clone())
    }

    /// The counters (`wg_link_connect_rejected_total`,
    /// `wg_link_streams_closed_total`) and the peer descriptors.
    pub fn metrics(&self) -> &LinkMetrics {
        &self.inner.metrics
    }

    /// The peer collector (Go `peerCollector{l}`).
    pub fn peer_collector(&self) -> Arc<dyn Collector> {
        Arc::new(PeerCollector(self.inner.clone()))
    }

    /// Go `Collectors`: the two vectors, then the peer collector.
    pub fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        vec![
            self.inner.metrics.rejected.clone(),
            self.inner.metrics.closed.clone(),
            self.peer_collector(),
        ]
    }

    /// Go `ServeControl`: the Hub's `CONNECT <worker ip>:7443` on
    /// `listener` until the future is dropped (or accepting fails, its
    /// error returned). Anything but CONNECT is 405; another target 403.
    pub async fn serve_control(&self, listener: TcpListener) -> io::Error {
        self.serve(listener, Path::Control).await
    }

    /// Go `ServeData`: the relays' `CONNECT
    /// <instance>.<service>.relay:<port>` with `Proxy-Authorization: Bearer
    /// <token>`.
    pub async fn serve_data(&self, listener: TcpListener) -> io::Error {
        self.serve(listener, Path::Data).await
    }

    async fn serve(&self, listener: TcpListener, path: Path) -> io::Error {
        gocompat::http::server::serve(listener, self.handler(path), server_options()).await
    }

    /// The path's handler (for `serve_conn` on another stream: the fuzz
    /// harness and the tests).
    pub fn handler(&self, path: Path) -> Arc<dyn gocompat::http::server::Handler> {
        Arc::new(connect::ConnectHandler {
            inner: self.inner.clone(),
            path,
        })
    }

    /// test-hooks: the next request's handler panics (D24).
    #[cfg(feature = "test-hooks")]
    pub fn panic_next_request(&self) {
        self.inner
            .panic_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// test-hooks: Go's `newStreamLocked` for `peer_id` of the applied
    /// document (TestSeparateStreamCaps / TestPerPeerDataCap); the stream
    /// is dropped with the handle.
    #[cfg(feature = "test-hooks")]
    pub fn open_test_stream(&self, path: Path, peer_id: &str) -> Option<TestStream> {
        let mut st = self.inner.lock();
        let cur = st.cur.clone()?;
        let p = cur.peer_by_id(peer_id)?;
        let s = Inner::new_stream_locked(&mut st, path, p, String::new(), String::new())?;
        Some(TestStream {
            inner: self.inner.clone(),
            s,
        })
    }
}

/// test-hooks: an admitted stream with no connection.
#[cfg(feature = "test-hooks")]
pub struct TestStream {
    inner: Arc<Inner>,
    s: Arc<Stream>,
}

#[cfg(feature = "test-hooks")]
impl Drop for TestStream {
    fn drop(&mut self) {
        self.inner.drop_stream(&self.s);
    }
}

/// Go's `http.Server{ReadHeaderTimeout: 10s, MaxHeaderBytes: 16 KiB,
/// ErrorLog: discard}` (no other timeout, no per-connection deadline).
pub fn server_options() -> gocompat::http::server::ServerOptions {
    gocompat::http::server::ServerOptions {
        config: gocompat::http::server::Config {
            read_header_timeout: Some(READ_HEADER_TIMEOUT),
            idle_timeout: None,
            max_conns: None,
        },
        max_header_bytes: Some(MAX_HEADER_BYTES),
        read_timeout: None,
        write_timeout: None,
        disable_keep_alives: false,
        error_log: gocompat::http::server::ErrorLog::Discard,
        per_conn_deadline: None,
        shutdown: None,
        write_stall: None,
    }
}

impl agent::AgentLink for Link {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        Link::docs(self)
    }
    fn dial(&self, to: SocketAddrV4) -> agent::DialFuture {
        let d = self.inner.stack.clone().dial(to, agent::AGENT_TIMEOUT);
        Box::pin(async move {
            match d.await {
                Ok(s) => {
                    let c: Box<dyn agent::Conn> = Box::new(s);
                    Ok(c)
                }
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// Go `Duration.Seconds()` of a nanosecond count.
fn duration_seconds(ns: i64) -> f64 {
    let sec = ns.checked_div(1_000_000_000).unwrap_or(0);
    let nsec = ns.checked_rem(1_000_000_000).unwrap_or(0);
    i64_to_f64(sec) + i64_to_f64(nsec) / 1e9
}

/// Go `peerCollector`.
struct PeerCollector(Arc<Inner>);

impl PeerCollector {
    fn push(out: &mut Vec<ConstMetric>, desc: &Arc<Desc>, typ: ValueType, v: f64, labels: &[&str]) {
        if let Ok(m) = ConstMetric::new(desc, typ, v, labels) {
            out.push(m);
        }
    }
}

impl Collector for PeerCollector {
    fn describe(&self) -> Vec<Arc<Desc>> {
        self.0.metrics.peer_descs()
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        let m = &self.0.metrics;
        let now = Time::from_system_time(crate::clock::now());
        let open = u64::try_from(self.0.open_streams()).unwrap_or(u64::MAX);
        Self::push(out, &m.open, ValueType::Gauge, u64_to_f64(open), &[]);
        for p in self.0.peers() {
            let age = match p.handshake {
                Some(h) => duration_seconds(crate::clock::sub_ns(now, h)),
                None => f64::INFINITY,
            };
            Self::push(out, &m.handshake, ValueType::Gauge, age, &[&p.id]);
            Self::push(out, &m.rx, ValueType::Counter, i64_to_f64(p.rx), &[&p.id]);
            Self::push(out, &m.tx, ValueType::Counter, i64_to_f64(p.tx), &[&p.id]);
        }
        let cur = self.0.lock().cur.clone();
        if let Some(d) = cur {
            for p in &d.peers {
                let v = if p.state == linkdoc::STATE_READY {
                    1.0
                } else {
                    0.0
                };
                Self::push(out, &m.ready, ValueType::Gauge, v, &[&p.id]);
            }
        }
    }
}

/// An [`UpStream`] over any byte stream, for fakes (tests, the fuzz
/// harness): the peek reads into a buffer of up to `cap` bytes, and the
/// free send space is `cap` while nothing waits to be written (a write
/// the inner stream doesn't take at once is kept and written first).
/// test-hooks only: never in a production build.
#[cfg(feature = "test-hooks")]
pub struct BufferedUp<T> {
    io: T,
    cap: usize,
    rx: Vec<u8>,
    rx_eof: bool,
    tx: Vec<u8>,
}

#[cfg(feature = "test-hooks")]
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> BufferedUp<T> {
    pub fn new(io: T, cap: usize) -> BufferedUp<T> {
        BufferedUp {
            io,
            cap: cap.max(1),
            rx: Vec::new(),
            rx_eof: false,
            tx: Vec::new(),
        }
    }

    /// The inner stream.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.io
    }

    fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.tx.drain(..n.min(self.tx.len()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.rx.is_empty() || self.rx_eof {
            return Poll::Ready(Ok(()));
        }
        let mut tmp = vec![0u8; self.cap];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.io).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    self.rx_eof = true;
                } else {
                    self.rx.extend_from_slice(rb.filled());
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "test-hooks")]
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> UpStream for BufferedUp<T> {
    fn poll_peek(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.poll_fill(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let n = self.rx.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), self.rx.get(..n)) {
            dst.copy_from_slice(src);
        }
        Poll::Ready(Ok(n))
    }

    fn consume(&mut self, n: usize) {
        self.rx.drain(..n.min(self.rx.len()));
    }

    fn poll_send_space(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(self.cap)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "test-hooks")]
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for BufferedUp<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.rx.is_empty() {
            let n = me.rx.len().min(buf.remaining());
            if let Some(src) = me.rx.get(..n) {
                buf.put_slice(src);
            }
            me.rx.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if me.rx_eof {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.io).poll_read(cx, buf)
    }
}

#[cfg(feature = "test-hooks")]
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for BufferedUp<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        match me.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let take = data.len().min(me.cap);
        let chunk = data.get(..take).unwrap_or_default();
        match Pin::new(&mut me.io).poll_write(cx, chunk) {
            Poll::Ready(Ok(n)) => {
                if let Some(rest) = chunk.get(n..) {
                    me.tx.extend_from_slice(rest);
                }
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                me.tx.extend_from_slice(chunk);
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.io).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.io).poll_shutdown(cx),
            other => other,
        }
    }
}
