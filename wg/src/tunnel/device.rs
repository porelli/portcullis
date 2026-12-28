//! The device loop (W5): what wireguard-go's `device` package did for Go,
//! on the noise crate's `Tunn` (only its protocol state machine). One UDP
//! socket per address family (`conn.NewDefaultBind`), the peer table by
//! key and by receiver index, cryptokey routing both ways, endpoint
//! roaming on authenticated packets only, the timers every 250 ms and the
//! peer stats. Decrypted packets go to `Packets::rx`, packets to send come
//! from `Packets::tx`.
//!
//! The private key lives in one `StaticSecret` (zeroed on drop) and its
//! per-peer clones inside the `Tunn`s; nothing formats it (`StackConfig`'s
//! Debug redacts it, `Stack` has none of it in its Debug) and the device
//! logs nothing.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use gotatun::noise::handshake::parse_handshake_anon;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::supervise::{spawn_watched, Tripwire};

use super::keys::key_string;
use super::peers::{validate, IdxEntry, PeerConfig, PeerInfo, Table};
use super::ratelimit::{HandshakeLoad, Ratelimiter};
use super::routing::{route_inbound, route_outbound};
use super::stats::{truncate_to_second, Counters, PeerStat};

/// The host's `EAFNOSUPPORT` (conn/bind_std.go tolerates it).
#[cfg(target_os = "linux")]
pub const EAFNOSUPPORT: i32 = 97;
/// The host's `EADDRINUSE` (bind_std.go retries on it with port 0).
#[cfg(target_os = "linux")]
pub const EADDRINUSE: i32 = 98;
/// The host's `EAFNOSUPPORT` (conn/bind_std.go tolerates it).
#[cfg(target_os = "macos")]
pub const EAFNOSUPPORT: i32 = 47;
/// The host's `EADDRINUSE` (bind_std.go retries on it with port 0).
#[cfg(target_os = "macos")]
pub const EADDRINUSE: i32 = 48;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("tunnel: the errno numbers are known for Linux and macOS only");

/// The noise crate's per-source limit, set so that it never decides: the
/// device decides under-load itself (`ratelimit::HandshakeLoad`) and then
/// uses the `strict` limiter, which requires mac2 from everyone.
const LIMIT_NEVER: u64 = u64::MAX;
/// Every handshake message counts as "under load" for the strict limiter.
const LIMIT_ALWAYS: u64 = 0;
/// constants.go:25 `HandshakeInitationRate`: an initiation within this of
/// the last one consumed for the peer is a flood (noise-protocol.go:408).
const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
/// constants.go `RejectAfterTime`: a data message on an older session is
/// dropped (receive.go:164).
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// gotatun's timer period (W5).
const TIMER_TICK: Duration = Duration::from_millis(250);
/// ratelimiter.go's collector period.
const CLEANUP_EVERY: Duration = Duration::from_secs(1);
/// conn/controlfns.go `socketBufferSize` (7 << 20), best effort.
const SOCKET_BUFFER: usize = 7_340_032;
/// Packets queued between the device and the netstack, each way. The
/// device puts decrypted packets on `rx` with `try_send` (a full queue
/// drops, as a full TUN queue); `tx` is a bounded channel, so a sender that
/// awaits `send` waits for room (backpressure) and one that uses
/// `try_send` sees `Full` (see `Packets`).
const QUEUE: usize = 1024;
/// Per queued packet, on top of the MTU, in the byte bound of `rx` (A-I1:
/// `QUEUE × (MTU + QUEUE_SLACK)` bytes of decrypted packets at most, so
/// 1,376,256 bytes for the people stack's MTU 1280 and 1,478,656 for the
/// link's 1380; a packet that would pass it drops, as a full queue does).
const QUEUE_SLACK: usize = 64;
/// wireguard-go's message types (noise-protocol.go:56-59) and exact sizes
/// (:64-68), checked as receive.go:129-208 does, on the whole 4-byte
/// little-endian type (so the reserved bytes must be zero).
const TYPE_INITIATION: u32 = 1;
const TYPE_RESPONSE: u32 = 2;
const TYPE_COOKIE_REPLY: u32 = 3;
const TYPE_TRANSPORT: u32 = 4;
const SIZE_INITIATION: usize = 148;
const SIZE_RESPONSE: usize = 92;
const SIZE_COOKIE_REPLY: usize = 64;
const SIZE_MIN_TRANSPORT: usize = 32;
/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_536;
/// Go `New`'s default MTU.
const DEFAULT_MTU: u16 = 1280;

/// Go `Config`: the stack's private key, UDP port (0 = any port, a
/// client), its own tunnel address and the netstack MTU (0 = 1280). Go's
/// IPv4 and port-range refusals are the types.
pub struct StackConfig {
    pub private_key: Zeroizing<[u8; 32]>,
    pub listen_port: u16,
    pub address: Ipv4Addr,
    pub mtu: u16,
}

impl fmt::Debug for StackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StackConfig")
            .field("private_key", &"<redacted>")
            .field("listen_port", &self.listen_port)
            .field("address", &self.address)
            .field("mtu", &self.mtu)
            .finish()
    }
}

/// The IP-packet channel pair the role's netstack attaches to: `rx` gets
/// every packet the tunnel delivers (decrypted, IPv4, from the sending
/// peer's own `/32`, cut to its total length), `tx` takes packets to send
/// (each goes to the peer whose `/32` is its destination, or nowhere).
#[derive(Debug)]
pub struct Packets {
    pub rx: InboundRx,
    pub tx: mpsc::Sender<Vec<u8>>,
}

/// The receiving end of the device → netstack queue: an mpsc receiver
/// that gives back the bytes of every packet taken to the device's byte
/// bound (A-I1: the queue is bounded by bytes as well as by packets). A
/// test's plain channel converts with `From` (no device counts into it).
#[derive(Debug)]
pub struct InboundRx {
    rx: mpsc::Receiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
}

impl From<mpsc::Receiver<Vec<u8>>> for InboundRx {
    fn from(rx: mpsc::Receiver<Vec<u8>>) -> InboundRx {
        InboundRx {
            rx,
            queued: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl InboundRx {
    fn taken(&self, p: &[u8]) {
        let _ = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |q| {
                Some(q.saturating_sub(p.len()))
            });
    }

    /// `mpsc::Receiver::recv`.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let p = self.rx.recv().await?;
        self.taken(&p);
        Some(p)
    }

    /// `mpsc::Receiver::try_recv`.
    pub fn try_recv(&mut self) -> Result<Vec<u8>, mpsc::error::TryRecvError> {
        let p = self.rx.try_recv()?;
        self.taken(&p);
        Ok(p)
    }

    /// The bytes of the packets queued now (not yet taken).
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }
}

/// The device's end: `try_send` that also holds the byte bound.
struct InboundTx {
    tx: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    cap: usize,
}

impl InboundTx {
    fn pair(mtu: u16) -> (InboundTx, InboundRx) {
        let (tx, rx) = mpsc::channel(QUEUE);
        let queued = Arc::new(AtomicUsize::new(0));
        let cap = QUEUE.saturating_mul(usize::from(mtu).saturating_add(QUEUE_SLACK));
        (
            InboundTx {
                tx,
                queued: queued.clone(),
                cap,
            },
            InboundRx { rx, queued },
        )
    }

    /// Queues `p` unless the queue is full by packets or by bytes (then
    /// it drops, as a full TUN queue does).
    fn try_send(&self, p: &[u8]) {
        let n = p.len();
        let cap = self.cap;
        let reserved = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |q| {
                q.checked_add(n).filter(|t| *t <= cap)
            });
        if reserved.is_err() {
            return;
        }
        if self.tx.try_send(p.to_vec()).is_err() {
            let _ = self
                .queued
                .try_update(Ordering::AcqRel, Ordering::Acquire, |q| {
                    Some(q.saturating_sub(n))
                });
        }
    }
}

/// A UDP socket's address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn network(self) -> &'static str {
        match self {
            Family::V4 => "udp4",
            Family::V6 => "udp6",
        }
    }
}

/// A failed socket step: the syscall Go would name (`socket`,
/// `setsockopt`, `bind`) and its error.
#[derive(Debug)]
pub struct OpenError {
    pub syscall: &'static str,
    pub err: io::Error,
}

impl OpenError {
    fn errno_is(&self, n: i32) -> bool {
        self.err.raw_os_error() == Some(n)
    }
}

/// The sockets `StdNetBind.Open` ended with, and the port in use.
#[derive(Debug)]
pub struct Bound {
    pub v4: Option<std::net::UdpSocket>,
    pub v6: Option<std::net::UdpSocket>,
    pub port: u16,
}

/// conn/bind_std.go:122 `listenNet` with Go's socket options: `udp4` on
/// `0.0.0.0:<port>` (SO_BROADCAST, as Go's `setDefaultSockopts`), `udp6`
/// on `[::]:<port>` with IPV6_V6ONLY; both with controlfns_linux.go:55-56's
/// 7 MiB buffers, best effort. (The sticky-socket IP_PKTINFO option isn't
/// set: replies leave by the routing table, transport class.)
pub fn open_udp(family: Family, port: u16) -> Result<std::net::UdpSocket, OpenError> {
    let fail = |syscall: &'static str| move |err: io::Error| OpenError { syscall, err };
    let (domain, addr) = match family {
        Family::V4 => (
            Domain::IPV4,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        ),
        Family::V6 => (
            Domain::IPV6,
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        ),
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(fail("socket"))?;
    match family {
        Family::V4 => s.set_broadcast(true).map_err(fail("setsockopt"))?,
        Family::V6 => s.set_only_v6(true).map_err(fail("setsockopt"))?,
    }
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    s.bind(&addr.into()).map_err(fail("bind"))?;
    s.set_nonblocking(true).map_err(fail("socket"))?;
    Ok(s.into())
}

/// Go's `listen udp4 :<port>: <syscall>: <errno text>` (`net.OpError`
/// around `os.SyscallError`; the address is the unresolved `:<port>`).
fn open_error_text(family: Family, port: u16, e: &OpenError) -> String {
    let errno = match e.err.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.err.to_string(),
    };
    format!(
        "listen {} :{port}: {}: {errno}",
        family.network(),
        e.syscall
    )
}

/// conn/bind_std.go:140-199 `StdNetBind.Open(uport)` with `open` as its
/// `listenNet`: IPv4 first, then IPv6 on the port IPv4 got; EAFNOSUPPORT
/// from either family is tolerated (:160, :171), any other error refuses
/// with Go's text; with port 0 an IPv6 EADDRINUSE starts over, up to 100
/// times (:166); no socket at all is EAFNOSUPPORT (:194). As Go, a refused
/// IPv4 leaves the IPv6 side on port 0. `port` is the port bound.
pub fn bind_pair_with(
    uport: u16,
    open: &mut dyn FnMut(Family, u16) -> Result<std::net::UdpSocket, OpenError>,
) -> Result<Bound, String> {
    let mut tries = 0u32;
    loop {
        let (v4, port) = match open(Family::V4, uport) {
            Ok(s) => {
                let p = s
                    .local_addr()
                    .map_err(|e| format!("listen udp4 :{uport}: {e}"))?
                    .port();
                (Some(s), p)
            }
            Err(e) if e.errno_is(EAFNOSUPPORT) => (None, 0),
            Err(e) => return Err(open_error_text(Family::V4, uport, &e)),
        };
        let v6 = match open(Family::V6, port) {
            Ok(s) => Some(s),
            Err(e) if uport == 0 && e.errno_is(EADDRINUSE) && tries < 100 => {
                drop(v4);
                tries = tries.saturating_add(1);
                continue;
            }
            Err(e) if e.errno_is(EAFNOSUPPORT) => None,
            Err(e) => return Err(open_error_text(Family::V6, port, &e)),
        };
        let port = match (&v4, &v6) {
            (Some(_), _) => port,
            (None, Some(s)) => s
                .local_addr()
                .map_err(|e| format!("listen udp6 :{port}: {e}"))?
                .port(),
            (None, None) => return Err(gocompat::syscall::errno_text(EAFNOSUPPORT)),
        };
        return Ok(Bound { v4, v6, port });
    }
}

/// One datagram to send, and the peer whose counter it adds to.
struct Out {
    bytes: Vec<u8>,
    to: SocketAddr,
    counters: Option<Arc<Counters>>,
}

/// The device's UDP sockets; `close` takes them out (Go's `Close` closes
/// the bind), so the port is free once the loops are gone.
#[derive(Default)]
struct Sockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

/// What the loops share.
struct Shared {
    table: Mutex<Table>,
    sockets: Mutex<Sockets>,
    inbound: InboundTx,
    /// The Tunns' limiter and the mac1 check when not under load: its
    /// limit never asks for a cookie.
    normal: Arc<RateLimiter>,
    /// The mac1 + mac2 check under load: its limit 0 makes every handshake
    /// message without a valid mac2 get a cookie reply.
    strict: RateLimiter,
    /// device.go:217-227, device-wide (its own lock, outside the table's).
    load: Mutex<HandshakeLoad>,
    /// ratelimiter.go's per-address bucket, after a valid mac2 under load.
    bucket: Mutex<Ratelimiter>,
    secret: StaticSecret,
    public: PublicKey,
    index_table: IndexTable,
    mtu: u16,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wire(k: WgKind) -> Vec<u8> {
    let p: Packet = k.into();
    p.as_ref().to_vec()
}

/// Our index in an outgoing handshake message (gotatun's
/// `register_handshake_idx`): the peer answers with it as receiver index.
/// `created` starts at the send (the session of a response we send begins
/// there; an initiation's is moved to the response's consumption).
fn register(
    by_idx: &mut std::collections::HashMap<u32, IdxEntry>,
    k: &WgKind,
    key: [u8; 32],
    created: Instant,
) {
    let idx = match k {
        WgKind::HandshakeInit(p) => p.sender_idx.get(),
        WgKind::HandshakeResp(p) => p.sender_idx.get(),
        WgKind::CookieReply(_) | WgKind::Data(_) => return,
    };
    by_idx.insert(idx, IdxEntry { key, created });
}

fn now() -> SystemTime {
    truncate_to_second(SystemTime::now())
}

/// receive.go:129-208's shape check: the whole 4-byte little-endian type
/// (noise-protocol.go:56-59, so the reserved bytes are zero) and its exact
/// size (:64-68; a transport message at least its header + tag). Anything
/// else is dropped before any other check (the noise crate reads only the
/// first byte). Returns the type of a datagram that passes.
pub fn message_type(data: &[u8]) -> Option<u32> {
    let head: [u8; 4] = data.get(..4)?.try_into().ok()?;
    let t = u32::from_le_bytes(head);
    let ok = match t {
        TYPE_INITIATION => data.len() == SIZE_INITIATION,
        TYPE_RESPONSE => data.len() == SIZE_RESPONSE,
        TYPE_COOKIE_REPLY => data.len() == SIZE_COOKIE_REPLY,
        TYPE_TRANSPORT => data.len() >= SIZE_MIN_TRANSPORT,
        _ => false,
    };
    ok.then_some(t)
}

impl Shared {
    fn new(secret: StaticSecret, mtu: u16, sockets: Sockets, inbound: InboundTx) -> Shared {
        let public = PublicKey::from(&secret);
        Shared {
            table: Mutex::new(Table::default()),
            sockets: Mutex::new(sockets),
            inbound,
            normal: Arc::new(RateLimiter::new(&public, LIMIT_NEVER)),
            strict: RateLimiter::new(&public, LIMIT_ALWAYS),
            load: Mutex::new(HandshakeLoad::new(Instant::now())),
            bucket: Mutex::new(Ratelimiter::new()),
            secret,
            public,
            index_table: IndexTable::from_os_rng(),
            mtu,
        }
    }

    /// Go `SyncPeers`: the device's peers become exactly `peers`. Every
    /// refusal comes before any change.
    fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String> {
        let want = validate(peers, self.public.as_bytes())?;
        lock(&self.table).sync(want, |p| {
            Tunn::new(
                self.secret.clone(),
                PublicKey::from(p.public_key),
                None,
                (p.keepalive > 0).then_some(p.keepalive),
                self.index_table.clone(),
                self.normal.clone(),
            )
        });
        Ok(())
    }

    fn socket_of(&self, family: Family) -> Option<Arc<UdpSocket>> {
        let s = lock(&self.sockets);
        match family {
            Family::V4 => s.v4.clone(),
            Family::V6 => s.v6.clone(),
        }
    }

    /// The mac checks (receive.go:325-339): under load an initiation or a
    /// response needs a valid mac2 (else a cookie reply goes back) and then
    /// a token of its source address's bucket.
    fn verify(&self, data: &[u8], t: u32, from: SocketAddr) -> Result<WgKind, Option<Out>> {
        let handshake = matches!(t, TYPE_INITIATION | TYPE_RESPONSE | TYPE_COOKIE_REPLY);
        // Every handshake-queue message counts toward the load, as each
        // fills Go's handshake queue (receive.go:211-220).
        let under_load = handshake && lock(&self.load).observe(Instant::now());
        let checked = matches!(t, TYPE_INITIATION | TYPE_RESPONSE);
        let limiter = if under_load && checked {
            &self.strict
        } else {
            &*self.normal
        };
        match limiter.verify_packet(from, Packet::copy_from(data)) {
            Ok(k) => {
                if under_load && checked && !lock(&self.bucket).allow(from.ip(), Instant::now()) {
                    return Err(None);
                }
                Ok(k)
            }
            Err(TunnResult::WriteToNetwork(cookie)) => Err(Some(Out {
                bytes: wire(cookie),
                to: from,
                counters: None,
            })),
            Err(_) => Err(None),
        }
    }

    /// One received datagram (receive.go `RoutineReceiveIncoming` /
    /// `RoutineHandshake` / `RoutineSequentialReceiver`).
    fn incoming(&self, data: &[u8], from: SocketAddr) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(t) = message_type(data) else {
            return out;
        };
        let kind = match self.verify(data, t, from) {
            Ok(k) => k,
            Err(cookie) => {
                out.extend(cookie);
                return out;
            }
        };
        // The peer: an initiation names its key (noise-protocol.go
        // `ConsumeMessageInitiation` looks it up; the DH runs before the
        // table is locked), the rest our index.
        let init_key = match &kind {
            WgKind::HandshakeInit(p) => match parse_handshake_anon(&self.secret, &self.public, p) {
                Ok(h) => Some(h.peer_static_public),
                Err(_) => return out,
            },
            _ => None,
        };
        let mut table = lock(&self.table);
        let Table { peers, by_idx, .. } = &mut *table;
        let at = Instant::now();
        let (key, idx) = match &kind {
            WgKind::HandshakeInit(_) => match init_key {
                Some(k) => (k, None),
                None => return out,
            },
            WgKind::HandshakeResp(p) => {
                let i = p.receiver_idx.get();
                match by_idx.get(&i) {
                    Some(e) => (e.key, Some(i)),
                    None => return out,
                }
            }
            WgKind::CookieReply(p) => match by_idx.get(&p.receiver_idx.get()) {
                Some(e) => (e.key, None),
                None => return out,
            },
            WgKind::Data(p) => {
                let i = p.header.receiver_idx.get();
                match by_idx.get(&i) {
                    // receive.go:164: a session older than RejectAfterTime
                    // takes no data (the noise crate's expiry is checked on
                    // whole seconds only).
                    Some(e)
                        if e.created
                            .checked_add(REJECT_AFTER_TIME)
                            .is_none_or(|t| t < at) =>
                    {
                        return out
                    }
                    Some(e) => (e.key, Some(i)),
                    None => return out,
                }
            }
        };
        let is_init = matches!(kind, WgKind::HandshakeInit(_));
        let is_resp = matches!(kind, WgKind::HandshakeResp(_));
        let data_idx = if is_resp { None } else { idx };
        // An unknown key (or a removed peer) gets silence.
        let Some(peer) = peers.get_mut(&key) else {
            return out;
        };
        // noise-protocol.go:408 / :414: an initiation within
        // HandshakeInitationRate of the last one consumed is a flood.
        if is_init
            && peer
                .last_init
                .is_some_and(|t| at.saturating_duration_since(t) <= HANDSHAKE_INITIATION_RATE)
        {
            return out;
        }
        let counters = peer.counters.clone();
        let mtu = self.mtu;
        match peer.tunn.handle_incoming_packet(kind) {
            TunnResult::WriteToNetwork(reply) => {
                // An initiation or a response that authenticated:
                // receive.go:374 / :401 (endpoint), :377 / :404 (rx).
                peer.endpoint = Some(from);
                counters.add_rx(data.len());
                if is_resp {
                    // receive.go:421 timersHandshakeComplete (timers.go:183).
                    peer.last_handshake = Some(now());
                    // noise-protocol.go ConsumeMessageResponse →
                    // BeginSymmetricSession: our session starts now.
                    if let Some(e) = idx.and_then(|i| by_idx.get_mut(&i)) {
                        e.created = at;
                    }
                }
                if is_init {
                    // noise-protocol.go:431-432.
                    peer.last_init = Some(at);
                    if let WgKind::HandshakeResp(r) = &reply {
                        peer.unconfirmed = Some(r.sender_idx.get());
                    }
                }
                register(by_idx, &reply, key, at);
                out.push(Out {
                    bytes: wire(reply),
                    to: from,
                    counters: Some(counters.clone()),
                });
                for q in peer.tunn.get_queued_packets(|| mtu) {
                    register(by_idx, &q, key, at);
                    out.push(Out {
                        bytes: wire(q),
                        to: from,
                        counters: Some(counters.clone()),
                    });
                }
            }
            TunnResult::WriteToTunnel(ip) => {
                // Decrypted and past the replay filter: receive.go:515
                // (endpoint), :463 (rx, before the source check).
                peer.endpoint = Some(from);
                counters.add_rx(data.len());
                // receive.go:458-461: the first packet of a session the peer
                // started confirms it (timersHandshakeComplete) and sends
                // what waited for it (SendStagedPackets).
                if data_idx.is_some() && data_idx == peer.unconfirmed {
                    peer.last_handshake = Some(now());
                    peer.unconfirmed = None;
                }
                for q in peer.tunn.get_queued_packets(|| mtu) {
                    register(by_idx, &q, key, at);
                    out.push(Out {
                        bytes: wire(q),
                        to: from,
                        counters: Some(counters.clone()),
                    });
                }
                // A keepalive delivers nothing; anything else only from the
                // peer's own /32 (receive.go:466-499).
                if let Some(p) = route_inbound(ip.as_ref(), peer.cfg.ip) {
                    self.inbound.try_send(p);
                }
            }
            TunnResult::Done | TunnResult::Err(_) => {}
        }
        out
    }

    /// One packet from the netstack (send.go `RoutineReadFromTUN`): to the
    /// peer whose /32 is its destination, never toward a peer without an
    /// endpoint (no initiation is made for it).
    fn outgoing(&self, packet: &[u8]) -> Vec<Out> {
        let Some(dst) = route_outbound(packet) else {
            return Vec::new();
        };
        let mut table = lock(&self.table);
        let Table {
            peers,
            by_ip,
            by_idx,
        } = &mut *table;
        let Some(key) = by_ip.get(&dst).copied() else {
            return Vec::new();
        };
        let Some(peer) = peers.get_mut(&key) else {
            return Vec::new();
        };
        let Some(to) = peer.endpoint else {
            return Vec::new();
        };
        let mtu = self.mtu;
        match peer
            .tunn
            .handle_outgoing_packet(Packet::copy_from(packet), || mtu)
        {
            Some(k) => {
                register(by_idx, &k, key, Instant::now());
                vec![Out {
                    bytes: wire(k),
                    to,
                    counters: Some(peer.counters.clone()),
                }]
            }
            None => Vec::new(),
        }
    }

    /// The timers (gotatun's `handle_timers`, every 250 ms): the rate
    /// limiter's counts reset, stale indices dropped, each peer with an
    /// endpoint ticked (rekeys, keepalives, retransmits, expiry).
    fn timers(&self) -> Vec<Out> {
        self.normal.try_reset_count();
        self.strict.try_reset_count();
        let mut out = Vec::new();
        let mut table = lock(&self.table);
        let Table { peers, by_idx, .. } = &mut *table;
        by_idx.retain(|i, _| self.index_table.in_use(*i));
        let at = Instant::now();
        for (key, peer) in peers.iter_mut() {
            let Some(to) = peer.endpoint else {
                continue;
            };
            if let Ok(Some(k)) = peer.tunn.update_timers() {
                register(by_idx, &k, *key, at);
                out.push(Out {
                    bytes: wire(k),
                    to,
                    counters: Some(peer.counters.clone()),
                });
            }
        }
        out
    }

    async fn send_all(&self, outs: Vec<Out>) {
        for o in outs {
            let family = if o.to.is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            let Some(sock) = self.socket_of(family) else {
                continue;
            };
            if sock.send_to(&o.bytes, o.to).await.is_ok() {
                if let Some(c) = &o.counters {
                    c.add_tx(o.bytes.len());
                }
            }
        }
    }
}

async fn recv_loop(sh: Arc<Shared>, family: Family) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let Some(sock) = sh.socket_of(family) else {
            return;
        };
        match sock.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let Some(d) = buf.get(..n) else {
                    continue;
                };
                let outs = sh.incoming(d, from);
                sh.send_all(outs).await;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}

async fn outbound_loop(sh: Arc<Shared>, mut rx: mpsc::Receiver<Vec<u8>>) {
    while let Some(p) = rx.recv().await {
        let outs = sh.outgoing(&p);
        sh.send_all(outs).await;
    }
}

async fn timer_loop(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(TIMER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cleaned = Instant::now();
    loop {
        tick.tick().await;
        // ratelimiter.go:64-82: the bucket's collector, once a second.
        let at = Instant::now();
        if at.saturating_duration_since(cleaned) >= CLEANUP_EVERY {
            lock(&sh.bucket).cleanup(at);
            cleaned = at;
        }
        let outs = sh.timers();
        sh.send_all(outs).await;
    }
}

/// Go `Stack`: a running device (its netstack attaches to `packets()`).
/// Dropping it (or `close`) stops the loops and closes the sockets.
pub struct Stack {
    shared: Arc<Shared>,
    public: [u8; 32],
    address: Ipv4Addr,
    port: u16,
    packets: Mutex<Option<Packets>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The role's netstack once attached (netstack::Stack::attach_netstack).
    net: OnceLock<crate::netstack::Net>,
    /// Tripped by a loop (or the netstack) that panicked (D24).
    wire: Tripwire,
}

impl fmt::Debug for Stack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stack")
            .field("public_key", &key_string(&self.public))
            .field("address", &self.address)
            .field("listen_port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Stack {
    /// Go `New`: binds the UDP sockets and starts the device. Must run
    /// inside a tokio runtime. Errors are Go's (`tunnel: up: <bind
    /// error>`).
    pub fn new(cfg: StackConfig) -> Result<Stack, String> {
        let mtu = if cfg.mtu == 0 { DEFAULT_MTU } else { cfg.mtu };
        let secret = StaticSecret::from(*cfg.private_key);
        drop(cfg.private_key);
        let public = PublicKey::from(&secret);
        let bound = bind_pair_with(cfg.listen_port, &mut open_udp)
            .map_err(|e| format!("tunnel: up: {e}"))?;
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "tunnel: up: no runtime".to_string())?;
        let _enter = handle.enter();
        let tokio_sock = |s: Option<std::net::UdpSocket>| {
            s.map(UdpSocket::from_std)
                .transpose()
                .map_err(|e| format!("tunnel: up: {e}"))
        };
        let v4 = tokio_sock(bound.v4)?.map(Arc::new);
        let v6 = tokio_sock(bound.v6)?.map(Arc::new);
        let (has_v4, has_v6) = (v4.is_some(), v6.is_some());
        let (in_tx, in_rx) = InboundTx::pair(mtu);
        let (out_tx, out_rx) = mpsc::channel(QUEUE);
        let shared = Arc::new(Shared::new(secret, mtu, Sockets { v4, v6 }, in_tx));
        let wire = Tripwire::new();
        let watched = |task| (task, wire.clone());
        let mut tasks = Vec::new();
        if has_v4 {
            let (t, w) = watched("tunnel_recv");
            tasks.push(spawn_watched(t, w, recv_loop(shared.clone(), Family::V4)));
        }
        if has_v6 {
            let (t, w) = watched("tunnel_recv");
            tasks.push(spawn_watched(t, w, recv_loop(shared.clone(), Family::V6)));
        }
        let (t, w) = watched("tunnel_send");
        tasks.push(spawn_watched(t, w, outbound_loop(shared.clone(), out_rx)));
        let (t, w) = watched("tunnel_timers");
        tasks.push(spawn_watched(t, w, timer_loop(shared.clone())));
        Ok(Stack {
            shared,
            public: public.to_bytes(),
            address: cfg.address,
            port: bound.port,
            packets: Mutex::new(Some(Packets {
                rx: in_rx,
                tx: out_tx,
            })),
            tasks: Mutex::new(tasks),
            net: OnceLock::new(),
            wire,
        })
    }

    /// The wire the stack's loops and its netstack trip when one of them
    /// panics (D24: the role's supervisor rebuilds the role).
    pub fn wire(&self) -> &Tripwire {
        &self.wire
    }

    /// Waits until a loop or the netstack panicked: that task's name
    /// (`tunnel_recv`, `tunnel_send`, `tunnel_timers`, `netstack`).
    pub async fn failed(&self) -> &'static str {
        self.wire.wait().await
    }

    /// The netstack MTU (Go `Config.MTU`, 0 = 1280).
    pub fn mtu(&self) -> u16 {
        self.shared.mtu
    }

    /// The attached netstack.
    pub(crate) fn net(&self) -> Option<&crate::netstack::Net> {
        self.net.get()
    }

    /// Stores the netstack (once; Err when one is attached already).
    pub(crate) fn set_net(&self, net: crate::netstack::Net) -> Result<(), crate::netstack::Net> {
        self.net.set(net)
    }

    /// The packet channel pair, once (None afterwards).
    pub fn packets(&self) -> Option<Packets> {
        self.packets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Go `SyncPeers`: the device's peers become exactly `peers`. Every
    /// refusal comes before any change.
    pub fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String> {
        self.shared.sync_peers(peers)
    }

    /// Go `Handshakes`: each peer's base64 key and its last handshake
    /// (truncated to the second; None when it never had one).
    pub fn handshakes(&self) -> BTreeMap<String, Option<SystemTime>> {
        lock(&self.shared.table)
            .peers
            .iter()
            .map(|(k, p)| (key_string(k), p.last_handshake))
            .collect()
    }

    /// Go `PeerStats`.
    pub fn peer_stats(&self) -> BTreeMap<String, PeerStat> {
        lock(&self.shared.table)
            .peers
            .iter()
            .map(|(k, p)| {
                let st = PeerStat {
                    handshake: p.last_handshake,
                    rx: p.counters.rx(),
                    tx: p.counters.tx(),
                };
                (key_string(k), st)
            })
            .collect()
    }

    /// The configured peers, sorted by key (what Go's `IpcGet` lists): the
    /// keepalive is the one in effect, not the last one written.
    pub fn peers(&self) -> Vec<PeerInfo> {
        lock(&self.shared.table)
            .peers
            .iter()
            .map(|(k, p)| PeerInfo {
                public_key: key_string(k),
                ip: p.cfg.ip,
                endpoint: p.endpoint,
                keepalive: p.tunn.persistent_keepalive().unwrap_or(0),
            })
            .collect()
    }

    /// Go `PublicKey`: the stack's base64 public key.
    pub fn public_key(&self) -> String {
        key_string(&self.public)
    }

    /// The stack's own tunnel address.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The UDP port the device is bound to.
    pub fn listen_port(&self) -> u16 {
        self.port
    }

    /// Test hook: makes every session `by` older (the 180 s
    /// RejectAfterTime check without waiting for it).
    #[cfg(feature = "test-hooks")]
    pub fn age_sessions(&self, by: Duration) {
        for e in lock(&self.shared.table).by_idx.values_mut() {
            if let Some(t) = e.created.checked_sub(by) {
                e.created = t;
            }
        }
    }

    /// Stops the loops and takes the sockets out; returns the tasks to
    /// wait for (each holds a socket until it has stopped).
    fn stop(&self) -> Vec<JoinHandle<()>> {
        if let Some(n) = self.net.get() {
            n.close();
        }
        let tasks = std::mem::take(&mut *lock(&self.tasks));
        for t in &tasks {
            t.abort();
        }
        *lock(&self.shared.sockets) = Sockets::default();
        tasks
    }

    /// Go `Close` (device.go:370 → `closeBindLocked`, :425): stops the device and
    /// closes its sockets; when it returns, the UDP port is free. Dropping
    /// the stack stops it too, the sockets closing as the aborted loops
    /// unwind.
    pub async fn close(&self) {
        for t in self.stop() {
            let _ = t.await;
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// The device's datagram path with no socket and no loop (test-only, the
/// fuzz harness `wg/fuzz` target `tunnel_inbound`): `incoming` is the
/// receive loop's handling of one UDP datagram, `outgoing` the outbound
/// loop's of one netstack packet, `timers` one timer tick. What they would
/// send is returned instead; delivered packets wait in `delivered`.
#[cfg(feature = "test-hooks")]
pub struct DeviceProbe {
    shared: Shared,
    rx: InboundRx,
}

#[cfg(feature = "test-hooks")]
impl DeviceProbe {
    pub fn new(private_key: [u8; 32], mtu: u16) -> DeviceProbe {
        let mtu = if mtu == 0 { DEFAULT_MTU } else { mtu };
        let (tx, rx) = InboundTx::pair(mtu);
        DeviceProbe {
            shared: Shared::new(StaticSecret::from(private_key), mtu, Sockets::default(), tx),
            rx,
        }
    }

    /// Go `SyncPeers`.
    pub fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String> {
        self.shared.sync_peers(peers)
    }

    fn outs(outs: Vec<Out>) -> Vec<(Vec<u8>, SocketAddr)> {
        outs.into_iter().map(|o| (o.bytes, o.to)).collect()
    }

    /// One received UDP datagram: the datagrams the device would send.
    pub fn incoming(&self, data: &[u8], from: SocketAddr) -> Vec<(Vec<u8>, SocketAddr)> {
        DeviceProbe::outs(self.shared.incoming(data, from))
    }

    /// One packet from the netstack.
    pub fn outgoing(&self, packet: &[u8]) -> Vec<(Vec<u8>, SocketAddr)> {
        DeviceProbe::outs(self.shared.outgoing(packet))
    }

    /// One timer tick.
    pub fn timers(&self) -> Vec<(Vec<u8>, SocketAddr)> {
        DeviceProbe::outs(self.shared.timers())
    }

    /// The packets delivered toward the netstack since the last call.
    pub fn delivered(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Ok(p) = self.rx.try_recv() {
            v.push(p);
        }
        v
    }

    /// The bytes queued toward the netstack (not yet taken).
    pub fn queued_bytes(&self) -> usize {
        self.rx.queued_bytes()
    }

    /// The configured peers (as `Stack::peers`).
    pub fn peers(&self) -> Vec<PeerInfo> {
        lock(&self.shared.table)
            .peers
            .iter()
            .map(|(k, p)| PeerInfo {
                public_key: key_string(k),
                ip: p.cfg.ip,
                endpoint: p.endpoint,
                keepalive: p.tunn.persistent_keepalive().unwrap_or(0),
            })
            .collect()
    }

    /// Makes every session `by` older (as `Stack::age_sessions`).
    pub fn age_sessions(&self, by: Duration) {
        for e in lock(&self.shared.table).by_idx.values_mut() {
            if let Some(t) = e.created.checked_sub(by) {
                e.created = t;
            }
        }
    }
}
