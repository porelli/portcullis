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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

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

use super::keys::key_string;
use super::peers::{validate, PeerConfig, PeerInfo, Table};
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

/// Handshake messages per source address per second before the noise
/// crate's rate limiter answers with cookies (its own device's value;
/// wireguard-go's under-load rule differs: transport class).
const HANDSHAKE_RATE_LIMIT: u64 = 100;
/// gotatun's timer period (W5).
const TIMER_TICK: Duration = Duration::from_millis(250);
/// conn/controlfns.go `socketBufferSize` (7 << 20), best effort.
const SOCKET_BUFFER: usize = 7_340_032;
/// Packets queued between the device and the netstack, each way; a full
/// queue drops (as a TUN queue overflow).
const QUEUE: usize = 1024;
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
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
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
/// on `[::]:<port>` with IPV6_V6ONLY; both with controlfns_linux.go:56-57's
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

/// What the loops share.
struct Shared {
    table: Mutex<Table>,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    inbound: mpsc::Sender<Vec<u8>>,
    rate_limiter: Arc<RateLimiter>,
    secret: StaticSecret,
    public: PublicKey,
    index_table: IndexTable,
    mtu: u16,
}

fn lock(m: &Mutex<Table>) -> MutexGuard<'_, Table> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wire(k: WgKind) -> Vec<u8> {
    let p: Packet = k.into();
    p.as_ref().to_vec()
}

/// Our index in an outgoing handshake message (gotatun's
/// `register_handshake_idx`): the peer answers with it as receiver index.
fn register(by_idx: &mut std::collections::HashMap<u32, [u8; 32]>, k: &WgKind, key: [u8; 32]) {
    let idx = match k {
        WgKind::HandshakeInit(p) => p.sender_idx.get(),
        WgKind::HandshakeResp(p) => p.sender_idx.get(),
        WgKind::CookieReply(_) | WgKind::Data(_) => return,
    };
    by_idx.insert(idx, key);
}

fn now() -> SystemTime {
    truncate_to_second(SystemTime::now())
}

impl Shared {
    /// One received datagram (receive.go `RoutineReceiveIncoming` /
    /// `RoutineHandshake` / `RoutineSequentialReceiver`).
    fn incoming(&self, data: &[u8], from: SocketAddr) -> Vec<Out> {
        let mut out = Vec::new();
        // The mac1 check, and a cookie reply under load (not the peer's).
        let kind = match self
            .rate_limiter
            .verify_packet(from, Packet::copy_from(data))
        {
            Ok(k) => k,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                out.push(Out {
                    bytes: wire(cookie),
                    to: from,
                    counters: None,
                });
                return out;
            }
            Err(_) => return out,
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
        let (key, data_idx) = match &kind {
            WgKind::HandshakeInit(_) => match init_key {
                Some(k) => (k, None),
                None => return out,
            },
            WgKind::HandshakeResp(p) => match by_idx.get(&p.receiver_idx.get()) {
                Some(k) => (*k, None),
                None => return out,
            },
            WgKind::CookieReply(p) => match by_idx.get(&p.receiver_idx.get()) {
                Some(k) => (*k, None),
                None => return out,
            },
            WgKind::Data(p) => {
                let i = p.header.receiver_idx.get();
                match by_idx.get(&i) {
                    Some(k) => (*k, Some(i)),
                    None => return out,
                }
            }
        };
        let is_init = matches!(kind, WgKind::HandshakeInit(_));
        let is_resp = matches!(kind, WgKind::HandshakeResp(_));
        // An unknown key (or a removed peer) gets silence.
        let Some(peer) = peers.get_mut(&key) else {
            return out;
        };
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
                }
                if is_init {
                    if let WgKind::HandshakeResp(r) = &reply {
                        peer.unconfirmed = Some(r.sender_idx.get());
                    }
                }
                register(by_idx, &reply, key);
                out.push(Out {
                    bytes: wire(reply),
                    to: from,
                    counters: Some(counters.clone()),
                });
                for q in peer.tunn.get_queued_packets(|| mtu) {
                    register(by_idx, &q, key);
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
                    register(by_idx, &q, key);
                    out.push(Out {
                        bytes: wire(q),
                        to: from,
                        counters: Some(counters.clone()),
                    });
                }
                // A keepalive delivers nothing; anything else only from the
                // peer's own /32 (receive.go:466-499).
                if let Some(p) = route_inbound(ip.as_ref(), peer.cfg.ip) {
                    let _ = self.inbound.try_send(p.to_vec());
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
                register(by_idx, &k, key);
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
        self.rate_limiter.try_reset_count();
        let mut out = Vec::new();
        let mut table = lock(&self.table);
        let Table { peers, by_idx, .. } = &mut *table;
        by_idx.retain(|i, _| self.index_table.in_use(*i));
        for (key, peer) in peers.iter_mut() {
            let Some(to) = peer.endpoint else {
                continue;
            };
            if let Ok(Some(k)) = peer.tunn.update_timers() {
                register(by_idx, &k, *key);
                out.push(Out {
                    bytes: wire(k),
                    to,
                    counters: Some(peer.counters.clone()),
                });
            }
        }
        out
    }

    fn socket(&self, to: &SocketAddr) -> Option<&UdpSocket> {
        if to.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    async fn send_all(&self, outs: Vec<Out>) {
        for o in outs {
            let Some(sock) = self.socket(&o.to) else {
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
        let sock = match family {
            Family::V4 => sh.v4.as_ref(),
            Family::V6 => sh.v6.as_ref(),
        };
        let Some(sock) = sock else {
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
    loop {
        tick.tick().await;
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
    tasks: Vec<JoinHandle<()>>,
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
        let v4 = tokio_sock(bound.v4)?;
        let v6 = tokio_sock(bound.v6)?;
        let (in_tx, in_rx) = mpsc::channel(QUEUE);
        let (out_tx, out_rx) = mpsc::channel(QUEUE);
        let shared = Arc::new(Shared {
            table: Mutex::new(Table::default()),
            v4,
            v6,
            inbound: in_tx,
            rate_limiter: Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT)),
            secret,
            public,
            index_table: IndexTable::from_os_rng(),
            mtu,
        });
        let mut tasks = Vec::new();
        if shared.v4.is_some() {
            tasks.push(tokio::spawn(recv_loop(shared.clone(), Family::V4)));
        }
        if shared.v6.is_some() {
            tasks.push(tokio::spawn(recv_loop(shared.clone(), Family::V6)));
        }
        tasks.push(tokio::spawn(outbound_loop(shared.clone(), out_rx)));
        tasks.push(tokio::spawn(timer_loop(shared.clone())));
        Ok(Stack {
            shared,
            public: public.to_bytes(),
            address: cfg.address,
            port: bound.port,
            packets: Mutex::new(Some(Packets {
                rx: in_rx,
                tx: out_tx,
            })),
            tasks,
        })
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
        let want = validate(peers, &self.public)?;
        let sh = &self.shared;
        lock(&sh.table).sync(want, |p| {
            Tunn::new(
                sh.secret.clone(),
                PublicKey::from(p.public_key),
                None,
                (p.keepalive > 0).then_some(p.keepalive),
                sh.index_table.clone(),
                sh.rate_limiter.clone(),
            )
        });
        Ok(())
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

    /// The configured peers, sorted by key (what Go's `IpcGet` lists).
    pub fn peers(&self) -> Vec<PeerInfo> {
        lock(&self.shared.table)
            .peers
            .iter()
            .map(|(k, p)| PeerInfo {
                public_key: key_string(k),
                ip: p.cfg.ip,
                endpoint: p.endpoint,
                keepalive: p.cfg.keepalive,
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

    /// Go `Close`: stops the device (also on drop).
    pub fn close(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.close();
    }
}
