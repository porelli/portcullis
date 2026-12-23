//! The per-role userspace TCP/IP stack on smoltcp (W6, W7), what
//! wireguard-go's `tun/netstack` (gVisor) was for Go: one `Interface` per
//! role on the tunnel's `Packets`, `/32` only, MTU − 40 as the MSS, a
//! pool of pre-created listening sockets per open port, 16 KiB socket
//! buffers, the D12 socket cap, and the answers (RST, ICMP unreachable,
//! echo reply) of Task 9's reachability vector.
//!
//! One task per role polls the interface: it feeds the inbound packets one
//! at a time (filtered, `iface::admit`), refills the listening pools, sends
//! what smoltcp emits with `try_send` (a full queue drops, Task 8's
//! contract) and sleeps until smoltcp's next deadline, a packet or a kick
//! from an application call. Applications reach the sockets through
//! `TunnelStream`, `TunnelListener` and `TunnelUdp` under the same lock.

mod iface;
mod pool;
mod tcp;
mod udp;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use smoltcp::iface::{Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::tcp as stcp;
use smoltcp::time::Instant;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::tunnel::{Packets, Stack};

pub use tcp::{DialError, TunnelListener, TunnelStream};
pub use udp::TunnelUdp;

use iface::{admit, tcp_syn, Dev, IcmpLimiter};
use pool::Pool;

/// Packets taken from the tunnel per poll round.
const BATCH: usize = 64;
/// The longest sleep when smoltcp has no deadline.
const IDLE: Duration = Duration::from_secs(1);
/// `poll_egress` rounds per poll (each sends at least one packet).
const EGRESS_ROUNDS: usize = 4096;
/// A closed socket the peer never finishes closing is dropped after this
/// (gVisor's orphan linger, tcp `DefaultTCPLingerTimeout`, 60 s).
const ORPHAN_LINGER: Duration = Duration::from_secs(60);

/// The role's netstack settings: the TCP socket cap (D12), counting every
/// TCP socket of the stack (listening pools, accepted, dialled, closing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetConfig {
    pub tcp_sockets: usize,
}

impl NetConfig {
    /// people: `MaxPerProvider` + 64 (D12: bounded by the edge caps).
    pub fn people(max_per_provider: usize) -> NetConfig {
        NetConfig {
            tcp_sockets: max_per_provider.saturating_add(64),
        }
    }

    /// link: `MaxControlStreams + MaxDataStreams + 2000` (the agent scrapes).
    pub fn link(max_control: usize, max_data: usize) -> NetConfig {
        NetConfig {
            tcp_sockets: max_control.saturating_add(max_data).saturating_add(2000),
        }
    }
}

/// Why a netstack call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    /// The stack has no netstack (`Stack::attach_netstack` not called).
    NotAttached,
    /// The netstack was attached already, or the stack's packets were taken.
    AlreadyAttached,
    /// The port is open already (gVisor: "port is in use").
    InUse,
    /// The stack is closed.
    Closed,
    /// The D12 socket cap is reached.
    Cap,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NetError::NotAttached => "netstack: not attached",
            NetError::AlreadyAttached => "netstack: already attached",
            NetError::InUse => "netstack: port is in use",
            NetError::Closed => "netstack: closed",
            NetError::Cap => "netstack: socket limit reached",
        })
    }
}

impl std::error::Error for NetError {}

/// The state behind the lock: the interface, its device and sockets, the
/// listening pools and the bookkeeping.
pub(crate) struct Inner {
    pub(crate) iface: Interface,
    pub(crate) dev: Dev,
    pub(crate) sockets: SocketSet<'static>,
    pub(crate) pools: BTreeMap<u16, Pool>,
    pub(crate) udp_ports: BTreeSet<u16>,
    pub(crate) tcp_count: usize,
    pub(crate) cap: usize,
    pub(crate) orphans: Vec<(SocketHandle, std::time::Instant)>,
    pub(crate) closed: bool,
    pub(crate) addr: Ipv4Addr,
    limiter: IcmpLimiter,
    next_port: u16,
}

pub(crate) struct Shared {
    pub(crate) inner: Mutex<Inner>,
    pub(crate) kick: Notify,
    pub(crate) addr: Ipv4Addr,
}

pub(crate) fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Wakes the poll loop (something to send, a window to open).
    pub(crate) fn kick(&self) {
        self.kick.notify_one();
    }
}

/// The ephemeral port range (IANA, as gVisor's `ports` package).
const EPHEMERAL_FIRST: u16 = 49152;

impl Inner {
    /// A TCP socket counted against the cap (None at the cap).
    pub(crate) fn add_tcp(&mut self, s: stcp::Socket<'static>) -> Option<SocketHandle> {
        if self.tcp_count >= self.cap {
            return None;
        }
        self.tcp_count = self.tcp_count.saturating_add(1);
        Some(self.sockets.add(s))
    }

    pub(crate) fn remove_tcp(&mut self, h: SocketHandle) {
        self.sockets.remove(h);
        self.tcp_count = self.tcp_count.saturating_sub(1);
    }

    /// Hands a TCP socket to the orphan list: closed (FIN) or aborted (RST)
    /// and dropped once smoltcp is done with it or after the linger.
    pub(crate) fn orphan(&mut self, h: SocketHandle, abort: bool) {
        let s = self.sockets.get_mut::<stcp::Socket>(h);
        if abort {
            s.abort();
        } else {
            s.close();
        }
        let until = std::time::Instant::now()
            .checked_add(ORPHAN_LINGER)
            .unwrap_or_else(std::time::Instant::now);
        self.orphans.push((h, until));
    }

    /// A free local port for a dial (49152–65535, round robin from a
    /// random start, skipping ports a TCP socket uses).
    pub(crate) fn ephemeral_port(&mut self) -> Option<u16> {
        let used: BTreeSet<u16> = self
            .sockets
            .iter()
            .filter_map(|(_, s)| match s {
                smoltcp::socket::Socket::Tcp(t) => t
                    .local_endpoint()
                    .map(|e| e.port)
                    .or(Some(t.listen_endpoint().port)),
                _ => None,
            })
            .collect();
        let span = u16::MAX.saturating_sub(EPHEMERAL_FIRST);
        for _ in 0..=span {
            let p = self.next_port;
            self.next_port = if p == u16::MAX {
                EPHEMERAL_FIRST
            } else {
                p.saturating_add(1)
            };
            if p >= EPHEMERAL_FIRST && !used.contains(&p) && !self.pools.contains_key(&p) {
                return Some(p);
            }
        }
        None
    }

    /// Whether a SYN may reach the interface: to a closed port always
    /// (smoltcp answers the RST); to an open port only when no socket
    /// already holds that connection (a retransmitted SYN would otherwise
    /// open a second one) and a listening socket is free (made here when
    /// under the cap; at the cap the SYN is dropped, never refused).
    fn syn_room(&mut self, src: Ipv4Addr, sport: u16, dport: u16) -> bool {
        if !self.pools.contains_key(&dport) {
            return true;
        }
        let held = self.sockets.iter().any(|(_, s)| match s {
            smoltcp::socket::Socket::Tcp(t) => {
                t.remote_endpoint()
                    .is_some_and(|r| r.port == sport && r.addr == src.into())
                    && t.local_endpoint().is_some_and(|l| l.port == dport)
            }
            _ => false,
        });
        if held {
            return false;
        }
        let free = self
            .pools
            .get(&dport)
            .is_some_and(|p| p.has_listener(&self.sockets));
        if free {
            return true;
        }
        self.refill(dport);
        self.pools
            .get(&dport)
            .is_some_and(|p| p.has_listener(&self.sockets))
    }

    fn refill(&mut self, port: u16) {
        let Some(mut p) = self.pools.remove(&port) else {
            return;
        };
        p.upkeep(self, port);
        self.pools.insert(port, p);
    }

    fn upkeep(&mut self) {
        let ports: Vec<u16> = self.pools.keys().copied().collect();
        for port in ports {
            self.refill(port);
        }
    }

    fn sweep_orphans(&mut self) {
        let now = std::time::Instant::now();
        let mut keep = Vec::with_capacity(self.orphans.len());
        for (h, until) in std::mem::take(&mut self.orphans) {
            let st = self.sockets.get::<stcp::Socket>(h).state();
            if st == stcp::State::Closed || now >= until {
                self.remove_tcp(h);
            } else {
                keep.push((h, until));
            }
        }
        self.orphans = keep;
    }

    fn flush(&mut self, tx: &mpsc::Sender<Vec<u8>>) {
        let now = std::time::Instant::now();
        while let Some(p) = self.dev.tx.pop_front() {
            if self.limiter.allow(&p, now) {
                // Full = dropped, as a full TUN queue (Task 8's contract).
                let _ = tx.try_send(p);
            }
        }
    }

    /// One poll round; returns how long until smoltcp needs the next one.
    fn step(&mut self, batch: &mut Vec<Vec<u8>>, tx: &mpsc::Sender<Vec<u8>>) -> Option<Duration> {
        let now = Instant::now();
        self.iface.poll_maintenance(now);
        for p in batch.drain(..) {
            if !admit(&p, self.addr) {
                continue;
            }
            if let Some((src, sport, dport)) = tcp_syn(&p) {
                if !self.syn_room(src, sport, dport) {
                    continue;
                }
            }
            self.dev.rx = Some(p);
            self.iface
                .poll_ingress_single(now, &mut self.dev, &mut self.sockets);
            self.dev.rx = None;
            self.upkeep();
            self.flush(tx);
        }
        for _ in 0..EGRESS_ROUNDS {
            let r = self
                .iface
                .poll_egress(now, &mut self.dev, &mut self.sockets);
            self.flush(tx);
            if r == PollResult::None {
                break;
            }
        }
        self.upkeep();
        self.sweep_orphans();
        self.flush(tx);
        self.iface
            .poll_delay(Instant::now(), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
    }
}

/// A role's attached netstack (held by the `Stack`).
pub struct Net {
    pub(crate) shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Net")
            .field("addr", &self.shared.addr)
            .finish_non_exhaustive()
    }
}

impl Net {
    /// Attaches a netstack with the address `addr` and the MTU `mtu` to a
    /// packet channel pair (a stack's `packets()`, or a test's). Must run
    /// inside a tokio runtime.
    pub fn attach_packets(packets: Packets, addr: Ipv4Addr, mtu: u16, cfg: NetConfig) -> Net {
        let mut dev = Dev::new(mtu);
        let mut seed = [0u8; 8];
        // A fixed seed only weakens ISN randomness, never access.
        let _ = getrandom::getrandom(&mut seed);
        let seed = u64::from_le_bytes(seed);
        let iface = iface::interface(&mut dev, addr, seed);
        let span = u16::MAX.saturating_sub(EPHEMERAL_FIRST);
        let start = seed
            .checked_rem(u64::from(span))
            .and_then(|o| u16::try_from(o).ok())
            .unwrap_or(0);
        let inner = Inner {
            iface,
            dev,
            sockets: iface::socket_set(),
            pools: BTreeMap::new(),
            udp_ports: BTreeSet::new(),
            tcp_count: 0,
            cap: cfg.tcp_sockets,
            orphans: Vec::new(),
            closed: false,
            addr,
            limiter: IcmpLimiter::new(),
            next_port: EPHEMERAL_FIRST.saturating_add(start),
        };
        let shared = Arc::new(Shared {
            inner: Mutex::new(inner),
            kick: Notify::new(),
            addr,
        });
        let task = tokio::spawn(run(shared.clone(), packets));
        Net {
            shared,
            task: Mutex::new(Some(task)),
        }
    }

    /// The netstack's own address.
    pub fn address(&self) -> Ipv4Addr {
        self.shared.addr
    }

    /// Go `ListenTCP(port)` on the role's address.
    pub fn listen_tcp(&self, port: u16) -> Result<TunnelListener, NetError> {
        tcp::listen(&self.shared, port)
    }

    /// Go `ListenUDP(port)` on the role's address.
    pub fn listen_udp(&self, port: u16) -> Result<TunnelUdp, NetError> {
        udp::listen(&self.shared, port)
    }

    /// Go `DialTCP` with a context deadline of `timeout`.
    pub async fn dial_tcp(
        &self,
        to: std::net::SocketAddrV4,
        timeout: Duration,
    ) -> Result<TunnelStream, DialError> {
        tcp::dial(&self.shared, to, timeout).await
    }

    /// Stops the netstack: every socket is reset, every call afterwards
    /// fails, accepts and reads return.
    pub fn close(&self) {
        {
            let mut g = lock(&self.shared.inner);
            g.closed = true;
            let handles: Vec<SocketHandle> = g.sockets.iter().map(|(h, _)| h).collect();
            for h in handles {
                match g.sockets.get_mut::<smoltcp::socket::Socket>(h) {
                    smoltcp::socket::Socket::Tcp(t) => t.abort(),
                    smoltcp::socket::Socket::Udp(u) => u.close(),
                }
            }
            for p in g.pools.values() {
                p.notify.notify_waiters();
            }
        }
        if let Some(t) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            t.abort();
        }
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.close();
    }
}

async fn run(sh: Arc<Shared>, packets: Packets) {
    let Packets { mut rx, tx } = packets;
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(BATCH);
    loop {
        let delay = lock(&sh.inner).step(&mut batch, &tx);
        let wait = delay.unwrap_or(IDLE).min(IDLE);
        tokio::select! {
            got = rx.recv() => match got {
                Some(p) => {
                    batch.push(p);
                    while batch.len() < BATCH {
                        match rx.try_recv() {
                            Ok(p) => batch.push(p),
                            Err(_) => break,
                        }
                    }
                }
                None => return,
            },
            () = sh.kick.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

impl Stack {
    /// Attaches the role's netstack to the stack's packets (once), with the
    /// stack's address and MTU.
    pub fn attach_netstack(&self, cfg: NetConfig) -> Result<(), NetError> {
        let packets = self.packets().ok_or(NetError::AlreadyAttached)?;
        let net = Net::attach_packets(packets, self.address(), self.mtu(), cfg);
        self.set_net(net).map_err(|_| NetError::AlreadyAttached)
    }

    fn netstack(&self) -> Result<&Net, NetError> {
        self.net().ok_or(NetError::NotAttached)
    }

    /// Go `ListenTCP`.
    pub fn listen_tcp(&self, port: u16) -> Result<TunnelListener, NetError> {
        self.netstack()?.listen_tcp(port)
    }

    /// Go `ListenUDP`.
    pub fn listen_udp(&self, port: u16) -> Result<TunnelUdp, NetError> {
        self.netstack()?.listen_udp(port)
    }

    /// Go `DialTCP` (clients, tests and the link role's dials).
    pub async fn dial_tcp(
        &self,
        to: std::net::SocketAddrV4,
        timeout: Duration,
    ) -> Result<TunnelStream, DialError> {
        match self.net() {
            Some(n) => n.dial_tcp(to, timeout).await,
            None => Err(DialError::Cancelled),
        }
    }
}
