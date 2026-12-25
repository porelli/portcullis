//! The per-role userspace TCP/IP stack on smoltcp (W6, W7), what
//! wireguard-go's `tun/netstack` (gVisor) was for Go: one `Interface` per
//! role on the tunnel's `Packets`, `/32` only, MTU − 40 as the MSS, a
//! pool of pre-created listening sockets per open port, 16 KiB socket
//! buffers, the D12 socket cap and buffer budget, and the answers (RST,
//! ICMP unreachable, echo reply) of Task 9's reachability vector.
//!
//! One task per role polls the interface: it feeds the inbound packets one
//! at a time (filtered, `iface::admit`), refills the listening pools, sends
//! what smoltcp emits with `try_send` (a full queue drops, Task 8's
//! contract) and sleeps until smoltcp's next deadline, a packet or a kick
//! from an application call. Applications reach the sockets through
//! `TunnelStream`, `TunnelListener` and `TunnelUdp` under the same lock.

mod closing;
#[cfg(feature = "test-hooks")]
pub mod hooks;
mod iface;
mod pool;
mod reasm;
mod tcp;
mod udp;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

use smoltcp::iface::{Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::tcp as stcp;
use smoltcp::time::Instant;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::goport::prom::CounterVec;
use crate::supervise::{spawn_watched, Tripwire};
use crate::tunnel::{Packets, Stack};

pub use tcp::{DialError, TunnelListener, TunnelStream};
pub use udp::{TunnelUdp, UDP_MAX_PAYLOAD};

use iface::{
    admit, icmp_unreachable_tcp, ip_options_to, outbound_syn, tcp_rst, tcp_syn, Dev, IcmpLimiter,
};
/// The bytes of one people socket's buffers (the governor's
/// `PEOPLE_FULL` is derived from it).
pub(crate) use pool::POOL_SOCKET_BYTES;
use pool::{Pool, HALF_OPEN_PER_PORT, HALF_OPEN_PER_SOURCE, POOL};
use reasm::Reassembly;

/// Packets taken from the tunnel per poll round.
const BATCH: usize = 64;
/// The longest sleep when smoltcp has no deadline.
const IDLE: Duration = Duration::from_secs(1);
/// `poll_egress` rounds per poll (each sends at least one packet).
const EGRESS_ROUNDS: usize = 4096;
/// A closed socket the peer never finishes closing is dropped after this
/// (gVisor's orphan linger, tcp `DefaultTCPLingerTimeout`, 60 s).
const ORPHAN_LINGER: Duration = Duration::from_secs(60);

const MIB: usize = 1024 * 1024;
/// The people role's TCP buffer budget (W6's 128 MiB per process: the
/// cap of `MaxPerProvider` + 64 sockets × 32 KiB is 34 MiB at 1024).
pub const PEOPLE_BUFFER_BUDGET: usize = 40 * MIB;
/// A people socket's receive buffer when there is room (Task ARX, user
/// ruling (c), 2026-12-25: 64 KiB with headroom, 16 KiB under pressure;
/// the TX stays 16 KiB). 64 KiB − 1, not 64 KiB: smoltcp's window shift
/// is `log2(capacity) − 16` rounded up (65 536 takes shift 1), and at
/// shift 0 every window it advertises is the raw 16-bit field that
/// `closing.rs` reads; 65 535 is also the most an unscaled window says.
pub const PEOPLE_RX_LARGE: usize = 64 * 1024 - 1;
/// What a large RX adds to the 16 KiB one: charged to
/// [`PEOPLE_RX_BOOST_BUDGET`], never to [`PEOPLE_BUFFER_BUDGET`].
pub const PEOPLE_RX_BOOST: usize = PEOPLE_RX_LARGE - pool::RX_BUFFER;
/// The people role's bytes for large RX buffers past their 16 KiB, a
/// budget of its own beside [`PEOPLE_BUFFER_BUDGET`] (so large sockets
/// never take the 1280 sockets' capacity of 16 KiB each way): 2 MiB, 42
/// large windows at once, more than the concurrent bulk transfers of a
/// people tunnel (at most `pool::POOL_LARGE` of them a port's idle
/// listeners). The governor counts it in `PEOPLE_FULL`: the people role
/// at every bound (43.25 MiB) stays 35 MiB under its floor + the pool and
/// still leaves room in the pool for one edge provider at Go's
/// per-provider cap (checked in `governor.rs`). Not more (fix round 1,
/// I2): large sockets made before the roles saturate keep their bytes
/// (smoltcp can't shrink a live buffer), so under simultaneous
/// saturation the people role holds up to this many bytes' worth of
/// 16 KiB sockets fewer; at 8 MiB that was 234 people sessions against
/// base's 307–394 (local SAT_MODE=all). At 2 MiB that displacement is
/// bounded (≤ 87 link streams or ≤ 62 people sockets) and accepted, the
/// coordinator's ruling (a) of 2026-12-25: on CI x86 152 people sessions
/// against base's 180–308 and 410 link streams against 433–438
/// (PORTING.md, *Accepted capacity displacement*); raising it needs a new
/// ruling (a const assert in `governor.rs`). When it (or the governor)
/// has no room, a new socket gets 16 KiB.
pub const PEOPLE_RX_BOOST_BUDGET: usize = 2 * MIB;
// The large RX keeps window shift 0 (closing.rs reads unscaled windows).
const _: () = assert!(PEOPLE_RX_LARGE < 1 << 16);
const _: () = assert!(PEOPLE_RX_LARGE > pool::RX_BUFFER);
/// The link role's concurrent tunnel TCP sockets within its budget (D12,
/// user-approved 2026-12-23): 3072 dials × 8 KiB each way = 48 MiB.
pub const LINK_TUNNEL_SOCKETS: usize = 3072;
/// The link role's dial buffer, each way.
pub const LINK_DIAL_BUFFER: usize = 8 * 1024;
/// The link role's TCP buffer budget.
pub const LINK_BUFFER_BUDGET: usize = LINK_TUNNEL_SOCKETS * 2 * LINK_DIAL_BUFFER;

/// The people netstack's accepted TCP sockets per source address (the
/// deny-side class `people-per-source-cap`): every socket past its SYN
/// (established, in a listener's accept queue, accepted, closing or
/// orphaned) from one tunnel IPv4 address, all its ports together, until
/// the socket is freed. A SYN that would pass it gets an RST at once (as
/// a closed port's), so one device can't hold every people socket and
/// starve the others. Go (gVisor) has no such cap, only the stack total.
pub const ESTABLISHED_PER_SOURCE: usize = 256;

/// The role's netstack settings: the TCP socket cap (D12, counting every
/// TCP socket of the stack: listening pools, accepted, dialled, closing),
/// the bytes all TCP socket buffers may take together, a dial's buffer
/// size each way, the accepted sockets one source address may hold
/// (None: no per-source cap, the link role's), and the adaptive RX: the
/// bytes a socket's receive buffer gets on top of its small size when
/// they fit (0: fixed sizes) and the budget those extra bytes share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetConfig {
    pub tcp_sockets: usize,
    pub buffer_budget: usize,
    pub dial_buffer: usize,
    pub per_source: Option<usize>,
    pub rx_boost: usize,
    pub rx_boost_budget: usize,
}

impl NetConfig {
    /// people: `MaxPerProvider` + 64 (D12: bounded by the edge caps), at
    /// most [`ESTABLISHED_PER_SOURCE`] accepted sockets per source, the
    /// RX [`PEOPLE_RX_LARGE`] while [`PEOPLE_RX_BOOST_BUDGET`] and the
    /// governor have room (Task ARX).
    pub fn people(max_per_provider: usize) -> NetConfig {
        NetConfig {
            tcp_sockets: max_per_provider.saturating_add(64),
            buffer_budget: PEOPLE_BUFFER_BUDGET,
            dial_buffer: pool::RX_BUFFER,
            per_source: Some(ESTABLISHED_PER_SOURCE),
            rx_boost: PEOPLE_RX_BOOST,
            rx_boost_budget: PEOPLE_RX_BOOST_BUDGET,
        }
    }

    /// link: `MaxControlStreams + MaxDataStreams + 2000` (the agent
    /// scrapes), within `LINK_BUFFER_BUDGET` (so `LINK_TUNNEL_SOCKETS`
    /// dials at once); no per-source cap.
    pub fn link(max_control: usize, max_data: usize) -> NetConfig {
        NetConfig {
            tcp_sockets: max_control.saturating_add(max_data).saturating_add(2000),
            buffer_budget: LINK_BUFFER_BUDGET,
            dial_buffer: LINK_DIAL_BUFFER,
            per_source: None,
            rx_boost: 0,
            rx_boost_budget: 0,
        }
    }
}

/// What the poll loop does with an inbound SYN (`Inner::syn_room`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syn {
    /// It reaches smoltcp.
    Feed,
    /// Dropped silently (the client retransmits).
    Drop,
    /// Answered with an RST (the per-source cap).
    Reset,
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
    /// The system gave no random bytes for the TCP sequence numbers (and
    /// the ephemeral ports): the netstack refuses to start rather than
    /// run with predictable ones.
    NoRandomness,
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static FAIL_RANDOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Makes this thread's next netstack attaches fail as if the system had no
/// randomness (`false` = normal again). Test-only.
#[cfg(feature = "test-hooks")]
pub fn fail_randomness(fail: bool) {
    FAIL_RANDOM.with(|c| c.set(fail));
}

/// The interface's seed (smoltcp derives every ISN from it).
fn random_seed() -> Result<u64, NetError> {
    #[cfg(feature = "test-hooks")]
    if FAIL_RANDOM.with(std::cell::Cell::get) {
        return Err(NetError::NoRandomness);
    }
    let mut seed = [0u8; 8];
    getrandom::getrandom(&mut seed).map_err(|_| NetError::NoRandomness)?;
    Ok(u64::from_le_bytes(seed))
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NetError::NotAttached => "netstack: not attached",
            NetError::AlreadyAttached => "netstack: already attached",
            NetError::InUse => "netstack: port is in use",
            NetError::Closed => "netstack: closed",
            NetError::Cap => "netstack: socket limit reached",
            NetError::NoRandomness => {
                "netstack: no randomness for TCP sequence numbers (getrandom failed); not starting"
            }
        })
    }
}

impl std::error::Error for NetError {}

/// A dial in SynSent: its SYN's sequence number once sent, the dial's
/// waker, and the failure an ICMP error decided.
pub(crate) struct Dial {
    pub(crate) handle: SocketHandle,
    pub(crate) seq: Option<u32>,
    pub(crate) waker: Option<Waker>,
    pub(crate) failed: Option<DialError>,
}

/// A dial's key: (our port, remote address, remote port).
pub(crate) type DialKey = (u16, Ipv4Addr, u16);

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
    /// Bytes of every TCP socket's buffers, within `budget` (a large RX's
    /// extra bytes aside: those are `boost_bytes`).
    pub(crate) buf_bytes: usize,
    pub(crate) budget: usize,
    /// The adaptive RX (Task ARX): the bytes a large RX adds, the large
    /// sockets' extra bytes now (within `boost_budget`) and those sockets.
    /// `boosted` is bounded by the cap like `accepted` (an entry only for
    /// a live socket, gone in `remove_tcp`), inside
    /// `NETSTACK_SOCKET_COST`'s margin.
    pub(crate) rx_boost: usize,
    pub(crate) boost_bytes: usize,
    pub(crate) boost_budget: usize,
    pub(crate) boosted: BTreeSet<SocketHandle>,
    /// The pools' sockets together (listening + half-open) stay below this.
    pub(crate) pending_limit: usize,
    pub(crate) dial_buffer: usize,
    pub(crate) dials: BTreeMap<DialKey, Dial>,
    /// Each stream's read and write wakers, woken when the netstack stops.
    pub(crate) wakers: BTreeMap<SocketHandle, [Option<Waker>; 2]>,
    /// Connections we reset ourselves (an unread close, a listener's
    /// queue): their one RST may go out; any other RST a socket sends
    /// (smoltcp's 120 s timeout) is dropped, as gVisor sends none on
    /// `ErrTimeout` (connect.go:1076-1077).
    pub(crate) aborting: BTreeSet<DialKey>,
    pub(crate) orphans: Vec<(SocketHandle, std::time::Instant)>,
    pub(crate) closed: bool,
    pub(crate) addr: Ipv4Addr,
    limiter: IcmpLimiter,
    /// Incomplete reassemblies per source (R1).
    reasm: Reassembly,
    /// Sockets we closed with a FIN, for gVisor's reset of data after a
    /// full close (R7).
    closing: closing::Tracker,
    /// The start of smoltcp's monotonic clock (`smol_now`).
    origin: std::time::Instant,
    next_port: u16,
    /// Task M: the role's charge with the process-wide governor (None:
    /// ungoverned, tests and the test clients): every TCP socket's
    /// buffers + [`crate::governor::NETSTACK_SOCKET_COST`], taken in
    /// `new_tcp` and given back in `remove_tcp` (the rest when the stack
    /// goes).
    lease: Option<crate::governor::Charge>,
    /// The per-source cap on accepted sockets (`NetConfig::per_source`).
    per_source_cap: Option<usize>,
    /// Every counted accepted socket and its source address, and the
    /// count per source (entries only above 0). Both are bounded by the
    /// stack's TCP socket cap: an entry exists only for a live socket of
    /// the set, and goes in `remove_tcp`, the one place a TCP socket is
    /// freed. Not charged to the governor on their own: like the wakers'
    /// entries, they are inside `NETSTACK_SOCKET_COST`'s margin over
    /// smoltcp's 440 B socket (the half-open per-source counts aren't a
    /// map at all: `Pool::half_open` scans the pool).
    accepted: BTreeMap<SocketHandle, Ipv4Addr>,
    per_source: BTreeMap<Ipv4Addr, usize>,
    /// `wg_netstack_refused_total{reason}` (None: not counted).
    refused: Option<Arc<CounterVec>>,
    /// The fuzz harness's record of a manually driven netstack (test-only,
    /// `Net::manual`; None everywhere else).
    #[cfg(feature = "test-hooks")]
    hook: Option<hooks::Log>,
    /// Unit tests: run between `new_tcp`'s at-ease check and its large
    /// charge (another role taking the pool there, fix round 1, I1).
    #[cfg(test)]
    pub(crate) before_large_add: Option<Box<dyn FnMut() + Send>>,
}

pub(crate) struct Shared {
    pub(crate) inner: Mutex<Inner>,
    pub(crate) kick: Notify,
    pub(crate) addr: Ipv4Addr,
    /// test-hooks: the poll loop's next step panics (D24).
    #[cfg(feature = "test-hooks")]
    pub(crate) panic_next: std::sync::atomic::AtomicBool,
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

fn socket_bytes(s: &stcp::Socket<'_>) -> usize {
    s.recv_capacity().saturating_add(s.send_capacity())
}

/// Where smoltcp's clock starts (1 s, away from `Instant::ZERO`, which
/// smoltcp uses for "never").
const CLOCK_BASE_US: i64 = 1_000_000;

/// smoltcp's clock (fix round 3, F4): monotonic time since `origin`.
/// smoltcp's own `Instant::now()` follows the wall clock, whose backward
/// step would stretch reassembly slots and TCP timers.
fn smol_now(origin: std::time::Instant) -> Instant {
    let us = i64::try_from(origin.elapsed().as_micros()).unwrap_or(i64::MAX);
    Instant::from_micros(us.saturating_add(CLOCK_BASE_US))
}

/// A connected socket's (our port, remote address, remote port).
fn socket_key(s: &stcp::Socket<'_>) -> Option<DialKey> {
    let (l, r) = (s.local_endpoint()?, s.remote_endpoint()?);
    let smoltcp::wire::IpAddress::Ipv4(a) = r.addr;
    Some((l.port, a, r.port))
}

impl Inner {
    /// A ready-made TCP socket added as [`Inner::new_tcp`] adds one, its
    /// size fixed (tests).
    #[cfg(test)]
    pub(crate) fn add_tcp(&mut self, s: stcp::Socket<'static>) -> Option<SocketHandle> {
        self.add_tcp_sized(s, 0, true)
    }

    /// A TCP socket counted against the cap and charged to the budgets and
    /// the governor (None when any would be exceeded: refused as at the
    /// budget). Its RX holds `boost` bytes past its small size (0 or the
    /// stack's `rx_boost`): those go to the boost budget, the rest to the
    /// buffer budget, all of it (and `NETSTACK_SOCKET_COST`) to the
    /// governor, at the socket's actual size. A governor refusal is
    /// counted only when `counted` (a dial, a SYN's refill), not for the
    /// listen pools' upkeep after every packet (fix round 1, minor 2).
    fn add_tcp_sized(
        &mut self,
        s: stcp::Socket<'static>,
        boost: usize,
        counted: bool,
    ) -> Option<SocketHandle> {
        let bytes = socket_bytes(&s);
        let (total, boosts) = self.sized_fit(bytes, boost)?;
        if let Some(l) = self.lease.as_mut() {
            let cost = bytes.checked_add(crate::governor::NETSTACK_SOCKET_COST)?;
            if !l.grow_as(cost, counted) {
                return None;
            }
        }
        self.tcp_count = self.tcp_count.saturating_add(1);
        self.buf_bytes = total;
        self.boost_bytes = boosts;
        let h = self.sockets.add(s);
        if boost > 0 {
            self.boosted.insert(h);
        }
        Some(h)
    }

    /// The buffer and boost bytes after a socket of `bytes` buffers,
    /// `boost` of them past its small RX, when the cap and both budgets
    /// take it (the governor aside).
    fn sized_fit(&self, bytes: usize, boost: usize) -> Option<(usize, usize)> {
        if boost != 0 && boost != self.rx_boost {
            return None;
        }
        let total = self.buf_bytes.checked_add(bytes.checked_sub(boost)?)?;
        let boosts = self.boost_bytes.checked_add(boost)?;
        if self.tcp_count >= self.cap || total > self.budget || boosts > self.boost_budget {
            return None;
        }
        Some((total, boosts))
    }

    /// Whether a socket of `bytes` buffers would be admitted now (the cap,
    /// the budget, the governor); changes and counts nothing.
    pub(crate) fn fits_tcp(&self, bytes: usize) -> bool {
        self.fits_tcp_sized(bytes, 0)
    }

    /// [`Inner::fits_tcp`] for a socket with `boost` bytes of large RX: a
    /// large one needs the governor at ease too (it fits and leaves the
    /// shared pool at most half taken, `Charge::would_fit_at_ease`), so
    /// under pressure every new socket is 16 KiB and the large RX never
    /// spends the bytes the 16 KiB sockets need when the roles saturate.
    fn fits_tcp_sized(&self, bytes: usize, boost: usize) -> bool {
        if self.sized_fit(bytes, boost).is_none() {
            return false;
        }
        match (
            &self.lease,
            bytes.checked_add(crate::governor::NETSTACK_SOCKET_COST),
        ) {
            (None, _) => true,
            (Some(l), Some(cost)) if boost > 0 => l.would_fit_at_ease(cost),
            (Some(l), Some(cost)) => l.would_fit(cost),
            (Some(_), None) => false,
        }
    }

    /// A new TCP socket of `rx` / `tx` buffers added (the adaptive RX,
    /// Task ARX): when `large_ok`, its RX is `rx` + the stack's `rx_boost`
    /// if the cap, both budgets and the governor take that now (checked,
    /// nothing counted); else, or if that large charge then fails (another
    /// role took the pool in between: the governor's lock isn't this
    /// stack's, fix round 1, I1; counted nowhere), `rx`, admitted or
    /// refused as [`Inner::add_tcp_sized`] (a refusal counted when
    /// `counted`). So the large RX never refuses where `rx` fits. The size
    /// is fixed here, for the socket's life: smoltcp fixes the buffers at
    /// `tcp::Socket::new`.
    pub(crate) fn new_tcp(
        &mut self,
        rx: usize,
        tx: usize,
        counted: bool,
        large_ok: bool,
    ) -> Option<SocketHandle> {
        let boost = self.rx_boost;
        if large_ok && boost > 0 {
            if let Some(large) = rx.checked_add(boost) {
                if large
                    .checked_add(tx)
                    .is_some_and(|b| self.fits_tcp_sized(b, boost))
                {
                    #[cfg(test)]
                    if let Some(f) = self.before_large_add.as_mut() {
                        f();
                    }
                    let s = pool::new_socket(large, tx);
                    if let Some(h) = self.add_tcp_sized(s, boost, false) {
                        return Some(h);
                    }
                }
            }
        }
        self.add_tcp_sized(pool::new_socket(rx, tx), 0, counted)
    }

    /// Removes a TCP socket silently (nothing more is sent for it) and
    /// refunds its cap slot and bytes; a reset of ours it never sent is
    /// forgotten with it (`aborting`).
    pub(crate) fn remove_tcp(&mut self, h: SocketHandle) {
        let s = self.sockets.get::<stcp::Socket>(h);
        let bytes = socket_bytes(s);
        if let Some(key) = socket_key(s) {
            self.aborting.remove(&key);
        }
        self.closing.forget(h);
        self.forget_accepted(h);
        self.sockets.remove(h);
        // A large RX's extra bytes back to the boost budget, exactly once
        // (the handle leaves `boosted` here and nowhere else).
        let boost = if self.boosted.remove(&h) {
            self.rx_boost
        } else {
            0
        };
        self.tcp_count = self.tcp_count.saturating_sub(1);
        self.boost_bytes = self.boost_bytes.saturating_sub(boost);
        self.buf_bytes = self.buf_bytes.saturating_sub(bytes.saturating_sub(boost));
        if let Some(l) = self.lease.as_mut() {
            l.shrink(bytes.saturating_add(crate::governor::NETSTACK_SOCKET_COST));
        }
        if let Some([r, w]) = self.wakers.remove(&h) {
            r.into_iter().chain(w).for_each(Waker::wake);
        }
    }

    /// A pool socket past its handshake (`Pool::upkeep`, on its way to
    /// the accept queue): counted against its source's cap, once.
    pub(crate) fn count_accepted(&mut self, h: SocketHandle) {
        if self.per_source_cap.is_none() {
            return;
        }
        let Some(src) = self
            .sockets
            .get::<stcp::Socket>(h)
            .remote_endpoint()
            .map(|r| tcp::v4(r.addr))
        else {
            return;
        };
        if self.accepted.insert(h, src).is_none() {
            let n = self.per_source.entry(src).or_insert(0);
            *n = n.saturating_add(1);
        }
    }

    /// A socket freed: its source's count down by one, exactly once (the
    /// handle leaves `accepted` here and nowhere else).
    fn forget_accepted(&mut self, h: SocketHandle) {
        let Some(src) = self.accepted.remove(&h) else {
            return;
        };
        if let Some(n) = self.per_source.get_mut(&src) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_source.remove(&src);
            }
        }
    }

    /// Accepted sockets `src` holds now.
    fn accepted_from(&self, src: Ipv4Addr) -> usize {
        self.per_source.get(&src).copied().unwrap_or(0)
    }

    /// Answers a SYN past the per-source cap with an RST (RST+ACK, as
    /// smoltcp answers a closed port) and counts it.
    fn refuse_syn(&mut self, syn: &[u8], tx: &mpsc::Sender<Vec<u8>>) {
        // Counted only when an RST goes out (`tcp_syn` matched, so a
        // `None` here would be a SYN smoltcp's parser refuses: dropped).
        let Some(rst) = iface::syn_rst(syn) else {
            return;
        };
        if let Some(c) = &self.refused {
            c.inc(&["per_source"]);
        }
        self.dev.tx.push_back(rst);
        self.flush(tx, false);
    }

    /// Hands a TCP socket to the orphan list: closed (FIN) or aborted
    /// (RST+ACK) and dropped once smoltcp is done with it or after the
    /// linger.
    pub(crate) fn orphan(&mut self, h: SocketHandle, abort: bool) {
        let s = self.sockets.get_mut::<stcp::Socket>(h);
        let key = socket_key(s);
        if abort {
            if let Some(key) = key {
                self.aborting.insert(key);
                #[cfg(feature = "test-hooks")]
                hooks::aborted(&mut self.hook, key);
            }
            s.abort();
        } else {
            s.close();
            if let Some(key) = key {
                self.closing.track(key, h);
            }
        }
        self.wakers.remove(&h);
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
    /// open a second one), the port is below its half-open limit, the
    /// source is below its limit over every listening port together, and
    /// a listening socket is free (made here when within the limits;
    /// otherwise the SYN is dropped, never refused). On a stack with a
    /// per-source cap, a SYN whose source already holds the cap in
    /// accepted and half-open sockets together (so a completed handshake
    /// can never pass it) is answered with an RST (`Syn::Reset`); a
    /// retransmitted SYN of a connection a socket holds is dropped first,
    /// never reset.
    fn syn_room(&mut self, src: Ipv4Addr, sport: u16, dport: u16) -> Syn {
        let Some(pool) = self.pools.get(&dport) else {
            return Syn::Feed;
        };
        let held = self.sockets.iter().any(|(_, s)| match s {
            smoltcp::socket::Socket::Tcp(t) => {
                t.remote_endpoint()
                    .is_some_and(|r| r.port == sport && r.addr == src.into())
                    && t.local_endpoint().is_some_and(|l| l.port == dport)
            }
            _ => false,
        });
        if held {
            return Syn::Drop;
        }
        let (port_n, _) = pool.half_open(&self.sockets, src);
        let src_n = self
            .pools
            .values()
            .map(|p| p.half_open(&self.sockets, src).1)
            .fold(0usize, usize::saturating_add);
        if let Some(cap) = self.per_source_cap {
            if self.accepted_from(src).saturating_add(src_n) >= cap {
                return Syn::Reset;
            }
        }
        if port_n >= HALF_OPEN_PER_PORT || src_n >= HALF_OPEN_PER_SOURCE {
            return Syn::Drop;
        }
        if pool.has_listener(&self.sockets) {
            return Syn::Feed;
        }
        // A SYN's refill: a refusal here is an admission refused (counted).
        self.refill(dport, true);
        if self
            .pools
            .get(&dport)
            .is_some_and(|p| p.has_listener(&self.sockets))
        {
            Syn::Feed
        } else {
            Syn::Drop
        }
    }

    fn refill(&mut self, port: u16, counted: bool) {
        let Some(mut p) = self.pools.remove(&port) else {
            return;
        };
        let others = self.pending_sockets();
        p.upkeep(self, port, others, counted);
        self.pools.insert(port, p);
    }

    /// The pools' sockets (listening + half-open) in the map.
    pub(crate) fn pending_sockets(&self) -> usize {
        self.pools
            .values()
            .map(Pool::pending_len)
            .fold(0usize, usize::saturating_add)
    }

    fn upkeep(&mut self) {
        let ports: Vec<u16> = self.pools.keys().copied().collect();
        for port in ports {
            self.refill(port, false);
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

    /// Sends what smoltcp queued. `egress`: the packets come from the
    /// sockets' own dispatch (not answers to an inbound packet), where an
    /// RST is either one of ours (`aborting`) or a timeout's, dropped.
    fn flush(&mut self, tx: &mpsc::Sender<Vec<u8>>, egress: bool) {
        let now = std::time::Instant::now();
        while let Some(p) = self.dev.tx.pop_front() {
            self.closing.sent(&p);
            if let Some((sport, dst, dport, seq)) = outbound_syn(&p) {
                if let Some(d) = self.dials.get_mut(&(sport, dst, dport)) {
                    d.seq = Some(seq);
                }
            }
            if egress {
                if let Some(key) = tcp_rst(&p) {
                    if !self.aborting.remove(&key) {
                        continue;
                    }
                }
            }
            if self.limiter.allow(&p, now) {
                #[cfg(feature = "test-hooks")]
                hooks::sent(&mut self.hook, egress, &p);
                // Full = dropped, as a full TUN queue (Task 8's contract).
                let _ = tx.try_send(p);
            }
        }
    }

    /// gVisor fails a connecting endpoint on an ICMP destination
    /// unreachable (any code but fragmentation needed); smoltcp ignores
    /// ICMP for TCP. The quote must name a dial in SynSent by its 4-tuple
    /// and its SYN's sequence number, so only someone who saw the SYN can
    /// end the dial.
    fn icmp_to_dial(&mut self, p: &[u8]) {
        let Some((sport, dst, dport, seq)) = icmp_unreachable_tcp(p, self.addr) else {
            return;
        };
        let Some(d) = self.dials.get_mut(&(sport, dst, dport)) else {
            return;
        };
        let syn_sent = self.sockets.get::<stcp::Socket>(d.handle).state() == stcp::State::SynSent;
        if d.seq == Some(seq) && syn_sent && d.failed.is_none() {
            d.failed = Some(DialError::Refused);
            if let Some(w) = d.waker.take() {
                w.wake();
            }
        }
    }

    /// Whether an inbound segment may reach smoltcp after gVisor's checks
    /// for a socket we closed (`closing`); data past what it received
    /// resets it instead (its RST+ACK goes out at the egress poll).
    fn after_close(&mut self, p: &[u8]) -> bool {
        let sockets = &self.sockets;
        let (verdict, hit) = self
            .closing
            .inbound(p, |h| sockets.get::<stcp::Socket>(h).state());
        match verdict {
            closing::Verdict::Feed => true,
            closing::Verdict::Drop => false,
            closing::Verdict::Abort => {
                if let Some((key, h)) = hit {
                    self.closing.forget(h);
                    self.aborting.insert(key);
                    #[cfg(feature = "test-hooks")]
                    hooks::aborted(&mut self.hook, key);
                    self.sockets.get_mut::<stcp::Socket>(h).abort();
                }
                false
            }
        }
    }

    /// One poll round; returns how long until smoltcp needs the next one.
    fn step(&mut self, batch: &mut Vec<Vec<u8>>, tx: &mpsc::Sender<Vec<u8>>) -> Option<Duration> {
        let now = smol_now(self.origin);
        self.iface.poll_maintenance(now);
        for p in batch.drain(..) {
            if !admit(&p, self.addr) {
                if ip_options_to(&p, self.addr) {
                    self.reasm.refuse(&p, now);
                }
                continue;
            }
            if !self.reasm.admit(&p, now) {
                continue;
            }
            if let Some((src, sport, dport)) = tcp_syn(&p) {
                match self.syn_room(src, sport, dport) {
                    Syn::Feed => {}
                    Syn::Drop => continue,
                    Syn::Reset => {
                        self.refuse_syn(&p, tx);
                        continue;
                    }
                }
            }
            if !self.after_close(&p) {
                continue;
            }
            self.icmp_to_dial(&p);
            #[cfg(feature = "test-hooks")]
            hooks::fed(&mut self.hook, &p);
            self.dev.rx = Some(p);
            self.iface
                .poll_ingress_single(now, &mut self.dev, &mut self.sockets);
            self.dev.rx = None;
            self.upkeep();
            // Answers to the packet (an RST to a closed port among them).
            self.flush(tx, false);
        }
        for _ in 0..EGRESS_ROUNDS {
            let r = self
                .iface
                .poll_egress(now, &mut self.dev, &mut self.sockets);
            self.flush(tx, true);
            if r == PollResult::None {
                break;
            }
        }
        self.upkeep();
        self.sweep_orphans();
        self.flush(tx, true);
        self.iface
            .poll_delay(smol_now(self.origin), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
    }

    /// The netstack stops: every call fails from now on, and every waiting
    /// accept, dial, read and write returns. Nothing more is sent.
    fn shutdown(&mut self) {
        self.closed = true;
        let handles: Vec<SocketHandle> = self.sockets.iter().map(|(h, _)| h).collect();
        for h in handles {
            match self.sockets.get_mut::<smoltcp::socket::Socket>(h) {
                smoltcp::socket::Socket::Tcp(t) => t.abort(),
                smoltcp::socket::Socket::Udp(u) => u.close(),
            }
        }
        for p in self.pools.values() {
            p.notify.notify_waiters();
        }
        for d in self.dials.values_mut() {
            if let Some(w) = d.waker.take() {
                w.wake();
            }
        }
        for [r, w] in std::mem::take(&mut self.wakers).into_values() {
            r.into_iter().chain(w).for_each(Waker::wake);
        }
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
    /// inside a tokio runtime. Refused (`NoRandomness`) when the system
    /// gives no random seed: predictable sequence numbers would let an
    /// off-path peer inject into or reset connections.
    ///
    /// Ungoverned: tests and test clients only (fix round 1, minor 4: no
    /// production path builds an ungoverned netstack).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn attach_packets(
        packets: Packets,
        addr: Ipv4Addr,
        mtu: u16,
        cfg: NetConfig,
    ) -> Result<Net, NetError> {
        Net::attach_packets_opt(packets, addr, mtu, cfg, None)
    }

    /// The netstack of [`Net::attach_packets`] charging every TCP socket to
    /// `lease` (Task M).
    pub fn attach_packets_governed(
        packets: Packets,
        addr: Ipv4Addr,
        mtu: u16,
        cfg: NetConfig,
        lease: crate::governor::Charge,
    ) -> Result<Net, NetError> {
        Net::attach_packets_opt(packets, addr, mtu, cfg, Some(lease))
    }

    fn attach_packets_opt(
        packets: Packets,
        addr: Ipv4Addr,
        mtu: u16,
        cfg: NetConfig,
        lease: Option<crate::governor::Charge>,
    ) -> Result<Net, NetError> {
        let seed = random_seed()?;
        Ok(Net::with_seed(
            packets,
            addr,
            mtu,
            cfg,
            seed,
            Tripwire::new(),
            lease,
        ))
    }

    /// The poll task runs watched (D24): a panic trips `wire` with
    /// `netstack` (the stack's wire: the role's supervisor rebuilds it).
    fn with_seed(
        packets: Packets,
        addr: Ipv4Addr,
        mtu: u16,
        cfg: NetConfig,
        seed: u64,
        wire: Tripwire,
        lease: Option<crate::governor::Charge>,
    ) -> Net {
        let shared = Net::shared_with_seed(addr, mtu, cfg, seed);
        lock(&shared.inner).lease = lease;
        let task = spawn_watched("netstack", wire, run(shared.clone(), packets));
        Net {
            shared,
            task: Mutex::new(Some(task)),
        }
    }

    /// The netstack's state, without its poll task.
    fn shared_with_seed(addr: Ipv4Addr, mtu: u16, cfg: NetConfig, seed: u64) -> Arc<Shared> {
        let mut dev = Dev::new(mtu);
        let origin = std::time::Instant::now();
        let iface = iface::interface(&mut dev, addr, seed, smol_now(origin));
        let span = u16::MAX.saturating_sub(EPHEMERAL_FIRST);
        let start = seed
            .checked_rem(u64::from(span))
            .and_then(|o| u16::try_from(o).ok())
            .unwrap_or(0);
        // A quarter of the cap and of the budget for the pools' listening
        // and half-open sockets: the rest is for established connections
        // and dials.
        let by_bytes = (cfg.buffer_budget / 4) / POOL_SOCKET_BYTES;
        let pending_limit = (cfg.tcp_sockets / 4).min(by_bytes).max(POOL);
        let inner = Inner {
            iface,
            dev,
            sockets: iface::socket_set(),
            pools: BTreeMap::new(),
            udp_ports: BTreeSet::new(),
            tcp_count: 0,
            cap: cfg.tcp_sockets,
            buf_bytes: 0,
            budget: cfg.buffer_budget,
            rx_boost: cfg.rx_boost,
            boost_bytes: 0,
            boost_budget: cfg.rx_boost_budget,
            boosted: BTreeSet::new(),
            pending_limit,
            dial_buffer: cfg.dial_buffer,
            dials: BTreeMap::new(),
            wakers: BTreeMap::new(),
            aborting: BTreeSet::new(),
            orphans: Vec::new(),
            closed: false,
            addr,
            limiter: IcmpLimiter::new(),
            reasm: Reassembly::new(),
            closing: closing::Tracker::default(),
            origin,
            next_port: EPHEMERAL_FIRST.saturating_add(start),
            lease: None,
            per_source_cap: cfg.per_source,
            accepted: BTreeMap::new(),
            per_source: BTreeMap::new(),
            refused: None,
            #[cfg(feature = "test-hooks")]
            hook: None,
            #[cfg(test)]
            before_large_add: None,
        };
        Arc::new(Shared {
            inner: Mutex::new(inner),
            kick: Notify::new(),
            addr,
            #[cfg(feature = "test-hooks")]
            panic_next: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The netstack's own address.
    pub fn address(&self) -> Ipv4Addr {
        self.shared.addr
    }

    /// Go `ListenTCP(port)` on the role's address.
    pub fn listen_tcp(&self, port: u16) -> Result<TunnelListener, NetError> {
        tcp::listen(&self.shared, port)
    }

    /// Counts the netstack's refusals in `c`
    /// (`wg_netstack_refused_total{reason}`: `per_source`).
    pub fn count_refusals_in(&self, c: Arc<CounterVec>) {
        lock(&self.shared.inner).refused = Some(c);
    }

    /// Accepted sockets `src` holds against the per-source cap now.
    pub fn accepted_from(&self, src: Ipv4Addr) -> usize {
        lock(&self.shared.inner).accepted_from(src)
    }

    /// Go `ListenUDP(port)` on the role's address.
    pub fn listen_udp(&self, port: u16) -> Result<TunnelUdp, NetError> {
        udp::listen(&self.shared, port)
    }

    /// Go `DialTCP` with a context deadline of `timeout`.
    pub async fn dial_tcp(
        &self,
        to: SocketAddrV4,
        timeout: Duration,
    ) -> Result<TunnelStream, DialError> {
        tcp::dial(&self.shared, to, timeout).await
    }

    /// Stops the netstack: every call afterwards fails, accepts, dials,
    /// reads and writes return.
    pub fn close(&self) {
        lock(&self.shared.inner).shutdown();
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

#[cfg(feature = "test-hooks")]
#[allow(clippy::panic)]
fn test_hook_panic(sh: &Shared) {
    if sh
        .panic_next
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        panic!("netstack test hook");
    }
}

#[cfg(not(feature = "test-hooks"))]
fn test_hook_panic(_sh: &Shared) {}

async fn run(sh: Arc<Shared>, packets: Packets) {
    let Packets { mut rx, tx } = packets;
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(BATCH);
    loop {
        test_hook_panic(&sh);
        let delay = {
            let mut g = lock(&sh.inner);
            if g.closed {
                return;
            }
            g.step(&mut batch, &tx)
        };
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
                None => {
                    // The device is gone: so is the netstack.
                    lock(&sh.inner).shutdown();
                    return;
                }
            },
            () = sh.kick.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

impl Stack {
    /// Attaches the role's netstack to the stack's packets (once), with the
    /// stack's address and MTU. Ungoverned: tests and test clients only
    /// (fix round 1, minor 4).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn attach_netstack(&self, cfg: NetConfig) -> Result<(), NetError> {
        self.attach_netstack_opt(cfg, None)
    }

    /// The role's netstack charging every TCP socket to `lease` (Task M:
    /// the role's lease with the process-wide governor).
    pub fn attach_netstack_governed(
        &self,
        cfg: NetConfig,
        lease: crate::governor::Charge,
    ) -> Result<(), NetError> {
        self.attach_netstack_opt(cfg, Some(lease))
    }

    pub(crate) fn attach_netstack_opt(
        &self,
        cfg: NetConfig,
        lease: Option<crate::governor::Charge>,
    ) -> Result<(), NetError> {
        // Before the packets are taken: a refusal leaves the stack as it was.
        let seed = random_seed()?;
        let packets = self.packets().ok_or(NetError::AlreadyAttached)?;
        let net = Net::with_seed(
            packets,
            self.address(),
            self.mtu(),
            cfg,
            seed,
            self.wire().clone(),
            lease,
        );
        self.set_net(net).map_err(|_| NetError::AlreadyAttached)
    }

    /// test-hooks: the netstack's poll loop panics at its next step (D24).
    #[cfg(feature = "test-hooks")]
    pub fn panic_netstack_next(&self) {
        if let Some(n) = self.net() {
            n.shared
                .panic_next
                .store(true, std::sync::atomic::Ordering::SeqCst);
            n.shared.kick();
        }
    }

    /// [`Net::count_refusals_in`] on the attached netstack (none: nothing).
    pub fn count_netstack_refusals_in(&self, c: Arc<CounterVec>) {
        if let Some(n) = self.net() {
            n.count_refusals_in(c);
        }
    }

    /// [`Net::accepted_from`] (0 without a netstack).
    pub fn netstack_accepted_from(&self, src: Ipv4Addr) -> usize {
        self.net().map_or(0, |n| n.accepted_from(src))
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
        to: SocketAddrV4,
        timeout: Duration,
    ) -> Result<TunnelStream, DialError> {
        match self.net() {
            Some(n) => n.dial_tcp(to, timeout).await,
            None => Err(DialError::Cancelled),
        }
    }
}

// Task ARX (user ruling (c), 2026-12-25): the people RX adapts to the
// room left, decided when a socket is made.
#[cfg(test)]
mod adaptive_rx {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use crate::governor::{Config, Governor, Role, NETSTACK_SOCKET_COST};

    const SMALL: usize = POOL_SOCKET_BYTES;
    const LARGE: usize = PEOPLE_RX_LARGE + pool::TX_BUFFER;

    /// A people netstack (no poll task) whose socket cap is past its
    /// buffer budget, so the budget binds, charging `g` when given.
    fn people(g: Option<&Arc<Governor>>) -> Arc<Shared> {
        let sh = Net::shared_with_seed(
            Ipv4Addr::new(10, 213, 0, 1),
            1280,
            NetConfig::people(4096),
            7,
        );
        if let Some(g) = g {
            lock(&sh.inner).lease = Some(g.lease(Role::People));
        }
        sh
    }

    fn rx_of(i: &Inner, h: SocketHandle) -> usize {
        i.sockets.get::<stcp::Socket>(h).recv_capacity()
    }

    fn rxs(i: &Inner) -> Vec<usize> {
        i.sockets
            .iter()
            .filter_map(|(_, s)| match s {
                smoltcp::socket::Socket::Tcp(t) => Some(t.recv_capacity()),
                smoltcp::socket::Socket::Udp(_) => None,
            })
            .collect()
    }

    #[test]
    fn the_sizes() {
        assert_eq!(PEOPLE_RX_LARGE, 65_535, "window shift 0 (closing.rs)");
        assert_eq!(PEOPLE_RX_BOOST, PEOPLE_RX_LARGE - pool::RX_BUFFER);
        // Fix round 1, I2: 2 MiB (42 large at once), at most 2 of them
        // idle listeners per port.
        assert_eq!(PEOPLE_RX_BOOST_BUDGET, 2 * MIB);
        assert_eq!(PEOPLE_RX_BOOST_BUDGET / PEOPLE_RX_BOOST, 42);
        assert_eq!(crate::governor::PEOPLE_BOOSTED, 42);
        assert_eq!(pool::POOL_LARGE, 2);
        let p = NetConfig::people(1024);
        assert_eq!(p.rx_boost, PEOPLE_RX_BOOST);
        assert_eq!(p.rx_boost_budget, PEOPLE_RX_BOOST_BUDGET);
        let l = NetConfig::link(256, 8192);
        assert_eq!((l.rx_boost, l.rx_boost_budget), (0, 0), "link fixed");
        assert_eq!(l.dial_buffer, LINK_DIAL_BUFFER);
    }

    fn large_count(i: &Inner) -> usize {
        rxs(i).iter().filter(|&&r| r == PEOPLE_RX_LARGE).count()
    }

    // With headroom a listening (so an accepted) people socket may have
    // the large RX, charged 64 KiB − 1 + 16 KiB (+ the socket's cost), its
    // 16 KiB part to the base budget, the rest to the boost budget; at
    // most `POOL_LARGE` of a port's idle listeners are large (fix round 1,
    // I2: idle listeners don't hold the boost), the others 16 KiB.
    #[test]
    fn with_headroom_the_pool_is_large_and_charged_its_size() {
        let g = Governor::new();
        let sh = people(Some(&g));
        let mut i = lock(&sh.inner);
        let mut p = Pool::new();
        p.upkeep(&mut i, 443, 0, false);
        let small = POOL - pool::POOL_LARGE;
        assert_eq!(rxs(&i).len(), POOL);
        assert_eq!(large_count(&i), pool::POOL_LARGE);
        assert_eq!(i.buf_bytes, POOL * SMALL, "the base budget: 16 + 16 KiB");
        assert_eq!(i.boost_bytes, pool::POOL_LARGE * PEOPLE_RX_BOOST);
        let charged = pool::POOL_LARGE * (LARGE + NETSTACK_SOCKET_COST)
            + small * (SMALL + NETSTACK_SOCKET_COST);
        assert_eq!(g.used(Role::People), charged);
        // Topped up again: nothing more (still 2 large listening).
        p.upkeep(&mut i, 443, 0, false);
        assert_eq!((rxs(&i).len(), large_count(&i)), (POOL, pool::POOL_LARGE));
        // Another port gets its own two.
        let mut q = Pool::new();
        q.upkeep(&mut i, 80, POOL, false);
        assert_eq!(large_count(&i), 2 * pool::POOL_LARGE);
        q.shut(&mut i);
        p.shut(&mut i);
        assert_eq!((i.buf_bytes, i.boost_bytes, i.tcp_count), (0, 0, 0));
        drop(i);
        assert_eq!(g.used(Role::People), 0);
    }

    // Under pressure (the lease has room for 16 KiB only) a socket is made
    // at 16 KiB and charged 32 KiB; with no room for that, refused through
    // the existing path (counted when an admission asked).
    #[test]
    fn under_pressure_the_size_falls_back_then_refuses() {
        let per_large = LARGE + NETSTACK_SOCKET_COST;
        let per_small = SMALL + NETSTACK_SOCKET_COST;
        let g = Governor::with_config(Config {
            floors: [0, per_large + per_small, 0],
            reserves: [0; 3],
            pool: 0,
            share: 0,
        });
        let sh = people(Some(&g));
        let mut i = lock(&sh.inner);
        let a = i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, a), PEOPLE_RX_LARGE);
        let b = i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, b), pool::RX_BUFFER, "16 KiB under pressure");
        assert_eq!(g.used(Role::People), per_large + per_small);
        assert_eq!(g.refused(Role::People), 0, "a fallback refuses nothing");
        assert!(i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .is_none());
        assert_eq!(g.refused(Role::People), 1, "refused as before");
        assert!(i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, false, true)
            .is_none());
        assert_eq!(g.refused(Role::People), 1, "the upkeep counts nothing");
        i.remove_tcp(a);
        i.remove_tcp(b);
        assert_eq!((i.buf_bytes, i.boost_bytes), (0, 0));
        drop(i);
        assert_eq!(g.used(Role::People), 0);
    }

    // The switch: the boost budget fills (42 large sockets), new sockets
    // come up at 16 KiB until the base budget's 1280 (40 MiB / 32 KiB, as
    // before), then the next is refused. Freeing large ones gives their
    // bytes back exactly once, and new sockets are large again.
    #[test]
    fn the_boost_runs_out_before_the_capacity_does() {
        let g = Governor::new();
        let sh = people(Some(&g));
        let mut i = lock(&sh.inner);
        let boosted = PEOPLE_RX_BOOST_BUDGET / PEOPLE_RX_BOOST;
        let total = PEOPLE_BUFFER_BUDGET / SMALL;
        assert_eq!((boosted, total), (42, 1280));
        let mut held = Vec::new();
        for n in 0..total {
            let h = i
                .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
                .unwrap_or_else(|| panic!("socket {n} refused"));
            let want = if n < boosted {
                PEOPLE_RX_LARGE
            } else {
                pool::RX_BUFFER
            };
            assert_eq!(rx_of(&i, h), want, "socket {n}");
            held.push(h);
        }
        assert_eq!(i.buf_bytes, PEOPLE_BUFFER_BUDGET);
        assert_eq!(i.boost_bytes, boosted * PEOPLE_RX_BOOST);
        let full = total * (SMALL + NETSTACK_SOCKET_COST) + boosted * PEOPLE_RX_BOOST;
        assert_eq!(g.used(Role::People), full);
        assert!(full <= crate::governor::PEOPLE_FULL);
        // The 1281st: refused at the buffer budget, as before (not a
        // governor refusal: the governor still has room).
        assert!(i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .is_none());
        assert_eq!(g.refused(Role::People), 0);
        assert_eq!(i.tcp_count, total);
        // Five small ones go: the boost is still spent, so their places
        // come back at 16 KiB.
        for _ in 0..5 {
            i.remove_tcp(held.pop().unwrap());
        }
        for _ in 0..5 {
            let h = i
                .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
                .unwrap();
            assert_eq!(rx_of(&i, h), pool::RX_BUFFER, "the boost is spent");
            held.push(h);
        }
        assert_eq!(g.used(Role::People), full);
        // Five large ones go: their bytes back exactly once. At 43.25 MiB
        // the people role is still within half the pool (2 MiB of boost
        // never makes the people role alone the pressure), so the next
        // five are large again.
        for h in held.drain(..5) {
            i.remove_tcp(h);
        }
        assert_eq!(i.buf_bytes, PEOPLE_BUFFER_BUDGET - 5 * SMALL);
        assert_eq!(i.boost_bytes, (boosted - 5) * PEOPLE_RX_BOOST);
        let freed = full - 5 * (LARGE + NETSTACK_SOCKET_COST);
        assert_eq!(g.used(Role::People), freed);
        for _ in 0..5 {
            let h = i
                .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
                .unwrap();
            assert_eq!(rx_of(&i, h), PEOPLE_RX_LARGE, "large again");
            held.push(h);
        }
        assert_eq!(g.used(Role::People), full);
        assert_eq!(i.boost_bytes, boosted * PEOPLE_RX_BOOST);
        for h in held {
            i.remove_tcp(h);
        }
        assert_eq!((i.buf_bytes, i.boost_bytes, i.tcp_count), (0, 0, 0));
        assert!(i.boosted.is_empty());
        drop(i);
        assert_eq!(g.used(Role::People), 0);
    }

    // Fix round 1, I1: another role takes the pool between the at-ease
    // check and the large charge (the governor's lock isn't the stack's).
    // Losing that race never refuses where 16 KiB fits: the large charge
    // counts nothing and the socket is made at 16 KiB.
    #[test]
    fn a_lost_race_for_the_boost_falls_back_to_16_kib() {
        let per_large = LARGE + NETSTACK_SOCKET_COST;
        let per_small = SMALL + NETSTACK_SOCKET_COST;
        let pool_bytes = 4 * per_large;
        let g = Governor::with_config(Config {
            floors: [0; 3],
            reserves: [0; 3],
            pool: pool_bytes,
            share: 0,
        });
        let sh = people(Some(&g));
        let mut i = lock(&sh.inner);
        assert!(i.fits_tcp_sized(LARGE, PEOPLE_RX_BOOST), "at ease at first");
        let mut link = Some(g.lease(Role::Link));
        i.before_large_add = Some(Box::new(move || {
            if let Some(l) = link.as_mut() {
                // All the pool but one 16 KiB socket's charge.
                assert!(l.grow(pool_bytes - per_small));
            }
        }));
        let h = i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, h), pool::RX_BUFFER, "16 KiB, not refused");
        assert_eq!(i.boost_bytes, 0);
        assert!(i.boosted.is_empty());
        assert_eq!(g.used(Role::People), per_small);
        assert_eq!(g.refused(Role::People), 0, "the lost race counts nothing");
        i.before_large_add = None;
        i.remove_tcp(h);
        drop(i);
        assert_eq!(g.used(Role::People), 0);
        assert_eq!(g.used(Role::Link), 0, "the link lease went with the hook");
    }

    // Under the governor's pressure (another role holds its floor and
    // more than half the pool) a people socket is 16 KiB although its own
    // budgets and floor have room: the large RX doesn't spend bytes the
    // 16 KiB sockets need when every role saturates. Once the pressure
    // ends, large again.
    #[test]
    fn the_governors_pressure_keeps_new_sockets_small() {
        let g = Governor::new();
        let mut link = g.lease(Role::Link);
        assert!(link.grow(crate::governor::LINK_FLOOR + crate::governor::POOL / 2 + 1));
        let sh = people(Some(&g));
        let mut i = lock(&sh.inner);
        let h = i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, h), pool::RX_BUFFER);
        assert_eq!(i.boost_bytes, 0);
        assert_eq!(g.used(Role::People), SMALL + NETSTACK_SOCKET_COST);
        link.shrink(crate::governor::POOL / 2);
        let h2 = i
            .new_tcp(pool::RX_BUFFER, pool::TX_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, h2), PEOPLE_RX_LARGE, "no pressure: large");
        assert_eq!(g.refused(Role::People), 0);
        i.remove_tcp(h);
        i.remove_tcp(h2);
    }

    // The pending limit is the base budget's, as before.
    #[test]
    fn the_pending_limit_does_not_shrink() {
        let sh = people(None);
        let want = (4096usize + 64) / 4;
        let want = want.min((PEOPLE_BUFFER_BUDGET / 4) / POOL_SOCKET_BYTES);
        assert_eq!(lock(&sh.inner).pending_limit, want);
        assert_eq!(want, 320);
    }

    // An ungoverned stack follows its two budgets alone; a stack without
    // a boost (link) never adapts.
    #[test]
    fn link_sockets_never_adapt() {
        let sh = Net::shared_with_seed(
            Ipv4Addr::new(10, 214, 0, 1),
            1380,
            NetConfig::link(256, 8192),
            7,
        );
        let mut i = lock(&sh.inner);
        let h = i
            .new_tcp(LINK_DIAL_BUFFER, LINK_DIAL_BUFFER, true, true)
            .unwrap();
        assert_eq!(rx_of(&i, h), LINK_DIAL_BUFFER);
        assert_eq!(i.boost_bytes, 0);
    }
}

#[cfg(all(test, feature = "test-hooks"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    // A-m2: a socket removed before its one RST went out takes its key
    // out of `aborting` with it, so the set never grows and a later
    // socket on the same 4-tuple can't send a timeout RST through it.
    #[test]
    fn remove_tcp_forgets_the_abort_key() {
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        let net = Net::manual(addr, 1420, NetConfig::people(8), 7);
        let mut g = lock(&net.shared.inner);
        let h = g
            .add_tcp(pool::new_socket(POOL_SOCKET_BYTES, POOL_SOCKET_BYTES))
            .unwrap();
        let inner = &mut *g;
        let cx = inner.iface.context();
        inner
            .sockets
            .get_mut::<stcp::Socket>(h)
            .connect(
                cx,
                smoltcp::wire::IpEndpoint::new(Ipv4Addr::new(10, 0, 0, 2).into(), 80),
                smoltcp::wire::IpListenEndpoint {
                    addr: Some(addr.into()),
                    port: 40000,
                },
            )
            .unwrap();
        g.orphan(h, true);
        assert_eq!(g.aborting.len(), 1, "the abort's key");
        g.orphans.clear();
        g.remove_tcp(h);
        assert!(g.aborting.is_empty(), "the key went with the socket");
        assert_eq!(g.tcp_count, 0);
    }
}
