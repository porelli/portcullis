//! internal/edge: the single PROXY v2 client of Traefik's vpnsecure
//! entrypoint (contract §16). A provider's gateway connects to its edge
//! port (9001 + slot) and sends a PROXY v2 header naming the client; the
//! built-in people stack hands its connections over in-process
//! ([`Edge::handle`]). A connection is re-originated to Traefik with a new
//! PROXY v2 header carrying the same client address only when the client
//! is a fresh device of that provider ([`admit`]); anything else is closed
//! and counted. Admitted connections are spliced and re-checked
//! ([`recheck`]) on every reload and tick.
//!
//! Go's order, exactly (edge.go `serveGateway`, `Handle`, `forward`):
//! relieve, the provider cap (`busy`), the first document read (`no_doc`),
//! port and gateway, the PROXY header within the header timeout through a
//! 4096-byte buffered reader (`slow_header` / `no_header`, a TCPv6 header
//! `outside_ranges`), the document read again, [`admit`]'s checks, the
//! client then user caps (`busy`), the dial (a failure closes uncounted),
//! the session, then (Rust only) its re-check against the document read
//! once more, and only then the PROXY header to Traefik (a failure closes
//! uncounted, as Go's; a close before `accepted` is counted after it, N2).
//! Rust only, after the user cap: the session's buffers, a slot of
//! [`EDGE_SPLICE_BUDGET`] (module `budget`: the reserves, pressure and
//! shares), refused `busy` when none is left; an admitted session never
//! waits, yields or is closed for memory. Rust only, before the header
//! reader exists: a permit of the [`HEADER_POOL`] (module `headers`),
//! waited for within the header timeout (`slow_header` at its end) and
//! held until the slot; the task's larger part is boxed only once the
//! permit is there, so a waiting connection holds neither reader nor
//! session state. Rust only, right after the provider cap: a place at the
//! header stage ([`HEADER_STAGE_CAP`], module `headers`), tried without
//! waiting and refused `busy` with an RST (Go's accept-stage close) when
//! none is left; it rides with the header permit and goes back with it.
//! Both kernel TCP legs get Go's TCP_NODELAY and keepalive (15 s, 15 s, 9).
//!
//! How a reject closes (Go's `reject` lingers only on a connection with
//! `SetLinger`): a gateway connection before its header was read is a
//! `*net.TCPConn`, so SO_LINGER 0 (an RST); after the header it is Go's
//! `bufConn`, whose method set has no `SetLinger`, so a plain close (a
//! FIN, or the kernel's RST when bytes are unread); a tunnel stream has
//! no `SetLinger` (gonet, W7): its close is an RST with unread data and a
//! FIN otherwise (the controller's W7 amendment).

pub mod admit;
mod budget;
mod caps;
mod headers;
pub mod recheck;
mod session;
mod splice;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use gocompat::proxyproto_read::{self, Header, ReadError};
use tokio::io::BufReader;
use tokio::net::{TcpListener, TcpStream};

pub use admit::{admit, Admission, Ingress, Reason, SessionFacts};
pub use budget::{
    EDGE_SPLICE_BUDGET, PERSON_SHARE, PROVIDER_RESERVE, PROVIDER_SHARE, RESERVE_PROVIDERS,
    SLOT_BYTES,
};
pub use caps::per_provider_user_cap;
pub use headers::{
    HEADER_BUFFER, HEADER_POOL, HEADER_RESERVE, HEADER_RESERVE_PROVIDERS, HEADER_STAGE_CAP,
    HEADER_STAGE_RESERVE,
};
pub use recheck::{recheck, CloseReason, Recheck};
pub use session::Session;
pub use splice::SPLICE_BUFFER;

use crate::config::Config;
use crate::goport::prom::Collector;
use crate::governor::{
    Charge, Governor, Role as GovRole, EDGE_SESSION_CHARGE, HEADER_PERMIT_COST, HEADER_STAGE_COST,
};
pub use crate::metrics::EdgeCounters;
use crate::netstack::TunnelStream;
use crate::vpndoc::Doc;

/// Go `DefaultMaxPerProvider`.
pub const DEFAULT_MAX_PER_PROVIDER: i64 = 1024;
/// Go `DefaultMaxPerUser`.
pub const DEFAULT_MAX_PER_USER: i64 = 128;
/// Go `DefaultMaxPerClient`.
pub const DEFAULT_MAX_PER_CLIENT: i64 = 32;
/// Go `DefaultPressurePercent`.
pub const DEFAULT_PRESSURE_PERCENT: i64 = 90;
/// Go `DefaultPressureIdle` (2 min) in nanoseconds.
pub const DEFAULT_PRESSURE_IDLE_NS: i64 = 2 * 60 * 1_000_000_000;
/// Go `DefaultMaxLifetime` (12 h, Keycloak's maximum session).
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(12 * 3600);
/// Go `DefaultIdleTimeout` (1 h).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
/// Go's header and dial timeouts (5 s).
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// ServeProvider's pause after a failed accept.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// The document the edge reads (Go's `doc func() *vpndoc.Doc`).
pub type DocSource = Arc<dyn Fn() -> Option<Arc<Doc>> + Send + Sync>;
/// The edge's clock (Go's `now func() time.Time`).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The Edge's settable fields (Go's exported fields). Caps and the
/// percent at or below 0, and a zero header timeout or pressure idle,
/// mean Go's default (`capOr`); a zero lifetime or idle timeout is off; a
/// zero dial timeout is no timeout (Go's `net.Dialer`). `splice_budget`
/// is Rust's own (Go has no bound): the bytes of session buffers, one
/// [`SLOT_BYTES`] per session, 0 = [`EDGE_SPLICE_BUDGET`], less than one
/// slot a budget that admits nothing. `header_pool` is Rust's own too:
/// the header readers at once ([`HEADER_BUFFER`] each), 0 =
/// [`HEADER_POOL`]; and `header_stage`: the connections at the header
/// stage at once (waiting for a permit or holding one), 0 =
/// [`HEADER_STAGE_CAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub splice_budget: usize,
    pub header_pool: usize,
    pub header_stage: usize,
    pub header_timeout: Duration,
    pub dial_timeout: Duration,
    pub max_lifetime: Duration,
    pub idle_timeout: Duration,
    pub max_per_provider: i64,
    pub max_per_user: i64,
    pub max_per_client: i64,
    pub pressure_percent: i64,
    pub pressure_idle: Duration,
}

impl Default for Limits {
    /// edge.New's values.
    fn default() -> Self {
        Limits {
            splice_budget: EDGE_SPLICE_BUDGET,
            header_pool: HEADER_POOL,
            header_stage: HEADER_STAGE_CAP,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_per_provider: DEFAULT_MAX_PER_PROVIDER,
            max_per_user: DEFAULT_MAX_PER_USER,
            max_per_client: DEFAULT_MAX_PER_CLIENT,
            pressure_percent: DEFAULT_PRESSURE_PERCENT,
            pressure_idle: Duration::from_nanos(DEFAULT_PRESSURE_IDLE_NS.unsigned_abs()),
        }
    }
}

impl Limits {
    /// main.go: the caps, percent and idle from the config (`edgeLimits`).
    pub fn from_config(c: &Config) -> Limits {
        Limits {
            max_per_provider: c.max_per_provider,
            max_per_user: c.max_per_user,
            max_per_client: c.max_per_client,
            pressure_percent: c.pressure_percent,
            pressure_idle: c.pressure_idle(),
            ..Limits::default()
        }
    }
}

/// Go's `capOr`.
fn cap_or(v: i64, def: i64) -> i64 {
    if v <= 0 {
        def
    } else {
        v
    }
}

/// serveGateway's first stage, the document read before the header: no
/// document (`no_doc`), then the port and the gateway. Shared with the
/// fuzz hook.
fn gateway_stage(
    d: Option<&Doc>,
    provider: &str,
    local_port: Option<u16>,
    peer: Option<Ipv4Addr>,
) -> Result<(), Reason> {
    let Some(d) = d else {
        return Err(Reason::NoDoc);
    };
    admit::gateway_ingress(d, provider, local_port, peer)
}

/// serveGateway's header stage: the read's outcome (a timeout is
/// `slow_header`, any other failure `no_header`), then the header's
/// client. Shared with the fuzz hook.
fn header_stage(read: Result<Header, ReadError>) -> Result<SocketAddrV4, Reason> {
    match read {
        Ok(h) => admit::header_client(&h),
        Err(ReadError::Timeout) => Err(Reason::SlowHeader),
        Err(ReadError::Other(_)) => Err(Reason::NoHeader),
    }
}

/// The ingress a gateway connection was accepted on.
fn ingress_of(local_port: Option<u16>, peer: Option<Ipv4Addr>) -> Ingress {
    Ingress {
        gateway: peer.unwrap_or(Ipv4Addr::UNSPECIFIED),
        port: local_port.unwrap_or(0),
    }
}

/// A connection the edge closes: how a reject closes it.
trait EdgeConn {
    /// Go's `reject` on a conn with `SetLinger`: SO_LINGER 0, close.
    fn reset(self);
}

impl EdgeConn for TcpStream {
    fn reset(self) {
        let _ = socket2::SockRef::from(&self).set_linger(Some(Duration::ZERO));
        drop(self);
    }
}

impl EdgeConn for TunnelStream {
    /// gonet has no SetLinger: the plain close.
    fn reset(self) {
        self.close();
    }
}

/// The edge: admission, caps, sessions.
pub struct Edge {
    traefik: SocketAddrV4,
    local: Ipv4Addr,
    doc: DocSource,
    now: Clock,
    limits: Limits,
    counters: EdgeCounters,
    sessions: Table,
    next_id: AtomicU64,
    caps: caps::Caps,
    budget: budget::Budget,
    headers: headers::HeaderPool,
    stage: headers::HeaderStage,
    /// D24: where a connection's panic is counted.
    panics: std::sync::OnceLock<Arc<crate::metrics::Metrics>>,
    /// Task M: the process-wide memory governor (None: ungoverned).
    governor: Option<Arc<Governor>>,
    #[cfg(feature = "test-hooks")]
    header_hook: Mutex<Option<HeaderHook>>,
    #[cfg(feature = "test-hooks")]
    socket_hook: Mutex<Option<SocketHook>>,
    #[cfg(feature = "test-hooks")]
    header_hold: Mutex<Option<Duration>>,
    #[cfg(feature = "test-hooks")]
    accept_panic: std::sync::atomic::AtomicBool,
}

/// Runs once the PROXY header to Traefik was written, before `accepted`
/// is counted; false makes the write count as failed. Test-only.
#[cfg(feature = "test-hooks")]
pub type HeaderHook = Arc<dyn Fn() -> bool + Send + Sync>;

/// Which kernel TCP leg a [`SocketHook`] sees.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
    /// An accepted gateway connection, before any check.
    Gateway,
    /// The dial to Traefik, right after it connected.
    Traefik,
}

/// Runs on each kernel TCP stream the edge accepts or dials. Test-only.
#[cfg(feature = "test-hooks")]
pub type SocketHook = Arc<dyn Fn(Leg, &TcpStream) + Send + Sync>;

impl std::fmt::Debug for Edge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Edge")
            .field("traefik", &self.traefik)
            .field("local", &self.local)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// The sessions table (shared with each session's [`Registered`], so a
/// splice can run in its own task).
type Table = Arc<Mutex<BTreeMap<u64, Arc<Session>>>>;

/// Removes an admitted session from the table when its splice ends (or
/// its task unwinds).
struct Registered {
    table: Table,
    id: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// What an accepted session holds until it ends, dropped in field order
/// (as `forward`'s locals were): the table entry, the slot, the caps.
struct Guards {
    _registered: Registered,
    _slot: budget::Slot,
    /// Task M: the session's charge with the governor.
    _charge: Option<Charge>,
    _provider_user: caps::Held,
    _user: caps::Held,
    _client: caps::Held,
    _provider: caps::Held,
}

/// An accepted session: its two streams, what the header reader buffered
/// past the header, and its guards. Task M trim: on the gateway path it
/// runs in its own task, so the connection's task (its `serve_gateway`
/// frame and the boxed `read_header` one) ends at the accept.
struct Spliced<C> {
    c: C,
    up: TcpStream,
    pending: Vec<u8>,
    s: Arc<Session>,
    now: Clock,
    _guards: Guards,
}

impl<C> Spliced<C>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// The splice until either side ends or the session is closed; then
    /// both streams close and the guards go back (field order). (Task M:
    /// working on `self` in place measured 828 B more a session than
    /// moving its fields out, musl's size classes.)
    async fn run(self) {
        let Spliced {
            mut c,
            mut up,
            pending,
            s,
            now,
            _guards: guards,
        } = self;
        let touch_s = s.clone();
        let touch = move || touch_s.touch(admit::unix_ns(now()));
        if !s.is_closed() {
            let splice = splice::Splice::new(&mut c, &mut up, pending, &touch);
            tokio::select! {
                biased;
                () = s.closed() => {}
                () = splice => {}
            }
        }
        s.finish();
        drop(c);
        drop(up);
        drop(guards);
    }
}

impl Edge {
    /// Go `New(traefik, local, doc, now)` with the limits set: forwards to
    /// `traefik` (vpnsecure) from `local` (wg's address on the edge
    /// network, the only one Traefik trusts PROXY from; unspecified = the
    /// kernel's choice). Its counters are its own until
    /// [`Edge::with_counters`]. Ungoverned: tests only (production uses
    /// [`Edge::new_governed`]).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn new(
        traefik: SocketAddrV4,
        local: Ipv4Addr,
        doc: DocSource,
        now: Clock,
        limits: Limits,
    ) -> Edge {
        Edge::build(traefik, local, doc, now, limits, None)
    }

    /// [`Edge::new`] charging every header-stage place, header permit and
    /// session with `gov` (Task M): the only constructor outside tests.
    pub fn new_governed(
        traefik: SocketAddrV4,
        local: Ipv4Addr,
        doc: DocSource,
        now: Clock,
        limits: Limits,
        gov: Arc<Governor>,
    ) -> Edge {
        Edge::build(traefik, local, doc, now, limits, Some(gov))
    }

    fn build(
        traefik: SocketAddrV4,
        local: Ipv4Addr,
        doc: DocSource,
        now: Clock,
        limits: Limits,
        governor: Option<Arc<Governor>>,
    ) -> Edge {
        Edge {
            traefik,
            local,
            doc,
            now,
            limits,
            counters: EdgeCounters::new(),
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
            next_id: AtomicU64::new(0),
            caps: caps::Caps::default(),
            budget: budget::Budget::new(limits.splice_budget),
            headers: headers::HeaderPool::new(limits.header_pool),
            stage: headers::HeaderStage::new(limits.header_stage),
            panics: std::sync::OnceLock::new(),
            governor,
            #[cfg(feature = "test-hooks")]
            header_hook: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            socket_hook: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            header_hold: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            accept_panic: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The next accept of a provider listener panics (in its accept loop,
    /// not in the connection's task). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn panic_accept_next(&self) {
        self.accept_panic.store(true, Ordering::SeqCst);
    }

    #[cfg(feature = "test-hooks")]
    #[allow(clippy::panic)]
    fn accept_hook_panic(&self) {
        if self.accept_panic.swap(false, Ordering::SeqCst) {
            panic!("edge accept test hook");
        }
    }

    /// Holds each header permit this long once its header was read,
    /// before `forward` (a holder that outlasts a waiter's deadline).
    /// Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn set_header_hold(&self, hold: Option<Duration>) {
        *self
            .header_hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hold;
    }

    /// Sets the hook run on each accepted / dialled TCP stream. Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn set_socket_hook(&self, hook: Option<SocketHook>) {
        *self
            .socket_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    #[cfg(feature = "test-hooks")]
    fn socket_hook_run(&self, leg: Leg, s: &TcpStream) {
        let hook = self
            .socket_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(h) = hook {
            h(leg, s);
        }
    }

    /// The header permits taken now (0 once every connection is past its
    /// header). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn header_permits_in_use(&self) -> usize {
        self.headers.in_use()
    }

    /// The connections waiting for a header permit now. Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn header_waiting(&self) -> usize {
        self.headers.waiting()
    }

    /// The header pool's per-provider entries (0 when idle). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn header_pool_entries(&self) -> usize {
        self.headers.entries()
    }

    /// The connections at the header stage now (waiting for a permit or
    /// holding one; 0 once every connection is past it). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn header_stage_in_use(&self) -> usize {
        self.stage.in_use()
    }

    /// The header stage's per-provider entries (0 when idle). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn header_stage_entries(&self) -> usize {
        self.stage.entries()
    }

    /// Sets the hook run after each PROXY header write. Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn set_header_hook(&self, hook: Option<HeaderHook>) {
        *self
            .header_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Whether the header write stands (the hook's say, if one is set).
    #[cfg(feature = "test-hooks")]
    fn header_hook_ok(&self) -> bool {
        let hook = self
            .header_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        hook.is_none_or(|h| h())
    }

    /// D24: count a gateway connection's panic in `m` (`wg_panics_total`,
    /// task `edge_conn`; logged once, the edge keeps serving).
    pub fn count_panics_in(&self, m: Arc<crate::metrics::Metrics>) {
        let _ = self.panics.set(m);
    }

    /// Where a gateway connection's panic is counted (None: logged only).
    pub fn panic_metrics(&self) -> Option<Arc<crate::metrics::Metrics>> {
        self.panics.get().cloned()
    }

    /// Counts on `counters` (wg's registered vectors, `Metrics::edge_counters`).
    pub fn with_counters(mut self, counters: EdgeCounters) -> Edge {
        self.counters = counters;
        self
    }

    /// Task M: every header-stage place, header permit and session is
    /// charged its measured cost with `g` (deny side
    /// `process-memory-budget`: refused `busy`, closed as that stage
    /// closes today). Tests only: production builds with
    /// [`Edge::new_governed`].
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn with_governor(mut self, g: Arc<Governor>) -> Edge {
        self.governor = Some(g);
        self
    }

    /// The governor it charges (None: ungoverned).
    pub fn governor(&self) -> Option<&Arc<Governor>> {
        self.governor.as_ref()
    }

    /// `bytes` for `provider` (`reserved`: taken from its own reserve):
    /// Ok(None) ungoverned, Err(()) refused.
    fn charge(
        &self,
        provider: &Arc<str>,
        bytes: usize,
        reserved: bool,
    ) -> Result<Option<Charge>, ()> {
        match &self.governor {
            None => Ok(None),
            Some(g) => g
                .charge(GovRole::Edge, Some(provider), bytes, reserved)
                .map(Some)
                .ok_or(()),
        }
    }

    /// Go `Collectors()`.
    pub fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        self.counters.collectors()
    }

    /// The vectors the edge counts on.
    pub fn counters(&self) -> &EdgeCounters {
        &self.counters
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn table(&self) -> MutexGuard<'_, BTreeMap<u64, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go `Sessions()`: admitted connections open now.
    pub fn sessions(&self) -> usize {
        self.table().len()
    }

    /// A provider's counted connections (from accept to close). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn provider_count(&self, provider: &str) -> i64 {
        self.caps.provider(provider)
    }

    /// The session buffer slots taken now (0 once every session ended).
    /// Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn splice_slots_in_use(&self) -> usize {
        self.budget.in_use()
    }

    /// The budget's per-person / per-provider entries (0 once every
    /// session ended). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn splice_tenant_entries(&self) -> usize {
        self.budget.entries()
    }

    /// The cap tables' entries (0 once every connection ended). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn cap_entries(&self) -> usize {
        self.caps.entries()
    }

    /// A user's admitted connections through a provider (the Rust-only
    /// per-(provider, user) share, Task 10S). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn provider_user_count(&self, provider: &str, user: &str) -> i64 {
        self.caps.provider_user(provider, user)
    }

    /// The per-(provider, user) table's entries (0 once every connection
    /// ended). Test-only.
    #[cfg(feature = "test-hooks")]
    pub fn provider_user_entries(&self) -> usize {
        self.caps.provider_user_entries()
    }

    fn reject_count(&self, provider: &str, r: Reason) {
        self.counters.rejected.inc(&[provider, r.as_str()]);
    }

    /// A reject that resets (a conn with SetLinger), counted first.
    fn reject_reset<C: EdgeConn>(&self, c: C, provider: &str, r: Reason) {
        self.reject_count(provider, r);
        c.reset();
    }

    /// A close for `r`, counted on the session's provider (once its
    /// `accepted` was counted, see [`Session::close_for`]).
    fn close_counted(&self, s: &Session, r: CloseReason) {
        s.close_for(r, |r| {
            self.counters
                .closed
                .inc(&[s.facts().provider(), r.as_str()])
        });
    }

    /// Go `relieve`: above PressurePercent of the provider cap, close the
    /// sessions of the provider's heaviest user idle for PressureIdle,
    /// reason pressure (counted before each close). A busy session is
    /// never closed. Only accepted sessions count, as Go's table (m2: Rust
    /// tables a session before its PROXY header write, Go after it); the
    /// provider count `n` is the caps', from accept, as Go's.
    fn relieve(&self, provider: &str) {
        let limit = cap_or(self.limits.max_per_provider, DEFAULT_MAX_PER_PROVIDER);
        let pct = cap_or(self.limits.pressure_percent, DEFAULT_PRESSURE_PERCENT);
        let n = self.caps.provider(provider);
        // Go's int arithmetic, wrapping included (a cap past ~9.2e16 makes
        // Go's limit*pct wrap: Rust then relieves exactly when Go does).
        if n.wrapping_mul(100) <= limit.wrapping_mul(pct) {
            return;
        }
        let idle = if self.limits.pressure_idle.is_zero() {
            Duration::from_nanos(DEFAULT_PRESSURE_IDLE_NS.unsigned_abs())
        } else {
            self.limits.pressure_idle
        };
        let idle_ns = i64::try_from(idle.as_nanos()).unwrap_or(i64::MAX);
        let now = admit::unix_ns((self.now)());
        let victims: Vec<Arc<Session>> = {
            let t = self.table();
            let mine = || {
                t.values()
                    .filter(|s| s.facts().provider() == provider && s.is_accepted())
            };
            let Some(heaviest) = caps::heaviest(mine().map(|s| s.facts().user())) else {
                return;
            };
            let heaviest = heaviest.to_string();
            mine()
                .filter(|s| {
                    s.facts().user() == heaviest && now.saturating_sub(s.last_ns()) >= idle_ns
                })
                .cloned()
                .collect()
        };
        for s in victims {
            self.close_counted(&s, CloseReason::Pressure);
        }
    }

    /// Go `Revalidate`: the re-check of every session against the current
    /// document and clock; the failing ones close (counted first).
    pub fn revalidate(&self) {
        let d = (self.doc)();
        let now = (self.now)();
        let victims: Vec<(Arc<Session>, CloseReason)> = self
            .table()
            .values()
            .filter_map(|s| match recheck(s, d.as_deref(), now) {
                Recheck::Keep => None,
                Recheck::Close(r) => Some((s.clone(), r)),
            })
            .collect();
        for (s, r) in victims {
            self.close_counted(&s, r);
        }
    }

    /// Go `Run`: revalidates every `every` (the first after one interval)
    /// until the future is dropped.
    pub async fn run(&self, every: Duration) {
        let every = every.max(Duration::from_millis(1));
        // An interval past the clock's range never ticks.
        let Some(first) = tokio::time::Instant::now().checked_add(every) else {
            return std::future::pending().await;
        };
        let mut t = tokio::time::interval_at(first, every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            self.revalidate();
        }
    }

    /// Go `ServeProvider`: accepts on `listener` (the provider's edge
    /// port) until the future is dropped; each connection runs in its own
    /// task.
    pub async fn serve_provider(self: Arc<Self>, listener: TcpListener, id: String) {
        self.serve(listener, id, None).await;
    }

    /// [`Edge::serve_provider`] with every connection reporting the local
    /// port `port` (edge_test.go's `portListener`). Test-only.
    #[cfg(feature = "test-hooks")]
    pub async fn serve_provider_as(self: Arc<Self>, listener: TcpListener, id: String, port: u16) {
        self.serve(listener, id, Some(port)).await;
    }

    async fn serve(self: Arc<Self>, listener: TcpListener, id: String, port: Option<u16>) {
        let id: Arc<str> = Arc::from(id);
        loop {
            match listener.accept().await {
                Ok((c, _)) => {
                    #[cfg(feature = "test-hooks")]
                    self.accept_hook_panic();
                    let e = self.clone();
                    let id = id.clone();
                    let m = self.panics.get().cloned();
                    tokio::spawn(crate::supervise::guard("edge_conn", m, async move {
                        e.serve_gateway(c, &id, port).await;
                    }));
                }
                Err(_) => tokio::time::sleep(ACCEPT_RETRY).await,
            }
        }
    }

    /// Go `serveGateway`. Only the part before the header permit runs in
    /// the task's own frame; the rest ([`Edge::read_header`] and the
    /// session) is boxed once the permit is there.
    async fn serve_gateway(&self, c: TcpStream, provider: &Arc<str>, port_override: Option<u16>) {
        // Go's net package sets TCP_NODELAY and (Go 1.23+) the keepalive
        // on every accepted TCPConn (errors ignored, as Go's).
        let _ = c.set_nodelay(true);
        splice::go_keepalive(&c);
        #[cfg(feature = "test-hooks")]
        self.socket_hook_run(Leg::Gateway, &c);
        self.relieve(provider);
        let limit = cap_or(self.limits.max_per_provider, DEFAULT_MAX_PER_PROVIDER);
        let Some(held) = self.caps.take_provider(provider, limit) else {
            return self.reject_reset(c, provider, Reason::Busy);
        };
        // Rust only (deny side, PORTING.md `edge-header-stage-cap`): a
        // place at the header stage, tried without waiting; none is Go's
        // accept-stage busy (a reset). Held until the header permit goes
        // back (it moves into the permit), or the connection ends.
        let Some(mut stage) = self.stage.try_enter(provider.clone()) else {
            return self.reject_reset(c, provider, Reason::Busy);
        };
        // Task M (deny side `process-memory-budget`): the connection's
        // place at the stage charged with the governor, refused as the
        // stage's own busy.
        match self.charge(provider, HEADER_STAGE_COST, stage.reserved()) {
            Ok(Some(ch)) => stage.hold(ch),
            Ok(None) => {}
            Err(()) => return self.reject_reset(c, provider, Reason::Busy),
        }
        let local_port = port_override.or_else(|| c.local_addr().ok().map(|a| a.port()));
        // Go caches RemoteAddr at accept; a socket already reset here has
        // none, and gateway_stage refuses it as wrong_gateway (PORTING.md).
        let peer = c.peer_addr().ok().and_then(|a| match a {
            SocketAddr::V4(a) => Some(*a.ip()),
            SocketAddr::V6(a) => a.ip().to_ipv4_mapped(),
        });
        if let Err(r) = gateway_stage((self.doc)().as_deref(), provider, local_port, peer) {
            return self.reject_reset(c, provider, r);
        }
        let timeout = if self.limits.header_timeout.is_zero() {
            DEFAULT_HEADER_TIMEOUT
        } else {
            self.limits.header_timeout
        };
        // Go's read deadline, set here: the permit's wait and the read
        // share it (None: past the clock's range, no deadline).
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        // Rust only (deny side, PORTING.md `edge-header-pool`): no header
        // reader without a permit; none within the deadline is Go's
        // slow_header (a reset, as Go's slow_header on its TCPConn).
        let Some(mut permit) = self.headers.acquire_entered(stage, deadline).await else {
            return self.reject_reset(c, provider, Reason::SlowHeader);
        };
        // Task M: the header reader charged with the governor before it
        // is allocated; refused `busy`, a reset as at the stage.
        match self.charge(provider, HEADER_PERMIT_COST, permit.reserved()) {
            Ok(Some(ch)) => permit.hold(ch),
            Ok(None) => {}
            Err(()) => return self.reject_reset(c, provider, Reason::Busy),
        }
        let rest = self.read_header(c, held, permit, deadline, provider, local_port, peer);
        let Some(spliced) = Box::pin(rest).await else {
            return;
        };
        // Task M trim: the session's splice in its own task (counted as
        // this one's panics are); this task, with its frames, ends here.
        let m = self.panics.get().cloned();
        tokio::spawn(crate::supervise::guard("edge_conn", m, spliced.run()));
    }

    /// serveGateway from the header on: the 4096-byte reader (its permit
    /// held until the session has its slot), the header within the
    /// deadline, then `forward`.
    #[allow(clippy::too_many_arguments)]
    async fn read_header(
        &self,
        c: TcpStream,
        held: caps::Held,
        permit: headers::Permit,
        deadline: Option<tokio::time::Instant>,
        provider: &str,
        local_port: Option<u16>,
        peer: Option<Ipv4Addr>,
    ) -> Option<Spliced<TcpStream>> {
        let mut br = BufReader::with_capacity(HEADER_BUFFER, c);
        let read = proxyproto_read::read(&mut br);
        let read = match deadline {
            Some(d) => tokio::time::timeout_at(d, read)
                .await
                .unwrap_or(Err(ReadError::Timeout)),
            None => read.await,
        };
        let client = match header_stage(read) {
            Ok(c) => c,
            Err(r) => {
                self.reject_reset(br.into_inner(), provider, r);
                return None;
            }
        };
        #[cfg(feature = "test-hooks")]
        {
            let hold = *self
                .header_hold
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(d) = hold {
                tokio::time::sleep(d).await;
            }
        }
        // What the header reader buffered past the header (Go's bufConn):
        // at most HEADER_BUFFER bytes, covered by the permit until the
        // session's slot covers it (it is a→b's buffer until spent).
        let pending = br.buffer().to_vec();
        let c = br.into_inner();
        let ingress = ingress_of(local_port, peer);
        // The document may have changed while the header was read.
        let d = (self.doc)();
        self.forward(
            c,
            held,
            pending,
            d,
            provider,
            client,
            Some(ingress),
            Some(permit),
        )
        .await
    }

    /// Go `Handle`: checks and forwards a connection whose client address
    /// is known in-process (the built-in people stack, provider
    /// "builtin"); returns when it ended.
    pub async fn handle(&self, stream: TunnelStream, id: &str, client: Ipv4Addr) {
        self.relieve(id);
        let limit = cap_or(self.limits.max_per_provider, DEFAULT_MAX_PER_PROVIDER);
        let Some(held) = self.caps.take_provider(id, limit) else {
            return self.reject_reset(stream, id, Reason::Busy);
        };
        let port = stream.peer_addr().port();
        let d = (self.doc)();
        let admitted = self.forward(
            stream,
            held,
            Vec::new(),
            d,
            id,
            SocketAddrV4::new(client, port),
            None,
            None,
        );
        if let Some(spliced) = admitted.await {
            spliced.run().await;
        }
    }

    /// Go `forward`. Its rejects are plain closes (Go's bufConn and gonet
    /// have no SetLinger). `header` is the gateway's header permit, given
    /// back once the session has its slot (or at a reject). Returns the
    /// accepted session, its splice not run yet ([`Spliced::run`]); None
    /// when it ended before.
    #[allow(clippy::too_many_arguments)]
    async fn forward<C>(
        &self,
        c: C,
        held: caps::Held,
        pending: Vec<u8>,
        d: Option<Arc<Doc>>,
        provider: &str,
        client: SocketAddrV4,
        ingress: Option<Ingress>,
        header: Option<headers::Permit>,
    ) -> Option<Spliced<C>>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + EdgeConn,
    {
        let reject = |c: C, r: Reason| {
            self.reject_count(provider, r);
            drop(c);
            None
        };
        let now = (self.now)();
        let facts = match admit(d.as_deref(), provider, client, ingress, now) {
            Admission::Admit(f) => f,
            Admission::Reject(r) => return reject(c, r),
        };
        drop(d);
        let climit = cap_or(self.limits.max_per_client, DEFAULT_MAX_PER_CLIENT);
        let Some(client_held) = self.caps.take_client(provider, *client.ip(), climit) else {
            return reject(c, Reason::Busy);
        };
        let ulimit = cap_or(self.limits.max_per_user, DEFAULT_MAX_PER_USER);
        let Some(user_held) = self.caps.take_user(facts.user(), ulimit) else {
            return reject(c, Reason::Busy);
        };
        // Rust only (deny side `edge-user-cap-per-provider`, PORTING.md):
        // one provider's share of the user's Go-wide cap, so a hostile
        // gateway can't take all of it. Refused as Go's user cap is (busy,
        // a plain close); released with the user cap's guard.
        let plimit = per_provider_user_cap(ulimit, climit);
        let Some(provider_user_held) = self.caps.take_provider_user(provider, facts.user(), plimit)
        else {
            return reject(c, Reason::Busy);
        };
        // Rust only (deny side, PORTING.md "Edge memory"): the session's
        // buffers, held until it ends. Go has no bound to refuse at.
        let Some(slot) = self
            .budget
            .admit(&budget::Tenant::new(facts.user(), provider))
        else {
            return reject(c, Reason::Busy);
        };
        // Task M (deny side `process-memory-budget`): the session's state
        // and buffers charged with the governor; refused as the slot's
        // own busy (a plain close).
        let tenant: Arc<str> = match &header {
            Some(p) => p.provider().clone(),
            None => Arc::from(provider),
        };
        let charge = match self.charge(&tenant, EDGE_SESSION_CHARGE, slot.reserved()) {
            Ok(ch) => ch,
            Err(()) => return reject(c, Reason::Busy),
        };
        drop(tenant);
        // The slot covers the session's buffers (the leftover included)
        // from here: the header reader's permit goes back.
        drop(header);
        let Ok(mut up) =
            splice::dial_traefik(&facts, self.traefik, self.local, self.limits.dial_timeout).await
        else {
            // Go: c.Close() (and up.Close()), nothing counted.
            drop(c);
            return None;
        };
        #[cfg(feature = "test-hooks")]
        self.socket_hook_run(Leg::Traefik, &up);
        let s = Arc::new(Session::new(
            facts,
            self.limits.max_lifetime,
            self.limits.idle_timeout,
        ));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.table().insert(id, s.clone());
        let registered = Registered {
            table: self.sessions.clone(),
            id,
        };
        // Stricter than Go: the session's recheck once more against the
        // current document, so a change that landed while Traefik was
        // dialled closes it before Traefik gets the PROXY header or any
        // client byte. Go writes the header with the dial and waits for
        // the next reload / tick.
        // Until `accepted` is counted a close (this recheck's, or a
        // revalidate / relief running meanwhile) is kept, not counted
        // (N2): Go has no session before its header write, so it counts
        // nothing before `accepted` and nothing at all when that write
        // fails.
        let d = (self.doc)();
        if let Recheck::Close(r) = recheck(&s, d.as_deref(), (self.now)()) {
            self.close_counted(&s, r);
        }
        drop(d);
        if !s.is_closed() {
            let wrote = splice::write_header(s.facts(), &mut up, self.traefik)
                .await
                .is_ok();
            #[cfg(feature = "test-hooks")]
            let wrote = wrote && self.header_hook_ok();
            if !wrote {
                // Go: the header write failed, c.Close(), nothing counted.
                drop(c);
                return None;
            }
        }
        self.counters.accepted.inc(&[provider]);
        if let Some(r) = s.accept() {
            self.counters.closed.inc(&[provider, r.as_str()]);
        }
        Some(Spliced {
            c,
            up,
            pending,
            s,
            now: self.now.clone(),
            _guards: Guards {
                _registered: registered,
                _slot: slot,
                _charge: charge,
                _provider_user: provider_user_held,
                _user: user_held,
                _client: client_held,
                _provider: held,
            },
        })
    }
}

/// Test hooks (feature `test-hooks`): the fuzz target `edge_inbound`.
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    use std::time::SystemTime;

    use gocompat::proxyproto_read::{self, ReadError};
    use tokio::io::BufReader;

    use super::admit::{self, Admission};
    use super::HEADER_BUFFER;
    use crate::vpndoc::Doc;

    /// Where `serve_gateway`'s decision was made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stage {
        /// The first document read, the port and the gateway.
        Gateway,
        /// The PROXY header.
        Header,
        /// The second document read and [`admit`](super::admit()).
        Admit,
    }

    /// What `serve_gateway` decided for `bytes` (caps aside).
    #[derive(Debug, Clone)]
    pub struct GatewayRun {
        /// The stage that decided.
        pub stage: Stage,
        /// Its decision.
        pub outcome: Admission,
        /// Bytes taken from the stream by the 4096-byte header reader.
        pub consumed: usize,
        /// The bytes of those past the header (spliced to Traefik first).
        pub pending: Vec<u8>,
    }

    /// `serve_gateway`'s checks, in its order, on a gateway stream that
    /// holds `bytes` and then ends: `first` is the document read before
    /// the port / gateway checks, `second` the one read after the header.
    /// The header is read with the same function and the same 4096-byte
    /// reader as on a socket; the stream never stalls, so no slow_header.
    pub fn gateway_bytes(
        first: Option<&Doc>,
        second: Option<&Doc>,
        provider: &str,
        local_port: Option<u16>,
        peer: Option<Ipv4Addr>,
        bytes: &[u8],
        now: SystemTime,
    ) -> GatewayRun {
        let run = |stage, outcome, consumed, pending| GatewayRun {
            stage,
            outcome,
            consumed,
            pending,
        };
        if let Err(r) = super::gateway_stage(first, provider, local_port, peer) {
            return run(Stage::Gateway, Admission::Reject(r), 0, Vec::new());
        }
        let mut br = BufReader::with_capacity(HEADER_BUFFER, bytes);
        let read = {
            let fut = pin!(proxyproto_read::read(&mut br));
            match fut.poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(r) => r,
                Poll::Pending => Err(ReadError::Timeout),
            }
        };
        let pending = br.buffer().to_vec();
        let consumed = bytes.len().saturating_sub(br.into_inner().len());
        let client = match super::header_stage(read) {
            Ok(c) => c,
            Err(r) => return run(Stage::Header, Admission::Reject(r), consumed, pending),
        };
        let ingress = super::ingress_of(local_port, peer);
        let outcome = admit::admit(second, provider, client, Some(ingress), now);
        run(Stage::Admit, outcome, consumed, pending)
    }

    /// The per-connection state's sizes (bytes), for PORTING.md's memory
    /// sum: the futures as spawned (never polled) and the per-session
    /// structures.
    #[derive(Debug, Clone, Copy)]
    pub struct FrameSizes {
        /// A gateway connection's task future (`serve_gateway`): all a
        /// connection holds while it waits for a header permit.
        pub serve_gateway: usize,
        /// The boxed rest (`read_header`, with `forward` and the splice),
        /// allocated once the permit is there.
        pub read_header: usize,
        /// A built-in connection's future (`handle`).
        pub handle: usize,
        pub session: usize,
        pub facts: usize,
        pub cap_held: usize,
        pub slot: usize,
        pub permit: usize,
        /// An accepted gateway session's own task future (Task M: the
        /// `edge_conn` guard, which boxes the splice's future) ...
        pub spliced: usize,
        /// ... and that boxed future (the splice and its guards).
        pub spliced_run: usize,
    }

    /// The size of what `f` returns.
    fn ret_size<A, R, F: Fn(A) -> R>(_: &F) -> usize {
        std::mem::size_of::<R>()
    }

    /// [`FrameSizes`] measured on `e` with real streams (dropped unused).
    pub fn frame_sizes(
        e: &super::Edge,
        gw: tokio::net::TcpStream,
        gw2: tokio::net::TcpStream,
        tun: crate::netstack::TunnelStream,
    ) -> Option<FrameSizes> {
        let hs: std::sync::Arc<str> = std::sync::Arc::from("hs");
        let sg = std::mem::size_of_val(&e.serve_gateway(gw, &hs, None));
        let permit = e.headers.try_take("hs").ok()?;
        let held = e.caps.take_provider("hs", i64::MAX)?;
        let rh = std::mem::size_of_val(&e.read_header(gw2, held, permit, None, "hs", None, None));
        let h = std::mem::size_of_val(&e.handle(tun, "builtin", Ipv4Addr::LOCALHOST));
        Some(FrameSizes {
            serve_gateway: sg,
            read_header: rh,
            handle: h,
            session: std::mem::size_of::<super::Session>(),
            facts: std::mem::size_of::<super::SessionFacts>(),
            cap_held: std::mem::size_of::<super::caps::Held>(),
            slot: std::mem::size_of::<super::budget::Slot>(),
            permit: std::mem::size_of::<super::headers::Permit>(),
            spliced: ret_size(&|s: super::Spliced<tokio::net::TcpStream>| {
                crate::supervise::guard("edge_conn", None, s.run())
            }),
            spliced_run: ret_size(&|s: super::Spliced<tokio::net::TcpStream>| s.run()),
        })
    }
}
