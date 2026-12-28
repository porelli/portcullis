//! The process-wide memory governor (Task M, D12's final fit; the
//! coordinator's ruling, option 1, on the user's rulings: the container's
//! 128 MiB is never raised, the link alone reaches about 3072 streams, the
//! people netstack alone its 40 MiB, only simultaneous saturation is
//! refused).
//!
//! Every role's own byte budget stays its ceiling (the people netstack's
//! 40 MiB, the link netstack's 48 MiB, the edge's session slots, header
//! pool and header stage). The governor sits above them: one admission
//! budget for the whole process, [`GOVERNOR_BUDGET`], cut into a floor per
//! role and a shared pool.
//!
//! - **Charging.** Every admitted connection or socket is charged its
//!   measured cost ([`LINK_STREAM_COST`], [`NETSTACK_SOCKET_COST`] on top
//!   of the socket's buffers, [`EDGE_SESSION_CHARGE`],
//!   [`HEADER_STAGE_COST`], [`HEADER_PERMIT_COST`]) before it is used, by a
//!   [`Charge`] that gives it back on drop: every exit path, a panic's
//!   unwind and a dropped future included. A netstack holds one growable
//!   [`Charge`] (its lease) for all its sockets; dropping the stack gives
//!   back whatever it still held.
//! - **Floors.** A charge takes from its role's floor first, then from the
//!   shared pool. The split is per role, not per charge: a role's pool use
//!   is its bytes past its floor, so when bytes are given back, the
//!   role's pool bytes move back into its floor (no pool byte is held
//!   while the role's floor has room). The edge's floor keeps
//!   [`EDGE_RESERVE`] for charges made
//!   on one of its per-provider reserves (a session slot, a header-stage
//!   place or a header permit taken from the provider's own reserve), so a
//!   provider holding nothing is always admitted however the others and
//!   the other roles fill the rest (the edge budget's finding 1, kept
//!   across roles).
//! - **Fairness.** Under pressure (more than half the pool taken), an edge
//!   provider's bytes outside its reserves are bounded by [`POOL_SHARE`]
//!   (a third of the pool) plus the edge's free floor, so one provider
//!   can't drain the pool for the others, while a provider at Go's
//!   per-provider cap ([`PROVIDER_CAP_SESSIONS`]) always fits (checked when
//!   the crate builds). The link and the people netstack are one tenant
//!   each, bounded by their own budgets (the link's per-peer caps, the
//!   people role's per-person caps work unchanged inside it).
//! - **Fail closed.** A charge that can't be made (the pool spent, an
//!   overflow, a poisoned lock) is refused; nothing is ever admitted
//!   uncharged. A refusal is counted in `wg_governor_refused_total{role}`
//!   and the role refuses as it does at its own budget (deny-side class
//!   `process-memory-budget`, PORTING.md).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::edge::{
    HEADER_BUFFER, HEADER_RESERVE, HEADER_RESERVE_PROVIDERS, HEADER_STAGE_RESERVE,
    PROVIDER_RESERVE, RESERVE_PROVIDERS, SLOT_BYTES,
};
use crate::goport::prom::{Collector, ConstMetric, Desc, ValueType};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// Whether the poisoned ledger was logged (once per process).
static POISON_LOGGED: AtomicBool = AtomicBool::new(false);

/// The container's memory limit (user ruling: never raised).
pub const MEM_LIMIT: usize = 128 * MIB;
/// The process with every role up and no traffic (Task 18 (a), the
/// release binary in the pinned image under `--memory 128m`: 8.11 MiB of
/// `memory.current`, the binary's page cache included; Task M's re-run
/// 8.07 MiB), rounded up.
pub const BASELINE: usize = 8 * MIB + 128 * KIB;
/// Left for what the cost model doesn't see: the allocator's size-class
/// rounding of touched buffers, fragmentation, kernel socket queues.
pub const HEADROOM: usize = 12 * MIB;
/// `128 MiB − 8.125 MiB baseline − 12 MiB headroom = 107.875 MiB`.
pub const GOVERNOR_BUDGET: usize = MEM_LIMIT - BASELINE - HEADROOM;

/// The people netstack's floor (coordinator ruling: 16 MiB).
pub const PEOPLE_FLOOR: usize = 16 * MIB;
/// The edge's floor (coordinator ruling: 21.5 MiB), its per-provider
/// reserves ([`EDGE_RESERVE`]) inside it.
pub const EDGE_FLOOR: usize = 21 * MIB + 512 * KIB;
/// The link's floor: 8 MiB, 349 streams at [`LINK_STREAM_CHARGE`] (the
/// Hub's 256 control streams always fit), chosen so that the minimum total
/// fits: the floors are 45.5 MiB of the 107.875, and the edge alone at
/// every bound ([`EDGE_FULL`]) fits beside the other two floors.
pub const LINK_FLOOR: usize = 8 * MIB;
/// The shared pool: `107.875 − 8 − 16 − 21.5 = 62.375 MiB`.
pub const POOL: usize = GOVERNOR_BUDGET - LINK_FLOOR - PEOPLE_FLOOR - EDGE_FLOOR;
/// One edge provider's most of the pool under pressure (beside its
/// reserve and the edge's free floor): a third, so that a provider at
/// Go's per-provider cap fits while another role holds half the pool (fix
/// round 1, I1; [`PROVIDER_CAP_SESSIONS`]).
pub const POOL_SHARE: usize = POOL / 3;

/// Go's default per-provider session cap
/// ([`crate::edge::DEFAULT_MAX_PER_PROVIDER`]) as a count.
pub const PROVIDER_CAP_SESSIONS: usize = 1024;
#[allow(clippy::as_conversions, clippy::cast_possible_wrap)]
const _: () = assert!(PROVIDER_CAP_SESSIONS as i64 == crate::edge::DEFAULT_MAX_PER_PROVIDER);

/// A spliced link stream outside the netstack, measured (Task M, release,
/// `link::per_stream_overhead` alone under `--memory 128m`, after the
/// trims): 10 392 B with the test's client socket, less that socket's
/// 3 800 B (Task 18 (d)): 6 592 B (the client's tokio registration, a
/// few hundred bytes, stays in as margin).
pub const LINK_STREAM_COST: usize = 6_592;
/// A netstack TCP socket beyond its two buffers' nominal bytes: smoltcp's
/// socket (440 B) in the socket set's storage (grown by doubling), the
/// wakers' entry, the stream's handle. The buffers are charged at their
/// nominal size although an idle one isn't resident (a touched 16 KiB
/// pair measured 19.2 KB a socket against 33.8 KB charged).
pub const NETSTACK_SOCKET_COST: usize = 1_024;
/// The link's dial buffers (8 KiB each way).
pub const LINK_DIAL_BYTES: usize = 2 * crate::netstack::LINK_DIAL_BUFFER;
/// A link stream in all: its state, its netstack socket and buffers.
pub const LINK_STREAM_CHARGE: usize = LINK_STREAM_COST + NETSTACK_SOCKET_COST + LINK_DIAL_BYTES;
/// An idle admitted edge session, measured (Task M, release,
/// `edge_memory::per_connection_rss`, after the trims): 22 266 B with four
/// sockets and the fake Traefik's unread 4 096-byte header, less the
/// client's and the fake Traefik's sockets (2 × 3 800 B): 10 570 B — wg's
/// two kernel sockets, the task, the session and its caps' entries. The
/// slot's buffers aren't allocated while idle and are charged on top
/// ([`EDGE_SESSION_CHARGE`]).
pub const EDGE_SESSION_COST: usize = 10_624;
/// An edge session in all: its state and its slot's two 4 KiB buffers.
pub const EDGE_SESSION_CHARGE: usize = EDGE_SESSION_COST + SLOT_BYTES;
/// A connection at the header stage waiting for its permit, measured
/// (Task M, release, after the trims): 9 397 B less the client's socket:
/// 5 597 B — its kernel socket, task and entries.
pub const HEADER_STAGE_COST: usize = 5_632;
/// A header permit: the 4096-byte reader and the boxed `read_header`
/// frame (1 472 B in the release build, `frame_sizes_are_pinned`).
pub const HEADER_PERMIT_COST: usize = HEADER_BUFFER + 1_536;

/// What the edge's per-provider reserves can hold at once: 16 session
/// slots for each of 48 providers, 16 header-stage places and 8 header
/// permits for each of the 47 edge ports.
pub const EDGE_RESERVE: usize = PROVIDER_RESERVE * RESERVE_PROVIDERS * EDGE_SESSION_CHARGE
    + HEADER_STAGE_RESERVE * HEADER_RESERVE_PROVIDERS * HEADER_STAGE_COST
    + HEADER_RESERVE * HEADER_RESERVE_PROVIDERS * HEADER_PERMIT_COST;

/// The edge at every bound at once: its 2816 slots' sessions, 2048 at
/// the header stage, 1024 permits.
pub const EDGE_FULL: usize = crate::edge::EDGE_SPLICE_BUDGET / SLOT_BYTES * EDGE_SESSION_CHARGE
    + crate::edge::HEADER_STAGE_CAP * HEADER_STAGE_COST
    + crate::edge::HEADER_POOL * HEADER_PERMIT_COST;
/// The link at its 3072 dials, every one a stream.
pub const LINK_FULL: usize = crate::netstack::LINK_TUNNEL_SOCKETS * LINK_STREAM_CHARGE;
/// The people netstack at every bound: its 40 MiB of buffers, every
/// socket the budget allows (`POOL_SOCKET_BYTES` each, 1280 of 2 × 16 KiB
/// today) with `NETSTACK_SOCKET_COST`, and the adaptive RX's boost budget
/// (Task ARX: the large RXs' bytes past 16 KiB, charged apart, so the
/// 1280 sockets fit whatever their size). Derived from the socket size,
/// so smaller buffers (more sockets in the budget) raise the per-socket
/// charges counted here.
pub const PEOPLE_FULL: usize = crate::netstack::PEOPLE_BUFFER_BUDGET
    + crate::netstack::PEOPLE_BUFFER_BUDGET / crate::netstack::POOL_SOCKET_BYTES
        * NETSTACK_SOCKET_COST
    + crate::netstack::PEOPLE_RX_BOOST_BUDGET;
/// The large people RXs the boost budget holds at once (42).
pub const PEOPLE_BOOSTED: usize =
    crate::netstack::PEOPLE_RX_BOOST_BUDGET / crate::netstack::PEOPLE_RX_BOOST;
/// The people sockets the buffer budget allows.
const PEOPLE_SOCKETS: usize =
    crate::netstack::PEOPLE_BUFFER_BUDGET / crate::netstack::POOL_SOCKET_BYTES;
// Those sockets' buffers stay within the budget PEOPLE_FULL counts.
const _: () = assert!(
    PEOPLE_SOCKETS * crate::netstack::POOL_SOCKET_BYTES <= crate::netstack::PEOPLE_BUFFER_BUDGET
);

// The fit, checked when the crate builds: the floors within the budget,
// the edge's reserves within its floor, each role alone at its full
// ceiling within its floor and the pool (the others' floors kept).
const _: () = assert!(LINK_FLOOR + PEOPLE_FLOOR + EDGE_FLOOR <= GOVERNOR_BUDGET);
const _: () = assert!(EDGE_RESERVE <= EDGE_FLOOR);
const _: () = assert!(LINK_FULL <= LINK_FLOOR + POOL);
const _: () = assert!(PEOPLE_FULL <= PEOPLE_FLOOR + POOL);
const _: () = assert!(EDGE_FULL <= EDGE_FLOOR + POOL);
// A provider at Go's per-provider cap always fits under pressure: its
// sessions past its own reserve within its share of the pool.
const _: () = assert!(
    PROVIDER_CAP_SESSIONS * EDGE_SESSION_CHARGE
        <= POOL_SHARE + PROVIDER_RESERVE * EDGE_SESSION_CHARGE
);
// And beside another role holding half the pool, the pool has room for it.
const _: () = assert!(
    POOL / 2 + PROVIDER_CAP_SESSIONS * EDGE_SESSION_CHARGE <= POOL + EDGE_FLOOR - EDGE_RESERVE
);
// The adaptive people RX (Task ARX), its worst case: every people socket
// the budget allows (1280) with PEOPLE_BOOSTED (42) of them large is
// within PEOPLE_FULL, whose fit beside the other floors is asserted above
// (43.25 MiB of the people floor + pool's 78.375 MiB). Past the boost
// budget a socket is made at 16 KiB, so no mix of sizes passes it.
const _: () = assert!(
    PEOPLE_SOCKETS * (crate::netstack::POOL_SOCKET_BYTES + NETSTACK_SOCKET_COST)
        + PEOPLE_BOOSTED * crate::netstack::PEOPLE_RX_BOOST
        <= PEOPLE_FULL
);
// Clear margin for the people role alone: at least 16 MiB under its floor
// + the pool.
const _: () = assert!(PEOPLE_FULL + 16 * MIB <= PEOPLE_FLOOR + POOL);
// And the people role at every bound, boost included, still leaves the
// pool room for one edge provider at Go's per-provider cap (the boost
// budget is 2 MiB of at most 20.4 for this).
const _: () = assert!(
    PEOPLE_FULL - PEOPLE_FLOOR + PROVIDER_CAP_SESSIONS * EDGE_SESSION_CHARGE
        <= POOL + EDGE_FLOOR - EDGE_RESERVE
);
// The people role alone at every bound stays within half the pool (fix
// round 1, I2): it never is the pressure itself, so with the other roles
// idle a freed large RX is large again.
const _: () = assert!(PEOPLE_FULL - PEOPLE_FLOOR <= POOL / 2);
// The accepted capacity displacement (coordinator ruling (a), 2026-12-25):
// under simultaneous saturation at most the boost budget stays alive in
// large RXs, at most 2 MiB (≤ 87 link streams or ≤ 62 people sockets).
// The pin's `people_rx_boost_budget` holds the value too
// (`the_pin_holds_the_governor_constants`).
const _: () = assert!(
    crate::netstack::PEOPLE_RX_BOOST_BUDGET <= 2 * MIB,
    "PEOPLE_RX_BOOST_BUDGET above 2 MiB changes the accepted capacity displacement \
     (ruling (a), 2026-12-25): it needs a new ruling"
);

/// A role the governor charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Link,
    People,
    Edge,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Link, Role::People, Role::Edge];

    /// The `role` label (a fixed set).
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Link => "link",
            Role::People => "people",
            Role::Edge => "edge",
        }
    }

    fn index(self) -> usize {
        match self {
            Role::Link => 0,
            Role::People => 1,
            Role::Edge => 2,
        }
    }
}

/// The governor's sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Each role's floor, by [`Role::index`] (link, people, edge).
    pub floors: [usize; 3],
    /// The part of each floor kept for reserved charges.
    pub reserves: [usize; 3],
    pub pool: usize,
    pub share: usize,
}

impl Default for Config {
    /// The production sizes.
    fn default() -> Config {
        Config {
            floors: [LINK_FLOOR, PEOPLE_FLOOR, EDGE_FLOOR],
            reserves: [0, 0, EDGE_RESERVE],
            pool: POOL,
            share: POOL_SHARE,
        }
    }
}

/// Where a charge's bytes came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Parts {
    /// The role's floor, its reserved part.
    reserve: usize,
    /// The rest: the role's free floor first, then the shared pool. Which
    /// of the two is the role's total, not the charge's (fix round 1,
    /// minor 3): a role's pool use is `max(0, rest − free floor)`, so a
    /// charge given back from the floor moves the role's pool bytes back
    /// into its floor.
    rest: usize,
}

impl Parts {
    fn total(&self) -> usize {
        self.reserve.saturating_add(self.rest)
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct RoleLedger {
    reserve_used: usize,
    rest_used: usize,
}

#[derive(Debug)]
struct Ledger {
    cfg: Config,
    roles: [RoleLedger; 3],
    /// Each edge provider's bytes outside its reserves (no zero entries).
    tenants: BTreeMap<Arc<str>, usize>,
}

impl Ledger {
    fn role(&mut self, r: Role) -> Option<&mut RoleLedger> {
        self.roles.get_mut(r.index())
    }

    /// Role `i`'s floor without its reserve, and its reserve.
    fn floor_parts(&self, i: usize) -> Option<(usize, usize)> {
        let floor = *self.cfg.floors.get(i)?;
        let reserve = (*self.cfg.reserves.get(i)?).min(floor);
        Some((floor.saturating_sub(reserve), reserve))
    }

    /// The pool bytes `rest` bytes of role `i` take.
    fn over(&self, i: usize, rest: usize) -> usize {
        let free = self.floor_parts(i).map_or(0, |(f, _)| f);
        rest.saturating_sub(free)
    }

    /// The pool's bytes taken now: every role's bytes past its free floor.
    fn pool_used(&self) -> usize {
        self.roles
            .iter()
            .enumerate()
            .map(|(i, rl)| self.over(i, rl.rest_used))
            .fold(0usize, usize::saturating_add)
    }

    /// The parts `n` more bytes of `r` (for `tenant`) would take, or None.
    fn plan(&self, r: Role, tenant: Option<&Arc<str>>, n: usize, reserved: bool) -> Option<Parts> {
        let i = r.index();
        let rl = self.roles.get(i)?;
        let (free, reserve) = self.floor_parts(i)?;
        let mut p = Parts::default();
        if reserved {
            p.reserve = reserve.saturating_sub(rl.reserve_used).min(n);
        }
        p.rest = n.checked_sub(p.reserve)?;
        if p.rest == 0 {
            return Some(p);
        }
        let rest_after = rl.rest_used.checked_add(p.rest)?;
        let grows = self
            .over(i, rest_after)
            .checked_sub(self.over(i, rl.rest_used))?;
        if grows > 0 {
            let after = self.pool_used().checked_add(grows)?;
            if after > self.cfg.pool {
                return None;
            }
            // Under pressure a provider holds at most its share of the
            // pool, plus the role's free floor (which it may hold alone).
            if let Some(t) = tenant {
                let had = self.tenants.get(t).copied().unwrap_or(0);
                let pressure = after > self.cfg.pool / 2;
                if pressure && had.checked_add(p.rest)? > self.cfg.share.saturating_add(free) {
                    return None;
                }
            }
        }
        Some(p)
    }

    fn apply(&mut self, r: Role, tenant: Option<&Arc<str>>, p: Parts) -> Option<()> {
        let rl = self.role(r)?;
        let reserve_used = rl.reserve_used.checked_add(p.reserve)?;
        let rest_used = rl.rest_used.checked_add(p.rest)?;
        let rl = self.role(r)?;
        rl.reserve_used = reserve_used;
        rl.rest_used = rest_used;
        if let (Some(t), true) = (tenant, p.rest > 0) {
            let e = self.tenants.entry(t.clone()).or_insert(0);
            *e = e.saturating_add(p.rest);
        }
        Some(())
    }

    fn release(&mut self, r: Role, tenant: Option<&Arc<str>>, p: Parts) {
        if let Some(rl) = self.role(r) {
            rl.reserve_used = rl.reserve_used.saturating_sub(p.reserve);
            rl.rest_used = rl.rest_used.saturating_sub(p.rest);
        }
        if let (Some(t), true) = (tenant, p.rest > 0) {
            if let Some(e) = self.tenants.get_mut(t) {
                *e = e.saturating_sub(p.rest);
                if *e == 0 {
                    self.tenants.remove(t);
                }
            }
        }
    }
}

/// The process-wide memory governor (see the module docs).
#[derive(Debug)]
pub struct Governor {
    ledger: Mutex<Ledger>,
    refused: [AtomicU64; 3],
}

impl Governor {
    /// The production governor.
    pub fn new() -> Arc<Governor> {
        Governor::with_config(Config::default())
    }

    /// A governor of other sizes (tests).
    pub fn with_config(cfg: Config) -> Arc<Governor> {
        Arc::new(Governor {
            ledger: Mutex::new(Ledger {
                cfg,
                roles: [RoleLedger::default(); 3],
                tenants: BTreeMap::new(),
            }),
            refused: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
        })
    }

    fn refuse(&self, r: Role) {
        if let Some(c) = self.refused.get(r.index()) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Takes the ledger; None (refuse) once a panic poisoned it.
    fn lock(&self) -> Option<std::sync::MutexGuard<'_, Ledger>> {
        let l = self.ledger.lock().ok();
        if l.is_none() && !POISON_LOGGED.swap(true, Ordering::Relaxed) {
            // Once per process: every charge is refused from now on.
            gocompat::log::printf(
                "wg: ERROR: memory governor poisoned by a panic: refusing every charge",
            );
        }
        l
    }

    /// `bytes` charged to `r` (`tenant`: the edge provider; `reserved`:
    /// the edge admitted it from the provider's own reserve), or None:
    /// refused (counted).
    pub fn charge(
        self: &Arc<Self>,
        r: Role,
        tenant: Option<&Arc<str>>,
        bytes: usize,
        reserved: bool,
    ) -> Option<Charge> {
        let parts = self.take(r, tenant, bytes, reserved);
        let Some(parts) = parts else {
            self.refuse(r);
            return None;
        };
        Some(Charge {
            gov: self.clone(),
            role: r,
            tenant: tenant.cloned(),
            parts,
        })
    }

    fn take(&self, r: Role, tenant: Option<&Arc<str>>, n: usize, reserved: bool) -> Option<Parts> {
        let mut l = self.lock()?;
        let p = l.plan(r, tenant, n, reserved)?;
        l.apply(r, tenant, p)?;
        Some(p)
    }

    /// Whether `n` more bytes of `r` would be admitted now (outside the
    /// reserves), changing nothing and counting nothing (the netstack's
    /// listen-pool refill asks before it builds a socket).
    pub fn would_fit(&self, r: Role, tenant: Option<&Arc<str>>, n: usize) -> bool {
        self.lock()
            .is_some_and(|l| l.plan(r, tenant, n, false).is_some())
    }

    /// [`Governor::would_fit`], and the pool at most half taken with it
    /// (no pressure, the fairness rule's threshold): the adaptive people
    /// RX's headroom (Task ARX). Changes and counts nothing.
    pub fn would_fit_at_ease(&self, r: Role, n: usize) -> bool {
        self.lock().is_some_and(|l| {
            let i = r.index();
            let (Some(p), Some(rl)) = (l.plan(r, None, n, false), l.roles.get(i)) else {
                return false;
            };
            rl.rest_used
                .checked_add(p.rest)
                .and_then(|after| l.over(i, after).checked_sub(l.over(i, rl.rest_used)))
                .and_then(|grows| l.pool_used().checked_add(grows))
                .is_some_and(|used| used <= l.cfg.pool / 2)
        })
    }

    /// An empty charge of `r` that grows and shrinks (a netstack's lease).
    pub fn lease(self: &Arc<Self>, r: Role) -> Charge {
        Charge {
            gov: self.clone(),
            role: r,
            tenant: None,
            parts: Parts::default(),
        }
    }

    /// The bytes charged to `r` now.
    pub fn used(&self, r: Role) -> usize {
        self.lock()
            .and_then(|l| {
                l.roles
                    .get(r.index())
                    .map(|x| x.reserve_used.saturating_add(x.rest_used))
            })
            .unwrap_or(0)
    }

    /// The pool's bytes taken now.
    pub fn shared_used(&self) -> usize {
        self.lock().map(|l| l.pool_used()).unwrap_or(0)
    }

    /// The bytes `provider` holds outside its reserves now (its free-floor
    /// and pool bytes).
    pub fn tenant_used(&self, provider: &str) -> usize {
        self.lock()
            .and_then(|l| l.tenants.get(provider).copied())
            .unwrap_or(0)
    }

    /// The tenants holding non-reserve bytes now (free-floor and pool
    /// bytes; 0 once every charge is back).
    pub fn tenant_entries(&self) -> usize {
        self.lock().map(|l| l.tenants.len()).unwrap_or(0)
    }

    /// The refusals of `r` so far.
    pub fn refused(&self, r: Role) -> u64 {
        self.refused
            .get(r.index())
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Poisons the ledger's lock (test-only: the fail-closed check).
    #[cfg(feature = "test-hooks")]
    pub fn poison(self: &Arc<Self>) {
        let g = self.clone();
        let _ = std::thread::spawn(move || {
            let _l = g.ledger.lock();
            #[allow(clippy::panic)]
            {
                panic!("governor test poison");
            }
        })
        .join();
    }

    /// `/metrics`: `wg_governor_bytes{role}`, `wg_governor_shared_bytes`,
    /// `wg_governor_refused_total{role}`.
    pub fn collector(self: &Arc<Self>) -> Arc<dyn Collector> {
        Arc::new(GovernorCollector {
            gov: self.clone(),
            bytes: Desc::new(
                "wg_governor_bytes",
                "Bytes the memory governor has charged, by role.",
                &["role"],
            ),
            shared: Desc::new(
                "wg_governor_shared_bytes",
                "Bytes of the memory governor's shared pool in use.",
                &[],
            ),
            refused: Desc::new(
                "wg_governor_refused_total",
                "Admissions the memory governor refused, by role.",
                &["role"],
            ),
        })
    }
}

/// Bytes charged to a role; given back on drop.
#[derive(Debug)]
pub struct Charge {
    gov: Arc<Governor>,
    role: Role,
    tenant: Option<Arc<str>>,
    parts: Parts,
}

impl Charge {
    /// The bytes it holds.
    pub fn bytes(&self) -> usize {
        self.parts.total()
    }

    /// `n` more bytes (never from a reserve); false: refused (counted),
    /// nothing changed.
    pub fn grow(&mut self, n: usize) -> bool {
        self.grow_as(n, true)
    }

    /// [`Charge::grow`], a refusal counted only when `counted` (the
    /// netstack's own upkeep refills aren't admissions: fix round 1,
    /// minor 2).
    pub fn grow_as(&mut self, n: usize, counted: bool) -> bool {
        let Some(p) = self.gov.take(self.role, self.tenant.as_ref(), n, false) else {
            if counted {
                self.gov.refuse(self.role);
            }
            return false;
        };
        self.parts.reserve = self.parts.reserve.saturating_add(p.reserve);
        self.parts.rest = self.parts.rest.saturating_add(p.rest);
        true
    }

    /// Whether [`Charge::grow`] of `n` would succeed now; changes and
    /// counts nothing.
    pub fn would_fit(&self, n: usize) -> bool {
        self.gov.would_fit(self.role, self.tenant.as_ref(), n)
    }

    /// [`Governor::would_fit_at_ease`] for this charge's role (a lease:
    /// no tenant).
    pub fn would_fit_at_ease(&self, n: usize) -> bool {
        self.tenant.is_none() && self.gov.would_fit_at_ease(self.role, n)
    }

    /// Gives `n` of its bytes back (outside the reserve first).
    pub fn shrink(&mut self, n: usize) {
        let left = n.min(self.parts.total());
        let rest = self.parts.rest.min(left);
        let left = left.saturating_sub(rest);
        let back = Parts {
            reserve: self.parts.reserve.min(left),
            rest,
        };
        self.parts.rest = self.parts.rest.saturating_sub(back.rest);
        self.parts.reserve = self.parts.reserve.saturating_sub(back.reserve);
        if let Some(mut l) = self.gov.lock() {
            l.release(self.role, self.tenant.as_ref(), back);
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        // A poisoned ledger refuses everything from then on: nothing to
        // give back to.
        if let Some(mut l) = self.gov.lock() {
            l.release(self.role, self.tenant.as_ref(), self.parts);
        }
    }
}

struct GovernorCollector {
    gov: Arc<Governor>,
    bytes: Arc<Desc>,
    shared: Arc<Desc>,
    refused: Arc<Desc>,
}

fn to_f64(n: u64) -> f64 {
    crate::goport::prom::expose::u64_to_f64(n)
}

fn push(out: &mut Vec<ConstMetric>, d: &Arc<Desc>, t: ValueType, v: f64, labels: &[&str]) {
    if let Ok(m) = ConstMetric::new(d, t, v, labels) {
        out.push(m);
    }
}

impl Collector for GovernorCollector {
    fn describe(&self) -> Vec<Arc<Desc>> {
        vec![
            self.bytes.clone(),
            self.shared.clone(),
            self.refused.clone(),
        ]
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        for r in Role::ALL {
            let b = u64::try_from(self.gov.used(r)).unwrap_or(u64::MAX);
            push(out, &self.bytes, ValueType::Gauge, to_f64(b), &[r.as_str()]);
            let n = self.gov.refused(r);
            push(
                out,
                &self.refused,
                ValueType::Counter,
                to_f64(n),
                &[r.as_str()],
            );
        }
        let s = u64::try_from(self.gov.shared_used()).unwrap_or(u64::MAX);
        push(out, &self.shared, ValueType::Gauge, to_f64(s), &[]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn small() -> Arc<Governor> {
        // Floors link 100, people 100, edge 200 (150 of it reserved), a
        // pool of 400 with a share of 100.
        Governor::with_config(Config {
            floors: [100, 100, 200],
            reserves: [0, 0, 150],
            pool: 400,
            share: 100,
        })
    }

    fn p(s: &str) -> Arc<str> {
        Arc::from(s)
    }

    #[test]
    fn the_production_numbers() {
        assert_eq!(GOVERNOR_BUDGET, 128 * MIB - 8 * MIB - 128 * KIB - 12 * MIB);
        assert_eq!(
            POOL,
            GOVERNOR_BUDGET - 8 * MIB - 16 * MIB - 21 * MIB - 512 * KIB
        );
        // Each role alone at its full ceiling (the ruling).
        let g = Governor::new();
        let mut held = Vec::new();
        for _ in 0..crate::netstack::LINK_TUNNEL_SOCKETS {
            held.push(
                g.charge(Role::Link, None, LINK_STREAM_CHARGE, false)
                    .expect("link alone"),
            );
        }
        drop(held);
        let mut lease = g.lease(Role::People);
        assert!(lease.grow(PEOPLE_FULL), "people alone");
        drop(lease);
        assert!(
            g.charge(Role::Edge, Some(&p("v")), EDGE_FULL, false)
                .is_none(),
            "one provider is bounded"
        );
        assert_eq!(g.used(Role::Edge), 0);
        assert_eq!(g.refused(Role::Edge), 1);
    }

    #[test]
    fn floors_are_kept_whatever_the_others_take() {
        let g = small();
        // People takes its floor and the whole pool.
        let mut lease = g.lease(Role::People);
        assert!(lease.grow(500));
        assert!(!lease.grow(1), "the pool is spent");
        // The link's floor and the edge's are still there.
        let l = g
            .charge(Role::Link, None, 100, false)
            .expect("the link's floor");
        assert!(g.charge(Role::Link, None, 1, false).is_none());
        let e = g
            .charge(Role::Edge, Some(&p("a")), 50, false)
            .expect("the edge's free part");
        assert!(
            g.charge(Role::Edge, Some(&p("a")), 1, false).is_none(),
            "the reserve is for reserved charges"
        );
        let r = g
            .charge(Role::Edge, Some(&p("b")), 150, true)
            .expect("the edge's reserve");
        drop((l, e, r));
        drop(lease);
        assert_eq!(g.shared_used(), 0);
    }

    #[test]
    fn a_provider_is_bounded_in_the_pool_under_pressure() {
        let g = small();
        let a = p("a");
        // The edge's free 50, then the pool: below half (200) anyone may
        // take; past it, no provider past its share (100).
        let mut held = vec![g.charge(Role::Edge, Some(&a), 50, false).unwrap()];
        held.push(
            g.charge(Role::Edge, Some(&a), 100, false)
                .expect("within the share"),
        );
        assert!(
            g.charge(Role::Edge, Some(&a), 150, false).is_none(),
            "250 of 400 is pressure, and 250 is past a's share"
        );
        held.push(
            g.charge(Role::Edge, Some(&a), 100, false)
                .expect("200: no pressure yet"),
        );
        drop(held);
        let g = small();
        let mut lease = g.lease(Role::People);
        assert!(lease.grow(100 + 150), "people's floor + 150 of the pool");
        let x = g
            .charge(Role::Edge, Some(&a), 50 + 60, false)
            .expect("free 50 + 60 of the pool");
        assert!(
            g.charge(Role::Edge, Some(&a), 41, false).is_none(),
            "a past its share under pressure"
        );
        assert!(
            g.charge(Role::Edge, Some(&p("b")), 41, false).is_some(),
            "b has its own share"
        );
        assert_eq!(g.tenant_used("a"), 110);
        drop(x);
        assert_eq!(g.tenant_used("a"), 0);
    }

    // Fix round 1, I1: a lone provider at Go's per-provider cap (its 16
    // reserved sessions, then the rest) is admitted while the link holds
    // its floor and half the pool: only simultaneous saturation refuses.
    #[test]
    fn a_provider_at_gos_cap_fits_beside_half_the_pool() {
        let g = Governor::new();
        let mut link = g.lease(Role::Link);
        assert!(link.grow(LINK_FLOOR + POOL / 2));
        let v = p("v");
        let mut held = Vec::new();
        for i in 0..PROVIDER_CAP_SESSIONS {
            let reserved = i < crate::edge::PROVIDER_RESERVE;
            held.push(
                g.charge(Role::Edge, Some(&v), EDGE_SESSION_CHARGE, reserved)
                    .unwrap_or_else(|| panic!("session {i} refused")),
            );
        }
        assert_eq!(g.refused(Role::Edge), 0);
        assert!(g.shared_used() > POOL / 2, "under pressure");
        drop(held);
        drop(link);
        assert_eq!(g.shared_used(), 0);
    }

    // Fix round 1, minor 3: bytes given back from a role's floor move its
    // pool bytes back into the floor.
    #[test]
    fn a_freed_floor_takes_the_roles_pool_bytes_back() {
        let g = small();
        let floor = g.charge(Role::Link, None, 100, false).unwrap();
        let over = g.charge(Role::Link, None, 50, false).unwrap();
        assert_eq!(g.shared_used(), 50);
        drop(floor);
        assert_eq!(g.shared_used(), 0, "the 50 now sit in the link's floor");
        assert_eq!(g.used(Role::Link), 50);
        drop(over);
        assert_eq!(g.used(Role::Link), 0);
    }

    // Task ARX: "headroom" for the adaptive people RX is a charge that
    // fits and leaves the pool at most half taken (no pressure).
    #[test]
    fn would_fit_at_ease_is_within_half_the_pool() {
        let g = small();
        let mut lease = g.lease(Role::People);
        assert!(
            lease.would_fit_at_ease(100 + 200),
            "the floor + half the pool"
        );
        assert!(!lease.would_fit_at_ease(100 + 201));
        assert!(lease.grow(100 + 150));
        assert!(lease.would_fit_at_ease(50));
        assert!(!lease.would_fit_at_ease(51), "past half the pool");
        assert!(lease.would_fit(51), "while it still fits");
        let link = g.charge(Role::Link, None, 100, false).unwrap();
        assert!(
            lease.would_fit_at_ease(50),
            "another role's floor isn't pool"
        );
        let more = g.charge(Role::Link, None, 1, false).unwrap();
        assert!(!lease.would_fit_at_ease(50), "nor are its pool bytes ours");
        assert_eq!(g.used(Role::People), 250);
        assert_eq!(g.refused(Role::People), 0);
        drop((link, more, lease));
    }

    #[test]
    fn would_fit_changes_and_counts_nothing() {
        let g = small();
        let lease = g.lease(Role::People);
        assert!(lease.would_fit(500));
        assert!(!lease.would_fit(501));
        assert_eq!(g.used(Role::People), 0);
        assert_eq!(g.refused(Role::People), 0);
    }

    #[test]
    fn charges_and_refunds_balance() {
        let g = small();
        let a = p("a");
        {
            let _c1 = g.charge(Role::Edge, Some(&a), 120, true).unwrap();
            let _c2 = g.charge(Role::Edge, Some(&a), 120, false).unwrap();
            let mut lease = g.lease(Role::Link);
            assert!(lease.grow(150));
            lease.shrink(30);
            assert_eq!(g.used(Role::Link), 120);
            assert_eq!(g.used(Role::Edge), 240);
        }
        for r in Role::ALL {
            assert_eq!(g.used(r), 0, "{}", r.as_str());
        }
        assert_eq!(g.shared_used(), 0);
        assert_eq!(g.tenant_entries(), 0);
        // A charge dropped while a task unwinds is given back too.
        let g2 = g.clone();
        let _ = std::thread::spawn(move || {
            let _c = g2.charge(Role::Link, None, 300, false).unwrap();
            panic!("unwind");
        })
        .join();
        assert_eq!(g.used(Role::Link), 0);
    }

    #[test]
    fn an_overflow_refuses() {
        let g = small();
        let _c = g.charge(Role::Link, None, 50, false).unwrap();
        assert!(g.charge(Role::Link, None, usize::MAX, false).is_none());
        let mut lease = g.lease(Role::Link);
        assert!(!lease.grow(usize::MAX));
        assert_eq!(g.used(Role::Link), 50);
        assert_eq!(g.refused(Role::Link), 2);
    }

    #[test]
    fn a_poisoned_ledger_refuses() {
        let g = small();
        let g2 = g.clone();
        let _ = std::thread::spawn(move || {
            let _l = g2.ledger.lock();
            panic!("poison");
        })
        .join();
        assert!(g.charge(Role::Link, None, 1, false).is_none());
        assert!(!g.lease(Role::People).grow(1));
        assert_eq!(g.refused(Role::Link), 1);
        assert_eq!(g.refused(Role::People), 1);
    }
}
