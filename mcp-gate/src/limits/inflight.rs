//! inflight.go: the memory caps in front of every body read (final review
//! I3). `PerPersonInFlight` (6) POSTs per person at once across every
//! resource (over it: 429), and a gate-wide budget: each POST holds a
//! charge of its body (Content-Length, else the maximum until the body is
//! read), at least 64 KiB, until it ends: Go's `BodyFactor` (3×) of its
//! person's share and [`POOL_BODY_FACTOR`] (8×) of the pool; no room
//! within `BudgetWait` (2 s) = 503.
//!
//! Task 17's I3 ruling (option c): the budget is ONE gate-wide [`Pool`] of
//! [`POOL_BYTES`] (896 MiB) that the downstream bodies (8× each since
//! Task 22 round 5, here) and
//! the decoded upstream results ([`RESULT_FACTOR`] = 28× each, the bridge's
//! [`PoolLease`]s) share; Go's separate 512 MiB body budget is gone. A
//! result lease never waits ([`PoolLease::grow`] takes the bytes at once or
//! refuses), so a call holding a body charge can't deadlock on its result;
//! a body still waits up to `BudgetWait` and is refused 503 no later.
//! Task 22 round 5 (deny-side): a body reserves [`POOL_BODY_FACTOR`] (8×)
//! of the pool and still [`BODY_FACTOR`] (3×) of its person's share; a
//! result 28× of both.
//! A response no call's answer waits on (the standalone stream) waits for
//! room up to `BudgetWait` instead ([`PoolLease::grow_within`], fix round
//! 2: never without a deadline, always within a person's share).
//!
//! Fix round 1 (main's addition B1, deny-side): one person's bodies and
//! results together hold at most [`PER_PERSON_CAP`] (one maximal body
//! charge + one maximal result charge, 472 MiB), so condition 1 holds for
//! one person on an idle gate and no person can take the whole pool. Past
//! it a body is Go's 429 ([`InFlightRefusal::PersonBusy`], at once) and a
//! result is refused like a full pool.
//!
//! The budget is x/sync v0.25.0's `semaphore.Weighted` as a tokio
//! semaphore: both are FIFO (a large waiter at the head holds back smaller
//! later ones), so admissions come in Go's order. tokio lets the head
//! waiter take the free permits while it waits for the rest; x/sync grants
//! each waiter all or nothing. The outcomes are the same. A [`Charge`] is Go's
//! `Ticket`: [`Charge::shrink`] gives back what the body didn't need, and
//! dropping it is `Done` (exactly once, on every path).

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Semaphore;

/// `PerPersonInFlight`.
pub const PER_PERSON_IN_FLIGHT: i64 = 6;
/// `BodyFactor`: what a body takes of its person's share
/// ([`PER_PERSON_CAP`]), as in Go.
pub const BODY_FACTOR: i64 = 3;
/// What a body takes of the gate-wide pool per byte (Task 22 round 5,
/// deny-side): one 8 MiB tools/call holds 7.00× its body at its peak in a
/// release build (seven copies live), so the pool reserves 8× and admits
/// 14 maximal bodies (896 / 64 MiB) within the 1g limit. The person's
/// share still takes [`BODY_FACTOR`]: the per-person rule is unchanged.
pub const POOL_BODY_FACTOR: i64 = 8;
/// The shared pool (I3): 896 MiB of weighted bytes. One maximal body
/// (8 MiB × 8 = 64 MiB of the pool) and one maximal result charge (16 MiB
/// × 28 = 448 MiB) fit together; 14 maximal bodies fill it.
pub const POOL_BYTES: i64 = 896 << 20;
/// What a decoded upstream result holds per raw byte (Task 16's probe b:
/// 28.2× on a 4 MB page of numbers).
pub const RESULT_FACTOR: i64 = 28;
/// One maximal body's charge: the request cap × [`BODY_FACTOR`] (24 MiB).
pub const MAX_BODY_CHARGE: i64 = crate::config::FIXED_MAX_REQUEST_BYTES * BODY_FACTOR;
/// One maximal result's charge: the result cap × [`RESULT_FACTOR`]
/// (448 MiB).
pub const MAX_RESULT_CHARGE: i64 = crate::config::FIXED_MAX_RESULT_BYTES * RESULT_FACTOR;
/// I3 (main's ruling, deny-side): one person's share of the pool, bodies
/// and results together: one maximal body and one maximal result (472
/// MiB of the 896), so condition 1 still holds for a person alone. Past
/// it a body is Go's 429 (`PersonBusy`), a result `deny:result_budget`.
pub const PER_PERSON_CAP: i64 = MAX_BODY_CHARGE + MAX_RESULT_CHARGE;
/// `BudgetWait`.
pub const BUDGET_WAIT: Duration = Duration::from_secs(2);
/// `minCharge`: what an empty or tiny body holds.
const MIN_CHARGE: i64 = 64 << 10;

/// `ErrPersonBusy` / `ErrGateBusy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InFlightRefusal {
    /// "too many requests in flight": 429 `rate_limited`.
    PersonBusy,
    /// "gate busy": 503 `deny:busy`.
    GateBusy,
}

impl std::fmt::Display for InFlightRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            InFlightRefusal::PersonBusy => "too many requests in flight",
            InFlightRefusal::GateBusy => "gate busy",
        })
    }
}

/// Go's `limits.Charge(n)`: what a body of n bytes holds of its person's
/// share (n × 3, Go's wrapping int64 product, at least 64 KiB); the pool
/// takes [`pool_charge`] of it.
pub fn charge(n: i64) -> i64 {
    n.wrapping_mul(BODY_FACTOR).max(MIN_CHARGE)
}

/// What a body charged `share` (a [`charge`]) reserves in the pool:
/// [`POOL_BODY_FACTOR`] per byte where the share takes [`BODY_FACTOR`]
/// (`charge(n)` × 8 / 3 = 8n; the 64 KiB minimum scales the same way, so
/// the pool never takes less than the share).
pub fn pool_charge(share: i64) -> i64 {
    share
        .saturating_mul(POOL_BODY_FACTOR)
        .saturating_div(BODY_FACTOR)
        .max(share)
}

/// main.go's charge of a POST: `Charge(max)`, or `Charge(ContentLength)`
/// when the request declares one in `0..=max` (`content_length` -1 =
/// unknown, Go's `r.ContentLength`).
pub fn request_charge(content_length: i64, max: i64) -> i64 {
    if (0..=max).contains(&content_length) {
        charge(content_length)
    } else {
        charge(max)
    }
}

/// Each person's weighted bytes held in the pool, bodies and results
/// together ([`PER_PERSON_CAP`]). Cloning shares it.
#[derive(Clone)]
struct Shares {
    held: Arc<Mutex<BTreeMap<Arc<str>, i64>>>,
    cap: i64,
}

impl Shares {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Arc<str>, i64>> {
        match self.held.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Takes `n` of `person`'s share, or nothing when that would pass the
    /// cap.
    fn take(&self, person: &Arc<str>, n: i64) -> bool {
        let mut m = self.lock();
        let cur = m.get(person).copied().unwrap_or(0);
        match cur.checked_add(n) {
            Some(t) if t <= self.cap => {
                m.insert(Arc::clone(person), t);
                true
            }
            _ => false,
        }
    }

    fn give(&self, person: &Arc<str>, n: i64) {
        if n <= 0 {
            return;
        }
        let mut m = self.lock();
        let left = m.get(person).copied().unwrap_or(0).saturating_sub(n);
        if left <= 0 {
            m.remove(person);
        } else {
            m.insert(Arc::clone(person), left);
        }
    }

    fn of(&self, person: &str) -> i64 {
        self.lock().get(person).copied().unwrap_or(0)
    }
}

struct Inner {
    per_person: i64,
    budget: Arc<Semaphore>,
    max: i64,
    wait: Duration,
    people: Mutex<BTreeMap<String, i64>>,
    shares: Shares,
}

impl Inner {
    fn people(&self) -> MutexGuard<'_, BTreeMap<String, i64>> {
        match self.people.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `leave`.
    fn leave(&self, user: &str) {
        let mut p = self.people();
        let n = p.get(user).copied().unwrap_or(0).saturating_sub(1);
        if n <= 0 {
            p.remove(user);
        } else {
            p.insert(user.to_string(), n);
        }
    }

    fn release(&self, n: i64) {
        if let Ok(n) = usize::try_from(n) {
            if n > 0 {
                self.budget.add_permits(n);
            }
        }
    }
}

/// Go's `limits.InFlight`. Safe for concurrent use.
#[derive(Clone)]
pub struct InFlight {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for InFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InFlight")
    }
}

impl Default for InFlight {
    fn default() -> Self {
        InFlight::new()
    }
}

impl InFlight {
    /// `NewInFlight`: the caps above, on a new shared [`Pool`] of
    /// [`POOL_BYTES`] (hand [`InFlight::pool`] to the bridge).
    pub fn new() -> InFlight {
        InFlight::with(PER_PERSON_IN_FLIGHT, POOL_BYTES, BUDGET_WAIT)
    }

    /// `NewInFlightWith` (tests): a pool of `budget` bytes of its own.
    pub fn with(per_person: i64, budget: i64, wait: Duration) -> InFlight {
        InFlight::with_pool(per_person, Pool::new(budget), wait)
    }

    /// The caps on an existing pool.
    pub fn with_pool(per_person: i64, pool: Pool, wait: Duration) -> InFlight {
        InFlight {
            inner: Arc::new(Inner {
                per_person,
                budget: pool.sem.clone(),
                max: pool.max,
                wait,
                people: Mutex::new(BTreeMap::new()),
                shares: pool.shares,
            }),
        }
    }

    /// The pool the bodies charge (the bridge's results charge it too).
    pub fn pool(&self) -> Pool {
        Pool {
            sem: self.inner.budget.clone(),
            max: self.inner.max,
            shares: self.inner.shares.clone(),
        }
    }

    /// `Admit(ctx, user, charge)`: the person's slot, then `charge` bytes
    /// of the budget (clamped to the budget) within the wait. `gone` is the
    /// request context's `Done()` (the client went away): like Go's
    /// cancelled context, it ends the wait as `GateBusy`.
    pub async fn admit<F: Future<Output = ()>>(
        &self,
        user: &str,
        charge: i64,
        gone: F,
    ) -> Result<Charge, InFlightRefusal> {
        let f = &self.inner;
        {
            let mut p = f.people();
            let n = p.get(user).copied().unwrap_or(0);
            if n >= f.per_person {
                return Err(InFlightRefusal::PersonBusy);
            }
            p.insert(user.to_string(), n.saturating_add(1));
        }
        // From here the person's count is held: Go always reaches
        // `f.leave(user)` (refusal or Done). A dropped admit future (an
        // aborted task, a caller's select or timeout) must too, or six of
        // them would make the person 429 for good.
        let slot = Slot {
            f: Arc::clone(f),
            user: Some(user.to_string()),
        };
        // Go's context.WithTimeout(ctx, f.wait).
        // (An unrepresentable deadline refuses at once: the deny side.)
        let now = tokio::time::Instant::now();
        let deadline = now.checked_add(f.wait).unwrap_or(now);
        // The pool's reservation (8×) comes from the share's (3×) before
        // either is clamped to the pool's size.
        let pool_n = u32::try_from(pool_charge(charge).min(f.max).max(0)).unwrap_or(u32::MAX);
        let charge = charge.min(f.max);
        let n = u32::try_from(charge.max(0)).unwrap_or(u32::MAX);
        // I3's per-person cap (deny-side): no share left = Go's 429 at
        // once. The share is held from here, given back on every path.
        let person: Arc<str> = Arc::from(user);
        if !f.shares.take(&person, i64::from(n)) {
            drop(slot);
            return Err(InFlightRefusal::PersonBusy);
        }
        let share = ShareHold {
            shares: f.shares.clone(),
            person: Some(Arc::clone(&person)),
            n: i64::from(n),
        };
        // x/sync's Acquire checks `done` first and, when the semaphore was
        // granted after the context ended ("Pretend we didn't"), gives the
        // tokens back and refuses. So the client going away and the
        // deadline are polled before the budget, every time: a grant that
        // lands at or after the deadline is refused (the dropped acquire
        // future hands its permits back).
        let acquired = tokio::select! {
            biased;
            () = gone => None,
            () = tokio::time::sleep_until(deadline) => None,
            r = f.budget.clone().acquire_many_owned(pool_n) => r.ok(),
        };
        match acquired {
            Some(p) => {
                // The permits are this Charge's from now on, given back by
                // shrink / drop (Go's Release calls).
                p.forget();
                share.disarm();
                Ok(Charge {
                    f: self.inner.clone(),
                    user: slot.disarm(),
                    person,
                    charge: Mutex::new(Held {
                        share: i64::from(n),
                        pool: i64::from(pool_n),
                    }),
                })
            }
            None => {
                drop(share);
                drop(slot);
                Err(InFlightRefusal::GateBusy)
            }
        }
    }

    /// The people with requests in flight and their counts (tests).
    pub fn people(&self) -> BTreeMap<String, i64> {
        self.inner.people().clone()
    }

    /// The budget's free bytes (tests).
    pub fn available(&self) -> usize {
        self.inner.budget.available_permits()
    }
}

/// A person's share taken while [`InFlight::admit`] waits: given back on
/// drop unless the [`Charge`] took it over.
struct ShareHold {
    shares: Shares,
    person: Option<Arc<str>>,
    n: i64,
}

impl ShareHold {
    fn disarm(mut self) {
        self.person = None;
    }
}

impl Drop for ShareHold {
    fn drop(&mut self) {
        if let Some(p) = self.person.take() {
            self.shares.give(&p, self.n);
        }
    }
}

/// The person's count while [`InFlight::admit`] waits: `leave` on drop
/// unless it was handed to the [`Charge`].
struct Slot {
    f: Arc<Inner>,
    user: Option<String>,
}

impl Slot {
    fn disarm(mut self) -> String {
        self.user.take().unwrap_or_default()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(u) = self.user.take() {
            self.f.leave(&u);
        }
    }
}

/// Go's `limits.Ticket`: one admitted request. Dropping it is `Done`.
#[must_use = "dropping the charge releases the request's slot at once"]
pub struct Charge {
    f: Arc<Inner>,
    user: String,
    /// The person whose share the charge holds.
    person: Arc<str>,
    charge: Mutex<Held>,
}

/// What a [`Charge`] holds: of the person's share (3×) and of the pool
/// (8×).
#[derive(Clone, Copy)]
struct Held {
    share: i64,
    pool: i64,
}

impl std::fmt::Debug for Charge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Charge")
    }
}

impl Charge {
    fn held(&self) -> MutexGuard<'_, Held> {
        match self.charge.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `Shrink(n)`: gives back what the request holds above `charge(n)`
    /// once its body is read (n bytes): of the share above `charge(n)`, of
    /// the pool above [`pool_charge`] of it.
    pub fn shrink(&self, n: i64) {
        let mut held = self.held();
        let c = charge(n);
        if c < held.share {
            let back = held.share.saturating_sub(c);
            self.f.shares.give(&self.person, back);
            held.share = c;
        }
        let p = pool_charge(c);
        if p < held.pool {
            self.f.release(held.pool.saturating_sub(p));
            held.pool = p;
        }
    }

    /// What the request holds of its person's share now (Go's ticket).
    pub fn bytes(&self) -> i64 {
        self.held().share
    }

    /// What the request holds of the gate-wide pool now.
    pub fn pool_bytes(&self) -> i64 {
        self.held().pool
    }
}

impl Drop for Charge {
    /// `Done`: the budget, the share and the slot back.
    fn drop(&mut self) {
        let h = *self.held();
        self.f.release(h.pool);
        self.f.shares.give(&self.person, h.share);
        self.f.leave(&self.user);
    }
}

/// The gate-wide pool (I3): the bodies' [`InFlight`] and the bridge's
/// result leases charge the same bytes. Cloning shares it.
#[derive(Clone)]
pub struct Pool {
    sem: Arc<Semaphore>,
    max: i64,
    shares: Shares,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pool")
    }
}

impl Default for Pool {
    fn default() -> Self {
        Pool::new(POOL_BYTES)
    }
}

impl Pool {
    /// A pool of `bytes` weighted bytes (≤ the semaphore's maximum), each
    /// person's share capped at [`PER_PERSON_CAP`].
    pub fn new(bytes: i64) -> Pool {
        Pool::with_cap(bytes, PER_PERSON_CAP)
    }

    /// A pool whose per-person share is `cap` (tests).
    pub fn with_cap(bytes: i64, cap: i64) -> Pool {
        let permits = usize::try_from(bytes.max(0)).unwrap_or(0);
        Pool {
            sem: Arc::new(Semaphore::new(permits.min(Semaphore::MAX_PERMITS))),
            max: bytes,
            shares: Shares {
                held: Arc::default(),
                cap,
            },
        }
    }

    /// An empty lease on the pool, of no person's share.
    pub fn lease(&self) -> PoolLease {
        PoolLease {
            sem: self.sem.clone(),
            share: None,
            held: 0,
        }
    }

    /// An empty lease on the pool that also takes `person`'s share
    /// ([`PER_PERSON_CAP`]).
    pub fn lease_for(&self, person: Option<&Arc<str>>) -> PoolLease {
        PoolLease {
            sem: self.sem.clone(),
            share: person.map(|p| (self.shares.clone(), Arc::clone(p))),
            held: 0,
        }
    }

    /// The weighted bytes `person` holds now, bodies and results (tests).
    pub fn share_of(&self, person: &str) -> i64 {
        self.shares.of(person)
    }

    /// The pool's free bytes.
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }

    /// The pool's size.
    pub fn size(&self) -> i64 {
        self.max
    }
}

/// Bytes of the [`Pool`] held for a decoded upstream result (or one SSE
/// event's message); given back on drop.
#[must_use = "dropping the lease gives its bytes back at once"]
pub struct PoolLease {
    sem: Arc<Semaphore>,
    /// The person whose share the lease also takes (a call's result).
    share: Option<(Shares, Arc<str>)>,
    held: u32,
}

impl std::fmt::Debug for PoolLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PoolLease({})", self.held)
    }
}

impl PoolLease {
    /// `raw` × [`RESULT_FACTOR`], and the new total (None: past u32).
    fn weigh(&self, raw: usize) -> Option<(u32, u32)> {
        let n = u64::try_from(raw)
            .ok()
            .and_then(|r| r.checked_mul(RESULT_FACTOR.unsigned_abs()))
            .and_then(|n| u32::try_from(n).ok())?;
        Some((n, self.held.checked_add(n)?))
    }

    fn take_share(&self, n: u32) -> bool {
        match &self.share {
            Some((s, p)) => s.take(p, i64::from(n)),
            None => true,
        }
    }

    fn give_share(&self, n: u32) {
        if let Some((s, p)) = &self.share {
            s.give(p, i64::from(n));
        }
    }

    /// Takes `raw` × [`RESULT_FACTOR`] more bytes at once, never waiting
    /// (I3 condition 2): false = the pool, or the person's share
    /// ([`PER_PERSON_CAP`]), has no room (nothing taken).
    pub fn grow(&mut self, raw: usize) -> bool {
        let Some((n, total)) = self.weigh(raw) else {
            return false;
        };
        if n == 0 {
            return true;
        }
        if !self.take_share(n) {
            return false;
        }
        match self.sem.try_acquire_many(n) {
            Ok(p) => {
                p.forget();
                self.held = total;
                true
            }
            Err(_) => {
                self.give_share(n);
                false
            }
        }
    }

    /// [`PoolLease::grow`] for a response no call waits on (the standalone
    /// stream, a call's stream that isn't its answer's): it waits for room
    /// in the pool up to `wait` ([`BUDGET_WAIT`], fix round 2: never
    /// without a deadline). False past u32, past the person's share (at
    /// once: the share is never waited for) or at the deadline; nothing is
    /// taken then (a dropped wait hands its permits back).
    pub async fn grow_within(&mut self, raw: usize, wait: Duration) -> bool {
        let Some((n, total)) = self.weigh(raw) else {
            return false;
        };
        if n == 0 {
            return true;
        }
        if !self.take_share(n) {
            return false;
        }
        match tokio::time::timeout(wait, self.sem.acquire_many(n)).await {
            Ok(Ok(p)) => {
                p.forget();
                self.held = total;
                true
            }
            _ => {
                self.give_share(n);
                false
            }
        }
    }

    /// The bytes held.
    pub fn bytes(&self) -> u32 {
        self.held
    }
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        if self.held > 0 {
            if let Ok(n) = usize::try_from(self.held) {
                self.sem.add_permits(n);
            }
            self.give_share(self.held);
        }
    }
}
