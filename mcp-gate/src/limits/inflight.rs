//! inflight.go: the memory caps in front of every body read (final review
//! I3). `PerPersonInFlight` (6) POSTs per person at once across every
//! resource (over it: 429), and a gate-wide body budget (512 MiB): each POST
//! holds `BodyFactor` (3) × its body (Content-Length, else the maximum
//! until the body is read), at least 64 KiB, until it ends; no room within
//! `BudgetWait` (2 s) = 503.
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
/// `BodyFactor`.
pub const BODY_FACTOR: i64 = 3;
/// `BodyBudget`: 512 MiB.
pub const BODY_BUDGET: i64 = 512 << 20;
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

/// Go's `limits.Charge(n)`: what a body of n bytes holds (n × 3, Go's
/// wrapping int64 product, at least 64 KiB).
pub fn charge(n: i64) -> i64 {
    n.wrapping_mul(BODY_FACTOR).max(MIN_CHARGE)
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

struct Inner {
    per_person: i64,
    budget: Arc<Semaphore>,
    max: i64,
    wait: Duration,
    people: Mutex<BTreeMap<String, i64>>,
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
    /// `NewInFlight`: the caps above.
    pub fn new() -> InFlight {
        InFlight::with(PER_PERSON_IN_FLIGHT, BODY_BUDGET, BUDGET_WAIT)
    }

    /// `NewInFlightWith` (tests).
    pub fn with(per_person: i64, budget: i64, wait: Duration) -> InFlight {
        let permits = usize::try_from(budget.max(0)).unwrap_or(0);
        InFlight {
            inner: Arc::new(Inner {
                per_person,
                budget: Arc::new(Semaphore::new(permits.min(Semaphore::MAX_PERMITS))),
                max: budget,
                wait,
                people: Mutex::new(BTreeMap::new()),
            }),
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
        let charge = charge.min(f.max);
        let n = u32::try_from(charge.max(0)).unwrap_or(u32::MAX);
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
            r = f.budget.clone().acquire_many_owned(n) => r.ok(),
        };
        match acquired {
            Some(p) => {
                // The permits are this Charge's from now on, given back by
                // shrink / drop (Go's Release calls).
                p.forget();
                Ok(Charge {
                    f: self.inner.clone(),
                    user: slot.disarm(),
                    charge: Mutex::new(i64::from(n)),
                })
            }
            None => {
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
    charge: Mutex<i64>,
}

impl std::fmt::Debug for Charge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Charge")
    }
}

impl Charge {
    fn held(&self) -> MutexGuard<'_, i64> {
        match self.charge.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `Shrink(n)`: gives back what the request holds above `charge(n)`
    /// once its body is read (n bytes).
    pub fn shrink(&self, n: i64) {
        let mut held = self.held();
        let c = charge(n);
        if c < *held {
            self.f.release(held.saturating_sub(c));
            *held = c;
        }
    }

    /// What the request holds now.
    pub fn bytes(&self) -> i64 {
        *self.held()
    }
}

impl Drop for Charge {
    /// `Done`: the budget and the slot back.
    fn drop(&mut self) {
        let c = *self.held();
        self.f.release(c);
        self.f.leave(&self.user);
    }
}
