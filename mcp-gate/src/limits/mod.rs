//! internal/limits (limits.go, inflight.go): the gate's per-person rate
//! limits (contract §15.9) and the in-flight memory caps (final review I3).
//!
//! - [`Limits`] = Go's `Limiter`: per person and resource a 60 s request
//!   window plus a [`rate::Limiter`] burst bucket and a 60 s tools/call
//!   window, per person a 60 s window across resources, the hourly
//!   confirmation and per-minute mint budgets. The values are read from
//!   the current snapshot on every call; a refusal consumes nothing.
//! - [`retry_after`] = gate.go's `retryAfter` (the 429's `Retry-After`).
//! - [`inflight::InFlight`]: 6 POSTs per person, 3× each body (minimum
//!   64 KiB) charged to the gate-wide 896 MiB [`inflight::Pool`] that the
//!   bridge's decoded results share (I3), a 2 s wait.
//!
//! The clock is read under the lock, as Go reads `l.now()` there, so each
//! window stays in time order. Pinned by `tests/vectors/oracle/
//! limits_seq.json.gz` (tests/limits.rs).

pub mod inflight;
pub mod rate;
mod window;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::config::{
    self, FIXED_MAX_REQUEST_BYTES, FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S,
};
pub use inflight::{
    charge, pool_charge, request_charge, Charge, InFlight, InFlightRefusal, Pool, PoolLease,
    BUDGET_WAIT, MAX_BODY_CHARGE, MAX_RESULT_CHARGE, PER_PERSON_CAP, POOL_BODY_FACTOR, POOL_BYTES,
    RESULT_FACTOR,
};
use rate::{sub, Duration, Nanos};
use window::Window;

/// Go's `time.Second` / `time.Minute` / `time.Hour`.
const SECOND: Duration = 1_000_000_000;
const MINUTE: Duration = 60 * SECOND;
const HOUR: Duration = 60 * MINUTE;

/// `idleFor`: entries idle this long are forgotten (65 min).
const IDLE_FOR: Duration = 65 * MINUTE;

/// `Defaults`: §15.9's values.
pub fn defaults() -> config::Limits {
    config::Limits {
        resource_rpm: 120,
        resource_burst: 30,
        person_rpm: 600,
        tool_calls_rpm: 60,
        confirmations_per_hour: 10,
        mints_per_minute: 10,
        fanout: 4,
        max_request_bytes: FIXED_MAX_REQUEST_BYTES,
        max_result_bytes: FIXED_MAX_RESULT_BYTES,
        upstream_timeout_s: FIXED_UPSTREAM_TIMEOUT_S,
    }
}

/// A refusal of [`Limits::allow`]: how long to wait (Go's `retryAfter`
/// duration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter(pub Duration);

/// gate.go's `retryAfter(d)`: whole seconds rounded up
/// (`int(math.Ceil(d.Seconds()))`), at least 1.
pub fn retry_after(d: Duration) -> String {
    let c = rate::seconds(d).ceil();
    #[allow(
        clippy::as_conversions,
        reason = "Go's int(float64) of a value within ±9.3e9: exact"
    )]
    let s = c as i64;
    s.max(1).to_string()
}

struct ResEntry {
    reqs: Window,
    calls: Window,
    bucket: rate::Limiter,
    last: Nanos,
}

#[derive(Default)]
struct PersonEntry {
    reqs: Window,
    confirms: Window,
    mints: Window,
    last: Nanos,
}

#[derive(Default)]
struct State {
    res: BTreeMap<(String, String), ResEntry>,
    people: BTreeMap<String, PersonEntry>,
    last_sweep: Nanos,
}

/// The limits' source (the current snapshot's `limits`).
pub type LimitsFn = Arc<dyn Fn() -> config::Limits + Send + Sync>;
/// The clock.
pub type ClockFn = Arc<dyn Fn() -> Nanos + Send + Sync>;

/// Go's `limits.Limiter`. Safe for concurrent use.
pub struct Limits {
    limits: LimitsFn,
    now: ClockFn,
    st: Mutex<State>,
}

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Limits")
    }
}

impl Limits {
    /// `New(limits, now)`: None = the defaults / [`rate::mono_now`].
    pub fn new(limits: Option<LimitsFn>, now: Option<ClockFn>) -> Limits {
        Limits {
            limits: limits.unwrap_or_else(|| Arc::new(defaults)),
            now: now.unwrap_or_else(|| Arc::new(rate::mono_now)),
            st: Mutex::new(State {
                last_sweep: rate::ZERO_TIME,
                ..State::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        match self.st.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `current`: non-positive values from the defaults.
    fn current(&self) -> config::Limits {
        let mut c = (self.limits)();
        let d = defaults();
        for (v, dv) in [
            (&mut c.resource_rpm, d.resource_rpm),
            (&mut c.resource_burst, d.resource_burst),
            (&mut c.person_rpm, d.person_rpm),
            (&mut c.tool_calls_rpm, d.tool_calls_rpm),
            (&mut c.confirmations_per_hour, d.confirmations_per_hour),
            (&mut c.mints_per_minute, d.mints_per_minute),
        ] {
            if *v <= 0 {
                *v = dv;
            }
        }
        c
    }

    /// `Allow(user, resource, toolCall)`: every limit must allow it; a
    /// refusal consumes nothing and says how long to wait.
    pub fn allow(&self, user: &str, resource: &str, tool_call: bool) -> Result<(), RetryAfter> {
        let c = self.current();
        let mut st = self.lock();
        let now = (self.now)();
        sweep(&mut st, now);
        let rate_of = |rpm: i64| {
            #[allow(clippy::as_conversions, reason = "Go's float64(int): round to nearest")]
            let f = rpm as f64;
            f / 60.0
        };
        let key = (user.to_string(), resource.to_string());
        let st = &mut *st;
        let e = st.res.entry(key).or_insert_with(|| {
            let bucket = rate::Limiter::new(rate_of(c.resource_rpm), c.resource_burst);
            bucket.set_burst_at(now, c.resource_burst); // starts full at now
            ResEntry {
                reqs: Window::default(),
                calls: Window::default(),
                bucket,
                last: now,
            }
        });
        e.last = now;
        let p = person(&mut st.people, user, now);

        let mut ok = true;
        let mut wait: Duration = 0;
        let mut refuse = |d: Duration| {
            ok = false;
            if d > wait {
                wait = d;
            }
        };
        if let (false, d) = e.reqs.check(now, MINUTE, c.resource_rpm) {
            refuse(d);
        }
        if let (false, d) = p.reqs.check(now, MINUTE, c.person_rpm) {
            refuse(d);
        }
        if tool_call {
            if let (false, d) = e.calls.check(now, MINUTE, c.tool_calls_rpm) {
                refuse(d);
            }
        }
        if !ok {
            return Err(RetryAfter(wait));
        }
        // The burst bucket follows the file too.
        let lim = rate_of(c.resource_rpm);
        if e.bucket.limit() != lim {
            e.bucket.set_limit_at(now, lim);
        }
        if e.bucket.burst() != c.resource_burst {
            e.bucket.set_burst_at(now, c.resource_burst);
        }
        let r = e.bucket.reserve_n(now, 1);
        if !r.ok() {
            return Err(RetryAfter(MINUTE));
        }
        let d = r.delay_from(now);
        if d > 0 {
            e.bucket.cancel_at(&r, now);
            return Err(RetryAfter(d));
        }
        e.reqs.add(now);
        p.reqs.add(now);
        if tool_call {
            e.calls.add(now);
        }
        Ok(())
    }

    /// `AllowConfirm(user)`: one more confirmation this hour.
    pub fn allow_confirm(&self, user: &str) -> bool {
        let c = self.current();
        self.budget(user, |p| &mut p.confirms, HOUR, c.confirmations_per_hour)
    }

    /// `AllowMint(user)`: one more mint this minute.
    pub fn allow_mint(&self, user: &str) -> bool {
        let c = self.current();
        self.budget(user, |p| &mut p.mints, MINUTE, c.mints_per_minute)
    }

    fn budget(
        &self,
        user: &str,
        w: impl Fn(&mut PersonEntry) -> &mut Window,
        span: Duration,
        max: i64,
    ) -> bool {
        let mut st = self.lock();
        let now = (self.now)();
        sweep(&mut st, now);
        let p = person(&mut st.people, user, now);
        let win = w(p);
        if let (false, _) = win.check(now, span, max) {
            return false;
        }
        win.add(now);
        true
    }

    /// `size`: the entries kept (tests).
    pub fn size(&self) -> usize {
        let st = self.lock();
        st.res.len().saturating_add(st.people.len())
    }
}

/// `person`: the entry, created, its `last` now.
fn person<'a>(
    people: &'a mut BTreeMap<String, PersonEntry>,
    user: &str,
    now: Nanos,
) -> &'a mut PersonEntry {
    let p = people.entry(user.to_string()).or_default();
    p.last = now;
    p
}

/// `sweepLocked`: at most once a minute, forgets entries idle > 65 min.
fn sweep(st: &mut State, now: Nanos) {
    if sub(now, st.last_sweep) < MINUTE {
        return;
    }
    st.last_sweep = now;
    st.res.retain(|_, e| sub(now, e.last) <= IDLE_FOR);
    st.people.retain(|_, p| sub(now, p.last) <= IDLE_FOR);
}
