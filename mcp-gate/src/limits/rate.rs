//! golang.org/x/time/rate v0.16.0 `Limiter` (rate.go), an exact port:
//! float64 tokens, the `last` / `lastEvent` times, reservations and their
//! cancel, `SetLimitAt` / `SetBurstAt`, `AllowN`, `TokensAt`. Only the
//! `...At(t)` forms are ported (the gate passes its clock's time; the
//! access log's low-priority limiter passes [`mono_now`]); `Wait` is not
//! used by the gate.
//!
//! Times are [`Nanos`]: a Go `time.Time` as nanoseconds since the Unix
//! epoch in an `i128`, so every Go time (the zero time of a fresh limiter's
//! `last` included, and `t.Add(InfDuration)`) is exact; `Sub` saturates at
//! the int64 Duration range as Go's does. Go's float64 arithmetic is IEEE
//! double without fused operations on both of Go's server targets (the
//! arm64 build of rate.go has no FMADD; amd64 v1 has no FMA), which is
//! Rust's. Pinned by `tests/vectors/oracle/rate_limiter.json.gz`.

use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A Go `time.Time` as nanoseconds since 1970-01-01 UTC.
pub type Nanos = i128;

/// Go `time.Duration` (nanoseconds).
pub type Duration = i64;

/// Go's zero `time.Time` (0001-01-01T00:00:00Z).
pub const ZERO_TIME: Nanos = -62_135_596_800 * 1_000_000_000;

/// `rate.Inf` = `Limit(math.MaxFloat64)`.
pub const INF: f64 = f64::MAX;

/// `rate.InfDuration` = `time.Duration(math.MaxInt64)`.
pub const INF_DURATION: Duration = i64::MAX;

/// Go `t.Sub(u)` (time.go:1191): the difference, saturated to the
/// Duration range.
pub fn sub(t: Nanos, u: Nanos) -> Duration {
    let d = t.saturating_sub(u);
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// Go `t.Add(d)`.
pub fn add(t: Nanos, d: Duration) -> Nanos {
    t.saturating_add(i128::from(d))
}

/// A process clock in [`Nanos`]: the wall time at the first call plus the
/// monotonic time since, so differences are monotonic as Go's `time.Now()`
/// differences are (Go's Sub uses the monotonic reading).
pub fn mono_now() -> Nanos {
    static START: OnceLock<(Instant, Nanos)> = OnceLock::new();
    let (i0, w0) = START.get_or_init(|| {
        let w = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
            .unwrap_or(0);
        (Instant::now(), w)
    });
    let e = i128::try_from(i0.elapsed().as_nanos()).unwrap_or(i128::MAX);
    w0.saturating_add(e)
}

/// Go `Duration.Seconds()` (time.go:1000): whole seconds plus the
/// fraction, each converted on its own.
pub fn seconds(d: Duration) -> f64 {
    let sec = d.wrapping_div(1_000_000_000);
    let nsec = d.wrapping_rem(1_000_000_000);
    #[allow(
        clippy::as_conversions,
        reason = "Go's float64(int64): round to nearest; std has no From for it"
    )]
    let (s, n) = (sec as f64, nsec as f64);
    s + n / 1e9
}

/// Go `time.Duration(f)` of a float64 already checked to be ≤ MaxInt64:
/// truncation toward zero.
fn duration_of(f: f64) -> Duration {
    #[allow(
        clippy::as_conversions,
        reason = "Go's int64(float64) truncation; the caller bounds it (Rust saturates at 2^63 exactly, as arm64 Go does)"
    )]
    let d = f as i64;
    d
}

/// `Limit.durationFromTokens` (rate.go:446).
fn duration_from_tokens(limit: f64, tokens: f64) -> Duration {
    if limit <= 0.0 {
        return INF_DURATION;
    }
    let duration = (tokens / limit) * 1e9;
    #[allow(
        clippy::as_conversions,
        reason = "Go's float64(math.MaxInt64): round to nearest (2^63)"
    )]
    let max = i64::MAX as f64;
    if duration > max {
        return INF_DURATION;
    }
    duration_of(duration)
}

/// `Limit.tokensFromDuration` (rate.go:459).
fn tokens_from_duration(limit: f64, d: Duration) -> f64 {
    if limit <= 0.0 {
        return 0.0;
    }
    seconds(d) * limit
}

#[derive(Debug, Clone, Copy)]
struct State {
    limit: f64,
    burst: i64,
    tokens: f64,
    last: Nanos,
    last_event: Nanos,
}

impl State {
    /// `advance` (rate.go:428): does not mutate.
    fn advance(&self, t: Nanos) -> f64 {
        let last = if t < self.last { t } else { self.last };
        let elapsed = sub(t, last);
        let delta = tokens_from_duration(self.limit, elapsed);
        let tokens = self.tokens + delta;
        let burst = burst_f(self.burst);
        if tokens > burst {
            return burst;
        }
        tokens
    }
}

/// Go's float64(int).
fn burst_f(b: i64) -> f64 {
    #[allow(clippy::as_conversions, reason = "Go's float64(int): round to nearest")]
    let f = b as f64;
    f
}

/// `rate.Limiter`. Safe for concurrent use.
#[derive(Debug)]
pub struct Limiter {
    st: Mutex<State>,
}

/// `rate.Reservation`.
#[derive(Debug, Clone, Copy)]
pub struct Reservation {
    ok: bool,
    tokens: i64,
    time_to_act: Nanos,
    limit: f64,
}

impl Limiter {
    /// `NewLimiter(r, b)`: full, `last` the zero time.
    pub fn new(limit: f64, burst: i64) -> Limiter {
        Limiter {
            st: Mutex::new(State {
                limit,
                burst,
                tokens: burst_f(burst),
                last: ZERO_TIME,
                last_event: ZERO_TIME,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Only whole assignments under the lock: a poisoned state is whole.
        match self.st.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `Limit()`.
    pub fn limit(&self) -> f64 {
        self.lock().limit
    }

    /// `Burst()`.
    pub fn burst(&self) -> i64 {
        self.lock().burst
    }

    /// `TokensAt(t)`.
    pub fn tokens_at(&self, t: Nanos) -> f64 {
        self.lock().advance(t)
    }

    /// `AllowN(t, n)`.
    pub fn allow_n(&self, t: Nanos, n: i64) -> bool {
        self.reserve_inner(t, n, 0).ok
    }

    /// `ReserveN(t, n)`.
    pub fn reserve_n(&self, t: Nanos, n: i64) -> Reservation {
        self.reserve_inner(t, n, INF_DURATION)
    }

    /// `SetLimitAt(t, l)`.
    pub fn set_limit_at(&self, t: Nanos, limit: f64) {
        let mut s = self.lock();
        let tokens = s.advance(t);
        s.last = t;
        s.tokens = tokens;
        s.limit = limit;
    }

    /// `SetBurstAt(t, b)`.
    pub fn set_burst_at(&self, t: Nanos, burst: i64) {
        let mut s = self.lock();
        let tokens = s.advance(t);
        s.last = t;
        s.tokens = tokens;
        s.burst = burst;
    }

    /// `reserveN` (rate.go:382).
    fn reserve_inner(&self, t: Nanos, n: i64, max_future_reserve: Duration) -> Reservation {
        let mut s = self.lock();
        if s.limit == INF {
            return Reservation {
                ok: true,
                tokens: n,
                time_to_act: t,
                limit: 0.0,
            };
        }
        let mut tokens = s.advance(t);
        tokens -= burst_f(n);
        let wait = if tokens < 0.0 {
            duration_from_tokens(s.limit, -tokens)
        } else {
            0
        };
        let ok = n <= s.burst && wait <= max_future_reserve;
        let mut r = Reservation {
            ok,
            tokens: 0,
            time_to_act: ZERO_TIME,
            limit: s.limit,
        };
        if ok {
            r.tokens = n;
            r.time_to_act = add(t, wait);
            s.last = t;
            s.tokens = tokens;
            s.last_event = r.time_to_act;
        }
        r
    }

    /// `Reservation.CancelAt(t)` (rate.go:205) of a reservation of this
    /// limiter.
    pub fn cancel_at(&self, r: &Reservation, t: Nanos) {
        if !r.ok {
            return;
        }
        let mut s = self.lock();
        if s.limit == INF || r.tokens == 0 || r.time_to_act < t {
            return;
        }
        let restore =
            burst_f(r.tokens) - tokens_from_duration(r.limit, sub(s.last_event, r.time_to_act));
        if restore <= 0.0 {
            return;
        }
        let mut tokens = s.advance(t);
        tokens += restore;
        let burst = burst_f(s.burst);
        if tokens > burst {
            tokens = burst;
        }
        s.last = t;
        s.tokens = tokens;
        if r.time_to_act == s.last_event {
            let prev = add(
                r.time_to_act,
                duration_from_tokens(r.limit, burst_f(r.tokens.wrapping_neg())),
            );
            if prev >= t {
                s.last_event = prev;
            }
        }
    }
}

impl Reservation {
    /// `OK()`.
    pub fn ok(&self) -> bool {
        self.ok
    }

    /// `DelayFrom(t)` (rate.go:180).
    pub fn delay_from(&self, t: Nanos) -> Duration {
        if !self.ok {
            return INF_DURATION;
        }
        sub(self.time_to_act, t).max(0)
    }
}
