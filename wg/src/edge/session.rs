//! An admitted, spliced connection (edge.go `session`): its facts, the
//! last activity and its single close.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use super::admit::SessionFacts;
use super::recheck::CloseReason;

#[derive(Debug, Default)]
struct Closing {
    closed: bool,
    /// `accepted` was counted: a close is counted at once.
    countable: bool,
    /// A close that came before `accepted` was counted, for
    /// [`Session::accept`] to count.
    deferred: Option<CloseReason>,
}

/// One admitted connection. The splice task owns both streams; `close`
/// (here, from a re-check or the pressure relief) tells it to drop them.
#[derive(Debug)]
pub struct Session {
    facts: SessionFacts,
    /// Unix ns (edge clock) of the last byte either way.
    last: AtomicI64,
    /// The monotonic admission instant (see [`Session::age_ns`]).
    started_mono: Instant,
    max_lifetime: Duration,
    idle_timeout: Duration,
    closed: AtomicBool,
    closing: Mutex<Closing>,
    closer: Notify,
}

impl Session {
    pub(crate) fn new(
        facts: SessionFacts,
        max_lifetime: Duration,
        idle_timeout: Duration,
    ) -> Session {
        let last = AtomicI64::new(facts.started_ns());
        Session {
            facts,
            last,
            started_mono: Instant::now(),
            max_lifetime,
            idle_timeout,
            closed: AtomicBool::new(false),
            closing: Mutex::new(Closing::default()),
            closer: Notify::new(),
        }
    }

    pub fn facts(&self) -> &SessionFacts {
        &self.facts
    }

    /// Unix ns of the last activity.
    pub fn last_ns(&self) -> i64 {
        self.last.load(Ordering::Acquire)
    }

    pub(crate) fn touch(&self, now_ns: i64) {
        self.last.store(now_ns, Ordering::Release);
    }

    pub fn max_lifetime(&self) -> Duration {
        self.max_lifetime
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// The session's age at `now_ns` for the lifetime cap: the edge
    /// clock's difference, or the monotonic one when that is larger.
    /// Go's production clock is `time.Now`, whose readings carry the
    /// monotonic clock, so Go's `now.Sub(started)` there ignores wall
    /// steps; taking the larger of the two never keeps a session past
    /// Go's cap (a wall step back can't extend it) and is the test
    /// clock's difference when the test clock leads.
    pub fn age_ns(&self, now_ns: i64) -> i64 {
        let wall = now_ns.saturating_sub(self.facts.started_ns());
        let mono = i64::try_from(self.started_mono.elapsed().as_nanos()).unwrap_or(i64::MAX);
        wall.max(mono)
    }

    fn lock(&self) -> MutexGuard<'_, Closing> {
        self.closing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go's `session.close` for `r`: once. `count` runs first (a close a
    /// client can observe is counted already), but only once the
    /// session's `accepted` was counted ([`Session::accept`]); a close
    /// before that is kept for it (N2: Go registers a session only after
    /// its PROXY header went out, so no close of Go's comes before
    /// `accepted`, and a failed header write counts nothing). True for
    /// the call that closed it.
    pub(crate) fn close_for(&self, r: CloseReason, count: impl FnOnce(CloseReason)) -> bool {
        let mut st = self.lock();
        if st.closed {
            return false;
        }
        st.closed = true;
        self.closed.store(true, Ordering::Release);
        if st.countable {
            count(r);
        } else {
            st.deferred = Some(r);
        }
        drop(st);
        self.closer.notify_one();
        true
    }

    /// The end of the splice: closed, nothing counted.
    pub(crate) fn finish(&self) {
        let mut st = self.lock();
        if st.closed {
            return;
        }
        st.closed = true;
        self.closed.store(true, Ordering::Release);
        drop(st);
        self.closer.notify_one();
    }

    /// `accepted` was counted: closes count at once from now on. Returns
    /// the reason of a close that came before, for the caller to count.
    pub(crate) fn accept(&self) -> Option<CloseReason> {
        let mut st = self.lock();
        st.countable = true;
        st.deferred.take()
    }

    /// Whether `accepted` was counted ([`Session::accept`]): a session in
    /// Go's table (Go adds it after its PROXY header write).
    pub(crate) fn is_accepted(&self) -> bool {
        self.lock().countable
    }

    /// Whether the session was closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Resolves once the session was closed (a stored permit: a close
    /// before the splice waits is kept).
    pub(crate) async fn closed(&self) {
        self.closer.notified().await;
    }
}
