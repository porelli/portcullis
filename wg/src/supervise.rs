//! The supervisors (new, D24): Go lets a panicking goroutine end the
//! process; wg recovers, says so once and goes on.
//!
//! - [`spawn`]: a long-lived task, restarted [`RESTART_DELAY`] after a
//!   panic (a normal return ends it). Each panic logs `wg: ERROR: task
//!   panicked (<task>)` and counts `wg_panics_total{task}`.
//! - [`guard`]: one connection or request; a panic is logged and counted
//!   the same way and the task ends (nothing to restart: the next
//!   connection gets a new one).
//! - [`Tripwire`]: the inner tasks of a role (its tunnel loops and its
//!   netstack) can't be restarted on their own (their state may be half
//!   updated); a panic there trips the role's wire with the task's name
//!   and the role's supervisor rebuilds the whole role (serve.rs).
//! - [`Counted`]: a panic payload that was logged and counted already
//!   (a sub-listener of the people serve, a DNS query): a supervisor that
//!   catches it restarts without a second line.
//!
//! Every `task` label is a fixed `&'static str` (the list is in PORTING,
//! "wg_panics_total labels").

use std::any::Any;
use std::future::{poll_fn, Future};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use gocompat::log;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::metrics::Metrics;

/// How long a supervisor waits before restarting a task that panicked.
pub const RESTART_DELAY: Duration = Duration::from_secs(1);

/// The payload of a panic that was logged and counted already.
#[derive(Debug, Clone, Copy)]
pub struct Counted;

/// Unwinds with [`Counted`] (no panic hook runs, no second line).
pub fn rethrow_counted() -> ! {
    resume_unwind(Box::new(Counted))
}

/// True when `payload` is [`Counted`].
pub fn is_counted(payload: &(dyn Any + Send)) -> bool {
    payload.is::<Counted>()
}

/// One recovered panic of `task`: the line and the count.
pub fn note(task: &'static str, metrics: Option<&Metrics>) {
    log::printf(&format!("wg: ERROR: task panicked ({task})"));
    if let Some(m) = metrics {
        m.panicked(task);
    }
}

/// Runs `fut` with every poll under `catch_unwind`: Err holds a panic's
/// payload (the future is dropped then).
pub async fn catch<F: Future>(fut: F) -> Result<F::Output, Box<dyn Any + Send>> {
    let mut fut = std::pin::pin!(fut);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(Poll::Ready(r)) => Poll::Ready(Ok(r)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(p) => Poll::Ready(Err(p)),
        },
    )
    .await
}

/// A connection's (or request's) future: a panic is logged and counted
/// once (unless it is [`Counted`]) and the future ends (dropped first,
/// as [`catch`] drops it).
///
/// Task M trim: `fut` is boxed once and polled in place. As an `async
/// fn` over [`catch`] the task kept it up to three times over (`guard`'s
/// argument, `catch`'s argument and its pinned copy: an admitted edge
/// session's task was 3 224 bytes for a 1 000-byte splice).
pub fn guard<F>(
    task: &'static str,
    metrics: Option<Arc<Metrics>>,
    fut: F,
) -> impl Future<Output = ()>
where
    F: Future<Output = ()>,
{
    let mut fut = Some(Box::pin(fut));
    poll_fn(move |cx| {
        let Some(f) = fut.as_mut() else {
            return Poll::Ready(());
        };
        match catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(())) => {
                fut = None;
                Poll::Ready(())
            }
            Err(p) => {
                fut = None;
                if !is_counted(&*p) {
                    note(task, metrics.as_deref());
                }
                Poll::Ready(())
            }
        }
    })
}

/// Spawns the long-lived task `f()`: restarted [`RESTART_DELAY`] after
/// each panic (in `f` or in its future), ended by a normal return or the
/// handle's abort. Must run inside a tokio runtime.
pub fn spawn<F, Fut>(task: &'static str, metrics: Option<Arc<Metrics>>, mut f: F) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            // `f()` itself runs inside the catch too: a panic while it
            // builds the future is the task's panic.
            match catch(async { f().await }).await {
                Ok(()) => return,
                Err(p) => {
                    if !is_counted(&*p) {
                        note(task, metrics.as_deref());
                    }
                }
            }
            tokio::time::sleep(RESTART_DELAY).await;
        }
    })
}

/// A role's wire: the first inner task that panics trips it with its
/// name (later ones keep the first name).
#[derive(Debug, Clone)]
pub struct Tripwire {
    tx: Arc<watch::Sender<Option<&'static str>>>,
}

impl Default for Tripwire {
    fn default() -> Self {
        Tripwire::new()
    }
}

impl Tripwire {
    pub fn new() -> Tripwire {
        Tripwire {
            tx: Arc::new(watch::channel(None).0),
        }
    }

    /// Trips the wire with `task` (no-op once tripped).
    pub fn trip(&self, task: &'static str) {
        self.tx.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(task);
                true
            } else {
                false
            }
        });
    }

    /// The task that tripped the wire, if any.
    pub fn tripped(&self) -> Option<&'static str> {
        *self.tx.borrow()
    }

    /// Waits until the wire trips; its task's name.
    pub async fn wait(&self) -> &'static str {
        let mut rx = self.tx.subscribe();
        loop {
            if let Some(t) = *rx.borrow_and_update() {
                return t;
            }
            if rx.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }
}

/// Spawns `fut` (one of a role's inner tasks): a panic trips `wire` with
/// `task` (the role's supervisor logs and counts it). Must run inside a
/// tokio runtime.
pub fn spawn_watched<F>(task: &'static str, wire: Tripwire, fut: F) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if catch(fut).await.is_err() {
            wire.trip(task);
        }
    })
}
