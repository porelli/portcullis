//! What SIGTERM stops (Task 19 fix round 1, C1 / C2; main ruling
//! 2026-12-27, user to confirm). Go's main returns as soon as
//! `srv.Shutdown` starts, so the process ends with whatever was in
//! flight; Rust drains for [`crate::server::SHUTDOWN_GRACE`] instead, and
//! these are the rules of that drain:
//!
//! - no connection starts another request ([`Drain::shutdown_ctx`], the
//!   gocompat server's `inShutdown`);
//! - nothing new goes upstream: every upstream request of a downstream
//!   one is sent under its [`Claim`]; a claim not yet sent when
//!   [`Drain::stop`] runs is cancelled (its context: Go's cancel path, the
//!   decision Go logs for a cancelled call, e.g. `deny:mint_pending` for a
//!   call waiting on a mint), and a later send of any claim is held until
//!   that cancel ends it; an upstream request without a claim is refused;
//! - the standalone streams ([`Drain::stream`]) end;
//! - a call already forwarded keeps its answer and its line, within the
//!   drain.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use gocompat::http::client as goclient;
use gocompat::http::server::Ctx;
use tokio::time::Instant;

use crate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One gate's shutdown state.
#[derive(Debug, Default)]
pub struct Drain {
    stopping: AtomicBool,
    shutdown: Ctx,
    claims: Mutex<Vec<Weak<ClaimInner>>>,
    streams: Mutex<Vec<Ctx>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Unsent,
    Sent,
    Cancelled,
}

#[derive(Debug)]
struct ClaimInner {
    st: Mutex<St>,
    cancel: Ctx,
    drain: Arc<Drain>,
}

/// The upstream sends of one downstream request (or one fan-out leg):
/// `cancel` is its context.
#[derive(Debug, Clone)]
pub struct Claim(Arc<ClaimInner>);

impl Drain {
    pub fn new() -> Arc<Drain> {
        Arc::new(Drain::default())
    }

    /// SIGTERM was handled.
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// The gocompat server's shutdown context (`ServerOptions::shutdown`).
    pub fn shutdown_ctx(&self) -> Ctx {
        self.shutdown.clone()
    }

    /// The claim of a request whose context is `cancel` (cancelled at
    /// once when the gate is already stopping).
    pub fn claim(self: &Arc<Self>, cancel: Ctx) -> Claim {
        let c = Claim(Arc::new(ClaimInner {
            st: Mutex::new(St::Unsent),
            cancel,
            drain: Arc::clone(self),
        }));
        {
            let mut v = lock(&self.claims);
            v.retain(|w| w.strong_count() > 0);
            v.push(Arc::downgrade(&c.0));
        }
        if self.stopping() {
            c.cancel_unsent();
        }
        c
    }

    /// A standalone stream's request context: cancelled at the stop (at
    /// once when the gate is already stopping).
    pub fn stream(&self, ctx: Ctx) {
        if self.stopping() {
            ctx.cancel();
            return;
        }
        let mut v = lock(&self.streams);
        v.retain(|c| !c.is_done());
        v.push(ctx);
        drop(v);
        if self.stopping() {
            for c in lock(&self.streams).drain(..) {
                c.cancel();
            }
        }
    }

    /// SIGTERM: no new request, no new upstream request, the unsent
    /// claims and the streams cancelled.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.shutdown.cancel();
        let claims: Vec<_> = lock(&self.claims).drain(..).collect();
        for w in claims {
            if let Some(c) = w.upgrade() {
                Claim(c).cancel_unsent();
            }
        }
        let streams: Vec<_> = lock(&self.streams).drain(..).collect();
        for c in streams {
            c.cancel();
        }
    }
}

impl Claim {
    fn cancel_unsent(&self) {
        let mut claim = lock(&self.0.st);
        if *claim == St::Unsent {
            *claim = St::Cancelled;
            drop(claim);
            self.0.cancel.cancel();
        }
    }

    /// The send point: true = send this upstream request; false = never
    /// (the claim's context is cancelled: the caller's cancel path ends
    /// it).
    pub fn send(&self) -> bool {
        let mut claim = lock(&self.0.st);
        if *claim == St::Cancelled {
            return false;
        }
        if self.0.drain.stopping() {
            *claim = St::Cancelled;
            drop(claim);
            self.0.cancel.cancel();
            return false;
        }
        *claim = St::Sent;
        true
    }
}

tokio::task_local! {
    static CLAIM: Option<Claim>;
}

/// Runs `f` (one upstream round trip) under `claim`, which
/// [`at_send`] reads.
pub async fn scope<F: Future>(claim: Option<Claim>, f: F) -> F::Output {
    CLAIM.scope(claim, f).await
}

/// What the send point decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// Send it.
    Send,
    /// Never sent: wait for the claim's cancel (the caller's context).
    Hold,
    /// Never sent: no claim while stopping.
    Refuse,
}

/// The send point of an upstream request: the round trip's claim, else
/// `drain` (None = nothing to stop).
pub fn at_send(drain: Option<&Drain>) -> At {
    let claim = CLAIM.try_with(Clone::clone).ok().flatten();
    if let Some(c) = claim {
        return if c.send() { At::Send } else { At::Hold };
    }
    match drain {
        Some(d) if d.stopping() => At::Refuse,
        _ => At::Send,
    }
}

/// The text of [`At::Refuse`].
pub const REFUSED: &str = "mcp-gate is shutting down";

/// The companions' round trip behind the send point: the bridge's base
/// transport, so the decision falls after the identity (and any mint
/// wait) and right before the request is written.
pub struct DrainRt {
    pub drain: Arc<Drain>,
    pub inner: Arc<dyn RoundTrip>,
}

impl RoundTrip for DrainRt {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let (drain, inner) = (Arc::clone(&self.drain), Arc::clone(&self.inner));
        Box::pin(async move {
            match at_send(Some(&drain)) {
                At::Send => inner.round_trip(method, req, deadline).await,
                At::Hold => std::future::pending().await,
                At::Refuse => Err(refused()),
            }
        })
    }
}

/// The transport error of [`At::Refuse`].
pub fn refused() -> RtError {
    RtError::Http(goclient::ClientError::Text(REFUSED.as_bytes().to_vec()))
}
