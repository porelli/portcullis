//! What SIGTERM stops (Task 19 fix round 1, C1 / C2; main ruling
//! 2026-12-27, user to confirm). Go's main returns as soon as
//! `srv.Shutdown` starts, so the process ends with whatever was in
//! flight; Rust drains for [`crate::server::SHUTDOWN_GRACE`] instead, and
//! these are the rules of that drain:
//!
//! - no connection starts another request ([`Drain::shutdown_ctx`], the
//!   gocompat server's `inShutdown`);
//! - nothing new goes upstream, to a companion or to the Hub: every
//!   upstream request is decided by [`at`] (one rule, before the identity
//!   and any Hub mint, and again right before the write) under its
//!   downstream request's [`Claim`]. A claim not yet sent when
//!   [`Drain::stop`] runs is cancelled (its context: Go's cancel path, the
//!   decision Go logs for a cancelled call, e.g. `deny:mint_pending` for a
//!   call waiting on a mint). A later send of any claim is held until that
//!   cancel ends it. An upstream request without a claim is refused;
//! - the one exception is Go's own: the DELETEs of `g.Close()`, which end
//!   every session still live once the drain is over (I-A);
//! - the downstream GET streams ([`Drain::stream`]) end;
//! - a call already forwarded keeps its answer and its line, within the
//!   drain.
//!
//! An aggregate fan-out (a refresh's legs, M-2) shares its downstream
//! request's claim context: one unsent leg cancelled at the stop ends the
//! whole request, the legs already sent included. That is Go's shape: its
//! process ends the whole request at exit.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    closing: AtomicBool,
    shutdown: Ctx,
    claims: Mutex<Vec<Weak<ClaimInner>>>,
    streams: Mutex<Vec<Ctx>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Unsent,
    Sent,
    Cancelled,
    /// Task 17W: the downstream answer's write stalled past
    /// [`crate::server::WRITE_STALL`] ([`Drain::cut`]): cancelled, sent or
    /// not, and nothing of it goes upstream again.
    Cut,
}

#[derive(Debug)]
struct ClaimInner {
    st: Mutex<St>,
    cancel: Ctx,
    drain: Arc<Drain>,
    /// The gate's id of the downstream request ("" = none: never cut).
    rid: String,
    /// Task 17W fix 1 (C-1): false = made before the request's checks
    /// ([`Drain::claim_pending`]): the stop leaves it alone until
    /// [`Claim::arm`] (a request refused before anything goes upstream
    /// keeps its own path, as before), but [`Drain::cut`] finds it.
    armed: AtomicBool,
    /// Task 17W fix 2 (N-1): the upstream requests sent under it (each
    /// one counted at its [`Phase::Commit`]).
    commits: AtomicUsize,
}

/// The upstream sends of one downstream request (or one fan-out leg):
/// `cancel` is its context. A watching copy ([`Claim::watch`]) is the
/// claim of what Go's cancel path sends after the request ended (its
/// `notifications/cancelled`, the answer to a companion's request made
/// during it): claimless, except that a cut request never sends it.
#[derive(Debug, Clone)]
pub struct Claim(Arc<ClaimInner>, bool);

impl Drain {
    pub fn new() -> Arc<Drain> {
        Arc::new(Drain::default())
    }

    /// SIGTERM was handled.
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// The drain is over and the gate closes (Go's deferred `g.Close()`):
    /// from here on its sessions' closing DELETEs go out ([`at`], I-A).
    pub fn close_begins(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// The gocompat server's shutdown context (`ServerOptions::shutdown`).
    pub fn shutdown_ctx(&self) -> Ctx {
        self.shutdown.clone()
    }

    /// The claim of a request whose context is `cancel` (cancelled at
    /// once when the gate is already stopping).
    pub fn claim(self: &Arc<Self>, cancel: Ctx) -> Claim {
        self.claim_for(cancel, "")
    }

    /// [`Drain::claim`] of the downstream request the gate knows as `rid`
    /// (its `X-Portcullis-Gate-Request`): [`Drain::cut`] finds it.
    pub fn claim_for(self: &Arc<Self>, cancel: Ctx, rid: &str) -> Claim {
        let c = self.claim_pending(cancel, rid);
        c.arm();
        c
    }

    /// Task 17W fix 1 (C-1): [`Drain::claim_for`]'s claim made before the
    /// request's own checks, so its in-flight entry is never without one
    /// ([`Drain::cut`] finds it from the start). Not armed: nothing of it
    /// may go upstream, and the stop doesn't cancel it, until
    /// [`Claim::arm`] (where [`Drain::claim_for`] would have made it).
    pub fn claim_pending(self: &Arc<Self>, cancel: Ctx, rid: &str) -> Claim {
        let c = Claim(
            Arc::new(ClaimInner {
                st: Mutex::new(St::Unsent),
                cancel,
                drain: Arc::clone(self),
                rid: rid.to_string(),
                armed: AtomicBool::new(false),
                commits: AtomicUsize::new(0),
            }),
            false,
        );
        let mut v = lock(&self.claims);
        v.retain(|w| w.strong_count() > 0);
        v.push(Arc::downgrade(&c.0));
        drop(v);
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
        // An unarmed claim stays listed (a cut still finds it); its
        // `arm` sees the stop and cancels it then.
        let claims: Vec<_> = {
            let mut v = lock(&self.claims);
            let (armed, pending): (Vec<_>, Vec<_>) = v
                .drain(..)
                .partition(|w| w.upgrade().is_some_and(|c| c.armed.load(Ordering::SeqCst)));
            *v = pending;
            armed
        };
        for w in claims {
            if let Some(c) = w.upgrade() {
                Claim(c, false).cancel_unsent();
            }
        }
        let streams: Vec<_> = lock(&self.streams).drain(..).collect();
        for c in streams {
            c.cancel();
        }
    }

    /// Task 17W: the downstream request `rid`'s answer stalled past
    /// [`crate::server::WRITE_STALL`] and its connection is closed. Each of
    /// its live claims is cut: cancelled (its context: Go's cancel path)
    /// and refused from then on, sent or not, with what its cancel path
    /// would send ([`Claim::watch`]). Nothing new goes upstream for it.
    pub fn cut(&self, rid: &str) {
        if rid.is_empty() {
            return;
        }
        let live: Vec<_> = {
            let mut v = lock(&self.claims);
            v.retain(|w| w.strong_count() > 0);
            v.iter().filter_map(Weak::upgrade).collect()
        };
        for c in live.into_iter().filter(|c| c.rid == rid) {
            let mut g = lock(&c.st);
            let was = *g;
            *g = St::Cut;
            drop(g);
            if was != St::Cut {
                c.cancel.cancel();
            }
        }
    }
}

impl Claim {
    /// The watching copy of this claim ([`Claim`]).
    pub fn watch(&self) -> Claim {
        Claim(Arc::clone(&self.0), true)
    }

    /// Arms a [`Drain::claim_pending`] claim: from here on it is a
    /// [`Drain::claim_for`] claim (cancelled now when the gate is
    /// already stopping). Armed already: nothing changes.
    pub fn arm(&self) {
        if self.0.armed.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.0.drain.stopping() {
            self.cancel_unsent();
        }
    }

    /// The claim's downstream request was cut ([`Drain::cut`]).
    pub fn is_cut(&self) -> bool {
        *lock(&self.0.st) == St::Cut
    }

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
        self.check(Phase::Commit)
    }

    /// The one rule ([`at`]): a cancelled claim never sends; once the gate
    /// is stopping no claim sends again, sent or not (its context is
    /// cancelled: Go's cancel path); otherwise it may, and at
    /// [`Phase::Commit`] it is sent from then on.
    ///
    /// M-4: a claim is marked sent here, and its request is written right
    /// after, outside the lock. A SIGTERM landing between the two lets
    /// that one request out. It counts as forwarded before the signal, the
    /// same as Go's request already on the wire; every later send of the
    /// claim is refused.
    fn check(&self, phase: Phase) -> bool {
        let mut claim = lock(&self.0.st);
        if matches!(*claim, St::Cancelled | St::Cut) {
            return false;
        }
        // Fail closed: a claim not yet armed never sends (no path gives
        // one to a send; one that did is cancelled).
        if self.0.drain.stopping() || !self.0.armed.load(Ordering::SeqCst) {
            *claim = St::Cancelled;
            drop(claim);
            self.0.cancel.cancel();
            return false;
        }
        if phase == Phase::Commit {
            *claim = St::Sent;
            self.0.commits.fetch_add(1, Ordering::SeqCst);
        }
        true
    }

    /// Task 17W fix 2 (N-1): how many upstream requests were sent under
    /// this claim so far (a request whose count moved across its round
    /// trip left the gate).
    pub fn commits(&self) -> usize {
        self.0.commits.load(Ordering::SeqCst)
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

/// Where an upstream request is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before anything is prepared for it: the identity, and so any Hub
    /// mint ([`crate::bridge::identity::MintGate`]; I-C). Nothing is marked
    /// sent: a mint wait at SIGTERM is cancelled with its claim.
    Begin,
    /// Right before the request is written (DrainRt, the people
    /// transport, the Hub proxy, the confirmations).
    Commit,
}

/// The single send invariant (C2): every upstream request of the gate,
/// to a companion or to the Hub, is decided here, at [`Phase::Begin`] and
/// at [`Phase::Commit`], under the round trip's claim (the task-local one
/// set by [`scope`]), else as a claimless request of `drain` (None =
/// nothing to stop). `method` is the request's HTTP method.
///
/// - A claim decides by [`Claim`]'s rule: Send, or Hold (never sent: its
///   context is cancelled, and the caller's cancel path ends it).
/// - Claimless requests (a standalone stream's reconnect,
///   `notifications/cancelled`, a connect's Ready) are refused once the
///   gate is stopping.
/// - Except the DELETE that ends an upstream session (at either phase)
///   once the gate closes ([`Drain::close_begins`]; I-A, Go-equal): Go's
///   deferred `g.Close()` sends one for every session still live (go-sdk's
///   `streamableClientConn.Close`), and only a session close sends DELETE.
///   During the drain itself a DELETE is refused like any claimless
///   request. It never starts a mint either: the mint's own decision
///   ([`crate::bridge::identity::MintGate`], method "") is refused once
///   stopping, so a missing credential falls back to the identity last
///   used on the session (identity.rs), or the DELETE isn't sent.
pub fn at(phase: Phase, drain: Option<&Drain>, method: &str) -> At {
    if method == "DELETE" {
        // Exactly Go's Close DELETEs: those of `server::shutdown`'s
        // `Gate::close`, the sessions still live then. A session dropped
        // during the drain sends none (Go's process ends with it live and
        // DELETEs it at Close; Rust's drop has forgotten it: one DELETE
        // fewer, never one more).
        return match drain {
            Some(d) if d.stopping() && !d.is_closing() => At::Refuse,
            _ => At::Send,
        };
    }
    if let Some(c) = CLAIM.try_with(Clone::clone).ok().flatten() {
        if !c.1 {
            return if c.check(phase) { At::Send } else { At::Hold };
        }
        // A watching claim (Task 17W): a cut request's cancel path sends
        // nothing; otherwise the claimless rule.
        if c.is_cut() {
            return At::Refuse;
        }
    }
    match drain {
        Some(d) if d.stopping() => At::Refuse,
        _ => At::Send,
    }
}

/// [`at`] at [`Phase::Commit`].
pub fn at_send(drain: Option<&Drain>, method: &str) -> At {
    at(Phase::Commit, drain, method)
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
            match at_send(Some(&drain), req.method) {
                At::Send => inner.round_trip(method, req, deadline).await,
                At::Hold => std::future::pending().await,
                At::Refuse => Err(refused()),
            }
        })
    }
}

/// The cause of [`refused`]: a request the stopping gate never sends.
/// The client gives up on it at once instead of retrying (a standalone
/// stream's connect or reconnect, `streamable_client::connect_sse`).
#[derive(Debug)]
pub struct Stopping;

/// The transport error of [`At::Refuse`].
pub fn refused() -> RtError {
    RtError::Refused {
        text: REFUSED.to_string(),
        cause: Arc::new(Stopping),
    }
}
