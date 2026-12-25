//! The header readers' pool (Q2, 128 MiB; PORTING.md "Edge memory",
//! deny-side class `edge-header-pool`). A gateway connection reads its
//! PROXY header through a 4096-byte reader (Go's bufio size, kept for the
//! byte-exact leftover). Go allocates that reader for every accepted
//! connection, bounded only by the provider cap (1024 a provider, 47 edge
//! ports). Rust allocates it only with a *permit* of this pool, taken
//! after Go's accept-stage checks (the provider cap's `busy`, the port and
//! gateway) and held until the session has its buffer slot (or the
//! connection ends): at most [`HEADER_POOL`] readers, 4 MiB, at once.
//!
//! **Permits.** `P` = the pool (1024). Each edge provider has a *reserve*
//! of `R = min(HEADER_RESERVE, P / (2 × HEADER_RESERVE_PROVIDERS))` (8)
//! permits of its own; the other `S = P − R × HEADER_RESERVE_PROVIDERS`
//! (648) are shared. A connection takes from its provider's reserve
//! first, then a shared permit; never past `P` (the hard bound: only with
//! more than 47 providers holding permits, after a document change).
//!
//! **Waiting.** With none to take the connection waits for one, holding
//! no reader, until the header timeout that started before the wait
//! (Go's read deadline: the wait and the read share it); at the deadline
//! it is rejected `slow_header` (Go's label, an RST as Go's
//! `slow_header`). Waiters queue FIFO, per provider and overall: a freed
//! reserve permit goes to its provider's oldest waiter, a freed shared one
//! to the oldest waiter of all, handed through that waiter's own oneshot
//! (exactly one task wakes, no herd). Every event is O(log n) under one
//! lock (but the hard bound's refill, a scan of the waiting providers).
//! There is no other wait, and nothing ever waits before `accept`.
//!
//! **The header stage's cap** (fix round 5, C1; deny-side class
//! `edge-header-stage-cap`). Waiting holds no reader, but each waiting
//! connection is still a task (≈ 1.5 KiB, PORTING.md "Edge memory"), and
//! Go's provider cap alone lets 47 × 1024 of them wait. So every
//! connection at the header stage (from right after Go's provider cap to
//! the moment its header permit goes back, or it ends before) holds an
//! [`Entry`] of [`HeaderStage`]: at most [`HEADER_STAGE_CAP`] (2048) at
//! once, the same shape as the permits (a reserve of
//! [`HEADER_STAGE_RESERVE`] 16 per edge provider, 752 in all, taken first;
//! the other 1296 shared, drawn on only once a provider's reserve is
//! spent; the total a hard bound). The try never waits: without an entry
//! the connection is rejected `busy` at once (Go's accept-stage label and
//! close, SO_LINGER 0). The entry is folded into the connection's
//! [`Permit`] once it has one, so both go back together.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;

/// The header reader's buffer (Go's bufio size): one permit's bytes.
pub const HEADER_BUFFER: usize = 4096;

/// The pool: 1024 header readers (4 MiB) at once.
pub const HEADER_POOL: usize = 1024;

/// Permits each edge provider has of its own (at most; fewer in a small
/// pool).
pub const HEADER_RESERVE: usize = 8;

/// The providers with an edge port in one document (9001–9047,
/// [`crate::vpndoc::EDGE_PORT_FIRST`]); the built-in people sessions read
/// no header.
pub const HEADER_RESERVE_PROVIDERS: usize = 47;

/// The connections at the header stage at once (waiting for a permit or
/// holding one): 2048.
pub const HEADER_STAGE_CAP: usize = 2048;

/// Header-stage connections each edge provider has of its own (at most;
/// fewer with a small cap).
pub const HEADER_STAGE_RESERVE: usize = 16;

/// A pool's sizes (the permits' or the header stage's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Caps {
    /// `P`: the hard bound.
    pub(crate) permits: usize,
    /// `R`: each provider's own.
    pub(crate) reserve: usize,
    /// `S`: the shared ones.
    pub(crate) shared: usize,
}

impl Caps {
    /// `total` in all, a reserve of at most `reserve` per edge provider
    /// (and at most half of `total` reserved).
    fn sized(total: usize, reserve: usize) -> Caps {
        let reserve = reserve.min(total / (2 * HEADER_RESERVE_PROVIDERS));
        let shared = total.saturating_sub(reserve.saturating_mul(HEADER_RESERVE_PROVIDERS));
        Caps {
            permits: total,
            reserve,
            shared,
        }
    }

    pub(crate) fn for_permits(permits: usize) -> Caps {
        Caps::sized(permits, HEADER_RESERVE)
    }

    pub(crate) fn for_stage(entries: usize) -> Caps {
        Caps::sized(entries, HEADER_STAGE_RESERVE)
    }
}

/// Where a permit (or an entry) came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Reserve,
    Shared,
}

/// A pool's counts: the reserves first, then the shared ones, never past
/// the hard bound.
struct Counts {
    caps: Caps,
    used: usize,
    shared_used: usize,
    /// Reserve permits per provider (no zero entries).
    reserve: HashMap<Arc<str>, usize>,
}

impl Counts {
    fn new(caps: Caps) -> Counts {
        Counts {
            caps,
            used: 0,
            shared_used: 0,
            reserve: HashMap::new(),
        }
    }

    fn reserve_of(&self, v: &str) -> usize {
        self.reserve.get(v).copied().unwrap_or(0)
    }

    /// What `v` can take now, if anything.
    fn can_take(&self, v: &str) -> Option<Kind> {
        if self.used >= self.caps.permits {
            return None;
        }
        if self.reserve_of(v) < self.caps.reserve {
            Some(Kind::Reserve)
        } else if self.shared_used < self.caps.shared {
            Some(Kind::Shared)
        } else {
            None
        }
    }

    fn charge(&mut self, v: &Arc<str>, kind: Kind) {
        match kind {
            Kind::Reserve => {
                let n = self.reserve.entry(v.clone()).or_insert(0);
                *n = n.saturating_add(1);
            }
            Kind::Shared => self.shared_used = self.shared_used.saturating_add(1),
        }
        self.used = self.used.saturating_add(1);
    }

    fn uncharge(&mut self, v: &str, kind: Kind) {
        match kind {
            Kind::Reserve => {
                if let Some(n) = self.reserve.get_mut(v) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.reserve.remove(v);
                    }
                }
            }
            Kind::Shared => self.shared_used = self.shared_used.saturating_sub(1),
        }
        self.used = self.used.saturating_sub(1);
    }
}

struct Waiter {
    provider: Arc<str>,
    tx: oneshot::Sender<Kind>,
}

/// The pool's counts and queues.
struct State {
    counts: Counts,
    /// Every waiter, oldest first.
    waiters: BTreeMap<u64, Waiter>,
    /// Each provider's waiters, oldest first (no empty entries).
    by_provider: HashMap<Arc<str>, BTreeSet<u64>>,
    next: u64,
    /// Grants handed to a waiter (test counters).
    granted: u64,
}

impl State {
    fn can_take(&self, v: &str) -> Option<Kind> {
        self.counts.can_take(v)
    }

    fn charge(&mut self, v: &Arc<str>, kind: Kind) {
        self.counts.charge(v, kind);
    }

    fn uncharge(&mut self, v: &str, kind: Kind) {
        self.counts.uncharge(v, kind);
    }

    /// Removes waiter `seq` from both queues.
    fn unqueue(&mut self, seq: u64) -> Option<Waiter> {
        let w = self.waiters.remove(&seq)?;
        if let Some(set) = self.by_provider.get_mut(&w.provider) {
            set.remove(&seq);
            if set.is_empty() {
                self.by_provider.remove(&w.provider);
            }
        }
        Some(w)
    }

    /// The oldest waiter of `v`.
    fn oldest_of(&self, v: &str) -> Option<u64> {
        self.by_provider.get(v).and_then(|s| s.first().copied())
    }

    fn oldest(&self) -> Option<u64> {
        self.waiters.first_key_value().map(|(k, _)| *k)
    }

    /// Hands a permit of `kind` (charged to the waiter's provider) to
    /// waiter `seq`; false when that waiter is gone (its receiver
    /// dropped: the permit stays with the caller).
    fn hand(&mut self, seq: u64, kind: Kind) -> bool {
        let Some(w) = self.unqueue(seq) else {
            return false;
        };
        if w.tx.send(kind).is_err() {
            return false;
        }
        self.granted = self.granted.saturating_add(1);
        true
    }

    /// A permit of `v`'s given back: to `v`'s oldest waiter (a reserve
    /// permit) or the oldest of all (a shared one), else back to the pool.
    /// Bounded by the queues' lengths (a gone waiter is skipped).
    fn release(&mut self, v: &str, kind: Kind) {
        loop {
            let next = match kind {
                Kind::Reserve => self.oldest_of(v),
                Kind::Shared => self.oldest(),
            };
            let Some(seq) = next else { break };
            if self.hand(seq, kind) {
                return;
            }
        }
        self.uncharge(v, kind);
        // Only with the hard bound (more than 47 providers holding
        // permits): a freed reserve permit lets a waiter take its own
        // reserve: the oldest if it can, else (its reserve spent, the
        // shared ones gone) the oldest whose provider has one left (m1).
        while let Some((seq, p, k)) = self.next_taker() {
            self.charge(&p, k);
            if !self.hand(seq, k) {
                self.uncharge(&p, k);
            }
        }
    }

    /// The waiter to serve from the pool itself, with what it takes: the
    /// oldest if it can take anything, else the oldest of a provider below
    /// its reserve (a scan of the waiting providers: only at the hard
    /// bound).
    fn next_taker(&self) -> Option<(u64, Arc<str>, Kind)> {
        let seq = self.oldest()?;
        let head = self.waiters.get(&seq).map(|w| w.provider.clone())?;
        if let Some(k) = self.can_take(&head) {
            return Some((seq, head, k));
        }
        let (seq, p) = self
            .by_provider
            .iter()
            .filter(|(p, _)| self.counts.reserve_of(p) < self.counts.caps.reserve)
            .filter_map(|(p, s)| s.first().map(|seq| (*seq, p.clone())))
            .min_by_key(|(seq, _)| *seq)?;
        let k = self.can_take(&p)?;
        Some((seq, p, k))
    }
}

struct Inner {
    state: Mutex<State>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A header reader's permit (RAII: given back on drop, also when its task
/// unwinds), with the connection's header-stage [`Entry`] (its governor
/// charge and the entry given back just before the permit itself).
pub(crate) struct Permit {
    inner: Arc<Inner>,
    provider: Arc<str>,
    kind: Kind,
    /// None only for a permit taken without the stage's cap (tests, the
    /// memory sum's sizes).
    stage: Option<Entry>,
    /// Task M: the permit's charge with the governor (given back with it).
    charge: Option<crate::governor::Charge>,
}

impl Permit {
    /// Taken from its provider's own reserve.
    pub(crate) fn reserved(&self) -> bool {
        self.kind == Kind::Reserve
    }

    /// The provider it was taken for.
    pub(crate) fn provider(&self) -> &Arc<str> {
        &self.provider
    }

    /// Holds `c` until the permit goes back.
    pub(crate) fn hold(&mut self, c: crate::governor::Charge) {
        self.charge = Some(c);
    }
}

impl std::fmt::Debug for Permit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Permit")
            .field("provider", &self.provider)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        // The governor charge and the stage entry go back first, so the
        // waiter handed this permit (woken inside `release`) never meets
        // bytes or a stage place that are already on their way back.
        drop(self.charge.take());
        drop(self.stage.take());
        self.inner.lock().release(&self.provider, self.kind);
    }
}

/// The header stage's counts.
struct StageInner {
    counts: Mutex<Counts>,
}

impl StageInner {
    fn lock(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A connection's place at the header stage (RAII: given back on drop,
/// also when its task unwinds). Held from right after the provider cap
/// until its header permit goes back.
pub(crate) struct Entry {
    inner: Arc<StageInner>,
    provider: Arc<str>,
    kind: Kind,
    /// Task M: the connection's charge with the governor while it is at
    /// the stage (given back with the entry).
    charge: Option<crate::governor::Charge>,
}

impl Entry {
    /// Taken from its provider's own reserve.
    pub(crate) fn reserved(&self) -> bool {
        self.kind == Kind::Reserve
    }

    /// Holds `c` until the entry goes back.
    pub(crate) fn hold(&mut self, c: crate::governor::Charge) {
        self.charge = Some(c);
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.inner.lock().uncharge(&self.provider, self.kind);
    }
}

/// The header stage's cap (see the module docs): never waits.
#[derive(Clone)]
pub(crate) struct HeaderStage {
    inner: Arc<StageInner>,
}

impl std::fmt::Debug for HeaderStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderStage").finish_non_exhaustive()
    }
}

impl HeaderStage {
    /// `entries` header-stage connections at once (0 =
    /// [`HEADER_STAGE_CAP`]).
    pub(crate) fn new(entries: usize) -> HeaderStage {
        let entries = if entries == 0 {
            HEADER_STAGE_CAP
        } else {
            entries
        };
        HeaderStage {
            inner: Arc::new(StageInner {
                counts: Mutex::new(Counts::new(Caps::for_stage(entries))),
            }),
        }
    }

    /// An entry for a connection of `provider` now: its reserve while it
    /// has one left, else a shared one, never past the cap; None: refuse
    /// it (`busy`).
    /// Task M trim: the listener's own `Arc<str>` is shared, not copied.
    pub(crate) fn try_enter(&self, provider: impl Into<Arc<str>>) -> Option<Entry> {
        let provider: Arc<str> = provider.into();
        let mut c = self.inner.lock();
        let kind = c.can_take(&provider)?;
        c.charge(&provider, kind);
        drop(c);
        Some(Entry {
            inner: self.inner.clone(),
            provider,
            kind,
            charge: None,
        })
    }

    /// The connections at the header stage now.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn in_use(&self) -> usize {
        self.inner.lock().used
    }

    /// The per-provider entries (0 once nothing is at the stage).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn entries(&self) -> usize {
        self.inner.lock().reserve.len()
    }

    #[cfg(test)]
    fn caps(&self) -> Caps {
        self.inner.lock().caps
    }
}

/// A queued waiter; dropping it (a timeout, the task gone) leaves the
/// queue, or gives back a permit that was handed to it meanwhile.
pub(crate) struct Wait {
    inner: Arc<Inner>,
    provider: Arc<str>,
    seq: u64,
    rx: oneshot::Receiver<Kind>,
    done: bool,
}

impl Drop for Wait {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut st = self.inner.lock();
        if st.unqueue(self.seq).is_none() {
            // Handed a permit after all: give it back.
            if let Ok(kind) = self.rx.try_recv() {
                st.release(&self.provider, kind);
            }
        }
    }
}

/// The header readers' pool (see the module docs).
#[derive(Clone)]
pub(crate) struct HeaderPool {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for HeaderPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderPool").finish_non_exhaustive()
    }
}

impl HeaderPool {
    /// `permits` readers at once (0 = [`HEADER_POOL`]).
    pub(crate) fn new(permits: usize) -> HeaderPool {
        let permits = if permits == 0 { HEADER_POOL } else { permits };
        HeaderPool {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    counts: Counts::new(Caps::for_permits(permits)),
                    waiters: BTreeMap::new(),
                    by_provider: HashMap::new(),
                    next: 0,
                    granted: 0,
                }),
            }),
        }
    }

    fn permit(&self, provider: Arc<str>, kind: Kind) -> Permit {
        Permit {
            inner: self.inner.clone(),
            provider,
            kind,
            stage: None,
            charge: None,
        }
    }

    /// A permit for a connection of `provider` now, or a place in the
    /// queue (left when the error is dropped).
    pub(crate) fn try_take(&self, provider: impl Into<Arc<str>>) -> Result<Permit, Wait> {
        let provider: Arc<str> = provider.into();
        let mut st = self.inner.lock();
        if let Some(k) = st.can_take(&provider) {
            st.charge(&provider, k);
            drop(st);
            return Ok(self.permit(provider, k));
        }
        let (tx, rx) = oneshot::channel();
        let seq = st.next;
        st.next = st.next.wrapping_add(1);
        st.waiters.insert(
            seq,
            Waiter {
                provider: provider.clone(),
                tx,
            },
        );
        st.by_provider
            .entry(provider.clone())
            .or_default()
            .insert(seq);
        drop(st);
        Err(Wait {
            inner: self.inner.clone(),
            provider,
            seq,
            rx,
            done: false,
        })
    }

    /// A permit for a connection of `provider`, waiting (holding nothing)
    /// until `deadline` at most (None: no deadline); None when the
    /// deadline passed first.
    pub(crate) async fn acquire(
        &self,
        provider: impl Into<Arc<str>>,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<Permit> {
        let mut wait = match self.try_take(provider) {
            Ok(p) => return Some(p),
            Err(w) => w,
        };
        let got = match deadline {
            Some(d) => tokio::time::timeout_at(d, &mut wait.rx).await.ok()?,
            None => (&mut wait.rx).await,
        };
        let kind = got.ok()?;
        wait.done = true;
        Some(self.permit(wait.provider.clone(), kind))
    }

    /// [`HeaderPool::acquire`] for the connection holding `stage` (its
    /// provider's): the entry goes into the permit, so both go back
    /// together; with no permit by `deadline` the entry is dropped here.
    pub(crate) async fn acquire_entered(
        &self,
        stage: Entry,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<Permit> {
        let mut p = self.acquire(stage.provider.clone(), deadline).await?;
        p.stage = Some(stage);
        Some(p)
    }

    /// The permits taken now.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn in_use(&self) -> usize {
        self.inner.lock().counts.used
    }

    /// The connections waiting now.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn waiting(&self) -> usize {
        self.inner.lock().waiters.len()
    }

    /// The per-provider entries (0 once every permit is back and nobody
    /// waits).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn entries(&self) -> usize {
        let st = self.inner.lock();
        st.counts.reserve.len().saturating_add(st.by_provider.len())
    }

    #[cfg(test)]
    fn caps(&self) -> Caps {
        self.inner.lock().counts.caps
    }

    #[cfg(test)]
    fn granted(&self) -> u64 {
        self.inner.lock().granted
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::as_conversions,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    #[test]
    fn the_default_pool() {
        let c = HeaderPool::new(0).caps();
        assert_eq!(c.permits, 1024);
        assert_eq!(c.reserve, 8);
        assert_eq!(c.shared, 1024 - 8 * 47);
        assert_eq!(c.permits * HEADER_BUFFER, 4 << 20);
        assert_eq!(Caps::for_permits(94).reserve, 1);
        assert_eq!(Caps::for_permits(93).reserve, 0);
    }

    fn take(p: &HeaderPool, v: &str) -> Option<Permit> {
        p.try_take(v).ok()
    }

    // The bound: never more than P permits, whoever asks; a provider
    // holding nothing still gets its reserve with the shared ones gone.
    #[test]
    fn never_past_the_pool_and_the_reserve_holds() {
        let p = HeaderPool::new(94); // R 1, S 47
        let mut held = Vec::new();
        for i in 0..60 {
            if let Some(x) = take(&p, if i % 2 == 0 { "a" } else { "b" }) {
                held.push(x);
            }
        }
        assert_eq!(held.len(), 49, "a's and b's reserve + the 47 shared");
        assert_eq!(p.in_use(), 49);
        assert_eq!(p.waiting(), 0, "try_take's waits were dropped");
        held.push(take(&p, "c").expect("c's reserve"));
        assert!(take(&p, "c").is_none(), "c: reserve spent, shared full");
        drop(held);
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.entries(), 0);
    }

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // No herd: N waiters, K permits freed: exactly K grants, the oldest
    // first, and at most K wakeups.
    #[test]
    fn k_releases_wake_k_waiters_oldest_first() {
        let p = HeaderPool::new(2); // no reserve, 2 shared
        let mut held: Vec<Permit> = vec![take(&p, "a").unwrap(), take(&p, "a").unwrap()];
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut futs: Vec<Pin<Box<dyn Future<Output = Option<Permit>>>>> = Vec::new();
        for i in 0..200 {
            let p = p.clone();
            let v = format!("v{}", i % 7);
            futs.push(Box::pin(async move { p.acquire(v.as_str(), None).await }));
        }
        for f in &mut futs {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(p.waiting(), 200);
        for _ in 0..2 {
            drop(held.pop());
        }
        // A permit handed on is handed on again when dropped.
        let mut got = Vec::new();
        for (i, f) in futs.iter_mut().enumerate() {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                got.push((i, r.expect("a permit")));
            }
        }
        assert_eq!(got.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(p.granted(), 2);
        assert!(wakes.0.load(Ordering::SeqCst) <= 2, "at most K wakeups");
        drop(got);
        assert_eq!(p.granted(), 4, "each freed permit goes to the next waiter");
        assert_eq!(p.in_use(), 2);
        drop(futs);
        assert_eq!(
            p.in_use(),
            0,
            "the permits handed to dropped waiters came back"
        );
        assert_eq!(p.waiting(), 0);
        assert_eq!(p.entries(), 0);
    }

    /// A spawned task's result within 5 s (a mutant fails, never hangs).
    async fn within<T>(h: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("within 5 s")
            .unwrap()
    }

    // A freed reserve permit goes to its own provider's oldest waiter;
    // a freed shared one to the oldest waiter of all. b queues strictly
    // first (m3), so a mutant handing a reserve permit to the oldest
    // waiter of all fails here instead of hanging.
    #[tokio::test]
    async fn a_reserve_permit_stays_with_its_provider() {
        let p = HeaderPool::new(96); // R 1, S 49
        let ra = take(&p, "a").unwrap();
        let mut shared: Vec<Permit> = (0..49).map(|_| take(&p, "a").unwrap()).collect();
        let rb = take(&p, "b").unwrap();
        let wb = tokio::spawn({
            let p = p.clone();
            async move { p.acquire("b", None).await }
        });
        while p.waiting() != 1 {
            tokio::task::yield_now().await;
        }
        let wa = tokio::spawn({
            let p = p.clone();
            async move { p.acquire("a", None).await }
        });
        while p.waiting() != 2 {
            tokio::task::yield_now().await;
        }
        drop(ra); // a's reserve: to a, though b waited longer
        let a = within(wa).await.unwrap();
        assert_eq!(a.kind, Kind::Reserve);
        assert_eq!(p.waiting(), 1);
        drop(shared.pop()); // shared: to the oldest, b
        let b = within(wb).await.unwrap();
        assert_eq!(b.kind, Kind::Shared);
        drop((a, b, rb, shared));
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.entries(), 0);
    }

    // A wait ends at its deadline with nothing, and leaves the queue.
    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_at_the_deadline() {
        let p = HeaderPool::new(1);
        let held = take(&p, "a").unwrap();
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(5);
        assert!(p.acquire("b", Some(deadline)).await.is_none());
        assert_eq!(tokio::time::Instant::now(), deadline);
        assert_eq!(p.waiting(), 0);
        drop(held);
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.entries(), 0);
    }

    // The hard bound (M2's shape for the pool): more than 47 providers
    // holding reserve permits can't push past P; the oldest waiter takes
    // its own reserve once one is freed.
    #[tokio::test]
    async fn past_47_providers_the_hard_bound_holds() {
        let p = HeaderPool::new(1024); // R 8, S 648
        let mut held = Vec::new();
        for _ in 0..648 {
            held.push(take(&p, "v0").unwrap()); // its 8 reserve + 640 shared
        }
        for v in 1..=47 {
            for _ in 0..8 {
                held.push(take(&p, &format!("v{v}")).unwrap());
            }
        }
        // v0 holds 8 reserve + 640 shared, 47 more providers 8 each: P,
        // with 8 shared permits still free.
        assert_eq!(p.in_use(), 1024);
        assert!(
            take(&p, "v48").is_none(),
            "past P: refused though v48 holds nothing"
        );
        let w = tokio::spawn({
            let p = p.clone();
            async move { p.acquire("v48", None).await }
        });
        while p.waiting() != 1 {
            tokio::task::yield_now().await;
        }
        drop(held.pop()); // v47's reserve, nobody of v47 waits
        let got = w.await.unwrap().unwrap();
        assert_eq!(got.kind, Kind::Reserve);
        assert_eq!(p.in_use(), 1024);
        drop((got, held));
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.entries(), 0);
    }

    #[test]
    fn the_default_stage() {
        let c = HeaderStage::new(0).caps();
        assert_eq!(c.permits, 2048);
        assert_eq!(c.reserve, 16);
        assert_eq!(c.shared, 2048 - 16 * 47);
        assert_eq!(Caps::for_stage(94).reserve, 1);
        assert_eq!(Caps::for_stage(93).reserve, 0);
    }

    // C1: never more than the cap at the header stage, whoever asks; one
    // provider reaches its reserve + every shared place, each other
    // provider (up to 47) still its reserve; past 47 providers the hard
    // bound refuses even a provider holding nothing. Every refusal takes
    // nothing. RED with no cap or no reserve.
    #[test]
    fn the_stage_never_passes_its_cap_and_the_reserve_holds() {
        let s = HeaderStage::new(0);
        let mut held = Vec::new();
        let mut refused = 0;
        // p0 floods: its 16 + the 1296 shared, then refused.
        for _ in 0..2000 {
            match s.try_enter("p0") {
                Some(e) => held.push(e),
                None => refused += 1,
            }
            assert!(s.in_use() <= 2048);
        }
        assert_eq!(held.len(), 16 + 1296);
        assert_eq!(refused, 2000 - 1312);
        // 46 more providers, 20 tries each: 16 of their own each.
        for v in 1..=46 {
            let id = format!("p{v}");
            let mut got = 0;
            for _ in 0..20 {
                if let Some(e) = s.try_enter(id.as_str()) {
                    held.push(e);
                    got += 1;
                }
                assert!(s.in_use() <= 2048);
            }
            assert_eq!(got, 16, "{id}: its reserve, however p0 floods");
        }
        assert_eq!(s.in_use(), 2048, "the cap, exactly");
        assert!(s.try_enter("p47").is_none(), "the hard bound");
        assert_eq!(s.in_use(), 2048);
        // One back: the next try anywhere takes it.
        drop(held.pop());
        held.push(s.try_enter("p47").expect("the freed place"));
        assert_eq!(s.in_use(), 2048);
        drop(held);
        assert_eq!(s.in_use(), 0);
        assert_eq!(s.entries(), 0);
    }

    // C1: the entry goes into the permit and back with it; a wait that
    // ends at its deadline gives the entry back too.
    #[tokio::test(start_paused = true)]
    async fn the_stage_entry_rides_with_the_permit() {
        let s = HeaderStage::new(94);
        let p = HeaderPool::new(1);
        let got = p
            .acquire_entered(s.try_enter("a").unwrap(), None)
            .await
            .unwrap();
        assert_eq!((s.in_use(), p.in_use()), (1, 1));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let w = p.acquire_entered(s.try_enter("b").unwrap(), Some(deadline));
        assert!(w.await.is_none(), "no permit by the deadline");
        assert_eq!(s.in_use(), 1, "b's entry went back with its wait");
        drop(got);
        assert_eq!((s.in_use(), p.in_use()), (0, 0));
        assert_eq!((s.entries(), p.entries()), (0, 0));
    }

    // m1: at the hard bound, a freed reserve permit nobody of its own
    // provider waits for goes to the oldest waiter that can take one,
    // though the queue's head can't (its reserve spent, the shared ones
    // gone). RED with the refill stopping at the head: x waits on.
    #[tokio::test]
    async fn the_hard_bound_refill_passes_a_head_that_cannot_take() {
        let p = HeaderPool::new(94); // R 1, S 47
        let mut held = Vec::new();
        for _ in 0..48 {
            held.push(take(&p, "big").unwrap()); // its reserve + every shared
        }
        for v in 1..=46 {
            held.push(take(&p, &format!("v{v}")).unwrap());
        }
        assert_eq!(p.in_use(), 94, "P: the hard bound");
        let wbig = tokio::spawn({
            let p = p.clone();
            async move { p.acquire("big", None).await }
        });
        while p.waiting() != 1 {
            tokio::task::yield_now().await;
        }
        let wx = tokio::spawn({
            let p = p.clone();
            async move { p.acquire("x", None).await }
        });
        while p.waiting() != 2 {
            tokio::task::yield_now().await;
        }
        drop(held.pop()); // v46's reserve; nobody of v46 waits
        let x = within(wx).await.expect("x's own reserve");
        assert_eq!(x.kind, Kind::Reserve);
        assert_eq!(p.waiting(), 1, "big still waits: nothing it can take");
        assert_eq!(p.in_use(), 94);
        drop(held.pop()); // v45's: big still can't take, nobody else waits
        assert_eq!(p.in_use(), 93);
        assert_eq!(p.waiting(), 1);
        drop(held.swap_remove(1)); // a shared one of big's: to big
        let big = within(wbig).await.unwrap();
        assert_eq!(big.kind, Kind::Shared);
        drop((x, big, held));
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.entries(), 0);
    }

    /// What the waiter's waker saw when it was woken (the permit handed
    /// to it, inside the old permit's drop).
    struct Seen {
        gov: Arc<crate::governor::Governor>,
        stage: HeaderStage,
        at_wake: Mutex<Option<(usize, usize)>>,
    }
    impl Wake for Seen {
        fn wake(self: Arc<Self>) {
            let now = (
                self.gov.used(crate::governor::Role::Edge),
                self.stage.in_use(),
            );
            *self.at_wake.lock().unwrap() = Some(now);
        }
    }

    // A-m1: a permit handed to the next waiter carries none of the old
    // holder's governor charge or stage entry: both are given back
    // before the waiter is woken, so its own permit charge (edge/mod.rs)
    // is never refused by bytes that are already going back.
    #[test]
    fn a_handed_permit_frees_the_holders_charge_and_stage_first() {
        use crate::governor::{Governor, Role};
        let gov = Governor::new();
        let p = HeaderPool::new(1); // no reserve, 1 shared
        let stage = HeaderStage::new(0);
        let a: Arc<str> = Arc::from("a");
        let mut entry = stage.try_enter(a.clone()).unwrap();
        entry.hold(gov.charge(Role::Edge, Some(&a), 1000, false).unwrap());
        let mut held = take(&p, "a").unwrap();
        held.stage = Some(entry);
        held.hold(gov.charge(Role::Edge, Some(&a), 5000, false).unwrap());
        assert_eq!(gov.used(Role::Edge), 6000);
        assert_eq!(stage.in_use(), 1);

        let seen = Arc::new(Seen {
            gov: gov.clone(),
            stage: stage.clone(),
            at_wake: Mutex::new(None),
        });
        let waker = Waker::from(seen.clone());
        let mut cx = Context::from_waker(&waker);
        let mut fut = Box::pin({
            let p = p.clone();
            async move { p.acquire("b", None).await }
        });
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        drop(held);
        assert_eq!(
            *seen.at_wake.lock().unwrap(),
            Some((0, 0)),
            "(governor edge bytes, stage entries) when the waiter was woken"
        );
        let Poll::Ready(Some(b)) = fut.as_mut().poll(&mut cx) else {
            panic!("b was handed the permit");
        };
        drop(b);
        assert_eq!(p.in_use(), 0);
    }
}
