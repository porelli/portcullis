//! bridge.go `Reconcile`, `Run`, `Close`, `DropUser`, `drop`,
//! `trackLocked`, `forgetLocked`, `evict`: sessions kept in line with the
//! populations (Review Focus 1, 5). A person no longer in the population
//! (or past their expiring time), a resource gone or no longer a
//! companion, or one whose upstream or identity changed closes the
//! sessions concerned; idle pooled links go too.

use std::sync::Arc;
use std::time::Duration;

use super::identity::lookup_url;
use super::serve::{addr, lock, Bridge, Key, St};
use super::upstream::{fingerprint, Link};
use super::MAX_SESSIONS_PER_KEY;
use crate::config::{Snapshot, KIND_COMPANION};
use crate::mcpsdk::server::ServerSession;

impl Bridge {
    /// `trackLocked`: registers a downstream session of k (at its
    /// initialize, or at its first forwarded call) and returns the
    /// sessions evicted past [`MAX_SESSIONS_PER_KEY`], oldest first, for
    /// the caller to close after unlocking. A waiter forgets the session
    /// when it ends.
    pub(crate) fn track_locked(
        &self,
        st: &mut St,
        k: &Key,
        ss: &Arc<ServerSession>,
    ) -> Vec<Arc<ServerSession>> {
        let a = addr(ss);
        if st.owners.contains_key(&a) {
            return Vec::new();
        }
        st.owners.insert(a, (Arc::clone(ss), k.clone()));
        let order = st.order.entry(k.clone()).or_default();
        order.push(Arc::clone(ss));
        let mut evicted = Vec::new();
        while order.len() > MAX_SESSIONS_PER_KEY {
            evicted.push(order.remove(0));
        }
        let (b, ss2) = (self.clone(), Arc::clone(ss));
        tokio::spawn(async move {
            ss2.wait_closed().await;
            let l = {
                let mut st = lock(&b.0.st);
                let l = st.sessions.get(&addr(&ss2)).map(|s| s.link.clone());
                forget_locked(&mut st, &ss2);
                l
            };
            if let Some(l) = l {
                l.close().await;
            }
        });
        evicted
    }

    /// `evict`: closes evicted downstream sessions and their upstream
    /// sessions.
    pub(crate) async fn evict(&self, victims: Vec<Arc<ServerSession>>) {
        for ss in victims {
            let l = {
                let mut st = lock(&self.0.st);
                let l = st.sessions.get(&addr(&ss)).map(|s| s.link.clone());
                forget_locked(&mut st, &ss);
                l
            };
            if let Some(l) = l {
                l.close().await;
            }
            ss.close().await;
        }
    }

    /// `liveSessions`: the tracked downstream sessions of a key (tests).
    pub fn live_sessions(&self, user: &str, url: &str) -> usize {
        let k = Key {
            user: user.to_string(),
            url: url.to_string(),
        };
        lock(&self.0.st).order.get(&k).map_or(0, Vec::len)
    }

    /// `livePooled`: a person's live upstream links (tests).
    pub fn live_pooled(&self, user: &str) -> usize {
        let st = lock(&self.0.st);
        let pooled = st
            .pooled
            .iter()
            .filter(|(k, l)| k.user == user && !l.is_closed())
            .count();
        let sessions = st
            .sessions
            .values()
            .filter(|s| s.key.user == user && !s.link.is_closed())
            .count();
        pooled.saturating_add(sessions)
    }

    /// Test hook (bridge_4_test.go's `h.b.states` and `h.b.now()`): the
    /// gate's request-state store and the bridge's clock.
    #[cfg(feature = "test-hooks")]
    pub fn gate_states(&self) -> (&super::gatestate::States, gocompat::gotime::Time) {
        (&self.0.states, self.now())
    }

    /// `DropUser`: closes all of the person's sessions: pooled upstream
    /// sessions, downstream sessions and their upstream sessions.
    pub async fn drop_user(&self, user: &str) {
        self.drop_matching(|k| k.user == user).await;
    }

    async fn drop_matching(&self, matches: impl Fn(&Key) -> bool) {
        let mut links: Vec<Link> = Vec::new();
        let mut downs: Vec<Arc<ServerSession>> = Vec::new();
        {
            let mut st = lock(&self.0.st);
            let keys: Vec<Key> = st.pooled.keys().filter(|k| matches(k)).cloned().collect();
            for k in keys {
                if let Some(l) = st.pooled.remove(&k) {
                    links.push(l);
                }
            }
            let ids: Vec<usize> = st
                .sessions
                .iter()
                .filter(|(_, s)| matches(&s.key))
                .map(|(a, _)| *a)
                .collect();
            for a in ids {
                if let Some(s) = st.sessions.remove(&a) {
                    links.push(s.link);
                }
            }
            for (ss, k) in st.owners.values() {
                if matches(k) {
                    downs.push(Arc::clone(ss));
                }
            }
            let keys: Vec<Key> = st.entries.keys().filter(|k| matches(k)).cloned().collect();
            for k in keys {
                if let Some(e) = st.entries.remove(&k) {
                    downs.extend(e.server.sessions());
                }
            }
        }
        for l in links {
            l.close().await;
        }
        for ss in downs {
            ss.close().await;
        }
    }

    /// `Reconcile`: compares every session with the current snapshot.
    pub async fn reconcile(&self) {
        let sn = self.snapshot();
        let now = self.now();
        let gone = |sn: &Option<Arc<Snapshot>>, k: &Key| -> bool {
            let Some(s) = sn
                .as_ref()
                .filter(|s| s.err.is_none() && !s.off && s.file.is_some())
            else {
                return true;
            };
            lookup_url(s, &k.url)
                .is_none_or(|r| r.kind != KIND_COMPANION || !r.member(&k.user, now))
        };
        let fp_of = |k: &Key| -> Option<String> {
            sn.as_ref()
                .and_then(|s| lookup_url(s, &k.url))
                .map(|r| fingerprint(&r))
        };
        let idle_ns = i64::try_from(self.0.idle_timeout.as_nanos()).unwrap_or(i64::MAX);
        let mut stale: Vec<Link> = Vec::new();
        {
            let mut st = lock(&self.0.st);
            st.last_sn = sn.clone();
            st.reconciled = true;
            let keys: Vec<Key> = st.pooled.keys().cloned().collect();
            for k in keys {
                if gone(&sn, &k) {
                    continue; // dropped below
                }
                let Some(l) = st.pooled.get(&k) else {
                    continue;
                };
                let idle = l
                    .idle_since()
                    .is_some_and(|t| super::sub_ns(now, t) > idle_ns);
                if idle || fp_of(&k).as_deref() != Some(l.fingerprint()) {
                    if let Some(l) = st.pooled.remove(&k) {
                        stale.push(l);
                    }
                }
            }
            let ids: Vec<usize> = st
                .sessions
                .iter()
                .filter(|(_, s)| {
                    !gone(&sn, &s.key) && fp_of(&s.key).as_deref() != Some(s.link.fingerprint())
                })
                .map(|(a, _)| *a)
                .collect();
            for a in ids {
                if let Some(s) = st.sessions.remove(&a) {
                    stale.push(s.link);
                }
            }
        }
        for l in stale {
            l.close().await;
        }
        self.drop_matching(|k| gone(&sn, k)).await;
    }

    /// `Run`: reconciles on every snapshot change (checked every second)
    /// and once a minute for expiries and idle sessions, until Close.
    pub async fn run(&self, every: Duration) {
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now()
                .checked_add(every)
                .unwrap_or_else(tokio::time::Instant::now),
            every,
        );
        let mut last: Option<gocompat::gotime::Time> = None;
        loop {
            tokio::select! {
                () = self.0.stop.done() => return,
                _ = tick.tick() => {}
            }
            let changed = {
                let st = lock(&self.0.st);
                let cur = self.snapshot();
                !st.reconciled || !same_snapshot(&cur, &st.last_sn)
            };
            let minute = last.is_none_or(|t| super::sub_ns(self.now(), t) > 60_000_000_000);
            if changed || minute {
                self.reconcile().await;
                last = Some(self.now());
            }
        }
    }

    /// `Close`: stops Run and closes every session.
    pub async fn close(&self) {
        self.0.stop.cancel();
        self.drop_matching(|_| true).await;
    }
}

/// `b.cfg.Snapshot() != b.lastSn` (pointer equality).
fn same_snapshot(a: &Option<Arc<Snapshot>>, b: &Option<Arc<Snapshot>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// `forgetLocked`.
pub(crate) fn forget_locked(st: &mut St, ss: &Arc<ServerSession>) {
    let a = addr(ss);
    st.sessions.remove(&a);
    if let Some((_, k)) = st.owners.remove(&a) {
        if let Some(order) = st.order.get_mut(&k) {
            order.retain(|s| addr(s) != a);
            if order.is_empty() {
                st.order.remove(&k);
            }
        }
    }
}
