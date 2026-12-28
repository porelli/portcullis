//! The connection caps (edge.go `take*` / `drop*`, contract §16): per
//! provider from accept to close, per user and per client address for
//! admitted connections. A count is held by a guard, released on drop (a
//! panicking connection task releases it too).
//!
//! Rust only (Task 10S, deny-side class `edge-user-cap-per-provider`):
//! a fourth table counts a user's admitted connections per provider, so
//! one provider can take at most [`per_provider_user_cap`] of the user's
//! Go-wide cap. Its entries are bounded by the sessions (one per admitted
//! connection at most), which the provider caps already bound.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Default)]
struct Counts {
    per_prov: HashMap<String, i64>,
    per_client: HashMap<(String, Ipv4Addr), i64>,
    per_user: HashMap<String, i64>,
    per_prov_user: HashMap<(String, String), i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Provider(String),
    Client(String, Ipv4Addr),
    User(String),
    ProviderUser(String, String),
}

/// The per-(provider, user) share of the user cap (Rust only, Task 10S):
/// `max(user / 2, min(client, user))` of the effective caps (after
/// `capOr`'s defaults). 64 at the defaults (128 / 32). It is never below
/// one client address's own cap, so it never refuses before a single
/// device could, and never above the user cap; at least 1 for caps of at
/// least 1.
pub fn per_provider_user_cap(user_cap: i64, client_cap: i64) -> i64 {
    let half = user_cap.checked_div(2).unwrap_or(0);
    half.max(client_cap.min(user_cap))
}

/// The cap tables under one lock (Go's `capMu`).
#[derive(Debug, Default)]
pub(crate) struct Caps {
    counts: Arc<Mutex<Counts>>,
}

/// One counted connection; dropping it gives the count back.
#[derive(Debug)]
pub(crate) struct Held {
    counts: Arc<Mutex<Counts>>,
    key: Key,
}

fn lock(m: &Mutex<Counts>) -> MutexGuard<'_, Counts> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn table<'a>(c: &'a mut Counts, k: &Key) -> (&'a mut i64, bool) {
    // (the entry, whether it was absent)
    match k {
        Key::Provider(p) => entry(&mut c.per_prov, p.clone()),
        Key::Client(p, a) => entry(&mut c.per_client, (p.clone(), *a)),
        Key::User(u) => entry(&mut c.per_user, u.clone()),
        Key::ProviderUser(p, u) => entry(&mut c.per_prov_user, (p.clone(), u.clone())),
    }
}

fn entry<K: std::hash::Hash + Eq>(m: &mut HashMap<K, i64>, k: K) -> (&mut i64, bool) {
    let fresh = !m.contains_key(&k);
    (m.entry(k).or_insert(0), fresh)
}

fn remove(c: &mut Counts, k: &Key) {
    match k {
        Key::Provider(p) => {
            c.per_prov.remove(p);
        }
        Key::Client(p, a) => {
            c.per_client.remove(&(p.clone(), *a));
        }
        Key::User(u) => {
            c.per_user.remove(u);
        }
        Key::ProviderUser(p, u) => {
            c.per_prov_user.remove(&(p.clone(), u.clone()));
        }
    }
}

impl Caps {
    /// Go's `take*`: one more of `key` unless it is at `limit` (then
    /// nothing is counted).
    fn take(&self, key: Key, limit: i64) -> Option<Held> {
        let mut g = lock(&self.counts);
        let (n, fresh) = table(&mut g, &key);
        if *n >= limit {
            if fresh {
                remove(&mut g, &key);
            }
            return None;
        }
        *n = n.saturating_add(1);
        drop(g);
        Some(Held {
            counts: self.counts.clone(),
            key,
        })
    }

    pub(crate) fn take_provider(&self, provider: &str, limit: i64) -> Option<Held> {
        self.take(Key::Provider(provider.to_string()), limit)
    }

    pub(crate) fn take_client(&self, provider: &str, client: Ipv4Addr, limit: i64) -> Option<Held> {
        self.take(Key::Client(provider.to_string(), client), limit)
    }

    pub(crate) fn take_user(&self, user: &str, limit: i64) -> Option<Held> {
        self.take(Key::User(user.to_string()), limit)
    }

    /// Rust only (Task 10S): one more of `user`'s connections through
    /// `provider` unless that pair is at `limit`.
    pub(crate) fn take_provider_user(
        &self,
        provider: &str,
        user: &str,
        limit: i64,
    ) -> Option<Held> {
        self.take(
            Key::ProviderUser(provider.to_string(), user.to_string()),
            limit,
        )
    }

    /// A (provider, user) pair's count now.
    pub(crate) fn provider_user(&self, provider: &str, user: &str) -> i64 {
        lock(&self.counts)
            .per_prov_user
            .get(&(provider.to_string(), user.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// The per-(provider, user) table's entries.
    pub(crate) fn provider_user_entries(&self) -> usize {
        lock(&self.counts).per_prov_user.len()
    }

    /// A provider's count now (Go's `perProv[provider]`).
    pub(crate) fn provider(&self, provider: &str) -> i64 {
        lock(&self.counts)
            .per_prov
            .get(provider)
            .copied()
            .unwrap_or(0)
    }

    /// The entries of the four tables.
    pub(crate) fn entries(&self) -> usize {
        let g = lock(&self.counts);
        g.per_prov
            .len()
            .saturating_add(g.per_client.len())
            .saturating_add(g.per_user.len())
            .saturating_add(g.per_prov_user.len())
    }
}

impl Drop for Held {
    /// Go's `drop*`: one less; the entry goes at zero.
    fn drop(&mut self) {
        let mut g = lock(&self.counts);
        let (n, _) = table(&mut g, &self.key);
        *n = n.saturating_sub(1);
        if *n <= 0 {
            remove(&mut g, &self.key);
        }
    }
}

/// relieve's choice (edge.go): the user with the most sessions, ties to
/// the smallest name (Go's byte-wise string `<`); `None` without
/// sessions.
pub(crate) fn heaviest<'a>(users: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for u in users {
        let c = counts.entry(u).or_insert(0);
        *c = c.saturating_add(1);
    }
    let mut best: Option<(&str, i64)> = None;
    for (u, c) in counts {
        best = match best {
            Some((bu, bc)) if c < bc || (c == bc && u >= bu) => Some((bu, bc)),
            _ => Some((u, c)),
        };
    }
    best.map(|(u, _)| u)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn heaviest_ties_to_the_smallest_bytes() {
        assert_eq!(heaviest(["b", "a", "b", "a"].into_iter()), Some("a"));
        assert_eq!(heaviest(["alice", "Alice"].into_iter()), Some("Alice"));
        assert_eq!(heaviest(["é", "z"].into_iter()), Some("z"));
        assert_eq!(heaviest(["z", "z", "a"].into_iter()), Some("z"));
        assert_eq!(heaviest([].into_iter()), None);
    }

    #[test]
    fn caps_count_and_release() {
        let c = Caps::default();
        let a = c.take_provider("p", 2).unwrap();
        let b = c.take_provider("p", 2).unwrap();
        assert!(c.take_provider("p", 2).is_none());
        assert_eq!(c.provider("p"), 2);
        drop(a);
        assert_eq!(c.provider("p"), 1);
        drop(b);
        assert_eq!(c.entries(), 0);
        assert!(c.take_user("u", 0).is_none());
        assert_eq!(c.entries(), 0, "a refused take leaves no entry");
    }

    // Task 10S: the per-(provider, user) table counts each pair on its
    // own (never the user alone), refuses at its limit without an entry
    // and is empty again once every guard is dropped.
    #[test]
    fn provider_user_counts_per_pair() {
        let c = Caps::default();
        let a1 = c.take_provider_user("a", "x", 2).unwrap();
        let a2 = c.take_provider_user("a", "x", 2).unwrap();
        assert!(
            c.take_provider_user("a", "x", 2).is_none(),
            "a at x's share"
        );
        let b1 = c.take_provider_user("b", "x", 2).unwrap();
        let ay = c.take_provider_user("a", "y", 2).unwrap();
        assert_eq!(c.provider_user("a", "x"), 2);
        assert_eq!(c.provider_user("b", "x"), 1);
        assert_eq!(c.provider_user_entries(), 3);
        // Not keyed by the user's name alone, nor the provider's.
        assert!(c.take_user("x", 1).is_some());
        drop(a1);
        assert_eq!(c.provider_user("a", "x"), 1);
        assert!(c.take_provider_user("a", "x", 2).is_some());
        drop((a2, b1, ay));
        assert_eq!(c.provider_user_entries(), 0);
        assert_eq!(c.entries(), 0);
        assert!(c.take_provider_user("z", "q", 0).is_none());
        assert_eq!(c.entries(), 0, "a refused take leaves no entry");
    }
}
