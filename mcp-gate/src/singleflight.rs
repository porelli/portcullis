//! golang.org/x/sync v0.25.0 `singleflight`, the `DoChan` half the gate
//! uses (internal/bridge/identity.go: one mint per (resource, user)).
//!
//! [`Group::do_chan`] = `DoChan`: the first caller of a key starts the
//! flight on its own task; every caller of that key while it runs gets a
//! receiver of the same result, with `shared` = more than one caller
//! (`c.dups > 0`). The flight never depends on its callers: a caller that
//! goes away (drops its receiver, Go's caller giving up on its own
//! context) cancels nothing, and the others still get the result. When
//! the flight ends the key is forgotten, so the next call starts a new
//! one.
//!
//! A flight whose future panics: x/sync re-panics on a new goroutine and
//! the Go process dies. Here (E1) the task ends, the key is forgotten, and
//! every waiting receiver sees its sender dropped (`RecvError`), which the
//! caller treats as a failure (fail closed).

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

/// x/sync's `Result` (Val + Err folded into `V`), with `Shared`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared<V> {
    pub val: V,
    /// The value went to more than one caller.
    pub shared: bool,
}

struct Call<V> {
    id: u64,
    chans: Vec<oneshot::Sender<Shared<V>>>,
    dups: usize,
}

struct Inner<K, V> {
    m: HashMap<K, Call<V>>,
    next: u64,
}

/// `singleflight.Group` (cloning shares the group).
pub struct Group<K, V> {
    inner: Arc<Mutex<Inner<K, V>>>,
}

impl<K, V> Clone for Group<K, V> {
    fn clone(&self) -> Self {
        Group {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K, V> Default for Group<K, V> {
    fn default() -> Self {
        Group {
            inner: Arc::new(Mutex::new(Inner {
                m: HashMap::new(),
                next: 0,
            })),
        }
    }
}

/// Forgets the flight's key and hands its result (or, without one, a
/// dropped sender) to every caller: x/sync's deferred `doCall` tail, run
/// on a normal end and on a panic alike.
struct Finish<K: Eq + Hash, V: Clone> {
    inner: Arc<Mutex<Inner<K, V>>>,
    key: Option<K>,
    id: u64,
    val: Option<V>,
}

impl<K: Eq + Hash, V: Clone> Drop for Finish<K, V> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        // A poisoned lock: nothing of the group can be trusted, and the
        // dropped senders fail every waiting caller closed.
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        // `if g.m[key] == c { delete(g.m, key) }`.
        let call = match g.m.get(&key) {
            Some(c) if c.id == self.id => g.m.remove(&key),
            _ => None,
        };
        drop(g);
        let (Some(call), Some(val)) = (call, self.val.take()) else {
            return;
        };
        let shared = call.dups > 0;
        for ch in call.chans {
            // A caller that went away (its receiver dropped) gets nothing.
            let _ = ch.send(Shared {
                val: val.clone(),
                shared,
            });
        }
    }
}

impl<K, V> Group<K, V>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + 'static,
{
    pub fn new() -> Self {
        Self::default()
    }

    /// `DoChan(key, fn)`: joins the key's flight, or starts `f` as one on
    /// its own tokio task. Must be called inside a tokio runtime.
    pub fn do_chan<F, Fut>(&self, key: K, f: F) -> oneshot::Receiver<Shared<V>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let Ok(mut g) = self.inner.lock() else {
            // Poisoned (never: no code runs under the lock that can
            // panic): the dropped sender fails the caller closed.
            return rx;
        };
        if let Some(c) = g.m.get_mut(&key) {
            c.dups = c.dups.saturating_add(1);
            c.chans.push(tx);
            return rx;
        }
        let id = g.next;
        g.next = g.next.wrapping_add(1);
        g.m.insert(
            key.clone(),
            Call {
                id,
                chans: vec![tx],
                dups: 0,
            },
        );
        drop(g);
        let mut fin = Finish {
            inner: Arc::clone(&self.inner),
            key: Some(key),
            id,
            val: None,
        };
        let fut = f();
        tokio::spawn(async move {
            fin.val = Some(fut.await);
            drop(fin);
        });
        rx
    }

    /// The number of flights in progress (tests).
    pub fn in_flight(&self) -> usize {
        self.inner.lock().map(|g| g.m.len()).unwrap_or(0)
    }
}
