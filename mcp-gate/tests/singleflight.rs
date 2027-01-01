#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! x/sync v0.25.0 singleflight's `DoChan` (the gate's mint flight,
//! internal/bridge/identity.go): x/sync's TestDoChan and TestDoDupSuppress
//! in DoChan form, the flight outliving its first caller (Review Focus 9),
//! a key forgotten after its flight, and a panicking flight failing its
//! callers closed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::{oneshot, Notify};

use mcp_gate::singleflight::{Group, Shared};

/// x/sync TestDoChan: one caller, its value, not shared.
#[tokio::test]
async fn do_chan() {
    let g: Group<String, String> = Group::new();
    let rx = g.do_chan("key".into(), || async { "bar".to_string() });
    let r = rx.await.expect("result");
    assert_eq!(
        r,
        Shared {
            val: "bar".into(),
            shared: false
        }
    );
    // The key is forgotten once the flight ends.
    tokio::task::yield_now().await;
    assert_eq!(g.in_flight(), 0);
}

/// The first caller goes away while the flight runs; the flight still
/// finishes and every other caller gets its value, the function ran once.
#[tokio::test]
async fn do_chan_survives_first_cancel() {
    let g: Group<String, u32> = Group::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let (release, wait) = oneshot::channel::<()>();
    let (started_tx, started) = oneshot::channel::<()>();
    let c = Arc::clone(&calls);
    let first = g.do_chan("res\x00alice".into(), move || async move {
        c.fetch_add(1, Ordering::SeqCst);
        let _ = started_tx.send(());
        let _ = wait.await;
        7
    });
    // The flight is running.
    started.await.expect("the flight started");
    // The first caller's context ends mid-flight: its receiver is dropped.
    drop(first);
    let c2 = Arc::clone(&calls);
    let second = g.do_chan("res\x00alice".into(), move || async move {
        c2.fetch_add(1, Ordering::SeqCst);
        99
    });
    assert_eq!(g.in_flight(), 1, "the flight outlived its first caller");
    release.send(()).unwrap();
    let r = second.await.expect("the flight survived");
    assert_eq!(
        r,
        Shared {
            val: 7,
            shared: true
        }
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// x/sync TestDoDupSuppress (DoChan): 64 callers of one key while the
/// flight waits, one call, every caller gets the value, shared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do_chan_64_callers_one_call() {
    let g: Group<String, String> = Group::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let mut rxs = Vec::new();
    let mut joiners = Vec::new();
    for _ in 0..64 {
        let (g, calls, gate) = (g.clone(), Arc::clone(&calls), Arc::clone(&gate));
        // Each task joins from its own worker; the receiver comes back
        // wrapped (a bare receiver would be an awaitable result).
        joiners.push(tokio::spawn(async move {
            Some(g.do_chan("key".into(), move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                "bar".to_string()
            }))
        }));
    }
    for j in joiners {
        rxs.push(j.await.unwrap().unwrap());
    }
    assert_eq!(g.in_flight(), 1);
    // Every caller has joined: release the flight (a stored permit if it
    // hasn't reached its wait yet).
    gate.notify_one();
    for rx in rxs {
        let r = rx.await.expect("result");
        assert_eq!(r.val, "bar");
        assert!(r.shared);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// After a flight ends, the same key starts a new flight.
#[tokio::test]
async fn key_forgotten_after_flight() {
    let g: Group<u8, usize> = Group::new();
    let calls = Arc::new(AtomicUsize::new(0));
    for want in 1..=3 {
        let c = Arc::clone(&calls);
        let r = g
            .do_chan(
                1,
                move || async move { c.fetch_add(1, Ordering::SeqCst) + 1 },
            )
            .await
            .unwrap();
        assert_eq!(
            r,
            Shared {
                val: want,
                shared: false
            }
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

/// Different keys fly separately.
#[tokio::test]
async fn keys_are_separate() {
    let g: Group<&'static str, &'static str> = Group::new();
    let (tx, rx) = oneshot::channel::<()>();
    let a = g.do_chan("a", move || async move {
        let _ = rx.await;
        "a"
    });
    let b = g.do_chan("b", || async { "b" });
    assert_eq!(b.await.unwrap().val, "b");
    tx.send(()).unwrap();
    assert_eq!(a.await.unwrap().val, "a");
}

/// A flight that panics (x/sync: the process dies; E1 here): its callers
/// see the sender dropped, the key is forgotten, the group still works.
#[tokio::test]
async fn panicking_flight_fails_closed() {
    let g: Group<&'static str, u8> = Group::new();
    let (tx, rx) = oneshot::channel::<()>();
    let first = g.do_chan("k", move || async move {
        let _ = rx.await;
        panic!("flight panicked");
    });
    let second = g.do_chan("k", || async { 1 });
    tx.send(()).unwrap();
    assert!(first.await.is_err());
    assert!(second.await.is_err());
    tokio::task::yield_now().await;
    assert_eq!(g.in_flight(), 0);
    assert_eq!(g.do_chan("k", || async { 2 }).await.unwrap().val, 2);
}
