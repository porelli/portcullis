//! Fix round 2, N2: a session is in the table while its PROXY header goes
//! to Traefik, before `accepted` is counted. A close landing then (a
//! revalidate here, driven from the header hook) is counted only after
//! `accepted`, and not at all when the header write fails: Go registers
//! a session only after its header write, so it counts nothing before
//! `accepted` and nothing for a connection whose header write failed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/edge.rs"]
mod support;

use std::sync::{Arc, Mutex};

use support::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Runs bob's revocation and a revalidate inside the header hook, noting
/// the counts the hook saw; the hook's answer is `wrote`.
fn revoke_during_header(f: &Fixture, wrote: bool) -> Arc<Mutex<Option<(f64, f64)>>> {
    let seen = Arc::new(Mutex::new(None));
    let (edge, doc, s) = (Arc::downgrade(&f.edge), f.doc.clone(), seen.clone());
    f.edge.set_header_hook(Some(Arc::new(move || {
        let e = edge.upgrade().unwrap();
        doc.store(Some(must_doc(&doc_json("127.0.0.1", false)))); // bob's .9 gone
        e.revalidate();
        *s.lock().unwrap() = Some((accepted_count(&e, "hs"), closed_count(&e, "hs", "revoked")));
        wrote
    })));
    seen
}

async fn bob(f: &Fixture) -> TcpStream {
    let mut c = TcpStream::connect(f.addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.9:40000")).await.unwrap();
    c.write_all(b"ping\n").await.unwrap();
    c
}

// The close during the header write is counted after `accepted`: Go's
// counts for a session registered and then revalidated.
#[tokio::test(flavor = "multi_thread")]
async fn close_during_header_counts_after_accepted() {
    let f = Fixture::new(&three_devices(), |_| {}).await;
    let seen = revoke_during_header(&f, true);
    let mut c = bob(&f).await;
    closed_soon(&mut c).await;
    wait_idle(&f.edge).await;
    assert_eq!(
        *seen.lock().unwrap(),
        Some((0.0, 0.0)),
        "nothing counted before accepted"
    );
    assert_eq!(accepted_count(&f.edge, "hs"), 1.0);
    assert_eq!(f.closed("revoked"), 1.0);
}

// A header write that fails after such a close counts nothing at all,
// as Go's failed header write.
#[tokio::test(flavor = "multi_thread")]
async fn close_during_failed_header_counts_nothing() {
    let f = Fixture::new(&three_devices(), |_| {}).await;
    let seen = revoke_during_header(&f, false);
    let mut c = bob(&f).await;
    closed_soon(&mut c).await;
    wait_idle(&f.edge).await;
    assert_eq!(f.edge.splice_slots_in_use(), 0, "the slot went back");
    assert_eq!(*seen.lock().unwrap(), Some((0.0, 0.0)));
    assert_eq!(accepted_count(&f.edge, "hs"), 0.0);
    assert_eq!(f.closed("revoked"), 0.0);
    for r in wg::edge::CloseReason::ALL {
        assert_eq!(f.closed(r.as_str()), 0.0, "{}", r.as_str());
    }
}

// Fix round 5, m2: relief sees only accepted sessions, as Go's table
// (Go adds a session after its PROXY header write). Bob's two sessions
// are held in their header write (the hook), so they are in Rust's table
// but not yet in Go's: the heaviest user is alice (one accepted session,
// idle), not bob (two not yet accepted), and alice's idle session closes
// `pressure`. RED with relief counting every tabled session: bob is the
// heaviest, his sessions are busy, nothing closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn relief_sees_only_accepted_sessions() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let f = Fixture::new(&three_devices(), |l| {
        l.max_per_provider = 8;
        l.pressure_percent = 25; // relieve from 3 counted connections
        l.pressure_idle = Duration::from_secs(60);
    })
    .await;
    let mut a1 = f.open("100.64.0.7:40001").await;
    f.clock.advance(Duration::from_secs(90)); // a1 idle
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let rx = Arc::new(Mutex::new(rx));
    let n = calls.clone();
    f.edge.set_header_hook(Some(Arc::new(move || {
        // The first two header writes (bob's) wait for the test, off the
        // worker (block_in_place: its queued tasks move on, so the
        // accept loop isn't stuck behind it).
        if n.fetch_add(1, Ordering::SeqCst) < 2 {
            tokio::task::block_in_place(|| {
                let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(10));
            });
        }
        true
    })));
    let b1 = f.raw("100.64.0.9:40002").await;
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while calls.load(Ordering::SeqCst) < 1 {
        assert!(std::time::Instant::now() < end, "b1 in its header write");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let b2 = f.raw("100.64.0.9:40003").await;
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(std::time::Instant::now() < end, "b2 in its header write");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(f.edge.sessions(), 3, "bob's two are in Rust's table");
    assert_eq!(accepted_count(&f.edge, "hs"), 1.0, "only alice's accepted");
    // A fourth connection relieves first (3 × 100 > 8 × 25).
    let c = f.raw("100.64.0.8:40004").await;
    closed_soon(&mut a1).await;
    assert_eq!(f.closed("pressure"), 1.0, "alice's idle session");
    tx.send(()).unwrap();
    tx.send(()).unwrap();
    drop((b1, b2, c));
    wait_idle(&f.edge).await;
    assert_eq!(f.closed("pressure"), 1.0, "bob's never closed for pressure");
}

// A header write that fails on its own (no close meanwhile) counts
// nothing and gives the session's buffer slot back.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_header_write_gives_its_slot_back() {
    let f = Fixture::new(&three_devices(), |_| {}).await;
    f.edge.set_header_hook(Some(Arc::new(|| false)));
    let mut c = bob(&f).await;
    closed_soon(&mut c).await;
    wait_idle(&f.edge).await;
    assert_eq!(f.edge.splice_slots_in_use(), 0);
    assert_eq!(accepted_count(&f.edge, "hs"), 0.0);
    for r in wg::edge::Reason::ALL {
        assert_eq!(f.rejected(r.as_str()), 0.0, "{}", r.as_str());
    }
}
