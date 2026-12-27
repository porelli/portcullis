//! internal/edge's sessions (recheck_test.go): the re-check on reloads
//! and ticks, the lifetime and idle limits, concurrent closes, the
//! pressure eviction (and Review Focus 3, its tie-break), and the close
//! counted before a client can see it.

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

use std::time::Duration;

use support::*;
use wg::edge::CloseReason;

fn revoked_doc() -> String {
    doc_json("127.0.0.1", false).replacen(
        r#"{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},"#,
        "",
        1,
    )
}

// TestEdgeRevokedMidConnection.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_revoked_mid_connection() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.doc.store(Some(must_doc(&revoked_doc())));
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("revoked"), 1.0);
    wait_sessions(&f.edge, 0).await;
}

// TestEdgeReassignedAddressCloses.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_reassigned_address_closes() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.doc
        .store(Some(must_doc(&doc_json("127.0.0.1", false).replacen(
            r#""user":"alice","device_id":"hs:1""#,
            r#""user":"mallory","device_id":"hs:9""#,
            1,
        ))));
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("revoked"), 1.0);
}

// TestEdgeDocNilClosesAll.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_doc_nil_closes_all() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c1 = f.open("100.64.0.7:40000").await;
    let mut c2 = f.open("100.64.0.7:40001").await;
    wait_sessions(&f.edge, 2).await;
    f.doc.store(None);
    f.edge.revalidate();
    closed_soon(&mut c1).await;
    closed_soon(&mut c2).await;
    assert_eq!(f.closed("no_doc"), 2.0);
    wait_sessions(&f.edge, 0).await;
}

// TestEdgeStaleByClockCloses.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_stale_by_clock_closes() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.clock.advance(Duration::from_secs(180)); // past stale_after 10:03
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("stale"), 1.0);
}

// TestEdgeValidConnectionStaysOpen.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_valid_connection_stays_open() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    for _ in 0..3 {
        f.doc.store(Some(must_doc(&doc_json("127.0.0.1", false)))); // a reload, same facts
        f.edge.revalidate();
        f.clock.advance(Duration::from_secs(10));
        ping(&mut c).await;
    }
    for r in CloseReason::ALL {
        assert_eq!(f.closed(r.as_str()), 0.0, "{}", r.as_str());
    }
    assert_eq!(f.edge.sessions(), 1);
}

// TestEdgeLifetimeCap.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_lifetime_cap() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |l| {
        l.max_lifetime = Duration::from_secs(60);
        l.idle_timeout = Duration::from_secs(3600);
    })
    .await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.clock.advance(Duration::from_secs(30));
    ping(&mut c).await;
    f.edge.revalidate();
    ping(&mut c).await;
    f.clock.advance(Duration::from_secs(31)); // 61 s old, still busy
    ping(&mut c).await;
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("lifetime"), 1.0);
}

// TestEdgeIdleDeadline.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_idle_deadline() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |l| {
        l.idle_timeout = Duration::from_secs(20)
    })
    .await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.clock.advance(Duration::from_secs(15));
    f.edge.revalidate();
    ping(&mut c).await; // activity resets idle
    f.clock.advance(Duration::from_secs(15));
    f.edge.revalidate();
    ping(&mut c).await;
    f.clock.advance(Duration::from_secs(21)); // still before stale_after (10:03)
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("idle"), 1.0);
}

// TestEdgeRunTicks: the periodic tick closes a revoked connection with no
// explicit revalidate call, within one tick.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_run_ticks() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let e = f.edge.clone();
    let run = tokio::spawn(async move { e.run(Duration::from_millis(50)).await });
    let mut c = f.open("100.64.0.7:40000").await;
    f.doc.store(None);
    closed_soon(&mut c).await;
    assert_eq!(f.closed("no_doc"), 1.0);
    run.abort();
}

// TestEdgeConcurrentClose: revalidation racing with the peers closing
// themselves never double-closes or double-counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_edge_concurrent_close() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut conns = Vec::new();
    for i in 0..20 {
        conns.push(f.open(&format!("100.64.0.7:{}", 40000 + i)).await);
    }
    wait_sessions(&f.edge, 20).await;
    f.doc.store(None);
    let mut tasks = Vec::new();
    for (i, c) in conns.into_iter().enumerate() {
        let e = f.edge.clone();
        tasks.push(tokio::spawn(async move { e.revalidate() }));
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                drop(c);
            } else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                drop(c);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    wait_sessions(&f.edge, 0).await;
    assert!(f.closed("no_doc") <= 20.0, "{}", f.closed("no_doc"));
}

// TestEdgeValidUntilClosesAndRejects: once vpn.json is past its
// valid_until, every admitted connection closes and a new one is
// rejected, although nothing else changed.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_valid_until_closes_and_rejects() {
    let doc = doc_json("127.0.0.1", false).replacen(
        r#""valid_until":"2026-11-13T11:00:00Z""#,
        r#""valid_until":"2026-11-13T10:02:00Z""#,
        1,
    );
    let f = Fixture::new(&doc, |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    ping(&mut c).await;
    f.edge.revalidate();
    ping(&mut c).await; // 10:01: still valid
    f.clock.advance(Duration::from_secs(60));
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("expired"), 1.0);
    closed_soon_raw(f.raw("100.64.0.7:40001").await).await;
    assert_eq!(f.rejected("expired"), 1.0);
}

// TestEdgeReboundClosesOldIngress: when the Hub moves a provider's
// gateway (or re-slots its edge port), sessions admitted through the old
// ingress close on the next re-check.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_rebound_closes_old_ingress() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c = f.open("100.64.0.7:40000").await;
    f.edge.revalidate();
    ping(&mut c).await; // the same gateway: kept
    f.doc.store(Some(must_doc(&doc_json("127.0.0.2", false))));
    f.edge.revalidate();
    closed_soon(&mut c).await;
    assert_eq!(f.closed("rebound"), 1.0);
    let f2 = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    let mut c2 = f2.open("100.64.0.7:40000").await;
    f2.doc
        .store(Some(must_doc(&doc_json("127.0.0.1", false).replacen(
            r#""edge_port":9001"#,
            r#""edge_port":9002"#,
            1,
        ))));
    f2.edge.revalidate();
    closed_soon(&mut c2).await;
    assert_eq!(f2.closed("rebound"), 1.0, "after a re-slot");
}

// TestEdgePressureEvictsHeaviestIdle: above PressurePercent of the
// provider cap, a new connection closes the heaviest user's sessions idle
// for PressureIdle (reason pressure), never an active one, never another
// user's.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_pressure_evicts_heaviest_idle() {
    let f = Fixture::new(&three_devices(), |l| {
        l.max_per_provider = 4;
        l.pressure_percent = 50;
        l.pressure_idle = Duration::from_secs(60);
    })
    .await;
    let mut a1 = f.open("100.64.0.7:40001").await;
    let mut a2 = f.open("100.64.0.8:40002").await;
    let mut b1 = f.open("100.64.0.9:40003").await;
    f.clock.advance(Duration::from_secs(90));
    ping(&mut a1).await; // alice's first session is active again
    ping(&mut b1).await;
    let _b2 = f.open("100.64.0.9:40004").await; // 3 of 4 > 50 %: relieve first
    closed_soon(&mut a2).await;
    assert_eq!(f.closed("pressure"), 1.0);
    ping(&mut a1).await;
    ping(&mut b1).await;
    // Below the threshold nothing is evicted, however idle.
    let g = Fixture::new(&three_devices(), |l| {
        l.max_per_provider = 8;
        l.pressure_percent = 90;
    })
    .await;
    let mut c1 = g.open("100.64.0.7:40001").await;
    g.clock.advance(Duration::from_secs(90));
    let _c2 = g.open("100.64.0.9:40002").await;
    ping(&mut c1).await;
    assert_eq!(g.closed("pressure"), 0.0, "below the threshold");
}

// Review Focus 3: the heaviest user is the one with the most sessions,
// ties going to the smallest name by bytes (Go's string `<`: "Alice" <
// "alice", "z" < "é"); only its sessions idle for at least PressureIdle
// close (exactly PressureIdle closes, one second less stays), each
// counted `pressure` before its client sees the close; busy ones and the
// other users' stay.
#[tokio::test(flavor = "multi_thread")]
async fn pressure_tie_break_matches_go() {
    for (small, big) in [("Alice", "alice"), ("z", "é"), ("e\u{301}", "é")] {
        let doc = with_devices(&[
            ("100.64.1.1", big),
            ("100.64.1.2", big),
            ("100.64.1.3", small),
            ("100.64.1.4", small),
            ("100.64.1.5", small),
            ("100.64.1.6", big),
            ("100.64.1.7", "carol"),
        ]);
        // Within the hook map's freshness (stale_after 10:03, now 10:01).
        let idle = Duration::from_secs(90);
        let f = Fixture::new(&doc, |l| {
            l.max_per_provider = 10;
            l.pressure_percent = 50;
            l.pressure_idle = idle;
        })
        .await;
        // Three sessions each; the small name's: one idle exactly
        // PressureIdle, one a second less, one busy.
        let mut b1 = f.open("100.64.1.1:1").await;
        let mut b2 = f.open("100.64.1.2:1").await;
        let mut b3 = f.open("100.64.1.6:1").await;
        let mut s_exact = f.open("100.64.1.3:1").await;
        f.clock.advance(Duration::from_secs(1));
        let mut s_under = f.open("100.64.1.4:1").await;
        let mut s_busy = f.open("100.64.1.5:1").await;
        f.clock
            .advance(idle.checked_sub(Duration::from_secs(1)).unwrap());
        ping(&mut s_busy).await;
        // 6 of 10 > 50 %: the next connection relieves.
        let mut c = f.open("100.64.1.7:1").await;
        closed_soon(&mut s_exact).await;
        assert_eq!(f.closed("pressure"), 1.0, "{small} vs {big}");
        for s in [&mut s_under, &mut s_busy, &mut b1, &mut b2, &mut b3, &mut c] {
            ping(s).await;
        }
        assert_eq!(f.edge.sessions(), 6, "{small} vs {big}");
    }
}

// A close a client can observe is already counted: rejects, re-check
// closes and pressure closes increment their counter before the close.
#[tokio::test(flavor = "multi_thread")]
async fn closed_counted_before_close() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |_| {}).await;
    for i in 0..20u32 {
        let mut c = f.open(&format!("100.64.0.7:{}", 30000 + i)).await;
        f.doc.store(Some(must_doc(&revoked_doc())));
        let e = f.edge.clone();
        let r = tokio::spawn(async move { e.revalidate() });
        closed_soon(&mut c).await;
        assert_eq!(
            f.closed("revoked"),
            f64::from(i + 1),
            "seen closed before counted"
        );
        r.await.unwrap();
        f.doc.store(Some(must_doc(&doc_json("127.0.0.1", false))));
        wait_sessions(&f.edge, 0).await;
    }
    for i in 0..20u32 {
        closed_soon_raw(f.raw(&format!("100.64.0.8:{}", 31000 + i)).await).await;
        assert_eq!(
            f.rejected("not_in_map"),
            f64::from(i + 1),
            "reject seen before counted"
        );
    }
}
