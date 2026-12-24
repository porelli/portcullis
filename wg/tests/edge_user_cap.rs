//! The per-(provider, user) share of Go's user cap (Task 10S, deny-side
//! class `edge-user-cap-per-provider`, PORTING.md): Go's `MaxPerUser`
//! counts one person's admitted connections across every provider, so a
//! hostile gateway could fill it from its own ranges and lock the person
//! out everywhere. Go's cap stays exactly as Go has it; inside it one
//! provider gets at most `max(user / 2, min(client, user))` of a user's
//! connections (64 at the defaults), refused `busy` (Go's user-cap label
//! and close) right after Go's user cap.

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
#[path = "support/vectors.rs"]
mod vector_files;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use wg::edge::{per_provider_user_cap, Edge, Limits};

/// Three hook providers: hs (the fixture's, 9001), tm (9002), yy (9004).
/// xavier has three devices on hs, two on tm and one on yy; alice (the
/// fixture's 100.64.0.7) and carol one each.
fn doc() -> String {
    multi_doc(
        &[("tm", 9002, "10.50.0.0/24"), ("yy", 9004, "10.52.0.0/24")],
        &[
            ("100.64.1.1", "hs", "xavier"),
            ("100.64.1.2", "hs", "xavier"),
            ("100.64.1.3", "hs", "xavier"),
            ("10.50.0.11", "tm", "xavier"),
            ("10.50.0.12", "tm", "xavier"),
            ("10.52.0.11", "yy", "xavier"),
            ("10.50.0.1", "tm", "carol"),
        ],
    )
}

struct Three {
    f: Fixture,
    hs: SocketAddr,
    tm: SocketAddr,
    yy: SocketAddr,
    /// The echo Traefik's accepted connections (as `rec_traefik` counts).
    traefik: Arc<Mutex<usize>>,
}

impl Three {
    fn at(&self, p: &str) -> SocketAddr {
        match p {
            "hs" => self.hs,
            "tm" => self.tm,
            "yy" => self.yy,
            _ => panic!("{p}"),
        }
    }

    fn traefik_conns(&self) -> usize {
        *self.traefik.lock().unwrap()
    }

    /// A refused connection at provider `p` from `ip`: (reply, close).
    /// It must never reach Traefik: Traefik's connection count is the
    /// same before and a while after the refusal.
    async fn refused_unseen(&self, p: &str, ip: &str) -> (Vec<u8>, String) {
        let before = self.traefik_conns();
        let got = refused_at(self.at(p), ip).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            self.traefik_conns(),
            before,
            "the refused connection from {ip} on {p} reached Traefik"
        );
        got
    }
}

async fn three(set: impl FnOnce(&mut Limits)) -> Three {
    let tr = echo_traefik().await;
    let traefik = tr.conns.clone();
    let mut f = Fixture::with_traefik(&doc(), tr, set).await;
    let hs = f.addr;
    let tm = f.serve_also("tm", 9002).await;
    let yy = f.serve_also("yy", 9004).await;
    Three {
        f,
        hs,
        tm,
        yy,
        traefik,
    }
}

/// An admitted connection at `addr` from `ip`, proven to work.
async fn open_at(addr: SocketAddr, ip: &str, port: u16) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header(&format!("{ip}:{port}")))
        .await
        .unwrap();
    ping(&mut c).await;
    c
}

/// `n` admitted connections at `addr` from `ip`.
async fn open_n(addr: SocketAddr, ip: &str, n: usize) -> Vec<TcpStream> {
    let mut v = Vec::new();
    for i in 0..n {
        v.push(open_at(addr, ip, 40000 + i as u16).await);
    }
    v
}

/// A connection at `addr` from `ip` that must be refused: (reply, close).
async fn refused_at(addr: SocketAddr, ip: &str) -> (Vec<u8>, String) {
    match connect_edge(addr).await {
        Some(mut s) => {
            let reset = s
                .write_all(&v2_header(&format!("{ip}:50000")))
                .await
                .is_err_and(|e| is_reset(&e));
            read_to_close(&mut s, reset).await
        }
        None => (Vec::new(), "rst".to_string()),
    }
}

async fn soon(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Every count back to 0, the per-(provider, user) table's included.
async fn all_returned(e: &Arc<Edge>) {
    wait_idle(e).await;
    assert_eq!(e.provider_user_entries(), 0);
    assert_eq!(e.cap_entries(), 0);
}

#[test]
fn the_sub_cap_formula() {
    // (user cap, client cap) -> the per-(provider, user) cap.
    for (u, c, want) in [
        (128, 32, 64), // the defaults
        (2, 32, 2),    // Go's TestEdgeUserCap: no sub-cap
        (2, 2, 2),
        (8, 2, 4),
        (4, 1, 2),
        (1, 1, 1),
        (3, 1, 1),
        (64, 16, 32),
        (100, 60, 60),
        (5, 32, 5),
    ] {
        assert_eq!(per_provider_user_cap(u, c), want, "({u}, {c})");
    }
    for u in 1..300 {
        for c in 1..=u {
            let s = per_provider_user_cap(u, c);
            assert!(s >= 1 && s <= u, "({u}, {c}) -> {s}");
            assert!(
                s >= c,
                "never below one device's own cap: ({u}, {c}) -> {s}"
            );
            assert!(s >= u / 2, "({u}, {c}) -> {s}");
        }
    }
}

// The finding's first case, at Go's defaults: provider hs floods xavier
// up to its share (64, two devices at the client cap of 32 each); hs's
// next connection for xavier (a third device, below every Go cap) is
// refused busy, a plain close, nothing to Traefik; xavier through tm is
// still admitted up to Go's global cap (64 + 64 = 128). Another user
// through hs is unaffected. RED without the sub-cap (hs's 65th admitted)
// and with it keyed by user alone (tm's first refused).
#[tokio::test(flavor = "multi_thread")]
async fn one_provider_takes_at_most_its_share_of_a_user() {
    let t = three(|_| {}).await;
    let e = t.f.edge.clone();
    let mut held = open_n(t.hs, "100.64.1.1", 32).await;
    held.extend(open_n(t.hs, "100.64.1.2", 32).await);
    assert_eq!(e.provider_user_count("hs", "xavier"), 64);
    assert_eq!(t.traefik_conns(), 64, "every admitted one reached Traefik");
    let (reply, close) = t.refused_unseen("hs", "100.64.1.3").await;
    assert!(reply.is_empty());
    assert_eq!(close, "fin", "Go's user-cap close: a plain close");
    assert_eq!(rejected_count(&e, "hs", "busy"), 1.0);
    assert_eq!(accepted_count(&e, "hs"), 64.0);
    // Through tm xavier still gets in, up to Go's cap.
    held.extend(open_n(t.tm, "10.50.0.11", 32).await);
    held.extend(open_n(t.tm, "10.50.0.12", 32).await);
    assert_eq!(accepted_count(&e, "tm"), 64.0);
    assert_eq!(e.provider_user_count("tm", "xavier"), 64);
    // Another person through hs is unaffected.
    held.push(open_at(t.hs, "100.64.0.7", 41000).await);
    assert_eq!(rejected_count(&e, "tm", "busy"), 0.0);
    drop(held);
    all_returned(&e).await;
}

// The finding's second case: Go's global cap still holds across
// providers. hs 64 + tm 64 = 128 = Go's MaxPerUser, and a third
// provider's connection for xavier is refused busy, as Go refuses it.
// Configured caps (user 8, client 2: the share is 4) do the same.
#[tokio::test(flavor = "multi_thread")]
async fn the_global_cap_still_holds_across_providers() {
    let t = three(|_| {}).await;
    let e = t.f.edge.clone();
    let mut held = Vec::new();
    for (p, ip) in [
        ("hs", "100.64.1.1"),
        ("hs", "100.64.1.2"),
        ("tm", "10.50.0.11"),
        ("tm", "10.50.0.12"),
    ] {
        held.extend(open_n(t.at(p), ip, 32).await);
    }
    let (reply, close) = t.refused_unseen("yy", "10.52.0.11").await;
    assert!(reply.is_empty());
    assert_eq!(close, "fin");
    assert_eq!(rejected_count(&e, "yy", "busy"), 1.0);
    assert_eq!(accepted_count(&e, "yy"), 0.0);
    // One ends: yy gets its one back (Go's cap counts it again).
    held.pop();
    soon("one of tm's gone", || {
        e.provider_user_count("tm", "xavier") == 63
    })
    .await;
    held.push(open_at(t.yy, "10.52.0.11", 42000).await);
    drop(held);
    all_returned(&e).await;

    let t = three(|l| {
        l.max_per_user = 8;
        l.max_per_client = 2;
    })
    .await;
    let e = t.f.edge.clone();
    let mut held = Vec::new();
    held.extend(open_n(t.hs, "100.64.1.1", 2).await);
    held.extend(open_n(t.hs, "100.64.1.2", 2).await);
    let (_, close) = t.refused_unseen("hs", "100.64.1.3").await;
    assert_eq!(close, "fin");
    assert_eq!(
        rejected_count(&e, "hs", "busy"),
        1.0,
        "hs past its share of 4"
    );
    held.extend(open_n(t.tm, "10.50.0.11", 2).await);
    held.extend(open_n(t.tm, "10.50.0.12", 2).await);
    t.refused_unseen("yy", "10.52.0.11").await;
    assert_eq!(rejected_count(&e, "yy", "busy"), 1.0, "Go's cap of 8");
    drop(held);
    all_returned(&e).await;
}

// The per-(provider, user) count goes back on every exit path: a refusal
// at the share takes nothing, a refusal after it (no buffer slot) gives
// it back, a dial failure gives it back, an ended session gives it back.
#[tokio::test(flavor = "multi_thread")]
async fn the_provider_user_count_returns_on_every_path() {
    // Refused at the share: nothing counted, the others unchanged.
    let t = three(|l| {
        l.max_per_user = 4;
        l.max_per_client = 1;
    })
    .await;
    let e = t.f.edge.clone();
    let a = open_at(t.hs, "100.64.1.1", 40000).await;
    let b = open_at(t.hs, "100.64.1.2", 40001).await;
    assert_eq!(e.provider_user_count("hs", "xavier"), 2);
    t.refused_unseen("hs", "100.64.1.3").await;
    assert_eq!(rejected_count(&e, "hs", "busy"), 1.0);
    assert_eq!(e.provider_user_count("hs", "xavier"), 2);
    assert_eq!(e.provider_user_entries(), 1);
    // An ended session gives its place back.
    drop(a);
    soon("a's place back", || {
        e.provider_user_count("hs", "xavier") == 1
    })
    .await;
    let c = open_at(t.hs, "100.64.1.3", 40002).await;
    drop((b, c));
    all_returned(&e).await;

    // Refused after the share (no buffer slot): the place goes back.
    let t = three(|l| l.splice_budget = 1).await;
    let e = t.f.edge.clone();
    let (_, close) = t.refused_unseen("hs", "100.64.1.1").await;
    assert_eq!(close, "fin");
    assert_eq!(rejected_count(&e, "hs", "busy"), 1.0);
    all_returned(&e).await;

    // A dial failure: the place goes back, nothing counted.
    let tr = rec_traefik(true).await;
    let d = Some(must_doc(&doc()));
    let e = Arc::new(Edge::new(
        tr.addr,
        local(),
        fixed_doc(d),
        fixed_clock(now0()),
        Limits::default(),
    ));
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let serve = tokio::spawn(e.clone().serve_provider_as(ln, "hs".to_string(), 9001));
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("100.64.1.1:40000")).await.unwrap();
    let (reply, _) = read_to_close(&mut c, false).await;
    assert!(reply.is_empty());
    all_returned(&e).await;
    assert_eq!(accepted_count(&e, "hs"), 0.0);
    serve.abort();
}

// The deny-side class edge-user-cap-per-provider, replayed from its pin:
// every case's sub-cap must be the edge's (a stale pin fails), Go's
// outcome must follow from Go's own caps, and Rust's answer must be the
// pinned one; the not_refused boundary cases are admitted as Go's.
#[tokio::test(flavor = "multi_thread")]
async fn deny_side_user_cap_per_provider_pinned() {
    let pin: serde_json::Value =
        serde_json::from_slice(&vector_files::bytes("accepted/edge_user_cap_per_provider"))
            .unwrap();
    assert_eq!(pin["class"], "edge-user-cap-per-provider");
    let caps = |c: &serde_json::Value| {
        let or = |v: i64, d: i64| if v <= 0 { d } else { v };
        (
            or(
                c["max_per_user"].as_i64().unwrap(),
                wg::edge::DEFAULT_MAX_PER_USER,
            ),
            or(
                c["max_per_client"].as_i64().unwrap(),
                wg::edge::DEFAULT_MAX_PER_CLIENT,
            ),
        )
    };
    let run = |c: serde_json::Value| async move {
        let name = c["name"].as_str().unwrap().to_string();
        let (u, cl) = caps(&c);
        assert_eq!(
            c["sub_cap"].as_i64().unwrap(),
            per_provider_user_cap(u, cl),
            "{name}: the pin's sub-cap isn't the edge's (stale pin)"
        );
        // Go's outcome follows from Go's caps: the user below its cap,
        // every device below the client cap.
        let held_n: i64 = c["held"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h[2].as_i64().unwrap())
            .sum();
        assert!(held_n < u, "{name}: Go's user cap would refuse");
        let connect_ip = c["header"].as_str().unwrap().split(':').next().unwrap();
        for h in c["held"].as_array().unwrap() {
            assert!(h[2].as_i64().unwrap() <= cl, "{name}: past the client cap");
            assert_ne!(
                h[1].as_str().unwrap(),
                connect_ip,
                "{name}: the connect's device must be a fresh one (below the client cap)"
            );
        }
        assert_eq!(c["go"]["outcome"], "admit", "{name}");
        let mp = c["max_per_user"].as_i64().unwrap();
        let mc = c["max_per_client"].as_i64().unwrap();
        let t = three(|l| {
            l.max_per_user = mp;
            l.max_per_client = mc;
        })
        .await;
        let mut held = Vec::new();
        for h in c["held"].as_array().unwrap() {
            let (p, ip, k) = (
                h[0].as_str().unwrap(),
                h[1].as_str().unwrap(),
                h[2].as_u64().unwrap() as usize,
            );
            held.extend(open_n(t.at(p), ip, k).await);
        }
        (t, held, name)
    };
    let cases = pin["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let (t, held, name) = run(c.clone()).await;
        let w = &c["rust"];
        assert_eq!(w["outcome"], "reject", "{name}");
        let who = c["connect"].as_str().unwrap();
        let ip = c["header"].as_str().unwrap().split(':').next().unwrap();
        let (got, close) = t.refused_unseen(who, ip).await;
        assert_eq!(
            String::from_utf8_lossy(&got),
            w["reply"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(close, w["close"].as_str().unwrap(), "{name}");
        let reason = w["reason"].as_str().unwrap();
        assert_eq!(rejected_count(&t.f.edge, who, reason), 1.0, "{name}");
        drop(held);
        all_returned(&t.f.edge).await;
    }
    for c in pin["not_refused"].as_array().unwrap() {
        let (t, held, name) = run(c.clone()).await;
        assert_eq!(c["rust"]["outcome"], "admit", "{name}");
        let who = c["connect"].as_str().unwrap();
        let before = accepted_count(&t.f.edge, who);
        let ip = c["header"].as_str().unwrap().split(':').next().unwrap();
        let s = open_at(t.at(who), ip, 45000).await;
        assert_eq!(accepted_count(&t.f.edge, who), before + 1.0, "{name}");
        drop(s);
        drop(held);
        all_returned(&t.f.edge).await;
    }
}
