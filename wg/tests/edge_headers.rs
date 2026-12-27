//! The header readers' pool (fix round 4, I1; PORTING.md "Edge memory",
//! deny-side class `edge-header-pool`): a gateway connection's 4096-byte
//! header reader exists only with a permit (at most `header_pool` at
//! once, a reserve per provider); without one the connection waits,
//! holding no reader, within its header timeout, and is rejected
//! `slow_header` at its end. Both TCP legs are TCP_NODELAY, as Go's (M3),
//! and keepalive with Go's defaults (fix round 5, I1). Fix round 5, C1
//! (deny-side class `edge-header-stage-cap`): at most `header_stage`
//! connections at the header stage at once (waiting or holding a permit),
//! a reserve per provider; past it a connection is refused `busy` at once
//! (an RST), nothing waits.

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
use wg::edge::{Edge, Leg, Limits};

/// Three hook providers: hs (the fixture's, 9001), tm (9002), yy (9004).
fn doc() -> String {
    multi_doc(
        &[("tm", 9002, "10.50.0.0/24"), ("yy", 9004, "10.52.0.0/24")],
        &[("10.50.0.1", "tm", "carol"), ("10.52.0.1", "yy", "kim")],
    )
}

/// The fixture with `permits` header permits and the header timeout.
async fn fixture(permits: usize, timeout: Duration) -> Fixture {
    Fixture::new(&doc(), |l: &mut Limits| {
        l.header_pool = permits;
        l.header_timeout = timeout;
    })
    .await
}

/// The fixture with `stage` header-stage places (the default pool) and
/// the header timeout.
async fn stage_fixture(stage: usize, timeout: Duration) -> Fixture {
    Fixture::new(&doc(), |l: &mut Limits| {
        l.header_stage = stage;
        l.header_timeout = timeout;
    })
    .await
}

/// `n` connections at `addr` that never send their header.
async fn stallers(addr: SocketAddr, n: usize) -> Vec<TcpStream> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(TcpStream::connect(addr).await.unwrap());
    }
    v
}

/// Waits (up to 10 s) until `f` holds.
async fn soon(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Every count back to 0, the pool's and the header stage's included.
async fn all_returned(e: &Edge) {
    wait_idle(e).await;
    assert_eq!(e.header_permits_in_use(), 0);
    assert_eq!(e.header_waiting(), 0);
    assert_eq!(e.header_pool_entries(), 0);
    assert_eq!(e.header_stage_in_use(), 0);
    assert_eq!(e.header_stage_entries(), 0);
}

/// A connection past the header stage's cap: refused `busy` with an RST
/// at once, nothing read, nothing waits.
async fn refused_busy_at_once(addr: SocketAddr, header: &str) {
    let start = Instant::now();
    // Reset before its connect returned: an RST all the same.
    let (got, close) = match connect_edge(addr).await {
        Some(mut c) => {
            // A write that meets the RST takes the socket's error (the
            // read then sees EOF): a reset all the same.
            let reset = c
                .write_all(&v2_header(header))
                .await
                .is_err_and(|e| is_reset(&e));
            read_to_close(&mut c, reset).await
        }
        None => (Vec::new(), "rst".to_string()),
    };
    assert!(got.is_empty());
    assert_eq!(close, "rst", "the accept stage's busy resets");
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "nothing waits"
    );
}

// C1: one provider flooding the header stage past its reserve and the
// shared places is refused `busy` (an RST, at once), while another
// provider still gets in through its own reserve. 94 places: a reserve
// of 1 per provider, 47 shared. RED with no cap (the 49th waits for its
// permit and reads its header: admitted) and with no reserve (tm is
// refused too).
#[tokio::test(flavor = "multi_thread")]
async fn a_header_stage_flood_is_refused_busy_another_provider_gets_in() {
    let mut f = stage_fixture(94, Duration::from_secs(4)).await;
    let tm = f.serve_also("tm", 9002).await;
    let held = stallers(f.addr, 48).await;
    let e = f.edge.clone();
    soon("hs's reserve and every shared place taken", || {
        e.header_stage_in_use() == 48
    })
    .await;
    refused_busy_at_once(f.addr, "100.64.0.7:40000").await;
    assert_eq!(f.rejected("busy"), 1.0);
    assert_eq!(accepted_count(&e, "hs"), 0.0);
    assert_eq!(e.header_stage_in_use(), 48, "the refused one took nothing");
    let mut c = TcpStream::connect(tm).await.unwrap();
    c.write_all(&v2_header("10.50.0.1:40000")).await.unwrap();
    ping(&mut c).await;
    assert_eq!(accepted_count(&e, "tm"), 1.0, "tm through its reserve");
    assert_eq!(rejected_count(&e, "tm", "busy"), 0.0);
    assert_eq!(
        e.header_stage_in_use(),
        48,
        "tm's place went back with its permit, its session open"
    );
    drop(c);
    drop(held);
    all_returned(&e).await;
}

// C1: however many connections arrive, from however many providers,
// never more than the cap are at the header stage; every one past it is
// refused `busy`. 3 providers × 60 stallers with 94 places: 3 reserves +
// the 47 shared = 50 at the stage, 130 refused. RED with no cap.
#[tokio::test(flavor = "multi_thread")]
async fn the_header_stage_never_passes_its_cap() {
    let mut f = stage_fixture(94, Duration::from_secs(4)).await;
    let tm = f.serve_also("tm", 9002).await;
    let yy = f.serve_also("yy", 9004).await;
    let e = f.edge.clone();
    let watch = {
        let e = e.clone();
        tokio::spawn(async move {
            let mut most = 0;
            for _ in 0..400 {
                most = most.max(e.header_stage_in_use());
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            most
        })
    };
    let mut held = Vec::new();
    for addr in [f.addr, tm, yy] {
        for _ in 0..60 {
            // A refused one may be reset before its connect returns.
            held.extend(connect_edge(addr).await);
        }
    }
    let busy = || {
        ["hs", "tm", "yy"]
            .iter()
            .map(|p| rejected_count(&e, p, "busy"))
            .sum::<f64>()
    };
    soon("130 refused busy", || busy() == 130.0).await;
    assert_eq!(e.header_stage_in_use(), 50);
    assert!(watch.await.unwrap() <= 50, "never past the stage's places");
    assert!(e.header_permits_in_use() + e.header_waiting() <= 50);
    drop(held);
    all_returned(&e).await;
}

// C1: the header stage's count goes back to 0 on every path: refused
// (busy), timed out waiting for a permit (slow_header), timed out reading
// (slow_header), a header error (no_header), and a header read (at the
// permit's return, while the session is still open). RED with the place
// never given back (each step's count stays up).
#[tokio::test(flavor = "multi_thread")]
async fn the_header_stage_count_returns_on_every_path() {
    let f = Fixture::new(&doc(), |l: &mut Limits| {
        l.header_stage = 94;
        l.header_pool = 1;
        l.header_timeout = Duration::from_millis(600);
    })
    .await;
    let e = f.edge.clone();
    let zero = |what: &'static str| {
        let e = e.clone();
        async move {
            soon(what, || {
                e.header_stage_in_use() == 0 && e.header_stage_entries() == 0
            })
            .await
        }
    };
    // A header read: the place goes back with the permit, before the
    // session ends.
    let mut a = f.open("100.64.0.7:40000").await;
    zero("after a header read").await;
    assert_eq!(e.sessions(), 1);
    ping(&mut a).await;
    drop(a);
    // A header error.
    let mut c = TcpStream::connect(f.addr).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let _ = read_to_close(&mut c, false).await;
    assert_eq!(f.rejected("no_header"), 1.0);
    zero("after no_header").await;
    // A read that times out.
    let mut s1 = stallers(f.addr, 1).await;
    soon("the staller holds the permit", || {
        e.header_permits_in_use() == 1
    })
    .await;
    let _ = read_to_close(&mut s1[0], false).await;
    assert_eq!(f.rejected("slow_header"), 1.0);
    zero("after slow_header (the read)").await;
    // A wait for the one permit that times out (its holder kept past its
    // header by the test hook).
    f.edge.set_header_hold(Some(Duration::from_secs(2)));
    let mut h = TcpStream::connect(f.addr).await.unwrap();
    h.write_all(&v2_header("100.64.0.7:40001")).await.unwrap();
    soon("h holds the permit", || e.header_permits_in_use() == 1).await;
    let mut w = TcpStream::connect(f.addr).await.unwrap();
    w.write_all(&v2_header("100.64.0.7:40002")).await.unwrap();
    soon("one waits", || e.header_waiting() == 1).await;
    assert_eq!(e.header_stage_in_use(), 2);
    let _ = read_to_close(&mut w, false).await;
    assert_eq!(f.rejected("slow_header"), 2.0);
    soon("w's place back", || e.header_stage_in_use() == 1).await;
    ping(&mut h).await;
    zero("after slow_header (the wait) and h's header").await;
    f.edge.set_header_hold(None);
    drop((s1, h));
    // Refused at the stage: hs's reserve and the 47 shared taken.
    let g = stage_fixture(94, Duration::from_secs(4)).await;
    let held = stallers(g.addr, 48).await;
    let ge = g.edge.clone();
    soon("hs at the stage's limit", || ge.header_stage_in_use() == 48).await;
    refused_busy_at_once(g.addr, "100.64.0.7:40000").await;
    assert_eq!(ge.header_stage_in_use(), 48);
    drop(held);
    all_returned(&ge).await;
    all_returned(&e).await;
}

// The deny-side pin tests/vectors/accepted/edge_header_stage_cap.json:
// each case's held connections, then one more; Rust's answer is the
// pin's (Go reads that connection's header and admits it), and each
// `not_refused` case is admitted as Go's.
#[tokio::test(flavor = "multi_thread")]
async fn deny_side_header_stage_cap_pinned() {
    let pin: serde_json::Value =
        serde_json::from_slice(&vector_files::bytes("accepted/edge_header_stage_cap")).unwrap();
    assert_eq!(pin["class"], "edge-header-stage-cap");
    let ports = |p: &str| match p {
        "hs" => 9001,
        "tm" => 9002,
        "yy" => 9004,
        _ => panic!("{p}"),
    };
    let run = |c: serde_json::Value| async move {
        let mut f = stage_fixture(
            c["header_stage"].as_u64().unwrap() as usize,
            Duration::from_secs(4),
        )
        .await;
        let mut addrs = std::collections::BTreeMap::new();
        addrs.insert("hs".to_string(), f.addr);
        for p in ["tm", "yy"] {
            addrs.insert(p.to_string(), f.serve_also(p, ports(p)).await);
        }
        let mut held = Vec::new();
        let mut n = 0;
        for h in c["held"].as_array().unwrap() {
            let (p, k) = (h[0].as_str().unwrap(), h[1].as_u64().unwrap() as usize);
            held.extend(stallers(addrs[p], k).await);
            n += k;
        }
        let e = f.edge.clone();
        soon("the held ones at the stage", || {
            e.header_stage_in_use() == n
        })
        .await;
        let who = c["connect"].as_str().unwrap();
        let src = c["header"].as_str().unwrap();
        (f, addrs[who], who.to_string(), src.to_string(), held, n)
    };
    let cases = pin["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!(c["go"]["outcome"], "admit", "{name}");
        let w = &c["rust"];
        assert_eq!(w["outcome"], "reject", "{name}");
        let (f, addr, who, src, held, n) = run(c.clone()).await;
        // Reset before its connect returned: an RST all the same.
        let (got, close) = match connect_edge(addr).await {
            Some(mut s) => {
                // A write that meets the RST takes the socket's error.
                let reset = s
                    .write_all(&v2_header(&src))
                    .await
                    .is_err_and(|e| is_reset(&e));
                read_to_close(&mut s, reset).await
            }
            None => (Vec::new(), "rst".to_string()),
        };
        assert_eq!(
            String::from_utf8_lossy(&got),
            w["reply"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(close, w["close"].as_str().unwrap(), "{name}");
        let reason = w["reason"].as_str().unwrap();
        assert_eq!(rejected_count(&f.edge, &who, reason), 1.0, "{name}");
        assert_eq!(accepted_count(&f.edge, &who), 0.0, "{name}");
        assert_eq!(f.edge.header_stage_in_use(), n, "{name}: took nothing");
        drop(held);
        all_returned(&f.edge).await;
    }
    for c in pin["not_refused"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        assert_eq!(c["go"]["outcome"], "admit", "{name}");
        assert_eq!(c["rust"]["outcome"], "admit", "{name}");
        let (f, addr, who, src, held, _) = run(c.clone()).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&v2_header(&src)).await.unwrap();
        ping(&mut s).await;
        assert_eq!(accepted_count(&f.edge, &who), 1.0, "{name}");
        drop(s);
        drop(held);
        all_returned(&f.edge).await;
    }
}

/// The case `name` of accepted/edge_header_pool.json (C-I1: the pin is
/// what the test replays) with its pool size and header timeout; Go
/// admits every case.
fn pool_pin(name: &str) -> (serde_json::Value, usize, Duration) {
    let (list, c) = vector_files::pin_case("accepted/edge_header_pool", name);
    assert_eq!(c["go"]["outcome"], "admit", "{name}");
    let want = if list == "cases" { "reject" } else { "admit" };
    assert_eq!(c["rust"]["outcome"], want, "{name}");
    if list == "cases" {
        assert_eq!(c["rust"]["reason"], "slow_header", "{name}");
    }
    let pool = c["header_pool"].as_u64().unwrap() as usize;
    let timeout = Duration::from_millis(c["timeout_ms"].as_u64().unwrap());
    (c, pool, timeout)
}

// I1: a flood of header-stage connections from several providers holds
// at most the pool's permits (so at most that many 4 KiB readers); the
// rest wait holding no reader, and every one ends slow_header at its
// timeout. 94 permits: a reserve of 1 per provider, 47 shared. RED with
// the reader allocated before (no pool): nothing waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_flood_never_passes_the_pool() {
    let (c, pool, timeout) = pool_pin("a_header_flood_never_passes_the_pool");
    let mut f = fixture(pool, timeout).await;
    let tm = f.serve_also("tm", 9002).await;
    let yy = f.serve_also("yy", 9004).await;
    let mut held = Vec::new();
    let mut total = 0;
    for h in c["held"].as_array().unwrap() {
        let addr = match h[0].as_str().unwrap() {
            "hs" => f.addr,
            "tm" => tm,
            "yy" => yy,
            p => panic!("{p}"),
        };
        let n = h[1].as_u64().unwrap() as usize;
        held.extend(stallers(addr, n).await);
        total += n;
    }
    let (permits, waiting, rejected) = (
        c["rust"]["permits"].as_u64().unwrap() as usize,
        c["rust"]["waiting"].as_u64().unwrap() as usize,
        c["rust"]["rejected"].as_u64().unwrap() as f64,
    );
    let e = f.edge.clone();
    soon("all of them at the header stage", || {
        e.header_permits_in_use() + e.header_waiting() == total
    })
    .await;
    assert_eq!(
        e.header_permits_in_use(),
        permits,
        "the 3 reserves + every shared"
    );
    assert_eq!(e.header_waiting(), waiting);
    // While they wait, never more permits than the pool's.
    let end = Instant::now() + Duration::from_millis(500);
    while Instant::now() < end {
        assert!(e.header_permits_in_use() <= permits);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let reason = c["rust"]["reason"].as_str().unwrap().to_string();
    soon("every one rejected", || {
        ["hs", "tm", "yy"]
            .iter()
            .map(|p| rejected_count(&e, p, &reason))
            .sum::<f64>()
            == rejected
    })
    .await;
    drop(held);
    all_returned(&e).await;
}

// I1: a provider holding nothing still gets its header reserve however
// another provider floods the pool; a provider whose reserve is spent
// waits. RED with no reserve (the pool all shared): yy's connection waits
// out its timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_holding_nothing_gets_its_header_reserve() {
    let (c, pool, timeout) = pool_pin("a_provider_holding_nothing_gets_its_header_reserve");
    let mut f = fixture(pool, timeout).await;
    let yy = f.serve_also("yy", 9004).await;
    assert_eq!(c["held"][0][0], "hs");
    let held = stallers(f.addr, c["held"][0][1].as_u64().unwrap() as usize).await;
    let (permits, waiting) = (
        c["rust"]["permits"].as_u64().unwrap() as usize,
        c["rust"]["waiting"].as_u64().unwrap() as usize,
    );
    let e = f.edge.clone();
    soon("hs's reserve and every shared permit taken", || {
        e.header_permits_in_use() == permits && e.header_waiting() == waiting
    })
    .await;
    let start = Instant::now();
    let mut c = TcpStream::connect(yy).await.unwrap();
    c.write_all(&v2_header("10.52.0.1:40000")).await.unwrap();
    ping(&mut c).await;
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "admitted at once"
    );
    assert_eq!(accepted_count(&e, "yy"), 1.0);
    drop(c);
    drop(held);
    all_returned(&e).await;
}

// I1: a connection that gets no permit within its header timeout is
// rejected slow_header (an RST, as Go's slow_header) at that timeout,
// though it sent its header at once. 1 permit (no reserve); the
// timeout starts before the wait, as Go's read deadline. With equal
// timeouts and the FIFO hand-off every holder ahead of a waiter times
// out first, so the holder here outlasts the waiter's deadline through
// the test hook that holds a permit past its header.
#[tokio::test(flavor = "multi_thread")]
async fn a_permit_wait_ends_slow_header_at_the_timeout() {
    let (c, pool, timeout) = pool_pin("a_permit_wait_ends_slow_header_at_the_timeout");
    assert_eq!(c["rust"]["close"], "rst");
    assert_eq!(c["rust"]["rejected"], 1);
    let f = fixture(pool, timeout).await;
    f.edge.set_header_hold(Some(Duration::from_secs(3)));
    let e = f.edge.clone();
    let mut a = TcpStream::connect(f.addr).await.unwrap();
    a.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    soon("a holds the permit", || e.header_permits_in_use() == 1).await;
    let start = Instant::now();
    let mut c = TcpStream::connect(f.addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.8:40001")).await.unwrap();
    soon("one waits", || e.header_waiting() == 1).await;
    let (got, close) = read_to_close(&mut c, false).await;
    let took = start.elapsed();
    assert!(got.is_empty());
    assert_eq!(close, "rst", "slow_header resets");
    assert!(took + Duration::from_millis(50) >= timeout, "{took:?}");
    assert!(took < timeout + Duration::from_millis(1500), "{took:?}");
    assert_eq!(f.rejected("slow_header"), 1.0);
    assert_eq!(e.header_waiting(), 0, "the waiter left the queue");
    // The holder goes on once held: admitted.
    ping(&mut a).await;
    assert_eq!(accepted_count(&e, "hs"), 1.0);
    drop(a);
    all_returned(&e).await;
}

// A freed permit goes to the waiter at once: the staller gives up (its
// header read ends no_header), the waiting connection is admitted well
// within its timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_freed_permit_admits_the_waiter() {
    let (c, pool, timeout) = pool_pin("a_freed_permit_admits_the_waiter");
    let f = fixture(pool, timeout).await;
    let held = stallers(f.addr, c["held"][0][1].as_u64().unwrap() as usize).await;
    let e = f.edge.clone();
    soon("the staller holds the permit", || {
        e.header_permits_in_use() == 1
    })
    .await;
    let mut c = TcpStream::connect(f.addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    soon("one waits", || e.header_waiting() == 1).await;
    let start = Instant::now();
    drop(held);
    ping(&mut c).await;
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(f.rejected("no_header"), 1.0);
    assert_eq!(accepted_count(&e, "hs"), 1.0);
    drop(c);
    all_returned(&e).await;
}

/// A leg's TCP options: nodelay, SO_KEEPALIVE, and its idle, interval
/// and count.
type LegOpts = (Leg, bool, bool, Duration, Duration, u32);

// M3: the accepted gateway connection and the dial to Traefik are both
// TCP_NODELAY (Go's net package sets it on every TCPConn). RED without
// set_nodelay: both false. Fix round 5, I1: both have SO_KEEPALIVE with
// Go 1.23+'s defaults (a zero KeepAlive / KeepAliveConfig: idle 15 s,
// interval 15 s, count 9). RED without the keepalive: off, the kernel's
// defaults.
#[tokio::test(flavor = "multi_thread")]
async fn both_tcp_legs_are_nodelay() {
    let f = fixture(0, Duration::ZERO).await;
    let seen: Arc<Mutex<Vec<LegOpts>>> = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    f.edge
        .set_socket_hook(Some(Arc::new(move |leg, c: &TcpStream| {
            let k = socket2::SockRef::from(c);
            s.lock().unwrap().push((
                leg,
                c.nodelay().unwrap(),
                k.keepalive().unwrap(),
                k.tcp_keepalive_time().unwrap(),
                k.tcp_keepalive_interval().unwrap(),
                k.tcp_keepalive_retries().unwrap(),
            ));
        })));
    let c = f.open("100.64.0.7:40000").await;
    let go = |leg| {
        (
            leg,
            true,
            true,
            Duration::from_secs(15),
            Duration::from_secs(15),
            9,
        )
    };
    assert_eq!(
        *seen.lock().unwrap(),
        vec![go(Leg::Gateway), go(Leg::Traefik)]
    );
    drop(c);
    all_returned(&f.edge).await;
}
