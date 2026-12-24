//! The edge's per-connection state, measured for PORTING.md's memory sum
//! (fix round 4, I1): the futures' sizes (pinned here, so the boxing that
//! keeps a waiting connection small can't regress silently), and an
//! ignored Linux measurement of the resident memory each waiting
//! connection and each idle admitted session costs, all of it (the task,
//! its future, the session, the cap and budget entries, the socket's
//! registration):
//! `cargo test --test edge_memory -- --ignored --nocapture --test-threads 1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::arithmetic_side_effects
)]

#[cfg(target_os = "linux")]
#[path = "support/cgroup.rs"]
mod cgroup;
#[path = "support/edge.rs"]
mod support;

use support::*;
use tokio::net::{TcpListener, TcpStream};
use wg::edge::{hooks, Edge, Limits};

async fn pair() -> (TcpStream, TcpStream) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpStream::connect(ln.local_addr().unwrap()).await.unwrap();
    (ln.accept().await.unwrap().0, c)
}

// The sizes, printed and pinned: a connection waiting for a header permit
// holds only `serve_gateway`'s frame; the rest is boxed after the permit.
#[tokio::test]
async fn frame_sizes_are_pinned() {
    let tr = echo_traefik().await;
    let e = Edge::new(
        tr.addr,
        local(),
        fixed_doc(None),
        fixed_clock(now0()),
        Limits::default(),
    );
    let (gw, _c1) = pair().await;
    let (gw2, _c2) = pair().await;
    let t = tunnel_pair();
    let (srv, _cli) = t.connect().await;
    let s = hooks::frame_sizes(&e, gw, gw2, srv).unwrap();
    eprintln!("{s:?}");
    assert!(
        s.serve_gateway <= 1024,
        "the waiting frame: {}",
        s.serve_gateway
    );
    assert!(
        s.serve_gateway * 2 < s.read_header,
        "the boxed rest is the larger part"
    );
    // Task M: an accepted session's task holds the guard alone (the
    // splice's future is boxed once, never copied into the guard's frame:
    // 3 224 bytes before) and the gateway's frames are gone by then.
    assert!(s.spliced <= 64, "the session's task: {}", s.spliced);
    assert!(
        s.spliced_run <= 1536,
        "the splice's future: {}",
        s.spliced_run
    );
    assert_eq!(e.header_permits_in_use(), 0);
}

/// The process's resident bytes (Linux).
#[cfg(target_os = "linux")]
fn rss() -> usize {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: usize = s.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4096
}

/// `n` hook devices on hs (100.64.(1 + i / 250).(i % 250 + 1)), users
/// u0..u{users}; returns the document and the devices' addresses.
#[cfg(target_os = "linux")]
fn many_devices(n: usize, users: usize) -> (String, Vec<String>) {
    let mut devs = Vec::new();
    for i in 0..n {
        devs.push((
            format!("100.64.{}.{}", 1 + i / 250, i % 250 + 1),
            format!("u{}", i % users),
        ));
    }
    let refs: Vec<(&str, &str)> = devs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    (
        with_devices(&refs),
        devs.into_iter().map(|(a, _)| a).collect(),
    )
}

/// RSS growth per waiting connection and per idle admitted session.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, not a check (Linux)"]
async fn per_connection_rss() {
    use std::io::Write;
    use std::sync::Arc;
    use std::time::Duration;
    // A Traefik that accepts and holds its connections (no userspace
    // buffers: blocking std sockets in one thread).
    let traefik = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taddr = match traefik.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        std::net::SocketAddr::V6(_) => panic!("v6"),
    };
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for c in traefik.incoming() {
            held.push(c.unwrap());
        }
    });
    let (doc, ips) = many_devices(100, 20);
    let limits = Limits {
        max_per_provider: 1_000_000,
        header_pool: 1,
        // Past the header stage's cap: the 4000 waiters are measured.
        header_stage: 8192,
        header_timeout: Duration::from_secs(600),
        ..Limits::default()
    };
    let e = Arc::new(Edge::new(
        taddr,
        local(),
        fixed_doc(Some(must_doc(&doc))),
        fixed_clock(now0()),
        limits,
    ));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let _serve = tokio::spawn(e.clone().serve_provider_as(ln, "hs".to_string(), 9001));
    let connect = move || std::net::TcpStream::connect(addr).unwrap();
    // Warm up: one of each, then measure.
    let mut keep = vec![connect()];
    tokio::time::sleep(Duration::from_millis(300)).await;

    let n = 4000;
    let before = rss();
    let cg_before = cgroup::read();
    // Blocking connects (loopback: the kernel completes them at once),
    // so no client-side runtime state is counted.
    for _ in 0..n {
        keep.push(connect());
    }
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    while e.header_waiting() < n && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(e.header_waiting(), n);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let waiting = (rss() - before) as f64 / n as f64;
    eprintln!("waiting for a header permit: {waiting:.0} B a connection ({n})");
    // The cgroup's view (Task 18 step 3): both ends' kernel sockets are
    // in this process (the client end and the edge's accepted one).
    if let (Some(b), Some(a)) = (cg_before, cgroup::read()) {
        eprintln!(
            "{}",
            cgroup::per(
                "(c) a header-stage connection, client socket included",
                b,
                a,
                n
            )
        );
    }
    drop(keep);
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    while e.header_waiting() > 0 && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Idle admitted sessions: 1000 over 100 devices (10 each, under the
    // per-client 32), 20 users (50 each, under 128), within one
    // provider's 1040 slots.
    let n = 1000;
    let mut sessions = Vec::new();
    let before = rss();
    let cg_before = cgroup::read();
    for i in 0..n {
        let src = format!("{}:{}", ips[i % ips.len()], 20000 + i);
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(&v2_header(&src)).unwrap();
        sessions.push(c);
        // One header permit: admit one at a time.
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        while e.sessions() < i + 1 && tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    assert_eq!(e.sessions(), n);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let admitted = (rss() - before) as f64 / n as f64;
    eprintln!("an idle admitted session: {admitted:.0} B ({n})");
    // Four kernel sockets a session here: the client's, the edge's
    // accepted one, the edge's dial to Traefik and Traefik's accepted end.
    if let (Some(b), Some(a)) = (cg_before, cgroup::read()) {
        eprintln!(
            "{}",
            cgroup::per("(c) an idle edge session, 4 sockets included", b, a, n)
        );
    }
    drop(sessions);
}
