//! The listeners under load, as main wires them: the browser-certificate
//! lock under concurrent requests and their deadlines, and D12's
//! connection cap under concurrent accepts (per listener).
//!
//! Margins are for a loaded debug build: deadlines of seconds, never
//! hundreds of milliseconds.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice,
    clippy::unchecked_time_subtraction
)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use enroll::browsercert::test_hooks;
use enroll::server::{Listener, ServeOpts, Tuning};
use serde_json::Value;
use support::world::{send, serial, World};

const BEARER: &str = "Bearer 0123456789abcdef0123456789abcdef-api";
const BROWSER: &str = "/internal/browser-certificates";
const DEADLINE: Duration = Duration::from_secs(3);
const HOLD: Duration = Duration::from_secs(9);

fn error(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap();
    v["error"].as_str().unwrap().to_string()
}

/// Six concurrent browser-certificate requests on the real API listener
/// with the issue held past their deadline: the one that takes the slot
/// and the five waiting for it each answer Go's 503 at their own
/// deadline (well before the holder is done), only the holder asks Vault
/// to sign, its late result is discarded, and the slot is free after.
#[test]
fn browser_lock_under_deadline() {
    let _g = serial();
    let w = World::tuned(Tuning::go().with_timeouts(DEADLINE, DEADLINE));
    test_hooks::set_issue_delay(HOLD);
    let discards = test_hooks::discards();
    let api = w.addr(Listener::Api).to_string();
    let users = ["alice", "bob", "alice", "bob", "alice", "bob"];
    let threads: Vec<_> = users
        .iter()
        .map(|u| {
            let api = api.clone();
            let body = format!(r#"{{"user":"{u}","days":5,"max_days":30,"max_active":20}}"#);
            std::thread::spawn(move || {
                let start = Instant::now();
                let r = send(&api, "POST", BROWSER, &body, &[("Authorization", BEARER)]);
                (r, start.elapsed())
            })
        })
        .collect();
    for t in threads {
        let (r, took) = t.join().unwrap();
        assert!(
            r.code == 503 && error(&r.body) == "the certificate authority did not answer in time",
            "{} {}",
            r.code,
            r.body_str()
        );
        assert!(
            took >= DEADLINE - Duration::from_millis(50) && took < HOLD - Duration::from_secs(1),
            "answered after {took:?}"
        );
    }
    let n = w.logs().matches("context deadline exceeded\n").count();
    assert_eq!(n, 6, "{}", w.logs());
    // The holder's issue ends: one sign, its result discarded.
    let start = Instant::now();
    while test_hooks::discards() == discards && start.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(test_hooks::discards(), discards + 1, "the late result");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(w.fp.count("PUT pki_file/sign/"), 1, "{:?}", w.fp.calls());
    test_hooks::set_issue_delay(Duration::ZERO);
    drop(w);
    // The slot is free (the lock is process-wide): Go's deadline.
    let w = World::new();
    let r = send(
        w.addr(Listener::Api),
        "POST",
        BROWSER,
        r#"{"user":"bob","days":5,"max_days":30,"max_active":20}"#,
        &[("Authorization", BEARER)],
    );
    assert_eq!(r.code, 201, "{}", r.body_str());
}

const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";

/// Reads one /healthz answer off a kept-alive connection.
fn read_ok(c: &mut TcpStream) -> bool {
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    while !got.ends_with(b"\r\n\r\nok\n") {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => return false,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    true
}

/// D12's cap, per listener, under a burst of concurrent connections:
/// production's is 1024; with a cap of 8, 120 clients connecting at once
/// are all served, never more than 8 at a time (a client counts from its
/// answer to its close, which the server sees only after: a lower bound
/// of the server's count); a full public listener leaves the API one
/// serving.
#[test]
fn cap_under_concurrent_accept() {
    let _g = serial();
    {
        let w = World::new();
        let o = w.state.serve_opts();
        let go = ServeOpts::go();
        assert_eq!(o.max_conns(), 1024);
        assert_eq!(o.idle_timeout(), go.idle_timeout());
        assert_eq!(o.read_header_timeout(), Duration::from_secs(10));
    }
    const CAP: usize = 8;
    let w = World::tuned(Tuning::go().with_serve(ServeOpts::go().with_cap(CAP)));
    let public = w.addr(Listener::Public).to_string();
    let active = Arc::new(AtomicUsize::new(0));
    let max = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(120));
    let threads: Vec<_> = (0..120)
        .map(|_| {
            let (public, active, max, served, barrier) = (
                public.clone(),
                active.clone(),
                max.clone(),
                served.clone(),
                barrier.clone(),
            );
            std::thread::spawn(move || {
                barrier.wait();
                let mut c = TcpStream::connect(&public).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
                c.write_all(HEALTHZ).unwrap();
                if !read_ok(&mut c) {
                    return;
                }
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(now, Ordering::SeqCst);
                served.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                active.fetch_sub(1, Ordering::SeqCst);
                drop(c);
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(served.load(Ordering::SeqCst), 120);
    let m = max.load(Ordering::SeqCst);
    assert!(
        m <= CAP,
        "{m} connections served at once over the cap {CAP}"
    );
    assert!(m >= CAP / 2, "only {m} at once: the cap was never used");

    // A full public listener: one more connection waits, the API
    // listener's cap is its own.
    let mut held: Vec<TcpStream> = (0..CAP)
        .map(|_| {
            let mut c = TcpStream::connect(&public).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            c.write_all(HEALTHZ).unwrap();
            assert!(read_ok(&mut c));
            c
        })
        .collect();
    let mut extra = TcpStream::connect(&public).unwrap();
    extra.write_all(HEALTHZ).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    let mut buf = [0u8; 64];
    assert!(extra.read(&mut buf).is_err(), "served over the cap");
    let r = send(
        w.addr(Listener::Api),
        "GET",
        "/internal/certificates",
        "",
        &[],
    );
    assert_eq!(r.code, 401, "the API listener: {}", r.body_str());
    held.pop();
    extra
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    assert!(read_ok(&mut extra), "never served once a slot was free");
}
