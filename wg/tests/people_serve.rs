//! `Role::serve` against people_serve.json (wg/internal/people/
//! oracle_test.go: Go's Serve on a real stack): the listener-failure
//! texts, the ports a failed Serve leaves free, the return after ctx ends,
//! and the stack closed under it (Go keeps looping, logs its three lines
//! and returns nil once ctx ends). Plus D24: a panic in the :80 handler.
//! Its own binary: the standard log is global.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/people.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use support::*;
use wg::people::{self, Role};
use wg::tunnel::Stack;

/// One test at a time: the log output is process-wide.
static LOG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn vectors(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

/// The oracle's `take`: one of the four ports opened on the stack.
enum Held {
    Tcp(#[allow(dead_code)] wg::netstack::TunnelListener),
    Udp(#[allow(dead_code)] wg::netstack::TunnelUdp),
}

const PORTS: [&str; 4] = ["443", "80", "53/tcp", "53/udp"];

fn take(s: &Stack, p: &str) -> Option<Held> {
    match p {
        "443" => s.listen_tcp(443).ok().map(Held::Tcp),
        "80" => s.listen_tcp(80).ok().map(Held::Tcp),
        "53/tcp" => s.listen_tcp(53).ok().map(Held::Tcp),
        "53/udp" => s.listen_udp(53).ok().map(Held::Udp),
        _ => panic!("port {p}"),
    }
}

fn free_ports(s: &Stack, skip: &str) -> Vec<String> {
    PORTS
        .iter()
        .filter(|p| **p != skip)
        .filter(|p| take(s, p).is_some())
        .map(|p| p.to_string())
        .collect()
}

fn role_on(s: &Arc<Stack>) -> Arc<Role> {
    let c = TestClock::new(pt0());
    Arc::new(Role::new(s.clone(), prefix("10.213.0.0/22"), c.clock()))
}

fn spawn_serve(
    r: &Arc<Role>,
    ctx: &gocompat::http::server::Ctx,
) -> tokio::task::JoinHandle<Result<(), String>> {
    let (r, x, e) = (r.clone(), ctx.clone(), edge(&TestClock::new(pt0())));
    tokio::spawn(async move { r.serve(x, e, Arc::new(NopDns)).await })
}

fn result_text(r: Result<(), String>) -> String {
    r.err().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_vectors() {
    let _g = LOG.lock().await;
    let v = vectors("people_serve");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let want_free: Vec<String> = c["free_after"]
            .as_array()
            .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        let s = stack_with(new_key(), "10.213.0.1");
        let r = role_on(&s);
        let ctx = gocompat::http::server::Ctx::new();
        match name {
            n if n.starts_with("taken_") => {
                let p = c["taken"].as_str().unwrap();
                let held = take(&s, p).expect("held");
                let h = spawn_serve(&r, &ctx);
                let got = tokio::time::timeout(Duration::from_secs(3), h)
                    .await
                    .map(|j| result_text(j.unwrap()))
                    .unwrap_or_else(|_| "running".to_string());
                assert_eq!(got, c["result"].as_str().unwrap(), "{name}");
                assert_eq!(free_ports(&s, p), want_free, "{name}: free after");
                drop(held);
            }
            "ctx_cancelled" => {
                let h = spawn_serve(&r, &ctx);
                tokio::time::sleep(Duration::from_millis(200)).await;
                ctx.cancel();
                let got = tokio::time::timeout(Duration::from_secs(3), h)
                    .await
                    .map(|j| result_text(j.unwrap()))
                    .unwrap_or_else(|_| "running".to_string());
                assert_eq!(got, c["result"].as_str().unwrap(), "{name}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                assert_eq!(free_ports(&s, ""), want_free, "{name}: free after");
            }
            "stack_closed" => {
                let log = LogBuf::default();
                gocompat::log::set_output(Some(Box::new(log.clone())));
                let h = spawn_serve(&r, &ctx);
                tokio::time::sleep(Duration::from_millis(200)).await;
                s.close().await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                let returned = h.is_finished();
                assert_eq!(
                    returned,
                    c["closed_returned"].as_bool().unwrap_or(false),
                    "{name}: returned within 1 s"
                );
                let mut lines: Vec<String> = log
                    .messages()
                    .into_iter()
                    .filter(|l| l.contains("people:"))
                    .collect();
                lines.sort();
                lines.dedup();
                let want: Vec<String> = c["closed_log"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
                ctx.cancel();
                let got = tokio::time::timeout(Duration::from_secs(3), h)
                    .await
                    .map(|j| result_text(j.unwrap()))
                    .unwrap_or_else(|_| "running".to_string());
                gocompat::log::set_output(None);
                assert_eq!(lines, want, "{name}: log");
                assert_eq!(got, c["result"].as_str().unwrap(), "{name}");
            }
            n => panic!("case {n}"),
        }
        s.close().await;
    }
}

/// D24: a panic in the :80 handler (the test-hooks Host) answers 500
/// `internal error\n`, logs the line without the message, counts
/// wg_panics_total{task="people_http"}, and the server goes on.
#[tokio::test(flavor = "multi_thread")]
async fn panic_in_redirect_handler_500_and_counted() {
    let _g = LOG.lock().await;
    let m = Arc::new(wg::metrics::Metrics::new());
    let log = LogBuf::default();
    gocompat::log::set_output(Some(Box::new(log.clone())));
    let sv = served(Some(m.clone())).await;
    let req = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", people::PANIC_HOST);
    let (out, _) = exchange(
        sv.dial(80).await,
        req.as_bytes(),
        false,
        Duration::from_millis(800),
    )
    .await;
    let (after, _) = exchange(
        sv.dial(80).await,
        b"GET /a HTTP/1.1\r\nHost: x.example\r\n\r\n",
        false,
        Duration::from_millis(800),
    )
    .await;
    sv.ctx.cancel();
    gocompat::log::set_output(None);
    let out = String::from_utf8(norm_date(&out)).unwrap();
    assert_eq!(
        out,
        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: *\r\nContent-Length: 15\r\n\r\ninternal error\n"
    );
    assert!(
        String::from_utf8_lossy(&after).starts_with("HTTP/1.1 308 Permanent Redirect\r\n"),
        "{after:?}"
    );
    let msgs = log.messages();
    assert!(
        msgs.iter()
            .any(|l| l == "wg: ERROR: request handler panicked (people :80)"),
        "{msgs:?}"
    );
    assert!(!msgs.iter().any(|l| l.contains("test hook")), "{msgs:?}");
    let reply = wg::goport::prom::handler(&*m.gatherer(None), &gocompat::http::Header::new(), b"");
    let scrape = String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap();
    assert!(
        scrape.contains("wg_panics_total{task=\"people_http\"} 1\n"),
        "{scrape}"
    );
}
