#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! E1's supervisors and the reserved slot under load: a panicking task
//! is restarted (the access log's writer keeps the line it held), a
//! request future dropped before its line still fills its slot
//! (`deny:client_gone`, Go's fallback), and many people's calls at once
//! give exactly one line per tools/call.

mod common;
mod gate_env;
mod support;

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use gocompat::http::server::{
    self as http_server, Body, Handler as HttpHandler, HandlerFuture, Request,
};
use gocompat::http::Answer;
use mcp_gate::accesslog::{self, Line};
use mcp_gate::authz::Admitted;
use mcp_gate::config::Snapshot;
use mcp_gate::server::{self as gate_server, Forward};
use mcp_gate::supervise;

use gate_env::*;
use support::jwks::Jwks;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A future of about 8 KiB: a buffer held across an await.
async fn big_future() -> u8 {
    let buf = std::hint::black_box([7u8; 8192]);
    tokio::task::yield_now().await;
    std::hint::black_box(&buf)[8191]
}

/// `supervise::caught` boxes its future when called: a future awaiting it
/// (the gate's `serve_guarded`) holds the box's pointer, never an inline
/// copy of the guarded future (perf people_200x16: about 6 KiB per held
/// request while `caught` was an `async fn`). The guard still catches.
#[tokio::test]
async fn caught_keeps_no_inline_copy_of_its_future() {
    let inner = std::mem::size_of_val(&big_future());
    assert!(inner >= 8192, "the probe future is {inner} bytes");
    let outer = async { supervise::caught("test", big_future()).await };
    let size = std::mem::size_of_val(&outer);
    assert!(size < 256, "a future awaiting caught is {size} bytes");
    assert_eq!(outer.await, Some(7));
    let panicking = async {
        supervise::caught("test", async {
            tokio::task::yield_now().await;
            panic!("test: the guarded future panics");
        })
        .await
    };
    assert!(std::mem::size_of_val(&panicking) < 256);
    let r: Option<()> = panicking.await;
    assert_eq!(r, None);
}

/// Task 19 `task_panic_restarts` (E1): a supervised task that panics is
/// logged and run again; the access log's writer, panicking with a line
/// taken, writes that line after its restart (none lost, none twice).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_panic_restarts() {
    let cap = Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let runs = Arc::new(AtomicUsize::new(0));
    let r2 = runs.clone();
    let h = supervise::spawn("test task", move || {
        let r = r2.clone();
        async move {
            if r.fetch_add(1, Ordering::SeqCst) < 2 {
                panic!("test: the task panics");
            }
            std::future::pending::<()>().await;
        }
    });
    assert!(
        support::eventually(5, || runs.load(Ordering::SeqCst) == 3).await,
        "not restarted twice"
    );
    h.abort();
    let log = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
    assert_eq!(
        log.matches("ERROR: task panicked (test task)").count(),
        2,
        "{log}"
    );
    assert!(
        !log.contains("test: the task panics"),
        "the panic message was logged: {log}"
    );

    // The access log's writer.
    let snap = snap_source(Snapshot::default());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    d.log.panic_writer_once_for_tests();
    let l = |m: &str| Line {
        user: "alice".to_string(),
        method: m.to_string(),
        decision: "allow".to_string(),
        ..Line::default()
    };
    d.log.write(l("tools/list")).await.unwrap();
    d.log.write(l("tools/call")).await.unwrap();
    assert!(
        d.log.flush(Duration::from_secs(5)).await,
        "the restarted writer didn't flush"
    );
    let methods: Vec<String> = read_lines(&d.path)
        .iter()
        .map(|v| v["method"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(methods, ["tools/list", "tools/call"]);
    let log = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
    assert!(
        log.contains("ERROR: task panicked (access log writer)"),
        "{log}"
    );
    gocompat::log::set_output(None);
}

/// A forwarder that never answers.
struct Stuck {
    entered: AtomicI64,
}

impl Forward for Stuck {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
        _d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            Answer::default().into()
        })
    }
}

/// Carry: a request future is never dropped before its access-log line;
/// when it is (its connection task ends with it), the reserved slot is
/// filled `deny:client_gone` — Go's fallback for a call nobody answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_request_fills_reserved_slot() {
    let jwks = Jwks::start().await;
    let snap = snap_source(Snapshot {
        file: Some(support::vector_file(|_| {})),
        ..Snapshot::default()
    });
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Stuck {
        entered: AtomicI64::new(0),
    });
    let f2: Arc<dyn Forward> = fw.clone();
    let h: Arc<dyn HttpHandler> = handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO);
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    for body in [
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    ] {
        let (mut c, s) = tokio::io::duplex(1 << 16);
        let h = h.clone();
        let opts = gate_server::server_options();
        let t = tokio::spawn(async move {
            http_server::serve_conn(
                s,
                "127.0.0.1:5555".parse().unwrap(),
                "127.0.0.1:8080".parse().unwrap(),
                h,
                &opts,
                http_server::Ctx::new(),
            )
            .await;
        });
        let n = fw.entered.load(Ordering::SeqCst);
        c.write_all(&post_bytes("gitea.example.com", &tok, body))
            .await
            .unwrap();
        assert!(support::eventually(5, || fw.entered.load(Ordering::SeqCst) == n + 1).await);
        t.abort();
        let _ = t.await;
    }
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let lines = read_lines(&d.path);
    let got: Vec<(String, String, String)> = lines
        .iter()
        .map(|l| {
            (
                l["method"].as_str().unwrap().to_string(),
                l["tool"].as_str().unwrap().to_string(),
                l["decision"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    // Only the tools/call had a slot: a dropped list writes nothing (Go
    // writes its line only when the handler returns).
    assert_eq!(
        got,
        [(
            "tools/call".to_string(),
            "list_issues".to_string(),
            "deny:client_gone".to_string()
        )]
    );
    assert_eq!(lines[0]["user"], "alice");
}

/// Many people's sessions at once: one line per tools/call, each with
/// its own person, none lost or doubled.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_calls_one_line_each() {
    let e = Arc::new(
        Env::new(|v| {
            for k in [
                "resource_rpm",
                "resource_burst",
                "person_rpm",
                "tool_calls_rpm",
            ] {
                v["limits"][k] = 100_000.into();
            }
        })
        .await,
    );
    const PER: usize = 12;
    let people = ["alice", "bob"];
    let mut sessions = Vec::new();
    for p in people {
        for _ in 0..3 {
            sessions.push((p, e.connect(p).await));
        }
    }
    let failed = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();
    for (i, (p, cs)) in sessions.into_iter().enumerate() {
        let failed = failed.clone();
        tasks.push(tokio::spawn(async move {
            for j in 0..PER {
                let r =
                    call_res(&cs, "list_issues", Some(&format!(r#"{{"n":{i},"j":{j}}}"#))).await;
                if !matches!(&r, Ok(r) if text(r) == "ok list_issues") {
                    failed.store(true, Ordering::SeqCst);
                }
            }
            p
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(!failed.load(Ordering::SeqCst), "a call failed");
    let calls: Vec<_> = e
        .lines()
        .await
        .into_iter()
        .filter(|l| l["method"] == "tools/call")
        .collect();
    assert_eq!(calls.len(), people.len() * 3 * PER);
    for p in people {
        assert_eq!(
            calls.iter().filter(|l| l["user"] == p).count(),
            3 * PER,
            "{p}"
        );
    }
    let mut digests: Vec<&str> = calls
        .iter()
        .map(|l| l["args_sha256"].as_str().unwrap())
        .collect();
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(digests.len(), calls.len(), "a line written twice");
}
