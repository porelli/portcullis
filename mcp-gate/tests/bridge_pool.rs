#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! I3 (Task 17 part 2, the main session's ruling, option c): ONE
//! gate-wide 896 MiB pool that the downstream bodies (3×) and the decoded
//! upstream results (28×) share. Conditions 1–4 and n1; the bridge's
//! `deny:result_budget` pinned in accepted/bridge_i3_result_budget.json.

mod support;

use std::sync::Arc;
use std::time::Duration;

use mcp_gate::limits::{charge, InFlight, InFlightRefusal, Pool, POOL_BYTES, RESULT_FACTOR};
use mcp_gate::mcpsdk::server::{BoxFuture, ToolHandler};

use support::fake_companion::{self, text_result, tool};
use support::{call, ctx10, eventually, result_text, snapshot, v, Harness, GITEA_UP};

/// The accepted pin's case `name`.
fn pin(name: &str) -> serde_json::Value {
    let p = format!(
        "{}/tests/vectors/accepted/bridge_i3_result_budget.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone();
    assert_eq!(c["go_allows"], true);
    c
}

/// Condition 1: one maximal body charge (8 MiB × 3) and one maximal
/// result charge (16 MiB × 28) fit together on an idle gate.
#[tokio::test]
async fn one_max_body_and_one_max_result_fit() {
    let f = InFlight::new();
    let pool = f.pool();
    assert_eq!(pool.size(), POOL_BYTES);
    assert_eq!(pool.available(), POOL_BYTES as usize);
    let body = f
        .admit("alice", charge(8 << 20), std::future::pending())
        .await
        .expect("the maximal body");
    let mut res = pool.lease();
    assert!(res.grow(16 << 20), "the maximal result");
    assert_eq!(
        pool.available() as i64,
        POOL_BYTES - (8 << 20) * 3 - (16 << 20) * RESULT_FACTOR
    );
    drop(res);
    drop(body);
    assert_eq!(pool.available(), POOL_BYTES as usize);
}

/// Condition 2: a result lease never waits. A pool filled by body charges
/// refuses a result charge at once; once a body ends, it fits.
#[tokio::test]
async fn result_charge_never_waits() {
    let pool = Pool::new(charge(1 << 20) * 2);
    let f = InFlight::with_pool(6, pool.clone(), Duration::from_secs(2));
    let b1 = f
        .admit("alice", charge(1 << 20), std::future::pending())
        .await
        .unwrap();
    let b2 = f
        .admit("bob", charge(1 << 20), std::future::pending())
        .await
        .unwrap();
    assert_eq!(pool.available(), 0);
    let t = std::time::Instant::now();
    let mut l = pool.lease();
    assert!(!l.grow(1));
    assert!(t.elapsed() < Duration::from_millis(50), "{:?}", t.elapsed());
    assert_eq!(l.bytes(), 0, "a refused grow takes nothing");
    drop(b1);
    assert!(l.grow(1024));
    drop(l);
    drop(b2);
    assert_eq!(pool.available(), pool.size() as usize);
}

/// Condition 3: a body refusal keeps Go's 503 after `BudgetWait` (2 s),
/// never later, also when result leases fill the pool.
#[tokio::test(start_paused = true)]
async fn body_refused_after_two_seconds_when_results_fill_the_pool() {
    let pool = Pool::new(charge(1 << 20));
    let f = InFlight::with_pool(6, pool.clone(), Duration::from_secs(2));
    let mut l = pool.lease();
    assert!(l.grow(1));
    let t = tokio::time::Instant::now();
    let r = f
        .admit("alice", charge(1 << 20), std::future::pending())
        .await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert_eq!(t.elapsed(), Duration::from_secs(2));
    drop(l);
    assert!(f
        .admit("alice", charge(1 << 20), std::future::pending())
        .await
        .is_ok());
}

fn big_tool(text_len: usize) -> ToolHandler {
    Arc::new(move |_ctx, _req| -> BoxFuture<_> {
        Box::pin(async move { Ok(text_result(&"r".repeat(text_len))) })
    })
}

/// Condition 4: no room for a result = `deny:result_budget` with the fixed
/// text: a tools/call as an isError result, any other method -32603.
/// Nothing is held afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn result_budget_refusal_through_bridge() {
    // Room for the small answers (initialize, the tools pages,
    // list_issues), not for 200 KiB × 28.
    let up = fake_companion::start(&[], move |_, s| {
        s.add_tool(tool("big"), Some(big_tool(200 << 10))).unwrap();
    })
    .await;
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.pool = Some(p2);
    })
    .await;
    let size = pool.size() as usize;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, _) = h.connect("alice", v(ver)).await;
        let r = call(&cs, "list_issues", None).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues", "{ver}");
        let want = pin("tools/call result over the pool");
        let r = call(&cs, "big", None).await.unwrap();
        assert!(r.is_error, "{ver}");
        assert_eq!(
            serde_json::json!(result_text(&r)),
            want["rust"]["text"],
            "{ver}"
        );
        // The leases all came back; a small call still works.
        assert!(
            eventually(5, || pool.available() == size).await,
            "{}",
            pool.available()
        );
        let r = call(&cs, "list_issues", None).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues", "{ver}");
    }
    let d: Vec<_> = h
        .event_list()
        .into_iter()
        .filter(|e| e.tool == "big")
        .map(|e| e.decision)
        .collect();
    assert_eq!(d, ["deny:result_budget", "deny:result_budget"]);
    assert!(eventually(5, || pool.available() == size).await);

    // Any other method: -32603 (a tools page with a 200 KiB description).
    let big_desc = "d".repeat(200 << 10);
    let up2 = fake_companion::start(&[], move |_, s| {
        let mut t = tool("described");
        t.description = big_desc.clone();
        s.add_tool(t, None).unwrap();
    })
    .await;
    let pool2 = Pool::new(2 << 20);
    let p3 = pool2.clone();
    let h2 = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up2.port)], |c| {
        c.pool = Some(p3);
    })
    .await;
    let want_l = pin("tools/list result over the pool");
    let (cs2, _) = h2.connect("alice", v("2025-11-25")).await;
    let e = cs2
        .list_tools(&ctx10(), &Default::default())
        .await
        .unwrap_err();
    let w = e.rpc_error().expect("a JSON-RPC error");
    assert_eq!(serde_json::json!(w.code), want_l["rust"]["code"]);
    assert_eq!(serde_json::json!(w.message), want_l["rust"]["message"]);
    assert_eq!(h2.decisions("tools/list"), ["deny:result_budget"]);
    assert!(up2.rec.called().is_empty());
    let size2 = pool2.size() as usize;
    assert!(eventually(5, || pool2.available() == size2).await);
}

/// n1 / the hand-off: a call's stream of notifications (each event
/// charged, never a result) and its result give the pool back: empty
/// again once the answer is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notification_stream_returns_the_pool_to_empty() {
    let up = fake_companion::start(&[], |_, s| {
        let h: ToolHandler = Arc::new(|ctx, req| -> BoxFuture<_> {
            Box::pin(async move {
                for i in 0..50 {
                    let p = format!(
                        r#"{{"progressToken":"p","progress":{i},"message":"{}"}}"#,
                        "m".repeat(4096)
                    );
                    let _ = req
                        .session
                        .notify(&ctx, "notifications/progress", p.into_bytes())
                        .await;
                }
                Ok(text_result("DONE"))
            })
        });
        s.add_tool(tool("noisy"), Some(h)).unwrap();
    })
    .await;
    // 50 × 4 KiB × 28 = 5.6 MiB if the events built up; 2 MiB holds one.
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.pool = Some(p2);
    })
    .await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "noisy", None).await.unwrap();
    assert_eq!(result_text(&r), "DONE");
    let size = pool.size() as usize;
    assert!(
        eventually(5, || pool.available() == size).await,
        "{}",
        pool.available()
    );
    assert!(!h
        .decisions("tools/call")
        .iter()
        .any(|d| d == "deny:result_budget"));
}
