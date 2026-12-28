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

use mcp_gate::limits::{
    charge, pool_charge, InFlight, InFlightRefusal, Pool, BUDGET_WAIT, MAX_BODY_CHARGE,
    MAX_RESULT_CHARGE, PER_PERSON_CAP, POOL_BODY_FACTOR, POOL_BYTES, RESULT_FACTOR,
};
use mcp_gate::mcpsdk::client::{
    Client, ClientCapabilities, ClientOptions, ElicitationCapabilities, ElicitationHandler,
};
use mcp_gate::mcpsdk::protocol::{ElicitParams, ElicitResult, Implementation};
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, ServerResult, ToolHandler};
use mcp_gate::mcpsdk::streamable_client::{
    BoxFuture as SdkBoxFuture, RoundTrip, RtBody, RtError, RtResponse, Transport,
};

use support::fake_companion::{self, text_result, tool};
use support::{
    call, ctx10, cut_companion, eventually, result_text, snapshot, v, ClientOpts, Harness, GITEA_UP,
};

/// The accepted pin's case `name`.
fn pin(name: &str) -> serde_json::Value {
    pin_in("bridge_i3_result_budget.json", name)
}

/// Case `name` of the accepted pin `file`.
fn pin_in(file: &str, name: &str) -> serde_json::Value {
    let p = format!(
        "{}/tests/vectors/accepted/{file}",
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

/// Condition 1: one maximal body (8 MiB × 8 of the pool, × 3 of the
/// share) and one maximal result charge (16 MiB × 28) fit together on an
/// idle gate.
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
        POOL_BYTES - (8 << 20) * POOL_BODY_FACTOR - (16 << 20) * RESULT_FACTOR
    );
    assert_eq!(body.bytes(), (8 << 20) * 3, "the share's charge");
    assert_eq!(body.pool_bytes(), (8 << 20) * POOL_BODY_FACTOR);
    drop(res);
    drop(body);
    assert_eq!(pool.available(), POOL_BYTES as usize);
}

/// Condition 2: a result lease never waits. A pool filled by body charges
/// refuses a result charge at once; once a body ends, it fits.
#[tokio::test]
async fn result_charge_never_waits() {
    let pool = Pool::new(pool_charge(charge(1 << 20)) * 2);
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
    let pool = Pool::new(pool_charge(charge(1 << 20)));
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

/// B1 (fix round 1): one person's share is one maximal body charge and
/// one maximal result charge: 472 of the 896 MiB.
#[test]
fn per_person_cap_is_one_max_body_and_one_max_result() {
    assert_eq!(MAX_BODY_CHARGE, 24 << 20);
    assert_eq!(MAX_RESULT_CHARGE, 448 << 20);
    assert_eq!(PER_PERSON_CAP, MAX_BODY_CHARGE + MAX_RESULT_CHARGE);
    assert_eq!(PER_PERSON_CAP, 472 << 20);
    let c = pin("one person past the share");
    assert_eq!(c["rust"]["cap_bytes"], PER_PERSON_CAP);
}

/// B1: condition 1 holds for one person on an idle gate; past the share
/// a result is refused at once (the bridge's deny:result_budget) and a
/// body is Go's 429 refusal (`PersonBusy`); another person still fits;
/// everything is given back.
#[tokio::test]
async fn per_person_share() {
    let f = InFlight::new();
    let pool = f.pool();
    let alice: Arc<str> = Arc::from("alice");
    let bob: Arc<str> = Arc::from("bob");
    let body = f
        .admit("alice", charge(8 << 20), std::future::pending())
        .await
        .expect("the maximal body");
    let mut res = pool.lease_for(Some(&alice));
    assert!(res.grow(16 << 20), "the maximal result");
    assert_eq!(pool.share_of("alice"), PER_PERSON_CAP);
    let mut more = pool.lease_for(Some(&alice));
    assert!(!more.grow(1), "a result past the share");
    assert_eq!(more.bytes(), 0);
    assert_eq!(
        f.admit("alice", charge(1), std::future::pending())
            .await
            .err(),
        Some(InFlightRefusal::PersonBusy),
        "a body past the share: Go's 429"
    );
    assert_eq!(
        pool.share_of("alice"),
        PER_PERSON_CAP,
        "refusals take nothing"
    );
    let b = f
        .admit("bob", charge(8 << 20), std::future::pending())
        .await
        .expect("bob's body");
    let mut bres = pool.lease_for(Some(&bob));
    assert!(bres.grow(8 << 20), "bob's result");
    drop((body, res, more, b, bres));
    assert_eq!(pool.share_of("alice"), 0);
    assert_eq!(pool.share_of("bob"), 0);
    assert_eq!(pool.available(), POOL_BYTES as usize);
}

/// Task 22 round 5 (deny-side): the pool reserves 8× a body, the share
/// still 3×. Fourteen maximal bodies fill the 896 MiB pool; the fifteenth
/// is Go's 503 after `BudgetWait`, and its refused pool reservation gives
/// its share reservation and its slot back.
#[tokio::test(start_paused = true)]
async fn fourteen_max_bodies_fill_the_pool() {
    assert_eq!(POOL_BODY_FACTOR, 8);
    assert_eq!(pool_charge(charge(8 << 20)), 64 << 20);
    assert_eq!(
        pool_charge(charge(0)),
        charge(0) * 8 / 3,
        "the minimum scales too"
    );
    let f = InFlight::new();
    let pool = f.pool();
    let mut held = Vec::new();
    for i in 0..14 {
        let who = format!("p{i:02}");
        let c = f
            .admit(&who, charge(8 << 20), std::future::pending())
            .await
            .unwrap_or_else(|e| panic!("body {i}: {e}"));
        assert_eq!(pool.share_of(&who), 24 << 20, "the share takes 3×");
        held.push(c);
    }
    assert_eq!(pool.available(), 0, "14 × 64 MiB = 896 MiB");
    let t = tokio::time::Instant::now();
    let r = f
        .admit("p14", charge(8 << 20), std::future::pending())
        .await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert_eq!(t.elapsed(), BUDGET_WAIT);
    assert_eq!(pool.share_of("p14"), 0, "the share reservation given back");
    assert!(!f.people().contains_key("p14"), "the slot given back");
    // A person already holding a body is refused the same way, keeping
    // only the body it holds.
    let r = f
        .admit("p00", charge(8 << 20), std::future::pending())
        .await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert_eq!(pool.share_of("p00"), 24 << 20);
    assert_eq!(f.people().get("p00"), Some(&1));
    drop(held.pop());
    let c = f
        .admit("p14", charge(8 << 20), std::future::pending())
        .await
        .expect("room again");
    drop(c);
    drop(held);
    assert_eq!(pool.available(), POOL_BYTES as usize);
    assert!(f.people().is_empty());
}

/// Shrink gives back both reservations down to the read body's: 3× of
/// the share, 8× of the pool.
#[tokio::test]
async fn shrink_gives_back_both_reservations() {
    let f = InFlight::new();
    let pool = f.pool();
    let c = f
        .admit("alice", charge(8 << 20), std::future::pending())
        .await
        .expect("admitted");
    c.shrink(1 << 20);
    assert_eq!(c.bytes(), charge(1 << 20));
    assert_eq!(c.pool_bytes(), pool_charge(charge(1 << 20)));
    assert_eq!(pool.share_of("alice"), 3 << 20);
    assert_eq!(pool.available() as i64, POOL_BYTES - (8 << 20));
    drop(c);
    assert_eq!(pool.share_of("alice"), 0);
    assert_eq!(pool.available(), POOL_BYTES as usize);
}

/// B1 through the bridge: a result past the person's share (the pool
/// itself has room) is `deny:result_budget` with the pinned text; the
/// share comes back and a small call still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn result_past_the_share_through_bridge() {
    let up = fake_companion::start(&[], move |_, s| {
        s.add_tool(tool("big"), Some(big_tool(200 << 10))).unwrap();
    })
    .await;
    // A 64 MiB pool, a 2 MiB share: 200 KiB × 28 fits the pool, not the
    // share.
    let pool = Pool::with_cap(64 << 20, 2 << 20);
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.pool = p2;
    })
    .await;
    let want = pin("one person past the share");
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    let r = call(&cs, "big", None).await.unwrap();
    assert!(r.is_error);
    assert_eq!(
        serde_json::json!(result_text(&r)),
        want["rust"]["result"]["text"]
    );
    let size = pool.size() as usize;
    assert!(
        eventually(5, || pool.available() == size
            && pool.share_of("alice") == 0)
        .await
    );
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    let d: Vec<_> = h
        .event_list()
        .into_iter()
        .filter(|e| e.tool == "big")
        .map(|e| e.decision)
        .collect();
    assert_eq!(
        serde_json::json!(d),
        serde_json::json!([want["rust"]["result"]["decision"]])
    );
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
        c.pool = p2;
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
    // Minor 5: the whole access-log line of the refusal (time and
    // duration fixed), as gate.go's act writes an event.
    let e = h
        .event_list()
        .into_iter()
        .find(|e| e.tool == "big")
        .unwrap();
    let ln = mcp_gate::accesslog::Line {
        time: gocompat::gotime::Time::from_unix(1_798_675_200, 0),
        user: e.user.clone(),
        client: e.client.clone(),
        resource: e.resource.clone(),
        instance: e.instance.clone(),
        companion: e.companion.clone(),
        via: e.via.clone(),
        method: e.method.clone(),
        tool: e.tool.clone(),
        args_sha256: e.args_sha256(),
        decision: e.decision.clone(),
        upstream_status: e.upstream_status,
        duration_ms: 0,
        confirmation_id: e.confirmation.clone(),
        after: String::new(),
    };
    let got = mcp_gate::accesslog::encode(&ln, &[], gocompat::gotime::Time::from_unix(0, 0));
    assert_eq!(
        serde_json::json!(String::from_utf8(got).unwrap()),
        pin("tools/call result over the pool")["rust"]["access_log_line"]
    );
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
        c.pool = p3;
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

/// What the companion receives after a refused `big` call and on the next
/// call, as the Go probe recorded it for a person cancelling that call.
async fn cut_case(
    ver: &str,
    shape: cut_companion::Shape,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let up = cut_companion::start(ver, shape).await;
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
    let (cs, rt) = h.connect("alice", v("2025-11-25")).await;
    let r = match call(&cs, "list_issues", None).await {
        Ok(r) => r,
        Err(e) => panic!(
            "warm call: {} seen={:?} ev={:?} st={:?} logs={:?} calls={:?}",
            e.text(),
            up.seen(),
            h.event_list()
                .iter()
                .map(|e| format!("{} {} {}", e.method, e.decision, e.upstream_status))
                .collect::<Vec<_>>(),
            rt.statuses.lock().unwrap(),
            h.logs.lock().unwrap(),
            rt.tool_calls()
        ),
    };
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = up.seen().len();
    let r = call(&cs, "big", None).await.unwrap();
    assert!(r.is_error);
    assert_eq!(
        result_text(&r),
        mcp_gate::bridge::identity::ERR_RESULT_BUDGET
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let cut = up.seen();
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues", "{ver} {shape:?}");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let all = up.seen();
    let size = pool.size() as usize;
    assert!(eventually(5, || pool.available() == size).await);
    let ev: Vec<String> = h
        .event_list()
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {}",
                e.method, e.tool, e.decision, e.upstream_status
            )
        })
        .collect();
    (cut[before..].to_vec(), all[cut.len()..].to_vec(), ev)
}

/// `strs(v)`: a JSON array of strings.
fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap_or_else(|| panic!("not an array: {v}"))
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// The next call's list Rust must send: the pin's `rust.next_call` where
/// fix round 4's R2 (the annotations reset on every drop: one more
/// `tools/list`, deny-side class 13) makes it differ from Go's, else
/// Go's.
fn next_want(c: &serde_json::Value) -> Vec<String> {
    if c["rust"]["next_call"].is_array() {
        strs(&c["rust"]["next_call"])
    } else {
        strs(&c["go"]["next_call"])
    }
}

/// m8 (fix round 4): an `after_cut` with a "(... closed by the gate)"
/// mark beside a request on another connection is an outcome set.
fn cut_unordered(c: &serde_json::Value) -> bool {
    c["go"]["unordered"] == true
}

/// Go's racy message (go-sdk's asynchronous `notifications/cancelled`,
/// racing the Close): 0 to `max` of them anywhere.
const RACY: &str = "POST notifications/cancelled";

/// `got` equals Go's `want` once the racy message is left out of both
/// (`unordered`: as multisets), with at most `max` racy messages.
fn go_equal(name: &str, got: &[String], want: &[String], max: u64, unordered: bool) {
    let strip = |v: &[String]| -> Vec<String> {
        let mut o: Vec<String> = v.iter().filter(|m| m.as_str() != RACY).cloned().collect();
        if unordered {
            o.sort();
        }
        o
    };
    assert_eq!(strip(got), strip(want), "{name}: got {got:?}, Go {want:?}");
    let racy = got.iter().filter(|m| m.as_str() == RACY).count() as u64;
    assert!(racy <= max, "{name}: {racy} × {RACY} in {got:?}");
}

/// C1, fix round 2 (main's ruled fallback, N1): a result-budget refusal
/// is the caller cancelling that call on Go's own cancel path, and the
/// session is dropped as Go drops it (failure() → `l.broken`). What the
/// companion receives after the refusal and on the next call equals Go's
/// list for a person cancelling that call, every shape, both versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_refusal_is_the_calls_cancel() {
    use cut_companion::Shape;
    for ver in ["2025-11-25", "2026-07-28"] {
        for (shape, label) in [
            (Shape::Json, "json"),
            (Shape::Sse, "sse"),
            (Shape::SseIds, "sse with event ids"),
        ] {
            let name = format!("{ver} {label}");
            let c = pin_in("bridge_i3_budget_cancel.json", &name);
            let (cut, next, ev) = cut_case(ver, shape).await;
            let max = c["go"]["racy_max"].as_u64().unwrap();
            go_equal(
                &name,
                &cut,
                &strs(&c["go"]["after_cut"]),
                max,
                cut_unordered(&c),
            );
            go_equal(
                &format!("{name} next"),
                &next,
                &next_want(&c),
                max,
                c["go"]["next_call_unordered"] == true,
            );
            assert_eq!(
                ev,
                [
                    "tools/call list_issues allow 200".to_string(),
                    format!("tools/call big {}", c["rust"]["decision"].as_str().unwrap()),
                    "tools/call list_issues allow 200".to_string(),
                ],
                "{name}"
            );
        }
    }
}

/// I2 (fix round 1): the refusal is the refused call's own state. A
/// healthy call on the same link while another is refused is answered
/// and logged allow, and the refused call is the one logged
/// deny:result_budget, whichever starts or ends first. Fix round 2: the
/// refusal drops the session as Go's cancel path does, and go-sdk's
/// Close is graceful (Go's probe: the running call is answered, allow
/// 200); when the healthy call runs first what the companion receives
/// equals Go's lists ("… beside a running call").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_refusal_is_per_call() {
    for (ver, big_first) in [
        ("2025-11-25", false),
        ("2025-11-25", true),
        ("2026-07-28", false),
        ("2026-07-28", true),
    ] {
        let up = cut_companion::start(ver, cut_companion::Shape::Sse).await;
        let pool = Pool::new(2 << 20);
        let p2 = pool.clone();
        let sn = snapshot(
            |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
            false,
        );
        let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
        let (cs, _) = h.connect("alice", v("2025-11-25")).await;
        let r = call(&cs, "list_issues", None).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let n0 = up.seen().len();
        let (slow, big) = if big_first {
            let big = call(&cs, "big", None);
            let slow = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                call(&cs, "slow", None).await
            };
            let (b, s) = tokio::join!(big, slow);
            (s, b)
        } else {
            let slow = call(&cs, "slow", None);
            let big = async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                call(&cs, "big", None).await
            };
            tokio::join!(slow, big)
        };
        let (slow, big) = (slow.unwrap(), big.unwrap());
        assert!(!slow.is_error, "{ver} {big_first}");
        assert_eq!(result_text(&slow), "ok slow");
        assert!(big.is_error);
        assert_eq!(
            result_text(&big),
            mcp_gate::bridge::identity::ERR_RESULT_BUDGET
        );
        let ev: Vec<(String, String)> = h
            .event_list()
            .iter()
            .map(|e| (e.tool.clone(), e.decision.clone()))
            .collect();
        let of = |t: &str| -> Vec<&str> {
            ev.iter()
                .filter(|(tool, _)| tool == t)
                .map(|(_, d)| d.as_str())
                .collect()
        };
        assert_eq!(of("slow"), ["allow"], "{ver} {big_first} {ev:?}");
        assert_eq!(of("big"), ["deny:result_budget"], "{ver} {big_first}");
        // Fix round 2: the session is dropped as Go's cancel path drops
        // it; go-sdk's Close waits for the running call (Go's probe: slow
        // answered, allow 200), then DELETE / the listen's cancel. With
        // `slow` running first, the upstream lists equal Go's. (Big first:
        // Rust refuses at the first bytes, so `slow` may start on the next
        // session; only the outcomes are compared.)
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let n = up.seen().len();
        let r = call(&cs, "list_issues", None).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues");
        tokio::time::sleep(Duration::from_millis(1000)).await;
        if !big_first {
            let c = pin_in(
                "bridge_i3_budget_cancel.json",
                &format!("{ver} beside a running call"),
            );
            let max = c["go"]["racy_max"].as_u64().unwrap();
            let all = up.seen();
            go_equal(ver, &all[n0..n], &strs(&c["go"]["after_cut"]), max, true);
            go_equal(
                ver,
                &all[n..],
                &next_want(&c),
                max,
                c["go"]["next_call_unordered"] == true,
            );
        }
    }
}

/// m6 (fix round 3): beside a 2025-11-25 JSON cut the running call fails
/// too, as in Go: go-sdk's handleJSON ends a JSON call it can't fail on
/// its own with failConnection, and the reader retires every outgoing
/// call (the probe: slow deny:upstream 502). Neither side lets the
/// running call through; the lists equal Go's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_cut_fails_the_running_call() {
    let ver = "2025-11-25";
    let c = pin_in(
        "bridge_i3_budget_cancel.json",
        "2025-11-25 json beside a running call",
    );
    let up = cut_companion::start(ver, cut_companion::Shape::Json).await;
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
    let (cs, _) = h.connect("alice", v(ver)).await;
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n0 = up.seen().len();
    let slow = call(&cs, "slow", None);
    let big = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        call(&cs, "big", None).await
    };
    let (slow, big) = tokio::join!(slow, big);
    let e = slow.expect_err("the running call failed with the connection");
    assert!(e.text().contains("Gitea is unavailable right now"), "{e:?}");
    let big = big.unwrap();
    assert!(big.is_error);
    assert_eq!(
        result_text(&big),
        mcp_gate::bridge::identity::ERR_RESULT_BUDGET
    );
    let mut ev: Vec<String> = h
        .event_list()
        .iter()
        .filter(|e| e.tool == "slow" || e.tool == "big")
        .map(|e| format!("{} {} {}", e.tool, e.decision, e.upstream_status))
        .collect();
    ev.sort();
    assert_eq!(
        ev,
        ["big deny:result_budget 200", "slow deny:upstream 502"],
        "{:?}",
        c["rust"]["decision"]
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let n = up.seen().len();
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let max = c["go"]["racy_max"].as_u64().unwrap();
    let all = up.seen();
    go_equal(ver, &all[n0..n], &strs(&c["go"]["after_cut"]), max, true);
    go_equal(ver, &all[n..], &next_want(&c), max, false);
}

/// The standalone stream's events wait for room up to `BUDGET_WAIT`: with
/// the pool full for 1.5 s its event waits, nothing is sent upstream, and
/// it is handled once room frees (pinned in
/// accepted/bridge_i3_budget_cancel.json).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_stream_waits_never_cut() {
    let c = pin_in(
        "bridge_i3_budget_cancel.json",
        "2025-11-25 standalone stream refused",
    );
    assert!(c["rust"]["test"]
        .as_str()
        .unwrap()
        .contains("standalone_stream_waits_never_cut"));
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.pool = p2;
    })
    .await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lists = |up: &fake_companion::Companion| {
        up.rec
            .methods
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.as_str() == "tools/list")
            .count()
    };
    let before = up.rec.http_methods();
    assert_eq!(before.iter().filter(|m| m.as_str() == "GET").count(), 1);
    let lists_before = lists(&up);
    let size = pool.size() as usize;
    let mut hog = pool.lease();
    assert!(hog.grow(size / RESULT_FACTOR as usize));
    assert!(pool.available() < 1024);
    up.server
        .add_tool(
            tool("late"),
            Some(support::fake_companion::ok_tool(&up.rec)),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(up.rec.http_methods(), before, "nothing sent while waiting");
    assert!(h.logs.lock().unwrap().is_empty());
    drop(hog);
    assert!(eventually(5, || pool.available() == size).await);
    // The list_changed was handled: the next call reloads the tools.
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    assert_eq!(lists(&up), lists_before + 1);
    let after = up.rec.http_methods();
    assert_eq!(after.iter().filter(|m| m.as_str() == "GET").count(), 1);
    assert_eq!(up.rec.deletes(), 0);
}

/// Fix round 2 (main's addition, the review's m2): a person's standalone
/// stream can't hold everyone up. Its charges are that person's (her
/// share), and its event waits for room at most `BUDGET_WAIT`: then that
/// stream is closed as a cancelled read (no reconnect; fix round 3: its
/// channel ended, so her session is dropped and her next call lists
/// again). Meanwhile another person's call gets a prompt answer (a lease
/// or a prompt refusal), and after the wait his lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_stream_never_blocks_others() {
    let up = cut_companion::start_with(
        "2025-11-25",
        cut_companion::Shape::Sse,
        cut_companion::Opts {
            channel: cut_companion::Chan::Big,
            ..cut_companion::Opts::default()
        },
    )
    .await;
    let pool = Pool::with_cap(16 << 20, 16 << 20);
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |c| {
        c.pool = p2;
    })
    .await;
    let (alice, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&alice, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let size = pool.size() as usize;
    assert!(eventually(5, || pool.available() == size).await);
    // 4 MiB free: alice's 300 KiB event (8.4 MiB at 28×) can't fit.
    let mut hog = pool.lease();
    assert!(hog.grow(((16 << 20) - (4 << 20)) / RESULT_FACTOR as usize));
    up.push.notify_one();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // While she waits: bob's call is answered promptly, whatever it is.
    let (bob, _) = h.connect("bob", v("2025-11-25")).await;
    let t = std::time::Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(5), call(&bob, "list_issues", None))
        .await
        .expect("bob's call waited");
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    // Past her wait (the hog still held): bob's call gets its lease, and
    // her stream is closed.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let r = tokio::time::timeout(Duration::from_secs(5), call(&bob, "list_issues", None))
        .await
        .expect("bob's call waited")
        .unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    assert!(!r.is_error);
    assert!(
        eventually(5, || up
            .seen()
            .iter()
            .any(|m| m == "(standalone closed by the gate)"))
        .await,
        "{:?}",
        up.seen()
    );
    assert_eq!(pool.share_of("alice"), 0);
    // Fix round 3: her channel ended, so her session was dropped as Go
    // drops one (its DELETE); her next call is a fresh session's, listing
    // the tools again.
    assert!(
        eventually(5, || up.seen().iter().any(|m| m == "DELETE")).await,
        "{:?}",
        up.seen()
    );
    let n = up.seen().len();
    let r = call(&alice, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let next = up.seen()[n..].to_vec();
    assert!(next.contains(&"POST initialize".to_string()), "{next:?}");
    assert!(next.contains(&"POST tools/list".to_string()), "{next:?}");
    assert_eq!(
        next.last().map(String::as_str),
        Some("POST tools/call list_issues")
    );
    drop(hog);
    assert!(eventually(5, || pool.available() == size).await);
}

/// One `channel_end_lists_again` case: (what the companion received after
/// the end, the two danger calls' "decision status").
async fn channel_end_case(
    ver: &str,
    chan: cut_companion::Chan,
    beside: bool,
) -> (Vec<String>, Vec<String>, Option<String>) {
    let up = cut_companion::start_with(
        ver,
        cut_companion::Shape::Sse,
        cut_companion::Opts {
            channel: chan,
            danger: true,
            // m13 (fix round 5): beside a running call, the channel ends
            // when the companion has the call, not on a timer.
            push_on: beside.then_some("POST tools/call slow"),
            ..cut_companion::Opts::default()
        },
    )
    .await;
    let big = chan == cut_companion::Chan::Big;
    let pool = if big {
        Pool::with_cap(16 << 20, 16 << 20)
    } else {
        Pool::new(64 << 20)
    };
    let p2 = pool.clone();
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "danger", None).await.unwrap();
    assert_eq!(result_text(&r), "ok danger", "{ver} {chan:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let n0 = up.seen().len();
    let n_ev = h.event_list().len();
    let mut hog = pool.lease();
    if big {
        // 4 MiB free: the 300 KiB event (8.4 MiB at 28×) can't fit.
        assert!(hog.grow(((16 << 20) - (4 << 20)) / RESULT_FACTOR as usize));
    }
    if beside {
        // I1 (fix round 4): `slow` (800 ms) in flight when the channel
        // ends (the companion pushes on receiving it); it fails with the
        // connection and its failure drops the session.
        let _ = call(&cs, "slow", None).await;
    } else {
        up.push.notify_one();
    }
    tokio::time::sleep(Duration::from_millis(if big { 2700 } else { 1500 })).await;
    drop(hog);
    up.dangerous
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let _ = call(&cs, "danger", None).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let evs = h.event_list();
    let pick = |tool: &str| -> Vec<String> {
        evs[n_ev..]
            .iter()
            .filter(|e| e.method == "tools/call" && e.tool == tool)
            .map(|e| format!("{} {}", e.decision, e.upstream_status))
            .collect()
    };
    let slow = pick("slow").first().cloned();
    (up.seen()[n0..].to_vec(), pick("danger"), slow)
}

/// C1 / I1 (fix round 3, main's ruling): a session serves tools/call only
/// while its list_changed channel is live. Each way a channel can end
/// (Rust's refusal for room, a decode error, EOF past go-sdk's reconnect
/// cap, a refused reconnect; 2026-07-28: the listen's stream ending, the
/// companion answering the listen), then danger turns destructive with no
/// list_changed able to arrive: the next call lists again and asks for
/// the confirmation (Go forwards it: pinned in
/// accepted/bridge_channel_end.json). What the companion receives up to
/// the next session equals Go's list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_end_lists_again() {
    use cut_companion::Chan;
    let file = format!(
        "{}/tests/vectors/accepted/bridge_channel_end.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let pins: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let cases = [
        ("2025-11-25", Chan::Big, false, "budget"),
        ("2025-11-25", Chan::Decode, false, "decode"),
        (
            "2025-11-25",
            Chan::Decode,
            true,
            "decode beside a running call",
        ),
        ("2025-11-25", Chan::EofCap, false, "eof past the cap"),
        ("2025-11-25", Chan::Refuse, false, "refused reconnect"),
        ("2026-07-28", Chan::Big, false, "budget"),
        ("2026-07-28", Chan::Decode, false, "decode"),
        ("2026-07-28", Chan::Eof, false, "eof"),
        ("2026-07-28", Chan::Result, false, "result"),
        (
            "2026-07-28",
            Chan::EofNoAck,
            false,
            "eof before the acknowledgement",
        ),
        (
            "2026-07-28",
            Chan::ErrorNoAck,
            false,
            "error answer before the acknowledgement",
        ),
        (
            "2026-07-28",
            Chan::HttpErrorNoAck,
            false,
            "http error answer to the listen",
        ),
    ];
    let mut set = tokio::task::JoinSet::new();
    for (ver, chan, beside, label) in cases {
        set.spawn(async move {
            let (after, ev, slow) = channel_end_case(ver, chan, beside).await;
            (format!("{ver} {label}"), after, ev, slow)
        });
    }
    let mut seen = 0;
    while let Some(r) = set.join_next().await {
        let (name, after, ev, slow) = r.unwrap();
        let c = pins["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name.as_str())
            .unwrap_or_else(|| panic!("no case {name}"));
        assert_eq!(ev, strs(&c["rust"]["decisions"]), "{name}: {after:?}");
        if let Some(want) = c["rust"]["slow"].as_str() {
            assert_eq!(slow.as_deref(), Some(want), "{name}: {after:?}");
        }
        // I2 (fix round 4): Go's "never had a channel" (a JSON-RPC error
        // answer before any message on the listen): Rust serves on as Go
        // does; dropping would loop. Nothing to drop, nothing listed.
        if c["go_state"] == true {
            assert!(
                after.iter().any(|m| m == "POST tools/call danger"),
                "{name}: {after:?}"
            );
            assert!(
                !after.iter().any(|m| m == "POST tools/list"),
                "{name}: {after:?}"
            );
            seen += 1;
            continue;
        }
        // danger never reached the companion once it was destructive.
        assert!(
            !after.iter().any(|m| m == "POST tools/call danger"),
            "{name}: {after:?}"
        );
        assert!(
            after.iter().any(|m| m == "POST tools/list"),
            "{name}: {after:?}"
        );
        // Up to the next session's handshake: Go's list.
        let end = after
            .iter()
            .position(|m| m == "POST initialize" || m == "POST server/discover")
            .unwrap_or(after.len());
        go_equal(
            &name,
            &after[..end],
            &strs(&c["rust"]["channel_end"]),
            1,
            c["rust"]["channel_end_unordered"] == true,
        );
        // The refusal for room: Go's list for dropping that session.
        if name.ends_with("budget") {
            let drop = if name.starts_with("2025") {
                "2025-11-25 standalone stream refused"
            } else {
                "2026-07-28 listen refused"
            };
            let d = pin_in("bridge_i3_budget_cancel.json", drop);
            go_equal(
                &format!("{name} (Go's drop)"),
                &after[..end],
                &strs(&d["go"]["drop"]),
                d["go"]["racy_max"].as_u64().unwrap(),
                true,
            );
        }
        // 2025-11-25: Go drops these sessions too (failConnection); on
        // 2026-07-28 it serves on, and Rust's end is Go's drop list.
        if c["go_allows"] == true && name.starts_with("2025") && c["go"]["after"].is_array() {
            let go = strs(&c["go"]["after"]);
            let gend = go
                .iter()
                .position(|m| m == "POST initialize" || m == "POST tools/call danger")
                .unwrap_or(go.len());
            go_equal(&format!("{name} (Go)"), &after[..end], &go[..gend], 1, true);
        }
        seen += 1;
    }
    assert_eq!(seen, cases.len());
}

/// I1-r4 (fix round 5, re-review 4): an annotation load still reading its
/// pages when the annotations are reset (a `list_changed`, or a drop)
/// never marks the list loaded (the epoch), so the next call lists again.
/// Made deterministic: the first call is `rm` (always destructive); its
/// annotation `tools/list` is held by the companion, which meanwhile sends
/// `notifications/tools/list_changed` on the standalone stream (the reset)
/// and only then answers the held list (`danger` not yet destructive).
/// `rm` asks. Then `danger` turns destructive: the next call lists again
/// and asks. Without the epoch the stale load had set `loaded` and
/// `danger` was forwarded (Go does: its annotation load sets `annLoaded`
/// unchecked; pinned in accepted/bridge_channel_end.json). A drop can't
/// be pinned the same way: a drop that ends the channel also fails the
/// held load (the transport goes with it), so nothing is marked loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn annotation_load_beside_a_reset_lists_again() {
    let ver = "2025-11-25";
    let c = pin_in(
        "bridge_channel_end.json",
        "2025-11-25 annotation load in flight at the reset",
    );
    let up = cut_companion::start_with(
        ver,
        cut_companion::Shape::Sse,
        cut_companion::Opts {
            channel: cut_companion::Chan::ListChanged,
            danger: true,
            push_on: Some("POST tools/list"),
            hold_list: true,
            ..cut_companion::Opts::default()
        },
    )
    .await;
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let _ = call(&cs, "rm", None).await;
    up.dangerous
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let _ = call(&cs, "danger", None).await;
    }
    let seen = up.seen();
    let ev: Vec<String> = h
        .event_list()
        .iter()
        .filter(|e| e.method == "tools/call")
        .map(|e| format!("{} {} {}", e.tool, e.decision, e.upstream_status))
        .collect();
    assert_eq!(ev, strs(&c["rust"]["decisions"]), "{seen:?}");
    assert!(
        !seen.iter().any(|m| m == "POST tools/call danger"),
        "{seen:?}"
    );
    // The held load, then the one after the reset; one session.
    let lists = seen.iter().filter(|m| *m == "POST tools/list").count();
    assert_eq!(lists, 2, "{seen:?}");
    let inits = seen.iter().filter(|m| *m == "POST initialize").count();
    assert_eq!(inits, 1, "{seen:?}");
}

/// m4 (fix round 2): a refused `initialize` / `server/discover` answer is
/// the call that connects cancelled mid-connect, as go-sdk's Connect is:
/// what the companion receives equals Go's probe (2025-11-25: the DELETE
/// of the session id the answer named; 2026-07-28: nothing more but the
/// racy cancel), and the next call connects from scratch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_connect_is_the_cancelled_connect() {
    for ver in ["2025-11-25", "2026-07-28"] {
        let up = cut_companion::start_with(
            ver,
            cut_companion::Shape::Sse,
            cut_companion::Opts {
                cut_connect: true,
                ..cut_companion::Opts::default()
            },
        )
        .await;
        let pool = Pool::new(2 << 20);
        let p2 = pool.clone();
        let sn = snapshot(
            |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
            false,
        );
        let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
        let (cs, _) = h.connect("alice", v("2025-11-25")).await;
        let r = call(&cs, "list_issues", None).await;
        // A tools/call refused for room: the isError result.
        let r = r.unwrap();
        assert!(r.is_error, "{ver}");
        assert_eq!(
            result_text(&r),
            mcp_gate::bridge::identity::ERR_RESULT_BUDGET
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let n = up.seen().len();
        let r = call(&cs, "list_issues", None).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues", "{ver}");
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let c = pin_in(
            "bridge_i3_budget_cancel.json",
            &format!("{ver} connect cut"),
        );
        let max = c["go"]["racy_max"].as_u64().unwrap();
        let all = up.seen();
        go_equal(
            ver,
            &all[..n],
            &strs(&c["go"]["after_cut"]),
            max,
            cut_unordered(&c),
        );
        go_equal(
            ver,
            &all[n..],
            &next_want(&c),
            max,
            c["go"]["next_call_unordered"] == true,
        );
        let ev: Vec<String> = h
            .event_list()
            .iter()
            .map(|e| format!("{} {}", e.decision, e.upstream_status))
            .collect();
        assert_eq!(
            ev,
            [
                c["rust"]["decision"].as_str().unwrap().to_string(),
                "allow 200".to_string()
            ],
            "{ver}"
        );
        let size = pool.size() as usize;
        assert!(eventually(5, || pool.available() == size).await);
    }
}

/// The next call's requests (from `n`), the session id's value left out.
/// With `ids` the JSON-RPC ids too: on 2026-07-28 the new session's
/// subscriptions/listen races the call for the next id (as in Go, whose
/// listen starts in its own goroutine).
fn requests_from(up: &cut_companion::Cut, n: usize, ids: bool) -> Vec<cut_companion::Seen> {
    up.full()[n..]
        .iter()
        .cloned()
        .map(|mut s| {
            for (k, v) in &mut s.headers {
                if k == "Mcp-Session-Id" {
                    *v = "<session id>".to_string();
                }
            }
            if ids {
                if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&s.body) {
                    if v.get("id").is_some() {
                        v["id"] = serde_json::json!("<id>");
                        s.body = v.to_string();
                    }
                }
            }
            s
        })
        .collect()
}

/// One scenario of `next_call_after_refusal_is_a_fresh_sessions`: a warm
/// `hdr` call (the annotation pages fill the session's tools cache, so it
/// carries `Mcp-Param-A`), then `cause` (`big`: refused for room; `boom`:
/// a 200 `text/plain` answer, go-sdk's "unsupported content type", which
/// Go and Rust both answer deny:upstream, dropping the session), then
/// `hdr` and a tools/list again: what the companion receives for those.
async fn after_drop(ver: &str, cause: &str) -> (Vec<cut_companion::Seen>, Vec<String>, bool) {
    let up = cut_companion::start_with(
        ver,
        cut_companion::Shape::Sse,
        cut_companion::Opts {
            cache: true,
            ..cut_companion::Opts::default()
        },
    )
    .await;
    let pool = Pool::new(2 << 20);
    let p2 = pool.clone();
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |c| c.pool = p2).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "hdr", Some(r#"{"a":"x"}"#)).await.unwrap();
    assert_eq!(result_text(&r), "ok hdr", "{ver} {cause}");
    let warm = up
        .full()
        .iter()
        .rev()
        .find(|s| s.line == "POST tools/call hdr")
        .unwrap()
        .headers
        .iter()
        .any(|(k, _)| k == "Mcp-Param-A");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = call(&cs, cause, None).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let n = up.full().len();
    let r = call(&cs, "hdr", Some(r#"{"a":"x"}"#)).await.unwrap();
    assert_eq!(result_text(&r), "ok hdr", "{ver} {cause}");
    cs.list_tools(&ctx10(), &Default::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let mut reqs = requests_from(&up, n, ver == "2026-07-28");
    // The racy cancel of the old session's listen (2026-07-28) and
    // subscriptions/listen's own place race the calls.
    reqs.retain(|s| s.line != RACY);
    let lines: Vec<String> = reqs.iter().map(|s| s.line.clone()).collect();
    reqs.sort_by(|a, b| a.line.cmp(&b.line).then(a.body.cmp(&b.body)));
    let d: Vec<String> = h
        .event_list()
        .iter()
        .map(|e| format!("{} {}", e.tool, e.decision))
        .collect();
    assert!(
        d.contains(&format!(
            "{cause} {}",
            if cause == "big" {
                "deny:result_budget"
            } else {
                "deny:upstream"
            }
        )),
        "{ver} {cause} {d:?}"
    );
    (reqs, lines, warm)
}

/// N1 (fix round 2, main's binding condition): after a result-budget
/// refusal the next call is judged exactly as on a fresh session — the
/// one Go's cancel path leaves (failure() → `l.broken`), the same as a
/// session dropped for a 200 `text/plain` answer (deny:upstream): a new
/// handshake, no `Mcp-Param-*` header from the OLD session's tools cache
/// and the fresh list before the call (asserted on 2026-07-28, m5), the
/// tools list fetched upstream.
/// Compared byte for byte (headers and bodies, the session id's value
/// aside) with the `text/plain` case, on both versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn next_call_after_refusal_is_a_fresh_sessions() {
    for ver in ["2025-11-25", "2026-07-28"] {
        let (refused, lines, warm) = after_drop(ver, "big").await;
        let (failed, _, _) = after_drop(ver, "boom").await;
        let only_r: Vec<_> = refused.iter().filter(|s| !failed.contains(s)).collect();
        let only_f: Vec<_> = failed.iter().filter(|s| !refused.contains(s)).collect();
        assert_eq!(
            refused, failed,
            "{ver}: {lines:?}\nrefused only {only_r:?}\nfailed only {only_f:?}"
        );
        // What makes the comparison bite: the kept session would send its
        // cached headers and answer the list from its cache.
        let handshake = if ver == "2025-11-25" {
            "POST initialize"
        } else {
            "POST server/discover"
        };
        assert!(lines.contains(&handshake.to_string()), "{ver}: {lines:?}");
        assert!(
            lines.contains(&"POST tools/list".to_string()),
            "{ver}: {lines:?}"
        );
        if ver == "2026-07-28" {
            assert!(warm, "the warm call carried no Mcp-Param-A");
            // m5: no Mcp-Param header from the OLD session's tools cache;
            // the fresh list comes before the call. Fix round 4 (R2): the
            // drop reset the annotations, so the fresh session lists the
            // tools first and its Mcp-Param-A is that fresh list's
            // (go-sdk's own cache). Fix round 5, ruling (c): that is Go's
            // normal post-load shape (upstream.go:324 cs.ListTools fills
            // client.go:1224 toolsCache.put), not a deny-side class.
            let list = lines.iter().position(|l| l == "POST tools/list");
            let hdr = lines.iter().position(|l| l == "POST tools/call hdr");
            assert!(
                list.is_some() && hdr.is_some() && list < hdr,
                "{ver}: {lines:?}"
            );
        }
    }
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
        c.pool = p2;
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

/// A person whose reading of the `big` answer waits for `go`: the gate's
/// write of it blocks once the socket buffers are full.
struct SlowReader {
    inner: Arc<support::ClientRt>,
    go: Arc<tokio::sync::Semaphore>,
}

struct HeldBody {
    inner: Box<dyn RtBody>,
    go: Option<Arc<tokio::sync::Semaphore>>,
}

struct Empty;

impl RtBody for Empty {
    fn next_chunk(
        &mut self,
        _deadline: Option<tokio::time::Instant>,
    ) -> SdkBoxFuture<
        '_,
        Result<Option<zeroize::Zeroizing<Vec<u8>>>, gocompat::http::client::ClientError>,
    > {
        Box::pin(async { Ok(None) })
    }
}

impl RtBody for HeldBody {
    fn next_chunk(
        &mut self,
        deadline: Option<tokio::time::Instant>,
    ) -> SdkBoxFuture<
        '_,
        Result<Option<zeroize::Zeroizing<Vec<u8>>>, gocompat::http::client::ClientError>,
    > {
        Box::pin(async move {
            if let Some(g) = self.go.take() {
                let _ = g.acquire().await;
            }
            self.inner.next_chunk(deadline).await
        })
    }
}

impl RoundTrip for SlowReader {
    fn round_trip(
        &self,
        method: &'static str,
        req: gocompat::http::client::Request,
        deadline: Option<tokio::time::Instant>,
    ) -> SdkBoxFuture<'static, Result<RtResponse, RtError>> {
        let big = match &req.body {
            gocompat::http::client::Body::InMemory(b)
            | gocompat::http::client::Body::Opaque(b)
            | gocompat::http::client::Body::Unknown(b) => {
                String::from_utf8_lossy(b).contains(r#""name":"big""#)
            }
            gocompat::http::client::Body::None => false,
        };
        let fut = RoundTrip::round_trip(&*self.inner, method, req, deadline);
        let go = self.go.clone();
        Box::pin(async move {
            let mut r = fut.await?;
            if big {
                let inner = std::mem::replace(&mut r.body, Box::new(Empty));
                r.body = Box::new(HeldBody {
                    inner,
                    go: Some(go),
                });
            }
            Ok(r)
        })
    }
}

/// Minor 1 (fix round 1): the answer's lease is held until the answer is
/// written to the person, not only until it is decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_held_until_the_answer_is_written() {
    let up = fake_companion::start(&[], move |_, s| {
        s.add_tool(tool("big"), Some(big_tool(12 << 20))).unwrap();
    })
    .await;
    let pool = Pool::default();
    let p2 = pool.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.pool = p2;
    })
    .await;
    let (_, rt) = h.connect("alice", v("2025-11-25")).await;
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    let slow: Arc<dyn RoundTrip> = Arc::new(SlowReader {
        inner: rt,
        go: go.clone(),
    });
    let tr = Transport::with_round_trip(&format!("http://{}/mcp", h.addr), slow, 0).max_retries(-1);
    let c = Client::new(
        Implementation {
            name: "person".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ClientOptions::default(),
    );
    let cs = c.connect(&ctx10(), &tr, "2025-11-25").await.unwrap();
    let size = pool.size() as usize;
    assert!(eventually(5, || pool.available() == size).await);
    let task = tokio::spawn(async move {
        let r = call(&cs, "big", None).await;
        (cs, r)
    });
    // The result decoded (its charge taken), the write blocked.
    let full = (12 << 20) * RESULT_FACTOR as usize;
    assert!(eventually(10, || size - pool.available() >= full).await);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let held = size - pool.available();
    assert!(held >= full, "held {held} while the answer is unwritten");
    go.add_permits(1);
    let (_cs, r) = task.await.unwrap();
    let r = r.unwrap();
    assert!(!r.is_error);
    assert_eq!(result_text(&r).len(), 12 << 20);
    assert!(eventually(5, || pool.available() == size).await);
}

/// I1 (fix round 1): responses that never become the answer — the
/// annotation tools/list pages and the input rounds — are charged only
/// while each is read. Three 11 MiB pages (a 2025-11-25 companion: on
/// 2026-07-28 the tools cache caps a page at 3 MiB, R15) and three 11 MiB
/// rounds (2026-07-28, input_required) — each 308 weighted MiB, any two
/// together past one person's 472 MiB share, all six 66 MiB raw — pass
/// on an idle gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_and_rounds_are_let_go_as_read() {
    const PAD: usize = 11 << 20;
    padded_call("2025-11-25", PAD, 0, 0).await;
    padded_call("2026-07-28", 0, PAD, 3).await;
}

/// A `rounds` call to a companion speaking `ver` whose three annotation
/// pages carry `page_pad` bytes and whose input rounds `round_pad` bytes.
async fn padded_call(ver: &'static str, page_pad: usize, round_pad: usize, rounds: usize) {
    let pages = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pg = pages.clone();
    let up = fake_companion::start(&[ver], move |_, s| {
        let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
            if method == "tools/list" {
                pg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let p: serde_json::Value = req
                .params
                .as_deref()
                .and_then(|p| serde_json::from_slice(p).ok())
                .unwrap_or_default();
            let schema = r#"{"type":"object"}"#;
            let pad = "p".repeat(page_pad);
            let body = if method == "tools/list" {
                match p["cursor"].as_str().unwrap_or_default() {
                    "" => format!(r#"{{"tools":[{{"name":"pad1","description":"{pad}","inputSchema":{schema}}}],"nextCursor":"2"}}"#),
                    "2" => format!(r#"{{"tools":[{{"name":"pad2","description":"{pad}","inputSchema":{schema}}}],"nextCursor":"3"}}"#),
                    "3" => format!(r#"{{"tools":[{{"name":"pad3","description":"{pad}","inputSchema":{schema}}}],"nextCursor":"4"}}"#),
                    _ => format!(r#"{{"tools":[{{"name":"rounds","inputSchema":{schema}}}]}}"#),
                }
            } else if method == "tools/call" && p["name"] == "rounds" {
                let n = match p["requestState"].as_str().unwrap_or_default() {
                    "" => 0,
                    s => s.trim_start_matches('r').parse::<usize>().unwrap(),
                };
                let next_state = format!("r{}", n + 1);
                let pad = "p".repeat(round_pad);
                if n == rounds {
                    r#"{"content":[{"type":"text","text":"DONE"}]}"#.to_string()
                } else {
                    format!(
                        r#"{{"content":[{{"type":"text","text":"{pad}"}}],"inputRequests":{{"f":{{"method":"elicitation/create","params":{{"mode":"form","message":"name?","requestedSchema":{{"type":"object","properties":{{"name":{{"type":"string"}}}}}}}}}}}},"requestState":"{next_state}","resultType":"input_required"}}"#
                    )
                }
            } else {
                return next(ctx, method, req);
            };
            Box::pin(async move { Ok(Some(ServerResult::Raw(body.into_bytes()))) })
        });
        s.add_receiving_middleware(mw);
    })
    .await;
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    // The default pool (896 MiB) and share (472 MiB): an idle gate.
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a2 = asked.clone();
    let person: ElicitationHandler = Arc::new(move |_ctx, _p: ElicitParams| {
        a2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let mut c = std::collections::BTreeMap::new();
            c.insert("name".to_string(), fake_companion::any(r#""Al""#));
            Ok(ElicitResult {
                action: "accept".to_string(),
                content: gocompat::json::GoMap(Some(c)),
                ..ElicitResult::default()
            })
        })
    });
    let (cs, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                opts: Some(ClientOptions {
                    capabilities: ClientCapabilities {
                        elicitation: Some(ElicitationCapabilities {
                            form: true,
                            url: true,
                        }),
                    },
                    elicitation_handler: Some(person),
                    ..ClientOptions::default()
                }),
                ..ClientOpts::default()
            },
        )
        .await;
    let r = call(&cs, "rounds", None).await.unwrap();
    assert!(
        !r.is_error,
        "{}",
        result_text(&r).get(..200).unwrap_or_default()
    );
    assert_eq!(result_text(&r), "DONE");
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        rounds,
        "{ver}"
    );
    assert_eq!(
        pages.load(std::sync::atomic::Ordering::SeqCst),
        4,
        "{ver}: every annotation page read"
    );
    drop(up);
    assert!(!h.decisions("").iter().any(|d| d == "deny:result_budget"));
}

/// Round 5 (harness CI 52241503506, companion_tool_unknown_id <end>):
/// Go sends the companion `notifications/cancelled` ("context canceled")
/// for a tools/call still in flight upstream once the person's side of
/// it ends. Probe of what Rust sends, for the two ways that side ends:
/// the person's own cancellation (her client's deadline: it sends
/// notifications/cancelled to the gate) and her connection closing
/// mid-call (the harness's case: no notification, the socket gone).
/// → the cut companion's record after each, per version.
async fn upstream_after_person_leaves(ver: &str, close_socket: bool) -> Vec<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = cut_companion::start(ver, cut_companion::Shape::Sse).await;
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    call(&cs, "list_issues", None).await.unwrap();
    let mut sock = None;
    if close_socket {
        let body = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"hang","arguments":{}}}"#;
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nX-Test-User: alice\r\nAuthorization: Bearer tok\r\nMcp-Protocol-Version: 2025-11-25\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\n\r\n{body}",
            cs.id(),
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(h.addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut b = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await;
        sock = Some(s);
    } else {
        let cs2 = cs.clone();
        tokio::spawn(async move {
            let _ = cs2
                .call_tool(
                    &mcp_gate::mcpsdk::client::Ctx::background()
                        .with_timeout(Duration::from_millis(1500)),
                    &mcp_gate::mcpsdk::client::CallToolParams {
                        name: "hang".to_string(),
                        ..Default::default()
                    },
                )
                .await;
        });
    }
    assert!(
        eventually(5, || up.seen().iter().any(|s| s == "POST tools/call hang")).await,
        "{ver}: the call never reached the companion: {:?}",
        up.seen()
    );
    drop(sock);
    let cancelled = || {
        up.seen()
            .iter()
            .any(|s| s == "POST notifications/cancelled")
    };
    if close_socket {
        // Nothing may come: watch for 4 s after the socket is gone (a
        // load spike can only make a wrong cancel later, never invent one).
        let _ = eventually(4, cancelled).await;
    } else {
        // Her client's 1.5 s deadline must reach the companion: wait for
        // it (under load it took longer than a fixed 4 s once).
        let _ = eventually(30, cancelled).await;
    }
    up.seen()
}

/// As Go: her own cancellation reaches the companion as
/// `notifications/cancelled` (the gate's handler context ends, so its
/// upstream call's does); her connection closing cancels nothing, since
/// go-sdk's streamable handler runs a call on a detached context (only a
/// 2026-07-28 listen propagates the HTTP request's, streamable_server.rs
/// `propagate`), so the call keeps running upstream. The harness's
/// <end> difference is neither: it is SIGTERM (C2, I-B (a), pinned by
/// tests/shutdown.rs `sigterm_notification_never_sent`).
///
/// Task 22: the cancel she causes is racy in Go, as
/// tests/vectors/accepted/bridge_i3_budget_cancel.json records ("POST
/// notifications/cancelled is racy in Go (go-sdk's asynchronous notify
/// racing the Close)"). go-sdk's `call` sends it on its own goroutine
/// after retiring the call, and the gate's failure() drops the session at
/// once (`l.broken`, `go cs.Close()`). When the Close is first, the notify
/// is refused (connection is closing, nothing in flight). Rust has the same
/// two tasks, and lost about 1 run in 10. So her side is held to Go's rule:
/// in up to 5 attempts, at least one cancel. Every miss is Go's close-first
/// outcome: after the hung call, only the session's DELETE on 2025-11-25,
/// nothing on 2026-07-28 (no session to delete). Her socket closing must
/// never cancel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_cancelled_only_when_the_person_cancels() {
    const CANCEL: &str = "POST notifications/cancelled";
    let after_hang = |seen: &[String]| -> Vec<String> {
        let at = seen
            .iter()
            .position(|s| s == "POST tools/call hang")
            .expect("the call reached the companion");
        seen[at + 1..].to_vec()
    };
    let mut wrong = Vec::new();
    for ver in ["2026-07-28", "2025-11-25"] {
        let seen = upstream_after_person_leaves(ver, true).await;
        if seen.iter().any(|s| s == CANCEL) {
            wrong.push(format!("{ver} close_socket=true: {seen:?}"));
        }
        let close_first: Vec<String> = if ver == "2025-11-25" {
            vec!["DELETE".to_string()]
        } else {
            Vec::new()
        };
        let mut sent = false;
        for attempt in 0..5 {
            let seen = upstream_after_person_leaves(ver, false).await;
            if seen.iter().any(|s| s == CANCEL) {
                sent = true;
                break;
            }
            if after_hang(&seen) != close_first {
                wrong.push(format!(
                    "{ver} close_socket=false attempt {attempt}: a miss that isn't Go's close-first outcome: {seen:?}"
                ));
            }
        }
        if !sent {
            wrong.push(format!("{ver} close_socket=false: no cancel in 5 attempts"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
