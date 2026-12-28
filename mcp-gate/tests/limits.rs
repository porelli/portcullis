#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/limits' tests (Task 10): limits_test.go and inflight_test.go
//! ported one by one, the oracle vectors `limits_seq`, `rate_limiter`
//! and `retry_after`, and the in-flight budget under concurrent admits.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use serde_json::Value;

use mcp_gate::config;
use mcp_gate::limits::rate::{self, Nanos};
use mcp_gate::limits::{
    charge, defaults, pool_charge, retry_after, InFlight, InFlightRefusal, Limits, RetryAfter,
};

const RES: &str = "https://gitea.example.com/mcp";
const SEC: i64 = 1_000_000_000;

#[derive(Clone)]
struct Clock(Arc<Mutex<Nanos>>);

impl Clock {
    fn at(t: Nanos) -> Clock {
        Clock(Arc::new(Mutex::new(t)))
    }
    fn add(&self, d: i64) {
        *self.0.lock().unwrap() += Nanos::from(d);
    }
    fn get(&self) -> Nanos {
        *self.0.lock().unwrap()
    }
}

fn base() -> Nanos {
    // 2026-11-05T10:00:00Z
    1_793_872_800 * Nanos::from(SEC)
}

fn new_test(l: config::Limits) -> (Limits, Clock) {
    let c = Clock::at(base());
    let c2 = c.clone();
    (
        Limits::new(
            Some(Arc::new(move || l.clone())),
            Some(Arc::new(move || c2.get())),
        ),
        c,
    )
}

fn ok(r: Result<(), RetryAfter>) -> (bool, i64) {
    match r {
        Ok(()) => (true, 0),
        Err(RetryAfter(d)) => (false, d),
    }
}

// ---------------------------------------------------------------- vectors

fn limits_of(v: &Value) -> config::Limits {
    let g = |k: &str| v[k].as_i64().expect(k);
    config::Limits {
        resource_rpm: g("resource_rpm"),
        resource_burst: g("resource_burst"),
        person_rpm: g("person_rpm"),
        tool_calls_rpm: g("tool_calls_rpm"),
        confirmations_per_hour: g("confirmations_per_hour"),
        mints_per_minute: g("mints_per_minute"),
        ..defaults()
    }
}

#[test]
fn limits_seq_vectors() {
    let v = common::load_obj_gz("oracle/limits_seq.json.gz");
    let mut m = common::Mismatches::default();
    for s in v["scenarios"].as_array().expect("scenarios") {
        let name = s["name"].as_str().unwrap();
        let cur = Arc::new(Mutex::new(limits_of(&s["limits"])));
        let clock = Clock::at(Nanos::from(s["base_ns"].as_i64().unwrap()));
        let (c1, c2) = (Arc::clone(&cur), clock.clone());
        let l = Limits::new(
            Some(Arc::new(move || c1.lock().unwrap().clone())),
            Some(Arc::new(move || c2.get())),
        );
        for (i, op) in s["ops"].as_array().unwrap().iter().enumerate() {
            m.checked();
            let user = op.get("user").and_then(Value::as_str).unwrap_or("");
            match op["op"].as_str().unwrap() {
                "allow" => {
                    let got = ok(l.allow(
                        user,
                        op["res"].as_str().unwrap(),
                        op["call"].as_bool().unwrap(),
                    ));
                    let want = (op["ok"].as_bool().unwrap(), op["wait_ns"].as_i64().unwrap());
                    if got != want {
                        m.add(format!("{name} op {i} allow: got {got:?}, want {want:?}"));
                    }
                }
                "confirm" => {
                    let got = l.allow_confirm(user);
                    if got != op["ok"].as_bool().unwrap() {
                        m.add(format!("{name} op {i} confirm: got {got}"));
                    }
                }
                "mint" => {
                    let got = l.allow_mint(user);
                    if got != op["ok"].as_bool().unwrap() {
                        m.add(format!("{name} op {i} mint: got {got}"));
                    }
                }
                "advance" => clock.add(op["ns"].as_i64().unwrap()),
                "limits" => *cur.lock().unwrap() = limits_of(&op["limits"]),
                "size" => {
                    let got = l.size() as u64;
                    if got != op["n"].as_u64().unwrap() {
                        m.add(format!("{name} op {i} size: got {got}"));
                    }
                }
                other => panic!("{name}: unknown op {other}"),
            }
        }
    }
    m.finish("limits_seq");
}

fn bits(v: &Value) -> f64 {
    f64::from_bits(u64::from_str_radix(v.as_str().expect("bits"), 16).expect("hex"))
}

fn hexbits(f: f64) -> String {
    format!("{:016x}", f.to_bits())
}

#[test]
fn rate_limiter_vectors() {
    let v = common::load_obj_gz("oracle/rate_limiter.json.gz");
    let mut m = common::Mismatches::default();
    for s in v["scenarios"].as_array().expect("scenarios") {
        let name = s["name"].as_str().unwrap();
        let base = Nanos::from(s["base_ns"].as_i64().unwrap());
        let lim = rate::Limiter::new(bits(&s["limit"]), s["burst"].as_i64().unwrap());
        let mut res: Vec<rate::Reservation> = Vec::new();
        for (i, op) in s["ops"].as_array().unwrap().iter().enumerate() {
            m.checked();
            let t = base + Nanos::from(op["t"].as_i64().unwrap());
            match op["op"].as_str().unwrap() {
                "reserve" => {
                    let r = lim.reserve_n(t, op["n"].as_i64().unwrap());
                    let got = (r.ok(), r.delay_from(t));
                    let want = (
                        op["ok"].as_bool().unwrap(),
                        op["delay_ns"].as_i64().unwrap(),
                    );
                    if got != want {
                        m.add(format!("{name} op {i} reserve: got {got:?}, want {want:?}"));
                    }
                    res.push(r);
                }
                "delay" => {
                    let got = res[op["id"].as_u64().unwrap() as usize].delay_from(t);
                    if got != op["delay_ns"].as_i64().unwrap() {
                        m.add(format!("{name} op {i} delay: got {got}"));
                    }
                }
                "cancel" => lim.cancel_at(&res[op["id"].as_u64().unwrap() as usize], t),
                "allow" => {
                    let got = lim.allow_n(t, op["n"].as_i64().unwrap());
                    if got != op["ok"].as_bool().unwrap() {
                        m.add(format!("{name} op {i} allow: got {got}"));
                    }
                }
                "set_limit" => lim.set_limit_at(t, bits(&op["limit"])),
                "set_burst" => lim.set_burst_at(t, op["burst"].as_i64().unwrap()),
                "tokens" => {
                    let got = (hexbits(lim.tokens_at(t)), hexbits(lim.limit()), lim.burst());
                    let want = (
                        op["tokens"].as_str().unwrap().to_string(),
                        op["limit"].as_str().unwrap().to_string(),
                        op["burst"].as_i64().unwrap(),
                    );
                    if got != want {
                        m.add(format!("{name} op {i} tokens: got {got:?}, want {want:?}"));
                    }
                }
                other => panic!("{name}: unknown op {other}"),
            }
        }
    }
    m.finish("rate_limiter");
}

#[test]
fn retry_after_vectors() {
    let v = common::load_obj("oracle/retry_after.json");
    let mut m = common::Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let d = c["d"].as_i64().unwrap();
        let got = retry_after(d);
        if got != c["header"].as_str().unwrap() {
            m.add(format!("retry_after({d}) = {got}, want {}", c["header"]));
        }
    }
    m.finish("retry_after");
}

// ---------------------------------------------------- limits_test.go ports

/// TestResourcePerMinute.
#[test]
fn resource_per_minute() {
    let (l, c) = new_test(defaults());
    for i in 0..120 {
        assert!(
            l.allow("alice", RES, false).is_ok(),
            "request {} refused",
            i + 1
        );
        c.add(400_000_000);
    }
    let (a, ra) = ok(l.allow("alice", RES, false));
    assert!(!a, "121st request in a minute allowed");
    assert_eq!(ra, 12 * SEC, "retry after");
    assert!(l.allow("bob", RES, false).is_ok(), "bob refused");
    assert!(
        l.allow("alice", "https://grafana.example.com/mcp", false)
            .is_ok(),
        "another resource refused"
    );
    c.add(12 * SEC);
    assert!(
        l.allow("alice", RES, false).is_ok(),
        "still refused after Retry-After"
    );
}

/// TestBurst.
#[test]
fn burst() {
    let (l, c) = new_test(defaults());
    for i in 0..30 {
        assert!(
            l.allow("alice", RES, false).is_ok(),
            "burst request {} refused",
            i + 1
        );
    }
    let (a, ra) = ok(l.allow("alice", RES, false));
    assert!(!a && ra > 0 && ra <= SEC, "31st at once: ok={a} retry {ra}");
    c.add(ra);
    assert!(
        l.allow("alice", RES, false).is_ok(),
        "refused after the bucket refilled"
    );
}

/// TestToolCallsPerMinute.
#[test]
fn tool_calls_per_minute() {
    let (l, c) = new_test(defaults());
    for i in 0..60 {
        assert!(
            l.allow("alice", RES, true).is_ok(),
            "tool call {} refused",
            i + 1
        );
        c.add(500_000_000);
    }
    let (a, ra) = ok(l.allow("alice", RES, true));
    assert!(!a && ra > 0, "61st tool call allowed ({ra})");
    assert!(
        l.allow("alice", RES, false).is_ok(),
        "a list after the tool-call limit refused"
    );
}

/// TestPersonAcrossResources.
#[test]
fn person_across_resources() {
    let (l, c) = new_test(defaults());
    for i in 0..600 {
        let r = format!("https://app{}.example.com/mcp", i % 5);
        assert!(
            l.allow("alice", &r, false).is_ok(),
            "request {} refused",
            i + 1
        );
        c.add(80_000_000);
    }
    let (a, ra) = ok(l.allow("alice", "https://app9.example.com/mcp", false));
    assert!(!a && ra > 0, "601st across resources allowed ({ra})");
    assert!(
        l.allow("bob", "https://app9.example.com/mcp", false)
            .is_ok(),
        "bob refused"
    );
}

/// TestRefusalConsumesNothing.
#[test]
fn refusal_consumes_nothing() {
    let mut lim = defaults();
    lim.person_rpm = 5;
    let (l, c) = new_test(lim);
    for _ in 0..5 {
        assert!(l.allow("alice", RES, true).is_ok(), "refused early");
    }
    for _ in 0..100 {
        assert!(
            l.allow("alice", RES, true).is_err(),
            "over the person limit"
        );
    }
    c.add(61 * SEC);
    for i in 0..5 {
        assert!(
            l.allow("alice", RES, true).is_ok(),
            "refusals were counted: {i}"
        );
    }
}

/// TestConfirmAndMint.
#[test]
fn confirm_and_mint() {
    let (l, c) = new_test(defaults());
    for i in 0..10 {
        assert!(l.allow_confirm("alice"), "confirmation {} refused", i + 1);
        c.add(60 * SEC);
    }
    assert!(
        !l.allow_confirm("alice"),
        "11th confirmation in an hour allowed"
    );
    assert!(l.allow_confirm("bob"), "bob refused");
    c.add(51 * 60 * SEC);
    assert!(l.allow_confirm("alice"), "refused after the hour");
    for i in 0..10 {
        assert!(l.allow_mint("alice"), "mint {} refused", i + 1);
    }
    assert!(!l.allow_mint("alice"), "11th mint in a minute allowed");
    c.add(61 * SEC);
    assert!(l.allow_mint("alice"), "mint refused after a minute");
}

/// TestLimitsFollowTheFile.
#[test]
fn limits_follow_the_file() {
    let cur = Arc::new(Mutex::new(defaults()));
    let c = Clock::at(0);
    let (c1, c2) = (Arc::clone(&cur), c.clone());
    let l = Limits::new(
        Some(Arc::new(move || c1.lock().unwrap().clone())),
        Some(Arc::new(move || c2.get())),
    );
    for _ in 0..10 {
        let _ = l.allow("alice", RES, true);
        c.add(SEC);
    }
    cur.lock().unwrap().tool_calls_rpm = 10;
    assert!(
        l.allow("alice", RES, true).is_err(),
        "the lowered tool-call limit was ignored"
    );
}

/// TestSweepForgetsIdle.
#[test]
fn sweep_forgets_idle() {
    let (l, c) = new_test(defaults());
    for i in 0..50 {
        let _ = l.allow(&format!("u{i}"), RES, true);
        l.allow_confirm(&format!("u{i}"));
    }
    c.add(2 * 3600 * SEC);
    let _ = l.allow("alice", RES, false);
    assert!(
        l.size() <= 2,
        "{} entries kept after two idle hours",
        l.size()
    );
}

/// TestConcurrent.
#[test]
fn concurrent() {
    let (l, _) = new_test(defaults());
    let l = Arc::new(l);
    let n = Arc::new(AtomicI64::new(0));
    let hs: Vec<_> = (0..200)
        .map(|_| {
            let (l, n) = (Arc::clone(&l), Arc::clone(&n));
            std::thread::spawn(move || {
                if l.allow("alice", RES, false).is_ok() {
                    n.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(
        n.load(Ordering::SeqCst),
        30,
        "allowed at once, want the burst of 30"
    );
}

// --------------------------------------------------- inflight_test.go port

/// TestInFlightCaps.
#[tokio::test]
async fn in_flight_caps() {
    // Go's budget `Charge(8<<20) * 2` (two maximal bodies), in the pool's
    // unit (8× a body since Task 22 round 5).
    let budget = pool_charge(charge(8 << 20)) * 2;
    let f = InFlight::with(2, budget, StdDuration::from_millis(50));
    let never = std::future::pending::<()>;
    let a1 = f.admit("alice", charge(1), never()).await.expect("a1");
    let a2 = f.admit("alice", charge(1), never()).await.expect("a2");
    assert_eq!(
        f.admit("alice", charge(1), never()).await.err(),
        Some(InFlightRefusal::PersonBusy),
        "3rd of alice's"
    );
    drop(a1); // Done (a second Done can't happen: the charge is gone)
    let a3 = f
        .admit("alice", charge(1), never())
        .await
        .expect("after Done");
    drop(a2);
    drop(a3);
    let b = f.admit("bob", charge(8 << 20), never()).await.expect("bob");
    let c = f
        .admit("carol", charge(8 << 20), never())
        .await
        .expect("carol");
    let start = std::time::Instant::now();
    assert_eq!(
        f.admit("dave", charge(8 << 20), never()).await.err(),
        Some(InFlightRefusal::GateBusy),
        "over budget"
    );
    assert!(
        start.elapsed() < StdDuration::from_secs(1),
        "the budget wait isn't bounded"
    );
    assert_eq!(
        f.admit("dave", charge(8 << 20), never()).await.err(),
        Some(InFlightRefusal::GateBusy),
        "a refused admit kept dave's slot or charge"
    );
    b.shrink(10);
    let d = f
        .admit("dave", charge(4 << 20), never())
        .await
        .expect("after Shrink");
    drop(b);
    drop(c);
    drop(d);
    assert!(f.people().is_empty(), "people left {:?}", f.people());
    assert_eq!(f.available() as i64, budget, "budget not all back");
}

/// The request context's Done ends the budget wait as GateBusy, and the
/// person's slot goes back.
#[tokio::test]
async fn in_flight_client_gone() {
    let f = InFlight::with(6, charge(1), StdDuration::from_secs(5));
    let held = f
        .admit("alice", charge(1), std::future::pending())
        .await
        .expect("held");
    let start = std::time::Instant::now();
    let r = f.admit("bob", charge(1), async {}).await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert!(start.elapsed() < StdDuration::from_secs(1));
    assert!(!f.people().contains_key("bob"));
    drop(held);
}

/// Many concurrent admits against a small budget: the bytes held never
/// pass the budget, nobody holds more than the per-person cap, and every
/// byte and slot is back at the end (proof bar B: never admits what Go's
/// caps refuse).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn inflight_budget_concurrent_admits() {
    const BUDGET: i64 = 10 * (64 << 10) * 3;
    const PER: i64 = 3;
    let f = InFlight::with(PER, BUDGET, StdDuration::from_millis(200));
    let held = Arc::new(AtomicI64::new(0));
    let peak = Arc::new(AtomicI64::new(0));
    let per_user: Arc<Mutex<std::collections::BTreeMap<String, i64>>> = Arc::default();
    // Task 17W fix 3 (m-3): `held` mirrors the charges' bytes. A shrink
    // gives bytes back to the pool before `held` can drop by them, so a
    // concurrent admit could count them twice and pass BUDGET in this
    // counter alone. The shrink and its subtraction run under `books`,
    // and so does every admit's addition and check: an admit that got the
    // freed bytes counts them only after the shrink was subtracted. (The
    // final release subtracts first, then gives back: never early.)
    let books: Arc<Mutex<()>> = Arc::default();
    let mut hs = Vec::new();
    for i in 0..400u64 {
        let (f, held, peak, per_user, books) = (
            f.clone(),
            Arc::clone(&held),
            Arc::clone(&peak),
            Arc::clone(&per_user),
            Arc::clone(&books),
        );
        hs.push(tokio::spawn(async move {
            let user = format!("u{}", i % 7);
            let size = ((i * 7919) % (200 << 10)) as i64;
            let want = charge(size);
            match f.admit(&user, want, std::future::pending()).await {
                Ok(c) => {
                    {
                        let mut p = per_user.lock().unwrap();
                        let n = p.entry(user.clone()).or_default();
                        *n += 1;
                        assert!(*n <= PER, "{user} holds {n} requests");
                    }
                    {
                        let _b = books.lock().unwrap();
                        let now = held.fetch_add(c.bytes(), Ordering::SeqCst) + c.bytes();
                        peak.fetch_max(now, Ordering::SeqCst);
                        assert!(now <= BUDGET, "held {now} > budget {BUDGET}");
                    }
                    tokio::time::sleep(StdDuration::from_millis(i % 5)).await;
                    if i % 3 == 0 {
                        let _b = books.lock().unwrap();
                        let before = c.bytes();
                        c.shrink(size / 4);
                        held.fetch_sub(before - c.bytes(), Ordering::SeqCst);
                    }
                    tokio::time::sleep(StdDuration::from_millis(i % 3)).await;
                    held.fetch_sub(c.bytes(), Ordering::SeqCst);
                    *per_user.lock().unwrap().get_mut(&user).unwrap() -= 1;
                    drop(c);
                    true
                }
                Err(_) => false,
            }
        }));
    }
    let mut admitted = 0;
    for h in hs {
        if h.await.unwrap() {
            admitted += 1;
        }
    }
    assert!(admitted > 0, "nothing admitted");
    assert!(peak.load(Ordering::SeqCst) <= BUDGET);
    assert!(f.people().is_empty(), "slots left {:?}", f.people());
    assert_eq!(f.available() as i64, BUDGET, "budget bytes left over");
}

/// Polls `fut` exactly once: its output if it was ready.
async fn poll_once<F: std::future::Future>(fut: std::pin::Pin<&mut F>) -> Option<F::Output> {
    tokio::select! {
        biased;
        r = fut => Some(r),
        () = std::future::ready(()) => None,
    }
}

const M: i64 = 64 << 10;

/// x/sync's Acquire refuses once the context is done even when the
/// semaphore was granted too ("Acquired the semaphore after we were
/// canceled. Pretend we didn't"): budget handed to a waiter at the 2 s
/// deadline, before that waiter runs again, is a 503, and the bytes go
/// back.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn budget_granted_at_deadline_refused() {
    let f = InFlight::with(6, M, mcp_gate::limits::inflight::BUDGET_WAIT);
    let held = f
        .admit("alice", M, std::future::pending())
        .await
        .expect("held");
    let bob = f.admit("bob", M, std::future::pending());
    tokio::pin!(bob);
    assert!(
        poll_once(bob.as_mut()).await.is_none(),
        "bob admitted early"
    );
    tokio::time::advance(mcp_gate::limits::inflight::BUDGET_WAIT).await;
    drop(held);
    let r = bob.await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert!(f.people().is_empty(), "slots left {:?}", f.people());
    assert_eq!(f.available() as i64, M, "budget bytes left over");
}

/// Go's `case <-ready:` re-checks `done`: a client gone by the time the
/// budget arrives is refused, and the bytes go back.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn budget_granted_after_client_gone_refused() {
    let f = InFlight::with(6, M, StdDuration::from_secs(5));
    let held = f
        .admit("alice", M, std::future::pending())
        .await
        .expect("held");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let bob = f.admit("bob", M, async move {
        let _ = rx.await;
    });
    tokio::pin!(bob);
    assert!(
        poll_once(bob.as_mut()).await.is_none(),
        "bob admitted early"
    );
    drop(held);
    tx.send(()).unwrap();
    let r = bob.await;
    assert_eq!(r.err(), Some(InFlightRefusal::GateBusy));
    assert!(f.people().is_empty(), "slots left {:?}", f.people());
    assert_eq!(f.available() as i64, M, "budget bytes left over");
}

/// An admit dropped while it waits (an aborted task, a caller's select or
/// timeout) gives the person's slot back, as Go's Admit always reaches
/// `leave`; six of them used to make the person 429 for good.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropped_admit_gives_the_slot_back() {
    let f = InFlight::with(6, M, StdDuration::from_secs(5));
    let held = f
        .admit("alice", M, std::future::pending())
        .await
        .expect("held");
    for _ in 0..7 {
        let bob = f.admit("bob", M, std::future::pending());
        tokio::pin!(bob);
        assert!(poll_once(bob.as_mut()).await.is_none());
        assert_eq!(f.people().get("bob"), Some(&1));
    }
    // A spawned admit, aborted while it waits.
    let f2 = f.clone();
    let h = tokio::spawn(async move { f2.admit("bob", M, std::future::pending()).await });
    tokio::task::yield_now().await;
    assert_eq!(f.people().get("bob"), Some(&1));
    h.abort();
    let _ = h.await;
    assert_eq!(
        f.people().keys().cloned().collect::<Vec<_>>(),
        vec!["alice".to_string()]
    );
    drop(held);
    assert!(f.people().is_empty(), "slots left {:?}", f.people());
    assert_eq!(f.available() as i64, M, "budget bytes left over");
    // Bob still gets in.
    let c = f
        .admit("bob", M, std::future::pending())
        .await
        .expect("bob after the dropped waits");
    drop(c);
}

/// x/sync's FIFO: a large waiter at the head holds back a smaller later
/// one even while the smaller one would fit.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn budget_head_of_line() {
    // 4 M of share charges, in the pool's unit (`pool_charge`).
    let budget = pool_charge(4 * M);
    let f = InFlight::with(6, budget, StdDuration::from_secs(5));
    let alice = f
        .admit("alice", 3 * M, std::future::pending())
        .await
        .expect("alice");
    let bob = f.admit("bob", 2 * M, std::future::pending());
    tokio::pin!(bob);
    assert!(
        poll_once(bob.as_mut()).await.is_none(),
        "bob doesn't fit yet"
    );
    let carol = f.admit("carol", M, std::future::pending());
    tokio::pin!(carol);
    assert!(
        poll_once(carol.as_mut()).await.is_none(),
        "carol passed bob at the head of the queue"
    );
    drop(alice);
    let b = bob.await.expect("bob");
    let c = carol.await.expect("carol");
    assert_eq!(b.bytes() + c.bytes(), 3 * M);
    drop((b, c));
    assert!(f.people().is_empty());
    assert_eq!(f.available() as i64, budget);
}
