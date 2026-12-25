//! Task M: the process-wide memory governor (`wg::governor`) at the edge
//! and the netstack, and the deny-side class `process-memory-budget`'s pin
//! (`tests/vectors/accepted/process_memory_budget.json`): its constants
//! are the governor's (a stale pin fails), every refused case is refused
//! in its role's own form, every `not_refused` case is admitted. The link's
//! case is replayed in `tests/link.rs`
//! (`governor_charges_each_stream_and_refuses_as_dial`), serve's wiring in
//! `tests/serve.rs` (`serve_roles_share_one_governor`).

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

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use support::*;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wg::edge::{Edge, Limits};
use wg::governor::*;
use wg::netstack::{DialError, Net, NetConfig};
use wg::tunnel::Packets;

fn pin() -> Value {
    serde_json::from_slice(&vector_files::bytes("accepted/process_memory_budget")).unwrap()
}

/// A cost named in the pin.
fn cost(name: &str) -> usize {
    match name {
        "header_stage_cost" => HEADER_STAGE_COST,
        "header_permit_cost" => HEADER_PERMIT_COST,
        "edge_session_charge" => EDGE_SESSION_CHARGE,
        "link_stream_cost" => LINK_STREAM_COST,
        "netstack_socket_cost" => NETSTACK_SOCKET_COST,
        "link_socket_charge" => LINK_DIAL_BYTES + NETSTACK_SOCKET_COST,
        _ => panic!("cost {name}"),
    }
}

/// The bytes a case leaves its role: the sum of its `room` costs.
fn room(c: &Value) -> usize {
    c["room"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| cost(n.as_str().unwrap()))
        .sum()
}

/// A governor with `bytes` for `role` alone (no pool).
fn only(role: Role, bytes: usize) -> Arc<Governor> {
    let mut floors = [0; 3];
    floors[Role::ALL.iter().position(|r| *r == role).unwrap()] = bytes;
    Governor::with_config(Config {
        floors,
        reserves: [0; 3],
        pool: 0,
        share: 0,
    })
}

fn role_of(s: &str) -> Role {
    match s {
        "link" => Role::Link,
        "people" => Role::People,
        "edge" => Role::Edge,
        _ => panic!("role {s}"),
    }
}

// --------------------------------------------------------------- the edge

/// The edge (provider hs on edge port 9001, three_devices) charging `g`.
struct Gw {
    edge: Arc<Edge>,
    addr: SocketAddr,
    _tr: EchoTraefik,
    serve: tokio::task::JoinHandle<()>,
}

impl Drop for Gw {
    fn drop(&mut self) {
        self.serve.abort();
    }
}

async fn gw(g: Arc<Governor>) -> Gw {
    let tr = echo_traefik().await;
    let edge = Arc::new(
        Edge::new(
            tr.addr,
            local(),
            fixed_doc(Some(must_doc(&three_devices()))),
            fixed_clock(now0()),
            Limits::default(),
        )
        .with_governor(g),
    );
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let serve = tokio::spawn(edge.clone().serve_provider_as(ln, "hs".to_string(), 9001));
    Gw {
        edge,
        addr,
        _tr: tr,
        serve,
    }
}

/// A session from alice's device that the edge refuses: (answer, close).
async fn refused(addr: SocketAddr) -> (Vec<u8>, String) {
    let Some(mut c) = connect_edge(addr).await else {
        return (Vec::new(), "rst".to_string());
    };
    let mut bytes = v2_header("100.64.0.7:40000");
    bytes.extend_from_slice(b"ping\n");
    let reset = c.write_all(&bytes).await.is_err_and(|e| is_reset(&e));
    read_to_close(&mut c, reset).await
}

/// An admitted session from alice's device ("ping\n" out and back).
async fn admitted(addr: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    ping(&mut c).await;
    c
}

async fn edge_case(c: &Value) {
    let name = c["name"].as_str().unwrap();
    let g = only(Role::Edge, room(c));
    let f = gw(g.clone()).await;
    let w = &c["rust"];
    if w["outcome"] == "admit" {
        let s = admitted(f.addr).await;
        assert_eq!(
            g.used(Role::Edge),
            EDGE_SESSION_CHARGE,
            "{name}: the session's charge alone"
        );
        drop(s);
    } else {
        let (got, close) = refused(f.addr).await;
        assert_eq!(
            String::from_utf8_lossy(&got),
            w["reply"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(close, w["close"].as_str().unwrap(), "{name}");
        assert_eq!(
            rejected_count(&f.edge, "hs", w["reason"].as_str().unwrap()),
            1.0,
            "{name}"
        );
        assert_eq!(
            accepted_count(&f.edge, "hs"),
            0.0,
            "{name}: nothing to Traefik"
        );
        assert_eq!(g.refused(Role::Edge), 1, "{name}: the governor refused it");
    }
    wait_idle(&f.edge).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while g.used(Role::Edge) != 0 && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(g.used(Role::Edge), 0, "{name}: every charge back");
    assert_eq!(g.tenant_entries(), 0, "{name}");
}

// ------------------------------------------------------------ the netstack

/// A netstack at 10.214.0.1 with no peer (its packets go nowhere): a dial
/// holds its socket until its timeout.
struct Loose {
    net: Arc<Net>,
    _keep: (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>),
}

fn loose(lease: Charge) -> Loose {
    loose_with(
        lease,
        NetConfig {
            tcp_sockets: 1000,
            buffer_budget: 1 << 30,
            dial_buffer: wg::netstack::LINK_DIAL_BUFFER,
            per_source: None,
            rx_boost: 0,
            rx_boost_budget: 0,
        },
    )
}

fn loose_with(lease: Charge, cfg: NetConfig) -> Loose {
    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, out_rx) = mpsc::channel(64);
    let net = Net::attach_packets_governed(
        Packets {
            rx: in_rx.into(),
            tx: out_tx,
        },
        Ipv4Addr::new(10, 214, 0, 1),
        1380,
        cfg,
        lease,
    )
    .unwrap();
    Loose {
        net: Arc::new(net),
        _keep: (in_tx, out_rx),
    }
}

async fn netstack_case(c: &Value) {
    let name = c["name"].as_str().unwrap();
    let role = role_of(c["role"].as_str().unwrap());
    let g = only(role, room(c));
    let l = loose(g.lease(role));
    let held = c["held"].as_u64().unwrap() as usize;
    let mut tasks = Vec::new();
    for i in 0..held {
        let n = l.net.clone();
        tasks.push(tokio::spawn(async move {
            n.dial_tcp(
                SocketAddrV4::new(Ipv4Addr::new(10, 214, 0, 10), 9000 + i as u16),
                Duration::from_secs(30),
            )
            .await
        }));
    }
    let per = cost("link_socket_charge");
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while g.used(role) != held * per && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(g.used(role), held * per, "{name}: each held dial's socket");
    let t = tokio::time::Instant::now();
    let e = l
        .net
        .dial_tcp(
            SocketAddrV4::new(Ipv4Addr::new(10, 214, 0, 10), 9),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
    let want = c["rust"]["error"].as_str().unwrap();
    assert_eq!(format!("{e:?}"), want, "{name}");
    if e == DialError::Refused {
        assert!(
            t.elapsed() < Duration::from_millis(250),
            "{name}: refused at once"
        );
        assert_eq!(g.refused(role), 1, "{name}");
    }
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    drop(l);
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while g.used(role) != 0 && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(g.used(role), 0, "{name}: the stack's charge back");
}

// ------------------------------------------------------- the pin, replayed

// The stale-pin check: the pin's constants are the governor's.
#[test]
fn the_pin_holds_the_governor_constants() {
    let p = pin();
    assert_eq!(p["class"], "process-memory-budget");
    let k = &p["constants"];
    for (name, v) in [
        ("mem_limit", MEM_LIMIT),
        ("baseline", BASELINE),
        ("headroom", HEADROOM),
        ("governor_budget", GOVERNOR_BUDGET),
        ("link_floor", LINK_FLOOR),
        ("people_floor", PEOPLE_FLOOR),
        ("edge_floor", EDGE_FLOOR),
        ("edge_reserve", EDGE_RESERVE),
        ("pool", POOL),
        ("pool_share", POOL_SHARE),
        ("provider_cap_sessions", PROVIDER_CAP_SESSIONS),
        ("link_stream_cost", LINK_STREAM_COST),
        ("netstack_socket_cost", NETSTACK_SOCKET_COST),
        ("edge_session_cost", EDGE_SESSION_COST),
        ("edge_session_charge", EDGE_SESSION_CHARGE),
        ("header_stage_cost", HEADER_STAGE_COST),
        ("header_permit_cost", HEADER_PERMIT_COST),
        ("link_full", LINK_FULL),
        ("people_full", PEOPLE_FULL),
        ("edge_full", EDGE_FULL),
        ("people_rx_boost", wg::netstack::PEOPLE_RX_BOOST),
        (
            "people_rx_boost_budget",
            wg::netstack::PEOPLE_RX_BOOST_BUDGET,
        ),
    ] {
        assert_eq!(
            k[name].as_u64(),
            Some(v as u64),
            "the pin's {name} is stale"
        );
    }
    assert_eq!(
        k.as_object().unwrap().len(),
        22,
        "every pinned constant is checked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deny_side_process_memory_budget_pinned() {
    let p = pin();
    let cases = p["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut ran = 0;
    for c in cases {
        assert_eq!(c["go"]["outcome"], "admit", "{}", c["name"]);
        assert_ne!(c["rust"]["outcome"], "admit", "{}", c["name"]);
        match c["at"].as_str().unwrap() {
            "edge" => edge_case(c).await,
            "netstack" => netstack_case(c).await,
            // Replayed by tests/link.rs.
            "link_connect" => {}
            other => panic!("{other}"),
        }
        ran += 1;
    }
    assert_eq!(ran, cases.len());
    for c in p["not_refused"].as_array().unwrap() {
        assert_eq!(c["rust"]["outcome"], "admit", "{}", c["name"]);
        match c["at"].as_str().unwrap() {
            "edge" => edge_case(c).await,
            "netstack" => netstack_case(c).await,
            "alone" => alone_case(c),
            other => panic!("{other}"),
        }
    }
}

/// A role alone at its full ceiling with the production governor: never
/// refused (the user's rulings), each of its items charged in turn.
fn alone_case(c: &Value) {
    let name = c["name"].as_str().unwrap();
    let g = Governor::new();
    let role = role_of(c["role"].as_str().unwrap());
    // Another role holding its bytes first (fix round 1, I1).
    let beside = c.get("beside").map(|b| {
        let r = role_of(b["role"].as_str().unwrap());
        let bytes = match b["bytes"].as_str().unwrap() {
            "link_floor + pool / 2" => LINK_FLOOR + POOL / 2,
            other => panic!("beside bytes {other}"),
        };
        let mut lease = g.lease(r);
        assert!(lease.grow(bytes), "{name}: the other role's bytes");
        lease
    });
    let mut held = Vec::new();
    for item in c["items"].as_array().unwrap() {
        let (n, what) = (
            item[0].as_u64().unwrap() as usize,
            item[1].as_str().unwrap(),
        );
        let reserved = item.get(2).and_then(Value::as_bool).unwrap_or(false);
        let tenants = item.get(3).and_then(Value::as_u64).unwrap_or(1) as usize;
        let bytes = match what {
            "people_socket" => 2 * 16 * 1024 + NETSTACK_SOCKET_COST,
            // A large RX's bytes past 16 KiB (Task ARX).
            "people_rx_boost" => wg::netstack::PEOPLE_RX_BOOST,
            "link_stream" => LINK_STREAM_CHARGE,
            other => cost(other),
        };
        for i in 0..n {
            let t: Option<Arc<str>> =
                (role == Role::Edge).then(|| Arc::from(format!("p{}", i % tenants)));
            held.push(
                g.charge(role, t.as_ref(), bytes, reserved)
                    .unwrap_or_else(|| panic!("{name}: {what} {i} refused")),
            );
        }
    }
    assert_eq!(g.refused(role), 0, "{name}");
    drop(held);
    drop(beside);
    assert_eq!(g.used(role), 0, "{name}");
    assert_eq!(g.shared_used(), 0, "{name}");
}

// ------------------------------------------------- a poisoned governor (A-m3)

// A panic that poisoned the ledger fails closed at the edge: the session
// is refused busy (a reset) before anything reaches Traefik.
#[tokio::test(flavor = "multi_thread")]
async fn a_poisoned_governor_refuses_edge_admission() {
    let g = Governor::new();
    g.poison();
    let f = gw(g.clone()).await;
    let (got, close) = refused(f.addr).await;
    assert!(got.is_empty(), "nothing answered");
    assert_eq!(close, "rst");
    assert_eq!(rejected_count(&f.edge, "hs", "busy"), 1.0);
    assert_eq!(accepted_count(&f.edge, "hs"), 0.0, "nothing to Traefik");
    assert!(g.refused(Role::Edge) >= 1, "the governor refused it");
}

// ... and in the netstack: a dial's socket is refused at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_poisoned_governor_refuses_netstack_admission() {
    let g = Governor::new();
    let l = loose(g.lease(Role::Link));
    g.poison();
    let t = tokio::time::Instant::now();
    let e = l
        .net
        .dial_tcp(
            SocketAddrV4::new(Ipv4Addr::new(10, 214, 0, 10), 9),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(e, DialError::Refused);
    assert!(t.elapsed() < Duration::from_secs(1), "refused at once");
    assert_eq!(g.refused(Role::Link), 1);
}

// ------------------------------------------- the adaptive people RX (ARX)

/// A people dial held until the governor saw its socket: (the bytes
/// charged, the dial's error when it ended at once).
async fn people_dial_charge(g: &Arc<Governor>) -> (usize, Option<DialError>) {
    let l = loose_with(g.lease(Role::People), NetConfig::people(1024));
    let n = l.net.clone();
    let task = tokio::spawn(async move {
        n.dial_tcp(
            SocketAddrV4::new(Ipv4Addr::new(10, 214, 0, 10), 9000),
            Duration::from_secs(30),
        )
        .await
    });
    let end = tokio::time::Instant::now() + Duration::from_millis(500);
    while g.used(Role::People) == 0 && !task.is_finished() && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let used = g.used(Role::People);
    let err = if task.is_finished() {
        task.await.unwrap().err()
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    drop(l);
    (used, err)
}

// Task ARX (user ruling (c)): a people dial's socket is sized when it is
// made, as an accepted one: with room its RX is the large one (64 KiB − 1)
// and it is charged that and its 16 KiB TX; with room for 16 KiB each way
// only it is made at 16 KiB (no refusal counted); without that the dial is
// refused at once through the usual path.
#[tokio::test(flavor = "multi_thread")]
async fn a_people_dial_adapts_its_receive_buffer() {
    use wg::netstack::PEOPLE_RX_LARGE;
    let large = PEOPLE_RX_LARGE + 16 * 1024 + NETSTACK_SOCKET_COST;
    let small = 2 * 16 * 1024 + NETSTACK_SOCKET_COST;
    let g = Governor::new();
    assert_eq!(people_dial_charge(&g).await, (large, None), "with headroom");
    assert_eq!(g.used(Role::People), 0, "given back");
    let g = only(Role::People, large - 1);
    assert_eq!(
        people_dial_charge(&g).await,
        (small, None),
        "under pressure"
    );
    assert_eq!(g.refused(Role::People), 0, "the fallback is no refusal");
    let g = only(Role::People, small - 1);
    assert_eq!(
        people_dial_charge(&g).await,
        (0, Some(DialError::Refused)),
        "no room for 16 KiB"
    );
    assert_eq!(g.refused(Role::People), 1);
}
