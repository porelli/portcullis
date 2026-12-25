//! internal/edge's admission (edge_test.go: `TestEdgeAcceptRules`,
//! `TestEdgeGatewayClaimsBuiltinAddress`, `TestEdgeNoDocDeniesAll`,
//! `TestEdgeBuiltinHandle`; recheck_test.go's caps: `TestEdgeCaps`,
//! `TestEdgeUserCap`), the oracle's vector (edge_admission.json, written
//! by wg/internal/edge/oracle_test.go against a Go Edge), Review Focus 1
//! and 2, the dial failure, the wire close of a reject (W7, amended), caps
//! under concurrent accepts and the splice's half-close.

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

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wg::edge::{Edge, Limits, Reason};
use wg::vpndoc::BUILTIN_ID;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

async fn gateway_edge(
    traefik: SocketAddrV4,
    doc: wg::edge::DocSource,
    limits: Limits,
    port: u16,
    provider: &str,
) -> (Arc<Edge>, std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let e = Arc::new(Edge::new(
        traefik,
        local(),
        doc,
        fixed_clock(now0()),
        limits,
    ));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let serve = tokio::spawn(e.clone().serve_provider_as(ln, provider.to_string(), port));
    (e, addr, serve)
}

// TestEdgeAcceptRules.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_accept_rules() {
    struct Case {
        name: &'static str,
        doc: Option<String>,
        port: u16,
        send: Vec<u8>,
        reason: &'static str,
        want_src: &'static str,
    }
    let ok = || Some(doc_json("127.0.0.1", false));
    let cases = vec![
        Case {
            name: "accepted",
            doc: ok(),
            port: 9001,
            send: v2_header("100.64.0.7:40000"),
            reason: "",
            want_src: "100.64.0.7:40000",
        },
        Case {
            name: "wrong port",
            doc: ok(),
            port: 9002,
            send: v2_header("100.64.0.7:40000"),
            reason: "wrong_port",
            want_src: "",
        },
        Case {
            name: "wrong gateway",
            doc: Some(doc_json("127.0.0.9", false)),
            port: 9001,
            send: v2_header("100.64.0.7:40000"),
            reason: "wrong_gateway",
            want_src: "",
        },
        Case {
            name: "no header",
            doc: ok(),
            port: 9001,
            send: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            reason: "no_header",
            want_src: "",
        },
        Case {
            name: "v1 header",
            doc: ok(),
            port: 9001,
            send: b"PROXY TCP4 100.64.0.7 172.31.254.3 40000 9001\r\n".to_vec(),
            reason: "no_header",
            want_src: "",
        },
        Case {
            name: "slow header",
            doc: ok(),
            port: 9001,
            send: v2_header("100.64.0.7:40000")[..6].to_vec(),
            reason: "slow_header",
            want_src: "",
        },
        Case {
            name: "outside ranges",
            doc: ok(),
            port: 9001,
            send: v2_header("10.9.9.9:40000"),
            reason: "outside_ranges",
            want_src: "",
        },
        Case {
            name: "ipv6 source",
            doc: ok(),
            port: 9001,
            send: v2_header("[fd00::7]:40000"),
            reason: "outside_ranges",
            want_src: "",
        },
        Case {
            name: "not in map",
            doc: ok(),
            port: 9001,
            send: v2_header("100.64.0.8:40000"),
            reason: "not_in_map",
            want_src: "",
        },
        Case {
            name: "stale",
            doc: Some(doc_json("127.0.0.1", true)),
            port: 9001,
            send: v2_header("100.64.0.7:40000"),
            reason: "stale",
            want_src: "",
        },
        Case {
            name: "no doc",
            doc: None,
            port: 9001,
            send: v2_header("100.64.0.7:40000"),
            reason: "no_doc",
            want_src: "",
        },
    ];
    for tc in cases {
        let mut tr = fake_traefik().await;
        let d = tc.doc.as_deref().map(must_doc);
        let limits = Limits {
            header_timeout: Duration::from_millis(200),
            ..Limits::default()
        };
        let (e, addr, serve) = gateway_edge(tr.addr, fixed_doc(d), limits, tc.port, "hs").await;
        let Some(mut c) = connect_edge(addr).await else {
            // Reset before the connect returned: an accept-stage reject.
            assert!(
                !tc.reason.is_empty(),
                "{}: admitted connection reset",
                tc.name
            );
            wait_idle(&e).await;
            assert_eq!(rejected_count(&e, "hs", tc.reason), 1.0, "{}", tc.name);
            serve.abort();
            continue;
        };
        let _ = c.write_all(&tc.send).await;
        if tc.reason.is_empty() {
            c.write_all(b"ping\n").await.unwrap();
            let reply = read_line(&mut c, Duration::from_secs(5)).await.unwrap();
            let r = tr.got.recv().await.unwrap();
            let h = r.header.expect("Traefik got no PROXY header");
            assert_eq!(h.version, 2, "{}", tc.name);
            assert_eq!(h.src.unwrap().to_string(), tc.want_src, "{}", tc.name);
            assert_eq!(r.payload, b"ping\n", "{}", tc.name);
            assert_eq!(reply, b"pong\n", "{}", tc.name);
            assert_eq!(accepted_count(&e, "hs"), 1.0, "{}", tc.name);
        } else {
            let mut b = Vec::new();
            match tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut b)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if is_reset(&err) => {}
                other => panic!("{}: connection not closed: {other:?}", tc.name),
            }
            assert_eq!(rejected_count(&e, "hs", tc.reason), 1.0, "{}", tc.name);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), tr.got.recv())
                    .await
                    .is_err(),
                "{}: a rejected connection reached Traefik",
                tc.name
            );
        }
        serve.abort();
    }
}

// TestEdgeGatewayClaimsBuiltinAddress.
#[tokio::test]
async fn test_edge_gateway_claims_builtin_address() {
    let tr = fake_traefik().await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let (e, addr, _s) = gateway_edge(tr.addr, fixed_doc(d), Limits::default(), 9001, "hs").await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("10.213.0.5:40000")).await.unwrap();
    let _ = read_to_close(&mut c, false).await;
    wait_idle(&e).await;
    assert_eq!(rejected_count(&e, "hs", "outside_ranges"), 1.0);
}

// TestEdgeNoDocDeniesAll: the in-process built-in path too.
#[tokio::test]
async fn test_edge_no_doc_denies_all() {
    let tr = fake_traefik().await;
    let e = Edge::new(
        tr.addr,
        local(),
        fixed_doc(None),
        fixed_clock(now0()),
        Limits::default(),
    );
    let pair = tunnel_pair();
    let (srv, mut cli) = pair.connect().await;
    e.handle(srv, BUILTIN_ID, ip("10.213.0.5")).await;
    let mut b = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(1), cli.read(&mut b)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("stream still open: {other:?}"),
    }
    assert_eq!(rejected_count(&e, "builtin", "no_doc"), 1.0);
    // A parse error is the same no document: the caller keeps nothing.
    assert!(wg::vpndoc::parse_at(
        br#"{"version":2,"valid_until":"2026-11-13T11:00:00Z","bogus":1}"#,
        now0(),
        &Default::default()
    )
    .is_err());
}

// TestEdgeBuiltinHandle.
#[tokio::test]
async fn test_edge_builtin_handle() {
    let mut tr = fake_traefik().await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let e = Arc::new(Edge::new(
        tr.addr,
        local(),
        fixed_doc(d),
        fixed_clock(now0()),
        Limits::default(),
    ));
    let pair = tunnel_pair();
    for (client, reason) in [
        ("10.213.0.5", ""),
        ("10.213.0.6", "not_in_map"),
        ("100.64.0.7", "outside_ranges"), // a tailnet address can't come from the built-in stack
    ] {
        let (srv, mut cli) = pair.connect().await;
        let e2 = e.clone();
        let h = tokio::spawn(async move { e2.handle(srv, BUILTIN_ID, ip(client)).await });
        if !reason.is_empty() {
            let _ = read_to_close(&mut cli, false).await;
            h.await.unwrap();
            assert_eq!(rejected_count(&e, "builtin", reason), 1.0, "{client}");
            continue;
        }
        cli.write_all(b"ping\n").await.unwrap();
        let r = tr.got.recv().await.unwrap();
        let src = r.header.expect("header").src.unwrap().to_string();
        assert!(src.starts_with(&format!("{client}:")), "{src}");
        drop(cli);
    }
}

// TestEdgeCaps (the cap half of recheck_test.go): past the per-client cap
// a new connection is rejected (busy); one closes, a new one is admitted
// again. The provider cap counts connections from accept, before their
// header.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_caps() {
    let f = Fixture::new(&doc_json("127.0.0.1", false), |l| l.max_per_client = 2).await;
    let mut c1 = f.open("100.64.0.7:40001").await;
    let _c2 = f.open("100.64.0.7:40002").await;
    closed_soon_raw(f.raw("100.64.0.7:40003").await).await;
    assert_eq!(f.rejected("busy"), 1.0);
    c1.shutdown().await.unwrap();
    drop(c1);
    let end = Instant::now() + Duration::from_secs(2);
    while f.edge.sessions() != 1 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _c4 = f.open("100.64.0.7:40004").await; // a slot again

    let g = Fixture::new(&doc_json("127.0.0.1", false), |l| l.max_per_provider = 1).await;
    let _idle = TcpStream::connect(g.addr).await.unwrap(); // accepted, no header yet: it counts
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end && g.edge.provider_count("hs") != 1 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    closed_soon_raw(g.raw("100.64.0.7:40005").await).await;
    assert_eq!(g.rejected("busy"), 1.0, "provider cap");
}

// TestEdgeUserCap: one person's connections are capped across all of
// their devices; another person is unaffected.
#[tokio::test(flavor = "multi_thread")]
async fn test_edge_user_cap() {
    let f = Fixture::new(&three_devices(), |l| l.max_per_user = 2).await;
    let _a = f.open("100.64.0.7:40001").await;
    let _b = f.open("100.64.0.8:40002").await; // alice's other device: the same budget
    closed_soon_raw(f.raw("100.64.0.8:40003").await).await;
    assert_eq!(f.rejected("busy"), 1.0);
    let _d = f.open("100.64.0.9:40004").await; // bob still gets in
}

// --- the oracle's vector ---

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

struct Outcome {
    outcome: String,
    reason: String,
    close: String,
    header: String,
    payload: String,
    reply: String,
    doc_reads: usize,
}

async fn run_vector_case(
    docs: &BTreeMap<String, Option<Arc<wg::vpndoc::Doc>>>,
    c: &Value,
) -> Outcome {
    let name = c["name"].as_str().unwrap();
    let provider = c["provider"].as_str().unwrap().to_string();
    let mut tr = rec_traefik(c["traefik_down"].as_bool().unwrap()).await;
    let seq: Vec<Option<Arc<wg::vpndoc::Doc>>> = c["docs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| docs[n.as_str().unwrap()].clone())
        .collect();
    let reads = Arc::new(AtomicUsize::new(0));
    let r2 = reads.clone();
    let doc: wg::edge::DocSource = Arc::new(move || {
        let i = r2.fetch_add(1, Ordering::SeqCst).min(seq.len() - 1);
        seq[i].clone()
    });
    let now = at(c["now"].as_str().unwrap());
    let limits = Limits {
        header_timeout: Duration::from_millis(c["header_timeout_ms"].as_u64().unwrap()),
        ..Limits::default()
    };
    let e = Arc::new(Edge::new(tr.addr, local(), doc, fixed_clock(now), limits));
    let chunks: Vec<(Vec<u8>, u64)> = c["chunks"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|ch| {
                    (
                        unhex(ch["hex"].as_str().unwrap()),
                        ch["pause_ms"].as_u64().unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let close_write = c["close_write"].as_bool().unwrap();
    let (reply, close, client_port) = match c["path"].as_str().unwrap() {
        "gateway" => {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let port = c["local_port"].as_u64().unwrap() as u16;
            let serve = tokio::spawn(e.clone().serve_provider_as(ln, provider.clone(), port));
            let out = match TcpStream::connect(addr).await {
                Err(err) if is_reset(&err) => (Vec::new(), "rst".to_string()),
                Err(err) => panic!("{name}: {err}"),
                Ok(mut cl) => {
                    let mut reset = false;
                    for (b, pause) in &chunks {
                        tokio::time::sleep(Duration::from_millis(*pause)).await;
                        if let Err(err) = cl.write_all(b).await {
                            reset |= is_reset(&err);
                        }
                    }
                    if close_write {
                        if let Err(err) = cl.shutdown().await {
                            reset |= is_reset(&err);
                        }
                    }
                    read_to_close(&mut cl, reset).await
                }
            };
            wait_idle(&e).await;
            serve.abort();
            (out.0, out.1, None)
        }
        "builtin" => {
            let pair = tunnel_pair();
            let (srv, mut cl) = pair.connect().await;
            let cport = cl.local_addr().port();
            let wait = Duration::from_millis(c["wait_ms"].as_u64().unwrap());
            let client = ip(c["client"].as_str().unwrap());
            let e2 = e.clone();
            let p2 = provider.clone();
            let h = tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                e2.handle(srv, &p2, client).await;
            });
            let mut reset = false;
            for (b, pause) in &chunks {
                tokio::time::sleep(Duration::from_millis(*pause)).await;
                if let Err(err) = cl.write_all(b).await {
                    reset |= is_reset(&err);
                }
            }
            if close_write {
                cl.close_write();
            }
            let out = read_to_close(&mut cl, reset).await;
            h.await.unwrap();
            wait_idle(&e).await;
            (out.0, out.1, Some(cport))
        }
        p => panic!("{name}: path {p}"),
    };
    let mut rejected = Vec::new();
    for r in Reason::ALL {
        match rejected_count(&e, &provider, r.as_str()) {
            0.0 => {}
            1.0 => rejected.push(r.as_str().to_string()),
            v => panic!("{name}: rejected{{{}}} = {v}", r.as_str()),
        }
    }
    let accepted = accepted_count(&e, &provider);
    let (outcome, reason) = match (rejected.len(), accepted) {
        (1, 0.0) => ("reject", rejected[0].clone()),
        (0, 1.0) => ("admit", String::new()),
        (0, 0.0) => ("closed", String::new()),
        _ => panic!("{name}: rejected {rejected:?}, accepted {accepted}"),
    };
    let (mut header, mut payload) = (String::new(), String::new());
    if outcome == "admit" {
        let b = tokio::time::timeout(Duration::from_secs(10), tr.got.recv())
            .await
            .expect("admitted but Traefik got nothing")
            .unwrap();
        assert!(b.len() >= 28, "{name}: Traefik got {b:02x?}");
        let mut h = b[..28].to_vec();
        assert_eq!(
            u16::from_be_bytes([h[26], h[27]]),
            tr.addr.port(),
            "{name}: header destination port"
        );
        h[26..28].copy_from_slice(&8443u16.to_be_bytes());
        if let Some(cport) = client_port {
            // The built-in client's port is the tunnel stream's own.
            assert_eq!(
                u16::from_be_bytes([h[24], h[25]]),
                cport,
                "{name}: header source port"
            );
            let want = c["client_port"].as_u64().unwrap() as u16;
            h[24..26].copy_from_slice(&want.to_be_bytes());
        }
        header = hex::encode(h);
        payload = hex::encode(&b[28..]);
    } else {
        assert_eq!(
            *tr.conns.lock().unwrap(),
            0,
            "{name}: {outcome} but Traefik was reached"
        );
    }
    Outcome {
        outcome: outcome.to_string(),
        reason,
        close,
        header,
        payload,
        reply: hex::encode(reply),
        doc_reads: reads.load(Ordering::SeqCst),
    }
}

// The oracle's scripted connections: Rust's outcome, reason label, close
// on the wire, PROXY header bytes, payload, reply and document reads are
// Go's for every case (no accepted class: the edge allows and denies
// exactly as Go here).
#[tokio::test(flavor = "multi_thread")]
async fn edge_admission_vectors() {
    let v: Value = serde_json::from_slice(&vector_files::bytes("edge_admission")).unwrap();
    let parse_now = at(v["parse_now"].as_str().unwrap());
    let mut docs = BTreeMap::new();
    docs.insert(String::new(), None);
    for (name, text) in v["docs"].as_object().unwrap() {
        let d = wg::vpndoc::parse_at(
            text.as_str().unwrap().as_bytes(),
            parse_now,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("fixture {name}: {e}"));
        docs.insert(name.clone(), Some(Arc::new(d)));
    }
    let reasons: Vec<&str> = v["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    let ours: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(reasons, ours, "the ten Go labels, in Go's order");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 100, "{} cases", cases.len());
    // The deny-side class edge-stale-ingress: these cases' answers are
    // Rust's pinned ones (Go's outcome checked against the pin).
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/edge_stale_ingress")).unwrap();
    assert_eq!(pin["class"], "edge-stale-ingress");
    let pinned: BTreeMap<String, Value> = pin["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].as_str().unwrap().to_string(), p.clone()))
        .collect();
    let mut fails = Vec::new();
    let mut seen_pins = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let mut w = &c["want"];
        if let Some(p) = pinned.get(name) {
            assert_eq!(
                w["outcome"], p["go"]["outcome"],
                "{name}: the pin's Go outcome isn't the vector's"
            );
            w = &p["rust"];
            seen_pins += 1;
        }
        let got = run_vector_case(&docs, c).await;
        // Admitted sessions read the document once more (the recheck
        // right after registration).
        let extra = usize::from(w["outcome"] == "admit");
        let want = (
            w["outcome"].as_str().unwrap(),
            w["reason"].as_str().unwrap(),
            w["close"].as_str().unwrap(),
            w["header"].as_str().unwrap(),
            w["payload"].as_str().unwrap(),
            w["reply"].as_str().unwrap(),
            w["doc_reads"].as_u64().unwrap() as usize + extra,
        );
        let have = (
            got.outcome.as_str(),
            got.reason.as_str(),
            got.close.as_str(),
            got.header.as_str(),
            got.payload.as_str(),
            got.reply.as_str(),
            got.doc_reads,
        );
        if want != have {
            fails.push(format!("{name}: want {want:?}\n  got {have:?}"));
        }
    }
    assert_eq!(seen_pins, pinned.len(), "a pinned case isn't in the vector");
    assert!(
        fails.is_empty(),
        "{} of {} cases differ:\n{}",
        fails.len(),
        cases.len(),
        fails.join("\n")
    );
}

// --- Review Focus 1: the header split at every byte offset ---

async fn split_case(
    e: &Arc<Edge>,
    addr: std::net::SocketAddr,
    parts: &[(Vec<u8>, Duration)],
) -> (Vec<u8>, String) {
    let mut c = TcpStream::connect(addr).await.unwrap();
    for (b, pause) in parts {
        tokio::time::sleep(*pause).await;
        c.write_all(b).await.unwrap();
    }
    c.shutdown().await.unwrap();
    let out = read_to_close(&mut c, false).await;
    wait_idle(e).await;
    out
}

// A PROXY v2 header split at every byte offset with a pause before the
// second part, under the default 5 s header timeout: admitted as Go
// admits, the bytes after the header reach Traefik once and in order;
// `slow_header` only once the whole header took longer than 5 s.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_header_split_at_every_byte() {
    let mut tr = rec_traefik(false).await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let (e, addr, _s) = gateway_edge(tr.addr, fixed_doc(d), Limits::default(), 9001, "hs").await;
    let hdr = v2_header("100.64.0.7:40000");
    let to_traefik = header_to("100.64.0.7:40000".parse().unwrap(), tr.addr);
    let mut with: Vec<u8> = hdr.clone();
    with.extend_from_slice(b"ping\npayload-after-the-header");
    let want_payload = &with[28..];
    for k in 1..hdr.len() {
        let parts = [
            (with[..k].to_vec(), Duration::ZERO),
            (with[k..].to_vec(), Duration::from_millis(60)),
        ];
        let (reply, close) = split_case(&e, addr, &parts).await;
        assert_eq!(
            (reply.as_slice(), close.as_str()),
            (&b"pong\n"[..], "fin"),
            "split at {k}"
        );
        let got = tr.got.recv().await.unwrap();
        assert_eq!(got[..28], to_traefik[..], "split at {k}: the header");
        assert_eq!(
            &got[28..],
            want_payload,
            "split at {k}: the payload, once and in order"
        );
    }
    // Byte by byte, 4.5 s in all: still within the 5 s.
    let step = Duration::from_millis(4500 / hdr.len() as u64);
    let parts: Vec<(Vec<u8>, Duration)> = with
        .iter()
        .enumerate()
        .map(|(i, b)| (vec![*b], if i < hdr.len() { step } else { Duration::ZERO }))
        .collect();
    let (reply, _) = split_case(&e, addr, &parts).await;
    assert_eq!(reply, b"pong\n", "4.5 s header");
    assert_eq!(&tr.got.recv().await.unwrap()[28..], want_payload);
    assert_eq!(accepted_count(&e, "hs"), hdr.len() as f64);
    // A header that stops after 6 bytes: slow_header at 5 s, not before.
    let start = Instant::now();
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&hdr[..6]).await.unwrap();
    let (_, close) = read_to_close(&mut c, false).await;
    let took = start.elapsed();
    assert_eq!(close, "rst");
    assert!(
        took >= Duration::from_millis(4950) && took < Duration::from_millis(6500),
        "{took:?}"
    );
    wait_idle(&e).await;
    assert_eq!(rejected_count(&e, "hs", "slow_header"), 1.0);
}

// --- Review Focus 2: the document replaced mid-admission ---

// vpn.json replaced between the first read and the post-header re-read:
// Go's label from the second read and nothing forwarded on the old
// document (the vector holds the same cases against Go).
#[tokio::test(flavor = "multi_thread")]
async fn doc_replaced_mid_admission() {
    let ok = must_doc(&doc_json("127.0.0.1", false));
    let revoked = must_doc(&doc_json("127.0.0.1", false).replacen(
        r#"{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},"#,
        "",
        1,
    ));
    let stale = must_doc(&doc_json("127.0.0.1", true));
    let gone = must_doc(
        &doc_json("127.0.0.1", false)
            .replacen(r#""id":"hs""#, r#""id":"other""#, 1)
            .replacen(r#""provider":"hs""#, r#""provider":"other""#, 1),
    );
    for (second, label) in [
        (None, "no_doc"), // the file became invalid
        (Some(revoked), "not_in_map"),
        (Some(stale), "stale"),
        (Some(gone), "outside_ranges"),
    ] {
        let tr = rec_traefik(false).await;
        let reads = Arc::new(AtomicUsize::new(0));
        let r2 = reads.clone();
        let (first, second2) = (ok.clone(), second.clone());
        let doc: wg::edge::DocSource = Arc::new(move || {
            if r2.fetch_add(1, Ordering::SeqCst) == 0 {
                Some(first.clone())
            } else {
                second2.clone()
            }
        });
        let (e, addr, _s) = gateway_edge(tr.addr, doc, Limits::default(), 9001, "hs").await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
        c.write_all(b"ping\n").await.unwrap();
        let _ = read_to_close(&mut c, false).await;
        wait_idle(&e).await;
        assert_eq!(rejected_count(&e, "hs", label), 1.0, "{label}");
        assert_eq!(reads.load(Ordering::SeqCst), 2, "{label}");
        assert_eq!(
            *tr.conns.lock().unwrap(),
            0,
            "{label}: forwarded on the old document"
        );
    }
}

/// A DocSource giving `docs[i]` at read i (the last one after that), and
/// its read count.
fn doc_sequence(
    docs: Vec<Option<Arc<wg::vpndoc::Doc>>>,
) -> (wg::edge::DocSource, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    let r2 = reads.clone();
    let src: wg::edge::DocSource = Arc::new(move || {
        let i = r2.fetch_add(1, Ordering::SeqCst).min(docs.len() - 1);
        docs[i].clone()
    });
    (src, reads)
}

// Deny-side class edge-stale-ingress: the ingress (the provider's edge
// port and gateway) is checked again against the document read after the
// header. A re-slot or a moved gateway in between is refused with the
// accept-time label and nothing reaches Traefik (Go admits these); a
// removed provider is Go's own outside_ranges; a swap that leaves this
// provider's authorization alone still admits.
#[tokio::test(flavor = "multi_thread")]
async fn stale_ingress_refused_after_header() {
    let ok = must_doc(&doc_json("127.0.0.1", false));
    let reslot = must_doc(&doc_json("127.0.0.1", false).replacen(
        r#""edge_port":9001"#,
        r#""edge_port":9002"#,
        1,
    ));
    let moved = must_doc(&doc_json("127.0.0.2", false));
    let gone = must_doc(
        &doc_json("127.0.0.1", false)
            .replacen(r#""id":"hs""#, r#""id":"other""#, 1)
            .replacen(r#""provider":"hs""#, r#""provider":"other""#, 1),
    );
    // Another device added: hs's port, gateway and alice's device unchanged.
    let unrelated = must_doc(&with_devices(&[("100.64.0.40", "zoe")]));
    for (second, want) in [
        (reslot, Some("wrong_port")),
        (moved, Some("wrong_gateway")),
        (gone, Some("outside_ranges")),
        (unrelated, None),
    ] {
        let mut tr = rec_traefik(false).await;
        let (doc, reads) = doc_sequence(vec![Some(ok.clone()), Some(second)]);
        let (e, addr, _s) = gateway_edge(tr.addr, doc, Limits::default(), 9001, "hs").await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
        c.write_all(b"ping\n").await.unwrap();
        c.shutdown().await.unwrap();
        let (reply, _) = read_to_close(&mut c, false).await;
        wait_idle(&e).await;
        match want {
            Some(label) => {
                assert_eq!(rejected_count(&e, "hs", label), 1.0, "{label}");
                assert_eq!(accepted_count(&e, "hs"), 0.0, "{label}");
                assert_eq!(*tr.conns.lock().unwrap(), 0, "{label}: Traefik was reached");
                assert!(reply.is_empty(), "{label}");
                assert_eq!(reads.load(Ordering::SeqCst), 2, "{label}");
            }
            None => {
                assert_eq!(accepted_count(&e, "hs"), 1.0, "unrelated swap");
                assert_eq!(reply, b"pong\n");
                let got = tr.got.recv().await.unwrap();
                assert_eq!(&got[28..], b"ping\n");
            }
        }
    }
}

// A swap that lands while Traefik is dialled: the session's recheck right
// after it is registered closes it as rebound before Traefik gets the
// PROXY header or any client byte (Traefik sees a connection close empty).
#[tokio::test(flavor = "multi_thread")]
async fn swap_during_dial_closes_before_splice() {
    let ok = must_doc(&doc_json("127.0.0.1", false));
    let reslot = must_doc(&doc_json("127.0.0.1", false).replacen(
        r#""edge_port":9001"#,
        r#""edge_port":9002"#,
        1,
    ));
    let mut tr = rec_traefik(false).await;
    let (doc, reads) = doc_sequence(vec![Some(ok.clone()), Some(ok), Some(reslot)]);
    let (e, addr, _s) = gateway_edge(tr.addr, doc, Limits::default(), 9001, "hs").await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    c.write_all(b"ping\n").await.unwrap();
    let (reply, _) = read_to_close(&mut c, false).await;
    wait_idle(&e).await;
    assert_eq!(accepted_count(&e, "hs"), 1.0);
    assert_eq!(closed_count(&e, "hs", "rebound"), 1.0);
    assert!(reply.is_empty(), "Traefik's answer reached the client");
    let got = tokio::time::timeout(Duration::from_secs(5), tr.got.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_empty(), "bytes reached Traefik: {got:02x?}");
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}

// --- the dial ---

// A Traefik that refuses the dial: the client is closed, nothing counted
// (Go's forward: `c.Close()` with no metric), no session left.
#[tokio::test(flavor = "multi_thread")]
async fn dial_failure_uncounted() {
    let tr = rec_traefik(true).await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let (e, addr, _s) = gateway_edge(tr.addr, fixed_doc(d), Limits::default(), 9001, "hs").await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    let (reply, close) = read_to_close(&mut c, false).await;
    assert!(reply.is_empty());
    assert_eq!(close, "fin", "a plain close: everything was read");
    wait_idle(&e).await;
    assert_eq!(e.splice_slots_in_use(), 0, "the dial's slot went back");
    assert_eq!(accepted_count(&e, "hs"), 0.0);
    for r in Reason::ALL {
        assert_eq!(rejected_count(&e, "hs", r.as_str()), 0.0, "{}", r.as_str());
    }
}

// --- W7 (amended): how a reject closes on the wire ---

// A gateway connection rejected before its header was read (port,
// gateway, header checks) is reset (SO_LINGER 0, Go's `reject` on a
// *net.TCPConn); one rejected after the header (forward's checks, on
// Go's bufConn, which has no SetLinger) is a plain close: a FIN when
// everything was read.
#[tokio::test(flavor = "multi_thread")]
async fn gateway_reject_is_rst() {
    let tr = rec_traefik(false).await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let (e, addr, _s) =
        gateway_edge(tr.addr, fixed_doc(d.clone()), Limits::default(), 9002, "hs").await;
    for _ in 0..5 {
        let (_, close) = match TcpStream::connect(addr).await {
            Err(err) if is_reset(&err) => (Vec::new(), "rst".to_string()),
            Err(err) => panic!("{err}"),
            Ok(mut c) => read_to_close(&mut c, false).await,
        };
        assert_eq!(close, "rst", "wrong_port");
    }
    wait_idle(&e).await;
    assert_eq!(rejected_count(&e, "hs", "wrong_port"), 5.0);
    let (e, addr, _s) = gateway_edge(tr.addr, fixed_doc(d), Limits::default(), 9001, "hs").await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert_eq!(read_to_close(&mut c, false).await.1, "rst", "no_header");
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header("100.64.0.8:40000")).await.unwrap();
    c.shutdown().await.unwrap();
    assert_eq!(read_to_close(&mut c, false).await.1, "fin", "not_in_map");
    wait_idle(&e).await;
    assert_eq!(rejected_count(&e, "hs", "not_in_map"), 1.0);
}

mod raw {
    //! Raw TCP segments on a netstack (no tunnel), for the wire flags.
    use std::net::Ipv4Addr;

    pub const SYN: u8 = 0x02;
    pub const ACK: u8 = 0x10;
    pub const PSH: u8 = 0x08;
    pub const FIN: u8 = 0x01;
    pub const RST: u8 = 0x04;

    fn csum(b: &[u8], mut sum: u32) -> u16 {
        let mut i = 0;
        while i + 1 < b.len() {
            sum += u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
            i += 2;
        }
        if b.len() % 2 == 1 {
            sum += u32::from(b[b.len() - 1]) << 8;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&sp.to_be_bytes());
        t[2..4].copy_from_slice(&dp.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t.extend_from_slice(payload);
        let (s, d) = (src.octets(), dst.octets());
        let w = |a: u8, b: u8| u32::from(u16::from_be_bytes([a, b]));
        let ps = w(s[0], s[1]) + w(s[2], s[3]) + w(d[0], d[1]) + w(d[2], d[3]) + 6 + t.len() as u32;
        let c = csum(&t, ps);
        t[16..18].copy_from_slice(&c.to_be_bytes());
        let mut b = vec![0u8; 20];
        b[0] = 0x45;
        b[2..4].copy_from_slice(&((20 + t.len()) as u16).to_be_bytes());
        b[8] = 64;
        b[9] = 6;
        b[12..16].copy_from_slice(&s);
        b[16..20].copy_from_slice(&d);
        let c = csum(&b, 0);
        b[10..12].copy_from_slice(&c.to_be_bytes());
        b.extend_from_slice(&t);
        b
    }

    /// (flags, seq, ack, payload length) of a TCP packet to `dport`.
    pub fn parse(p: &[u8], dport: u16) -> Option<(u8, u32, u32, usize)> {
        if p.len() < 40 || p[9] != 6 {
            return None;
        }
        let ihl = usize::from(p[0] & 0x0f) * 4;
        let t = &p[ihl..];
        if u16::from_be_bytes([t[2], t[3]]) != dport {
            return None;
        }
        let off = usize::from(t[12] >> 4) * 4;
        let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
        Some((
            t[13],
            u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
            u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
            total - ihl - off,
        ))
    }
}

/// A raw netstack at 10.213.0.1 with :443 open, and an accepted stream
/// from 10.213.0.5:`sport` that sent `data` (acknowledged by the stack).
async fn raw_accepted(
    sport: u16,
    data: &[u8],
) -> (
    Arc<wg::netstack::Net>,
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    wg::netstack::TunnelStream,
    wg::netstack::TunnelListener,
) {
    use tokio::sync::mpsc;
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, mut from_net) = mpsc::channel(1024);
    let own = ip("10.213.0.1");
    let src = ip("10.213.0.5");
    let net = Arc::new(
        wg::netstack::Net::attach_packets(
            wg::tunnel::Packets { rx: rx.into(), tx },
            own,
            1280,
            wg::netstack::NetConfig::people(1024),
        )
        .unwrap(),
    );
    let ln = net.listen_tcp(443).unwrap();
    to_net
        .send(raw::tcp(src, own, sport, 443, raw::SYN, 1000, 0, &[]))
        .await
        .unwrap();
    let next = loop {
        let p = tokio::time::timeout(Duration::from_secs(2), from_net.recv())
            .await
            .unwrap()
            .unwrap();
        if let Some((f, seq, _, _)) = raw::parse(&p, sport) {
            if f & (raw::SYN | raw::ACK) == raw::SYN | raw::ACK {
                break seq.wrapping_add(1);
            }
        }
    };
    to_net
        .send(raw::tcp(src, own, sport, 443, raw::ACK, 1001, next, &[]))
        .await
        .unwrap();
    let stream = tokio::time::timeout(Duration::from_secs(2), ln.accept())
        .await
        .unwrap()
        .unwrap();
    if !data.is_empty() {
        to_net
            .send(raw::tcp(
                src,
                own,
                sport,
                443,
                raw::PSH | raw::ACK,
                1001,
                next,
                data,
            ))
            .await
            .unwrap();
        let want = 1001 + data.len() as u32;
        loop {
            let p = tokio::time::timeout(Duration::from_secs(2), from_net.recv())
                .await
                .unwrap()
                .unwrap();
            if let Some((_, _, ack, _)) = raw::parse(&p, sport) {
                if ack == want {
                    break;
                }
            }
        }
    }
    (net, to_net, from_net, stream, ln)
}

/// The flags the stack sent toward `sport` within 500 ms, ACK-only
/// segments left out.
async fn close_flags(
    from_net: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    sport: u16,
) -> Vec<&'static str> {
    let end = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut out = Vec::new();
    while let Ok(Some(p)) = tokio::time::timeout_at(end, from_net.recv()).await {
        if let Some((f, _, _, n)) = raw::parse(&p, sport) {
            if f & raw::RST != 0 {
                out.push("rst");
            } else if f & raw::FIN != 0 {
                out.push("fin");
            } else if n > 0 {
                out.push("data");
            }
        }
    }
    out
}

// W7 as amended (controller ruling): a reject on a tunnel connection is
// the stream's close: an RST when the client's bytes (the ClientHello)
// are unread, as gVisor's close (endpoint.go:2550-2551), and a FIN when
// nothing is left unread.
#[tokio::test]
async fn tunnel_reject_rst_with_unread_fin_after_read() {
    let tr = rec_traefik(false).await;
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let e = Edge::new(
        tr.addr,
        local(),
        fixed_doc(d),
        fixed_clock(now0()),
        Limits::default(),
    );
    // Unread data: the reject resets.
    let (_net, _to, mut from, stream, _ln) = raw_accepted(42000, b"\x16\x03\x01hello").await;
    e.handle(stream, BUILTIN_ID, ip("10.213.0.6")).await;
    assert_eq!(close_flags(&mut from, 42000).await, vec!["rst"]);
    assert_eq!(rejected_count(&e, "builtin", "not_in_map"), 1.0);
    // Nothing unread: a FIN.
    let (_net, _to, mut from, stream, _ln) = raw_accepted(42001, b"").await;
    e.handle(stream, BUILTIN_ID, ip("10.213.0.6")).await;
    assert_eq!(close_flags(&mut from, 42001).await, vec!["fin"]);
    assert_eq!(rejected_count(&e, "builtin", "not_in_map"), 2.0);
}

// --- caps under concurrent accepts ---

// 512 connections from one client at once with the per-client cap 32:
// exactly 32 admitted (and open), the other 480 get no reply — rejected
// busy, nothing else (Task M fix round 1: a connection the kernel loses
// before the edge sees it is counted with them, as no reply, not as a
// missing busy; the edge's own sessions are what's asserted).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn caps_under_concurrent_accept() {
    let f = Arc::new(Fixture::new(&doc_json("127.0.0.1", false), |l| l.max_per_client = 32).await);
    let admitted = Arc::new(AtomicUsize::new(0));
    let no_reply = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    let (hold_tx, _hold_rx) = tokio::sync::broadcast::channel::<()>(1);
    // At most 128 handshakes in flight: 512 SYNs at once overflow a Linux
    // SYN backlog of 512 (syncookies then lose a connection now and then,
    // before the edge ever sees it). The edge still has hundreds of
    // connections racing for the caps at once.
    let handshakes = Arc::new(tokio::sync::Semaphore::new(128));
    for i in 0..512u16 {
        let f = f.clone();
        let admitted = admitted.clone();
        let no_reply = no_reply.clone();
        let mut hold = hold_tx.subscribe();
        let handshakes = handshakes.clone();
        tasks.push(tokio::spawn(async move {
            let permit = handshakes.acquire_owned().await.unwrap();
            let c = f.raw(&format!("100.64.0.7:{}", 20000 + i)).await;
            drop(permit);
            // A connect reset is a reject (busy is counted before it).
            let Some(mut c) = c else {
                no_reply.fetch_add(1, Ordering::SeqCst);
                return;
            };
            if read_line(&mut c, Duration::from_secs(10))
                .await
                .is_ok_and(|l| l == b"ping\n")
            {
                admitted.fetch_add(1, Ordering::SeqCst);
                let _ = hold.recv().await; // keep it open
            } else {
                no_reply.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end
        && (admitted.load(Ordering::SeqCst) + no_reply.load(Ordering::SeqCst)) < 512
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let counts: Vec<(&str, f64)> = Reason::ALL
        .iter()
        .map(|r| (r.as_str(), f.rejected(r.as_str())))
        .filter(|(_, n)| *n > 0.0)
        .collect();
    assert_eq!(f.edge.sessions(), 32, "{counts:?}");
    assert_eq!(accepted_count(&f.edge, "hs"), 32.0);
    assert_eq!(admitted.load(Ordering::SeqCst), 32, "{counts:?}");
    assert_eq!(no_reply.load(Ordering::SeqCst), 480, "{counts:?}");
    // Every one the edge saw past the cap was busy (a connection the
    // kernel lost under the SYN burst never reached it).
    let busy = f.rejected("busy");
    // Below 480: the kernel drops some of the 512-SYN burst before accept.
    assert!((400.0..=480.0).contains(&busy), "{counts:?}");
    for r in Reason::ALL.iter().filter(|r| **r != Reason::Busy) {
        assert_eq!(f.rejected(r.as_str()), 0.0, "{}", r.as_str());
    }
    drop(hold_tx);
    for t in tasks {
        t.await.unwrap();
    }
    wait_sessions(&f.edge, 0).await;
    assert_eq!(f.edge.cap_entries(), 0);
}

// --- the splice ---

// Bulk data both ways through 32 KiB buffers with half-close each way:
// the client's 1 MiB reaches Traefik whole after Traefik already
// half-closed its side with 200 KiB, and both ends see EOF only after
// all of it.
#[tokio::test(flavor = "multi_thread")]
async fn splice_32k_half_close() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let traefik = match ln.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => panic!(),
    };
    let down: Vec<u8> = (0..200 * 1024u32).map(|i| (i % 251) as u8).collect();
    let up: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 241) as u8).collect();
    let down2 = down.clone();
    let t = tokio::spawn(async move {
        let (c, _) = ln.accept().await.unwrap();
        let mut br = tokio::io::BufReader::with_capacity(4096, c);
        gocompat::proxyproto_read::read(&mut br).await.unwrap();
        br.get_mut().write_all(&down2).await.unwrap();
        br.get_mut().shutdown().await.unwrap(); // Traefik half-closes first
        let mut got = Vec::new();
        br.read_to_end(&mut got).await.unwrap();
        got
    });
    let d = Some(must_doc(&doc_json("127.0.0.1", false)));
    let (e, addr, _s) = gateway_edge(traefik, fixed_doc(d), Limits::default(), 9001, "hs").await;
    let c = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = c.into_split();
    w.write_all(&v2_header("100.64.0.7:40000")).await.unwrap();
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        got
    });
    let got_down = tokio::time::timeout(Duration::from_secs(20), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        got_down, down,
        "Traefik's bytes, then EOF (its half-close passed on)"
    );
    // Our side is still open for writing after Traefik's half-close.
    w.write_all(&up).await.unwrap();
    w.shutdown().await.unwrap();
    let got_up = tokio::time::timeout(Duration::from_secs(20), t)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_up.len(), up.len());
    assert!(got_up == up, "the client's 1 MiB, whole and in order");
    wait_idle(&e).await;
    // Go reads 32 KiB at a time; Rust 4 KiB (fix round 3, PORTING.md
    // "Edge memory"): the bytes are the same, many reads past one buffer.
    assert_eq!(wg::edge::SPLICE_BUFFER, 4 * 1024);
}

/// A free loopback edge port (9001–9047, the document's range), not one of
/// `not`.
async fn free_port(not: &[u16]) -> u16 {
    for p in 9001..=9047u16 {
        if not.contains(&p) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", p)).await.is_ok() {
            return p;
        }
    }
    panic!("no free edge port on loopback");
}

fn doc_on_port(port: u16) -> Arc<wg::vpndoc::Doc> {
    must_doc(
        &doc_json("127.0.0.1", false)
            .replace(r#""edge_port":9001"#, &format!(r#""edge_port":{port}"#)),
    )
}

/// Admits one client through the listener on `port` (Traefik answers pong).
async fn admitted_on(port: u16) {
    let mut c = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("listener up");
    c.write_all(&v2_header("100.64.0.7:5555")).await.unwrap();
    c.write_all(b"ping\n").await.unwrap();
    let l = read_line(&mut c, Duration::from_secs(3))
        .await
        .expect("pong");
    assert_eq!(l, b"pong\n");
}

/// main.go `edgeListeners`: a listener per wired provider, kept without a
/// document, re-bound on a moved port, closed when the provider goes; a
/// failed bind is `err()`'s text (Go's exact words) and retried.
#[tokio::test(flavor = "multi_thread")]
async fn edge_listeners_follow_the_document() {
    let tr = fake_traefik().await;
    let p1 = free_port(&[]).await;
    let doc = TestDoc::new(Some(doc_on_port(p1)));
    let e = Arc::new(Edge::new(
        tr.addr,
        local(),
        doc.source(),
        fixed_clock(now0()),
        Limits::default(),
    ));
    let ls = wg::edge_listeners::EdgeListeners::new(e.clone(), Ipv4Addr::LOCALHOST);

    let d1 = doc_on_port(p1);
    ls.sync(Some(&d1));
    assert_eq!(ls.open(), vec![(String::from("hs"), i64::from(p1))]);
    assert_eq!(ls.err(), "");
    admitted_on(p1).await;

    // No document: everything stays.
    ls.sync(None);
    assert_eq!(ls.open(), vec![(String::from("hs"), i64::from(p1))]);
    admitted_on(p1).await;

    // A moved port: the old listener closes, the new one serves.
    let p2 = free_port(&[p1]).await;
    let d2 = doc_on_port(p2);
    doc.store(Some(d2.clone()));
    ls.sync(Some(&d2));
    assert_eq!(ls.open(), vec![(String::from("hs"), i64::from(p2))]);
    admitted_on(p2).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(("127.0.0.1", p1)).await.is_ok() {
        assert!(Instant::now() < deadline, "the old port still accepts");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // A port in use: the error, nothing open; freed, the next sync binds.
    let p3 = free_port(&[p1, p2]).await;
    let busy = TcpListener::bind(("127.0.0.1", p3)).await.unwrap();
    let d3 = doc_on_port(p3);
    doc.store(Some(d3.clone()));
    ls.sync(Some(&d3));
    assert_eq!(
        ls.err(),
        format!("edge: listening on port {p3} for hs failed")
    );
    assert!(ls.open().is_empty());
    drop(busy);
    ls.sync(Some(&d3));
    assert_eq!(ls.err(), "");
    assert_eq!(ls.open(), vec![(String::from("hs"), i64::from(p3))]);
    admitted_on(p3).await;

    // The provider gone: its listener closes.
    let gone = must_doc(
        r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}],
 "devices":[{"ip":"10.213.0.5","provider":"builtin","user":"bob","device_id":"d1","name":"p","expires":null}]}"#,
    );
    ls.sync(Some(&gone));
    assert!(ls.open().is_empty());
    assert_eq!(ls.err(), "");
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(("127.0.0.1", p3)).await.is_ok() {
        assert!(
            Instant::now() < deadline,
            "a gone provider's port still accepts"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Dropped (Go's context ending): every listener closes.
    let p4 = free_port(&[p1, p2, p3]).await;
    let d4 = doc_on_port(p4);
    doc.store(Some(d4.clone()));
    ls.sync(Some(&d4));
    admitted_on(p4).await;
    drop(ls);
    let p3 = p4;
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(("127.0.0.1", p3)).await.is_ok() {
        assert!(
            Instant::now() < deadline,
            "a dropped EdgeListeners still accepts"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// D24 (review fix round 1): a provider's accept loop that panics is
/// counted once (`edge_provider_listen`), leaves `open` with the bind
/// error's text (so `build`'s retry runs), and the next sync binds the
/// port again; `close` returns once every accept loop has ended.
#[tokio::test(flavor = "multi_thread")]
async fn edge_listener_panic_rebinds() {
    let tr = fake_traefik().await;
    // From the top of the range: edge_listeners_follow_the_document picks
    // from the bottom and could take the port while it is free here.
    let mut p = 0;
    for q in (9001..=9047u16).rev() {
        if TcpListener::bind(("127.0.0.1", q)).await.is_ok() {
            p = q;
            break;
        }
    }
    assert_ne!(p, 0, "no free edge port");
    let d = doc_on_port(p);
    let doc = TestDoc::new(Some(d.clone()));
    let e = Edge::new(
        tr.addr,
        local(),
        doc.source(),
        fixed_clock(now0()),
        Limits::default(),
    );
    let m = Arc::new(wg::metrics::Metrics::new());
    e.count_panics_in(m.clone());
    let e = Arc::new(e);
    let ls = wg::edge_listeners::EdgeListeners::new(e.clone(), Ipv4Addr::LOCALHOST);
    ls.sync(Some(&d));
    admitted_on(p).await;

    e.panic_accept_next();
    let _ = TcpStream::connect(("127.0.0.1", p)).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while ls.err().is_empty() {
        assert!(Instant::now() < deadline, "the panicked loop left no error");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        ls.err(),
        format!("edge: listening on port {p} for hs failed")
    );
    assert!(ls.open().is_empty());
    let reply =
        wg::goport::prom::handler(&*m.gatherer(None), &wg::gocompat::http::Header::new(), b"");
    let scrape = String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap();
    assert!(
        scrape.contains("wg_panics_total{task=\"edge_provider_listen\"} 1\n"),
        "{scrape}"
    );

    // build's retry: the next sync binds the port again.
    ls.sync(Some(&d));
    assert_eq!(ls.err(), "");
    assert_eq!(ls.open(), vec![(String::from("hs"), i64::from(p))]);
    admitted_on(p).await;

    // close: every accept loop has ended (its listener dropped) when it
    // returns, so nothing accepts on the port any more.
    ls.close().await;
    assert!(ls.open().is_empty());
    assert!(TcpStream::connect(("127.0.0.1", p)).await.is_err());
}
