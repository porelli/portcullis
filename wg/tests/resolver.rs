//! internal/resolver (Task 13): the Go tests ported (`TestRewriteTable`,
//! `TestRewriteCNAMEChain`, `TestRewriteNilUpstream`, `TestForwarder`,
//! `TestCIUpstream`), the in-package oracle's vectors
//! (`wg/internal/resolver/resolver_oracle_test.go` → resolver_rewrite.json,
//! resolver_server.json), the truncation boundary (plan Review Focus 6),
//! the 10 s budget, the TCP server's limits and the servers on the tunnel's
//! netstack. Every upstream is a local fake on loopback.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;
use wg::goport::dns::{fqdn, Msg};
use wg::resolver::{dns_server, Forwarder, Rewriter, ServerAddrs};

// ------------------------------------------------------------ helpers

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

fn b64d(s: &str) -> Vec<u8> {
    wg::gocompat::base64::std_decode(s.as_bytes()).unwrap()
}

fn b64e(b: &[u8]) -> String {
    wg::gocompat::base64::std_encode(b)
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn rewriter_of(c: &Value) -> Rewriter {
    Rewriter {
        domains: c["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect(),
        server: c["server"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().parse().unwrap())
            .collect(),
        self_addr: c["self"].as_str().unwrap().parse().unwrap(),
    }
}

fn configs() -> Vec<Rewriter> {
    vectors("resolver_rewrite")["configs"]
        .as_array()
        .unwrap()
        .iter()
        .map(rewriter_of)
        .collect()
}

/// Go's view of a packed answer: "<key>" (base64), "<key>_sha256" or
/// "<key>_err".
fn packed_view(key: &str, r: &Result<Vec<u8>, String>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    match r {
        Err(e) => {
            m.insert(format!("{key}_err"), e.clone());
        }
        Ok(b) if b.len() > 1300 => {
            m.insert(format!("{key}_sha256"), sha_hex(b));
        }
        Ok(b) => {
            m.insert(key.to_string(), b64e(b));
        }
    }
    m
}

fn want_view(c: &Value, key: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for k in [
        key.to_string(),
        format!("{key}_sha256"),
        format!("{key}_err"),
    ] {
        if let Some(v) = c.get(&k).and_then(Value::as_str) {
            m.insert(k, v.to_string());
        }
    }
    m
}

/// ServeDNS's UDP size: max(512, the query's EDNS size).
fn udp_size(q: &Msg) -> usize {
    let mut size = 512u16;
    if let Some(o) = q.is_edns0() {
        if o.udp_size() > size {
            size = o.udp_size();
        }
    }
    usize::from(size)
}

/// One resolver_rewrite case: (TCP answer, UDP answer) as Go writes them.
fn rewrite_case(
    cfgs: &[Rewriter],
    c: &Value,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let rw = &cfgs[c["cfg"].as_u64().unwrap() as usize];
    let q = Msg::unpack(&b64d(c["q"].as_str().unwrap())).unwrap();
    let up = c
        .get("up")
        .and_then(Value::as_str)
        .map(|u| Msg::unpack(&b64d(u)).unwrap());
    let tcp = rw.rewrite(&q, up.as_ref()).pack();
    let mut m = rw.rewrite(&q, up.as_ref());
    m.truncate(udp_size(&q));
    let udp = m.pack();
    (packed_view("out", &tcp), packed_view("udp", &udp))
}

fn check_rewrite_cases(filter: impl Fn(&str) -> bool) -> usize {
    let v = vectors("resolver_rewrite");
    let cfgs = configs();
    let mut n = 0;
    let mut bad = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        if !filter(name) {
            continue;
        }
        n += 1;
        let (tcp, udp) = rewrite_case(&cfgs, c);
        let want_tcp = want_view(c, "out");
        let mut want_udp = want_view(c, "udp");
        if want_udp.is_empty() {
            // Absent = the same as "out".
            want_udp = want_tcp
                .iter()
                .map(|(k, v)| (k.replacen("out", "udp", 1), v.clone()))
                .collect();
        }
        if tcp != want_tcp {
            bad.push(format!("{name}: out {tcp:?} want {want_tcp:?}"));
        }
        if udp != want_udp {
            bad.push(format!("{name}: udp {udp:?} want {want_udp:?}"));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {n} cases differ:\n{}",
        bad.len(),
        bad.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );
    n
}

// ------------------------------------------------------------ wire builder

struct Wire(Vec<u8>);

impl Wire {
    fn u16(&mut self, v: u16) -> &mut Wire {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Wire {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn name(&mut self, n: &str) -> &mut Wire {
        for l in n.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
            self.0.push(l.len() as u8);
            self.0.extend_from_slice(l.as_bytes());
        }
        self.0.push(0);
        self
    }
    fn raw(&mut self, b: &[u8]) -> &mut Wire {
        self.0.extend_from_slice(b);
        self
    }
}

fn name_bytes(n: &str) -> Vec<u8> {
    let mut w = Wire(Vec::new());
    w.name(n);
    w.0
}

/// One record as wire bytes from its text fields (the types the Go tests
/// use: A, AAAA, CNAME, RRSIG).
fn rr_wire(s: &str) -> Vec<u8> {
    let f: Vec<&str> = s.split_whitespace().collect();
    let (owner, ttl, typ) = (f[0], f[1].parse::<u32>().unwrap(), f[3]);
    let (code, rdata) = match typ {
        "A" => (1u16, f[4].parse::<Ipv4Addr>().unwrap().octets().to_vec()),
        "AAAA" => (
            28,
            f[4].parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec(),
        ),
        "CNAME" => (5, name_bytes(f[4])),
        "RRSIG" => {
            let covered = match f[4] {
                "A" => 1u16,
                "AAAA" => 28,
                "CNAME" => 5,
                _ => 6,
            };
            let mut w = Wire(Vec::new());
            w.u16(covered);
            w.raw(&[f[5].parse().unwrap(), f[6].parse().unwrap()]);
            w.u32(f[7].parse().unwrap());
            w.u32(1_796_083_200).u32(1_793_491_200);
            w.u16(f[10].parse().unwrap());
            w.name(f[11]);
            w.raw(&[0x00, 0x00]);
            (46, w.0)
        }
        _ => panic!("rr_wire: {typ}"),
    };
    let mut w = Wire(Vec::new());
    w.name(owner)
        .u16(code)
        .u16(1)
        .u32(ttl)
        .u16(rdata.len() as u16);
    w.raw(&rdata);
    w.0
}

/// Go's `query`: SetQuestion + SetEdns0(1232, true).
fn query(name: &str, qt: u16) -> Msg {
    let mut w = Wire(Vec::new());
    w.u16(0x4242).u16(0x0100).u16(1).u16(0).u16(0).u16(1);
    w.name(&fqdn(name)).u16(qt).u16(1);
    // OPT: root, type 41, class 1232, ttl DO.
    w.raw(&[0]).u16(41).u16(1232).u32(0x0000_8000).u16(0);
    Msg::unpack(&w.0).unwrap()
}

/// Go's `reply`: SetReply, AD, the answers, an RRSIG in Ns.
fn reply(q: &Msg, ans: &[&str]) -> Msg {
    let mut w = Wire(Vec::new());
    w.u16(q.hdr.id)
        .u16(0x8120 | 0x0100)
        .u16(1)
        .u16(ans.len() as u16)
        .u16(1)
        .u16(0);
    w.name(&q.question[0].name).u16(q.question[0].qtype).u16(1);
    for a in ans {
        w.raw(&rr_wire(a));
    }
    w.raw(&rr_wire(
        "example.org. 300 IN RRSIG SOA 13 2 300 20261201000000 20261101000000 12345 example.org. AAAA",
    ));
    Msg::unpack(&w.0).unwrap()
}

fn answers(m: &Msg) -> Vec<String> {
    m.answer
        .iter()
        .map(|a| a.string().split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

fn no_rrsig(m: &Msg) {
    for r in m.answer.iter().chain(&m.ns).chain(&m.extra) {
        assert_ne!(r.rrtype(), 46, "RRSIG left: {}", r.string());
    }
}

fn rw() -> Rewriter {
    Rewriter {
        domains: vec!["example.org".into(), "team-b.test".into()],
        server: vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ],
        self_addr: "10.213.0.1".parse().unwrap(),
    }
}

// ------------------------------------------------------------ Go tests

/// One TestRewriteTable row: name, qname, qtype, upstream answers, want.
type RewriteRow<'a> = (&'a str, &'a str, u16, &'a [&'a str], &'a [&'a str]);

// TestRewriteTable.
#[test]
fn test_rewrite_table() {
    let r = rw();
    let cases: &[RewriteRow] = &[
        (
            "apex",
            "example.org",
            1,
            &[
                "example.org. 300 IN A 203.0.113.10",
                "example.org. 300 IN RRSIG A 13 2 300 20261201000000 20261101000000 1 example.org. AAAA",
            ],
            &["example.org. 300 IN A 10.213.0.1"],
        ),
        (
            "app host",
            "app.example.org",
            1,
            &["app.example.org. 300 IN A 203.0.113.10"],
            &["app.example.org. 300 IN A 10.213.0.1"],
        ),
        (
            "case folded",
            "APP.Example.ORG",
            1,
            &["APP.Example.ORG. 300 IN A 203.0.113.10"],
            &["APP.Example.ORG. 300 IN A 10.213.0.1"],
        ),
        (
            "enrolled domain",
            "x.team-b.test",
            1,
            &["x.team-b.test. 60 IN A 203.0.113.10"],
            &["x.team-b.test. 60 IN A 10.213.0.1"],
        ),
        (
            "aaaa nodata",
            "app.example.org",
            28,
            &["app.example.org. 300 IN AAAA 2001:db8::10"],
            &[],
        ),
        (
            "foreign a untouched",
            "nas.example.org",
            1,
            &["nas.example.org. 300 IN A 198.51.100.4"],
            &["nas.example.org. 300 IN A 198.51.100.4"],
        ),
        (
            "foreign aaaa untouched",
            "nas.example.org",
            28,
            &["nas.example.org. 300 IN AAAA 2001:db8::99"],
            &["nas.example.org. 300 IN AAAA 2001:db8::99"],
        ),
        (
            "not portcullis",
            "www.example.com",
            1,
            &["www.example.com. 300 IN A 203.0.113.10"],
            &["www.example.com. 300 IN A 203.0.113.10"],
        ),
        (
            "suffix lookalike",
            "badexample.org",
            1,
            &["badexample.org. 300 IN A 203.0.113.10"],
            &["badexample.org. 300 IN A 203.0.113.10"],
        ),
    ];
    for (name, qname, qt, ans, want) in cases {
        let q = query(qname, *qt);
        let up = reply(&q, ans);
        let got = r.rewrite(&q, Some(&up));
        assert_eq!(answers(&got), *want, "{name}");
        assert_eq!(got.hdr.rcode, 0, "{name}");
        assert_eq!(got.hdr.id, q.hdr.id, "{name}");
        if *name != "not portcullis" && *name != "suffix lookalike" {
            assert!(
                !got.hdr.authenticated_data,
                "{name}: AD set on a Portcullis name"
            );
            no_rrsig(&got);
        } else {
            assert!(
                got.hdr.authenticated_data,
                "{name}: a foreign answer was modified"
            );
        }
    }
}

// TestRewriteCNAMEChain.
#[test]
fn test_rewrite_cname_chain() {
    let r = rw();
    let q = query("app.example.org", 1);
    let up = reply(
        &q,
        &[
            "app.example.org. 300 IN CNAME example.org.",
            "app.example.org. 300 IN RRSIG CNAME 13 3 300 20261201000000 20261101000000 1 example.org. AAAA",
            "example.org. 300 IN A 203.0.113.10",
            "example.org. 300 IN RRSIG A 13 2 300 20261201000000 20261101000000 1 example.org. AAAA",
        ],
    );
    let got = r.rewrite(&q, Some(&up));
    assert_eq!(
        answers(&got),
        [
            "app.example.org. 300 IN CNAME example.org.",
            "example.org. 300 IN A 10.213.0.1"
        ]
    );
    no_rrsig(&got);
    assert!(!got.hdr.authenticated_data);

    let q = query("docs.example.org", 1);
    let up = reply(
        &q,
        &[
            "docs.example.org. 300 IN CNAME pages.hoster.example.",
            "pages.hoster.example. 60 IN A 192.0.2.80",
        ],
    );
    assert_eq!(
        answers(&r.rewrite(&q, Some(&up))),
        [
            "docs.example.org. 300 IN CNAME pages.hoster.example.",
            "pages.hoster.example. 60 IN A 192.0.2.80"
        ]
    );

    let q = query("alias.example.org", 28);
    let up = reply(
        &q,
        &[
            "alias.example.org. 300 IN CNAME example.org.",
            "example.org. 300 IN AAAA 2001:db8::10",
        ],
    );
    assert_eq!(
        answers(&r.rewrite(&q, Some(&up))),
        ["alias.example.org. 300 IN CNAME example.org."]
    );
}

// TestRewriteNilUpstream.
#[test]
fn test_rewrite_nil_upstream() {
    let q = query("app.example.org", 1);
    let got = rw().rewrite(&q, None);
    assert_eq!(got.hdr.rcode, 2);
    assert_eq!(got.hdr.id, q.hdr.id);
}

/// A loopback fake upstream answering every query with `answer(q)`.
async fn fake_upstream(
    answer: fn(&Msg) -> Option<Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap().to_string();
    let h = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let Ok(q) = Msg::unpack(&buf[..n]) else {
                continue;
            };
            if let Some(b) = answer(&q) {
                let _ = s.send_to(&b, from).await;
            }
        }
    });
    (addr, h)
}

/// SetReply(q) plus one record (wire text as `rr_wire`) for its name.
fn reply_with(q: &Msg, rr: Option<String>) -> Vec<u8> {
    let mut w = Wire(Vec::new());
    let n = if rr.is_some() { 1 } else { 0 };
    w.u16(q.hdr.id).u16(0x8100).u16(1).u16(n).u16(0).u16(0);
    w.name(&q.question[0].name)
        .u16(q.question[0].qtype)
        .u16(q.question[0].qclass);
    if let Some(r) = rr {
        w.raw(&rr_wire(&r));
    }
    w.0
}

fn rw_fn(r: Rewriter) -> Arc<dyn Fn() -> Rewriter + Send + Sync> {
    Arc::new(move || r.clone())
}

// TestForwarder.
#[tokio::test(flavor = "multi_thread")]
async fn test_forwarder() {
    let (addr, h) = fake_upstream(|q| {
        Some(reply_with(
            q,
            Some(format!("{} 60 IN A 203.0.113.10", q.question[0].name)),
        ))
    })
    .await;
    let f = Forwarder {
        upstreams: vec![addr],
        rewriter: rw_fn(rw()),
        timeout: Duration::from_secs(2),
    };
    let (got, err) = f.exchange(&query("app.example.org", 1)).await;
    assert_eq!(err, None);
    let a = answers(&got);
    assert!(
        a.len() == 1 && a[0].ends_with("10.213.0.1"),
        "answers {a:?}"
    );
    let f2 = Forwarder {
        upstreams: vec!["127.0.0.1:1".into()],
        rewriter: rw_fn(rw()),
        timeout: Duration::from_millis(300),
    };
    let (got, _) = f2.exchange(&query("app.example.org", 1)).await;
    assert_eq!(got.hdr.rcode, 2, "dead upstream");
    h.abort();
}

// TestCIUpstream.
#[tokio::test(flavor = "multi_thread")]
async fn test_ci_upstream() {
    let (addr, h) = fake_upstream(|q| {
        let n = &q.question[0].name;
        let rr = if n.to_lowercase().ends_with("portcullis.local.") {
            match q.question[0].qtype {
                1 => Some(format!("{n} 60 IN A 203.0.113.10")),
                28 => Some(format!("{n} 60 IN AAAA 2001:db8::10")),
                _ => None,
            }
        } else {
            None
        };
        Some(reply_with(q, rr))
    })
    .await;
    let ups = vec![addr];
    let srv = Arc::new(ServerAddrs::new("portcullis.local", ups.clone()));
    srv.refresh().await.unwrap();
    assert_eq!(srv.get().len(), 2, "server addresses {:?}", srv.get());
    let s2 = srv.clone();
    let rewriter: Arc<dyn Fn() -> Rewriter + Send + Sync> = Arc::new(move || Rewriter {
        domains: vec!["portcullis.local".into()],
        server: s2.get(),
        self_addr: "10.213.0.1".parse().unwrap(),
    });
    let f = Forwarder {
        upstreams: ups.clone(),
        rewriter: rewriter.clone(),
        timeout: Duration::from_secs(2),
    };
    let (a, err) = f.exchange(&query("echo-vpn.portcullis.local", 1)).await;
    let an = answers(&a);
    assert!(
        err.is_none()
            && a.hdr.rcode == 0
            && an.len() == 1
            && an[0].ends_with("IN A 10.213.0.1")
            && !a.hdr.authenticated_data,
        "A: {an:?} {err:?}"
    );
    let (aaaa, err) = f.exchange(&query("echo-vpn.portcullis.local", 28)).await;
    assert!(
        err.is_none() && aaaa.hdr.rcode == 0 && aaaa.answer.is_empty(),
        "AAAA: {:?}",
        answers(&aaaa)
    );
    h.abort();
    let _ = h.await;
    let dead = Forwarder {
        upstreams: ups,
        rewriter,
        timeout: Duration::from_millis(300),
    };
    let (got, _) = dead.exchange(&query("echo-vpn.portcullis.local", 1)).await;
    assert_eq!(got.hdr.rcode, 2, "the stub down");
}

// ------------------------------------------------------------ rewrite vectors

#[test]
fn resolver_rewrite_vectors() {
    let v = vectors("resolver_rewrite");
    let cfgs = configs();
    let mut bad = Vec::new();
    let in_scope = v["in_scope"].as_array().unwrap();
    assert!(in_scope.len() >= 100);
    for e in in_scope {
        let (name, ci, want) = (
            e[0].as_str().unwrap(),
            e[1].as_u64().unwrap() as usize,
            e[2].as_bool().unwrap(),
        );
        if cfgs[ci].in_scope(name) != want {
            bad.push(format!("in_scope({name:?}, cfg {ci}) want {want}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    let n = check_rewrite_cases(|_| true);
    assert!(n > 450, "{n} cases");
}

// Review Focus 6: answers 1 byte under, at and over 512 / 1232 / 4096,
// without EDNS and with sizes 512, 1232, 4096, compressed or not, in and
// out of scope (a rewrite that drops RRSIGs / AAAA / duplicates changes
// the packed length) — Go's bytes, TC included; and the same boundary
// through the server, UDP and the TCP fallback.
#[tokio::test(flavor = "multi_thread")]
async fn truncate_at_boundary_vectors() {
    let n = check_rewrite_cases(|n| n.starts_with("boundary/"));
    assert!(n >= 100, "{n} boundary cases");
    let v = vectors("resolver_rewrite");
    let cfgs = configs();
    let mut tc = 0;
    for c in v["cases"].as_array().unwrap() {
        if c["name"].as_str().unwrap().starts_with("boundary/") {
            let (_, udp) = rewrite_case(&cfgs, c);
            if let Some(b) = udp.get("udp") {
                if b64d(b)[2] & 0x02 != 0 {
                    tc += 1;
                }
            }
        }
    }
    assert!(tc > 0, "no boundary case set TC");
    let n = run_server_cases(|c| c["name"].as_str().unwrap().starts_with("boundary/")).await;
    assert_eq!(n, 18);
}

// ------------------------------------------------------------ server vectors

#[derive(Clone, Default)]
struct Recorded {
    got: Vec<Value>,
    times: Vec<u64>,
}

/// Go's math.Round(seconds), written as a JSON integer.
fn round_secs(d: Duration) -> u64 {
    d.as_secs_f64().round() as u64
}

fn question_end(q: &[u8]) -> usize {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return 12;
    }
    let mut off = 12;
    while off < q.len() {
        let b = q[off] as usize;
        off += 1;
        if b == 0 {
            break;
        }
        if b & 0xC0 == 0xC0 {
            off += 1;
            break;
        }
        off += b;
    }
    off += 4;
    off.min(q.len())
}

fn render(part: &Value, q: &[u8]) -> (bool, Vec<u8>) {
    let (kind, b) = part.as_object().unwrap().iter().next().unwrap();
    let b = b64d(b.as_str().unwrap());
    match kind.as_str() {
        "reply" => {
            let mut out = b[..12].to_vec();
            if q.len() >= 2 {
                out[..2].copy_from_slice(&q[..2]);
            }
            out.extend_from_slice(&q[12..question_end(q)]);
            out.extend_from_slice(&b[12..]);
            (false, out)
        }
        "stream" => (true, b),
        _ => (false, b),
    }
}

fn action<'a>(s: &'a Value, proto: &str, n: usize) -> Option<&'a Value> {
    s.get(proto)
        .and_then(|l| l.as_array())
        .and_then(|l| l.get(n))
        .or_else(|| s.get(format!("{proto}_default")))
}

struct Fake {
    addr: String,
    rec: Arc<Mutex<Recorded>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn bind_both() -> (UdpSocket, TcpListener) {
    for _ in 0..50 {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if let Ok(t) = TcpListener::bind(u.local_addr().unwrap()).await {
            return (u, t);
        }
    }
    panic!("no port for a fake upstream");
}

async fn start_fake(s: &Value, start: Instant) -> Fake {
    let (u, t) = bind_both().await;
    let addr = u.local_addr().unwrap().to_string();
    let rec = Arc::new(Mutex::new(Recorded::default()));
    let mut tasks = Vec::new();
    if s.get("dead").is_some() {
        return Fake { addr, rec, tasks };
    }
    let script = s.clone();
    let r = rec.clone();
    tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut n_udp = 0;
        while let Ok((n, from)) = u.recv_from(&mut buf).await {
            let q = buf[..n].to_vec();
            {
                let mut g = r.lock().unwrap();
                g.got.push(json!(["udp", b64e(&q)]));
                g.times.push(round_secs(start.elapsed()));
            }
            if let Some(act) = action(&script, "udp", n_udp) {
                for p in act.as_array().unwrap() {
                    let _ = u.send_to(&render(p, &q).1, from).await;
                }
            }
            n_udp += 1;
        }
    }));
    if s.get("tcp_dead").is_none() {
        let script = s.clone();
        let r = rec.clone();
        tasks.push(tokio::spawn(async move {
            let mut n_tcp = 0;
            while let Ok((mut c, _)) = t.accept().await {
                let act = action(&script, "tcp", n_tcp).cloned();
                n_tcp += 1;
                let r = r.clone();
                tokio::spawn(async move {
                    let job = async {
                        let mut l = [0u8; 2];
                        c.read_exact(&mut l).await.ok()?;
                        let mut q = vec![0u8; usize::from(u16::from_be_bytes(l))];
                        c.read_exact(&mut q).await.ok()?;
                        {
                            let mut g = r.lock().unwrap();
                            g.got.push(json!(["tcp", b64e(&q)]));
                            g.times.push(round_secs(start.elapsed()));
                        }
                        for p in act.as_ref().and_then(Value::as_array).into_iter().flatten() {
                            let (stream, mut b) = render(p, &q);
                            if !stream {
                                let mut f = (b.len() as u16).to_be_bytes().to_vec();
                                f.append(&mut b);
                                b = f;
                            }
                            let _ = c.write_all(&b).await;
                        }
                        let mut sink = vec![0u8; 4096];
                        while matches!(c.read(&mut sink).await, Ok(n) if n > 0) {}
                        Some(())
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(15), job).await;
                });
            }
        }));
    }
    Fake { addr, rec, tasks }
}

/// One resolver_server case through the Rust servers: the same shape as
/// Go's outcome.
async fn run_server_case(c: Value, cfgs: Arc<Vec<Rewriter>>) -> Value {
    let start = Instant::now();
    let mut fakes = Vec::new();
    for s in c["upstreams"].as_array().unwrap() {
        fakes.push(start_fake(s, start).await);
    }
    let rw = cfgs[c["cfg"].as_u64().unwrap() as usize].clone();
    let fw = Arc::new(Forwarder {
        upstreams: fakes.iter().map(|f| f.addr.clone()).collect(),
        rewriter: rw_fn(rw),
        timeout: Duration::from_millis(c["timeout_ms"].as_u64().unwrap()),
    });
    let wait = Duration::from_millis(c["wait_ms"].as_u64().unwrap());
    let send: Vec<Vec<u8>> = c["send"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| b64d(s.as_str().unwrap()))
        .collect();
    let mut out = serde_json::Map::new();
    let mut replies = Vec::new();
    let mut t_replies = Vec::new();
    let server;
    if c["net"] == "udp" {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        server = tokio::spawn(async move {
            let _ = dns_server::serve_udp(s, fw).await;
        });
        let conn = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        conn.connect(addr).await.unwrap();
        conn.send(&send[0]).await.unwrap();
        let mut deadline = start + wait;
        let mut buf = vec![0u8; 65536];
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, conn.recv(&mut buf)).await {
            replies.push(json!(b64e(&buf[..n])));
            t_replies.push(json!(round_secs(start.elapsed())));
            deadline = Instant::now() + Duration::from_millis(100);
        }
    } else {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = l.local_addr().unwrap();
        server = tokio::spawn(async move {
            let _ = dns_server::serve_tcp(l, fw).await;
        });
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let gap = c.get("gap_ms").and_then(Value::as_u64).unwrap_or(0);
        for (i, chunk) in send.iter().enumerate() {
            if i > 0 && gap > 0 {
                tokio::time::sleep(Duration::from_millis(gap)).await;
            }
            let _ = conn.write_all(chunk).await;
        }
        if c.get("close_write").is_some() {
            let _ = conn.shutdown().await;
        }
        let deadline = start + wait;
        let mut stream: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 65536];
        let end;
        let t_end;
        loop {
            match tokio::time::timeout_at(deadline, conn.read(&mut buf)).await {
                Err(_) => {
                    end = "open";
                    t_end = round_secs(start.elapsed());
                    break;
                }
                Ok(Ok(0)) => {
                    end = "eof";
                    t_end = round_secs(start.elapsed());
                    break;
                }
                Ok(Err(_)) => {
                    end = "reset";
                    t_end = round_secs(start.elapsed());
                    break;
                }
                Ok(Ok(n)) => {
                    stream.extend_from_slice(&buf[..n]);
                    while stream.len() >= 2 {
                        let l = usize::from(u16::from_be_bytes([stream[0], stream[1]]));
                        if stream.len() < 2 + l {
                            break;
                        }
                        replies.push(json!(b64e(&stream[2..2 + l])));
                        t_replies.push(json!(round_secs(start.elapsed())));
                        stream.drain(..2 + l);
                    }
                }
            }
        }
        drop(conn);
        if !stream.is_empty() {
            out.insert("rest".into(), json!(b64e(&stream)));
        }
        out.insert("end".into(), json!(end));
        if c.get("timed").is_some() {
            out.insert("t_end".into(), json!(t_end));
        }
    }
    // As Go's Shutdown: the in-flight handler ends before the fakes are
    // read (the forwarder's exchanges are bounded by the case's waits).
    tokio::time::sleep(Duration::from_millis(20)).await;
    server.abort();
    let mut got = Vec::new();
    let mut t_got = Vec::new();
    for f in fakes {
        for t in &f.tasks {
            t.abort();
        }
        let g = f.rec.lock().unwrap().clone();
        got.push(Value::Array(g.got));
        t_got.push(json!(g.times));
    }
    out.insert("replies".into(), Value::Array(replies));
    out.insert("got".into(), Value::Array(got));
    if c.get("timed").is_some() {
        out.insert("t_replies".into(), Value::Array(t_replies));
        out.insert("t_got".into(), Value::Array(t_got));
    }
    Value::Object(out)
}

const OUTCOME_KEYS: &[&str] = &[
    "replies",
    "rest",
    "end",
    "got",
    "t_replies",
    "t_end",
    "t_got",
];

/// At most 16 server cases at once in this binary (every test's cases
/// share it): each exchange has 200 ms, which hundreds of concurrent cases
/// on a loaded machine could miss. The Go oracle runs 16 at a time too.
static CASES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);

/// Runs the selected cases, 16 at a time, and compares each with Go's.
async fn run_server_cases(filter: impl Fn(&Value) -> bool) -> usize {
    let v = vectors("resolver_server");
    let cfgs = Arc::new(configs());
    let mut jobs = Vec::new();
    for c in v.as_array().unwrap() {
        if !filter(c) {
            continue;
        }
        let c = c.clone();
        let cfgs = cfgs.clone();
        jobs.push(tokio::spawn(async move {
            let _permit = CASES.acquire().await.unwrap();
            let got = run_server_case(c.clone(), cfgs).await;
            (c, got)
        }));
    }
    let n = jobs.len();
    let mut bad = Vec::new();
    for j in jobs {
        let (c, got) = j.await.unwrap();
        for k in OUTCOME_KEYS {
            if c.get(*k) != got.get(*k) {
                bad.push(format!(
                    "{}: {k} = {}\n   want {}",
                    c["name"].as_str().unwrap(),
                    got.get(*k).map(Value::to_string).unwrap_or_default(),
                    c.get(*k).map(Value::to_string).unwrap_or_default()
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences in {n} cases:\n{}",
        bad.len(),
        bad.iter().take(30).cloned().collect::<Vec<_>>().join("\n")
    );
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn resolver_server_vectors() {
    let n = run_server_cases(|c| c.get("timed").is_none()).await;
    assert!(n > 150, "{n} cases");
}

// The 10 s budget of ServeDNS and the 3 s of each exchange: five silent
// upstreams are asked at 0, 3, 6 and 9 s and the fifth never, SERVFAIL at
// 10 s; the TCP fallback's 3 s counts on its own (two TC + silent TCP
// upstreams, then a silent one: SERVFAIL at 9 s).
#[tokio::test(flavor = "multi_thread")]
async fn budget_10s_3s_per_exchange() {
    let n = run_server_cases(|c| c["name"].as_str().unwrap().starts_with("budget/")).await;
    assert_eq!(n, 2);
    let v = vectors("resolver_server");
    let five = v
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "budget/five_silent")
        .unwrap();
    assert_eq!(five["t_replies"], json!([10]));
    assert_eq!(five["t_got"], json!([[0], [3], [6], [9], []]));
}

// MaxTCPQueries: 128 queries on one connection, then the server closes it
// (no FIN from the client); 127 and a FIN: 127 answers and the close.
#[tokio::test(flavor = "multi_thread")]
async fn tcp_query_cap_128() {
    let n = run_server_cases(|c| {
        let n = c["name"].as_str().unwrap();
        n == "tcp/cap_128" || n == "tcp/127_then_fin"
    })
    .await;
    assert_eq!(n, 2);
    let v = vectors("resolver_server");
    let cap = v
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "tcp/cap_128")
        .unwrap();
    assert_eq!(cap["replies"].as_array().unwrap().len(), 128);
    assert_eq!(cap["end"], "eof");
}

// ReadTimeout 2 s before the first query, the 8 s idle timeout after one.
#[tokio::test(flavor = "multi_thread")]
async fn tcp_read_and_idle_timeouts() {
    let n = run_server_cases(|c| {
        c.get("timed").is_some() && c["name"].as_str().unwrap().starts_with("tcp/")
    })
    .await;
    assert_eq!(n, 5);
}

/// A port that yields the queued datagrams, then fails closed.
struct ChanConn {
    rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl dns_server::PacketConn for ChanConn {
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self.rx.lock().await.recv().await {
            Some(d) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok((n, "127.0.0.1:5353".parse().unwrap()))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "closed",
            )),
        }
    }

    async fn send_to(&self, data: &[u8], _: SocketAddr) -> std::io::Result<usize> {
        self.sent.lock().unwrap().push(data.to_vec());
        Ok(data.len())
    }
}

/// Answers every request after 300 ms.
struct Slow;

impl dns_server::Handler for Slow {
    async fn serve_dns(&self, req: Msg, _: bool) -> Msg {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut m = req;
        m.hdr.response = true;
        m
    }
}

// Go's serveUDP returns only after `wg.Wait()`: a datagram in flight when
// the port fails is still answered before serve_udp returns.
#[tokio::test]
async fn serve_udp_waits_for_in_flight_answers() {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let conn = ChanConn {
        rx: tokio::sync::Mutex::new(rx),
        sent: sent.clone(),
    };
    tx.send(query("app.example.org.", 1).pack().unwrap())
        .unwrap();
    drop(tx);
    let t = Instant::now();
    let e = dns_server::serve_udp(conn, Arc::new(Slow)).await;
    assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
    assert!(
        t.elapsed() >= Duration::from_millis(300),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(sent.lock().unwrap().len(), 1);
}

// An in-scope answer whose additional section ends [TSIG, RRSIG]: the
// RRSIG is dropped, the TSIG is then last and Truncate skips the message,
// so a query without EDNS gets the whole answer over UDP (Go's parity,
// PORTING "People resolver"): 3082 bytes, no TC. Out of scope the RRSIG
// stays last and the answer is truncated.
#[tokio::test(flavor = "multi_thread")]
async fn tsig_then_rrsig_skips_truncation() {
    assert_eq!(check_rewrite_cases(|n| n.starts_with("tsig_rrsig/")), 2);
    let v = vectors("resolver_rewrite");
    let cases = v["cases"].as_array().unwrap();
    let case = |n: &str| cases.iter().find(|c| c["name"] == n).unwrap();
    assert!(case("tsig_rrsig/in_scope").get("udp").is_none());
    assert!(case("tsig_rrsig/out_of_scope").get("udp").is_some());

    let n = run_server_cases(|c| c["name"] == "tsig_rrsig/udp_untruncated").await;
    assert_eq!(n, 1);
    let s = vectors("resolver_server");
    let c = s
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "tsig_rrsig/udp_untruncated")
        .unwrap();
    let q = b64d(c["send"][0].as_str().unwrap());
    let r = b64d(c["replies"][0].as_str().unwrap());
    assert!(Msg::unpack(&q).unwrap().is_edns0().is_none());
    let m = Msg::unpack(&r).unwrap();
    assert!(
        r.len() > 512 && !m.hdr.truncated && m.is_tsig(),
        "{}",
        r.len()
    );
}

// The accept check runs on the raw header before any unpacking (Go's
// serveDNS): a query whose counts are refused gets the header-only
// FORMERR even when its body would not unpack; a body that fails to
// unpack after an accepted header gets FORMERR from what was parsed.
#[test]
fn accept_before_unpack_and_formerr_from_partial() {
    use dns_server::{request, Request};
    let mut w = Wire(Vec::new());
    w.u16(0x1111).u16(0x0100).u16(1).u16(2).u16(0).u16(0);
    w.name("app.example.org.").u16(1).u16(1);
    w.raw(&[0xC0, 0xFF]);
    match request(&w.0) {
        Request::Reply(m) => {
            assert_eq!(m.hdr.rcode, 1);
            assert!(m.question.is_empty(), "the reject reply is header-only");
        }
        _ => panic!("an=2 must be refused"),
    }
    let mut w = Wire(Vec::new());
    w.u16(0x2222).u16(0x0140).u16(1).u16(1).u16(0).u16(0);
    w.name("app.example.org.").u16(1).u16(1);
    w.raw(&[0xC0, 0xFF]);
    match request(&w.0) {
        Request::Reply(m) => {
            assert_eq!(m.hdr.rcode, 1);
            assert!(!m.hdr.zero, "zero cleared");
            assert_eq!(m.question.len(), 1, "the parsed question kept");
            assert!(m.answer.is_empty() && m.ns.is_empty() && m.extra.is_empty());
        }
        _ => panic!("an unpack failure must be FORMERR"),
    }
    assert!(matches!(request(&[0u8; 11]), Request::Silent));
    let mut resp = w.0.clone();
    resp[2] |= 0x80;
    assert!(matches!(request(&resp), Request::Silent));
}

// ------------------------------------------------------------ on the tunnel

fn tstack(addr: &str) -> (Arc<wg::tunnel::Stack>, [u8; 32], SocketAddr) {
    let key = wg::tunnel::generate_key().unwrap();
    let public = wg::tunnel::public_key_of(&key).unwrap();
    let s = wg::tunnel::Stack::new(wg::tunnel::StackConfig {
        private_key: key,
        listen_port: 0,
        address: addr.parse().unwrap(),
        mtu: 1280,
    })
    .unwrap();
    s.attach_netstack(wg::netstack::NetConfig::people(64))
        .unwrap();
    let ep = SocketAddr::from((Ipv4Addr::LOCALHOST, s.listen_port()));
    (Arc::new(s), public, ep)
}

// The servers on the people netstack (TunnelUdp / TunnelListener): a UDP
// query cut at 512 bytes, the rewrite, the TCP framing.
#[tokio::test(flavor = "multi_thread")]
async fn dns_over_the_tunnel() {
    let (srv, srv_pub, srv_ep) = tstack("10.77.0.1");
    let (cli, cli_pub, cli_ep) = tstack("10.77.0.2");
    srv.sync_peers(&[wg::tunnel::PeerConfig {
        public_key: cli_pub,
        ip: "10.77.0.2".parse().unwrap(),
        endpoint: Some(cli_ep),
        keepalive: 0,
    }])
    .unwrap();
    cli.sync_peers(&[wg::tunnel::PeerConfig {
        public_key: srv_pub,
        ip: "10.77.0.1".parse().unwrap(),
        endpoint: Some(srv_ep),
        keepalive: 1,
    }])
    .unwrap();
    let (addr, h) = fake_upstream(|q| {
        Some(reply_with(
            q,
            Some(format!("{} 60 IN A 203.0.113.10", q.question[0].name)),
        ))
    })
    .await;
    let fw = Arc::new(Forwarder {
        upstreams: vec![addr],
        rewriter: rw_fn(rw()),
        timeout: Duration::from_secs(2),
    });
    let u = srv.listen_udp(53).unwrap();
    let l = srv.listen_tcp(53).unwrap();
    let f1 = fw.clone();
    let su = tokio::spawn(async move {
        let _ = dns_server::serve_udp(u, f1).await;
    });
    let st = tokio::spawn(async move {
        let _ = dns_server::serve_tcp(l, fw).await;
    });
    let q = query("app.example.org", 1);
    let qb = q.pack().unwrap();
    let cu = cli.listen_udp(40053).unwrap();
    let to = "10.77.0.1:53".parse().unwrap();
    let mut buf = vec![0u8; 4096];
    let mut got = None;
    for _ in 0..20 {
        cu.send_to(&qb, to).await.unwrap();
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(500), cu.recv_from(&mut buf)).await
        {
            got = Some(buf[..n].to_vec());
            break;
        }
    }
    let m = Msg::unpack(&got.expect("no UDP answer through the tunnel")).unwrap();
    assert_eq!(answers(&m), ["app.example.org. 60 IN A 10.213.0.1"]);
    // Over 512 bytes: the datagram is cut to 512 (Go's UDPSize buffer), so
    // the TXT's rdata ends past the message → FORMERR.
    let mut big = qb.clone();
    big[11] = 2;
    let mut w = Wire(Vec::new());
    w.raw(&[0]).u16(16).u16(1).u32(0).u16(520).raw(&[0x7f; 1]);
    w.raw(&[b'x'; 519]);
    big.extend_from_slice(&w.0);
    cu.send_to(&big, to).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), cu.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let m = Msg::unpack(&buf[..n]).unwrap();
    assert_eq!(m.hdr.rcode, 1, "a query cut at 512 bytes: FORMERR");
    let mut c = cli
        .dial_tcp("10.77.0.1:53".parse().unwrap(), Duration::from_secs(5))
        .await
        .unwrap();
    let mut frame = (qb.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&qb);
    c.write_all(&frame).await.unwrap();
    let mut l = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), c.read_exact(&mut l))
        .await
        .unwrap()
        .unwrap();
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(l))];
    c.read_exact(&mut body).await.unwrap();
    assert_eq!(
        answers(&Msg::unpack(&body).unwrap()),
        ["app.example.org. 60 IN A 10.213.0.1"]
    );
    su.abort();
    st.abort();
    h.abort();
}

// ------------------------------------------- in-flight cap (B-I2)

/// A port that yields queued (datagram, source) pairs, then fails closed.
struct SrcConn {
    rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    sent: Arc<Mutex<Vec<SocketAddr>>>,
}

impl dns_server::PacketConn for SrcConn {
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self.rx.lock().await.recv().await {
            Some((d, from)) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok((n, from))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "closed",
            )),
        }
    }

    async fn send_to(&self, _: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.sent.lock().unwrap().push(to);
        Ok(0)
    }
}

/// Holds every query until released; counts the ones it got.
struct Hold {
    got: std::sync::atomic::AtomicUsize,
    gate: tokio::sync::Semaphore,
}

impl dns_server::Handler for Hold {
    async fn serve_dns(&self, req: Msg, _: bool) -> Msg {
        self.got.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self.gate.acquire().await;
        let mut m = req;
        m.hdr.response = true;
        m
    }
}

fn src(ip: Ipv4Addr) -> SocketAddr {
    SocketAddr::from((ip, 40_000))
}

async fn until(what: &str, f: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `resolver-inflight-cap` (accepted/resolver_inflight_cap.json).
#[tokio::test(flavor = "multi_thread")]
async fn deny_side_resolver_inflight_cap_pinned() {
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/resolver_inflight_cap")).unwrap();
    assert_eq!(pin["class"], "resolver-inflight-cap");
    assert_eq!(dns_server::UDP_INFLIGHT, 256);
    assert_eq!(dns_server::UDP_INFLIGHT_PER_SOURCE, 32);
    let q = query("app.example.org.", 1).pack().unwrap();
    let mut n = 0;
    for key in ["cases", "not_refused"] {
        for c in pin[key].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let conn = SrcConn {
                rx: tokio::sync::Mutex::new(rx),
                sent: sent.clone(),
            };
            let hold = Arc::new(Hold {
                got: std::sync::atomic::AtomicUsize::new(0),
                gate: tokio::sync::Semaphore::new(0),
            });
            let places = Arc::new(dns_server::UdpInflight::default());
            let server = tokio::spawn(dns_server::serve_udp_capped(
                conn,
                hold.clone(),
                places.clone(),
            ));
            let mut held = 0usize;
            for h in c["held"].as_array().unwrap() {
                if let Some(from) = h.get("from") {
                    let ip: Ipv4Addr = from.as_str().unwrap().parse().unwrap();
                    for _ in 0..h["count"].as_u64().unwrap() {
                        tx.send((q.clone(), src(ip))).unwrap();
                        held += 1;
                    }
                } else {
                    let first: Ipv4Addr = h["spread_from"].as_str().unwrap().parse().unwrap();
                    for i in 0..h["sources"].as_u64().unwrap() as u32 {
                        tx.send((q.clone(), src(Ipv4Addr::from(u32::from(first) + i))))
                            .unwrap();
                        held += 1;
                    }
                }
            }
            let probe_answers = c["rust"]["probe"] == "answered";
            let want_held =
                c["rust"]["in_flight"].as_u64().unwrap() as usize - usize::from(probe_answers);
            assert!(want_held <= held, "{name}");
            let h2 = hold.clone();
            until(name, || {
                h2.got.load(std::sync::atomic::Ordering::SeqCst) >= want_held
            })
            .await;
            let probe: Ipv4Addr = c["probe"].as_str().unwrap().parse().unwrap();
            tx.send((q.clone(), src(probe))).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let got = hold.got.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                got as u64,
                c["rust"]["in_flight"].as_u64().unwrap(),
                "{name}: in flight"
            );
            let probe_in = got > want_held;
            assert_eq!(
                if probe_in { "answered" } else { "dropped" },
                c["rust"]["probe"].as_str().unwrap(),
                "{name}: probe"
            );
            assert_eq!(places.in_flight(), got, "{name}: places");
            if key == "not_refused" {
                assert_eq!(c["rust"]["probe"], c["go"]["probe"], "{name}");
            }
            hold.gate.add_permits(100_000);
            drop(tx);
            let _ = server.await.unwrap();
            assert_eq!(sent.lock().unwrap().len(), got, "{name}: answers");
            assert_eq!(
                (places.in_flight(), places.sources()),
                (0, 0),
                "{name}: places back"
            );
            n += 1;
        }
    }
    assert_eq!(n, 4);
}

/// Panics in its handler.
struct Boom;

impl dns_server::Handler for Boom {
    async fn serve_dns(&self, _: Msg, _: bool) -> Msg {
        panic!("handler test panic");
    }
}

/// B-I2: every place comes back: answered, upstream error, upstream
/// timeout (both answered SERVFAIL by the Forwarder), a panicking handler.
#[tokio::test(flavor = "multi_thread")]
async fn inflight_places_back_on_every_path() {
    let (ok_addr, h) = fake_upstream(|q| Some(reply_with(q, None))).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap().to_string();
    let q = query("app.example.org.", 1).pack().unwrap();
    for (what, upstream) in [
        ("answer", ok_addr),
        ("error", "127.0.0.1:1".to_string()),
        ("timeout", silent_addr),
    ] {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let conn = SrcConn {
            rx: tokio::sync::Mutex::new(rx),
            sent: sent.clone(),
        };
        let f = Arc::new(Forwarder {
            upstreams: vec![upstream],
            rewriter: rw_fn(rw()),
            timeout: Duration::from_millis(300),
        });
        // One place per source: a place not given back drops the next
        // query, and its answer never comes.
        let places = Arc::new(dns_server::UdpInflight::new(1, 1));
        let server = tokio::spawn(dns_server::serve_udp_capped(conn, f, places.clone()));
        for i in 0..5usize {
            tx.send((q.clone(), src(Ipv4Addr::new(10, 213, 0, 5))))
                .unwrap();
            let s2 = sent.clone();
            until(what, || s2.lock().unwrap().len() == i + 1).await;
            let p2 = places.clone();
            until(what, || p2.in_flight() == 0).await;
        }
        drop(tx);
        let _ = server.await.unwrap();
        assert_eq!(sent.lock().unwrap().len(), 5, "{what}: answers");
        assert_eq!((places.in_flight(), places.sources()), (0, 0), "{what}");
    }
    // A panicking handler.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let conn = SrcConn {
        rx: tokio::sync::Mutex::new(rx),
        sent: Arc::new(Mutex::new(Vec::new())),
    };
    let places = Arc::new(dns_server::UdpInflight::new(4, 2));
    let server = tokio::spawn(dns_server::serve_udp_capped(
        conn,
        Arc::new(Boom),
        places.clone(),
    ));
    for _ in 0..10 {
        tx.send((q.clone(), src(Ipv4Addr::new(10, 213, 0, 5))))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let p2 = places.clone();
    until("panic", || p2.in_flight() == 0).await;
    drop(tx);
    let _ = server.await.unwrap();
    assert_eq!((places.in_flight(), places.sources()), (0, 0), "panic");
    drop(silent);
    h.abort();
}

/// B-I2: an upstream UDP answer over 4096 bytes isn't read over UDP; the
/// same upstream is asked over TCP and its answer used.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_udp_answer_over_4096_retried_over_tcp() {
    assert_eq!(wg::resolver::client::UDP_READ_CAP, 4096);
    let (u, t) = bind_both().await;
    let addr = u.local_addr().unwrap().to_string();
    let big = |q: &Msg, n: u16| {
        let mut w = Wire(Vec::new());
        w.u16(q.hdr.id).u16(0x8180).u16(1).u16(n).u16(0).u16(0);
        w.name(&q.question[0].name).u16(1).u16(1);
        for i in 0..n {
            w.raw(&[0xc0, 0x0c]).u16(1).u16(1).u32(60).u16(4);
            w.raw(&[203, 0, (i >> 8) as u8, i as u8]);
        }
        w.0
    };
    let su = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = u.recv_from(&mut buf).await {
            let q = Msg::unpack(&buf[..n]).unwrap();
            let b = big(&q, 300);
            assert!(b.len() > 4096);
            let _ = u.send_to(&b, from).await;
        }
    });
    let tcp_used = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let used = tcp_used.clone();
    let st = tokio::spawn(async move {
        while let Ok((mut s, _)) = t.accept().await {
            used.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut l = [0u8; 2];
            s.read_exact(&mut l).await.unwrap();
            let mut m = vec![0u8; u16::from_be_bytes(l) as usize];
            s.read_exact(&mut m).await.unwrap();
            let q = Msg::unpack(&m).unwrap();
            let b = big(&q, 300);
            s.write_all(&(b.len() as u16).to_be_bytes()).await.unwrap();
            s.write_all(&b).await.unwrap();
        }
    });
    // A query with EDNS 65535 for a name outside the rewrite's domains.
    let mut w = Wire(Vec::new());
    w.u16(0x4243).u16(0x0100).u16(1).u16(0).u16(0).u16(1);
    w.name("big.other.test.").u16(1).u16(1);
    w.raw(&[0]).u16(41).u16(65535).u32(0).u16(0);
    let q = Msg::unpack(&w.0).unwrap();
    let f = Forwarder {
        upstreams: vec![addr],
        rewriter: rw_fn(rw()),
        timeout: Duration::from_secs(2),
    };
    let (got, err) = f.exchange(&q).await;
    assert_eq!(err, None);
    assert_eq!(got.answer.len(), 300);
    assert_eq!(tcp_used.load(std::sync::atomic::Ordering::SeqCst), 1);
    su.abort();
    st.abort();
}
