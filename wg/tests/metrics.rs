//! main.go's metrics (Task 14): the client_golang registry, promhttp's
//! `HandlerFor(…, ContinueOnError)` and the `GET /metrics` listener.
//! Vector `prom_expose.json` (prom_oracle_test.go): wg's exact families
//! filled with `+Inf`, NaN, -0 and escapes, agent-like families through
//! `Gatherers`, each Accept / Accept-Encoding pair → status, headers, the
//! handler's write sizes and the decompressed body (D3: gzip bytes are not
//! compared), plus Go's negotiation tables.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    // LOG_LOCK serialises the log-reading tests, each on its own runtime.
    clippy::await_holding_lock
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wg::gocompat::http::Header;
use wg::gocompat::netip::Addr;
use wg::goport::prom::{
    self, Bucket, Collector, ConstMetric, Family, Gathered, Gatherer, Gatherers, LabelPair, Metric,
    MetricType, Quantile, Value as PValue, ValueType,
};
use wg::metrics::{self, LinkMetrics, Metrics, ServeHooks};

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

/// A vector float: Go's `strconv.FormatFloat(v, 'g', -1, 64)`.
fn float(v: &Value) -> f64 {
    let s = v.as_str().unwrap();
    match s {
        "+Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        // Go's math.NaN() (what ParseFloat returns): the protobuf body
        // carries the bits.
        "NaN" => f64::from_bits(0x7FF8_0000_0000_0001),
        _ => s.parse().unwrap(),
    }
}

fn opt_float(v: &Value) -> Option<f64> {
    if v.is_null() {
        None
    } else {
        Some(float(v))
    }
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// A vector family (the oracle's `promFam`) as a `Family`.
fn family(f: &Value) -> Family {
    let typ = match f["type"].as_str().unwrap() {
        "COUNTER" => MetricType::Counter,
        "GAUGE" => MetricType::Gauge,
        "SUMMARY" => MetricType::Summary,
        "UNTYPED" => MetricType::Untyped,
        "HISTOGRAM" => MetricType::Histogram,
        t => panic!("type {t}"),
    };
    let metric = f["metric"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .map(|m| {
                    let label = m["label"]
                        .as_array()
                        .map(|ls| {
                            ls.iter()
                                .map(|l| LabelPair {
                                    name: l[0].as_str().unwrap().to_string(),
                                    value: l[1].as_str().unwrap().to_string(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let value = match m["kind"].as_str().unwrap() {
                        "counter" => PValue::Counter {
                            value: opt_float(&m["v"]),
                            created: None,
                        },
                        "gauge" => PValue::Gauge {
                            value: opt_float(&m["v"]),
                        },
                        "untyped" => PValue::Untyped {
                            value: opt_float(&m["v"]),
                        },
                        "summary" => PValue::Summary {
                            sample_count: m["count"].as_u64(),
                            sample_sum: opt_float(&m["sum"]),
                            quantile: m["quantile"]
                                .as_array()
                                .map(|qs| {
                                    qs.iter()
                                        .map(|q| Quantile {
                                            quantile: Some(float(&q[0])),
                                            value: Some(float(&q[1])),
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
                        },
                        "histogram" => PValue::Histogram {
                            sample_count: m["count"].as_u64(),
                            sample_count_float: None,
                            sample_sum: opt_float(&m["sum"]),
                            bucket: m["bucket"]
                                .as_array()
                                .map(|bs| {
                                    bs.iter()
                                        .map(|b| Bucket {
                                            cumulative_count: b["count"].as_u64(),
                                            cumulative_count_float: None,
                                            upper_bound: opt_float(&b["upper"]),
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
                        },
                        k => panic!("kind {k}"),
                    };
                    Metric {
                        label,
                        value,
                        timestamp_ms: m["ts"].as_i64(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Family {
        name: f["name"].as_str().unwrap().to_string(),
        help: f["help"].as_str().map(str::to_string),
        typ,
        metric,
    }
}

/// The oracle's GathererFunc: fixed families and errors.
struct Fixed {
    families: Vec<Family>,
    errors: Vec<String>,
}

impl Gatherer for Fixed {
    fn gather(&self) -> Gathered {
        Gathered {
            families: self.families.clone(),
            errors: self.errors.clone(),
            hold: Default::default(),
        }
    }
}

/// link's peerCollector as the oracle's real Link shows it: no streams,
/// every peer without a handshake (+Inf) and 0 bytes, ready per state.
struct LinkPeers {
    lm: Arc<LinkMetrics>,
    peers: Vec<(String, String)>,
}

impl Collector for LinkPeers {
    fn describe(&self) -> Vec<Arc<prom::Desc>> {
        self.lm.peer_descs()
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        out.push(ConstMetric::new(&self.lm.open, ValueType::Gauge, 0.0, &[]).unwrap());
        for (id, _) in &self.peers {
            let l = [id.as_str()];
            out.push(
                ConstMetric::new(&self.lm.handshake, ValueType::Gauge, f64::INFINITY, &l).unwrap(),
            );
            out.push(ConstMetric::new(&self.lm.rx, ValueType::Counter, 0.0, &l).unwrap());
            out.push(ConstMetric::new(&self.lm.tx, ValueType::Counter, 0.0, &l).unwrap());
        }
        for (id, state) in &self.peers {
            let v = if state == "ready" { 1.0 } else { 0.0 };
            out.push(
                ConstMetric::new(&self.lm.ready, ValueType::Gauge, v, &[id.as_str()]).unwrap(),
            );
        }
    }
}

/// Applies one oracle op to wg's families.
fn apply(m: &Metrics, lm: &LinkMetrics, op: &Value) {
    let labels = strs(&op["l"]);
    let l: Vec<&str> = labels.iter().map(String::as_str).collect();
    let v = || float(&op["v"]);
    let does = op["do"].as_str().unwrap();
    match op["f"].as_str().unwrap() {
        f @ ("edge_rejected" | "edge_accepted" | "edge_closed" | "link_rejected"
        | "link_closed") => {
            let c = match f {
                "edge_rejected" => &m.edge_rejected,
                "edge_accepted" => &m.edge_accepted,
                "edge_closed" => &m.edge_closed,
                "link_rejected" => &lm.rejected,
                _ => &lm.closed,
            };
            match does {
                "inc" => c.inc(&l),
                "add" => c.add(&l, v()),
                d => panic!("{d}"),
            }
        }
        "stale" | "role_up" => {
            let g = if op["f"] == "stale" {
                &m.provider_stale
            } else {
                &m.role_up
            };
            match does {
                "set" => g.set(&l, v()),
                "reset" => g.reset(),
                d => panic!("{d}"),
            }
        }
        "peers" => m.people_peers.set(v()),
        "restricted" => m.mode_restricted.set(v()),
        f => panic!("family {f}"),
    }
}

/// The case's gatherer, composed as the oracle composed Go's.
fn case_gatherer(c: &Value) -> Arc<dyn Gatherer> {
    let m = Metrics::new();
    m.set_mode(c["mode"].as_str().unwrap());
    let lm = Arc::new(LinkMetrics::new());
    for op in c["ops"].as_array().into_iter().flatten() {
        apply(&m, &lm, op);
    }
    if let Some(peers) = c["link"].as_array() {
        let peers = peers
            .iter()
            .map(|p| {
                (
                    p["id"].as_str().unwrap().to_string(),
                    p["state"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let pc = Arc::new(LinkPeers {
            lm: lm.clone(),
            peers,
        });
        m.register_link(&lm, pc).unwrap();
    }
    let extra = |key: &str| -> Arc<dyn Gatherer> {
        Arc::new(Fixed {
            families: c[key]
                .as_array()
                .map(|fs| fs.iter().map(family).collect())
                .unwrap_or_default(),
            errors: c[format!("{key}_err")]
                .as_str()
                .map(|e| vec![e.to_string()])
                .unwrap_or_default(),
        })
    };
    let gs: Vec<Arc<dyn Gatherer>> = c["gatherers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| match g.as_str().unwrap() {
            "reg" => m.registry.clone() as Arc<dyn Gatherer>,
            k => extra(k),
        })
        .collect();
    if c["single"].as_bool().unwrap() {
        return gs.into_iter().next().unwrap();
    }
    Arc::new(Gatherers(gs))
}

fn request_header(r: &Value) -> Header {
    let mut h = Header::new();
    for v in strs(&r["accept"]) {
        h.add(b"Accept", v.as_bytes());
    }
    for v in strs(&r["accept_encoding"]) {
        h.add(b"Accept-Encoding", v.as_bytes());
    }
    h
}

fn gunzip(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(b)
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// prototext output is unstable in Go (protobuf-go's detrand adds a space
/// at random): runs of spaces are compared as one (D3).
fn collapse_spaces(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    for &c in b {
        if c == b' ' && out.last() == Some(&b' ') {
            continue;
        }
        out.push(c);
    }
    out
}

fn header_json(h: &Header) -> Value {
    let mut m = serde_json::Map::new();
    for (k, vs) in h.iter() {
        m.insert(
            String::from_utf8(k.clone()).unwrap(),
            Value::Array(
                vs.iter()
                    .map(|v| Value::String(String::from_utf8(v.clone()).unwrap()))
                    .collect(),
            ),
        );
    }
    Value::Object(m)
}

/// One handler call against the recorded Go answer.
fn check_request(g: &dyn Gatherer, r: &Value, ctx: &str) {
    let reply = prom::handler(
        g,
        &request_header(r),
        r["query"].as_str().unwrap().as_bytes(),
    );
    let a = &reply.answer;
    let want = &r["want"];
    let status = if a.status == 0 { 200 } else { a.status };
    assert_eq!(
        u64::from(status),
        want["status"].as_u64().unwrap(),
        "{ctx}: status"
    );
    assert_eq!(header_json(&a.header), want["header"], "{ctx}: header");
    let gz = a.header.get(b"Content-Encoding") == b"gzip";
    let mut body = if gz {
        gunzip(a.body.as_bytes())
    } else {
        a.body.as_bytes().to_vec()
    };
    let mut want_body = match want.get("body_b64") {
        Some(b) => wg::gocompat::base64::std_decode(b.as_str().unwrap().as_bytes()).unwrap(),
        None => want["body"].as_str().unwrap().as_bytes().to_vec(),
    };
    let ct = String::from_utf8_lossy(a.header.get(b"Content-Type")).to_string();
    if ct.contains("encoding=text") || ct.contains("encoding=compact-text") {
        body = collapse_spaces(&body);
        want_body = collapse_spaces(&want_body);
    }
    assert_eq!(
        String::from_utf8_lossy(&body),
        String::from_utf8_lossy(&want_body),
        "{ctx}: body"
    );
    if let Some(n) = want.get("write_count") {
        // prototext: Go's sizes vary with detrand; one write per family.
        let got = reply.writes.as_ref().map_or(0, Vec::len);
        assert_eq!(got as u64, n.as_u64().unwrap(), "{ctx}: write count");
    }
    if let Some(w) = want.get("writes") {
        let ws: Vec<u64> = w
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap())
            .collect();
        let got: Vec<u64> = match &reply.writes {
            Some(ws) => ws.iter().map(|&n| n as u64).collect(),
            None if a.body.is_empty() => Vec::new(),
            None => vec![a.body.len() as u64],
        };
        assert_eq!(got, ws, "{ctx}: write sizes");
    }
}

#[test]
fn prom_expose_vectors() {
    let v = vectors("prom_expose");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10, "cases");
    let mut n = 0;
    for c in cases {
        let g = case_gatherer(c);
        for (i, r) in c["requests"].as_array().unwrap().iter().enumerate() {
            check_request(&*g, r, &format!("case {} request {i} {r}", c["name"]));
            n += 1;
        }
    }
    // The negotiation tables: one gauge family, only the headers.
    let probe: Arc<dyn Gatherer> = Arc::new(Fixed {
        families: vec![family(&v["probe"])],
        errors: Vec::new(),
    });
    for (table, key) in [
        ("negotiate", "Content-Type"),
        ("encoding", "Content-Encoding"),
    ] {
        let rows = v[table].as_array().unwrap();
        assert!(rows.len() >= 500, "{table}");
        for (i, r) in rows.iter().enumerate() {
            let reply = prom::handler(&*probe, &request_header(r), b"");
            let got = String::from_utf8_lossy(reply.answer.header.get(key.as_bytes())).to_string();
            assert_eq!(got, r["want"].as_str().unwrap(), "{table} {i}: {r}");
            n += 1;
        }
    }
    eprintln!("prom_expose: {n} answers equal");
}

/// The text exposition with no Accept (Go's fallback format).
fn scrape_text(g: &dyn Gatherer) -> String {
    let reply = prom::handler(g, &Header::new(), b"");
    String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap()
}

#[test]
fn no_go_or_process_series() {
    let m = Metrics::new();
    m.set_mode("server");
    m.edge_rejected.inc(&["p", "no_device"]);
    m.edge_accepted.inc(&["p"]);
    m.edge_closed.inc(&["p", "revoked"]);
    m.set_provider_stale(&[("p".to_string(), true)]);
    m.role_up.set(&["edge"], 1.0);
    m.people_peers.set(3.0);
    m.panicked("people");
    let lm = Arc::new(LinkMetrics::new());
    lm.rejected.inc(&["control", "bad_token"]);
    lm.closed.inc(&["data"]);
    m.register_link(
        &lm,
        Arc::new(LinkPeers {
            lm: lm.clone(),
            peers: vec![("nas".into(), "ready".into())],
        }),
    )
    .unwrap();
    let text = scrape_text(&*m.gatherer(None));
    let mut names = Vec::new();
    for line in text.lines() {
        assert!(
            !line.contains("go_") && !line.contains("process_"),
            "{line}"
        );
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            names.push(rest.split(' ').next().unwrap().to_string());
        }
    }
    assert_eq!(
        names,
        [
            "wg_edge_accepted_total",
            "wg_edge_closed_total",
            "wg_edge_rejected_total",
            "wg_link_connect_rejected_total",
            "wg_link_open_streams",
            "wg_link_peer_handshake_age_seconds",
            "wg_link_peer_ready",
            "wg_link_peer_rx_bytes_total",
            "wg_link_peer_tx_bytes_total",
            "wg_link_streams_closed_total",
            "wg_mode_restricted",
            "wg_panics_total",
            "wg_people_peers",
            "wg_provider_stale",
            "wg_role_up",
        ]
    );
    // D24: the one Rust-only series, absent until a panic.
    assert!(text.contains("# TYPE wg_panics_total counter\nwg_panics_total{task=\"people\"} 1\n"));
    assert!(!scrape_text(&*Metrics::new().gatherer(None)).contains("wg_panics_total"));
    // people-per-source-cap: Rust-only too, absent until a refusal.
    assert!(!text.contains("wg_netstack_refused_total"));
    let fresh = Metrics::new();
    fresh.netstack_refused.inc(&["per_source"]);
    assert!(scrape_text(&*fresh.gatherer(None)).contains(
        "# TYPE wg_netstack_refused_total counter\nwg_netstack_refused_total{reason=\"per_source\"} 1\n"
    ));
    assert!(text.contains("wg_link_peer_handshake_age_seconds{server=\"nas\"} +Inf\n"));
    // wg_provider_stale is reset by every build.
    m.set_provider_stale(&[("q".to_string(), false)]);
    let text = scrape_text(&*m.gatherer(None));
    assert!(
        text.contains("wg_provider_stale{provider=\"q\"} 0\n"),
        "{text}"
    );
    assert!(
        !text.contains("provider=\"p\"} 1\nwg_provider_stale"),
        "{text}"
    );
    assert!(
        !text.contains("wg_provider_stale{provider=\"p\"}"),
        "{text}"
    );
}

/// A log writer the test can read.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// gocompat::log's output is process-wide: the tests that read it run one
/// at a time.
static LOG_LOCK: Mutex<()> = Mutex::new(());

#[tokio::test]
async fn metrics_off_line_after_30_tries() {
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let log = LogBuf::default();
    wg::gocompat::log::set_output(Some(Box::new(log.clone())));
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    let hooks = ServeHooks {
        tries: 30,
        every: Duration::from_millis(1),
        lookup: Box::new(move |h: String| {
            let c = c2.clone();
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err(format!("lookup {h}: no such host"))
            })
        }),
        is_local: Box::new(|_: &Addr| true),
    };
    let m = Arc::new(Metrics::new());
    let g = m.gatherer(None);
    let done = tokio::time::timeout(
        Duration::from_secs(10),
        metrics::serve_with("wg-metrics:9100", &[], hooks, m, g),
    )
    .await;
    wg::gocompat::log::set_output(None);
    assert!(done.is_ok(), "serve_with must return after the last try");
    assert_eq!(calls.load(Ordering::SeqCst), 30);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("wg: metrics")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].ends_with(" wg: metrics off: lookup wg-metrics: no such host"),
        "{}",
        lines[0]
    );
    // The production schedule is Go's: 30 tries, 2 s apart.
    assert_eq!(metrics::METRICS_TRIES, 30);
    assert_eq!(metrics::METRICS_RETRY, Duration::from_secs(2));
    // A resolved address that is not this container's: refused the same way.
    let log = LogBuf::default();
    wg::gocompat::log::set_output(Some(Box::new(log.clone())));
    let hooks = ServeHooks {
        tries: 3,
        every: Duration::from_millis(1),
        lookup: Box::new(|_| Box::pin(async { Ok(vec![Addr::from4([192, 0, 2, 1])]) })),
        is_local: Box::new(|_: &Addr| false),
    };
    let m = Arc::new(Metrics::new());
    let g = m.gatherer(None);
    metrics::serve_with("wg-metrics:9100", &[], hooks, m, g).await;
    wg::gocompat::log::set_output(None);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains(" wg: metrics off: wg-metrics isn't an address of this container\n"),
        "{text}"
    );
}

/// Sends raw request bytes, returns the whole answer (Connection: close).
async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&out).to_string()
}

fn status_line(a: &str) -> &str {
    a.split("\r\n").next().unwrap()
}

/// A gatherer that panics (a bug in a collector the registry does not
/// guard, e.g. an agent gatherer).
struct Panics;

impl Gatherer for Panics {
    fn gather(&self) -> Gathered {
        panic!("secret-marker-in-panic")
    }
}

#[tokio::test]
async fn metrics_route_only_get_metrics() {
    let m = Arc::new(Metrics::new());
    m.people_peers.set(2.0);
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let g = m.gatherer(None);
    let srv = tokio::spawn(metrics::serve_listener(ln, m.clone(), g));

    let a = raw(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&a), "HTTP/1.1 200 OK", "{a}");
    assert!(
        a.contains(
            "\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8; escaping=underscores\r\n"
        ),
        "{a}"
    );
    assert!(
        a.contains("\r\nVary: Accept\r\nVary: Accept-Encoding\r\n"),
        "{a}"
    );
    assert!(a.ends_with("wg_people_peers 2\n"), "{a}");

    let a = raw(
        addr,
        "GET /metrics?name[]=wg_people_peers HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(a.ends_with("# HELP wg_people_peers Configured built-in peers.\n# TYPE wg_people_peers gauge\nwg_people_peers 2\n"), "{a}");

    let a = raw(
        addr,
        "HEAD /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&a), "HTTP/1.1 200 OK", "{a}");
    assert!(a.ends_with("\r\n\r\n"), "HEAD has no body: {a}");

    let a = raw(
        addr,
        "POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&a), "HTTP/1.1 405 Method Not Allowed", "{a}");
    assert!(a.contains("\r\nAllow: GET, HEAD\r\n"), "{a}");

    for path in ["/", "/metrics/", "/metricsx", "/v1/metrics", "/other"] {
        let a = raw(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status_line(&a), "HTTP/1.1 404 Not Found", "{path}: {a}");
        assert!(a.ends_with("404 page not found\n"), "{path}: {a}");
    }
    // Go's mux cleans the path and redirects (307 since Go 1.22's mux).
    let a = raw(
        addr,
        "GET /x/../metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&a), "HTTP/1.1 307 Temporary Redirect", "{a}");
    assert!(a.contains("\r\nLocation: /metrics\r\n"), "{a}");
    srv.abort();

    // A panic under the handler (D24, R8): 500 `internal error\n`, the log
    // line without the message, wg_panics_total{task="metrics"} + 1.
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let log = LogBuf::default();
    wg::gocompat::log::set_output(Some(Box::new(log.clone())));
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let srv = tokio::spawn(metrics::serve_listener(ln, m.clone(), Arc::new(Panics)));
    let a = raw(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    srv.abort();
    wg::gocompat::log::set_output(None);
    assert_eq!(status_line(&a), "HTTP/1.1 500 Internal Server Error", "{a}");
    assert!(
        a.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
        "{a}"
    );
    assert!(a.ends_with("\r\n\r\ninternal error\n"), "{a}");
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains(" wg: ERROR: request handler panicked (/metrics)\n"),
        "{text}"
    );
    assert!(!text.contains("secret-marker"), "{text}");
    assert!(scrape_text(&*m.gatherer(None)).contains("wg_panics_total{task=\"metrics\"} 1\n"));
}

/// The registry's own Go semantics the vectors don't reach: a collector
/// panic is recovered into an error (registry.go `safeCollect`) and the
/// other collectors' series are still served (ContinueOnError).
struct PanicCollector(Arc<prom::Desc>);

impl Collector for PanicCollector {
    fn describe(&self) -> Vec<Arc<prom::Desc>> {
        vec![self.0.clone()]
    }
    fn collect(&self, _out: &mut Vec<ConstMetric>) {
        panic!("collector bug")
    }
}

#[test]
fn collector_panic_is_an_error_not_a_crash() {
    let m = Metrics::new();
    m.people_peers.set(1.0);
    m.register(Arc::new(PanicCollector(prom::Desc::new("wg_x", "x", &[]))))
        .unwrap();
    let got = m.registry.gather();
    // Go's two: safeCollect's error and the invalid metric it sends.
    assert_eq!(got.errors.len(), 2, "{:?}", got.errors);
    for e in &got.errors {
        assert!(
            e.starts_with("prometheus collector panic recovered"),
            "{:?}",
            got.errors
        );
        assert!(!e.contains("collector bug"), "{e}");
    }
    assert!(scrape_text(&*m.gatherer(None)).contains("wg_people_peers 1\n"));
}

/// A collector of two descriptors.
struct Both(Arc<prom::Desc>, Arc<prom::Desc>);

impl Collector for Both {
    fn describe(&self) -> Vec<Arc<prom::Desc>> {
        vec![self.0.clone(), self.1.clone()]
    }
    fn collect(&self, _out: &mut Vec<ConstMetric>) {}
}

/// Go's MustRegister refusals for wg's own families (programming errors).
#[test]
fn register_refuses_duplicates() {
    let m = Metrics::new();
    let dup = Arc::new(prom::GaugeVec::new(
        "wg_role_up",
        "1 while the role is up.",
        &["role"],
    ));
    let e = m.register(dup).unwrap_err();
    // The same descriptor set as the registered vector: Go's
    // AlreadyRegisteredError.
    assert_eq!(e, "duplicate metrics collector registration attempted");
    let both = Arc::new(Both(
        prom::Desc::new("wg_role_up", "1 while the role is up.", &["role"]),
        prom::Desc::new("wg_y", "y", &[]),
    ));
    let e = m.register(both).unwrap_err();
    assert!(
        e.contains("already exists with the same fully-qualified name"),
        "{e}"
    );
    let other = Arc::new(prom::GaugeVec::new("wg_role_up", "other help", &["role"]));
    let e = m.register(other).unwrap_err();
    assert!(
        e.contains("has different label names or a different help string"),
        "{e}"
    );
}
