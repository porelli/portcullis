//! Ports of tests/test_group_gate.py's revocation-list tests
//! (RevocationUnitTest, DeltaCrlTest, the CRL parts of RevocationGateTest,
//! MetricsTest's gauges, the run_forever / first-read cases) plus the Rust
//! fetch's own limits: the 16 MiB body cap and a slow server that never
//! blocks a decision.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::b64decode;
use group_gate::certs::{
    bound_cert_method, cert_serials_from_info, format_serial, leaf_cert_cn, parse_hex_serial,
    CaFiles, CaPaths, Revocation, RevokedFile,
};
use group_gate::crl::{
    fetch, fetch_with, gauges, join_redirect, CrlCache, FetchError, RedirectTarget,
};
use group_gate::metrics::Metrics;
use group_gate::rules::Method;
use group_gate::x509::{load_pem_x509_certificate, parse_crl};
use num_bigint::BigInt;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ── The fake Vault ───────────────────────────────────────────────────

#[derive(Clone)]
enum Answer {
    Body(u16, Vec<u8>),
    /// 200 with a body of this many bytes, written in 64 KiB chunks.
    Stream(usize),
    /// Nothing until this long has passed, then 200 with the body.
    Slow(Duration, Vec<u8>),
    /// A redirect: status and Location.
    Redirect(u16, String),
    /// These bytes exactly, then the connection closes.
    Raw(Vec<u8>),
    /// 200 with the body sent in this many pieces, this long apart.
    Trickle(Vec<u8>, usize, Duration),
}

#[derive(Clone, Default)]
struct Vault {
    by_path: Arc<Mutex<HashMap<String, Answer>>>,
    fetched: Arc<Mutex<Vec<String>>>,
    /// Every request's Host header.
    hosts: Arc<Mutex<Vec<String>>>,
    port: u16,
}

impl Vault {
    fn start() -> Vault {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let vault = Vault {
            port: listener.local_addr().unwrap().port(),
            ..Vault::default()
        };
        let v = vault.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { continue };
                let v = v.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(conn.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    let path = line.split(' ').nth(1).unwrap_or("").to_string();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(host) = h.strip_prefix("host: ") {
                            v.hosts.lock().unwrap().push(host.trim_end().to_string());
                        }
                    }
                    v.fetched.lock().unwrap().push(path.clone());
                    let answer = v.by_path.lock().unwrap().get(&path).cloned();
                    let answer = answer.unwrap_or(Answer::Body(404, b"no such list".to_vec()));
                    let head = |status: u16, len: usize| {
                        format!("HTTP/1.1 {status} X\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
                    };
                    match answer {
                        Answer::Body(status, body) => {
                            let _ = conn.write_all(head(status, body.len()).as_bytes());
                            let _ = conn.write_all(&body);
                        }
                        Answer::Redirect(status, location) => {
                            let _ = conn.write_all(
                                format!(
                                    "HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .as_bytes(),
                            );
                        }
                        Answer::Raw(bytes) => {
                            let _ = conn.write_all(&bytes);
                        }
                        Answer::Trickle(body, pieces, gap) => {
                            let _ = conn.write_all(head(200, body.len()).as_bytes());
                            let _ = conn.flush();
                            let size = body.len().div_ceil(pieces);
                            for piece in body.chunks(size) {
                                std::thread::sleep(gap);
                                if conn.write_all(piece).is_err() {
                                    break;
                                }
                                let _ = conn.flush();
                            }
                        }
                        Answer::Slow(wait, body) => {
                            std::thread::sleep(wait);
                            let _ = conn.write_all(head(200, body.len()).as_bytes());
                            let _ = conn.write_all(&body);
                        }
                        Answer::Stream(total) => {
                            let _ = conn.write_all(head(200, total).as_bytes());
                            let chunk = vec![b'0'; 65536];
                            let mut sent = 0;
                            while sent < total {
                                if conn.write_all(&chunk).is_err() {
                                    break;
                                }
                                sent += chunk.len();
                            }
                        }
                    }
                });
            }
        });
        vault
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn set(&self, path: &str, answer: Answer) {
        self.by_path
            .lock()
            .unwrap()
            .insert(path.to_string(), answer);
    }

    fn take_fetched(&self) -> Vec<String> {
        std::mem::take(&mut *self.fetched.lock().unwrap())
    }
}

fn vectors() -> &'static Value {
    static V: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    V.get_or_init(|| serde_json::from_str(include_str!("vectors/certs.json")).unwrap())
}

/// A CRL of the vectors by name (the oracle's build of it).
fn crl(name: &str) -> Vec<u8> {
    let c = vectors()["crls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no CRL {name}"));
    b64decode(c["data"].as_str().unwrap())
}

fn ok(name: &str) -> Answer {
    Answer::Body(200, crl(name))
}

fn serials(v: &[u64]) -> HashSet<BigInt> {
    v.iter().map(|&n| BigInt::from(n)).collect()
}

fn fixed(t: f64) -> impl Fn() -> f64 + Sync {
    move || t
}

fn quiet(_: String) {}

fn counter(metrics: &Metrics, name: &str) -> f64 {
    let text = metrics.render(&group_gate::metrics::Gauges {
        crl: None,
        revoked_file_serials: None,
    });
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{name} ")))
        .map_or(0.0, |v| v.parse().unwrap())
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("gg-t9-crl-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_str().unwrap().to_string()
}

// ── RevocationUnitTest ───────────────────────────────────────────────

#[test]
fn parse_hex_serial_cases() {
    assert_eq!(parse_hex_serial("1a:2B:03"), Some(BigInt::from(0x1A2B03)));
    assert_eq!(parse_hex_serial("1A2B03"), Some(BigInt::from(0x1A2B03)));
    assert_eq!(parse_hex_serial("# comment"), None);
    assert_eq!(parse_hex_serial("   "), None);
    assert_eq!(parse_hex_serial("zz:yy"), None);
}

#[test]
fn format_serial_roundtrip() {
    let big = BigInt::parse_bytes(b"1A2B3C4D5E6F708192A3B4C5D6E7F80910111213", 16).unwrap();
    for n in [BigInt::from(1), BigInt::from(0xABC), big] {
        assert_eq!(parse_hex_serial(&format_serial(&n)), Some(n));
    }
    assert_eq!(format_serial(&BigInt::from(0xABC)), "0a:bc");
}

#[test]
fn cert_serials_from_info_cases() {
    let one = "Subject%3D%22CN%3Dx%22%3BIssuer%3D%22CN%3Dy%22%3BSerialNumber%3D%22123456789%22";
    assert_eq!(
        cert_serials_from_info(one).unwrap(),
        vec![BigInt::from(123456789)]
    );
    let two = "Subject%3D%22CN%3Dx%22%3BSerialNumber%3D%225%22%2CSubject%3D%22CN%3Dy%22%3BSerialNumber%3D%227%22";
    assert_eq!(
        cert_serials_from_info(two).unwrap(),
        vec![BigInt::from(5), BigInt::from(7)]
    );
    let twice = "Subject%253D%2522CN%253Dx%2522%253BSerialNumber%253D%252242%2522";
    assert_eq!(
        cert_serials_from_info(twice).unwrap(),
        vec![BigInt::from(42)]
    );
    assert!(cert_serials_from_info("Subject=\"CN=x\"")
        .unwrap()
        .is_empty());
    assert!(cert_serials_from_info("").unwrap().is_empty());
}

#[test]
fn leaf_cert_cn_cases() {
    let raw = "Subject%3D%22C%3DDE%2CO%3Dx%2CCN%3Dcarol%22%3BSerialNumber%3D%221%22%2C\
               Subject%3D%22CN%3DIntermediate%22%3BSerialNumber%3D%222%22";
    assert_eq!(leaf_cert_cn(raw).as_deref(), Some("carol"));
    assert_eq!(leaf_cert_cn(""), None);
    assert_eq!(leaf_cert_cn("Issuer=\"CN=x\""), None);
}

#[test]
fn parse_crl_serials_variants() {
    let big = BigInt::parse_bytes(b"7A3F00112233445566778899AABBCCDDEEFF0011", 16).unwrap();
    for name in ["variants-full", "no-next-update", "no-version"] {
        let mut want = serials(&[1, 0x80]);
        want.insert(big.clone());
        assert_eq!(parse_crl(&crl(name)).unwrap().serials, want, "{name}");
    }
    assert!(parse_crl(&crl("empty")).unwrap().serials.is_empty());
    assert_eq!(
        parse_crl(&crl("one-99.pem")).unwrap().serials,
        serials(&[99])
    );
    let err = parse_crl(b"\x30\x05\x01").unwrap_err();
    assert_eq!(err.kind, "ValueError");
}

#[test]
fn parse_crl_next_update() {
    assert_eq!(
        parse_crl(&crl("one-99")).unwrap().next_update,
        Some(1735689600.0)
    );
    assert_eq!(parse_crl(&crl("no-next-update")).unwrap().next_update, None);
    assert_eq!(
        parse_crl(&crl("gen-2099")).unwrap().next_update,
        Some(4102444799.0)
    );
}

#[test]
fn revoked_file_missing_and_reload() {
    let dir = temp_dir();
    let path = format!("{dir}/revoked-serials.txt");
    let file = RevokedFile::new(&path);
    let write = |text: &str| {
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
    };
    assert!(file.load().unwrap().is_empty());
    write("# header\n0a:bc\n\ngarbage!\n");
    assert_eq!(*file.load().unwrap(), serials(&[0xABC]));
    write("0a:bc\nff\n");
    assert_eq!(*file.load().unwrap(), serials(&[0xABC, 0xFF]));
    std::fs::remove_file(&path).unwrap();
    assert!(file.load().unwrap().is_empty());
    std::fs::create_dir(&path).unwrap();
    let err = file.load().unwrap_err();
    assert!(
        err.0.starts_with(&format!("cannot read {path}: ")),
        "{}",
        err.0
    );
}

// ── DeltaCrlTest and the four lists ──────────────────────────────────

fn delta_cache(v: &Vault) -> CrlCache {
    CrlCache::new(
        &[v.url("/v1/pki_int/crl")],
        60.0,
        &[v.url("/v1/pki_int/crl/delta")],
    )
}

#[tokio::test]
async fn union_of_full_and_delta() {
    let v = Vault::start();
    v.set("/v1/pki_int/crl", ok("fixture-full"));
    v.set("/v1/pki_int/crl/delta", ok("fixture-delta"));
    let cache = delta_cache(&v);
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    // Delta first: a full rebuild in between can only move serials into
    // the full CRL.
    assert_eq!(
        v.take_fetched(),
        ["/v1/pki_int/crl/delta", "/v1/pki_int/crl"]
    );
    assert_eq!(cache.serials(), serials(&[0x10, 0x20]));
}

#[tokio::test]
async fn delta_failure_keeps_last_good_delta_and_reports_staleness() {
    let v = Vault::start();
    v.set("/v1/pki_int/crl", ok("fixture-full"));
    v.set("/v1/pki_int/crl/delta", ok("fixture-delta"));
    let cache = delta_cache(&v);
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    assert_eq!(cache.last_success(), 100.0);
    v.set(
        "/v1/pki_int/crl/delta",
        Answer::Body(404, b"no delta".to_vec()),
    );
    let logs = Mutex::new(Vec::new());
    let log = |s: String| logs.lock().unwrap().push(s);
    assert!(!cache.refresh(&m, &fixed(200.0), &log).await);
    assert_eq!(cache.serials(), serials(&[0x10, 0x20]));
    // Freshness = the oldest source: the delta's last good fetch.
    assert_eq!(cache.last_success(), 100.0);
    assert_eq!(cache.next_update(), Some(1735689600.0));
    let logs = logs.into_inner().unwrap();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(logs[0].starts_with(&format!(
        "group-gate: CRL fetch from {} failed (HTTPError: ",
        v.url("/v1/pki_int/crl/delta")
    )));
    assert!(logs[0].ends_with("); keeping last good list (1 serials)"));
    // The same failure again isn't logged again.
    let again = Mutex::new(Vec::new());
    assert!(
        !cache
            .refresh(&m, &fixed(300.0), &|s| again.lock().unwrap().push(s))
            .await
    );
    assert!(again.into_inner().unwrap().is_empty());
    // Back: logged as loaded.
    v.set("/v1/pki_int/crl/delta", ok("fixture-delta"));
    let back = Mutex::new(Vec::new());
    assert!(
        cache
            .refresh(&m, &fixed(400.0), &|s| back.lock().unwrap().push(s))
            .await
    );
    assert_eq!(
        back.into_inner().unwrap(),
        [format!(
            "group-gate: CRL loaded from {}: 1 revoked serial(s)",
            v.url("/v1/pki_int/crl/delta")
        )]
    );
}

#[tokio::test]
async fn never_fetched_delta_means_never_fresh() {
    let v = Vault::start();
    v.set("/v1/pki_int/crl", ok("fixture-full"));
    v.set("/v1/pki_int/crl/delta", Answer::Body(500, Vec::new()));
    let cache = delta_cache(&v);
    assert!(!cache.refresh(&Metrics::new(), &fixed(100.0), &quiet).await);
    assert_eq!(cache.last_success(), 0.0);
    assert_eq!(cache.serials(), serials(&[0x10]));
    assert!(!cache.all_read());
    assert!(!cache.ready(100.0));
}

#[tokio::test]
async fn crl_lists_union_and_order() {
    let v = Vault::start();
    for p in [
        "/v1/pki_int/crl",
        "/v1/pki_int/crl/delta",
        "/v1/pki_file/crl",
        "/v1/pki_file/crl/delta",
    ] {
        v.set(p, ok("ready-empty"));
    }
    v.set("/v1/pki_file/crl/delta", ok("ready-revoked"));
    let cache = CrlCache::new(
        &[v.url("/v1/pki_int/crl"), v.url("/v1/pki_file/crl")],
        60.0,
        &[
            v.url("/v1/pki_int/crl/delta"),
            v.url("/v1/pki_file/crl/delta"),
        ],
    );
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    // Every delta before every full CRL.
    assert_eq!(
        v.take_fetched(),
        [
            "/v1/pki_int/crl/delta",
            "/v1/pki_file/crl/delta",
            "/v1/pki_int/crl",
            "/v1/pki_file/crl"
        ]
    );
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    assert!(cache.ready(100.0));
    // A list that fails later keeps its last good serials.
    v.set(
        "/v1/pki_file/crl/delta",
        Answer::Body(503, b"sealed".to_vec()),
    );
    assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await);
    assert!(cache.serials().contains(&BigInt::from(0x60)));
    assert!(cache.ready(200.0));
}

#[tokio::test]
async fn garbage_keeps_the_last_good_list() {
    let v = Vault::start();
    v.set("/crl", ok("ready-revoked"));
    let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[]);
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    v.set("/crl", Answer::Body(503, b"sealed".to_vec()));
    assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await);
    v.set("/crl", Answer::Body(200, b"not a crl".to_vec()));
    assert!(!cache.refresh(&m, &fixed(300.0), &quiet).await);
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    assert_eq!(cache.last_success(), 100.0);
}

#[test]
fn stale_crl_is_not_ready() {
    // Past nextUpdate + 1 h (Keycloak's crl-abort-if-non-updated): not ready.
    let cache = CrlCache::new(&["http://x/crl".to_string()], 60.0, &[]);
    assert!(!cache.ready(1.0), "never read");
    let next = 4102444799.0;
    assert!(cache.apply(0, Ok(crl("ready-empty")), 1.0, &Metrics::new(), &mut quiet));
    assert!(cache.ready(next + 3000.0));
    assert!(cache.ready(next + 3600.0));
    assert!(!cache.ready(next + 3700.0));
    // No nextUpdate at all: never ready.
    assert!(cache.apply(
        0,
        Ok(crl("no-next-update")),
        2.0,
        &Metrics::new(),
        &mut quiet
    ));
    assert!(!cache.ready(2.0));
}

#[test]
fn refresh_interval_is_at_least_one_second() {
    assert_eq!(CrlCache::new(&[], 0.25, &[]).interval(), 1.0);
    assert_eq!(CrlCache::new(&[], 60.0, &[]).interval(), 60.0);
}

// ── MetricsTest's gauges ─────────────────────────────────────────────

#[tokio::test]
async fn crl_freshness_gauges() {
    let v = Vault::start();
    v.set("/crl", ok("fixture-full"));
    let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[]);
    let dir = temp_dir();
    let revoked = RevokedFile::new(&format!("{dir}/revoked"));
    let m = Metrics::new();
    let text = m.render(&gauges(Some(&cache), &revoked));
    assert!(
        text.contains("group_gate_crl_last_success_timestamp_seconds 0\n"),
        "{text}"
    );
    assert!(cache.refresh(&m, &fixed(1767225600.0), &quiet).await);
    let text = m.render(&gauges(Some(&cache), &revoked));
    assert!(text.contains("group_gate_crl_enabled 1"), "{text}");
    assert!(text.contains("group_gate_crl_revoked_serials 1"), "{text}");
    assert!(
        text.contains("group_gate_crl_next_update_timestamp_seconds 1735689600"),
        "{text}"
    );
    assert!(text.contains("group_gate_revoked_file_serials 0"), "{text}");
    let failures = counter(&m, "group_gate_crl_fetch_failures_total");
    v.set("/crl", Answer::Body(500, Vec::new()));
    assert!(!cache.refresh(&m, &fixed(1767225700.0), &quiet).await);
    assert_eq!(cache.last_success(), 1767225600.0);
    assert_eq!(
        counter(&m, "group_gate_crl_fetch_failures_total"),
        failures + 1.0
    );
}

#[test]
fn revoked_file_gauge() {
    let dir = temp_dir();
    let path = format!("{dir}/revoked");
    let revoked = RevokedFile::new(&path);
    let m = Metrics::new();
    std::fs::write(&path, "0a:bc\n").unwrap();
    assert!(m
        .render(&gauges(None, &revoked))
        .contains("group_gate_revoked_file_serials 1"));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(m
        .render(&gauges(None, &revoked))
        .contains("group_gate_revoked_file_serials -1"));
}

// ── run_forever: the first-read check ────────────────────────────────

/// Runs `cache.run_forever(hook)` for `secs` seconds (interval 1 s: three
/// passes in 2.5 s); returns the log lines.
async fn run_for(
    cache: &CrlCache,
    secs: f64,
    hook: Box<dyn FnOnce() -> Result<(), String> + Send>,
) -> Vec<String> {
    let logs = Mutex::new(Vec::new());
    let log = |s: String| logs.lock().unwrap().push(s);
    let m = Metrics::new();
    let now = fixed(100.0);
    let run = cache.run_forever(&m, &now, &log, Some(hook));
    assert!(tokio::time::timeout(Duration::from_secs_f64(secs), run)
        .await
        .is_err());
    logs.into_inner().unwrap()
}

#[tokio::test]
async fn crl_coverage_checked_once_after_first_read() {
    let v = Vault::start();
    v.set("/crl", ok("ready-empty"));
    let cache = CrlCache::new(&[v.url("/crl")], 1.0, &[]);
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    run_for(
        &cache,
        2.5,
        Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    )
    .await;
    assert_eq!(v.take_fetched().len(), 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "three passes, one check");
    // Never read (nothing listens on port 1): no check.
    let unread = CrlCache::new(&["http://127.0.0.1:1/v1/pki_int/crl".to_string()], 1.0, &[]);
    let c = calls.clone();
    run_for(
        &unread,
        2.5,
        Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    )
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn crl_first_read_failure_logged() {
    let v = Vault::start();
    v.set("/crl", ok("ready-empty"));
    let cache = CrlCache::new(&[v.url("/crl")], 1.0, &[]);
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let logs = run_for(
        &cache,
        2.5,
        Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Err("RuntimeError: coverage check exploded".to_string())
        }),
    )
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "tried once, not again");
    assert_eq!(v.take_fetched().len(), 3, "the loop went on");
    let failed: Vec<&String> = logs
        .iter()
        .filter(|l| l.contains("first-read check"))
        .collect();
    assert_eq!(
        failed,
        ["group-gate: the first-read check failed (RuntimeError: coverage check exploded); the revocation lists keep refreshing"]
    );
}

// ── The Rust fetch's limits ──────────────────────────────────────────

#[tokio::test]
async fn crl_body_cap() {
    let v = Vault::start();
    v.set("/crl", ok("ready-revoked"));
    let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[]);
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    // 1 GB: read up to 16 MiB, which is no CRL; the fetch fails in time.
    v.set("/crl", Answer::Stream(1 << 30));
    let failures = counter(&m, "group_gate_crl_fetch_failures_total");
    let start = Instant::now();
    assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await);
    assert!(
        start.elapsed() <= Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(
        counter(&m, "group_gate_crl_fetch_failures_total"),
        failures + 1.0
    );
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    assert_eq!(cache.last_success(), 100.0);
    // The cap itself: exactly 16 MiB read.
    assert_eq!(fetch(&v.url("/crl")).await.unwrap().len(), 16 << 20);
}

#[tokio::test(flavor = "current_thread")]
async fn crl_slow_server_does_not_block_requests() {
    let v = Vault::start();
    v.set("/crl", ok("ready-revoked"));
    let cache = Arc::new(CrlCache::new(&[v.url("/crl")], 60.0, &[]));
    assert!(cache.refresh(&Metrics::new(), &fixed(100.0), &quiet).await);
    v.set(
        "/crl",
        Answer::Slow(Duration::from_secs(30), crl("ready-empty")),
    );
    v.take_fetched();
    let c = cache.clone();
    let task = tokio::spawn(async move {
        let m = Metrics::new();
        let logs = Mutex::new(Vec::new());
        let start = Instant::now();
        let ok = c
            .refresh(&m, &fixed(200.0), &|s| logs.lock().unwrap().push(s))
            .await;
        (ok, start.elapsed(), logs.into_inner().unwrap())
    });
    // Let the fetch start, then decide while it is pending.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(v.take_fetched(), ["/crl"]);
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pki");
    let load = |n: &str| {
        load_pem_x509_certificate(&std::fs::read(format!("{fixtures}/{n}")).unwrap()).unwrap()
    };
    // bob's 0x10 is revoked by the last good list, alice's 0x11 isn't.
    let bob = load("leaf-bob-yubikey.pem");
    let alice = load("leaf-alice-yubikey.pem");
    let cas = CaFiles::new();
    let paths = CaPaths {
        yubikey: format!("{fixtures}/yubikey-ca.pem"),
        browser: format!("{fixtures}/browser-ca.pem"),
    };
    let revoked = RevokedFile::new(&format!("{}/none", temp_dir()));
    let rev = Revocation {
        cas: &cas,
        paths: &paths,
        revoked_file: &revoked,
        crl: Some(&cache),
    };
    let now = 1767225600.0;
    for _ in 0..20 {
        let start = Instant::now();
        let revoked_bob = bound_cert_method(Some(&bob), "bob", now, &rev, &mut quiet).unwrap();
        let method = bound_cert_method(Some(&alice), "alice", now, &rev, &mut quiet).unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(revoked_bob, None);
        assert_eq!(method, Some(Method::YubikeyCert));
        assert!(cache.ready(now));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!task.is_finished());
    let (ok, took, logs) = task.await.unwrap();
    assert!(!ok);
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(6),
        "{took:?}"
    );
    assert_eq!(logs.len(), 1);
    assert!(
        logs[0].contains("failed (TimeoutError: timed out); keeping last good list (3 serials)"),
        "{}",
        logs[0]
    );
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
}

#[tokio::test]
async fn only_http_urls_are_fetched() {
    // (Config refuses every URL that isn't http://, ruling R9.) Should one
    // get here, it is Rust-only: no certificate counts.
    for url in ["https://127.0.0.1:1/crl", "file:///etc/passwd"] {
        assert!(
            matches!(fetch(url).await, Err(FetchError::RustOnly(_))),
            "{url}"
        );
    }
    // Nothing listening: urllib fails the same way.
    let err = fetch("http://127.0.0.1:1/crl").await.unwrap_err();
    assert!(matches!(err, FetchError::Shared(_)), "{err:?}");
    assert!(err.text().starts_with("URLError: "), "{err:?}");
}

/// urllib's redirect targets (`HTTPRedirectHandler.http_error_302`:
/// urlparse, the empty-path fix, quote, urljoin), from Python 3.15;
/// None = refused by urllib; https / ftp: urllib follows them, this fetch
/// can't (`Unsupported`).
#[test]
fn redirect_targets_match_urllib() {
    let base = "http://vault:8200/v1/pki_int/crl";
    for location in ["https://v/x", "ftp://v/x", "HTTPS://v/x"] {
        assert_eq!(
            join_redirect(base, location),
            RedirectTarget::Unsupported,
            "{location}"
        );
    }
    let cases: &[(&str, Option<&str>)] = &[
        ("http://other:8200/v1/x", Some("http://other:8200/v1/x")),
        ("http://other", Some("http://other/")),
        ("HTTP://Other/x", Some("http://Other/x")),
        (
            "/v1/pki_int/crl/pem",
            Some("http://vault:8200/v1/pki_int/crl/pem"),
        ),
        ("crl/delta", Some("http://vault:8200/v1/pki_int/crl/delta")),
        ("../a", Some("http://vault:8200/v1/a")),
        ("../../../../b", Some("http://vault:8200/b")),
        ("./c", Some("http://vault:8200/v1/pki_int/c")),
        (".", Some("http://vault:8200/v1/pki_int/")),
        ("..", Some("http://vault:8200/v1/")),
        ("?q=1", Some("http://vault:8200/v1/pki_int/crl?q=1")),
        ("#f", Some("http://vault:8200/v1/pki_int/crl#f")),
        ("", Some("http://vault:8200/v1/pki_int/crl")),
        ("a b", Some("http://vault:8200/v1/pki_int/a%20b")),
        ("//other/x", Some("http://other/x")),
        ("sub/./d/../e", Some("http://vault:8200/v1/pki_int/sub/e")),
        ("/abs/../z", Some("http://vault:8200/z")),
        ("a?b=c#d", Some("http://vault:8200/v1/pki_int/a?b=c#d")),
        ("file:///etc", None),
        ("mailto:x", None),
        ("x:y", None),
        ("javascript:alert(1)", None),
    ];
    for (location, want) in cases {
        let want = match want {
            Some(url) => RedirectTarget::Http(url.to_string()),
            None => RedirectTarget::Refused,
        };
        assert_eq!(join_redirect(base, location), want, "{location:?}");
    }
}

#[tokio::test]
async fn redirects_are_followed_like_urllib() {
    let v = Vault::start();
    v.set("/v1/crl", ok("ready-revoked"));
    v.set("/old", Answer::Redirect(307, "/v1/crl".to_string()));
    let cache = CrlCache::new(&[v.url("/old")], 60.0, &[]);
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    assert_eq!(v.take_fetched(), ["/old", "/v1/crl"]);
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    // A loop ends (a URL seen 4 times), the last good list is kept.
    v.set("/old", Answer::Redirect(302, v.url("/old")));
    assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await);
    assert_eq!(v.take_fetched().len(), 5);
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    assert!(cache.ready(200.0), "a loop fails in urllib too");
    // A scheme urllib refuses: shared, still ready.
    v.set(
        "/old",
        Answer::Redirect(302, "file:///etc/passwd".to_string()),
    );
    let err = fetch(&v.url("/old")).await.unwrap_err();
    assert!(matches!(err, FetchError::Shared(_)), "{err:?}");
    assert!(!cache.refresh(&m, &fixed(250.0), &quiet).await);
    assert!(cache.ready(250.0));
    // A redirect without Location is the HTTPError itself (shared).
    v.set("/old", Answer::Body(302, Vec::new()));
    let err = fetch(&v.url("/old")).await.unwrap_err();
    assert!(matches!(err, FetchError::Shared(_)), "{err:?}");
    assert!(
        err.text().starts_with("HTTPError: HTTP Error 302"),
        "{err:?}"
    );
    // Ruling (b): to https urllib would follow, this fetch can't — the
    // source failed and no certificate counts (the serials still revoke).
    v.set(
        "/old",
        Answer::Redirect(301, "https://127.0.0.1:1/crl".to_string()),
    );
    let err = fetch(&v.url("/old")).await.unwrap_err();
    assert!(matches!(err, FetchError::RustOnly(_)), "{err:?}");
    assert!(
        err.text().starts_with("HTTPError: HTTP Error 301"),
        "{err:?}"
    );
    let logs = Mutex::new(Vec::new());
    assert!(
        !cache
            .refresh(&m, &fixed(300.0), &|s| logs.lock().unwrap().push(s))
            .await
    );
    assert!(!cache.ready(300.0));
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    let logs = logs.into_inner().unwrap();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(
        logs[0].ends_with("where Python's urllib would have read it; no certificate counts until it is read again (3 serials kept)"),
        "{}",
        logs[0]
    );
    // A shared failure afterwards doesn't make it ready again …
    v.set("/old", Answer::Body(503, Vec::new()));
    assert!(!cache.refresh(&m, &fixed(350.0), &quiet).await);
    assert!(!cache.ready(350.0));
    // … a good read does.
    v.set("/old", ok("ready-empty"));
    assert!(cache.refresh(&m, &fixed(400.0), &quiet).await);
    assert!(cache.ready(400.0));
}

/// Review I1: answers http.client accepts and hyper may refuse. Whatever
/// hyper does, a failure is never the keep-last-good kind: it is Rust-only
/// and the cache stops being ready.
#[tokio::test]
async fn answers_http_client_accepts_never_keep_an_older_list() {
    let crl_bytes = crl("ready-empty");
    let with_head = |head: &str| {
        let mut out = head.as_bytes().to_vec();
        out.extend_from_slice(&crl_bytes);
        out
    };
    let n = crl_bytes.len();
    let cases = [
        // Content-Length beyond the body, then close: http.client's
        // read(amt) returns the short body.
        (
            "short-body",
            with_head(&format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                n + 1000
            )),
        ),
        // An obs-fold continuation line: http.client folds it in.
        (
            "obs-fold",
            with_head(&format!(
                "HTTP/1.1 200 OK\r\nX-A: a\r\n b\r\nContent-Length: {n}\r\n\r\n"
            )),
        ),
        // A header name with a space: http.client accepts it.
        (
            "name-with-space",
            with_head(&format!(
                "HTTP/1.1 200 OK\r\nX A: b\r\nContent-Length: {n}\r\n\r\n"
            )),
        ),
    ];
    for (name, raw) in cases {
        let v = Vault::start();
        v.set("/crl", ok("ready-revoked"));
        let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[]);
        let m = Metrics::new();
        assert!(cache.refresh(&m, &fixed(100.0), &quiet).await, "{name}");
        v.set("/crl", Answer::Raw(raw));
        match fetch(&v.url("/crl")).await {
            Ok(body) => {
                // hyper read it: it must be the list Python reads.
                assert_eq!(body, crl_bytes, "{name}");
                assert!(cache.refresh(&m, &fixed(200.0), &quiet).await, "{name}");
                assert!(cache.ready(200.0), "{name}");
                assert!(cache.serials().is_empty(), "{name}");
            }
            Err(err) => {
                assert!(matches!(err, FetchError::RustOnly(_)), "{name}: {err:?}");
                assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await, "{name}");
                assert!(!cache.ready(200.0), "{name}: no certificate may count");
                assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]), "{name}");
            }
        }
    }
}

/// Ruling (c): 5 s per socket operation (here 1 s), so a slow trickle
/// that urllib reads is read here too; a stall past it times out as in
/// urllib (the last good list kept, still ready).
#[tokio::test]
async fn timeouts_are_per_socket_operation() {
    let v = Vault::start();
    v.set("/crl", ok("ready-revoked"));
    let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[])
        .with_fetch_limits(Duration::from_secs(1), Duration::from_secs(30));
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    // 4 pieces 0.6 s apart: 2.4 s in all, never 1 s without a byte.
    v.set(
        "/crl",
        Answer::Trickle(crl("ready-empty"), 4, Duration::from_millis(600)),
    );
    let start = Instant::now();
    assert!(cache.refresh(&m, &fixed(200.0), &quiet).await);
    assert!(start.elapsed() > Duration::from_secs(2));
    assert!(cache.serials().is_empty());
    // A 1.5 s stall: urllib's socket timeout too.
    v.set(
        "/crl",
        Answer::Trickle(crl("ready-revoked"), 2, Duration::from_millis(1500)),
    );
    let err = fetch_with(
        &v.url("/crl"),
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err,
        FetchError::Shared("TimeoutError: timed out".to_string())
    );
    assert!(!cache.refresh(&m, &fixed(300.0), &quiet).await);
    assert!(
        cache.ready(300.0),
        "a shared failure keeps the last good list"
    );
}

/// Ruling (c): the whole fetch is capped (60 s; here 1.5 s). urllib has no
/// such cap and would finish the read: Rust-only, not ready.
#[tokio::test]
async fn the_whole_fetch_is_capped() {
    let v = Vault::start();
    v.set("/crl", ok("ready-revoked"));
    let cache = CrlCache::new(&[v.url("/crl")], 60.0, &[])
        .with_fetch_limits(Duration::from_secs(1), Duration::from_millis(1500));
    let m = Metrics::new();
    assert!(cache.refresh(&m, &fixed(100.0), &quiet).await);
    v.set(
        "/crl",
        Answer::Trickle(crl("ready-empty"), 6, Duration::from_millis(500)),
    );
    let start = Instant::now();
    assert!(!cache.refresh(&m, &fixed(200.0), &quiet).await);
    assert!(start.elapsed() < Duration::from_millis(2500));
    assert!(!cache.ready(200.0));
    assert_eq!(cache.serials(), serials(&[0x10, 0x12, 0x60]));
    let err = fetch_with(
        &v.url("/crl"),
        Duration::from_secs(1),
        Duration::from_millis(1500),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FetchError::RustOnly(_)), "{err:?}");
}

/// The Host header is host[:port], never the URL's userinfo.
#[tokio::test]
async fn host_header_has_no_userinfo() {
    let v = Vault::start();
    v.set("/crl", ok("ready-empty"));
    let url = format!("http://user:secret@127.0.0.1:{}/crl", v.port);
    assert!(fetch(&url).await.is_ok());
    assert_eq!(*v.hosts.lock().unwrap(), [format!("127.0.0.1:{}", v.port)]);
}

/// An interval that can't be slept ends the loop with a log line (no
/// panic in the spawned task).
#[tokio::test]
async fn run_forever_with_an_infinite_interval_ends() {
    let v = Vault::start();
    v.set("/crl", ok("ready-empty"));
    let cache = CrlCache::new(&[v.url("/crl")], f64::INFINITY, &[]);
    let logs = Mutex::new(Vec::new());
    let log = |s: String| logs.lock().unwrap().push(s);
    let m = Metrics::new();
    let now = fixed(100.0);
    let run = cache.run_forever(&m, &now, &log, None);
    assert!(tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .is_ok());
    let logs = logs.into_inner().unwrap();
    assert_eq!(
        logs.last().unwrap(),
        "group-gate: the CRL refresh interval inf can't be slept; the revocation lists stop refreshing"
    );
}
