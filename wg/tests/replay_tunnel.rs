//! The protocol replay's last green run, replayed against the Rust wg with
//! `tests/e2e/vpn-client` (plan 2026-12-23-rust-wg Tasks 20 and 23; design
//! "After Go is deleted: fixed-vector replay"). `tests/wg_replay/run.py
//! --export` (CI wg-replay, deleted with the Go wg) wrote every case it ran
//! against the Go and the Rust wg through independent clients
//! (vpn-client, wireguard-go peers, kernel WireGuard): the case (its
//! clients by key index, its steps), the starting documents built at a
//! fixed epoch, and each step's normalised Go and Rust outcomes. The
//! committed export is CI run 52069943079's (`tests/vectors/
//! replay_tunnel.json`, pinned below by run id, counts and sha256).
//!
//! This test refuses an export with a failure or a CRITICAL, then (Unix,
//! with the harness addresses local: CI wg-rust's `wg-rust.sh replay`
//! adds them to lo) does two in-process replays, each case on a fresh
//! Rust wg (`serve::start_state` + `serve_with`, the clock at the export's
//! epoch, run.py's environment) with run.py's fake Traefik (vpnsecure
//! 172.31.254.66:8443) and fake DNS upstream (172.30.99.53:53):
//!
//! - **vpn-client** (`WG_VPN_CLIENT`, the binary; an independent
//!   WireGuard implementation, wireguard-go + gVisor). Every `people`
//!   case is replayed in its recorded order; per step the client's
//!   outcome, the fake Traefik's records (source, PROXY header with the
//!   source port by shape, first bytes) and the upstream's queries (id
//!   masked) must equal Go's recorded ones (Rust's recorded ones where
//!   run.py classed the step with a pinned transport class of
//!   `tests/vectors/accepted/replay.json`; no replayed step has one).
//!   Driven: every `probe` / `dns` step of a vpn-client, every
//!   `handshake` step (a kernel or wireguard-go client's key by
//!   vpn-client: the outcome is whether wg answers that key's
//!   initiation, the same `{"handshake": bool}` whichever client sends
//!   it), every `doc` (the case's next vpn.json, built at the replay's
//!   clock as run.py builds it at its own) and `sleep`.
//!   Checked structurally only (their outcomes need the kernel client's
//!   network namespace or the long-lived wireguard-go peer, both deleted
//!   with the Go wg; their records are held by `check_export`): the kernel
//!   and peer clients' `tcp`, `udp`, `probe`, `bulk`, `hold`, `held`,
//!   `hs_time`, `reset`, `roam`, `readdr`, `route_src` and the `flood`,
//!   and the `link` profile's cases (the worker listeners and link.json's
//!   TLS identities). `REPLAYED` / `STRUCTURAL` pin the split.
//! - **The Rust test client** (`tests/support/client.rs`, the device's own
//!   noise crate: a cross-check, not an independent client): each people
//!   case's leading handshake steps, Go's recorded answer per key.
//!
//! The export: `WG_REPLAY_TUNNEL` (CI wg-replay: this run's, set only by
//! .github/ci/wg-replay.sh; the pins aren't checked then), else the
//! committed one. `WG_REPLAY_REQUIRE=1` (wg-rust's replay stage) makes a
//! missing address or `WG_VPN_CLIENT` a failure; without it the replay
//! says so and only the export is checked.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[cfg(unix)]
#[path = "support/client.rs"]
mod support;

use serde_json::Value;

/// The committed export.
const EXPORT: &str = "tests/vectors/replay_tunnel.json";
/// The export format run.py writes.
const VERSION: u64 = 1;

/// The committed export's pins (Task 23): CI run 52069943079 (head
/// 78b7004d, jobs wg-replay / wg-diff / wg-rust green), the counts and
/// the sha256 of the file's bytes.
const EXPECTED_RUN_ID: &str = "52069943079";
const EXPECTED_SHA256: &str = "61a4d0eef421ade76274d4405165eeb078f580ad42e2a9f87e1e43c7a2de6bb5";
const EXPECTED_COUNTS: [(&str, u64); 6] = [
    ("cases", 12),
    ("steps", 159),
    ("equal", 149),
    ("transport", 10),
    ("failures", 0),
    ("critical", 0),
];
/// The committed export's split: the steps the vpn-client replay drives
/// (27 handshakes, 6 probes, 8 DNS queries, 2 documents, 1 sleep, all of
/// the people cases) and the ones checked structurally only (the people
/// cases' other 84: kernel tcp 34, probe 12, udp 10, hs_time 5, bulk 2,
/// hold 2, reset 2, roam 2, route_src 2, readdr 1; wireguard-go peer tcp
/// 7, bulk 2; held 2, flood 1; and the link cases' 31).
#[cfg_attr(not(unix), allow(dead_code))]
const REPLAYED: usize = 44;
#[cfg_attr(not(unix), allow(dead_code))]
const STRUCTURAL: usize = 115;

#[test]
fn replay_tunnel() {
    let (path, committed) = match std::env::var("WG_REPLAY_TUNNEL") {
        Ok(p) if !p.is_empty() => (std::path::PathBuf::from(p), false),
        _ => (
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT),
            true,
        ),
    };
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "replay_tunnel: {}: {e} (the committed export is a fixed expectation)",
            path.display()
        )
    });
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    if committed {
        check_pins(&export, &bytes);
    }
    check_export(&export);
    #[cfg(unix)]
    unix::replay(&export, committed);
    #[cfg(not(unix))]
    println!("replay_tunnel: export checked; the in-process replay needs Unix");
}

/// The committed export is the pinned run, byte for byte.
fn check_pins(export: &Value, bytes: &[u8]) {
    use sha2::Digest;
    assert_eq!(
        hex::encode(sha2::Sha256::digest(bytes)),
        EXPECTED_SHA256,
        "replay_tunnel: export sha256"
    );
    assert_eq!(
        export["run_id"].as_str(),
        Some(EXPECTED_RUN_ID),
        "replay_tunnel: export run id"
    );
    for (k, n) in EXPECTED_COUNTS {
        assert_eq!(
            export["counts"][k].as_u64(),
            Some(n),
            "replay_tunnel: export counts.{k}"
        );
    }
}

/// An export the replay accepts: this format, no failure, no CRITICAL,
/// at least one case, every case's steps with both sides' outcomes.
fn check_export(export: &Value) {
    assert_eq!(export["version"].as_u64(), Some(VERSION), "export version");
    let counts = &export["counts"];
    assert_eq!(
        counts["failures"].as_u64(),
        Some(0),
        "an export with failures"
    );
    assert_eq!(
        counts["critical"].as_u64(),
        Some(0),
        "an export with a CRITICAL"
    );
    let cases = export["cases"].as_array().expect("cases");
    assert!(!cases.is_empty(), "an export with no case");
    let mut steps = 0;
    for c in cases {
        let name = c["case"]["name"].as_str().unwrap();
        let recs = c["steps"].as_array().unwrap();
        let defs = c["case"]["steps"].as_array().unwrap();
        assert_eq!(recs.len(), defs.len(), "{name}: a step without its record");
        for (s, d) in recs.iter().zip(defs) {
            assert_eq!(s["step"], d["name"], "{name}: the records' order");
            assert!(
                s["go"]["outcome"].is_object(),
                "{name}: a step without Go's outcome"
            );
            assert!(
                s["rust"]["outcome"].is_object(),
                "{name}: a step without Rust's outcome"
            );
            // "equal", or the transport class of a pin
            // (tests/vectors/accepted/replay.json).
            let class = s["class"].as_str().unwrap();
            assert!(
                class == "equal" || accepted_classes().iter().any(|c| c == class),
                "{name}: a {class} step"
            );
            steps += 1;
        }
    }
    assert_eq!(counts["steps"].as_u64(), Some(steps), "the counted steps");
}

/// The transport classes the replay's pins accept.
fn accepted_classes() -> Vec<String> {
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted/replay.json");
    let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    v["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["class"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn check_export_refuses_failures() {
    let ok = serde_json::json!({"version": 1, "counts": {"failures": 0, "critical": 0, "steps": 1},
        "cases": [{"case": {"name": "c", "steps": [{"name": "s"}]}, "steps": [{"step": "s",
        "go": {"outcome": {}}, "rust": {"outcome": {}}, "class": "equal"}]}]});
    check_export(&ok);
    for (k, v) in [("failures", 1), ("critical", 1)] {
        let mut bad = ok.clone();
        bad["counts"][k] = serde_json::json!(v);
        assert!(
            std::panic::catch_unwind(|| check_export(&bad)).is_err(),
            "{k}"
        );
    }
    for class in ["CRITICAL", "differs", "fail"] {
        let mut bad = ok.clone();
        bad["cases"][0]["steps"][0]["class"] = serde_json::json!(class);
        assert!(
            std::panic::catch_unwind(|| check_export(&bad)).is_err(),
            "{class}"
        );
    }
    let mut bad = ok.clone();
    bad["cases"][0]["steps"][0]["step"] = serde_json::json!("other");
    assert!(std::panic::catch_unwind(|| check_export(&bad)).is_err());
}

#[cfg(unix)]
mod unix {
    use super::support::Client;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use wg::serve::{self, Hooks, Listeners};

    // --- tests/wg_diff/net.py and run.py's constants -------------------

    const EGRESS: &str = "172.30.99.2:51820";
    const TRAEFIK: &str = "172.31.254.66:8443";
    const DNS: &str = "172.30.99.53:53";
    const PEOPLE_IP: &str = "10.213.0.1";
    const DOMAIN: &str = "portcullis.test";
    /// The addresses a people case's wg and fakes bind (net.py's).
    const ADDRS: [&str; 6] = [
        "172.30.99.2",
        "172.30.99.53",
        "172.30.98.2",
        "172.31.254.3",
        "172.31.254.66",
        "172.31.254.67",
    ];
    const CORE_SUBNETS: &str = "172.31.250.0/24 172.31.251.0/28 172.31.252.0/28 172.31.253.0/28 172.31.254.0/26 172.31.254.64/28 172.31.255.16/28 172.31.254.80/29 172.31.254.128/26";
    /// run.py DOC_SETTLE.
    const DOC_SETTLE: Duration = Duration::from_millis(2700);
    const SIG: &[u8] = b"\r\n\r\n\x00\r\nQUIT\n";

    fn required() -> bool {
        std::env::var("WG_REPLAY_REQUIRE").is_ok_and(|v| v == "1")
    }

    /// generators.secret(n): RDSECRET<n> padded with '-' to 32 bytes.
    fn secret(n: u64) -> [u8; 32] {
        let mut out = [b'-'; 32];
        let head = format!("RDSECRET{n}");
        for (o, b) in out.iter_mut().zip(head.bytes()) {
            *o = b;
        }
        out
    }

    fn b64(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for ch in b.chunks(3) {
            let n = (u32::from(ch[0]) << 16)
                | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
                | u32::from(*ch.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= ch.len() {
                    out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn public(n: u64) -> [u8; 32] {
        gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from(secret(n))).to_bytes()
    }

    /// The marker's forms (raw, hex, base64 / base64url at each
    /// alignment, its tail past byte 0 for a clamped key): any of them in
    /// a client's output or status.json is a key leaked.
    fn marker_forms() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for m in [&b"RDSECRET"[..], &b"DSECRET"[..]] {
            out.push(m.to_vec());
            out.push(hex::encode(m).into_bytes());
            out.push(hex::encode_upper(m).into_bytes());
            for pad in 0..3 {
                let mut padded = vec![0u8; pad];
                padded.extend_from_slice(m);
                let enc = b64(&padded).into_bytes();
                let skip = (pad * 8).div_ceil(6);
                let len = (m.len() * 8) / 6 - 1;
                let core: Vec<u8> = enc.iter().skip(skip).take(len).copied().collect();
                let url: Vec<u8> = core
                    .iter()
                    .map(|&c| match c {
                        b'+' => b'-',
                        b'/' => b'_',
                        c => c,
                    })
                    .collect();
                out.push(core);
                out.push(url);
            }
        }
        out
    }

    fn leaks(blob: &[u8]) -> bool {
        marker_forms()
            .iter()
            .any(|f| blob.windows(f.len()).any(|w| w == f.as_slice()))
    }

    fn at(s: &str) -> SystemTime {
        wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(s.as_bytes()).unwrap())
    }

    fn rfc(t: SystemTime) -> String {
        gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(t))
    }

    fn addrs_ready() -> bool {
        ADDRS
            .iter()
            .all(|a| UdpSocket::bind(format!("{a}:0")).is_ok())
    }

    /// run.py wg_env("people", work).
    fn env_for(work: &Path) -> BTreeMap<String, String> {
        let p = |s: &str| work.join(s).to_string_lossy().into_owned();
        [
            ("WG_VPN_FILE", p("vpn-doc/vpn.json")),
            ("WG_STATUS_FILE", p("data/status.json")),
            ("WG_PEOPLE_KEY", p("keys/people.key")),
            ("WG_PEOPLE", "on".into()),
            ("WG_PORT", "51820".into()),
            ("WG_SUBNET", "10.213.0.0/22".into()),
            ("WG_VPN_ADDR", "172.31.254.3".into()),
            ("WG_EDGE_ADDR", "172.31.254.67".into()),
            ("WG_TRAEFIK", TRAEFIK.into()),
            ("WG_DNS_UPSTREAM", "172.30.99.53".into()),
            ("WG_DOMAIN", DOMAIN.into()),
            ("WG_MODE", "apps".into()),
            ("WG_METRICS", "172.30.98.2:9100".into()),
            ("WG_CORE_SUBNETS", CORE_SUBNETS.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    // --- one Rust wg ------------------------------------------------------

    struct Wg {
        rt: tokio::runtime::Runtime,
        tx: Option<tokio::sync::oneshot::Sender<()>>,
        handle: Option<tokio::task::JoinHandle<()>>,
        work: PathBuf,
        now: wg::edge::Clock,
    }

    impl Wg {
        /// A fresh wg in its own work dir with the case's starting
        /// vpn.json, its clock at the epoch (then real time).
        fn start(name: &str, doc: &str, epoch: &str) -> Wg {
            let base = std::env::var("WG_REPLAY_WORK")
                .map_or_else(|_| std::env::temp_dir(), PathBuf::from);
            let work = base.join(format!("replay-tunnel-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&work);
            for d in ["vpn-doc", "data", "keys"] {
                std::fs::create_dir_all(work.join(d)).unwrap();
            }
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(work.join("data"), std::fs::Permissions::from_mode(0o750))
                    .unwrap();
            }
            std::fs::write(work.join("keys/people.key"), b64(&secret(1)) + "\n").unwrap();
            std::fs::write(work.join("vpn-doc/vpn.json"), doc).unwrap();
            let t0 = at(epoch);
            let started = Instant::now();
            let now: wg::edge::Clock = Arc::new(move || t0 + started.elapsed());
            let hooks = Hooks {
                now: now.clone(),
                status_every: wg::status::INTERVAL,
                watch_every: serve::WATCH_EVERY,
                watch_now: now.clone(),
            };
            let env = env_for(&work);
            let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let handle = {
                let _in_rt = rt.enter();
                let state = serve::start_state(cfg, hooks).unwrap();
                serve::serve_with(
                    state,
                    Listeners {
                        shutdown: Box::pin(async move {
                            let _ = rx.await;
                        }),
                        metrics: None,
                    },
                )
            };
            let deadline = Instant::now() + Duration::from_secs(30);
            while !work.join("data/status.json").exists() {
                assert!(
                    Instant::now() < deadline,
                    "{name}: no status.json within 30 s"
                );
                thread::sleep(Duration::from_millis(50));
            }
            Wg {
                rt,
                tx: Some(tx),
                handle: Some(handle),
                work,
                now,
            }
        }

        /// Stops wg; its last status.json must hold no key.
        fn stop(mut self, name: &str) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
            if let Some(h) = self.handle.take() {
                let _ = self
                    .rt
                    .block_on(async { tokio::time::timeout(Duration::from_secs(20), h).await });
            }
            let status = std::fs::read(self.work.join("data/status.json")).unwrap_or_default();
            assert!(!leaks(&status), "{name}: a key in status.json");
            let _ = std::fs::remove_dir_all(&self.work);
        }
    }

    // --- the fake Traefik (run.py Traefik) --------------------------------

    #[derive(Default)]
    struct TRec {
        source: String,
        header: String,
        first: Vec<u8>,
        bytes: u64,
    }

    #[derive(Clone, Default)]
    struct Traefik {
        recs: Arc<Mutex<Vec<Arc<Mutex<TRec>>>>>,
    }

    impl Traefik {
        fn start() -> Option<Traefik> {
            let ln = TcpListener::bind(TRAEFIK).ok()?;
            let t = Traefik::default();
            let recs = t.recs.clone();
            thread::spawn(move || {
                for c in ln.incoming() {
                    let Ok(c) = c else { return };
                    let rec = Arc::new(Mutex::new(TRec::default()));
                    recs.lock().unwrap().push(rec.clone());
                    thread::spawn(move || serve_traefik(c, &rec));
                }
            });
            Some(t)
        }

        /// run.py's per-step records: the header's source port by shape
        /// unless the step fixed it.
        fn take(&self, settle: Duration, keep_port: bool) -> Value {
            thread::sleep(settle);
            let v: Vec<_> = std::mem::take(&mut *self.recs.lock().unwrap());
            Value::Array(
                v.iter()
                    .map(|r| {
                        let r = r.lock().unwrap();
                        let mut h = r.header.clone();
                        if !keep_port && h.len() >= 56 && h.starts_with(&hex::encode(SIG)) {
                            h = format!("{}xxxx{}", &h[..48], &h[52..]);
                        }
                        json!({"source": r.source, "header": h, "first": hex::encode(&r.first),
                               "bytes": r.bytes})
                    })
                    .collect(),
            )
        }
    }

    /// run.py Traefik._serve: the PROXY v2 header, then the line protocol
    /// ("hold" → "held", any other line → "pong:<line>"; the bulk lines
    /// aren't used by a replayed step).
    fn serve_traefik(mut c: TcpStream, rec: &Mutex<TRec>) {
        rec.lock().unwrap().source = c
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let (mut buf, mut header) = (Vec::new(), false);
        let mut b = vec![0u8; 1 << 18];
        loop {
            let n = match c.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&b[..n]);
            let mut new_from = buf.len() - n;
            if !header {
                if buf.len() < 16 {
                    continue;
                }
                if &buf[..12] != SIG {
                    rec.lock().unwrap().header = "not-proxy-v2".into();
                } else {
                    let need = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
                    if buf.len() < need {
                        continue;
                    }
                    rec.lock().unwrap().header = hex::encode(&buf[..need]);
                    buf.drain(..need);
                }
                header = true;
                new_from = 0;
            }
            {
                let mut r = rec.lock().unwrap();
                let new = &buf[new_from..];
                r.bytes += new.len() as u64;
                let room = 64usize.saturating_sub(r.first.len());
                r.first.extend_from_slice(&new[..new.len().min(room)]);
            }
            while let Some(i) = buf.iter().position(|&x| x == b'\n') {
                let line: Vec<u8> = buf.drain(..=i).collect();
                let line = &line[..line.len() - 1];
                let out = if line == b"hold" {
                    b"held\n".to_vec()
                } else {
                    [&b"pong:"[..], line, b"\n"].concat()
                };
                let _ = c.write_all(&out);
            }
        }
        let _ = c.shutdown(std::net::Shutdown::Write);
    }

    // --- the fake DNS upstream (tests/wg_diff/fake_dns.py) ----------------

    #[derive(Clone, Default)]
    struct Dns {
        recs: Arc<DnsRecs>,
    }

    impl Dns {
        fn start() -> Option<Dns> {
            let udp = UdpSocket::bind(DNS).ok()?;
            let tcp = TcpListener::bind(DNS).ok()?;
            let d = Dns::default();
            let r = d.recs.clone();
            thread::spawn(move || {
                let mut b = vec![0u8; 65535];
                while let Ok((n, peer)) = udp.recv_from(&mut b) {
                    let q = b[..n].to_vec();
                    r.lock().unwrap().push(("udp", q.clone()));
                    if let Some(a) = answer(&q, true) {
                        let _ = udp.send_to(&a, peer);
                    }
                }
            });
            let r = d.recs.clone();
            thread::spawn(move || {
                for c in tcp.incoming() {
                    let Ok(c) = c else { return };
                    let r = r.clone();
                    thread::spawn(move || dns_tcp(c, &r));
                }
            });
            Some(d)
        }

        fn take(&self) -> Value {
            let v = std::mem::take(&mut *self.recs.lock().unwrap());
            Value::Array(
                v.iter()
                    .map(|(proto, q)| {
                        let h = hex::encode(q);
                        json!({"proto": proto, "query": format!("xxxx{}", h.get(4..).unwrap_or(""))})
                    })
                    .collect(),
            )
        }
    }

    type DnsRecs = Mutex<Vec<(&'static str, Vec<u8>)>>;

    fn dns_tcp(mut c: TcpStream, recs: &DnsRecs) {
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = Vec::new();
        let mut b = vec![0u8; 65535];
        loop {
            let n = match c.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&b[..n]);
            while buf.len() >= 2 {
                let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                if buf.len() < 2 + n {
                    break;
                }
                let q: Vec<u8> = buf[2..2 + n].to_vec();
                buf.drain(..2 + n);
                recs.lock().unwrap().push(("tcp", q.clone()));
                if let Some(a) = answer(&q, false) {
                    let mut out = (a.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&a);
                    if c.write_all(&out).is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// fake_dns._name: a (lowercased, dot-terminated) name and the offset
    /// past it.
    fn dns_name(msg: &[u8], off: usize, depth: u32) -> Option<(String, usize)> {
        let mut labels: Vec<String> = Vec::new();
        let mut off = off;
        loop {
            if off >= msg.len() || depth > 20 {
                return None;
            }
            let n = msg[off] as usize;
            if n == 0 {
                return Some((labels.join(".").to_lowercase() + ".", off + 1));
            }
            if n & 0xC0 == 0xC0 {
                let ptr = (u16::from_be_bytes([msg[off], *msg.get(off + 1)?]) & 0x3FFF) as usize;
                let (rest, _) = dns_name(msg, ptr, depth + 1)?;
                labels.push(rest.trim_end_matches('.').to_string());
                let joined: Vec<&str> = labels
                    .iter()
                    .map(String::as_str)
                    .filter(|x| !x.is_empty())
                    .collect();
                return Some((joined.join(".").to_lowercase() + ".", off + 2));
            }
            let end = (off + 1 + n).min(msg.len());
            labels.push(msg[off + 1..end].iter().map(|&b| char::from(b)).collect());
            off += 1 + n;
        }
    }

    fn dns_encode(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            if !label.is_empty() {
                out.push(label.chars().count() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
        out
    }

    fn rr(name: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = dns_encode(name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    /// fake_dns.Zone.answer for the domain portcullis.test.
    fn answer(q: &[u8], udp: bool) -> Option<Vec<u8>> {
        if q.len() < 12 {
            return None;
        }
        let qid = u16::from_be_bytes([q[0], q[1]]);
        let flags = u16::from_be_bytes([q[2], q[3]]);
        let qd = u16::from_be_bytes([q[4], q[5]]);
        if flags & 0x8000 != 0 || qd != 1 {
            return None;
        }
        let (name, off) = dns_name(q, 12, 0)?;
        let tail = q.get(off..off + 4)?;
        let qtype = u16::from_be_bytes([tail[0], tail[1]]);
        let mut edns = 512usize;
        let ar = u16::from_be_bytes([q[10], q[11]]);
        if ar != 0 {
            let p = off + 4;
            if q.get(p..p + 3) == Some(&b"\0\0\x29"[..]) {
                let s = q.get(p + 3..p + 5)?;
                edns = edns.max(u16::from_be_bytes([s[0], s[1]]) as usize);
            }
        }
        let domain = format!("{DOMAIN}.");
        let apex = name == domain || name.ends_with(&format!(".{domain}"));
        let (mut rcode, mut ans) = (0u16, Vec::<Vec<u8>>::new());
        if name == "nx.example.org." {
            rcode = 3;
        } else if name == "alias.example.org." {
            ans.push(rr(&name, 5, &dns_encode("www.example.org.")));
            if qtype == 1 || qtype == 255 {
                ans.push(rr("www.example.org.", 1, &[192, 0, 2, 1]));
            }
        } else if name == "big.example.org." && qtype == 16 {
            for i in 0..40 {
                let mut t = format!("record-{i:02}-{}", "x".repeat(190)).into_bytes();
                t.truncate(200);
                let mut rd = vec![t.len() as u8];
                rd.extend_from_slice(&t);
                ans.push(rr(&name, 16, &rd));
            }
        } else if qtype == 1 || qtype == 255 {
            let a: &[u8] = if apex {
                &[203, 0, 113, 10]
            } else {
                &[192, 0, 2, 1]
            };
            ans.push(rr(&name, 1, a));
        } else if qtype == 28 {
            let a = hex::decode(if apex {
                "20010db8000000000000000000000010"
            } else {
                "20010db8000000000000000000000001"
            })
            .unwrap();
            ans.push(rr(&name, 28, &a));
        } else if qtype == 15 {
            let mut rd = 10u16.to_be_bytes().to_vec();
            rd.extend_from_slice(&dns_encode("mail.example.org."));
            ans.push(rr(&name, 15, &rd));
        } else if qtype == 16 {
            ans.push(rr(&name, 16, b"\x06v=test"));
        } else if qtype == 12 {
            ans.push(rr(&name, 12, &dns_encode("host.example.org.")));
        } else if qtype == 2 {
            ans.push(rr(&name, 2, &dns_encode("a.root-servers.example.")));
        }
        let question = &q[12..off + 4];
        let mut body: Vec<u8> = ans.concat();
        let mut tc = 0u16;
        if udp && 12 + question.len() + body.len() > edns {
            body.clear();
            ans.clear();
            tc = 0x0200;
        }
        let mut out = Vec::new();
        for v in [
            qid,
            0x8180 | (flags & 0x0100) | tc | rcode,
            1,
            ans.len() as u16,
            0,
            0,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(question);
        out.extend_from_slice(&body);
        Some(out)
    }

    #[test]
    fn the_fake_dns_answers_as_fake_dns_py() {
        // A query for people.portcullis.test A with an EDNS OPT (the one
        // wg forwarded in the recorded dns case).
        let q = hex::decode("abcd010000010000000000010670656f706c650a706f727463756c6c69730474657374000001000100002904d0000080000000").unwrap();
        let a = answer(&q, true).unwrap();
        assert_eq!(
            &a[..12],
            &hex::decode("abcd81800001000100000000").unwrap()[..]
        );
        assert!(a.ends_with(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10]));
        let nx = hex::decode("000101000001000000000001000000").unwrap();
        assert!(answer(&nx, true).is_none(), "a truncated question");
        let mut nxd = dns_encode("nx.example.org.");
        nxd.splice(0..0, hex::decode("000201000001000000000000").unwrap());
        nxd.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(answer(&nxd, true).unwrap()[3] & 0x0f, 3);
    }

    // --- run.py's documents and the vpn-client ----------------------------

    /// generators.vpn_doc through run.py build_vpn, at `now`.
    fn build_vpn(spec: &Value, now: SystemTime) -> Vec<u8> {
        let at = |off: &Value| -> Value {
            off.as_i64().map_or(Value::Null, |s| {
                let t = if s >= 0 {
                    now + Duration::from_secs(s as u64)
                } else {
                    now - Duration::from_secs(s.unsigned_abs())
                };
                Value::String(rfc(t))
            })
        };
        let pubk = |k: &Value| -> String {
            let n = match k.as_str() {
                Some("people") => 1,
                Some("link") => 2,
                _ => k.as_u64().unwrap(),
            };
            b64(&public(n))
        };
        let valid_for = spec
            .get("valid_for")
            .and_then(Value::as_i64)
            .unwrap_or(3600);
        let peers = spec["peers"].as_array().unwrap();
        let mut provs = vec![
            json!({"id": "builtin", "source": "builtin", "ranges": ["10.213.0.0/22"],
                                    "edge_port": 0, "gateway_ip": "", "stale": false}),
        ];
        for p in spec["providers"].as_array().into_iter().flatten() {
            provs.push(
                json!({"id": p[0], "source": "hook", "label": p[0], "ranges": p[3],
                              "edge_port": p[1], "gateway_ip": p[2], "refreshed_at": at(&p[4]),
                              "stale_after": at(&p[5]), "stale": false}),
            );
        }
        let mut devs: Vec<Value> = peers
            .iter()
            .map(|p| {
                let d = p["device"].as_str().unwrap();
                json!({"ip": p["ip"], "provider": "builtin", "user": format!("user-{d}"),
                       "device_id": d, "name": d, "expires": at(&p["expires"])})
            })
            .collect();
        for d in spec["devices"].as_array().into_iter().flatten() {
            devs.push(
                json!({"ip": d[0], "provider": d[1], "user": d[2], "device_id": d[3],
                             "name": d[3], "expires": at(&d[4])}),
            );
        }
        let doc = json!({
            "version": 2,
            "valid_until": at(&json!(valid_for)),
            "builtin": {
                "subnet": "10.213.0.0/22",
                "server_public_key": b64(&public(1)),
                "domains": ["apps.example.test"],
                "peers": peers.iter().map(|p| json!({"ip": p["ip"], "public_key": pubk(&p["key"]),
                    "device_id": p["device"], "expires": at(&p["expires"])})).collect::<Vec<_>>(),
            },
            "providers": provs,
            "devices": devs,
        });
        let mut out = serde_json::to_vec_pretty(&doc).unwrap();
        out.push(b'\n');
        out
    }

    /// run.py write_atomic.
    fn write_atomic(path: &Path, data: &[u8]) {
        let tmp = path.with_file_name(format!(
            ".{}.tmp",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::write(&tmp, data).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    /// scenarios.client_allowed_ips for a people client.
    fn allowed_ips(c: &Value) -> Vec<String> {
        if let Some(a) = c["allowed_ips"].as_array() {
            return a.iter().map(|x| x.as_str().unwrap().to_string()).collect();
        }
        let mut out = vec!["10.213.0.0/22".to_string()];
        if c.get("ipv6").is_some_and(|v| !v.is_null()) {
            out.push("fd00:213::/64".into());
        }
        out
    }

    /// Python truthiness of a JSON value.
    fn truthy(v: Option<&Value>) -> bool {
        match v {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64() != Some(0.0),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
        }
    }

    /// run.py VpnClient.run: one vpn-client process (a fresh device), the
    /// wg-quick config (the key) on its stdin only.
    fn vpn_client(bin: &Path, c: &Value, args: &[String]) -> Value {
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\nMTU = 1280\n[Peer]\nPublicKey = {}\nEndpoint = {EGRESS}\nAllowedIPs = {}\n",
            b64(&secret(c["key"].as_u64().unwrap())),
            c["ip"].as_str().unwrap(),
            b64(&public(1)),
            allowed_ips(c).join(", ")
        );
        let mut child = Command::new(bin)
            .arg("--endpoint")
            .arg(EGRESS)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("vpn-client {}: {e}", bin.display()));
        child
            .stdin
            .take()
            .unwrap()
            .write_all(conf.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            !leaks(&out.stdout) && !leaks(&out.stderr),
            "vpn-client printed a key"
        );
        let mut v: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|_| json!({"error": "no JSON"}));
        if !v.is_object() {
            v = json!({"error": "no JSON"});
        }
        v["_exit"] = json!(out.status.code());
        v
    }

    /// run.py VpnClient.handshake / probe / dns: the normalised outcome.
    fn vpn_step(bin: &Path, c: &Value, st: &Value) -> Value {
        let s = |x: &str| x.to_string();
        match st["do"].as_str().unwrap() {
            "handshake" => {
                let w = st["wait_ms"].as_u64().unwrap_or(10000);
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        format!("{w}ms"),
                        s("--probe"),
                        s(PEOPLE_IP),
                        s("--ports"),
                        s("9"),
                    ],
                );
                json!({"handshake": truthy(r.get("handshake"))})
            }
            "probe" => {
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        s("12s"),
                        s("--probe"),
                        s(st["dst"].as_str().unwrap()),
                        s("--ports"),
                        s(st["tcp"].as_str().unwrap()),
                    ],
                );
                if !truthy(r.get("handshake")) {
                    return json!({"handshake": false});
                }
                let open = r
                    .get("open")
                    .filter(|v| truthy(Some(v)))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                let refused = r.get("refused").and_then(Value::as_i64).unwrap_or(0);
                let probed = r.get("probed").and_then(Value::as_i64).unwrap_or(0);
                let silent = probed - open.as_array().unwrap().len() as i64 - refused;
                json!({"tcp": {"open": open, "refused": refused, "silent": silent}})
            }
            "dns" => {
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        s("12s"),
                        s("--dns"),
                        s(st["qname"].as_str().unwrap()),
                        s("--type"),
                        s(st["type"].as_str().unwrap()),
                        s("--server"),
                        format!("{PEOPLE_IP}:53"),
                    ],
                );
                json!({"handshake": truthy(r.get("handshake")), "rcode": r.get("rcode").cloned().unwrap_or(Value::Null),
                       "answers": r.get("answers").cloned().unwrap_or(Value::Null),
                       "ad": truthy(r.get("ad")), "error": truthy(r.get("error"))})
            }
            d => panic!("vpn_step: {d}"),
        }
    }

    /// What the vpn-client replay does with a step: drive it, or leave it
    /// to the structural check.
    fn drives(st: &Value, kind: &str) -> bool {
        match st["do"].as_str().unwrap() {
            "handshake" | "doc" | "sleep" => true,
            "probe" | "dns" => kind == "vpnclient",
            _ => false,
        }
    }

    #[derive(Default)]
    struct Tally {
        replayed: usize,
        structural: BTreeMap<String, usize>,
        fails: Vec<String>,
    }

    fn replay_vpnclient(c: &Value, bin: &Path, traefik: &Traefik, dns: &Dns, t: &mut Tally) {
        let case = &c["case"];
        let name = case["name"].as_str().unwrap();
        let defs = case["steps"].as_array().unwrap();
        let recs = c["steps"].as_array().unwrap();
        let clients: BTreeMap<&str, &Value> = case["clients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["name"].as_str().unwrap(), x))
            .collect();
        let kind = |st: &Value| {
            st["client"]
                .as_str()
                .map_or("-", |n| clients[n]["kind"].as_str().unwrap())
        };
        if case["profile"].as_str() != Some("people") {
            for st in defs {
                *t.structural
                    .entry(format!(
                        "{} ({}, link case)",
                        st["do"].as_str().unwrap(),
                        kind(st)
                    ))
                    .or_default() += 1;
            }
            return;
        }
        let w = Wg::start(
            name,
            c["documents"]["vpn"].as_str().unwrap(),
            c["documents"]["epoch"].as_str().unwrap(),
        );
        thread::sleep(Duration::from_millis(500));
        traefik.take(Duration::ZERO, false);
        dns.take();
        for (st, rec) in defs.iter().zip(recs) {
            let k = kind(st);
            if !drives(st, k) {
                *t.structural
                    .entry(format!("{} ({k})", st["do"].as_str().unwrap()))
                    .or_default() += 1;
                continue;
            }
            let step = st["name"].as_str().unwrap();
            let outcome = match st["do"].as_str().unwrap() {
                "doc" => {
                    let spec = st
                        .get("vpn")
                        .unwrap_or_else(|| panic!("{name}/{step}: a people case's link.json"));
                    write_atomic(
                        &w.work.join("vpn-doc/vpn.json"),
                        &build_vpn(spec, (w.now)()),
                    );
                    thread::sleep(DOC_SETTLE);
                    json!({})
                }
                "sleep" => {
                    thread::sleep(Duration::from_secs_f64(st["s"].as_f64().unwrap()));
                    json!({})
                }
                _ => vpn_step(bin, clients[st["client"].as_str().unwrap()], st),
            };
            let traefik_got = traefik.take(Duration::from_millis(50), truthy(st.get("sport")));
            let got = json!({"outcome": outcome, "traefik": traefik_got, "upstream": dns.take(), "worker": []});
            // Go's recorded outcome; where run.py classed the step a
            // pinned transport difference, Rust's recorded one.
            let side = if rec["class"] == "equal" {
                "go"
            } else {
                "rust"
            };
            for comp in ["outcome", "traefik", "upstream", "worker"] {
                if got[comp] != rec[side][comp] {
                    t.fails.push(format!(
                        "{name}/{step}: {comp}: {side} recorded {} replayed {}",
                        rec[side][comp], got[comp]
                    ));
                }
            }
            t.replayed += 1;
        }
        w.stop(name);
    }

    pub fn replay(export: &Value, committed: bool) {
        if !addrs_ready() {
            assert!(
                !required(),
                "replay_tunnel: WG_REPLAY_REQUIRE=1 but the harness addresses aren't local ({ADDRS:?} on lo: wg-rust.sh replay)"
            );
            println!("replay_tunnel: SKIP the in-process replay, the harness addresses aren't local ({ADDRS:?}; wg-rust.sh replay adds them)");
            return;
        }
        // The vpn-client replay first (the fakes on their fixed addresses).
        match std::env::var_os("WG_VPN_CLIENT").filter(|v| !v.is_empty()) {
            Some(bin) => {
                let bin = PathBuf::from(bin);
                let traefik = Traefik::start()
                    .expect("replay_tunnel: the fake Traefik's address 172.31.254.66:8443");
                let dns = Dns::start().expect(
                    "replay_tunnel: the fake DNS upstream's 172.30.99.53:53 (port 53: ip_unprivileged_port_start)",
                );
                let mut t = Tally::default();
                for c in export["cases"].as_array().unwrap() {
                    replay_vpnclient(c, &bin, &traefik, &dns, &mut t);
                }
                for f in &t.fails {
                    println!("replay_tunnel: FAIL {f}");
                }
                assert!(
                    t.fails.is_empty(),
                    "replay_tunnel: {} differences from the export",
                    t.fails.len()
                );
                let structural: usize = t.structural.values().sum();
                if committed {
                    assert_eq!(
                        t.replayed,
                        super::REPLAYED,
                        "replay_tunnel: the steps vpn-client replays"
                    );
                    assert_eq!(
                        structural,
                        super::STRUCTURAL,
                        "replay_tunnel: the steps checked structurally"
                    );
                }
                assert!(
                    t.replayed > 0,
                    "replay_tunnel: no step replayed with vpn-client"
                );
                let rest: Vec<String> = t
                    .structural
                    .iter()
                    .map(|(k, n)| format!("{n} {k}"))
                    .collect();
                println!(
                    "replay_tunnel: PASS, {} steps replayed with vpn-client (run {}); structural only: {structural} ({})",
                    t.replayed,
                    export["run_id"].as_str().unwrap_or("?"),
                    rest.join(", ")
                );
            }
            None => {
                assert!(
                    !required(),
                    "replay_tunnel: WG_REPLAY_REQUIRE=1 but WG_VPN_CLIENT (the tests/e2e/vpn-client binary) isn't set"
                );
                println!("replay_tunnel: SKIP the vpn-client replay, WG_VPN_CLIENT isn't set");
            }
        }
        cross_check(export);
    }

    /// The Rust test client's cross-check: each people case's leading
    /// handshake steps (before the first document write, reset or flood),
    /// Go's recorded answer per client key.
    fn cross_check(export: &Value) {
        let mut replayed = 0;
        for c in export["cases"].as_array().unwrap() {
            let case = &c["case"];
            if case["profile"].as_str() != Some("people") {
                continue;
            }
            let Some(doc) = c["documents"]["vpn"].as_str() else {
                continue;
            };
            let keys: BTreeMap<String, u64> = case["clients"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        x["name"].as_str().unwrap().to_string(),
                        x["key"].as_u64().unwrap(),
                    )
                })
                .collect();
            let mut want = Vec::new();
            for (s, rec) in case["steps"]
                .as_array()
                .unwrap()
                .iter()
                .zip(c["steps"].as_array().unwrap())
            {
                match s["do"].as_str().unwrap() {
                    "handshake" => {
                        let key = keys[s["client"].as_str().unwrap()];
                        let go = rec["go"]["outcome"]["handshake"].as_bool().unwrap();
                        want.push((s["name"].as_str().unwrap().to_string(), key, go));
                    }
                    "doc" | "reset" | "flood" => break,
                    _ => {}
                }
            }
            if want.is_empty() {
                continue;
            }
            let name = case["name"].as_str().unwrap();
            let w = Wg::start(name, doc, c["documents"]["epoch"].as_str().unwrap());
            let server: SocketAddr = EGRESS.parse().unwrap();
            let server_pub = public(1);
            for (step, key, go) in &want {
                let got = w.rt.block_on(async {
                    let mut cl = Client::with_key(secret(*key), server_pub, server).await;
                    let init = cl.initiation();
                    cl.send_raw(&init).await;
                    match cl.recv_raw(Duration::from_secs(3)).await {
                        Some(resp) => {
                            matches!(cl.process(&resp, server), super::support::Got::Network(_))
                        }
                        None => false,
                    }
                });
                assert_eq!(
                    got, *go,
                    "{name}/{step}: the Rust client's handshake vs Go's recorded answer"
                );
            }
            w.stop(name);
            replayed += 1;
        }
        assert!(
            replayed > 0,
            "replay_tunnel: no people case with handshake steps"
        );
        println!("replay_tunnel: {replayed} cases replayed with the Rust test client");
    }
}
