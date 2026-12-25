//! The protocol replay's export, cross-checked with the Rust test client
//! (plan 2026-12-23-rust-wg Task 20; design "After Go is deleted:
//! fixed-vector replay"). `tests/wg_replay/run.py --export` (CI wg-replay)
//! writes every case it ran against the Go and the Rust wg through
//! independent clients (wireguard-go, kernel WireGuard): the case (its
//! clients by key index, its steps), the starting documents built at a
//! fixed epoch, and each step's normalised Go and Rust outcomes.
//!
//! This test refuses an export with a failure or a CRITICAL, and (Linux,
//! the addresses of `tests/wg_diff/net.py up`) starts the Rust wg
//! in-process per people case (`serve::start_state` + `serve_with`, the
//! clock at the export's epoch) and replays the case's leading handshake
//! steps with `tests/support/client.rs` (the device's own noise crate: a
//! cross-check, not an independent client), requiring Go's recorded
//! answer: a handshake response for a configured key, silence for an
//! unknown or expired one.
//!
//! The export: `WG_REPLAY_TUNNEL` (CI wg-replay: this run's, set only by
//! .github/ci/wg-replay.sh), else `tests/vectors/replay_tunnel.json`
//! (committed with the Go wg's deletion, then pinned here by run id,
//! counts and sha256). Neither present: the test says so and passes.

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

#[cfg(target_os = "linux")]
#[path = "support/client.rs"]
mod support;

use serde_json::Value;

/// The committed export.
const EXPORT: &str = "tests/vectors/replay_tunnel.json";
/// The export format run.py writes.
const VERSION: u64 = 1;

/// The committed export's pins (checked when Some).
const EXPECTED_RUN_ID: Option<&str> = None;
const EXPECTED_SHA256: Option<&str> = None;

#[test]
fn replay_tunnel() {
    let path = match std::env::var("WG_REPLAY_TUNNEL") {
        Ok(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => {
            let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT);
            if !p.exists() {
                println!("replay_tunnel: SKIP, no export ({EXPORT} is committed with the Go wg's deletion; CI wg-replay sets WG_REPLAY_TUNNEL)");
                return;
            }
            p
        }
    };
    let bytes = std::fs::read(&path).unwrap();
    if let Some(want) = EXPECTED_SHA256 {
        use sha2::Digest;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&bytes)),
            want,
            "export sha256"
        );
    }
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    check_export(&export);
    #[cfg(target_os = "linux")]
    linux::replay(&export);
    #[cfg(not(target_os = "linux"))]
    println!("replay_tunnel: export checked; the in-process replay needs Linux");
}

/// An export the replay accepts: this format, no failure, no CRITICAL,
/// at least one case, every case's steps with both sides' outcomes.
fn check_export(export: &Value) {
    assert_eq!(export["version"].as_u64(), Some(VERSION), "export version");
    if let Some(id) = EXPECTED_RUN_ID {
        assert_eq!(export["run_id"].as_str(), Some(id), "export run id");
    }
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
        for s in c["steps"].as_array().unwrap() {
            assert!(
                s["go"]["outcome"].is_object(),
                "{name}: a step without Go's outcome"
            );
            assert!(
                s["rust"]["outcome"].is_object(),
                "{name}: a step without Rust's outcome"
            );
            let class = s["class"].as_str().unwrap();
            assert!(
                class != "CRITICAL" && class != "differs",
                "{name}: a {class} step"
            );
            steps += 1;
        }
    }
    assert_eq!(counts["steps"].as_u64(), Some(steps), "the counted steps");
}

#[test]
fn check_export_refuses_failures() {
    let ok = serde_json::json!({"version": 1, "counts": {"failures": 0, "critical": 0, "steps": 1},
        "cases": [{"case": {"name": "c"}, "steps": [{"go": {"outcome": {}}, "rust": {"outcome": {}},
        "class": "equal"}]}]});
    check_export(&ok);
    for (k, v) in [("failures", 1), ("critical", 1)] {
        let mut bad = ok.clone();
        bad["counts"][k] = serde_json::json!(v);
        assert!(
            std::panic::catch_unwind(|| check_export(&bad)).is_err(),
            "{k}"
        );
    }
    let mut bad = ok.clone();
    bad["cases"][0]["steps"][0]["class"] = serde_json::json!("CRITICAL");
    assert!(std::panic::catch_unwind(|| check_export(&bad)).is_err());
}

#[cfg(target_os = "linux")]
mod linux {
    use super::support::Client;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};
    use wg::serve::{self, Hooks, Listeners};

    const EGRESS: &str = "172.30.99.2:51820";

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

    fn at(s: &str) -> SystemTime {
        wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(s.as_bytes()).unwrap())
    }

    fn addrs_ready() -> bool {
        std::net::UdpSocket::bind("172.30.99.2:0").is_ok()
            && std::net::UdpSocket::bind("172.30.99.53:0").is_ok()
    }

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
            ("WG_TRAEFIK", "172.31.254.66:8443".into()),
            ("WG_DNS_UPSTREAM", "172.30.99.53".into()),
            ("WG_DOMAIN", "portcullis.test".into()),
            ("WG_MODE", "apps".into()),
            ("WG_METRICS", "172.30.98.2:9100".into()),
            (
                "WG_CORE_SUBNETS",
                "172.31.250.0/24 172.31.254.0/26 172.31.254.64/28".into(),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    pub fn replay(export: &Value) {
        if !addrs_ready() {
            println!("replay_tunnel: SKIP the in-process replay, the harness addresses aren't local (tests/wg_diff/net.py up)");
            return;
        }
        let mut replayed = 0;
        for c in export["cases"].as_array().unwrap() {
            let case = &c["case"];
            if case["profile"].as_str() != Some("people") {
                continue;
            }
            let Some(doc) = c["documents"]["vpn"].as_str() else {
                continue;
            };
            // The leading handshake steps (before the first document
            // write or reset): Go's answer per client key.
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
            run_case(name, doc, c["documents"]["epoch"].as_str().unwrap(), &want);
            replayed += 1;
        }
        assert!(
            replayed > 0,
            "replay_tunnel: no people case with handshake steps"
        );
        println!("replay_tunnel: {replayed} cases replayed with the Rust test client");
    }

    fn run_case(name: &str, doc: &str, epoch: &str, want: &[(String, u64, bool)]) {
        let base =
            std::env::var("WG_REPLAY_WORK").map_or_else(|_| std::env::temp_dir(), PathBuf::from);
        let work = base.join(format!("replay-tunnel-{name}-{}", std::process::id()));
        for d in ["vpn-doc", "data", "keys"] {
            std::fs::create_dir_all(work.join(d)).unwrap();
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
            watch_now: now,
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
            std::thread::sleep(Duration::from_millis(50));
        }
        let server: SocketAddr = EGRESS.parse().unwrap();
        let server_pub = public(1);
        for (step, key, go) in want {
            let got = rt.block_on(async {
                let mut c = Client::with_key(secret(*key), server_pub, server).await;
                let init = c.initiation();
                c.send_raw(&init).await;
                match c.recv_raw(Duration::from_secs(3)).await {
                    Some(resp) => {
                        matches!(c.process(&resp, server), super::support::Got::Network(_))
                    }
                    None => false,
                }
            });
            assert_eq!(
                got, *go,
                "{name}/{step}: the Rust client's handshake vs Go's recorded answer"
            );
        }
        let _ = tx.send(());
        let _ = rt.block_on(handle);
        let _ = std::fs::remove_dir_all(&work);
    }
}
