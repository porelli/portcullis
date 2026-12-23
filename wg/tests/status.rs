//! internal/status: `TestStatusDocument`, `TestCheckDir` (status_test.go)
//! and the oracle vectors `status_json.json` (cli_oracle_test.go: Write's
//! bytes over seeded documents and clocks, Read over written files and
//! their mutations).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use wg::gocompat::gotime::Time;
use wg::status::{self, Doc, Link, LinkPeer, Peer, People, Role};

fn vectors(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

/// A fresh empty directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wg-status-{tag}-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn st_time(v: &Value) -> Time {
    Time {
        unix: v["unix"].as_i64().unwrap(),
        nsec: v["nsec"].as_u64().unwrap() as u32,
        offset: v["offset"].as_i64().unwrap() as i32,
    }
}

fn opt_time(v: &Value) -> Option<Time> {
    (!v.is_null()).then(|| st_time(v))
}

fn system_time(t: Time) -> SystemTime {
    wg::clock::to_system_time(t)
}

fn role(v: &Value) -> Role {
    Role {
        ok: v["ok"].as_bool().unwrap(),
        error: v["error"].as_str().unwrap().to_string(),
    }
}

/// The generator's stDoc as a status::Doc.
fn doc_of(v: &Value) -> Doc {
    let people = (!v["people"].is_null()).then(|| {
        let p = &v["people"];
        People {
            role: role(p),
            public_key: p["public_key"].as_str().unwrap().into(),
            port: p["port"].as_i64().unwrap(),
            subnet: p["subnet"].as_str().unwrap().into(),
            mtu: p["mtu"].as_i64().unwrap(),
            peers: p["peers"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| Peer {
                            public_key: x["public_key"].as_str().unwrap().into(),
                            last_handshake: opt_time(&x["last_handshake"]),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    });
    let link = (!v["link"].is_null()).then(|| {
        let l = &v["link"];
        Link {
            role: role(l),
            public_key: l["public_key"].as_str().unwrap().into(),
            port: l["port"].as_i64().unwrap(),
            peers: l["peers"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| LinkPeer {
                            id: x["id"].as_str().unwrap().into(),
                            ip: x["ip"].as_str().unwrap().into(),
                            handshake: opt_time(&x["handshake"]),
                            rx: x["rx"].as_i64().unwrap(),
                            tx: x["tx"].as_i64().unwrap(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    });
    Doc {
        version: v["version"].as_i64().unwrap(),
        written: opt_time(&v["written"]).unwrap_or_default_time(),
        mode: v["mode"].as_str().unwrap().into(),
        edge: role(&v["edge"]),
        people,
        link,
    }
}

trait OrZero {
    fn unwrap_or_default_time(self) -> Time;
}

impl OrZero for Option<Time> {
    fn unwrap_or_default_time(self) -> Time {
        self.unwrap_or(Doc::default().written)
    }
}

#[test]
fn status_json_vectors() {
    let v = vectors("status_json");
    let dir = TempDir::new("vec");
    let path = dir.0.join("status.json");
    let mut written = 0;
    for (i, c) in v["cases"].as_array().unwrap().iter().enumerate() {
        let d = doc_of(&c["doc"]);
        let now = system_time(st_time(&c["now"]));
        let _ = std::fs::remove_file(&path);
        match (status::write(&path, &d, now), c.get("err")) {
            (Err(e), Some(want)) => {
                assert_eq!(e, want.as_str().unwrap(), "case {i}");
                assert!(!path.exists(), "case {i}: a file after an error");
            }
            (Ok(()), None) => {
                written += 1;
                let b = std::fs::read(&path).unwrap();
                assert_eq!(
                    String::from_utf8(b).unwrap(),
                    c["out"].as_str().unwrap(),
                    "case {i}"
                );
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o640, "case {i}");
            }
            (got, want) => panic!("case {i}: got {got:?}, Go {want:?}"),
        }
    }
    assert!(written > 200);
    // No temp file is left behind.
    let left: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n != "status.json")
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");

    let mut ok = 0;
    for (i, c) in v["read"].as_array().unwrap().iter().enumerate() {
        let input: Vec<u8> = match c.get("in") {
            Some(s) => s.as_str().unwrap().as_bytes().to_vec(),
            None => {
                wg::gocompat::base64::std_decode(c["in_b64"].as_str().unwrap().as_bytes()).unwrap()
            }
        };
        std::fs::write(&path, &input).unwrap();
        match (status::read(&path), c.get("err")) {
            (Err(e), Some(want)) => assert_eq!(e, want.as_str().unwrap(), "read {i} {c}"),
            (Ok(d), None) => {
                ok += 1;
                let w = &c["doc"];
                assert_eq!(d.version, w["version"].as_i64().unwrap(), "read {i}");
                assert_eq!(d.written, st_time(&w["written"]), "read {i} {c}");
                assert_eq!(d.mode, w["mode"].as_str().unwrap(), "read {i}");
                assert_eq!(d.edge.ok, w["edge_ok"].as_bool().unwrap(), "read {i}");
                assert_eq!(d.edge.error, w["edge_error"].as_str().unwrap(), "read {i}");
                assert_eq!(
                    d.people.is_some(),
                    w["people"].as_bool().unwrap(),
                    "read {i}"
                );
                assert_eq!(d.link.is_some(), w["link"].as_bool().unwrap(), "read {i}");
            }
            (got, want) => panic!("read {i} {c}: got {got:?}, Go {want:?}"),
        }
    }
    assert!(ok > 300);
}

/// D18: the people role's peers are written sorted by public key.
#[test]
fn people_peers_sorted_by_public_key() {
    let at = UNIX_EPOCH + Duration::from_secs(1_794_564_000);
    let d = Doc {
        mode: "apps".into(),
        people: Some(People {
            peers: ["c", "a", "b", "A"]
                .iter()
                .map(|k| Peer {
                    public_key: k.to_string(),
                    last_handshake: None,
                })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let b = String::from_utf8(status::document(&d, at).unwrap()).unwrap();
    let pos: Vec<usize> = ["\"A\"", "\"a\"", "\"b\"", "\"c\""]
        .iter()
        .map(|k| b.find(k).unwrap())
        .collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{b}");
}

/// Go `TestStatusDocument`.
#[tokio::test]
async fn status_document() {
    let dir = TempDir::new("doc");
    let path = dir.0.join("status.json");
    let at = UNIX_EPOCH + Duration::from_secs(1_794_564_000); // 2026-11-13T10:00:00Z
    let hs = Time::from_system_time(at - Duration::from_secs(60));
    let on = Doc {
        mode: "apps".into(),
        edge: Role {
            ok: true,
            error: String::new(),
        },
        people: Some(People {
            role: Role {
                ok: true,
                error: String::new(),
            },
            public_key: "pk".into(),
            port: 51820,
            subnet: "10.213.0.0/22".into(),
            mtu: 1280,
            peers: vec![
                Peer {
                    public_key: "a".into(),
                    last_handshake: Some(hs),
                },
                Peer {
                    public_key: "b".into(),
                    last_handshake: None,
                },
            ],
        }),
        ..Default::default()
    };
    status::write(&path, &on, at).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
    let m: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let keys = |v: &Value| -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&m),
        ["edge", "link", "mode", "people", "version", "written"]
    );
    assert_eq!(m["version"], 1);
    assert_eq!(m["written"], "2026-11-13T10:00:00Z");
    assert_eq!(keys(&m["edge"]), ["error", "ok"]);
    assert_eq!(
        keys(&m["people"]),
        [
            "error",
            "mtu",
            "ok",
            "peers",
            "port",
            "public_key",
            "subnet"
        ]
    );
    assert_eq!(
        keys(&m["people"]["peers"][0]),
        ["last_handshake", "public_key"]
    );
    assert!(m["people"]["peers"][1]["last_handshake"].is_null());

    let off = Doc {
        mode: "server".into(),
        edge: Role {
            ok: false,
            error: "vpn.json: missing".into(),
        },
        ..Default::default()
    };
    status::write(&path, &off, at).unwrap();
    let m: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(m.get("people").is_some_and(Value::is_null));
    assert!(m.get("link").is_some_and(Value::is_null));

    // Run writes at once and every interval, and returns once stopped.
    let n = Arc::new(AtomicU32::new(0));
    let n2 = n.clone();
    let on2 = on.clone();
    status::run(
        path.clone(),
        Duration::from_millis(30),
        move || {
            n2.fetch_add(1, Ordering::SeqCst);
            on2.clone()
        },
        SystemTime::now,
        |_| {},
        tokio::time::sleep(Duration::from_millis(200)),
    )
    .await;
    assert!(
        n.load(Ordering::SeqCst) >= 3,
        "written {} times",
        n.load(Ordering::SeqCst)
    );
    assert_eq!(status::INTERVAL, Duration::from_secs(10));
    let got = status::read(&path).unwrap();
    assert_eq!(got.mode, "apps");
    assert!(got.people.is_some());
}

/// Go `TestCheckDir`.
#[test]
fn check_dir() {
    let dir = TempDir::new("chk");
    assert!(
        status::check_dir(&dir.0).is_err(),
        "a plain temp dir passed (no group 10001 / setgid)"
    );
    assert_eq!(
        status::check_dir(&dir.0.join("none")).unwrap_err(),
        "status: the status directory is missing"
    );
    assert_eq!(
        status::check_dir(&dir.0).unwrap_err(),
        format!("status: {} must be group 10001 with the setgid bit (2750; ./portcullis up sets it), or the Hub can't read status.json", dir.0.display())
    );
}

/// A write into a missing directory is Go's createtemp error.
#[test]
fn write_error_texts() {
    let dir = TempDir::new("err");
    let p = dir.0.join("none").join("status.json");
    let e = status::write(&p, &Doc::default(), SystemTime::now()).unwrap_err();
    assert_eq!(
        e,
        format!(
            "createtemp {}/none/.status-*.json: no such file or directory",
            dir.0.display()
        )
    );
}
