//! Shadow branch only (never merged): `wg shadow` / `wg shadow-tap`
//! (plan 2026-12-23-rust-wg Task 22). The pcaps under tests/shadow/ are
//! SYNTHETIC, written by tests/shadow/make_pcaps.py in Task 19's network
//! shape (that network can't run on the dev host).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use wg::shadow::tap::{self, Docs, Tap, TapConfig};
use wg::shadow::{self, Net, Opts};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/shadow");
const BEARER: &str = "tap-bearer-7f3a9c0d5e1b2a4c6d8e0f1a3b5c7d9e";
const PEOPLE_KEY: &str = "cGVvcGxlLXByaXZhdGUta2V5LXNlY3JldC0wMDAwMDA=";
const LINK_KEY: &str = "bGluay1wcml2YXRlLWtleS1zZWNyZXQtMDAwMDAwMDA=";

fn at(rfc: &str) -> SystemTime {
    wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(rfc.as_bytes()).unwrap())
}

fn ns(t: SystemTime) -> i64 {
    wg::edge::admit::unix_ns(t)
}

/// A scratch directory under cargo's target tmp dir (removed by Drop).
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("shadow-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env_for(dir: &Path, extra: &[(&str, String)]) -> HashMap<String, String> {
    let mut m: HashMap<String, String> = [
        ("WG_VPN_ADDR", "172.31.254.3"),
        ("WG_EDGE_ADDR", "172.31.254.67"),
        ("WG_TRAEFIK", "172.31.254.66:8443"),
        ("WG_DOMAIN", "example.org"),
        ("WG_PEOPLE", "on"),
        ("WG_MODE", "apps"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    m.insert(
        "WG_VPN_FILE".into(),
        dir.join("vpn.json").display().to_string(),
    );
    m.insert(
        "WG_STATUS_FILE".into(),
        dir.join("status.json").display().to_string(),
    );
    for (k, v) in extra {
        m.insert(k.to_string(), v.clone());
    }
    m
}

fn status_json(written: SystemTime, edge_err: &str, people_err: &str) -> String {
    let w = wg::status::marshal_time(gocompat::gotime::Time::from_system_time(written)).unwrap();
    format!(
        r#"{{"version":1,"written":"{w}","mode":"apps","edge":{{"ok":false,"error":"{edge_err}"}},
"people":{{"ok":false,"error":"{people_err}","public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","port":51820,"subnet":"10.213.0.0/22","mtu":1280,"peers":[]}},"link":null}}"#
    )
}

const GO_METRICS: &str = "# HELP wg_role_up 1 while the role is up.\n# TYPE wg_role_up gauge\nwg_role_up{role=\"edge\"} 1\n";

/// The shadow's Net with a hook: records every call, refuses (and
/// fails the test) for anything but the configured scrape address.
struct Hook {
    allowed: SocketAddrV4,
    calls: RefCell<Vec<SocketAddrV4>>,
    body: String,
}

impl Net for Hook {
    fn scrape(&self, addr: SocketAddrV4) -> Result<Vec<u8>, String> {
        assert_eq!(addr, self.allowed, "the shadow connected somewhere else");
        self.calls.borrow_mut().push(addr);
        Ok(self.body.clone().into_bytes())
    }
}

fn listing(dir: &Path) -> BTreeMap<String, (u64, SystemTime, u32)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let m = e.metadata().unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                (m.len(), m.modified().unwrap(), m.permissions().mode()),
            )
        })
        .collect()
}

/// The shadow module's source names no bind / listen / write API; its
/// one connect is the scrape's.
fn source_names_no_socket_or_write() {
    let forbidden = [
        "bind(",
        "listen(",
        "TcpListener",
        "UdpSocket",
        "socket2",
        "tokio::net",
        "File::create",
        "OpenOptions",
        "fs::write",
        "create_dir",
        "remove_file",
        "fs::rename",
        "set_permissions",
        "status::write",
        "start_state",
        "serve_with",
        "Stack::new",
        "Command",
        "process::",
    ];
    for f in ["mod.rs", "tap.rs", "pcap.rs"] {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/shadow")
            .join(f);
        let src = std::fs::read_to_string(&p).unwrap();
        for bad in forbidden {
            assert!(!src.contains(bad), "src/shadow/{f} names {bad}");
        }
        assert!(!src.contains("connect("), "src/shadow/{f}: a connect call");
        let paths = src.matches("::connect").count();
        let allowed = src.matches("TcpStream::connect_timeout(").count();
        if f == "mod.rs" {
            assert_eq!(allowed, 1, "one scrape connect");
        }
        assert_eq!(
            paths, allowed,
            "src/shadow/{f}: a connect other than the scrape's"
        );
    }
}

#[test]
fn shadow_binds_nothing() {
    source_names_no_socket_or_write();

    // In process: every round through a hook that fails on any network
    // use but the configured scrape; nothing written in the read-only
    // directory the documents and Go's status.json are in.
    let s = Scratch::new("binds");
    std::fs::copy(Path::new(DIR).join("vpn.json"), s.0.join("vpn.json")).unwrap();
    let now = SystemTime::now();
    std::fs::write(
        s.0.join("status.json"),
        status_json(now + Duration::from_secs(10), "x", "y"),
    )
    .unwrap();
    for f in ["vpn.json", "status.json"] {
        std::fs::set_permissions(s.0.join(f), std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    std::fs::set_permissions(&s.0, std::fs::Permissions::from_mode(0o500)).unwrap();
    let before = listing(&s.0);
    let env = env_for(&s.0, &[]);
    let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
    let addr: SocketAddrV4 = "172.31.254.250:9100".parse().unwrap();
    let hook = Hook {
        allowed: addr,
        calls: RefCell::new(Vec::new()),
        body: GO_METRICS.into(),
    };
    let opts = Opts {
        go_metrics: Some(addr),
        rounds: Some(shadow::METRICS_EVERY * 2),
        every: Duration::ZERO,
    };
    let clock = move || now + Duration::from_secs(60);
    let mut out = Vec::new();
    assert_eq!(shadow::run(cfg, &opts, &hook, &clock, &|_| {}, &mut out), 0);
    assert_eq!(
        *hook.calls.borrow(),
        vec![addr, addr],
        "one scrape every METRICS_EVERY rounds"
    );
    assert_eq!(
        listing(&s.0),
        before,
        "the shadow wrote into the documents' directory"
    );
    let text = String::from_utf8(out).unwrap();
    for l in text.lines() {
        assert!(
            l.starts_with("shadow: ") || l.starts_with("SHADOW-DIFF {"),
            "line {l:?}"
        );
    }

    // The real binary: one round, its one connection to a listener the
    // TEST opens (the shadow's only allowed connect), nothing else.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(la) = l.local_addr().unwrap() else {
        panic!()
    };
    let srv = std::thread::spawn(move || {
        l.set_nonblocking(false).unwrap();
        let (mut c, _) = l.accept().unwrap();
        let mut req = [0u8; 256];
        let n = c.read(&mut req).unwrap();
        let body = GO_METRICS;
        write!(
            c,
            "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}"
        )
        .unwrap();
        drop(c);
        // No second connection within a second.
        l.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(1000));
        let extra = l.accept().is_ok();
        (String::from_utf8_lossy(&req[..n]).into_owned(), extra)
    });
    let env = env_for(
        &s.0,
        &[
            ("WG_SHADOW_GO_METRICS", la.to_string()),
            ("WG_SHADOW_ROUNDS", "1".into()),
            ("WG_SHADOW_EVERY_MS", "0".into()),
        ],
    );
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg("shadow")
        .env_clear()
        .envs(&env)
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    assert!(
        o.stdout.is_empty(),
        "the shadow writes only its log (stderr)"
    );
    let (req, extra) = srv.join().unwrap();
    assert!(req.starts_with("GET /metrics HTTP/1.0\r\n"), "{req:?}");
    assert!(!extra, "a second connection");
    assert_eq!(listing(&s.0), before);
    for l in String::from_utf8(o.stderr).unwrap().lines() {
        assert!(
            l.starts_with("shadow: ") || l.starts_with("SHADOW-DIFF {"),
            "line {l:?}"
        );
    }

    // The parser of the /proc check below, on a fixed table.
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10006        0 4242 1 0\n   1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000 10006        0 4343 1 0\n";
    let ino = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(bound_entries(table, false, &ino(&["4343"])).len(), 0);
    assert_eq!(bound_entries(table, false, &ino(&["4242"])).len(), 1);
    assert_eq!(bound_entries(table, true, &ino(&["4343"])).len(), 1);
    assert_eq!(bound_entries(table, false, &ino(&["9"])).len(), 0);

    // On Linux (CI): the real binary over several rounds and scrapes, its
    // fds and its network namespace's socket tables sampled throughout:
    // at most one socket at a time, never listening, never a UDP one.
    if cfg!(target_os = "linux") {
        proc_sockets_check(&s.0);
    }
}

/// The socket inodes among `pid`'s fds (`/proc/<pid>/fd`).
fn socket_inodes(pid: u32) -> Vec<String> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return v;
    };
    for e in rd.flatten() {
        if let Ok(l) = std::fs::read_link(e.path()) {
            let l = l.to_string_lossy().into_owned();
            if let Some(i) = l.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                v.push(i.to_string());
            }
        }
    }
    v
}

/// The lines of a `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` table naming one
/// of `inodes` that listen (TCP state 0A) or exist at all (UDP: bound).
fn bound_entries(table: &str, udp: bool, inodes: &[String]) -> Vec<String> {
    table
        .lines()
        .skip(1)
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 9 && inodes.iter().any(|i| i == f[9]) && (udp || f[3] == "0A")
        })
        .map(str::to_string)
        .collect()
}

fn proc_sockets_check(dir: &Path) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(la) = l.local_addr().unwrap() else {
        panic!()
    };
    l.set_nonblocking(true).unwrap();
    // A positive control: the check sees this process's own listener.
    let mine = socket_inodes(std::process::id());
    let table = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
    assert!(
        !bound_entries(&table, false, &mine).is_empty(),
        "the /proc check can't see a listening socket"
    );
    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let (stop2, served2) = (stop.clone(), served.clone());
    let srv = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((mut c, _)) => {
                    c.set_nonblocking(false).unwrap();
                    let mut req = [0u8; 256];
                    let _ = c.read(&mut req);
                    // Slow enough for the sampler to see the scrape's socket.
                    std::thread::sleep(Duration::from_millis(150));
                    let _ = write!(c, "HTTP/1.0 200 OK\r\n\r\n{GO_METRICS}");
                    served2.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    let env = env_for(
        dir,
        &[
            ("WG_SHADOW_GO_METRICS", la.to_string()),
            (
                "WG_SHADOW_ROUNDS",
                (shadow::METRICS_EVERY * 3 + 1).to_string(),
            ),
            ("WG_SHADOW_EVERY_MS", "40".into()),
        ],
    );
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg("shadow")
        .env_clear()
        .envs(&env)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (mut samples, mut saw_scrape) = (0, false);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        let inodes = socket_inodes(pid);
        assert!(inodes.len() <= 1, "{} sockets at once", inodes.len());
        saw_scrape |= inodes.len() == 1;
        for (t, udp) in [
            ("tcp", false),
            ("tcp6", false),
            ("udp", true),
            ("udp6", true),
        ] {
            let table = std::fs::read_to_string(format!("/proc/{pid}/net/{t}")).unwrap_or_default();
            let hits = bound_entries(&table, udp, &inodes);
            assert!(hits.is_empty(), "{t}: {hits:?}");
        }
        samples += 1;
        std::thread::sleep(Duration::from_millis(5));
    };
    stop.store(true, Ordering::SeqCst);
    srv.join().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(samples > 10, "only {samples} samples");
    assert!(saw_scrape, "the sampler never saw the scrape's socket");
    assert_eq!(
        served.load(Ordering::SeqCst),
        4,
        "one scrape every METRICS_EVERY rounds"
    );
}

fn forms(s: &[u8]) -> Vec<String> {
    vec![
        String::from_utf8_lossy(s).into_owned(),
        hex::encode(s),
        hex::encode_upper(s),
        gocompat::base64::std_encode(s),
        gocompat::base64::url_nopad_encode(s),
        gocompat::base64::std_encode(s)
            .trim_end_matches('=')
            .to_string(),
    ]
}

fn fixture_docs() -> Docs {
    let t0 = at("2026-11-13T10:01:00Z");
    let b = std::fs::read(Path::new(DIR).join("vpn.json")).unwrap();
    let d = wg::vpndoc::parse_at(&b, t0, &wg::vpndoc::Reserved::default()).unwrap();
    let mut docs = Docs::new();
    let then = ns(t0) - 3_600_000_000_000;
    docs.push(then, then, Some(Arc::new(d)));
    docs
}

fn tap_cfg() -> TapConfig {
    TapConfig {
        traefik: "172.31.254.66:8443".parse().unwrap(),
        header_timeout_ns: 5_000_000_000,
        warmup_ns: 0,
        max_per_provider: 1024,
        max_per_user: 128,
        max_per_client: 32,
    }
}

fn replay(name: &str, docs: &Docs) -> (Tap, String) {
    let mut t = Tap::new(tap_cfg());
    let f = std::fs::File::open(Path::new(DIR).join(name)).unwrap();
    let mut out = Vec::new();
    assert_eq!(tap::replay(&mut t, f, docs, &mut out), None, "{name}");
    (t, String::from_utf8(out).unwrap())
}

#[test]
fn shadow_diff_line_has_no_secrets() {
    let proxy = gocompat::proxyproto::header_v2_from_addrs(
        "100.64.0.7:40020".parse().unwrap(),
        "172.31.254.3:9001".parse().unwrap(),
    );
    let secrets: Vec<&[u8]> = vec![
        PEOPLE_KEY.as_bytes(),
        LINK_KEY.as_bytes(),
        BEARER.as_bytes(),
        &proxy,
        b"Authorization: Bearer",
        b"100.64.0.7",
        b"172.31.254.10",
    ];
    let mut all = String::new();

    // Status and vpn.json: Go's texts carrying the keys.
    let s = Scratch::new("secrets");
    let vpn = std::fs::read_to_string(Path::new(DIR).join("vpn.json"))
        .unwrap()
        .replace("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=", PEOPLE_KEY);
    std::fs::write(s.0.join("vpn.json"), vpn).unwrap();
    let now = SystemTime::now();
    std::fs::write(
        s.0.join("status.json"),
        status_json(
            now + Duration::from_secs(10),
            &format!("vpn.json: bad key {PEOPLE_KEY}"),
            &format!("tunnel: {LINK_KEY} Bearer {BEARER}"),
        ),
    )
    .unwrap();
    let env = env_for(&s.0, &[]);
    let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
    let addr: SocketAddrV4 = "172.31.254.250:9100".parse().unwrap();
    let hook = Hook {
        allowed: addr,
        calls: RefCell::new(Vec::new()),
        body: format!("# HELP wg_role_up {PEOPLE_KEY}\n# TYPE wg_role_up gauge\nwg_role_up{{role=\"edge\"}} 1\n# HELP wg_leak {BEARER}\n# TYPE wg_leak gauge\nwg_leak 1\n"),
    };
    let opts = Opts {
        go_metrics: Some(addr),
        rounds: Some(1),
        every: Duration::ZERO,
    };
    let clock = move || now + Duration::from_secs(60);
    let mut out = Vec::new();
    shadow::run(cfg, &opts, &hook, &clock, &|_| {}, &mut out);
    all.push_str(&String::from_utf8(out).unwrap());

    // The tap: an allow-side case whose stream carries the bearer.
    let (_, tap_out) = replay("edge_diffs.pcap", &fixture_docs());
    all.push_str(&tap_out);

    for kind in ["vpn_json", "status", "metrics", "edge"] {
        assert!(
            all.contains(&format!("SHADOW-DIFF {{\"kind\":\"{kind}\"")),
            "no {kind} diff in:\n{all}"
        );
    }
    for sec in &secrets {
        for f in forms(sec) {
            assert!(!all.contains(&f), "a secret in the output ({f:?}):\n{all}");
        }
    }
    for l in all.lines() {
        assert!(
            l.starts_with("shadow: ") || l.starts_with("SHADOW-DIFF {"),
            "line {l:?}"
        );
    }
}

/// The live driver's document history stays small however often vpn.json
/// is published (each entry may hold a document of up to 64 MiB), yet
/// reaches back to the oldest connection still waiting.
#[test]
fn tap_doc_history_stays_small() {
    let t0 = ns(at("2026-11-13T10:01:00Z"));
    let b = std::fs::read(Path::new(DIR).join("vpn.json")).unwrap();
    let d = Arc::new(
        wg::vpndoc::parse_at(
            &b,
            at("2026-11-13T10:01:00Z"),
            &wg::vpndoc::Reserved::default(),
        )
        .unwrap(),
    );
    let sec = 1_000_000_000i64;
    let mut docs = Docs::new();
    let mut t = Tap::new(tap_cfg());
    let mut out = Vec::new();
    // A connection opened at t0 that never sends its header yet.
    t.segment(
        t0,
        &wg::shadow::pcap::Segment {
            src: "172.31.254.10:50050".parse().unwrap(),
            dst: "172.31.254.3:9001".parse().unwrap(),
            seq: 1000,
            flags: wg::shadow::pcap::SYN,
            payload: &[],
        },
        &docs,
        &mut out,
    );
    // One publication every 100 ms for 10 min.
    let mut max = 0;
    for i in 0..6000i64 {
        let ts = t0 - 30 * sec + i * sec / 10;
        docs.push(ts, ts, Some(d.clone()));
        if ts > t0 {
            t.tick(ts, &docs, &mut out);
        }
        t.prune_docs(&mut docs, ts);
        max = max.max(docs.len());
    }
    // The reach (header timeout + window + slack + settle + band: 13 s) of
    // publications plus the one older entry kept; while the connection
    // waited (up to its live deadline, timeout + band + slack: 9 s) the
    // history reached back to it as well.
    assert!(max <= 221, "the history grew to {max} entries");
    assert!(
        docs.len() <= 131 && !docs.is_empty(),
        "the history kept {} entries once nothing waited",
        docs.len()
    );
    // While the connection waited, the entry in force at its SYN stayed.
    let mut docs = Docs::new();
    let mut t = Tap::new(tap_cfg());
    t.segment(
        t0,
        &wg::shadow::pcap::Segment {
            src: "172.31.254.10:50051".parse().unwrap(),
            dst: "172.31.254.3:9001".parse().unwrap(),
            seq: 1000,
            flags: wg::shadow::pcap::SYN,
            payload: &[],
        },
        &docs,
        &mut out,
    );
    docs.push(t0 - 60 * sec, t0 - 60 * sec, Some(d.clone()));
    for i in 1..=40i64 {
        docs.push(t0 + i * sec / 10, t0 + i * sec / 10, Some(d.clone()));
    }
    t.prune_docs(&mut docs, t0 + 4 * sec);
    assert_eq!(docs.len(), 41, "an entry the waiting connection needs went");

    // And by bytes: large documents push the oldest out; the latest
    // stays whatever its size.
    let mib = 1u64 << 20;
    let mut docs = Docs::new();
    for i in 0..10i64 {
        docs.push_sized(t0 + i, t0 + i, Some(d.clone()), 10 * mib);
        assert!(docs.bytes() <= tap::MAX_DOC_BYTES, "{}", docs.bytes());
    }
    assert_eq!(docs.len(), 3);
    docs.push_sized(t0 + 20, t0 + 20, Some(d.clone()), 64 * mib);
    assert_eq!((docs.len(), docs.bytes()), (1, 64 * mib));
}

/// A valid_until before 1677 (unix_ns saturates to i64::MIN) never
/// overflows the expiry band check.
#[test]
fn shadow_expiry_band_before_1677() {
    let s = Scratch::new("y1600");
    std::fs::write(
        s.0.join("vpn.json"),
        r#"{"version":2,"valid_until":"1600-01-01T00:00:00Z","builtin":null,"providers":[],"devices":[]}"#,
    )
    .unwrap();
    let now = SystemTime::now();
    std::fs::write(
        s.0.join("status.json"),
        status_json(now + Duration::from_secs(10), "", ""),
    )
    .unwrap();
    let env = env_for(&s.0, &[]);
    let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
    let opts = Opts {
        go_metrics: None,
        rounds: Some(1),
        every: Duration::ZERO,
    };
    let then = at("1599-12-31T23:00:00Z");
    let clock = move || then;
    let hook = Hook {
        allowed: "172.31.254.250:9100".parse().unwrap(),
        calls: RefCell::new(Vec::new()),
        body: String::new(),
    };
    let mut out = Vec::new();
    assert_eq!(shadow::run(cfg, &opts, &hook, &clock, &|_| {}, &mut out), 0);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("vpn.json version 1: rust accept"),
        "the 1600 document wasn't accepted, the band check not reached:\n{text}"
    );
}

#[test]
fn tap_header_only_snaplen() {
    let (t, out) = replay("edge_snaplen.pcap", &fixture_docs());
    let c = t.counts();
    assert_eq!(c.get("over_snaplen"), Some(&1), "{c:?}");
    assert_eq!(c.get("inconclusive.header_beyond_cap"), Some(&1), "{c:?}");
    assert_eq!(c.get("agree_closed.no_header"), Some(&1), "{c:?}");
    assert_eq!(t.max_stream_bytes(), wg::shadow::pcap::PAYLOAD_CAP, "{c:?}");
    for marker in ["BEYOND232", "OVERSNAP", "TTTT", "PPPP"] {
        assert!(!out.contains(marker));
    }
    // The decoder never yields more than the record holds, and a record
    // over the snaplen is never handed out.
    assert_eq!(wg::shadow::pcap::SNAPLEN, 14 + 60 + 60 + 232);
    let mut bytes = Vec::new();
    std::fs::File::open(Path::new(DIR).join("edge_snaplen.pcap"))
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let mut r = wg::shadow::pcap::Reader::new(bytes.as_slice()).unwrap();
    let mut over = 0;
    loop {
        match r.next_record() {
            wg::shadow::pcap::Next::Record(rec) => {
                assert!(rec.data.len() <= wg::shadow::pcap::SNAPLEN)
            }
            wg::shadow::pcap::Next::OverSnaplen => over += 1,
            wg::shadow::pcap::Next::End => break,
            wg::shadow::pcap::Next::Failed(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(over, 1);
    // A cut stream fails closed, never panics (24 bytes = the global
    // header alone: an empty capture).
    let mut t = Tap::new(tap_cfg());
    assert_eq!(
        tap::replay(&mut t, &bytes[..24], &fixture_docs(), &mut Vec::new()),
        None
    );
    for cut in [0, 10, 23, 30, 60, bytes.len() - 1] {
        let mut t = Tap::new(tap_cfg());
        let res = tap::replay(&mut t, &bytes[..cut], &fixture_docs(), &mut Vec::new());
        assert!(res.is_some(), "cut at {cut}");
    }
}

#[test]
fn tap_classifies_forwarded_and_closed() {
    let docs = fixture_docs();
    let (t, out) = replay("edge_ethernet.pcap", &docs);
    let want: BTreeMap<String, u64> = [
        ("agree_forwarded", 2),
        ("agree_closed.not_in_map", 1),
        ("agree_closed.wrong_gateway", 1),
        ("builtin.agree_forwarded", 1),
        ("malformed", 1),
        ("over_snaplen", 1),
        ("dropped.proxy_port", 1),
        ("dropped.udp", 2),
        ("proxy_header.agrees", 3),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), *v))
    .collect();
    assert_eq!(t.counts(), &want, "{}", t.summary_line());
    assert!(!out.contains("SHADOW-DIFF"), "{out}");

    // The same connections from what `tcpdump -i any` writes: SLL2 (ns
    // timestamps) and, on older libpcap builds, SLL (113).
    for name in ["edge_sll2.pcap", "edge_sll.pcap"] {
        let (t, out) = replay(name, &docs);
        let want: BTreeMap<String, u64> = [
            ("agree_forwarded", 2),
            ("agree_closed.not_in_map", 1),
            ("agree_closed.wrong_gateway", 1),
            ("dropped.udp", 1),
            ("proxy_header.agrees", 2),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
        assert_eq!(t.counts(), &want, "{name}: {}", t.summary_line());
        assert!(!out.contains("SHADOW-DIFF"), "{name}: {out}");
    }
    let mut sll = std::fs::read(Path::new(DIR).join("edge_sll.pcap")).unwrap();
    assert_eq!(
        u32::from_le_bytes(sll[20..24].try_into().unwrap()),
        wg::shadow::pcap::LINKTYPE_LINUX_SLL
    );

    // Go's PROXY header to Traefik in another shape than Rust's: still
    // the client's forward, plus one proxy_header line naming the fields
    // (hashed values, never the header bytes).
    let (t, out) = replay("edge_proxyhdr.pcap", &docs);
    let c = t.counts();
    assert_eq!(c.get("agree_forwarded"), Some(&2), "{c:?}");
    assert_eq!(c.get("proxy_header.differs"), Some(&1), "{c:?}");
    assert_eq!(c.get("proxy_header.agrees"), Some(&1), "{c:?}");
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("SHADOW-DIFF"))
        .collect();
    let sha = |v: &str| wg::shadow::sha_hex(v.as_bytes());
    assert_eq!(
        lines,
        vec![format!(
            "SHADOW-DIFF {{\"kind\":\"proxy_header\",\"port\":null,\"go\":\"sent\",\"rust\":\"expected\",\"names\":[\"version\",\"destination\"],\"sha256\":{{\"version\":{{\"go\":\"{}\",\"rust\":\"{}\"}},\"destination\":{{\"go\":\"{}\",\"rust\":\"{}\"}}}}}}",
            sha("1"),
            sha("2"),
            sha("172.31.254.99:8443"),
            sha("172.31.254.66:8443")
        )
        .as_str()],
        "{out}"
    );
    assert!(!out.contains("172.31.254"), "{out}");
    // A capture with an unknown link type is refused whole.
    sll[20] = 0x99;
    let mut t = Tap::new(tap_cfg());
    assert!(tap::replay(&mut t, sll.as_slice(), &docs, &mut Vec::new()).is_some());

    // Both sides of a difference are reported, each one line.
    let (t, out) = replay("edge_diffs.pcap", &docs);
    let c = t.counts();
    assert_eq!(c.get("allow_side"), Some(&1), "{c:?}");
    assert_eq!(c.get("deny_side.not_in_map"), Some(&1), "{c:?}");
    // Decision order: the allow side settles only after its window.
    let mut lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("SHADOW-DIFF"))
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            r#"SHADOW-DIFF {"kind":"edge","port":9001,"go":"closed","rust":"admit","side":"allow","names":["outcome"],"sha256":{}}"#,
            r#"SHADOW-DIFF {"kind":"edge","port":9001,"go":"forwarded","rust":"not_in_map","side":"deny","names":["outcome"],"sha256":{}}"#,
        ]
    );

    // The cap state unknown (the tap just started): the allow side is
    // inconclusive, never a diff.
    let mut cfg = tap_cfg();
    cfg.warmup_ns = 3_600_000_000_000;
    let mut t = Tap::new(cfg);
    let mut out = Vec::new();
    tap::replay(
        &mut t,
        std::fs::File::open(Path::new(DIR).join("edge_diffs.pcap")).unwrap(),
        &docs,
        &mut out,
    );
    assert_eq!(
        t.counts().get("inconclusive.caps_unknown"),
        Some(&1),
        "{:?}",
        t.counts()
    );
    assert_eq!(t.counts().get("allow_side"), None);

    // A document change within 2 s: every edge case inconclusive.
    let mut changed = docs.clone();
    let t0 = ns(at("2026-11-13T10:01:00Z"));
    let b = std::fs::read(Path::new(DIR).join("vpn.json")).unwrap();
    let d = wg::vpndoc::parse_at(
        &b,
        at("2026-11-13T10:01:00Z"),
        &wg::vpndoc::Reserved::default(),
    )
    .unwrap();
    changed.push(t0 + 500_000_000, t0 + 1_000_000_000, Some(Arc::new(d)));
    let (t, out) = replay("edge_ethernet.pcap", &changed);
    let c = t.counts();
    assert_eq!(c.get("inconclusive.doc_change"), Some(&4), "{c:?}");
    assert_eq!(c.get("builtin.inconclusive.doc_change"), Some(&1), "{c:?}");
    assert!(!c.keys().any(|k| k.starts_with("agree")), "{c:?}");
    assert!(!out.contains("SHADOW-DIFF"));
}
