//! Task M: the process-wide memory governor under real load, the server
//! in its own `--memory 128m` container and the load in a second one that
//! shares its network namespace (so the load's own memory and sockets are
//! charged to the load's cgroup, never to the server's). Both tests are
//! ignored; run them by hand (PORTING "Memory governor (Task M)"):
//!
//! ```text
//! docker run -d --name wg-sat --rm --network none --memory 128m --memory-swap 128m \
//!   --ulimit nofile=65536 -v <target>:/target:ro -v <dir>:/x <image> \
//!   /target/release/deps/saturation-<hash> saturation_server \
//!   --ignored --nocapture --test-threads 1
//! docker run --rm --network container:wg-sat --ulimit nofile=65536 \
//!   -v <target>:/target:ro -v <dir>:/x -e SAT_MODE=<mode> <image> \
//!   /target/release/deps/saturation-<hash> saturation_load \
//!   --ignored --nocapture --test-threads 1
//! docker wait wg-sat   # the server's exit status
//! ```
//!
//! `SAT_MODE`: `link` (the link alone at its 3072 streams), `people` (the
//! people netstack alone at its 40 MiB), `edge` (the edge alone: its 2816
//! session slots, then 2048 at the header stage), `all` (the three at
//! once, each asking past its own bounds: the governor refuses). `SAT_FILL`
//! (bytes, default 16384): what each end writes into every admitted
//! stream and never reads, so the buffers are resident. `SAT_LINK`: the
//! link mode's stream count (default 3072). The results: PORTING "Memory
//! governor (Task M)".
//!
//! The server (all three roles of one `serve`, the edge caps raised by
//! env, the link's stream limits by `set_limits`, its control CONNECT on
//! 127.0.0.1:3128) samples its cgroup's `memory.current`, and once the
//! load is done prints and checks `memory.events` (`oom_kill 0`) and
//! `memory.peak`. The load checks every refusal's form, the governor's
//! counters on `/metrics`, that the process still serves afterwards and
//! that every charge comes back.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use wg::netstack::NetConfig;
use wg::tunnel::{self, PeerConfig, Stack, StackConfig};

#[path = "support/serve.rs"]
mod support;
use support::{base_env, hooks, new_key, pub_of, start, TempDir};
#[path = "support/cgroup.rs"]
mod cgroup;

const PEOPLE_PORT: u16 = 51820;
const LINK_PORT: u16 = 51821;
const CONTROL: &str = "127.0.0.1:3128";
const METRICS: &str = "127.0.0.1:9100";
const TRAEFIK: &str = "127.0.0.1:8443";
const EDGE_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
/// Hook providers, one per edge port (9001–9047).
const PROVIDERS: u16 = 47;
const CAP: &str = "4096";
/// The people clients' first address (alice's devices 10.213.0.5..).
const PEOPLE_IP: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 5);
/// People client devices carrying the load: spread over them so that no
/// device passes the people netstack's per-source cap
/// (`ESTABLISHED_PER_SOURCE`, people-per-source-cap): 1500 sessions at
/// most, 188 per device.
const PEOPLE_CLIENTS: u8 = 8;
/// One more device that carries no load: the check after the release
/// dials from it, since the loaded devices' server sockets count against
/// their cap until freed (closing / orphaned, up to the 60 s linger).
const PEOPLE_DEVICES: u8 = PEOPLE_CLIENTS + 1;

fn people_ip(k: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(PEOPLE_IP) + u32::from(k))
}
const PEOPLE_SERVER: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 1);
const WORKER_IP: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 10);
const LINK_IP: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 1);

fn sat_dir() -> PathBuf {
    PathBuf::from(std::env::var("SAT_DIR").unwrap_or_else(|_| "/x".into()))
}

fn rfc(t: SystemTime) -> String {
    gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(t))
}

fn provider_device(i: u16) -> Ipv4Addr {
    Ipv4Addr::new(100, 64, i as u8, 10)
}

/// The vpn.json: the built-in role (the people clients at 10.213.0.5..,
/// alice's devices d1..) and 47 hook providers p1..p47 on edge ports
/// 9001.., gateway 127.0.0.1, each with one device 100.64.<i>.10 of user
/// u<i>.
fn vpn_doc(server_pub: &str, peer_pubs: &[String]) -> String {
    let now = SystemTime::now();
    let until = rfc(now + Duration::from_secs(3600));
    let refreshed = rfc(now - Duration::from_secs(10));
    // vpn.json allows at most 30 min between the two: a run takes less.
    let stale_after = rfc(now + Duration::from_secs(25 * 60));
    let (peers, people) = people_entries(peer_pubs);
    let mut provs = String::new();
    let mut devs = String::new();
    for i in 1..=PROVIDERS {
        provs.push_str(&format!(
            r#",{{"id":"p{i}","source":"hook","label":"t","ranges":["100.64.{i}.0/24"],"edge_port":{},"gateway_ip":"127.0.0.1","refreshed_at":"{refreshed}","stale_after":"{stale_after}","stale":false}}"#,
            9000 + i
        ));
        devs.push_str(&format!(
            r#",{{"ip":"{}","provider":"p{i}","user":"u{i}","device_id":"p{i}:1","name":"d{i}","expires":null}}"#,
            provider_device(i)
        ));
    }
    format!(
        r#"{{"version":2,"valid_until":"{until}",
 "builtin":{{"subnet":"10.213.0.0/22","server_public_key":"{server_pub}","domains":[],
  "peers":[{peers}]}},
 "providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}}{provs}],
 "devices":[{people}{devs}]}}"#
    )
}

/// The built-in peers and alice's devices for `peer_pubs`
/// (10.213.0.5.., d1..).
fn people_entries(peer_pubs: &[String]) -> (String, String) {
    let mut peers = Vec::new();
    let mut devices = Vec::new();
    for (k, p) in peer_pubs.iter().enumerate() {
        let ip = people_ip(k as u8);
        let d = k + 1;
        peers.push(format!(
            r#"{{"ip":"{ip}","public_key":"{p}","device_id":"d{d}","expires":null}}"#
        ));
        devices.push(format!(
            r#"{{"ip":"{ip}","provider":"builtin","user":"alice","device_id":"d{d}","name":"p{d}","expires":null}}"#
        ));
    }
    (peers.join(","), devices.join(","))
}

fn link_doc(worker: [u8; 32]) -> String {
    format!(
        r#"{{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[{{"id":"w1","public_key":"{}","ip":"{WORKER_IP}","state":"ready"}}],"relays":[]}}"#,
        wg::gocompat::base64::std_encode(&worker)
    )
}

fn key_of(s: &str) -> [u8; 32] {
    wg::vpndoc::parse_key(s).unwrap()
}

fn cgroup_file(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/fs/cgroup/{name}")).ok()
}

fn mib(b: u64) -> String {
    format!("{:.2} MiB", b as f64 / 1_048_576.0)
}

/// The server side: one `serve` with the three roles; see the module docs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Task M: the saturation run's server, alone in a --memory 128m container (module docs)"]
async fn saturation_server() {
    let x = sat_dir();
    let dir = TempDir::new();
    let (srv, lk, wk) = (new_key(), new_key(), new_key());
    let clis: Vec<_> = (0..PEOPLE_DEVICES).map(|_| new_key()).collect();
    let cli_pubs: Vec<String> = clis.iter().map(pub_of).collect();
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv)),
    )
    .unwrap();
    std::fs::write(
        dir.path("link.key"),
        format!("{}\n", tunnel::key_string(&lk)),
    )
    .unwrap();
    std::fs::write(dir.path("vpn.json"), vpn_doc(&pub_of(&srv), &cli_pubs)).unwrap();
    let wpub = tunnel::public_key_of(&wk).unwrap();
    std::fs::write(dir.path("link.json"), link_doc(wpub)).unwrap();
    let mut env = base_env(&dir);
    for (k, v) in [
        ("WG_PEOPLE", "on".to_string()),
        ("WG_PORT", PEOPLE_PORT.to_string()),
        ("WG_TRAEFIK", TRAEFIK.to_string()),
        ("WG_EDGE_ADDR", EDGE_ADDR.to_string()),
        ("WG_EDGE_MAX_PER_PROVIDER", CAP.to_string()),
        ("WG_EDGE_MAX_PER_USER", CAP.to_string()),
        ("WG_EDGE_MAX_PER_CLIENT", CAP.to_string()),
        ("WG_EDGE_PRESSURE_IDLE", "1h".to_string()),
        ("WG_LINK", "on".to_string()),
        ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
        ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
        ("WG_LINK_PORT", LINK_PORT.to_string()),
        ("WG_LINK_CONTROL_ADDR", support::LINK_CONTROL.to_string()),
        ("WG_LINK_DATA_ADDR", support::LINK_DATA.to_string()),
    ] {
        env.insert(k.to_string(), v);
    }
    let mln = TcpListener::bind(METRICS).await.unwrap();
    let run = start(&env, hooks(None, Duration::from_secs(1)), Some(mln));

    // The link: its stream limits past the netstack's 3072 dials (its own
    // ceiling), its control CONNECT on loopback (config refuses loopback
    // for the role's own listeners).
    let deadline = Instant::now() + Duration::from_secs(30);
    let link = loop {
        if let Some(l) = run
            .state
            .link_role()
            .and_then(|r| r.link().cloned())
            .filter(|l| l.peers().len() == 1)
        {
            break l;
        }
        assert!(Instant::now() < deadline, "the link role never loaded w1");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    link.set_limits(wg::link::Limits {
        max_control_streams: 8192,
        max_control_per_peer: 8192,
        ..link.limits()
    });
    let cl = TcpListener::bind(CONTROL).await.unwrap();
    let l2 = link.clone();
    tokio::spawn(async move { l2.serve_control(cl).await });

    let peak = Arc::new(AtomicU64::new(0));
    let p2 = peak.clone();
    tokio::spawn(async move {
        // The highest reading of each second, printed (an OOM kill
        // leaves the last ones in the log).
        let mut top = cgroup::Mem::default();
        let mut tick = Instant::now();
        loop {
            if let Some(m) = cgroup::read() {
                p2.fetch_max(m.current, Ordering::Relaxed);
                if m.current > top.current {
                    top = m;
                }
            }
            if tick.elapsed() >= Duration::from_secs(1) {
                if top.current > 0 {
                    println!("{}", cgroup::show("SAT server second", top));
                }
                top = cgroup::Mem::default();
                tick = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let cli_lines: String = clis
        .iter()
        .enumerate()
        .map(|(k, c)| format!("cli{k}={}\n", tunnel::key_string(c)))
        .collect();
    std::fs::write(
        x.join("keys"),
        format!(
            "{cli_lines}worker={}\npeople_pub={}\nlink_pub={}\n",
            tunnel::key_string(&wk),
            pub_of(&srv),
            pub_of(&lk)
        ),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    if let Some(m) = cgroup::read() {
        println!("{}", cgroup::show("SAT server idle", m));
    }
    std::fs::write(x.join("ready"), b"1").unwrap();
    println!("SAT server ready, limit {:?}", cgroup::limit());

    let deadline = Instant::now() + Duration::from_secs(1200);
    while !x.join("done").exists() {
        assert!(Instant::now() < deadline, "the load never finished");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let g = run.state.governor().clone();
    let events = cgroup_file("memory.events").unwrap_or_default();
    let kernel_peak = cgroup_file("memory.peak").unwrap_or_default();
    println!(
        "SAT server memory.events: {}",
        events.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    println!(
        "SAT server peak: sampled memory.current {}, memory.peak {}",
        mib(peak.load(Ordering::Relaxed)),
        kernel_peak
            .trim()
            .parse::<u64>()
            .map(mib)
            .unwrap_or_else(|_| "n/a".into())
    );
    if let Some(m) = cgroup::read() {
        println!("{}", cgroup::show("SAT server after", m));
    }
    for r in wg::governor::Role::ALL {
        println!(
            "SAT server governor {}: {} B now, {} refused",
            r.as_str(),
            g.used(r),
            g.refused(r)
        );
    }
    let oom_kill = events
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill "))
        .map(|v| v.trim().parse::<u64>().unwrap())
        .expect("memory.events has oom_kill");
    assert_eq!(oom_kill, 0, "memory.events: {events}");
    run.stop().await;
    println!("SAT server PASS");
}

// --- the load ---

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    /// Admitted: the far end's first byte came through.
    Admitted,
    /// Closed by the server with a FIN.
    Fin,
    /// Reset by the server.
    Rst,
    /// The link's 502.
    Refused502,
    /// A netstack dial refused or timed out.
    DialFailed,
    /// Held without a byte (a header-stage staller still waiting).
    Held,
    /// Anything else: a failure of the run.
    Other,
}

#[derive(Default)]
struct Tally(Mutex<BTreeMap<(&'static str, End), usize>>);

impl Tally {
    fn add(&self, what: &'static str, e: End) {
        *self.0.lock().unwrap().entry((what, e)).or_insert(0) += 1;
    }
    fn get(&self, what: &'static str, e: End) -> usize {
        self.0.lock().unwrap().get(&(what, e)).copied().unwrap_or(0)
    }
    fn print(&self) {
        for ((w, e), n) in self.0.lock().unwrap().iter() {
            println!("SAT load {w}: {e:?} {n}");
        }
    }
}

/// Every held stream (kept unread until the release).
type Held = Arc<Mutex<Vec<Box<dyn std::any::Any + Send>>>>;

/// Prints an unexpected error, the first few of each kind.
fn note(what: &str, e: &std::io::Error) {
    static SEEN: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());
    let k = format!("{what}: {:?}", e.kind());
    let mut s = SEEN.lock().unwrap();
    let n = s.entry(k.clone()).or_insert(0);
    *n += 1;
    if *n <= 3 {
        println!("SAT load: {k} ({e})");
    }
}

/// The first byte from the far end within `wait`: Admitted, or how the
/// server ended it.
async fn first_byte<S: AsyncRead + Unpin>(s: &mut S, wait: Duration) -> End {
    let mut b = [0u8; 1];
    match tokio::time::timeout(wait, s.read(&mut b)).await {
        Ok(Ok(1)) => End::Admitted,
        Ok(Ok(_)) => End::Fin,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionReset => End::Rst,
        Ok(Err(e)) => {
            note("a read", &e);
            End::Other
        }
        Err(_) => End::Held,
    }
}

async fn fill<S: AsyncWrite + Unpin>(s: &mut S, n: usize) {
    if n > 0 {
        let _ = tokio::time::timeout(Duration::from_secs(2), s.write_all(&vec![7u8; n])).await;
    }
}

fn fill_size() -> usize {
    std::env::var("SAT_FILL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16384)
}

/// The fake Traefik: accepts, writes `fill`, never reads.
async fn fake_traefik(held: Held, fill_n: usize) {
    let ln = TcpListener::bind(TRAEFIK).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = ln.accept().await {
            let held = held.clone();
            tokio::spawn(async move {
                fill(&mut c, fill_n.max(1)).await;
                held.lock().unwrap().push(Box::new(c));
            });
        }
    });
}

fn netcfg() -> NetConfig {
    NetConfig {
        tcp_sockets: 20_000,
        buffer_budget: 1 << 30,
        dial_buffer: 16 * 1024,
        per_source: None,
        rx_boost: 0,
        rx_boost_budget: 0,
    }
}

fn client_stack(
    key: [u8; 32],
    addr: Ipv4Addr,
    peer: [u8; 32],
    peer_ip: Ipv4Addr,
    port: u16,
) -> Arc<Stack> {
    let s = Stack::new(StackConfig {
        private_key: zeroize::Zeroizing::new(key),
        listen_port: 0,
        address: addr,
        mtu: 1280,
    })
    .unwrap();
    s.attach_netstack(netcfg()).unwrap();
    s.sync_peers(&[PeerConfig {
        public_key: peer,
        ip: peer_ip,
        endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        keepalive: 1,
    }])
    .unwrap();
    Arc::new(s)
}

async fn wait_handshake(s: &Stack, peer: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !s
        .peer_stats()
        .get(peer)
        .is_some_and(|p| p.handshake.is_some())
    {
        assert!(Instant::now() < deadline, "no handshake with {peer}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn metrics() -> BTreeMap<String, f64> {
    let mut c = TcpStream::connect(METRICS).await.unwrap();
    c.write_all(b"GET /metrics HTTP/1.1\r\nHost: wg\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out)
        .lines()
        .filter(|l| l.starts_with("wg_governor_"))
        .filter_map(|l| {
            let (k, v) = l.rsplit_once(' ')?;
            Some((k.to_string(), v.parse().ok()?))
        })
        .collect()
}

fn gauge(m: &BTreeMap<String, f64>, k: &str) -> f64 {
    m.get(k).copied().unwrap_or(-1.0)
}

/// `n` link control CONNECTs, each held with `fill` written both ways.
async fn link_load(n: usize, retries: usize, tally: Arc<Tally>, held: Held, fill_n: usize) {
    let sem = Arc::new(Semaphore::new(128));
    let mut js = JoinSet::new();
    for _ in 0..n {
        let (sem, tally, held) = (sem.clone(), tally.clone(), held.clone());
        js.spawn(async move {
            let _p = sem.acquire_owned().await.unwrap();
            // The worker's netstack keeps 8 listening sockets a port: a
            // burst past them is reset there and the link answers 502
            // `dial`. That is the load's own limit, so with the link
            // alone a 502 is tried again (up to `retries` times); the
            // governor's refusals are read on /metrics.
            let mut e = link_one(&held, fill_n).await;
            for _ in 0..retries {
                if e != End::Refused502 {
                    break;
                }
                tally.add("link_502_retried", End::Refused502);
                tokio::time::sleep(Duration::from_millis(100)).await;
                e = link_one(&held, fill_n).await;
            }
            tally.add("link", e);
        });
    }
    while js.join_next().await.is_some() {}
}

async fn link_one(held: &Held, fill_n: usize) -> End {
    let Ok(mut c) = TcpStream::connect(CONTROL).await else {
        return End::Other;
    };
    if c.write_all(b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n")
        .await
        .is_err()
    {
        return End::Other;
    }
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    let deadline = Instant::now() + Duration::from_secs(30);
    while !head.ends_with(b"\r\n\r\n") {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, c.read(&mut b)).await {
            Ok(Ok(1)) => head.push(b[0]),
            _ => return End::Other,
        }
    }
    if head.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n") {
        return End::Refused502;
    }
    if head != b"HTTP/1.1 200 Connection established\r\n\r\n" {
        return End::Other;
    }
    fill(&mut c, fill_n).await;
    let e = first_byte(&mut c, Duration::from_secs(30)).await;
    held.lock().unwrap().push(Box::new(c));
    e
}

/// The worker: 10.214.0.10 with 7443 accepting, writing `fill`, never
/// reading.
async fn worker(key: [u8; 32], link_pub: [u8; 32], held: Held, fill_n: usize) -> Arc<Stack> {
    let s = client_stack(key, WORKER_IP, link_pub, LINK_IP, LINK_PORT);
    let ln = s.listen_tcp(7443).unwrap();
    tokio::spawn(async move {
        while let Ok(mut c) = ln.accept().await {
            let held = held.clone();
            tokio::spawn(async move {
                fill(&mut c, fill_n.max(1)).await;
                held.lock().unwrap().push(Box::new(c));
            });
        }
    });
    wait_handshake(&s, &tunnel::key_string(&link_pub)).await;
    s
}

/// `n443` people sessions (through the built-in edge to the fake
/// Traefik) and `n80` keep-alive requests to port 80, all held, spread
/// round robin over the client devices `clis`.
async fn people_load(
    clis: Vec<Arc<Stack>>,
    n443: usize,
    n80: usize,
    tally: Arc<Tally>,
    held: Held,
    fill_n: usize,
) {
    let sem = Arc::new(Semaphore::new(64));
    let mut js = JoinSet::new();
    for i in 0..n443 + n80 {
        let cli = clis[i % clis.len()].clone();
        let (sem, tally, held) = (sem.clone(), tally.clone(), held.clone());
        js.spawn(async move {
            let _p = sem.acquire_owned().await.unwrap();
            let port = if i < n443 { 443 } else { 80 };
            let to = SocketAddrV4::new(PEOPLE_SERVER, port);
            let mut c = match cli.dial_tcp(to, Duration::from_secs(5)).await {
                Ok(c) => c,
                Err(_) => {
                    tally.add(
                        if port == 443 { "people443" } else { "people80" },
                        End::DialFailed,
                    );
                    return;
                }
            };
            let e = if port == 443 {
                let e = first_byte(&mut c, Duration::from_secs(20)).await;
                if e == End::Admitted {
                    fill(&mut c, fill_n).await;
                }
                e
            } else {
                let req = b"GET /x HTTP/1.1\r\nHost: app.example.org\r\n\r\n";
                if c.write_all(req).await.is_err() {
                    End::Other
                } else {
                    first_byte(&mut c, Duration::from_secs(20)).await
                }
            };
            tally.add(if port == 443 { "people443" } else { "people80" }, e);
            held.lock().unwrap().push(Box::new(c));
        });
    }
    while js.join_next().await.is_some() {}
}

/// A gateway connection to provider `i`'s edge port (from 127.0.0.1, its
/// gateway address).
async fn edge_conn(i: u16) -> std::io::Result<TcpStream> {
    // The edge ports listen on WG_VPN_ADDR (base_env: 127.0.0.1).
    TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9000 + i)).await
}

/// `per` sessions on each of the 47 providers, each held.
async fn edge_sessions(per: usize, tally: Arc<Tally>, held: Held, fill_n: usize) {
    let sem = Arc::new(Semaphore::new(128));
    let mut js = JoinSet::new();
    for k in 0..per {
        for i in 1..=PROVIDERS {
            let (sem, tally, held) = (sem.clone(), tally.clone(), held.clone());
            js.spawn(async move {
                let _p = sem.acquire_owned().await.unwrap();
                let sport = 10_000 + k as u16;
                let Ok(mut c) = edge_conn(i).await else {
                    tally.add("edge_session", End::Other);
                    return;
                };
                let hdr = gocompat::proxyproto::header_v2_from_addrs(
                    SocketAddr::V4(SocketAddrV4::new(provider_device(i), sport)),
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 31, 254, 3), 9000 + i)),
                );
                if c.write_all(&hdr).await.is_err() {
                    tally.add("edge_session", End::Rst);
                    return;
                }
                // Filled once admitted: unread bytes at a refusal's close
                // would turn its FIN into the kernel's RST.
                let e = first_byte(&mut c, Duration::from_secs(20)).await;
                if e == End::Admitted {
                    fill(&mut c, fill_n).await;
                }
                tally.add("edge_session", e);
                held.lock().unwrap().push(Box::new(c));
            });
        }
    }
    while js.join_next().await.is_some() {}
}

/// `per` connections on each provider that send nothing (the header
/// stage); after `settle`, each is held or was reset.
async fn edge_stallers(per: usize, tally: Arc<Tally>, held: Held) {
    let mut conns = Vec::new();
    let sem = Arc::new(Semaphore::new(256));
    let mut js = JoinSet::new();
    for _ in 0..per {
        for i in 1..=PROVIDERS {
            let sem = sem.clone();
            js.spawn(async move {
                let _p = sem.acquire_owned().await.unwrap();
                edge_conn(i).await
            });
        }
    }
    while let Some(r) = js.join_next().await {
        match r.unwrap() {
            Ok(c) => conns.push(c),
            // The stage's refusal (SO_LINGER 0) can come before the
            // connect is polled: its RST is then the connect's error.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => tally.add("edge_stage", End::Rst),
            Err(e) => {
                note("a staller's connect", &e);
                tally.add("edge_stage", End::Other)
            }
        }
    }
    // Every one checked at once, well inside the 5 s header timeout (a
    // staller is reset `slow_header` at it).
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let mut js = JoinSet::new();
    for mut c in conns {
        let (tally, held) = (tally.clone(), held.clone());
        js.spawn(async move {
            let e = first_byte(&mut c, Duration::from_millis(300)).await;
            tally.add("edge_stage", e);
            held.lock().unwrap().push(Box::new(c));
        });
    }
    while js.join_next().await.is_some() {}
}

/// After the release: the process still serves each role.
async fn still_serving(cli: &Stack, fill_n: usize) -> (bool, bool, bool) {
    let held: Held = Arc::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut l, mut p, mut e) = (false, false, false);
    while Instant::now() < deadline && !(l && p && e) {
        if !l {
            l = link_one(&held, fill_n).await == End::Admitted;
        }
        if !p {
            if let Ok(mut c) = cli
                .dial_tcp(SocketAddrV4::new(PEOPLE_SERVER, 80), Duration::from_secs(3))
                .await
            {
                let _ = c
                    .write_all(
                        b"GET /x HTTP/1.1\r\nHost: app.example.org\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let mut out = Vec::new();
                let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
                p = out.starts_with(b"HTTP/1.1 3");
            }
        }
        if !e {
            match edge_conn(1).await {
                Ok(mut c) => {
                    let hdr = gocompat::proxyproto::header_v2_from_addrs(
                        SocketAddr::V4(SocketAddrV4::new(provider_device(1), 40_000)),
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 31, 254, 3), 9001)),
                    );
                    let _ = c.write_all(&hdr).await;
                    let end = first_byte(&mut c, Duration::from_secs(10)).await;
                    e = end == End::Admitted;
                    if !e {
                        println!("SAT load: an edge session after the release: {end:?}");
                    }
                }
                Err(err) => println!("SAT load: an edge connection after the release: {err}"),
            }
        }
        if !(l && p && e) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    (l, p, e)
}

/// The load side; see the module docs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Task M: the saturation run's load, in the server's network namespace (module docs)"]
async fn saturation_load() {
    /// Tells the server the load is over, however the load ends.
    struct Done(PathBuf);
    impl Drop for Done {
        fn drop(&mut self) {
            let _ = std::fs::write(self.0.join("done"), b"1");
        }
    }
    let x = sat_dir();
    let done = Done(x.clone());
    let mode = std::env::var("SAT_MODE").unwrap_or_else(|_| "all".into());
    let fill_n = fill_size();
    let deadline = Instant::now() + Duration::from_secs(120);
    while !x.join("ready").exists() {
        assert!(Instant::now() < deadline, "the server never got ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let keys: BTreeMap<String, String> = std::fs::read_to_string(x.join("keys"))
        .unwrap()
        .lines()
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();
    let held: Held = Arc::default();
    let tally = Arc::new(Tally::default());
    fake_traefik(held.clone(), fill_n).await;
    let people_pub = key_of(&keys["people_pub"]);
    let link_pub = key_of(&keys["link_pub"]);
    let mut clis = Vec::new();
    for k in 0..PEOPLE_DEVICES {
        let c = client_stack(
            key_of(&keys[&format!("cli{k}")]),
            people_ip(k),
            people_pub,
            PEOPLE_SERVER,
            PEOPLE_PORT,
        );
        wait_handshake(&c, &keys["people_pub"]).await;
        clis.push(c);
    }
    // The last device carries no load: the check after the release.
    let cli = clis.pop().unwrap();
    assert_eq!(clis.len(), usize::from(PEOPLE_CLIENTS));
    let w = worker(key_of(&keys["worker"]), link_pub, held.clone(), fill_n).await;
    println!("SAT load: mode {mode}, fill {fill_n} B, tunnels up");

    let (link_n, p443, p80, edge_per, stall_per) = match mode.as_str() {
        "link" => (
            std::env::var("SAT_LINK")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3072),
            0,
            0,
            0,
            0,
        ),
        "people" => (0, 1040, 400, 0, 0),
        "edge" => (0, 16, 0, 60, 44),
        "all" => (3300, 1100, 400, 64, 47),
        m => panic!("SAT_MODE {m}"),
    };
    let t0 = Instant::now();
    let mut js = JoinSet::new();
    let retries = if mode == "link" { 20 } else { 0 };
    js.spawn(link_load(
        link_n,
        retries,
        tally.clone(),
        held.clone(),
        fill_n,
    ));
    js.spawn(people_load(
        clis.clone(),
        p443,
        p80,
        tally.clone(),
        held.clone(),
        fill_n,
    ));
    js.spawn(edge_sessions(edge_per, tally.clone(), held.clone(), fill_n));
    while js.join_next().await.is_some() {}
    println!(
        "SAT load: streams and sessions open after {:?}",
        t0.elapsed()
    );
    let full = metrics().await;
    edge_stallers(stall_per, tally.clone(), held.clone()).await;
    let stage = metrics().await;
    tally.print();
    for (k, v) in &stage {
        println!("SAT load metrics at the peak: {k} {v}");
    }

    // The release, then the checks that need it.
    held.lock().unwrap().clear();
    let (l, p, e) = still_serving(&cli, fill_n).await;
    // The far ends of those checks (held by the fake Traefik and the
    // worker, which never close) go too.
    held.lock().unwrap().clear();
    println!("SAT load still serving: link {l}, people {p}, edge {e}");
    let mut back = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        back = metrics().await;
        if gauge(&back, "wg_governor_shared_bytes") == 0.0
            && gauge(&back, r#"wg_governor_bytes{role="link"}"#) == 0.0
            && gauge(&back, r#"wg_governor_bytes{role="edge"}"#) == 0.0
        {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for (k, v) in &back {
        println!("SAT load metrics after the release: {k} {v}");
    }
    drop(done);
    drop(w);

    // Every attempt ended in its role's form (no hang, no other reply).
    let refused = |r: &str| {
        gauge(
            &stage,
            &format!(r#"wg_governor_refused_total{{role="{r}"}}"#),
        )
    };
    let mut fails = Vec::new();
    for (what, forms) in [
        ("link", &[End::Admitted, End::Refused502][..]),
        (
            "people443",
            &[End::Admitted, End::DialFailed, End::Fin, End::Rst][..],
        ),
        (
            "people80",
            &[End::Admitted, End::DialFailed, End::Fin, End::Rst][..],
        ),
        ("edge_session", &[End::Admitted, End::Fin][..]),
        ("edge_stage", &[End::Held, End::Rst][..]),
    ] {
        for e in [
            End::Admitted,
            End::Fin,
            End::Rst,
            End::Refused502,
            End::DialFailed,
            End::Held,
            End::Other,
        ] {
            if !forms.contains(&e) && tally.get(what, e) > 0 {
                fails.push(format!("{what}: {} ended {e:?}", tally.get(what, e)));
            }
        }
    }
    if !(l && p && e) {
        fails.push(format!(
            "not serving after the release: link {l}, people {p}, edge {e}"
        ));
    }
    if gauge(&back, "wg_governor_shared_bytes") != 0.0
        || gauge(&back, r#"wg_governor_bytes{role="link"}"#) != 0.0
        || gauge(&back, r#"wg_governor_bytes{role="edge"}"#) != 0.0
    {
        fails.push("charges not back after the release".into());
    }
    match mode.as_str() {
        "link" => {
            if tally.get("link", End::Admitted) != 3072 || refused("link") != 0.0 {
                fails.push("the link alone didn't reach 3072 streams unrefused".into());
            }
        }
        "people" => {
            let b = gauge(&full, r#"wg_governor_bytes{role="people"}"#);
            if b < (40 << 20) as f64 || refused("people") != 0.0 || refused("edge") != 0.0 {
                fails.push(format!(
                    "the people netstack alone didn't reach 40 MiB unrefused ({b} B)"
                ));
            }
        }
        "edge" => {
            let s =
                tally.get("edge_session", End::Admitted) + tally.get("people443", End::Admitted);
            let h = tally.get("edge_stage", End::Held);
            if s != 2816 || h != 2048 || refused("edge") != 0.0 {
                fails.push(format!(
                    "the edge alone: {s} sessions (2816), {h} at the header stage (2048)"
                ));
            }
        }
        _ => {
            let total = refused("link") + refused("people") + refused("edge");
            if total <= 0.0 {
                fails.push("saturation: the governor refused nothing".into());
            }
        }
    }
    assert!(fails.is_empty(), "SAT load FAIL: {fails:?}");
    println!("SAT load PASS ({mode})");
}
