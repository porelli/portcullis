//! The serve tests' fixtures (tests/serve.rs, tests/stress.rs): a temp
//! directory, the process-wide log buffer, free ports, the serve hooks,
//! a running serve, serve_test.go's vpn.json and client, and the
//! client-side readers.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wg::netstack::NetConfig;
use wg::serve::{self, Hooks, Listeners, State};
use wg::tunnel::{self, PeerConfig, Stack, StackConfig};

/// The link listeners' addresses (TEST-NET-1: never bound here, the
/// status names the failure; config refuses loopback).
pub const LINK_CONTROL: &str = "192.0.2.1:3128";
pub const LINK_DATA: &str = "192.0.2.2:3129";

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wgserve-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The log is process-wide: one buffer for every test of this binary
/// (each looks only for its own lines).
#[derive(Clone, Default)]
pub struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn log() -> &'static LogBuf {
    static L: OnceLock<LogBuf> = OnceLock::new();
    L.get_or_init(|| {
        let l = LogBuf::default();
        wg::gocompat::log::set_output(Some(Box::new(l.clone())));
        l
    })
}

pub fn log_text() -> String {
    String::from_utf8_lossy(&log().0.lock().unwrap()).into_owned()
}

pub fn count_lines(text: &str, line: &str) -> usize {
    text.lines().filter(|l| l.ends_with(line)).count()
}

pub fn free_udp() -> u16 {
    static TAKEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    loop {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let p = s.local_addr().unwrap().port();
        let mut t = TAKEN.lock().unwrap();
        if !t.contains(&p) {
            t.push(p);
            return p;
        }
    }
}

pub fn free_tcp() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

pub fn at(rfc: &str) -> SystemTime {
    wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(rfc.as_bytes()).unwrap())
}

pub fn hooks(now: Option<SystemTime>, status_every: Duration) -> Hooks {
    Hooks {
        now: match now {
            Some(t) => Arc::new(move || t),
            None => Arc::new(SystemTime::now),
        },
        status_every,
        watch_every: Duration::from_millis(250),
        // Go's vpndoc.Load reads time.Now (serve_test.go's documents are
        // written against it).
        watch_now: Arc::new(SystemTime::now),
    }
}

pub fn config(env: &BTreeMap<String, String>) -> wg::config::Config {
    wg::config::load(&|k: &str| env.get(k).cloned()).unwrap()
}

/// A running serve (stopped by `stop`).
pub struct Run {
    pub state: State,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

pub fn start(env: &BTreeMap<String, String>, hooks: Hooks, metrics: Option<TcpListener>) -> Run {
    let state = serve::start_state(config(env), hooks).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = serve::serve_with(
        state.clone(),
        Listeners {
            shutdown: Box::pin(async move {
                let _ = rx.await;
            }),
            metrics,
        },
    );
    Run {
        state,
        stop: Some(tx),
        handle,
    }
}

impl Run {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        tokio::time::timeout(Duration::from_secs(20), &mut self.handle)
            .await
            .expect("serve ends after its shutdown")
            .unwrap();
    }
}

pub fn base_env(dir: &TempDir) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in [
        ("WG_VPN_FILE", dir.path("vpn.json")),
        ("WG_STATUS_FILE", dir.path("status.json")),
        ("WG_PEOPLE_KEY", dir.path("people.key")),
    ] {
        env.insert(k.to_string(), v.display().to_string());
    }
    for (k, v) in [
        ("WG_VPN_ADDR", "127.0.0.1"),
        ("WG_EDGE_ADDR", "127.0.0.2"),
        ("WG_TRAEFIK", "127.0.0.1:1"),
        ("WG_DNS_UPSTREAM", "127.0.0.1:1"),
        ("WG_DOMAIN", "example.org"),
        ("WG_METRICS", "off"),
    ] {
        env.insert(k.to_string(), v.to_string());
    }
    env
}

pub fn new_key() -> [u8; 32] {
    *tunnel::generate_key().unwrap()
}

pub fn pub_of(k: &[u8; 32]) -> String {
    tunnel::key_string(&tunnel::public_key_of(k).unwrap())
}

/// serve_test.go's vpn.json: the server key, one built-in peer at
/// 10.213.0.5 (valid for an hour from now).
pub fn e2e_doc(server_pub: &str, peer_pub: &str) -> String {
    let until = gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(
        SystemTime::now() + Duration::from_secs(3600),
    ));
    format!(
        r#"{{"version":2,"valid_until":"{until}",
 "builtin":{{"subnet":"10.213.0.0/22","server_public_key":"{server_pub}","domains":[],
  "peers":[{{"ip":"10.213.0.5","public_key":"{peer_pub}","device_id":"d1","expires":null}}]}},
 "providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}}],
 "devices":[{{"ip":"10.213.0.5","provider":"builtin","user":"alice","device_id":"d1","name":"p","expires":null}}]}}"#
    )
}

/// serve_test.go's client: a stack at 10.213.0.5 whose one peer is the
/// server on 127.0.0.1:`port` (keepalive 1 s).
pub fn client(cli_key: [u8; 32], srv_pub: &str, port: u16) -> Arc<Stack> {
    let s = Stack::new(StackConfig {
        private_key: zeroize::Zeroizing::new(cli_key),
        listen_port: 0,
        address: Ipv4Addr::new(10, 213, 0, 5),
        mtu: 1280,
    })
    .unwrap();
    s.attach_netstack(NetConfig::people(64)).unwrap();
    s.sync_peers(&[PeerConfig {
        public_key: wg::vpndoc::parse_key(srv_pub).unwrap(),
        ip: Ipv4Addr::new(10, 213, 0, 1),
        endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        keepalive: 1,
    }])
    .unwrap();
    Arc::new(s)
}

pub async fn dial(cli: &Stack, port: u16) -> wg::netstack::TunnelStream {
    let to = SocketAddrV4::new(Ipv4Addr::new(10, 213, 0, 1), port);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match cli.dial_tcp(to, Duration::from_secs(2)).await {
            Ok(s) => return s,
            Err(e) if tokio::time::Instant::now() >= deadline => panic!("dial {to}: {e:?}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// `GET http://app.example.org/x?y=1` over the tunnel's port 80: the
/// status line and the Location header.
pub async fn redirect(cli: &Stack, host: &str) -> (String, String) {
    let mut c = dial(cli, 80).await;
    c.write_all(
        format!("GET /x?y=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.lines().next().unwrap_or_default().to_string();
    let loc = text
        .lines()
        .find_map(|l| l.strip_prefix("Location: "))
        .unwrap_or_default()
        .to_string();
    (status, loc)
}

/// One HTTP/1.1 GET on 127.0.0.1:`port`: the whole answer.
pub async fn http_get(port: u16, path: &str) -> String {
    let mut tries = 0;
    let mut c = loop {
        match TcpStream::connect(("127.0.0.1", port)).await {
            Ok(c) => break c,
            Err(e) if tries > 100 => panic!("connect :{port}: {e}"),
            Err(_) => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: wg\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

pub async fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn status_doc(path: &Path) -> Option<wg::status::Doc> {
    wg::status::read(path).ok()
}
