//! The people tests' fixtures (people_test.go's helpers): a movable clock,
//! a role on a real stack, the vpn.json fixtures, a client stack whose one
//! peer is the role's server, a role serving on it, and the raw-exchange
//! reader the vectors use.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wg::edge::{Clock, Edge, Limits};
use wg::goport::dns::Msg;
use wg::netstack::{NetConfig, TunnelStream};
use wg::people::Role;
use wg::resolver::dns_server;
use wg::tunnel::{self, PeerConfig, Stack, StackConfig};
use wg::vpndoc::{self, Doc, Reserved};

pub fn at(rfc: &str) -> SystemTime {
    wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(rfc.as_bytes()).unwrap())
}

/// people_test.go `pt0`: the clock the fixtures are parsed at.
pub fn pt0() -> SystemTime {
    at("2026-11-13T10:00:00Z")
}

#[derive(Clone)]
pub struct TestClock(pub Arc<Mutex<SystemTime>>);

impl TestClock {
    pub fn new(t: SystemTime) -> TestClock {
        TestClock(Arc::new(Mutex::new(t)))
    }
    pub fn set(&self, t: SystemTime) {
        *self.0.lock().unwrap() = t;
    }
    pub fn get(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
    pub fn clock(&self) -> Clock {
        let c = self.0.clone();
        Arc::new(move || *c.lock().unwrap())
    }
}

pub fn prefix(s: &str) -> gocompat::netip::Prefix {
    gocompat::netip::parse_prefix(s).unwrap()
}

/// A stack (netstack attached) at `addr` with `key`.
pub fn stack_with(key: [u8; 32], addr: &str) -> Arc<Stack> {
    let s = Stack::new(StackConfig {
        private_key: zeroize::Zeroizing::new(key),
        listen_port: 0,
        address: addr.parse().unwrap(),
        mtu: 1280,
    })
    .unwrap();
    s.attach_netstack(NetConfig::people(1024)).unwrap();
    Arc::new(s)
}

pub fn new_key() -> [u8; 32] {
    *tunnel::generate_key().unwrap()
}

/// people_test.go `newRole`: a role on a fresh stack at 10.213.0.1.
pub fn new_role(c: &TestClock) -> (Arc<Role>, Arc<Stack>) {
    let s = stack_with(new_key(), "10.213.0.1");
    let r = Role::new(s.clone(), prefix("10.213.0.0/22"), c.clock());
    (Arc::new(r), s)
}

/// people_test.go `peerKeys`: the configured peers, sorted, comma-joined.
pub fn peer_keys(s: &Stack) -> String {
    let ks: Vec<String> = s.handshakes().into_keys().collect();
    ks.join(",")
}

/// people_test.go `keyPair`: a fresh public key's string.
pub fn key_pair() -> String {
    let k = new_key();
    tunnel::key_string(&tunnel::public_key_of(&k).unwrap())
}

pub fn parse(text: &str) -> Arc<Doc> {
    Arc::new(vpndoc::parse_at(text.as_bytes(), pt0(), &Reserved::default()).expect("fixture"))
}

/// people_test.go `docRaw`.
pub fn doc_raw(server_key: &str, peers: &str) -> Arc<Doc> {
    parse(&format!(
        r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{{"subnet":"10.213.0.0/22","server_public_key":"{server_key}","domains":[],"peers":[{peers}]}},"providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}}],"devices":[]}}"#
    ))
}

/// people_test.go `doc`: peers at 10.213.0.5, .6, … with device ids da, db, ….
pub fn doc(server_key: &str, peers: &[&str]) -> Arc<Doc> {
    let ps: Vec<String> = peers
        .iter()
        .enumerate()
        .map(|(i, p)| {
            format!(
                r#"{{"ip":"10.213.0.{}","public_key":"{p}","device_id":"d{}","expires":null}}"#,
                5 + i,
                (b'a' + i as u8) as char
            )
        })
        .collect();
    doc_raw(server_key, &ps.join(","))
}

/// A DNS handler that answers nothing useful (the serve tests' resolver).
pub struct NopDns;

impl dns_server::Handler for NopDns {
    async fn serve_dns(&self, req: Msg, _udp: bool) -> Msg {
        req
    }
}

/// A role serving on its stack with one client stack (10.213.0.5) whose
/// one peer is the server; the server's peer is the role's (vpn.json).
pub struct Served {
    pub role: Arc<Role>,
    pub srv: Arc<Stack>,
    pub cli: Arc<Stack>,
    pub ctx: gocompat::http::server::Ctx,
    pub serve: tokio::task::JoinHandle<Result<(), String>>,
}

pub fn edge(c: &TestClock) -> Arc<Edge> {
    Arc::new(Edge::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1),
        Ipv4Addr::UNSPECIFIED,
        Arc::new(|| None),
        c.clock(),
        Limits::default(),
    ))
}

pub async fn served(metrics: Option<Arc<wg::metrics::Metrics>>) -> Served {
    let c = TestClock::new(pt0());
    let (role, srv) = new_role(&c);
    let cli_key = new_key();
    let cli_pub = tunnel::public_key_of(&cli_key).unwrap();
    let cli = stack_with(cli_key, "10.213.0.5");
    let srv_pub = vpndoc::parse_key(&srv.public_key()).unwrap();
    cli.sync_peers(&[PeerConfig {
        public_key: srv_pub,
        ip: "10.213.0.1".parse().unwrap(),
        endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, srv.listen_port()))),
        keepalive: 0,
    }])
    .unwrap();
    role.set_doc(
        Some(doc(&srv.public_key(), &[&tunnel::key_string(&cli_pub)])),
        None,
    );
    assert_eq!(role.status(), (true, String::new()));
    let ctx = gocompat::http::server::Ctx::new();
    let (r, x, e) = (role.clone(), ctx.clone(), edge(&c));
    let serve = tokio::spawn(async move { r.serve_with(x, e, Arc::new(NopDns), metrics).await });
    Served {
        role,
        srv,
        cli,
        ctx,
        serve,
    }
}

impl Served {
    /// A TCP connection from the client to the server's `port` (retried
    /// while the handshake and the listeners come up).
    pub async fn dial(&self, port: u16) -> TunnelStream {
        let to = SocketAddrV4::new("10.213.0.1".parse().unwrap(), port);
        for _ in 0..50 {
            if let Ok(s) = self.cli.dial_tcp(to, Duration::from_millis(500)).await {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no connection to {to}");
    }
}

/// Writes `req` (then half-closes when `shut`) and reads until EOF, a
/// reset or `wait` with nothing more ("open").
pub async fn exchange(
    mut s: TunnelStream,
    req: &[u8],
    shut: bool,
    wait: Duration,
) -> (Vec<u8>, &'static str) {
    if !req.is_empty() {
        s.write_all(req).await.unwrap();
    }
    if shut {
        s.close_write();
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    let deadline = tokio::time::Instant::now() + wait;
    let end = loop {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Err(_) => break "open",
            Ok(Ok(0)) => break "eof",
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => break "reset",
            Ok(Err(e)) => panic!("read: {e}"),
        }
    };
    (out, end)
}

/// Whether `b` starts with a match of the oracle's Date pattern
/// (internal/people/oracle_test.go): `Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun),
/// [0-3][0-9] (Jan|…|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9]
/// GMT\r\n`, 37 bytes.
fn date_line(b: &[u8]) -> bool {
    const DAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    // Each byte of "Date: www, dd mmm yyyy hh:mm:ss GMT\r\n" after the
    // names: a literal, or a digit up to the given one.
    const SHAPE: &[u8] = b"Date: ___, 39 ___ 9999 29:59:69 GMT\r\n";
    if b.len() < SHAPE.len() {
        return false;
    }
    let names = DAYS.contains(&&b[6..9]) && MONTHS.contains(&&b[14..17]);
    names
        && SHAPE.iter().zip(b).all(|(&s, &c)| match s {
            b'_' => true,
            b'2'..=b'9' => (b'0'..=s).contains(&c),
            _ => s == c,
        })
}

/// Each `Date: <http date>\r\n` line as `Date: *\r\n` (the oracle's
/// normalisation, its exact pattern: `date_line`).
pub fn norm_date(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        if date_line(rest) {
            out.extend_from_slice(b"Date: *\r\n");
            i += 37;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// A log writer the tests read back (gocompat::log::set_output).
#[derive(Clone, Default)]
pub struct LogBuf(pub Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    /// The lines' messages (Go's "2006/01/02 15:04:05 " prefix cut).
    pub fn messages(&self) -> Vec<String> {
        let b = self.0.lock().unwrap().clone();
        String::from_utf8_lossy(&b)
            .lines()
            .map(|l| l.get(20..).unwrap_or("").to_string())
            .collect()
    }
}
