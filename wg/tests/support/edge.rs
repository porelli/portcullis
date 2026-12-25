//! The edge tests' fixtures (edge_test.go / recheck_test.go's helpers):
//! the vpn.json fixture, PROXY headers, fake Traefiks, the gateway
//! fixture with its movable clock and swappable document, a tunnel pair
//! for the built-in path, and the client-side readers.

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

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wg::edge::{Clock, DocSource, Edge, Limits};
use wg::netstack::{Net, NetConfig, TunnelListener, TunnelStream};
use wg::tunnel::Packets;
use wg::vpndoc::{self, Doc, Reserved};

pub fn at(rfc: &str) -> SystemTime {
    wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(rfc.as_bytes()).unwrap())
}

/// edge_test.go `now0`: 10:01, the fixture's documents valid until 11:00.
pub fn now0() -> SystemTime {
    at("2026-11-13T10:01:00Z")
}

pub fn must_doc(s: &str) -> Arc<Doc> {
    Arc::new(vpndoc::parse_at(s.as_bytes(), now0(), &Reserved::default()).expect("fixture"))
}

/// edge_test.go `docJSON`.
pub fn doc_json(gateway: &str, stale: bool) -> String {
    let st = if stale { "true" } else { "false" };
    format!(
        r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],
  "peers":[{{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}}]}},
 "providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}},
  {{"id":"hs","source":"hook","label":"t","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"{gateway}",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":{st}}}],
 "devices":[{{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null}},
  {{"ip":"10.213.0.5","provider":"builtin","user":"bob","device_id":"d1","name":"p","expires":null}}]}}"#
    )
}

/// recheck_test.go `threeDevices`: alice has .7 and .8, bob .9.
pub fn three_devices() -> String {
    doc_json("127.0.0.1", false).replacen(
        r#""devices":["#,
        r#""devices":[{"ip":"100.64.0.8","provider":"hs","user":"alice","device_id":"hs:2","name":"b","expires":null},{"ip":"100.64.0.9","provider":"hs","user":"bob","device_id":"hs:3","name":"c","expires":null},"#,
        1,
    )
}

/// The fixture with extra hook devices `(ip, user)` (device ids hs:x<n>).
pub fn with_devices(devs: &[(&str, &str)]) -> String {
    let mut add = String::new();
    for (i, (ip, user)) in devs.iter().enumerate() {
        add.push_str(&format!(
            r#"{{"ip":"{ip}","provider":"hs","user":"{user}","device_id":"hs:x{i}","name":"n{i}","expires":null}},"#
        ));
    }
    doc_json("127.0.0.1", false).replacen(r#""devices":["#, &format!(r#""devices":[{add}"#), 1)
}

/// The fixture with more hook providers `(id, edge port, range)` (gateway
/// 127.0.0.1, refreshed like "hs") and devices `(ip, provider, user)`
/// (device ids x<n>).
pub fn multi_doc(providers: &[(&str, u16, &str)], devs: &[(&str, &str, &str)]) -> String {
    let mut provs = String::new();
    for (id, port, range) in providers {
        provs.push_str(&format!(
            r#"{{"id":"{id}","source":"hook","label":"t","ranges":["{range}"],"edge_port":{port},"gateway_ip":"127.0.0.1",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false}},"#
        ));
    }
    let mut add = String::new();
    for (i, (ip, provider, user)) in devs.iter().enumerate() {
        add.push_str(&format!(
            r#"{{"ip":"{ip}","provider":"{provider}","user":"{user}","device_id":"x{i}","name":"n{i}","expires":null}},"#
        ));
    }
    doc_json("127.0.0.1", false)
        .replacen(r#""providers":["#, &format!(r#""providers":[{provs}"#), 1)
        .replacen(r#""devices":["#, &format!(r#""devices":[{add}"#), 1)
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// edge_test.go `v2Header`: from `src` to 172.31.254.3:9001.
pub fn v2_header(src: &str) -> Vec<u8> {
    gocompat::proxyproto::header_v2_from_addrs(sa(src), sa("172.31.254.3:9001"))
}

/// The header Traefik must get for `client`, to `traefik`.
pub fn header_to(client: SocketAddrV4, traefik: SocketAddrV4) -> Vec<u8> {
    gocompat::proxyproto::header_v2_from_addrs(SocketAddr::V4(client), SocketAddr::V4(traefik))
}

// --- clocks and documents ---

#[derive(Clone)]
pub struct TestClock(pub Arc<Mutex<SystemTime>>);

impl TestClock {
    pub fn new(t: SystemTime) -> TestClock {
        TestClock(Arc::new(Mutex::new(t)))
    }
    pub fn advance(&self, d: Duration) {
        let mut g = self.0.lock().unwrap();
        *g += d;
    }
    pub fn get(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
    pub fn clock(&self) -> Clock {
        let c = self.0.clone();
        Arc::new(move || *c.lock().unwrap())
    }
}

#[derive(Clone)]
pub struct TestDoc(pub Arc<Mutex<Option<Arc<Doc>>>>);

impl TestDoc {
    pub fn new(d: Option<Arc<Doc>>) -> TestDoc {
        TestDoc(Arc::new(Mutex::new(d)))
    }
    pub fn store(&self, d: Option<Arc<Doc>>) {
        *self.0.lock().unwrap() = d;
    }
    pub fn source(&self) -> DocSource {
        let c = self.0.clone();
        Arc::new(move || c.lock().unwrap().clone())
    }
}

pub fn fixed_clock(t: SystemTime) -> Clock {
    Arc::new(move || t)
}

pub fn fixed_doc(d: Option<Arc<Doc>>) -> DocSource {
    Arc::new(move || d.clone())
}

pub fn local() -> Ipv4Addr {
    Ipv4Addr::LOCALHOST
}

// --- fake Traefiks ---

/// What a recording Traefik got: the PROXY header and the rest.
#[derive(Debug, Clone)]
pub struct Received {
    pub header: Option<gocompat::proxyproto_read::Header>,
    pub header_bytes: Vec<u8>,
    pub payload: Vec<u8>,
}

/// edge_test.go `fakeTraefik`: the PROXY header and one line, "pong\n".
pub struct FakeTraefik {
    pub addr: SocketAddrV4,
    pub got: mpsc::UnboundedReceiver<Received>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeTraefik {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn listen_local() -> (TcpListener, SocketAddrV4) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = match ln.local_addr().unwrap() {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => panic!("v6"),
    };
    (ln, addr)
}

pub async fn fake_traefik() -> FakeTraefik {
    let (ln, addr) = listen_local().await;
    let (tx, got) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Ok((c, _)) = ln.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut br = BufReader::with_capacity(4096, c);
                let Ok(h) = gocompat::proxyproto_read::read(&mut br).await else {
                    let _ = tx.send(Received {
                        header: None,
                        header_bytes: Vec::new(),
                        payload: Vec::new(),
                    });
                    return;
                };
                let mut line = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::io::AsyncBufReadExt::read_until(&mut br, b'\n', &mut line),
                )
                .await;
                let _ = br.get_mut().write_all(b"pong\n").await;
                let _ = tx.send(Received {
                    header: Some(h),
                    header_bytes: Vec::new(),
                    payload: line,
                });
            });
        }
    });
    FakeTraefik { addr, got, task }
}

/// recheck_test.go `echoTraefik`: after the PROXY header, echoes until
/// EOF, then half-closes. `conns` counts the connections it accepted
/// (as [`RecTraefik`] does).
pub struct EchoTraefik {
    pub addr: SocketAddrV4,
    pub conns: Arc<Mutex<usize>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EchoTraefik {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn echo_traefik() -> EchoTraefik {
    echo(Duration::ZERO, false).await
}

/// [`echo_traefik`] that reads nothing for `delay` after the header (its
/// echo is a plain copy: it reads again only once its write went out).
/// Its sockets' kernel buffers are small (see [`small_echo_traefik`]),
/// so its echo soon blocks on a peer that doesn't read.
pub async fn delayed_echo_traefik(delay: Duration) -> EchoTraefik {
    echo(delay, true).await
}

/// [`echo_traefik`] whose sockets' kernel buffers are 64 KiB each way, so
/// a stalled session parks little data in the kernel.
pub async fn small_echo_traefik() -> EchoTraefik {
    echo(Duration::ZERO, true).await
}

/// Small kernel buffers (64 KiB each way) on `c`.
pub fn small_buffers<S: std::os::fd::AsFd>(c: &S) {
    let s = socket2::SockRef::from(c);
    let _ = s.set_recv_buffer_size(64 << 10);
    let _ = s.set_send_buffer_size(64 << 10);
}

async fn echo(delay: Duration, small: bool) -> EchoTraefik {
    let (ln, addr) = listen_local().await;
    if small {
        // Accepted sockets inherit it (the window is set at the SYN).
        small_buffers(&ln);
    }
    let conns = Arc::new(Mutex::new(0usize));
    let n = conns.clone();
    let task = tokio::spawn(async move {
        while let Ok((c, _)) = ln.accept().await {
            *n.lock().unwrap() += 1;
            if small {
                small_buffers(&c);
            }
            tokio::spawn(async move {
                let mut br = BufReader::with_capacity(4096, c);
                if gocompat::proxyproto_read::read(&mut br).await.is_err() {
                    return;
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let (mut r, mut w) = tokio::io::split(br);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    EchoTraefik { addr, conns, task }
}

/// The vectors' Traefik: reads everything to EOF, answers "pong\n" and
/// closes; counts its connections.
pub struct RecTraefik {
    pub addr: SocketAddrV4,
    pub got: mpsc::UnboundedReceiver<Vec<u8>>,
    pub conns: Arc<Mutex<usize>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for RecTraefik {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

pub async fn rec_traefik(down: bool) -> RecTraefik {
    let (ln, addr) = listen_local().await;
    let (tx, got) = mpsc::unbounded_channel();
    let conns = Arc::new(Mutex::new(0usize));
    if down {
        drop(ln);
        return RecTraefik {
            addr,
            got,
            conns,
            task: None,
        };
    }
    let n = conns.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut c, _)) = ln.accept().await {
            *n.lock().unwrap() += 1;
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut b = Vec::new();
                let _ = tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut b)).await;
                let _ = c.write_all(b"pong\n").await;
                let _ = tx.send(b);
            });
        }
    });
    RecTraefik {
        addr,
        got,
        conns,
        task: Some(task),
    }
}

// --- the gateway fixture ---

/// recheck_test.go `fixture`: an edge serving provider "hs" on a
/// listener whose connections arrive on edge port 9001, an echo Traefik,
/// a movable clock and a swappable document.
pub struct Fixture {
    pub edge: Arc<Edge>,
    pub doc: TestDoc,
    pub clock: TestClock,
    pub addr: SocketAddr,
    _traefik: EchoTraefik,
    serve: tokio::task::JoinHandle<()>,
    more: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.serve.abort();
        for t in &self.more {
            t.abort();
        }
    }
}

impl Fixture {
    pub async fn new(doc: &str, set: impl FnOnce(&mut Limits)) -> Fixture {
        Fixture::with_traefik(doc, echo_traefik().await, set).await
    }

    /// [`Fixture::new`] with its own echo Traefik.
    pub async fn with_traefik(
        doc: &str,
        traefik: EchoTraefik,
        set: impl FnOnce(&mut Limits),
    ) -> Fixture {
        let doc = TestDoc::new(Some(must_doc(doc)));
        let clock = TestClock::new(now0());
        let mut limits = Limits::default();
        set(&mut limits);
        let edge = Arc::new(Edge::new(
            traefik.addr,
            local(),
            doc.source(),
            clock.clock(),
            limits,
        ));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let serve = tokio::spawn(edge.clone().serve_provider_as(ln, "hs".to_string(), 9001));
        Fixture {
            edge,
            doc,
            clock,
            addr,
            _traefik: traefik,
            serve,
            more: Vec::new(),
        }
    }

    /// Serves provider `id` too, its connections arriving on edge port
    /// `port`; returns its listener's address.
    pub async fn serve_also(&mut self, id: &str, port: u16) -> SocketAddr {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        self.more
            .push(tokio::spawn(self.edge.clone().serve_provider_as(
                ln,
                id.to_string(),
                port,
            )));
        addr
    }

    /// recheck_test.go `open`: an admitted connection, proven to work.
    pub async fn open(&self, src: &str) -> TcpStream {
        let mut c = TcpStream::connect(self.addr).await.unwrap();
        c.write_all(&v2_header(src)).await.unwrap();
        ping(&mut c).await;
        c
    }

    /// recheck_test.go `rawConn`: the header and "ping\n", unchecked.
    /// None: the connect itself was reset (see [`connect_edge`]).
    pub async fn raw(&self, src: &str) -> Option<TcpStream> {
        let mut c = connect_edge(self.addr).await?;
        let _ = c.write_all(&v2_header(src)).await;
        let _ = c.write_all(b"ping\n").await;
        Some(c)
    }

    pub fn closed(&self, reason: &str) -> f64 {
        closed_count(&self.edge, "hs", reason)
    }

    pub fn rejected(&self, reason: &str) -> f64 {
        rejected_count(&self.edge, "hs", reason)
    }
}

pub fn rejected_count(e: &Edge, provider: &str, reason: &str) -> f64 {
    e.counters()
        .rejected
        .value(&[provider, reason])
        .unwrap_or(0.0)
}

pub fn closed_count(e: &Edge, provider: &str, reason: &str) -> f64 {
    e.counters()
        .closed
        .value(&[provider, reason])
        .unwrap_or(0.0)
}

pub fn accepted_count(e: &Edge, provider: &str) -> f64 {
    e.counters().accepted.value(&[provider]).unwrap_or(0.0)
}

/// One line (up to '\n') within `wait`.
pub async fn read_line<S: AsyncRead + Unpin>(c: &mut S, wait: Duration) -> io::Result<Vec<u8>> {
    let job = async {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = c.read(&mut b).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            line.push(b[0]);
            if b[0] == b'\n' {
                return Ok(line);
            }
        }
    };
    match tokio::time::timeout(wait, job).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

/// recheck_test.go `ping`: "ping\n" out, the same line back.
pub async fn ping<S: AsyncRead + AsyncWrite + Unpin>(c: &mut S) {
    c.write_all(b"ping\n").await.expect("write");
    let l = read_line(c, Duration::from_secs(3)).await.expect("echo");
    assert_eq!(l, b"ping\n");
}

/// recheck_test.go `closedSoon`: the connection ends (EOF or a reset)
/// within 2 s.
pub async fn closed_soon<S: AsyncRead + Unpin>(c: &mut S) {
    match read_line(c, Duration::from_secs(2)).await {
        Ok(l) => panic!("connection still open (read {l:?})"),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            panic!("connection not closed within the deadline")
        }
        Err(_) => {}
    }
}

pub async fn wait_sessions(e: &Edge, n: usize) {
    let end = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < end {
        if e.sessions() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("sessions = {}, want {n}", e.sessions());
}

/// Waits until the edge holds no cap count, no session, no buffer slot
/// and no header permit or waiter (the per-(provider, user) table, Task
/// 10S, by name too).
pub async fn wait_idle(e: &Edge) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    let idle = || {
        e.cap_entries() == 0
            && e.provider_user_entries() == 0
            && e.sessions() == 0
            && e.splice_slots_in_use() == 0
            && e.header_permits_in_use() == 0
            && e.header_waiting() == 0
            && e.header_stage_in_use() == 0
            && e.header_stage_entries() == 0
    };
    while tokio::time::Instant::now() < end {
        if idle() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "the edge kept the connection (caps {}, provider-user {}, sessions {}, slots {}, header permits {}, waiting {}, header stage {} / {} entries)",
        e.cap_entries(),
        e.provider_user_entries(),
        e.sessions(),
        e.splice_slots_in_use(),
        e.header_permits_in_use(),
        e.header_waiting(),
        e.header_stage_in_use(),
        e.header_stage_entries()
    );
}

pub fn is_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// A connect to an edge port; None when the connect itself fails with a
/// reset: an accept-stage reject (SO_LINGER 0) can reach the client
/// before its connect returns (seen on Linux), as the Go oracle records.
pub async fn connect_edge(addr: impl tokio::net::ToSocketAddrs) -> Option<TcpStream> {
    match TcpStream::connect(addr).await {
        Ok(c) => Some(c),
        Err(e) if is_reset(&e) => None,
        Err(e) => panic!("connect: {e}"),
    }
}

/// [`closed_soon`] for a [`Fixture::raw`] connection (a reset connect is
/// closed already).
pub async fn closed_soon_raw(c: Option<TcpStream>) {
    if let Some(mut c) = c {
        closed_soon(&mut c).await;
    }
}

/// Reads to the end: (bytes, "fin" | "rst"); a reset seen earlier counts.
pub async fn read_to_close<S: AsyncRead + Unpin>(c: &mut S, mut reset: bool) -> (Vec<u8>, String) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    let end = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match tokio::time::timeout_at(end, c.read(&mut buf)).await {
            Err(_) => panic!("client read: timed out"),
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if is_reset(&e) => {
                reset = true;
                break;
            }
            Ok(Err(e)) => panic!("client read: {e}"),
        }
    }
    (out, if reset { "rst" } else { "fin" }.to_string())
}

// --- the built-in path: two netstacks wired back to back ---

/// A people netstack (10.213.0.1) and a client netstack (10.213.0.5)
/// joined by channels (no WireGuard: the edge sees a `TunnelStream`).
pub struct TunnelPair {
    pub server: Arc<Net>,
    pub client: Arc<Net>,
    pub listener: TunnelListener,
}

pub fn tunnel_pair() -> TunnelPair {
    let (c2s_tx, c2s_rx) = mpsc::channel(1024);
    let (s2c_tx, s2c_rx) = mpsc::channel(1024);
    let server = Arc::new(
        Net::attach_packets(
            Packets {
                rx: c2s_rx.into(),
                tx: s2c_tx,
            },
            Ipv4Addr::new(10, 213, 0, 1),
            1280,
            NetConfig::people(1024),
        )
        .unwrap(),
    );
    let client = Arc::new(
        Net::attach_packets(
            Packets {
                rx: s2c_rx.into(),
                tx: c2s_tx,
            },
            Ipv4Addr::new(10, 213, 0, 5),
            1280,
            NetConfig::people(1024),
        )
        .unwrap(),
    );
    let listener = server.listen_tcp(443).unwrap();
    TunnelPair {
        server,
        client,
        listener,
    }
}

impl TunnelPair {
    /// (the server's accepted stream, the client's).
    pub async fn connect(&self) -> (TunnelStream, TunnelStream) {
        let dial = self.client.dial_tcp(
            SocketAddrV4::new(Ipv4Addr::new(10, 213, 0, 1), 443),
            Duration::from_secs(5),
        );
        let (cl, srv) = tokio::join!(dial, async {
            tokio::time::timeout(Duration::from_secs(5), self.listener.accept()).await
        });
        (srv.unwrap().unwrap(), cl.unwrap())
    }
}
