//! The link role (Task 15): internal/link's link_test.go and main_test.go's
//! TestLinkRoleStatus, the Go oracle's `link_connect.json` replayed on real
//! Rust stacks (internal/link/oracle_test.go `link_connect`), and the
//! Rust-side pins: a revoking reload racing CONNECTs leaves no stream, the
//! data preamble's 10 s write deadline, the hijack's buffered bytes
//! forwarded, D24's handler panic, the per-stream memory.
//!
//! A difference from Go's answers would be allowed only on the deny side
//! with a pin in `tests/vectors/accepted/`; there is none.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::unreachable,
    clippy::type_complexity
)]

#[path = "support/cgroup.rs"]
mod cgroup;
#[path = "support/link.rs"]
mod support;
#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wg::link::{self, Limits, Link, Path, UpDial, UpStream};
use wg::link_role::{self, LinkConfig};
use wg::metrics::Metrics;
use wg::netstack::{DialError, NetConfig, TunnelStream};
use wg::tunnel::{self, PeerConfig, Stack, StackConfig};

use support::{doc_json, echo_dial, failing_dial, parse, AgentLog, FakeStack, LiveDoc};

const LINK_IP: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 1);

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn key_b64(k: &[u8; 32]) -> String {
    tunnel::key_string(k)
}

/// Go `newStack`: a stack with its netstack (the link's caps).
fn new_stack(addr: &str) -> (Arc<Stack>, [u8; 32]) {
    let k = tunnel::generate_key().unwrap();
    let public = tunnel::public_key_of(&k).unwrap();
    let s = Stack::new(StackConfig {
        private_key: k,
        listen_port: 0,
        address: ip(addr),
        mtu: link::MTU,
    })
    .unwrap();
    s.attach_netstack(NetConfig::link(256, 8192)).unwrap();
    (Arc::new(s), public)
}

type ConnHandler =
    Arc<dyn Fn(TunnelStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

fn accept_loop(ln: wg::netstack::TunnelListener, h: ConnHandler) {
    tokio::spawn(async move {
        while let Ok(c) = ln.accept().await {
            tokio::spawn(h(c));
        }
    });
}

/// Go `io.Copy(c, c)`.
fn echo_handler() -> ConnHandler {
    Arc::new(|c| {
        Box::pin(async move {
            let (mut r, mut w) = tokio::io::split(c);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        })
    })
}

/// Go `worker`: a client stack at `ip` that dials link, with an echo (or
/// `ctl`) on 7443 and on 7000 a listener that records the first line and
/// then echoes.
struct Worker {
    id: String,
    ip: Ipv4Addr,
    stack: Arc<Stack>,
    public: [u8; 32],
    lines: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
}

impl Worker {
    async fn line(&self) -> String {
        tokio::time::timeout(Duration::from_secs(10), self.lines.lock().await.recv())
            .await
            .expect("no preamble")
            .unwrap()
    }
}

fn link_peer(link_pub: [u8; 32], link_port: u16) -> PeerConfig {
    PeerConfig {
        public_key: link_pub,
        ip: LINK_IP,
        endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, link_port))),
        keepalive: 1,
    }
}

fn new_worker(id: &str, addr: &str, link_pub: [u8; 32], link_port: u16) -> Worker {
    new_worker_ctl(id, addr, link_pub, link_port, echo_handler())
}

fn new_worker_ctl(
    id: &str,
    addr: &str,
    link_pub: [u8; 32],
    link_port: u16,
    ctl: ConnHandler,
) -> Worker {
    let (s, public) = new_stack(addr);
    s.sync_peers(&[link_peer(link_pub, link_port)]).unwrap();
    accept_loop(s.listen_tcp(link::CONTROL_PORT).unwrap(), ctl);
    let (tx, rx) = mpsc::unbounded_channel();
    let data: ConnHandler = Arc::new(move |c| {
        let tx = tx.clone();
        Box::pin(async move {
            let (r, mut w) = tokio::io::split(c);
            let mut br = BufReader::new(r);
            let mut line = Vec::new();
            if br.read_until(b'\n', &mut line).await.is_err() || !line.ends_with(b"\n") {
                return;
            }
            let _ = tx.send(String::from_utf8(line).unwrap());
            let _ = tokio::io::copy(&mut br, &mut w).await;
        })
    });
    accept_loop(s.listen_tcp(link::DATA_PORT).unwrap(), data);
    Worker {
        id: id.to_string(),
        ip: ip(addr),
        stack: s,
        public,
        lines: tokio::sync::Mutex::new(rx),
    }
}

/// Go `fixture`.
struct Fixture {
    stack: Arc<Stack>,
    public: [u8; 32],
    port: u16,
    link: Link,
    live: LiveDoc,
    ctl: SocketAddr,
    data: SocketAddr,
    no_wait: bool,
}

async fn serve_link(link: &Link) -> (SocketAddr, SocketAddr) {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ca, da) = (cl.local_addr().unwrap(), dl.local_addr().unwrap());
    let l = link.clone();
    tokio::spawn(async move { l.serve_control(cl).await });
    let l = link.clone();
    tokio::spawn(async move { l.serve_data(dl).await });
    (ca, da)
}

async fn fixture() -> Fixture {
    let (stack, public) = new_stack("10.214.0.1");
    let live = LiveDoc::default();
    let link = Link::new(stack.clone(), live.source());
    link.set_limits(Limits {
        dial_timeout: Duration::from_secs(2),
        ..Limits::default()
    });
    let (ctl, data) = serve_link(&link).await;
    Fixture {
        port: stack.listen_port(),
        stack,
        public,
        link,
        live,
        ctl,
        data,
        no_wait: false,
    }
}

impl Fixture {
    fn worker(&self, id: &str, addr: &str) -> Worker {
        new_worker(id, addr, self.public, self.port)
    }

    /// Go `apply`: a document of `peers` (worker, state) and `relays`,
    /// parsed as wg does, stored and reloaded; then every worker's
    /// handshake.
    async fn apply(&self, peers: &[(&Worker, &str)], relays: &[(&str, &str, &str)]) {
        let ps: Vec<(&str, [u8; 32], String, &str)> = peers
            .iter()
            .map(|(w, st)| (w.id.as_str(), w.public, w.ip.to_string(), *st))
            .collect();
        let ps: Vec<(&str, [u8; 32], &str, &str)> = ps
            .iter()
            .map(|(a, b, c, d)| (*a, *b, c.as_str(), *d))
            .collect();
        let d = parse(&doc_json(&ps, relays));
        self.live.store(Some(d.clone()));
        self.link.reload(Some(d));
        if self.no_wait {
            return;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        for (w, _) in peers {
            loop {
                let st = self.stack.peer_stats();
                if st
                    .get(&key_b64(&w.public))
                    .is_some_and(|s| s.handshake.is_some())
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no handshake from {}",
                    w.id
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    fn none(&self) {
        self.live.store(None);
        self.link.reload(None);
    }

    fn rejected(&self, path: &str, reason: &str) -> f64 {
        rejected(&self.link, path, reason)
    }
}

fn rejected(l: &Link, path: &str, reason: &str) -> f64 {
    l.metrics().rejected.value(&[path, reason]).unwrap_or(0.0)
}

fn closed_count(l: &Link, path: &str) -> f64 {
    l.metrics().closed.value(&[path]).unwrap_or(0.0)
}

/// Reads a response head byte by byte (nothing past it).
async fn read_head(c: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match c.read(&mut b).await {
            Ok(1) => head.push(b[0]),
            _ => return None,
        }
    }
    Some(head)
}

/// Go `connect`: the status and, on 200, the open connection.
async fn connect(
    addr: SocketAddr,
    method: &str,
    target: &str,
    hdr: &[(&str, &str)],
) -> (u16, Option<TcpStream>) {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let host = if target.starts_with('/') {
        "link"
    } else {
        target
    };
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in hdr {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(10), read_head(&mut c))
        .await
        .unwrap_or_else(|_| panic!("{method} {target}: no answer"))
        .unwrap_or_else(|| panic!("{method} {target}: no answer"));
    let code: u16 = std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap();
    if code != 200 {
        return (code, None);
    }
    (200, Some(c))
}

async fn echoes(c: &mut TcpStream, msg: &str) {
    c.write_all(msg.as_bytes()).await.unwrap();
    let mut got = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut got))
        .await
        .unwrap_or_else(|_| panic!("echo {msg:?}: timeout"))
        .unwrap_or_else(|e| panic!("echo {msg:?}: {e}"));
    assert_eq!(String::from_utf8_lossy(&got), msg);
}

/// Go `waitClosed`: EOF or a reset within `d`.
async fn wait_closed(c: &mut TcpStream, d: Duration) {
    let mut b = [0u8; 1];
    match tokio::time::timeout(d, c.read(&mut b)).await {
        Err(_) => panic!("stream still open after {d:?}"),
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("stream still delivers data"),
    }
}

const BEARER_A: (&str, &str) = ("Proxy-Authorization", "Bearer tok-a");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_connect_rules() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(&[(&w, "ready")], &[]).await;

    assert_eq!(connect(f.ctl, "GET", "/", &[]).await.0, 405);
    for target in [
        "10.214.0.10:7000",
        "10.214.0.10:22",
        "10.214.0.10:443",
        "10.214.0.99:7443",
        "10.214.0.1:7443",
        "10.214.0.9:7443",
        "10.213.0.2:7443",
        "172.31.254.82:7443",
        "127.0.0.1:7443",
        "w1.node.portcullis.internal:7443",
        "[::1]:7443",
        "10.214.0.010:7443",
        "gitea.web.relay:8080",
    ] {
        assert_eq!(
            connect(f.ctl, "CONNECT", target, &[]).await.0,
            403,
            "CONNECT {target}"
        );
    }
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    assert_eq!(code, 200, "CONNECT to the ready peer");
    let mut c = c.unwrap();
    echoes(&mut c, "hello agent").await;

    // An enrolling peer is reachable on the control path too.
    f.apply(&[(&w, "enrolling")], &[]).await;
    echoes(&mut c, "ready to enrolling keeps the stream").await;
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    assert_eq!(code, 200, "CONNECT to the enrolling peer");
    echoes(&mut c.unwrap(), "enrol").await;

    assert!(f.rejected("control", "target") >= 1.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_connect_rules() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(
        &[(&w, "ready")],
        &[("tok-a", "gitea", "w1"), ("tok-b", "gitea-b", "w1")],
    )
    .await;
    let cases: &[(&str, &str, &[(&str, &str)], &str)] = &[
        ("no bearer", "gitea.web.relay:3000", &[], "no_bearer"),
        (
            "basic auth",
            "gitea.web.relay:3000",
            &[("Proxy-Authorization", "Basic dG9rLWE=")],
            "no_bearer",
        ),
        (
            "unknown token",
            "gitea.web.relay:3000",
            &[("Proxy-Authorization", "Bearer nope")],
            "unknown_token",
        ),
        (
            "A's token for B",
            "gitea-b.web.relay:3000",
            &[BEARER_A],
            "other_instance",
        ),
        ("worker address", "10.214.0.10:7000", &[BEARER_A], "target"),
        ("no relay suffix", "gitea.web:3000", &[BEARER_A], "target"),
        ("bad port", "gitea.web.relay:0", &[BEARER_A], "target"),
        ("no service", "gitea.relay:3000", &[BEARER_A], "target"),
        (
            "bad instance",
            "Gitea.web.relay:3000",
            &[BEARER_A],
            "target",
        ),
    ];
    for (name, target, hdr, reason) in cases {
        let before = f.rejected("data", reason);
        assert_eq!(
            connect(f.data, "CONNECT", target, hdr).await.0,
            403,
            "{name}"
        );
        assert_eq!(
            f.rejected("data", reason),
            before + 1.0,
            "{name}: {reason} not counted"
        );
    }
    assert_eq!(connect(f.data, "GET", "/", &[]).await.0, 405);
    // The data path never reaches the control port, whatever the target says.
    assert_eq!(
        connect(f.data, "CONNECT", "gitea.web.relay:7443", &[BEARER_A])
            .await
            .0,
        200
    );
    assert_eq!(
        w.line().await,
        "{\"instance\":\"gitea\",\"service\":\"web\",\"port\":7443}\n"
    );

    // The relay's own preamble is just payload after link's.
    let (code, c) = connect(f.data, "CONNECT", "gitea.web.relay:3000", &[BEARER_A]).await;
    assert_eq!(code, 200);
    assert_eq!(
        w.line().await,
        "{\"instance\":\"gitea\",\"service\":\"web\",\"port\":3000}\n"
    );
    echoes(
        &mut c.unwrap(),
        "{\"instance\":\"gitea-b\",\"service\":\"web\",\"port\":3000}\n",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_drops_peers() {
    let f = fixture().await;
    let a = f.worker("a", "10.214.0.10");
    let b = f.worker("b", "10.214.0.11");
    f.apply(&[(&a, "ready"), (&b, "ready")], &[]).await;
    for target in ["10.214.0.10:7443", "10.214.0.11:7443"] {
        assert_eq!(
            connect(f.ctl, "CONNECT", target, &[]).await.0,
            200,
            "{target}"
        );
    }
    f.apply(&[(&a, "ready")], &[]).await;
    let st = f.stack.peer_stats();
    assert!(
        !st.contains_key(&key_b64(&b.public)) && st.len() == 1,
        "device peers after reload: {st:?}"
    );
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.11:7443", &[]).await.0,
        403,
        "dropped peer"
    );
    // b's own tunnel can't reach link any more.
    assert!(
        b.stack
            .dial_tcp(SocketAddrV4::new(LINK_IP, 1), Duration::from_secs(2))
            .await
            .is_err(),
        "dropped peer's dial was answered"
    );
    let ps = f.link.peers();
    assert!(
        ps.len() == 1 && ps[0].id == "a" && ps[0].handshake.is_some(),
        "Peers: {ps:?}"
    );
    // A key swap for the same id (enrolment) replaces the device peer.
    let a2 = f.worker("a", "10.214.0.10");
    a.stack.close().await;
    f.apply(&[(&a2, "ready")], &[]).await;
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    assert_eq!(code, 200, "after key swap");
    echoes(&mut c.unwrap(), "new key").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_closes_open_streams() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(
        &[(&w, "ready")],
        &[("tok-a", "gitea", "w1"), ("tok-b", "nc", "w1")],
    )
    .await;
    let (_, ctl) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    let (_, da) = connect(f.data, "CONNECT", "gitea.web.relay:3000", &[BEARER_A]).await;
    let (_, db) = connect(
        f.data,
        "CONNECT",
        "nc.app.relay:80",
        &[("Proxy-Authorization", "Bearer tok-b")],
    )
    .await;
    let (mut ctl, mut da, mut db) = (ctl.expect("ctl"), da.expect("da"), db.expect("db"));
    w.line().await;
    w.line().await;
    echoes(&mut ctl, "x").await;
    echoes(&mut da, "y").await;
    echoes(&mut db, "z").await;

    // gitea's token rotates: its stream ends at the reload, the others stay.
    f.apply(
        &[(&w, "ready")],
        &[("tok-a2", "gitea", "w1"), ("tok-b", "nc", "w1")],
    )
    .await;
    wait_closed(&mut da, Duration::from_secs(2)).await;
    echoes(&mut ctl, "still").await;
    echoes(&mut db, "still").await;
    assert_eq!(
        connect(f.data, "CONNECT", "gitea.web.relay:3000", &[BEARER_A])
            .await
            .0,
        403,
        "old token"
    );

    // The server is revoked (gone from link.json): everything of it ends.
    f.apply(&[], &[]).await;
    wait_closed(&mut ctl, Duration::from_secs(2)).await;
    wait_closed(&mut db, Duration::from_secs(2)).await;
    assert_eq!(f.link.open_streams(), 0);
    assert_eq!(closed_count(&f.link, "data"), 2.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_doc_means_no_peers() {
    let mut f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(&[(&w, "ready")], &[("tok-a", "gitea", "w1")]).await;
    let (_, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    let mut c = c.expect("no stream");
    f.none();
    wait_closed(&mut c, Duration::from_secs(2)).await;
    assert!(f.stack.peer_stats().is_empty(), "peers with no document");
    let (ok, msg) = f.link.status();
    assert!(!ok && !msg.is_empty(), "status {ok} {msg:?}");
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        403
    );
    assert_eq!(
        connect(f.data, "CONNECT", "gitea.web.relay:3000", &[BEARER_A])
            .await
            .0,
        403
    );

    // A document the device refuses (a peer with link's own key) = no peers.
    let d = parse(&doc_json(
        &[
            ("w1", w.public, "10.214.0.10", "ready"),
            ("self", f.public, "10.214.0.12", "ready"),
        ],
        &[],
    ));
    f.live.store(Some(d.clone()));
    f.link.reload(Some(d));
    assert!(
        f.stack.peer_stats().is_empty(),
        "peers after a refused update"
    );
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        403
    );

    // The live document must also allow it: a newer (nil) document not yet
    // reloaded refuses.
    f.no_wait = true;
    f.apply(&[(&w, "ready")], &[]).await;
    f.live.store(None);
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        403
    );
}

fn one_peer_doc(relays: &[(&str, &str, &str)]) -> Arc<wg::linkdoc::Doc> {
    parse(&doc_json(
        &[("w1", [1; 32], "10.214.0.10", "ready")],
        relays,
    ))
}

/// M7 (TestSeparateStreamCaps): the caps count by path.
#[tokio::test]
async fn separate_stream_caps() {
    let doc = one_peer_doc(&[("tok", "gitea", "w1")]);
    let (stack, _) = new_stack("10.214.0.1");
    let d2 = doc.clone();
    let l = Link::new(stack, Arc::new(move || Some(d2.clone())));
    l.set_limits(Limits {
        max_control_streams: 2,
        max_data_streams: 4,
        ..Limits::default()
    });
    l.reload(Some(doc));
    let mut data: Vec<_> = (0..4)
        .map(|i| {
            l.open_test_stream(Path::Data, "w1")
                .unwrap_or_else(|| panic!("data {i}"))
        })
        .collect();
    assert!(
        l.open_test_stream(Path::Data, "w1").is_none(),
        "data beyond cap"
    );
    let _control: Vec<_> = (0..2)
        .map(|i| {
            l.open_test_stream(Path::Control, "w1")
                .unwrap_or_else(|| panic!("control {i}"))
        })
        .collect();
    assert!(
        l.open_test_stream(Path::Control, "w1").is_none(),
        "control beyond cap"
    );
    drop(data.remove(0));
    assert!(
        l.open_test_stream(Path::Data, "w1").is_some(),
        "data after freeing one"
    );
    assert!(
        l.open_test_stream(Path::Control, "w1").is_none(),
        "control still at cap"
    );
}

/// TestLinkZeroNetstackListeners: from a peer's own netstack every TCP
/// port of 10.214.0.1 is refused, with the CONNECT servers running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_zero_netstack_listeners() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(&[(&w, "ready")], &[]).await;
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        200
    );
    let mut ports: std::collections::BTreeSet<u16> =
        [22, 53, 80, 443, 3128, 3129, 7000, 7443, 8080, 9100, 51821]
            .into_iter()
            .collect();
    let mut i: u32 = 0;
    while ports.len() < 2011 {
        ports.insert((1 + i.wrapping_mul(2_654_435_761) % 65535) as u16);
        i += 1;
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::new();
    for p in ports.iter().copied() {
        let s = w.stack.clone();
        let permit = sem.clone().acquire_owned().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let r = s
                .dial_tcp(SocketAddrV4::new(LINK_IP, p), Duration::from_secs(5))
                .await;
            drop(permit);
            match r {
                Ok(_) => Some(format!("{p} accepted")),
                Err(DialError::Refused) => None,
                Err(e) => Some(format!("{p}: {e}")),
            }
        }));
    }
    let mut bad = Vec::new();
    for t in tasks {
        if let Some(b) = t.await.unwrap() {
            bad.push(b);
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {} ports not refused: {:?}",
        bad.len(),
        ports.len(),
        &bad[..bad.len().min(10)]
    );
    // UDP: nothing answers either.
    let u = w.stack.listen_udp(40053).unwrap();
    u.send_to(b"x", SocketAddrV4::new(LINK_IP, 53))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    assert!(
        tokio::time::timeout(Duration::from_millis(500), u.recv_from(&mut buf))
            .await
            .is_err(),
        "udp/53 answered"
    );
}

/// TestLinkRoleIsolated: a people stack and the link stack share no path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_role_isolated() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(&[(&w, "ready")], &[]).await;

    let (people, people_pub) = new_stack("10.213.0.1");
    accept_loop(people.listen_tcp(443).unwrap(), echo_handler());
    let (dev, dev_pub) = new_stack("10.213.0.2");
    people
        .sync_peers(&[PeerConfig {
            public_key: dev_pub,
            ip: ip("10.213.0.2"),
            endpoint: None,
            keepalive: 0,
        }])
        .unwrap();
    accept_loop(dev.listen_tcp(7443).unwrap(), echo_handler());
    let ep = |port: u16| Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let dial = |s: Arc<Stack>, to: &str| {
        let to: SocketAddrV4 = to.parse().unwrap();
        async move { s.dial_tcp(to, Duration::from_secs(2)).await.map(drop) }
    };

    // The device routes the worker's address into the people tunnel.
    let route = |s: &Stack, key: [u8; 32], addr: &str, port: u16| {
        s.sync_peers(&[PeerConfig {
            public_key: key,
            ip: ip(addr),
            endpoint: ep(port),
            keepalive: 1,
        }])
        .unwrap();
    };
    route(&dev, people_pub, "10.214.0.10", people.listen_port());
    assert!(
        dial(dev.clone(), "10.214.0.10:7443").await.is_err(),
        "a people device reached a link peer"
    );
    assert!(
        dial(dev.clone(), "10.214.0.1:1").await.is_err(),
        "a people device reached the link address"
    );
    route(&dev, people_pub, "10.213.0.1", people.listen_port());
    dial(dev.clone(), "10.213.0.1:443")
        .await
        .expect("people tunnel itself broken");

    // The worker routes people addresses into the link tunnel.
    for target in ["10.213.0.1:443", "10.213.0.2:7443"] {
        let a: SocketAddrV4 = target.parse().unwrap();
        route(&w.stack, f.public, &a.ip().to_string(), f.port);
        assert!(
            dial(w.stack.clone(), target).await.is_err(),
            "a link peer reached {target}"
        );
    }
    // And link's CONNECT never dials a people address.
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.213.0.2:7443", &[]).await.0,
        403
    );
}

/// TestNoNetstackListenCalls: no code of the role opens a listener on (or
/// reaches into) the link stack's netstack.
#[test]
fn no_netstack_listen_calls() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("link_role.rs")];
    for dir in [root.join("link"), root.join("link").join("agent")] {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "rs") {
                files.push(p);
            }
        }
    }
    assert!(files.len() >= 8, "{files:?}");
    for f in files {
        let s = std::fs::read_to_string(&f).unwrap();
        for bad in [
            "listen_tcp(",
            "listen_udp(",
            ".net()",
            "netstack()",
            "attach_packets(",
        ] {
            assert!(!s.contains(bad), "{} calls {bad}", f.display());
        }
    }
}

/// TestPerPeerCapsDontStarveOthers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_peer_caps_dont_starve_others() {
    let f = fixture().await;
    f.link.set_limits(Limits {
        max_control_per_peer: 2,
        ..f.link.limits()
    });
    let a = f.worker("a", "10.214.0.10");
    let b = f.worker("b", "10.214.0.11");
    f.apply(&[(&a, "ready"), (&b, "ready")], &[]).await;
    let mut held = Vec::new();
    for i in 0..2 {
        let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
        assert_eq!(code, 200, "a's stream {i}");
        let mut c = c.unwrap();
        echoes(&mut c, &format!("a{i}")).await;
        held.push(c);
    }
    assert_eq!(
        connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        503,
        "a beyond its share"
    );
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.11:7443", &[]).await;
    assert_eq!(code, 200, "b while a is at its share");
    echoes(&mut c.unwrap(), "b").await;
    assert_eq!(f.link.open_streams(), 3);
}

/// TestPerPeerDataCap.
#[tokio::test]
async fn per_peer_data_cap() {
    let doc = parse(&doc_json(
        &[
            ("w1", [1; 32], "10.214.0.10", "ready"),
            ("w2", [2; 32], "10.214.0.11", "ready"),
        ],
        &[],
    ));
    let (stack, _) = new_stack("10.214.0.1");
    let d2 = doc.clone();
    let l = Link::new(stack, Arc::new(move || Some(d2.clone())));
    l.set_limits(Limits {
        max_data_per_peer: 3,
        ..Limits::default()
    });
    l.reload(Some(doc));
    let _w1: Vec<_> = (0..3)
        .map(|i| {
            l.open_test_stream(Path::Data, "w1")
                .unwrap_or_else(|| panic!("w1 data {i}"))
        })
        .collect();
    assert!(
        l.open_test_stream(Path::Data, "w1").is_none(),
        "w1 beyond its data share"
    );
    assert!(
        l.open_test_stream(Path::Data, "w2").is_some(),
        "w2 refused while w1 is at its share"
    );
    assert!(
        l.open_test_stream(Path::Control, "w1").is_some(),
        "w1 control refused because of its data"
    );
}

/// TestDrainTimeoutEndsHalfClosedStream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_timeout_ends_half_closed_stream() {
    let f = fixture().await;
    f.link.set_limits(Limits {
        drain_timeout: Duration::from_millis(500),
        ..f.link.limits()
    });
    let held: Arc<Mutex<Vec<TunnelStream>>> = Arc::default();
    let h2 = held.clone();
    let ctl: ConnHandler = Arc::new(move |mut c| {
        let held = h2.clone();
        Box::pin(async move {
            // reads to EOF, never writes, never closes
            let mut sink = Vec::new();
            let _ = c.read_to_end(&mut sink).await;
            held.lock().unwrap().push(c);
        })
    });
    let w = new_worker_ctl("w1", "10.214.0.10", f.public, f.port, ctl);
    f.apply(&[(&w, "ready")], &[]).await;
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.10:7443", &[]).await;
    assert_eq!(code, 200);
    let mut c = c.unwrap();
    c.write_all(b"hello").await.unwrap();
    assert_eq!(f.link.open_streams(), 1);
    drop(c);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while f.link.open_streams() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "stream still open 3 s after the client closed (drain 500 ms)"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// TestWorkerCantReachWorkerThroughLink.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_cant_reach_worker_through_link() {
    let f = fixture().await;
    let a = f.worker("a", "10.214.0.10");
    let b = f.worker("b", "10.214.0.11");
    f.apply(&[(&a, "ready"), (&b, "ready")], &[]).await;
    let (code, c) = connect(f.ctl, "CONNECT", "10.214.0.11:7443", &[]).await;
    assert_eq!(code, 200, "link → b (the control)");
    echoes(&mut c.unwrap(), "b").await;
    a.stack
        .sync_peers(&[PeerConfig {
            ip: b.ip,
            ..link_peer(f.public, f.port)
        }])
        .unwrap();
    assert!(
        a.stack
            .dial_tcp(
                SocketAddrV4::new(b.ip, link::CONTROL_PORT),
                Duration::from_secs(4)
            )
            .await
            .is_err(),
        "worker a reached worker b's :7443 through link"
    );
    let st = f.stack.peer_stats();
    let s = st.get(&key_b64(&a.public)).expect("a's peer");
    let h = s.handshake.expect("a's tunnel to link isn't up");
    assert!(
        h.elapsed().unwrap_or_default() < Duration::from_secs(30),
        "{s:?}"
    );
}

// --- the role (main_test.go TestLinkRoleStatus) ---

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        use std::sync::atomic::AtomicUsize;
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "wg-link-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_role_status() {
    let dir = TempDir::new("role");
    let key_path = dir.0.join("link.key");
    std::fs::write(&key_path, b"").unwrap();
    let doc_path = dir.0.join("link.json");
    let lc = LinkConfig {
        key: key_path.clone(),
        file: doc_path.clone(),
        port: 0,
        control: "127.0.0.1:0".parse().unwrap(),
        data: "127.0.0.1:0".parse().unwrap(),
        tls_key: dir.0.join("tls.key"),
        tls_cert: dir.0.join("tls.crt"),
        ca_file: dir.0.join("ca.crt"),
    };
    let r = link_role::start_with(&lc, &Arc::new(Metrics::new()));
    let st = r.status();
    assert!(
        !st.role.ok && st.role.error.contains("link init"),
        "no key: {st:?}"
    );
    // Off: no role.
    let env: BTreeMap<&str, &str> = [
        ("WG_VPN_ADDR", "172.31.254.3"),
        ("WG_EDGE_ADDR", "172.31.254.67"),
        ("WG_TRAEFIK", "172.31.254.66:8443"),
    ]
    .into_iter()
    .collect();
    let get = |k: &str| env.get(k).map(|v| (*v).to_string());
    let off = wg::config::load(&get).unwrap();
    assert!(
        link_role::start(&off, &Arc::new(Metrics::new())).is_none(),
        "role started while off"
    );

    let k = tunnel::generate_key().unwrap();
    std::fs::write(&key_path, format!("{}\n", key_b64(&k))).unwrap();
    let r = link_role::start_with(&lc, &Arc::new(Metrics::new()));
    let wait = |cond: &dyn Fn(&wg::status::Link) -> bool| {
        let st = r.status();
        cond(&st).then_some(st)
    };
    let mut got = None;
    for _ in 0..100 {
        got = wait(&|s| !s.role.ok && s.role.error.contains("missing"));
        if got.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got.is_some(), "status never matched: {:?}", r.status());
    let peer = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    std::fs::write(
        &doc_path,
        doc_json(&[("w1", peer, "10.214.0.10", "enrolling")], &[]),
    )
    .unwrap();
    let mut got = None;
    for _ in 0..100 {
        got = wait(&|s| s.role.ok && s.peers.len() == 1);
        if got.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = got.unwrap_or_else(|| panic!("status never matched: {:?}", r.status()));
    assert!(
        st.peers[0].id == "w1"
            && st.peers[0].ip == "10.214.0.10"
            && st.peers[0].handshake.is_none(),
        "peers {:?}",
        st.peers
    );
    assert_eq!(st.public_key, key_b64(&tunnel::public_key_of(&k).unwrap()));
    std::fs::write(&doc_path, br#"{"version":1}"#).unwrap();
    let mut got = None;
    for _ in 0..100 {
        got = wait(&|s| !s.role.ok && s.peers.is_empty());
        if got.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got.is_some(), "status never matched: {:?}", r.status());
    r.close().await;
}

/// D3: with both listeners failing, the status names the control one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_role_listen_errors() {
    let dir = TempDir::new("listen");
    let key_path = dir.0.join("link.key");
    let k = tunnel::generate_key().unwrap();
    std::fs::write(&key_path, format!("{}\n", key_b64(&k))).unwrap();
    let doc_path = dir.0.join("link.json");
    std::fs::write(&doc_path, doc_json(&[], &[])).unwrap();
    // Both addresses taken.
    let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let v4 = |l: &std::net::TcpListener| match l.local_addr().unwrap() {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => unreachable!(),
    };
    let lc = LinkConfig {
        key: key_path,
        file: doc_path,
        port: 0,
        control: v4(&a),
        data: v4(&b),
        tls_key: dir.0.join("tls.key"),
        tls_cert: dir.0.join("tls.crt"),
        ca_file: dir.0.join("ca.crt"),
    };
    let r = link_role::start_with(&lc, &Arc::new(Metrics::new()));
    let mut last = r.status();
    for _ in 0..100 {
        last = r.status();
        if last.role.error == "link: listening on the control address failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        last.role.error, "link: listening on the control address failed",
        "{last:?}"
    );
    drop(a);
    let mut last = r.status();
    for _ in 0..100 {
        last = r.status();
        if last.role.error == "link: listening on the data address failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        last.role.error, "link: listening on the data address failed",
        "{last:?}"
    );
    r.close().await;
}

// --- the Go oracle's link_connect.json ---

fn vectors() -> Value {
    serde_json::from_slice(&vector_files::bytes("link_connect")).unwrap()
}

const REASONS: [&str; 11] = [
    "method",
    "target",
    "unknown_peer",
    "busy",
    "no_bearer",
    "unknown_token",
    "other_instance",
    "server_not_ready",
    "revoked",
    "dial",
    "internal",
];

fn counts(l: &Link) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    for p in ["control", "data"] {
        for r in REASONS {
            m.insert(format!("{p}/{r}"), rejected(l, p, r));
        }
    }
    m
}

/// The oracle's `connDateLine` replaced by `Date: *\r\n`.
fn normalise_dates(b: &[u8]) -> Vec<u8> {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        // "Date: Mon, 02 Jan 2006 15:04:05 GMT\r\n" is 37 bytes.
        if b[i..].starts_with(b"Date: ") && b.len() >= i + 37 {
            let s = &b[i + 6..i + 37];
            let ok = DAYS.iter().any(|d| s.starts_with(d.as_bytes()))
                && s.ends_with(b" GMT\r\n")
                && s[3..5] == *b", ";
            if ok {
                out.extend_from_slice(b"Date: *\r\n");
                i += 37;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

type Rec = (String, u16, String);

/// The oracle's recording agents: read to EOF, answer (7000: what came
/// after the first line), then record.
fn recording_worker(
    id: &'static str,
    addr: &str,
    link_pub: [u8; 32],
    link_port: u16,
    data: bool,
    rec: mpsc::UnboundedSender<Rec>,
) -> (Arc<Stack>, [u8; 32]) {
    let (s, public) = new_stack(addr);
    s.sync_peers(&[link_peer(link_pub, link_port)]).unwrap();
    let mut ports = vec![link::CONTROL_PORT];
    if data {
        ports.push(link::DATA_PORT);
    }
    for port in ports {
        let rec = rec.clone();
        let h: ConnHandler = Arc::new(move |mut c| {
            let rec = rec.clone();
            Box::pin(async move {
                let mut got = Vec::new();
                let _ = c.read_to_end(&mut got).await;
                let ans = if port == link::DATA_PORT {
                    match got.iter().position(|&b| b == b'\n') {
                        Some(i) => got[i + 1..].to_vec(),
                        None => Vec::new(),
                    }
                } else {
                    got.clone()
                };
                let _ = c.write_all(&ans).await;
                let _ = rec.send((
                    id.to_string(),
                    port,
                    String::from_utf8_lossy(&got).into_owned(),
                ));
            })
        });
        accept_loop(s.listen_tcp(port).unwrap(), h);
    }
    (s, public)
}

async fn wait_handshakes(s: &Stack, keys: &[[u8; 32]]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    for k in keys {
        while !s
            .peer_stats()
            .get(&key_b64(k))
            .is_some_and(|p| p.handshake.is_some())
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no handshake from {}",
                key_b64(k)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The oracle's `runConnCase`: (out, close, reason, agent records).
async fn run_case(
    l: &Link,
    addr: SocketAddr,
    rec: &mut mpsc::UnboundedReceiver<Rec>,
    c: &Value,
) -> (String, String, String, Vec<Rec>) {
    let before = counts(l);
    let mut req = c["req"].as_str().unwrap().to_string();
    let pad = c["pad"].as_u64().unwrap() as usize;
    if pad > 0 {
        let i = req.find("\r\n").unwrap();
        req = format!(
            "{}X-Pad: {}\r\n{}",
            &req[..i + 2],
            "a".repeat(pad),
            &req[i + 2..]
        );
    }
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(req.as_bytes()).await.unwrap();
    conn.shutdown().await.unwrap();
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let mut close = "fin";
    let read = async {
        loop {
            match conn.read(&mut b).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&b[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    close = "rst";
                    break;
                }
                Err(e) => panic!("{}: {e}", c["name"]),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read)
        .await
        .unwrap_or_else(|_| panic!("{}: no end", c["name"]));
    drop(conn);
    let out = String::from_utf8(normalise_dates(&buf)).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while l.open_streams() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{}: a stream stays open",
            c["name"]
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after = counts(l);
    let moved: Vec<String> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(v))
        .map(|(k, _)| k.clone())
        .collect();
    let mut agent = Vec::new();
    if out.starts_with("HTTP/1.1 200 ") {
        let r = tokio::time::timeout(Duration::from_secs(5), rec.recv())
            .await
            .unwrap_or_else(|_| panic!("{}: 200 without an agent connection", c["name"]))
            .unwrap();
        agent.push(r);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    while let Ok(r) = rec.try_recv() {
        agent.push(r);
    }
    (out, close.to_string(), moved.join(","), agent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_connect_vectors() {
    let v = vectors();
    let (stack, link_pub) = new_stack("10.214.0.1");
    let live = LiveDoc::default();
    let l = Link::new(stack.clone(), live.source());
    l.set_limits(Limits {
        dial_timeout: Duration::from_millis(v["dial_timeout_ms"].as_u64().unwrap()),
        ..Limits::default()
    });
    let (ctl, data) = serve_link(&l).await;
    let port = stack.listen_port();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_s1, w1) = recording_worker("w1", "10.214.0.10", link_pub, port, true, tx.clone());
    let (_s2, w2) = recording_worker("w2", "10.214.0.11", link_pub, port, true, tx.clone());
    let (_s4, w4) = recording_worker("w4", "10.214.0.13", link_pub, port, false, tx);
    let k3 = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    let kb = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    let repl = |tpl: &str| {
        tpl.replace("$W1B", &key_b64(&kb))
            .replace("$W1", &key_b64(&w1))
            .replace("$W2", &key_b64(&w2))
            .replace("$W3", &key_b64(&k3))
            .replace("$W4", &key_b64(&w4))
            .replace("$LINK", &key_b64(&link_pub))
    };
    let parse_doc = |tpl: &str| (!tpl.is_empty()).then(|| parse(&repl(tpl)));
    let mut failures = Vec::new();
    let mut n = 0;
    for var in v["variants"].as_array().unwrap() {
        let name = var["name"].as_str().unwrap();
        let cur = parse_doc(var["cur"].as_str().unwrap());
        let lv = match var["live"].as_str().unwrap() {
            "=cur" => cur.clone(),
            "" => None,
            t => parse_doc(t),
        };
        live.store(lv);
        l.reload(cur);
        let (ok, status) = l.status();
        assert_eq!(
            (ok, status.as_str()),
            (
                var["ok"].as_bool().unwrap(),
                var["status"].as_str().unwrap()
            ),
            "{name}: status"
        );
        if ok {
            wait_handshakes(&stack, &[w1, w2, w4]).await;
        }
        for c in var["cases"].as_array().unwrap() {
            n += 1;
            let addr = if c["path"] == "data" { data } else { ctl };
            let (out, close, reason, agent) = run_case(&l, addr, &mut rx, c).await;
            let want_agent: Vec<Rec> = c["agent"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    (
                        a["worker"].as_str().unwrap().to_string(),
                        a["port"].as_u64().unwrap() as u16,
                        a["got"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            let cn = c["name"].as_str().unwrap();
            if out != c["out"].as_str().unwrap() {
                failures.push(format!("{name}/{cn}: out {out:?}, Go {:?}", c["out"]));
            }
            if close != c["close"].as_str().unwrap() {
                failures.push(format!("{name}/{cn}: close {close}, Go {}", c["close"]));
            }
            if reason != c["reason"].as_str().unwrap() {
                failures.push(format!(
                    "{name}/{cn}: counted {reason:?}, Go {:?}",
                    c["reason"]
                ));
            }
            if agent != want_agent {
                failures.push(format!("{name}/{cn}: agent {agent:?}, Go {want_agent:?}"));
            }
        }
    }
    assert!(n > 200, "{n} cases");
    assert!(
        failures.is_empty(),
        "{} of {n} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// --- Rust-side pins ---

/// A tunnel side that never takes a byte (every poll Pending).
struct Stuck;
impl tokio::io::AsyncRead for Stuck {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}
impl tokio::io::AsyncWrite for Stuck {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}
impl UpStream for Stuck {
    fn poll_peek(
        &mut self,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }
    fn consume(&mut self, _: usize) {}
    fn poll_send_space(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }
}

fn stuck_dial() -> support::DialFn {
    Box::new(|_, _| {
        Box::pin(async {
            let up: Box<dyn UpStream> = Box::new(Stuck);
            Ok(up)
        })
    })
}

/// `serve_conn` of `path` on `server` (it returns once the hijack ends).
fn serve_one(l: &Link, path: Path, server: tokio::io::DuplexStream) -> tokio::task::JoinHandle<()> {
    let h = l.handler(path);
    let opts = link::server_options();
    tokio::spawn(async move {
        wg::gocompat::http::server::serve_conn(
            server,
            "127.0.0.1:5000".parse().unwrap(),
            "127.0.0.1:3129".parse().unwrap(),
            h,
            &opts,
            wg::gocompat::http::server::Ctx::new(),
        )
        .await;
    })
}

const DATA_REQ: &[u8] = b"CONNECT gitea.web.relay:3000 HTTP/1.1\r\nHost: gitea.web.relay:3000\r\nProxy-Authorization: Bearer tok-a\r\n\r\n";

/// A data stream's preamble write has Go's 10 s deadline: a tunnel side
/// that never takes it ends the CONNECT with 502 `dial` at 10 s.
#[tokio::test(start_paused = true)]
async fn preamble_write_deadline_10s() {
    let stack = FakeStack::new(stuck_dial());
    let doc = one_peer_doc(&[("tok-a", "gitea", "w1")]);
    let d2 = doc.clone();
    let l = Link::new(stack.clone(), Arc::new(move || Some(d2.clone())));
    l.reload(Some(doc));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let srv = serve_one(&l, Path::Data, server);
    let t0 = tokio::time::Instant::now();
    client.write_all(DATA_REQ).await.unwrap();
    let out = read_answer(&mut client).await;
    let took = t0.elapsed();
    assert!(
        out.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        took >= Duration::from_secs(10) && took < Duration::from_millis(10_100),
        "answered after {took:?}"
    );
    assert_eq!(rejected(&l, "data", "dial"), 1.0);
    assert_eq!(
        stack.dials.lock().unwrap().as_slice(),
        &[SocketAddrV4::new(ip("10.214.0.10"), 7000)]
    );
    drop(client);
    let _ = srv.await;
    assert_eq!(l.open_streams(), 0);
}

/// Up to the end of an answer's head.
async fn read_answer(client: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 1024];
    while !out.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client.read(&mut b).await.unwrap();
        assert!(n > 0, "closed without an answer");
        out.extend_from_slice(&b[..n]);
    }
    out
}

/// A revoking reload during a stuck preamble write ends it at once (the
/// write races the stream's close), not at the 10 s deadline: 502 `dial`,
/// as Go's write on the closed connection fails.
#[tokio::test(start_paused = true)]
async fn revoke_during_preamble_write_ends_it() {
    let stack = FakeStack::new(stuck_dial());
    let live = LiveDoc::default();
    let l = Link::new(stack.clone(), live.source());
    let allow = one_peer_doc(&[("tok-a", "gitea", "w1")]);
    live.store(Some(allow.clone()));
    l.reload(Some(allow));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let srv = serve_one(&l, Path::Data, server);
    let t0 = tokio::time::Instant::now();
    client.write_all(DATA_REQ).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(l.open_streams(), 1, "the stream never opened");
    let revoke = parse(&doc_json(&[], &[]));
    live.store(Some(revoke.clone()));
    l.reload(Some(revoke));
    let out = read_answer(&mut client).await;
    let took = t0.elapsed();
    assert!(
        out.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(took < Duration::from_secs(2), "answered after {took:?}");
    assert_eq!(rejected(&l, "data", "dial"), 1.0);
    drop(client);
    let _ = srv.await;
    assert_eq!(l.open_streams(), 0);
}

/// A revoking reload while the 200 line can't be written (the client
/// reads nothing, the connection takes 16 bytes) ends the hijack: the
/// write races the stream's close, so the spliced part ends (Task M: it
/// runs in its own task; `serve_conn` returns at the hijack) and the
/// client's connection is closed.
#[tokio::test(start_paused = true)]
async fn revoke_during_established_write_ends_it() {
    let log = Arc::new(AgentLog::default());
    let stack = FakeStack::new(echo_dial(log.clone()));
    let live = LiveDoc::default();
    let l = Link::new(stack.clone(), live.source());
    let allow = one_peer_doc(&[]);
    live.store(Some(allow.clone()));
    l.reload(Some(allow));
    let (mut client, server) = tokio::io::duplex(16);
    let srv = serve_one(&l, Path::Control, server);
    client
        .write_all(b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(l.open_streams(), 1, "the stream never opened");
    // The server's connection task ends at the hijack (Task M trim); the
    // stream lives on in its own task, blocked in the 200 line's write.
    tokio::time::timeout(Duration::from_secs(1), srv)
        .await
        .expect("serve_conn kept running past the hijack")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(l.open_streams(), 1, "the hijack ended on its own");
    let revoke = parse(&doc_json(&[], &[]));
    live.store(Some(revoke.clone()));
    l.reload(Some(revoke));
    assert_eq!(l.open_streams(), 0);
    // The blocked write ended: the client reads what fit (16 bytes of the
    // 200 line), then the end of the stream.
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), client.read_to_end(&mut got))
        .await
        .expect("the spliced part still blocked in the 200 line's write")
        .unwrap();
    assert!(got.len() <= 16, "{got:?}");
}

/// Dropping the role without `close()` ends every open stream too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_role_drop_closes_streams() {
    let dir = TempDir::new("drop");
    let key_path = dir.0.join("link.key");
    let k = tunnel::generate_key().unwrap();
    std::fs::write(&key_path, format!("{}\n", key_b64(&k))).unwrap();
    let doc_path = dir.0.join("link.json");
    std::fs::write(
        &doc_path,
        doc_json(&[("w1", [1; 32], "10.214.0.10", "ready")], &[]),
    )
    .unwrap();
    let lc = LinkConfig {
        key: key_path,
        file: doc_path,
        port: 0,
        control: "127.0.0.1:0".parse().unwrap(),
        data: "127.0.0.1:0".parse().unwrap(),
        tls_key: dir.0.join("tls.key"),
        tls_cert: dir.0.join("tls.crt"),
        ca_file: dir.0.join("ca.crt"),
    };
    let r = link_role::start_with(&lc, &Arc::new(Metrics::new()));
    let l = r.link().expect("no link").clone();
    let mut streams = None;
    for _ in 0..100 {
        if let (Some(a), Some(b)) = (
            l.open_test_stream(Path::Control, "w1"),
            l.open_test_stream(Path::Data, "w1"),
        ) {
            streams = Some((a, b));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _streams = streams.expect("the document never applied");
    assert_eq!(l.open_streams(), 2);
    drop(r);
    assert_eq!(l.open_streams(), 0, "a stream outlived the role");
}

/// The bytes a client sends with its CONNECT (read by the server past the
/// request head) reach the worker after link's preamble (Go's
/// `brw.Reader`), on both paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hijack_forwards_buffered_bytes() {
    let f = fixture().await;
    let w = f.worker("w1", "10.214.0.10");
    f.apply(&[(&w, "ready")], &[("tok-a", "gitea", "w1")]).await;
    for (addr, req) in [
        (f.ctl, "CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n"),
        (
            f.data,
            "CONNECT gitea.web.relay:3000 HTTP/1.1\r\nHost: gitea.web.relay:3000\r\nProxy-Authorization: Bearer tok-a\r\n\r\n",
        ),
    ] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let tail = "early bytes\nand more\n".repeat(100);
        c.write_all(format!("{req}{tail}").as_bytes()).await.unwrap();
        let head = tokio::time::timeout(Duration::from_secs(10), read_head(&mut c)).await.unwrap().unwrap();
        assert_eq!(head, b"HTTP/1.1 200 Connection established\r\n\r\n");
        if addr == f.data {
            assert_eq!(w.line().await, "{\"instance\":\"gitea\",\"service\":\"web\",\"port\":3000}\n");
        }
        let mut got = vec![0u8; tail.len()];
        tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), tail);
        echoes(&mut c, "after").await;
    }
}

/// A revoking reload racing CONNECTs (1000 rounds): when `reload`
/// returns, no stream it revoked is open, every client connection of one
/// ends, and nothing a client sends afterwards reaches an agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_racing_connects_no_survivor() {
    let log = Arc::new(AgentLog::default());
    let stack = FakeStack::new(echo_dial(log.clone()));
    let live = LiveDoc::default();
    let l = Link::new(stack.clone(), live.source());
    let (ctl, data) = serve_link(&l).await;
    let allow = parse(&doc_json(
        &[("w1", [1; 32], "10.214.0.10", "ready")],
        &[("tok-a", "gitea", "w1")],
    ));
    let revoke = parse(&doc_json(&[], &[]));
    let mut opened = 0usize;
    for round in 0..1000usize {
        live.store(Some(allow.clone()));
        l.reload(Some(allow.clone()));
        let mut clients = Vec::new();
        for k in 0..2 {
            let (addr, req) = if k == 0 {
                (
                    ctl,
                    "CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n"
                        .to_string(),
                )
            } else {
                (
                    data,
                    "CONNECT gitea.web.relay:80 HTTP/1.1\r\nHost: gitea.web.relay:80\r\nProxy-Authorization: Bearer tok-a\r\n\r\n"
                        .to_string(),
                )
            };
            clients.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                c.write_all(req.as_bytes()).await.unwrap();
                c
            }));
        }
        // Let some get further than others.
        if round % 4 != 0 {
            tokio::time::sleep(Duration::from_micros((round % 7) as u64 * 150)).await;
        }
        live.store(Some(revoke.clone()));
        l.reload(Some(revoke.clone()));
        assert_eq!(
            l.open_streams(),
            0,
            "round {round}: a stream survived the reload"
        );
        for t in clients {
            let mut c = t.await.unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 256];
            let _ = c.write_all(b"after the reload").await;
            let r = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&b[..n]),
                    }
                }
            })
            .await;
            assert!(
                r.is_ok(),
                "round {round}: a client connection stays open: {:?}",
                String::from_utf8_lossy(&got)
            );
            let s = String::from_utf8_lossy(&got);
            assert!(
                !s.contains("after the reload"),
                "round {round}: echoed after the reload: {s:?}"
            );
            if s.starts_with("HTTP/1.1 200 ") {
                opened += 1;
            }
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while log.open.load(Ordering::SeqCst) != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent connections left open"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for g in log.got.lock().unwrap().iter() {
        let s = String::from_utf8_lossy(g);
        assert!(
            !s.contains("after the reload"),
            "an agent got bytes sent after the reload: {s:?}"
        );
    }
    // The race was real: some CONNECTs got their 200 before the reload.
    assert!(opened > 0, "no stream ever opened before a reload");
    assert!(rejected(&l, "control", "unknown_peer") + rejected(&l, "control", "revoked") > 0.0);
}

/// D24: a panic in the handler answers 500 `internal error` and is
/// counted; the link goes on serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_handler_500_and_counted() {
    let log = Arc::new(AgentLog::default());
    let stack = FakeStack::new(echo_dial(log));
    let doc = one_peer_doc(&[]);
    let d2 = doc.clone();
    let l = Link::new(stack, Arc::new(move || Some(d2.clone())));
    let m = Arc::new(Metrics::new());
    l.count_panics_in(m.clone());
    l.reload(Some(doc));
    let (ctl, _) = serve_link(&l).await;
    l.panic_next_request();
    let mut c = TcpStream::connect(ctl).await.unwrap();
    c.write_all(b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    let s = String::from_utf8_lossy(&out);
    assert!(
        s.starts_with("HTTP/1.1 500 Internal Server Error\r\n")
            && s.ends_with("\r\n\r\ninternal error\n"),
        "{s}"
    );
    let lines = wg::goport::prom::Gatherer::gather(&*m.registry);
    let text = format!("{:?}", lines.families);
    assert!(
        text.contains("wg_panics_total") && text.contains("link_control"),
        "{text}"
    );
    assert_eq!(l.open_streams(), 0);
    assert_eq!(
        connect(ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        200
    );
}

/// A dial that fails while the stream is open answers 502 `dial`; the
/// stream is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_failure_is_502() {
    let stack = FakeStack::new(failing_dial(DialError::Refused));
    let doc = one_peer_doc(&[]);
    let d2 = doc.clone();
    let l = Link::new(stack, Arc::new(move || Some(d2.clone())));
    l.reload(Some(doc));
    let (ctl, _) = serve_link(&l).await;
    assert_eq!(
        connect(ctl, "CONNECT", "10.214.0.10:7443", &[]).await.0,
        502
    );
    assert_eq!(rejected(&l, "control", "dial"), 1.0);
    assert_eq!(l.open_streams(), 0);
}

/// Link peers carry no endpoint and no keepalive (Go's
/// `PeerConfig{PublicKey, IP}`).
#[test]
fn link_peers_have_no_endpoint_or_keepalive() {
    let stack = FakeStack::new(failing_dial(DialError::Refused));
    let l = Link::new(stack.clone(), Arc::new(|| None));
    l.reload(Some(parse(&doc_json(
        &[
            ("w1", [1; 32], "10.214.0.10", "ready"),
            ("w2", [2; 32], "10.214.0.11", "enrolling"),
        ],
        &[],
    ))));
    let ps = stack.peers.lock().unwrap().clone();
    assert_eq!(ps.len(), 2);
    for p in ps {
        assert!(p.endpoint.is_none() && p.keepalive == 0, "{p:?}");
    }
}

/// Task M (deny side `process-memory-budget`): a spliced stream is
/// charged `LINK_STREAM_COST` with the process-wide governor before its
/// dial and gives it back when it ends; with nothing left for the link the
/// CONNECT is refused as a failed dial (502, `rejected{control,dial}`), no
/// dial made. RED with the charge skipped: the governor holds nothing and
/// the second CONNECT is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn governor_charges_each_stream_and_refuses_as_dial() {
    use wg::governor::{Config, Governor, Role, LINK_STREAM_COST};
    let log = Arc::new(AgentLog::default());
    let stack = FakeStack::new(echo_dial(log.clone()));
    let doc = one_peer_doc(&[]);
    let d2 = doc.clone();
    let l = Link::new(stack.clone(), Arc::new(move || Some(d2.clone())));
    l.reload(Some(doc));
    // Room for one stream's own state and nothing else.
    let g = Governor::with_config(Config {
        floors: [LINK_STREAM_COST, 0, 0],
        reserves: [0; 3],
        pool: 0,
        share: 0,
    });
    l.set_governor(g.clone());
    let (ctl, _) = serve_link(&l).await;
    let req = b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n";
    let mut a = TcpStream::connect(ctl).await.unwrap();
    a.write_all(req).await.unwrap();
    assert_eq!(
        read_head(&mut a).await.unwrap(),
        b"HTTP/1.1 200 Connection established\r\n\r\n"
    );
    assert_eq!(g.used(Role::Link), LINK_STREAM_COST);
    let dials = stack.dials.lock().unwrap().len();
    let mut b = TcpStream::connect(ctl).await.unwrap();
    b.write_all(req).await.unwrap();
    // The pin's link case (accepted/process_memory_budget.json).
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/process_memory_budget")).unwrap();
    let case = pin["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["at"] == "link_connect")
        .unwrap();
    assert_eq!(case["room"], serde_json::json!(["link_stream_cost"]));
    assert_eq!(case["held"], 1);
    let head = String::from_utf8(read_head(&mut b).await.unwrap()).unwrap();
    let want = case["rust"]["reply"].as_str().unwrap();
    assert!(head.starts_with(&format!("{want}\r\n")), "{head}");
    let reason = case["rust"]["reason"].as_str().unwrap();
    assert_eq!(rejected(&l, "control", reason), 1.0);
    assert_eq!(g.refused(Role::Link), 1);
    assert_eq!(
        stack.dials.lock().unwrap().len(),
        dials,
        "no dial for the refused stream"
    );
    assert_eq!(l.open_streams(), 1);
    drop(a);
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while (l.open_streams() != 0 || g.used(Role::Link) != 0) && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!((l.open_streams(), g.used(Role::Link)), (0, 0));
    // The charge is back: the next stream is admitted.
    let mut c = TcpStream::connect(ctl).await.unwrap();
    c.write_all(req).await.unwrap();
    assert_eq!(
        read_head(&mut c).await.unwrap(),
        b"HTTP/1.1 200 Connection established\r\n\r\n"
    );
}

/// The measured per-stream overhead (PORTING.md "D12"): idle spliced
/// streams with a tunnel side that holds no buffer. Linux only (RSS from
/// /proc/self/statm); run by hand: `cargo test --test link --
/// --ignored per_stream_overhead --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measurement"]
async fn per_stream_overhead() {
    struct Idle;
    impl tokio::io::AsyncRead for Idle {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    impl tokio::io::AsyncWrite for Idle {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            d: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(d.len()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl UpStream for Idle {
        fn poll_peek(
            &mut self,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
        fn consume(&mut self, _: usize) {}
        fn poll_send_space(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(8192))
        }
    }
    fn rss() -> usize {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap();
        s.split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<usize>()
            .unwrap()
            * 4096
    }
    let dial: support::DialFn = Box::new(|_, _| -> UpDial {
        Box::pin(async {
            let up: Box<dyn UpStream> = Box::new(Idle);
            Ok(up)
        })
    });
    let stack = FakeStack::new(dial);
    let doc = one_peer_doc(&[]);
    let d2 = doc.clone();
    let l = Link::new(stack.clone(), Arc::new(move || Some(d2.clone())));
    l.set_limits(Limits {
        max_control_streams: 100_000,
        max_control_per_peer: 100_000,
        ..Limits::default()
    });
    l.reload(Some(doc));
    let (ctl, _) = serve_link(&l).await;
    let req = b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\nHost: 10.214.0.10:7443\r\n\r\n";
    let open = |n: usize| {
        let mut cs = Vec::new();
        for _ in 0..n {
            cs.push(async move {
                let mut c = TcpStream::connect(ctl).await.unwrap();
                c.write_all(req).await.unwrap();
                assert_eq!(
                    read_head(&mut c).await.unwrap(),
                    b"HTTP/1.1 200 Connection established\r\n\r\n"
                );
                c
            });
        }
        cs
    };
    let mut held = Vec::new();
    for f in open(200) {
        held.push(f.await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rss();
    let cg_before = cgroup::read();
    const N: usize = 2000;
    for f in open(N) {
        held.push(f.await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = rss();
    // The cgroup's view (Task 18 step 3): two kernel sockets a stream
    // here (the client's and the accepted one; the tunnel side is the
    // fake's, no socket).
    if let (Some(b), Some(a)) = (cg_before, cgroup::read()) {
        println!(
            "{}",
            cgroup::per(
                "(b) an idle spliced link stream, 2 sockets included",
                b,
                a,
                N
            )
        );
    }
    assert_eq!(l.open_streams(), N + 200);
    let per = after.saturating_sub(before) / N;
    println!("per_stream_overhead: {per} B per idle spliced stream ({N} streams, RSS {before} -> {after}; client sockets in-process)");
    let _ = stack;
}
