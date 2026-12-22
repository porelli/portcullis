//! forward, splice and serve as Go's (the deleted main.go `serve`, `forward`,
//! `splice`): the three Go tests of main_test.go (`TestForwardsWithHeader`,
//! `TestHalfCloseSplice`, `TestEdgeDownClosesClient`) and the plan's
//! Review Focus cases. Every socket is on loopback.
//!
//! The tests share the `test-hooks` counters (`serve::open_connections`,
//! `serve::set_max_connections`), so each one runs alone (`run` holds a
//! lock) on its own runtime, dropped before the next test starts.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forwarder::serve::{self, serve};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

static LOCK: Mutex<()> = Mutex::new(());

/// Runs one test alone on a fresh multi-thread runtime; the runtime (and
/// every task the test left) is gone before the lock is released.
fn run<F: Future<Output = ()>>(f: F) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(f);
    drop(rt);
}

/// FORWARDER_ORACLE_REQUIRE=1 (CI): a skip is a failure.
fn required() -> bool {
    std::env::var("FORWARDER_ORACLE_REQUIRE").as_deref() == Ok("1")
}

fn after(d: Duration) -> Instant {
    Instant::now().checked_add(d).expect("deadline")
}

const SIGV2: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// A PROXY v2 header as the tests' own minimal reader sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    version: u8,
    command: u8,
    family: u8,
    src: SocketAddr,
    dst: SocketAddr,
}

/// Reads one v2 header: the signature, version/command, family, length
/// and the TCPv4 / TCPv6 addresses (no TLVs expected: the length must be
/// exactly the addresses').
async fn read_header<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Header> {
    let mut fixed = [0u8; 16];
    r.read_exact(&mut fixed).await?;
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    if fixed[..12] != SIGV2 {
        return Err(bad("signature"));
    }
    let len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    // Fixed offsets only (the length was checked): a sub-slice of `body`.
    let at = |from: usize, to: usize| body[from..to].to_vec();
    let port = |b: Vec<u8>| u16::from_be_bytes([b[0], b[1]]);
    let (src, dst) = match (fixed[13], len) {
        (0x11, 12) => {
            let ip = |b: Vec<u8>| IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            (
                SocketAddr::new(ip(at(0, 4)), port(at(8, 10))),
                SocketAddr::new(ip(at(4, 8)), port(at(10, 12))),
            )
        }
        (0x21, 36) => {
            let ip = |b: Vec<u8>| {
                let a: [u8; 16] = b.try_into().expect("16 bytes");
                IpAddr::V6(Ipv6Addr::from(a))
            };
            (
                SocketAddr::new(ip(at(0, 16)), port(at(32, 34))),
                SocketAddr::new(ip(at(16, 32)), port(at(34, 36))),
            )
        }
        _ => return Err(bad("family / length")),
    };
    Ok(Header {
        version: fixed[12] >> 4,
        command: fixed[12] & 0x0F,
        family: fixed[13],
        src,
        dst,
    })
}

/// Go `edgeStub`: accepts on 127.0.0.1 (after `delay`), reads the PROXY
/// header and hands the rest of the stream to `f`. Returns the address
/// and the number of connections accepted.
async fn edge_stub<F, Fut>(delay: Duration, f: F) -> (SocketAddrV4, Arc<AtomicUsize>)
where
    F: Fn(Header, BufReader<TcpStream>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("edge listen");
    let SocketAddr::V4(addr) = ln.local_addr().expect("edge addr") else {
        panic!("edge is not IPv4");
    };
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = accepts.clone();
    let f = Arc::new(f);
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        loop {
            let Ok((c, _)) = ln.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let f = f.clone();
            tokio::spawn(async move {
                let mut br = BufReader::new(c);
                if let Ok(h) = read_header(&mut br).await {
                    f(h, br).await;
                }
            });
        }
    });
    (addr, accepts)
}

/// Go `startForwarder`: serve on 127.0.0.1:0; dropping the sender stops it.
async fn start_forwarder(edge: SocketAddrV4) -> (SocketAddr, oneshot::Sender<()>) {
    let ln = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("forwarder listen");
    let addr = ln.local_addr().expect("forwarder addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(serve(ln, edge, async move {
        let _ = stopped.await;
    }));
    (addr, stop)
}

/// The client's read ended (EOF or an error), not the timeout.
async fn read_ends(c: &mut TcpStream, limit: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(timeout(limit, c.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
}

async fn wait_for(limit: Duration, cond: impl Fn() -> bool) -> bool {
    let deadline = after(limit);
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

/// Go `TestForwardsWithHeader`.
#[test]
fn forwards_with_header() {
    run(async {
        let (got, mut header) = mpsc::unbounded_channel();
        let (edge, _) = edge_stub(Duration::ZERO, move |h, mut br| {
            let got = got.clone();
            async move {
                let _ = got.send(h);
                let mut line = String::new();
                let _ = br.read_line(&mut line).await;
                let _ = br
                    .get_mut()
                    .write_all(format!("re:{line}").as_bytes())
                    .await;
            }
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        c.write_all(b"hello\n").await.expect("write");
        let mut reply = String::new();
        let mut br = BufReader::new(&mut c);
        let _ = timeout(Duration::from_secs(5), br.read_line(&mut reply)).await;
        let h = timeout(Duration::from_secs(5), header.recv())
            .await
            .expect("no header within 5 s")
            .expect("header");
        assert!(
            h.version == 2 && h.command == 1 && h.family == 0x11,
            "header {h:?}"
        );
        let local = c.local_addr().expect("client addr");
        assert_eq!(h.src, local, "source, want the peer");
        assert_eq!(h.dst, fw, "destination");
        assert_eq!(reply, "re:hello\n");
    });
}

/// Go `TestHalfCloseSplice`: the client finishes sending (CloseWrite) and
/// still reads the whole answer the edge sends after seeing EOF.
#[test]
fn half_close_splice() {
    run(async {
        let (edge, _) = edge_stub(Duration::ZERO, |_, mut br| async move {
            let mut body = Vec::new();
            let _ = br.read_to_end(&mut body).await;
            let mut c = br.into_inner();
            let mut out = b"got ".to_vec();
            out.extend_from_slice(&body);
            let _ = c.write_all(&out).await;
            let _ = c.shutdown().await;
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        c.write_all(b"request body").await.expect("write");
        c.shutdown().await.expect("close write");
        let mut all = Vec::new();
        let r = timeout(Duration::from_secs(5), c.read_to_end(&mut all)).await;
        assert!(
            matches!(r, Ok(Ok(_))) && all == b"got request body",
            "read {:?} {r:?}",
            String::from_utf8_lossy(&all)
        );
    });
}

/// Go `TestEdgeDownClosesClient`.
#[test]
fn edge_down_closes_client() {
    run(async {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let SocketAddr::V4(dead) = ln.local_addr().expect("addr") else {
            panic!("not IPv4");
        };
        drop(ln);
        let (fw, _stop) = start_forwarder(dead).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        assert!(
            read_ends(&mut c, Duration::from_secs(10)).await,
            "client still open with the edge down"
        );
    });
}

/// The client sends 4 bytes and resets before the edge accepts (the dial
/// itself completes into the edge's backlog at once, so the reset lands
/// while splicing); the edge still gets the header (with the client's
/// address, taken at accept as Go's) and reads to EOF or a reset; the
/// forwarder's connection ends. Review Focus 1 proper (a reset while the
/// dial is pending) is `client_reset_before_dial_closes_both`.
#[test]
fn client_reset_before_edge_accept() {
    run(async {
        assert_eq!(serve::open_connections(), 0, "connections left over");
        let (got, mut done) = mpsc::unbounded_channel();
        let (edge, _) = edge_stub(Duration::from_millis(500), move |h, mut br| {
            let got = got.clone();
            async move {
                let mut body = Vec::new();
                let r = timeout(Duration::from_secs(5), br.read_to_end(&mut body)).await;
                let _ = got.send((h, body, r.is_ok()));
            }
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        let local = c.local_addr().expect("client addr");
        c.write_all(b"ping").await.expect("write");
        socket2::SockRef::from(&c)
            .set_linger(Some(Duration::ZERO))
            .expect("SO_LINGER 0");
        drop(c);
        let (h, body, ended) = timeout(Duration::from_secs(5), done.recv())
            .await
            .expect("edge got no connection within 5 s")
            .expect("edge result");
        assert_eq!((h.family, h.src, h.dst), (0x11, local, fw), "header {h:?}");
        assert!(ended, "edge read neither EOF nor a reset within 5 s");
        // A prefix of `ping`, empty included: whether the bytes reach the
        // edge depends on the RST racing the forwarder's read (as in Go).
        // This doesn't prove `ping` was delivered.
        assert!(b"ping".starts_with(&body), "edge got {body:?}");
        assert!(
            wait_for(Duration::from_secs(5), || serve::open_connections() == 0).await,
            "forwarder connections still open: {}",
            serve::open_connections()
        );
    });
}

/// Review Focus 1: the client sends 4 bytes and resets while the
/// forwarder's dial to the edge is still pending (the edge's accept queue
/// is full: listen(0) with its one slot taken, so the SYN is dropped).
/// Once the slot frees, the SYN retransmit (~1 s) connects: the edge gets
/// the header with the reset client's address (taken at accept, as Go's)
/// and reads to EOF or a reset; the forwarder's connection ends. Never a
/// hang. Deterministic: no handshake to the edge can complete before the
/// filler is accepted. Linux's backlog semantics.
#[cfg(target_os = "linux")]
#[test]
fn client_reset_before_dial_closes_both() {
    use socket2::{Domain, Socket, Type};
    run(async {
        assert_eq!(serve::open_connections(), 0, "connections left over");
        let edge = Socket::new(Domain::IPV4, Type::STREAM, None).expect("socket");
        let any: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        edge.bind(&any.into()).expect("bind");
        edge.listen(0).expect("listen(0)");
        let Some(SocketAddr::V4(edge_addr)) = edge.local_addr().expect("addr").as_socket() else {
            panic!("not IPv4");
        };
        let filler = std::net::TcpStream::connect(edge_addr).expect("filler");
        edge.set_nonblocking(true).expect("nonblocking");
        let edge = TcpListener::from_std(std::net::TcpListener::from(edge)).expect("edge listener");
        let (fw, _stop) = start_forwarder(edge_addr).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        let local = c.local_addr().expect("client addr");
        // The forwarder has accepted (its addresses are taken) and is dialling.
        assert!(
            wait_for(Duration::from_secs(5), || serve::open_connections() == 1).await,
            "forwarder never accepted: {}",
            serve::open_connections()
        );
        c.write_all(b"ping").await.expect("write");
        socket2::SockRef::from(&c)
            .set_linger(Some(Duration::ZERO))
            .expect("SO_LINGER 0");
        drop(c);
        // The reset doesn't end the pending dial (Go doesn't watch the
        // client while dialling either).
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(serve::open_connections(), 1, "the dial ended early");
        // That the dial is still pending is proven by the full queue (the
        // filler holds its one slot, so no SYN of the forwarder's can be
        // answered) and by the forwarder's task still being open; the
        // first accept below must be the filler.
        // Free the queue slot: the filler is the queue's only connection.
        let (first, _) = timeout(Duration::from_secs(1), edge.accept())
            .await
            .expect("filler accept timed out")
            .expect("filler accept");
        let filler_local = filler.local_addr().expect("filler addr");
        assert_eq!(
            first.peer_addr().expect("peer"),
            filler_local,
            "first accept is the filler"
        );
        drop(first);
        drop(filler);
        let (up, _) = timeout(Duration::from_secs(5), edge.accept())
            .await
            .expect("the forwarder's dial never reached the edge")
            .expect("edge accept");
        let mut br = BufReader::new(up);
        let h = timeout(Duration::from_secs(5), read_header(&mut br))
            .await
            .expect("no header within 5 s")
            .expect("header");
        assert_eq!((h.family, h.src, h.dst), (0x11, local, fw), "header {h:?}");
        let mut body = Vec::new();
        let r = timeout(Duration::from_secs(5), br.read_to_end(&mut body)).await;
        assert!(r.is_ok(), "edge read neither EOF nor a reset within 5 s");
        // A prefix of `ping`, empty included (the RST may discard it first);
        // this doesn't prove `ping` was delivered.
        assert!(b"ping".starts_with(&body), "edge got {body:?}");
        drop(br);
        assert!(
            wait_for(Duration::from_secs(5), || serve::open_connections() == 0).await,
            "forwarder connections still open: {}",
            serve::open_connections()
        );
    });
}

/// xorshift64*: the seeded payload.
fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.max(1);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Review Focus 2: the edge doesn't read for 2 s while the client sends
/// 1 MiB and half-closes; the edge gets every byte.
#[test]
fn slow_edge_gets_every_byte() {
    run(async {
        let (got, mut done) = mpsc::unbounded_channel();
        let (edge, _) = edge_stub(Duration::ZERO, move |_, mut br| {
            let got = got.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let mut body = Vec::new();
                let _ = br.read_to_end(&mut body).await;
                let _ = got.send((body.len(), Sha256::digest(&body).to_vec()));
            }
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let data = payload(1, 1 << 20);
        let want = Sha256::digest(&data).to_vec();
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        timeout(Duration::from_secs(30), c.write_all(&data))
            .await
            .expect("write timed out")
            .expect("write");
        c.shutdown().await.expect("close write");
        let (n, sum) = timeout(Duration::from_secs(30), done.recv())
            .await
            .expect("edge timed out")
            .expect("edge result");
        assert_eq!(n, data.len());
        assert_eq!(sum, want, "sha256");
        assert!(
            read_ends(&mut c, Duration::from_secs(5)).await,
            "client not closed"
        );
    });
}

/// Review Focus 3: the edge's accept queue is full (listen(0) with its one
/// slot taken), so the SYN is dropped and the dial hangs; the client is
/// closed by the 5 s dial timeout. Linux's backlog semantics.
#[cfg(target_os = "linux")]
#[test]
fn dial_timeout_closes_client_at_5s() {
    use socket2::{Domain, Socket, Type};
    run(async {
        let edge = Socket::new(Domain::IPV4, Type::STREAM, None).expect("socket");
        let any: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        edge.bind(&any.into()).expect("bind");
        edge.listen(0).expect("listen(0)");
        let Some(SocketAddr::V4(edge_addr)) = edge.local_addr().expect("addr").as_socket() else {
            panic!("not IPv4");
        };
        let _filler = std::net::TcpStream::connect(edge_addr).expect("filler");
        let (fw, _stop) = start_forwarder(edge_addr).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        let start = Instant::now();
        assert!(
            read_ends(&mut c, Duration::from_secs(10)).await,
            "client still open"
        );
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(4500) && took <= Duration::from_secs(6),
            "client closed after {took:?}, want ~5 s"
        );
        drop(edge);
    });
}

/// Review Focus 5: a forwarder bound by `listen::bind` on `[::]:0` (one
/// dual-stack socket): an IPv4 client gets a TCPv4 header, an IPv6 client
/// a TCPv6 one.
#[test]
fn dual_stack_ipv4_client_gets_tcpv4_header() {
    run(async {
        if let Err(e) = std::net::TcpListener::bind("[::1]:0") {
            assert!(
                !required(),
                "FORWARDER_ORACLE_REQUIRE=1: no IPv6 loopback ({e}), the dual-stack case can't run"
            );
            println!("skipped: no IPv6 loopback on this host ({e})");
            return;
        }
        let (got, mut header) = mpsc::unbounded_channel();
        let (edge, _) = edge_stub(Duration::ZERO, move |h, mut br| {
            let got = got.clone();
            async move {
                let _ = got.send(h);
                let mut sink = Vec::new();
                let _ = br.read_to_end(&mut sink).await;
            }
        })
        .await;
        let get = |k: &str| match k {
            "PORTCULLIS_VPN_EDGE" => Some(edge.to_string()),
            "FORWARDER_LISTEN" => Some("[::]:0".to_string()),
            _ => None,
        };
        let cfg = forwarder::config::from_env(&get).expect("config");
        let ln = forwarder::listen::bind(&cfg.listen, &cfg.listen_raw).expect("bind");
        let bound = ln.local_addr().expect("addr");
        if !bound.is_ipv6() {
            assert!(
                !required(),
                "FORWARDER_ORACLE_REQUIRE=1: [::]:0 listened on {bound} (no IPv4-mapped IPv6)"
            );
            println!("skipped: [::]:0 is not dual-stack here ({bound})");
            return;
        }
        let port = bound.port();
        let (_stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(serve(ln, edge, async move {
            let _ = stopped.await;
        }));
        for (ip, family) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), 0x11),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), 0x21),
        ] {
            let to = SocketAddr::new(ip, port);
            let mut c = TcpStream::connect(to).await.expect("dial forwarder");
            let local = c.local_addr().expect("client addr");
            c.write_all(b"x").await.expect("write");
            let h = timeout(Duration::from_secs(5), header.recv())
                .await
                .expect("no header")
                .expect("header");
            assert_eq!((h.family, h.src, h.dst), (family, local, to), "client {ip}");
            c.shutdown().await.expect("close write");
        }
    });
}

/// The edge answers and half-closes first; the client reads the answer to
/// EOF, then still sends, and the edge receives it.
#[test]
fn half_close_edge_first() {
    run(async {
        let (got, mut done) = mpsc::unbounded_channel();
        let (edge, _) = edge_stub(Duration::ZERO, move |_, mut br| {
            let got = got.clone();
            async move {
                let _ = br.get_mut().write_all(b"hello from edge").await;
                let _ = br.get_mut().shutdown().await;
                let mut body = Vec::new();
                let _ = br.read_to_end(&mut body).await;
                let _ = got.send(body);
            }
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
        let mut first = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut first))
            .await
            .expect("edge answer timed out")
            .expect("read");
        assert_eq!(first, b"hello from edge");
        c.write_all(b"late request").await.expect("write after EOF");
        c.shutdown().await.expect("close write");
        let body = timeout(Duration::from_secs(5), done.recv())
            .await
            .expect("edge timed out")
            .expect("edge result");
        assert_eq!(body, b"late request");
    });
}

/// Resets the cap when the test ends, however it ends.
struct Cap;
impl Drop for Cap {
    fn drop(&mut self) {
        serve::set_max_connections(serve::MAX_CONNECTIONS);
    }
}

/// D12: one connection over the cap is accepted and closed at once,
/// without a dial to the edge.
#[test]
fn over_cap_connection_closed_at_once() {
    run(async {
        let _cap = Cap;
        serve::set_max_connections(2);
        let (edge, accepts) = edge_stub(Duration::ZERO, |_, mut br| async move {
            let mut sink = Vec::new();
            let _ = br.read_to_end(&mut sink).await;
        })
        .await;
        let (fw, _stop) = start_forwarder(edge).await;
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut c = TcpStream::connect(fw).await.expect("dial forwarder");
            c.write_all(b"a").await.expect("write");
            held.push(c);
        }
        assert!(
            wait_for(Duration::from_secs(5), || accepts.load(Ordering::SeqCst)
                == 2)
            .await,
            "edge accepts {}",
            accepts.load(Ordering::SeqCst)
        );
        let mut third = TcpStream::connect(fw).await.expect("dial forwarder");
        assert!(
            read_ends(&mut third, Duration::from_secs(1)).await,
            "over-cap client not closed at once"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 2, "the edge was dialled");
        assert_eq!(serve::open_connections(), 2);
        drop(held);
    });
}
