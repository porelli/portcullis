//! The way to Traefik: the dial (only with [`SessionFacts`]), the PROXY
//! v2 header, and the splice (edge.go `forward`'s dial and `splice`).
//!
//! The splice copies both ways, records activity on every read, and
//! half-closes the destination when its source ends (EOF or an error) or
//! a write fails; it returns when both ways ended. Every connection the
//! edge splices (a kernel TCP stream, a tunnel stream) can half-close, so
//! Go's full-close fallback for a destination without `CloseWrite` has no
//! Rust case.
//!
//! Memory (Q2; the bound is the session's slot, [`super::budget`]): each
//! direction reads into its own [`SPLICE_BUFFER`] (4 KiB; Go reads 32
//! KiB), allocated when the direction first polls its source and freed
//! when a read finds nothing (an idle session holds no buffer). Nothing
//! is borrowed or given back mid-session: a direction blocked on a write
//! holds only its own buffer, which its slot paid for at admission.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};

use super::admit::SessionFacts;

/// A direction's buffer: 4 KiB (Go's is 32 KiB; the bytes on the wire are
/// the same, only Rust's reads are smaller; PORTING.md "Edge memory").
pub const SPLICE_BUFFER: usize = 4 << 10;

/// Go's `net.Dialer{Timeout, LocalAddr: local}.Dial("tcp4", traefik)`
/// (a zero timeout is no timeout, as Go's). Only an admitted connection's
/// facts open this; the PROXY header follows with [`write_header`] once
/// the session is registered and re-checked.
pub(crate) async fn dial_traefik(
    _facts: &SessionFacts,
    traefik: SocketAddrV4,
    local: Ipv4Addr,
    timeout: Duration,
) -> Result<TcpStream, DialFailed> {
    let s = TcpSocket::new_v4().map_err(|_| DialFailed::Dial)?;
    if !local.is_unspecified() {
        s.bind(SocketAddr::V4(SocketAddrV4::new(local, 0)))
            .map_err(|_| DialFailed::Dial)?;
    }
    let connect = s.connect(SocketAddr::V4(traefik));
    let c = if timeout.is_zero() {
        connect.await.map_err(|_| DialFailed::Dial)?
    } else {
        match tokio::time::timeout(timeout, connect).await {
            Ok(Ok(c)) => c,
            _ => return Err(DialFailed::Dial),
        }
    };
    // Go's dialer sets TCP_NODELAY and the keepalive on every TCPConn
    // (errors ignored).
    let _ = c.set_nodelay(true);
    go_keepalive(&c);
    Ok(c)
}

/// Go 1.23+'s keepalive on every TCPConn `net.Listen` accepts or
/// `net.Dialer` dials with a zero KeepAlive / KeepAliveConfig
/// (`newTCPConn`): SO_KEEPALIVE, idle 15 s, interval 15 s, count 9. Its
/// error is ignored, as Go's.
pub(crate) fn go_keepalive(c: &TcpStream) {
    const GO_KEEPALIVE: Duration = Duration::from_secs(15);
    let k = socket2::TcpKeepalive::new()
        .with_time(GO_KEEPALIVE)
        .with_interval(GO_KEEPALIVE)
        .with_retries(9);
    let _ = socket2::SockRef::from(c).set_tcp_keepalive(&k);
}

/// The PROXY v2 header naming the admitted client, go-proxyproto's
/// bytes, in one write (Go writes it right after the dial).
pub(crate) async fn write_header(
    facts: &SessionFacts,
    up: &mut TcpStream,
    traefik: SocketAddrV4,
) -> Result<(), DialFailed> {
    let hdr = gocompat::proxyproto::header_v2_from_addrs(
        SocketAddr::V4(facts.client()),
        SocketAddr::V4(traefik),
    );
    up.write_all(&hdr).await.map_err(|_| DialFailed::Header)
}

/// Why the way to Traefik failed (both close the client uncounted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialFailed {
    Dial,
    Header,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Copying,
    ShuttingDown,
    Done,
}

/// One direction of the splice.
struct Dir {
    /// The bytes in flight: the header reader's leftover first (at most
    /// its 4096 bytes, already allocated), then the direction's own
    /// buffer while it has one.
    buf: Option<Box<[u8]>>,
    pos: usize,
    len: usize,
    state: Phase,
    /// The direction's buffer size ([`SPLICE_BUFFER`]; other sizes only
    /// in the throughput measurement).
    size: usize,
    /// Keep the buffer while the source is idle (only the measurement's
    /// comparison sets it).
    keep_idle: bool,
}

impl Dir {
    fn new(pending: Vec<u8>) -> Dir {
        Dir::sized(pending, SPLICE_BUFFER, false)
    }

    fn sized(pending: Vec<u8>, size: usize, keep_idle: bool) -> Dir {
        let len = pending.len();
        Dir {
            buf: (len > 0).then(|| pending.into_boxed_slice()),
            pos: 0,
            len,
            state: Phase::Copying,
            size,
            keep_idle,
        }
    }

    /// Go's `cp(dst, src)` as a poll: Ready once dst was half-closed.
    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        src: &mut R,
        dst: &mut W,
        touch: &dyn Fn(),
    ) -> Poll<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match self.state {
                Phase::Done => return Poll::Ready(()),
                Phase::ShuttingDown => {
                    self.buf = None;
                    // Go ignores CloseWrite's error.
                    if Pin::new(&mut *dst).poll_shutdown(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.state = Phase::Done;
                }
                Phase::Copying if self.pos < self.len => {
                    let Some(chunk) = self.buf.as_deref().and_then(|b| b.get(self.pos..self.len))
                    else {
                        self.state = Phase::ShuttingDown;
                        continue;
                    };
                    match Pin::new(&mut *dst).poll_write(cx, chunk) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(n)) if n > 0 => self.pos = self.pos.saturating_add(n),
                        Poll::Ready(_) => self.state = Phase::ShuttingDown,
                    }
                }
                Phase::Copying => {
                    // Nothing in flight: the leftover is spent, the
                    // direction reads into its own buffer.
                    let size = self.size;
                    if self.buf.as_ref().is_some_and(|b| b.len() != size) {
                        self.buf = None;
                    }
                    let buf = self
                        .buf
                        .get_or_insert_with(|| vec![0u8; size].into_boxed_slice());
                    let mut rb = ReadBuf::new(buf);
                    match Pin::new(&mut *src).poll_read(cx, &mut rb) {
                        Poll::Pending => {
                            // Idle: hold no buffer until the source wakes.
                            if !self.keep_idle {
                                self.buf = None;
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(())) if !rb.filled().is_empty() => {
                            let n = rb.filled().len();
                            touch();
                            self.pos = 0;
                            self.len = n;
                        }
                        Poll::Ready(_) => self.state = Phase::ShuttingDown,
                    }
                }
            }
        }
    }
}

/// Both directions until both ended: `a` → `b` starts with `pending`
/// (the bytes the header reader had buffered past the header, Go's
/// `bufConn`), and every read calls `touch`.
pub(crate) struct Splice<'a, A, B> {
    a: &'a mut A,
    b: &'a mut B,
    ab: Dir,
    ba: Dir,
    touch: &'a (dyn Fn() + Send + Sync),
}

impl<'a, A, B> Splice<'a, A, B> {
    pub(crate) fn new(
        a: &'a mut A,
        b: &'a mut B,
        pending: Vec<u8>,
        touch: &'a (dyn Fn() + Send + Sync),
    ) -> Self {
        if !pending.is_empty() {
            touch();
        }
        Splice {
            a,
            b,
            ab: Dir::new(pending),
            ba: Dir::new(Vec::new()),
            touch,
        }
    }

    /// [`Splice::new`] with `size`-byte buffers, kept while idle or not
    /// (the measurement only).
    #[cfg(test)]
    fn sized(
        a: &'a mut A,
        b: &'a mut B,
        touch: &'a (dyn Fn() + Send + Sync),
        size: usize,
        keep_idle: bool,
    ) -> Self {
        Splice {
            a,
            b,
            ab: Dir::sized(Vec::new(), size, keep_idle),
            ba: Dir::sized(Vec::new(), size, keep_idle),
            touch,
        }
    }
}

impl<A, B> Future for Splice<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let me = self.get_mut();
        let ab = me.ab.poll(cx, &mut *me.a, &mut *me.b, me.touch);
        let ba = me.ba.poll(cx, &mut *me.b, &mut *me.a, me.touch);
        if ab.is_ready() && ba.is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use tokio::io::AsyncReadExt;

    // M4: the header's leftover is spliced whole (up to the reader's 4096
    // bytes), as its own exact-size buffer.
    #[tokio::test]
    async fn pending_is_spliced_whole() {
        let pending: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let (mut a, mut a_peer) = tokio::io::duplex(1 << 16);
        let (mut z, mut z_peer) = tokio::io::duplex(1 << 16);
        let touch = || {};
        let want = pending.clone();
        let splice = Splice::new(&mut a, &mut z, pending, &touch);
        let read = async {
            let mut got = vec![0u8; want.len()];
            z_peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, want);
            a_peer.shutdown().await.unwrap();
            z_peer.shutdown().await.unwrap();
        };
        tokio::join!(splice, read);
    }

    // Every byte goes through the 4 KiB buffers, in order.
    #[tokio::test]
    async fn the_bytes_go_through_whole() {
        let bytes = 4 << 20;
        let (mut a, mut a_peer) = tokio::io::duplex(1 << 16);
        let (mut z, mut z_peer) = tokio::io::duplex(1 << 16);
        let touch = || {};
        let splice = Splice::new(&mut a, &mut z, Vec::new(), &touch);
        let send = async {
            let data: Vec<u8> = (0..bytes).map(|i| (i % 253) as u8).collect();
            a_peer.write_all(&data).await.unwrap();
            a_peer.shutdown().await.unwrap();
        };
        let recv = async {
            let mut got = Vec::new();
            z_peer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), bytes);
            assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 253) as u8));
            z_peer.shutdown().await.unwrap();
        };
        tokio::join!(splice, send, recv);
    }

    // An idle direction holds no buffer; a busy one holds its own 4 KiB.
    #[tokio::test]
    async fn an_idle_direction_holds_no_buffer() {
        let (mut a, mut a_peer) = tokio::io::duplex(1 << 16);
        let (mut z, mut z_peer) = tokio::io::duplex(1 << 16);
        let mut d = Dir::new(Vec::new());
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let touch = || {};
        assert!(d.poll(&mut cx, &mut a, &mut z, &touch).is_pending());
        assert!(d.buf.is_none(), "nothing to read: no buffer");
        a_peer.write_all(b"hello").await.unwrap();
        assert!(d.poll(&mut cx, &mut a, &mut z, &touch).is_pending());
        assert!(d.buf.is_none(), "written on, read dry again: no buffer");
        let mut got = [0u8; 5];
        z_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }

    /// MB/s through a real splice over loopback TCP, `streams` at once,
    /// with `size`-byte buffers (kept while idle or not).
    async fn loopback_mbps(streams: usize, bytes: usize, size: usize, keep: bool) -> f64 {
        let start = std::time::Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..streams {
            tasks.push(tokio::spawn(async move {
                let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let lz = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (aa, za) = (la.local_addr().unwrap(), lz.local_addr().unwrap());
                let client = tokio::spawn(async move {
                    let mut c = TcpStream::connect(aa).await.unwrap();
                    let data = vec![7u8; 1 << 16];
                    let mut left = bytes;
                    while left > 0 {
                        let n = left.min(data.len());
                        c.write_all(&data[..n]).await.unwrap();
                        left -= n;
                    }
                    c.shutdown().await.unwrap();
                });
                let sink = tokio::spawn(async move {
                    let (mut s, _) = lz.accept().await.unwrap();
                    let mut buf = vec![0u8; 1 << 16];
                    let mut got = 0usize;
                    loop {
                        let n = s.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    got
                });
                let (mut a, _) = la.accept().await.unwrap();
                let mut z = TcpStream::connect(za).await.unwrap();
                let touch = || {};
                Splice::sized(&mut a, &mut z, &touch, size, keep).await;
                drop(z);
                client.await.unwrap();
                assert_eq!(sink.await.unwrap(), bytes);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        (streams * bytes) as f64 / start.elapsed().as_secs_f64() / 1e6
    }

    /// The process's CPU time so far, user + system (Linux; 0 elsewhere).
    fn cpu_secs() -> f64 {
        let Ok(s) = std::fs::read_to_string("/proc/self/stat") else {
            return 0.0;
        };
        // Fields after the command's closing parenthesis: utime is the
        // 12th, stime the 13th (clock ticks, 100 a second).
        let rest = s.rsplit_once(')').map_or("", |(_, r)| r);
        let f: Vec<&str> = rest.split_whitespace().collect();
        let tick = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        (tick(11) + tick(12)) / 100.0
    }

    /// The throughput numbers in PORTING.md "Edge memory", in a Linux
    /// `--rm` container (opt-level 3: `CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo
    /// test --lib -- --ignored splice_throughput --nocapture`): MB/s and
    /// the whole process's CPU seconds per GB moved (the client and the
    /// sink are in the process too, so only the differences between rows
    /// are the splice's).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measurement, not a check"]
    async fn splice_throughput() {
        let mb = 1 << 20;
        for round in 0..2 {
            for (size, keep) in [(4 << 10, false), (4 << 10, true), (32 << 10, false)] {
                for (streams, bytes) in [(1, 1024 * mb), (16, 128 * mb)] {
                    let cpu = cpu_secs();
                    let r = loopback_mbps(streams, bytes, size, keep).await;
                    let gb = (streams * bytes) as f64 / 1e9;
                    eprintln!(
                        "round {round}: {streams} stream(s), {} KiB buffers{}: {r:.0} MB/s, {:.3} CPU s/GB",
                        size >> 10,
                        if keep { " kept while idle" } else { "" },
                        (cpu_secs() - cpu) / gb
                    );
                }
            }
        }
    }
}
