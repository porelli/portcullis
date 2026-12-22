//! forward — main.go `forward`: dial the edge over tcp4 with a 5 s
//! timeout (failure closes the client), write go-proxyproto's v2 header
//! from (peer, local) once, then splice. File:line from go1.27.4's
//! `$GOROOT/src/net/` and go-proxyproto v0.16.0.
//!
//! - Dial: `DialTimeout` → `sysDialer.doDialTCPProto` (tcpsock_posix.go):
//!   an AF_INET socket, connect, and up to two fresh attempts when the
//!   connection is to itself (`selfConnect`) or connect said EADDRNOTAVAIL
//!   (`spuriousENOTAVAIL`), all inside the one 5 s deadline. MPTCP isn't
//!   tried (`defaultMPTCPEnabledDial = false`, dial.go:33).
//! - Options (F5): `newTCPConn` (tcpsock.go:289) on every accepted and
//!   dialled connection: TCP_NODELAY on, then `SetKeepAliveConfig`
//!   (tcpsock_unix.go:12) with Go's defaults (dial.go:20-27): SO_KEEPALIVE,
//!   TCP_KEEPIDLE 15 s, TCP_KEEPINTVL 15 s, TCP_KEEPCNT 9, stopping at the
//!   first error, every error ignored.
//! - Header: `HeaderProxyFromAddrs(2, c.RemoteAddr(), c.LocalAddr())`
//!   (header.go:77) `.WriteTo(up)`; a failed write closes both.

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::Duration;

use gocompat::proxyproto::header_v2_from_addrs;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};

use crate::splice::splice;

/// main.go: `net.DialTimeout("tcp4", edge, 5*time.Second)`.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Go's `defaultTCPKeepAliveIdle` / `Interval` / `Count` (dial.go:20-27).
const KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_COUNT: u32 = 9;

/// main.go `forward(c, edge)`, with the header's addresses read from `c`
/// now. `serve` takes them at accept instead (`forward_from`), as Go's
/// `netFD.accept` does (fd_unix.go:162-163).
pub async fn forward(c: TcpStream, edge: SocketAddrV4) {
    let Ok(peer) = c.peer_addr() else {
        return;
    };
    let local = c.local_addr().ok();
    forward_from(c, peer, local, edge).await;
}

/// `forward` with the addresses Go's accept recorded: the peer from
/// accept(2), the local address from getsockname (None when it failed:
/// Go would write a LOCAL header; Rust closes both, see PORTING.md).
pub(crate) async fn forward_from(
    c: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    edge: SocketAddrV4,
) {
    // A dial error or the timeout: `c.Close()` (c dropped).
    let Ok(Ok(mut up)) = tokio::time::timeout(DIAL_TIMEOUT, dial(edge)).await else {
        return;
    };
    let Some(local) = local else {
        return;
    };
    let header = header_v2_from_addrs(peer, local);
    if write_all(&mut up, &header).await.is_err() {
        // `up.Close(); c.Close()`: up is dropped first.
        drop(up);
        return;
    }
    splice(c, up).await;
}

/// `doDialTCPProto` (tcpsock_posix.go): the first attempt and at most two
/// more while the result is a self-connect or EADDRNOTAVAIL; the third
/// result is used as it is. Each discarded connection is closed.
async fn dial(edge: SocketAddrV4) -> io::Result<TcpStream> {
    let addr = SocketAddr::V4(edge);
    let mut r = connect(addr).await;
    for _ in 0..2 {
        let retry = match &r {
            Ok(s) => self_connect(s, addr),
            Err(e) => e.kind() == io::ErrorKind::AddrNotAvailable,
        };
        if !retry {
            break;
        }
        r = connect(addr).await;
    }
    let s = r?;
    tune(&s);
    Ok(s)
}

/// `internetSocket(…, "dial")`: socket(AF_INET, SOCK_STREAM, 0) and a
/// non-blocking connect.
async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    TcpSocket::new_v4()?.connect(addr).await
}

/// tcpsock_posix.go `selfConnect`: the local address equals the remote
/// one; an unknown local address counts as one (Go's `fd.laddr == nil`);
/// an unknown remote address is the dialled one (Go's `fd.dial` falls back
/// to `raddr`, sock_posix.go).
fn self_connect(s: &TcpStream, dialled: SocketAddr) -> bool {
    let Ok(local) = s.local_addr() else {
        return true;
    };
    let remote = s.peer_addr().unwrap_or(dialled);
    local.port() == remote.port() && local.ip() == remote.ip()
}

/// `newTCPConn` (tcpsock.go:289): TCP_NODELAY, then the keepalive config,
/// errors ignored (F5).
pub(crate) fn tune(s: &TcpStream) {
    let sock = SockRef::from(s);
    let _ = sock.set_tcp_nodelay(true);
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_COUNT);
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Go's `conn.Write` (net.go → `poll.FD.Write`, fd_unix.go): every byte or
/// an error; EINTR retried (`ignoringEINTRIO`); a 0-byte write is
/// `io.ErrUnexpectedEOF` there, an error here too.
pub(crate) async fn write_all<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    mut buf: &[u8],
) -> io::Result<()> {
    while !buf.is_empty() {
        match w.write(buf).await {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = buf.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
