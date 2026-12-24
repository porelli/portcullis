//! Tunnel UDP (Go `ListenUDP`, a `net.PacketConn` on gVisor): one socket
//! bound to the role's address and port. A datagram larger than the read
//! buffer is cut to it, as Go's `ReadFrom`. One task reads and one writes
//! at a time (smoltcp keeps one waker per direction).

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::task::Poll;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp::{self, PacketBuffer, PacketMetadata, SendError};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

use super::{lock, NetError, Shared};

/// Datagrams and bytes each way (W6's 16 KiB).
const UDP_PACKETS: usize = 64;
const UDP_BYTES: usize = 16 * 1024;
/// smoltcp's fragmentation buffer (the `fragmentation-buffer-size-8192`
/// feature): the largest IP packet the stack sends.
const FRAGMENTATION_BUFFER: usize = 8192;
/// The largest datagram `send_to` takes: what fits in the fragmentation
/// buffer with a 20-byte IP and an 8-byte UDP header. smoltcp would drop
/// anything larger after accepting it.
pub const UDP_MAX_PAYLOAD: usize = FRAGMENTATION_BUFFER - 28;

pub(crate) fn listen(sh: &Arc<Shared>, port: u16) -> Result<TunnelUdp, NetError> {
    let mut g = lock(&sh.inner);
    if g.closed {
        return Err(NetError::Closed);
    }
    if port == 0 || g.udp_ports.contains(&port) {
        return Err(NetError::InUse);
    }
    let mut s = udp::Socket::new(
        PacketBuffer::new(
            vec![PacketMetadata::EMPTY; UDP_PACKETS],
            vec![0u8; UDP_BYTES],
        ),
        PacketBuffer::new(
            vec![PacketMetadata::EMPTY; UDP_PACKETS],
            vec![0u8; UDP_BYTES],
        ),
    );
    s.bind(IpListenEndpoint {
        addr: Some(sh.addr.into()),
        port,
    })
    .map_err(|_| NetError::InUse)?;
    let handle = g.sockets.add(s);
    g.udp_ports.insert(port);
    Ok(TunnelUdp {
        shared: sh.clone(),
        handle,
        port,
    })
}

/// A UDP port of the role; dropping it closes the port.
pub struct TunnelUdp {
    shared: Arc<Shared>,
    handle: SocketHandle,
    port: u16,
}

impl fmt::Debug for TunnelUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelUdp")
            .field("addr", &self.local_addr())
            .finish()
    }
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "netstack: closed")
}

impl TunnelUdp {
    pub fn local_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.shared.addr, self.port)
    }

    /// The next datagram into `buf` (cut to its length) and its sender.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV4)> {
        poll_fn(|cx| {
            let mut g = lock(&self.shared.inner);
            if g.closed {
                return Poll::Ready(Err(closed_err()));
            }
            let s = g.sockets.get_mut::<udp::Socket>(self.handle);
            match s.recv() {
                Ok((data, meta)) => {
                    let n = data.len().min(buf.len());
                    if let (Some(dst), Some(src)) = (buf.get_mut(..n), data.get(..n)) {
                        dst.copy_from_slice(src);
                    }
                    let IpAddress::Ipv4(a) = meta.endpoint.addr;
                    Poll::Ready(Ok((n, SocketAddrV4::new(a, meta.endpoint.port))))
                }
                Err(_) => {
                    s.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Sends one datagram to `to` (waits for room in the send buffer).
    pub async fn send_to(&self, data: &[u8], to: SocketAddrV4) -> io::Result<usize> {
        if data.len() > UDP_MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "netstack: datagram too large",
            ));
        }
        let r = poll_fn(|cx| {
            let mut g = lock(&self.shared.inner);
            if g.closed {
                return Poll::Ready(Err(closed_err()));
            }
            let s = g.sockets.get_mut::<udp::Socket>(self.handle);
            let ep = IpEndpoint::new((*to.ip()).into(), to.port());
            match s.send_slice(data, ep) {
                Ok(()) => Poll::Ready(Ok(data.len())),
                Err(SendError::BufferFull) => {
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
                Err(SendError::Unaddressable) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "netstack: unaddressable",
                ))),
            }
        })
        .await;
        self.shared.kick();
        r
    }
}

impl Drop for TunnelUdp {
    fn drop(&mut self) {
        let mut g = lock(&self.shared.inner);
        g.sockets.remove(self.handle);
        g.udp_ports.remove(&self.port);
    }
}
