//! The listening pool of one open TCP port (W6): smoltcp has no backlog,
//! a listening socket becomes the connection a SYN opens. So each open
//! port keeps `POOL` sockets listening; one that a SYN took (SynReceived)
//! stays in the pool until its handshake completes, then moves to the
//! accept queue, and the pool is topped up again after every inbound
//! packet (the first `POOL` concurrent SYNs never wait; the poll loop
//! makes one more when a SYN finds none free), always within the D12 cap.
//! gonet's `ListenTCP` backlog is 4096 (gonet.go:73 `maxListenBacklog`);
//! the cap is below it, so the queue never holds more than Go's.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::IpListenEndpoint;
use tokio::sync::Notify;

use super::Inner;

/// Pre-created listening sockets per open port (W6).
pub(crate) const POOL: usize = 8;
/// Per-socket buffers (W6: 16 KiB each way to start, the 128 MiB budget).
pub(crate) const RX_BUFFER: usize = 16 * 1024;
pub(crate) const TX_BUFFER: usize = 16 * 1024;
/// A socket whose retransmissions get no answer for this long is reset
/// (smoltcp's timeout; gVisor gives up after its retries, minutes).
pub(crate) const TCP_TIMEOUT: Duration = Duration::from_secs(120);

/// A new TCP socket with the role's buffers and timeout.
pub(crate) fn new_socket() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; RX_BUFFER]),
        tcp::SocketBuffer::new(vec![0u8; TX_BUFFER]),
    );
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(
        TCP_TIMEOUT.as_secs(),
    )));
    s
}

pub(crate) struct Pool {
    /// Listen or SynReceived sockets.
    pending: Vec<SocketHandle>,
    /// Connections whose handshake completed, oldest first.
    pub(crate) ready: VecDeque<SocketHandle>,
    pub(crate) notify: Arc<Notify>,
}

impl Pool {
    pub(crate) fn new() -> Pool {
        Pool {
            pending: Vec::new(),
            ready: VecDeque::new(),
            notify: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn has_listener(&self, sockets: &SocketSet<'_>) -> bool {
        self.pending
            .iter()
            .any(|h| sockets.get::<tcp::Socket>(*h).state() == State::Listen)
    }

    /// Moves completed handshakes to the accept queue, puts timed-out
    /// half-open sockets back to listening and tops the pool up to `POOL`
    /// listeners (within the cap).
    pub(crate) fn upkeep(&mut self, inner: &mut Inner, port: u16) {
        let ep = IpListenEndpoint {
            addr: Some(inner.addr.into()),
            port,
        };
        let mut keep = Vec::with_capacity(self.pending.len());
        let mut listening = 0usize;
        for h in std::mem::take(&mut self.pending) {
            let s = inner.sockets.get_mut::<tcp::Socket>(h);
            match s.state() {
                State::Listen => {
                    listening = listening.saturating_add(1);
                    keep.push(h);
                }
                State::SynReceived => keep.push(h),
                State::Closed => {
                    if s.listen(ep).is_ok() {
                        listening = listening.saturating_add(1);
                        keep.push(h);
                    } else {
                        inner.remove_tcp(h);
                    }
                }
                _ => {
                    self.ready.push_back(h);
                    self.notify.notify_one();
                }
            }
        }
        self.pending = keep;
        while listening < POOL {
            let mut s = new_socket();
            if s.listen(ep).is_err() {
                break;
            }
            let Some(h) = inner.add_tcp(s) else {
                break;
            };
            self.pending.push(h);
            listening = listening.saturating_add(1);
        }
    }

    /// Closes the port: listening and half-open sockets go at once, queued
    /// connections are reset (gVisor resets an unaccepted connection when
    /// its listener closes).
    pub(crate) fn shut(self, inner: &mut Inner) {
        for h in self.pending {
            inner.remove_tcp(h);
        }
        for h in self.ready {
            inner.orphan(h, true);
        }
        self.notify.notify_waiters();
    }
}
