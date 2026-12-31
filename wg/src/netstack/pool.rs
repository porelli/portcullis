//! The listening pool of one open TCP port (W6): smoltcp has no backlog,
//! a listening socket becomes the connection a SYN opens. So each open
//! port keeps `POOL` sockets listening; one that a SYN took (SynReceived)
//! stays in the pool until its handshake completes, then moves to the
//! accept queue, and the pool is topped up again after every inbound
//! packet (the first `POOL` concurrent SYNs never wait; the poll loop
//! makes one more when a SYN finds none free), always within the D12 cap.
//! gonet's `ListenTCP` backlog is 4096 (gonet.go:73 `maxListenBacklog`);
//! the cap is below it, so the queue never holds more than Go's.
//!
//! Half-open sockets are bounded (gVisor answers with SYN cookies once its
//! backlog fills, so no peer can hold another's handshakes there): at most
//! `HALF_OPEN_PER_SOURCE` per source address over all the ports (counted
//! on the stack, `Inner::syn_room`) and `HALF_OPEN_PER_PORT` per port,
//! each forgotten silently after `HALF_OPEN_TIMEOUT`, and every
//! pool's sockets together within the stack's pending limit (a quarter of
//! the cap and of the buffer budget), so the rest stays for established
//! connections and dials.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::IpListenEndpoint;
use tokio::sync::Notify;

use super::Inner;

/// Pre-created listening sockets per open port (W6).
pub(crate) const POOL: usize = 8;
/// A port's idle listeners with the large RX at most (Task ARX, fix
/// round 1, I2): the others are made at 16 KiB, so idle listeners don't
/// hold the boost budget. One a SYN takes is replaced by a large one
/// again while the budget and the governor have room; one a RST puts
/// back to listening past this bound (or past `POOL`) is removed by the
/// next upkeep (fix round 2, N1), so after every upkeep a port holds at
/// most `POOL` idle listeners, at most `POOL_LARGE` of them large.
pub(crate) const POOL_LARGE: usize = 2;
const _: () = assert!(POOL_LARGE <= POOL);
/// Per-socket buffers of accepted connections (W6: 16 KiB each way).
pub(crate) const RX_BUFFER: usize = 16 * 1024;
pub(crate) const TX_BUFFER: usize = 16 * 1024;
/// A socket that hears nothing from its peer for this long is aborted,
/// idle or not (smoltcp's timeout, counted from the peer's last packet;
/// 0.14 `dispatch`: `timed_out` needs only that packet and the timeout,
/// not unacknowledged data; gVisor gives up on unacknowledged data after
/// its retries, minutes, and never on an idle connection). Keep-alive
/// (`TCP_KEEP_ALIVE`) makes a live idle peer answer, so only a silent one
/// reaches it; without it, synchronous Hub-to-agent calls waiting longer
/// than this for their answer were cut.
pub(crate) const TCP_TIMEOUT: Duration = Duration::from_secs(120);
/// An idle socket probes its peer after this long without a packet either
/// way (smoltcp's keep-alive: one byte at SND.NXT - 1, RFC 1122), and again
/// each interval: a live peer answers each probe, which restarts
/// `TCP_TIMEOUT`, so an idle connection lives until either side closes it,
/// as gVisor's (keep-alive off there, and no idle timeout). A peer that
/// stops answering is still aborted at `TCP_TIMEOUT` after its last packet,
/// having missed 7 probes. 15 s is Go's own TCP keep-alive idle and
/// interval (`net.Dialer`; Go gives up after 9 probes, ~150 s; we at 120 s).
pub(crate) const TCP_KEEP_ALIVE: Duration = Duration::from_secs(15);
// Several probes fit in the timeout, so a lost one or two never abort a
// live idle connection.
const _: () = assert!(TCP_KEEP_ALIVE.as_secs().saturating_mul(4) <= TCP_TIMEOUT.as_secs());
/// Half-open (SynReceived) sockets one source address may hold on the
/// stack, all its ports together.
pub(crate) const HALF_OPEN_PER_SOURCE: usize = 16;
/// Half-open sockets per port.
pub(crate) const HALF_OPEN_PER_PORT: usize = 64;
/// A handshake not completed within this is forgotten (no RST).
pub(crate) const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(8);

/// A new TCP socket with `rx` / `tx` byte buffers and the role's timeout.
pub(crate) fn new_socket(rx: usize, tx: usize) -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; rx]),
        tcp::SocketBuffer::new(vec![0u8; tx]),
    );
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(
        TCP_TIMEOUT.as_secs(),
    )));
    // With the timeout alone smoltcp aborts an idle connection whose peer
    // is fine (`TCP_KEEP_ALIVE`).
    s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
        TCP_KEEP_ALIVE.as_secs(),
    )));
    // gVisor's endpoints start without Nagle (the delay option off,
    // tcp/endpoint.go:902-905; wireguard-go's netstack never turns the
    // stack's TCPDelayEnabled on): a tunnel stream sends at once, as Go's.
    s.set_nagle_enabled(false);
    s
}

/// The bytes one pool socket holds.
pub(crate) const POOL_SOCKET_BYTES: usize = RX_BUFFER + TX_BUFFER;

pub(crate) struct Pool {
    /// Listen or SynReceived sockets (with the time the handshake began).
    pending: Vec<(SocketHandle, Option<Instant>)>,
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

    /// Sockets this pool holds back from the cap (listening + half-open).
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn has_listener(&self, sockets: &SocketSet<'_>) -> bool {
        self.pending
            .iter()
            .any(|(h, _)| sockets.get::<tcp::Socket>(*h).state() == State::Listen)
    }

    /// This port's half-open sockets: (all, those from `src`).
    pub(crate) fn half_open(&self, sockets: &SocketSet<'_>, src: Ipv4Addr) -> (usize, usize) {
        let mut port = 0usize;
        let mut source = 0usize;
        for (h, _) in &self.pending {
            let s = sockets.get::<tcp::Socket>(*h);
            if s.state() != State::SynReceived {
                continue;
            }
            port = port.saturating_add(1);
            if s.remote_endpoint().is_some_and(|r| r.addr == src.into()) {
                source = source.saturating_add(1);
            }
        }
        (port, source)
    }

    /// Moves completed handshakes to the accept queue, forgets half-open
    /// sockets past `HALF_OPEN_TIMEOUT`, puts reset ones back to listening
    /// and tops the pool up to `POOL` listeners while `others` (the other
    /// pools' pending sockets) plus this pool's stay within the stack's
    /// pending limit and the cap. `counted`: a SYN asked for the refill,
    /// so a governor refusal is an admission refused (counted in
    /// `wg_governor_refused_total`); otherwise (the upkeep after every
    /// packet) the fit is checked before a socket is built and a refusal
    /// counts nothing (fix round 1, minor 2).
    pub(crate) fn upkeep(&mut self, inner: &mut Inner, port: u16, others: usize, counted: bool) {
        let ep = IpListenEndpoint {
            addr: Some(inner.addr.into()),
            port,
        };
        let now = Instant::now();
        let mut keep = Vec::with_capacity(self.pending.len());
        let mut listening = 0usize;
        // Of them, those with the large RX (at most `POOL_LARGE`).
        let mut large = 0usize;
        for (h, since) in std::mem::take(&mut self.pending) {
            let boosted = inner.boosted.contains(&h);
            // An idle listener past the bounds (fix round 2, N1): smoltcp
            // puts a socket reset during its handshake back to listening,
            // so a port can hold more than `POOL` idle listeners, or more
            // than `POOL_LARGE` large ones, after its refills; the
            // surplus goes, silently (a listener has no peer), its charge
            // back once in `remove_tcp`, nothing counted as a refusal.
            let surplus = listening >= POOL || (boosted && large >= POOL_LARGE);
            let s = inner.sockets.get_mut::<tcp::Socket>(h);
            match s.state() {
                State::Listen | State::Closed if surplus => inner.remove_tcp(h),
                State::Listen => {
                    listening = listening.saturating_add(1);
                    large = large.saturating_add(usize::from(boosted));
                    keep.push((h, None));
                }
                State::SynReceived => {
                    let began = since.unwrap_or(now);
                    if now.saturating_duration_since(began) >= HALF_OPEN_TIMEOUT {
                        // Silent, as a handshake gVisor gives up on.
                        inner.remove_tcp(h);
                    } else {
                        keep.push((h, Some(began)));
                    }
                }
                State::Closed => {
                    if s.listen(ep).is_ok() {
                        listening = listening.saturating_add(1);
                        large = large.saturating_add(usize::from(boosted));
                        keep.push((h, None));
                    } else {
                        inner.remove_tcp(h);
                    }
                }
                _ => {
                    // Past its handshake: counted against its source's
                    // cap until `remove_tcp` frees it.
                    inner.count_accepted(h);
                    self.ready.push_back(h);
                    self.notify.notify_one();
                }
            }
        }
        self.pending = keep;
        while listening < POOL && others.saturating_add(self.pending.len()) < inner.pending_limit {
            if !counted && !inner.fits_tcp(POOL_SOCKET_BYTES) {
                break;
            }
            // Sized now, for the connection it becomes (Task ARX): the
            // large RX while fewer than `POOL_LARGE` of this port's
            // listeners have it and the boost budget and the governor have
            // room, else 16 KiB. A large listener waiting is charged its
            // size; under pressure new ones come up at 16 KiB.
            let large_ok = large < POOL_LARGE;
            let Some(h) = inner.new_tcp(RX_BUFFER, TX_BUFFER, counted, large_ok) else {
                break;
            };
            if inner.sockets.get_mut::<tcp::Socket>(h).listen(ep).is_err() {
                inner.remove_tcp(h);
                break;
            }
            large = large.saturating_add(usize::from(inner.boosted.contains(&h)));
            self.pending.push((h, None));
            listening = listening.saturating_add(1);
        }
    }

    /// Closes the port: listening and half-open sockets go at once, queued
    /// connections are reset (gVisor resets an unaccepted connection when
    /// its listener closes).
    pub(crate) fn shut(self, inner: &mut Inner) {
        for (h, _) in self.pending {
            inner.remove_tcp(h);
        }
        for h in self.ready {
            inner.orphan(h, true);
        }
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fix round 4, M3: gVisor's TCP endpoints start with the delay option
    // off (no Nagle: endpoint.go:902-905 sets it only when the stack's
    // TCPDelayEnabled is on, which wireguard-go's netstack never sets),
    // so every socket of a stack (accepted and dialled) sends at once, as
    // Go's tunnel streams do. smoltcp's default is Nagle on.
    #[test]
    fn sockets_send_without_nagle() {
        assert!(!new_socket(RX_BUFFER, TX_BUFFER).nagle_enabled());
    }

    // Every TCP socket (pool listeners, accepted, dialled, link) is made
    // here: each has the dead-peer timeout and keep-alive, so an idle
    // connection to a live peer outlives the timeout
    // (tests/netstack_idle.rs).
    #[test]
    fn sockets_keep_alive_within_the_timeout() {
        let s = new_socket(RX_BUFFER, TX_BUFFER);
        assert_eq!(
            s.timeout(),
            Some(smoltcp::time::Duration::from_secs(TCP_TIMEOUT.as_secs()))
        );
        assert_eq!(
            s.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(TCP_KEEP_ALIVE.as_secs()))
        );
    }
}
