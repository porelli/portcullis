//! Peer stats (W5): the last handshake as wall time and the byte counters,
//! counted where wireguard-go counts them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// One peer's last handshake (None when it never had one) and byte counts
/// (Go `PeerStat`; `Rx` / `Tx` are wireguard-go's `rx_bytes` / `tx_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStat {
    pub handshake: Option<SystemTime>,
    pub rx: u64,
    pub tx: u64,
}

/// Go `t.UTC().Truncate(time.Second)` for a time after 1970 (every handshake
/// time is), which is what each Go reader of the stack's handshakes does
/// (people.go:162, link.go:197). Before 1970 the time is returned whole.
pub fn truncate_to_second(t: SystemTime) -> SystemTime {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => UNIX_EPOCH
            .checked_add(Duration::from_secs(d.as_secs()))
            .unwrap_or(t),
        Err(_) => t,
    }
}

/// The counters, shared with the sends in flight (a send counts only once
/// it went out, peer.go:136-143).
#[derive(Debug, Default)]
pub(crate) struct Counters {
    rx: AtomicU64,
    tx: AtomicU64,
}

/// Go's `atomic.Uint64.Add` (wrapping, as Go's).
fn add(c: &AtomicU64, n: usize) {
    c.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

impl Counters {
    /// receive.go:377 (an initiation), :404 (a response), :463 (a data
    /// message that decrypted and passed the replay filter, keepalives
    /// included: `len(plaintext) + MinMessageSize` = the whole message).
    pub(crate) fn add_rx(&self, n: usize) {
        add(&self.rx, n);
    }

    /// peer.go:142: every datagram sent to the peer (initiations, responses,
    /// keepalives, data); cookie replies aren't the peer's (device.go's
    /// `SendHandshakeCookie` sends through the bind directly).
    pub(crate) fn add_tx(&self, n: usize) {
        add(&self.tx, n);
    }

    pub(crate) fn rx(&self) -> u64 {
        self.rx.load(Ordering::Relaxed)
    }

    pub(crate) fn tx(&self) -> u64 {
        self.tx.load(Ordering::Relaxed)
    }
}
