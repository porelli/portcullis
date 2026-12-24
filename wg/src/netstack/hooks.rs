//! Test-only hooks for the fuzz harness (`wg/fuzz`, target
//! `netstack_inbound`): a netstack with no poll task, stepped by hand
//! (`Net::manual_step` runs exactly the poll loop's `Inner::step`), its
//! clock moved forward by the caller (`Net::manual_advance`), and a record
//! of what it fed smoltcp, what it sent (ingress answers vs egress) and
//! which connections it aborted, so the harness can check the module
//! docs' claims after every step. Nothing here runs in a normal stack:
//! the record is `None` unless `Net::manual` made the stack.

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::mpsc;

use super::{lock, DialKey, Net, NetConfig};

/// What a manually driven netstack did.
#[derive(Default)]
pub(crate) struct Log {
    fed: Vec<Vec<u8>>,
    sent: Vec<Sent>,
    aborted: Vec<DialKey>,
}

pub(super) fn sent(h: &mut Option<Log>, egress: bool, p: &[u8]) {
    if let Some(l) = h {
        l.sent.push(Sent {
            egress,
            packet: p.to_vec(),
        });
    }
}

pub(super) fn fed(h: &mut Option<Log>, p: &[u8]) {
    if let Some(l) = h {
        l.fed.push(p.to_vec());
    }
}

pub(super) fn aborted(h: &mut Option<Log>, key: DialKey) {
    if let Some(l) = h {
        l.aborted.push(key);
    }
}

/// A packet the netstack sent toward the tunnel.
#[derive(Debug, Clone)]
pub struct Sent {
    /// From the egress poll (the sockets' own dispatch), not an answer to
    /// an inbound packet.
    pub egress: bool,
    pub packet: Vec<u8>,
}

/// One step's record.
#[derive(Debug, Default)]
pub struct StepLog {
    /// The packets that reached smoltcp's ingress, past every filter.
    pub fed: Vec<Vec<u8>>,
    /// What went out (past the RST filter and the ICMP limiter).
    pub sent: Vec<Sent>,
    /// Connections aborted (our port, remote address, remote port):
    /// each may send one RST.
    pub aborted: Vec<(u16, Ipv4Addr, u16)>,
}

/// The netstack's bookkeeping after a step.
#[derive(Debug, Clone, Copy)]
pub struct Counts {
    pub reasm_slots: usize,
    pub reasm_slots_per_source: usize,
    pub tombstones: usize,
    pub tombstones_per_source: usize,
    pub blocked_sources: usize,
    pub block_buckets: usize,
    pub tcp_sockets: usize,
    pub tcp_cap: usize,
    pub buffer_bytes: usize,
    pub buffer_budget: usize,
}

impl Net {
    /// A netstack with no poll task (test-only): nothing happens until
    /// `manual_step`. Listeners, UDP ports and dials work as usual.
    pub fn manual(addr: Ipv4Addr, mtu: u16, cfg: NetConfig, seed: u64) -> Net {
        let shared = Net::shared_with_seed(addr, mtu, cfg, seed);
        lock(&shared.inner).hook = Some(Log::default());
        Net {
            shared,
            task: Mutex::new(None),
        }
    }

    /// One poll round (`Inner::step`) with `packets` as the batch; what
    /// the netstack sends is recorded and then dropped.
    pub fn manual_step(&self, packets: Vec<Vec<u8>>) -> StepLog {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let mut batch = packets;
        let mut g = lock(&self.shared.inner);
        if !g.closed {
            let _ = g.step(&mut batch, &tx);
        }
        let log = g.hook.take().unwrap_or_default();
        g.hook = Some(Log::default());
        StepLog {
            fed: log.fed,
            sent: log.sent,
            aborted: log.aborted,
        }
    }

    /// Moves the netstack's clock (smoltcp's and the reassembly's) `by`
    /// forward. Wall-clock timers (the ICMP limiter, the half-open and
    /// orphan timeouts) are not moved.
    pub fn manual_advance(&self, by: Duration) {
        let mut g = lock(&self.shared.inner);
        if let Some(o) = g.origin.checked_sub(by) {
            g.origin = o;
        }
    }

    /// The reassembly's and the sockets' bookkeeping.
    pub fn manual_counts(&self) -> Counts {
        let g = lock(&self.shared.inner);
        let [slots, slots_src, tombs, tombs_src, blocked, buckets] = g.reasm.counts();
        Counts {
            reasm_slots: slots,
            reasm_slots_per_source: slots_src,
            tombstones: tombs,
            tombstones_per_source: tombs_src,
            blocked_sources: blocked,
            block_buckets: buckets,
            tcp_sockets: g.tcp_count,
            tcp_cap: g.cap,
            buffer_bytes: g.buf_bytes,
            buffer_budget: g.budget,
        }
    }
}
