//! The peer table and `SyncPeers` (tunnel.go), with the UAPI semantics
//! wireguard-go gives the lines Go writes (device/uapi.go).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use gotatun::noise::Tunn;

use super::stats::Counters;

/// Go `PeerConfig`: a peer's key and the single address it may use
/// (`allowed_ip <ip>/32`). `endpoint` and `keepalive` are for client
/// stacks that dial a server; a server learns endpoints from handshakes.
/// (Go's IPv4-only check is the type.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub ip: Ipv4Addr,
    pub endpoint: Option<SocketAddr>,
    /// `persistent_keepalive_interval` in seconds, 0 = none.
    pub keepalive: u16,
}

/// A configured peer as the device has it (what Go's `IpcGet` shows):
/// the base64 key, its allowed address, its current endpoint and the
/// keepalive in effect (a sync with keepalive 0 keeps the old interval,
/// as uapi.go:258-270 does; 0 = none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub public_key: String,
    pub ip: Ipv4Addr,
    pub endpoint: Option<SocketAddr>,
    pub keepalive: u16,
}

/// Go `SyncPeers`' checks, in its order, before anything changes: per
/// peer, a duplicate key or address, then the stack's own key.
pub(crate) fn validate(
    peers: &[PeerConfig],
    own: &[u8; 32],
) -> Result<BTreeMap<[u8; 32], PeerConfig>, String> {
    let mut want = BTreeMap::new();
    let mut ips = HashSet::new();
    for p in peers {
        if want.contains_key(&p.public_key) || ips.contains(&p.ip) {
            return Err("tunnel: duplicate peer key or address".to_string());
        }
        if p.public_key == *own {
            return Err("tunnel: a peer has the stack's own key".to_string());
        }
        want.insert(p.public_key, *p);
        ips.insert(p.ip);
    }
    Ok(want)
}

/// One peer of the device (wireguard-go's `Peer`).
pub(crate) struct Peer {
    pub(crate) tunn: Tunn,
    /// What SyncPeers last wrote for it (Go's `s.peers[key]`).
    pub(crate) cfg: PeerConfig,
    /// The live endpoint: the configured one, then wherever authenticated
    /// packets come from (roaming).
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) counters: Arc<Counters>,
    /// timers.go:183 `lastHandshakeNano`, truncated to the second.
    pub(crate) last_handshake: Option<SystemTime>,
    /// The receiver index of a session this peer started with us that no
    /// data packet has confirmed yet (wireguard-go's `keypairs.next`).
    pub(crate) unconfirmed: Option<u32>,
    /// noise-protocol.go:431-432 `lastInitiationConsumption`: when an
    /// initiation from this peer was last consumed (the flood check).
    pub(crate) last_init: Option<Instant>,
}

/// One of our receiver indices: its peer, and when the session under it
/// began (wireguard-go's `keypair.created`: the response we sent, or the
/// response we consumed for our initiation).
#[derive(Debug, Clone, Copy)]
pub(crate) struct IdxEntry {
    pub(crate) key: [u8; 32],
    pub(crate) created: Instant,
}

/// The device's peers by key, with the two lookups of the loop: by allowed
/// IP (outbound routing) and by our receiver index (incoming responses,
/// cookie replies and data; the noise crate's index table owns the
/// indices).
#[derive(Default)]
pub(crate) struct Table {
    pub(crate) peers: BTreeMap<[u8; 32], Peer>,
    pub(crate) by_ip: HashMap<Ipv4Addr, [u8; 32]>,
    pub(crate) by_idx: HashMap<u32, IdxEntry>,
}

impl Table {
    /// Makes the peers exactly `want` (validated). Gone peers are removed
    /// with their sessions (`remove=true`); new ones added; changed ones
    /// updated in place as uapi.go applies Go's lines: the allowed IP
    /// replaced (`replace_allowed_ips=true`), the endpoint set only when
    /// one is given, the keepalive only when > 0. An unchanged peer is not
    /// touched, so its sessions survive.
    pub(crate) fn sync(
        &mut self,
        want: BTreeMap<[u8; 32], PeerConfig>,
        mut new_tunn: impl FnMut(&PeerConfig) -> Tunn,
    ) {
        self.peers.retain(|k, _| want.contains_key(k));
        self.by_idx.retain(|_, e| want.contains_key(&e.key));
        for (k, p) in want {
            match self.peers.get_mut(&k) {
                Some(old) if old.cfg == p => {}
                Some(old) => {
                    if p.endpoint.is_some() {
                        old.endpoint = p.endpoint;
                    }
                    if p.keepalive > 0 {
                        old.tunn.set_persistent_keepalive(Some(p.keepalive));
                    }
                    old.cfg = p;
                }
                None => {
                    let tunn = new_tunn(&p);
                    self.peers.insert(
                        k,
                        Peer {
                            tunn,
                            cfg: p,
                            endpoint: p.endpoint,
                            counters: Arc::default(),
                            last_handshake: None,
                            unconfirmed: None,
                            last_init: None,
                        },
                    );
                }
            }
        }
        self.by_ip = self.peers.iter().map(|(k, p)| (p.cfg.ip, *k)).collect();
    }
}
