//! internal/tunnel: one userspace WireGuard device per role, on the noise
//! layer's protocol state machine (`gotatun::noise::Tunn`, W4) with our own
//! device loop (W5): the UDP sockets (`device`), the peer table and
//! `SyncPeers` (`peers`), cryptokey routing (`routing`), endpoint roaming,
//! the timers and the peer stats (`stats`). Decrypted IP packets leave
//! through `Stack::packets()`, where the role's netstack attaches (Task 9);
//! nothing forwards between stacks.

mod device;
mod keys;
mod peers;
mod ratelimit;
mod routing;
mod stats;

#[cfg(feature = "test-hooks")]
pub use device::DeviceProbe;
pub use device::{
    bind_pair_with, message_type, open_udp, Bound, Family, InboundRx, OpenError, Packets, Stack,
    StackConfig, EADDRINUSE, EAFNOSUPPORT,
};
pub use keys::{clamp, generate_key, key_string, public_key_of, KeyError, RngError};
pub use peers::{PeerConfig, PeerInfo};
pub use ratelimit::{HandshakeLoad, Ratelimiter, UNDER_LOAD_MESSAGES};
pub use routing::{route_inbound, route_outbound};
pub use stats::{truncate_to_second, PeerStat};
