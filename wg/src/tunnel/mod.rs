//! internal/tunnel: keys and the device loop on the noise layer
//! (`gotatun::noise::Tunn`): UDP sockets, the peer table, cryptokey
//! routing, roaming, timers and stats (W5). Keys in Task 7 (`keys`), the
//! rest in Task 8.

mod keys;

pub use keys::{clamp, generate_key, key_string, public_key_of, KeyError, RngError};
