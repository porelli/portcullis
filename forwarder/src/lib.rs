//! forwarder — Portcullis' PROXY v2 forwarder for VPN apps.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

/// Go's net/netip, net, syscall and log semantics (the vendored copy of
/// rust-shared/gocompat) that the forwarder's parsing and texts are built on.
pub use gocompat;

pub mod config;
pub mod forward;
pub mod listen;
pub mod nofile;
pub mod serve;
mod splice;
