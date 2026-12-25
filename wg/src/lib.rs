//! wg — Portcullis' VPN service: the edge, the people VPN role with its
//! resolver, the link role's CONNECT proxy and agent metrics, `status.json`,
//! the status port and the subcommands (the Go `wg/` port; the Go code is
//! the spec, D16). Plan `docs/superpowers/plans/2026-12-23-rust-wg.md`,
//! tracking in `PORTING.md`.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

#[cfg(all(feature = "diffharness", not(debug_assertions)))]
compile_error!("diffharness is only allowed in debug builds");

/// Go's semantics (the vendored copy of rust-shared/gocompat).
pub use gocompat;

// The modules mirror the Go packages (design "wg → Modules"); each stub
// names the task that ports it.
pub mod cli;
pub mod clock;
pub mod config;
pub mod edge;
pub mod edge_listeners;
pub mod goport;
pub mod governor;
pub mod link;
pub mod link_role;
pub mod linkdoc;
pub mod metrics;
pub mod netstack;
pub mod people;
pub mod resolver;
pub mod serve;
/// Shadow branch only (never merged): `wg shadow` / `wg shadow-tap`.
pub mod shadow;
pub mod status;
pub mod statusport;
pub mod supervise;
pub mod tunnel;
pub mod vpndoc;
pub mod watch;
