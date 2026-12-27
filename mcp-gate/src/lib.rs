//! mcp-gate — Portcullis' AI gateway (the Go `mcp-gate/` port; the Go code
//! is the spec: docs/superpowers/specs/2026-12-25-mcp-gate-rust-design.md).

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

/// Go's semantics (the vendored copy of rust-shared/gocompat).
pub use gocompat;

// The modules mirror the Go packages (design "Crate layout"); each stub is
// filled by its port task.
pub mod cli;

pub mod accesslog;
pub mod age;
pub mod aggregate;
pub mod authz;
pub mod bridge;
pub mod canon;
pub mod config;
pub mod confirm;
/// What SIGTERM stops (Task 19 fix round 1).
pub mod drain;
pub mod hubapi;
pub mod jose;
pub mod limits;
pub mod logport;
pub mod mcpsdk;
pub mod meta;
pub mod portcullis;
pub mod secret;
/// `newServer`, `newHandler`, gate.go: the pipeline and the dispatch.
pub mod server;
pub mod signin;
pub mod singleflight;
/// Supervised long-lived tasks and guarded handlers (design E1).
pub mod supervise;
