//! mcp-gate — Portcullis' AI gateway (the Go `mcp-gate/` port; the Go code
//! is the spec: docs/superpowers/specs/2026-12-25-mcp-gate-rust-design.md).

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

/// Go's semantics (the vendored copy of rust-shared/gocompat).
pub use gocompat;
