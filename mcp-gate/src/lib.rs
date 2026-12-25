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

/// `newServer`, `newHandler`, gate.go: the pipeline and the dispatch.
pub mod server {}
/// internal/authz: target, check, protocol.
pub mod authz {}
/// go-oidc `Verify`, go-jose `ParseSigned` / `JSONWebKeySet`, keyset.go.
pub mod jose {}
/// internal/config: the Hub's files.
pub mod config {}
/// filippo.io/age's X25519 recipient and STREAM payload.
pub mod age {}
/// internal/signin: the sign-in rules.
pub mod signin {}
/// internal/meta: RFC 9728 resource metadata.
pub mod meta {}
/// internal/canon: canonical tool arguments.
pub mod canon {}
/// internal/confirm: confirmations.
pub mod confirm {}
/// internal/limits: per-person rate limits, in-flight and body budgets.
pub mod limits {}
/// internal/accesslog: the access log.
pub mod accesslog {}
/// logport.go: the log port.
pub mod logport {}
/// internal/hubapi: the Hub client.
pub mod hubapi {}
/// internal/portcullis: forwarding to the Portcullis MCP resources.
pub mod portcullis {}
/// internal/bridge: the per-app MCP endpoint.
pub mod bridge {}
/// internal/aggregate: "All my apps".
pub mod aggregate {}
/// internal/mcpsdk and go-sdk v1.9.1: the MCP server side.
pub mod mcpsdk {}
/// x/sync/singleflight.
pub mod singleflight {}
/// Supervised long-lived tasks (design E1).
pub mod supervise {}
/// Secrets in zeroed buffers that print `<redacted>`.
pub mod secret {}
