//! mcp-gate — Portcullis' AI gateway (the Go `mcp-gate/` port; the Go code
//! is the spec: docs/superpowers/specs/2026-12-25-mcp-gate-rust-design.md).

#![forbid(unsafe_code)]

// No test-hooks in a shipped build. The image's `cargo build --release` never
// has them (dev-dependency features aren't unified into a normal build), and a
// release build with them is refused at compile time. The one exception is
// CI's release stack step, which names itself (MCP_GATE_RELEASE_STACK_TEST=1)
// because `cargo test --release` always takes the dev dependency's feature.
// Its binary still refuses to start (`cli::run`).
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
const _: () = assert!(
    match option_env!("MCP_GATE_RELEASE_STACK_TEST") {
        Some(v) => matches!(v.as_bytes(), [b'1']),
        None => false,
    },
    "test-hooks is only allowed in debug builds (and in CI's release stack test: MCP_GATE_RELEASE_STACK_TEST=1)"
);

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
/// Go's `syscall` init: the soft RLIMIT_NOFILE raised (Task 22 round 5).
pub mod nofile;
pub mod portcullis;
pub mod secret;
/// `newServer`, `newHandler`, gate.go: the pipeline and the dispatch.
pub mod server;
pub mod signin;
pub mod singleflight;
/// Supervised long-lived tasks and guarded handlers (design E1).
pub mod supervise;
