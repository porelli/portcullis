//! internal/bridge: the per-app MCP endpoint. Part 1 (Task 16): the tool
//! policy, the gate's request states, identity injection and the upstream
//! links. The bridge's handler is Task 17.

pub mod gatestate;
pub mod identity;
pub mod policy;
pub mod upstream;
