//! nodes — `checkNodeRequest`, node sign / revoke, the bearers (nodes.go). Task 16.

/// Go `nodeClusterCNRe` (nodes.go:66). Proven on Go's answers by
/// tests/regexp.rs.
pub const NODE_CLUSTER_CN_RE: &str = r"^[a-z][a-z0-9-]{0,30}\.cluster\.portcullis\.internal$";

/// Go `nodeWorkerCNRe` (nodes.go:75), `FindStringSubmatch`. Proven on Go's
/// answers by tests/regexp.rs.
pub const NODE_WORKER_CN_RE: &str = r"^([a-z][a-z0-9-]{0,30})\.node\.portcullis\.internal$";
