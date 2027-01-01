//! internal/link metrics.go: the agent metrics. The link role scrapes each
//! ready worker's agent (`https://<id>.node.portcullis.internal:7443/
//! v1/metrics` through the tunnel, mTLS with link.control) and exposes its
//! `portcullis_agent_*` families and host care's `portcullis_host_*`
//! families (a worker's, contract §21.10; the agent renders them without
//! a `server` label) relabelled with `server=<id>`, plus
//! `wg_link_agent_scrape_ok`. An agent never picks the `server` label:
//! an agent series naming another server and a host series naming any
//! server are dropped.
//!
//! - [`tls`]: the TLS client (`tlsConfig`, crypto/tls), with [`x509`]'s
//!   certificate gate.
//! - [`gather`]: `AgentGatherer` (Gather, scrape, the merge).
//! - The response: `goport::http1` (Go's Transport); the body:
//!   `goport::expfmt` (common's TextParser).

pub mod gather;
pub mod tls;
mod x509;

pub use gather::{scrape, AgentGatherer, AgentLink, DialFuture};
pub use tls::{Conn, TlsStream};

/// Go `AgentMetricPrefix`: the agent's own families.
pub const AGENT_METRIC_PREFIX: &str = "portcullis_agent_";
/// Host care's families on a worker (contract §21.10, ruling R19; no Go
/// counterpart): with [`AGENT_METRIC_PREFIX`] the only families an agent
/// may expose. Prometheus' `link` job keeps both (prometheus.yml).
pub const HOST_METRIC_PREFIX: &str = "portcullis_host_";
/// Go `NodeDomain`.
pub const NODE_DOMAIN: &str = "node.portcullis.internal";
/// Go `ControlPort`: the agent's port on its tunnel address.
pub const CONTROL_PORT: u16 = 7443;
/// Go `maxAgentBody`: 4 MiB (the scrape asks for no compression).
pub const MAX_AGENT_BODY: usize = 4 << 20;
/// Go `maxAgentFamilies`.
pub const MAX_AGENT_FAMILIES: usize = 2000;
/// Go `maxAgentMetrics`.
pub const MAX_AGENT_METRICS: usize = 20000;
/// Label pairs on one agent series (no Go cap: deny-side class
/// `agent-labels-128`). The Hub's agent (internal/agent/metrics.go) puts
/// at most two on a series (`portcullis_agent_info{version,runtime}`,
/// `portcullis_agent_container_unhealthy{app,service}`); 128 leaves 64
/// times that and keeps a series' label work small.
pub const MAX_AGENT_LABELS: usize = 128;
/// Label pairs of all an agent's series together (no Go cap: deny-side
/// class `agent-label-pairs`, final review 2 A-M1). It holds the parsed
/// families of the densest body that passes every cap within
/// `gather::AGENT_PARSE_BOUND` (`tests/agent_alloc.rs`): without it,
/// 19 000 series × 30 labels or 4 700 × 128 fit a 4 MiB body and keep
/// about 50-70 MiB. The Hub's agent puts at most 2 on a series, so its
/// 20 000 series hold at most 40 000.
pub const MAX_AGENT_LABEL_PAIRS: usize = 1 << 17;
/// Go `agentTimeout`: one scrape's whole time (Client.Timeout).
pub const AGENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
