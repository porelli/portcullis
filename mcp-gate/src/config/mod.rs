//! internal/config: the files the Hub writes for the gate (contract §4.2,
//! §15.4): mcp-gate.json (resources, populations, limits),
//! mcp-credentials.json (per-person app credentials and caller secrets,
//! age-encrypted to the gate) and user-attributes.json (§4.1).
//!
//! Both gate files are decoded strictly: an unknown, duplicate, missing or
//! null field, trailing data, another version or a value outside its rule
//! refuses the whole file. A refused file makes the gate refuse every
//! request; the last good configuration is never kept.
//!
//! Pinned by the Hub's shared vectors (`tests/vectors/contract/`, byte
//! copies of the Hub's `internal/aigate/testdata/`) and the oracle
//! (`tests/vectors/oracle/{config_file,creds_file,user_attributes}.json.gz`,
//! internal/config/oracle_config_test.go).

use std::sync::Arc;

mod attrs;
mod creds;
mod file;
mod shape;
pub mod store;
mod validate;

pub use attrs::{parse_attributes, parse_attrs, Attributes, Header};
pub use creds::{decode_cred_file, parse_creds, Cred, CredKey, Creds, MAX_SECRET_BYTES};
pub use file::{
    CredEntry, CredFile, File, Identity, Limits, Person, Resource, SecretEntry, Time, Tools,
};
pub use store::{Snapshot, Store, MAX_FILE_BYTES, POLL_INTERVAL};
pub use validate::{
    normalize_host, valid_hostname, valid_username, GateFile, Res, FILE_VERSION,
    FIXED_MAX_REQUEST_BYTES, FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S, MAX_FANOUT,
    SUPPORTED_PROTOCOLS,
};

/// Names of the files in the Hub's data directory.
pub const GATE_FILE: &str = "mcp-gate.json";
pub const CREDS_FILE: &str = "mcp-credentials.json";
pub const ATTRS_FILE: &str = "user-attributes.json";

/// Resource kinds (§15.1).
pub const KIND_COMPANION: &str = "companion";
pub const KIND_AGGREGATE: &str = "aggregate";
pub const KIND_ADMIN: &str = "portcullis_admin";
pub const KIND_PEOPLE: &str = "portcullis_people";

/// Where log lines go (Go's standard logger: `gocompat::log::printf`).
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// `DecodeFile`: decode and validate mcp-gate.json strictly.
pub fn parse_gate(b: &[u8]) -> Result<GateFile, String> {
    let f: File = file::decode_strict(b, &shape::FILE)?;
    GateFile::validate(f)
}

impl CredFile {
    /// `Encode`: the Hub's form.
    pub fn encode(&self) -> Vec<u8> {
        file::encode(self)
    }
}
