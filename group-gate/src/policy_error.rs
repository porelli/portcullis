//! `PolicyError` (group-gate.py ~353): "Policy file exists but is
//! unreadable/malformed — callers must deny."

use crate::pyfmt::py_repr_str;
use std::fmt;

/// Why a request's policy can't be decided. Every caller denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// A `PolicyError` group-gate.py raises, carrying its exact `str(e)`.
    Python(String),
    /// Rust only: map.conf is a file but can't be read, or isn't UTF-8.
    /// Python raises an uncaught `OSError` / `UnicodeDecodeError` there (a
    /// request's connection is closed with no answer; at start-up the
    /// process dies with a traceback). Rust denies / refuses to start
    /// instead: both sides refuse, only the shape differs.
    MapUnreadable { path: String, reason: String },
    /// Rust only: the policy file is JSON Python's `json.loads` accepts but
    /// serde_json can't hold (`NaN` / `Infinity`, a lone surrogate escape,
    /// nesting past 127 levels; `pyjson::JsonError::Unsupported`). Python
    /// would load it; Rust denies every request (stricter, availability
    /// only — PORTING.md).
    JsonUnsupported { what: &'static str },
}

impl fmt::Display for PolicyError {
    /// `str(e)` for Python's errors; a Rust-only text otherwise.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Python(text) => f.write_str(text),
            PolicyError::JsonUnsupported { what } => write!(
                f,
                "cannot read policy file: {what} (json.loads accepts it, this gate does not)"
            ),
            PolicyError::MapUnreadable { path, reason } => {
                write!(f, "cannot read map file {}: {reason}", py_repr_str(path))
            }
        }
    }
}

impl std::error::Error for PolicyError {}
