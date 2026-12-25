//! gocompat — Go standard-library semantics for Portcullis' Rust components.
//!
//! Every module here is pinned by Go-oracle vectors (`tests/vectors/`), never
//! regenerated once the Go code is gone. It plays the same part that
//! group-gate's `py*` modules played: the Rust primitives give speed and
//! memory safety, this crate gives Go's exact yes/no acceptance and output
//! bytes for security decisions.

#![forbid(unsafe_code)]

pub mod base64;
pub mod gob;
pub mod gotime;
pub mod html;
pub mod http;
pub mod json;
pub mod log;
pub mod net;
pub mod netip;
pub mod pem;
pub mod proxyproto;
pub mod proxyproto_read;
pub mod rand_text;
pub mod regexp;
#[cfg(feature = "ssh")]
pub mod ssh;
pub mod strconv;
pub mod strings;
pub mod subtle;
pub mod syscall;
pub mod unicode;
pub mod unicode_tables;
pub mod url;
pub mod utf8;
#[cfg(feature = "x509")]
pub mod x509;
