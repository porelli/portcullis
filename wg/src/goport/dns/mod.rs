//! The miekg/dns v1.1.74 codec subset the resolver needs (ruling D19,
//! plan W8): `Msg` unpack / pack / `Len` / `Copy` / `Truncate`,
//! `SetQuestion` / `SetReply` / `SetRcode`, `IsEdns0` / `IsTsig`, every
//! type of `TypeToRR` typed (the generated field codecs of zmsg.go /
//! ztypes.go driven by one table, `rr::TYPES`), unknown types as RFC 3597,
//! and every record's `String()` (the resolver's dedup key). For the
//! resolver's server and client (Task 13): [`raw_header`] (`unpackMsgHdr`
//! alone: the accept rules read the header before anything is unpacked)
//! and [`write_msg_no_secret`] (`Conn.WriteMsg` of a query that ends in a
//! TSIG record, with no secrets: tsig.rs).
//!
//! A hand port, not hickory: the proof is byte equality with miekg on the
//! in-package oracle's vectors (`wg/internal/resolver/oracle_test.go` →
//! `tests/vectors/dns_codec.json`, `dns_string.json`), errors included
//! (same text). hickory-proto is a dev-dependency only, a cross-check that
//! it parses what the port emits.
//!
//! Differences from Go, none observable on the wire:
//! - [`Msg::pack`] takes `&self`: Go's `Pack` also writes the extended
//!   rcode into the last OPT record's TTL (`SetExtendedRcode`); the port
//!   computes the same TTL while packing and leaves the record alone
//!   (`Msg::set_extended_rcode` does what Go's side effect does when a
//!   caller wants it).
//! - Strings miekg keeps as Go strings of arbitrary bytes (`NULL`'s data,
//!   `CAA` / `URI` values, EDNS0 ESU / EDE / ZONEVERSION texts) are
//!   `Vec<u8>`; [`Rr::string_bytes`] is Go's `String()` byte for byte,
//!   [`Rr::string`] its lossy UTF-8 form for display.

mod compress;
mod edns;
mod msg;
mod rdata;
mod rr;
mod string;
mod truncate;
mod tsig;

pub use compress::{fqdn, is_fqdn};
pub use edns::{EdnsOpt, Opt};
pub use msg::{raw_header, Msg, MsgHdr, Question, RawHeader};
pub use rdata::{AplPrefix, SvcbKv};
pub use rr::{Kind, Rr, RrHeader, TypeSpec, Val, TYPES};
pub use tsig::write_msg_no_secret;

pub(crate) const ERR_BUF: &str = "buffer size too small";
pub(crate) const ERR_FQDN: &str = "domain must be fully qualified";
pub(crate) const ERR_RDATA: &str = "bad rdata";
pub(crate) const ERR_RCODE: &str = "bad rcode";
pub(crate) const ERR_EXT_RCODE: &str = "bad extended rcode";

/// `&Error{err: s}.Error()`.
pub(crate) fn derr(s: &str) -> String {
    format!("dns: {s}")
}

/// Offsets: saturating, so a corrupt length can never wrap.
pub(crate) fn add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

pub(crate) fn sub(a: usize, b: usize) -> usize {
    a.saturating_sub(b)
}

pub(crate) fn mul(a: usize, b: usize) -> usize {
    a.saturating_mul(b)
}
