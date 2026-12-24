//! The cross-check that hickory-proto 0.26.4 parses what the miekg/dns
//! port (`wg::goport::dns`) emits, shared by `tests/dns_codec.rs` (every
//! vector) and `tests/fuzz_regressions.rs` (the dns_codec fuzz seeds and
//! regressions). hickory is stricter than miekg in a few RFC rules; every
//! message it may refuse has a reason in [`exempt`], and the callers count
//! how often each one was actually needed.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use wg::goport::dns::Msg;

/// Why hickory may refuse a message Go (and so the port) emits, or `None`
/// (W8 "pack never emits a message hickory can't parse", scoped to
/// well-formed records).
pub fn exempt(m: &Msg) -> Option<&'static str> {
    let rrs = || m.answer.iter().chain(&m.ns).chain(&m.extra);
    // The codec keeps a record whose rdata ends early (the generated
    // unpackers stop at the end of the rdata without an error; an empty
    // rdata gives a zero-valued record) and packs what it holds, e.g. a
    // zero SOA as 20 bytes with empty names: valid only for miekg.
    if rrs().any(|r| r.is_partial()) {
        return Some("partial rdata");
    }
    // hickory refuses an empty rdata outside UPDATE (RFC 2136 meaning);
    // miekg keeps ANY / NXNAME / unknown types with no rdata.
    if m.hdr.opcode != 5 && rrs().any(|r| r.header().rdlength == 0 && r.rrtype() != 41) {
        return Some("empty rdata outside UPDATE");
    }
    // Type 0 and the QTYPE-only IXFR / AXFR / MAILB / MAILA as records:
    // miekg keeps them as RFC 3597, hickory refuses them.
    if rrs().any(|r| matches!(r.rrtype(), 0 | 251..=254)) {
        return Some("meta type as a record");
    }
    // Rdata hickory checks by RFC rules miekg doesn't (the port's bytes
    // equal Go's on all of them: dns_codec_vectors).
    if rrs().any(|r| STRICT.contains(&r.rrtype())) {
        return Some("rdata hickory validates (NAPTR / CSYNC / SVCB / CAA)");
    }
    // SIG(0) / TSIG only in the additional section, TSIG last.
    if m.answer
        .iter()
        .chain(&m.ns)
        .any(|r| matches!(r.rrtype(), 24 | 250))
        || m.extra.iter().rev().skip(1).any(|r| r.rrtype() == 250)
    {
        return Some("SIG / TSIG placement");
    }
    if m.extra.iter().filter(|r| r.rrtype() == 41).count() > 1
        || m.answer.iter().chain(&m.ns).any(|r| r.rrtype() == 41)
        || m.extra
            .iter()
            .any(|r| r.rrtype() == 41 && r.header().name != ".")
    {
        return Some("OPT placement");
    }
    None
}

/// NAPTR: flags must be alphanumeric (RFC 3403 4.1). CSYNC: reserved flag
/// bits must be zero (RFC 7477 2.1.1). SVCB / HTTPS: SvcParam values
/// checked per key (non-empty lists, UTF-8 dohpath). CAA: tag / value
/// grammar (RFC 8659 4.1).
pub const STRICT: &[u16] = &[35, 62, 64, 65, 257];

/// hickory on `out` (packed from `src`): `Ok(None)` parsed, `Ok(Some(why))`
/// exempt (whatever hickory said), `Err` an unexplained refusal.
pub fn check(src: &Msg, out: &[u8]) -> Result<Option<(&'static str, bool)>, String> {
    // The record as unpacked (a zero-valued or cut record packs to rdata
    // hickory reads differently) or as emitted.
    let back = Msg::unpack_partial(out).0;
    let why = exempt(src).or_else(|| exempt(&back));
    let parsed = hickory_proto::op::Message::from_vec(out);
    match (why, parsed) {
        (Some(w), p) => Ok(Some((w, p.is_err()))),
        (None, Ok(_)) => Ok(None),
        (None, Err(e)) => {
            let types: std::collections::BTreeSet<u16> = back
                .answer
                .iter()
                .chain(&back.ns)
                .chain(&back.extra)
                .map(|r| r.rrtype())
                .collect();
            Err(format!(
                "{e} (types {types:?}) ({})",
                wg::gocompat::base64::std_encode(out)
            ))
        }
    }
}
