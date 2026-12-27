//! What miekg's client writes for a message (`Conn.WriteMsg`, client.go
//! of miekg/dns v1.1.74) when no TSIG secret is configured — the
//! resolver's `dns.Client` never has one: `Pack`, or, when the last extra
//! record is a TSIG, `TsigGenerateWithProvider(m, tsigSecretProvider(nil),
//! "", false)` (tsig.go:171-216):
//!
//! - the TSIG is taken off `m.Extra` for good (the caller's message keeps
//!   that change: the next upstream gets the query without it);
//! - the rest is packed; `tsigBuffer` (tsig.go:262) gives a zero `Fudge`
//!   300 and puts the TSIG's `OrigId` into the packed bytes' id, then packs
//!   the TSIG variables into a `DefaultMsgSize` (4096-byte) buffer, whose
//!   overflow is an error;
//! - unless the TSIG's `Error` is BADSIG (16) or BADKEY (17) the provider
//!   signs, and a nil secret map answers `ErrSecret`: nothing is sent;
//! - with BADSIG / BADKEY the TSIG goes out unsigned (no MAC, `TimeSigned`
//!   0) after the rest, and the additional count is `len(Extra) + 1`.

use super::compress::pack_domain_name;
use super::msg::Msg;
use super::rdata::{pack_hex, pack_u16, pack_u32, pack_u48};
use super::rr::{pack_rr, rr_len, Rr, Val};
use super::{add, derr};

/// `DefaultMsgSize`: `tsigBuffer`'s buffer for the TSIG variables.
const DEFAULT_MSG_SIZE: usize = 4096;
/// `RcodeBadSig`, `RcodeBadKey`.
const BAD_SIG: u64 = 16;
const BAD_KEY: u64 = 17;

// The TSIG fields (rr::TYPES' order).
const ALGORITHM: usize = 0;
const TIME_SIGNED: usize = 1;
const FUDGE: usize = 2;
const MAC_SIZE: usize = 3;
const MAC: usize = 4;
const ORIG_ID: usize = 5;
const ERROR: usize = 6;
const OTHER_LEN: usize = 7;
const OTHER_DATA: usize = 8;

fn num(r: &Rr, i: usize) -> u64 {
    match r.fields().get(i) {
        Some(Val::N(n)) => *n,
        _ => 0,
    }
}

fn text(r: &Rr, i: usize) -> &str {
    match r.fields().get(i) {
        Some(Val::S(s)) => s,
        _ => "",
    }
}

fn set(r: &mut Rr, i: usize, v: Val) {
    if let Rr::Typed { fields, .. } = r {
        if let Some(f) = fields.get_mut(i) {
            *f = v;
        }
    }
}

/// `CanonicalName`: `Fqdn`, then ASCII upper case lowered (the names
/// unpack gives are ASCII: miekg escapes every other byte).
fn canonical(s: &str) -> String {
    super::fqdn(s).to_ascii_lowercase()
}

/// `packTsigWire` of `tsigBuffer`'s variables into a 4096-byte buffer:
/// only its error matters (the bytes would feed the MAC).
fn pack_tsig_wire(rr: &Rr) -> Result<(), String> {
    let mut buf = vec![0u8; DEFAULT_MSG_SIZE];
    let h = rr.header();
    let mut none = None;
    let off = pack_domain_name(&canonical(&h.name), &mut buf, 0, &mut none, false)?;
    let off = pack_u16(255, &mut buf, off)?;
    let off = pack_u32(h.ttl, &mut buf, off)?;
    let off = pack_domain_name(
        &canonical(text(rr, ALGORITHM)),
        &mut buf,
        off,
        &mut none,
        false,
    )?;
    let off = pack_u48(num(rr, TIME_SIGNED), &mut buf, off)?;
    let off = pack_u16(u16::try_from(num(rr, FUDGE)).unwrap_or(0), &mut buf, off)?;
    let off = pack_u16(u16::try_from(num(rr, ERROR)).unwrap_or(0), &mut buf, off)?;
    let off = pack_u16(
        u16::try_from(num(rr, OTHER_LEN)).unwrap_or(0),
        &mut buf,
        off,
    )?;
    pack_hex(text(rr, OTHER_DATA), &mut buf, off)?;
    Ok(())
}

/// The bytes `Conn.WriteMsg` sends for `m` with no TSIG secret (module
/// doc); `m` loses a trailing TSIG record as in Go.
pub fn write_msg_no_secret(m: &mut Msg) -> Result<Vec<u8>, String> {
    if !m.is_tsig() {
        return m.pack();
    }
    let Some(mut rr) = m.extra.pop() else {
        return m.pack();
    };
    let mut mbuf = m.pack()?;
    // tsigBuffer: TimeSigned 0 → now only feeds the MAC; Fudge 0 → 300.
    if num(&rr, FUDGE) == 0 {
        set(&mut rr, FUDGE, Val::N(300));
    }
    let orig = u16::try_from(num(&rr, ORIG_ID)).unwrap_or(0).to_be_bytes();
    if let Some(id) = mbuf.get_mut(..2) {
        id.copy_from_slice(&orig);
    }
    pack_tsig_wire(&rr)?;
    let err = num(&rr, ERROR);
    if err != BAD_SIG && err != BAD_KEY {
        return Err(derr("no secrets defined"));
    }
    let mut t = rr;
    set(&mut t, TIME_SIGNED, Val::N(0));
    set(&mut t, MAC, Val::S(String::new()));
    set(&mut t, MAC_SIZE, Val::N(0));
    let mut tbuf = vec![0u8; rr_len(&t)];
    let mut none = None;
    let off = pack_rr(&t, &mut tbuf, 0, &mut none, false)?;
    tbuf.truncate(off);
    mbuf.extend_from_slice(&tbuf);
    let ar = u16::try_from(add(m.extra.len(), 1)).unwrap_or(u16::MAX);
    if let Some(c) = mbuf.get_mut(10..12) {
        c.copy_from_slice(&ar.to_be_bytes());
    }
    Ok(mbuf)
}
