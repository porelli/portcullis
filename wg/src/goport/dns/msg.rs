//! `Msg` (msg.go, defaults.go of miekg/dns v1.1.74): the header, unpack
//! with miekg's partial results, pack with optional compression, `Len`,
//! `Copy`, `SetQuestion` / `SetReply` / `SetRcode`, `IsEdns0`, `IsTsig`.

use std::collections::{HashMap, HashSet};

use super::compress::{domain_name_len, pack_domain_name, unpack_domain_name, LenMap, PackMap};
use super::edns::Opt;
use super::rdata::{pack_u16, unpack_u16};
use super::rr::{pack_rr, Rr, Val};
use super::{add, derr, ERR_EXT_RCODE, ERR_RCODE};

/// `MsgHdr`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MsgHdr {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub zero: bool,
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    /// The full rcode: the header's 4 bits | the OPT record's 8 << 4.
    pub rcode: u16,
}

/// `Question`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// `Msg`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Msg {
    pub hdr: MsgHdr,
    pub compress: bool,
    pub question: Vec<Question>,
    pub answer: Vec<Rr>,
    pub ns: Vec<Rr>,
    pub extra: Vec<Rr>,
}

const QR: u16 = 1 << 15;
const AA: u16 = 1 << 10;
const TC: u16 = 1 << 9;
const RD: u16 = 1 << 8;
const RA: u16 = 1 << 7;
const Z: u16 = 1 << 6;
const AD: u16 = 1 << 5;
const CD: u16 = 1 << 4;

/// `headerSize`.
pub(crate) const HEADER_SIZE: usize = 12;

struct WireHdr {
    id: u16,
    bits: u16,
    qd: u16,
    an: u16,
    ns: u16,
    ar: u16,
}

fn unpack_msg_hdr(msg: &[u8]) -> Result<(WireHdr, usize), String> {
    let w = |e: String, what: &str| format!("bad header {what}: {e}");
    let (id, off) = unpack_u16(msg, 0).map_err(|e| w(e, "id"))?;
    let (bits, off) = unpack_u16(msg, off).map_err(|e| w(e, "bits"))?;
    let (qd, off) = unpack_u16(msg, off).map_err(|e| w(e, "question count"))?;
    let (an, off) = unpack_u16(msg, off).map_err(|e| w(e, "answer count"))?;
    let (ns, off) = unpack_u16(msg, off).map_err(|e| w(e, "ns count"))?;
    let (ar, off) = unpack_u16(msg, off).map_err(|e| w(e, "extra count"))?;
    Ok((
        WireHdr {
            id,
            bits,
            qd,
            an,
            ns,
            ar,
        },
        off,
    ))
}

/// `Header` as `unpackMsgHdr` reads it: the six 16-bit words, nothing
/// else parsed (what miekg's server hands its `MsgAcceptFunc` before it
/// unpacks the rest).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawHeader {
    pub id: u16,
    pub bits: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

/// `unpackMsgHdr(msg, 0)`: `None` when the message is shorter than the
/// 12 header bytes.
pub fn raw_header(msg: &[u8]) -> Option<RawHeader> {
    let (h, _) = unpack_msg_hdr(msg).ok()?;
    Some(RawHeader {
        id: h.id,
        bits: h.bits,
        qdcount: h.qd,
        ancount: h.an,
        nscount: h.ns,
        arcount: h.ar,
    })
}

/// `unpackQuestion`.
fn unpack_question(msg: &[u8], off: usize) -> Result<(Question, usize), String> {
    let mut q = Question::default();
    let (name, off) =
        unpack_domain_name(msg, off).map_err(|e| format!("bad question name: {e}"))?;
    q.name = name;
    if off == msg.len() {
        return Ok((q, off));
    }
    let (t, off) = unpack_u16(msg, off).map_err(|e| format!("bad question qtype: {e}"))?;
    q.qtype = t;
    if off == msg.len() {
        return Ok((q, off));
    }
    let (c, off) = unpack_u16(msg, off).map_err(|e| format!("bad question qclass: {e}"))?;
    q.qclass = c;
    Ok((q, off))
}

/// `unpackRRslice`: on an error the section is empty (`nil`).
fn unpack_rr_slice(l: u16, msg: &[u8], off: usize) -> (Vec<Rr>, usize, Option<String>) {
    let mut dst = Vec::new();
    let mut off = off;
    for _ in 0..l {
        let off1 = off;
        match Rr::unpack(msg, off) {
            Err(e) => return (Vec::new(), msg.len(), Some(e)),
            Ok((r, o)) => {
                off = o;
                if off1 == off {
                    break;
                }
                dst.push(r);
            }
        }
    }
    (dst, off, None)
}

impl Msg {
    /// `Unpack`: the message, or the error.
    pub fn unpack(msg: &[u8]) -> Result<Msg, String> {
        match Msg::unpack_partial(msg) {
            (m, None) => Ok(m),
            (_, Some(e)) => Err(e),
        }
    }

    /// `Unpack` into a fresh `Msg`, returning what Go leaves in it on an
    /// error too (the header, the questions so far, the sections before
    /// the failing one).
    pub fn unpack_partial(msg: &[u8]) -> (Msg, Option<String>) {
        let mut m = Msg::default();
        let (dh, off) = match unpack_msg_hdr(msg) {
            Ok(x) => x,
            Err(e) => return (m, Some(e)),
        };
        m.set_hdr(&dh);
        if off == msg.len() {
            return (m, None);
        }
        let mut off = off;
        for _ in 0..dh.qd {
            let off1 = off;
            match unpack_question(msg, off) {
                Err(e) => return (m, Some(e)),
                Ok((q, o)) => {
                    off = o;
                    if off1 == off {
                        break;
                    }
                    m.question.push(q);
                }
            }
        }
        let (an, o, mut err) = unpack_rr_slice(dh.an, msg, off);
        m.answer = an;
        off = o;
        if err.is_none() {
            let (ns, o, e) = unpack_rr_slice(dh.ns, msg, off);
            m.ns = ns;
            off = o;
            err = e;
        }
        if err.is_none() {
            let (ex, _, e) = unpack_rr_slice(dh.ar, msg, off);
            m.extra = ex;
            err = e;
        }
        if let Some(opt) = m.is_edns0() {
            m.hdr.rcode |= opt.extended_rcode();
        }
        (m, err)
    }

    fn set_hdr(&mut self, dh: &WireHdr) {
        let b = dh.bits;
        self.hdr = MsgHdr {
            id: dh.id,
            response: b & QR != 0,
            opcode: u8::try_from(b >> 11 & 0xF).unwrap_or(0),
            authoritative: b & AA != 0,
            truncated: b & TC != 0,
            recursion_desired: b & RD != 0,
            recursion_available: b & RA != 0,
            zero: b & Z != 0,
            authenticated_data: b & AD != 0,
            checking_disabled: b & CD != 0,
            rcode: b & 0xF,
        };
    }

    /// `isCompressible`.
    fn is_compressible(&self) -> bool {
        self.question.len() > 1
            || !self.answer.is_empty()
            || !self.ns.is_empty()
            || !self.extra.is_empty()
    }

    /// `Pack`. Go also stores the extended rcode in the last OPT record's
    /// TTL; this packs the same bytes without changing `self` (see
    /// [`Msg::set_extended_rcode`]).
    pub fn pack(&self) -> Result<Vec<u8>, String> {
        if self.hdr.rcode > 0xFFF {
            return Err(derr(ERR_RCODE));
        }
        let opt_idx = self.is_edns0_index();
        if opt_idx.is_none() && self.hdr.rcode > 0xF {
            return Err(derr(ERR_EXT_RCODE));
        }
        let h = &self.hdr;
        let mut bits = u16::from(h.opcode) << 11 | h.rcode & 0xF;
        for (on, bit) in [
            (h.response, QR),
            (h.authoritative, AA),
            (h.truncated, TC),
            (h.recursion_desired, RD),
            (h.recursion_available, RA),
            (h.zero, Z),
            (h.authenticated_data, AD),
            (h.checking_disabled, CD),
        ] {
            if on {
                bits |= bit;
            }
        }
        let count = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
        let compress = self.compress && self.is_compressible();
        let mut comp: PackMap = if compress { Some(HashMap::new()) } else { None };
        let mut none: LenMap = None;
        let mut buf = vec![0u8; add(self.len_with(&mut none), 1)];
        let mut off = 0usize;
        for v in [
            h.id,
            bits,
            count(self.question.len()),
            count(self.answer.len()),
            count(self.ns.len()),
            count(self.extra.len()),
        ] {
            off = pack_u16(v, &mut buf, off)?;
        }
        for q in &self.question {
            off = pack_domain_name(&q.name, &mut buf, off, &mut comp, compress)?;
            off = pack_u16(q.qtype, &mut buf, off)?;
            off = pack_u16(q.qclass, &mut buf, off)?;
        }
        let ext = self.hdr.rcode >> 4;
        for (sect, rrs) in [&self.answer, &self.ns, &self.extra]
            .into_iter()
            .enumerate()
        {
            for (i, r) in rrs.iter().enumerate() {
                if sect == 2 && Some(i) == opt_idx {
                    let mut o = r.clone();
                    let t = &mut o.header_mut().ttl;
                    *t = *t & 0x00FF_FFFF | u32::from(ext) << 24;
                    off = pack_rr(&o, &mut buf, off, &mut comp, compress)?;
                } else {
                    off = pack_rr(r, &mut buf, off, &mut comp, compress)?;
                }
            }
        }
        buf.truncate(off);
        Ok(buf)
    }

    /// What Go's `Pack` does to the OPT record: its TTL's top byte = the
    /// rcode's extended bits.
    pub fn set_extended_rcode(&mut self) {
        let ext = self.hdr.rcode >> 4;
        if let Some(i) = self.is_edns0_index() {
            if let Some(r) = self.extra.get_mut(i) {
                let t = &mut r.header_mut().ttl;
                *t = *t & 0x00FF_FFFF | u32::from(ext) << 24;
            }
        }
    }

    /// `Len`: the wire length (compressed when `compress`). A message is
    /// never empty (12 header bytes), so there is no `is_empty`.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        let mut comp: LenMap = if self.compress && self.is_compressible() {
            Some(HashSet::new())
        } else {
            None
        };
        self.len_with(&mut comp)
    }

    /// `msgLenWithCompressionMap`.
    pub(crate) fn len_with(&self, comp: &mut LenMap) -> usize {
        let mut l = HEADER_SIZE;
        for q in &self.question {
            l = add(l, add(domain_name_len(&q.name, l, comp, true), 4));
        }
        for r in self.answer.iter().chain(&self.ns).chain(&self.extra) {
            l = add(l, r.len(l, comp));
        }
        l
    }

    /// `Copy` (a deep copy).
    pub fn copy(&self) -> Msg {
        self.clone()
    }

    /// `SetQuestion` with a given id (Go draws it from crypto/rand).
    pub fn set_question_with_id(&mut self, z: &str, t: u16, id: u16) -> &mut Msg {
        self.hdr.id = id;
        self.hdr.recursion_desired = true;
        self.question = vec![Question {
            name: z.to_string(),
            qtype: t,
            qclass: 1,
        }];
        self
    }

    /// `SetQuestion`: a random id (`dns.Id`, crypto/rand).
    pub fn set_question(&mut self, z: &str, t: u16) -> Result<&mut Msg, String> {
        let mut b = [0u8; 2];
        getrandom::getrandom(&mut b).map_err(|e| format!("dns: reading random id failed: {e}"))?;
        Ok(self.set_question_with_id(z, t, u16::from_be_bytes(b)))
    }

    /// `SetReply`.
    pub fn set_reply(mut self, request: &Msg) -> Msg {
        self.hdr.id = request.hdr.id;
        self.hdr.response = true;
        self.hdr.opcode = request.hdr.opcode;
        if self.hdr.opcode == 0 {
            self.hdr.recursion_desired = request.hdr.recursion_desired;
            self.hdr.checking_disabled = request.hdr.checking_disabled;
        }
        self.hdr.rcode = 0;
        if let Some(q) = request.question.first() {
            self.question = vec![q.clone()];
        }
        self
    }

    /// `SetRcode`.
    pub fn set_rcode(self, request: &Msg, rcode: u16) -> Msg {
        let mut m = self.set_reply(request);
        m.hdr.rcode = rcode;
        m
    }

    /// `IsEdns0`'s index into `extra` (the last OPT record).
    pub fn is_edns0_index(&self) -> Option<usize> {
        self.extra.iter().rposition(|r| r.rrtype() == 41)
    }

    /// `IsEdns0`.
    pub fn is_edns0(&self) -> Option<Opt<'_>> {
        let r = self.extra.get(self.is_edns0_index()?)?;
        let options: &[_] = match r.fields().first() {
            Some(Val::O(o)) => o,
            _ => &[],
        };
        Some(Opt {
            hdr: r.header(),
            options,
        })
    }

    /// `IsTsig`: the last extra record is a TSIG.
    pub fn is_tsig(&self) -> bool {
        self.extra.last().is_some_and(|r| r.rrtype() == 250)
    }
}
