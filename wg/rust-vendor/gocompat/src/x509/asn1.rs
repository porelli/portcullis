//! asn1 — the part of Go 1.27.4 `encoding/asn1` (asn1.go, common.go)
//! that `ParseCertificateRequest`, `parseCSRExtensions` and
//! `getSignatureAlgorithmFromAI`'s RSA-PSS parameters run, for exactly the
//! Go types they unmarshal into: `parseTagAndLength` (high tag numbers
//! allowed, `length too large` at ≥ 1<<23 before a shift, superfluous
//! leading zeros, non-minimal lengths, no indefinite length),
//! `parseField` (optional fields fall back to their default on a tag
//! mismatch; an explicit tag's own length is not held against its child,
//! which is parsed against the enclosing contents; extra elements at the
//! end of a SEQUENCE are allowed), `parseSequenceOf`, `parseInt64` /
//! `checkInteger`, `parseBool`, `parseBitString`,
//! `parseObjectIdentifier` / `parseBase128Int`.
//!
//! Errors carry no text: Go's `StructuralError` for a tag mismatch prints
//! the field parameters' pointers (`%+v` of `fieldParameters`), so no
//! caller may depend on them; crypto/x509 only tests them for nil.

use super::{BitString, Oid};

#[derive(Clone, Copy, Debug)]
struct TagLen {
    class: u8,
    tag: u32,
    compound: bool,
    length: usize,
}

/// A failed parse (the text is never compared; see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asn1Error;

type R<T> = Result<T, Asn1Error>;

/// `parseBase128Int` (asn1.go:301).
fn base128(b: &[u8], init: usize) -> R<(u32, usize)> {
    let mut offset = init;
    let mut ret: i64 = 0;
    let mut shifted = 0u32;
    while let Some(&c) = b.get(offset) {
        if shifted == 5 {
            return Err(Asn1Error);
        }
        ret = ret.checked_shl(7).ok_or(Asn1Error)?;
        if shifted == 0 && c == 0x80 {
            return Err(Asn1Error);
        }
        ret |= i64::from(c & 0x7f);
        offset = offset.checked_add(1).ok_or(Asn1Error)?;
        if c & 0x80 == 0 {
            if ret > i64::from(i32::MAX) {
                return Err(Asn1Error);
            }
            return Ok((u32::try_from(ret).map_err(|_| Asn1Error)?, offset));
        }
        shifted = shifted.saturating_add(1);
    }
    Err(Asn1Error)
}

/// `parseTagAndLength` (asn1.go:555).
fn tag_and_length(b: &[u8], init: usize) -> R<(TagLen, usize)> {
    let mut offset = init;
    let first = *b.get(offset).ok_or(Asn1Error)?;
    offset = offset.checked_add(1).ok_or(Asn1Error)?;
    let class = first >> 6;
    let compound = first & 0x20 == 0x20;
    let mut tag = u32::from(first & 0x1f);
    if tag == 0x1f {
        let (t, o) = base128(b, offset)?;
        tag = t;
        offset = o;
        if tag < 0x1f {
            return Err(Asn1Error);
        }
    }
    let lb = *b.get(offset).ok_or(Asn1Error)?;
    offset = offset.checked_add(1).ok_or(Asn1Error)?;
    let length = if lb & 0x80 == 0 {
        usize::from(lb & 0x7f)
    } else {
        let num = usize::from(lb & 0x7f);
        if num == 0 {
            return Err(Asn1Error);
        }
        let mut length: usize = 0;
        for _ in 0..num {
            let c = *b.get(offset).ok_or(Asn1Error)?;
            offset = offset.checked_add(1).ok_or(Asn1Error)?;
            if length >= 1 << 23 {
                return Err(Asn1Error);
            }
            length = (length << 8) | usize::from(c);
            if length == 0 {
                return Err(Asn1Error);
            }
        }
        if length < 0x80 {
            return Err(Asn1Error);
        }
        length
    };
    Ok((
        TagLen {
            class,
            tag,
            compound,
            length,
        },
        offset,
    ))
}

/// What `getUniversalType` gives a Go field type.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Kind {
    any: bool,
    tag: u32,
    compound: bool,
}

/// `asn1.RawValue`.
pub(crate) const RAW: Kind = Kind {
    any: true,
    tag: 0,
    compound: false,
};
/// `asn1.ObjectIdentifier`.
pub(crate) const OID: Kind = Kind {
    any: false,
    tag: 6,
    compound: false,
};
/// `asn1.BitString`.
pub(crate) const BITS: Kind = Kind {
    any: false,
    tag: 3,
    compound: false,
};
/// `int` / `int64`.
pub(crate) const INT: Kind = Kind {
    any: false,
    tag: 2,
    compound: false,
};
/// `bool`.
pub(crate) const BOOL: Kind = Kind {
    any: false,
    tag: 1,
    compound: false,
};
/// `[]byte`.
pub(crate) const OCTETS: Kind = Kind {
    any: false,
    tag: 4,
    compound: false,
};
/// A struct, or a slice of anything but bytes.
pub(crate) const SEQ: Kind = Kind {
    any: false,
    tag: 16,
    compound: true,
};

/// The `asn1:"…"` field parameters crypto/x509's types use.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Params {
    pub(crate) optional: bool,
    pub(crate) explicit: bool,
    pub(crate) tag: Option<u32>,
    pub(crate) set: bool,
}

/// A parsed field: absent (an optional field's default) or present.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Got<'a> {
    Default,
    Val {
        /// The contents.
        inner: &'a [u8],
        /// `FullBytes` / `RawContent`: from the field's first byte (an
        /// explicit tag's included) to the end of its element.
        full: &'a [u8],
    },
}

/// `parseField` (asn1.go:710) up to the type switch: the field's contents,
/// or its default.
pub(crate) fn field<'a>(b: &'a [u8], init: usize, k: Kind, p: Params) -> R<(usize, Got<'a>)> {
    if init == b.len() {
        return if p.optional {
            Ok((init, Got::Default))
        } else {
            Err(Asn1Error)
        };
    }
    let (mut t, mut offset) = tag_and_length(b, init)?;
    if p.explicit {
        if offset == b.len() {
            return Err(Asn1Error);
        }
        let want = p.tag.unwrap_or(0);
        if t.class == 2 && t.tag == want && (t.length == 0 || t.compound) {
            if t.length > 0 {
                let (t2, o2) = tag_and_length(b, offset)?;
                t = t2;
                offset = o2;
            } else {
                // Only asn1.Flag takes a zero-length explicit tag.
                return Err(Asn1Error);
            }
        } else {
            return if p.optional {
                Ok((init, Got::Default))
            } else {
                Err(Asn1Error)
            };
        }
    }
    let universal = if p.set { 17 } else { k.tag };
    let (mut match_any, mut want_class, mut want_tag) = (k.any, 0u8, universal);
    if !p.explicit {
        if let Some(tg) = p.tag {
            want_class = 2;
            want_tag = tg;
            match_any = false;
        }
    }
    if (!match_any && (t.class != want_class || t.tag != want_tag))
        || (!k.any && t.compound != k.compound)
    {
        return if p.optional {
            Ok((init, Got::Default))
        } else {
            Err(Asn1Error)
        };
    }
    let end = offset.checked_add(t.length).ok_or(Asn1Error)?;
    if end > b.len() {
        return Err(Asn1Error);
    }
    let inner = b.get(offset..end).ok_or(Asn1Error)?;
    let full = b.get(init..end).ok_or(Asn1Error)?;
    Ok((end, Got::Val { inner, full }))
}

/// A field that must be present (no `optional`).
pub(crate) fn required(b: &[u8], init: usize, k: Kind, p: Params) -> R<(usize, &[u8], &[u8])> {
    match field(b, init, k, p)? {
        (o, Got::Val { inner, full }) => Ok((o, inner, full)),
        (_, Got::Default) => Err(Asn1Error),
    }
}

/// `parseSequenceOf` (asn1.go:633): each element's contents and full
/// bytes.
pub(crate) fn sequence_of(b: &[u8], elem: Kind) -> R<Vec<(&[u8], &[u8])>> {
    let mut n = 0usize;
    let mut offset = 0usize;
    while offset < b.len() {
        let (mut t, o) = tag_and_length(b, offset)?;
        match t.tag {
            22 | 27 | 20 | 12 | 18 | 30 => t.tag = 19,
            24 | 23 => t.tag = 23,
            _ => {}
        }
        if !elem.any && (t.class != 0 || t.compound != elem.compound || t.tag != elem.tag) {
            return Err(Asn1Error);
        }
        let end = o.checked_add(t.length).ok_or(Asn1Error)?;
        if end > b.len() {
            return Err(Asn1Error);
        }
        offset = end;
        n = n.saturating_add(1);
    }
    let mut out = Vec::with_capacity(n);
    let mut offset = 0usize;
    for _ in 0..n {
        let (o, inner, full) = required(b, offset, elem, Params::default())?;
        out.push((inner, full));
        offset = o;
    }
    Ok(out)
}

/// `checkInteger` (asn1.go:82).
fn check_integer(b: &[u8]) -> R<()> {
    if super::cbs::check_integer(b) {
        Ok(())
    } else {
        Err(Asn1Error)
    }
}

/// `parseInt64` (asn1.go:97).
pub(crate) fn int64(b: &[u8]) -> R<i64> {
    check_integer(b)?;
    if b.len() > 8 {
        return Err(Asn1Error);
    }
    let mut buf = [if b.first().is_some_and(|x| x & 0x80 != 0) {
        0xffu8
    } else {
        0
    }; 8];
    let start = 8usize.saturating_sub(b.len());
    buf.get_mut(start..).ok_or(Asn1Error)?.copy_from_slice(b);
    Ok(i64::from_be_bytes(buf))
}

/// `parseBool` (asn1.go:57).
pub(crate) fn boolean(b: &[u8]) -> R<bool> {
    match b {
        [0] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(Asn1Error),
    }
}

/// `parseBitString` (asn1.go:198).
pub(crate) fn bit_string(b: &[u8]) -> R<BitString> {
    let (&padding, rest) = b.split_first().ok_or(Asn1Error)?;
    let last = *b.last().ok_or(Asn1Error)?;
    let mask = 1u8
        .checked_shl(u32::from(padding))
        .unwrap_or(0)
        .wrapping_sub(1);
    if padding > 7 || (b.len() == 1 && padding > 0) || last & mask != 0 {
        return Err(Asn1Error);
    }
    let bit_length = rest
        .len()
        .checked_mul(8)
        .and_then(|v| v.checked_sub(usize::from(padding)))
        .ok_or(Asn1Error)?;
    Ok(BitString {
        bytes: rest.to_vec(),
        bit_length,
    })
}

/// `parseObjectIdentifier` (asn1.go:251).
pub(crate) fn oid(b: &[u8]) -> R<Oid> {
    if b.is_empty() {
        return Err(Asn1Error);
    }
    let mut out = Vec::with_capacity(b.len().saturating_add(1));
    let (v, mut offset) = base128(b, 0)?;
    if v < 80 {
        out.push(v / 40);
        out.push(v % 40);
    } else {
        out.push(2);
        out.push(v.saturating_sub(80));
    }
    while offset < b.len() {
        let (v, o) = base128(b, offset)?;
        out.push(v);
        offset = o;
    }
    Ok(Oid(out))
}

/// `pkix.AlgorithmIdentifier` {Algorithm, Parameters `optional`}: the OID
/// and the parameters' `FullBytes` (empty when absent).
pub(crate) fn algorithm_identifier(inner: &[u8]) -> R<(Oid, &[u8])> {
    let (o, alg, _) = required(inner, 0, OID, Params::default())?;
    let alg = oid(alg)?;
    let params = match field(
        inner,
        o,
        RAW,
        Params {
            optional: true,
            ..Params::default()
        },
    )? {
        (_, Got::Val { full, .. }) => full,
        (_, Got::Default) => &[],
    };
    Ok((alg, params))
}

/// `asn1.Unmarshal(b, &pkix.AlgorithmIdentifier{})` (the rest ignored).
pub(crate) fn unmarshal_algorithm_identifier(b: &[u8]) -> R<(Oid, &[u8])> {
    let (_, inner, _) = required(b, 0, SEQ, Params::default())?;
    algorithm_identifier(inner)
}
