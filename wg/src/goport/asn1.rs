//! The subset of Go's `encoding/asn1` decoder (asn1.go) that
//! `x509.ParsePKCS8PrivateKey` and `parseECPrivateKey` reach: the tag and
//! length rules, `parseField`'s optional / explicit / universal-tag
//! matching, and the INTEGER (Go `int`), OCTET STRING (`[]byte`), OBJECT
//! IDENTIFIER, BIT STRING, SEQUENCE (struct) and `RawValue` cases. Only
//! "accepted or not" leaves this module: the callers map every refusal to
//! one text, as wg does.

/// A parse refusal (Go's `SyntaxError` / `StructuralError`, unnamed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

type R<T> = Result<T, Refused>;

#[derive(Debug, Clone, Copy)]
struct TagLen {
    class: u8,
    compound: bool,
    tag: i64,
    length: usize,
}

/// Go `parseBase128Int`.
fn base128(b: &[u8], mut off: usize) -> R<(i64, usize)> {
    let mut ret: i64 = 0;
    for shifted in 0.. {
        let Some(&x) = b.get(off) else {
            break;
        };
        if shifted == 5 {
            return Err(Refused);
        }
        if shifted == 0 && x == 0x80 {
            return Err(Refused);
        }
        // At most 5 × 7 bits: no overflow.
        ret = (ret << 7) | i64::from(x & 0x7f);
        off = off.checked_add(1).ok_or(Refused)?;
        if x & 0x80 == 0 {
            if ret > i64::from(i32::MAX) {
                return Err(Refused);
            }
            return Ok((ret, off));
        }
    }
    Err(Refused)
}

/// Go `parseTagAndLength`.
fn tag_and_length(b: &[u8], off: usize) -> R<(TagLen, usize)> {
    let &first = b.get(off).ok_or(Refused)?;
    let mut off = off.checked_add(1).ok_or(Refused)?;
    let mut t = TagLen {
        class: first >> 6,
        compound: first & 0x20 == 0x20,
        tag: i64::from(first & 0x1f),
        length: 0,
    };
    if t.tag == 0x1f {
        let (tag, o) = base128(b, off)?;
        if tag < 0x1f {
            return Err(Refused);
        }
        t.tag = tag;
        off = o;
    }
    let &l = b.get(off).ok_or(Refused)?;
    off = off.checked_add(1).ok_or(Refused)?;
    if l & 0x80 == 0 {
        t.length = usize::from(l & 0x7f);
    } else {
        let n = l & 0x7f;
        if n == 0 {
            return Err(Refused);
        }
        let mut length: usize = 0;
        for _ in 0..n {
            let &x = b.get(off).ok_or(Refused)?;
            off = off.checked_add(1).ok_or(Refused)?;
            if length >= 1 << 23 {
                return Err(Refused);
            }
            length = (length << 8) | usize::from(x);
            if length == 0 {
                return Err(Refused);
            }
        }
        if length < 0x80 {
            return Err(Refused);
        }
        t.length = length;
    }
    Ok((t, off))
}

/// Go `checkInteger` + `parseInt64` (a Go `int` field on 64-bit).
pub fn parse_int64(b: &[u8]) -> R<i64> {
    match b {
        [] => return Err(Refused),
        [_] => {}
        [x, y, ..] => {
            if (*x == 0 && y & 0x80 == 0) || (*x == 0xff && y & 0x80 == 0x80) {
                return Err(Refused);
            }
        }
    }
    if b.len() > 8 {
        return Err(Refused);
    }
    let mut buf = if b.first().is_some_and(|x| x & 0x80 != 0) {
        [0xffu8; 8]
    } else {
        [0u8; 8]
    };
    let start = 8usize.checked_sub(b.len()).ok_or(Refused)?;
    buf.get_mut(start..).ok_or(Refused)?.copy_from_slice(b);
    Ok(i64::from_be_bytes(buf))
}

/// Go `parseBitString`: the padding rules only (the bits aren't used).
fn parse_bit_string(b: &[u8]) -> R<()> {
    let (&pad, _) = b.split_first().ok_or(Refused)?;
    let &last = b.last().ok_or(Refused)?;
    // pad <= 7 once the first test fails: the shift can't overflow.
    if pad > 7 || (b.len() == 1 && pad > 0) || last & (1u8 << pad).wrapping_sub(1) != 0 {
        return Err(Refused);
    }
    Ok(())
}

/// Go `parseObjectIdentifier`.
pub fn parse_oid(b: &[u8]) -> R<Vec<i64>> {
    if b.is_empty() {
        return Err(Refused);
    }
    let (v, mut off) = base128(b, 0)?;
    let mut s = if v < 80 {
        vec![v / 40, v % 40]
    } else {
        vec![2, v.checked_sub(80).ok_or(Refused)?]
    };
    while off < b.len() {
        let (v, o) = base128(b, off)?;
        s.push(v);
        off = o;
    }
    Ok(s)
}

/// The Go field types this subset decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Go `int`.
    Int,
    /// Go `[]byte`.
    OctetString,
    /// `asn1.ObjectIdentifier`.
    Oid,
    /// `asn1.BitString`.
    BitString,
    /// A struct: the SEQUENCE's contents, for the caller's fields.
    Sequence,
    /// `asn1.RawValue`: any tag.
    Raw,
}

/// One decoded field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// An optional field that wasn't there (Go leaves the zero value).
    Absent,
    Int(i64),
    /// OCTET STRING or SEQUENCE contents.
    Bytes(&'a [u8]),
    Oid(Vec<i64>),
    BitString,
    /// A `RawValue`'s `FullBytes`.
    Raw(&'a [u8]),
}

/// Go `fieldParameters` as this subset uses them.
#[derive(Debug, Clone, Copy, Default)]
pub struct Params {
    pub optional: bool,
    /// `explicit,tag:n` (context-specific).
    pub explicit: Option<i64>,
}

/// Go `parseField(v, bytes, offset, params)` for a field of `kind`:
/// the value and the offset after it.
pub fn field(b: &[u8], off: usize, kind: Kind, p: Params) -> R<(Value<'_>, usize)> {
    if off == b.len() {
        // setDefaultValue: only an optional field may be missing.
        return if p.optional {
            Ok((Value::Absent, off))
        } else {
            Err(Refused)
        };
    }
    let (mut t, mut o) = tag_and_length(b, off)?;
    if let Some(tag) = p.explicit {
        if o == b.len() {
            return Err(Refused); // "explicit tag has no child"
        }
        if t.class == 2 && t.tag == tag && (t.length == 0 || t.compound) {
            if kind != Kind::Raw {
                if t.length > 0 {
                    // The child is read against the outer bytes (Go).
                    (t, o) = tag_and_length(b, o)?;
                } else {
                    return Err(Refused); // not an asn1.Flag
                }
            }
        } else {
            return if p.optional {
                Ok((Value::Absent, off))
            } else {
                Err(Refused)
            };
        }
    }
    let (match_any, utag, compound) = match kind {
        Kind::Int => (false, 2, false),
        Kind::OctetString => (false, 4, false),
        Kind::Oid => (false, 6, false),
        Kind::BitString => (false, 3, false),
        Kind::Sequence => (false, 16, true),
        Kind::Raw => (true, 0, false),
    };
    if !match_any && (t.class != 0 || t.tag != utag || t.compound != compound) {
        return if p.optional {
            Ok((Value::Absent, off))
        } else {
            Err(Refused)
        };
    }
    let end = o.checked_add(t.length).ok_or(Refused)?;
    let inner = b.get(o..end).ok_or(Refused)?; // "data truncated"
    let v = match kind {
        Kind::Raw => Value::Raw(b.get(off..end).ok_or(Refused)?),
        Kind::Oid => Value::Oid(parse_oid(inner)?),
        Kind::BitString => {
            parse_bit_string(inner)?;
            Value::BitString
        }
        Kind::Int => Value::Int(parse_int64(inner)?),
        Kind::OctetString | Kind::Sequence => Value::Bytes(inner),
    };
    Ok((v, end))
}

/// Go `asn1.Unmarshal(b, &v)` for a top-level field of `kind` (the rest
/// after it is ignored, as the x509 callers ignore it).
pub fn unmarshal(b: &[u8], kind: Kind) -> R<Value<'_>> {
    field(b, 0, kind, Params::default()).map(|(v, _)| v)
}
