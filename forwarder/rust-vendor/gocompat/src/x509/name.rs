//! Names: parser.go's `parseName`, `readASN1Any`, `parseASN1String`
//! (parser.go:35-241) and pkix's `FillFromRDNSequence` (pkix.go:168).

use super::cbs::{self, Cbs};
use super::{BitString, Oid};

/// The Go value `readASN1Any` gives an attribute. Only strings matter to
/// callers (`FillFromRDNSequence`, enroll's checks); the rest keep their
/// kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttrValue {
    /// A Go `string` (every string type, decoded to UTF-8).
    Str(String),
    Int(i64),
    Bits(BitString),
    Octets(Vec<u8>),
    Oid(Oid),
    Time(i64),
    Bool(bool),
    /// ASN.1 NULL: Go's `nil`.
    Nil,
    /// Any other element (`asn1.RawValue`): its full bytes.
    Raw(Vec<u8>),
}

/// `pkix.AttributeTypeAndValue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atv {
    pub typ: Oid,
    pub value: AttrValue,
}

/// The parts of `pkix.Name` enroll reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    /// `Names`: every attribute, empty RDNs skipped.
    pub names: Vec<Atv>,
    /// `CommonName`: the last string 2.5.4.3.
    pub common_name: String,
}

/// `isPrintable` (parser.go:36), with `*` and `&`.
fn is_printable(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_uppercase()
        || b.is_ascii_digit()
        || (b'\''..=b')').contains(&b)
        || (b'+'..=b'/').contains(&b)
        || b == b' '
        || b == b':'
        || b == b'='
        || b == b'?'
        || b == b'*'
        || b == b'&'
}

/// `parseASN1String` (parser.go:61).
fn parse_asn1_string(tag: u8, value: &[u8]) -> Result<String, String> {
    match tag {
        cbs::T61_STRING => Ok(value.iter().map(|&b| char::from(b)).collect()),
        cbs::PRINTABLE_STRING => {
            if value.iter().all(|&b| is_printable(b)) {
                Ok(value.iter().map(|&b| char::from(b)).collect())
            } else {
                Err("invalid PrintableString".into())
            }
        }
        cbs::UTF8_STRING => std::str::from_utf8(value)
            .map(str::to_owned)
            .map_err(|_| "invalid UTF-8 string".to_owned()),
        cbs::BMP_STRING => {
            if !value.len().is_multiple_of(2) {
                return Err("invalid BMPString".into());
            }
            let mut v = value;
            if let [rest @ .., 0, 0] = v {
                v = rest;
            }
            let mut units = Vec::with_capacity(v.len() / 2);
            for &[hi, lo] in v.as_chunks::<2>().0 {
                let point = u16::from(hi) << 8 | u16::from(lo);
                if point == 0xfffe
                    || point == 0xffff
                    || (0xfdd0..=0xfdef).contains(&point)
                    || (0xd800..=0xdfff).contains(&point)
                {
                    return Err("invalid BMPString".into());
                }
                units.push(point);
            }
            // No surrogates are left, so every unit is one character.
            Ok(char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect())
        }
        cbs::IA5_STRING => {
            if value.is_ascii() {
                Ok(value.iter().map(|&b| char::from(b)).collect())
            } else {
                Err("invalid IA5String".into())
            }
        }
        cbs::NUMERIC_STRING => {
            if value.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
                Ok(value.iter().map(|&b| char::from(b)).collect())
            } else {
                Err("invalid NumericString".into())
            }
        }
        _ => Err(format!("unsupported string type: {tag}")),
    }
}

/// `readASN1Any` (parser.go:143).
fn read_asn1_any(der: &mut Cbs<'_>) -> Result<AttrValue, String> {
    let Some((tag, full)) = der.read_any_asn1_element() else {
        return Err("invalid ASN.1 element".into());
    };
    let mut fv = Cbs(full);
    match tag {
        cbs::T61_STRING
        | cbs::PRINTABLE_STRING
        | cbs::UTF8_STRING
        | cbs::BMP_STRING
        | cbs::IA5_STRING
        | cbs::NUMERIC_STRING => {
            let raw = fv
                .read_asn1(tag)
                .ok_or_else(|| "invalid ASN.1 element".to_owned())?;
            parse_asn1_string(tag, raw).map(AttrValue::Str)
        }
        cbs::INTEGER => fv
            .read_int64()
            .map(AttrValue::Int)
            .ok_or_else(|| "invalid ASN.1 integer".into()),
        cbs::BIT_STRING => fv
            .read_bit_string()
            .map(AttrValue::Bits)
            .ok_or_else(|| "invalid ASN.1 BIT STRING".into()),
        cbs::OCTET_STRING => fv
            .read_asn1(cbs::OCTET_STRING)
            .map(|s| AttrValue::Octets(s.to_vec()))
            .ok_or_else(|| "invalid ASN.1 OCTET STRING".into()),
        cbs::OBJECT_IDENTIFIER => fv
            .read_oid()
            .map(AttrValue::Oid)
            .ok_or_else(|| "invalid ASN.1 OBJECT IDENTIFIER".into()),
        cbs::UTC_TIME | cbs::GENERALIZED_TIME => {
            read_asn1_time(&mut fv).map(|t| AttrValue::Time(t.unix))
        }
        cbs::BOOLEAN => fv
            .read_boolean()
            .map(AttrValue::Bool)
            .ok_or_else(|| "invalid ASN.1 BOOLEAN".into()),
        cbs::NULL => Ok(AttrValue::Nil),
        _ => {
            if fv.read_any_asn1().is_none() {
                return Err("invalid ASN.1 element".into());
            }
            Ok(AttrValue::Raw(full.to_vec()))
        }
    }
}

/// `readASN1Time` (parser.go:261).
pub(crate) fn read_asn1_time(der: &mut Cbs<'_>) -> Result<crate::gotime::Time, String> {
    if der.peek(cbs::UTC_TIME) {
        der.read_utc_time()
            .ok_or_else(|| "x509: malformed UTCTime".into())
    } else if der.peek(cbs::GENERALIZED_TIME) {
        der.read_generalized_time()
            .ok_or_else(|| "x509: malformed GeneralizedTime".into())
    } else {
        Err("x509: unsupported time format".into())
    }
}

/// `parseName` (parser.go:208) followed by `FillFromRDNSequence`.
pub(crate) fn parse_name(raw: &[u8]) -> Result<Name, String> {
    let mut raw = Cbs(raw);
    let Some(seq) = raw.read_asn1(cbs::SEQUENCE) else {
        return Err("x509: invalid RDNSequence".into());
    };
    let mut seq = Cbs(seq);
    let mut rdns: Vec<Vec<Atv>> = Vec::new();
    while !seq.empty() {
        let Some(set) = seq.read_asn1(cbs::SET) else {
            return Err("x509: invalid RDNSequence".into());
        };
        let mut set = Cbs(set);
        let mut rdn = Vec::new();
        while !set.empty() {
            let Some(atav) = set.read_asn1(cbs::SEQUENCE) else {
                return Err("x509: invalid RDNSequence: invalid attribute".into());
            };
            let mut atav = Cbs(atav);
            let Some(typ) = atav.read_oid() else {
                return Err("x509: invalid RDNSequence: invalid attribute type".into());
            };
            let value = read_asn1_any(&mut atav)
                .map_err(|e| format!("x509: invalid RDNSequence: invalid attribute value: {e}"))?;
            rdn.push(Atv { typ, value });
        }
        rdns.push(rdn);
    }
    let mut name = Name::default();
    for rdn in rdns {
        for atv in rdn {
            if let (AttrValue::Str(s), true) = (&atv.value, atv.typ.is(&[2, 5, 4, 3])) {
                name.common_name = s.clone();
            }
            name.names.push(atv);
        }
    }
    Ok(name)
}
