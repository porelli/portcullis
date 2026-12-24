//! pyca/cryptography 51.0.1's Python layer, the part group-gate uses
//! (`load_der_x509_certificate`, `load_pem_x509_certificate`, the CRL
//! loaders, `Certificate.subject` / `.extensions` / `.serial_number` /
//! `.not_valid_*_utc`, `verify_directly_issued_by`, `x509.Name` equality),
//! on top of cryptography's own Rust ASN.1 definitions
//! (`vendor/cryptography-x509`, unchanged, on the same `asn1` / `pem`
//! versions): what parses here parses there, byte for byte.
//!
//! What this file adds is what cryptography does in its pyo3 binding and
//! in Python after the parse: the version check, `Name` / `NameAttribute` /
//! `RelativeDistinguishedName` construction (tags, string decoding, empty
//! and duplicate RDNs, BitString attributes), every extension
//! `Certificate.extensions` builds and the Python constructors' checks
//! (a CA file's certificate must survive `cert.extensions`), and the
//! signature check. Each source function is named where it is ported.
//!
//! **Deny-side differences (proof bar B, recorded in PORTING.md):**
//! - Signatures verify with `ring`, which knows fewer algorithms than
//!   OpenSSL: a leaf counts only for ECDSA on P-256 / P-384 with SHA-256 /
//!   SHA-384 (uncompressed CA point), RSA 2048–8192 bits PKCS#1 v1.5 with
//!   SHA-256/384/512, and RSA-PSS with SHA-256/384/512, MGF1 of the same
//!   hash and a salt as long as the hash. Everything else Python verifies
//!   (Ed25519, Ed448, P-521 and other curves, SHA-224, SHA-512 on P-256,
//!   RSA < 2048 bits, other PSS parameters, DSA, ML-DSA, compressed
//!   points) never counts here.
//! - A CA certificate carrying an extension whose Python object isn't
//!   ported (SCT lists, MS certificate template, Admissions, private key
//!   usage period) can't be used (its kind of certificate never counts).

use asn1::{ObjectIdentifier, SimpleAsn1Readable};
use cryptography_x509::certificate::Certificate;
use cryptography_x509::common::{
    AlgorithmParameters, Asn1Read, AttributeTypeValue, AttributeValue, EcParameters,
    Pkcs1RsaPublicKey, SubjectPublicKeyInfo, Time,
};
use cryptography_x509::crl::CertificateRevocationList;
use cryptography_x509::extensions::{
    AuthorityKeyIdentifier, BasicConstraints, DisplayText, DistributionPoint,
    DistributionPointName, ExtendedKeyUsage, Extension, Extensions, IssuerAlternativeName,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyInformation, Qualifier,
    SequenceOfAccessDescriptions, SubjectAlternativeName, UserNotice,
};
use cryptography_x509::name::{GeneralName, NameReadable};
use cryptography_x509::{common, oid};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use std::collections::HashSet;
use std::fmt;

/// A serial number: Python's `int` (any size, any sign).
pub type Serial = BigInt;

/// A Python exception: its class name and `str(e)`. The message is this
/// port's own text where Python's would carry input bytes (P5: log lines
/// normalise `(<Type>: <msg>)` anyway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyExc {
    /// `type(e).__name__`.
    pub kind: &'static str,
    /// `str(e)`.
    pub msg: String,
}

impl PyExc {
    pub fn new(kind: &'static str, msg: impl Into<String>) -> PyExc {
        PyExc {
            kind,
            msg: msg.into(),
        }
    }

    fn value(msg: impl Into<String>) -> PyExc {
        PyExc::new("ValueError", msg)
    }

    fn type_error(msg: impl Into<String>) -> PyExc {
        PyExc::new("TypeError", msg)
    }

    /// An `asn1::ParseError` surfaced as Python's `ValueError`.
    fn parse(e: asn1::ParseError) -> PyExc {
        PyExc::value(format!("error parsing asn1 value: {e:?}"))
    }

    /// What this port refuses although Python goes on (deny side).
    fn unported(what: &str) -> PyExc {
        PyExc::new(
            "Unsupported",
            format!("{what} is not supported by this gate"),
        )
    }

    /// `except (ValueError, TypeError)` catches it.
    pub fn is_value_or_type_error(&self) -> bool {
        self.kind == "ValueError" || self.kind == "TypeError"
    }

    /// `except ValueError` catches it.
    pub fn is_value_error(&self) -> bool {
        self.kind == "ValueError"
    }
}

impl fmt::Display for PyExc {
    /// `f"{type(e).__name__}: {e}"`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

fn pem_error(e: pem::PemError) -> PyExc {
    PyExc::value(format!(
        "Unable to load PEM file. See https://cryptography.io/en/latest/faq/#why-can-t-i-import-my-pem-file for more details. {e:?}"
    ))
}

// ── Names ────────────────────────────────────────────────────────────

/// A `NameAttribute`'s value: `str`, or `bytes` (a BitString
/// x500UniqueIdentifier).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AttrValue {
    Str(String),
    Bytes(Vec<u8>),
}

/// `NameAttribute`: equality and hash are (oid, value) — the ASN.1 string
/// type is ignored.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NameAttr {
    pub oid: ObjectIdentifier,
    pub value: AttrValue,
}

/// `RelativeDistinguishedName`: the attributes in order; equality is
/// their set's (never empty, no duplicates).
#[derive(Debug, Clone)]
pub struct Rdn(Vec<NameAttr>);

impl PartialEq for Rdn {
    fn eq(&self, other: &Rdn) -> bool {
        self.0.len() == other.0.len() && self.0.iter().all(|a| other.0.contains(a))
    }
}

/// `x509.Name`: its RDNs in order; equality is the list's.
#[derive(Debug, Clone, PartialEq)]
pub struct PyName(Vec<Rdn>);

impl PyName {
    /// `get_attributes_for_oid(oid)`: values in RDN, then attribute order.
    pub fn attributes_for_oid(&self, oid: &ObjectIdentifier) -> Vec<&AttrValue> {
        self.0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .filter(|a| &a.oid == oid)
            .map(|a| &a.value)
            .collect()
    }

    /// The common names (`NameOID.COMMON_NAME`).
    pub fn common_names(&self) -> Vec<&AttrValue> {
        self.attributes_for_oid(&oid::COMMON_NAME_OID)
    }

    /// `Name.rfc4514_string()`: the RDNs reversed, joined by `,`; an RDN's
    /// attributes in order, joined by `+`; each `<short name or dotted
    /// OID>=<_escape_dn_value(value)>`.
    pub fn rfc4514_string(&self) -> String {
        self.0
            .iter()
            .rev()
            .map(|rdn| {
                rdn.0
                    .iter()
                    .map(|a| {
                        format!(
                            "{}={}",
                            rfc4514_attribute_name(&a.oid),
                            escape_dn_value(&a.value)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("+")
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// `NameAttribute.rfc4514_attribute_name` (`_NAMEOID_TO_NAME`).
fn rfc4514_attribute_name(id: &ObjectIdentifier) -> String {
    let dotted = id.to_string();
    let short = match dotted.as_str() {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return dotted,
    };
    short.to_string()
}

/// `_escape_dn_value(val)`.
fn escape_dn_value(val: &AttrValue) -> String {
    let s = match val {
        AttrValue::Bytes(b) if b.is_empty() => return String::new(),
        AttrValue::Bytes(b) => {
            return format!(
                "#{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            )
        }
        AttrValue::Str(s) => s,
    };
    if s.is_empty() {
        return String::new();
    }
    let mut v = String::new();
    for c in s.chars() {
        match c {
            '\\' => v.push_str("\\\\"),
            '"' => v.push_str("\\\""),
            '+' => v.push_str("\\+"),
            ',' => v.push_str("\\,"),
            ';' => v.push_str("\\;"),
            '<' => v.push_str("\\<"),
            '>' => v.push_str("\\>"),
            '\0' => v.push_str("\\00"),
            c => v.push(c),
        }
    }
    let first = v.chars().next();
    if first == Some('#') || (first == Some(' ') && v.chars().count() > 1) {
        v.insert(0, '\\');
    }
    if v.ends_with(' ') {
        v.pop();
        v.push_str("\\ ");
    }
    v
}

/// `_ASN1Type`'s values: the tags `ASN1_TYPE_TO_ENUM` knows.
const NAME_ATTRIBUTE_TAGS: [u8; 12] = [3, 4, 12, 18, 19, 20, 22, 23, 24, 26, 28, 30];
const BIT_STRING_TAG: u8 = 3;

fn decode_utf16_be(data: &[u8]) -> Result<String, PyExc> {
    let units: Vec<u16> = data
        .chunks(2)
        .map(|c| match c {
            [a, b] => Ok(u16::from_be_bytes([*a, *b])),
            _ => Err(()),
        })
        .collect::<Result<_, _>>()
        .map_err(|()| PyExc::value("'utf-16-be' codec can't decode the value"))?;
    String::from_utf16(&units).map_err(|_| PyExc::value("'utf-16-be' codec can't decode the value"))
}

fn decode_utf32_be(data: &[u8]) -> Result<String, PyExc> {
    data.chunks(4)
        .map(|c| match c {
            [a, b, x, y] => char::from_u32(u32::from_be_bytes([*a, *b, *x, *y])).ok_or(()),
            _ => Err(()),
        })
        .collect::<Result<String, ()>>()
        .map_err(|()| PyExc::value("'utf-32-be' codec can't decode the value"))
}

/// `parse_name_attribute` + `NameAttribute(oid, value, _type, _validate=False)`.
fn parse_name_attribute(atv: &AttributeTypeValue<'_>) -> Result<NameAttr, PyExc> {
    let tag = atv.value.tag();
    let tag_val = tag
        .as_u8()
        .ok_or_else(|| PyExc::value("Long-form tags are not supported in NameAttribute values"))?;
    if !NAME_ATTRIBUTE_TAGS.contains(&tag_val) {
        return Err(PyExc::parse(asn1::ParseError::new(
            asn1::ParseErrorKind::UnexpectedTag { actual: tag },
        )));
    }
    let value = match &atv.value {
        AttributeValue::AnyString(s) => {
            if s.tag() == asn1::BitString::TAG {
                AttrValue::Bytes(s.data().to_vec())
            } else {
                AttrValue::Str(
                    std::str::from_utf8(s.data())
                        .map_err(|_| {
                            PyExc::parse(asn1::ParseError::new(asn1::ParseErrorKind::InvalidValue))
                        })?
                        .to_string(),
                )
            }
        }
        AttributeValue::PrintableString(p) => AttrValue::Str(p.as_str().to_string()),
        AttributeValue::IA5String(s) => AttrValue::Str(s.as_str().to_string()),
        AttributeValue::NumericString(s) => AttrValue::Str(s.as_str().to_string()),
        AttributeValue::UniversalString(s) => {
            AttrValue::Str(decode_utf32_be(s.as_utf32_be_bytes())?)
        }
        AttributeValue::BmpString(s) => AttrValue::Str(decode_utf16_be(s.as_utf16_be_bytes())?),
    };
    // NameAttribute.__init__: a BitString value only for x500UniqueIdentifier.
    if tag_val == BIT_STRING_TAG && atv.type_id != oid::X500_UNIQUE_IDENTIFIER_OID {
        return Err(PyExc::type_error(
            "oid must be X500_UNIQUE_IDENTIFIER for BitString type.",
        ));
    }
    Ok(NameAttr {
        oid: atv.type_id.clone(),
        value,
    })
}

/// `parse_rdn` + `RelativeDistinguishedName(attributes)`.
fn parse_rdn(rdn: &asn1::SetOf<'_, AttributeTypeValue<'_>>) -> Result<Rdn, PyExc> {
    let mut attrs = Vec::new();
    for atv in rdn.clone() {
        attrs.push(parse_name_attribute(&atv)?);
    }
    if attrs.is_empty() {
        return Err(PyExc::value(
            "a relative distinguished name cannot be empty",
        ));
    }
    let set: HashSet<&NameAttr> = attrs.iter().collect();
    if set.len() != attrs.len() {
        return Err(PyExc::value("duplicate attributes are not allowed"));
    }
    Ok(Rdn(attrs))
}

/// `parse_name` + `Name(rdns)`.
pub fn parse_name(name: &NameReadable<'_>) -> Result<PyName, PyExc> {
    let mut rdns = Vec::new();
    for rdn in name.clone() {
        rdns.push(parse_rdn(&rdn)?);
    }
    Ok(PyName(rdns))
}

fn readable<'a, 'b>(name: &'b cryptography_x509::name::Name<'a>) -> Option<&'b NameReadable<'a>> {
    match name {
        common::Asn1ReadableOrWritable::Read(n) => Some(n),
        common::Asn1ReadableOrWritable::Write(_) => None,
    }
}

fn read_name(name: &cryptography_x509::name::Name<'_>) -> Result<PyName, PyExc> {
    match readable(name) {
        Some(n) => parse_name(n),
        None => Err(PyExc::value("unparsed name")),
    }
}

// ── Times ────────────────────────────────────────────────────────────

/// `datetime_to_py_utc(dt).timestamp()`; year 0 raises like `datetime`.
fn timestamp(dt: &asn1::DateTime) -> Result<f64, PyExc> {
    if dt.year() == 0 {
        return Err(PyExc::value("year 0 is out of range"));
    }
    let days = crate::pydatetime::days_from_epoch(
        i64::from(dt.year()),
        i64::from(dt.month()),
        i64::from(dt.day()),
    )
    .ok_or_else(|| PyExc::value("date out of range"))?;
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(dt.hour()).checked_mul(3600)?))
        .and_then(|d| d.checked_add(i64::from(dt.minute()).checked_mul(60)?))
        .and_then(|d| d.checked_add(i64::from(dt.second())))
        .ok_or_else(|| PyExc::value("date out of range"))?;
    // Every value here is below 2**53: exact.
    secs.to_f64()
        .ok_or_else(|| PyExc::value("date out of range"))
}

fn time_stamp(t: &Time) -> Result<f64, PyExc> {
    timestamp(t.as_datetime())
}

// ── Certificates ─────────────────────────────────────────────────────

/// A certificate `load_der_x509_certificate` returned: its DER and what
/// group-gate reads of it (each read's outcome, errors included, is
/// computed once: the DER never changes).
#[derive(Debug, Clone)]
pub struct Cert {
    der: Vec<u8>,
    serial: Serial,
    not_before: Result<f64, PyExc>,
    not_after: Result<f64, PyExc>,
    subject: Result<PyName, PyExc>,
}

impl Cert {
    /// `.serial_number` (the certificate's signed big-endian INTEGER).
    pub fn serial_number(&self) -> &Serial {
        &self.serial
    }

    /// `.not_valid_before_utc.timestamp()`.
    pub fn not_valid_before(&self) -> Result<f64, PyExc> {
        self.not_before.clone()
    }

    /// `.not_valid_after_utc.timestamp()`.
    pub fn not_valid_after(&self) -> Result<f64, PyExc> {
        self.not_after.clone()
    }

    /// `.subject`.
    pub fn subject(&self) -> Result<&PyName, PyExc> {
        self.subject.as_ref().map_err(Clone::clone)
    }

    fn parsed(&self) -> Option<Certificate<'_>> {
        asn1::parse_single::<Certificate<'_>>(&self.der).ok()
    }
}

/// `load_der_x509_certificate(data)`.
pub fn load_der_x509_certificate(data: &[u8]) -> Result<Cert, PyExc> {
    let cert = asn1::parse_single::<Certificate<'_>>(data).map_err(PyExc::parse)?;
    let version = cert.tbs_cert.version;
    if version != 0 && version != 2 {
        return Err(PyExc::new(
            "InvalidVersion",
            format!("{version} is not a valid X509 version"),
        ));
    }
    let serial = BigInt::from_signed_bytes_be(cert.tbs_cert.serial.as_bytes());
    let not_before = time_stamp(&cert.tbs_cert.validity.not_before);
    let not_after = time_stamp(&cert.tbs_cert.validity.not_after);
    let subject = read_name(&cert.tbs_cert.subject);
    Ok(Cert {
        der: data.to_vec(),
        serial,
        not_before,
        not_after,
        subject,
    })
}

/// `find_in_pem(data, filter)`: the first block the filter keeps.
fn find_in_pem(data: &[u8], keep: fn(&str) -> bool, no_match: &str) -> Result<pem::Pem, PyExc> {
    let all = pem::parse_many(data).map_err(pem_error)?;
    if all.is_empty() {
        return Err(pem_error(pem::PemError::MalformedFraming));
    }
    all.into_iter()
        .find(|p| keep(p.tag()))
        .ok_or_else(|| PyExc::value(no_match))
}

/// `load_pem_x509_certificate(data)`.
pub fn load_pem_x509_certificate(data: &[u8]) -> Result<Cert, PyExc> {
    let block = find_in_pem(
        data,
        |t| t == "CERTIFICATE" || t == "X509 CERTIFICATE",
        "Valid PEM but no BEGIN CERTIFICATE/END CERTIFICATE delimiters. Are you sure this is a certificate?",
    )?;
    load_der_x509_certificate(block.contents())
}

// ── Extensions (Certificate.extensions) ──────────────────────────────

/// A parsed GeneralName, as much as the constructors look at.
enum Gn {
    Network,
    Address,
    Dns(String),
    Other,
}

fn ip_network_prefix(mask: &[u8]) -> Result<u32, PyExc> {
    let invalid = || PyExc::value("Invalid netmask");
    match mask.len() {
        4 => {
            let num = u32::from_be_bytes(mask.try_into().map_err(|_| invalid())?);
            if num.leading_ones().checked_add(num.trailing_zeros()) != Some(32) {
                return Err(invalid());
            }
            Ok((!num).leading_zeros())
        }
        16 => {
            let num = u128::from_be_bytes(mask.try_into().map_err(|_| invalid())?);
            if num.leading_ones().checked_add(num.trailing_zeros()) != Some(128) {
                return Err(invalid());
            }
            Ok((!num).leading_zeros())
        }
        _ => Err(invalid()),
    }
}

/// `create_ip_network`: 8 or 32 bytes, a contiguous mask, no host bits
/// (`ipaddress.ip_network` strict).
fn check_ip_network(data: &[u8]) -> Result<(), PyExc> {
    let half = data.len().checked_div(2).unwrap_or_default();
    let (addr, mask) = data.split_at(half);
    if addr.len() != 4 && addr.len() != 16 {
        return Err(PyExc::value(
            "the address bytes do not appear to be an IPv4 or IPv6 address",
        ));
    }
    if data.len() != 8 && data.len() != 32 {
        return Err(PyExc::value(
            "Invalid IPNetwork, must be 8 bytes for IPv4 and 32 bytes for IPv6",
        ));
    }
    ip_network_prefix(mask)?;
    if addr.iter().zip(mask.iter()).any(|(a, m)| a & !m != 0) {
        return Err(PyExc::value("the network has host bits set"));
    }
    Ok(())
}

/// `parse_general_name`.
fn check_general_name(gn: GeneralName<'_>) -> Result<Gn, PyExc> {
    Ok(match gn {
        GeneralName::OtherName(_) | GeneralName::RegisteredID(_) => Gn::Other,
        GeneralName::RFC822Name(_) | GeneralName::UniformResourceIdentifier(_) => Gn::Other,
        GeneralName::DNSName(d) => Gn::Dns(d.0.to_string()),
        GeneralName::DirectoryName(n) => {
            read_name(&n)?;
            Gn::Other
        }
        GeneralName::X400Address(_) | GeneralName::EDIPartyName(_) => {
            return Err(PyExc::new(
                "UnsupportedGeneralNameType",
                "x400Address/EDIPartyName are not supported types",
            ))
        }
        GeneralName::IPAddress(data) => {
            if data.len() == 4 || data.len() == 16 {
                Gn::Address
            } else {
                check_ip_network(data)?;
                Gn::Network
            }
        }
    })
}

fn check_general_names<'a, const MIN: usize>(
    seq: &asn1::SequenceOf<'a, GeneralName<'a>, MIN>,
) -> Result<Vec<Gn>, PyExc> {
    seq.clone().map(check_general_name).collect()
}

fn ext_value<'a, T: asn1::Asn1Readable<'a>>(ext: &Extension<'a>) -> Result<T, PyExc> {
    ext.value::<T>().map_err(PyExc::parse)
}

/// `parse_display_text`.
fn check_display_text(t: DisplayText<'_>) -> Result<(), PyExc> {
    if let DisplayText::BmpString(s) = t {
        decode_utf16_be(s.as_utf16_be_bytes())?;
    }
    Ok(())
}

/// `parse_user_notice`.
fn check_user_notice(un: UserNotice<'_, Asn1Read>) -> Result<(), PyExc> {
    if let Some(t) = un.explicit_text {
        check_display_text(t)?;
    }
    if let Some(nr) = un.notice_ref {
        check_display_text(nr.organization)?;
    }
    Ok(())
}

/// `parse_cp` + `CertificatePolicies(...)`.
fn check_certificate_policies(ext: &Extension<'_>) -> Result<(), PyExc> {
    let cp = ext_value::<asn1::SequenceOf<'_, PolicyInformation<'_, Asn1Read>>>(ext)?;
    let mut count: usize = 0;
    for pi in cp {
        count = count.saturating_add(1);
        if let Some(pqs) = pi.policy_qualifiers {
            for pqi in pqs {
                match pqi.qualifier {
                    Qualifier::CpsUri(_) => {
                        if pqi.policy_qualifier_id != oid::CP_CPS_URI_OID {
                            return Err(PyExc::value(
                                "CpsUri ASN.1 structure found but OID did not match",
                            ));
                        }
                    }
                    Qualifier::UserNotice(un) => {
                        if pqi.policy_qualifier_id != oid::CP_USER_NOTICE_OID {
                            return Err(PyExc::value(
                                "UserNotice ASN.1 structure found but OID did not match",
                            ));
                        }
                        check_user_notice(un)?;
                    }
                }
            }
        }
    }
    if count == 0 {
        return Err(PyExc::value("policies must be a non-empty list"));
    }
    Ok(())
}

/// `parse_distribution_points` + `DistributionPoint(...)`.
fn check_distribution_points(ext: &Extension<'_>) -> Result<(), PyExc> {
    let dps = ext_value::<asn1::SequenceOf<'_, DistributionPoint<'_, Asn1Read>>>(ext)?;
    for dp in dps {
        let (full, relative) = match dp.distribution_point {
            Some(DistributionPointName::FullName(names)) => {
                (Some(check_general_names(&names)?), None)
            }
            Some(DistributionPointName::NameRelativeToCRLIssuer(rdn)) => {
                (None, Some(parse_rdn(&rdn)?))
            }
            None => (None, None),
        };
        let crl_issuer = match dp.crl_issuer {
            Some(names) => Some(check_general_names(&names)?),
            None => None,
        };
        let full_truthy = full.as_ref().is_some_and(|f| !f.is_empty());
        let relative_truthy = relative.is_some();
        let issuer_truthy = crl_issuer.as_ref().is_some_and(|c| !c.is_empty());
        if full_truthy && relative_truthy {
            return Err(PyExc::value(
                "You cannot provide both full_name and relative_name, at least one must be None.",
            ));
        }
        if !full_truthy && !relative_truthy && !issuer_truthy {
            return Err(PyExc::value(
                "Either full_name, relative_name or crl_issuer must be provided.",
            ));
        }
    }
    Ok(())
}

/// `NameConstraints._validate_tree` and the non-empty check.
fn check_subtrees(trees: &[Gn], which: &str) -> Result<(), PyExc> {
    if trees.is_empty() {
        return Err(PyExc::value(format!(
            "{which} must be a non-empty list or None"
        )));
    }
    if trees.iter().any(|g| matches!(g, Gn::Address)) {
        return Err(PyExc::type_error(
            "IPAddress name constraints must be an IPv4Network or IPv6Network object",
        ));
    }
    if trees
        .iter()
        .any(|g| matches!(g, Gn::Dns(d) if d.contains('*')))
    {
        return Err(PyExc::value(
            "DNSName name constraints must not contain the '*' wildcard character",
        ));
    }
    Ok(())
}

fn check_name_constraints(ext: &Extension<'_>) -> Result<(), PyExc> {
    let nc = ext_value::<NameConstraints<'_, Asn1Read>>(ext)?;
    let collect = |subtrees: Option<asn1::SequenceOf<'_, _>>| -> Result<Option<Vec<Gn>>, PyExc> {
        match subtrees {
            Some(s) => {
                let mut out = Vec::new();
                for gs in s {
                    let gs: cryptography_x509::extensions::GeneralSubtree<'_> = gs;
                    out.push(check_general_name(gs.base)?);
                }
                Ok(Some(out))
            }
            None => Ok(None),
        }
    };
    let permitted = collect(nc.permitted_subtrees)?;
    let excluded = collect(nc.excluded_subtrees)?;
    if let Some(p) = &permitted {
        check_subtrees(p, "permitted_subtrees")?;
    }
    if let Some(e) = &excluded {
        check_subtrees(e, "excluded_subtrees")?;
    }
    if permitted.is_none() && excluded.is_none() {
        return Err(PyExc::value(
            "At least one of permitted_subtrees and excluded_subtrees must not be None",
        ));
    }
    Ok(())
}

/// The TLS feature types `TLS_FEATURE_TYPE_TO_ENUM` knows.
const TLS_FEATURES: [u64; 2] = [5, 17];

/// One extension as `Certificate.extensions` builds it (`parse_cert_ext`
/// and the precertificate cases), with its Python constructor's checks.
fn check_cert_ext(ext: &Extension<'_>) -> Result<(), PyExc> {
    let id = &ext.extn_id;
    if *id == oid::PRECERT_POISON_OID {
        ext_value::<()>(ext)?;
    } else if *id == oid::PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS_OID {
        return Err(PyExc::unported("a precertificate SCT list"));
    } else if *id == oid::SUBJECT_ALTERNATIVE_NAME_OID {
        check_general_names(&ext_value::<SubjectAlternativeName<'_>>(ext)?)?;
    } else if *id == oid::ISSUER_ALTERNATIVE_NAME_OID {
        check_general_names(&ext_value::<IssuerAlternativeName<'_>>(ext)?)?;
    } else if *id == oid::TLS_FEATURE_OID {
        for feature in ext_value::<asn1::SequenceOf<'_, u64>>(ext)? {
            if !TLS_FEATURES.contains(&feature) {
                return Err(PyExc::parse(asn1::ParseError::new(
                    asn1::ParseErrorKind::InvalidValue,
                )));
            }
        }
    } else if *id == oid::SUBJECT_KEY_IDENTIFIER_OID {
        ext_value::<&[u8]>(ext)?;
    } else if *id == oid::EXTENDED_KEY_USAGE_OID {
        ext_value::<ExtendedKeyUsage<'_>>(ext)?;
    } else if *id == oid::KEY_USAGE_OID {
        let ku = ext_value::<KeyUsage<'_>>(ext)?;
        if !ku.key_agreement() && (ku.encipher_only() || ku.decipher_only()) {
            return Err(PyExc::value(
                "encipher_only and decipher_only can only be true when key_agreement is true",
            ));
        }
    } else if *id == oid::AUTHORITY_INFORMATION_ACCESS_OID
        || *id == oid::SUBJECT_INFORMATION_ACCESS_OID
    {
        for ad in ext_value::<SequenceOfAccessDescriptions<'_, Asn1Read>>(ext)? {
            check_general_name(ad.access_location)?;
        }
    } else if *id == oid::CERTIFICATE_POLICIES_OID {
        check_certificate_policies(ext)?;
    } else if *id == oid::POLICY_CONSTRAINTS_OID {
        let pc = ext_value::<PolicyConstraints>(ext)?;
        if pc.require_explicit_policy.is_none() && pc.inhibit_policy_mapping.is_none() {
            return Err(PyExc::value(
                "At least one of require_explicit_policy and inhibit_policy_mapping must not be None",
            ));
        }
    } else if *id == oid::OCSP_NO_CHECK_OID {
        ext_value::<()>(ext)?;
    } else if *id == oid::INHIBIT_ANY_POLICY_OID {
        ext_value::<asn1::BigUint<'_>>(ext)?;
    } else if *id == oid::BASIC_CONSTRAINTS_OID {
        let bc = ext_value::<BasicConstraints>(ext)?;
        if bc.path_length.is_some() && !bc.ca {
            return Err(PyExc::value("path_length must be None when ca is False"));
        }
    } else if *id == oid::AUTHORITY_KEY_IDENTIFIER_OID {
        check_authority_key_identifier(ext)?;
    } else if *id == oid::CRL_DISTRIBUTION_POINTS_OID || *id == oid::FRESHEST_CRL_OID {
        check_distribution_points(ext)?;
    } else if *id == oid::NAME_CONSTRAINTS_OID {
        check_name_constraints(ext)?;
    } else if *id == oid::MS_CERTIFICATE_TEMPLATE {
        return Err(PyExc::unported("an MS certificate template extension"));
    } else if *id == oid::ADMISSIONS_OID {
        return Err(PyExc::unported("an Admissions extension"));
    } else if *id == oid::PRIVATE_KEY_USAGE_PERIOD_OID {
        return Err(PyExc::unported("a private key usage period extension"));
    }
    Ok(())
}

/// `ca_certificate`'s checks after the load: `cert.extensions` (every
/// extension), `get_extension_for_class(BasicConstraints).value.ca`, and
/// exactly one non-empty `str` subject CN.
pub fn check_ca(cert: &Cert) -> Result<(), PyExc> {
    let parsed = cert
        .parsed()
        .ok_or_else(|| PyExc::value("the certificate no longer parses"))?;
    let exts =
        Extensions::from_raw_extensions(parsed.tbs_cert.raw_extensions.as_ref()).map_err(|e| {
            PyExc::new(
                "DuplicateExtension",
                format!("Duplicate {} extension found", e.0),
            )
        })?;
    for ext in exts.iter() {
        check_cert_ext(&ext)?;
    }
    let bc = exts
        .get_extension(&oid::BASIC_CONSTRAINTS_OID)
        .ok_or_else(|| {
            PyExc::new(
                "ExtensionNotFound",
                "No <class 'cryptography.x509.extensions.BasicConstraints'> extension was found",
            )
        })?;
    if !ext_value::<BasicConstraints>(&bc)?.ca {
        return Err(PyExc::value("not a CA certificate"));
    }
    let subject = cert.subject()?;
    match subject.common_names().as_slice() {
        [AttrValue::Str(cn)] if !cn.is_empty() => Ok(()),
        _ => Err(PyExc::value("no single subject CN")),
    }
}

/// The CA certificate's subject CN (`ca_subject_cn`): `check_ca` passed.
pub fn ca_common_name(cert: &Cert) -> Option<String> {
    let subject = cert.subject().ok()?;
    match subject.common_names().first() {
        Some(AttrValue::Str(cn)) => Some(cn.clone()),
        _ => None,
    }
}

// ── Signatures (verify_directly_issued_by) ───────────────────────────

enum Curve {
    P256,
    P384,
}

enum CaKey<'a> {
    Ec(Curve, &'a [u8]),
    Rsa(&'a [u8], &'a [u8]),
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b.get(start..).unwrap_or_default()
}

/// The CA key, when it is one this port verifies with (`parse_public_key`).
fn ca_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Option<CaKey<'a>> {
    if spki.subject_public_key.padding_bits() != 0 {
        return None;
    }
    let bits = spki.subject_public_key.as_bytes();
    match &spki.algorithm.params {
        AlgorithmParameters::Ec(EcParameters::NamedCurve(curve)) => {
            let curve = if *curve == oid::EC_SECP256R1 {
                Curve::P256
            } else if *curve == oid::EC_SECP384R1 {
                Curve::P384
            } else {
                return None;
            };
            Some(CaKey::Ec(curve, bits))
        }
        AlgorithmParameters::Rsa(_) | AlgorithmParameters::RsaPss(_) => {
            let k = asn1::parse_single::<Pkcs1RsaPublicKey<'_>>(bits).ok()?;
            Some(CaKey::Rsa(
                strip_zeros(k.n.as_bytes()),
                strip_zeros(k.e.as_bytes()),
            ))
        }
        _ => None,
    }
}

/// `verify_signature_with_signature_algorithm` for the algorithms ring has.
fn verify_signature(
    key: &CaKey<'_>,
    alg: &AlgorithmParameters<'_>,
    sig: &[u8],
    data: &[u8],
) -> bool {
    use ring::signature as s;
    match key {
        CaKey::Ec(curve, point) => {
            let algorithm: &'static s::EcdsaVerificationAlgorithm = match (curve, alg) {
                (Curve::P256, AlgorithmParameters::EcDsaWithSha256) => &s::ECDSA_P256_SHA256_ASN1,
                (Curve::P256, AlgorithmParameters::EcDsaWithSha384) => &s::ECDSA_P256_SHA384_ASN1,
                (Curve::P384, AlgorithmParameters::EcDsaWithSha256) => &s::ECDSA_P384_SHA256_ASN1,
                (Curve::P384, AlgorithmParameters::EcDsaWithSha384) => &s::ECDSA_P384_SHA384_ASN1,
                _ => return false,
            };
            s::UnparsedPublicKey::new(algorithm, point)
                .verify(data, sig)
                .is_ok()
        }
        CaKey::Rsa(n, e) => {
            let params: &'static s::RsaParameters = match alg {
                AlgorithmParameters::RsaWithSha256(_) => &s::RSA_PKCS1_2048_8192_SHA256,
                AlgorithmParameters::RsaWithSha384(_) => &s::RSA_PKCS1_2048_8192_SHA384,
                AlgorithmParameters::RsaWithSha512(_) => &s::RSA_PKCS1_2048_8192_SHA512,
                AlgorithmParameters::RsaPss(Some(pss)) => {
                    if pss.mask_gen_algorithm.oid != oid::MGF1_OID {
                        return false;
                    }
                    let hash = pss.hash_algorithm.oid();
                    if pss.mask_gen_algorithm.params.oid() != hash {
                        return false;
                    }
                    if *hash == oid::SHA256_OID && pss.salt_length == 32 {
                        &s::RSA_PSS_2048_8192_SHA256
                    } else if *hash == oid::SHA384_OID && pss.salt_length == 48 {
                        &s::RSA_PSS_2048_8192_SHA384
                    } else if *hash == oid::SHA512_OID && pss.salt_length == 64 {
                        &s::RSA_PSS_2048_8192_SHA512
                    } else {
                        return false;
                    }
                }
                _ => return false,
            };
            s::RsaPublicKeyComponents { n, e }
                .verify(params, data, sig)
                .is_ok()
        }
    }
}

/// `leaf.verify_directly_issued_by(ca)` succeeded: the inner and outer
/// signature algorithms equal, the leaf's issuer is the CA's subject (the
/// encodings), and the CA's key verifies the signature over the TBS
/// (re-encoded, as cryptography does).
pub fn verify_directly_issued_by(leaf: &Cert, ca: &Cert) -> bool {
    let (Some(l), Some(c)) = (leaf.parsed(), ca.parsed()) else {
        return false;
    };
    if l.tbs_cert.signature_alg != l.signature_alg {
        return false;
    }
    if l.tbs_cert.issuer != c.tbs_cert.subject {
        return false;
    }
    let Some(key) = ca_key(&c.tbs_cert.spki) else {
        return false;
    };
    let Ok(tbs) = asn1::write_single(&l.tbs_cert) else {
        return false;
    };
    verify_signature(&key, &l.signature_alg.params, l.signature.as_bytes(), &tbs)
}

// ── CRLs ─────────────────────────────────────────────────────────────

/// What `parse_crl` and `load_crl(data).issuer` give.
#[derive(Debug, Clone)]
pub struct CrlInfo {
    /// The revoked serial numbers.
    pub serials: HashSet<Serial>,
    /// `next_update_utc.timestamp()`, None without nextUpdate.
    pub next_update: Option<f64>,
    /// `.issuer` (raises separately: CrlSource.refresh reads it after the parse).
    pub issuer: Result<PyName, PyExc>,
    /// `last_update_utc.timestamp()` (thisUpdate; read after `verify_crl`).
    pub this_update: Result<f64, PyExc>,
    /// The CRL's DER (the PEM block's contents for a PEM CRL).
    der: Vec<u8>,
}

/// The two extensions `CrlSource` reads from `crl.extensions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlExts {
    /// `CRLNumber.crl_number`.
    pub number: Option<num_bigint::BigUint>,
    /// `DeltaCRLIndicator.crl_number` (the base CRL's number).
    pub delta_base: Option<num_bigint::BigUint>,
}

/// What `crl.is_signature_valid(ca.public_key())` answers, as far as this
/// port can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlSignature {
    /// ring verified it with the CA's key (OpenSSL verifies it too).
    Valid,
    /// Python answers False: the algorithm doesn't fit the key's type, or
    /// ring verified an algorithm it has and the signature doesn't hold.
    Invalid,
    /// The key or algorithm isn't one ring has (P-521, Ed25519, SHA-224,
    /// RSA < 2048 bits, other PSS parameters, …), or `ca.public_key()`
    /// may raise: Python's answer is unknown here (deny side).
    Unsupported,
}

impl CrlInfo {
    /// `crl.extensions` (every extension built, as cryptography does: a
    /// duplicate, a malformed value or a constructor's refusal raises),
    /// then its CRL Number and Delta CRL Indicator. An Issuing
    /// Distribution Point is `Unsupported` (its Python object isn't
    /// ported; Vault doesn't write one).
    pub fn extensions(&self) -> Result<CrlExts, PyExc> {
        let crl =
            asn1::parse_single::<CertificateRevocationList<'_>>(&self.der).map_err(PyExc::parse)?;
        let exts = Extensions::from_raw_extensions(crl.tbs_cert_list.raw_crl_extensions.as_ref())
            .map_err(|e| {
            PyExc::new(
                "DuplicateExtension",
                format!("Duplicate {} extension found", e.0),
            )
        })?;
        let mut out = CrlExts {
            number: None,
            delta_base: None,
        };
        let big = |ext: &Extension<'_>| -> Result<num_bigint::BigUint, PyExc> {
            Ok(num_bigint::BigUint::from_bytes_be(
                ext_value::<asn1::BigUint<'_>>(ext)?.as_bytes(),
            ))
        };
        for ext in exts.iter() {
            let id = &ext.extn_id;
            if *id == oid::CRL_NUMBER_OID {
                out.number = Some(big(&ext)?);
            } else if *id == oid::DELTA_CRL_INDICATOR_OID {
                out.delta_base = Some(big(&ext)?);
            } else if *id == oid::ISSUER_ALTERNATIVE_NAME_OID {
                check_general_names(&ext_value::<IssuerAlternativeName<'_>>(&ext)?)?;
            } else if *id == oid::AUTHORITY_INFORMATION_ACCESS_OID {
                for ad in ext_value::<SequenceOfAccessDescriptions<'_, Asn1Read>>(&ext)? {
                    check_general_name(ad.access_location)?;
                }
            } else if *id == oid::AUTHORITY_KEY_IDENTIFIER_OID {
                check_authority_key_identifier(&ext)?;
            } else if *id == oid::ISSUING_DISTRIBUTION_POINT_OID {
                return Err(PyExc::unported("an Issuing Distribution Point extension"));
            } else if *id == oid::FRESHEST_CRL_OID {
                check_distribution_points(&ext)?;
            }
        }
        Ok(out)
    }

    /// `crl.is_signature_valid(ca.public_key())`, classified.
    pub fn signature_by(&self, ca: &Cert) -> CrlSignature {
        let (Ok(crl), Some(c)) = (
            asn1::parse_single::<CertificateRevocationList<'_>>(&self.der),
            ca.parsed(),
        ) else {
            return CrlSignature::Unsupported;
        };
        let Some(key) = crl_ca_key(&c.tbs_cert.spki) else {
            return CrlSignature::Unsupported;
        };
        let Some(ring_ok) = ring_has(&key, &crl.signature_algorithm.params) else {
            return CrlSignature::Unsupported;
        };
        if !ring_ok {
            return CrlSignature::Invalid;
        }
        let Ok(tbs) = asn1::write_single(&crl.tbs_cert_list) else {
            return CrlSignature::Unsupported;
        };
        if verify_signature(
            &key,
            &crl.signature_algorithm.params,
            crl.signature_value.as_bytes(),
            &tbs,
        ) {
            CrlSignature::Valid
        } else {
            CrlSignature::Invalid
        }
    }
}

/// `parse_authority_key_identifier` + `AuthorityKeyIdentifier(...)`.
fn check_authority_key_identifier(ext: &Extension<'_>) -> Result<(), PyExc> {
    let aki = ext_value::<AuthorityKeyIdentifier<'_, Asn1Read>>(ext)?;
    if let Some(issuer) = &aki.authority_cert_issuer {
        check_general_names(issuer)?;
    }
    if aki.authority_cert_issuer.is_none() != aki.authority_cert_serial_number.is_none() {
        return Err(PyExc::value(
            "authority_cert_issuer and authority_cert_serial_number must both be present or both None",
        ));
    }
    Ok(())
}

/// Whether ring has `alg` for `key`: Some(true) = it verifies here,
/// Some(false) = Python's answer is False (the algorithm is another key
/// type's, or PSS parameters cryptography raises on), None = Python may
/// verify it and ring can't.
fn ring_has(key: &CaKey<'_>, alg: &AlgorithmParameters<'_>) -> Option<bool> {
    use AlgorithmParameters as A;
    match key {
        CaKey::Ec(curve, _) => match (curve, alg) {
            (Curve::P256 | Curve::P384, A::EcDsaWithSha256 | A::EcDsaWithSha384) => Some(true),
            (
                _,
                A::EcDsaWithSha224
                | A::EcDsaWithSha512
                | A::EcDsaWithSha3_224
                | A::EcDsaWithSha3_256
                | A::EcDsaWithSha3_384
                | A::EcDsaWithSha3_512,
            ) => None,
            _ => Some(false),
        },
        CaKey::Rsa(..) => match alg {
            A::RsaWithSha256(_) | A::RsaWithSha384(_) | A::RsaWithSha512(_) => Some(true),
            A::RsaPss(None) => Some(false),
            A::RsaPss(Some(pss)) => {
                if pss.mask_gen_algorithm.oid != oid::MGF1_OID {
                    return Some(false);
                }
                let hash = pss.hash_algorithm.oid();
                let same = pss.mask_gen_algorithm.params.oid() == hash;
                let ring = same
                    && ((*hash == oid::SHA256_OID && pss.salt_length == 32)
                        || (*hash == oid::SHA384_OID && pss.salt_length == 48)
                        || (*hash == oid::SHA512_OID && pss.salt_length == 64));
                if ring {
                    Some(true)
                } else {
                    None
                }
            }
            // cryptography (the pinned 4x) has no SHA-1 signatures at all:
            // `is_signature_valid` is False (oracle `rsa_sha1_signature`).
            A::RsaWithSha1(_) | A::RsaWithSha1Alt(_) => Some(false),
            A::RsaWithSha224(_)
            | A::RsaWithSha3_224(_)
            | A::RsaWithSha3_256(_)
            | A::RsaWithSha3_384(_)
            | A::RsaWithSha3_512(_) => None,
            _ => Some(false),
        },
    }
}

/// The CA key for CRL checks: only keys ring verifies with AND whose
/// `public_key().public_bytes(DER, SubjectPublicKeyInfo)` this port
/// reproduces — EC P-256 / P-384 (named curve, uncompressed point on the
/// curve) and rsaEncryption RSA of 2048–8192 bits with an odd exponent
/// 3 ≤ e < 2^33. Anything else: None (Python's key id and answer unknown).
fn crl_ca_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Option<CaKey<'a>> {
    let key = ca_key(spki)?;
    match (&key, &spki.algorithm.params) {
        (CaKey::Ec(curve, point), AlgorithmParameters::Ec(_)) => {
            let (len, alg) = match curve {
                Curve::P256 => (65, &ring::agreement::ECDH_P256),
                Curve::P384 => (97, &ring::agreement::ECDH_P384),
            };
            if point.len() != len || point.first() != Some(&4) {
                return None;
            }
            // ring checks the point is on the curve when it agrees on a key.
            let rng = ring::rand::SystemRandom::new();
            let mine = ring::agreement::EphemeralPrivateKey::generate(alg, &rng).ok()?;
            let peer = ring::agreement::UnparsedPublicKey::new(alg, *point);
            ring::agreement::agree_ephemeral(mine, &peer, |_| ()).ok()?;
            Some(key)
        }
        (CaKey::Rsa(n, e), AlgorithmParameters::Rsa(_)) => {
            let n_bits = n
                .len()
                .checked_mul(8)?
                .checked_sub(usize::try_from(n.first()?.leading_zeros()).ok()?)?;
            let e_odd = e.last().is_some_and(|b| b & 1 == 1);
            let e_bits = e
                .len()
                .checked_mul(8)?
                .checked_sub(usize::try_from(e.first()?.leading_zeros()).ok()?)?;
            let e_small = (2..=33).contains(&e_bits);
            if (2048..=8192).contains(&n_bits) && e_odd && e_small {
                Some(key)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `_key_id(ca)`: sha256 of `ca.public_key().public_bytes(DER,
/// SubjectPublicKeyInfo)`, for the keys `crl_ca_key` takes (the EC SPKI as
/// it is in the certificate — DER, so OpenSSL writes the same bytes —, the
/// RSA one with rsaEncryption's NULL parameters, as OpenSSL writes it).
/// None: a key this port doesn't read for CRLs.
pub fn crl_key_id(ca: &Cert) -> Option<[u8; 32]> {
    let c = ca.parsed()?;
    let spki = &c.tbs_cert.spki;
    crl_ca_key(spki)?;
    let der = match &spki.algorithm.params {
        AlgorithmParameters::Rsa(None) => asn1::write_single(&SubjectPublicKeyInfo {
            algorithm: common::AlgorithmIdentifier {
                oid: asn1::DefinedByMarker::marker(),
                params: AlgorithmParameters::Rsa(Some(())),
            },
            subject_public_key: spki.subject_public_key.clone(),
        })
        .ok()?,
        _ => asn1::write_single(spki).ok()?,
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, &der);
    digest.as_ref().try_into().ok()
}

/// `load_der_x509_crl(data)` + what `parse_crl` reads.
fn load_der_crl(data: &[u8]) -> Result<CrlInfo, PyExc> {
    let crl = asn1::parse_single::<CertificateRevocationList<'_>>(data).map_err(PyExc::parse)?;
    let version = crl.tbs_cert_list.version.unwrap_or(1);
    if version != 1 {
        return Err(PyExc::new(
            "InvalidVersion",
            format!("{version} is not a valid CRL version"),
        ));
    }
    if crl.tbs_cert_list.signature != crl.signature_algorithm {
        return Err(PyExc::value(
            "Inner and outer signature algorithms do not match. This is an invalid CRL.",
        ));
    }
    let next_update = match &crl.tbs_cert_list.next_update {
        Some(t) => Some(time_stamp(t)?),
        None => None,
    };
    let mut serials = HashSet::new();
    if let Some(revoked) = &crl.tbs_cert_list.revoked_certificates {
        let entries = match revoked {
            common::Asn1ReadableOrWritable::Read(r) => r.clone(),
            common::Asn1ReadableOrWritable::Write(_) => {
                return Err(PyExc::value("unparsed CRL"));
            }
        };
        for entry in entries {
            serials.insert(BigInt::from_signed_bytes_be(
                entry.user_certificate.as_bytes(),
            ));
        }
    }
    let issuer = read_name(&crl.tbs_cert_list.issuer);
    let this_update = time_stamp(&crl.tbs_cert_list.this_update);
    Ok(CrlInfo {
        serials,
        next_update,
        issuer,
        this_update,
        der: data.to_vec(),
    })
}

/// `bytes.lstrip()`: ASCII whitespace.
pub fn bytes_lstrip(data: &[u8]) -> &[u8] {
    let start = data
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'))
        .unwrap_or(data.len());
    data.get(start..).unwrap_or_default()
}

/// `parse_crl(data)` with `load_crl(data).issuer`: DER, or PEM when the
/// data starts (after whitespace) with `-----BEGIN`. Parsing only: a
/// fetched CRL counts after `CrlCache`'s checks (signature, kind, order).
pub fn parse_crl(data: &[u8]) -> Result<CrlInfo, PyExc> {
    let stripped = bytes_lstrip(data);
    if stripped.starts_with(b"-----BEGIN") {
        let block = find_in_pem(
            stripped,
            |t| t == "X509 CRL",
            "Valid PEM but no BEGIN X509 CRL/END X509 delimiters. Are you sure this is a CRL?",
        )?;
        load_der_crl(block.contents())
    } else {
        load_der_crl(data)
    }
}
