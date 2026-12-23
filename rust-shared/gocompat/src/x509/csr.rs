//! `x509.ParseCertificateRequest` (x509.go:2349) and
//! `CertificateRequest.CheckSignature` (x509.go:2414).

use super::asn1::{self, Asn1Error, Got, Params};
use super::ext::parse_san;
use super::key::{parse_public_key, PublicKey};
use super::name::{parse_name, Name};
use super::sig::{check_signature, signature_algorithm_from_ai, SignatureAlgorithm};
use super::{
    public_key_algorithm_from_oid, Extension, Oid, PublicKeyAlgorithm,
    OID_EXTENSION_SUBJECT_ALT_NAME,
};

/// The fields of `x509.CertificateRequest` enroll uses.
#[derive(Clone, Debug)]
pub struct Csr {
    pub raw: Vec<u8>,
    pub raw_tbs: Vec<u8>,
    pub raw_spki: Vec<u8>,
    pub raw_subject: Vec<u8>,
    pub version: i64,
    pub signature: Vec<u8>,
    pub signature_algorithm: SignatureAlgorithm,
    pub public_key_algorithm: PublicKeyAlgorithm,
    /// `None` = Go's nil (an unknown key algorithm).
    pub public_key: Option<PublicKey>,
    pub subject: Name,
    pub extensions: Vec<Extension>,
    pub dns_names: Vec<String>,
    pub email_addresses: Vec<String>,
    pub ip_addresses: Vec<Vec<u8>>,
    pub uris: Vec<String>,
}

/// encoding/asn1's errors print field-parameter pointers, so no caller can
/// depend on their text; this stands for all of them.
const ASN1_ERROR: &str = "asn1: structure error";

impl From<Asn1Error> for String {
    fn from(_: Asn1Error) -> String {
        ASN1_ERROR.to_owned()
    }
}

/// `parseCSRExtensions` (x509.go:2145).
fn parse_csr_extensions(raw_attributes: &[(&[u8], &[u8])]) -> Result<Vec<Extension>, String> {
    let mut out: Vec<Extension> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (_, full) in raw_attributes {
        // pkcs10Attribute { Id OID, Values []RawValue `set` }; attributes
        // that don't parse, leave a rest or have no values are skipped.
        let Ok((rest_at, inner, _)) = asn1::required(full, 0, asn1::SEQ, Params::default()) else {
            continue;
        };
        if rest_at != full.len() {
            continue;
        }
        let Ok((o, id, _)) = asn1::required(inner, 0, asn1::OID, Params::default()) else {
            continue;
        };
        let Ok(id) = asn1::oid(id) else {
            continue;
        };
        let set = Params {
            set: true,
            ..Params::default()
        };
        let Ok((_, values, _)) = asn1::required(inner, o, asn1::SEQ, set) else {
            continue;
        };
        let Ok(values) = asn1::sequence_of(values, asn1::RAW) else {
            continue;
        };
        let Some((_, first)) = values.first() else {
            continue;
        };
        if !id.is(&[1, 2, 840, 113549, 1, 9, 14]) {
            continue;
        }
        // []pkix.Extension from Values[0].FullBytes (rest ignored).
        let (_, exts, _) = asn1::required(first, 0, asn1::SEQ, Params::default())?;
        let mut parsed = Vec::new();
        for (e, _) in asn1::sequence_of(exts, asn1::SEQ)? {
            let (o, id, _) = asn1::required(e, 0, asn1::OID, Params::default())?;
            let id = asn1::oid(id)?;
            let (o, critical) = match asn1::field(
                e,
                o,
                asn1::BOOL,
                Params {
                    optional: true,
                    ..Params::default()
                },
            )? {
                (o, Got::Default) => (o, false),
                (o, Got::Val { inner, .. }) => (o, asn1::boolean(inner)?),
            };
            let (_, value, _) = asn1::required(e, o, asn1::OCTETS, Params::default())?;
            parsed.push(Extension {
                id,
                critical,
                value: value.to_vec(),
            });
        }
        for e in &parsed {
            let s = e.id.to_string();
            if !seen.insert(s) {
                return Err(
                    "x509: certificate request contains duplicate requested extensions".into(),
                );
            }
        }
        out.extend(parsed);
    }
    Ok(out)
}

/// `x509.ParseCertificateRequest`.
pub fn parse_csr(der: &[u8]) -> Result<Csr, String> {
    // certificateRequest { Raw, TBSCSR, SignatureAlgorithm, SignatureValue }
    let (rest_at, outer, raw) = asn1::required(der, 0, asn1::SEQ, Params::default())?;
    if rest_at != der.len() {
        return Err("asn1: syntax error: trailing data".into());
    }
    // tbsCertificateRequest { Raw, Version int, Subject RawValue,
    // PublicKey publicKeyInfo, RawAttributes []RawValue `tag:0` }
    let (o, tbs, raw_tbs) = asn1::required(outer, 0, asn1::SEQ, Params::default())?;
    let (t, version, _) = asn1::required(tbs, 0, asn1::INT, Params::default())?;
    let version = asn1::int64(version)?;
    let (t, _, raw_subject) = asn1::required(tbs, t, asn1::RAW, Params::default())?;
    let (t, spki, raw_spki) = asn1::required(tbs, t, asn1::SEQ, Params::default())?;
    let (s, pk_ai, _) = asn1::required(spki, 0, asn1::SEQ, Params::default())?;
    let (pk_oid, pk_params) = asn1::algorithm_identifier(pk_ai)?;
    let (_, pk_bits, _) = asn1::required(spki, s, asn1::BITS, Params::default())?;
    let pk_bits = asn1::bit_string(pk_bits)?;
    let attrs = Params {
        tag: Some(0),
        ..Params::default()
    };
    let (_, raw_attrs, _) = asn1::required(tbs, t, asn1::SEQ, attrs)?;
    let raw_attributes = asn1::sequence_of(raw_attrs, asn1::RAW)?;
    // SignatureAlgorithm { Raw, Algorithm OID, Parameters RawValue optional }
    let (o, sig_ai, _) = asn1::required(outer, o, asn1::SEQ, Params::default())?;
    let (sig_oid, sig_params): (Oid, &[u8]) = asn1::algorithm_identifier(sig_ai)?;
    let (_, sig_bits, _) = asn1::required(outer, o, asn1::BITS, Params::default())?;
    let sig_bits = asn1::bit_string(sig_bits)?;

    let public_key_algorithm = public_key_algorithm_from_oid(&pk_oid);
    let public_key = if public_key_algorithm == PublicKeyAlgorithm::Unknown {
        None
    } else {
        Some(parse_public_key(
            &pk_oid,
            pk_params,
            &pk_bits.right_align(),
        )?)
    };
    let subject = parse_name(raw_subject)?;
    let extensions = parse_csr_extensions(&raw_attributes)?;
    let mut csr = Csr {
        raw: raw.to_vec(),
        raw_tbs: raw_tbs.to_vec(),
        raw_spki: raw_spki.to_vec(),
        raw_subject: raw_subject.to_vec(),
        version,
        signature: sig_bits.right_align(),
        signature_algorithm: signature_algorithm_from_ai(&sig_oid, sig_params),
        public_key_algorithm,
        public_key,
        subject,
        extensions,
        dns_names: Vec::new(),
        email_addresses: Vec::new(),
        ip_addresses: Vec::new(),
        uris: Vec::new(),
    };
    for e in &csr.extensions {
        if e.id.is(OID_EXTENSION_SUBJECT_ALT_NAME) {
            let s = parse_san(&e.value)?;
            csr.dns_names = s.dns;
            csr.email_addresses = s.email;
            csr.ip_addresses = s.ip;
            csr.uris = s.uris;
        }
    }
    Ok(csr)
}

impl Csr {
    /// `CertificateRequest.CheckSignature` (SHA-1 allowed).
    pub fn check_signature(&self) -> Result<(), String> {
        check_signature(
            self.signature_algorithm,
            &self.raw_tbs,
            &self.signature,
            self.public_key.as_ref(),
            true,
        )
    }
}
