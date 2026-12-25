//! `x509.ParseCertificate` (parser.go:1158, `parseCertificate` +
//! `processExtensions`) and `Certificate.CheckSignatureFrom`
//! (x509.go:999).

use super::cbs::{self, Cbs};
use super::ext;
use super::key::{parse_public_key, PublicKey};
use super::name::{parse_name, read_asn1_time, Name};
use super::sig::{check_signature, signature_algorithm_from_ai, SignatureAlgorithm};
use super::{
    public_key_algorithm_from_oid, Extension, Oid, PublicKeyAlgorithm, KEY_USAGE_CERT_SIGN,
};
use crate::gotime::Time;

/// The fields of `x509.Certificate` enroll and its tests use.
#[derive(Clone, Debug)]
pub struct Cert {
    pub raw: Vec<u8>,
    pub raw_tbs: Vec<u8>,
    pub raw_spki: Vec<u8>,
    pub raw_issuer: Vec<u8>,
    pub raw_subject: Vec<u8>,
    pub version: i64,
    /// The serial's sign (−1, 0, 1) and big-endian magnitude.
    pub serial_sign: i32,
    pub serial: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_algorithm: SignatureAlgorithm,
    pub public_key_algorithm: PublicKeyAlgorithm,
    /// `None` = Go's nil (an unknown key algorithm).
    pub public_key: Option<PublicKey>,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: Time,
    pub not_after: Time,
    pub extensions: Vec<Extension>,
    pub key_usage: i32,
    pub basic_constraints_valid: bool,
    pub is_ca: bool,
    pub max_path_len: i64,
    pub max_path_len_zero: bool,
    pub ext_key_usage: Vec<i32>,
    pub unknown_ext_key_usage: Vec<Oid>,
    pub dns_names: Vec<String>,
    pub email_addresses: Vec<String>,
    pub ip_addresses: Vec<Vec<u8>>,
    pub uris: Vec<String>,
    pub subject_key_id: Vec<u8>,
    pub authority_key_id: Option<Vec<u8>>,
    pub unhandled_critical_extensions: Vec<Oid>,
}

/// `parseAI` (parser.go:243): the OID and the parameters' full bytes.
fn parse_ai(der: &[u8]) -> Result<(Oid, &[u8]), String> {
    let mut der = Cbs(der);
    let Some(oid) = der.read_oid() else {
        return Err("x509: malformed OID".into());
    };
    if der.empty() {
        return Ok((oid, &[]));
    }
    let Some((_, params)) = der.read_any_asn1_element() else {
        return Err("x509: malformed parameters".into());
    };
    Ok((oid, params))
}

/// `parseExtension` (parser.go:291).
fn parse_extension(der: &[u8]) -> Result<Extension, String> {
    let mut der = Cbs(der);
    let Some(id) = der.read_oid() else {
        return Err("x509: malformed extension OID field".into());
    };
    let mut critical = false;
    if der.peek(cbs::BOOLEAN) {
        critical = der
            .read_boolean()
            .ok_or_else(|| "x509: malformed extension critical field".to_owned())?;
    }
    let Some(value) = der.read_asn1(cbs::OCTET_STRING) else {
        return Err("x509: malformed extension value field".into());
    };
    Ok(Extension {
        id,
        critical,
        value: value.to_vec(),
    })
}

/// `processExtensions` (parser.go:750).
fn process_extensions(out: &mut Cert) -> Result<(), String> {
    let exts = out.extensions.clone();
    for e in &exts {
        let mut unhandled = false;
        let ids = e.id.0.as_slice();
        if let [2, 5, 29, last] = ids {
            match last {
                15 => out.key_usage = ext::parse_key_usage(&e.value)?,
                19 => {
                    let (is_ca, mpl) = ext::parse_basic_constraints(&e.value)?;
                    out.is_ca = is_ca;
                    out.max_path_len = mpl;
                    out.basic_constraints_valid = true;
                    out.max_path_len_zero = mpl == 0;
                }
                17 => {
                    let s = ext::parse_san(&e.value)?;
                    unhandled = s.dns.is_empty()
                        && s.email.is_empty()
                        && s.ip.is_empty()
                        && s.uris.is_empty();
                    out.dns_names = s.dns;
                    out.email_addresses = s.email;
                    out.ip_addresses = s.ip;
                    out.uris = s.uris;
                }
                30 => unhandled = ext::parse_name_constraints(&e.value)?,
                31 => crl_distribution_points(&e.value)?,
                35 => {
                    if e.critical {
                        return Err(
                            "x509: authority key identifier incorrectly marked critical".into()
                        );
                    }
                    out.authority_key_id = authority_key_id(&e.value)?;
                }
                36 => policy_constraints(&e.value)?,
                37 => {
                    let (k, u) = ext::parse_ext_key_usage(&e.value)?;
                    out.ext_key_usage = k;
                    out.unknown_ext_key_usage = u;
                }
                14 => {
                    if e.critical {
                        return Err(
                            "x509: subject key identifier incorrectly marked critical".into()
                        );
                    }
                    let Some(skid) = Cbs(&e.value).read_asn1(cbs::OCTET_STRING) else {
                        return Err("x509: invalid subject key identifier".into());
                    };
                    out.subject_key_id = skid.to_vec();
                }
                32 => {
                    ext::parse_policies(&e.value)?;
                }
                33 => policy_mappings(&e.value)?,
                54 => {
                    if Cbs(&e.value).read_int64().is_none() {
                        return Err("x509: invalid inhibit any policy extension".into());
                    }
                }
                _ => unhandled = true,
            }
        } else if e.id.is(&[1, 3, 6, 1, 5, 5, 7, 1, 1]) {
            if e.critical {
                return Err("x509: authority info access incorrectly marked critical".into());
            }
            authority_info_access(&e.value)?;
        } else {
            unhandled = true;
        }
        if e.critical && unhandled {
            out.unhandled_critical_extensions.push(e.id.clone());
        }
    }
    Ok(())
}

/// Extension 2.5.29.31 (parser.go:786).
fn crl_distribution_points(value: &[u8]) -> Result<(), String> {
    const E: &str = "x509: invalid CRL distribution point";
    let Some(seq) = Cbs(value).read_asn1(cbs::SEQUENCE) else {
        return Err("x509: invalid CRL distribution points".into());
    };
    let mut val = Cbs(seq);
    while !val.empty() {
        let Some(dp) = val.read_asn1(cbs::SEQUENCE) else {
            return Err(E.into());
        };
        let mut dp = Cbs(dp);
        let Some(name) = dp
            .read_optional(cbs::context_constructed(0))
            .ok_or_else(|| E.to_owned())?
        else {
            continue;
        };
        let Some(full) = Cbs(name).read_asn1(cbs::context_constructed(0)) else {
            return Err(E.into());
        };
        let mut full = Cbs(full);
        while !full.empty() {
            if !full.peek(cbs::context(6)) {
                break;
            }
            if full.read_asn1(cbs::context(6)).is_none() {
                return Err(E.into());
            }
        }
    }
    Ok(())
}

/// `parseAuthorityKeyIdentifier` (parser.go:517), past the critical check.
fn authority_key_id(value: &[u8]) -> Result<Option<Vec<u8>>, String> {
    const E: &str = "x509: invalid authority key identifier";
    let Some(akid) = Cbs(value).read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut akid = Cbs(akid);
    if akid.peek(cbs::context(0)) {
        let Some(id) = akid.read_asn1(cbs::context(0)) else {
            return Err(E.into());
        };
        return Ok(Some(id.to_vec()));
    }
    Ok(None)
}

/// Extension 2.5.29.36 (parser.go:836).
fn policy_constraints(value: &[u8]) -> Result<(), String> {
    const E: &str = "x509: invalid policy constraints extension";
    let Some(seq) = Cbs(value).read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut val = Cbs(seq);
    for n in [0u8, 1] {
        if val.peek(cbs::context(n)) && val.read_int64_with_tag(cbs::context(n)).is_none() {
            return Err(E.into());
        }
    }
    Ok(())
}

/// Extension 2.5.29.33 (parser.go:892).
fn policy_mappings(value: &[u8]) -> Result<(), String> {
    const E: &str = "x509: invalid policy mappings extension";
    let Some(seq) = Cbs(value).read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut val = Cbs(seq);
    while !val.empty() {
        let Some(s) = val.read_asn1(cbs::SEQUENCE) else {
            return Err(E.into());
        };
        let mut s = Cbs(s);
        if s.read_asn1(cbs::OBJECT_IDENTIFIER).is_none()
            || s.read_asn1(cbs::OBJECT_IDENTIFIER).is_none()
        {
            return Err(E.into());
        }
    }
    Ok(())
}

/// Authority information access (parser.go:917).
fn authority_info_access(value: &[u8]) -> Result<(), String> {
    const E: &str = "x509: invalid authority info access";
    let Some(seq) = Cbs(value).read_asn1(cbs::SEQUENCE) else {
        return Err(E.into());
    };
    let mut val = Cbs(seq);
    while !val.empty() {
        let Some(aia) = val.read_asn1(cbs::SEQUENCE) else {
            return Err(E.into());
        };
        let mut aia = Cbs(aia);
        if aia.read_oid().is_none() {
            return Err(E.into());
        }
        if !aia.peek(cbs::context(6)) {
            continue;
        }
        if aia.read_asn1(cbs::context(6)).is_none() {
            return Err(E.into());
        }
    }
    Ok(())
}

/// `parseCertificate` (parser.go:964).
fn parse(der: &[u8]) -> Result<Cert, String> {
    let mut input = Cbs(der);
    let Some(raw) = input.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed certificate".into());
    };
    let Some(inner) = Cbs(raw).read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed certificate".into());
    };
    let mut input = Cbs(inner);
    let Some(raw_tbs) = input.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed tbs certificate".into());
    };
    let Some(tbs) = Cbs(raw_tbs).read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed tbs certificate".into());
    };
    let mut tbs = Cbs(tbs);
    let Some(version) = tbs.read_optional_int64(cbs::context_constructed(0), 0) else {
        return Err("x509: malformed version".into());
    };
    if version < 0 {
        return Err("x509: malformed version".into());
    }
    // Go's `cert.Version++` on an int: 2^63-1 wraps to -2^63, which then
    // passes the `> 3` check (parser.go:998).
    let version = version.wrapping_add(1);
    if version > 3 {
        return Err("x509: invalid version".into());
    }
    let Some(serial) = tbs.read_big_int() else {
        return Err("x509: malformed serial number".into());
    };
    if serial.sign() == -1 {
        return Err("x509: negative serial number".into());
    }
    let Some(raw_sig_ai) = tbs.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed signature algorithm identifier".into());
    };
    let Some(sig_ai) = Cbs(raw_sig_ai).read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed signature algorithm identifier".into());
    };
    let Some(outer_sig_ai) = input.read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed algorithm identifier".into());
    };
    if outer_sig_ai != sig_ai {
        return Err("x509: inner and outer signature algorithm identifiers don't match".into());
    }
    let (sig_oid, sig_params) = parse_ai(sig_ai)?;
    let signature_algorithm = signature_algorithm_from_ai(&sig_oid, sig_params);

    let Some(raw_issuer) = tbs.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed issuer".into());
    };
    let issuer = parse_name(raw_issuer)?;
    let Some(validity) = tbs.read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed validity".into());
    };
    let mut validity = Cbs(validity);
    let not_before = read_asn1_time(&mut validity)?;
    let not_after = read_asn1_time(&mut validity)?;
    let Some(raw_subject) = tbs.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed issuer".into());
    };
    let subject = parse_name(raw_subject)?;

    let Some(raw_spki) = tbs.read_asn1_element(cbs::SEQUENCE) else {
        return Err("x509: malformed spki".into());
    };
    let Some(spki) = Cbs(raw_spki).read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed spki".into());
    };
    let mut spki = Cbs(spki);
    let Some(pk_ai) = spki.read_asn1(cbs::SEQUENCE) else {
        return Err("x509: malformed public key algorithm identifier".into());
    };
    let (pk_oid, pk_params) = parse_ai(pk_ai)?;
    let public_key_algorithm = public_key_algorithm_from_oid(&pk_oid);
    let Some(spk) = spki.read_bit_string() else {
        return Err("x509: malformed subjectPublicKey".into());
    };
    let public_key = if public_key_algorithm == PublicKeyAlgorithm::Unknown {
        None
    } else {
        Some(parse_public_key(&pk_oid, pk_params, &spk.right_align())?)
    };

    let mut cert = Cert {
        raw: raw.to_vec(),
        raw_tbs: raw_tbs.to_vec(),
        raw_spki: raw_spki.to_vec(),
        raw_issuer: raw_issuer.to_vec(),
        raw_subject: raw_subject.to_vec(),
        version,
        serial_sign: serial.sign(),
        serial: serial.magnitude,
        signature: Vec::new(),
        signature_algorithm,
        public_key_algorithm,
        public_key,
        issuer,
        subject,
        not_before,
        not_after,
        extensions: Vec::new(),
        key_usage: 0,
        basic_constraints_valid: false,
        is_ca: false,
        max_path_len: 0,
        max_path_len_zero: false,
        ext_key_usage: Vec::new(),
        unknown_ext_key_usage: Vec::new(),
        dns_names: Vec::new(),
        email_addresses: Vec::new(),
        ip_addresses: Vec::new(),
        uris: Vec::new(),
        subject_key_id: Vec::new(),
        authority_key_id: None,
        unhandled_critical_extensions: Vec::new(),
    };

    if version > 1 {
        if !tbs.skip_optional(cbs::context(1)) {
            return Err("x509: malformed issuerUniqueID".into());
        }
        if !tbs.skip_optional(cbs::context(2)) {
            return Err("x509: malformed subjectUniqueID".into());
        }
        if version == 3 {
            let Some(present) = tbs.read_optional(cbs::context_constructed(3)) else {
                return Err("x509: malformed extensions".into());
            };
            if let Some(exts) = present {
                let Some(exts) = Cbs(exts).read_asn1(cbs::SEQUENCE) else {
                    return Err("x509: malformed extensions".into());
                };
                let mut exts = Cbs(exts);
                let mut seen: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                while !exts.empty() {
                    let Some(e) = exts.read_asn1(cbs::SEQUENCE) else {
                        return Err("x509: malformed extension".into());
                    };
                    let e = parse_extension(e)?;
                    let s = e.id.to_string();
                    if seen.contains(&s) {
                        return Err(format!(
                            "x509: certificate contains duplicate extension with OID {}",
                            crate::strconv::quote(&s)
                        ));
                    }
                    seen.insert(s);
                    cert.extensions.push(e);
                }
                process_extensions(&mut cert)?;
            }
        }
    }

    let Some(signature) = input.read_bit_string() else {
        return Err("x509: malformed signature".into());
    };
    cert.signature = signature.right_align();
    Ok(cert)
}

/// `x509.ParseCertificate`: one certificate, nothing after it.
pub fn parse_certificate(der: &[u8]) -> Result<Cert, String> {
    let cert = parse(der)?;
    if der.len() != cert.raw.len() {
        return Err("x509: trailing data".into());
    }
    Ok(cert)
}

impl Cert {
    /// `Certificate.CheckSignatureFrom`.
    pub fn check_signature_from(&self, parent: &Cert) -> Result<(), String> {
        const CONSTRAINT: &str =
            "x509: invalid signature: parent certificate cannot sign this kind of certificate";
        if (parent.version == 3 && !parent.basic_constraints_valid)
            || (parent.basic_constraints_valid && !parent.is_ca)
        {
            return Err(CONSTRAINT.into());
        }
        if parent.key_usage != 0 && parent.key_usage & KEY_USAGE_CERT_SIGN == 0 {
            return Err(CONSTRAINT.into());
        }
        if parent.public_key_algorithm == PublicKeyAlgorithm::Unknown {
            return Err("x509: cannot verify signature: algorithm unimplemented".into());
        }
        check_signature(
            self.signature_algorithm,
            &self.raw_tbs,
            &self.signature,
            parent.public_key.as_ref(),
            false,
        )
    }
}
