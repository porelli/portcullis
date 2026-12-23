//! `wg link-csr`'s request: Go's `x509.CreateCertificateRequest` with
//! `Subject: pkix.Name{CommonName: "link.control"}` and a P-256 key
//! (link_role.go `linkCSR`). The TBS bytes equal Go's (version 0, the one
//! CN as a PrintableString, the SubjectPublicKeyInfo, an empty `[0]`
//! attribute set); the signature is ECDSA with SHA-256 (RFC 6979 here,
//! Go's is randomised: both verify, neither is compared byte for byte).

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::SecretKey;

/// Go `LinkCN`.
pub const LINK_CN: &str = "link.control";

/// ecdsa-with-SHA256's AlgorithmIdentifier.
pub const SIG_ALG: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// A DER element with a minimal length.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = Vec::with_capacity(n.saturating_add(4));
    out.push(tag);
    let len = n.to_be_bytes();
    let first = len.iter().position(|b| *b != 0).unwrap_or(len.len());
    let digits = len.get(first..).unwrap_or_default();
    if n < 0x80 {
        out.extend_from_slice(digits.last().map(std::slice::from_ref).unwrap_or(&[0]));
    } else {
        out.push(0x80 | u8::try_from(digits.len()).unwrap_or(0));
        out.extend_from_slice(digits);
    }
    out.extend_from_slice(content);
    out
}

/// The CertificationRequestInfo Go writes for CN link.control and `k`.
pub fn tbs(k: &SecretKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    // Name: RDNSequence { SET { AttributeTypeAndValue { 2.5.4.3, PrintableString } } }
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend(tlv(0x13, LINK_CN.as_bytes()));
    let name = tlv(0x30, &tlv(0x31, &tlv(0x30, &atv)));
    // SubjectPublicKeyInfo { {ecPublicKey, prime256v1}, BIT STRING 00 04 X Y }
    let alg = [
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let point = k.public_key().to_encoded_point(false);
    let mut bits = vec![0x00];
    bits.extend_from_slice(point.as_bytes());
    let mut spki = alg.to_vec();
    spki.extend(tlv(0x03, &bits));
    let mut info = vec![0x02, 0x01, 0x00];
    info.extend(name);
    info.extend(tlv(0x30, &spki));
    info.extend([0xa0, 0x00]);
    tlv(0x30, &info)
}

/// Go `linkCSR`'s output for `k`: the CSR's PEM ("CERTIFICATE REQUEST").
pub fn link_csr(k: &SecretKey) -> Vec<u8> {
    let tbs = tbs(k);
    let signer = SigningKey::from(k);
    let sig: Signature = signer.sign(&tbs);
    let der_sig = sig.to_der();
    let mut bits = vec![0x00];
    bits.extend_from_slice(der_sig.as_bytes());
    let mut body = tbs;
    body.extend_from_slice(&SIG_ALG);
    body.extend(tlv(0x03, &bits));
    let der = tlv(0x30, &body);
    gocompat::pem::encode_to_memory(&gocompat::pem::Block {
        type_: b"CERTIFICATE REQUEST".to_vec(),
        headers: Default::default(),
        bytes: der,
    })
    .unwrap_or_default()
}
