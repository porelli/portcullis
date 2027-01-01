//! x509 — Go 1.27.4 crypto/x509's acceptance of certificate requests and
//! certificates, and its `CheckSignature` table, for enroll (feature
//! `x509`).
//!
//! The Go code is the spec (D16): `ParseCertificateRequest` runs on Go's
//! `encoding/asn1` (ported in [`asn1`]), `ParseCertificate` on
//! `golang.org/x/crypto/cryptobyte` (ported in `cbs`), and both share
//! parser.go's name, key and extension parsers ([`name`], [`key`],
//! [`ext`]) and x509.go's `checkSignature` ([`sig`]). Every error text a
//! caller can see is Go's. The one recorded difference (deny-side, ruling
//! for Task 12): a signature by a P-224 or ML-DSA key, which Go verifies,
//! is refused here with Go's `ErrUnsupportedAlgorithm` text — there is no
//! vetted Rust verifier for them in the approved crate set, and enroll
//! refuses both key types before any signature check anyway.
//!
//! Pinned by the Go oracle vectors `tests/vectors/x509_csr.json` and
//! `x509_cert.json` (generator `x509`, enroll's deleted oracle_x509_test.go).

pub(crate) mod asn1;
mod asn1time;
pub(crate) mod cbs;
mod cert;
mod csr;
mod ext;
pub(crate) mod key;
mod name;
mod sig;

pub use cert::{parse_certificate, Cert};
pub use csr::{parse_csr, Csr};
pub use key::{
    ed25519_public_from_seed, marshal_pkix_public_key, parse_uncompressed_ecdsa, sha1_sum, Curve,
    MlDsaParams, PublicKey,
};
pub use name::{AttrValue, Atv, Name};
pub use sig::{check_signature, SignatureAlgorithm};

/// `asn1.ObjectIdentifier`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// Whether this is exactly `arcs` (`ObjectIdentifier.Equal`).
    pub fn is(&self, arcs: &[u32]) -> bool {
        self.0 == arcs
    }
}

impl std::fmt::Display for Oid {
    /// `ObjectIdentifier.String`: the arcs joined with dots.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, v) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{v}")?;
        }
        Ok(())
    }
}

/// `asn1.BitString`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BitString {
    pub bytes: Vec<u8>,
    pub bit_length: usize,
}

impl BitString {
    /// `BitString.At`: bit `i` (0 past the end).
    pub fn at(&self, i: usize) -> u8 {
        if i >= self.bit_length {
            return 0;
        }
        let y = 7u32.saturating_sub(u32::try_from(i % 8).unwrap_or(0));
        self.bytes.get(i / 8).map_or(0, |b| (b >> y) & 1)
    }

    /// `BitString.RightAlign`: the bits shifted to the right, padding
    /// dropped (the bytes themselves when there is no padding).
    pub fn right_align(&self) -> Vec<u8> {
        let shift = 8usize.saturating_sub(self.bit_length % 8);
        if shift == 8 || self.bytes.is_empty() {
            return self.bytes.clone();
        }
        let s = u32::try_from(shift).unwrap_or(0);
        let mut a = vec![0u8; self.bytes.len()];
        if let (Some(first), Some(out)) = (self.bytes.first(), a.first_mut()) {
            *out = first >> s;
        }
        for i in 1..self.bytes.len() {
            let prev = self.bytes.get(i.saturating_sub(1)).copied().unwrap_or(0);
            let cur = self.bytes.get(i).copied().unwrap_or(0);
            if let Some(out) = a.get_mut(i) {
                *out = prev.checked_shl(8u32.saturating_sub(s)).unwrap_or(0) | (cur >> s);
            }
        }
        a
    }
}

/// `pkix.Extension`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub id: Oid,
    pub critical: bool,
    pub value: Vec<u8>,
}

/// `x509.PublicKeyAlgorithm` (Go's int values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    Unknown = 0,
    Rsa = 1,
    Dsa = 2,
    Ecdsa = 3,
    Ed25519 = 4,
    MlDsa = 5,
}

impl PublicKeyAlgorithm {
    /// `PublicKeyAlgorithm.String`.
    pub fn name(self) -> &'static str {
        match self {
            PublicKeyAlgorithm::Unknown => "0",
            PublicKeyAlgorithm::Rsa => "RSA",
            PublicKeyAlgorithm::Dsa => "DSA",
            PublicKeyAlgorithm::Ecdsa => "ECDSA",
            PublicKeyAlgorithm::Ed25519 => "Ed25519",
            PublicKeyAlgorithm::MlDsa => "ML-DSA",
        }
    }
}

pub(crate) const OID_PUBLIC_KEY_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
pub(crate) const OID_PUBLIC_KEY_DSA: &[u32] = &[1, 2, 840, 10040, 4, 1];
pub(crate) const OID_PUBLIC_KEY_ECDSA: &[u32] = &[1, 2, 840, 10045, 2, 1];
pub(crate) const OID_PUBLIC_KEY_ED25519: &[u32] = &[1, 3, 101, 112];
pub(crate) const OID_PUBLIC_KEY_MLDSA44: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
pub(crate) const OID_PUBLIC_KEY_MLDSA65: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
pub(crate) const OID_PUBLIC_KEY_MLDSA87: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];
pub(crate) const OID_EXTENSION_SUBJECT_ALT_NAME: &[u32] = &[2, 5, 29, 17];

/// `getPublicKeyAlgorithmFromOID` (x509.go:538; ML-DSA is known: the FIPS
/// module isn't v1.0.0).
pub(crate) fn public_key_algorithm_from_oid(oid: &Oid) -> PublicKeyAlgorithm {
    let o = oid.0.as_slice();
    if o == OID_PUBLIC_KEY_RSA {
        PublicKeyAlgorithm::Rsa
    } else if o == OID_PUBLIC_KEY_DSA {
        PublicKeyAlgorithm::Dsa
    } else if o == OID_PUBLIC_KEY_ECDSA {
        PublicKeyAlgorithm::Ecdsa
    } else if o == OID_PUBLIC_KEY_ED25519 {
        PublicKeyAlgorithm::Ed25519
    } else if o == OID_PUBLIC_KEY_MLDSA44
        || o == OID_PUBLIC_KEY_MLDSA65
        || o == OID_PUBLIC_KEY_MLDSA87
    {
        PublicKeyAlgorithm::MlDsa
    } else {
        PublicKeyAlgorithm::Unknown
    }
}

/// `x509.ExtKeyUsage` from its OID (x509.go:742, `extKeyUsageFromOID`).
pub(crate) fn ext_key_usage_from_oid(oid: &Oid) -> Option<i32> {
    const TABLE: &[(i32, &[u32])] = &[
        (0, &[2, 5, 29, 37, 0]),
        (1, &[1, 3, 6, 1, 5, 5, 7, 3, 1]),
        (2, &[1, 3, 6, 1, 5, 5, 7, 3, 2]),
        (3, &[1, 3, 6, 1, 5, 5, 7, 3, 3]),
        (4, &[1, 3, 6, 1, 5, 5, 7, 3, 4]),
        (5, &[1, 3, 6, 1, 5, 5, 7, 3, 5]),
        (6, &[1, 3, 6, 1, 5, 5, 7, 3, 6]),
        (7, &[1, 3, 6, 1, 5, 5, 7, 3, 7]),
        (8, &[1, 3, 6, 1, 5, 5, 7, 3, 8]),
        (9, &[1, 3, 6, 1, 5, 5, 7, 3, 9]),
        (10, &[1, 3, 6, 1, 4, 1, 311, 10, 3, 3]),
        (11, &[2, 16, 840, 1, 113730, 4, 1]),
        (12, &[1, 3, 6, 1, 4, 1, 311, 2, 1, 22]),
        (13, &[1, 3, 6, 1, 4, 1, 311, 61, 1, 1]),
    ];
    TABLE.iter().find(|(_, o)| oid.is(o)).map(|(e, _)| *e)
}

/// `ExtKeyUsageAny`, `ExtKeyUsageServerAuth`, `ExtKeyUsageClientAuth`.
pub const EXT_KEY_USAGE_ANY: i32 = 0;
pub const EXT_KEY_USAGE_SERVER_AUTH: i32 = 1;
pub const EXT_KEY_USAGE_CLIENT_AUTH: i32 = 2;
/// `KeyUsageCertSign`.
pub const KEY_USAGE_CERT_SIGN: i32 = 1 << 5;

// ---- DER encoding (asn1.Marshal of the few shapes x509 writes) ----------

/// A DER element: tag, minimal length, contents.
pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        let len_bytes = be.get(skip..).unwrap_or_default();
        out.push(0x80 | u8::try_from(len_bytes.len()).unwrap_or(0));
        out.extend_from_slice(len_bytes);
    }
    out.extend_from_slice(content);
    out
}

/// Base-128 of one arc.
fn base128(out: &mut Vec<u8>, v: u64) {
    let mut groups = Vec::new();
    let mut v = v;
    groups.push(u8::try_from(v & 0x7f).unwrap_or(0));
    v >>= 7;
    while v > 0 {
        groups.push(0x80 | u8::try_from(v & 0x7f).unwrap_or(0));
        v >>= 7;
    }
    out.extend(groups.iter().rev());
}

/// An OBJECT IDENTIFIER element (`asn1.Marshal(oid)`); the OIDs encoded
/// here are fixed and valid.
pub(crate) fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    let first = arcs.first().copied().map_or(0, u64::from);
    let second = arcs.get(1).copied().map_or(0, u64::from);
    base128(&mut body, first.saturating_mul(40).saturating_add(second));
    for &a in arcs.iter().skip(2) {
        base128(&mut body, u64::from(a));
    }
    der_tlv(0x06, &body)
}

/// A non-negative INTEGER from its big-endian magnitude.
pub(crate) fn der_uint(magnitude: &[u8]) -> Vec<u8> {
    let skip = magnitude.iter().take_while(|b| **b == 0).count();
    let m = magnitude.get(skip..).unwrap_or_default();
    let mut body = Vec::with_capacity(m.len().saturating_add(1));
    if m.first().is_none_or(|b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(m);
    der_tlv(0x02, &body)
}

/// A signed INTEGER (`asn1.Marshal(int)`).
pub(crate) fn der_int(v: i64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let (Some(&a), Some(&b)) = (be.get(start), be.get(start.saturating_add(1))) else {
            break;
        };
        if (a == 0 && b & 0x80 == 0) || (a == 0xff && b & 0x80 != 0) {
            start = start.saturating_add(1);
        } else {
            break;
        }
    }
    der_tlv(0x02, be.get(start..).unwrap_or_default())
}
