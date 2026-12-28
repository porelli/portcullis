//! Go's PKCS#8 for `genkey-tls` and `link-csr` (link_role.go):
//! `x509.MarshalPKCS8PrivateKey` of a P-256 key (byte for byte) and the
//! outcome classes of `x509.ParsePKCS8PrivateKey` + the P-256 check
//! (pkcs8.go, sec1.go, on [`super::asn1`]).
//!
//! Go's parse returns a key for RSA, ECDSA (P-224/256/384/521), Ed25519,
//! X25519 and ML-DSA envelopes that pass its checks; wg then refuses every
//! key that isn't ECDSA P-256 ("isn't a P-256 key") and every parse
//! failure ("holds no PKCS#8 key"). Both are refusals; only the text
//! tells them apart. RSA is the one family not checked here: an RSA
//! envelope whose OCTET STRING Go's PKCS#1 parser would refuse gets "isn't
//! a P-256 key" from Rust where Go says "holds no PKCS#8 key" (recorded
//! deny-side class `linkcsr-rsa-text`: both refuse with exit 1 and print
//! nothing).

use p256::SecretKey;
use zeroize::Zeroizing;

use super::asn1::{self, Kind, Params, Value};

/// `ecPublicKey` 1.2.840.10045.2.1.
const OID_EC: &[i64] = &[1, 2, 840, 10045, 2, 1];
const OID_RSA: &[i64] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_ED25519: &[i64] = &[1, 3, 101, 112];
const OID_X25519: &[i64] = &[1, 3, 101, 110];
const OID_MLDSA44: &[i64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
const OID_MLDSA65: &[i64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
const OID_MLDSA87: &[i64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];
const OID_P224: &[i64] = &[1, 3, 132, 0, 33];
const OID_P256: &[i64] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_P384: &[i64] = &[1, 3, 132, 0, 34];
const OID_P521: &[i64] = &[1, 3, 132, 0, 35];

/// The curve orders N (big-endian, each `(N.BitLen()+7)/8` bytes).
const N_P224: &str = "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d";
const N_P384: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const N_P521: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// The P-256 PKCS#8 prefix Go writes: SEQUENCE (135), version 0, the
/// AlgorithmIdentifier {ecPublicKey, prime256v1}, OCTET STRING (109)
/// holding ECPrivateKey (107): version 1, OCTET STRING (32) = the scalar.
const PREFIX: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
/// Then `[1] { BIT STRING (66) 00 04 X Y }` (no `[0]` curve OID: Go's
/// MarshalPKCS8PrivateKey leaves it out, the AlgorithmIdentifier has it).
const PUB_PREFIX: [u8; 6] = [0xa1, 0x44, 0x03, 0x42, 0x00, 0x04];

/// Go `x509.MarshalPKCS8PrivateKey(k)` for a P-256 key: 138 bytes.
pub fn marshal_p256(k: &SecretKey) -> Zeroizing<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let mut out = Zeroizing::new(Vec::with_capacity(138));
    out.extend_from_slice(&PREFIX);
    let d = Zeroizing::new(k.to_bytes());
    out.extend_from_slice(&d);
    out.extend_from_slice(&PUB_PREFIX);
    let p = k.public_key().to_sec1_point(false);
    // Uncompressed: 04 || X || Y; the 04 is in PUB_PREFIX.
    out.extend_from_slice(p.as_bytes().get(1..).unwrap_or_default());
    out
}

/// `pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})`,
/// every buffer zeroed on drop (64-character base64 lines).
pub fn pem_private_key(der: &[u8]) -> Zeroizing<Vec<u8>> {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Zeroizing::new(Vec::with_capacity(der.len().saturating_mul(2)));
    for chunk in der.chunks(3) {
        let (a, b, c) = match *chunk {
            [a, b, c] => (a, b, c),
            [a, b] => (a, b, 0),
            [a] => (a, 0, 0),
            _ => (0, 0, 0),
        };
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        let ch = |shift: u32| -> u8 {
            let i = usize::try_from((n >> shift) & 63).unwrap_or(0);
            ALPHA.get(i).copied().unwrap_or(b'=')
        };
        b64.push(ch(18));
        b64.push(ch(12));
        b64.push(if chunk.len() > 1 { ch(6) } else { b'=' });
        b64.push(if chunk.len() > 2 { ch(0) } else { b'=' });
    }
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len().saturating_add(80)));
    out.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    out
}

/// What `x509.ParsePKCS8PrivateKey` + wg's P-256 check make of a DER.
pub enum Parsed {
    /// An ECDSA P-256 key: link-csr goes on.
    P256(SecretKey),
    /// A key Go parses that isn't ECDSA P-256 (RSA: see the module doc).
    OtherKey,
    /// Go's parse fails.
    Invalid,
}

fn oid_of<'v>(v: &'v Value<'_>) -> Option<&'v [i64]> {
    match v {
        Value::Oid(o) => Some(o.as_slice()),
        _ => None,
    }
}

/// Go `x509.ParsePKCS8PrivateKey(der)` reduced to [`Parsed`].
pub fn parse(der: &[u8]) -> Parsed {
    parse_inner(der).unwrap_or(Parsed::Invalid)
}

/// Go `x509.ParseECPrivateKey(der)` (SEC1, the curve from the key)
/// reduced to [`Parsed`] (the agent scrape's link.control key).
pub fn parse_sec1(der: &[u8]) -> Parsed {
    parse_ec(None, der).unwrap_or(Parsed::Invalid)
}

fn parse_inner(der: &[u8]) -> Option<Parsed> {
    // pkcs8 { Version int; Algo AlgorithmIdentifier; PrivateKey []byte }
    let Value::Bytes(seq) = asn1::unmarshal(der, Kind::Sequence).ok()? else {
        return None;
    };
    let p = Params::default();
    let (_version, o) = asn1::field(seq, 0, Kind::Int, p).ok()?;
    let (algo, o) = asn1::field(seq, o, Kind::Sequence, p).ok()?;
    let (key, _) = asn1::field(seq, o, Kind::OctetString, p).ok()?;
    let Value::Bytes(algo) = algo else {
        return None;
    };
    let Value::Bytes(key) = key else {
        return None;
    };
    // AlgorithmIdentifier { Algorithm OID; Parameters RawValue optional }
    let (oid, o) = asn1::field(algo, 0, Kind::Oid, p).ok()?;
    let opt = Params {
        optional: true,
        explicit: None,
    };
    let (params, _) = asn1::field(algo, o, Kind::Raw, opt).ok()?;
    let params: &[u8] = match params {
        Value::Raw(f) => f,
        _ => &[],
    };
    let oid = oid_of(&oid)?;
    if oid == OID_RSA {
        return Some(Parsed::OtherKey);
    }
    if oid == OID_EC {
        // A parameters value that isn't an OID means "use the inner one".
        let named = match asn1::unmarshal(params, Kind::Oid) {
            Ok(Value::Oid(o)) => Some(o),
            _ => None,
        };
        return parse_ec(named.as_deref(), key);
    }
    if oid == OID_ED25519 || oid == OID_X25519 {
        if !params.is_empty() {
            return None;
        }
        let Value::Bytes(k) = asn1::unmarshal(key, Kind::OctetString).ok()? else {
            return None;
        };
        return (k.len() == 32).then_some(Parsed::OtherKey);
    }
    if oid == OID_MLDSA44 || oid == OID_MLDSA65 || oid == OID_MLDSA87 {
        if !params.is_empty() {
            return None;
        }
        // IMPLICIT [0] OCTET STRING (the 32-byte seed) only.
        return match key {
            [0x80, 32, rest @ ..] if rest.len() == 32 => Some(Parsed::OtherKey),
            _ => None,
        };
    }
    None
}

/// Go `parseECPrivateKey(namedCurveOID, der)` + `ecdsa.ParseRawPrivateKey`.
fn parse_ec(named: Option<&[i64]>, der: &[u8]) -> Option<Parsed> {
    // ecPrivateKey { Version int; PrivateKey []byte;
    //   NamedCurveOID OID optional,explicit,tag:0;
    //   PublicKey BitString optional,explicit,tag:1 }
    let Value::Bytes(seq) = asn1::unmarshal(der, Kind::Sequence).ok()? else {
        return None;
    };
    let p = Params::default();
    let (version, o) = asn1::field(seq, 0, Kind::Int, p).ok()?;
    let (scalar, o) = asn1::field(seq, o, Kind::OctetString, p).ok()?;
    let tag0 = Params {
        optional: true,
        explicit: Some(0),
    };
    let tag1 = Params {
        optional: true,
        explicit: Some(1),
    };
    let (inner_oid, o) = asn1::field(seq, o, Kind::Oid, tag0).ok()?;
    let (_public, _) = asn1::field(seq, o, Kind::BitString, tag1).ok()?;
    if version != Value::Int(1) {
        return None;
    }
    let Value::Bytes(mut scalar) = scalar else {
        return None;
    };
    let curve = match named {
        Some(c) => c,
        None => oid_of(&inner_oid).unwrap_or(&[]),
    };
    let (size, n_hex) = if curve == OID_P256 {
        (32, "")
    } else if curve == OID_P224 {
        (28, N_P224)
    } else if curve == OID_P384 {
        (48, N_P384)
    } else if curve == OID_P521 {
        (66, N_P521)
    } else {
        return None;
    };
    while scalar.len() > size {
        let (&first, rest) = scalar.split_first()?;
        if first != 0 {
            return None;
        }
        scalar = rest;
    }
    let mut d = Zeroizing::new(vec![0u8; size]);
    let start = size.checked_sub(scalar.len())?;
    d.get_mut(start..)?.copy_from_slice(scalar);
    if curve == OID_P256 {
        // d is exactly 32 bytes here, so from_slice pads nothing.
        return SecretKey::from_slice(d.as_slice()).ok().map(Parsed::P256);
    }
    // 0 < d < N, big-endian of equal length.
    let n = hex::decode(n_hex).ok()?;
    let zero = d.iter().all(|b| *b == 0);
    (!zero && d.as_slice() < n.as_slice()).then_some(Parsed::OtherKey)
}
