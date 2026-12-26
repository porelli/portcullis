//! Public keys: parser.go's `parsePublicKey` (parser.go:309) with the
//! checks of `ecdsa.ParseUncompressedPublicKey` (crypto/ecdsa,
//! fips140/nistec), `mldsa.NewPublicKey` and x509.go's
//! `MarshalPKIXPublicKey`.

use rsa::BoxedUint;

use super::cbs::{self, Cbs};
use super::{
    der_oid, der_tlv, der_uint, Oid, OID_PUBLIC_KEY_DSA, OID_PUBLIC_KEY_ECDSA,
    OID_PUBLIC_KEY_ED25519, OID_PUBLIC_KEY_MLDSA44, OID_PUBLIC_KEY_MLDSA65, OID_PUBLIC_KEY_MLDSA87,
    OID_PUBLIC_KEY_RSA,
};

/// The NIST curves `namedCurveFromOID` knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P224,
    P256,
    P384,
    P521,
}

impl Curve {
    /// `Curve.Params().Name`.
    pub fn name(self) -> &'static str {
        match self {
            Curve::P224 => "P-224",
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    pub(crate) fn oid(self) -> &'static [u32] {
        match self {
            Curve::P224 => &[1, 3, 132, 0, 33],
            Curve::P256 => &[1, 2, 840, 10045, 3, 1, 7],
            Curve::P384 => &[1, 3, 132, 0, 34],
            Curve::P521 => &[1, 3, 132, 0, 35],
        }
    }

    fn from_oid(oid: &Oid) -> Option<Curve> {
        [Curve::P224, Curve::P256, Curve::P384, Curve::P521]
            .into_iter()
            .find(|c| oid.is(c.oid()))
    }

    /// The field element length in bytes.
    pub(crate) fn element_len(self) -> usize {
        match self {
            Curve::P224 => 28,
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Curve::P224 => "P224",
            Curve::P256 => "P256",
            Curve::P384 => "P384",
            Curve::P521 => "P521",
        }
    }

    /// (p, b) of y² = x³ − 3x + b.
    fn params(self) -> (BoxedUint, BoxedUint) {
        let (p, b) = match self {
            Curve::P224 => (
                "ffffffffffffffffffffffffffffffff000000000000000000000001",
                "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
            ),
            Curve::P256 => (
                "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            ),
            Curve::P384 => (
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            ),
            Curve::P521 => (
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            ),
        };
        // One precision for both (and for x, y in `parse_ecdsa`): the
        // modular operations below need equal precisions.
        let p = BoxedUint::from_be_slice_vartime(&unhex(p));
        let b = BoxedUint::from_be_slice(&unhex(b), p.bits_precision())
            .unwrap_or_else(|_| BoxedUint::zero_with_precision(p.bits_precision()));
        (p, b)
    }
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|c| {
            let v = |x: u8| match x {
                b'0'..=b'9' => x.wrapping_sub(b'0'),
                _ => x.wrapping_sub(b'a').wrapping_add(10),
            };
            (v(c.first().copied().unwrap_or(b'0')) << 4) | v(c.get(1).copied().unwrap_or(b'0'))
        })
        .collect()
}

/// ML-DSA parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaParams {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParams {
    /// `Parameters.String`.
    pub fn name(self) -> &'static str {
        match self {
            MlDsaParams::MlDsa44 => "ML-DSA-44",
            MlDsaParams::MlDsa65 => "ML-DSA-65",
            MlDsaParams::MlDsa87 => "ML-DSA-87",
        }
    }

    fn oid(self) -> &'static [u32] {
        match self {
            MlDsaParams::MlDsa44 => OID_PUBLIC_KEY_MLDSA44,
            MlDsaParams::MlDsa65 => OID_PUBLIC_KEY_MLDSA65,
            MlDsaParams::MlDsa87 => OID_PUBLIC_KEY_MLDSA87,
        }
    }

    fn public_key_len(self) -> usize {
        match self {
            MlDsaParams::MlDsa44 => 1312,
            MlDsaParams::MlDsa65 => 1952,
            MlDsaParams::MlDsa87 => 2592,
        }
    }
}

/// A parsed public key (the Go types `parsePublicKey` returns).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// `*rsa.PublicKey`: `n` big-endian without leading zeros, `e` > 0.
    Rsa { n: Vec<u8>, e: i64 },
    /// `*ecdsa.PublicKey`: the uncompressed point, checked on the curve.
    Ecdsa { curve: Curve, point: Vec<u8> },
    /// `ed25519.PublicKey`.
    Ed25519([u8; 32]),
    /// `*mldsa.PublicKey`.
    MlDsa { params: MlDsaParams, bytes: Vec<u8> },
    /// `*dsa.PublicKey`: magnitudes, all positive.
    Dsa {
        p: Vec<u8>,
        q: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
}

impl PublicKey {
    /// `%T` of the Go value.
    pub(crate) fn go_type(&self) -> &'static str {
        match self {
            PublicKey::Rsa { .. } => "*rsa.PublicKey",
            PublicKey::Ecdsa { .. } => "*ecdsa.PublicKey",
            PublicKey::Ed25519(_) => "ed25519.PublicKey",
            PublicKey::MlDsa { .. } => "*mldsa.PublicKey",
            PublicKey::Dsa { .. } => "*dsa.PublicKey",
        }
    }
}

/// Whether `(x, y)` (both < p, at p's precision) satisfies
/// y² = x³ − 3x + b mod p.
fn on_curve(curve: Curve, x: &BoxedUint, y: &BoxedUint) -> bool {
    let (p, b) = curve.params();
    let Some(m) = p.to_nz().into_option() else {
        return false;
    };
    let Ok(three) = BoxedUint::from_be_slice(&[3], p.bits_precision()) else {
        return false;
    };
    let lhs = y.mul_mod(y, &m);
    let x3 = x.mul_mod(x, &m).mul_mod(x, &m);
    // Every operand is reduced (< p), as add_mod / sub_mod require.
    let three_x = x.mul_mod(&three, &m);
    let rhs = x3.sub_mod(&three_x, &m).add_mod(&b, &m);
    lhs == rhs
}

/// `ecdsa.ParseUncompressedPublicKey` (crypto/ecdsa/ecdsa.go:107) on
/// linux/amd64 (P-256 is the assembly implementation's texts).
pub(crate) fn parse_ecdsa(curve: Curve, data: &[u8]) -> Result<PublicKey, String> {
    if data.first() != Some(&4) {
        return Err("ecdsa: invalid uncompressed public key".into());
    }
    let l = curve.element_len();
    if data.len() != l.saturating_mul(2).saturating_add(1) {
        return Err(format!("invalid {} point encoding", curve.tag()));
    }
    let xb = data.get(1..l.saturating_add(1)).unwrap_or_default();
    let yb = data.get(l.saturating_add(1)..).unwrap_or_default();
    let (p, _) = curve.params();
    // xb and yb are element_len bytes, p's byte length: they fit p's
    // precision.
    let (Ok(x), Ok(y)) = (
        BoxedUint::from_be_slice(xb, p.bits_precision()),
        BoxedUint::from_be_slice(yb, p.bits_precision()),
    ) else {
        return Err(match curve {
            Curve::P256 => "invalid P256 element encoding".into(),
            c => format!("invalid {}Element encoding", c.tag()),
        });
    };
    if x >= p || y >= p {
        return Err(match curve {
            Curve::P256 => "invalid P256 element encoding".into(),
            c => format!("invalid {}Element encoding", c.tag()),
        });
    }
    if !on_curve(curve, &x, &y) {
        return Err(format!("{} point not on curve", curve.tag()));
    }
    Ok(PublicKey::Ecdsa {
        curve,
        point: data.to_vec(),
    })
}

/// [`parse_ecdsa`] for callers outside x509: `ecdsa.ParseUncompressedPublicKey`,
/// which is also `elliptic.Curve.IsOnCurve` of the NIST curves for an
/// `04 ‖ x ‖ y` of the curve's element length (x, y < p, on the curve).
/// mcp-gate: go-jose's EC JWK check.
pub fn parse_uncompressed_ecdsa(curve: Curve, data: &[u8]) -> Result<PublicKey, String> {
    parse_ecdsa(curve, data)
}

/// `ed25519.NewKeyFromSeed(seed).Public()`: the public key of a 32-byte
/// seed. mcp-gate: go-jose's Ed25519 private JWK check (`x` must match
/// `d`).
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// `sha1.Sum`. mcp-gate: go-jose's `x5t` thumbprint check.
pub fn sha1_sum(data: &[u8]) -> [u8; 20] {
    use sha2::Digest;
    sha1::Sha1::digest(data).into()
}

/// `parsePublicKey` (parser.go:309): `params` is the AlgorithmIdentifier
/// parameters' full bytes (empty when absent), `data` the right-aligned
/// subjectPublicKey.
pub(crate) fn parse_public_key(oid: &Oid, params: &[u8], data: &[u8]) -> Result<PublicKey, String> {
    let o = oid.0.as_slice();
    if o == OID_PUBLIC_KEY_RSA {
        if params != [5, 0] {
            return Err("x509: RSA key missing NULL parameters".into());
        }
        let mut der = Cbs(data);
        let Some(seq) = der.read_asn1(cbs::SEQUENCE) else {
            return Err("x509: invalid RSA public key".into());
        };
        let mut der = Cbs(seq);
        let Some(n) = der.read_big_int() else {
            return Err("x509: invalid RSA modulus".into());
        };
        let Some(e) = der.read_int64() else {
            return Err("x509: invalid RSA public exponent".into());
        };
        if n.sign() <= 0 {
            return Err("x509: RSA modulus is not a positive number".into());
        }
        if e <= 0 {
            return Err("x509: RSA public exponent is not a positive number".into());
        }
        return Ok(PublicKey::Rsa { n: n.magnitude, e });
    }
    if o == OID_PUBLIC_KEY_ECDSA {
        let mut pd = Cbs(params);
        let Some(curve_oid) = pd.read_oid() else {
            return Err("x509: invalid ECDSA parameters".into());
        };
        let Some(curve) = Curve::from_oid(&curve_oid) else {
            return Err("x509: unsupported elliptic curve".into());
        };
        return parse_ecdsa(curve, data);
    }
    if o == OID_PUBLIC_KEY_ED25519 {
        if !params.is_empty() {
            return Err("x509: Ed25519 key encoded with illegal parameters".into());
        }
        let Ok(k) = <[u8; 32]>::try_from(data) else {
            return Err("x509: wrong Ed25519 public key size".into());
        };
        return Ok(PublicKey::Ed25519(k));
    }
    let mldsa = [
        MlDsaParams::MlDsa44,
        MlDsaParams::MlDsa65,
        MlDsaParams::MlDsa87,
    ]
    .into_iter()
    .find(|m| oid.is(m.oid()));
    if let Some(m) = mldsa {
        if !params.is_empty() {
            return Err("x509: ML-DSA key encoded with illegal parameters".into());
        }
        if data.len() != m.public_key_len() {
            return Err("mldsa: invalid public key length".into());
        }
        return Ok(PublicKey::MlDsa {
            params: m,
            bytes: data.to_vec(),
        });
    }
    if o == OID_PUBLIC_KEY_DSA {
        let mut der = Cbs(data);
        let Some(y) = der.read_big_int() else {
            return Err("x509: invalid DSA public key".into());
        };
        let mut pd = Cbs(params);
        let Some(inner) = pd.read_asn1(cbs::SEQUENCE) else {
            return Err("x509: invalid DSA parameters".into());
        };
        let mut pd = Cbs(inner);
        let (Some(p), Some(q), Some(g)) = (pd.read_big_int(), pd.read_big_int(), pd.read_big_int())
        else {
            return Err("x509: invalid DSA parameters".into());
        };
        if y.sign() <= 0 || p.sign() <= 0 || q.sign() <= 0 || g.sign() <= 0 {
            return Err("x509: zero or negative DSA parameter".into());
        }
        return Ok(PublicKey::Dsa {
            p: p.magnitude,
            q: q.magnitude,
            g: g.magnitude,
            y: y.magnitude,
        });
    }
    // X25519 and the rest never get here: getPublicKeyAlgorithmFromOID
    // calls them Unknown and parsePublicKey is not run.
    Err("x509: unknown public key algorithm".into())
}

/// `MarshalPKIXPublicKey` (x509.go:160) of a parsed key (`None` = Go's
/// nil key).
pub fn marshal_pkix_public_key(key: Option<&PublicKey>) -> Result<Vec<u8>, String> {
    let (bytes, alg): (Vec<u8>, Vec<u8>) = match key {
        None => return Err("x509: unsupported public key type: <nil>".into()),
        Some(PublicKey::Rsa { n, e }) => {
            let mut body = der_uint(n);
            body.extend(super::der_int(*e));
            let mut ai = der_oid(OID_PUBLIC_KEY_RSA);
            ai.extend([5, 0]);
            (der_tlv(cbs::SEQUENCE, &body), ai)
        }
        Some(PublicKey::Ecdsa { curve, point }) => {
            let mut ai = der_oid(OID_PUBLIC_KEY_ECDSA);
            ai.extend(der_oid(curve.oid()));
            (point.clone(), ai)
        }
        Some(PublicKey::Ed25519(k)) => (k.to_vec(), der_oid(OID_PUBLIC_KEY_ED25519)),
        Some(PublicKey::MlDsa { params, bytes }) => (bytes.clone(), der_oid(params.oid())),
        Some(k @ PublicKey::Dsa { .. }) => {
            return Err(format!(
                "x509: unsupported public key type: {}",
                k.go_type()
            ))
        }
    };
    let mut bits = vec![0u8];
    bits.extend(bytes);
    let mut body = der_tlv(cbs::SEQUENCE, &alg);
    body.extend(der_tlv(cbs::BIT_STRING, &bits));
    Ok(der_tlv(cbs::SEQUENCE, &body))
}
