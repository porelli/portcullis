//! go-jose v4.1.9's `JSONWebKey.UnmarshalJSON` (jwk.go `unmarshalJSON`,
//! `rawJSONWebKey`, `byteBuffer`) and `JSONWebKeySet` as keyset.go reads
//! it: `encoding/json` over the set, each key through go-jose's own
//! (Go 1.6) decoder, then only the keys `IsPublic() && Valid()` kept.
//!
//! A key's error makes the whole set's `Unmarshal` fail (keyset.go answers
//! "not a JWK set"), so a private key is checked as Go checks it and then
//! dropped: RSA by go-jose's `p * q == n` and crypto/rsa's `Validate`
//! (fips140/rsa `checkPrivateKey`), EC by its lengths and the curve,
//! Ed25519 by its seed. An ML-DSA private key (`priv`) with the right
//! lengths can't be checked without an ML-DSA implementation: such a set
//! becomes the empty set ([`parse_jwks`]; deny-side, PORTING "Reviewed
//! exceptions" R7, pinned under `tests/vectors/accepted/`).
//!
//! The private members live in `Zeroizing` buffers and never reach an
//! error text or `Debug`.

use std::fmt;

use gocompat::base64;
use gocompat::json::{
    self, DecodeError, GoDecode, GoElem, JoseDecoder, Mode, RawMessage, Slice, UnmarshalOpts,
    Unmarshaler,
};
use gocompat::x509::{self, Curve, MlDsaParams, PublicKey};
use rsa::BoxedUint;
use sha2::Digest;
use zeroize::Zeroizing;

/// The decode error of an ML-DSA private key Rust can't check (R7).
pub(crate) const ERR_MLDSA_UNCHECKED: &str = "gocompat: ML-DSA private key not checked";

/// go-jose's `json.Unmarshal` (the Go 1.6 fork).
pub(crate) const JOSE16: UnmarshalOpts = UnmarshalOpts {
    mode: Mode::Jose16,
    use_number: false,
    max_depth: 0,
};

/// go-jose's `ErrUnsupportedKeyType`.
const ERR_UNSUPPORTED: &str = "go-jose/go-jose: unknown json web key type";

/// go-jose's `MaxRSAModulusBits`.
const MAX_RSA_MODULUS_BITS: u32 = 4096;

/// `*byteBuffer`'s `UnmarshalJSON` (encoding.go): a JSON string (go-jose's
/// decoder), "" = present and empty, else `base64.RawURLEncoding`
/// (lenient: CR / LF skipped, non-zero trailing bits accepted). `null` is
/// the field's nil pointer (`Option::None`), never this.
#[derive(Default)]
struct B64(Zeroizing<Vec<u8>>);

impl GoDecode for B64 {
    fn go_type() -> String {
        "jose.byteBuffer".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        // Never used with encoding/json: fail closed.
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        u.method_error("gocompat: jose.byteBuffer has no encoding/json decode".to_string());
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        // UnmarshalJSON(data): data is the value's bytes; its error stops
        // the decode (Go 1.6 literalStore / object: d.error).
        let mut raw = RawMessage::default();
        raw.decode_jose16(d)?;
        let raw = Zeroizing::new(raw.0.unwrap_or_default());
        let mut encoded = Zeroizing::new(String::new());
        // jose16: byteBuffer.UnmarshalJSON's json.Unmarshal(data, &encoded).
        json::unmarshal_opts(&raw, &mut *encoded, JOSE16)?;
        if encoded.is_empty() {
            self.0 = Zeroizing::new(Vec::new());
            return Ok(());
        }
        match base64::RAW_URL_LENIENT.decode_string(encoded.as_bytes()) {
            Ok(b) => {
                self.0 = Zeroizing::new(b);
                Ok(())
            }
            Err(e) => Err(DecodeError::Other(e.to_string())),
        }
    }
}

impl B64 {
    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

gocompat::go_struct! {
    decode:
    /// `rawJSONWebKey` (jwk.go), exact names (go-jose's decoder).
    #[derive(Default)]
    struct RawJwk: "jose.rawJSONWebKey", "rawJSONWebKey" {
        use_: String => "use,omitempty",
        kty: String => "kty,omitempty",
        kid: String => "kid,omitempty",
        crv: String => "crv,omitempty",
        alg: String => "alg,omitempty",
        k: Option<B64> => "k,omitempty",
        x: Option<B64> => "x,omitempty",
        y: Option<B64> => "y,omitempty",
        n: Option<B64> => "n,omitempty",
        e: Option<B64> => "e,omitempty",
        pub_: Option<B64> => "pub,omitempty",
        priv_: Option<B64> => "priv,omitempty",
        d: Option<B64> => "d,omitempty",
        p: Option<B64> => "p,omitempty",
        q: Option<B64> => "q,omitempty",
        dp: Option<B64> => "dp,omitempty",
        dq: Option<B64> => "dq,omitempty",
        qi: Option<B64> => "qi,omitempty",
        x5c: Slice<String> => "x5c,omitempty",
        x5u: String => "x5u,omitempty",
        x5t: String => "x5t,omitempty",
        x5t256: String => "x5t#S256,omitempty",
    }
}

/// An RSA public key: `n` big-endian without leading zeros, `e` in
/// [2, 2^63 − 1] (go-jose's `rsaPublicKey`).
#[derive(Clone)]
pub struct RsaKey {
    pub n: Vec<u8>,
    pub e: i64,
    /// The crate's key when Go's crypto/rsa would verify with it: `n`
    /// odd, 2048–4096 bits, `e` odd and at most 2^31 − 1 (fips140/rsa
    /// `checkPublicKey`; rsa 0.10 alone would take e up to 2^33 − 1).
    pub(crate) verifier: Option<rsa::PublicKey>,
}

impl RsaKey {
    /// `N.BitLen()`.
    pub fn bits(&self) -> u32 {
        bit_len(&self.n)
    }
}

/// An ECDSA public key on a NIST curve (coordinates at the curve's size).
#[derive(Clone)]
pub struct EcKey {
    pub curve: Curve,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
    /// The P-256 verifier (ES256 is P-256 only).
    pub(crate) verifier: Option<p256::ecdsa::VerifyingKey>,
}

/// A kept key's public material (Go's `%T`: `*rsa.PublicKey`,
/// `*ecdsa.PublicKey`, `ed25519.PublicKey`, `*mldsa.PublicKey`).
#[derive(Clone)]
pub enum Key {
    Rsa(RsaKey),
    Ec(EcKey),
    Ed25519([u8; 32]),
    MlDsa { params: MlDsaParams, bytes: Vec<u8> },
}

/// A kept `JSONWebKey`: public, valid.
#[derive(Clone)]
pub struct Jwk {
    pub kid: String,
    pub use_: String,
    pub alg: String,
    pub key: Key,
    /// `len(Certificates)`.
    pub certs: usize,
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.key {
            Key::Rsa(_) => "RSA",
            Key::Ec(_) => "EC",
            Key::Ed25519(_) => "Ed25519",
            Key::MlDsa { .. } => "ML-DSA",
        };
        f.debug_struct("Jwk")
            .field("kid", &self.kid)
            .field("use", &self.use_)
            .field("alg", &self.alg)
            .field("kty", &kind)
            .finish()
    }
}

/// The kept keys of a set, in the set's order.
#[derive(Clone, Debug, Default)]
pub struct KeySet {
    keys: Vec<Jwk>,
}

impl KeySet {
    pub fn keys(&self) -> &[Jwk] {
        &self.keys
    }

    /// keyset.go `find`: the first key with this kid, `use` "" or "sig",
    /// `alg` "" or `alg`, and RS256 on an RSA key of at least 2048 bits or
    /// ES256 on a P-256 key; its index.
    pub fn find_index(&self, kid: &str, alg: &str) -> Option<usize> {
        self.keys.iter().position(|k| {
            if k.kid != kid || !(k.use_.is_empty() || k.use_ == "sig") {
                return false;
            }
            if !(k.alg.is_empty() || k.alg == alg) {
                return false;
            }
            match &k.key {
                Key::Rsa(r) => alg == "RS256" && r.bits() >= 2048,
                Key::Ec(e) => alg == "ES256" && e.curve == Curve::P256,
                _ => false,
            }
        })
    }

    /// keyset.go `find`.
    pub fn find(&self, kid: &str, alg: &str) -> Option<&Jwk> {
        self.find_index(kid, alg).and_then(|i| self.keys.get(i))
    }
}

/// What `JSONWebKey.UnmarshalJSON` made of one key.
pub(crate) enum Parsed {
    /// `IsPublic() && Valid()`: kept.
    Public(Box<Jwk>),
    /// A private or symmetric key: valid, dropped from a set.
    Private,
}

/// One set element: `JSONWebKey.UnmarshalJSON` (pointer receiver, so v1
/// calls it for `null` too).
#[derive(Default)]
struct JwkElem(Option<Jwk>);

impl GoElem for JwkElem {
    // unsafe.Sizeof(jose.JSONWebKey{}) on 64-bit; growth only.
    const GO_SIZE: usize = 144;
    const GO_NOSCAN: bool = false;
}

impl GoDecode for JwkElem {
    fn go_type() -> String {
        "jose.JSONWebKey".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        let raw = Zeroizing::new(raw.0.unwrap_or_default());
        match parse_jwk(&raw, true) {
            Ok(Parsed::Public(k)) => self.0 = Some(*k),
            Ok(Parsed::Private) => self.0 = None,
            Err(e) => u.method_error(e),
        }
    }
}

gocompat::go_struct! {
    decode:
    /// `jose.JSONWebKeySet` under encoding/json (keyset.go `fetch`).
    #[derive(Default)]
    struct RawSet: "jose.JSONWebKeySet", "JSONWebKeySet" {
        keys: Slice<JwkElem> => "keys",
    }
}

/// keyset.go `fetch` after the size check: `json.Unmarshal(b, &set)`
/// (encoding/json) and the keys `IsPublic() && Valid()`. The error is
/// the decode's text (keyset.go answers "not a JWK set" for any).
///
/// A set whose first fault is an ML-DSA private key Rust can't check
/// (R7) is the EMPTY set: Go either keeps the set's public keys (a
/// matching pair) or refuses it and keeps the old set, so an empty set
/// verifies nothing either would not — it never keeps an old key Go
/// dropped, nor adds one Go refused.
pub fn parse_jwks(body: &[u8]) -> Result<KeySet, String> {
    let mut set = RawSet::default();
    // stdlib: the container; each key is go-jose's own decode (jose16).
    if let Err(e) = json::unmarshal_bytes(body, &mut set) {
        let text = e.text();
        if text == ERR_MLDSA_UNCHECKED {
            return Ok(KeySet::default());
        }
        return Err(text);
    }
    let keys = set
        .keys
        .into_vec()
        .into_iter()
        .filter_map(|k| k.0)
        .collect();
    Ok(KeySet { keys })
}

/// Go `big.Int.SetBytes(b).Bytes()`: leading zeros dropped.
fn trim(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&c| c != 0).unwrap_or(b.len());
    b.get(i..).unwrap_or_default()
}

/// `big.Int.BitLen()` of a big-endian magnitude.
fn bit_len(b: &[u8]) -> u32 {
    let t = trim(b);
    match t.first() {
        None => 0,
        Some(&top) => {
            let rest = u32::try_from(t.len().saturating_sub(1))
                .unwrap_or(u32::MAX)
                .saturating_mul(8);
            rest.saturating_add(8u32.saturating_sub(top.leading_zeros()))
        }
    }
}

/// The NIST curve of a JWK `crv` and its coordinate size (`curveSize` =
/// `dSize` for these three).
fn ec_curve(crv: &str) -> Option<(Curve, usize)> {
    match crv {
        "P-256" => Some((Curve::P256, 32)),
        "P-384" => Some((Curve::P384, 48)),
        "P-521" => Some((Curve::P521, 66)),
        _ => None,
    }
}

/// `ecPublicKey` / the public half of `ecPrivateKey`: lengths and
/// `IsOnCurve`.
fn ec_point(raw: &RawJwk, private: bool) -> Result<EcKey, String> {
    let Some((curve, size)) = ec_curve(&raw.crv) else {
        return Err(ERR_UNSUPPORTED.into());
    };
    let (Some(x), Some(y)) = (&raw.x, &raw.y) else {
        return Err("go-jose/go-jose: invalid EC key, missing x/y values".into());
    };
    if private && raw.d.is_none() {
        return Err("go-jose/go-jose: invalid EC private key, missing D value(s)".into());
    }
    if x.bytes().len() != size || y.bytes().len() != size {
        return Err("go-jose/go-jose: invalid EC key, wrong length for x or y".into());
    }
    if private {
        if let Some(d) = &raw.d {
            if d.bytes().len() != size {
                return Err("go-jose/go-jose: invalid EC private key, wrong length for d".into());
            }
        }
    }
    let mut point = Vec::with_capacity(size.saturating_mul(2).saturating_add(1));
    point.push(4u8);
    point.extend_from_slice(x.bytes());
    point.extend_from_slice(y.bytes());
    if x509::parse_uncompressed_ecdsa(curve, &point).is_err() {
        return Err("go-jose/go-jose: invalid EC key, X/Y are not on declared curve".into());
    }
    let verifier = if curve == Curve::P256 {
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()
    } else {
        None
    };
    Ok(EcKey {
        curve,
        x: x.bytes().to_vec(),
        y: y.bytes().to_vec(),
        verifier,
    })
}

/// go-jose's `rsaPublicKey`: n, e present; n at most 4096 bits; e an
/// int64 in [2, MaxInt].
fn rsa_public(raw: &RawJwk) -> Result<RsaKey, String> {
    let (Some(n), Some(e)) = (&raw.n, &raw.e) else {
        return Err("go-jose/go-jose: invalid RSA key, missing n/e values".into());
    };
    let n = trim(n.bytes()).to_vec();
    if bit_len(&n) > MAX_RSA_MODULUS_BITS {
        return Err(ERR_UNSUPPORTED.into());
    }
    let e = trim(e.bytes());
    let bad = || "go-jose/go-jose: invalid RSA key, bad e value".to_string();
    if e.len() > 8 {
        return Err(bad());
    }
    let mut buf = [0u8; 8];
    let start = 8usize.saturating_sub(e.len());
    if let Some(dst) = buf.get_mut(start..) {
        dst.copy_from_slice(e);
    }
    let ev = u64::from_be_bytes(buf);
    let ev = i64::try_from(ev).map_err(|_| bad())?;
    if ev < 2 {
        return Err(bad());
    }
    Ok(RsaKey {
        verifier: rsa_verifier(&n, ev),
        n,
        e: ev,
    })
}

/// The crate key Go's crypto/rsa would verify with (`checkPublicKey`:
/// n odd, e ≥ 2, e odd, e ≤ 2^31 − 1; the 2048-bit floor is keyset.go's
/// `find`, the 4096 cap go-jose's). Checked here, before the crate, whose
/// own exponent bound is 2^33 − 1.
fn rsa_verifier(n: &[u8], e: i64) -> Option<rsa::PublicKey> {
    let bits = bit_len(n);
    let n_odd = n.last().is_some_and(|b| b & 1 == 1);
    if !(2048..=MAX_RSA_MODULUS_BITS).contains(&bits) || !n_odd {
        return None;
    }
    if e < 2 || e & 1 == 0 || e > i64::from(i32::MAX) {
        return None;
    }
    let e = u64::try_from(e).ok()?;
    rsa::PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(n),
        BoxedUint::from(e),
        2048..=4096,
    )
    .ok()
}

/// The precision of the private-key checks: every operand is below
/// 2^4224 (n ≤ 4096 bits; larger members are refused by their bound first).
const PREC: u32 = 4224;
const PREC_BYTES: usize = 528;

fn bu(b: &[u8]) -> Option<BoxedUint> {
    BoxedUint::from_be_slice(trim(b), PREC).ok()
}

fn bu_u64(v: u64) -> Option<BoxedUint> {
    BoxedUint::from_be_slice(&v.to_be_bytes(), PREC).ok()
}

fn bits(x: &BoxedUint) -> u32 {
    x.bit_width_vartime()
}

fn is_zero(x: &BoxedUint) -> bool {
    bits(x) == 0
}

fn is_one(x: &BoxedUint) -> bool {
    bits(x) == 1
}

/// `x mod m` (m ≠ 0).
fn rem(x: &BoxedUint, m: &BoxedUint) -> Option<BoxedUint> {
    let nz = m.to_nz().into_option()?;
    Some(x.rem_vartime(&nz))
}

/// `x * y mod m` (m ≠ 0).
fn mul_mod(x: &BoxedUint, y: &BoxedUint, m: &BoxedUint) -> Option<BoxedUint> {
    let nz = m.to_nz().into_option()?;
    let xr = x.rem_vartime(&nz);
    let yr = y.rem_vartime(&nz);
    Some(xr.mul_mod(&yr, &nz))
}

/// `base^exp mod m` for odd m, at m's own precision (Go's bigmod `Exp`
/// works at the modulus' size too).
fn pow_mod(base: &BoxedUint, exp: &BoxedUint, m: &BoxedUint) -> Option<BoxedUint> {
    let prec = bits(m).max(64).div_ceil(64).saturating_mul(64);
    let at = |x: &BoxedUint| BoxedUint::from_be_slice(&x.to_be_bytes_trimmed_vartime(), prec).ok();
    let mm = at(m)?;
    let odd = mm.to_odd().into_option()?;
    let b = at(&rem(base, m)?)?;
    let e = at(exp)?;
    let r = b.pow_mod(&e, &odd);
    BoxedUint::from_be_slice(&r.to_be_bytes_trimmed_vartime(), PREC).ok()
}

/// The private members of an RSA JWK.
struct RsaPrivate<'a> {
    n: &'a [u8],
    e: i64,
    d: &'a [u8],
    p: &'a [u8],
    q: &'a [u8],
    crt: Option<(&'a [u8], &'a [u8], &'a [u8])>,
}

/// go-jose's `rsaPrivateKey` after `rsaPublicKey` (p and q's bit lengths,
/// `p * q == n`), then crypto/rsa's `PrivateKey.Validate` →
/// `precompute`: `NewPrivateKeyWithPrecomputation` when dp, dq and qi are
/// all present, else `NewPrivateKey` (fips140/rsa `newPrivateKey`), and
/// `checkPrivateKey`. True when Go keeps the key.
///
/// Go multiplies `e` unreduced modulo p − 1 and q − 1 (bigmod `Mul` on a
/// value `ExpandFor` didn't reduce); this reduces it first, which gives
/// the same product modulo p − 1. That matters only for tiny keys (p − 1
/// or q − 1 at most e ≤ 2^31 − 1, a modulus of at most ~62 bits): the
/// Task 7 review found no difference against Go's `Validate` on 3,800
/// such keys, and the oracle pins five (`rsa_private_tiny_*`).
fn rsa_private_ok(k: &RsaPrivate<'_>) -> bool {
    rsa_private_check(k).unwrap_or(false)
}

fn rsa_private_check(k: &RsaPrivate<'_>) -> Option<bool> {
    let (n_b, d_b, p_b, q_b) = (trim(k.n), trim(k.d), trim(k.p), trim(k.q));
    let n_bits = bit_len(n_b);
    // go-jose: p.BitLen()+q.BitLen() > n.BitLen()+1 || p*q != n.
    if p_b.len() > PREC_BYTES || q_b.len() > PREC_BYTES {
        return Some(false);
    }
    if bit_len(p_b).saturating_add(bit_len(q_b)) > n_bits.saturating_add(1) {
        return Some(false);
    }
    let (n, p, q) = (bu(n_b)?, bu(p_b)?, bu(q_b)?);
    if is_zero(&n) || is_zero(&p) {
        // p*q == n needs both non-zero (n = 0 then fails NewModulus).
        return Some(false);
    }
    let pnz = p.to_nz().into_option()?;
    let (quo, r) = n.div_rem_vartime(&pnz);
    if !is_zero(&r) || quo != q {
        return Some(false);
    }
    // bigmod.NewModulus(N, P, Q): each > 1. SetBytes(d, N): d < n.
    if bits(&n) < 2 || bits(&p) < 2 || bits(&q) < 2 {
        return Some(false);
    }
    if d_b.len() > PREC_BYTES {
        return Some(false);
    }
    let d = bu(d_b)?;
    if d >= n {
        return Some(false);
    }
    let one = bu_u64(1)?;
    let two = bu_u64(2)?;
    let three = bu_u64(3)?;
    let (dp, dq, qi) = match k.crt {
        Some((dp_b, dq_b, qi_b)) => {
            let (dp_b, dq_b, qi_b) = (trim(dp_b), trim(dq_b), trim(qi_b));
            if dp_b.len() > PREC_BYTES || dq_b.len() > PREC_BYTES || qi_b.len() > PREC_BYTES {
                return Some(false);
            }
            let qi = bu(qi_b)?;
            // SetBytes(qInv, p): qInv < p.
            if qi >= p {
                return Some(false);
            }
            (bu(dp_b)?, bu(dq_b)?, qi)
        }
        None => {
            // newPrivateKey: NewModulus(p−1), NewModulus(q−1) (> 1),
            // p odd (bigmod Exp), qInv = (q mod p)^(p−2) mod p.
            if p < three || q < three {
                return Some(false);
            }
            let pm1 = p.wrapping_sub(&one);
            let qm1 = q.wrapping_sub(&one);
            let dp = rem(&d, &pm1)?;
            let dq = rem(&d, &qm1)?;
            if p.as_odd_vartime().is_none() {
                return Some(false);
            }
            let qi = pow_mod(&q, &p.wrapping_sub(&two), &p)?;
            (dp, dq, qi)
        }
    };
    // checkPrivateKey → checkPublicKey: n odd, e ≥ 2, e odd, e ≤ 2^31 − 1.
    if n.as_odd_vartime().is_none() || k.e < 2 || k.e & 1 == 0 || k.e > i64::from(i32::MAX) {
        return Some(false);
    }
    // p < N, q < N; p*q ≡ 0 mod N.
    if p >= n || q >= n {
        return Some(false);
    }
    if !is_zero(&mul_mod(&p, &q, &n)?) {
        return Some(false);
    }
    let e = bu_u64(u64::try_from(k.e).ok()?)?;
    // NewModulus(p−1) (> 1), SetBytes(dP, p−1): dP < p−1, e·dP ≡ 1.
    if p < three || q < three {
        return Some(false);
    }
    let pm1 = p.wrapping_sub(&one);
    let qm1 = q.wrapping_sub(&one);
    if dp >= pm1 || !is_one(&mul_mod(&e, &dp, &pm1)?) {
        return Some(false);
    }
    if dq >= qm1 || !is_one(&mul_mod(&e, &dq, &qm1)?) {
        return Some(false);
    }
    // qInv · (q mod p) ≡ 1 mod p.
    if !is_one(&mul_mod(&rem(&q, &p)?, &qi, &p)?) {
        return Some(false);
    }
    // d mod (p−1) == dP, d mod (q−1) == dQ.
    if rem(&d, &pm1)? != dp || rem(&d, &qm1)? != dq {
        return Some(false);
    }
    // |p − q| > 2^(nlen/2 − 100), p ≠ q.
    let diff = match p.cmp(&q) {
        std::cmp::Ordering::Equal => return Some(false),
        std::cmp::Ordering::Greater => p.wrapping_sub(&q),
        std::cmp::Ordering::Less => q.wrapping_sub(&p),
    };
    let half = i64::from(n_bits / 2);
    if i64::from(bits(&diff)) <= half.saturating_sub(100) {
        return Some(false);
    }
    // d > 2^(nlen/2).
    if i64::from(bits(&d)) <= half {
        return Some(false);
    }
    Some(true)
}

/// go-jose's `weakEd25519PublicKeys` (jwk.go): the low-order points and
/// their non-canonical encodings.
fn ed25519_weak(x: &[u8; 32]) -> bool {
    const LISTED: [[u8; 32]; 4] = [
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x85,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
    ];
    if LISTED.contains(x) {
        return true;
    }
    let (first, last) = (x.first().copied(), x.last().copied());
    let (Some(first), Some(last)) = (first, last) else {
        return false;
    };
    let mid = x.get(1..31).unwrap_or_default();
    // 0 and 1 (identity), each with the sign bit set.
    if matches!(first, 0x00 | 0x01) && matches!(last, 0x00 | 0x80) && mid.iter().all(|&b| b == 0) {
        return true;
    }
    // p − 1, p, p + 1 (non-canonical), each with the sign bit set.
    matches!(first, 0xec..=0xee) && matches!(last, 0x7f | 0xff) && mid.iter().all(|&b| b == 0xff)
}

/// `validateEd25519PublicKey`.
fn ed25519_public(x: &[u8]) -> Result<[u8; 32], String> {
    let Ok(k) = <[u8; 32]>::try_from(x) else {
        return Err("go-jose/go-jose: invalid Ed25519 public key, wrong length for x".into());
    };
    if ed25519_weak(&k) {
        return Err("go-jose/go-jose: invalid Ed25519 public key, low-order point".into());
    }
    Ok(k)
}

/// `mldsaParamsFor` and the public key length `mldsa.NewPublicKey` checks.
fn mldsa_params(alg: &str) -> Option<(MlDsaParams, usize)> {
    match alg {
        "ML-DSA-44" => Some((MlDsaParams::MlDsa44, 1312)),
        "ML-DSA-65" => Some((MlDsaParams::MlDsa65, 1952)),
        "ML-DSA-87" => Some((MlDsaParams::MlDsa87, 2592)),
        _ => None,
    }
}

/// go-jose's `parseCertificateChain`: standard base64 (CR / LF skipped),
/// then `x509.ParseCertificate`.
pub(crate) fn parse_chain(chain: &[String]) -> Result<Vec<x509::Cert>, String> {
    chain
        .iter()
        .map(|c| {
            let der = base64::std_decode(c.as_bytes()).map_err(|e| e.to_string())?;
            x509::parse_certificate(&der)
        })
        .collect()
}

/// `hex.DecodeString`.
fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    };
    s.chunks(2)
        .map(|p| match p {
            [h, l] => Some(val(*h)?.wrapping_mul(16).wrapping_add(val(*l)?)),
            _ => None,
        })
        .collect()
}

/// An `x5t` / `x5t#S256` member: RawURL base64, a hex form of twice the
/// digest size decoded once more; empty or exactly the digest size.
fn thumbprint(s: &str, size: usize, name: &str) -> Result<Vec<u8>, String> {
    let mut b = base64::RAW_URL_LENIENT
        .decode_string(s.as_bytes())
        .map_err(|_| format!("go-jose/go-jose: invalid JWK, {name} header has invalid encoding"))?;
    if b.len() == size.saturating_mul(2) {
        b = hex_decode(&b)
            .ok_or_else(|| format!("go-jose/go-jose: invalid JWK, unable to hex decode {name}"))?;
    }
    if !b.is_empty() && b.len() != size {
        return Err(format!(
            "go-jose/go-jose: invalid JWK, {name} header is of incorrect size"
        ));
    }
    Ok(b)
}

/// `JSONWebKey.unmarshalJSON(data, allowPrivate)`.
pub(crate) fn parse_jwk(data: &[u8], allow_private: bool) -> Result<Parsed, String> {
    let mut raw = RawJwk::default();
    // jose16: JSONWebKey.UnmarshalJSON's json.Unmarshal(data, &raw).
    json::unmarshal_opts(data, &mut raw, JOSE16).map_err(|e| e.text())?;
    let has_private = raw.k.is_some()
        || raw.d.is_some()
        || raw.p.is_some()
        || raw.q.is_some()
        || raw.dp.is_some()
        || raw.dq.is_some()
        || raw.qi.is_some()
        || raw.priv_.is_some();
    if !allow_private && has_private {
        return Err("go-jose/go-jose: JWK contains private parameters".into());
    }
    let certs = parse_chain(raw.x5c.as_slice())
        .map_err(|e| format!("go-jose/go-jose: failed to unmarshal x5c field: {e}"))?;
    let cert_pub: Option<&PublicKey> = certs.first().and_then(|c| c.public_key.as_ref());

    // (the key if public, the public half to compare with the leaf)
    let (key, key_pub): (Option<Option<Key>>, Option<PublicKey>) = match raw.kty.as_str() {
        "EC" => {
            let private = raw.d.is_some();
            let ec = ec_point(&raw, private)?;
            let mut point = vec![4u8];
            point.extend_from_slice(&ec.x);
            point.extend_from_slice(&ec.y);
            let pubk = PublicKey::Ecdsa {
                curve: ec.curve,
                point,
            };
            if private {
                (Some(None), Some(pubk))
            } else {
                (Some(Some(Key::Ec(ec))), Some(pubk))
            }
        }
        "RSA" => {
            if raw.d.is_some() {
                let (true, true, Some(d), Some(p), Some(q)) =
                    (raw.n.is_some(), raw.e.is_some(), &raw.d, &raw.p, &raw.q)
                else {
                    return Err("go-jose/go-jose: invalid RSA private key, missing value(s)".into());
                };
                let pubk = rsa_public(&raw)?;
                let crt = match (&raw.dp, &raw.dq, &raw.qi) {
                    (Some(dp), Some(dq), Some(qi)) => Some((dp.bytes(), dq.bytes(), qi.bytes())),
                    _ => None,
                };
                let ok = rsa_private_ok(&RsaPrivate {
                    n: &pubk.n,
                    e: pubk.e,
                    d: d.bytes(),
                    p: p.bytes(),
                    q: q.bytes(),
                    crt,
                });
                if !ok {
                    return Err("crypto/rsa: invalid private key".into());
                }
                (
                    Some(None),
                    Some(PublicKey::Rsa {
                        n: pubk.n,
                        e: pubk.e,
                    }),
                )
            } else {
                let pubk = rsa_public(&raw)?;
                let cmp = PublicKey::Rsa {
                    n: pubk.n.clone(),
                    e: pubk.e,
                };
                (Some(Some(Key::Rsa(pubk))), Some(cmp))
            }
        }
        "oct" => {
            if !certs.is_empty() {
                return Err(
                    "go-jose/go-jose: invalid JWK, found 'oct' (symmetric) key with cert chain"
                        .into(),
                );
            }
            if raw.k.is_none() {
                return Err("go-jose/go-jose: invalid OCT (symmetric) key, missing k value".into());
            }
            (Some(None), None)
        }
        "OKP" if raw.crv == "Ed25519" => {
            if let Some(d) = &raw.d {
                let Some(x) = &raw.x else {
                    return Err(
                        "go-jose/go-jose: invalid Ed25519 private key, missing X value(s)".into(),
                    );
                };
                let x = ed25519_public(x.bytes())?;
                let Ok(seed) = <&[u8; 32]>::try_from(d.bytes()) else {
                    return Err(
                        "go-jose/go-jose: invalid Ed25519 private key, wrong length for d".into(),
                    );
                };
                if x509::ed25519_public_from_seed(seed) != x {
                    return Err(
                        "go-jose/go-jose: invalid Ed25519 private key, x does not match d".into(),
                    );
                }
                (Some(None), Some(PublicKey::Ed25519(x)))
            } else {
                let Some(x) = &raw.x else {
                    return Err("go-jose/go-jose: invalid Ed key, missing x value".into());
                };
                let x = ed25519_public(x.bytes())?;
                (Some(Some(Key::Ed25519(x))), Some(PublicKey::Ed25519(x)))
            }
        }
        "AKP" => {
            let Some((params, len)) = mldsa_params(&raw.alg) else {
                return Err(ERR_UNSUPPORTED.into());
            };
            let Some(pubb) = &raw.pub_ else {
                return Err(ERR_UNSUPPORTED.into());
            };
            if let Some(priv_) = &raw.priv_ {
                if priv_.bytes().len() != 32 {
                    return Err("go-jose/go-jose: invalid ML-DSA private key".into());
                }
                // A pub of the wrong length never equals the derived one.
                if pubb.bytes().len() != len {
                    return Err(
                        "go-jose/go-jose: invalid ML-DSA key, pub does not match the public key derived from priv"
                            .into(),
                    );
                }
                // R7: no ML-DSA key derivation to compare pub with (Go
                // accepts a matching pair, refuses the set otherwise).
                return Err(ERR_MLDSA_UNCHECKED.into());
            }
            if pubb.bytes().len() != len {
                return Err("go-jose/go-jose: invalid ML-DSA public key".into());
            }
            let pubk = PublicKey::MlDsa {
                params,
                bytes: pubb.bytes().to_vec(),
            };
            if let Some(c) = cert_pub {
                if *c != pubk {
                    return Err("go-jose/go-jose: invalid JWK, public keys in key and x5c fields do not match".into());
                }
            }
            // keyPub = certPub: the generic check only needs a leaf key.
            (
                Some(Some(Key::MlDsa {
                    params,
                    bytes: pubb.bytes().to_vec(),
                })),
                cert_pub.cloned(),
            )
        }
        "" => return Err("go-jose/go-jose: missing json web key type".into()),
        _ => (None, None),
    };
    let Some(key) = key else {
        return Err(ERR_UNSUPPORTED.into());
    };
    if !certs.is_empty() {
        match (cert_pub, &key_pub) {
            (Some(c), Some(k)) if c == k => {}
            _ => {
                return Err(
                    "go-jose/go-jose: invalid JWK, public keys in key and x5c fields do not match"
                        .into(),
                )
            }
        }
    }
    if !raw.x5u.is_empty() {
        gocompat::url::parse(raw.x5u.as_bytes())
            .map_err(|e| format!("go-jose/go-jose: invalid JWK, x5u header is invalid URL: {e}"))?;
    }
    let t1 = thumbprint(&raw.x5t, 20, "x5t")?;
    let t256 = thumbprint(&raw.x5t256, 32, "x5t#S256")?;
    if let Some(leaf) = certs.first() {
        if !t1.is_empty() && x509::sha1_sum(&leaf.raw).as_slice() != t1.as_slice() {
            return Err(
                "go-jose/go-jose: invalid JWK, x5c thumbprint does not match x5t value".into(),
            );
        }
        if !t256.is_empty() && sha2::Sha256::digest(&leaf.raw).as_slice() != t256.as_slice() {
            return Err(
                "go-jose/go-jose: invalid JWK, x5c thumbprint does not match x5t#S256 value".into(),
            );
        }
    }
    Ok(match key {
        Some(key) => Parsed::Public(Box::new(Jwk {
            kid: raw.kid,
            use_: raw.use_,
            alg: raw.alg,
            key,
            certs: certs.len(),
        })),
        None => Parsed::Private,
    })
}
