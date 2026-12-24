//! The agent scrape's certificate gate: a strict DER reading of the
//! certificates (server-sent, the node CA file's and the link.control
//! leaf) and Go 1.27.4's `x509.Certificate.Verify` rules over the one
//! chain they can form (wg/PORTING.md "Agent TLS": `agent-tls-*` classes).
//!
//! The rule is one-way: a certificate or chain this module accepts is one
//! Go accepts. Where Go's acceptance is wider than a short reading can
//! follow, this module refuses (deny side):
//! - [`parse`] accepts a subset of what `x509.ParseCertificate` accepts:
//!   DER with minimal lengths, version 3, a positive serial, the same
//!   inner / outer signature algorithm, names of PrintableString /
//!   UTF8String / IA5String values, Go's time formats (seconds, `Z`),
//!   no unique ids, P-256 / P-384 / RSA (2048–8192 bits, e ≤ 2^31 − 1) /
//!   Ed25519 keys, and a fixed set of extensions, each read in full;
//!   critical only KU / BC / SAN / EKU; never name constraints or policy
//!   mappings / inhibitAnyPolicy, policy constraints only on an anchor
//!   (Go ignores an anchor's policies).
//! - [`chain`] builds the only chain the certificates allow (subjects
//!   unique among the server's intermediates and the anchors, so every
//!   issuer has at most one candidate, and Go's chain building finds the
//!   same one), refuses a server certificate that isn't on it, and applies
//!   Go's `isValid` / `CheckSignatureFrom` constraint checks, the server
//!   EKU rule and `VerifyHostname`. Signatures are webpki's (the caller
//!   runs rustls' verifier on exactly this chain).

/// A DER element: (tag, content, the whole element).
type Tlv<'a> = (u8, &'a [u8], &'a [u8]);

struct Der<'a> {
    b: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(b: &'a [u8]) -> Der<'a> {
        Der { b }
    }

    fn empty(&self) -> bool {
        self.b.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.b.first().copied()
    }

    /// One element with minimal DER length (low tag numbers only).
    fn any(&mut self) -> Option<Tlv<'a>> {
        let (&tag, rest) = self.b.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&l0, rest) = rest.split_first()?;
        let (len, rest) = if l0 < 0x80 {
            (usize::from(l0), rest)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let lb = rest.get(..n)?;
            if lb.first() == Some(&0) {
                return None;
            }
            let mut len = 0usize;
            for &b in lb {
                len = len.checked_mul(256)?.checked_add(usize::from(b))?;
            }
            if len < 0x80 {
                return None;
            }
            (len, rest.get(n..)?)
        };
        let content = rest.get(..len)?;
        let hdr = self.b.len().checked_sub(rest.len())?;
        let whole = self.b.get(..hdr.checked_add(len)?)?;
        self.b = rest.get(len..)?;
        Some((tag, content, whole))
    }

    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (t, c, _) = self.any()?;
        (t == tag).then_some(c)
    }

    fn expect_whole(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (t, _, w) = self.any()?;
        (t == tag).then_some(w)
    }

    fn optional(&mut self, tag: u8) -> Option<Option<&'a [u8]>> {
        if self.peek_tag() == Some(tag) {
            Some(Some(self.expect(tag)?))
        } else {
            Some(None)
        }
    }
}

const SEQ: u8 = 0x30;
const SET: u8 = 0x31;
const INT: u8 = 0x02;
const BITS: u8 = 0x03;
const OCTETS: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const BOOL: u8 = 0x01;
const UTF8: u8 = 0x0c;
const PRINTABLE: u8 = 0x13;
const IA5: u8 = 0x16;
const UTCTIME: u8 = 0x17;
const GENTIME: u8 = 0x18;

/// An OID's content, checked (minimal arcs, at least two).
fn valid_oid(c: &[u8]) -> bool {
    if c.is_empty() || c.last().is_some_and(|b| b & 0x80 != 0) {
        return false;
    }
    let mut start = true;
    for &b in c {
        if start && b == 0x80 {
            return false;
        }
        start = b & 0x80 == 0;
    }
    true
}

fn oid<'a>(d: &mut Der<'a>) -> Option<&'a [u8]> {
    let c = d.expect(OID)?;
    valid_oid(c).then_some(c)
}

/// A positive minimal INTEGER's magnitude.
fn positive_int(c: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = c.split_first()?;
    if first & 0x80 != 0 {
        return None;
    }
    if first == 0 {
        match rest.first() {
            None => return None,
            Some(b) if b & 0x80 == 0 => return None,
            Some(_) => return Some(rest),
        }
    }
    Some(c)
}

/// A non-negative minimal INTEGER that fits a u64.
fn small_uint(c: &[u8]) -> Option<u64> {
    let (&first, rest) = c.split_first()?;
    if first & 0x80 != 0 || (first == 0 && rest.first().is_some_and(|b| b & 0x80 == 0)) {
        return None;
    }
    if c.len() > 8 {
        return None;
    }
    let mut v = 0u64;
    for &b in c {
        v = v.checked_mul(256)?.checked_add(u64::from(b))?;
    }
    Some(v)
}

/// A BIT STRING's content with cryptobyte's padding rule: (bits, unused).
fn bit_string(c: &[u8]) -> Option<(&[u8], u8)> {
    let (&pad, bits) = c.split_first()?;
    if pad > 7 || (bits.is_empty() && pad != 0) {
        return None;
    }
    if let Some(&last) = bits.last() {
        let mask = (1u8 << pad).wrapping_sub(1);
        if last & mask != 0 {
            return None;
        }
    }
    Some((bits, pad))
}

// OIDs (content bytes).
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// sha256 / sha384 / sha512 WithRSAEncryption (null params).
const OID_RSA_SIGS: [&[u8]; 3] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d],
];
/// ecdsa-with-SHA256 / SHA384 / SHA512 (no params).
const OID_ECDSA_SIGS: [&[u8]; 3] = [
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
];
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const OID_EKU_SERVER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// The key a certificate holds (the kinds [`parse`] accepts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    P384,
    Rsa,
    Ed25519,
}

/// What the gate reads of a certificate.
#[derive(Debug, Clone)]
pub struct Cert<'a> {
    pub der: &'a [u8],
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub key: KeyKind,
    /// The subjectPublicKey BIT STRING's bytes.
    pub public_key: &'a [u8],
    /// BasicConstraints: Some(cA) when present.
    pub ca: Option<bool>,
    pub max_path_len: Option<u64>,
    /// KeyUsage present, and its keyCertSign bit.
    pub key_usage: Option<bool>,
    /// The EKU OIDs when the extension is present.
    pub eku: Option<Vec<&'a [u8]>>,
    pub dns_names: Vec<&'a [u8]>,
    /// policyConstraints present (refused off an anchor).
    pub policy_constraints: bool,
}

/// Go time formats with the roundtrip check: (seconds since the epoch).
fn parse_time(tag: u8, c: &[u8]) -> Option<i64> {
    let digits = |s: &[u8]| -> Option<i64> {
        let mut v = 0i64;
        for &b in s {
            if !b.is_ascii_digit() {
                return None;
            }
            v = v
                .checked_mul(10)?
                .checked_add(i64::from(b.checked_sub(b'0')?))?;
        }
        Some(v)
    };
    let (year, rest) = match tag {
        UTCTIME => {
            if c.len() != 13 {
                return None;
            }
            let yy = digits(c.get(..2)?)?;
            let century: i64 = if yy < 50 { 2000 } else { 1900 };
            (century.checked_add(yy)?, c.get(2..)?)
        }
        GENTIME => {
            if c.len() != 15 {
                return None;
            }
            (digits(c.get(..4)?)?, c.get(4..)?)
        }
        _ => return None,
    };
    if rest.get(10) != Some(&b'Z') {
        return None;
    }
    let mo = digits(rest.get(0..2)?)?;
    let d = digits(rest.get(2..4)?)?;
    let h = digits(rest.get(4..6)?)?;
    let mi = digits(rest.get(6..8)?)?;
    let s = digits(rest.get(8..10)?)?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let max_d = *mdays.get(usize::try_from(mo.checked_sub(1)?).ok()?)?;
    if !(1..=max_d).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    // days_from_civil (Howard Hinnant).
    let y = if mo <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = if mo > 2 {
        mo.checked_sub(3)?
    } else {
        mo.checked_add(9)?
    };
    let doy = (153i64.checked_mul(mp)?.checked_add(2)?)
        .checked_div(5)?
        .checked_add(d)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.checked_div(4)?)?
        .checked_sub(yoe.checked_div(100)?)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(h.checked_mul(3600)?)?
        .checked_add(mi.checked_mul(60)?)?
        .checked_add(s)
}

/// A Name: RDNs of non-empty SETs of {OID, string}.
fn valid_name(c: &[u8]) -> bool {
    let check = || -> Option<()> {
        let mut d = Der::new(c);
        while !d.empty() {
            let set = d.expect(SET)?;
            let mut s = Der::new(set);
            if s.empty() {
                return None;
            }
            while !s.empty() {
                let atv = s.expect(SEQ)?;
                let mut a = Der::new(atv);
                oid(&mut a)?;
                let (tag, v, _) = a.any()?;
                let ok = match tag {
                    PRINTABLE => v
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b)),
                    UTF8 => std::str::from_utf8(v).is_ok(),
                    IA5 => v.is_ascii(),
                    _ => false,
                };
                if !ok || !a.empty() {
                    return None;
                }
            }
        }
        Some(())
    };
    check().is_some()
}

/// The key of an SPKI: (kind, public key bytes).
fn parse_spki(c: &[u8]) -> Option<(KeyKind, &[u8])> {
    let mut d = Der::new(c);
    let alg = d.expect(SEQ)?;
    let (bits, pad) = bit_string(d.expect(BITS)?)?;
    if !d.empty() || pad != 0 {
        return None;
    }
    let mut a = Der::new(alg);
    let o = oid(&mut a)?;
    let kind = if o == OID_EC {
        let curve = oid(&mut a)?;
        let (kind, len) = if curve == OID_P256 {
            (KeyKind::P256, 65)
        } else if curve == OID_P384 {
            (KeyKind::P384, 97)
        } else {
            return None;
        };
        if bits.len() != len || bits.first() != Some(&4) {
            return None;
        }
        kind
    } else if o == OID_RSA {
        if a.expect(NULL)? != b"" {
            return None;
        }
        let mut k = Der::new(bits);
        let mut rsa = Der::new(k.expect(SEQ)?);
        if !k.empty() {
            return None;
        }
        let n = positive_int(rsa.expect(INT)?)?;
        let e = small_uint(rsa.expect(INT)?)?;
        if !rsa.empty() {
            return None;
        }
        let nbits = n
            .len()
            .checked_mul(8)?
            .checked_sub(usize::try_from(n.first()?.leading_zeros()).ok()?)?;
        if !(2048..=8192).contains(&nbits) || e < 3 || e % 2 == 0 || e > (1 << 31) - 1 {
            return None;
        }
        KeyKind::Rsa
    } else if o == OID_ED25519 {
        if bits.len() != 32 {
            return None;
        }
        KeyKind::Ed25519
    } else {
        return None;
    };
    a.empty().then_some((kind, bits))
}

/// A whole SubjectPublicKeyInfo's key (rustls' `SigningKey::public_key`).
pub fn spki_key(der: &[u8]) -> Option<(KeyKind, &[u8])> {
    let mut d = Der::new(der);
    let c = d.expect(SEQ)?;
    if !d.empty() {
        return None;
    }
    parse_spki(c)
}

/// A signature AlgorithmIdentifier webpki-ring and Go both verify.
fn valid_sig_alg(c: &[u8]) -> bool {
    let check = || -> Option<()> {
        let mut a = Der::new(c);
        let o = oid(&mut a)?;
        if OID_ECDSA_SIGS.contains(&o) || o == OID_ED25519 {
            return a.empty().then_some(());
        }
        if OID_RSA_SIGS.contains(&o) {
            a.expect(NULL)?;
            return a.empty().then_some(());
        }
        if o == OID_RSA_PSS {
            // Its parameters: webpki matches them byte for byte; Go checks
            // them too. Any well-formed SEQUENCE here.
            a.expect(SEQ)?;
            return a.empty().then_some(());
        }
        None
    };
    check().is_some()
}

fn general_names<'a>(c: &'a [u8], dns: &mut Vec<&'a [u8]>) -> Option<usize> {
    let mut d = Der::new(c);
    let mut n = 0usize;
    while !d.empty() {
        let (tag, v, _) = d.any()?;
        match tag {
            // rfc822Name, dNSName
            0x81 | 0x82 => {
                if !v.is_ascii() {
                    return None;
                }
                if tag == 0x82 {
                    dns.push(v);
                }
            }
            // iPAddress
            0x87 => {
                if v.len() != 4 && v.len() != 16 {
                    return None;
                }
            }
            _ => return None,
        }
        n = n.checked_add(1)?;
    }
    Some(n)
}

/// `x509.ParseCertificate`, refusing more (module doc).
pub fn parse(der: &[u8]) -> Option<Cert<'_>> {
    let mut top = Der::new(der);
    let cert = top.expect(SEQ)?;
    if !top.empty() {
        return None;
    }
    let mut c = Der::new(cert);
    let tbs = c.expect(SEQ)?;
    let outer_alg = c.expect_whole(SEQ)?;
    let (_, sig_pad) = bit_string(c.expect(BITS)?)?;
    if !c.empty() || sig_pad != 0 {
        return None;
    }
    let mut t = Der::new(tbs);
    let mut v = Der::new(t.expect(0xa0)?);
    if v.expect(INT)? != [2] || !v.empty() {
        return None;
    }
    positive_int(t.expect(INT)?)?;
    let inner_alg = t.expect_whole(SEQ)?;
    if inner_alg != outer_alg {
        return None;
    }
    let alg_content = Der::new(inner_alg).expect(SEQ)?;
    if !valid_sig_alg(alg_content) {
        return None;
    }
    let issuer = t.expect_whole(SEQ)?;
    let mut val = Der::new(t.expect(SEQ)?);
    let (nbt, nbc, _) = val.any()?;
    let (nat, nac, _) = val.any()?;
    if !val.empty() {
        return None;
    }
    let not_before = parse_time(nbt, nbc)?;
    let not_after = parse_time(nat, nac)?;
    let subject = t.expect_whole(SEQ)?;
    for n in [issuer, subject] {
        if !valid_name(Der::new(n).expect(SEQ)?) {
            return None;
        }
    }
    let (key, public_key) = parse_spki(t.expect(SEQ)?)?;
    let exts = t.expect(0xa3)?;
    if !t.empty() {
        return None;
    }
    let mut out = Cert {
        der,
        issuer,
        subject,
        not_before,
        not_after,
        key,
        public_key,
        ca: None,
        max_path_len: None,
        key_usage: None,
        eku: None,
        dns_names: Vec::new(),
        policy_constraints: false,
    };
    let mut e = Der::new(exts);
    let mut list = Der::new(e.expect(SEQ)?);
    if !e.empty() || list.empty() {
        return None;
    }
    let mut seen: Vec<&[u8]> = Vec::new();
    while !list.empty() {
        let mut x = Der::new(list.expect(SEQ)?);
        let id = oid(&mut x)?;
        let critical = match x.optional(BOOL)? {
            None => false,
            Some([0xff]) => true,
            Some(_) => return None,
        };
        let value = x.expect(OCTETS)?;
        if !x.empty() || seen.contains(&id) {
            return None;
        }
        seen.push(id);
        ext(&mut out, id, critical, value)?;
    }
    Some(out)
}

/// One extension (2.5.29.x and AIA; others non-critical are skipped).
fn ext<'a>(out: &mut Cert<'a>, id: &[u8], critical: bool, v: &'a [u8]) -> Option<()> {
    let mut d = Der::new(v);
    let rest_empty = |d: &Der<'_>| d.empty().then_some(());
    match id {
        // keyUsage
        [0x55, 0x1d, 0x0f] => {
            let (bits, _) = bit_string(d.expect(BITS)?)?;
            rest_empty(&d)?;
            let first = bits.first().copied().unwrap_or(0);
            out.key_usage = Some(first & 0x04 != 0);
        }
        // basicConstraints
        [0x55, 0x1d, 0x13] => {
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            let ca = match s.optional(BOOL)? {
                None => false,
                Some([0xff]) => true,
                Some(_) => return None,
            };
            if let Some(n) = s.optional(INT)? {
                out.max_path_len = Some(small_uint(n)?);
            }
            rest_empty(&s)?;
            out.ca = Some(ca);
        }
        // subjectAltName
        [0x55, 0x1d, 0x11] => {
            let names = d.expect(SEQ)?;
            rest_empty(&d)?;
            if general_names(names, &mut out.dns_names)? == 0 {
                return None;
            }
        }
        // extKeyUsage
        [0x55, 0x1d, 0x25] => {
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            let mut ekus = Vec::new();
            while !s.empty() {
                ekus.push(oid(&mut s)?);
            }
            out.eku = Some(ekus);
        }
        // subjectKeyIdentifier
        [0x55, 0x1d, 0x0e] => {
            if critical {
                return None;
            }
            d.expect(OCTETS)?;
            rest_empty(&d)?;
        }
        // authorityKeyIdentifier: keyIdentifier only
        [0x55, 0x1d, 0x23] => {
            if critical {
                return None;
            }
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            s.optional(0x80)?;
            rest_empty(&s)?;
        }
        // cRLDistributionPoints: fullName URIs only
        [0x55, 0x1d, 0x1f] => {
            if critical {
                return None;
            }
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            while !s.empty() {
                let mut dp = Der::new(s.expect(SEQ)?);
                let mut name = Der::new(dp.expect(0xa0)?);
                rest_empty(&dp)?;
                let mut full = Der::new(name.expect(0xa0)?);
                rest_empty(&name)?;
                if full.empty() {
                    return None;
                }
                while !full.empty() {
                    if !full.expect(0x86)?.is_ascii() {
                        return None;
                    }
                }
            }
        }
        // certificatePolicies: distinct OIDs, any qualifiers SEQUENCE
        [0x55, 0x1d, 0x20] => {
            if critical {
                return None;
            }
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            let mut ids: Vec<&[u8]> = Vec::new();
            while !s.empty() {
                let mut pi = Der::new(s.expect(SEQ)?);
                let o = oid(&mut pi)?;
                if ids.contains(&o) {
                    return None;
                }
                ids.push(o);
                pi.optional(SEQ)?;
                rest_empty(&pi)?;
            }
        }
        // policyConstraints (critical or not: Go handles it): on an anchor
        // only (the chain refuses it on a server certificate).
        [0x55, 0x1d, 0x24] => {
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            if let Some(n) = s.optional(0x80)? {
                small_uint(n)?;
            }
            if let Some(n) = s.optional(0x81)? {
                small_uint(n)?;
            }
            rest_empty(&s)?;
            out.policy_constraints = true;
        }
        // nameConstraints, policyMappings, inhibitAnyPolicy and every other
        // 2.5.29 extension: refused.
        [0x55, 0x1d, ..] => return None,
        _ if id == OID_AIA => {
            if critical {
                return None;
            }
            let mut s = Der::new(d.expect(SEQ)?);
            rest_empty(&d)?;
            while !s.empty() {
                let mut ad = Der::new(s.expect(SEQ)?);
                oid(&mut ad)?;
                if !ad.expect(0x86)?.is_ascii() {
                    return None;
                }
                rest_empty(&ad)?;
            }
        }
        _ => {
            if critical {
                return None;
            }
        }
    }
    Some(())
}

/// Go `matchHostnames(pattern, host)` (lowercase ASCII; `*` only as the
/// whole first label; the host's one trailing dot dropped).
fn match_hostnames(pattern: &[u8], host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    let pp: Vec<&[u8]> = pattern.split(|&c| c == b'.').collect();
    let hp: Vec<&[u8]> = host.as_bytes().split(|&c| c == b'.').collect();
    if pp.len() != hp.len() {
        return false;
    }
    pp.iter()
        .zip(hp.iter())
        .enumerate()
        .all(|(i, (p, h))| (i == 0 && *p == b"*") || p == h)
}

/// The longest chain the gate builds (leaf, up to 4 intermediates).
pub const MAX_INTERMEDIATES: usize = 4;

/// Go's `Verify` for a TLS server (`DNSName`, `ExtKeyUsageServerAuth`)
/// over the only chain `sent` (leaf first) and `anchors` form: the
/// chain's intermediates (DER, leaf excluded, anchor excluded) and its
/// anchor's index, or None. `now_ns`: Unix nanoseconds.
pub fn chain<'a>(
    sent: &[Cert<'a>],
    anchors: &[Cert<'a>],
    host: &str,
    now_ns: i128,
) -> Option<(Vec<&'a [u8]>, usize)> {
    let (leaf, rest) = sent.split_first()?;
    if rest.len() > MAX_INTERMEDIATES.saturating_add(1) {
        return None;
    }
    // A sent copy of an anchor is the anchor.
    let inters: Vec<&Cert<'a>> = rest
        .iter()
        .filter(|c| !anchors.iter().any(|a| a.der == c.der))
        .collect();
    if anchors.iter().any(|a| a.der == leaf.der) {
        return None;
    }
    // Walk up by issuer == subject; every issuer name must have exactly
    // one candidate among the anchors and the intermediates, so Go's
    // chain building can only find this chain.
    let mut path: Vec<&Cert<'a>> = vec![leaf];
    let anchor = loop {
        let cur = *path.last()?;
        let roots: Vec<usize> = anchors
            .iter()
            .enumerate()
            .filter(|(_, a)| a.subject == cur.issuer)
            .map(|(i, _)| i)
            .collect();
        let mids: Vec<&Cert<'a>> = inters
            .iter()
            .copied()
            .filter(|c| c.subject == cur.issuer)
            .collect();
        if roots.len().saturating_add(mids.len()) != 1 {
            return None;
        }
        if let Some(&i) = roots.first() {
            break i;
        }
        let next = *mids.first()?;
        if path.iter().any(|p| p.der == next.der) || path.len() > MAX_INTERMEDIATES {
            return None;
        }
        path.push(next);
    };
    // Every sent certificate is on the chain.
    if inters.iter().any(|c| !path.iter().any(|p| p.der == c.der)) {
        return None;
    }
    let root = anchors.get(anchor)?;
    let mut full: Vec<&Cert<'a>> = path.clone();
    full.push(root);
    let valid_at = |c: &Cert<'_>| {
        let nb = i128::from(c.not_before).saturating_mul(1_000_000_000);
        let na = i128::from(c.not_after).saturating_mul(1_000_000_000);
        nb <= now_ns && now_ns <= na
    };
    for (k, c) in full.iter().enumerate() {
        if !valid_at(c) {
            return None;
        }
        // Policy constraints count only on the anchor (Go ignores the
        // anchor's policies); on a server certificate they are refused.
        if c.policy_constraints && k.checked_add(1) != Some(full.len()) {
            return None;
        }
        // Server EKU (Go's checkChainForKeyUsage with one usage).
        if let Some(ekus) = &c.eku {
            if !ekus.is_empty()
                && !ekus
                    .iter()
                    .any(|o| *o == OID_EKU_ANY || *o == OID_EKU_SERVER)
            {
                return None;
            }
        }
        if k == 0 {
            continue;
        }
        // An issuer: cA, keyCertSign when KU is present, path length.
        if c.ca != Some(true) || c.key_usage == Some(false) {
            return None;
        }
        if let Some(max) = c.max_path_len {
            let below = u64::try_from(k.saturating_sub(1)).ok()?;
            if below > max {
                return None;
            }
        }
    }
    if !leaf.dns_names.iter().any(|p| match_hostnames(p, host)) {
        return None;
    }
    let inter_der: Vec<&'a [u8]> = path.iter().skip(1).map(|c| c.der).collect();
    Some((inter_der, anchor))
}
