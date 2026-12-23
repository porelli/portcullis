//! browsercert — `issueBrowserCert`, the password, the `.p12` (src/pkcs12), filename, chain, lock, `signOn` (browsercert.go).

/// Go `vaultDurationRe` (browsercert.go:124), `FindStringSubmatch` on the
/// trimmed value. Proven on Go's answers by tests/regexp.rs.
pub const VAULT_DURATION_RE: &str = r"^([0-9]+)([smhd]?)$";

/// Go `vaultHostnameRe` (browsercert.go:329): Vault 2.2.2's hostnameRegex
/// (builtin/logical/pki/issuing), the CNs the client roles add as a DNS
/// SAN. Proven on Go's answers by tests/regexp.rs.
pub const VAULT_HOSTNAME_RE: &str = r"^(\*\.)?(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])\.?$";

/// Go `filenameUnsafe` (browsercert.go:256) = `[^a-z0-9._-]+`, used with
/// `ReplaceAllString(…, "-")`. Go's negated class matches any rune outside
/// the set, an invalid byte included (U+FFFD); in bytes mode the same runs
/// are the bytes outside the set, so the class is `(?-u:…)` (gocompat
/// regexp). Proven on Go's answers by tests/regexp.rs.
pub const FILENAME_UNSAFE_RE: &str = r"(?-u:[^a-z0-9._-])+";

use zeroize::{Zeroize, Zeroizing};

/// Go `mountYubiKey` / `mountBrowser` (browsercert.go:44-45).
pub const MOUNT_YUBIKEY: &str = "pki_int";
pub const MOUNT_BROWSER: &str = "pki_file";

/// Go `certMounts` (browsercert.go:56): the mounts enroll lists, in
/// lookup order.
pub const CERT_MOUNTS: [&str; 2] = [MOUNT_YUBIKEY, MOUNT_BROWSER];

/// Go `certKind` (browsercert.go:59): the contract's kind of a mount's
/// certificates ("" for any other mount).
pub fn cert_kind(mount: &str) -> &'static str {
    match mount {
        MOUNT_YUBIKEY => "yubikey",
        MOUNT_BROWSER => "browser",
        _ => "",
    }
}

/// Go `protectedCertName` (browsercert.go:146): admin, portcullis-hub
/// and every portcullis-* name, after `strings.ToLower(strings.TrimSpace)`
/// (Go's Unicode lowering: `unicode.ToLower('İ')` is `i`, so `ADMİN` is
/// `admin`, protected; the vectors in `action_user.json` pin every fold).
pub fn protected_cert_name(user: &[u8]) -> bool {
    let u = gocompat::strings::to_lower(gocompat::strings::trim_space(user));
    u == crate::invite::BOOTSTRAP_ADMIN
        || u == crate::invite::HUB_SERVICE_ACCOUNT
        || u.starts_with(b"portcullis-")
}

/// Go `browserCertResult` (browsercert.go:88): a new browser certificate.
/// The `.p12` (with the key) and its password are answered once; `clear`
/// (and drop) zeroes them.
pub struct BrowserCertResult {
    /// None = Go's nil slice (`"p12":null`).
    pub p12: Option<Zeroizing<Vec<u8>>>,
    pub password: Zeroizing<String>,
    pub serial: String,
    pub filename: String,
    pub not_after: gocompat::gotime::Time,
}

impl Default for BrowserCertResult {
    fn default() -> Self {
        BrowserCertResult {
            p12: None,
            password: Zeroizing::new(String::new()),
            serial: String::new(),
            filename: String::new(),
            not_after: gocompat::gotime::Time::from_unix(gocompat::json::GO_ZERO_TIME_UNIX, 0),
        }
    }
}

impl BrowserCertResult {
    /// Go `clear` (browsercert.go:97): the `.p12` zeroed and dropped, the
    /// password dropped.
    pub fn clear(&mut self) {
        if let Some(p) = self.p12.as_mut() {
            p.zeroize();
        }
        self.p12 = None;
        self.password.zeroize();
    }
}

impl Zeroize for BrowserCertResult {
    fn zeroize(&mut self) {
        self.clear();
    }
}

// ---------------------------------------------------------------- signing

use std::collections::BTreeMap;

use gocompat::json::{Encoder, GoEncode, GoStr, Value};
use gocompat::x509::{parse_certificate, Cert};

use std::sync::OnceLock;

use gocompat::gotime::Time;

use crate::certapi::{vault_write, OpCtx, OpError};
use crate::csr::{issued_by, same_key};
use crate::nodes::{ca_leaf, client_role_leaf, exact_eku};
use crate::self_renew::cert_serial;
use crate::vault_auth::{Clock, VaultAuth};

/// Go `time.Duration` (nanoseconds).
pub type Duration = i64;

const SECOND: Duration = 1_000_000_000;

/// Go `signSkew` (browsercert.go:322): the clock skew a signed leaf's
/// validity may show (Vault backdates NotBefore by 30 s; enroll's and
/// Vault's clocks may differ).
pub const SIGN_SKEW: Duration = 300 * SECOND;

/// A Go `time.Time`'s instant in nanoseconds (wide enough for every
/// int64 second, so the comparisons below never overflow).
pub fn instant_ns(t: Time) -> i128 {
    i128::from(t.unix)
        .saturating_mul(i128::from(SECOND))
        .saturating_add(i128::from(t.nsec))
}

/// Go `parseVaultDuration` (browsercert.go:129): core's duration grammar
/// `^[0-9]+[smhd]?$` (a bare number is seconds) on the trimmed value, in
/// nanoseconds; too long for a `time.Duration` is an error.
pub fn parse_vault_duration(s: &str) -> Result<Duration, String> {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    let quoted = gocompat::strconv::quote(s);
    let m = RE
        .get_or_init(|| gocompat::regexp::Pattern::new(VAULT_DURATION_RE).ok())
        .as_ref()
        .and_then(|p| p.find_submatch(gocompat::strings::trim_space(s.as_bytes())));
    let (Some(Some(digits)), Some(Some(unit))) = (
        m.as_ref().map(|m| m.get(1).copied()),
        m.as_ref().map(|m| m.get(2).copied()),
    ) else {
        return Err(format!("duration {quoted} is not <number>[smhd]"));
    };
    let n = gocompat::strconv::parse_int(digits, 10, 64)
        .map_err(|e| format!("duration {quoted}: {e}"))?;
    let unit: Duration = match unit {
        b"m" => 60 * SECOND,
        b"h" => 3600 * SECOND,
        b"d" => 24 * 3600 * SECOND,
        _ => SECOND,
    };
    let max = i64::MAX.checked_div(unit).unwrap_or(0);
    if n > max {
        return Err(format!("duration {quoted} is too long"));
    }
    n.checked_mul(unit)
        .ok_or_else(|| format!("duration {quoted} is too long"))
}

/// Go `signWant` (browsercert.go:311): what a signed leaf must be.
#[derive(Clone, Copy)]
pub struct SignWant<'a> {
    /// The mount's own CA (`caCert`): the leaf must be `issued_by` it.
    /// `None` = Go's nil (refused before the sign).
    pub ca: Option<&'a Cert>,
    /// The client-cert / browser-cert roles' shape: `client_role_leaf` and
    /// exactly the SANs those roles make (`vault_cn_san`).
    pub client: bool,
    /// A node role's shape (nodes.rs): not a CA (`ca_leaf`) and exactly
    /// that role's extended key usages, `eku` (`exact_eku`).
    pub node: bool,
    pub eku: &'a [i32],
}

/// Go `oidSubjectAltName` (browsercert.go:331).
const OID_SUBJECT_ALT_NAME: [u32; 4] = [2, 5, 29, 17];

/// A DER length (`asn1.Marshal`'s: short form below 128, else the
/// minimal long form).
fn der_len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push(u8::try_from(n).unwrap_or(0));
        return;
    }
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let rest = bytes.get(skip..).unwrap_or_default();
    out.push(0x80 | u8::try_from(rest.len()).unwrap_or(0));
    out.extend_from_slice(rest);
}

/// `asn1.Marshal([]asn1.RawValue{{Tag: 2, Class: ClassContextSpecific,
/// Bytes: cn}})`: a GeneralNames SEQUENCE of one dNSName.
fn dns_general_names(cn: &[u8]) -> Vec<u8> {
    let mut name = vec![0x82];
    der_len(&mut name, cn.len());
    name.extend_from_slice(cn);
    let mut out = vec![0x30];
    der_len(&mut out, name.len());
    out.extend_from_slice(&name);
    out
}

/// Go `vaultCNSAN` (browsercert.go:338): leaf's SANs are exactly what
/// the client roles make for `cn` — one non-critical SAN extension
/// holding only `DNS:<cn>` when Vault adds the CN (`VAULT_HOSTNAME_RE`),
/// else none at all. The raw extension is compared. A pattern that
/// doesn't compile fails closed (false).
pub fn vault_cn_san(leaf: &Cert, cn: &str) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| gocompat::regexp::Pattern::new(VAULT_HOSTNAME_RE).ok())
        .as_ref()
    else {
        return false;
    };
    if !re.is_match(cn.as_bytes()) {
        return !leaf
            .extensions
            .iter()
            .any(|e| e.id.is(&OID_SUBJECT_ALT_NAME));
    }
    vault_dns_san(leaf, cn)
}

/// Go `vaultDNSSAN` (browsercert.go): `leaf` has exactly one SAN
/// extension, not critical, holding only `DNS:<dns>` (the raw extension
/// compared).
pub fn vault_dns_san(leaf: &Cert, dns: &str) -> bool {
    let san: Vec<&gocompat::x509::Extension> = leaf
        .extensions
        .iter()
        .filter(|e| e.id.is(&OID_SUBJECT_ALT_NAME))
        .collect();
    let want = dns_general_names(dns.as_bytes());
    matches!(san.as_slice(), [e] if !e.critical && e.value == want)
}

/// Go `signedCert` (browsercert.go:297): what `<mount>/sign/<role>`
/// answered.
#[derive(Debug, Clone)]
pub struct SignedCert {
    pub leaf: Cert,
    /// Vault's form (lowercase colon hex) of the leaf's serial.
    pub serial: String,
    pub chain: Vec<Cert>,
}

/// The sign request's parameters: Go's `map[string]interface{}` of
/// strings, which json.Marshal writes by sorted key.
struct SignParams<'a>(BTreeMap<&'a str, &'a [u8]>);

impl GoEncode for SignParams<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        for (k, v) in &self.0 {
            e.field(&mut first, k, &GoStr(v));
        }
        e.end_object();
    }
}

/// Go `(*Config).signOn` (browsercert.go:363): `mount` signs `csr_pem`
/// with `role` for exactly `common_name = user` and `ttl` (`extra` adds
/// string parameters: only nodes.go's fixed ones). No SANs are ever
/// passed. Before the sign, `ttl` must parse (`parse_vault_duration`)
/// and `want.ca` be set. Vault's answer is checked, not trusted, in Go's
/// order: one certificate whose CN is `user`, whose key is the CSR's,
/// issued by `want.ca`, for `want.client` a client leaf with exactly the
/// roles' SANs, for `want.node` not a CA and exactly the role's
/// extended key usages, valid from at most now + 5 min to at most now + ttl +
/// 5 min and not ended, and `serial_number` its serial. `ca_chain` items
/// that parse are kept.
#[allow(clippy::too_many_arguments)]
pub async fn sign_on(
    auth: &VaultAuth,
    clock: &Clock,
    ctx: &OpCtx,
    mount: &str,
    role: &str,
    user: &str,
    csr_pem: &[u8],
    ttl: &str,
    want: SignWant<'_>,
    extra: &[(&str, &[u8])],
) -> Result<SignedCert, OpError> {
    let life = match parse_vault_duration(ttl) {
        Ok(l) if l <= i64::MAX.saturating_sub(2 * SIGN_SKEW) => l,
        _ => {
            return Err(OpError::failed(format!(
                "vault sign on {mount}: the requested ttl can't be checked"
            )))
        }
    };
    let Some(ca) = want.ca else {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: no CA to check the certificate against"
        )));
    };
    let mut params: BTreeMap<&str, &[u8]> = BTreeMap::new();
    params.insert("csr", csr_pem);
    params.insert("common_name", user.as_bytes());
    params.insert("ttl", ttl.as_bytes());
    for (k, v) in extra {
        params.insert(k, v);
    }
    let path = format!("{mount}/sign/{role}");
    let prefix = format!("vault sign on {mount}: ");
    let secret = vault_write(auth, ctx, path.as_bytes(), &SignParams(params))
        .await
        .map_err(|e| OpError::from(e).wrap(&prefix))?;
    let Some(data) = secret.as_ref().and_then(|s| s.data.0.as_ref()) else {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: empty response"
        )));
    };
    let cert_pem: &[u8] = match data.get("certificate") {
        Some(Value::String(s)) => s.as_bytes(),
        _ => b"",
    };
    let der = match gocompat::pem::decode(cert_pem) {
        Some((b, _)) if b.type_ == b"CERTIFICATE" => b.bytes,
        _ => {
            return Err(OpError::failed(format!(
                "vault sign on {mount}: response missing certificate"
            )))
        }
    };
    let leaf = parse_certificate(&der)
        .map_err(|e| OpError::failed(format!("vault sign on {mount}: {e}")))?;
    if leaf.subject.common_name != user {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate names {}",
            gocompat::strconv::quote(&leaf.subject.common_name)
        )));
    }
    if !same_key(csr_pem, &leaf) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate is for another key than the CSR"
        )));
    }
    if !issued_by(&leaf, ca) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate isn't issued by {mount}'s CA"
        )));
    }
    if want.client && !client_role_leaf(&leaf) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate isn't a client certificate"
        )));
    }
    if want.client && !vault_cn_san(&leaf, user) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate names other alternative names"
        )));
    }
    if want.node && ca_leaf(&leaf) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: vault returned a CA certificate"
        )));
    }
    if want.node && !exact_eku(&leaf, want.eku) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: vault returned a certificate with the wrong key usage"
        )));
    }
    let now = instant_ns(Time::from_system_time(clock()));
    let skew = i128::from(SIGN_SKEW);
    let (nb, na) = (instant_ns(leaf.not_before), instant_ns(leaf.not_after));
    if nb > now.saturating_add(skew)
        || na <= now
        || na > now.saturating_add(i128::from(life)).saturating_add(skew)
    {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate's validity isn't the one asked for"
        )));
    }
    let serial = cert_serial(&leaf);
    let sn: &str = match data.get("serial_number") {
        Some(Value::String(s)) => s,
        _ => "",
    };
    if sn != serial {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: serial_number isn't the certificate's"
        )));
    }
    let mut chain = Vec::new();
    if let Some(Value::Array(list)) = data.get("ca_chain") {
        for item in list {
            let mut rest: &[u8] = match item {
                Value::String(s) => s.as_bytes(),
                _ => b"",
            };
            while let Some((blk, r)) = gocompat::pem::decode(rest) {
                rest = r;
                if let Ok(c) = parse_certificate(&blk.bytes) {
                    chain.push(c);
                }
            }
        }
    }
    Ok(SignedCert {
        leaf,
        serial,
        chain,
    })
}

// ---------------------------------------------------------------- browser certificates

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;

use crate::certapi::{existing, mount_certs_with, CertConfig, CertOps};
use crate::invite::crypto::RngError;
use crate::vault::CtxErr;

/// Go `browserRole` (browsercert.go:46).
pub const BROWSER_ROLE: &str = "browser-cert";
/// Go `defaultMaxActive` (browsercert.go:48): a request without
/// max_active.
pub const DEFAULT_MAX_ACTIVE: i64 = 3;
/// Go `maxMaxActive` (browsercert.go:50): the Hub's bound.
pub const MAX_MAX_ACTIVE: i64 = 20;
/// Go `crockford` (browsercert.go:51).
pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Go `browserCertLock` (browsercert.go:82): browser certificate creation
/// is serialised process-wide (the max_active count and the signing are
/// one step). A one-slot semaphore: waiting for it honours the request's
/// deadline (`acquire`), and the permit is given back however the
/// operation ends (Go's `defer func() { <-browserCertLock }()`).
static BROWSER_CERT_LOCK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Go `newBrowserPassword` (browsercert.go:107): "XXXXX-XXXXX-XXXXX-XXXXX",
/// 20 characters of the Crockford base32 alphabet, each the low 5 bits of
/// one byte from the OS CSPRNG (256 is a multiple of 32: uniform, 100
/// bits). The raw bytes and the answer sit in `Zeroizing` buffers
/// allocated at their final size. Go's `crypto/rand` failure crashes
/// the process; here it is the error (D23: answered 503).
pub fn new_browser_password() -> Result<Zeroizing<String>, RngError> {
    let mut raw = Zeroizing::new([0u8; 20]);
    getrandom::getrandom(&mut raw[..]).map_err(|_| RngError)?;
    Ok(browser_password_from(&raw))
}

/// The password `new_browser_password` makes of `raw` (the mapping, for
/// the tests).
pub fn browser_password_from(raw: &[u8; 20]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(23));
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        let c = CROCKFORD.get(usize::from(b & 31)).copied().unwrap_or(b'0');
        out.push(char::from(c));
    }
    out
}

/// Go `browserFilename` (browsercert.go:258):
/// `<user>-browser-certificate-<YYYYMMDD>.p12` (the issue date, UTC):
/// `strings.ToLower`, every run outside `[a-z0-9._-]` one `-`, `user`
/// put in front when that is empty or doesn't start with a letter or
/// digit, cut to 64 bytes. (A pattern that doesn't compile can't
/// happen — tests/regexp.rs — and gives the plain `user`.)
pub fn browser_filename(user: &[u8], now: Time) -> String {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    let lower = gocompat::strings::to_lower(user);
    let mut u = RE
        .get_or_init(|| gocompat::regexp::Pattern::new(FILENAME_UNSAFE_RE).ok())
        .as_ref()
        .and_then(|p| p.replace_all_literal(&lower, b"-"))
        .unwrap_or_default();
    if !u
        .first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        let mut v = b"user".to_vec();
        v.extend_from_slice(&u);
        u = v;
    }
    u.truncate(64);
    let mut out = String::from_utf8_lossy(&u).into_owned();
    out.push_str("-browser-certificate-");
    out.push_str(&gocompat::gotime::format_20060102(now));
    out.push_str(".p12");
    out
}

/// How many candidate scalars the key generation draws (as
/// `invite::crypto`'s): a uniform 32-byte value is outside [1, n) with
/// probability below 2^-32, so only a broken source reaches the bound.
const KEYGEN_TRIES: usize = 64;

/// Go `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`: rejection
/// sampling of a scalar from the OS CSPRNG. `SecretKey` zeroes itself on
/// drop; the candidate bytes sit in `Zeroizing`.
fn generate_key() -> Result<p256::SecretKey, RngError> {
    for _ in 0..KEYGEN_TRIES {
        let mut d = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut d[..]).map_err(|_| RngError)?;
        let fb: &p256::FieldBytes = (&*d).into();
        if let Ok(k) = p256::SecretKey::from_bytes(fb) {
            return Ok(k);
        }
    }
    Err(RngError)
}

/// encoding/asn1's `isPrintable` as `Marshal` uses it (no `*`, no `&`):
/// the PrintableString set.
fn asn1_printable(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

/// A DER element (tag, definite length).
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Go `x509.CreateCertificateRequest(rand, &x509.CertificateRequest{
/// Subject: pkix.Name{CommonName: user}}, key)` (x509.go): version 0, the
/// subject (one CN, a PrintableString when every byte is in its set,
/// else a UTF8String; no CN when `user` is empty), the P-256 public key,
/// an empty `[0]` attributes, ecdsa-with-SHA256 without parameters and
/// the DER signature. Returns the CSR's DER. The signature's nonce is
/// RFC 6979's (Go's is hedged random; D3: never compared by value).
pub fn browser_csr_der(user: &str, key: &p256::SecretKey) -> Result<Vec<u8>, String> {
    let point = key.public_key().to_encoded_point(false);
    let spki = gocompat::x509::marshal_pkix_public_key(Some(&gocompat::x509::PublicKey::Ecdsa {
        curve: gocompat::x509::Curve::P256,
        point: point.as_bytes().to_vec(),
    }))?;
    let name = if user.is_empty() {
        der(0x30, &[])
    } else {
        let tag = if user.bytes().all(asn1_printable) {
            0x13
        } else {
            0x0c
        };
        let atv = [der(0x06, &[0x55, 0x04, 0x03]), der(tag, user.as_bytes())].concat();
        der(0x30, &der(0x31, &der(0x30, &atv)))
    };
    let tbs = der(
        0x30,
        &[der(0x02, &[0]), name, spki, vec![0xa0, 0x00]].concat(),
    );
    let signer = SigningKey::from(key);
    let sig: Signature = signer
        .try_sign(&tbs)
        .map_err(|_| "ecdsa: signing failed".to_string())?;
    let alg = der(
        0x30,
        &der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.to_der().as_bytes());
    Ok(der(0x30, &[tbs, alg, der(0x03, &bits)].concat()))
}

/// Go `browserChain` (browsercert.go:434): [browser CA, root] from
/// Vault's ca_chain — the first CA that issued `leaf`, then the first
/// other entry (by position: Go compares pointers) that issued that CA
/// and itself.
pub fn browser_chain<'c>(leaf: &Cert, chain: &'c [Cert]) -> Result<[&'c Cert; 2], OpError> {
    let Some((ci, ca)) = chain.iter().enumerate().find(|(_, c)| issued_by(leaf, c)) else {
        return Err(OpError::failed("pki_file's answer has no issuing CA"));
    };
    let root = chain
        .iter()
        .enumerate()
        .find(|(i, c)| *i != ci && issued_by(ca, c) && issued_by(c, c))
        .map(|(_, c)| c);
    match root {
        Some(r) => Ok([ca, r]),
        None => Err(OpError::failed("pki_file's answer has no root CA")),
    }
}

/// Go `(*Config).activeBrowserCerts` (browsercert.go:272): `user`'s
/// unrevoked, unexpired pki_file certificates through `vaultAuth.do`
/// (one 403 retry); a listing error, or a NotAfter that doesn't parse,
/// fails closed.
pub async fn active_browser_certs(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
) -> Result<i64, OpError> {
    let (v, t) = cfg.vault.client(false).await.map_err(OpError::from)?;
    let recs = match mount_certs_with(ctx, &v, &t, MOUNT_BROWSER).await {
        Err(e) if e.is_forbidden() => {
            gocompat::log::printf("vault: 403 with cached token, logging in again");
            let (v, t) = cfg.vault.client(true).await.map_err(OpError::from)?;
            mount_certs_with(ctx, &v, &t, MOUNT_BROWSER).await
        }
        r => r,
    }
    .map_err(OpError::from)?;
    let now = Time::from_system_time((cfg.clock)());
    let mut n: i64 = 0;
    for r in &recs {
        let exp = gocompat::gotime::parse_rfc3339(r.not_after.as_bytes())
            .map_err(|e| OpError::failed(e.to_string()))?;
        if r.user == user.as_bytes() && !r.revoked && now.before(exp) {
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// Go `acquire(ctx, browserCertLock)` (browsercert.go:153): the slot, or
/// the context's error once it ends. A context already done never takes
/// the slot (Go's select picks at random when both are ready; the
/// refusal is the fail-closed pick).
async fn acquire(ctx: &OpCtx) -> Result<tokio::sync::SemaphorePermit<'static>, OpError> {
    if let Some(e) = ctx.err() {
        return Err(OpError::from_ctx(e));
    }
    tokio::select! {
        biased;
        _ = ctx.done() => Err(OpError::from_ctx(ctx.err().unwrap_or(CtxErr::Deadline))),
        p = BROWSER_CERT_LOCK.acquire() => p.map_err(|_| OpError::failed("browser certificate lock closed")),
    }
}

/// Go `(*Config).issueBrowserCert` (browsercert.go:180): a browser
/// certificate for `user` (contract §8.1). In Go's order:
/// `CERT_TTL` parses ("CERT_TTL: …"); 1 ≤ days ≤ the ceiling (CERT_TTL in
/// whole days, lowered to max_days when that is positive) and max_days
/// ≥ 0, else 400 "days must be 1 to <ceiling>"; max_active 0 = 3, outside
/// 1–20 400; the one-slot lock (the deadline honoured); the LLDAP user
/// (404 / 503); fewer than max_active active pki_file certificates (409);
/// a fresh P-256 key and its CSR; pki_file's CA; `sign_on` on
/// pki_file/sign/browser-cert with ttl days×24 h (the client roles'
/// checks); the chain [browser CA, root]; the leaf's key is ours; the
/// password; the `.p12` (Modern2023). Then the log line
/// `browser certificate <serial> for <user>`.
pub async fn issue_browser_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
    days: i64,
    max_days: i64,
    max_active: i64,
) -> Result<BrowserCertResult, OpError> {
    let ttl = parse_vault_duration(&cfg.cert_ttl)
        .map_err(|e| OpError::failed(format!("CERT_TTL: {e}")))?;
    let mut ceiling = ttl.checked_div(24 * 3600 * SECOND).unwrap_or(0);
    if max_days > 0 && max_days < ceiling {
        ceiling = max_days;
    }
    if max_days < 0 || days < 1 || days > ceiling {
        return Err(OpError::refuse(
            400,
            format!("days must be 1 to {}", ceiling.max(0)),
        ));
    }
    let max_active = match max_active {
        0 => DEFAULT_MAX_ACTIVE,
        m if !(0..=MAX_MAX_ACTIVE).contains(&m) => {
            return Err(OpError::refuse(
                400,
                format!("max_active must be 1 to {MAX_MAX_ACTIVE}"),
            ))
        }
        m => m,
    };

    let _slot = acquire(ctx).await?;

    existing(cfg, user).await?;
    let n = active_browser_certs(cfg, ctx, user).await?;
    if n >= max_active {
        return Err(OpError::refuse(
            409,
            format!(
                "you already have {n} browser certificates, the most allowed: revoke one first"
            ),
        ));
    }

    let key =
        generate_key().map_err(|_| OpError::failed("generate key: crypto/rand: reading failed"))?;
    let csr_der =
        browser_csr_der(user, &key).map_err(|e| OpError::failed(format!("build csr: {e}")))?;
    let csr_pem = gocompat::pem::encode_to_memory(&gocompat::pem::Block {
        type_: b"CERTIFICATE REQUEST".to_vec(),
        headers: Default::default(),
        bytes: csr_der,
    })
    .unwrap_or_default();
    let ca = crate::certapi::ca_cert(cfg, ctx, MOUNT_BROWSER).await?;
    let ttl_param = format!("{}h", days.saturating_mul(24));
    let signed = sign_on(
        &cfg.vault,
        &cfg.clock,
        ctx,
        MOUNT_BROWSER,
        BROWSER_ROLE,
        user,
        &csr_pem,
        &ttl_param,
        SignWant {
            ca: Some(&ca),
            client: true,
            node: false,
            eku: &[],
        },
        &[],
    )
    .await?;
    let [chain_ca, chain_root] = browser_chain(&signed.leaf, &signed.chain)?;
    let ours = gocompat::x509::PublicKey::Ecdsa {
        curve: gocompat::x509::Curve::P256,
        point: key.public_key().to_encoded_point(false).as_bytes().to_vec(),
    };
    if signed.leaf.public_key.as_ref() != Some(&ours) {
        return Err(OpError::failed("pki_file signed a different key"));
    }
    let password = new_browser_password()
        .map_err(|_| OpError::failed("password: crypto/rand: reading failed"))?;
    let p12 = crate::pkcs12::encode_modern2023(
        &key,
        &signed.leaf.raw,
        &[&chain_ca.raw, &chain_root.raw],
        &password,
    )
    .map_err(|_| OpError::failed("encode the .p12 failed"))?;
    drop(key);
    #[cfg(feature = "test-hooks")]
    {
        let d = test_hooks::issue_delay();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }
    gocompat::log::printf_bytes(
        &[
            b"browser certificate ".as_slice(),
            signed.serial.as_bytes(),
            b" for ",
            user.as_bytes(),
        ]
        .concat(),
    );
    Ok(BrowserCertResult {
        p12: Some(p12),
        password,
        serial: signed.serial,
        filename: browser_filename(user.as_bytes(), Time::from_system_time((cfg.clock)())),
        not_after: signed.leaf.not_after,
    })
}

/// main.go's `inv.issueBrowser = cfg.issueBrowserCert`.
pub fn wire_browser(cfg: &std::sync::Arc<CertConfig>, ops: &mut CertOps) {
    let c = cfg.clone();
    ops.issue_browser = Some(std::sync::Arc::new(
        move |ctx: OpCtx, user: String, days: i64, max_days: i64, max_active: i64| {
            let c = c.clone();
            Box::pin(async move {
                issue_browser_cert(&c, &ctx, &user, days, max_days, max_active).await
            })
        },
    ));
}

/// Test-only hooks (feature `test-hooks`): a delay before an issued
/// certificate is returned (a deadline racing a successful issue) and a
/// count of late results `with_deadline` discarded with their `.p12`.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    static DELAY_MS: AtomicU64 = AtomicU64::new(0);
    static DISCARDS: AtomicUsize = AtomicUsize::new(0);
    static CLEARED: AtomicUsize = AtomicUsize::new(0);

    pub fn set_issue_delay(d: Duration) {
        DELAY_MS.store(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    pub fn issue_delay() -> Duration {
        Duration::from_millis(DELAY_MS.load(Ordering::SeqCst))
    }

    /// A late result with a `.p12` was discarded; `cleared` = its `.p12`
    /// and password were gone afterwards.
    pub fn note_discard(cleared: bool) {
        DISCARDS.fetch_add(1, Ordering::SeqCst);
        if cleared {
            CLEARED.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn discards() -> usize {
        DISCARDS.load(Ordering::SeqCst)
    }

    /// The discards that left no secret behind.
    pub fn cleared_discards() -> usize {
        CLEARED.load(Ordering::SeqCst)
    }
}
