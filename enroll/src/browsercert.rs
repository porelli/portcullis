//! browsercert — `issueBrowserCert`, the password, the `.p12`, filename, chain, lock (browsercert.go). Task 15.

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
use crate::csr::{client_leaf, issued_by, same_key};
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
    /// The client-cert / browser-cert roles' shape: `client_leaf` and
    /// exactly the SANs those roles make (`vault_cn_san`).
    pub client: bool,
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
    let san: Vec<&gocompat::x509::Extension> = leaf
        .extensions
        .iter()
        .filter(|e| e.id.is(&OID_SUBJECT_ALT_NAME))
        .collect();
    if !re.is_match(cn.as_bytes()) {
        return san.is_empty();
    }
    let want = dns_general_names(cn.as_bytes());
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
/// roles' SANs, valid from at most now + 5 min to at most now + ttl +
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
    if want.client && !client_leaf(&leaf) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate isn't a client certificate"
        )));
    }
    if want.client && !vault_cn_san(&leaf, user) {
        return Err(OpError::failed(format!(
            "vault sign on {mount}: the certificate names other alternative names"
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
