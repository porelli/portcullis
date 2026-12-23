//! browsercert — `issueBrowserCert`, the password, the `.p12`, filename, chain, lock (browsercert.go). Task 15.

/// Go `vaultDurationRe` (browsercert.go:124), `FindStringSubmatch` on the
/// trimmed value. Proven on Go's answers by tests/regexp.rs.
pub const VAULT_DURATION_RE: &str = r"^([0-9]+)([smhd]?)$";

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

use crate::certapi::{vault_write, OpCtx, OpError};
use crate::csr::same_key;
use crate::self_renew::cert_serial;
use crate::vault_auth::VaultAuth;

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

/// Go `(*Config).signOn` (browsercert.go:310): `mount` signs `csr_pem`
/// with `role` for exactly `common_name = user` and `ttl` (`extra` adds
/// string parameters: only nodes.go's fixed ones). No SANs are ever
/// passed. The answer must be one certificate whose CN is `user` and
/// whose key is the CSR's; `ca_chain` items that parse are kept.
#[allow(clippy::too_many_arguments)]
pub async fn sign_on(
    auth: &VaultAuth,
    ctx: &OpCtx,
    mount: &str,
    role: &str,
    user: &str,
    csr_pem: &[u8],
    ttl: &str,
    extra: &[(&str, &[u8])],
) -> Result<SignedCert, OpError> {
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
    let serial = cert_serial(&leaf);
    Ok(SignedCert {
        leaf,
        serial,
        chain,
    })
}
