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
