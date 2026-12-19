//! Certificates and the revoked-serials file (group-gate.py ~2985–3420):
//! `RevocationError`, `parse_hex_serial`, `load_revoked_file`,
//! `format_serial`, `cert_serials_from_info`, `_decode_cert_info`,
//! `leaf_cert_cn`, `forwarded_leaf`, `ca_certificate`, `ca_subject_cn`,
//! `leaf_method`, `cert_method`, `leaf_user`, `bound_cert_method`.
//!
//! Header values are the latin-1 strings of the request's header list
//! (see `public_guard`); `HTTPMessage.get(name, "")` = the first header
//! whose `str.lower()`ed name matches.
//!
//! **Crashes.** Where Python raises out of the request handler (a
//! certificate whose version isn't v1 / v3 in `forwarded_leaf`, a
//! BitString CN outside x500UniqueIdentifier in `leaf_user`, a year-0
//! validity in `bound_cert_method`, a serial of more than 4300 digits in
//! the Info header), these functions return `Err(Crash)`: the caller
//! answers as Python's handler does on an exception (never an allow).

use crate::crl::CrlCache;
use crate::paths::{py_unquote, DecodeErrors};
use crate::policy::py_os_error;
use crate::pynum::{py_int_hex, INT_MAX_STR_DIGITS};
use crate::pyunicode::{py_decimal, py_isspace, py_lower, py_strip};
use crate::rules::Method;
use crate::x509::{
    bytes_lstrip, ca_common_name, check_ca, load_der_x509_certificate, load_pem_x509_certificate,
    verify_directly_issued_by, AttrValue, Cert, PyExc, Serial,
};
use num_bigint::BigInt;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};

/// `CERT_PEM_HEADER`.
pub const CERT_PEM_HEADER: &str = "X-Forwarded-Tls-Client-Cert";
/// `CERT_INFO_HEADER`.
pub const CERT_INFO_HEADER: &str = "X-Forwarded-Tls-Client-Cert-Info";
/// `CERT_PEM_MAX`.
pub const CERT_PEM_MAX: usize = 64 * 1024;
/// `ca_certificate` reads at most this much of a CA file.
const CA_FILE_MAX: u64 = 1 << 20;

/// An exception Python lets out of the request handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash(pub PyExc);

impl fmt::Display for Crash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `RevocationError`: the serial file exists but can't be read — deny
/// certificate-bearing requests. `Display` = `str(e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationError(pub String);

impl fmt::Display for RevocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RevocationError {}

/// `self.headers.get(name, "") or ""`.
pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    let want = py_lower(name);
    headers
        .iter()
        .find(|(k, _)| py_lower(k) == want)
        .map_or("", |(_, v)| v.as_str())
}

// ── Serials ──────────────────────────────────────────────────────────

/// `parse_hex_serial(text)`: '1a:2b:3c' / '1A2B3C' → int; None for
/// blank / comment / garbage lines.
pub fn parse_hex_serial(text: &str) -> Option<Serial> {
    let before = text.split('#').next().unwrap_or_default();
    let t = py_strip(before).replace([':', '-'], "");
    if t.is_empty() {
        return None;
    }
    py_int_hex(&t)
}

/// `format_serial(n)`: Vault-style colon-separated hex.
pub fn format_serial(n: &Serial) -> String {
    let mut h = n.to_str_radix(16);
    if h.len() % 2 == 1 {
        h.insert(0, '0');
    }
    let chars: Vec<char> = h.chars().collect();
    chars
        .chunks(2)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(":")
}

/// `_decode_cert_info(raw)`: `unquote_plus` up to three times, until
/// stable.
pub fn decode_cert_info(raw: &str) -> String {
    let mut value = raw.to_string();
    for _ in 0..3 {
        let decoded = py_unquote(&value.replace('+', " "), DecodeErrors::Replace)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        if decoded == value {
            break;
        }
        value = decoded;
    }
    value
}

/// The value of a `\d` character (Unicode category Nd, ASCII included).
fn digit_value(c: char) -> Option<u32> {
    c.to_digit(10)
        .filter(|_| c.is_ascii_digit())
        .or_else(|| py_decimal(c))
}

/// `int(m)` of a run of Unicode decimal digits; Err past 4300 digits.
fn decimal_int(digits: &[char]) -> Result<Serial, Crash> {
    if digits.len() > INT_MAX_STR_DIGITS {
        return Err(Crash(PyExc::new(
            "ValueError",
            format!(
                "Exceeds the limit ({INT_MAX_STR_DIGITS} digits) for integer string conversion: value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
                digits.len()
            ),
        )));
    }
    let values: Vec<u8> = digits
        .iter()
        .map(|&c| {
            digit_value(c)
                .and_then(|d| u8::try_from(d).ok())
                .unwrap_or_default()
        })
        .collect();
    let magnitude = num_bigint::BigUint::from_radix_be(&values, 10).unwrap_or_default();
    Ok(BigInt::from(magnitude))
}

/// `_SERIAL_RE.findall(text)` (`SerialNumber="(\d+)"`), the matches' digits.
fn serial_matches(text: &str) -> Vec<Vec<char>> {
    const LIT: &str = "SerialNumber=\"";
    let chars: Vec<char> = text.chars().collect();
    let lit: Vec<char> = LIT.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars.get(i..).is_some_and(|rest| rest.starts_with(&lit)) {
            let start = i.saturating_add(lit.len());
            let digits: Vec<char> = chars
                .get(start..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&c| digit_value(c).is_some())
                .copied()
                .collect();
            let end = start.saturating_add(digits.len());
            if !digits.is_empty() && chars.get(end) == Some(&'"') {
                out.push(digits);
                i = end.saturating_add(1);
                continue;
            }
        }
        i = i.saturating_add(1);
    }
    out
}

/// `cert_serials_from_info(raw)`: every decimal serial of Traefik's
/// Info header, leaf first.
pub fn cert_serials_from_info(raw: &str) -> Result<Vec<Serial>, Crash> {
    serial_matches(&decode_cert_info(raw))
        .iter()
        .map(|d| decimal_int(d))
        .collect()
}

/// `leaf_cert_cn(raw)`: the first `Subject="..."`'s first `CN=` item.
pub fn leaf_cert_cn(raw: &str) -> Option<String> {
    let value = decode_cert_info(raw);
    let start = value.find("Subject=\"")?.checked_add("Subject=\"".len())?;
    let rest = value.get(start..)?;
    let subject = rest.get(..rest.find('"')?)?;
    subject
        .split(',')
        .map(py_strip)
        .find_map(|a| a.strip_prefix("CN="))
        .map(str::to_string)
}

// ── The forwarded leaf ───────────────────────────────────────────────

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
        b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).wrapping_add(26)),
        b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `base64.b64decode(s, validate=True)` of a text `[A-Za-z0-9+/]+={0,2}`
/// matched: None = binascii.Error. Non-zero unused bits in the last
/// character are accepted (CPython ignores them).
fn b64decode_validated(s: &str) -> Option<Vec<u8>> {
    let data = s.trim_end_matches('=');
    let pads = s.len().checked_sub(data.len())?;
    let rem = data.len() % 4;
    if !matches!((rem, pads), (0, 0) | (2, 2) | (3, 1)) {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data.bytes() {
        acc = (acc << 6) | b64_value(b)?;
        bits = bits.checked_add(6)?;
        if bits >= 8 {
            bits = bits.checked_sub(8)?;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1u32 << bits).checked_sub(1)?;
        }
    }
    Some(out)
}

/// `forwarded_leaf(raw)`: the leaf of X-Forwarded-Tls-Client-Cert, or
/// None (missing, too big, not one URL-unescaping of base64 DER bodies,
/// not a certificate). `Err` = Python's `load_der_x509_certificate`
/// raised something but ValueError / TypeError (InvalidVersion).
pub fn forwarded_leaf_raw(raw: &str) -> Result<Option<Cert>, Crash> {
    if raw.is_empty() || raw.chars().count() > CERT_PEM_MAX {
        return Ok(None);
    }
    let value = py_unquote(raw, DecodeErrors::Replace)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let first = py_strip(value.split(',').next().unwrap_or_default());
    let first = first
        .replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "");
    let first: String = first.chars().filter(|&c| !py_isspace(c)).collect();
    let body = first.trim_end_matches('=');
    let pads = first.len().saturating_sub(body.len());
    if body.is_empty()
        || pads > 2
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Ok(None);
    }
    let Some(der) = b64decode_validated(&first) else {
        return Ok(None);
    };
    match load_der_x509_certificate(&der) {
        Ok(cert) => Ok(Some(cert)),
        Err(e) if e.is_value_or_type_error() => Ok(None),
        Err(e) => Err(Crash(e)),
    }
}

/// `forwarded_leaf(self.headers.get(CERT_PEM_HEADER, "") or "")`.
pub fn forwarded_leaf(headers: &[(String, String)]) -> Result<Option<Cert>, Crash> {
    forwarded_leaf_raw(header(headers, CERT_PEM_HEADER))
}

/// `leaf_user(leaf)`: the leaf's one subject CN when it matches the LLDAP
/// username grammar exactly, else None. `Err`: the subject raised
/// TypeError (Python lets it out).
pub fn leaf_user(leaf: Option<&Cert>) -> Result<Option<String>, Crash> {
    let Some(leaf) = leaf else {
        return Ok(None);
    };
    let subject = match leaf.subject() {
        Ok(s) => s,
        Err(e) if e.is_value_error() => return Ok(None),
        Err(e) => return Err(Crash(e)),
    };
    match subject.common_names().as_slice() {
        [AttrValue::Str(cn)] if cert_user_ok(cn) => Ok(Some(cn.clone())),
        _ => Ok(None),
    }
}

/// `CERT_USER_RE.fullmatch(cn)`: `[a-z0-9][a-z0-9._-]{0,63}`.
fn cert_user_ok(cn: &str) -> bool {
    let mut chars = cn.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    let mut n = 0usize;
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
            return false;
        }
        n = n.saturating_add(1);
    }
    n <= 63
}

// ── CA files ─────────────────────────────────────────────────────────

/// (st_ino, st_mtime_ns, st_size).
type StatKey = (u64, i128, u64);

fn stat_key(m: &std::fs::Metadata) -> StatKey {
    let ns = i128::from(m.mtime())
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(m.mtime_nsec()));
    (m.ino(), ns, m.size())
}

fn read_ca_file(path: &str) -> Result<Cert, PyExc> {
    let os = |e: std::io::Error| {
        PyExc::new(
            crate::policy::py_os_error_name(&e),
            py_os_error(&e, Some(path)),
        )
    };
    let mut data = Vec::new();
    std::fs::File::open(path)
        .map_err(os)?
        .take(CA_FILE_MAX)
        .read_to_end(&mut data)
        .map_err(os)?;
    let cert = if bytes_lstrip(&data).starts_with(b"-----BEGIN") {
        load_pem_x509_certificate(&data)?
    } else {
        load_der_x509_certificate(&data)?
    };
    check_ca(&cert)?;
    Ok(cert)
}

/// A `_CA_CACHE` entry: the stamp and the certificate (None: unusable).
type CaEntry = (StatKey, Option<Arc<Cert>>);

/// `ca_certificate` with `_CA_CACHE`.
#[derive(Debug, Default)]
pub struct CaFiles {
    cache: Mutex<HashMap<String, CaEntry>>,
}

impl CaFiles {
    pub fn new() -> CaFiles {
        CaFiles::default()
    }

    /// `ca_certificate(path)`: the CA certificate in `path` (PEM, the
    /// first certificate block, or DER), cached by (inode, mtime, size);
    /// None when the file is missing, unreadable or unusable (logged once
    /// per change).
    pub fn ca_certificate(&self, path: &str, log: &mut dyn FnMut(String)) -> Option<Arc<Cert>> {
        let key = stat_key(&std::fs::metadata(path).ok()?);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((k, cert)) = cache.get(path) {
                if *k == key {
                    return cert.clone();
                }
            }
        }
        let cert = match read_ca_file(path) {
            Ok(c) => Some(Arc::new(c)),
            Err(e) => {
                log(format!(
                    "group-gate: CA file {path} can't be used ({e}): no certificate of its kind counts"
                ));
                None
            }
        };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(path.to_string(), (key, cert.clone()));
        cert
    }

    /// `ca_subject_cn(path)`.
    pub fn ca_subject_cn(&self, path: &str, log: &mut dyn FnMut(String)) -> Option<String> {
        self.ca_certificate(path, log)
            .as_deref()
            .and_then(ca_common_name)
    }
}

/// The two CA files (`YUBIKEY_CA_FILE`, `BROWSER_CA_FILE`).
#[derive(Debug, Clone)]
pub struct CaPaths {
    pub yubikey: String,
    pub browser: String,
}

/// `leaf_method(leaf)`: the method `leaf` is a certificate for — the CA
/// file whose subject is its issuer and whose key verifies it — else
/// None. Both CA files must be usable with different subjects and CNs.
pub fn leaf_method(
    leaf: Option<&Cert>,
    cas: &CaFiles,
    paths: &CaPaths,
    log: &mut dyn FnMut(String),
) -> Option<Method> {
    let leaf = leaf?;
    let yubikey = cas.ca_certificate(&paths.yubikey, log);
    let browser = cas.ca_certificate(&paths.browser, log);
    let (yubikey, browser) = (yubikey?, browser?);
    let same_subject = match (yubikey.subject(), browser.subject()) {
        (Ok(a), Ok(b)) => a == b,
        _ => true,
    };
    if same_subject
        || cas.ca_subject_cn(&paths.yubikey, log) == cas.ca_subject_cn(&paths.browser, log)
    {
        return None;
    }
    let mut found = None;
    for (method, ca) in [
        (Method::YubikeyCert, &yubikey),
        (Method::BrowserCert, &browser),
    ] {
        if !verify_directly_issued_by(leaf, ca) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(method);
    }
    found
}

/// `cert_method(cert_pem)`: `leaf_method` of the header's leaf; Err where
/// Python's `forwarded_leaf` raises.
pub fn cert_method(
    raw: &str,
    cas: &CaFiles,
    paths: &CaPaths,
    log: &mut dyn FnMut(String),
) -> Result<Option<Method>, Crash> {
    Ok(leaf_method(
        forwarded_leaf_raw(raw)?.as_ref(),
        cas,
        paths,
        log,
    ))
}

// ── The revoked-serials file ─────────────────────────────────────────

/// Python's text-mode read of a UTF-8 file (TextIOWrapper: 8192-byte
/// chunks, an incomplete sequence carried into the next): the text, or
/// `str(UnicodeDecodeError)` with the position inside the decoded input.
fn decode_text_file(data: &[u8]) -> Result<String, String> {
    const CHUNK: usize = 8192;
    let mut carry: Vec<u8> = Vec::new();
    let mut chunks = data.chunks(CHUNK).peekable();
    loop {
        let (input, last): (Vec<u8>, bool) = match chunks.next() {
            Some(c) => {
                let mut v = std::mem::take(&mut carry);
                v.extend_from_slice(c);
                (v, false)
            }
            None => (std::mem::take(&mut carry), true),
        };
        match std::str::from_utf8(&input) {
            Ok(_) => {}
            Err(e) => {
                let pos = e.valid_up_to();
                match e.error_len() {
                    Some(len) => {
                        let byte = input.get(pos).copied().unwrap_or_default();
                        let reason = if matches!(byte, 0x80..=0xc1 | 0xf5..=0xff) {
                            "invalid start byte"
                        } else {
                            "invalid continuation byte"
                        };
                        return Err(utf8_error(byte, pos, len, reason));
                    }
                    None if last => {
                        let byte = input.get(pos).copied().unwrap_or_default();
                        let len = input.len().saturating_sub(pos);
                        return Err(utf8_error(byte, pos, len, "unexpected end of data"));
                    }
                    None => carry = input.get(pos..).unwrap_or_default().to_vec(),
                }
            }
        }
        if last {
            break;
        }
    }
    // Every chunk decoded: the whole is valid UTF-8.
    Ok(String::from_utf8_lossy(data).into_owned())
}

fn utf8_error(byte: u8, pos: usize, len: usize, reason: &str) -> String {
    if len <= 1 {
        format!("'utf-8' codec can't decode byte 0x{byte:02x} in position {pos}: {reason}")
    } else {
        let end = pos.saturating_add(len).saturating_sub(1);
        format!("'utf-8' codec can't decode bytes in position {pos}-{end}: {reason}")
    }
}

/// `for line in open(path)` → `parse_hex_serial(line)`: universal
/// newlines (`\r\n` and `\r` read as `\n`).
fn serials_of_text(text: &str) -> HashSet<Serial> {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .filter_map(parse_hex_serial)
        .collect()
}

/// `load_revoked_file` with `_file_cache`.
#[derive(Debug)]
pub struct RevokedFile {
    path: String,
    cache: Mutex<Option<(StatKey, Arc<HashSet<Serial>>)>>,
}

impl RevokedFile {
    /// `path` = REVOKED_FILE.
    pub fn new(path: &str) -> RevokedFile {
        RevokedFile {
            path: path.to_string(),
            cache: Mutex::new(None),
        }
    }

    /// `load_revoked_file()`: the file's serials (empty when it doesn't
    /// exist), cached on (inode, mtime, size).
    pub fn load(&self) -> Result<Arc<HashSet<Serial>>, RevocationError> {
        let path = self.path.as_str();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Arc::new(HashSet::new()))
            }
            Err(e) => {
                return Err(RevocationError(format!(
                    "cannot stat {path}: {}",
                    py_os_error(&e, Some(path))
                )))
            }
        };
        let key = stat_key(&meta);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((k, serials)) = cache.as_ref() {
                if *k == key {
                    return Ok(serials.clone());
                }
            }
        }
        let data = std::fs::read(path).map_err(|e| {
            RevocationError(format!(
                "cannot read {path}: {}",
                py_os_error(&e, Some(path))
            ))
        })?;
        let text = decode_text_file(&data)
            .map_err(|e| RevocationError(format!("cannot read {path}: {e}")))?;
        let serials = Arc::new(serials_of_text(&text));
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        *cache = Some((key, serials.clone()));
        Ok(serials)
    }
}

// ── Binding ──────────────────────────────────────────────────────────

/// What `bound_cert_method` reads besides the leaf.
pub struct Revocation<'a> {
    pub cas: &'a CaFiles,
    pub paths: &'a CaPaths,
    pub revoked_file: &'a RevokedFile,
    /// `CRL_CACHE` (None: no list configured).
    pub crl: Option<&'a CrlCache>,
}

impl Revocation<'_> {
    /// `revoked_serials()`: the serial file's and every CRL's.
    pub fn revoked_serials(&self) -> Result<HashSet<Serial>, RevocationError> {
        let mut serials = (*self.revoked_file.load()?).clone();
        if let Some(cache) = self.crl {
            serials.extend(cache.serials());
        }
        Ok(serials)
    }

    /// `crl_ready(method)`: certificates of `method` (yubikey_cert:
    /// GATE_YUBIKEY_CA_FILE's, browser_cert: GATE_BROWSER_CA_FILE's) may
    /// count — that CA has an accepted, fresh full and delta list of its own
    /// (`CrlCache.ready_for`). Any other method, or no list configured:
    /// false (fail closed).
    pub fn crl_ready(&self, method: Method, now: f64, log: &mut dyn FnMut(String)) -> bool {
        let Some(cache) = self.crl else {
            return false;
        };
        let path = match method {
            Method::YubikeyCert => &self.paths.yubikey,
            Method::BrowserCert => &self.paths.browser,
            _ => return false,
        };
        let ca = self.cas.ca_certificate(path, log);
        cache.ready_for(ca.as_deref(), now)
    }

    /// The CA files a CRL refresh checks lists against.
    pub fn crl_cas(&self) -> crate::crl::Cas<'_> {
        crate::crl::Cas {
            cas: self.cas,
            paths: self.paths,
        }
    }
}

/// `bound_cert_method(leaf, username, now)`: the certificate method the
/// leaf binds for `username` on this request — its kind, its CN exactly
/// the username, inside its validity, every CRL list ready, its serial in
/// no revocation list (an unreadable serial file: None).
pub fn bound_cert_method(
    leaf: Option<&Cert>,
    username: &str,
    now: f64,
    rev: &Revocation<'_>,
    log: &mut dyn FnMut(String),
) -> Result<Option<Method>, Crash> {
    let Some(method) = leaf_method(leaf, rev.cas, rev.paths, log) else {
        return Ok(None);
    };
    let Some(leaf) = leaf else {
        return Ok(None);
    };
    if username.is_empty() || leaf_user(Some(leaf))?.as_deref() != Some(username) {
        return Ok(None);
    }
    // `nb <= now <= na`: the second bound is read only when the first holds.
    let not_before = leaf.not_valid_before().map_err(Crash)?;
    let after_start = not_before <= now;
    if !after_start {
        return Ok(None);
    }
    let not_after = leaf.not_valid_after().map_err(Crash)?;
    let before_end = now <= not_after;
    if !before_end {
        return Ok(None);
    }
    if !rev.crl_ready(method, now, log) {
        return Ok(None);
    }
    match rev.revoked_serials() {
        Ok(revoked) if !revoked.contains(leaf.serial_number()) => Ok(Some(method)),
        _ => Ok(None),
    }
}
