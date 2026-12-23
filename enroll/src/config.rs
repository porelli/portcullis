//! config — `loadConfig` and the env / secret-file reads of main.go `main`
//! (main.go:75-101, 204-214, 523-553; invite.go:913-947).
//!
//! [`load`] reads exactly the env Go reads (D13: nothing else; `VAULT_*`
//! beyond `VAULT_ADDR`, `VAULT_APPROLE_MOUNT` and the AppRole files is
//! vault/api's own and ignored), the three invite secrets and the
//! group-gate map, in Go's order, and returns the start-up log lines Go
//! prints before its Vault login (the Vault line is `vault_auth`'s, Task 8;
//! [`Config::ready_lines`] are the two after it).
//!
//! Values are Go strings: an empty env value is unset (`envOr`), nothing
//! is trimmed, secret files are bytes (any bytes, length in bytes). One
//! recorded strictness (D13 class "start-up"): an env value Go would use
//! as a string that is not UTF-8 refuses to start ([`StartupError`]);
//! `LLDAP_BIND_PASSWORD` and `INVITE_PROTECTED_GROUPS` stay bytes.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use gocompat::strings;
use zeroize::Zeroizing;

/// A secret's bytes: zeroed on drop, never printed.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(b: Zeroizing<Vec<u8>>) -> Self {
        SecretBytes(b)
    }

    /// The bytes, for the one place that sends or compares them.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Go's `Config` (main.go:29) with `loadConfig`'s vaultAuth fields and
/// the values main reads itself.
#[derive(Debug, Clone)]
pub struct Config {
    /// `VAULT_ADDR` (http://vault:8200).
    pub vault_addr: String,
    /// `VAULT_APPROLE_MOUNT` (approle).
    pub vault_approle_mount: String,
    /// `VAULT_ROLE_ID_FILE` (/run/secrets/portcullis-enroll/role-id).
    pub vault_role_id_file: PathBuf,
    /// `VAULT_SECRET_ID_FILE` (/run/secrets/portcullis-enroll/secret-id).
    pub vault_secret_id_file: PathBuf,
    /// `LLDAP_URL` (ldap://lldap:3890).
    pub ldap_url: String,
    /// `LLDAP_BASE_DN` (dc=portcullis,dc=local).
    pub ldap_base_dn: String,
    /// `LLDAP_BIND_DN` (uid=admin,ou=people,dc=portcullis,dc=local).
    pub ldap_bind_dn: String,
    /// `LLDAP_BIND_PASSWORD` (changeme; ruling E13).
    pub ldap_bind_password: SecretBytes,
    /// `PORTCULLIS_DOMAIN` (portcullis.local).
    pub domain: String,
    /// `LISTEN_ADDR` (:8443).
    pub listen_addr: String,
    /// `CERT_TTL` (720h).
    pub cert_ttl: String,
    /// `PKI_ROLE` (client-cert).
    pub pki_role: String,
    /// `ENROLL_SECRETS_DIR` (/run/secrets/portcullis-enroll).
    pub secrets_dir: String,
    /// `KEYCLOAK_URL` (http://keycloak:8080), as given (newKeycloakClient
    /// trims the trailing slashes).
    pub keycloak_url: String,
    /// secretDir + "/keycloak-client-secret" (re-read per token request).
    pub keycloak_secret_file: PathBuf,
    /// `INVITE_OIDC_ADDR` (:8445).
    pub invite_oidc_addr: String,
    /// invite-client-secret (None: invite login disabled).
    pub invite_client_secret: Option<SecretBytes>,
    /// invite-api-secret (None: the Hub invite API disabled).
    pub invite_api_secret: Option<SecretBytes>,
    /// nodeadm-api-secret (None: nodeadm's node signing disabled).
    pub nodeadm_api_secret: Option<SecretBytes>,
    /// `protectedGroupSet(INVITE_PROTECTED_GROUPS, GATE_MAP_FILE)`.
    pub protected_groups: BTreeSet<Vec<u8>>,
}

impl Config {
    /// The two lines main logs after the Vault login (main.go:580-581).
    pub fn ready_lines(&self) -> Vec<String> {
        vec![
            format!(
                "Portcullis enroll (setup links) listening on {}",
                self.listen_addr
            ),
            format!("Domain: {}", self.domain),
        ]
    }
}

/// Why enroll refuses to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupError {
    /// An env value Go uses as a string is not UTF-8 (recorded; the value
    /// is never printed).
    NotUtf8(&'static str),
    /// A URL setting (VAULT_ADDR, LLDAP_URL, KEYCLOAK_URL) that url.Parse
    /// refuses (main.go `startupURLProblem`; the value is never printed).
    NotUrl(&'static str),
    /// A URL setting with user information (main.go `startupURLProblem`:
    /// its password would reach logs and error texts).
    UrlUserinfo(&'static str),
    /// Go `newInviteService` failed: its key or key id couldn't be made
    /// (the CSPRNG; `log.Fatalf("invite service: %v")`).
    InviteService,
    /// Go `template.ParseFS` failed (the embedded page: unreachable).
    Templates,
    /// A mux pattern Go's `ServeMux.Handle` refuses (Go panics there:
    /// unreachable, the patterns are constants).
    Routes(String),
}

impl StartupError {
    /// The line main logs before exit 1: main.go's `log.Fatal` text for
    /// the URL refusals, `enroll: <text>` for the recorded D13 one.
    pub fn log_line(&self) -> String {
        match self {
            StartupError::NotUtf8(_) => format!("enroll: {self}"),
            StartupError::NotUrl(_)
            | StartupError::UrlUserinfo(_)
            | StartupError::InviteService
            | StartupError::Templates
            | StartupError::Routes(_) => self.to_string(),
        }
    }
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartupError::NotUtf8(key) => write!(f, "{key} is not valid UTF-8"),
            StartupError::NotUrl(key) => write!(f, "{key} is not a valid URL"),
            StartupError::UrlUserinfo(key) => write!(f, "{key} must not carry user information"),
            StartupError::InviteService => f.write_str("invite service: crypto/rand: read failed"),
            StartupError::Templates => {
                f.write_str("Failed to parse templates: web/invite.html: its actions changed")
            }
            StartupError::Routes(e) => write!(f, "enroll: routes: {e}"),
        }
    }
}

/// main.go `startupURLProblem`: the URL must parse (url.Parse) and carry
/// no user information.
pub fn startup_url_check(name: &'static str, raw: &str) -> Result<(), StartupError> {
    match gocompat::url::parse(raw.as_bytes()) {
        Err(_) => Err(StartupError::NotUrl(name)),
        Ok(u) if u.user.is_some() => Err(StartupError::UrlUserinfo(name)),
        Ok(_) => Ok(()),
    }
}

/// main.go `ldapURLProblem`: LLDAP_URL as go-ldap's parseLDAPURL reads
/// it. An `ldapi://` address is no URL authority (its host is a socket
/// path, and the old `ldapi:///<path>` form's path reaches dial errors),
/// so an '@' anywhere in the path-unescaped remainder (`%40` included) is
/// the user information there; one that doesn't unescape is invalid.
pub fn ldap_url_check(raw: &str) -> Result<(), StartupError> {
    const LDAPI: &str = "ldapi://";
    let Some(rest) = raw.strip_prefix(LDAPI) else {
        return startup_url_check("LLDAP_URL", raw);
    };
    let Ok(rest) = gocompat::url::path_unescape(rest.as_bytes()).map(Zeroizing::new) else {
        return Err(StartupError::NotUrl("LLDAP_URL"));
    };
    if rest.contains(&b'@') {
        return Err(StartupError::UrlUserinfo("LLDAP_URL"));
    }
    Ok(())
}

impl std::error::Error for StartupError {}

/// The step of `os.ReadFile` that failed (Go's `*PathError` Op).
#[derive(Debug)]
struct PathOp {
    op: &'static str,
    source: io::Error,
}

impl fmt::Display for PathOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.op, self.source)
    }
}

impl std::error::Error for PathOp {}

fn op_error(op: &'static str, source: io::Error) -> io::Error {
    io::Error::new(source.kind(), PathOp { op, source })
}

/// Go `os.ReadFile` (open, then read to the end; a failure names its
/// step). The buffer is sized from the file first, as Go's is, so a
/// secret is not left behind by a reallocation.
pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path).map_err(|e| op_error("open", e))?;
    let size = f
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
        .unwrap_or(0);
    let mut v = Vec::with_capacity(size.saturating_add(512));
    f.read_to_end(&mut v).map_err(|e| op_error("read", e))?;
    Ok(v)
}

/// The errno of an io::Error (an error without one by its kind).
fn errno(e: &io::Error) -> Option<i32> {
    let inner = e
        .get_ref()
        .and_then(|i| i.downcast_ref::<PathOp>())
        .map(|p| &p.source)
        .unwrap_or(e);
    if let Some(n) = inner.raw_os_error() {
        return Some(n);
    }
    match inner.kind() {
        io::ErrorKind::NotFound => Some(2),
        io::ErrorKind::PermissionDenied => Some(13),
        io::ErrorKind::NotADirectory => Some(20),
        io::ErrorKind::IsADirectory => Some(21),
        io::ErrorKind::InvalidInput => Some(22),
        _ => None,
    }
}

/// Go's `*PathError` text of a [`read_file`] failure: "<op> <path>: <errno>".
pub fn path_error_text(path: &str, e: &io::Error) -> String {
    let op = e
        .get_ref()
        .and_then(|i| i.downcast_ref::<PathOp>())
        .map(|p| p.op)
        .unwrap_or("open");
    let text = match errno(e) {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    };
    format!("{op} {path}: {text}")
}

/// A secret file that could not be used.
#[derive(Debug)]
pub enum SecretError {
    /// `os.ReadFile` failed.
    Read { path: String, err: io::Error },
    /// readInviteSecret: under 32 bytes once trimmed (`errNoSecret`).
    NoSecret,
    /// readSecretFile: empty once trimmed.
    Empty { path: String },
}

impl SecretError {
    /// Go `os.IsNotExist(err)` (ENOENT only).
    pub fn is_not_exist(&self) -> bool {
        matches!(self, SecretError::Read { err, .. } if errno(err) == Some(2))
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretError::Read { path, err } => f.write_str(&path_error_text(path, err)),
            SecretError::NoSecret => f.write_str("invite client secret not configured"),
            SecretError::Empty { path } => write!(f, "{path} is empty"),
        }
    }
}

impl std::error::Error for SecretError {}

/// The reader [`load`] and the secret helpers use (Go `os.ReadFile`).
pub type ReadFile<'a> = &'a dyn Fn(&Path) -> io::Result<Vec<u8>>;

/// `strings.TrimSpace(string(b))` into a zeroed buffer.
fn read_trimmed(read: ReadFile<'_>, path: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let raw = Zeroizing::new(read(Path::new(path)).map_err(|err| SecretError::Read {
        path: path.to_string(),
        err,
    })?);
    Ok(Zeroizing::new(strings::trim_space(&raw).to_vec()))
}

/// Go `readSecretFile` (main.go:204): trimmed, refused when empty.
pub fn read_secret_file(read: ReadFile<'_>, path: &str) -> Result<SecretBytes, SecretError> {
    let v = read_trimmed(read, path)?;
    if v.is_empty() {
        return Err(SecretError::Empty {
            path: path.to_string(),
        });
    }
    Ok(SecretBytes(v))
}

/// Go `readInviteSecret` (invite.go:913): trimmed, at least 32 bytes.
pub fn read_invite_secret(read: ReadFile<'_>, path: &str) -> Result<SecretBytes, SecretError> {
    let v = read_trimmed(read, path)?;
    if v.len() < 32 {
        return Err(SecretError::NoSecret);
    }
    Ok(SecretBytes(v))
}

/// Go `protectedGroupSet` (invite.go:928): lldap_admin,
/// lldap_password_manager, `extra` split on ',' and ' ', and the groups of
/// the core subdomains in the map file when it is readable.
pub fn protected_group_set(extra: &[u8], map_file: &Path, read: ReadFile<'_>) -> BTreeSet<Vec<u8>> {
    let mut set: BTreeSet<Vec<u8>> = [b"lldap_admin".to_vec(), b"lldap_password_manager".to_vec()]
        .into_iter()
        .collect();
    for g in strings::fields_func(extra, |r| r == ',' || r == ' ') {
        set.insert(g.to_vec());
    }
    const CORE: [&[u8]; 6] = [
        b"auth",
        b"traefik",
        b"hub",
        b"directory",
        b"enroll",
        b"metrics",
    ];
    if let Ok(b) = read(map_file) {
        for line in strings::split(&b, b"\n") {
            let line = strings::trim_space(line);
            if line.is_empty() || line.starts_with(b"#") {
                continue;
            }
            let (k, v, ok) = strings::cut(line, b"=");
            let key = strings::to_lower(strings::trim_space(k));
            let v = strings::trim_space(v);
            if ok && CORE.contains(&key.as_slice()) && !v.is_empty() {
                set.insert(v.to_vec());
            }
        }
    }
    set
}

/// The env reader [`load`] uses: the raw bytes of a variable (None =
/// unset). Production: [`env_get`].
pub type GetEnv<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

/// The process environment as bytes.
pub fn env_get(key: &str) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStringExt;
    std::env::var_os(key).map(OsStringExt::into_vec)
}

/// Go `envOr` for a string value: unset or empty = the fallback.
fn env_or(get: GetEnv<'_>, key: &'static str, fallback: &str) -> Result<String, StartupError> {
    match get(key) {
        Some(v) if !v.is_empty() => String::from_utf8(v).map_err(|_| StartupError::NotUtf8(key)),
        _ => Ok(fallback.to_string()),
    }
}

/// `loadConfig` plus main's own env and secret reads, in Go's order, and
/// the WARNING lines main logs for them (main.go:523-553).
pub fn load(get: GetEnv<'_>, read: ReadFile<'_>) -> Result<(Config, Vec<String>), StartupError> {
    let vault_addr = env_or(get, "VAULT_ADDR", "http://vault:8200")?;
    let vault_approle_mount = env_or(get, "VAULT_APPROLE_MOUNT", "approle")?;
    let vault_role_id_file = env_or(
        get,
        "VAULT_ROLE_ID_FILE",
        "/run/secrets/portcullis-enroll/role-id",
    )?;
    let vault_secret_id_file = env_or(
        get,
        "VAULT_SECRET_ID_FILE",
        "/run/secrets/portcullis-enroll/secret-id",
    )?;
    let ldap_url = env_or(get, "LLDAP_URL", "ldap://lldap:3890")?;
    let ldap_base_dn = env_or(get, "LLDAP_BASE_DN", "dc=portcullis,dc=local")?;
    let ldap_bind_dn = env_or(
        get,
        "LLDAP_BIND_DN",
        "uid=admin,ou=people,dc=portcullis,dc=local",
    )?;
    let ldap_bind_password = match get("LLDAP_BIND_PASSWORD") {
        Some(v) if !v.is_empty() => SecretBytes(Zeroizing::new(v)),
        Some(v) => {
            drop(Zeroizing::new(v));
            SecretBytes(Zeroizing::new(b"changeme".to_vec()))
        }
        None => SecretBytes(Zeroizing::new(b"changeme".to_vec())),
    };
    let domain = env_or(get, "PORTCULLIS_DOMAIN", "portcullis.local")?;
    let listen_addr = env_or(get, "LISTEN_ADDR", ":8443")?;
    let cert_ttl = env_or(get, "CERT_TTL", "720h")?;
    let pki_role = env_or(get, "PKI_ROLE", "client-cert")?;

    let secrets_dir = env_or(get, "ENROLL_SECRETS_DIR", "/run/secrets/portcullis-enroll")?;
    let keycloak_url = env_or(get, "KEYCLOAK_URL", "http://keycloak:8080")?;
    let gate_map_file = env_or(get, "GATE_MAP_FILE", "/etc/group-gate/map.conf")?;
    let invite_oidc_addr = env_or(get, "INVITE_OIDC_ADDR", ":8445")?;
    let extra_groups = get("INVITE_PROTECTED_GROUPS").unwrap_or_default();
    // main.go: right after loadConfig, before any other line (security
    // fix: a password in one of these would reach logs and error texts).
    startup_url_check("VAULT_ADDR", &vault_addr)?;
    ldap_url_check(&ldap_url)?;
    startup_url_check("KEYCLOAK_URL", &keycloak_url)?;

    let mut lines = Vec::new();
    let in_dir = |name: &str| format!("{secrets_dir}/{name}");
    let invite_client_secret = match read_invite_secret(read, &in_dir("invite-client-secret")) {
        Ok(s) => Some(s),
        Err(e) => {
            lines.push(format!("WARNING: invite login disabled: {e}"));
            None
        }
    };
    let invite_api_secret = match read_invite_secret(read, &in_dir("invite-api-secret")) {
        Ok(s) => Some(s),
        Err(e) => {
            lines.push(format!("WARNING: Hub invite API disabled: {e}"));
            None
        }
    };
    let protected_groups = protected_group_set(&extra_groups, Path::new(&gate_map_file), read);
    let nodeadm_api_secret = match read_invite_secret(read, &in_dir("nodeadm-api-secret")) {
        Ok(s) => Some(s),
        Err(e) => {
            if !e.is_not_exist() {
                lines.push(format!("WARNING: nodeadm's node signing disabled: {e}"));
            }
            None
        }
    };
    let keycloak_secret_file = PathBuf::from(in_dir("keycloak-client-secret"));
    let cfg = Config {
        vault_addr,
        vault_approle_mount,
        vault_role_id_file: PathBuf::from(vault_role_id_file),
        vault_secret_id_file: PathBuf::from(vault_secret_id_file),
        ldap_url,
        ldap_base_dn,
        ldap_bind_dn,
        ldap_bind_password,
        domain,
        listen_addr,
        cert_ttl,
        pki_role,
        secrets_dir,
        keycloak_url,
        keycloak_secret_file,
        invite_oidc_addr,
        invite_client_secret,
        invite_api_secret,
        nodeadm_api_secret,
        protected_groups,
    };
    Ok((cfg, lines))
}
