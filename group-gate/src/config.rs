//! The gate's configuration: every module-level environment read of
//! `group-gate.py` (lines ~226–310, `_reserved_nets` ~1746,
//! `vpn_mode_from_env` ~2139) and `startup_problem()` (~4802).
//!
//! The order is Python's: `GATE_PORT` (`int()`), `GATE_OPENED_GID`
//! (`int()`), `GATE_CRL_REFRESH_SECONDS` (`float()`), `_reserved_nets`,
//! `vpn_mode_from_env`, then `startup_problem()` (domain, old CRL
//! variables, log port, prune days). Rust-only refusals come after every
//! Python check, so whenever Python refuses, Rust refuses with Python's
//! exact text: pathological numbers Python accepts (provisional, awaiting a
//! ruling), then R9 (CRL URLs other than `http://`). A value that isn't
//! UTF-8 is refused as it is read (I3).

use crate::hosts::valid_hostname;
use crate::policy::sibling_file;
use crate::pyfmt::py_repr_str;
use crate::pyipaddress::IPv4Network;
use crate::pynum::{py_float, py_int, PyInt};
use crate::pyunicode::{py_lower, py_split, py_strip};
use crate::vpn::{public_enrol_value, vpn_mode_value};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;

/// A refusal printed as it is (one line on stderr, exit 1): the text of
/// Python's import-time `SystemExit`, or a Rust-only start-up refusal
/// (`ERROR: …`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportError(pub String);

/// `startup_problem()`'s exact text; printed as
/// `group-gate: <text> — refusing to start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupProblem(pub String);

/// Why the gate must not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Import(ImportError),
    Startup(StartupProblem),
}

impl From<ImportError> for ConfigError {
    fn from(e: ImportError) -> Self {
        ConfigError::Import(e)
    }
}

impl From<StartupProblem> for ConfigError {
    fn from(e: StartupProblem) -> Self {
        ConfigError::Startup(e)
    }
}

impl fmt::Display for ConfigError {
    /// The exact line the gate prints before exiting 1.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Import(ImportError(text)) => f.write_str(text),
            ConfigError::Startup(StartupProblem(text)) => {
                write!(f, "group-gate: {text} — refusing to start")
            }
        }
    }
}

/// `VPN_MODES` (GATE_VPN_MODE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnMode {
    Apps,
    Admin,
    Server,
}

impl VpnMode {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnMode::Apps => "apps",
            VpnMode::Admin => "admin",
            VpnMode::Server => "server",
        }
    }
}

/// `VPN_RESERVED_DEFAULT`.
pub const VPN_RESERVED_DEFAULT: [&str; 3] = ["172.16.0.0/12", "192.168.0.0/16", "10.214.0.0/24"];
/// `OLD_CRL_VARIABLES`.
pub const OLD_CRL_VARIABLES: [&str; 2] = ["GATE_CRL_URL", "GATE_DELTA_CRL_URL"];
/// R9's refusal.
pub const R9_TEXT: &str = "ERROR: GATE_CRL_URLS: only http:// URLs are supported";

/// The proxy schemes urllib's `getproxies_environment` would use for an
/// http:// CRL fetch (a redirect may lead to https://; `all` covers both).
/// A variable of any case naming one, set non-empty, refuses the start
/// (ruling (a); fix round 2: any case, `proxy_scheme`).
pub const PROXY_SCHEMES: [&str; 3] = ["http", "https", "all"];

/// `getproxies_environment`'s match: a name of more than 5 characters
/// whose 6th from the end is `_` and whose last five `.lower()` to
/// `proxy`; the scheme is the rest `.lower()`ed. None otherwise (also for
/// a name that isn't UTF-8: its scheme can't be one of ours).
pub fn proxy_scheme(name: &OsStr) -> Option<String> {
    let name = name.to_str()?;
    let chars: Vec<char> = name.chars().collect();
    let n = chars.len();
    if n <= 5 {
        return None;
    }
    let underscore = chars.get(n.checked_sub(6)?)?;
    let tail: String = chars.get(n.checked_sub(5)?..)?.iter().collect();
    if *underscore != '_' || py_lower(&tail) != "proxy" {
        return None;
    }
    let head: String = chars.get(..n.checked_sub(6)?)?.iter().collect();
    Some(py_lower(&head))
}

/// The configuration of a gate that may start (every check passed).
/// `DOMAIN_OK` is always true here, so it has no field.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// LISTEN_PORT (GATE_PORT, default 8080).
    pub listen_port: u16,
    /// POLICY_FILE.
    pub policy_file: String,
    /// MAP_FILE.
    pub map_file: String,
    /// DOMAIN: PORTCULLIS_DOMAIN `.strip().lower().rstrip(".")`, a valid hostname.
    pub domain: String,
    /// REVOKED_FILE.
    pub revoked_file: String,
    /// CRL_URLS (GATE_CRL_URLS `.split()`).
    pub crl_urls: Vec<String>,
    /// DELTA_CRL_URLS (GATE_DELTA_CRL_URLS `.split()`).
    pub delta_crl_urls: Vec<String>,
    /// YUBIKEY_CA_FILE.
    pub yubikey_ca_file: String,
    /// BROWSER_CA_FILE.
    pub browser_ca_file: String,
    /// OPENED_DIR.
    pub opened_dir: String,
    /// OPENED_GID (GATE_OPENED_GID, default 10001).
    pub opened_gid: u32,
    /// LOG_PORT: GATE_LOG_PORT `.strip()`, "" = off, else 1–5 ASCII digits (as written).
    pub log_port: String,
    /// OPENED_PRUNE_DAYS: GATE_OPENED_PRUNE_DAYS `.strip()`, "" = off, else 1–5 ASCII digits.
    pub opened_prune_days: String,
    /// CRL_REFRESH_SECONDS (GATE_CRL_REFRESH_SECONDS, default 60), as Python
    /// keeps it (CrlCache clamps to ≥ 1.0 itself).
    pub crl_refresh_seconds: f64,
    /// CRL_STATE_FILE (GATE_CRL_STATE_FILE, default /data/crl-order.json;
    /// "" = the lists' order kept in memory only).
    pub crl_state_file: String,
    /// DENY_USERS.
    pub deny_users: BTreeSet<String>,
    /// GATE_MAP (default ""), the map.conf override `load_static_map()`
    /// reads at every call (Python: `os.environ.get("GATE_MAP", "")`; the
    /// environment never changes, so reading it once is the same).
    pub gate_map: String,
    /// VPN_RESERVED: VPN_RESERVED_DEFAULT + GATE_CORE_SUBNETS `.split()`.
    pub vpn_reserved: Vec<IPv4Network>,
    /// VPN_MODE.
    pub vpn_mode: VpnMode,
    /// VPN_PUBLIC_ENROL.
    pub vpn_public_enrol: bool,
    /// ATTRIBUTES_FILE: GATE_ATTRIBUTES_FILE, default `user-attributes.json`
    /// in POLICY_FILE's directory.
    pub attributes_file: String,
    /// VPN_FILE (GATE_VPN_FILE, default /vpn-doc/vpn.json).
    pub vpn_file: String,
    /// IMPERSONATION_FILE (GATE_IMPERSONATION_FILE, default
    /// /hub-data/impersonation.json).
    pub impersonation_file: String,
    /// PORTAL_FILE (GATE_PORTAL_FILE, default `portal-apps.json` in
    /// POLICY_FILE's directory).
    pub portal_file: String,
    /// Shadow mode (branch shadow/group-gate-rust only, never merged):
    /// GATE_SHADOW_UPSTREAM `http://<host>:<port>`, None = off.
    pub shadow_upstream: Option<crate::shadow::Upstream>,
}

impl Config {
    /// `int(LOG_PORT)`, None when off.
    pub fn log_port_number(&self) -> Option<u16> {
        self.log_port.parse().ok()
    }

    /// `int(OPENED_PRUNE_DAYS)`, None when off.
    pub fn opened_prune_days_number(&self) -> Option<u32> {
        self.opened_prune_days.parse().ok()
    }

    /// The configuration from the process environment.
    pub fn from_process_env() -> Result<Config, ConfigError> {
        let names: Vec<OsString> = std::env::vars_os().map(|(name, _)| name).collect();
        Config::from_env(&|name| std::env::var_os(name), &names)
    }

    /// Reads every variable through `get` (None = unset) and runs every
    /// start-up check, in Python's order. `names` = every variable's name
    /// (`os.environ`'s keys, in its order: the proxy check scans them).
    pub fn from_env(
        get: &dyn Fn(&str) -> Option<OsString>,
        names: &[OsString],
    ) -> Result<Config, ConfigError> {
        let read = |name: &str, default: &str| -> Result<String, ImportError> {
            Ok(read_opt(get, name)?.unwrap_or_else(|| default.to_string()))
        };

        let port_text = read("GATE_PORT", "8080")?;
        let listen_port = parse_int("GATE_PORT", &port_text)?;
        let policy_file = read("GATE_POLICY_FILE", "/hub-data/group-gate-policy.json")?;
        let map_file = read("GATE_MAP_FILE", "/etc/group-gate/map.conf")?;
        let domain_raw = read("PORTCULLIS_DOMAIN", "")?;
        let domain = py_lower(py_strip(&domain_raw))
            .trim_end_matches('.')
            .to_string();
        let revoked_file = read(
            "GATE_REVOKED_FILE",
            "/etc/group-gate/revocation/revoked-serials.txt",
        )?;
        let crl_urls = split_owned(&read("GATE_CRL_URLS", "")?);
        let delta_crl_urls = split_owned(&read("GATE_DELTA_CRL_URLS", "")?);
        let yubikey_ca_file = read("GATE_YUBIKEY_CA_FILE", "/etc/group-gate/ca/yubikey-ca.crt")?;
        let browser_ca_file = read("GATE_BROWSER_CA_FILE", "/etc/group-gate/ca/browser-ca.crt")?;
        let opened_dir = read("GATE_OPENED_DIR", "/data/opened")?;
        let gid_text = read("GATE_OPENED_GID", "10001")?;
        let opened_gid = parse_int("GATE_OPENED_GID", &gid_text)?;
        let log_port = py_strip(&read("GATE_LOG_PORT", "")?).to_string();
        let opened_prune_days = py_strip(&read("GATE_OPENED_PRUNE_DAYS", "")?).to_string();
        let refresh_text = read("GATE_CRL_REFRESH_SECONDS", "60")?;
        let crl_refresh_seconds = py_float(&refresh_text)
            .ok_or_else(|| not_a_number("GATE_CRL_REFRESH_SECONDS", &refresh_text))?;
        let mut crl_state_file = read("GATE_CRL_STATE_FILE", crate::crl::CRL_STATE_FILE_DEFAULT)?;
        let deny_users: BTreeSet<String> = read("GATE_DENY_USERS", "portcullis-hub")?
            .split(',')
            .map(py_strip)
            .filter(|u| !u.is_empty())
            .map(py_lower)
            .collect();

        // ATTRIBUTES_FILE (~1087), VPN_FILE (~1725): plain reads.
        let attributes_env = read_opt(get, "GATE_ATTRIBUTES_FILE")?;
        let attributes_file = sibling_file(
            attributes_env.as_deref(),
            &policy_file,
            "user-attributes.json",
        );
        let vpn_file = read("GATE_VPN_FILE", "/vpn-doc/vpn.json")?;
        // PORTAL_FILE (~684): GATE_PORTAL_FILE, default portal-apps.json
        // in POLICY_FILE's directory.
        let portal_env = read_opt(get, "GATE_PORTAL_FILE")?;
        let portal_file = crate::policy::portal_file(portal_env.as_deref(), &policy_file);

        // _reserved_nets()
        let mut vpn_reserved = Vec::new();
        let core_subnets = read("GATE_CORE_SUBNETS", "")?;
        for text in VPN_RESERVED_DEFAULT
            .iter()
            .copied()
            .chain(py_split(&core_subnets))
        {
            let net = IPv4Network::parse_non_strict(text).ok_or_else(|| {
                ImportError(format!(
                    "group-gate: GATE_CORE_SUBNETS entry {} is not an IPv4 network — refusing to start",
                    py_repr_str(text)
                ))
            })?;
            vpn_reserved.push(net);
        }

        // vpn_mode_from_env(): the mode is checked before the second read.
        let import = |e: String| ImportError(format!("group-gate: {e}"));
        let vpn_mode =
            vpn_mode_value(read_opt(get, "GATE_VPN_MODE")?.as_deref()).map_err(import)?;
        let vpn_public_enrol =
            public_enrol_value(read_opt(get, "GATE_VPN_PUBLIC_ENROL")?.as_deref())
                .map_err(import)?;
        // IMPERSONATION_FILE (~2308).
        let impersonation_file = read("GATE_IMPERSONATION_FILE", "/hub-data/impersonation.json")?;

        // startup_problem()
        let mut old = Vec::new();
        for name in OLD_CRL_VARIABLES {
            if !py_strip(&read(name, "")?).is_empty() {
                old.push(name);
            }
        }
        if let Some(problem) =
            startup_problem(&domain, &old, &log_port, listen_port, &opened_prune_days)
        {
            return Err(problem.into());
        }

        // Rust-only refusals (after every Python check).
        let listen_port = match listen_port {
            PyInt::Small(n) => u16::try_from(n).ok().filter(|p| *p >= 1),
            PyInt::Big => None,
        }
        .ok_or_else(|| {
            ImportError(format!(
                "ERROR: GATE_PORT: {} must be a port number from 1 to 65535",
                py_repr_str(&port_text)
            ))
        })?;
        let opened_gid = match opened_gid {
            PyInt::Small(n) => u32::try_from(n).ok().filter(|g| *g != u32::MAX),
            PyInt::Big => None,
        }
        .ok_or_else(|| {
            ImportError(format!(
                "ERROR: GATE_OPENED_GID: {} must be a group id from 0 to 4294967294",
                py_repr_str(&gid_text)
            ))
        })?;
        if !(crl_refresh_seconds.is_finite() && crl_refresh_seconds > 0.0) {
            return Err(ImportError(format!(
                "ERROR: GATE_CRL_REFRESH_SECONDS: {} must be a positive finite number of seconds",
                py_repr_str(&refresh_text)
            ))
            .into());
        }
        // Shadow mode: the upstream gate owns /data (its opened log and
        // CRL order state); this gate keeps its CRL order in memory only.
        let shadow_text = read("GATE_SHADOW_UPSTREAM", "")?;
        let shadow_upstream = if shadow_text.is_empty() {
            None
        } else {
            crl_state_file = String::new();
            Some(crate::shadow::Upstream::parse(&shadow_text).ok_or_else(|| {
                ImportError(
                    "ERROR: GATE_SHADOW_UPSTREAM must be http://<host>:<port> — refusing to start"
                        .to_string(),
                )
            })?)
        };
        // GATE_MAP: Python reads it only at request time, so its only
        // refusal (not UTF-8, I3) comes after every Python check.
        let gate_map = read("GATE_MAP", "")?;
        if crl_urls
            .iter()
            .chain(delta_crl_urls.iter())
            .any(|u| !u.starts_with("http://"))
        {
            return Err(ImportError(R9_TEXT.to_string()).into());
        }
        // Ruling (CRL fetch) (a): urllib.request would send the CRL
        // fetches through a proxy from these (`getproxies_environment`:
        // any non-empty value); this gate has no proxy client. Checked
        // for presence only: the value is never decoded or printed. Any
        // case of the name (`proxy_scheme`, as urllib matches them).
        for os_name in names {
            let Some(scheme) = proxy_scheme(os_name) else {
                continue;
            };
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if PROXY_SCHEMES.contains(&scheme.as_str()) && get(name).is_some_and(|v| !v.is_empty())
            {
                return Err(ImportError(format!(
                    "ERROR: {name}: is set, but group-gate fetches its CRLs without a proxy (Python's urllib would use it): unset it"
                ))
                .into());
            }
        }

        Ok(Config {
            listen_port,
            policy_file,
            map_file,
            domain,
            revoked_file,
            crl_urls,
            delta_crl_urls,
            yubikey_ca_file,
            browser_ca_file,
            opened_dir,
            opened_gid,
            log_port,
            opened_prune_days,
            crl_refresh_seconds,
            crl_state_file,
            deny_users,
            gate_map,
            vpn_reserved,
            vpn_mode,
            vpn_public_enrol,
            attributes_file,
            vpn_file,
            impersonation_file,
            portal_file,
            shadow_upstream,
        })
    }
}

/// One variable: None = unset; a value that isn't UTF-8 is refused (I3).
fn read_opt(
    get: &dyn Fn(&str) -> Option<OsString>,
    name: &str,
) -> Result<Option<String>, ImportError> {
    match get(name) {
        None => Ok(None),
        Some(value) => value
            .into_string()
            .map(Some)
            .map_err(|_| ImportError(format!("ERROR: {name}: value is not valid UTF-8"))),
    }
}

fn not_a_number(name: &str, text: &str) -> ImportError {
    ImportError(format!(
        "ERROR: {name}: {} is not a valid number",
        py_repr_str(text)
    ))
}

fn parse_int(name: &str, text: &str) -> Result<PyInt, ImportError> {
    py_int(text).ok_or_else(|| not_a_number(name, text))
}

fn split_owned(s: &str) -> Vec<String> {
    py_split(s).into_iter().map(str::to_string).collect()
}

/// `re.fullmatch(r"[0-9]{1,5}", s)`.
fn one_to_five_digits(s: &str) -> bool {
    (1..=5).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// `startup_problem()`: why the gate must not start, or None.
fn startup_problem(
    domain: &str,
    old: &[&str],
    log_port: &str,
    listen_port: PyInt,
    opened_prune_days: &str,
) -> Option<StartupProblem> {
    if !valid_hostname(domain) {
        return Some(StartupProblem(format!(
            "PORTCULLIS_DOMAIN={} is not a valid hostname",
            py_repr_str(domain)
        )));
    }
    if !old.is_empty() {
        let names = old.join(", ");
        return Some(StartupProblem(format!(
            "{names} no longer exist: set GATE_CRL_URLS / GATE_DELTA_CRL_URLS \
             (space-separated, both CAs' lists) and remove {names}"
        )));
    }
    if !log_port.is_empty() {
        let port = one_to_five_digits(log_port)
            .then(|| log_port.parse::<u32>().ok())
            .flatten();
        let ok = port.is_some_and(|p| {
            (1..=65535).contains(&p) && PyInt::Small(i128::from(p)) != listen_port
        });
        if !ok {
            return Some(StartupProblem(format!(
                "GATE_LOG_PORT={} must be a port number other than GATE_PORT",
                py_repr_str(log_port)
            )));
        }
    }
    if !opened_prune_days.is_empty() {
        let days = one_to_five_digits(opened_prune_days)
            .then(|| opened_prune_days.parse::<u32>().ok())
            .flatten();
        if !days.is_some_and(|d| d >= 1) {
            return Some(StartupProblem(format!(
                "GATE_OPENED_PRUNE_DAYS={} must be a positive number of days",
                py_repr_str(opened_prune_days)
            )));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn hostnames() {
        for ok in ["example.com", "a.b", "1.2", "test-host.example.com"] {
            assert!(valid_hostname(ok), "{ok}");
        }
        let long = format!("{}.com", "a".repeat(64));
        for bad in [
            "",
            "example",
            "example.",
            ".example",
            "example..com",
            "-a.com",
            "a-.com",
            "Example.com",
            "exa_mple.com",
            "example.com\n",
            long.as_str(),
        ] {
            assert!(!valid_hostname(bad), "{bad:?}");
        }
    }

    #[test]
    fn display_is_the_printed_line() {
        let e: ConfigError = StartupProblem("x".into()).into();
        assert_eq!(e.to_string(), "group-gate: x — refusing to start");
        let e: ConfigError = ImportError("ERROR: y".into()).into();
        assert_eq!(e.to_string(), "ERROR: y");
    }
}
