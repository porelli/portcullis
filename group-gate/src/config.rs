//! Configuration and environment variable parsing for group-gate.
//!
//! This module handles reading configuration from environment variables and
//! performing startup validation checks, matching the Python implementation's
//! behavior exactly.

use crate::pyfmt::py_repr_str;
use std::collections::BTreeSet;

/// A problem that prevents the gate from starting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupProblem(pub String);

/// Configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub domain: String,
    pub domain_ok: bool,
    pub listen_port: u16,
    pub policy_file: String,
    pub map_file: String,
    pub revoked_file: String,
    pub crl_urls: Vec<String>,
    pub delta_crl_urls: Vec<String>,
    pub yubikey_ca_file: String,
    pub browser_ca_file: String,
    pub opened_dir: String,
    pub opened_gid: u32,
    pub log_port: String,
    pub opened_prune_days: String,
    pub crl_refresh_seconds: f64,
    pub vpn_mode: String,
    pub vpn_public_enrol: bool,
    pub deny_users: BTreeSet<String>,
    pub core_subnets: Vec<String>,
}

/// Load configuration from environment variables.
///
/// Takes an injectable `get` closure to read environment variables, allowing
/// for testing with fake environments.
///
/// Returns Ok(Config) if all required variables are present and valid, or
/// Err(StartupProblem) if something prevents the gate from starting.
pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, StartupProblem> {
    // Read all environment variables with defaults
    let domain = get("PORTCULLIS_DOMAIN")
        .unwrap_or_default()
        .trim()
        .to_lowercase()
        .trim_end_matches('.')
        .to_string();

    let listen_port_str = get("GATE_PORT").unwrap_or_else(|| "8080".to_string());
    let listen_port: u16 = listen_port_str.parse().map_err(|_| {
        StartupProblem(format!(
            "GATE_PORT={:?} is not a valid port number",
            listen_port_str
        ))
    })?;

    let policy_file =
        get("GATE_POLICY_FILE").unwrap_or_else(|| "/hub-data/group-gate-policy.json".to_string());

    let map_file = get("GATE_MAP_FILE").unwrap_or_else(|| "/etc/group-gate/map.conf".to_string());

    let revoked_file = get("GATE_REVOKED_FILE")
        .unwrap_or_else(|| "/etc/group-gate/revocation/revoked-serials.txt".to_string());

    // CRL URLs are space-separated
    let crl_urls: Vec<String> = get("GATE_CRL_URLS")
        .unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect();

    let delta_crl_urls: Vec<String> = get("GATE_DELTA_CRL_URLS")
        .unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect();

    // Check for https:// URLs (R9)
    for url in crl_urls.iter().chain(delta_crl_urls.iter()) {
        if !url.starts_with("http://") {
            return Err(StartupProblem(
                "ERROR: GATE_CRL_URLS: only http:// URLs are supported".to_string(),
            ));
        }
    }

    let yubikey_ca_file = get("GATE_YUBIKEY_CA_FILE")
        .unwrap_or_else(|| "/etc/group-gate/ca/yubikey-ca.crt".to_string());

    let browser_ca_file = get("GATE_BROWSER_CA_FILE")
        .unwrap_or_else(|| "/etc/group-gate/ca/browser-ca.crt".to_string());

    let opened_dir = get("GATE_OPENED_DIR").unwrap_or_else(|| "/data/opened".to_string());

    let opened_gid_str = get("GATE_OPENED_GID").unwrap_or_else(|| "10001".to_string());
    let opened_gid: u32 = opened_gid_str.parse().map_err(|_| {
        StartupProblem(format!(
            "GATE_OPENED_GID={:?} is not a valid gid",
            opened_gid_str
        ))
    })?;

    let log_port = get("GATE_LOG_PORT").unwrap_or_default().trim().to_string();

    let opened_prune_days = get("GATE_OPENED_PRUNE_DAYS")
        .unwrap_or_default()
        .trim()
        .to_string();

    let crl_refresh_str = get("GATE_CRL_REFRESH_SECONDS").unwrap_or_else(|| "60".to_string());
    let crl_refresh_seconds: f64 = crl_refresh_str.parse().map_err(|_| {
        StartupProblem(format!(
            "GATE_CRL_REFRESH_SECONDS={:?} is not a valid number",
            crl_refresh_str
        ))
    })?;

    // VPN mode and public enrol
    let vpn_mode = get("GATE_VPN_MODE").unwrap_or_else(|| "apps".to_string());
    if !["apps", "admin", "server"].contains(&vpn_mode.as_str()) {
        return Err(StartupProblem(
            "GATE_VPN_MODE must be apps, admin or server".to_string(),
        ));
    }

    let vpn_public_enrol_str = get("GATE_VPN_PUBLIC_ENROL").unwrap_or_else(|| "true".to_string());
    let vpn_public_enrol = match vpn_public_enrol_str.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            return Err(StartupProblem(
                "GATE_VPN_PUBLIC_ENROL must be true or false".to_string(),
            ))
        }
    };

    // Deny users (comma-separated, stripped and lowercased)
    let deny_users: BTreeSet<String> = get("GATE_DENY_USERS")
        .unwrap_or_else(|| "portcullis-hub".to_string())
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Core subnets (space-separated IPv4 networks)
    // Python has VPN_RESERVED_DEFAULT + GATE_CORE_SUBNETS, parsed at import time
    let mut core_subnets = vec![
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "10.214.0.0/24".to_string(),
    ];

    let extra_subnets = get("GATE_CORE_SUBNETS").unwrap_or_default();
    for subnet in extra_subnets.split_whitespace() {
        // Validate it's an IPv4 network
        // Python uses ipaddress.IPv4Network(text, strict=False)
        // We need to parse and validate the format
        if !is_valid_ipv4_network(subnet) {
            return Err(StartupProblem(format!(
                "group-gate: GATE_CORE_SUBNETS entry {:?} is not an IPv4 network — refusing to start",
                subnet
            )));
        }
        core_subnets.push(subnet.to_string());
    }

    // Validate hostname
    let domain_ok = valid_hostname(&domain);

    let config = Config {
        domain,
        domain_ok,
        listen_port,
        policy_file,
        map_file,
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
        vpn_mode,
        vpn_public_enrol,
        deny_users,
        core_subnets,
    };

    // Run startup checks
    if let Some(problem) = startup_problem(&config, get) {
        return Err(StartupProblem(problem));
    }

    Ok(config)
}

/// Check for startup problems.
///
/// Returns Some(message) if the gate must not start, None if OK.
fn startup_problem(config: &Config, get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    // Required domain
    if !config.domain_ok {
        return Some(format!(
            "PORTCULLIS_DOMAIN={} is not a valid hostname",
            py_repr_str(&config.domain)
        ));
    }

    // Check for old CRL variables
    let old_vars = ["GATE_CRL_URL", "GATE_DELTA_CRL_URL"];
    let mut set_old_vars = Vec::new();
    for var in &old_vars {
        if let Some(val) = get(var) {
            if !val.trim().is_empty() {
                set_old_vars.push(*var);
            }
        }
    }

    if !set_old_vars.is_empty() {
        return Some(format!(
            "{} no longer exist: set GATE_CRL_URLS / GATE_DELTA_CRL_URLS (space-separated, both CAs' lists) and remove {}",
            set_old_vars.join(", "),
            set_old_vars.join(", ")
        ));
    }

    // Validate log port
    if !config.log_port.is_empty() {
        // Must be 1-5 digits
        if !config.log_port.chars().all(|c| c.is_ascii_digit()) || config.log_port.len() > 5 {
            return Some(format!(
                "GATE_LOG_PORT={} must be a port number other than GATE_PORT",
                py_repr_str(&config.log_port)
            ));
        }

        if let Ok(port) = config.log_port.parse::<u16>() {
            if port < 1 || port == config.listen_port {
                return Some(format!(
                    "GATE_LOG_PORT={} must be a port number other than GATE_PORT",
                    py_repr_str(&config.log_port)
                ));
            }
        } else {
            return Some(format!(
                "GATE_LOG_PORT={} must be a port number other than GATE_PORT",
                py_repr_str(&config.log_port)
            ));
        }
    }

    // Validate opened prune days
    if !config.opened_prune_days.is_empty() {
        if !config.opened_prune_days.chars().all(|c| c.is_ascii_digit())
            || config.opened_prune_days.len() > 5
        {
            return Some(format!(
                "GATE_OPENED_PRUNE_DAYS={} must be a positive number of days",
                py_repr_str(&config.opened_prune_days)
            ));
        }

        if let Ok(days) = config.opened_prune_days.parse::<u32>() {
            if days < 1 {
                return Some(format!(
                    "GATE_OPENED_PRUNE_DAYS={} must be a positive number of days",
                    py_repr_str(&config.opened_prune_days)
                ));
            }
        } else {
            return Some(format!(
                "GATE_OPENED_PRUNE_DAYS={} must be a positive number of days",
                py_repr_str(&config.opened_prune_days)
            ));
        }
    }

    None
}

/// Validate a hostname per contract §4.
///
/// A valid hostname: lowercase, at least two labels, no port, no trailing dot,
/// no wildcard, at most 253 characters.
fn valid_hostname(value: &str) -> bool {
    // Must be at most 253 characters
    if value.is_empty() || value.len() > 253 {
        return false;
    }

    // Must have at least two labels (contains at least one dot)
    if !value.contains('.') {
        return false;
    }

    // Must not contain invalid characters or be malformed
    // Split into labels and validate each
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    for label in labels {
        if !valid_label(label) {
            return false;
        }
    }

    true
}

/// Validate a DNS label.
///
/// A valid label: 1-63 characters, starts and ends with alphanumeric,
/// may contain hyphens in the middle.
fn valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }

    // Must start with alphanumeric
    let first = match label.chars().next() {
        Some(c) => c,
        None => return false,
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }

    // Must end with alphanumeric
    let last = match label.chars().last() {
        Some(c) => c,
        None => return false,
    };
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }

    // All characters must be lowercase alphanumeric or hyphen
    for c in label.chars() {
        if !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '-' {
            return false;
        }
    }

    true
}

/// Validate an IPv4 network in CIDR notation.
///
/// Python uses ipaddress.IPv4Network(text, strict=False), which allows:
/// - Standard CIDR notation: "192.168.1.0/24"
/// - Non-strict mode: accepts any host bits set (e.g., "192.168.1.1/24")
fn is_valid_ipv4_network(text: &str) -> bool {
    // Split by '/' and destructure
    let mut parts = text.split('/');
    let (ip_part, prefix_part) = match (parts.next(), parts.next(), parts.next()) {
        (Some(ip), Some(prefix), None) => (ip, prefix),
        _ => return false,
    };

    // Validate IP address (a.b.c.d where each is 0-255)
    let octets: Vec<&str> = ip_part.split('.').collect();
    if octets.len() != 4 {
        return false;
    }

    for octet in octets {
        if let Ok(val) = octet.parse::<u8>() {
            // Valid octet (0-255)
            let _ = val;
        } else {
            return false;
        }
    }

    // Validate prefix length (0-32)
    if let Ok(prefix) = prefix_part.parse::<u8>() {
        if prefix > 32 {
            return false;
        }
    } else {
        return false;
    }

    true
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn env_getter(env: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
        move |key: &str| env.get(key).cloned()
    }

    #[test]
    fn test_valid_hostname() {
        // Valid hostnames
        assert!(valid_hostname("example.com"));
        assert!(valid_hostname("sub.example.com"));
        assert!(valid_hostname("a.b"));
        assert!(valid_hostname("test-host.example.com"));

        // Invalid hostnames
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("example")); // Single label
        assert!(!valid_hostname("example.")); // Trailing dot (should be stripped before this)
        assert!(!valid_hostname("example..com")); // Empty label
        assert!(!valid_hostname("-example.com")); // Starts with hyphen
        assert!(!valid_hostname("example-.com")); // Ends with hyphen
        assert!(!valid_hostname("Example.com")); // Uppercase (should be lowercased before this)
        assert!(!valid_hostname(&"a".repeat(254))); // Too long
    }

    #[test]
    fn test_valid_label() {
        // Valid labels
        assert!(valid_label("example"));
        assert!(valid_label("test-label"));
        assert!(valid_label("a"));
        assert!(valid_label("0"));
        assert!(valid_label("a0"));
        assert!(valid_label("0a"));

        // Invalid labels
        assert!(!valid_label(""));
        assert!(!valid_label("-test"));
        assert!(!valid_label("test-"));
        assert!(!valid_label("test_label")); // Underscore not allowed
        assert!(!valid_label(&"a".repeat(64))); // Too long
    }

    #[test]
    fn test_is_valid_ipv4_network() {
        // Valid networks
        assert!(is_valid_ipv4_network("192.168.1.0/24"));
        assert!(is_valid_ipv4_network("10.0.0.0/8"));
        assert!(is_valid_ipv4_network("172.16.0.0/12"));
        assert!(is_valid_ipv4_network("0.0.0.0/0"));
        assert!(is_valid_ipv4_network("255.255.255.255/32"));
        // Non-strict mode: host bits set
        assert!(is_valid_ipv4_network("192.168.1.1/24"));

        // Invalid networks
        assert!(!is_valid_ipv4_network("192.168.1.0")); // No prefix
        assert!(!is_valid_ipv4_network("192.168.1.0/"));
        assert!(!is_valid_ipv4_network("192.168.1.0/33")); // Invalid prefix
        assert!(!is_valid_ipv4_network("256.0.0.0/8")); // Invalid octet
        assert!(!is_valid_ipv4_network("192.168.1/24")); // Three octets only
        assert!(!is_valid_ipv4_network("not_a_network"));
    }

    #[test]
    fn test_base_config() {
        let env = make_env(&[("PORTCULLIS_DOMAIN", "example.com")]);
        let get = env_getter(&env);
        let config = from_env(&get).unwrap();

        assert_eq!(config.domain, "example.com");
        assert!(config.domain_ok);
        assert_eq!(config.listen_port, 8080);
    }
}
