//! Hosts and map.conf: group-gate.py's `HOSTNAME_RE` / `LABEL_RE` /
//! `valid_hostname()` (~259), `core_hosts()` (~282), `gated_core_hosts()`
//! (~345), `load_static_map()` (~357), `build_group_map()` (~384),
//! `_PORT_RE` / `normalize_host()` (~3420) and the constants next to them.
//!
//! Python's patterns use only ASCII character classes (`[a-z0-9-]`,
//! `[0-9]`) and no flags, so Python's Unicode-aware `re` and Rust's
//! `regex` match the same strings; the only non-ASCII-sensitive parts are
//! `.` in HOSTNAME_RE's lookahead (any character but `\n`, counted in code
//! points) and `fullmatch` (whole input, no trailing-`\n` leniency), both
//! reproduced explicitly. `hosts.json` holds non-ASCII digits / letters /
//! spaces that prove it.

use crate::policy_error::PolicyError;
use crate::pyfmt::py_repr_str;
use crate::pyjson::PyValue as Value;
use crate::pyunicode::{py_lower, py_strip};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// CORE_SUBDOMAINS: with `<domain>` itself, the core hosts.
pub const CORE_SUBDOMAINS: [&str; 8] = [
    "auth",
    "traefik",
    "hub",
    "directory",
    "enroll",
    "people",
    "metrics",
    "mcp",
];
/// CORE_DEFAULT_GROUP: a core host map.conf lacks (fail closed).
pub const CORE_DEFAULT_GROUP: &str = "lldap_admin";
/// GATED_CORE_SUBDOMAINS: the core subdomains `core` must list.
pub const GATED_CORE_SUBDOMAINS: [&str; 5] = ["traefik", "hub", "directory", "people", "metrics"];
/// ANY_SIGNED_IN: map.conf's "any signed-in user"; valid ONLY in map.conf /
/// GATE_MAP.
pub const ANY_SIGNED_IN: &str = "*";
/// DENY_GROUP: the reserved group; always denies, nobody may claim it.
pub const DENY_GROUP: &str = "__portcullis_deny__";
/// The brief's name for DENY_GROUP.
pub const RESERVED_GROUP: &str = DENY_GROUP;

/// HOSTNAME_RE without its lookahead `(?=.{1,253}\Z)` (checked by
/// `valid_hostname`), anchored on the whole input.
static HOSTNAME_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        .ok()
});
/// LABEL_RE, anchored on the whole input.
static LABEL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").ok());
/// `_PORT_RE = re.compile(r":[0-9]{1,5}\Z")` (`\Z` = Rust's `\z`).
static PORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r":[0-9]{1,5}\z").ok());

/// `re.fullmatch(rx, value)`: Rust's `$` (no `m` flag) is the end of the
/// input only; the `\n` check is belt and braces (no pattern here matches
/// `\n`). A pattern that failed to compile matches nothing (fail closed).
fn fullmatch(rx: &LazyLock<Option<Regex>>, value: &str) -> bool {
    !value.contains('\n') && rx.as_ref().is_some_and(|r| r.is_match(value))
}

/// `valid_hostname()`: `HOSTNAME_RE.fullmatch(value)` — lowercase, at least
/// two labels, 1–253 characters (code points, as Python counts), no port,
/// no trailing dot, no wildcard.
pub fn valid_hostname(value: &str) -> bool {
    (1..=253).contains(&value.chars().count()) && fullmatch(&HOSTNAME_RE, value)
}

/// `LABEL_RE.fullmatch(label)`: one DNS label.
pub fn valid_label(label: &str) -> bool {
    fullmatch(&LABEL_RE, label)
}

/// `normalize_host()`: the first X-Forwarded-Host value (`split(",")[0]`),
/// `strip()`ped, `lower()`ed, one numeric `:<port>` (1–5 ASCII digits) at
/// the very end removed, then trailing dots stripped. Python returns a
/// string for every input; the result still has to pass `valid_hostname`.
pub fn normalize_host(raw: &str) -> String {
    let first = raw.split(',').next().unwrap_or_default();
    let host = py_lower(py_strip(first));
    let host = match PORT_RE.as_ref() {
        // At most one match: the pattern is anchored at the end.
        Some(rx) => rx.replace(&host, "").into_owned(),
        // Never happens; an unstripped port fails valid_hostname (closed).
        None => host,
    };
    host.trim_end_matches('.').to_string()
}

/// `core_hosts()`: `<domain>` and `<core sub>.<domain>`; empty unless the
/// domain is a valid hostname (`DOMAIN_OK`).
pub fn core_hosts(domain: &str) -> BTreeSet<String> {
    hosts_of(domain, &CORE_SUBDOMAINS)
}

/// `gated_core_hosts()`: `<domain>` and `<gated core sub>.<domain>`.
pub fn gated_core_hosts(domain: &str) -> BTreeSet<String> {
    hosts_of(domain, &GATED_CORE_SUBDOMAINS)
}

fn hosts_of(domain: &str, subs: &[&str]) -> BTreeSet<String> {
    if !valid_hostname(domain) {
        return BTreeSet::new();
    }
    std::iter::once(domain.to_string())
        .chain(subs.iter().map(|s| format!("{s}.{domain}")))
        .collect()
}

/// `DENY_USERS` lives in `Config::deny_users` (it is read from
/// GATE_DENY_USERS); this is Python's `user.lower() in DENY_USERS`.
pub fn is_deny_user(deny_users: &BTreeSet<String>, user: &str) -> bool {
    deny_users.contains(&py_lower(user))
}

/// `load_static_map()`'s dict: subdomain label → group, in Python's dict
/// order (first insertion's position, last value), which its start-up
/// line `static group mappings: {…}` prints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticMap {
    entries: Vec<(String, String)>,
    index: BTreeMap<String, usize>,
}

impl StaticMap {
    /// `mapping[sub] = group`.
    fn insert(&mut self, sub: String, group: String) {
        match self.index.get(&sub).and_then(|&i| self.entries.get_mut(i)) {
            Some(entry) => entry.1 = group,
            None => {
                self.index.insert(sub.clone(), self.entries.len());
                self.entries.push((sub, group));
            }
        }
    }

    /// The entries in dict order.
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    pub fn get(&self, sub: &str) -> Option<&str> {
        self.index
            .get(sub)
            .and_then(|&i| self.entries.get(i))
            .map(|(_, g)| g.as_str())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `repr(mapping)`: `{'a': 'b', 'c': 'd'}`.
    pub fn py_repr(&self) -> String {
        let items: Vec<String> = self
            .entries
            .iter()
            .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr_str(v)))
            .collect();
        format!("{{{}}}", items.join(", "))
    }
}

/// map.conf's text as Python's text-mode `open()` yields it: strict UTF-8
/// (UTF-8 mode, Python 3.15), universal newlines (`\r\n` and a lone `\r`
/// end a line, like `\n`; nothing else does).
fn read_map_lines(path: &str) -> Result<Option<Vec<String>>, PolicyError> {
    // os.path.isfile(): follows symlinks; any stat error = not a file.
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    let unreadable = |reason: String| PolicyError::MapUnreadable {
        path: path.to_string(),
        reason,
    };
    let bytes = std::fs::read(path).map_err(|e| unreadable(e.kind().to_string()))?;
    let text = String::from_utf8(bytes).map_err(|_| unreadable("not valid UTF-8".to_string()))?;
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    Ok(Some(text.split('\n').map(str::to_string).collect()))
}

/// `load_static_map()`: map.conf (`path` = MAP_FILE) plus the GATE_MAP
/// override (`env_map`, None = unset), keyed by subdomain label. An entry
/// that is not a single DNS label is skipped with Python's log line (sent
/// to `log`, after the whole input was read, as Python prints).
pub fn load_static_map(
    path: &str,
    env_map: Option<&str>,
    log: &mut dyn FnMut(String),
) -> Result<StaticMap, PolicyError> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(lines) = read_map_lines(path)? {
        for line in &lines {
            let line = py_strip(line);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((sub, group)) = line.split_once('=') {
                pairs.push((sub.to_string(), group.to_string()));
            }
        }
    }
    for pair in env_map.unwrap_or_default().split(',') {
        let pair = py_strip(pair);
        if let Some((sub, group)) = pair.split_once('=') {
            pairs.push((sub.to_string(), group.to_string()));
        }
    }
    let mut mapping = StaticMap::default();
    for (sub, group) in pairs {
        let sub = py_lower(py_strip(&sub));
        let group = py_strip(&group).to_string();
        if !valid_label(&sub) {
            log(format!(
                "group-gate: ignoring map entry {} (not a subdomain label)",
                py_repr_str(&sub)
            ));
            continue;
        }
        mapping.insert(sub, group);
    }
    Ok(mapping)
}

/// `build_group_map()`: the required group per full hostname — map.conf's
/// `<sub>` entries as `<sub>.<domain>`, every core host defaulting to
/// `lldap_admin`, then the policy file's `groups` (non-core hosts only; `*`
/// ignored). Re-reads map.conf like Python (every request). Empty without
/// a valid domain (map.conf is then not read). Key shapes were validated
/// by the policy loader.
pub fn build_group_map(
    domain: &str,
    map_file: &str,
    env_map: Option<&str>,
    policy_doc: &Value,
    log: &mut dyn FnMut(String),
) -> Result<BTreeMap<String, String>, PolicyError> {
    if !valid_hostname(domain) {
        return Ok(BTreeMap::new());
    }
    let mut mapping: BTreeMap<String, String> = load_static_map(map_file, env_map, log)?
        .entries()
        .iter()
        .map(|(sub, group)| (format!("{sub}.{domain}"), group.clone()))
        .collect();
    let core = core_hosts(domain);
    for host in &core {
        mapping
            .entry(host.clone())
            .or_insert_with(|| CORE_DEFAULT_GROUP.to_string());
    }
    let hub_groups = policy_doc
        .as_object()
        .and_then(|doc| doc.get("groups"))
        .and_then(Value::as_object);
    for (host, group) in hub_groups.into_iter().flatten() {
        let Some(group) = group.as_str().map(py_strip).filter(|g| !g.is_empty()) else {
            continue;
        };
        if group == ANY_SIGNED_IN {
            log(format!(
                "group-gate: ignoring policy-file group {} for {} (valid only in map.conf)",
                py_repr_str(group),
                py_repr_str(host)
            ));
            continue;
        }
        if core.contains(host) {
            if mapping.get(host).map(String::as_str) != Some(group) {
                log(format!(
                    "group-gate: ignoring policy-file group {} for core host {}",
                    py_repr_str(group),
                    py_repr_str(host)
                ));
            }
            continue;
        }
        mapping.insert(host.clone(), group.to_string());
    }
    Ok(mapping)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn patterns_compile() {
        assert!(HOSTNAME_RE.is_some() && LABEL_RE.is_some() && PORT_RE.is_some());
    }

    #[test]
    fn static_map_keeps_dict_order() {
        let mut m = StaticMap::default();
        m.insert("b".into(), "1".into());
        m.insert("a".into(), "2".into());
        m.insert("b".into(), "3".into());
        assert_eq!(m.py_repr(), "{'b': '3', 'a': '2'}");
        assert_eq!(m.get("b"), Some("3"));
        assert_eq!(StaticMap::default().py_repr(), "{}");
    }
}
