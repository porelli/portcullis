//! The Hub's policy file (contract §4): group-gate.py's
//! `validate_policy_doc()` (~567) with `validate_vpn_section()` (~1777),
//! `_read_policy_doc()` / `load_policy_file()` (~656, ~988) and their
//! cache, `extra_domains()` / `host_kind()` (~1007), `expiring_entries()`
//! / `expired_groups()` (~1049), `rule_for_host()` (~3448), the portal's
//! `load_portal_apps()` (~687) and the counter of `_deny_policy()` (~3947).
//!
//! A `Policy` exists only as the result of `validate_policy_doc`: its
//! fields are private, it has no `Default`, `Clone` or public constructor.
//! The request path gets one only from `PolicyState::Ready` (via
//! `PolicyLoader::load`), so no allow can be reached without a validated
//! document.

use crate::hosts::{core_hosts, gated_core_hosts, valid_hostname, valid_label};
use crate::metrics::Metrics;
use crate::pages::PageError;
use crate::policy_error::PolicyError;
use crate::pydatetime::parse_rfc3339;
use crate::pyfmt::{py_repr_list, py_repr_str, py_repr_value};
use crate::pyjson::{py_json_load_bytes, py_json_load_bytes_depth, JsonError, PY_NESTING_FLOOR};
use crate::pyjson::{PyMap, PyValue as Value};
use crate::pyunicode::{py_lower, py_strip};
use crate::rules::{validate_rule, Method, MethodSet, Rule};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::{Arc, LazyLock, Mutex};

/// POLICY_VERSION: the one policy-file schema version served.
pub const POLICY_VERSION: u32 = 7;
/// PUBLIC_GUARD_VERSION.
pub const PUBLIC_GUARD_VERSION: u32 = 7;
/// HOST_MAPS: the maps keyed by hostname.
pub const HOST_MAPS: [&str; 4] = ["hosts", "groups", "path_groups", "public_paths"];
/// POLICY_REQUIRED_KEYS.
pub const POLICY_REQUIRED_KEYS: [&str; 8] = [
    "methods",
    "templates",
    "default",
    "hosts",
    "core",
    "people",
    "add_stronger",
    "vpn",
];
/// POLICY_OPTIONAL_KEYS.
pub const POLICY_OPTIONAL_KEYS: [&str; 5] = [
    "extra_domains",
    "groups",
    "path_groups",
    "public_paths",
    "expiring",
];
/// VPN_POLICY_KEYS.
pub const VPN_POLICY_KEYS: [&str; 5] = [
    "hosts",
    "server_mode",
    "admin_only",
    "public_enrol",
    "devices_file",
];
/// VPN_DEVICES_FILE.
pub const VPN_DEVICES_FILE: &str = "vpn.json";
/// VPN_VIA_MAX.
pub const VPN_VIA_MAX: usize = 8;

/// TEMPLATE_ID_RE, anchored (fullmatch).
static TEMPLATE_ID_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:[a-z][a-z0-9-]{0,31}|collision\.[1-9][0-9]*)$").ok());
/// VPN_PROVIDER_ID_RE, anchored (fullmatch).
static VPN_PROVIDER_ID_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,62}$").ok());

/// `rx.fullmatch(s)`; a pattern that failed to compile matches nothing.
fn fullmatch(rx: &LazyLock<Option<Regex>>, s: &str) -> bool {
    !s.contains('\n') && rx.as_ref().is_some_and(|r| r.is_match(s))
}

/// One `expiring` entry: (lowercase user, group, `at` in epoch seconds).
#[derive(Debug, Clone, PartialEq)]
pub struct ExpiringEntry {
    pub user: String,
    pub group: String,
    pub at: f64,
}

/// A validated policy document. Constructible only by
/// `validate_policy_doc`.
#[derive(Debug)]
pub struct Policy {
    doc: Value,
    domain: String,
    methods: MethodSet,
    templates: BTreeMap<String, Rule>,
    default: String,
    hosts: BTreeMap<String, String>,
    core: BTreeMap<String, String>,
    people: BTreeMap<String, MethodSet>,
    add_stronger: bool,
    extra_domains: Vec<String>,
    /// `expiring_entries()`: Python checks `expiring` per request (a bad
    /// one denies only the requests that read it); computed once here,
    /// like Python's per-document cache.
    expiring: Result<Vec<ExpiringEntry>, String>,
}

/// `host_kind()`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Core,
    Extra,
    Main,
}

impl HostKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKind::Core => "core",
            HostKind::Extra => "extra",
            HostKind::Main => "main",
        }
    }
}

impl Policy {
    /// The parsed document (later tasks read its lazily validated parts:
    /// `groups`, `path_groups`, `public_paths`, `vpn`).
    pub fn doc(&self) -> &Value {
        &self.doc
    }

    /// The main domain the document was validated against.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// `set(doc["methods"])`.
    pub fn methods(&self) -> MethodSet {
        self.methods
    }

    /// `templates.get(tid)`.
    pub fn template(&self, tid: &str) -> Option<&Rule> {
        self.templates.get(tid)
    }

    /// `doc["default"]`.
    pub fn default_template(&self) -> &str {
        &self.default
    }

    /// `doc["people"].get(user)` as a set (callers pass `username.lower()`).
    pub fn people(&self, user: &str) -> Option<MethodSet> {
        self.people.get(user).copied()
    }

    /// `doc["add_stronger"]`.
    pub fn add_stronger(&self) -> bool {
        self.add_stronger
    }

    /// `extra_domains(policy_doc)`.
    pub fn extra_domains(&self) -> &[String] {
        &self.extra_domains
    }

    /// `host_kind(host, extra_domains(doc))`.
    pub fn host_kind(&self, host: &str) -> Option<HostKind> {
        host_kind(&self.domain, host, &self.extra_domains)
    }

    /// `expiring_entries(doc)`: a malformed `expiring` raises PolicyError.
    pub fn expiring_entries(&self) -> Result<&[ExpiringEntry], PolicyError> {
        self.expiring
            .as_deref()
            .map_err(|e| PolicyError::Python(e.clone()))
    }

    /// `expired_groups(doc, username, now)`: groups of `username` whose
    /// temporary membership has ended (`now >= at`).
    pub fn expired_groups(
        &self,
        username: &str,
        now: f64,
    ) -> Result<BTreeSet<String>, PolicyError> {
        let user = py_lower(py_strip(username));
        Ok(self
            .expiring_entries()?
            .iter()
            .filter(|e| e.user == user && now >= e.at)
            .map(|e| e.group.clone())
            .collect())
    }

    /// `rule_for_host(doc, host)`: the compiled rule of the host's
    /// template; None = deny (a gated core host `core` doesn't list, `auth`
    /// without the Hub's entry, `mcp` / `enroll`).
    pub fn rule_for_host(&self, host: &str) -> Option<&Rule> {
        let tid = if core_hosts(&self.domain).contains(host) {
            if gated_core_hosts(&self.domain).contains(host) {
                self.core.get(host)
            } else if host == format!("auth.{}", self.domain) {
                self.core.get(&format!("hub.{}", self.domain))
            } else {
                None
            }
        } else {
            Some(self.hosts.get(host).unwrap_or(&self.default))
        };
        tid.and_then(|t| self.templates.get(t))
    }
}

/// `host_kind(host, extra)`.
pub fn host_kind(domain: &str, host: &str, extra: &[String]) -> Option<HostKind> {
    if !valid_hostname(domain) || !valid_hostname(host) {
        return None;
    }
    if core_hosts(domain).contains(host) {
        return Some(HostKind::Core);
    }
    let label_under = |d: &str| {
        host.strip_suffix(d)
            .and_then(|h| h.strip_suffix('.'))
            .is_some_and(valid_label)
    };
    if extra.iter().any(|d| host == d || label_under(d)) {
        return Some(HostKind::Extra);
    }
    if label_under(domain) {
        return Some(HostKind::Main);
    }
    None
}

fn is_python_int(v: &Value, want: &str) -> bool {
    matches!(v, Value::Int(text) if text == want)
}

/// `sorted(items)[:5]` as Python prints the list.
fn first_five(mut items: Vec<String>) -> String {
    items.sort();
    let refs: Vec<&str> = items.iter().take(5).map(String::as_str).collect();
    py_repr_list(&refs)
}

/// `validate_vpn_section(v)`.
fn validate_vpn_section(v: &Value, domain: &str) -> Result<(), String> {
    let Value::Object(v) = v else {
        return Err("not an object".to_string());
    };
    let keys: BTreeSet<&str> = v.keys().map(String::as_str).collect();
    if keys != VPN_POLICY_KEYS.iter().copied().collect() {
        return Err(format!(
            "keys must be exactly {}",
            py_repr_list(&VPN_POLICY_KEYS)
        ));
    }
    for k in ["server_mode", "admin_only", "public_enrol"] {
        if !matches!(v.get(k), Some(Value::Bool(_))) {
            return Err(format!("{} is not a boolean", py_repr_str(k)));
        }
    }
    if v.get("server_mode") == Some(&Value::Bool(true))
        && v.get("admin_only") == Some(&Value::Bool(true))
    {
        return Err("'server_mode' and 'admin_only' are both true".to_string());
    }
    if v.get("devices_file").and_then(Value::as_str) != Some(VPN_DEVICES_FILE) {
        return Err(format!(
            "'devices_file' is not {}",
            py_repr_str(VPN_DEVICES_FILE)
        ));
    }
    let Some(Value::Object(hosts)) = v.get("hosts") else {
        return Err("'hosts' is not an object".to_string());
    };
    let core = core_hosts(domain);
    for (h, entry) in hosts {
        let hr = py_repr_str(h);
        if !valid_hostname(h) {
            return Err(format!("'hosts' key {hr} is not a valid hostname"));
        }
        if core.contains(h) {
            return Err(format!("'hosts' key {hr} is a core host"));
        }
        let shape_ok = matches!(entry, Value::Object(e)
            if e.len() == 2 && e.contains_key("via") && e.contains_key("public_links"));
        if !shape_ok {
            return Err(format!(
                "'hosts' entry {hr} is not exactly {{\"via\": [...], \"public_links\": true|false}}"
            ));
        }
        if !matches!(entry.get("public_links"), Some(Value::Bool(_))) {
            return Err(format!(
                "'hosts' entry {hr}: 'public_links' is not true or false"
            ));
        }
        let Some(Value::Array(via)) = entry.get("via") else {
            return Err(format!("'hosts' entry {hr}: 'via' is not a list"));
        };
        if via.len() == 1 && via.first().and_then(Value::as_str) == Some("*") {
            continue;
        }
        // len > 8, duplicates (by str()), or an item that isn't a provider
        // id: one message (a non-string fails the last test anyway).
        let ids: Vec<&str> = via.iter().filter_map(Value::as_str).collect();
        let all_ids =
            ids.len() == via.len() && ids.iter().all(|i| fullmatch(&VPN_PROVIDER_ID_RE, i));
        let distinct = ids.iter().collect::<BTreeSet<_>>().len() == ids.len();
        if via.len() > VPN_VIA_MAX || !distinct || !all_ids {
            return Err(format!(
                "'hosts' entry {hr}: 'via' is not [\"*\"] or 0–{VPN_VIA_MAX} provider ids"
            ));
        }
    }
    Ok(())
}

/// `expiring_entries(doc)`'s list, or its PolicyError text.
fn parse_expiring(raw: Option<&Value>) -> Result<Vec<ExpiringEntry>, String> {
    let mut entries = Vec::new();
    let raw = match raw {
        None | Some(Value::Null) => return Ok(entries),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("'expiring' is not a list".to_string()),
    };
    for e in raw {
        let shape_ok = matches!(e, Value::Object(m)
            if m.len() == 3 && ["user", "group", "at"].iter().all(|k| m.contains_key(k)));
        if !shape_ok {
            return Err("'expiring' entry is not {user, group, at}".to_string());
        }
        let (user, group) = match (e.get("user"), e.get("group")) {
            (Some(Value::String(u)), Some(Value::String(g)))
                if !py_strip(u).is_empty() && !py_strip(g).is_empty() =>
            {
                (u, g)
            }
            _ => return Err("'expiring' entry has an invalid user or group".to_string()),
        };
        let at_value = e.get("at").unwrap_or(&Value::Null);
        let at = match at_value {
            Value::String(s) => parse_rfc3339(s),
            _ => Err(crate::pydatetime::NOT_RFC3339.to_string()),
        }
        .map_err(|err| {
            format!(
                "'expiring' entry has an invalid 'at' {}: {err}",
                py_repr_value(at_value)
            )
        })?;
        entries.push(ExpiringEntry {
            user: py_lower(py_strip(user)),
            group: py_strip(group).to_string(),
            at,
        });
    }
    Ok(entries)
}

/// `validate_policy_doc(doc)`: the validated policy, or why the file must
/// deny every request (Python's exact text, the same check first).
/// `domain` = Python's `DOMAIN` (`Config::domain`).
pub fn validate_policy_doc(doc: &Value, domain: &str) -> Result<Policy, String> {
    let Value::Object(map) = doc else {
        return Err("policy file is not a JSON object".to_string());
    };
    let version = map.get("version");
    if !version.is_some_and(|v| is_python_int(v, "7")) {
        return Err(format!(
            "policy file version {} is not supported (only {POLICY_VERSION})",
            version.map_or_else(|| "None".to_string(), py_repr_value)
        ));
    }
    let unknown: Vec<String> = map
        .keys()
        .filter(|k| {
            k.as_str() != "version"
                && !POLICY_REQUIRED_KEYS.contains(&k.as_str())
                && !POLICY_OPTIONAL_KEYS.contains(&k.as_str())
        })
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(format!("unknown keys {}", first_five(unknown)));
    }
    let missing: Vec<&str> = POLICY_REQUIRED_KEYS
        .iter()
        .copied()
        .filter(|k| !map.contains_key(k))
        .collect();
    if !missing.is_empty() {
        return Err(format!("missing keys {}", py_repr_list(&missing)));
    }
    let get = |k: &str| map.get(k).unwrap_or(&Value::Null);

    // methods
    let methods_err = || "'methods' is not a list of distinct sign-in method ids".to_string();
    let Value::Array(method_list) = get("methods") else {
        return Err(methods_err());
    };
    let mut methods = MethodSet::EMPTY;
    for m in method_list {
        let Some(m) = m.as_str().and_then(Method::from_id) else {
            return Err(methods_err());
        };
        if methods.contains(m) {
            return Err(methods_err());
        }
        methods.insert(m);
    }

    // templates
    let Value::Object(template_map) = get("templates") else {
        return Err("'templates' is not an object".to_string());
    };
    let mut templates = BTreeMap::new();
    for (tid, rule) in template_map {
        if !fullmatch(&TEMPLATE_ID_RE, tid) {
            return Err(format!("template id {} is not valid", py_repr_str(tid)));
        }
        let rule = validate_rule(rule, methods)
            .map_err(|err| format!("template {}: {err}", py_repr_str(tid)))?;
        templates.insert(tid.clone(), rule);
    }

    // default
    let default = match get("default") {
        Value::String(d) if templates.contains_key(d) => d.clone(),
        other => {
            return Err(format!(
                "'default' {} is not a published template",
                py_repr_value(other)
            ))
        }
    };

    // hosts, core
    let mut tid_maps: Vec<BTreeMap<String, String>> = Vec::new();
    for name in ["hosts", "core"] {
        let Value::Object(m) = get(name) else {
            return Err(format!("{} is not an object", py_repr_str(name)));
        };
        let bad: Vec<String> = m
            .iter()
            .filter(|(_, tid)| !tid.as_str().is_some_and(|t| templates.contains_key(t)))
            .map(|(h, _)| py_repr_str(h))
            .collect();
        if !bad.is_empty() {
            return Err(format!(
                "{} names templates that aren't published for {}",
                py_repr_str(name),
                first_five(bad)
            ));
        }
        tid_maps.push(
            m.iter()
                .filter_map(|(h, t)| t.as_str().map(|t| (h.clone(), t.to_string())))
                .collect(),
        );
    }
    let core = tid_maps.pop().unwrap_or_default();
    let hosts = tid_maps.pop().unwrap_or_default();
    let gated = gated_core_hosts(domain);
    let bad: Vec<String> = core
        .keys()
        .filter(|h| !gated.contains(*h))
        .map(|h| py_repr_str(h))
        .collect();
    if !bad.is_empty() {
        return Err(format!(
            "'core' has keys that are not gated core hosts: {}",
            first_five(bad)
        ));
    }

    // people
    let Value::Object(people_map) = get("people") else {
        return Err("'people' is not an object".to_string());
    };
    let mut people = BTreeMap::new();
    for (user, ms) in people_map {
        let set: Option<MethodSet> = match ms {
            Value::Array(items) if !user.is_empty() && py_lower(user) == *user => items
                .iter()
                .map(|m| {
                    m.as_str()
                        .and_then(Method::from_id)
                        .filter(|m| methods.contains(*m))
                })
                .collect::<Option<Vec<Method>>>()
                .map(|v| v.into_iter().collect()),
            _ => None,
        };
        let Some(set) = set else {
            return Err(format!(
                "'people' entry {} is not a lowercase user with a list of switched-on methods",
                py_repr_str(user)
            ));
        };
        people.insert(user.clone(), set);
    }

    // add_stronger
    let Value::Bool(add_stronger) = *get("add_stronger") else {
        return Err("'add_stronger' is not a boolean".to_string());
    };

    // vpn
    validate_vpn_section(get("vpn"), domain).map_err(|err| format!("'vpn': {err}"))?;

    // host maps
    for name in HOST_MAPS {
        let m = match map.get(name) {
            None | Some(Value::Null) => continue,
            Some(Value::Object(m)) => m,
            Some(_) => return Err(format!("{} is not an object", py_repr_str(name))),
        };
        let bad: Vec<String> = m
            .keys()
            .filter(|k| !valid_hostname(k))
            .map(|k| py_repr_str(k))
            .collect();
        if !bad.is_empty() {
            return Err(format!(
                "{} has keys that are not valid hostnames: {}",
                py_repr_str(name),
                first_five(bad)
            ));
        }
    }

    // extra_domains
    let mut extra_domains = Vec::new();
    match map.get("extra_domains") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            let core_set = core_hosts(domain);
            for d in list {
                let Some(ds) = d.as_str().filter(|s| valid_hostname(s)) else {
                    return Err(format!(
                        "'extra_domains' entry {} is not a valid hostname",
                        py_repr_value(d)
                    ));
                };
                let dotted = format!(".{ds}");
                if core_set.contains(ds)
                    || domain.ends_with(&dotted)
                    || core_set
                        .iter()
                        .any(|c| c != domain && ds.ends_with(&format!(".{c}")))
                {
                    return Err(format!(
                        "'extra_domains' entry {} overlaps the main domain's core hosts",
                        py_repr_str(ds)
                    ));
                }
                extra_domains.push(ds.to_string());
            }
        }
        Some(_) => return Err("'extra_domains' is not a list".to_string()),
    }

    Ok(Policy {
        doc: doc.clone(),
        domain: domain.to_string(),
        methods,
        templates,
        default,
        hosts,
        core,
        people,
        add_stronger,
        extra_domains,
        expiring: parse_expiring(map.get("expiring")),
    })
}

/// The policy as a request sees it. Only `Ready` carries a `Policy`.
#[derive(Debug, Clone)]
pub enum PolicyState {
    Ready(Arc<Policy>),
    /// Deny every request; the error's text is the log reason
    /// (`DENIED … reason=malformed policy: <text>`).
    Unavailable(PolicyError),
}

impl PolicyState {
    /// The policy, or why every request is denied.
    pub fn policy(&self) -> Result<&Policy, &PolicyError> {
        match self {
            PolicyState::Ready(p) => Ok(p),
            PolicyState::Unavailable(e) => Err(e),
        }
    }
}

/// `type(e).__name__` of the `OSError` Python raises for `e` (its errno
/// mapping, PEP 3151); `OSError` for an errno without a subclass.
pub fn py_os_error_name(e: &std::io::Error) -> &'static str {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::NotFound => "FileNotFoundError",
        K::PermissionDenied => "PermissionError",
        K::NotADirectory => "NotADirectoryError",
        K::IsADirectory => "IsADirectoryError",
        K::AlreadyExists => "FileExistsError",
        K::Interrupted => "InterruptedError",
        K::WouldBlock => "BlockingIOError",
        K::TimedOut => "TimeoutError",
        _ => "OSError",
    }
}

/// `str(OSError)`: `[Errno N] <strerror>[: '<filename>']`.
pub fn py_os_error(e: &std::io::Error, filename: Option<&str>) -> String {
    let Some(code) = e.raw_os_error() else {
        return e.to_string();
    };
    let text = e.to_string();
    let strerror = text
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&text);
    match filename {
        Some(f) => format!("[Errno {code}] {strerror}: {}", py_repr_str(f)),
        None => format!("[Errno {code}] {strerror}"),
    }
}

/// The cache key `_read_policy_doc` uses besides the path:
/// (st_ino, st_mtime_ns, st_size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatKey {
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    size: u64,
}

fn stat_key(m: &std::fs::Metadata) -> StatKey {
    use std::os::unix::fs::MetadataExt;
    StatKey {
        ino: m.ino(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        size: m.size(),
    }
}

type Cached = Result<Arc<Policy>, PolicyError>;

/// What `_read_policy_doc` read.
enum ReadOutcome {
    Missing,
    Loaded(Cached),
}

/// `load_policy_file()` with `_read_policy_doc()`'s cache: the parsed and
/// validated file is reused while (inode, mtime_ns, size) stay the same
/// (the Hub replaces it by rename). Like Python, only a file that parsed
/// is cached (valid or not); a read or parse failure is not, and it never
/// falls back to an earlier good file: every request re-stats, re-reads
/// and denies until the file reads again.
#[derive(Debug)]
pub struct PolicyLoader {
    path: String,
    domain: String,
    cache: Mutex<Option<(StatKey, Cached)>>,
}

impl PolicyLoader {
    /// `path` = POLICY_FILE (`Config::policy_file`), `domain` = DOMAIN.
    pub fn new(path: &str, domain: &str) -> PolicyLoader {
        PolicyLoader {
            path: path.to_string(),
            domain: domain.to_string(),
            cache: Mutex::new(None),
        }
    }

    fn cannot_read(text: String) -> PolicyError {
        PolicyError::Python(format!("cannot read policy file: {text}"))
    }

    /// `_read_policy_doc()`.
    fn read(&self) -> Result<ReadOutcome, PolicyError> {
        let path = self.path.as_str();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ReadOutcome::Missing),
            Err(e) => return Err(Self::cannot_read(py_os_error(&e, Some(path)))),
        };
        let key = stat_key(&meta);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((k, cached)) = cache.as_ref() {
                if *k == key {
                    return Ok(ReadOutcome::Loaded(cached.clone()));
                }
            }
        }
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ReadOutcome::Missing),
            Err(e) => return Err(Self::cannot_read(py_os_error(&e, Some(path)))),
        };
        // open() of a directory: Python raises IsADirectoryError (EISDIR)
        // naming the file; Linux open(2) succeeds on a directory.
        if file.metadata().is_ok_and(|m| m.is_dir()) {
            let e = std::io::Error::from_raw_os_error(21);
            return Err(Self::cannot_read(py_os_error(&e, Some(path))));
        }
        let mut bytes = Vec::new();
        if let Err(e) = file.read_to_end(&mut bytes) {
            return Err(Self::cannot_read(py_os_error(&e, None)));
        }
        let cached: Cached = match py_json_load_bytes(&bytes) {
            Err(JsonError::Python(text)) => return Err(Self::cannot_read(text)),
            // json.loads accepted it (Python would cache and use it).
            Err(JsonError::Unsupported(what)) => Err(PolicyError::JsonUnsupported { what }),
            // `null`: load_policy_file's `doc is None` reads it as no file.
            Ok(Value::Null) => Err(self.missing()),
            Ok(doc) => validate_policy_doc(&doc, &self.domain)
                .map(Arc::new)
                .map_err(PolicyError::Python),
        };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        *cache = Some((key, cached.clone()));
        Ok(ReadOutcome::Loaded(cached))
    }

    /// `load_policy_file()`: the validated document, or why every request
    /// denies (missing, unreadable, malformed).
    pub fn load(&self) -> PolicyState {
        match self.read() {
            Ok(ReadOutcome::Loaded(Ok(policy))) => PolicyState::Ready(policy),
            Ok(ReadOutcome::Loaded(Err(e))) | Err(e) => PolicyState::Unavailable(e),
            Ok(ReadOutcome::Missing) => PolicyState::Unavailable(self.missing()),
        }
    }

    fn missing(&self) -> PolicyError {
        PolicyError::Python(format!(
            "no policy file ({}): the Hub has not published one",
            self.path
        ))
    }
}

/// `load_policy_file()` as a free function (the brief's name).
pub fn load_policy_file(loader: &PolicyLoader) -> PolicyState {
    loader.load()
}

/// `_deny_policy()`'s counter and log text: counts
/// `group_gate_policy_load_errors_total` (no labels, as Python) and
/// returns the `log` argument `_deny` prints after `group-gate: `.
pub fn deny_policy(metrics: &Metrics, user: &str, host: &str, reason: &str) -> String {
    metrics.inc("group_gate_policy_load_errors_total", &[]);
    format!("DENIED user={user} host={host} reason=malformed policy: {reason}")
}

/// `GATE_PORTAL_FILE`'s default: `os.path.join(os.path.dirname(POLICY_FILE),
/// "portal-apps.json")`; `env` = the variable's value when set.
pub fn portal_file(env: Option<&str>, policy_file: &str) -> String {
    sibling_file(env, policy_file, "portal-apps.json")
}

/// `os.environ.get(VAR, os.path.join(os.path.dirname(POLICY_FILE), name))`
/// (`posixpath.dirname` + `join`); `env` = the variable's value when set.
/// PORTAL_FILE and ATTRIBUTES_FILE.
pub fn sibling_file(env: Option<&str>, policy_file: &str, name: &str) -> String {
    if let Some(v) = env {
        return v.to_string();
    }
    // posixpath.dirname
    let head = match policy_file.rfind('/') {
        Some(i) => policy_file.get(..=i).unwrap_or_default(),
        None => "",
    };
    let head = if !head.is_empty() && head.chars().any(|c| c != '/') {
        head.trim_end_matches('/')
    } else {
        head
    };
    // posixpath.join(head, name)
    if head.is_empty() || head.ends_with('/') {
        format!("{head}{name}")
    } else {
        format!("{head}/{name}")
    }
}

/// `x == 1` for a `json.loads` value (`True == 1`, `1.0 == 1`).
fn py_equals_one(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(text)) => text == "1",
        Some(Value::Float(f)) => *f == 1.0,
        _ => false,
    }
}

/// The portal file's apps (None = show nothing) and its valid `domains`.
pub type PortalApps = (Option<Vec<PyMap>>, Vec<String>);

/// `load_portal_apps()`: (apps, domains) of portal-apps.json; apps None
/// when the file is missing, unreadable, not JSON (or JSON this gate
/// refuses, `JsonError::Unsupported`, Rust only) or of an unknown version.
///
/// Err(`PageError::RecursionError`): the scan nested deeper than
/// `PY_NESTING_FLOOR`, valid JSON or not (fix round 2, N3). Python's loader
/// catches only `(OSError, ValueError)`, so past its own limit (~7000,
/// host-dependent) its RecursionError escapes: the portal page, the
/// needs-stronger page and the opened record fail. Between 4097 and that
/// limit this gate fails where Python reads the file (a recorded deny-side
/// window, PORTING.md "JSON nesting depth").
pub fn load_portal_apps(path: &str) -> Result<PortalApps, PageError> {
    let Ok(bytes) = std::fs::read(path) else {
        return Ok((None, Vec::new()));
    };
    let doc = match py_json_load_bytes_depth(&bytes) {
        (_, depth) if depth > PY_NESTING_FLOOR => return Err(PageError::RecursionError),
        (Ok(doc), _) => doc,
        (Err(_), _) => return Ok((None, Vec::new())),
    };
    let Value::Object(doc) = doc else {
        return Ok((None, Vec::new()));
    };
    let Some(Value::Array(apps)) = doc
        .get("apps")
        .filter(|_| py_equals_one(doc.get("version")))
    else {
        return Ok((None, Vec::new()));
    };
    let domains = match doc.get("domains") {
        Some(Value::Array(d)) => d
            .iter()
            .filter_map(Value::as_str)
            .filter(|d| valid_hostname(d))
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    let apps = apps.iter().filter_map(|a| a.as_object().cloned()).collect();
    Ok((Some(apps), domains))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_compile() {
        assert!(TEMPLATE_ID_RE.is_some() && VPN_PROVIDER_ID_RE.is_some());
    }

    #[test]
    fn portal_file_default() {
        assert_eq!(
            portal_file(None, "/hub-data/p.json"),
            "/hub-data/portal-apps.json"
        );
        assert_eq!(portal_file(None, "p.json"), "portal-apps.json");
        assert_eq!(portal_file(None, "/p.json"), "/portal-apps.json");
        assert_eq!(portal_file(None, "//a//p.json"), "//a/portal-apps.json");
        assert_eq!(portal_file(Some(""), "/x/p.json"), "");
    }
}
