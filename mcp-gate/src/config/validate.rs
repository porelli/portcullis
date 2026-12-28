//! config.go's rules: `File.validate`, `Resource.validate`,
//! `validateCompanion`, `validRule`, `CredFile.validate` and the host /
//! username checks. Errors never quote values (one exception, as in Go:
//! "a second resource on <url>").
//!
//! Go walks two maps here in map order (D3): `limits` (the first
//! non-positive limit it meets) and a resource's `people` (the first
//! person failing). These walk the limits in the struct's order and the
//! people in key order, one of Go's outcomes each.
//!
//! The short ASCII-class regexps of config.go are written out as byte
//! checks (each says which); `upstreamR` and `originR`, whose groups need
//! the leftmost-first match, go through gocompat's regexp.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use gocompat::regexp::Pattern;
use gocompat::strings::{to_lower, trim_space_str};
use gocompat::url;

use super::file::{CredFile, File, Resource};
use super::{KIND_ADMIN, KIND_AGGREGATE, KIND_COMPANION, KIND_PEOPLE};
use crate::signin::{self, Rule};

/// mcp-gate.json's version (sign-in methods: gate file v2).
pub const FILE_VERSION: i64 = 2;
/// Fixed limits of this release (§15.4).
pub const FIXED_MAX_REQUEST_BYTES: i64 = 8_388_608;
pub const FIXED_MAX_RESULT_BYTES: i64 = 16_777_216;
pub const FIXED_UPSTREAM_TIMEOUT_S: i64 = 120;
/// The aggregate calls at most this many upstreams in parallel (§15.9).
pub const MAX_FANOUT: i64 = 4;
/// The MCP versions the gate speaks (§15.3).
pub const SUPPORTED_PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-11-25", "2026-07-28"];

/// Clients that may never use an MCP resource (§15.2).
const FORBIDDEN_CLIENTS: [&str; 2] = ["portcullis-forward-auth", "portcullis-fresh-auth"];

static UPSTREAM_R: LazyLock<Option<Pattern>> = LazyLock::new(|| {
    Pattern::new(
        r"^http://portcullis-mcp-([a-z0-9-]+)--([a-z0-9-]+):([0-9]{1,5})(/[A-Za-z0-9._~/-]*)$",
    )
    .ok()
});
static ORIGIN_R: LazyLock<Option<Pattern>> =
    LazyLock::new(|| Pattern::new(r"^https://([^/:]+)(:[0-9]{1,5})?$").ok());

fn submatch<'a>(re: &LazyLock<Option<Pattern>>, s: &'a str) -> Option<Vec<&'a [u8]>> {
    re.as_ref().and_then(|p| p.find_submatch(s.as_bytes()))
}

/// `hostLabel` = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
fn host_label(l: &[u8]) -> bool {
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&l.len())
        && l.iter().all(|c| edge(c) || *c == b'-')
        && l.first().is_some_and(edge)
        && l.last().is_some_and(edge)
}

/// `idShape` = `^[a-z0-9]+(-[a-z0-9]+)*$`.
pub(crate) fn id_shape(s: &str) -> bool {
    !s.is_empty()
        && s.split('-').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

/// `credID` = `^[A-Za-z0-9._:-]{1,128}$`.
fn cred_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// `headerTok` = `^[A-Za-z0-9!#$%&'*+.^_|~-]+$`.
fn header_tok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'|'
                        | b'~'
                        | b'-'
                )
        })
}

/// `ValidHostname`: a lowercase DNS name without a trailing dot.
pub fn valid_hostname(h: &str) -> bool {
    valid_hostname_bytes(h.as_bytes())
}

fn valid_hostname_bytes(h: &[u8]) -> bool {
    !h.is_empty() && h.len() <= 253 && h.split(|c| *c == b'.').all(host_label)
}

/// `NormalizeHost`: a request host lowercased (Unicode, as Go's
/// strings.ToLower: the Kelvin sign becomes "k"), a numeric `:<port>` and
/// trailing dots stripped; anything else that isn't a hostname gives "".
pub fn normalize_host(h: &[u8]) -> String {
    let mut h = to_lower(h);
    if let Some(i) = h.iter().rposition(|c| *c == b':') {
        let port = h.get(i.saturating_add(1)..).unwrap_or_default();
        if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
            return String::new();
        }
        h.truncate(i);
    }
    while h.last() == Some(&b'.') {
        h.pop();
    }
    if !valid_hostname_bytes(&h) {
        return String::new();
    }
    String::from_utf8(h).unwrap_or_default()
}

/// `ValidUsername` (the Hub's lldap.ValidUsername) =
/// `^[a-z0-9][a-z0-9._-]{0,63}$`: lowercase ASCII.
pub fn valid_username(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

pub(crate) fn has_control(s: &str) -> bool {
    s.chars().any(|r| r < '\u{20}' || r == '\u{7f}')
}

fn non_empty(s: &str) -> bool {
    !s.is_empty() && trim_space_str(s) == s && !has_control(s)
}

fn sorted_unique(list: &[String], what: &str, valid: impl Fn(&str) -> bool) -> Result<(), String> {
    let mut prev: Option<&String> = None;
    for (i, s) in list.iter().enumerate() {
        if !valid(s) {
            return Err(format!("{what}[{i}]: invalid value"));
        }
        if prev.is_some_and(|p| p >= s) {
            return Err(format!("{what}: not sorted or not unique"));
        }
        prev = Some(s);
    }
    Ok(())
}

/// `validPort`: empty (when allowed), or 1–65535 written canonically.
fn valid_port(p: &[u8], empty: bool) -> bool {
    if empty {
        return true;
    }
    match gocompat::strconv::atoi(p) {
        Ok(n) => (1..=65535).contains(&n) && n.to_string().as_bytes() == p,
        Err(_) => false,
    }
}

/// `forbiddenHeader`: names the identity mode may never set.
fn forbidden_header(h: &str) -> bool {
    let l = gocompat::strings::to_lower_str(h);
    if matches!(
        l.as_str(),
        "host"
            | "cookie"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "te"
            | "upgrade"
            | "content-type"
            | "accept"
    ) {
        return true;
    }
    [
        "x-forwarded-",
        "x-auth-request-",
        "remote-",
        "x-portcullis-",
        "mcp-",
    ]
    .iter()
    .any(|p| l.starts_with(p))
}

fn required_core_hosts(main: &str) -> [String; 5] {
    [
        main.to_string(),
        format!("auth.{main}"),
        format!("hub.{main}"),
        format!("people.{main}"),
        format!("mcp.{main}"),
    ]
}

/// `fixedCoreHosts`: every core host (contract §4), never a companion's.
fn fixed_core_hosts(main: &str) -> Vec<String> {
    let mut out = vec![main.to_string()];
    for sub in [
        "auth",
        "traefik",
        "hub",
        "directory",
        "enroll",
        "people",
        "mcp",
        "metrics",
    ] {
        out.push(format!("{sub}.{main}"));
    }
    out
}

fn contains(list: &[String], s: &str) -> bool {
    list.iter().any(|x| x == s)
}

/// A decoded, validated mcp-gate.json with its lookup index.
#[derive(Debug, Clone)]
pub struct GateFile {
    file: File,
    /// Each resource, shared (Go's `*config.Resource` into the snapshot):
    /// a request holds its matched resource as a refcount, never as a
    /// copy of its roster (CI 52336782773: two deep copies per held
    /// stream were ~170 KB with 200 people). Equal to `file.resources`;
    /// a snapshot is never changed once validated, so a reload makes new
    /// Arcs and a request keeps the ones it matched.
    shared: Vec<Arc<Resource>>,
    /// Each resource's URL path.
    paths: Vec<String>,
    /// Each resource's population as a set.
    pops: Vec<BTreeSet<String>>,
    /// host + path → resource index.
    index: BTreeMap<String, usize>,
}

/// One resource of a [`GateFile`] with what validation derived.
#[derive(Debug, Clone, Copy)]
pub struct Res<'a> {
    pub r: &'a Resource,
    shared: &'a Arc<Resource>,
    path: &'a str,
    pop: &'a BTreeSet<String>,
}

impl std::ops::Deref for Res<'_> {
    type Target = Resource;
    fn deref(&self) -> &Resource {
        self.r
    }
}

impl<'a> Res<'a> {
    /// The resource's URL path (the lookup key with the host).
    pub fn path(&self) -> &'a str {
        self.path
    }

    /// The resource as the snapshot's shared value (a refcount, never a
    /// copy): what a request keeps of the resource it matched.
    pub fn shared(&self) -> Arc<Resource> {
        Arc::clone(self.shared)
    }

    /// The RFC 9728 metadata URL of the resource (§15.1).
    pub fn metadata_url(&self) -> String {
        format!(
            "https://{}/.well-known/oauth-protected-resource{}",
            self.r.host, self.path
        )
    }

    /// `AllowsClient`: azp is in this resource's clients (§15.2).
    pub fn allows_client(&self, azp: &str) -> bool {
        contains(self.r.clients.as_slice(), azp)
    }

    /// `Member`: the lowercase user is in the population and not at or
    /// past their expiring time.
    pub fn member(&self, user: &str, now: gocompat::gotime::Time) -> bool {
        if !self.pop.contains(user) {
            return false;
        }
        match self.r.expiring.get(user) {
            Some(at) => now.before(at.0),
            None => true,
        }
    }
}

impl GateFile {
    /// The decoded file.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// `Encode`: the Hub's form.
    pub fn encode(&self) -> Vec<u8> {
        super::file::encode(&self.file)
    }

    /// Test hook (aggregate_test.go's changes to a decoded file, past the
    /// validator: `Limits.Fanout = 10`, a resource's `Rule`). Only fields
    /// the derived index doesn't hold (URLs, hosts, populations) may
    /// change. The shared resources are made again from the edited file.
    #[cfg(feature = "test-hooks")]
    pub fn edit_file_for_tests(&mut self, edit: impl FnOnce(&mut File)) {
        edit(&mut self.file);
        self.shared = shared_of(&self.file);
    }

    /// Every resource, in the file's order.
    pub fn resources(&self) -> impl Iterator<Item = Res<'_>> {
        self.shared
            .iter()
            .zip(&self.paths)
            .zip(&self.pops)
            .map(|((shared, path), pop)| Res {
                r: shared,
                shared,
                path,
                pop,
            })
    }

    fn res(&self, i: usize) -> Option<Res<'_>> {
        let shared = self.shared.get(i)?;
        Some(Res {
            r: shared,
            shared,
            path: self.paths.get(i)?,
            pop: self.pops.get(i)?,
        })
    }

    /// `lookup`: the resource for a normalised host and an exact path.
    pub fn lookup(&self, host: &str, path: &str) -> Option<Res<'_>> {
        let i = *self.index.get(&format!("{host}{path}"))?;
        self.res(i)
    }

    /// `File.validate`.
    pub(crate) fn validate(file: File) -> Result<GateFile, String> {
        let f = &file;
        if f.version != FILE_VERSION {
            return Err(format!("version: not {FILE_VERSION}"));
        }
        if !valid_hostname(&f.main_domain) {
            return Err("main_domain: invalid".to_string());
        }
        if f.issuer != format!("https://auth.{}/realms/portcullis", f.main_domain) {
            return Err("issuer: not https://auth.<main_domain>/realms/portcullis".to_string());
        }
        let clients = f.clients.as_slice();
        sorted_unique(clients, "clients", non_empty)?;
        for c in FORBIDDEN_CLIENTS {
            if contains(clients, c) {
                return Err(format!("clients: {c} may never use an MCP resource"));
            }
        }
        sorted_unique(
            f.allowed_origins.as_slice(),
            "allowed_origins",
            |s| match submatch(&ORIGIN_R, s) {
                Some(m) => {
                    let host = m.get(1).copied().unwrap_or_default();
                    let port = m.get(2).copied().unwrap_or_default();
                    valid_hostname_bytes(host)
                        && valid_port(port.strip_prefix(b":").unwrap_or(port), port.is_empty())
                }
                None => false,
            },
        )?;
        sorted_unique(f.methods.as_slice(), "methods", signin::known)?;
        let l = &f.limits;
        for (name, v) in [
            ("resource_rpm", l.resource_rpm),
            ("resource_burst", l.resource_burst),
            ("person_rpm", l.person_rpm),
            ("tool_calls_rpm", l.tool_calls_rpm),
            ("confirmations_per_hour", l.confirmations_per_hour),
            ("mints_per_minute", l.mints_per_minute),
            ("fanout", l.fanout),
        ] {
            if v <= 0 {
                return Err(format!("limits.{name}: not positive"));
            }
        }
        if l.fanout > MAX_FANOUT {
            return Err(format!("limits.fanout: at most {MAX_FANOUT}"));
        }
        if l.max_request_bytes != FIXED_MAX_REQUEST_BYTES
            || l.max_result_bytes != FIXED_MAX_RESULT_BYTES
            || l.upstream_timeout_s != FIXED_UPSTREAM_TIMEOUT_S
        {
            return Err("limits: max_request_bytes, max_result_bytes and upstream_timeout_s are fixed in this release".to_string());
        }
        sorted_unique(f.core_hosts.as_slice(), "core_hosts", valid_hostname)?;
        for h in required_core_hosts(&f.main_domain) {
            if !contains(f.core_hosts.as_slice(), &h) {
                return Err(format!("core_hosts: {h} missing"));
            }
        }
        let mut paths = Vec::new();
        let mut pops = Vec::new();
        let mut index = BTreeMap::new();
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        let resources = f.resources.as_slice();
        let mut prev: Option<&Resource> = None;
        for (i, r) in resources.iter().enumerate() {
            if prev.is_some_and(|p| p.url >= r.url) {
                return Err("resources: not sorted by url or not unique".to_string());
            }
            prev = Some(r);
            let (path, pop) =
                validate_resource(r, f).map_err(|e| format!("resources[{i}]: {e}"))?;
            let key = format!("{}{path}", r.host);
            if index.contains_key(&key) {
                return Err(format!("resources[{i}]: a second resource on {}", r.url));
            }
            index.insert(key, i);
            paths.push(path);
            pops.push(pop);
            let n = kinds.entry(r.kind.as_str()).or_insert(0);
            *n = n.saturating_add(1);
            if r.kind != KIND_COMPANION && *n > 1 {
                return Err(format!("resources[{i}]: a second {} resource", r.kind));
            }
        }
        Ok(GateFile {
            shared: shared_of(&file),
            file,
            paths,
            pops,
            index,
        })
    }
}

/// The file's resources as [`GateFile::shared`].
fn shared_of(file: &File) -> Vec<Arc<Resource>> {
    file.resources
        .as_slice()
        .iter()
        .cloned()
        .map(Arc::new)
        .collect()
}

/// `Resource.validate`: the URL path and the population set.
fn validate_resource(r: &Resource, f: &File) -> Result<(String, BTreeSet<String>), String> {
    if !valid_hostname(&r.host) {
        return Err("host: invalid".to_string());
    }
    let bad_url = || "url: not https://<host><path>".to_string();
    let u = url::parse(r.url.as_bytes()).map_err(|_| bad_url())?;
    let path = String::from_utf8(u.path.clone()).map_err(|_| bad_url())?;
    if u.scheme != b"https"
        || u.host != r.host.as_bytes()
        || u.user.is_some()
        || !u.raw_query.is_empty()
        || !u.fragment.is_empty()
        || !u.raw_path.is_empty()
        || !path.starts_with('/')
        || r.url != format!("https://{}{path}", r.host)
    {
        return Err(bad_url());
    }
    if !non_empty(&r.label) {
        return Err("label: empty".to_string());
    }
    valid_rule(&r.rule, f.methods.as_slice()).map_err(|e| format!("rule: {e}"))?;
    sorted_unique(r.clients.as_slice(), "clients", |c| {
        contains(f.clients.as_slice(), c)
    })
    .map_err(|e| format!("{e} (each client must be in the top-level clients)"))?;
    sorted_unique(r.population.as_slice(), "population", valid_username)?;
    let pop: BTreeSet<String> = r.population.as_slice().iter().cloned().collect();
    if let Some(m) = &r.expiring.0 {
        if m.keys().any(|u| !pop.contains(u)) {
            return Err("expiring: a user outside the population".to_string());
        }
    }
    let t = &r.tools;
    for list in [&t.writes, &t.confirm, &t.never] {
        if list.as_slice().iter().any(|p| !non_empty(p)) {
            return Err("tools: an empty pattern".to_string());
        }
    }
    if r.people.0.is_some() && r.identity.mode != "identity_headers" {
        return Err("people: only for identity_headers companions".to_string());
    }
    for (u, p) in r.people.0.iter().flatten() {
        if !pop.contains(u) {
            return Err("people: a user outside the population".to_string());
        }
        if has_control(&p.email) {
            return Err("people: invalid email".to_string());
        }
        sorted_unique(p.groups.as_slice(), "people.groups", non_empty)?;
    }
    if r.kind == KIND_COMPANION {
        validate_companion(r, f)?;
        return Ok((path, pop));
    }
    let (sub, scope, aggregate) = match r.kind.as_str() {
        KIND_AGGREGATE => ("mcp", "mcp:all", false),
        KIND_ADMIN => ("hub", "mcp:portcullis.admin", false),
        KIND_PEOPLE => ("people", "mcp:portcullis.people", true),
        _ => return Err("kind: unknown".to_string()),
    };
    if r.url != format!("https://{sub}.{}/mcp", f.main_domain) {
        return Err(format!("url: not https://{sub}.<main_domain>/mcp"));
    }
    if r.scope != scope {
        return Err(format!("scope: not {scope}"));
    }
    if r.aggregate != aggregate {
        return Err(format!("aggregate: must be {aggregate}"));
    }
    let id = &r.identity;
    if !r.instance.is_empty()
        || !r.companion.is_empty()
        || !r.app_url.is_empty()
        || !r.upstream.is_empty()
        || !r.mode.is_empty()
        || !r.hosts.is_empty()
        || !r.protocol.is_empty()
        || id.mode != "none"
        || !id.header.is_empty()
        || !id.format.is_empty()
        || !id.basic_user.is_empty()
        || !id.secret_ref.is_empty()
        || !t.writes.is_empty()
        || !t.confirm.is_empty()
        || !t.never.is_empty()
    {
        return Err(format!(
            "companion-only fields set on a {} resource",
            r.kind
        ));
    }
    Ok((path, pop))
}

fn validate_companion(r: &Resource, f: &File) -> Result<(), String> {
    if !id_shape(&r.instance) || !id_shape(&r.companion) {
        return Err("instance / companion: invalid id".to_string());
    }
    if r.scope != format!("mcp:{}.{}", r.instance, r.companion) {
        return Err("scope: not mcp:<instance>.<companion>".to_string());
    }
    let hosts = r.hosts.as_slice();
    sorted_unique(hosts, "hosts", valid_hostname)?;
    if !contains(hosts, &r.host) {
        return Err("hosts: must contain host".to_string());
    }
    let fixed = fixed_core_hosts(&f.main_domain);
    for h in hosts {
        if contains(f.core_hosts.as_slice(), h) || contains(&fixed, h) {
            return Err("hosts: a core host".to_string());
        }
    }
    let app_ok = match url::parse(r.app_url.as_bytes()) {
        Ok(au) => {
            let host = String::from_utf8_lossy(&au.host);
            au.scheme == b"https"
                && r.app_url == format!("https://{host}")
                && contains(hosts, &host)
        }
        Err(_) => false,
    };
    if !app_ok {
        return Err("app_url: not https://<one of hosts>".to_string());
    }
    let up_ok = submatch(&UPSTREAM_R, &r.upstream).is_some_and(|m| {
        m.get(1).copied() == Some(r.instance.as_bytes())
            && m.get(2).copied() == Some(r.companion.as_bytes())
            && valid_port(m.get(3).copied().unwrap_or_default(), false)
    });
    if !up_ok {
        return Err(
            "upstream: not http://portcullis-mcp-<instance>--<companion>:<port><path>".to_string(),
        );
    }
    let protocol = r.protocol.as_slice();
    if protocol.is_empty() {
        return Err("protocol: empty".to_string());
    }
    let mut seen = BTreeSet::new();
    for p in protocol {
        if !SUPPORTED_PROTOCOLS.contains(&p.as_str()) || !seen.insert(p.as_str()) {
            return Err("protocol: unsupported or repeated version".to_string());
        }
    }
    if r.mode != "read_only" && r.mode != "read_write" {
        return Err("mode: not read_only or read_write".to_string());
    }
    if r.rule.needs_certificate() {
        // §15.2: no MCP client presents a certificate.
        return Err(
            "rule: needs a YubiKey or browser certificate on every alternative".to_string(),
        );
    }
    let id = &r.identity;
    if !header_tok(&id.header) || forbidden_header(&id.header) {
        return Err("identity.header: invalid or reserved".to_string());
    }
    if has_control(&id.format) || has_control(&id.basic_user) {
        return Err("identity: control characters".to_string());
    }
    match id.mode.as_str() {
        "app_token" => {
            let basic = id.format.is_empty() && !id.basic_user.is_empty();
            let formatted = !id.format.is_empty()
                && id.basic_user.is_empty()
                && id.format.contains("{credential}");
            if !(basic || formatted) || !id.secret_ref.is_empty() {
                return Err(
                    "identity: app_token needs format with {credential} or basic_user".to_string(),
                );
            }
        }
        "identity_headers" => {
            if !id.format.contains("{secret}")
                || !id.basic_user.is_empty()
                || id.secret_ref != format!("{}/{}", r.instance, r.companion)
            {
                return Err("identity: identity_headers needs format with {secret} and secret_ref <instance>/<companion>".to_string());
            }
        }
        _ => return Err("identity.mode: not app_token or identity_headers".to_string()),
    }
    Ok(())
}

/// `validRule` (§15.4): a compiled rule whose every leaf is a switched-on
/// method.
fn valid_rule(r: &Rule, methods: &[String]) -> Result<(), String> {
    if r.validate().is_err() {
        return Err("not a compiled rule".to_string());
    }
    let mut bad = false;
    r.leaves(&mut |m| bad |= !contains(methods, m));
    if bad {
        return Err("a method that isn't in methods".to_string());
    }
    Ok(())
}

/// `CredFile.validate`.
pub(crate) fn validate_creds(c: &CredFile) -> Result<(), String> {
    if c.version != 1 {
        return Err("version: not 1".to_string());
    }
    let creds = c.credentials.as_slice();
    for (i, e) in creds.iter().enumerate() {
        if !id_shape(&e.instance) || !id_shape(&e.companion) || !valid_username(&e.user) {
            return Err(format!(
                "credentials[{i}]: invalid instance, companion or user"
            ));
        }
        if !cred_id(&e.id) {
            return Err(format!("credentials[{i}]: invalid id"));
        }
        let ok = (e.state == "active" && !e.age.is_empty())
            || (e.state == "revoking" && e.age.is_empty());
        if !ok {
            return Err(format!(
                "credentials[{i}]: state must be active (with age) or revoking (age empty)"
            ));
        }
        if let Some(p) = i.checked_sub(1).and_then(|j| creds.get(j)) {
            if (&p.instance, &p.companion, &p.user) >= (&e.instance, &e.companion, &e.user) {
                return Err(format!(
                    "credentials[{i}]: not sorted by instance, companion, user or not unique"
                ));
            }
        }
    }
    let secrets = c.caller_secrets.as_slice();
    for (i, s) in secrets.iter().enumerate() {
        let ok = match s.r#ref.split_once('/') {
            Some((inst, co)) => id_shape(inst) && id_shape(co) && !s.age.is_empty(),
            None => false,
        };
        if !ok {
            return Err(format!("caller_secrets[{i}]: invalid ref or empty age"));
        }
        if let Some(p) = i.checked_sub(1).and_then(|j| secrets.get(j)) {
            if p.r#ref >= s.r#ref {
                return Err(format!(
                    "caller_secrets[{i}]: not sorted by ref or not unique"
                ));
            }
        }
    }
    Ok(())
}
