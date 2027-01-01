//! attrs.go: user-attributes.json v2 (contract §4.1), read with
//! group-gate's rules. A missing or malformed file means no attribute
//! headers, never a deny.
//!
//! Go walks the document's maps in map order (D3): which of two
//! colliding fields / host headers / user keys it meets first, and so
//! the error, the log lines before it and which colliding user key wins.
//! This walks every map in key order (gocompat's `GoMap` is sorted), one
//! of Go's outcomes each (the oracle records the set); the fields are
//! the exception: every invalid one is skipped (and logged) before the
//! header-collision check (see `parse_attributes`).

use std::collections::{BTreeMap, BTreeSet};

use gocompat::go_struct;
use gocompat::json::{self, GoMap, Slice};
use gocompat::strings::{to_lower_str, trim_space_str};

use super::validate::valid_hostname;
use super::Log;

const ATTR_PREFIX: &str = "X-Forwarded-Attr-";
const ATTR_VALUE_MAX: usize = 1024;

/// One attribute header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// The parsed user-attributes.json.
#[derive(Debug, Clone, Default)]
pub struct Attributes {
    users: BTreeMap<String, Vec<Header>>,
    hosts: BTreeMap<String, BTreeMap<String, Vec<Header>>>,
    /// host → lowercase full header names it declares.
    declared: BTreeMap<String, BTreeSet<String>>,
}

impl Attributes {
    /// `Headers`: what group-gate would send for the lowercase user on
    /// the normalised host: the field headers (minus those the host
    /// declares), then the host's headers.
    pub fn headers(&self, host: &str, user: &str) -> Vec<Header> {
        let declared = self.declared.get(host);
        let mut out: Vec<Header> = self
            .users
            .get(user)
            .into_iter()
            .flatten()
            .filter(|h| !declared.is_some_and(|d| d.contains(&to_lower_str(&h.name))))
            .cloned()
            .collect();
        if let Some(hs) = self.hosts.get(host).and_then(|m| m.get(user)) {
            out.extend(hs.iter().cloned());
        }
        out
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    struct Doc: "struct { Version *int \"json:\\\"version\\\"\"; Fields map[string]string \"json:\\\"fields\\\"\"; Users map[string]map[string][]string \"json:\\\"users\\\"\"; Hosts map[string]map[string]map[string]string \"json:\\\"hosts\\\"\" }", "" {
        version: Option<i64> => "version",
        fields: GoMap<String> => "fields",
        users: GoMap<GoMap<Slice<String>>> => "users",
        hosts: GoMap<GoMap<GoMap<String>>> => "hosts",
    }
}

/// `attrFieldR` = `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`.
fn attr_field(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.split('_').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

/// `attrHeaderR` = `^[A-Za-z0-9]+(-[A-Za-z0-9]+){0,30}$`.
fn attr_header(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() <= 31
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric()))
}

/// `attrClean`: control characters (`[\x00-\x1f\x7f]`) removed; a value
/// over 1024 bytes after that is dropped (""), never truncated.
fn attr_clean(v: &str) -> String {
    let v: String = v
        .chars()
        .filter(|c| !(*c < '\u{20}' || *c == '\u{7f}'))
        .collect();
    if v.len() > ATTR_VALUE_MAX {
        return String::new();
    }
    v
}

/// `attrEncode`: `%` → `%25`, `,` → `%2C`.
fn attr_encode(v: &str) -> String {
    v.replace('%', "%25").replace(',', "%2C")
}

/// `ParseAttributes`: a version 2 document. Its skip lines go to `log`.
pub fn parse_attributes(b: &[u8], log: &Log) -> Result<Attributes, String> {
    let mut doc = Doc::default();
    if json::unmarshal_bytes(b, &mut doc).is_err() {
        return Err("malformed".to_string());
    }
    if doc.version != Some(2) {
        return Err("not a version 2 document".to_string());
    }
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut by_header: BTreeMap<String, String> = BTreeMap::new();
    // Go meets the invalid and the colliding fields in its map's order, so
    // it logs any number of skips before "two fields on one header". Key
    // order is not always one of its orders: Go iterates a small map as a
    // rotation of its insertion slots, and for some documents every
    // rotation meets an invalid field before the collision (fuzz
    // regression user_attributes/be72c79e…: Go logs 1 or 2 skips, never
    // 0). Every invalid field skipped first, then the collision check, is
    // the rotation that starts right after the collision's first field:
    // one of Go's outcomes whenever one pair collides.
    let mut valid: Vec<(&String, &String)> = Vec::new();
    for (name, header) in doc.fields.0.iter().flatten() {
        if name.len() > 31 || !attr_field(name) || !attr_header(header) {
            log("user-attributes.json: skipping an invalid field");
            continue;
        }
        valid.push((name, header));
    }
    for (name, header) in valid {
        let lower = to_lower_str(header);
        if by_header.get(&lower).is_some_and(|other| other != name) {
            return Err("two fields on one header".to_string());
        }
        by_header.insert(lower, name.clone());
        fields.insert(name.clone(), header.clone());
    }
    let mut a = Attributes::default();
    for (user, values) in doc.users.0.iter().flatten() {
        let mut hs = Vec::new();
        for (name, vals) in values.0.iter().flatten() {
            let Some(header) = fields.get(name) else {
                continue;
            };
            let kept: Vec<String> = vals
                .as_slice()
                .iter()
                .map(|v| attr_clean(v))
                .filter(|v| !v.is_empty())
                .map(|v| attr_encode(&v))
                .collect();
            if !kept.is_empty() {
                hs.push(Header {
                    name: format!("{ATTR_PREFIX}{header}"),
                    value: kept.join(", "),
                });
            }
        }
        if !hs.is_empty() {
            hs.sort_by(|x, y| x.name.cmp(&y.name));
            a.users.insert(to_lower_str(trim_space_str(user)), hs);
        }
    }
    for (host, by_hdr) in doc.hosts.0.iter().flatten() {
        if !valid_hostname(host) {
            log("user-attributes.json: skipping a host that isn't a lowercase valid hostname");
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut per_user: BTreeMap<String, Vec<Header>> = BTreeMap::new();
        for (header, by_user) in by_hdr.0.iter().flatten() {
            if !attr_header(header) {
                log("user-attributes.json: skipping an invalid header");
                continue;
            }
            if !seen.insert(to_lower_str(header)) {
                return Err("a host declares one header twice".to_string());
            }
            a.declared
                .entry(host.clone())
                .or_default()
                .insert(to_lower_str(&format!("{ATTR_PREFIX}{header}")));
            let mut users = BTreeSet::new();
            for (user, v) in by_user.0.iter().flatten() {
                let folded = to_lower_str(trim_space_str(user));
                if !users.insert(folded.clone()) {
                    return Err("a host header lists one user twice".to_string());
                }
                let v = attr_clean(v);
                if !v.is_empty() {
                    per_user.entry(folded).or_default().push(Header {
                        name: format!("{ATTR_PREFIX}{header}"),
                        value: v,
                    });
                }
            }
        }
        for hs in per_user.values_mut() {
            hs.sort_by(|x, y| x.name.cmp(&y.name));
        }
        if !per_user.is_empty() {
            a.hosts.insert(host.clone(), per_user);
        }
    }
    Ok(a)
}

/// build()'s attribute step on a read file: the attributes, or none with
/// `mcp-gate: ignoring user-attributes.json: <err> (no attribute
/// headers)` logged.
pub fn parse_attrs(b: &[u8], log: &Log) -> Option<Attributes> {
    match parse_attributes(b, log) {
        Ok(a) => Some(a),
        Err(e) => {
            log(&format!(
                "mcp-gate: ignoring {}: {e} (no attribute headers)",
                super::ATTRS_FILE
            ));
            None
        }
    }
}
