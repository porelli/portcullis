//! User attributes (group-gate.py ~1085–1248, contract §4.1 / §5):
//! `user-attributes.json` v2 → the `X-Forwarded-Attr-*` headers of an allow.
//!
//! `parse_user_attributes` is Python's check for check, in Python's order,
//! with Python's texts (errors and log lines). `AttributesLoader` is
//! `user_attribute_headers` with its cache (path, inode, mtime ns, size):
//! a missing file means no headers; an unreadable or malformed one is
//! logged once per file version and means no headers — never a deny.
//!
//! One Rust-only outcome (fail closed): a file `json.loads` accepts but
//! `pyjson` refuses (`JsonError::Unsupported`: NaN / Infinity, a lone
//! surrogate escape, nesting past 127 levels) is `AttributesUnreadable`,
//! which the caller turns into a deny. Python serves such a file (with
//! the headers it can compute; a lone surrogate inside a value makes it
//! drop every header). Rust can't compute the same headers, so it denies
//! instead of allowing with different identity headers (PORTING.md).

use crate::hosts::valid_hostname;
use crate::policy::py_os_error;
use crate::pydict::PyDict;
use crate::pyfmt::{py_repr_str, py_repr_value};
use crate::pyjson::{py_json_load_bytes, JsonError, PyValue};
use crate::pyunicode::{py_lower, py_strip};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::sync::{Arc, Mutex};

/// ATTR_HEADER_PREFIX.
pub const ATTR_HEADER_PREFIX: &str = "X-Forwarded-Attr-";
/// ATTR_VALUE_MAX: bytes (UTF-8) per value; longer values are dropped.
pub const ATTR_VALUE_MAX: usize = 1024;

/// (header name, value) pairs, in Python's order.
pub type Headers = Vec<(String, String)>;

/// `AttributesError(msg)`: the document is malformed or not version 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributesError(pub String);

impl fmt::Display for AttributesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AttributesError {}

/// `parse_user_attributes`'s (users, hosts, declared), each a dict in
/// Python's insertion order.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UserAttributes {
    /// {lowercase user: field headers}.
    pub users: PyDict<Headers>,
    /// {host: {lowercase user: per-host headers}}.
    pub hosts: PyDict<PyDict<Headers>>,
    /// {host: {lowercase full header name}} (every valid header a host declares).
    pub declared: PyDict<BTreeSet<String>>,
}

/// `attr_encode(value)`: `%` → `%25` (first), then `,` → `%2C`.
pub fn attr_encode(value: &str) -> String {
    value.replace('%', "%25").replace(',', "%2C")
}

/// `_ATTR_FIELD_RE.fullmatch(name)`:
/// `(?=.{1,31}\Z)[a-z][a-z0-9]*(_[a-z0-9]+)*`.
fn attr_field_ok(name: &str) -> bool {
    let n = name.chars().count();
    (1..=31).contains(&n)
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.contains("__")
        && !name.ends_with('_')
}

/// `_ATTR_HEADER_RE.fullmatch(header)`: `[A-Za-z0-9]+(-[A-Za-z0-9]+){0,30}`.
fn attr_header_ok(header: &str) -> bool {
    !header.is_empty()
        && header
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !header.starts_with('-')
        && !header.ends_with('-')
        && !header.contains("--")
        && header.matches('-').count() <= 30
}

/// `_attr_clean(value, what)`: control characters (`[\x00-\x1f\x7f]`)
/// stripped; "" (logged) if the result is longer than ATTR_VALUE_MAX bytes.
fn attr_clean(value: &str, what: &dyn Fn() -> String, log: &mut dyn FnMut(String)) -> String {
    let value: String = value
        .chars()
        .filter(|&c| !(c <= '\x1f' || c == '\x7f'))
        .collect();
    let n = value.len();
    if n > ATTR_VALUE_MAX {
        log(format!(
            "group-gate: dropping {n}-byte value of {} (limit {ATTR_VALUE_MAX})",
            what()
        ));
        return String::new();
    }
    value
}

fn err(text: String) -> AttributesError {
    AttributesError(text)
}

/// `doc.get(key, {})` must be a dict.
fn section<'a>(
    doc: &'a crate::pyjson::PyMap,
    key: &str,
) -> Option<Option<&'a crate::pyjson::PyMap>> {
    match doc.get(key) {
        None => Some(None),
        Some(PyValue::Object(m)) => Some(Some(m)),
        Some(_) => None,
    }
}

/// `parse_user_attributes(doc)`; `path` = ATTRIBUTES_FILE (log lines).
pub fn parse_user_attributes(
    doc: &PyValue,
    path: &str,
    log: &mut dyn FnMut(String),
) -> Result<UserAttributes, AttributesError> {
    // `doc.get("version") != 2`: 2 and 2.0 (not True) are version 2.
    let map = match doc {
        PyValue::Object(m) => m,
        _ => return Err(err("not a version 2 document".into())),
    };
    let v2 = match map.get("version") {
        Some(PyValue::Int(t)) => t == "2",
        Some(PyValue::Float(f)) => *f == 2.0,
        _ => false,
    };
    if !v2 {
        return Err(err("not a version 2 document".into()));
    }
    let empty = crate::pyjson::PyMap::new();
    let (Some(fields), Some(users), Some(hosts)) = (
        section(map, "fields"),
        section(map, "users"),
        section(map, "hosts"),
    ) else {
        return Err(err("'fields' / 'users' / 'hosts' is not an object".into()));
    };
    let (fields, users, hosts) = (
        fields.unwrap_or(&empty),
        users.unwrap_or(&empty),
        hosts.unwrap_or(&empty),
    );

    let mut seen_headers: PyDict<String> = PyDict::new();
    let mut valid: PyDict<String> = PyDict::new();
    for (name, header) in fields {
        let header_ok = match header {
            PyValue::String(h) if attr_field_ok(name) && attr_header_ok(h) => Some(h),
            _ => None,
        };
        let Some(header) = header_ok else {
            log(format!(
                "group-gate: skipping invalid attribute field {} -> {} in {path}",
                py_repr_str(name),
                py_repr_value(header)
            ));
            continue;
        };
        let other = seen_headers
            .setdefault(&header.to_ascii_lowercase(), || name.clone())
            .clone();
        if &other != name {
            return Err(err(format!(
                "fields {} and {} map to the same header {}",
                py_repr_str(&other),
                py_repr_str(name),
                py_repr_str(header)
            )));
        }
        valid.insert(name.clone(), header.clone());
    }

    let mut out: PyDict<Headers> = PyDict::new();
    for (user, values) in users {
        let PyValue::Object(values) = values else {
            return Err(err(format!(
                "values of user {} are not an object",
                py_repr_str(user)
            )));
        };
        let mut headers = Headers::new();
        for (name, vals) in values {
            let strings: Option<Vec<&str>> = match vals {
                PyValue::Array(items) => items.iter().map(PyValue::as_str).collect(),
                _ => None,
            };
            let Some(strings) = strings else {
                return Err(err(format!(
                    "field {} of user {} is not a list of strings",
                    py_repr_str(name),
                    py_repr_str(user)
                )));
            };
            let Some(header) = valid.get(name) else {
                continue;
            };
            let what = || format!("field {} for user {}", py_repr_str(name), py_repr_str(user));
            let kept: Vec<String> = strings
                .into_iter()
                .map(|v| attr_clean(v, &what, log))
                .filter(|v| !v.is_empty())
                .map(|v| attr_encode(&v))
                .collect();
            if !kept.is_empty() {
                headers.push((format!("{ATTR_HEADER_PREFIX}{header}"), kept.join(", ")));
            }
        }
        if !headers.is_empty() {
            out.insert(py_lower(py_strip(user)), headers);
        }
    }

    let mut out_hosts: PyDict<PyDict<Headers>> = PyDict::new();
    let mut declared: PyDict<BTreeSet<String>> = PyDict::new();
    for (host, by_header) in hosts {
        let PyValue::Object(by_header) = by_header else {
            return Err(err(format!(
                "headers of host {} are not an object",
                py_repr_str(host)
            )));
        };
        if !valid_hostname(host) {
            log(format!(
                "group-gate: skipping attribute host {} in {path} (not a lowercase valid hostname)",
                py_repr_str(host)
            ));
            continue;
        }
        let mut seen: PyDict<String> = PyDict::new();
        let mut per_user: PyDict<Headers> = PyDict::new();
        for (header, by_user) in by_header {
            let by_user = match by_user {
                PyValue::Object(m) if m.iter().all(|(_, v)| v.as_str().is_some()) => m,
                _ => {
                    return Err(err(format!(
                        "header {} of host {} is not an object of strings",
                        py_repr_str(header),
                        py_repr_str(host)
                    )))
                }
            };
            if !attr_header_ok(header) {
                log(format!(
                    "group-gate: skipping invalid attribute header {} of host {} in {path}",
                    py_repr_str(header),
                    py_repr_str(host)
                ));
                continue;
            }
            let other = seen
                .setdefault(&header.to_ascii_lowercase(), || header.clone())
                .clone();
            if &other != header {
                return Err(err(format!(
                    "host {} has headers {} and {}",
                    py_repr_str(host),
                    py_repr_str(&other),
                    py_repr_str(header)
                )));
            }
            let full = format!("{ATTR_HEADER_PREFIX}{header}");
            declared
                .setdefault(host, BTreeSet::new)
                .insert(full.to_ascii_lowercase());
            let mut users_seen = BTreeSet::new();
            for (user, v) in by_user {
                let folded = py_lower(py_strip(user));
                if !users_seen.insert(folded.clone()) {
                    return Err(err(format!(
                        "header {} of host {} lists user {} twice",
                        py_repr_str(header),
                        py_repr_str(host),
                        py_repr_str(&folded)
                    )));
                }
                let what = || {
                    format!(
                        "header {} of host {} for user {}",
                        py_repr_str(header),
                        py_repr_str(host),
                        py_repr_str(user)
                    )
                };
                let v = attr_clean(v.as_str().unwrap_or_default(), &what, log);
                if !v.is_empty() {
                    per_user
                        .setdefault(&folded, Vec::new)
                        .push((full.clone(), v));
                }
            }
        }
        if !per_user.is_empty() {
            out_hosts.insert(host.clone(), per_user);
        }
    }
    Ok(UserAttributes {
        users: out,
        hosts: out_hosts,
        declared,
    })
}

/// Rust only: the attributes file is JSON this gate can't read the way
/// Python does (`JsonError::Unsupported`). The request must be denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributesUnreadable;

/// `_ATTR_CACHE`'s key besides the path: (inode, mtime s + ns, size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    ino: u64,
    mtime: i64,
    nsec: i64,
    size: u64,
}

fn key_of(m: &std::fs::Metadata) -> Key {
    use std::os::unix::fs::MetadataExt;
    Key {
        ino: m.ino(),
        mtime: m.mtime(),
        nsec: m.mtime_nsec(),
        size: m.size(),
    }
}

type Cached = Result<Arc<UserAttributes>, AttributesUnreadable>;

/// `user_attribute_headers` with `_ATTR_CACHE` (ATTRIBUTES_FILE).
#[derive(Debug)]
pub struct AttributesLoader {
    path: String,
    cache: Mutex<Option<(Key, Cached)>>,
}

/// What reading the file gave.
enum Loaded {
    /// `FileNotFoundError` at open(): no headers, nothing cached.
    Gone,
    Parsed(Cached),
}

impl AttributesLoader {
    /// `path` = ATTRIBUTES_FILE (`Config::attributes_file`).
    pub fn new(path: &str) -> AttributesLoader {
        AttributesLoader {
            path: path.to_string(),
            cache: Mutex::new(None),
        }
    }

    fn corrupt(&self, why: &str, log: &mut dyn FnMut(String)) -> Cached {
        log(format!(
            "group-gate: ignoring corrupt {}: {why} (no attribute headers)",
            self.path
        ));
        Ok(Arc::new(UserAttributes::default()))
    }

    fn read(&self, log: &mut dyn FnMut(String)) -> Loaded {
        let path = self.path.as_str();
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Gone,
            Err(e) => return Loaded::Parsed(self.corrupt(&py_os_error(&e, Some(path)), log)),
        };
        // open() of a directory: Python's IsADirectoryError (EISDIR).
        if file.metadata().is_ok_and(|m| m.is_dir()) {
            let e = std::io::Error::from_raw_os_error(21);
            return Loaded::Parsed(self.corrupt(&py_os_error(&e, Some(path)), log));
        }
        let mut bytes = Vec::new();
        if let Err(e) = file.read_to_end(&mut bytes) {
            return Loaded::Parsed(self.corrupt(&py_os_error(&e, None), log));
        }
        Loaded::Parsed(match py_json_load_bytes(&bytes) {
            Err(JsonError::Python(text)) => self.corrupt(&text, log),
            Err(JsonError::Unsupported(what)) => {
                log(format!(
                    "group-gate: refusing {path}: {what} ({}): \
                     requests that would get attribute headers are denied",
                    crate::pyjson::refusal_note(what)
                ));
                Err(AttributesUnreadable)
            }
            Ok(doc) => match parse_user_attributes(&doc, path, log) {
                Ok(a) => Ok(Arc::new(a)),
                Err(e) => self.corrupt(&e.0, log),
            },
        })
    }

    /// `user_attribute_headers(username, host)`: the field headers, then
    /// the host's headers (a header the host declares replaces the
    /// same-named field header there). `host` is the normalised request
    /// host. Err = deny (Rust only, see the module notes).
    pub fn user_attribute_headers(
        &self,
        username: &str,
        host: &str,
        log: &mut dyn FnMut(String),
    ) -> Result<Headers, AttributesUnreadable> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                log(format!(
                    "group-gate: cannot read {}: {} (no attribute headers)",
                    self.path,
                    py_os_error(&e, Some(&self.path))
                ));
                return Ok(Vec::new());
            }
        };
        let key = key_of(&meta);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = match cache.as_ref() {
            Some((k, _)) => *k != key,
            None => true,
        };
        if fresh {
            match self.read(log) {
                Loaded::Gone => return Ok(Vec::new()),
                Loaded::Parsed(c) => *cache = Some((key, c)),
            }
        }
        let attrs = match cache.as_ref() {
            Some((_, Ok(a))) => Arc::clone(a),
            Some((_, Err(e))) => return Err(*e),
            None => return Ok(Vec::new()),
        };
        drop(cache);
        let user = py_lower(py_strip(username));
        let fields = attrs.users.get(&user).map(Vec::as_slice).unwrap_or(&[]);
        let on_host = attrs
            .hosts
            .get(host)
            .and_then(|per| per.get(&user))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let replaced = attrs.declared.get(host);
        let mut out: Headers = fields
            .iter()
            .filter(|(name, _)| !replaced.is_some_and(|r| r.contains(&py_lower(name))))
            .cloned()
            .collect();
        out.extend(on_host.iter().cloned());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_and_header_grammar() {
        for ok in ["a", "a1", "a_1", "cost_center", &"a".repeat(31)] {
            assert!(attr_field_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "_a",
            "a_",
            "a__b",
            "1a",
            "A",
            "é",
            &"a".repeat(32),
            "a\n",
        ] {
            assert!(!attr_field_ok(bad), "{bad}");
        }
        for ok in ["A", "Cost-Center", "a-1"] {
            assert!(attr_header_ok(ok), "{ok}");
        }
        for bad in ["", "-A", "A-", "A--B", "a b", "Ü", "A\n"] {
            assert!(!attr_header_ok(bad), "{bad}");
        }
    }
}
