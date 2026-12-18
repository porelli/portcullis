//! Impersonated requests (group-gate.py ~2305–2466, contract §4
//! "Impersonated requests", §8.1 "Impersonation"): the token's `act` /
//! `pc_imp` claims and the Hub's `impersonation.json`.
//!
//! Fail closed as Python: a missing / unreadable / invalid / stale file
//! means no impersonation counts (the caller denies impersonated requests).
//! A file `json.loads` accepts but `pyjson` refuses (NaN / Infinity, a lone
//! surrogate escape, nesting past 127 levels) is invalid here too, logged
//! once per change with a Rust-only text (Python could load a lone
//! surrogate inside a `reason`: Rust then denies the impersonation,
//! stricter; PORTING.md).

use crate::pydatetime::{parse_rfc3339, NOT_RFC3339};
use crate::pydict::PyDict;
use crate::pyjson::{py_json_load_bytes, JsonError, PyValue};
use crate::vpn::{first_160, read_stamped, stamp_of, unsupported_text, FileText, Stamp};
use std::sync::{Arc, Mutex};

/// IMPERSONATION_STALE (s).
pub const IMPERSONATION_STALE: f64 = 300.0;
/// IMPERSONATION_HEADERS.
pub const IMPERSONATION_HEADERS: [&str; 2] =
    ["X-Forwarded-Impersonator", "X-Forwarded-Impersonation"];
/// IMPERSONATION_VERSION.
pub const IMPERSONATION_VERSION: &str = "1";

/// A token's impersonation claims: pc_imp.id, act.sub, pc_imp.until.
#[derive(Debug, Clone, PartialEq)]
pub struct Impersonation {
    pub id: String,
    pub admin: String,
    pub until: f64,
}

/// `valid_username(value)`: CERT_USER_RE `[a-z0-9][a-z0-9._-]{0,63}`,
/// fullmatch (nothing stripped or folded).
pub fn valid_username(value: &str) -> bool {
    let mut chars = value.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let mut rest = 0usize;
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
            return false;
        }
        rest = rest.saturating_add(1);
    }
    first_ok && rest <= 63
}

/// `_IMP_REASON_BAD_RE`'s class.
fn reason_bad(c: char) -> bool {
    matches!(c,
        '\u{00}'..='\u{1f}'
        | '\u{7f}'..='\u{9f}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}')
}

/// `valid_reason(value)`: 3–200 code points, no control or bidi character.
pub fn valid_reason(value: &str) -> bool {
    let n = value.chars().count();
    (3..=200).contains(&n) && !value.chars().any(reason_bad)
}

/// IMP_ID_RE `[0-9a-f]{32}`, fullmatch.
fn valid_imp_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Python raised OverflowError (an int too large for a float): the caller
/// fails the request (Python's handler dies with it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimsOverflow;

fn exactly_keys(m: &crate::pyjson::PyMap, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(k))
}

/// `impersonation_claims(claims)`: (present, parsed). Err = Python's
/// OverflowError (`math.isfinite` of an int beyond a float's range).
/// `claims` is `session::decode_jwt_payload`'s map (always a dict there,
/// so Python's `not isinstance(claims, dict)` branch has no caller).
pub fn impersonation_claims(
    c: &crate::pyjson::PyMap,
) -> Result<(bool, Option<Impersonation>), ClaimsOverflow> {
    if !c.contains_key("act") && !c.contains_key("pc_imp") {
        return Ok((false, None));
    }
    let act = c.get("act").and_then(PyValue::as_object);
    let Some(sub) = act
        .filter(|a| exactly_keys(a, &["sub"]))
        .and_then(|a| a.get("sub"))
        .and_then(PyValue::as_str)
        .filter(|s| valid_username(s))
    else {
        return Ok((true, None));
    };
    let Some(imp) = c
        .get("pc_imp")
        .and_then(PyValue::as_object)
        .filter(|m| exactly_keys(m, &["id", "until"]))
    else {
        return Ok((true, None));
    };
    let Some(id) = imp
        .get("id")
        .and_then(PyValue::as_str)
        .filter(|s| valid_imp_id(s))
    else {
        return Ok((true, None));
    };
    let until = match imp.get("until") {
        Some(PyValue::Float(f)) => *f,
        Some(PyValue::Int(text)) => {
            // float(int): correctly rounded; beyond the range OverflowError.
            let f: f64 = text.parse().map_err(|_| ClaimsOverflow)?;
            if !f.is_finite() {
                return Err(ClaimsOverflow);
            }
            f
        }
        _ => return Ok((true, None)),
    };
    if !until.is_finite() {
        return Ok((true, None));
    }
    Ok((
        true,
        Some(Impersonation {
            id: id.to_string(),
            admin: sub.to_string(),
            until,
        }),
    ))
}

/// A `sessions` record.
#[derive(Debug, Clone, PartialEq)]
pub struct ImpSession {
    pub id: String,
    pub admin: String,
    pub target: String,
    pub reason: String,
    pub until: f64,
    pub ended: Option<f64>,
}

/// The validated impersonation.json.
#[derive(Debug, Clone, PartialEq)]
pub struct ImpDoc {
    pub allowed: bool,
    pub written: f64,
    pub sessions: PyDict<ImpSession>,
}

/// `_parse_rfc3339(value)` of any JSON value.
fn rfc3339(v: Option<&PyValue>) -> Result<f64, String> {
    match v {
        Some(PyValue::String(s)) => parse_rfc3339(s),
        _ => Err(NOT_RFC3339.to_string()),
    }
}

fn username_of(v: Option<&PyValue>) -> Option<&str> {
    v.and_then(PyValue::as_str).filter(|s| valid_username(s))
}

/// `parse_impersonation_doc(doc)`: the document, or the ValueError's text.
pub fn parse_impersonation_doc(doc: &PyValue) -> Result<ImpDoc, String> {
    let Some(doc) = doc.as_object() else {
        return Err("not a JSON object".into());
    };
    if !matches!(doc.get("version"), Some(PyValue::Int(t)) if t == IMPERSONATION_VERSION) {
        return Err(format!("version is not {IMPERSONATION_VERSION}"));
    }
    let Some(allowed) = doc.get("allowed").and_then(PyValue::as_bool) else {
        return Err("allowed is not a boolean".into());
    };
    let written = rfc3339(doc.get("written"))?;
    let Some(sessions) = doc.get("sessions").and_then(PyValue::as_array) else {
        return Err("sessions is not a list".into());
    };
    let mut out: PyDict<ImpSession> = PyDict::new();
    for s in sessions {
        let Some(s) = s.as_object() else {
            return Err("sessions: an entry is not an object".into());
        };
        let Some(id) = s
            .get("id")
            .and_then(PyValue::as_str)
            .filter(|i| valid_imp_id(i))
        else {
            return Err("sessions.id: not 32 lowercase hex characters".into());
        };
        let (Some(admin), Some(target)) =
            (username_of(s.get("admin")), username_of(s.get("target")))
        else {
            return Err("sessions.admin / target: not a username".into());
        };
        let Some(reason) = s
            .get("reason")
            .and_then(PyValue::as_str)
            .filter(|r| valid_reason(r))
        else {
            return Err("sessions.reason: not 3-200 characters on one line".into());
        };
        let until = rfc3339(s.get("until"))?;
        let ended = match s.get("ended") {
            None => return Err("sessions.ended: missing".into()),
            Some(PyValue::Null) => None,
            Some(e) => Some(rfc3339(Some(e))?),
        };
        if out.contains_key(id) {
            return Err("sessions: an id twice".into());
        }
        out.insert(
            id.to_string(),
            ImpSession {
                id: id.to_string(),
                admin: admin.to_string(),
                target: target.to_string(),
                reason: reason.to_string(),
                until,
                ended,
            },
        );
    }
    Ok(ImpDoc {
        allowed,
        written,
        sessions: out,
    })
}

#[derive(Debug)]
struct ImpCache {
    stamp: Stamp,
    doc: Option<Arc<ImpDoc>>,
    stale_logged: Option<Stamp>,
}

/// `load_impersonation_file` / `live_impersonation` with `_IMP_CACHE`.
#[derive(Debug)]
pub struct ImpersonationLoader {
    path: String,
    cache: Mutex<Option<ImpCache>>,
}

impl ImpersonationLoader {
    /// `path` = IMPERSONATION_FILE (`Config::impersonation_file`).
    pub fn new(path: &str) -> ImpersonationLoader {
        ImpersonationLoader {
            path: path.to_string(),
            cache: Mutex::new(None),
        }
    }

    fn read(&self, stamp: &Stamp) -> Result<ImpDoc, String> {
        if let Stamp::Missing(name) = stamp {
            return Err(format!("can't be read ({name})"));
        }
        match read_stamped(&self.path) {
            FileText::Error(e) => Err(e),
            FileText::Bytes(bytes) => match py_json_load_bytes(&bytes) {
                Err(JsonError::Python(text)) => Err(format!("is invalid ({})", first_160(&text))),
                Err(JsonError::Unsupported(what)) => Err(unsupported_text(what)),
                Ok(v) => parse_impersonation_doc(&v)
                    .map_err(|e| format!("is invalid ({})", first_160(&e))),
            },
        }
    }

    /// `load_impersonation_file(now)`: the validated file, or None when it
    /// is missing, unreadable, invalid or more than 300 s old.
    pub fn load_impersonation_file(
        &self,
        now: f64,
        log: &mut dyn FnMut(String),
    ) -> Option<Arc<ImpDoc>> {
        let stamp = stamp_of(&self.path);
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_none_or(|c| c.stamp != stamp) {
            let doc = match self.read(&stamp) {
                Ok(d) => Some(Arc::new(d)),
                Err(err) => {
                    log(format!(
                        "group-gate: {} {err}: no impersonation counts (impersonated requests are denied)",
                        self.path
                    ));
                    None
                }
            };
            *guard = Some(ImpCache {
                stamp: stamp.clone(),
                doc,
                stale_logged: None,
            });
        }
        let cache = guard.as_mut()?;
        let doc = cache.doc.clone()?;
        if now - doc.written > IMPERSONATION_STALE {
            if cache.stale_logged.as_ref() != Some(&stamp) {
                cache.stale_logged = Some(stamp);
                log(format!(
                    "group-gate: {} was written more than 300 s ago (is the Hub running?): no impersonation counts",
                    self.path
                ));
            }
            return None;
        }
        Some(doc)
    }

    /// `live_impersonation(imp, username, now)`: the session record (its
    /// `until` the earlier of the claim's and the record's) when live.
    pub fn live_impersonation(
        &self,
        imp: &Impersonation,
        username: &str,
        now: f64,
        log: &mut dyn FnMut(String),
    ) -> Option<ImpSession> {
        let doc = self.load_impersonation_file(now, log)?;
        if !doc.allowed {
            return None;
        }
        let rec = doc.sessions.get(&imp.id)?;
        if rec.ended.is_some() || rec.admin != imp.admin || rec.target != username {
            return None;
        }
        // min(rec["until"], imp.until): the first unless the second is
        // smaller (NaN never comes from either: both are finite).
        let until = if imp.until < rec.until {
            imp.until
        } else {
            rec.until
        };
        // `not now < until` (NaN now: not live).
        if now.partial_cmp(&until) != Some(std::cmp::Ordering::Less) {
            return None;
        }
        let mut out = rec.clone();
        out.until = until;
        Some(out)
    }
}
