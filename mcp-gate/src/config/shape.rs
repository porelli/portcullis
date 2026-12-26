//! strict.go `checkShape` / `object`: the JSON against the Go type.
//!
//! Objects of struct types have exactly the struct's json keys
//! (case-sensitive; omitempty keys may be absent), no object has a
//! duplicate key, nothing is null. Errors carry JSON paths, never values.
//!
//! Go walks a struct's missing fields in map order (D3): with several
//! missing, its error names any one of them. This names the first in the
//! struct's order, one of Go's outcomes (the oracle records the set).

use gocompat::json::{DecodeOpts, Decoder, RawMessage, Slice, Token};
use gocompat::strconv::quote;
use gocompat::strings::trim_space;

use super::file::Time;
use crate::signin::Rule;

/// The Go type of a value, as checkShape sees it.
pub(crate) enum Shape {
    /// string, int, bool: left to the typed decode.
    Scalar,
    Struct(&'static [Field]),
    Map(&'static Shape),
    Slice(&'static Shape),
    /// `config.Time` (its own UnmarshalJSON).
    Time,
    /// `signin.Rule` (its own UnmarshalJSON).
    Rule,
}

pub(crate) struct Field {
    name: &'static str,
    omitempty: bool,
    shape: &'static Shape,
}

const fn f(name: &'static str, shape: &'static Shape) -> Field {
    Field {
        name,
        omitempty: false,
        shape,
    }
}

const SCALAR: Shape = Shape::Scalar;
const STRINGS: Shape = Shape::Slice(&SCALAR);

const LIMITS: Shape = Shape::Struct(&[
    f("resource_rpm", &SCALAR),
    f("resource_burst", &SCALAR),
    f("person_rpm", &SCALAR),
    f("tool_calls_rpm", &SCALAR),
    f("confirmations_per_hour", &SCALAR),
    f("mints_per_minute", &SCALAR),
    f("fanout", &SCALAR),
    f("max_request_bytes", &SCALAR),
    f("max_result_bytes", &SCALAR),
    f("upstream_timeout_s", &SCALAR),
]);

const IDENTITY: Shape = Shape::Struct(&[
    f("mode", &SCALAR),
    f("header", &SCALAR),
    f("format", &SCALAR),
    f("basic_user", &SCALAR),
    f("secret_ref", &SCALAR),
]);

const TOOLS: Shape = Shape::Struct(&[
    f("writes", &STRINGS),
    f("confirm", &STRINGS),
    f("never", &STRINGS),
]);

const PERSON: Shape = Shape::Struct(&[f("email", &SCALAR), f("groups", &STRINGS)]);

const RESOURCE: Shape = Shape::Struct(&[
    f("url", &SCALAR),
    f("scope", &SCALAR),
    f("clients", &STRINGS),
    f("kind", &SCALAR),
    f("instance", &SCALAR),
    f("companion", &SCALAR),
    f("label", &SCALAR),
    f("host", &SCALAR),
    f("hosts", &STRINGS),
    f("app_url", &SCALAR),
    f("rule", &Shape::Rule),
    f("upstream", &SCALAR),
    f("protocol", &STRINGS),
    f("mode", &SCALAR),
    f("identity", &IDENTITY),
    f("tools", &TOOLS),
    f("aggregate", &SCALAR),
    f("population", &STRINGS),
    f("expiring", &Shape::Map(&Shape::Time)),
    Field {
        name: "people",
        omitempty: true,
        shape: &Shape::Map(&PERSON),
    },
]);

/// `config.File`.
pub(crate) const FILE: Shape = Shape::Struct(&[
    f("version", &SCALAR),
    f("enabled", &SCALAR),
    f("issuer", &SCALAR),
    f("main_domain", &SCALAR),
    f("clients", &STRINGS),
    f("allowed_origins", &STRINGS),
    f("methods", &STRINGS),
    f("limits", &LIMITS),
    f("core_hosts", &STRINGS),
    f("resources", &Shape::Slice(&RESOURCE)),
]);

const CRED_ENTRY: Shape = Shape::Struct(&[
    f("instance", &SCALAR),
    f("companion", &SCALAR),
    f("user", &SCALAR),
    f("id", &SCALAR),
    f("minted_at", &Shape::Time),
    f("state", &SCALAR),
    f("age", &SCALAR),
]);

const SECRET_ENTRY: Shape = Shape::Struct(&[f("ref", &SCALAR), f("age", &SCALAR)]);

/// `config.CredFile`.
pub(crate) const CRED_FILE: Shape = Shape::Struct(&[
    f("version", &SCALAR),
    f("credentials", &Shape::Slice(&CRED_ENTRY)),
    f("caller_secrets", &Shape::Slice(&SECRET_ENTRY)),
]);

/// `checkShape(raw, t, path)`; `raw` is one valid JSON value.
pub(crate) fn check(raw: &[u8], shape: &Shape, path: &str) -> Result<(), String> {
    if trim_space(raw) == b"null" {
        return Err(format!("{path}: null"));
    }
    match shape {
        Shape::Scalar => Ok(()),
        Shape::Time => Time::parse_json(raw)
            .map(|_| ())
            .map_err(|e| format!("{path}: {e}")),
        Shape::Rule => Rule::parse(raw)
            .map(|_| ())
            .map_err(|e| format!("{path}: {e}")),
        Shape::Struct(fields) => {
            let (keys, vals) = object(raw, path)?;
            let mut present = vec![false; fields.len()];
            for (k, v) in keys.iter().zip(&vals) {
                let Some(i) = fields.iter().position(|fl| fl.name == k.as_str()) else {
                    return Err(format!("{path}: unknown field {}", quote(k)));
                };
                if let Some(p) = present.get_mut(i) {
                    *p = true;
                }
                if let Some(fl) = fields.get(i) {
                    check(v, fl.shape, &format!("{path}.{k}"))?;
                }
            }
            for (fl, p) in fields.iter().zip(&present) {
                if !p && !fl.omitempty {
                    return Err(format!("{path}: missing field {}", quote(fl.name)));
                }
            }
            Ok(())
        }
        Shape::Map(elem) => {
            let (keys, vals) = object(raw, path)?;
            for (k, v) in keys.iter().zip(&vals) {
                check(v, elem, &format!("{path}[{}]", quote(k)))?;
            }
            Ok(())
        }
        Shape::Slice(elem) => {
            let mut items: Slice<RawMessage> = Slice::default();
            if gocompat::json::unmarshal_bytes(raw, &mut items).is_err() {
                return Err(format!("{path}: not a list"));
            }
            for (i, it) in items.as_slice().iter().enumerate() {
                check(it.bytes(), elem, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
    }
}

/// `object`: a JSON object's keys and raw values, in order, refusing
/// duplicate keys (over the whole object, before any value is checked).
fn object(raw: &[u8], path: &str) -> Result<(Vec<String>, Vec<Vec<u8>>), String> {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    match dec.token() {
        Ok(Token::Delim('{')) => {}
        _ => return Err(format!("{path}: not an object")),
    }
    let malformed = || format!("{path}: malformed object");
    let mut keys: Vec<String> = Vec::new();
    let mut vals = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while dec.more() {
        let k = match dec.token() {
            Ok(Token::String(s)) => s,
            Ok(_) => String::new(),
            Err(_) => return Err(malformed()),
        };
        if !seen.insert(k.clone()) {
            return Err(format!("{path}: duplicate key {}", quote(&k)));
        }
        let v = dec.decode_raw().map_err(|_| malformed())?;
        keys.push(k);
        vals.push(v);
    }
    Ok((keys, vals))
}
