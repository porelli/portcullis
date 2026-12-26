//! go-sdk v1.9.1's check of an accepted elicitation answer
//! (`ServerSession.Elicit`, server.go:2010-2040): `validateElicitSchema`
//! (client.go:814-1019), then google/jsonschema-go v0.4.3's
//! `Schema.Resolve(nil)`, `Resolved.Validate(content)` and
//! `Resolved.ApplyDefaults(&content)`, for the schemas the MCP elicitation
//! spec allows: a flat object of primitive properties.
//!
//! The ported subset (Task 14 fix round 1, ruling: hand-port, refuse the
//! rest as R13):
//!
//! - the root: an object with `type` (a string), `$schema` (a string),
//!   `title` / `description` (strings), `properties` (an object of
//!   property objects) and `required` (an array of strings);
//! - a property: an object with `type` (a string: `array` is not ported),
//!   `title` / `description` (strings), `default` (a string, number,
//!   boolean or null), `minLength` / `maxLength` (integers as
//!   jsonschema-go's `integer` reads them: in int32, no fraction),
//!   `minimum` / `maximum` (numbers), `format` (a string), `enum` (an
//!   array of strings), `enumNames` (anything: Go reads only its length)
//!   and, on a `string` property without `enum`, `oneOf` (an array of
//!   null or objects with `const` (a string, number, boolean or null),
//!   `title` (a string) and `description` (a string));
//! - every key spelled exactly so.
//!
//! Anything else (another keyword or spelling, another value type, a
//! boolean or non-object schema, arrays, nested objects, `pattern`,
//! `$ref`, ...) is refused whole before Go's checks with [`R13_PREFIX`]:
//! PORTING.md R13, a deny-side reviewed exception (Elicit fails, the
//! gate's bridge declines). Inside the subset every outcome is Go's: the
//! refusal texts (one of Go's when its map order picks among several:
//! this port reports the first property in byte order), the accepted
//! content with the defaults Go adds.
//!
//! Bounded: the subset is two levels deep and walked once; values are
//! formatted (Go's `%v`) without recursion; no regexp.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use gocompat::json::{self, Number, Value};
use gocompat::strconv;

use super::protocol::{sdk_unmarshal, GoAny};

/// The start of every R13 refusal's text.
pub const R13_PREFIX: &str = "elicit schema outside the subset Portcullis checks (R13): ";

const MISMATCH: &str = "elicitation result content does not match requested schema: ";

/// A `const` of a titled enum entry.
enum Const {
    Str(String),
    Other,
}

/// A `oneOf` entry: `None` for a JSON null.
struct Entry {
    konst: Option<Const>,
    title: String,
}

/// A property schema in the subset.
#[derive(Default)]
struct Prop {
    typ: String,
    default: Option<Value>,
    min_length: Option<i64>,
    max_length: Option<i64>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    format: String,
    enumv: Option<Vec<String>>,
    /// `Extra["enumNames"]`: `Some(Some(len))` an array, `Some(None)`
    /// another value.
    enum_names: Option<Option<usize>>,
    one_of: Option<Vec<Option<Entry>>>,
}

/// The root schema in the subset.
#[derive(Default)]
struct Root {
    typ: String,
    schema: String,
    properties: BTreeMap<String, Prop>,
    required: Option<Vec<String>>,
}

fn r13(what: &str) -> String {
    format!("{R13_PREFIX}{what}")
}

fn keyword(what: &str, k: &str) -> String {
    r13(&format!("{what} has the keyword {}", strconv::quote(k)))
}

fn string_of(v: &Value, what: &str) -> Result<String, String> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| r13(&format!("{what} is not a string")))
}

fn scalar(v: &Value) -> bool {
    matches!(
        v,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

fn float_of(n: &Number) -> Option<f64> {
    n.as_str().parse::<f64>().ok().filter(|f| f.is_finite())
}

/// jsonschema-go's `integer.UnmarshalJSON` on the number's Go bytes: no
/// decimal point, an int64, inside int32.
fn integer_of(v: &Value, what: &str) -> Result<i64, String> {
    let bad = || r13(&format!("{what} is not an int32 integer"));
    let n = v.as_number().ok_or_else(bad)?;
    if n.as_str().contains('.') {
        return Err(bad());
    }
    let i = n.int64().map_err(|_| bad())?;
    if i < i64::from(i32::MIN) || i > i64::from(i32::MAX) {
        return Err(bad());
    }
    Ok(i)
}

fn parse_entry(v: &Value, what: &str) -> Result<Option<Entry>, String> {
    let m = match v {
        Value::Null => return Ok(None),
        Value::Object(m) => m,
        _ => return Err(r13(&format!("{what} is not an object"))),
    };
    let mut e = Entry {
        konst: None,
        title: String::new(),
    };
    for (k, x) in m {
        match k.as_str() {
            "const" => {
                if !scalar(x) {
                    return Err(r13(&format!("{what}/const is not a primitive")));
                }
                e.konst = Some(match x {
                    Value::String(s) => Const::Str(s.clone()),
                    _ => Const::Other,
                });
            }
            "title" => e.title = string_of(x, &format!("{what}/title"))?,
            "description" => {
                string_of(x, &format!("{what}/description"))?;
            }
            _ => return Err(keyword(what, k)),
        }
    }
    Ok(Some(e))
}

fn parse_prop(v: &Value, what: &str) -> Result<Prop, String> {
    let Value::Object(m) = v else {
        return Err(r13(&format!("{what} is not an object")));
    };
    let mut p = Prop::default();
    for (k, x) in m {
        let at = format!("{what}/{k}");
        match k.as_str() {
            "type" => p.typ = string_of(x, &at)?,
            "title" | "description" => {
                string_of(x, &at)?;
            }
            "default" => {
                if !scalar(x) {
                    return Err(r13(&format!("{at} is not a primitive")));
                }
                p.default = Some(clone_scalar(x));
            }
            "minLength" => p.min_length = Some(integer_of(x, &at)?),
            "maxLength" => p.max_length = Some(integer_of(x, &at)?),
            "minimum" | "maximum" => {
                let f = x
                    .as_number()
                    .and_then(float_of)
                    .ok_or_else(|| r13(&format!("{at} is not a number")))?;
                if k == "minimum" {
                    p.minimum = Some(f);
                } else {
                    p.maximum = Some(f);
                }
            }
            "format" => p.format = string_of(x, &at)?,
            "enum" => {
                let Value::Array(a) = x else {
                    return Err(r13(&format!("{at} is not an array")));
                };
                let mut out = Vec::with_capacity(a.len());
                for s in a {
                    out.push(string_of(s, &format!("{at} entry"))?);
                }
                p.enumv = Some(out);
            }
            "enumNames" => {
                p.enum_names = Some(match x {
                    Value::Array(a) => Some(a.len()),
                    _ => None,
                });
            }
            "oneOf" => {
                let Value::Array(a) = x else {
                    return Err(r13(&format!("{at} is not an array")));
                };
                let mut out = Vec::with_capacity(a.len());
                for (i, e) in a.iter().enumerate() {
                    out.push(parse_entry(e, &format!("{at}/{i}"))?);
                }
                p.one_of = Some(out);
            }
            _ => return Err(keyword(what, k)),
        }
    }
    if p.typ == "array" {
        return Err(r13(&format!("{what} is an array (not ported)")));
    }
    if p.one_of.is_some() && (p.typ != "string" || p.enumv.is_some()) {
        return Err(r13(&format!(
            "{what} has oneOf beside enum or on a non-string type"
        )));
    }
    Ok(p)
}

fn parse_root(v: &Value) -> Result<Root, String> {
    let Value::Object(m) = v else {
        return Err(r13("the schema is not an object"));
    };
    let mut r = Root::default();
    for (k, x) in m {
        match k.as_str() {
            "type" => r.typ = string_of(x, "type")?,
            "$schema" => r.schema = string_of(x, "$schema")?,
            "title" | "description" => {
                string_of(x, k)?;
            }
            "properties" => {
                let Value::Object(props) = x else {
                    return Err(r13("properties is not an object"));
                };
                for (name, ps) in props {
                    let p = parse_prop(ps, &format!("properties/{}", strconv::quote(name)))?;
                    r.properties.insert(name.clone(), p);
                }
            }
            "required" => {
                let Value::Array(a) = x else {
                    return Err(r13("required is not an array"));
                };
                let mut out = Vec::with_capacity(a.len());
                for s in a {
                    out.push(string_of(s, "required entry")?);
                }
                r.required = Some(out);
            }
            _ => return Err(keyword("the root", k)),
        }
    }
    Ok(r)
}

fn clone_scalar(v: &Value) -> Value {
    match v {
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s) => Value::String(s.clone()),
        _ => Value::Null,
    }
}

// ------------------------------------------------- validateElicitSchema

fn check_entry(e: &Option<Entry>) -> Result<(), &'static str> {
    let Some(e) = e else {
        return Err("titled enum entries must be objects");
    };
    match &e.konst {
        None => Err("const is required for titled enum entries"),
        Some(Const::Other) => Err("const must be a string for titled enum entries"),
        Some(Const::Str(s)) if s.is_empty() => Err("const cannot be empty for titled enum entries"),
        Some(Const::Str(_)) if e.title.is_empty() => {
            Err("title is required for titled enum entries")
        }
        Some(Const::Str(_)) => Ok(()),
    }
}

/// `validateDefaultProperty[T]` for string and bool: go-sdk's
/// `internal/json` (segmentio) decode of the default's bytes.
fn default_decodes<T: json::GoDecode + Default>(d: &Value) -> Result<(), String> {
    let bytes = json::marshal(d);
    let mut v = T::default();
    sdk_unmarshal(&bytes, &mut v).map_err(|e| e.text())
}

fn check_property(name: &str, p: &Prop) -> Result<(), String> {
    let q = strconv::quote(name);
    match p.typ.as_str() {
        "string" => {
            if let Some(en) = p.enumv.as_ref().filter(|e| !e.is_empty()) {
                return match p.enum_names {
                    Some(Some(n)) if n != en.len() => Err(format!(
                        "elicit schema property {q} has {} enum values but {n} enumNames, they must match",
                        en.len()
                    )),
                    Some(None) => Err(format!(
                        "elicit schema property {q} has invalid enumNames type, must be an array"
                    )),
                    _ => Ok(()),
                };
            }
            if let Some(entries) = &p.one_of {
                for e in entries {
                    check_entry(e).map_err(|why| {
                        format!("elicit schema property {q} oneOf has invalid entry: {why}")
                    })?;
                }
                return Ok(());
            }
            if !p.format.is_empty()
                && !matches!(p.format.as_str(), "email" | "uri" | "date" | "date-time")
            {
                return Err(format!(
                    "elicit schema property {q} has unsupported format {}, only email, uri, date, and date-time are allowed",
                    strconv::quote(&p.format)
                ));
            }
            if let Some(m) = p.min_length {
                if m < 0 {
                    return Err(format!(
                        "elicit schema property {q} has invalid minLength {m}, must be non-negative"
                    ));
                }
            }
            if let Some(m) = p.max_length {
                if m < 0 {
                    return Err(format!(
                        "elicit schema property {q} has invalid maxLength {m}, must be non-negative"
                    ));
                }
                if let Some(min) = p.min_length {
                    if m < min {
                        return Err(format!(
                            "elicit schema property {q} has maxLength {m} less than minLength {min}"
                        ));
                    }
                }
            }
            match &p.default {
                Some(d) => default_decodes::<String>(d).map_err(|e| {
                    format!("elicit schema property {q} has invalid default value, must be a string: {e}")
                }),
                None => Ok(()),
            }
        }
        "number" | "integer" => {
            if let (Some(min), Some(max)) = (p.minimum, p.maximum) {
                if max < min {
                    return Err(format!(
                        "elicit schema property {q} has maximum {} less than minimum {}",
                        strconv::format_float(max, b'g', -1, 64),
                        strconv::format_float(min, b'g', -1, 64)
                    ));
                }
            }
            // An int or a float64 decodes every number and null.
            match &p.default {
                Some(Value::Number(_) | Value::Null) | None => Ok(()),
                Some(_) => Err(format!(
                    "elicit schema property {q} has default value that cannot be interpreted as an int or float"
                )),
            }
        }
        "boolean" => match &p.default {
            Some(d) => default_decodes::<bool>(d).map_err(|e| {
                format!("elicit schema property {q} has invalid default value, must be a bool: {e}")
            }),
            None => Ok(()),
        },
        other => Err(format!(
            "elicit schema property {q} has unsupported type {}, only string, number, integer, boolean, and array are allowed",
            strconv::quote(other)
        )),
    }
}

// -------------------------------------------------------------- Validate

/// jsonschema-go's `jsonType`.
fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => match float_of(n) {
            Some(f) if f.fract() == 0.0 => "integer",
            _ => "number",
        },
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Go's `%v` of a decoded JSON value: `top` is the property's own value
/// (a nil there is an invalid `reflect.Value`). Iterative.
fn go_v(v: &Value, top: bool) -> String {
    enum W<'a> {
        V(&'a Value),
        S(&'static str),
        K(&'a str),
    }
    if top && v.is_null() {
        return "<invalid reflect.Value>".to_string();
    }
    let mut out = String::new();
    let mut stack = vec![W::V(v)];
    while let Some(w) = stack.pop() {
        match w {
            W::S(s) => out.push_str(s),
            W::K(k) => {
                out.push_str(k);
                out.push(':');
            }
            W::V(Value::Null) => out.push_str("<nil>"),
            W::V(Value::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            W::V(Value::Number(n)) => match float_of(n) {
                Some(f) => out.push_str(&strconv::format_float(f, b'g', -1, 64)),
                None => out.push_str(n.as_str()),
            },
            W::V(Value::String(s)) => out.push_str(s),
            W::V(Value::Array(a)) => {
                stack.push(W::S("]"));
                for (i, x) in a.iter().enumerate().rev() {
                    stack.push(W::V(x));
                    if i > 0 {
                        stack.push(W::S(" "));
                    }
                }
                stack.push(W::S("["));
            }
            W::V(Value::Object(m)) => {
                stack.push(W::S("]"));
                for (i, (k, x)) in m.iter().enumerate().rev() {
                    stack.push(W::V(x));
                    stack.push(W::K(k));
                    if i > 0 {
                        stack.push(W::S(" "));
                    }
                }
                stack.push(W::S("map["));
            }
        }
    }
    out
}

/// A non-negative integer in base 10^9, least significant limb first.
struct Big(Vec<u32>);

impl Big {
    fn from_u64(mut v: u64) -> Big {
        let mut limbs = Vec::new();
        while v > 0 {
            limbs.push(u32::try_from(v % 1_000_000_000).unwrap_or(0));
            v /= 1_000_000_000;
        }
        Big(limbs)
    }

    fn double(&mut self) {
        let mut carry = 0u64;
        for l in &mut self.0 {
            let x = u64::from(*l).saturating_mul(2).saturating_add(carry);
            *l = u32::try_from(x % 1_000_000_000).unwrap_or(0);
            carry = x / 1_000_000_000;
        }
        if carry > 0 {
            self.0.push(u32::try_from(carry).unwrap_or(0));
        }
    }

    fn shl(&mut self, n: u32) {
        for _ in 0..n {
            self.double();
        }
    }

    fn text(&self) -> String {
        let mut it = self.0.iter().rev();
        let Some(first) = it.next() else {
            return "0".to_string();
        };
        let mut s = first.to_string();
        for l in it {
            let _ = write!(s, "{l:09}");
        }
        s
    }
}

/// `big.Rat.SetFloat64(f).String()`: `a/b` in lowest terms.
fn rat_string(f: f64) -> String {
    let bits = f.to_bits();
    let neg = bits >> 63 != 0;
    let exp_bits = (bits >> 52) & 0x7ff;
    let mut mant = bits & ((1u64 << 52).wrapping_sub(1));
    let mut exp: i64 = if exp_bits == 0 {
        -1074
    } else {
        mant |= 1u64 << 52;
        i64::try_from(exp_bits).unwrap_or(0).saturating_sub(1075)
    };
    if mant == 0 {
        return "0/1".to_string();
    }
    if exp < 0 {
        let tz = i64::from(mant.trailing_zeros()).min(exp.saturating_neg());
        mant = mant
            .checked_shr(u32::try_from(tz).unwrap_or(0))
            .unwrap_or(0);
        exp = exp.saturating_add(tz);
    }
    let mut num = Big::from_u64(mant);
    let mut den = Big::from_u64(1);
    if exp >= 0 {
        num.shl(u32::try_from(exp).unwrap_or(0));
    } else {
        den.shl(u32::try_from(exp.saturating_neg()).unwrap_or(0));
    }
    let sign = if neg { "-" } else { "" };
    format!("{sign}{}/{}", num.text(), den.text())
}

fn validate_value(p: &Prop, v: &Value) -> Result<(), String> {
    if !p.typ.is_empty() {
        let got = json_type(v);
        if !(got == p.typ || got == "integer" && p.typ == "number") {
            return Err(format!(
                "type: {} has type {}, want {}",
                go_v(v, true),
                strconv::quote(got),
                strconv::quote(&p.typ)
            ));
        }
    }
    if let Some(en) = &p.enumv {
        let ok = match v {
            Value::String(s) => en.iter().any(|e| e == s),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "enum: {} does not equal any of: [{}]",
                go_v(v, true),
                en.join(" ")
            ));
        }
    }
    if let Some(n) = v.as_number().and_then(float_of) {
        if let Some(m) = p.minimum {
            if n < m {
                return Err(format!(
                    "minimum: {} is less than {}",
                    rat_string(n),
                    strconv::format_float(m, b'f', 6, 64)
                ));
            }
        }
        if let Some(m) = p.maximum {
            if n > m {
                return Err(format!(
                    "maximum: {} is greater than {}",
                    rat_string(n),
                    strconv::format_float(m, b'f', 6, 64)
                ));
            }
        }
    }
    if let Value::String(s) = v {
        let n = i64::try_from(s.chars().count()).unwrap_or(i64::MAX);
        if let Some(m) = p.min_length {
            if n < m {
                return Err(format!(
                    "minLength: {} contains {n} Unicode code points, fewer than {m}",
                    strconv::quote(s)
                ));
            }
        }
        if let Some(m) = p.max_length {
            if n > m {
                return Err(format!(
                    "maxLength: {} contains {n} Unicode code points, more than {m}",
                    strconv::quote(s)
                ));
            }
        }
    }
    if let Some(entries) = &p.one_of {
        // Every entry passed check_entry: a string const each.
        let mut matched = false;
        for e in entries.iter().flatten() {
            if let (Some(Const::Str(c)), Value::String(s)) = (&e.konst, v) {
                if c == s {
                    if matched {
                        return Err(
                            "oneOf: validated against both <anonymous schema> and <anonymous schema>"
                                .to_string(),
                        );
                    }
                    matched = true;
                }
            }
        }
        if !matched {
            let names = vec!["<anonymous schema>"; entries.len()];
            return Err(format!(
                "oneOf: did not validate against any of [{}]",
                names.join(" ")
            ));
        }
    }
    Ok(())
}

/// A JSON Pointer segment (`~` → `~0`, `/` → `~1`).
fn pointer_segment(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn validate(root: &Root, content: &BTreeMap<String, GoAny>) -> Result<(), String> {
    if !matches!(
        root.schema.as_str(),
        "" | "http://json-schema.org/draft-07/schema#"
            | "https://json-schema.org/draft-07/schema#"
            | "https://json-schema.org/draft/2020-12/schema"
    ) {
        return Err(format!(
            "cannot validate version {}, supported versions: draft-07 and draft 2020-12",
            root.schema
        ));
    }
    // The root's type is "object" or none, and the content is a map.
    for (name, p) in &root.properties {
        if let Some(v) = content.get(name) {
            validate_value(p, &v.0).map_err(|e| {
                format!(
                    "validating root: validating /properties/{}: {e}",
                    pointer_segment(name)
                )
            })?;
        }
    }
    if let Some(req) = &root.required {
        let missing: Vec<String> = req
            .iter()
            .filter(|r| !content.contains_key(r.as_str()))
            .map(|r| strconv::quote(r))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "validating root: required: missing properties: [{}]",
                missing.join(" ")
            ));
        }
    }
    Ok(())
}

/// The client's `validateElicitSchema` (client.go:814-1019) before its
/// handler runs: a nil schema passes; `Err` is Go's text, or an R13
/// refusal outside the ported subset.
pub fn precheck(schema: &Value) -> Result<(), String> {
    if matches!(schema, Value::Null) {
        return Ok(());
    }
    let root = parse_root(schema)?;
    if !root.typ.is_empty() && root.typ != "object" {
        return Err(format!(
            "elicit schema must be of type 'object', got {}",
            strconv::quote(&root.typ)
        ));
    }
    for (name, p) in &root.properties {
        check_property(name, p)?;
    }
    Ok(())
}

/// The check `ServerSession.Elicit` runs on an accepted answer with
/// content to a request whose `requestedSchema` isn't nil: `Err` is
/// Elicit's error text (Go's, or an R13 refusal); `Ok` leaves `content`
/// with the defaults Go's `ApplyDefaults` adds.
pub fn check(schema: &Value, content: &mut BTreeMap<String, GoAny>) -> Result<(), String> {
    let root = parse_root(schema)?;
    if !root.typ.is_empty() && root.typ != "object" {
        return Err(format!(
            "elicit schema must be of type 'object', got {}",
            strconv::quote(&root.typ)
        ));
    }
    for (name, p) in &root.properties {
        check_property(name, p)?;
    }
    validate(&root, content).map_err(|e| format!("{MISMATCH}{e}"))?;
    // ApplyDefaults' `required` set, built once.
    let required: std::collections::BTreeSet<&str> =
        root.required.iter().flatten().map(String::as_str).collect();
    for (name, p) in &root.properties {
        if required.contains(name.as_str()) || content.contains_key(name) {
            continue;
        }
        if let Some(d) = &p.default {
            content.insert(name.clone(), GoAny(clone_scalar(d)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rat_strings() {
        assert_eq!(rat_string(9.5), "19/2");
        assert_eq!(rat_string(-4.0), "-4/1");
        assert_eq!(rat_string(0.0), "0/1");
        assert_eq!(rat_string(-0.0), "0/1");
        assert_eq!(rat_string(0.05), "3602879701896397/72057594037927936");
    }
}
