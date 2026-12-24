//! Sign-in methods and compiled rules (group-gate.py lines 315–561,
//! contract §8.1 "Methods" / "Rules", §5 step-up).
//!
//! A `Rule` is built only by `validate_rule` in the gate (the request path
//! never evaluates an unvalidated document). The evaluators still bound
//! their own recursion: a group nested deeper than `RULE_MAX_DEPTH`, or an
//! empty group, is never met and has no alternative (fail closed; Python
//! only ever sees validated rules there).

use crate::pyfmt::{py_repr_str, py_repr_value};
use crate::pyjson::PyValue as Value;

/// A sign-in method, in canonical order (contract §8.1; `METHOD_IDS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Method {
    Password,
    Totp,
    PasskeySynced,
    BrowserCert,
    PasskeyDevice,
    SecurityKey,
    YubikeyCert,
}

/// The seven methods in canonical order.
pub const METHODS: [Method; 7] = [
    Method::Password,
    Method::Totp,
    Method::PasskeySynced,
    Method::BrowserCert,
    Method::PasskeyDevice,
    Method::SecurityKey,
    Method::YubikeyCert,
];

/// `METHOD_IDS`, canonical order.
pub const METHOD_IDS: [&str; 7] = [
    "password",
    "totp",
    "passkey_synced",
    "browser_cert",
    "passkey_device",
    "security_key",
    "yubikey_cert",
];

/// `PASSKEY_KINDS`.
pub const PASSKEY_KINDS: [Method; 3] = [
    Method::PasskeySynced,
    Method::PasskeyDevice,
    Method::SecurityKey,
];

/// `CERT_METHODS`: the certificate methods, strongest first.
pub const CERT_METHODS: [Method; 2] = [Method::YubikeyCert, Method::BrowserCert];

/// `STEPUP_METHODS` (oauth2-proxy's `pc_method` allow list): every method
/// id, then `passkey` (any passkey kind). Python's is a frozenset; this is
/// alpha.yaml's order.
pub const STEPUP_METHODS: &[&str] = &[
    "password",
    "totp",
    "passkey_synced",
    "browser_cert",
    "passkey_device",
    "security_key",
    "yubikey_cert",
    "passkey",
];

/// `RULE_MAX_DEPTH`: groups nest at most this many levels (top = 1).
pub const RULE_MAX_DEPTH: usize = 4;
/// `RULE_MAX_ITEMS`: items per group.
pub const RULE_MAX_ITEMS: usize = 8;
/// `RULE_MAX_LEAVES`: methods in one rule.
pub const RULE_MAX_LEAVES: usize = 48;

impl Method {
    /// The method id (`METHOD_IDS`).
    pub fn id(self) -> &'static str {
        match self {
            Method::Password => "password",
            Method::Totp => "totp",
            Method::PasskeySynced => "passkey_synced",
            Method::BrowserCert => "browser_cert",
            Method::PasskeyDevice => "passkey_device",
            Method::SecurityKey => "security_key",
            Method::YubikeyCert => "yubikey_cert",
        }
    }

    /// The method a method id names (`x in METHOD_IDS`), exact match.
    pub fn from_id(id: &str) -> Option<Method> {
        METHODS.into_iter().find(|m| m.id() == id)
    }

    /// `AMR_TO_METHOD.get(value)`: `inv` and anything unknown are None.
    pub fn from_amr(amr: &str) -> Option<Method> {
        METHODS.into_iter().find(|m| m.amr() == amr)
    }

    /// The amr value a sign-in with this method leaves in the token.
    pub fn amr(self) -> &'static str {
        match self {
            Method::Password => "pwd",
            Method::Totp => "otp",
            Method::PasskeySynced => "spk",
            Method::BrowserCert => "file",
            Method::PasskeyDevice => "dpk",
            Method::SecurityKey => "hwk",
            Method::YubikeyCert => "mtls",
        }
    }

    /// `METHOD_TENTHS` (page wording only, never an access decision).
    pub fn strength_tenths(self) -> u8 {
        match self {
            Method::Password => 10,
            Method::Totp => 15,
            Method::PasskeySynced => 25,
            Method::BrowserCert => 25,
            Method::PasskeyDevice => 30,
            Method::SecurityKey => 35,
            Method::YubikeyCert => 40,
        }
    }

    /// The method's bit in a `MethodSet` (bit n = METHOD_IDS[n]).
    fn bit(self) -> u8 {
        match self {
            Method::Password => 0x01,
            Method::Totp => 0x02,
            Method::PasskeySynced => 0x04,
            Method::BrowserCert => 0x08,
            Method::PasskeyDevice => 0x10,
            Method::SecurityKey => 0x20,
            Method::YubikeyCert => 0x40,
        }
    }
}

/// A set of methods (Python: a set / frozenset of method ids). Bit n is
/// `METHOD_IDS[n]`; the top bit is never set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MethodSet(u8);

impl MethodSet {
    pub const EMPTY: MethodSet = MethodSet(0);
    pub const ALL: MethodSet = MethodSet(0x7f);

    /// From a bit mask (bit n = METHOD_IDS[n]); the top bit is dropped.
    pub fn from_bits(bits: u8) -> MethodSet {
        MethodSet(bits & 0x7f)
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn single(m: Method) -> MethodSet {
        MethodSet(m.bit())
    }

    pub fn contains(self, m: Method) -> bool {
        self.0 & m.bit() != 0
    }

    pub fn insert(&mut self, m: Method) {
        self.0 |= m.bit();
    }

    pub fn union(self, other: MethodSet) -> MethodSet {
        MethodSet(self.0 | other.0)
    }

    /// `self - other`.
    pub fn difference(self, other: MethodSet) -> MethodSet {
        MethodSet(self.0 & !other.0)
    }

    /// `self <= other`.
    pub fn is_subset(self, other: MethodSet) -> bool {
        self.0 & other.0 == self.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn len(self) -> usize {
        // At most 8 (a u8's bits): the conversion can't fail.
        usize::try_from(self.0.count_ones()).unwrap_or(usize::MAX)
    }

    /// The members in canonical order.
    pub fn iter(self) -> impl Iterator<Item = Method> {
        METHODS.into_iter().filter(move |m| self.contains(*m))
    }

    /// The member ids in canonical order.
    pub fn ids(self) -> Vec<&'static str> {
        self.iter().map(Method::id).collect()
    }
}

impl FromIterator<Method> for MethodSet {
    fn from_iter<I: IntoIterator<Item = Method>>(iter: I) -> MethodSet {
        let mut s = MethodSet::EMPTY;
        for m in iter {
            s.insert(m);
        }
        s
    }
}

/// `CODE_ONLY`: the one alternative no compiled rule may have.
pub const CODE_ONLY: MethodSet = MethodSet(0x02);

/// A compiled rule: a group `{"op": "all"|"any", "items": [...]}` whose
/// items are methods or groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    Method(Method),
    Any(Vec<Rule>),
    All(Vec<Rule>),
}

/// `validate_rule(node, methods)`: the compiled rule, or why `node` isn't
/// one over `methods` (Python's exact message, the same check first).
pub fn validate_rule(node: &Value, methods: MethodSet) -> Result<Rule, String> {
    let rule = validate_group(node, methods, 1)?;
    if rule_leaves(&rule, 1) > RULE_MAX_LEAVES {
        return Err(format!("more than {RULE_MAX_LEAVES} methods in one rule"));
    }
    if alternatives(&rule).contains(&CODE_ONLY) {
        return Err("an authenticator code alone is a way in".to_string());
    }
    Ok(rule)
}

/// One group at `depth` (top = 1). Recursion is bounded: a dict at depth
/// `RULE_MAX_DEPTH + 1` is refused before its items are looked at.
fn validate_group(node: &Value, methods: MethodSet, depth: usize) -> Result<Rule, String> {
    let Value::Object(map) = node else {
        return Err("a compiled rule must be a group".to_string());
    };
    if depth > RULE_MAX_DEPTH {
        return Err(format!("groups nest at most {RULE_MAX_DEPTH} levels"));
    }
    let (Some(op), Some(items), 2) = (map.get("op"), map.get("items"), map.len()) else {
        return Err("a group has exactly \"op\" and \"items\"".to_string());
    };
    let any = match op {
        Value::String(s) if s == "all" => false,
        Value::String(s) if s == "any" => true,
        _ => {
            return Err(format!(
                "\"op\" must be \"all\" or \"any\", not {}",
                py_repr_value(op)
            ))
        }
    };
    let items = match items {
        Value::Array(a) if (1..=RULE_MAX_ITEMS).contains(&a.len()) => a,
        _ => return Err(format!("a group holds 1–{RULE_MAX_ITEMS} items")),
    };
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        match it {
            Value::String(s) => {
                let Some(m) = Method::from_id(s) else {
                    return Err(format!("{} is not a sign-in method id", py_repr_str(s)));
                };
                if !methods.contains(m) {
                    return Err(format!("{} is not switched on", py_repr_str(s)));
                }
                out.push(Rule::Method(m));
            }
            Value::Object(_) => out.push(validate_group(it, methods, depth.saturating_add(1))?),
            _ => {
                return Err(format!(
                    "an item must be a method id or a group, not {}",
                    py_repr_value(it)
                ))
            }
        }
    }
    Ok(if any { Rule::Any(out) } else { Rule::All(out) })
}

/// `_rule_leaves`. Past the depth limit: usize::MAX (over any limit).
fn rule_leaves(rule: &Rule, depth: usize) -> usize {
    match rule {
        Rule::Method(_) => 1,
        _ if depth > RULE_MAX_DEPTH => usize::MAX,
        Rule::Any(items) | Rule::All(items) => items.iter().fold(0usize, |acc, it| {
            acc.saturating_add(rule_leaves(it, depth.saturating_add(1)))
        }),
    }
}

/// `rule_satisfied(node, have)`: an `all` group is met when every item is,
/// an `any` group when one is; a method when the session has it.
pub fn rule_satisfied(rule: &Rule, have: MethodSet) -> bool {
    satisfied_at(rule, have, 1)
}

fn satisfied_at(rule: &Rule, have: MethodSet, depth: usize) -> bool {
    match rule {
        Rule::Method(m) => have.contains(*m),
        _ if depth > RULE_MAX_DEPTH => false,
        Rule::Any(items) => items
            .iter()
            .any(|it| satisfied_at(it, have, depth.saturating_add(1))),
        Rule::All(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|it| satisfied_at(it, have, depth.saturating_add(1)))
        }
    }
}

/// `_minimal`: drops duplicates and supersets of another set, keeping the
/// first copy, in order.
fn minimal(sets: &[u8]) -> Vec<u8> {
    sets.iter()
        .enumerate()
        .filter(|&(i, &s)| {
            !sets
                .iter()
                .enumerate()
                .any(|(j, &o)| i != j && o & s == o && (o != s || j < i))
        })
        .map(|(_, &s)| s)
        .collect()
}

/// `_alternative_masks`.
fn alternative_masks(rule: &Rule, depth: usize) -> Vec<u8> {
    match rule {
        Rule::Method(m) => vec![m.bit()],
        _ if depth > RULE_MAX_DEPTH => Vec::new(),
        Rule::Any(items) => {
            let mut out: Vec<u8> = Vec::new();
            for it in items {
                out.extend(alternative_masks(it, depth.saturating_add(1)));
                out = minimal(&out);
            }
            out
        }
        Rule::All(items) => {
            if items.is_empty() {
                return Vec::new();
            }
            let mut out: Vec<u8> = vec![0];
            for it in items {
                let alts = alternative_masks(it, depth.saturating_add(1));
                let product: Vec<u8> = out
                    .iter()
                    .flat_map(|x| alts.iter().map(move |y| x | y))
                    .collect();
                out = minimal(&product);
            }
            out
        }
    }
}

/// `alternatives(node)`: the rule's ways to be met, its minimal
/// any-of-all-of form in the rule's order.
pub fn alternatives(rule: &Rule) -> Vec<MethodSet> {
    alternative_masks(rule, 1)
        .into_iter()
        .map(MethodSet::from_bits)
        .collect()
}

/// The string items of a token's `amr` claim: Python's `amr if
/// isinstance(amr, list) else []` with non-strings dropped (they never
/// equal an amr value, so both functions below treat them as absent).
pub fn amr_strings(amr: &Value) -> Vec<String> {
    match amr {
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// `session_methods(amr, enabled, bound)`: each amr value's method, kept
/// while switched on; a certificate method only when this request binds it.
pub fn session_methods(amr: &[String], enabled: MethodSet, bound: MethodSet) -> MethodSet {
    amr.iter()
        .filter_map(|v| Method::from_amr(v))
        .filter(|m| enabled.contains(*m) && (!CERT_METHODS.contains(m) || bound.contains(*m)))
        .collect()
}

/// `held_cert_methods(amr)`: the certificate methods whose amr the token holds.
pub fn held_cert_methods(amr: &[String]) -> MethodSet {
    CERT_METHODS
        .into_iter()
        .filter(|m| amr.iter().any(|v| v == m.amr()))
        .collect()
}

/// `choose_stepup(node, have, set_up, held)`: the `pc_method` a step-up asks
/// for, or None (the needs-stronger page). `set_up` None = the person isn't
/// known in `people`.
pub fn choose_stepup(
    rule: &Rule,
    have: MethodSet,
    set_up: Option<MethodSet>,
    held: MethodSet,
) -> Option<String> {
    let mut candidates: Vec<Method> = Vec::new();
    for alt in alternatives(rule) {
        let missing = alt.difference(have);
        if missing.len() != 1 {
            continue;
        }
        let Some(m) = missing.iter().next() else {
            continue;
        };
        if held.contains(m) || set_up.is_some_and(|s| !s.contains(m)) {
            continue;
        }
        if !candidates.contains(&m) {
            candidates.push(m);
        }
    }
    let first = candidates.first()?;
    if set_up.is_none()
        && candidates
            .iter()
            .filter(|m| PASSKEY_KINDS.contains(m))
            .count()
            >= 2
    {
        return Some("passkey".to_string());
    }
    Some(first.id().to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    use super::*;

    #[test]
    fn tables() {
        for (i, m) in METHODS.iter().enumerate() {
            assert_eq!(m.id(), METHOD_IDS[i]);
            assert_eq!(Method::from_id(m.id()), Some(*m));
            assert_eq!(Method::from_amr(m.amr()), Some(*m));
            assert_eq!(MethodSet::single(*m).bits(), 1u8 << i);
        }
        assert_eq!(Method::from_amr("inv"), None);
        assert_eq!(CODE_ONLY, MethodSet::single(Method::Totp));
    }
}
