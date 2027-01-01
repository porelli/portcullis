//! internal/signin (rule.go): the method table, a compiled rule's strict
//! JSON form, the readers' check of a compiled rule, meeting it, and the
//! methods an MCP access token counts for (contract §8.1, §15.2, §15.4).
//!
//! Pinned by the Hub's shared vectors (`tests/vectors/signin_vectors.json`,
//! a byte copy of the Hub's `internal/signin/testdata/vectors.json`) and the
//! oracle (`tests/vectors/oracle/signin_rule.json.gz`,
//! internal/signin/oracle_signin_test.go).
//!
//! A rule is an enum, so Go's malformed nodes (a leaf with items, a group
//! with a leaf or another op) can't be built: [`Rule::parse`] never makes
//! them in Go either.

use gocompat::json::{DecodeError, DecodeOpts, Decoder, Encoder, GoDecode, GoEncode, Token};
use gocompat::json::{RawMessage, Unmarshaler};

/// The seven method ids in canonical order (`Methods`).
pub const METHODS: [&str; 7] = [
    PASSWORD,
    TOTP,
    PASSKEY_SYNCED,
    BROWSER_CERT,
    PASSKEY_DEVICE,
    SECURITY_KEY,
    YUBIKEY_CERT,
];

pub const PASSWORD: &str = "password";
pub const TOTP: &str = "totp";
pub const PASSKEY_SYNCED: &str = "passkey_synced";
pub const BROWSER_CERT: &str = "browser_cert";
pub const PASSKEY_DEVICE: &str = "passkey_device";
pub const SECURITY_KEY: &str = "security_key";
pub const YUBIKEY_CERT: &str = "yubikey_cert";

/// `amrOf`: the amr value Keycloak records per method, in [`METHODS`]'
/// order.
const AMR: [&str; 7] = ["pwd", "otp", "spk", "file", "dpk", "hwk", "mtls"];

/// Compiled-rule limits (`MaxDepth`, `MaxItems`, `MaxLeaves`).
pub const MAX_DEPTH: usize = 4;
pub const MAX_ITEMS: usize = 8;
pub const MAX_LEAVES: usize = 48;
/// `maxJSONNesting`: the decoder's recursion bound.
const MAX_JSON_NESTING: usize = 16;

/// `rank`: the method's canonical position.
fn rank(m: &str) -> Option<usize> {
    METHODS.iter().position(|x| *x == m)
}

/// `Known`: one of the seven method ids.
pub fn known(s: &str) -> bool {
    rank(s).is_some()
}

/// A set of methods (Go's `map[string]bool` of method ids; bit i =
/// `METHODS[i]`, Go's `set`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Methods(u8);

impl Methods {
    /// The set of the methods whose bits are in `mask`.
    pub fn from_mask(mask: u8) -> Methods {
        Methods(mask & 0x7f)
    }

    /// Its bits.
    pub fn mask(self) -> u8 {
        self.0
    }

    /// `have[m]`.
    pub fn has(self, m: &str) -> bool {
        rank(m).is_some_and(|i| self.0 & bit(i) != 0)
    }

    /// `have[m] = true` (a method id; anything else is not a method).
    pub fn insert(&mut self, m: &str) {
        if let Some(i) = rank(m) {
            self.0 |= bit(i);
        }
    }
}

fn bit(i: usize) -> u8 {
    1u8.checked_shl(u32::try_from(i).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

/// A group operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    All,
    Any,
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::All => "all",
            Op::Any => "any",
        }
    }
}

/// A compiled rule node: a leaf (a method id, in JSON a string) or a group
/// (`{"op": …, "items": […]}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Leaf(String),
    Group { op: Op, items: Vec<Rule> },
}

impl Default for Rule {
    /// Go's zero `Rule` (a leaf ""); never the result of a decode.
    fn default() -> Rule {
        Rule::Leaf(String::new())
    }
}

/// A set of methods as a bitset, the alternatives' element (Go's `set`).
type Set = u8;

/// `codeOnly`: the alternative no compiled rule may have.
const CODE_ONLY: Set = 1 << 1;

impl Rule {
    /// `UnmarshalJSON`: a non-empty string, or an object with exactly the
    /// keys "op" ("all" / "any") and "items" (an array), each once;
    /// anything else, trailing data included, is an error. Errors never
    /// quote values.
    pub fn parse(b: &[u8]) -> Result<Rule, String> {
        let mut dec = Decoder::new(b, DecodeOpts::default());
        dec.use_number();
        let r = decode_rule(&mut dec, 1)?;
        match dec.token() {
            Err(DecodeError::Eof) => Ok(r),
            _ => Err("signin: trailing data after rule".to_string()),
        }
    }

    /// `MarshalJSON` through `json.Marshal`: the Hub's form.
    pub fn marshal(&self) -> Vec<u8> {
        gocompat::json::marshal(self)
    }

    /// `Validate`: the readers' check of a compiled rule.
    pub fn validate(&self) -> Result<(), String> {
        if matches!(self, Rule::Leaf(_)) {
            return Err("a compiled rule must be a group".to_string());
        }
        let mut leaves = 0usize;
        walk(self, 1, &mut leaves)?;
        if leaves > MAX_LEAVES {
            return Err(format!("more than {MAX_LEAVES} methods"));
        }
        let sets = alternatives(self)?;
        if sets.contains(&CODE_ONLY) {
            return Err("an authenticator code alone is a way in".to_string());
        }
        Ok(())
    }

    /// `Leaves`: every leaf, in order.
    pub fn leaves<'a>(&'a self, f: &mut dyn FnMut(&'a str)) {
        match self {
            Rule::Leaf(l) => f(l),
            Rule::Group { items, .. } => items.iter().for_each(|it| it.leaves(f)),
        }
    }

    /// `Satisfied`: the methods in `have` meet the rule. An unknown leaf
    /// or an empty group is never met.
    pub fn satisfied(&self, have: &Methods) -> bool {
        match self {
            Rule::Leaf(l) => known(l) && have.has(l),
            Rule::Group { items, .. } if items.is_empty() => false,
            Rule::Group { op: Op::Any, items } => items.iter().any(|it| it.satisfied(have)),
            Rule::Group { op: Op::All, items } => items.iter().all(|it| it.satisfied(have)),
        }
    }

    /// `Alternatives`: the minimal any-of-all-of form, in the rule's
    /// order, each alternative's methods in canonical order.
    pub fn alternatives(&self) -> Result<Vec<Vec<&'static str>>, String> {
        let sets = alternatives(self)?;
        Ok(sets
            .iter()
            .map(|&s| {
                METHODS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| s & bit(*i) != 0)
                    .map(|(_, m)| *m)
                    .collect()
            })
            .collect())
    }

    /// `NeedsCertificate`: every alternative holds yubikey_cert or
    /// browser_cert (a rule that isn't compiled counts as needing one).
    pub fn needs_certificate(&self) -> bool {
        let Ok(sets) = alternatives(self) else {
            return true;
        };
        let cert = bit(6) | bit(3);
        sets.iter().all(|s| s & cert != 0)
    }
}

fn walk(r: &Rule, depth: usize, leaves: &mut usize) -> Result<(), String> {
    match r {
        Rule::Leaf(l) => {
            if !known(l) {
                return Err("an unknown method".to_string());
            }
            *leaves = leaves.saturating_add(1);
            Ok(())
        }
        Rule::Group { items, .. } => {
            if depth > MAX_DEPTH {
                return Err(format!("groups nest at most {MAX_DEPTH} levels"));
            }
            if items.is_empty() {
                return Err("an empty group".to_string());
            }
            if items.len() > MAX_ITEMS {
                return Err(format!("a group holds at most {MAX_ITEMS} items"));
            }
            for it in items {
                walk(it, depth.saturating_add(1), leaves)?;
            }
            Ok(())
        }
    }
}

/// `minimal`: drop duplicates and supersets of another set, keeping the
/// order of first appearance.
fn minimal(sets: &[Set]) -> Vec<Set> {
    let mut out = Vec::new();
    for (i, &s) in sets.iter().enumerate() {
        let drop = sets
            .iter()
            .enumerate()
            .any(|(j, &o)| i != j && o & s == o && (o != s || j < i));
        if !drop {
            out.push(s);
        }
    }
    out
}

fn alternatives(r: &Rule) -> Result<Vec<Set>, String> {
    const NOT: &str = "not a compiled rule";
    match r {
        Rule::Leaf(l) => rank(l).map(|i| vec![bit(i)]).ok_or_else(|| NOT.to_string()),
        Rule::Group { items, .. } if items.is_empty() => Err(NOT.to_string()),
        Rule::Group { op: Op::Any, items } => {
            let mut out: Vec<Set> = Vec::new();
            for it in items {
                out.extend(alternatives(it)?);
                out = minimal(&out);
            }
            Ok(out)
        }
        Rule::Group { op: Op::All, items } => {
            let mut out: Vec<Set> = vec![0];
            for it in items {
                let a = alternatives(it)?;
                let mut next = Vec::with_capacity(out.len().saturating_mul(a.len()));
                for x in &out {
                    for y in &a {
                        next.push(x | y);
                    }
                }
                out = minimal(&next);
            }
            Ok(out)
        }
    }
}

fn decode_rule(dec: &mut Decoder<'_>, depth: usize) -> Result<Rule, String> {
    let malformed = || "signin: malformed rule".to_string();
    if depth > MAX_JSON_NESTING {
        return Err("signin: rule nested too deeply".to_string());
    }
    match dec.token().map_err(|_| malformed())? {
        Token::String(s) if s.is_empty() => return Err("signin: empty rule item".to_string()),
        Token::String(s) => return Ok(Rule::Leaf(s)),
        Token::Delim('{') => {}
        _ => return Err("signin: rule item must be a string or a group".to_string()),
    }
    let mut op: Option<Op> = None;
    let mut items: Option<Vec<Rule>> = None;
    while dec.more() {
        let key = match dec.token().map_err(|_| malformed())? {
            Token::String(s) => s,
            _ => String::new(),
        };
        match key.as_str() {
            "op" => {
                if op.is_some() {
                    return Err(r#"signin: duplicate "op""#.to_string());
                }
                let v = dec.token().map_err(|_| malformed())?;
                op = Some(match v {
                    Token::String(s) if s == "all" => Op::All,
                    Token::String(s) if s == "any" => Op::Any,
                    _ => return Err(r#"signin: "op" must be "all" or "any""#.to_string()),
                });
            }
            "items" => {
                if items.is_some() {
                    return Err(r#"signin: duplicate "items""#.to_string());
                }
                if dec.token().map_err(|_| malformed())? != Token::Delim('[') {
                    return Err(r#"signin: "items" must be an array"#.to_string());
                }
                let mut list = Vec::new();
                while dec.more() {
                    list.push(decode_rule(dec, depth.saturating_add(1))?);
                }
                dec.token().map_err(|_| malformed())?; // ']'
                items = Some(list);
            }
            _ => return Err("signin: unknown rule key".to_string()),
        }
    }
    dec.token().map_err(|_| malformed())?; // '}'
    match (op, items) {
        (Some(op), Some(items)) => Ok(Rule::Group { op, items }),
        _ => Err(r#"signin: a group needs "op" and "items""#.to_string()),
    }
}

/// The rule as a struct field (config's `Resource.Rule`): its own
/// `UnmarshalJSON`, the error kept as a method error (decodeStrict's
/// "does not decode"; checkShape decoded it first and names the path).
impl GoDecode for Rule {
    fn go_type() -> String {
        "signin.Rule".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        match Rule::parse(raw.bytes()) {
            Ok(r) => *self = r,
            Err(e) => u.method_error(e),
        }
    }
}

impl GoEncode for Rule {
    fn encode_go(&self, e: &mut Encoder) {
        match self {
            Rule::Leaf(l) => e.string(l.as_bytes()),
            Rule::Group { op, items } => {
                e.begin_object();
                let mut first = true;
                e.field(&mut first, "op", op.as_str());
                e.field(&mut first, "items", items);
                e.end_object();
            }
        }
    }
}

/// `TokenMethods`: each amr value through the table, kept only while its
/// method is in `enabled`, never yubikey_cert or browser_cert.
pub fn token_methods<A: AsRef<str>, E: AsRef<str>>(amr: &[A], enabled: &[E]) -> Methods {
    let mut have = Methods::default();
    for a in amr {
        for (i, v) in AMR.iter().enumerate() {
            let Some(m) = METHODS.get(i) else { continue };
            if *v != a.as_ref() || *m == YUBIKEY_CERT || *m == BROWSER_CERT {
                continue;
            }
            if enabled.iter().any(|e| e.as_ref() == *m) {
                have.insert(m);
            }
        }
    }
    have
}

/// The amr table alone (the shared vectors' "have": no switches, no
/// certificate filtering; Go's test helper `amrMethods`).
pub fn amr_methods<A: AsRef<str>>(amr: &[A]) -> Methods {
    let mut have = Methods::default();
    for a in amr {
        if let Some(i) = AMR.iter().position(|v| *v == a.as_ref()) {
            have.0 |= bit(i);
        }
    }
    have
}

/// `Key`: the methods in canonical order, comma-joined.
pub fn key(have: &Methods) -> String {
    METHODS
        .iter()
        .filter(|m| have.has(m))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// `FromKey`: the set `key` wrote; anything that isn't a method id is
/// dropped.
pub fn from_key(k: &str) -> Methods {
    let mut have = Methods::default();
    for m in k.split(',') {
        have.insert(m);
    }
    have
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TestMethodsFitTheSet: one bit per method in a u8.
    #[test]
    fn methods_fit_the_set() {
        assert!(METHODS.len() <= 8);
        assert_eq!(METHODS.get(1), Some(&TOTP));
        assert_eq!(AMR.get(1), Some(&"otp"));
    }
}
