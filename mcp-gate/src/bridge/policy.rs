//! policy.go: the tool policy (contract §15.5, preflight G23). Patterns
//! are the template's writes / confirm / never lists: `*` globs, matched
//! case-folded on both sides (Go's `strings.ToLower`, through
//! `gocompat::strings`, M26); `tool:method` matches the tool whose
//! arguments' method equals method. Every tools/call is decided here,
//! listed or not.
//!
//! The arguments are read with encoding/json's token stream (JSON mode
//! `stdlib`, M9: gocompat's `Decoder`, `UseNumber`), as `inspectArgs` /
//! `checkValue` do. Pinned by the oracle (`tests/vectors/oracle/{policy,
//! filter_tools,call_decision,url_elicitation}.json`,
//! internal/bridge/oracle_bridge_test.go).

use gocompat::json::{self, DecodeError, DecodeOpts, Decoder, Token};
use gocompat::strings;

use crate::canon::CanonArgs;
use crate::config::{valid_hostname, Resource};
use crate::mcpsdk::protocol::{Tool, ToolAnnotations};

/// `toolNameR` = `^[A-Za-z0-9_.\-/]{1,128}$`.
pub fn valid_tool_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'/'))
}

/// `methodR` = `^[A-Za-z0-9_.-]{1,64}$`.
fn valid_method(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// `fold` = `strings.ToLower`.
pub(crate) fn fold(s: &str) -> Vec<u8> {
    strings::to_lower(s.as_bytes())
}

/// `glob`: folded `s` against folded pattern `p`, `*` = any run.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let parts = strings::split(p, b"*");
    let (Some(first), Some(last)) = (parts.first(), parts.last()) else {
        return p == s;
    };
    if parts.len() == 1 {
        return p == s;
    }
    let Some(mut rest) = s.strip_prefix(*first) else {
        return false;
    };
    let mids = parts
        .get(1..parts.len().saturating_sub(1))
        .unwrap_or_default();
    for mid in mids {
        let Some(i) = strings::index(rest, mid) else {
            return false;
        };
        rest = rest.get(i.saturating_add(mid.len())..).unwrap_or_default();
    }
    rest.ends_with(last)
}

/// `Match`: the pattern matches the tool (and, for `tool:method`, the
/// call's arguments.method). Case-folded on both sides.
pub fn matches(pattern: &str, tool: &str, method: &str) -> bool {
    let fp = fold(pattern);
    let (pt, pm, has_method) = strings::cut(&fp, b":");
    if !glob(pt, &fold(tool)) {
        return false;
    }
    if !has_method {
        return true;
    }
    // "*" also matches a missing or empty method; a literal never does.
    glob(pm, &fold(method))
}

/// `argInfo`: what the policy reads from a call's arguments.
#[derive(Debug, Default)]
struct ArgInfo {
    /// Values of every top-level key folding to "method", each valid.
    methods: Vec<String>,
    /// Such a key holds anything else: counts as matching (fail closed).
    unknown: bool,
}

impl ArgInfo {
    fn matches(&self, pattern: &str, tool: &str) -> bool {
        let (pt, _, has_method) = strings::cut(pattern.as_bytes(), b":");
        if !has_method {
            return matches(pattern, tool, "");
        }
        if !matches(&String::from_utf8_lossy(pt), tool, "") {
            return false;
        }
        if self.unknown {
            return true;
        }
        if self.methods.is_empty() {
            return matches(pattern, tool, "");
        }
        self.methods.iter().any(|m| matches(pattern, tool, m))
    }
}

fn match_any(patterns: &[String], tool: &str, a: &ArgInfo) -> bool {
    patterns.iter().any(|p| a.matches(p, tool))
}

/// `errBadArgs`.
#[derive(Debug)]
struct BadArgs;

const MAX_ARG_DEPTH: usize = 64;

/// `inspectArgs`: absent / null arguments, or one JSON object in valid
/// UTF-8 whose keys are unique at every level, top-level keys also unique
/// after case folding.
fn inspect_args(raw: &[u8]) -> Result<ArgInfo, BadArgs> {
    let mut info = ArgInfo::default();
    let t = strings::trim_space(raw);
    if t.is_empty() || t == b"null" {
        return Ok(info);
    }
    if std::str::from_utf8(t).is_err() || t.first() != Some(&b'{') {
        return Err(BadArgs);
    }
    let mut dec = Decoder::new(t, DecodeOpts::default());
    dec.use_number();
    check_value(&mut dec, 0, &mut info)?;
    // `dec.Token()` must be io.EOF: anything after the object refuses.
    match dec.token() {
        Err(DecodeError::Eof) => Ok(info),
        _ => Err(BadArgs),
    }
}

/// `checkValue`: one value; depth 0 is the arguments object itself.
fn check_value(dec: &mut Decoder<'_>, depth: usize, info: &mut ArgInfo) -> Result<(), BadArgs> {
    if depth > MAX_ARG_DEPTH {
        return Err(BadArgs);
    }
    let tok = dec.token().map_err(|_| BadArgs)?;
    let Token::Delim(d) = tok else {
        return Ok(());
    };
    match d {
        '[' => {
            while dec.more() {
                check_value(dec, depth.saturating_add(1), info)?;
            }
        }
        '{' => {
            let mut seen = std::collections::BTreeSet::new();
            while dec.more() {
                let k = match dec.token().map_err(|_| BadArgs)? {
                    Token::String(s) => s,
                    _ => String::new(),
                };
                let key = if depth == 0 {
                    String::from_utf8_lossy(&fold(&k)).into_owned()
                } else {
                    k
                };
                if !seen.insert(key.clone()) {
                    return Err(BadArgs);
                }
                if depth == 0 && key == "method" {
                    let v = dec.decode_raw().map_err(|_| BadArgs)?;
                    let mut s = String::new();
                    if v.first() == Some(&b'"')
                        && json::unmarshal_bytes(&v, &mut s).is_ok()
                        && valid_method(&s)
                    {
                        info.methods.push(s);
                    } else {
                        info.unknown = true;
                    }
                    // Re-check the value's own shape (duplicates inside it).
                    let mut sub = Decoder::new(&v, DecodeOpts::default());
                    check_value(&mut sub, depth.saturating_add(1), info)?;
                    continue;
                }
                check_value(dec, depth.saturating_add(1), info)?;
            }
        }
        _ => {}
    }
    dec.token().map(|_| ()).map_err(|_| BadArgs) // the closing delimiter
}

/// The policy fields of a resource.
#[derive(Debug, Clone, Copy)]
pub struct Policy<'a> {
    pub mode: &'a str,
    pub writes: &'a [String],
    pub confirm: &'a [String],
    pub never: &'a [String],
}

impl<'a> Policy<'a> {
    /// A resource's policy (its mode and tools lists).
    pub fn of(r: &'a Resource) -> Policy<'a> {
        Policy {
            mode: &r.mode,
            writes: r.tools.writes.as_slice(),
            confirm: r.tools.confirm.as_slice(),
            never: r.tools.never.as_slice(),
        }
    }

    /// Anything but an explicit read_write is read-only (fail closed).
    fn read_only(&self) -> bool {
        self.mode != "read_write"
    }
}

fn list_hides(patterns: &[String], tool: &str) -> bool {
    patterns
        .iter()
        .any(|p| !p.contains(':') && matches(p, tool, ""))
}

/// `FilterTools`: what tools/list shows. never hidden in every mode,
/// writes hidden in read-only mode, invalid names (and nil tools) hidden;
/// a `tool:method` pattern never hides the tool; annotations never unhide
/// anything.
pub fn filter_tools<'t>(p: &Policy<'_>, tools: &'t [Option<Tool>]) -> Vec<&'t Tool> {
    tools
        .iter()
        .flatten()
        .filter(|t| valid_tool_name(&t.name))
        .filter(|t| !list_hides(p.never, &t.name))
        .filter(|t| !(p.read_only() && list_hides(p.writes, &t.name)))
        .collect()
}

/// `CallDecision`'s answer; `reason` is the access log's: allow, confirm,
/// destructive, never, read_only, bad_tool or bad_arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallDecision {
    pub allow: bool,
    pub confirm: bool,
    pub reason: &'static str,
}

const fn d(allow: bool, confirm: bool, reason: &'static str) -> CallDecision {
    CallDecision {
        allow,
        confirm,
        reason,
    }
}

fn decide(p: &Policy<'_>, tool: &str, args: &[u8], ann: Option<&ToolAnnotations>) -> CallDecision {
    if !valid_tool_name(tool) {
        return d(false, false, "bad_tool");
    }
    let Ok(info) = inspect_args(args) else {
        return d(false, false, "bad_arguments");
    };
    if match_any(p.never, tool, &info) {
        return d(false, false, "never");
    }
    if p.read_only() && match_any(p.writes, tool, &info) {
        return d(false, false, "read_only");
    }
    if match_any(p.confirm, tool, &info) {
        return d(true, true, "confirm");
    }
    if ann.is_some_and(|a| a.0.destructive_hint == Some(true)) {
        return d(true, true, "destructive");
    }
    d(true, false, "allow")
}

/// `CallDecision` on the call's canonical arguments (the one form the
/// bridge checks, hashes and forwards). `ann` is the tool's annotations
/// from the gate's own cached tools/list of that upstream: an explicit
/// destructiveHint adds a confirmation, nothing ever removes one.
pub fn call_decision(
    p: &Policy<'_>,
    tool: &str,
    args: &CanonArgs,
    ann: Option<&ToolAnnotations>,
) -> CallDecision {
    decide(p, tool, args.bytes(), ann)
}

/// `CallDecision` on raw arguments (tests: the oracle's raw half).
#[cfg(feature = "test-hooks")]
pub fn call_decision_raw(
    p: &Policy<'_>,
    tool: &str,
    args: &[u8],
    ann: Option<&ToolAnnotations>,
) -> CallDecision {
    decide(p, tool, args, ann)
}

/// `urlElicitationAllowed`: a companion's URL-mode elicitation may name
/// only an https:// URL on one of the resource's hosts or
/// people.<main domain> (G54). No userinfo, no port but 443, the host
/// exactly as listed (lowercased).
pub fn url_elicitation_allowed(hosts: &[String], main_domain: &str, raw: &str) -> bool {
    if raw.is_empty() || raw.contains(['\\', ' ', '\t', '\r', '\n']) {
        return false;
    }
    let Ok(u) = gocompat::url::parse(raw.as_bytes()) else {
        return false;
    };
    if u.scheme != b"https" || u.user.is_some() || !u.opaque.is_empty() || u.host.is_empty() {
        return false;
    }
    let port = u.port();
    if !port.is_empty() && port != b"443" {
        return false;
    }
    let h = strings::to_lower(u.hostname());
    let Ok(h) = String::from_utf8(h) else {
        return false;
    };
    if h.is_empty() || h.ends_with('.') || !valid_hostname(&h) {
        return false;
    }
    hosts.contains(&h) || (!main_domain.is_empty() && h == format!("people.{main_domain}"))
}
