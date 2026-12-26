//! config.go's wire types (mcp-gate.json, mcp-credentials.json), `Time`,
//! `decodeStrict` and `encode`.
//!
//! Field order is the file's key order (Go's struct order); the typed
//! decode is encoding/json's (gocompat), after [`super::shape`]'s check.

use gocompat::go_struct;
use gocompat::gotime;
use gocompat::json::{
    self, DecodeError, Encoder, GoDecode, GoElem, GoEncode, GoMap, RawMessage, Slice, Unmarshaler,
};

use super::shape::{self, Shape};
use crate::signin::Rule;

go_struct! {
    both:
    /// mcp-gate.json (§15.4).
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct File: "config.File", "File" {
        pub version: i64 => "version",
        pub enabled: bool => "enabled",
        pub issuer: String => "issuer",
        pub main_domain: String => "main_domain",
        pub clients: Slice<String> => "clients",
        pub allowed_origins: Slice<String> => "allowed_origins",
        pub methods: Slice<String> => "methods",
        pub limits: Limits => "limits",
        pub core_hosts: Slice<String> => "core_hosts",
        pub resources: Slice<Resource> => "resources",
    }
}

go_struct! {
    both:
    /// Limits (§15.9). All positive.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Limits: "config.Limits", "Limits" {
        pub resource_rpm: i64 => "resource_rpm",
        pub resource_burst: i64 => "resource_burst",
        pub person_rpm: i64 => "person_rpm",
        pub tool_calls_rpm: i64 => "tool_calls_rpm",
        pub confirmations_per_hour: i64 => "confirmations_per_hour",
        pub mints_per_minute: i64 => "mints_per_minute",
        pub fanout: i64 => "fanout",
        pub max_request_bytes: i64 => "max_request_bytes",
        pub max_result_bytes: i64 => "max_result_bytes",
        pub upstream_timeout_s: i64 => "upstream_timeout_s",
    }
}

go_struct! {
    both:
    /// One OAuth protected resource (§15.1, §15.4).
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct Resource: "config.Resource", "Resource" {
        pub url: String => "url",
        pub scope: String => "scope",
        pub clients: Slice<String> => "clients",
        pub kind: String => "kind",
        pub instance: String => "instance",
        pub companion: String => "companion",
        pub label: String => "label",
        pub host: String => "host",
        pub hosts: Slice<String> => "hosts",
        pub app_url: String => "app_url",
        pub rule: Rule => "rule",
        pub upstream: String => "upstream",
        pub protocol: Slice<String> => "protocol",
        pub mode: String => "mode",
        pub identity: Identity => "identity",
        pub tools: Tools => "tools",
        pub aggregate: bool => "aggregate",
        pub population: Slice<String> => "population",
        pub expiring: GoMap<Time> => "expiring",
        pub people: GoMap<Person> => "people,omitempty",
    }
}

go_struct! {
    both:
    /// How the gate presents the person upstream (§15.5).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Identity: "config.Identity", "Identity" {
        pub mode: String => "mode",
        pub header: String => "header",
        pub format: String => "format",
        pub basic_user: String => "basic_user",
        pub secret_ref: String => "secret_ref",
    }
}

go_struct! {
    both:
    /// The template's tool patterns (§3.2), in the template's order.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Tools: "config.Tools", "Tools" {
        pub writes: Slice<String> => "writes",
        pub confirm: Slice<String> => "confirm",
        pub never: Slice<String> => "never",
    }
}

go_struct! {
    both:
    /// What an identity_headers companion learns about a member.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Person: "config.Person", "Person" {
        pub email: String => "email",
        pub groups: Slice<String> => "groups",
    }
}

go_struct! {
    both:
    /// mcp-credentials.json (§15.4).
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct CredFile: "config.CredFile", "CredFile" {
        pub version: i64 => "version",
        pub credentials: Slice<CredEntry> => "credentials",
        pub caller_secrets: Slice<SecretEntry> => "caller_secrets",
    }
}

go_struct! {
    both:
    /// One per-person credential; `age` is the armored ciphertext.
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct CredEntry: "config.CredEntry", "CredEntry" {
        pub instance: String => "instance",
        pub companion: String => "companion",
        pub user: String => "user",
        pub id: String => "id",
        pub minted_at: Time => "minted_at",
        pub state: String => "state",
        pub age: String => "age",
    }
}

go_struct! {
    both:
    /// One identity_headers companion's caller secret.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SecretEntry: "config.SecretEntry", "SecretEntry" {
        pub r#ref: String => "ref",
        pub age: String => "age",
    }
}

// Go's element sizes (unsafe.Sizeof on amd64), for the slice growth the
// typed decode mirrors.
impl GoElem for Resource {
    const GO_SIZE: usize = 464;
    const GO_NOSCAN: bool = false;
}
impl GoElem for CredEntry {
    const GO_SIZE: usize = 120;
    const GO_NOSCAN: bool = false;
}
impl GoElem for SecretEntry {
    const GO_SIZE: usize = 32;
    const GO_NOSCAN: bool = false;
}

/// An RFC 3339 UTC ("Z") timestamp (`config.Time`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time(pub gotime::Time);

impl Default for Time {
    /// Go's zero time.
    fn default() -> Time {
        Time(json::GoTime::default().0)
    }
}

impl Time {
    /// `Time.UnmarshalJSON`: only RFC 3339 strings in UTC.
    pub fn parse_json(b: &[u8]) -> Result<Time, String> {
        let mut s = String::new();
        if json::unmarshal_bytes(b, &mut s).is_err() {
            return Err("not a timestamp string".to_string());
        }
        if !s.ends_with('Z') {
            return Err("timestamp not in UTC".to_string());
        }
        match gotime::parse_rfc3339_nano(s.as_bytes()) {
            Ok(mut t) => {
                t.offset = 0; // tt.UTC()
                Ok(Time(t))
            }
            Err(_) => Err("not an RFC 3339 timestamp".to_string()),
        }
    }
}

impl GoDecode for Time {
    fn go_type() -> String {
        "config.Time".to_string()
    }
    fn go_name() -> &'static str {
        "Time"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        match Time::parse_json(raw.bytes()) {
            Ok(t) => *self = t,
            Err(e) => u.method_error(e),
        }
    }
}

impl GoEncode for Time {
    /// The embedded `time.Time`'s `MarshalJSON` (RFC 3339 with
    /// nanoseconds; always UTC here, years 0000–9999 by the parse).
    fn encode_go(&self, e: &mut Encoder) {
        e.string(gotime::format_rfc3339_nano(self.0).as_bytes());
    }
}

/// `decodeStrict`: valid JSON with no trailing data, exactly the struct's
/// keys ([`shape::check`]), then the typed decode. Errors never echo the
/// content.
pub(crate) fn decode_strict<T: GoDecode + Default>(b: &[u8], sh: &Shape) -> Result<T, String> {
    if !json::valid(b) {
        return Err("not valid JSON (or trailing data)".to_string());
    }
    shape::check(b, sh, "$")?;
    let mut v = T::default();
    match json::unmarshal_bytes(b, &mut v) {
        Ok(()) => Ok(v),
        Err(DecodeError::Type { field, .. }) => Err(format!("{field}: wrong type")),
        Err(_) => Err("does not decode".to_string()),
    }
}

/// `encode`: Go's indented JSON, two spaces, a trailing newline.
pub(crate) fn encode<T: GoEncode>(v: &T) -> Vec<u8> {
    let mut b = json::marshal_indent(v, "", "  ");
    b.push(b'\n');
    b
}
