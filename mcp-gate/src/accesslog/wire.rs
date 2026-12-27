//! log.go's `Line`, its wire form (contract §15.8, the contract's key
//! order, `confirmation_id` only when set), `clean` (redact every secret,
//! then clip to 512 bytes on a rune boundary) and `ParseLine` (strict:
//! every key known, one document, the time RFC 3339). Pinned by
//! `tests/vectors/oracle/line_encode.json.gz` and the shared
//! `tests/vectors/shared/accesslog_wire.json` (MG8).
//!
//! Task 21G (main's ruling; Rust only, audit-only): one optional key Go
//! never writes, `after` ([`AFTER_ALLOW`]), last, only on the extra
//! `deny:write_timeout` line of a request whose own `allow` line came
//! first. `parse_line` reads it as the Hub's `afterAllow` does
//! ([`after_allow`]).

use gocompat::gotime::{self, Time};
use gocompat::json::{self, DecodeOpts, Decoder, Encoder, GoEncode, Int64, RawMessage};

use crate::secret::Secret;

/// `maxField`: every string field's bound (bytes, after redaction).
pub const MAX_FIELD: usize = 512;
/// `redacted`.
pub const REDACTED: &str = "[redacted]";
/// The one decision that may carry `after` (Task 21G).
pub const WRITE_TIMEOUT_DECISION: &str = "deny:write_timeout";
/// `after`'s one value: the request's own `allow` line came first.
pub const AFTER_ALLOW: &str = "allow";

/// One access-log line. Every key is always written but
/// `confirmation_id` and `after` (empty = absent; `after` is Rust only,
/// Task 21G: [`AFTER_ALLOW`] on the extra `deny:write_timeout` line of a
/// request answered `allow` first). `time` = [`Time::ZERO`] means the
/// log's clock at encode. Callers pass only the §15.8 fields: never
/// arguments, results, tokens or credentials.
///
/// Its `Debug` shows only the numbers and each string's length: the
/// fields are unredacted until [`encode`] cleans them, so a `{:?}` must
/// never print them.
#[derive(Clone, PartialEq, Eq)]
pub struct Line {
    pub time: Time,
    pub user: String,
    pub client: String,
    pub resource: String,
    pub instance: String,
    pub companion: String,
    pub via: String,
    pub method: String,
    pub tool: String,
    pub args_sha256: String,
    pub decision: String,
    pub upstream_status: i64,
    pub duration_ms: i64,
    pub confirmation_id: String,
    pub after: String,
}

impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Len(usize);
        impl std::fmt::Debug for Len {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "<{} bytes>", self.0)
            }
        }
        f.debug_struct("Line")
            .field("time_unix_nano", &self.time.unix_nano())
            .field("user", &Len(self.user.len()))
            .field("client", &Len(self.client.len()))
            .field("resource", &Len(self.resource.len()))
            .field("instance", &Len(self.instance.len()))
            .field("companion", &Len(self.companion.len()))
            .field("via", &Len(self.via.len()))
            .field("method", &Len(self.method.len()))
            .field("tool", &Len(self.tool.len()))
            .field("args_sha256", &Len(self.args_sha256.len()))
            .field("decision", &Len(self.decision.len()))
            .field("upstream_status", &self.upstream_status)
            .field("duration_ms", &self.duration_ms)
            .field("confirmation_id", &Len(self.confirmation_id.len()))
            .field("after", &Len(self.after.len()))
            .finish()
    }
}

impl Default for Line {
    fn default() -> Self {
        Line {
            time: Time::ZERO,
            user: String::new(),
            client: String::new(),
            resource: String::new(),
            instance: String::new(),
            companion: String::new(),
            via: String::new(),
            method: String::new(),
            tool: String::new(),
            args_sha256: String::new(),
            decision: String::new(),
            upstream_status: 0,
            duration_ms: 0,
            confirmation_id: String::new(),
            after: String::new(),
        }
    }
}

/// `clip`: s cut to n bytes on a rune boundary (s is valid UTF-8, so
/// Go's "drop bytes until valid" is the last boundary at or before n).
pub fn clip(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default()
}

/// `clean`: every non-empty secret replaced (in order) by `[redacted]`,
/// then clipped.
pub fn clean(s: &str, secrets: &[Secret]) -> String {
    let mut out = s.to_string();
    for sec in secrets {
        let sec = sec.expose();
        if !sec.is_empty() && out.contains(sec) {
            out = out.replace(sec, REDACTED);
        }
    }
    clip(&out, MAX_FIELD).to_string()
}

/// The wire struct's fields in the contract's order.
struct Wire {
    time: String,
    strings: [(&'static str, String); 10],
    upstream_status: i64,
    duration_ms: i64,
    confirmation_id: String,
    after: String,
}

impl GoEncode for Wire {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "time", &self.time);
        for (tag, v) in &self.strings {
            e.field(&mut first, tag, v);
        }
        e.field(&mut first, "upstream_status", &self.upstream_status);
        e.field(&mut first, "duration_ms", &self.duration_ms);
        e.field(
            &mut first,
            "confirmation_id,omitempty",
            &self.confirmation_id,
        );
        // Task 21G: last, after Go's keys (Go never writes it).
        e.field(&mut first, "after,omitempty", &self.after);
        e.end_object();
    }
}

/// `Log.encode`: the line's bytes with the trailing newline; `now` stands
/// in for a zero time.
pub fn encode(ln: &Line, secrets: &[Secret], now: Time) -> Vec<u8> {
    let t = if ln.time.is_zero() { now } else { ln.time };
    let c = |s: &str| clean(s, secrets);
    let w = Wire {
        time: gotime::format_rfc3339(t),
        strings: [
            ("user", c(&ln.user)),
            ("client", c(&ln.client)),
            ("resource", c(&ln.resource)),
            ("instance", c(&ln.instance)),
            ("companion", c(&ln.companion)),
            ("via", c(&ln.via)),
            ("method", c(&ln.method)),
            ("tool", c(&ln.tool)),
            ("args_sha256", c(&ln.args_sha256)),
            ("decision", c(&ln.decision)),
        ],
        upstream_status: ln.upstream_status,
        duration_ms: ln.duration_ms,
        confirmation_id: c(&ln.confirmation_id),
        // Task 21G fix (m-3): the constant, never redacted (a credential
        // that is a substring of "allow" can't rewrite it); any other
        // value is never written.
        after: if ln.after == AFTER_ALLOW {
            AFTER_ALLOW.to_string()
        } else {
            String::new()
        },
    };
    let mut b = json::marshal(&w);
    b.push(b'\n');
    b
}

gocompat::go_struct! {
    decode:
    /// log.go's `wire` as ParseLine decodes it (stdlib encoding/json,
    /// DisallowUnknownFields).
    #[derive(Default)]
    struct WireIn: "accesslog.wire", "wire" {
        time: String => "time",
        user: String => "user",
        client: String => "client",
        resource: String => "resource",
        instance: String => "instance",
        companion: String => "companion",
        via: String => "via",
        method: String => "method",
        tool: String => "tool",
        args_sha256: String => "args_sha256",
        decision: String => "decision",
        upstream_status: i64 => "upstream_status",
        duration_ms: Int64 => "duration_ms",
        confirmation_id: String => "confirmation_id,omitempty",
        // Task 21G: raw, so that a null is refused, not read as absent.
        after: RawMessage => "after,omitempty",
    }
}

/// Task 21G, the Hub's `afterAllow` (internal/hub/ai_accesslog.go): a
/// line's `after` is absent (empty), or exactly the JSON string
/// [`AFTER_ALLOW`] on a [`WRITE_TIMEOUT_DECISION`] line; anything else
/// (null, another type or value, another decision) refuses the line.
pub fn after_allow(raw: &RawMessage, decision: &str) -> Result<String, String> {
    let Some(b) = raw.0.as_deref() else {
        return Ok(String::new());
    };
    let mut s = String::new();
    if b == b"null" || json::unmarshal_bytes(b, &mut s).is_err() || s != AFTER_ALLOW {
        return Err(format!("after: only \"{AFTER_ALLOW}\""));
    }
    if decision != WRITE_TIMEOUT_DECISION {
        return Err(format!("after: only on {WRITE_TIMEOUT_DECISION}"));
    }
    Ok(s)
}

/// `ParseLine`: one line decoded strictly (every key known, nothing after
/// the document), the time RFC 3339 (returned in UTC). The error text is
/// not Go's (nobody shows it: a refused line is skipped or pruned).
pub fn parse_line(b: &[u8]) -> Result<Line, String> {
    // JSON mode: stdlib (encoding/json's Decoder, DisallowUnknownFields).
    let mut d = Decoder::new(
        b,
        DecodeOpts {
            disallow_unknown_fields: true,
        },
    );
    let mut w = WireIn::default();
    d.decode(&mut w).map_err(|e| e.text())?;
    if d.more() {
        return Err("trailing data".to_string());
    }
    let t = gotime::parse_rfc3339(w.time.as_bytes()).map_err(|e| e.to_string())?;
    let after = after_allow(&w.after, &w.decision)?;
    Ok(Line {
        time: Time { offset: 0, ..t },
        user: w.user,
        client: w.client,
        resource: w.resource,
        instance: w.instance,
        companion: w.companion,
        via: w.via,
        method: w.method,
        tool: w.tool,
        args_sha256: w.args_sha256,
        decision: w.decision,
        upstream_status: w.upstream_status,
        duration_ms: w.duration_ms.0,
        confirmation_id: w.confirmation_id,
        after,
    })
}
