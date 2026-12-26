//! protocol.go's `CheckProtocol` (§15.3), then the R5 decoy-key refusal
//! (PORTING "Reviewed exceptions", user ruling Q6).
//!
//! JSON modes (PORTING "JSON call sites"): the body through
//! [`mcpsdk::decode`] (segmentio), `InitializeVersion` / `Name` and the
//! `_meta` check through `encoding/json` ([`gocompat::json::Mode::Stdlib`]:
//! keys match case-insensitively, the last wins), the R5 key walk through
//! an `encoding/json` `Decoder`.

use std::collections::BTreeSet;

use gocompat::go_struct;
use gocompat::http::Header;
use gocompat::json::{self, DecodeOpts, Decoder, GoMap, RawMessage, Token};
use gocompat::strings;

use crate::config::SUPPORTED_PROTOCOLS;
use crate::mcpsdk;

/// The version whose requests carry `Mcp-Method` / `Mcp-Name`.
const VERSION_WITH_HEADERS: &str = "2026-07-28";

/// R5's message, also R10's for a folded key (a Rust-only refusal: pinned
/// under tests/vectors/accepted/).
pub const DECOY_MESSAGE: &str =
    "request params hold a key that differs from a checked field only in letter case";

/// R10's message for an exact duplicate key (Rust only, pinned).
pub const DUPLICATE_MESSAGE: &str = "request params repeat a key";

/// What `CheckProtocol` accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoInfo {
    /// The protocol version the request speaks.
    pub version: String,
}

/// A protocol refusal: always HTTP 400 with a JSON-RPC error body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoRefusal {
    /// `CodeUnsupportedProtocolVersion`, "unsupported protocol version".
    Unsupported,
    /// `CodeParseError`, "not a JSON-RPC message".
    NotJsonRpc,
    /// `CodeHeaderMismatch` with Go's message.
    Mismatch(&'static str),
    /// R5 / R10: a key that folds onto a decoded field without being
    /// spelled so (Rust only).
    DecoyKey,
    /// R10: an exact duplicate key in an object the gate decodes by field
    /// name (Rust only).
    DuplicateKey,
}

impl ProtoRefusal {
    /// The HTTP status (400 for every refusal).
    pub fn status(&self) -> u16 {
        400
    }

    /// The JSON-RPC error code.
    pub fn code(&self) -> i64 {
        match self {
            ProtoRefusal::Unsupported => mcpsdk::CODE_UNSUPPORTED_PROTOCOL_VERSION,
            ProtoRefusal::NotJsonRpc => mcpsdk::CODE_PARSE_ERROR,
            ProtoRefusal::Mismatch(_) => mcpsdk::CODE_HEADER_MISMATCH,
            ProtoRefusal::DecoyKey | ProtoRefusal::DuplicateKey => mcpsdk::CODE_INVALID_REQUEST,
        }
    }

    /// The JSON-RPC error message.
    pub fn message(&self) -> &'static str {
        match self {
            ProtoRefusal::Unsupported => "unsupported protocol version",
            ProtoRefusal::NotJsonRpc => "not a JSON-RPC message",
            ProtoRefusal::Mismatch(m) => m,
            ProtoRefusal::DecoyKey => DECOY_MESSAGE,
            ProtoRefusal::DuplicateKey => DUPLICATE_MESSAGE,
        }
    }

    /// main.go's answer body:
    /// `{"jsonrpc":"2.0","id":null,"error":{"code":%d,"message":%q}}`.
    pub fn body(&self) -> Vec<u8> {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{},\"message\":{}}}}}",
            self.code(),
            gocompat::strconv::quote(self.message())
        )
        .into_bytes()
    }
}

go_struct! {
    decode:
    /// protocol.go's `struct { Meta map[string]json.RawMessage "json:\"_meta\"" }`.
    #[derive(Debug, Default)]
    struct MetaParams: "struct { Meta map[string]json.RawMessage \"json:\\\"_meta\\\"\" }", "" {
        meta: GoMap<RawMessage> => "_meta",
    }
}

fn supported(v: &[u8]) -> bool {
    SUPPORTED_PROTOCOLS.iter().any(|s| s.as_bytes() == v)
}

/// `CheckProtocol` (Go's checks exactly), then R5.
pub fn check_protocol(h: &Header, body: &[u8]) -> Result<ProtoInfo, ProtoRefusal> {
    let header = h.get(b"MCP-Protocol-Version");
    if h.values(b"MCP-Protocol-Version").len() > 1 {
        return Err(ProtoRefusal::Unsupported);
    }
    if !header.is_empty() && !supported(header) {
        return Err(ProtoRefusal::Unsupported);
    }
    // Supported versions are ASCII.
    let header = std::str::from_utf8(header).map_err(|_| ProtoRefusal::Unsupported)?;
    if body.is_empty() {
        if header.is_empty() {
            return Err(ProtoRefusal::Unsupported);
        }
        return Ok(ProtoInfo {
            version: header.to_string(),
        });
    }
    let msg = mcpsdk::decode(body).map_err(|_| ProtoRefusal::NotJsonRpc)?;
    let mut version = header.to_string();
    let params = msg.params.as_deref();
    let initialize = msg.is_request && msg.method == "initialize";
    if initialize {
        let v = match mcpsdk::initialize_version(params) {
            Ok(v) if supported(v.as_bytes()) => v,
            _ => return Err(ProtoRefusal::Unsupported),
        };
        if !header.is_empty() && header != v {
            return Err(ProtoRefusal::Mismatch(
                "MCP-Protocol-Version does not match initialize's protocolVersion",
            ));
        }
        version = v;
    }
    if version.is_empty() {
        return Err(ProtoRefusal::Unsupported);
    }
    if !msg.is_request {
        return Ok(ProtoInfo { version });
    }
    if let Some(p) = params.filter(|p| !p.is_empty()) {
        let mut mp = MetaParams::default();
        if json::unmarshal_bytes(p, &mut mp).is_ok() {
            if let Some(raw) = mp.meta.get(mcpsdk::META_KEY_PROTOCOL_VERSION) {
                let mut mv = String::new();
                if json::unmarshal_bytes(raw.bytes(), &mut mv).is_err() || mv != version {
                    return Err(ProtoRefusal::Mismatch(
                        "the protocol version does not match _meta protocolVersion",
                    ));
                }
            }
        }
    }
    let mut checked: Vec<&str> = vec!["_meta"];
    if initialize {
        checked.push("protocolVersion");
    }
    if version == VERSION_WITH_HEADERS {
        let methods = h.values(b"Mcp-Method");
        if methods.len() != 1 || h.get(b"Mcp-Method") != msg.method.as_bytes() {
            return Err(ProtoRefusal::Mismatch(
                "Mcp-Method header missing or does not match the body",
            ));
        }
        match mcpsdk::name(&msg.method, params) {
            Ok(None) => {}
            Ok(Some(name))
                if h.values(b"Mcp-Name").len() == 1 && h.get(b"Mcp-Name") == name.as_bytes() =>
            {
                checked.push(if msg.method == "resources/read" {
                    "uri"
                } else {
                    "name"
                });
            }
            _ => {
                return Err(ProtoRefusal::Mismatch(
                    "Mcp-Name header missing or does not match the body",
                ))
            }
        }
    }
    if params.is_some_and(|p| has_decoy(p, &checked)) {
        return Err(ProtoRefusal::DecoyKey);
    }
    if let Some(p) = params {
        r10(&msg.method, p, &version)?;
    }
    Ok(ProtoInfo { version })
}

// ---- R10 (PORTING "Reviewed exceptions") ----

/// What a field's value is to R10.
enum Child {
    /// A scalar, a map, `any`, `json.RawMessage` or a type with its own
    /// `UnmarshalJSON` (`InputResponseMap`): not walked.
    Leaf,
    /// Another object matched by field name.
    Object(&'static Level),
    /// An array of such objects.
    Array(&'static Level),
    /// The `_meta` map: its protocolVersion key.
    Meta,
}

/// An object the gate decodes with `encoding/json`'s field matching: its
/// fields by exact JSON name, in struct order (go-sdk v1.9.1's types).
struct Level(&'static [(&'static str, Child)]);

const EMPTY: Level = Level(&[]);
const ROOTS: Level = Level(&[("listChanged", Child::Leaf)]);
const SAMPLING: Level = Level(&[
    ("context", Child::Object(&EMPTY)),
    ("tools", Child::Object(&EMPTY)),
]);
const ELICITATION: Level = Level(&[
    ("form", Child::Object(&EMPTY)),
    ("url", Child::Object(&EMPTY)),
]);
const CAPABILITIES: Level = Level(&[
    ("experimental", Child::Leaf),
    ("extensions", Child::Leaf),
    ("roots", Child::Object(&ROOTS)),
    ("sampling", Child::Object(&SAMPLING)),
    ("elicitation", Child::Object(&ELICITATION)),
]);
const ICON: Level = Level(&[
    ("src", Child::Leaf),
    ("mimeType", Child::Leaf),
    ("sizes", Child::Leaf),
    ("theme", Child::Leaf),
]);
const IMPLEMENTATION: Level = Level(&[
    ("name", Child::Leaf),
    ("title", Child::Leaf),
    ("description", Child::Leaf),
    ("version", Child::Leaf),
    ("websiteUrl", Child::Leaf),
    ("icons", Child::Array(&ICON)),
]);
/// protocol.go's `struct { Meta map[string]json.RawMessage "json:\"_meta\"" }`.
const PROTOCOL_META: Level = Level(&[("_meta", Child::Meta)]);
/// `mcp.InitializeParams` (`InitializeVersion`).
const INITIALIZE: Level = Level(&[
    ("_meta", Child::Meta),
    ("capabilities", Child::Object(&CAPABILITIES)),
    ("clientInfo", Child::Object(&IMPLEMENTATION)),
    ("protocolVersion", Child::Leaf),
]);
/// `mcp.CallToolParams` (`Name` on 2026-07-28); `mcp.CallToolParamsRaw`
/// (`CallParams`) has the same fields.
const CALL_TOOL: Level = Level(&[
    ("_meta", Child::Meta),
    ("name", Child::Leaf),
    ("arguments", Child::Leaf),
    ("inputResponses", Child::Leaf),
    ("requestState", Child::Leaf),
]);
/// `mcp.GetPromptParams` (`Name` on 2026-07-28).
const GET_PROMPT: Level = Level(&[
    ("_meta", Child::Meta),
    ("arguments", Child::Leaf),
    ("name", Child::Leaf),
    ("inputResponses", Child::Leaf),
    ("requestState", Child::Leaf),
]);
/// `mcp.ReadResourceParams` (`Name` on 2026-07-28).
const READ_RESOURCE: Level = Level(&[
    ("_meta", Child::Meta),
    ("uri", Child::Leaf),
    ("inputResponses", Child::Leaf),
    ("requestState", Child::Leaf),
]);

/// R10's levels as sorted `root.field=kind` paths (the oracle's
/// `r10_levels`, derived from the go-sdk types by reflection; compared by
/// tests/protocol.rs).
#[doc(hidden)]
pub fn r10_paths() -> Vec<String> {
    fn walk(prefix: &str, l: &Level, out: &mut Vec<String>) {
        for (n, c) in l.0 {
            let p = format!("{prefix}.{n}");
            match c {
                Child::Leaf => out.push(format!("{p}=leaf")),
                Child::Meta => out.push(format!("{p}=meta")),
                Child::Object(sub) => {
                    out.push(format!("{p}=object"));
                    walk(&p, sub, out);
                }
                Child::Array(sub) => {
                    out.push(format!("{p}=array"));
                    walk(&format!("{p}[]"), sub, out);
                }
            }
        }
        if l.0.is_empty() {
            out.push(format!("{prefix}=empty"));
        }
    }
    let mut out = Vec::new();
    for (name, l) in [
        ("protocol_meta", &PROTOCOL_META),
        ("initialize", &INITIALIZE),
        ("call_tool", &CALL_TOOL),
        ("get_prompt", &GET_PROMPT),
        ("read_resource", &READ_RESOURCE),
        ("call_tool_raw", &CALL_TOOL),
    ] {
        walk(name, l, &mut out);
    }
    out.sort();
    out
}

/// What R10 found.
#[derive(Default)]
struct Found {
    fold: bool,
    dup: bool,
}

/// R10, after every Go check passed: in each object the gate decoded by
/// field name (protocol.go's `_meta` struct always; initialize's params;
/// `Name`'s params on 2026-07-28; tools/call's `CallToolParamsRaw`), a key
/// that `encoding/json` folds onto a field (`foldName` = `bytes.EqualFold`
/// = [`strings::equal_fold`]) without being spelled so, or an exact
/// duplicate key; in `_meta`, its protocolVersion key folded or repeated.
/// A fold refuses as [`ProtoRefusal::DecoyKey`], else a duplicate as
/// [`ProtoRefusal::DuplicateKey`]. A tools/call that `CallParams` refuses
/// gets nothing from R10: main.go's parseCall refuses it right after.
fn r10(method: &str, params: &[u8], version: &str) -> Result<(), ProtoRefusal> {
    if method == "tools/call" && mcpsdk::call_params(Some(params)).is_err() {
        return Ok(());
    }
    let mut levels: Vec<&Level> = vec![&PROTOCOL_META];
    if method == "initialize" {
        levels.push(&INITIALIZE);
    }
    if version == VERSION_WITH_HEADERS {
        match method {
            "tools/call" => levels.push(&CALL_TOOL),
            "prompts/get" => levels.push(&GET_PROMPT),
            "resources/read" => levels.push(&READ_RESOURCE),
            _ => {}
        }
    }
    if method == "tools/call" {
        levels.push(&CALL_TOOL);
    }
    let mut found = Found::default();
    for l in levels {
        r10_object(params, l, &mut found);
    }
    if found.fold {
        return Err(ProtoRefusal::DecoyKey);
    }
    if found.dup {
        return Err(ProtoRefusal::DuplicateKey);
    }
    Ok(())
}

/// One object of level `l` (anything else: nothing to find).
fn r10_object(raw: &[u8], l: &Level, found: &mut Found) {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    if dec.token() != Ok(Token::Delim('{')) {
        return;
    }
    // A set, as Go's map: linear in the keys (an 8 MiB body holds ~1M).
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while dec.more() {
        let Ok(Token::String(k)) = dec.token() else {
            return;
        };
        if !seen.insert(k.clone()) {
            found.dup = true;
        }
        let Ok(v) = dec.decode_raw() else {
            return;
        };
        let Some((_, child)) = l.0.iter().find(|(n, _)| *n == k) else {
            if l.0
                .iter()
                .any(|(n, _)| strings::equal_fold(n.as_bytes(), k.as_bytes()))
            {
                found.fold = true;
            }
            continue;
        };
        match child {
            Child::Leaf => {}
            Child::Meta => r10_meta(&v, found),
            Child::Object(sub) => r10_object(&v, sub, found),
            Child::Array(sub) => {
                let mut arr = Decoder::new(&v, DecodeOpts::default());
                if arr.token() == Ok(Token::Delim('[')) {
                    while arr.more() {
                        let Ok(item) = arr.decode_raw() else {
                            break;
                        };
                        r10_object(&item, sub, found);
                    }
                }
            }
        }
    }
}

/// `_meta`'s one key the gate reads, folded or repeated.
fn r10_meta(raw: &[u8], found: &mut Found) {
    let key = mcpsdk::META_KEY_PROTOCOL_VERSION;
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    if dec.token() != Ok(Token::Delim('{')) {
        return;
    }
    let mut seen = false;
    while dec.more() {
        let Ok(Token::String(k)) = dec.token() else {
            return;
        };
        if k == key {
            found.dup |= seen;
            seen = true;
        } else if strings::equal_fold(k.as_bytes(), key.as_bytes()) {
            found.fold = true;
        }
        if dec.decode_raw().is_err() {
            return;
        }
    }
}

/// R5: the params object has a top-level key that `encoding/json` matches
/// to a checked field (`strings.EqualFold`) but that isn't spelled exactly
/// as the field, so the SDK's exact-key decode reads another value.
/// Anything that isn't one walkable object holds no decoy (Go's checks
/// above decided it).
fn has_decoy(params: &[u8], checked: &[&str]) -> bool {
    let mut dec = Decoder::new(params, DecodeOpts::default());
    if dec.token() != Ok(Token::Delim('{')) {
        return false;
    }
    while dec.more() {
        let Ok(Token::String(k)) = dec.token() else {
            return false;
        };
        if checked
            .iter()
            .any(|f| *f != k && strings::equal_fold(f.as_bytes(), k.as_bytes()))
        {
            return true;
        }
        if dec.decode_raw().is_err() {
            return false;
        }
    }
    false
}
