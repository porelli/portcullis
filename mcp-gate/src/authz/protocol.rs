//! protocol.go's `CheckProtocol` (§15.3), then the R5 decoy-key refusal
//! (PORTING "Reviewed exceptions", user ruling Q6).
//!
//! JSON modes (PORTING "JSON call sites"): the body through
//! [`mcpsdk::decode`] (segmentio), `InitializeVersion` / `Name` and the
//! `_meta` check through `encoding/json` ([`gocompat::json::Mode::Stdlib`]:
//! keys match case-insensitively, the last wins), the R5 key walk through
//! an `encoding/json` `Decoder`.

use gocompat::go_struct;
use gocompat::http::Header;
use gocompat::json::{self, DecodeOpts, Decoder, GoMap, RawMessage, Token};
use gocompat::strings;

use crate::config::SUPPORTED_PROTOCOLS;
use crate::mcpsdk;

/// The version whose requests carry `Mcp-Method` / `Mcp-Name`.
const VERSION_WITH_HEADERS: &str = "2026-07-28";

/// R5's message (a Rust-only refusal: pinned under tests/vectors/accepted/).
pub const DECOY_MESSAGE: &str =
    "request params hold a key that differs from a checked field only in letter case";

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
    /// R5: a case-folded decoy of a checked field (Rust only).
    DecoyKey,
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
            ProtoRefusal::DecoyKey => mcpsdk::CODE_INVALID_REQUEST,
        }
    }

    /// The JSON-RPC error message.
    pub fn message(&self) -> &'static str {
        match self {
            ProtoRefusal::Unsupported => "unsupported protocol version",
            ProtoRefusal::NotJsonRpc => "not a JSON-RPC message",
            ProtoRefusal::Mismatch(m) => m,
            ProtoRefusal::DecoyKey => DECOY_MESSAGE,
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
    Ok(ProtoInfo { version })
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
