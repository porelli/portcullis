//! internal/mcpsdk/sdk.go: `Decode` (go-sdk's `jsonrpc.DecodeMessage`),
//! `Name`, `InitializeVersion` and `CallParams` with `uniqueFoldedKeys`.
//!
//! JSON modes (PORTING "JSON call sites"): `Decode` is go-sdk's
//! `internal/json.UnmarshalUseNumber` (segmentio) into `wireDecode`, then
//! segmentio for the method string; `Name`, `InitializeVersion` and
//! `CallParams` are `encoding/json` into go-sdk's param types (whose
//! `inputResponses` decode with segmentio, [`super::params`]);
//! `uniqueFoldedKeys` is an `encoding/json` `Decoder` token walk.

use std::collections::BTreeSet;

use gocompat::go_struct;
use gocompat::json::{
    self, Any, DecodeError, DecodeOpts, Decoder, Mode, RawMessage, Token, UnmarshalOpts, Value,
};
use gocompat::strings;

use super::params::{
    CallToolParams, CallToolParamsRaw, GetPromptParams, InitializeParams, ReadResourceParams,
    CALL_FIELDS,
};

/// JSON-RPC's parse error.
pub const CODE_PARSE_ERROR: i64 = -32700;
/// JSON-RPC's invalid request.
pub const CODE_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC's invalid params.
pub const CODE_INVALID_PARAMS: i64 = -32602;
/// go-sdk's `CodeHeaderMismatch`.
pub const CODE_HEADER_MISMATCH: i64 = -32020;
/// go-sdk's `CodeUnsupportedProtocolVersion`.
pub const CODE_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// go-sdk's `MetaKeyProtocolVersion`.
pub const META_KEY_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// A decoded JSON-RPC message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// A request or notification (has a method).
    pub is_request: bool,
    /// Requests only.
    pub method: String,
    /// Requests only; `None` = absent.
    pub params: Option<Vec<u8>>,
}

/// Why a body isn't one message (the text is never shown to a client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeFailed;

go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct WireError: "jsonrpc2.WireError", "WireError" {
        code: i64 => "code",
        message: String => "message",
        data: RawMessage => "data,omitempty",
    }
}

go_struct! {
    decode:
    /// jsonrpc2's `wireDecode`.
    #[derive(Debug, Default)]
    struct WireDecode: "jsonrpc2.wireDecode", "wireDecode" {
        version_tag: String => "jsonrpc",
        id: Any => "id,omitempty",
        method: RawMessage => "method",
        params: RawMessage => "params,omitempty",
        result: RawMessage => "result,omitempty",
        error: Option<WireError> => "error,omitempty",
    }
}

fn seg(use_number: bool) -> UnmarshalOpts {
    UnmarshalOpts {
        mode: Mode::Segmentio,
        use_number,
        max_depth: 0,
    }
}

/// jsonrpc2's `MakeID`: absent / null, a string, or a number that is an
/// int64 or a finite float64; `Some(valid)`.
fn make_id(v: &Value) -> Result<bool, DecodeFailed> {
    match v {
        Value::Null => Ok(false),
        Value::String(_) => Ok(true),
        Value::Number(n) => {
            if n.int64().is_ok() {
                return Ok(true);
            }
            match n.as_str().parse::<f64>() {
                Ok(f) if f.is_finite() => Ok(true),
                _ => Err(DecodeFailed),
            }
        }
        _ => Err(DecodeFailed),
    }
}

/// `Decode`: one JSON-RPC message (no batches) with the SDK's codec.
pub fn decode(body: &[u8]) -> Result<Message, DecodeFailed> {
    let mut msg = WireDecode::default();
    json::unmarshal_opts(body, &mut msg, seg(true)).map_err(|_| DecodeFailed)?;
    if msg.version_tag != "2.0" {
        return Err(DecodeFailed);
    }
    let id_valid = make_id(&msg.id.0)?;
    if let Some(m) = msg.method.0.as_deref().filter(|m| !m.is_empty()) {
        let mut method = String::new();
        json::unmarshal_opts(m, &mut method, seg(false)).map_err(|_| DecodeFailed)?;
        return Ok(Message {
            is_request: true,
            method,
            params: msg.params.0,
        });
    }
    if !id_valid {
        return Err(DecodeFailed);
    }
    Ok(Message::default())
}

fn stdlib<T: json::GoDecode>(params: Option<&[u8]>, v: &mut T) -> Result<(), DecodeError> {
    json::unmarshal_bytes(params.unwrap_or_default(), v)
}

/// The body's `Mcp-Name` (`Name`): the tool or prompt name, or the
/// resource URI; `Ok(None)` for other methods.
pub fn name(method: &str, params: Option<&[u8]>) -> Result<Option<String>, DecodeError> {
    match method {
        "tools/call" => {
            let mut p = CallToolParams::default();
            stdlib(params, &mut p).map(|()| Some(p.name))
        }
        "prompts/get" => {
            let mut p = GetPromptParams::default();
            stdlib(params, &mut p).map(|()| Some(p.name))
        }
        "resources/read" => {
            let mut p = ReadResourceParams::default();
            stdlib(params, &mut p).map(|()| Some(p.uri))
        }
        _ => Ok(None),
    }
}

/// `InitializeVersion`: an initialize request's protocolVersion.
pub fn initialize_version(params: Option<&[u8]>) -> Result<String, DecodeError> {
    let mut p = InitializeParams::default();
    stdlib(params, &mut p).map(|()| p.protocol_version)
}

/// Why `CallParams` refused (never shown beyond the fixed message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallParamsError;

/// `CallParams`: tools/call params decoded as the SDK's server does
/// (`CallToolParamsRaw`), after refusing an object whose keys repeat after
/// case folding or spell a field differently: `(name, raw arguments)`,
/// `None` = arguments absent.
pub fn call_params(params: Option<&[u8]>) -> Result<(String, Option<Vec<u8>>), CallParamsError> {
    let data = params.unwrap_or_default();
    unique_folded_keys(data)?;
    let mut p = CallToolParamsRaw::default();
    json::unmarshal_bytes(data, &mut p).map_err(|_| CallParamsError)?;
    Ok((p.name, p.arguments.0))
}

/// `uniqueFoldedKeys`: one object, keys distinct after `strings.ToLower`,
/// a key folding to a `CallToolParamsRaw` field spelled exactly.
fn unique_folded_keys(b: &[u8]) -> Result<(), CallParamsError> {
    let mut dec = Decoder::new(b, DecodeOpts::default());
    if dec.token() != Ok(Token::Delim('{')) {
        return Err(CallParamsError);
    }
    // A set, as Go's map: linear in the keys.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while dec.more() {
        let k = match dec.token() {
            Ok(Token::String(k)) => k,
            _ => return Err(CallParamsError),
        };
        let f = strings::to_lower_str(&k);
        if seen.contains(&f) {
            return Err(CallParamsError);
        }
        if CALL_FIELDS
            .iter()
            .any(|c| strings::to_lower_str(c) == f && *c != k)
        {
            return Err(CallParamsError);
        }
        seen.insert(f);
        if dec.decode_raw().is_err() {
            return Err(CallParamsError);
        }
    }
    if dec.token().is_err() {
        return Err(CallParamsError);
    }
    Ok(())
}
