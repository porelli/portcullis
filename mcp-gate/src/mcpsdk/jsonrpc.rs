//! go-sdk v1.9.1's JSON-RPC 2.0 messages (`internal/jsonrpc2/messages.go`,
//! `wire.go`; exported as the `jsonrpc` package): [`decode_message`] is
//! `DecodeMessage`, [`encode`] is `EncodeMessage`, [`Id`] is `ID`.
//!
//! JSON modes (PORTING "JSON call sites"): the decode is go-sdk's
//! `internal/json.UnmarshalUseNumber` (segmentio, exact keys, the first
//! value only, depth 1000) into `wireDecode`, then `internal/json.Unmarshal`
//! (segmentio) for the method string; the encode is go-sdk's `jsonMarshal`
//! (`encoding/json` with `SetEscapeHTML(false)`: `<`, `>`, `&` written as
//! they are, U+2028 / U+2029 escaped; a raw value compacted).
//!
//! Go's error texts are kept ([`JsonRpcError::text`]): the streamable
//! server answers a malformed POST body with `malformed payload: <text>`.

use gocompat::go_struct;
use gocompat::json::{
    self, Any, Encoder, GoEncode, Mode, Number, RawMessage, UnmarshalOpts, Value,
};

/// A request id (`jsonrpc2.ID`): absent / null, a string, or an int64.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum Id {
    /// `ID{}`: a notification's (or an invalid) id.
    #[default]
    None,
    /// `StringID`.
    Str(String),
    /// `Int64ID`.
    Int(i64),
}

impl Id {
    /// `IsValid`.
    pub fn is_valid(&self) -> bool {
        !matches!(self, Id::None)
    }
}

/// `WireError`: a response's error object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireError {
    /// `code`.
    pub code: i64,
    /// `message`.
    pub message: String,
    /// `data` (raw JSON; `None` or empty = omitted).
    pub data: Option<Vec<u8>>,
}

/// One JSON-RPC message (`jsonrpc.Message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// `*Request`: a call (valid id) or a notification.
    Request {
        /// `ID`.
        id: Id,
        /// `Method` (may be empty: a present `"method":""`).
        method: String,
        /// `Params` (raw; `None` = absent).
        params: Option<Vec<u8>>,
    },
    /// `*Response`.
    Response {
        /// `ID` (always valid when decoded).
        id: Id,
        /// `Result` (raw; `None` = absent).
        result: Option<Vec<u8>>,
        /// `Error`.
        error: Option<WireError>,
    },
}

/// Why `DecodeMessage` refused: Go's `err.Error()`, and the text the gate
/// logs for it (E10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcError {
    text: String,
    log: String,
}

/// `DecodeMessage`'s wrap of a decoder error.
const UNMARSHAL_PREFIX: &str = "unmarshaling jsonrpc message: ";

impl JsonRpcError {
    /// A jsonrpc2 text with no upstream fragment: logged as it is.
    fn sdk(text: String) -> JsonRpcError {
        JsonRpcError {
            log: text.clone(),
            text,
        }
    }

    /// A jsonrpc2 text quoting an upstream fragment: `make(q)` with Go's
    /// `%q` of the whole fragment is Go's text; with the fragment clipped
    /// (`protocol::quote_clipped`) it is the log text.
    fn quoting(fragment: &str, make: impl Fn(&str) -> String) -> JsonRpcError {
        JsonRpcError {
            text: make(&gocompat::strconv::quote(fragment)),
            log: make(&crate::mcpsdk::protocol::quote_clipped(fragment)),
        }
    }

    fn decoder(e: &gocompat::json::DecodeError) -> JsonRpcError {
        JsonRpcError {
            text: format!("{UNMARSHAL_PREFIX}{}", e.text()),
            log: format!(
                "{UNMARSHAL_PREFIX}{}",
                crate::mcpsdk::protocol::DECODER_TEXT_WITHHELD
            ),
        }
    }

    /// Go's error text.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// E10: the text the gate logs. jsonrpc2's own texts in Go's words,
    /// an upstream fragment they quote (the version tag, a numeric id)
    /// clipped to `protocol::LOG_FRAGMENT_MAX` bytes; a decoder's text
    /// (which can quote the upstream's bytes) replaced by
    /// [`crate::mcpsdk::protocol::DECODER_TEXT_WITHHELD`] after Go's
    /// `unmarshaling jsonrpc message: `.
    pub fn log_text(&self) -> String {
        self.log.clone()
    }
}

impl std::fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for JsonRpcError {}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct WireErrorDecode: "jsonrpc2.WireError", "WireError" {
        code: json::Int64 => "code",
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
        error: Option<WireErrorDecode> => "error,omitempty",
    }
}

const WIRE_VERSION: &str = "2.0";

fn seg(use_number: bool) -> UnmarshalOpts {
    UnmarshalOpts {
        mode: Mode::Segmentio,
        use_number,
        max_depth: 0,
    }
}

/// Go `int64(f)` for a finite float64: truncation toward zero; outside
/// int64 Go's result is the build architecture's (the spec leaves it to
/// the implementation): amd64's CVTTSD2SQ gives the "integer indefinite"
/// MinInt64, arm64's FCVTZS saturates. Rust follows the target it is
/// built for, so each image answers as the Go image of its architecture
/// did (PORTING "JSON call sites", MakeID).
fn go_int64_of_f64(f: f64) -> i64 {
    // 2^63 exactly as a float64.
    const TWO63: f64 = 9_223_372_036_854_775_808.0;
    if f >= TWO63 {
        return if cfg!(target_arch = "aarch64") {
            i64::MAX
        } else {
            i64::MIN
        };
    }
    if f < -TWO63 {
        return i64::MIN;
    }
    let t = f.trunc();
    // In range: the conversion is exact for the truncated value; format
    // and parse it (no `as` cast).
    format!("{t:.0}").parse::<i64>().unwrap_or(i64::MIN)
}

/// Go's `%T` of an `any` decoded by segmentio with `UseNumber`.
fn go_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "<nil>",
        Value::Bool(_) => "bool",
        Value::Number(_) => "json.Number",
        Value::String(_) => "string",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
    }
}

/// `MakeID` on the decoded `any` (also the canceller's).
pub(crate) fn make_id(v: &Value) -> Result<Id, JsonRpcError> {
    match v {
        Value::Null => Ok(Id::None),
        Value::String(s) => Ok(Id::Str(s.clone())),
        Value::Number(n) => number_id(n),
        other => Err(JsonRpcError::sdk(format!(
            "parse error: invalid ID type {}",
            go_type_name(other)
        ))),
    }
}

fn number_id(n: &Number) -> Result<Id, JsonRpcError> {
    if let Ok(i) = n.int64() {
        return Ok(Id::Int(i));
    }
    // json.Number.Float64 = strconv.ParseFloat(s, 64): an overflow is an
    // error (±Inf), an underflow isn't.
    match n.as_str().parse::<f64>() {
        Ok(f) if f.is_finite() => Ok(Id::Int(go_int64_of_f64(f))),
        _ => Err(JsonRpcError::quoting(n.as_str(), |q| {
            format!("parse error: invalid numeric ID {q}")
        })),
    }
}

/// `DecodeMessage`: one message (no batch).
pub fn decode_message(data: &[u8]) -> Result<Message, JsonRpcError> {
    let mut msg = WireDecode::default();
    json::unmarshal_opts(data, &mut msg, seg(true)).map_err(|e| JsonRpcError::decoder(&e))?;
    if msg.version_tag != WIRE_VERSION {
        return Err(JsonRpcError::quoting(&msg.version_tag, |q| {
            format!(
                "invalid message version tag {q}; expected {}",
                gocompat::strconv::quote(WIRE_VERSION)
            )
        }));
    }
    let id = make_id(&msg.id.0)?;
    if let Some(m) = msg.method.0.as_deref().filter(|m| !m.is_empty()) {
        let mut method = String::new();
        json::unmarshal_opts(m, &mut method, seg(false)).map_err(|e| JsonRpcError::decoder(&e))?;
        return Ok(Message::Request {
            id,
            method,
            params: msg.params.0,
        });
    }
    if !id.is_valid() {
        return Err(JsonRpcError::sdk("invalid request".to_string()));
    }
    Ok(Message::Response {
        id,
        result: msg.result.0,
        error: msg.error.map(|e| WireError {
            code: e.code.0,
            message: e.message,
            data: e.data.0,
        }),
    })
}

/// `readBatch` (transport.go:861): a JSON array of messages, else one
/// message; `(messages, is_batch)`.
pub fn read_batch(data: &[u8]) -> Result<(Vec<Message>, bool), JsonRpcError> {
    let mut raw: json::Slice<RawMessage> = json::Slice::nil();
    if json::unmarshal_opts(data, &mut raw, seg(false)).is_ok() {
        if raw.is_empty() {
            return Err(JsonRpcError::sdk("empty batch".to_string()));
        }
        let mut out = Vec::with_capacity(raw.len());
        for m in raw.as_slice() {
            out.push(decode_message(m.bytes())?);
        }
        return Ok((out, true));
    }
    decode_message(data).map(|m| (vec![m], false))
}

/// A raw value under `omitempty` (empty = omitted).
/// A borrowed raw value, written as a `json.RawMessage` (Task 22 round
/// 5: without copying it first).
pub(crate) struct Raw<'a>(pub(crate) &'a [u8]);

impl GoEncode for Raw<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.raw_value(self.0);
    }
    fn is_empty_go(&self) -> bool {
        self.0.is_empty()
    }
}

impl GoEncode for Id {
    fn encode_go(&self, e: &mut Encoder) {
        match self {
            Id::None => e.null(),
            Id::Str(s) => s.encode_go(e),
            Id::Int(i) => i.encode_go(e),
        }
    }
    fn is_empty_go(&self) -> bool {
        !self.is_valid()
    }
}

impl GoEncode for WireError {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "code", &self.code);
        e.field(&mut first, "message", &self.message);
        e.field(
            &mut first,
            "data,omitempty",
            &Raw(self.data.as_deref().unwrap_or_default()),
        );
        e.end_object();
    }
}

/// `wireCombined`, field by field.
impl GoEncode for Message {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "jsonrpc", WIRE_VERSION);
        match self {
            Message::Request { id, method, params } => {
                e.field(&mut first, "id,omitempty", id);
                e.field(&mut first, "method,omitempty", method);
                e.field(
                    &mut first,
                    "params,omitempty",
                    &Raw(params.as_deref().unwrap_or_default()),
                );
            }
            Message::Response { id, result, error } => {
                e.field(&mut first, "id,omitempty", id);
                e.field(
                    &mut first,
                    "result,omitempty",
                    &Raw(result.as_deref().unwrap_or_default()),
                );
                e.field(&mut first, "error,omitempty", error);
            }
        }
        e.end_object();
    }
}

/// `EncodeMessage`. A raw part must be one valid JSON value (Go's encode
/// fails on anything else; every raw part here was decoded or encoded by
/// this crate).
pub fn encode(msg: &Message) -> Vec<u8> {
    json::marshal_no_html(msg)
}

/// `NewResponse(id, result, nil)` + `EncodeMessage` for a result value
/// (go-sdk's `marshalToRaw`: the same encoder).
pub fn response<T: GoEncode + ?Sized>(id: Id, result: &T) -> Message {
    Message::Response {
        id,
        result: Some(json::marshal_no_html(result)),
        error: None,
    }
}
