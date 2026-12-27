//! go-sdk v1.9.1's param types as the gate decodes them (sdk.go's `Name`,
//! `InitializeVersion`, `CallParams`): `encoding/json`
//! ([`gocompat::json::Mode::Stdlib`]) into `CallToolParams`,
//! `GetPromptParams`, `ReadResourceParams`, `InitializeParams` and
//! `CallToolParamsRaw`, whose `InputResponseMap` has its own
//! `UnmarshalJSON` over go-sdk's `internal/json` (segmentio,
//! [`gocompat::json::Mode::Segmentio`]): the whole `InputResponse` tree
//! (`ListRootsResult`, `ElicitResult`, `CreateMessageWithToolsResult` with
//! its content union, `Annotations`) decodes here, because only an error
//! decides anything and Go's error is any error in that tree.
//!
//! Only error-or-not and the strings the gate reads (`name`, `uri`,
//! `protocolVersion`, the raw `arguments`) matter; every other field is
//! decoded for its errors and dropped.

use std::collections::BTreeMap;

use gocompat::go_struct;
use gocompat::json::{
    self, Any, DecodeError, GoDecode, GoElem, GoMap, Int64, Mode, RawMessage, SegDecoder, Slice,
    UnmarshalOpts, Unmarshaler,
};

/// go-sdk's `internal/json.Unmarshal` (segmentio, exact keys, depth 1000).
fn sdk_unmarshal<T: GoDecode>(data: &[u8], v: &mut T) -> Result<(), DecodeError> {
    json::unmarshal_opts(
        data,
        v,
        UnmarshalOpts {
            mode: Mode::Segmentio,
            use_number: false,
            max_depth: 0,
        },
    )
}

fn sdk_error(text: &str) -> DecodeError {
    DecodeError::Other(text.to_string())
}

/// A Go type only the segmentio tree decodes: the stdlib decode fails
/// closed (never reached: these types sit below a custom `UnmarshalJSON`).
fn stdlib_unreached(u: &mut Unmarshaler<'_>) {
    let mut raw = RawMessage::default();
    raw.decode_go(u);
    u.method_error("mcp-gate: segmentio-only type decoded by encoding/json".to_string());
}

/// Go `float64` under segmentio (`decodeFloat64`): `null` keeps the
/// value, a number must parse (`strconv.ParseFloat`: an overflow is an
/// error), anything else is a type error.
#[derive(Debug, Default)]
pub struct SegF64;

impl GoDecode for SegF64 {
    fn go_type() -> String {
        "float64".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        stdlib_unreached(u);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        let b = raw.bytes();
        if b == b"null" {
            return Ok(());
        }
        let first = b.first().copied().unwrap_or(b' ');
        if first != b'-' && !first.is_ascii_digit() {
            return Err(sdk_error(
                "json: cannot unmarshal into Go value of type float64",
            ));
        }
        // A valid JSON number (the parser checked it); Rust's parse is
        // correctly rounded like Go's ParseFloat, which fails only on ±Inf.
        let text = std::str::from_utf8(b).map_err(|_| sdk_error("json: bad number"))?;
        match text.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(()),
            _ => Err(sdk_error(
                "json: cannot unmarshal number into Go value of type float64",
            )),
        }
    }
}

/// Go `uint8` under segmentio (`decodeUint8` / `parseUint`): `null`
/// keeps it, else digits only (no sign, no fraction or exponent, no
/// leading zero) and at most 255.
fn seg_uint8(b: &[u8]) -> bool {
    if b == b"null" {
        return true;
    }
    if b.len() > 1 && b.first() == Some(&b'0') {
        return false;
    }
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut v: u32 = 0;
    for c in b {
        v = match v
            .checked_mul(10)
            .and_then(|x| x.checked_add(u32::from(c.wrapping_sub(b'0'))))
        {
            Some(x) => x,
            None => return false,
        };
        if v > 255 {
            return false;
        }
    }
    true
}

/// Go `[]byte` under segmentio (`decodeBytes`): `null`, a base64 string
/// (`StdEncoding.Decode`), or Go 1.7's array of `uint8`s.
#[derive(Debug, Default)]
pub struct SegBytes;

impl GoDecode for SegBytes {
    fn go_type() -> String {
        "[]uint8".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        stdlib_unreached(u);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        let b = raw.bytes();
        match b.first() {
            _ if b == b"null" => Ok(()),
            Some(b'"') => {
                let mut s = String::new();
                sdk_unmarshal(b, &mut s)?;
                gocompat::base64::std_decode(s.as_bytes())
                    .map(|_| ())
                    .map_err(|_| sdk_error("illegal base64 data"))
            }
            Some(b'[') => {
                let mut items: Slice<RawMessage> = Slice::nil();
                sdk_unmarshal(b, &mut items)?;
                if items.as_slice().iter().all(|i| seg_uint8(i.bytes())) {
                    Ok(())
                } else {
                    Err(sdk_error(
                        "json: cannot unmarshal into Go value of type uint8",
                    ))
                }
            }
            _ => Err(sdk_error(
                "json: cannot unmarshal into Go value of type []uint8",
            )),
        }
    }
}

go_struct! {
    decode:
    /// The empty capability structs (`struct{}`).
    #[derive(Debug, Default)]
    pub struct Empty: "struct {}", "" {}
}

go_struct! {
    decode:
    /// `Icon`.
    #[derive(Debug, Default)]
    pub struct Icon: "mcp.Icon", "Icon" {
        pub src: String => "src",
        pub mime_type: String => "mimeType,omitempty",
        pub sizes: Slice<String> => "sizes,omitempty",
        pub theme: String => "theme,omitempty",
    }
}

impl GoElem for Icon {
    const GO_SIZE: usize = 72;
    const GO_NOSCAN: bool = false;
}

go_struct! {
    decode:
    /// `Implementation`.
    #[derive(Debug, Default)]
    pub struct Implementation: "mcp.Implementation", "Implementation" {
        pub name: String => "name",
        pub title: String => "title,omitempty",
        pub description: String => "description,omitempty",
        pub version: String => "version",
        pub website_url: String => "websiteUrl,omitempty",
        pub icons: Slice<Icon> => "icons,omitempty",
    }
}

go_struct! {
    decode:
    /// `ClientCapabilities.Roots`.
    #[derive(Debug, Default)]
    pub struct Roots: "struct { ListChanged bool \"json:\\\"listChanged,omitempty\\\"\" }", "" {
        pub list_changed: bool => "listChanged,omitempty",
    }
}

go_struct! {
    decode:
    /// `SamplingCapabilities`.
    #[derive(Debug, Default)]
    pub struct Sampling: "mcp.SamplingCapabilities", "SamplingCapabilities" {
        pub context: Option<Empty> => "context,omitempty",
        pub tools: Option<Empty> => "tools,omitempty",
    }
}

go_struct! {
    decode:
    /// `ElicitationCapabilities`.
    #[derive(Debug, Default)]
    pub struct Elicitation: "mcp.ElicitationCapabilities", "ElicitationCapabilities" {
        pub form: Option<Empty> => "form,omitempty",
        pub url: Option<Empty> => "url,omitempty",
    }
}

go_struct! {
    decode:
    /// `ClientCapabilities` (`RootsV2` is `json:"-"`).
    #[derive(Debug, Default)]
    pub struct ClientCapabilities: "mcp.ClientCapabilities", "ClientCapabilities" {
        pub experimental: GoMap<Any> => "experimental,omitempty",
        pub extensions: GoMap<Any> => "extensions,omitempty",
        pub roots: Roots => "roots,omitempty",
        pub sampling: Option<Sampling> => "sampling,omitempty",
        pub elicitation: Option<Elicitation> => "elicitation,omitempty",
    }
}

go_struct! {
    decode:
    /// `InitializeParams`.
    #[derive(Debug, Default)]
    pub struct InitializeParams: "mcp.InitializeParams", "InitializeParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub capabilities: Option<ClientCapabilities> => "capabilities",
        pub client_info: Option<Implementation> => "clientInfo",
        pub protocol_version: String => "protocolVersion",
    }
}

/// `InputResponseMap` (`map[string]InputResponse`) with go-sdk's
/// `UnmarshalJSON`: segmentio into `map[string]json.RawMessage`, then
/// each value through `unmarshalInputResponse`.
#[derive(Debug, Default)]
pub struct InputResponseMap;

impl GoDecode for InputResponseMap {
    fn go_type() -> String {
        "mcp.InputResponseMap".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        if let Err(e) = input_response_map(raw.bytes()) {
            u.method_error(e.text());
        }
    }
    /// The server's decode (Task 14: go-sdk's `internal/json` reaches the
    /// same `UnmarshalJSON` with the value's bytes).
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        input_response_map(raw.bytes())
    }
}

fn input_response_map(data: &[u8]) -> Result<(), DecodeError> {
    let mut m: GoMap<RawMessage> = GoMap(None);
    sdk_unmarshal(data, &mut m)?;
    if let Some(m) = &m.0 {
        for v in m.values() {
            input_response(v.bytes())?;
        }
    }
    Ok(())
}

go_struct! {
    decode:
    /// `unmarshalInputResponse`'s probe.
    #[derive(Debug, Default)]
    struct Probe: "struct { Action json.RawMessage \"json:\\\"action\\\"\"; Role json.RawMessage \"json:\\\"role\\\"\"; Roots json.RawMessage \"json:\\\"roots\\\"\" }", "" {
        action: RawMessage => "action",
        role: RawMessage => "role",
        roots: RawMessage => "roots",
    }
}

go_struct! {
    decode:
    /// `Root`.
    #[derive(Debug, Default)]
    struct Root: "mcp.Root", "Root" {
        meta: GoMap<Any> => "_meta,omitempty",
        name: String => "name,omitempty",
        uri: String => "uri",
    }
}

go_struct! {
    decode:
    /// `ListRootsResult`.
    #[derive(Debug, Default)]
    struct ListRootsResult: "mcp.ListRootsResult", "ListRootsResult" {
        meta: GoMap<Any> => "_meta,omitempty",
        roots: Slice<Option<Root>> => "roots",
    }
}

go_struct! {
    decode:
    /// `ElicitResult`.
    #[derive(Debug, Default)]
    struct ElicitResult: "mcp.ElicitResult", "ElicitResult" {
        meta: GoMap<Any> => "_meta,omitempty",
        action: String => "action",
        content: GoMap<Any> => "content,omitempty",
    }
}

go_struct! {
    decode:
    /// `CreateMessageWithToolsResult.UnmarshalJSON`'s wire: the embedded
    /// result's fields, its `content` shadowed by the raw one.
    #[derive(Debug, Default)]
    struct CreateMessageWire: "struct { mcp.result; Content json.RawMessage \"json:\\\"content\\\"\" }", "" {
        meta: GoMap<Any> => "_meta,omitempty",
        content: RawMessage => "content",
        model: String => "model",
        role: String => "role",
        stop_reason: String => "stopReason,omitempty",
    }
}

/// `unmarshalInputResponse`: the probe decides the type; no key is an
/// error.
fn input_response(data: &[u8]) -> Result<(), DecodeError> {
    let mut probe = Probe::default();
    sdk_unmarshal(data, &mut probe)?;
    if probe.roots.0.is_some() {
        let mut p = ListRootsResult::default();
        return sdk_unmarshal(data, &mut p);
    }
    if probe.action.0.is_some() {
        let mut p = ElicitResult::default();
        return sdk_unmarshal(data, &mut p);
    }
    if probe.role.0.is_some() {
        let mut wire = CreateMessageWire::default();
        sdk_unmarshal(data, &mut wire)?;
        return unmarshal_content(wire.content.0.as_deref(), Allow::Sampling);
    }
    Err(sdk_error(
        "cannot determine InputResponse type: expected \"action\", \"role\", or \"roots\" key",
    ))
}

/// One downstream input response, typed as `unmarshalInputResponse` types
/// it (the bridge forwards only elicitation answers).
pub enum InputResponse {
    /// `*ElicitResult` (the probe found `action` and no `roots`).
    Elicit(super::protocol::ElicitResult),
    /// `*ListRootsResult` or `*CreateMessageWithToolsResult`.
    Other,
}

impl std::fmt::Debug for InputResponse {
    // An elicitation answer is what the person typed: only its action.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputResponse::Elicit(e) => {
                write!(f, "Elicit(action {:?}, content redacted)", e.action)
            }
            InputResponse::Other => f.write_str("Other"),
        }
    }
}

go_struct! {
    decode:
    /// The params' `inputResponses` member alone.
    #[derive(Debug, Default)]
    struct InputResponsesProbe: "struct { InputResponses json.RawMessage \"json:\\\"inputResponses,omitempty\\\"\" }", "" {
        input_responses: RawMessage => "inputResponses,omitempty",
    }
}

/// `CallToolParamsRaw.InputResponses` with its values (the request's
/// params already passed the server's decode of the whole tree, so an
/// error here is the same one Go's decode would have refused). Absent or
/// empty = an empty map (Go: nil or empty; both omitted when forwarded,
/// both of length 0).
pub fn input_responses(params: &[u8]) -> Result<BTreeMap<String, InputResponse>, DecodeError> {
    let mut probe = InputResponsesProbe::default();
    sdk_unmarshal(params, &mut probe)?;
    let mut out = BTreeMap::new();
    let Some(raw) = probe.input_responses.0.as_deref() else {
        return Ok(out);
    };
    let mut m: GoMap<RawMessage> = GoMap(None);
    sdk_unmarshal(raw, &mut m)?;
    for (k, v) in m.0.into_iter().flatten() {
        input_response(v.bytes())?;
        let mut p = Probe::default();
        sdk_unmarshal(v.bytes(), &mut p)?;
        let r = if p.roots.0.is_none() && p.action.0.is_some() {
            let mut e = super::protocol::ElicitResult::default();
            sdk_unmarshal(v.bytes(), &mut e)?;
            InputResponse::Elicit(e)
        } else {
            InputResponse::Other
        };
        out.insert(k, r);
    }
    Ok(out)
}

/// The content types a list allows (`createMessageWithToolsResultAllow`,
/// tool_result's nested allow).
#[derive(Debug, Clone, Copy)]
enum Allow {
    Sampling,
    ToolResult,
}

impl Allow {
    fn allows(self, t: &str) -> bool {
        match self {
            Allow::Sampling => matches!(t, "text" | "image" | "audio" | "tool_use"),
            Allow::ToolResult => {
                matches!(t, "text" | "image" | "audio" | "resource_link" | "resource")
            }
        }
    }
}

/// `Annotations` with its `UnmarshalJSON` (segmentio into its wire).
#[derive(Debug, Default)]
struct Annotations;

go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct AnnotationsWire: "struct { Audience []mcp.Role; LastModified string; Priority *float64 }", "" {
        audience: Slice<String> => "audience,omitempty",
        last_modified: String => "lastModified,omitempty",
        priority: Option<SegF64> => "priority,omitempty",
    }
}

impl GoDecode for Annotations {
    fn go_type() -> String {
        "mcp.Annotations".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        stdlib_unreached(u);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        let mut w = AnnotationsWire::default();
        sdk_unmarshal(raw.bytes(), &mut w)
    }
}

go_struct! {
    decode:
    /// `ResourceContents`.
    #[derive(Debug, Default)]
    struct ResourceContents: "mcp.ResourceContents", "ResourceContents" {
        uri: String => "uri",
        mime_type: String => "mimeType,omitempty",
        text: String => "text,omitempty",
        blob: SegBytes => "blob,omitzero",
        meta: GoMap<Any> => "_meta,omitempty",
    }
}

go_struct! {
    decode:
    /// `wireContent` (content.go): the union of every content block.
    #[derive(Debug, Default)]
    struct WireContent: "mcp.wireContent", "wireContent" {
        typ: String => "type",
        text: String => "text,omitempty",
        mime_type: String => "mimeType,omitempty",
        data: SegBytes => "data,omitempty",
        resource: Option<ResourceContents> => "resource,omitempty",
        uri: String => "uri,omitempty",
        name: String => "name,omitempty",
        title: String => "title,omitempty",
        description: String => "description,omitempty",
        size: Option<Int64> => "size,omitempty",
        meta: GoMap<Any> => "_meta,omitempty",
        annotations: Option<Annotations> => "annotations,omitempty",
        icons: Slice<Icon> => "icons,omitempty",
        id: String => "id,omitempty",
        input: GoMap<Any> => "input,omitempty",
        tool_use_id: String => "toolUseId,omitempty",
        nested: Slice<Option<WireContent>> => "content,omitempty",
        structured: Any => "structuredContent,omitempty",
        is_error: bool => "isError,omitempty",
    }
}

/// `unmarshalContent`: `null` or nothing is an error; an array of blocks,
/// else one block.
fn unmarshal_content(raw: Option<&[u8]>, allow: Allow) -> Result<(), DecodeError> {
    let raw = match raw {
        None | Some(b"null") | Some(b"") => return Err(sdk_error("nil content")),
        Some(r) => r,
    };
    let mut wires: Slice<Option<WireContent>> = Slice::nil();
    if sdk_unmarshal(raw, &mut wires).is_ok() {
        return contents_from_wire(wires.as_slice(), allow);
    }
    let mut wire = WireContent::default();
    sdk_unmarshal(raw, &mut wire)?;
    content_from_wire(Some(&wire), allow)
}

fn contents_from_wire(wires: &[Option<WireContent>], allow: Allow) -> Result<(), DecodeError> {
    for w in wires {
        content_from_wire(w.as_ref(), allow)?;
    }
    Ok(())
}

/// `contentFromWire`: a nil block, a type the list doesn't allow or an
/// unknown type is an error; a tool_result's nested blocks are checked.
fn content_from_wire(wire: Option<&WireContent>, allow: Allow) -> Result<(), DecodeError> {
    let wire = wire.ok_or_else(|| sdk_error("nil content"))?;
    if !allow.allows(&wire.typ) {
        return Err(sdk_error("invalid content type"));
    }
    match wire.typ.as_str() {
        "text" | "image" | "audio" | "resource_link" | "resource" | "tool_use" => Ok(()),
        "tool_result" => {
            if wire.nested.is_nil() {
                return Ok(());
            }
            contents_from_wire(wire.nested.as_slice(), Allow::ToolResult)
        }
        _ => Err(sdk_error("unrecognized content type")),
    }
}

impl GoElem for WireContent {
    const GO_SIZE: usize = 8;
    const GO_NOSCAN: bool = false;
}

go_struct! {
    decode:
    /// `CallToolParams`.
    #[derive(Debug, Default)]
    pub struct CallToolParams: "mcp.CallToolParams", "CallToolParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub name: String => "name",
        pub arguments: Any => "arguments,omitempty",
        pub input_responses: InputResponseMap => "inputResponses,omitempty",
        pub request_state: String => "requestState,omitempty",
    }
}

go_struct! {
    decode:
    /// `CallToolParamsRaw`.
    #[derive(Debug, Default)]
    pub struct CallToolParamsRaw: "mcp.CallToolParamsRaw", "CallToolParamsRaw" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub name: String => "name",
        pub arguments: RawMessage => "arguments,omitempty",
        pub input_responses: InputResponseMap => "inputResponses,omitempty",
        pub request_state: String => "requestState,omitempty",
    }
}

go_struct! {
    decode:
    /// `GetPromptParams`.
    #[derive(Debug, Default)]
    pub struct GetPromptParams: "mcp.GetPromptParams", "GetPromptParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub arguments: GoMap<String> => "arguments,omitempty",
        pub name: String => "name",
        pub input_responses: InputResponseMap => "inputResponses,omitempty",
        pub request_state: String => "requestState,omitempty",
    }
}

go_struct! {
    decode:
    /// `ReadResourceParams`.
    #[derive(Debug, Default)]
    pub struct ReadResourceParams: "mcp.ReadResourceParams", "ReadResourceParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub uri: String => "uri",
        pub input_responses: InputResponseMap => "inputResponses,omitempty",
        pub request_state: String => "requestState,omitempty",
    }
}

/// The JSON names of `CallToolParamsRaw`'s fields (sdk.go's `callFields`).
pub const CALL_FIELDS: &[&str] = &[
    "_meta",
    "name",
    "arguments",
    "inputResponses",
    "requestState",
];
