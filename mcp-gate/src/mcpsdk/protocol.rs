//! go-sdk v1.9.1's protocol types (`mcp/protocol.go`, `mcp/content.go`)
//! as the gate relays them: an upstream's result decoded the way go-sdk's
//! client decodes it, then encoded the way go-sdk's server writes it.
//!
//! Decode (M9, MG4): the client decodes a result with go-sdk's
//! `internal/json` (`conn.go:446`'s `json.Unmarshal(ac.response.Result,
//! result)`: segmentio, exact keys, depth 1000, [`sdk_unmarshal`]);
//! `CallToolResult`, `GetPromptResult`, `ReadResourceResult`,
//! `PromptMessage`, `Annotations` and `InputRequestMap` have their own
//! `UnmarshalJSON`, also over `internal/json`, and everything under them
//! decodes that way (Task 15 fix round 1: Task 13 had the plain structs
//! and the syntax check on stdlib `encoding/json`, which only its
//! generator used). An
//! `any` holds a float64 ([`GoAny`]: numbers rewritten with Go's float64
//! formatting) except `CallToolResult.structuredContent`
//! (`UnmarshalUseNumber`: the literal kept).
//!
//! Encode: the server marshals a result with HTML escaping off
//! (`marshalToRaw`), so `<`, `>`, `&` go out as they are, except inside a
//! type whose `MarshalJSON` calls `json.Marshal` (every [`Content`],
//! [`Annotations`], [`ToolAnnotations`], [`ResourceContents`],
//! [`InputRequestMap`], and the whole [`CallToolResult`],
//! [`GetPromptResult`] and [`ReadResourceResult`]): those subtrees are
//! HTML-escaped ([`Encoder::marshal_nested`]). Field order and
//! `omitempty` are Go's, embedded structs flattened in Go's order.
//!
//! Pinned by `tests/vectors/oracle/protocol_encode.json.gz`
//! (`internal/mcpsdk/oracle_wire_test.go`): every case is a result body
//! Go decodes (or refuses) and the server's encoded answer.
//!
//! A `sampling/createMessage` input request decodes into
//! [`CreateMessageWithToolsParams`] and its content tree, and re-encodes,
//! as go-sdk's do: Go's bridge relays a tools/call result whole when its
//! `resultType` isn't `input_required` (R11 withdrawn; R12 refuses such a
//! mislabelled result, [`CallToolResult::mislabelled_input`], Tasks 17 /
//! 18).
//!
//! Error texts: [`upstream_log_text`] is the text the gate logs for a
//! result that doesn't decode (PORTING.md E10): go-sdk's own texts as
//! they are, any text the JSON decoder makes replaced by
//! [`DECODER_TEXT_WITHHELD`].

use std::collections::BTreeMap;

use gocompat::go_struct;
use gocompat::json::{
    self, format_float64, Any, DecodeError, Encoder, GoDecode, GoElem, GoEncode, GoMap, Int64,
    Mode, Number, RawMessage, SegDecoder, Slice, UnmarshalOpts, Unmarshaler, Value,
};

/// go-sdk's `internal/json.Unmarshal` (segmentio, exact keys, depth 1000).
pub fn sdk_unmarshal<T: GoDecode>(data: &[u8], v: &mut T) -> Result<(), DecodeError> {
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

/// E10: what the gate logs in place of a text the JSON decoder made (Go's
/// would echo upstream bytes: tool results, prompts, resources).
pub const DECODER_TEXT_WITHHELD: &str =
    "mcp-gate: the upstream's JSON doesn't decode (the decoder's text is not logged)";

/// go-sdk's own decode texts (content.go, protocol.go), each logged as it
/// is; `tool_result nested content: ` wraps another error.
const SDK_TEXT_PREFIXES: &[&str] = &[
    "invalid content type ",
    "unrecognized content type ",
    "unsupported InputRequest method: ",
];
const SDK_NESTED_PREFIX: &str = "tool_result nested content: ";

/// E10: the most bytes of one upstream fragment (a quoted value inside
/// go-sdk's or jsonrpc2's own text) the log line keeps.
pub const LOG_FRAGMENT_MAX: usize = 256;

/// `s` cut to at most [`LOG_FRAGMENT_MAX`] bytes, at a character
/// boundary.
fn clip_fragment(s: &str) -> &str {
    let end = s
        .char_indices()
        .map(|(i, c)| i.saturating_add(c.len_utf8()))
        .take_while(|e| *e <= LOG_FRAGMENT_MAX)
        .last()
        .unwrap_or(0);
    s.get(..end).unwrap_or("")
}

/// E10: Go's `%q` of an upstream fragment, the fragment clipped first
/// ([`LOG_FRAGMENT_MAX`]).
pub fn quote_clipped(s: &str) -> String {
    gocompat::strconv::quote(clip_fragment(s))
}

fn hex_char(it: &mut std::str::Chars<'_>, n: usize) -> Option<char> {
    let mut v: u32 = 0;
    for _ in 0..n {
        let d = it.next()?.to_digit(16)?;
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    char::from_u32(v)
}

/// The string `strconv::quote` made `q` from; `None` for anything else
/// (the caller checks the round trip).
fn go_unquote(q: &str) -> Option<String> {
    let inner = q.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        match c {
            '"' => return None,
            '\\' => out.push(match it.next()? {
                'a' => '\u{7}',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\u{b}',
                '\\' => '\\',
                '"' => '"',
                'x' => hex_char(&mut it, 2)?,
                'u' => hex_char(&mut it, 4)?,
                'U' => hex_char(&mut it, 8)?,
                _ => return None,
            }),
            c => out.push(c),
        }
    }
    Some(out)
}

/// E10: the log text of a result decode error (`DecodeError::text()`):
/// go-sdk's own texts in Go's words, their quoted upstream fragment
/// clipped to [`LOG_FRAGMENT_MAX`] bytes and quoted again as Go does; a
/// decoder-made text (or a go-sdk text whose fragment doesn't read back)
/// replaced by [`DECODER_TEXT_WITHHELD`] (no upstream byte).
pub fn upstream_log_text(text: &str) -> String {
    if text == "nil content" {
        return text.to_string();
    }
    for p in SDK_TEXT_PREFIXES {
        if let Some(rest) = text.strip_prefix(p) {
            return match go_unquote(rest) {
                Some(f) if gocompat::strconv::quote(&f) == rest => {
                    format!("{p}{}", quote_clipped(&f))
                }
                _ => DECODER_TEXT_WITHHELD.to_string(),
            };
        }
    }
    if let Some(rest) = text.strip_prefix(SDK_NESTED_PREFIX) {
        return format!("{SDK_NESTED_PREFIX}{}", upstream_log_text(rest));
    }
    DECODER_TEXT_WITHHELD.to_string()
}

/// Rewrites every number of `v` as Go prints the float64 it decodes to
/// (`1.0` → `1`, `1e2` → `100`, `12345678901234567890` →
/// `12345678901234567000`), without recursion.
fn float64_numbers(v: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![v];
    while let Some(x) = stack.pop() {
        match x {
            Value::Number(n) => {
                // The decoder checked the literal against float64's range.
                if let Ok(f) = n.as_str().parse::<f64>() {
                    if let Some(m) = Number::new(&format_float64(f)) {
                        *n = m;
                    }
                }
            }
            Value::Array(a) => stack.extend(a.iter_mut()),
            Value::Object(m) => stack.extend(m.values_mut()),
            _ => {}
        }
    }
}

/// Go `any` decoded without `UseNumber` (numbers are float64) and encoded
/// back: nil = `null`, and empty for `omitempty`.
#[derive(Default)]
pub struct GoAny(pub Value);

impl std::fmt::Debug for GoAny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GoAny(..)")
    }
}

impl GoDecode for GoAny {
    fn go_type() -> String {
        "interface {}".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut a = Any::default();
        a.decode_go(u);
        self.0 = std::mem::take(&mut a.0);
        float64_numbers(&mut self.0);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut a = Any::default();
        a.decode_segmentio(d)?;
        self.0 = std::mem::take(&mut a.0);
        float64_numbers(&mut self.0);
        Ok(())
    }
}

impl GoEncode for GoAny {
    fn encode_go(&self, e: &mut Encoder) {
        self.0.encode_go(e);
    }
    fn is_empty_go(&self) -> bool {
        self.0.is_null()
    }
}

impl GoElem for GoAny {
    const GO_SIZE: usize = 16;
    const GO_NOSCAN: bool = false;
}

/// `mcp.Meta` (`map[string]any`).
pub type Meta = GoMap<GoAny>;

/// Go `int64` (decode and encode).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GoInt64(pub i64);

impl GoDecode for GoInt64 {
    fn go_type() -> String {
        "int64".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut v = Int64(self.0);
        v.decode_go(u);
        self.0 = v.0;
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut v = Int64(self.0);
        v.decode_segmentio(d)?;
        self.0 = v.0;
        Ok(())
    }
}

impl GoEncode for GoInt64 {
    fn encode_go(&self, e: &mut Encoder) {
        self.0.encode_go(e);
    }
    fn is_empty_go(&self) -> bool {
        self.0 == 0
    }
}

/// A type only segmentio decodes (it sits below a custom `UnmarshalJSON`):
/// the stdlib decode fails closed.
fn stdlib_unreached(u: &mut Unmarshaler<'_>) {
    let mut raw = RawMessage::default();
    raw.decode_go(u);
    u.method_error("mcp-gate: segmentio-only type decoded by encoding/json".to_string());
}

/// Go `float64` under segmentio (`decodeFloat64`): `null` keeps the
/// value, a number must parse (an overflow is an error), anything else is
/// a type error.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct SegFloat(pub f64);

impl GoDecode for SegFloat {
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
        let text = std::str::from_utf8(b).map_err(|_| sdk_error("json: bad number"))?;
        match text.parse::<f64>() {
            Ok(f) if f.is_finite() => {
                self.0 = f;
                Ok(())
            }
            _ => Err(sdk_error(
                "json: cannot unmarshal number into Go value of type float64",
            )),
        }
    }
}

impl GoEncode for SegFloat {
    fn encode_go(&self, e: &mut Encoder) {
        self.0.encode_go(e);
    }
    fn is_empty_go(&self) -> bool {
        self.0 == 0.0
    }
}

/// Go `uint8` under segmentio (`parseUint`): digits only, no leading
/// zero, at most 255.
fn seg_uint8(b: &[u8]) -> Option<u8> {
    if b.len() > 1 && b.first() == Some(&b'0') {
        return None;
    }
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v: u32 = 0;
    for c in b {
        v = v
            .checked_mul(10)?
            .checked_add(u32::from(c.wrapping_sub(b'0')))?;
        if v > 255 {
            return None;
        }
    }
    u8::try_from(v).ok()
}

/// Go `[]byte` under segmentio (`decodeBytes`): `null` keeps the value, a
/// base64 string (`StdEncoding.Decode`), or Go 1.7's array of `uint8`s;
/// encoded as standard base64, nil = `null`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SegBytes(pub Option<Vec<u8>>);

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
                let v = gocompat::base64::std_decode(s.as_bytes())
                    .map_err(|_| sdk_error("illegal base64 data"))?;
                self.0 = Some(v);
                Ok(())
            }
            Some(b'[') => {
                let mut items: Slice<RawMessage> = Slice::nil();
                sdk_unmarshal(b, &mut items)?;
                let mut out = Vec::with_capacity(items.len());
                for i in items.as_slice() {
                    out.push(seg_uint8(i.bytes()).ok_or_else(|| {
                        sdk_error("json: cannot unmarshal into Go value of type uint8")
                    })?);
                }
                self.0 = Some(out);
                Ok(())
            }
            _ => Err(sdk_error(
                "json: cannot unmarshal into Go value of type []uint8",
            )),
        }
    }
}

impl GoEncode for SegBytes {
    fn encode_go(&self, e: &mut Encoder) {
        match &self.0 {
            None => e.null(),
            Some(b) => e.string(gocompat::base64::std_encode(b).as_bytes()),
        }
    }
    fn is_empty_go(&self) -> bool {
        self.0.as_ref().is_none_or(Vec::is_empty)
    }
}

go_struct! {
    both:
    /// The empty capability structs (`LoggingCapabilities`,
    /// `CompletionCapabilities`).
    #[derive(Debug, Default)]
    pub struct Empty: "struct {}", "" {}
}

go_struct! {
    both:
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
    both:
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
    /// `Annotations`' wire (its `UnmarshalJSON` / `MarshalJSON`).
    #[derive(Debug, Default)]
    struct AnnotationsWire: "mcp.wire", "wire" {
        audience: Slice<String> => "audience,omitempty",
        last_modified: String => "lastModified,omitempty",
        priority: Option<SegFloat> => "priority,omitempty",
    }
}

/// `Annotations`: decoded by its `UnmarshalJSON` (segmentio into its
/// wire; a present `priority` sets `hasPriority`), encoded by its
/// `MarshalJSON` (`priority` written when `HasPriority`).
#[derive(Debug, Default)]
pub struct Annotations {
    pub audience: Slice<String>,
    pub last_modified: String,
    pub priority: f64,
    pub has_priority: bool,
}

impl Annotations {
    fn fill_from_raw(&mut self, raw: &[u8]) -> Result<(), DecodeError> {
        let mut w = AnnotationsWire::default();
        sdk_unmarshal(raw, &mut w)?;
        *self = Annotations {
            audience: w.audience,
            last_modified: w.last_modified,
            priority: w.priority.map_or(0.0, |p| p.0),
            has_priority: w.priority.is_some(),
        };
        Ok(())
    }

    /// Go's `HasPriority`.
    pub fn has_priority(&self) -> bool {
        self.has_priority || self.priority != 0.0
    }
}

impl GoDecode for Annotations {
    fn go_type() -> String {
        "mcp.Annotations".to_string()
    }
    fn go_name() -> &'static str {
        "Annotations"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        if let Err(e) = self.fill_from_raw(raw.bytes()) {
            u.method_error(e.text());
        }
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        self.fill_from_raw(raw.bytes())
    }
}

struct AnnotationsBody<'a>(&'a Annotations);

impl GoEncode for AnnotationsBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let a = self.0;
        let priority = a.has_priority().then_some(a.priority);
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "audience,omitempty", &a.audience);
        e.field(&mut first, "lastModified,omitempty", &a.last_modified);
        e.field(&mut first, "priority,omitempty", &priority);
        e.end_object();
    }
}

impl GoEncode for Annotations {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&AnnotationsBody(self));
    }
}

go_struct! {
    both:
    /// `ToolAnnotations`' fields (`type nomethod ToolAnnotations`).
    #[derive(Debug, Default)]
    pub struct ToolAnnotationsFields: "mcp.ToolAnnotations", "ToolAnnotations" {
        pub destructive_hint: Option<bool> => "destructiveHint,omitempty",
        pub idempotent_hint: bool => "idempotentHint",
        pub open_world_hint: Option<bool> => "openWorldHint,omitempty",
        pub read_only_hint: bool => "readOnlyHint",
        pub title: String => "title,omitempty",
    }
}

/// `ToolAnnotations`: a plain decode, a `MarshalJSON` that calls
/// `json.Marshal`.
#[derive(Debug, Default)]
pub struct ToolAnnotations(pub ToolAnnotationsFields);

impl GoDecode for ToolAnnotations {
    fn go_type() -> String {
        ToolAnnotationsFields::go_type()
    }
    fn go_name() -> &'static str {
        "ToolAnnotations"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        self.0.decode_go(u);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        self.0.decode_segmentio(d)
    }
}

impl GoEncode for ToolAnnotations {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&self.0);
    }
}

go_struct! {
    both:
    /// `Tool`.
    #[derive(Debug, Default)]
    pub struct Tool: "mcp.Tool", "Tool" {
        pub meta: Meta => "_meta,omitempty",
        pub annotations: Option<ToolAnnotations> => "annotations,omitempty",
        pub description: String => "description,omitempty",
        pub input_schema: GoAny => "inputSchema",
        pub name: String => "name",
        pub output_schema: GoAny => "outputSchema,omitempty",
        pub title: String => "title,omitempty",
        pub icons: Slice<Icon> => "icons,omitempty",
    }
}

go_struct! {
    both:
    /// `ListToolsResult` (`completeResultWithType`, `Meta`, `Cacheable`
    /// flattened: `ttlMs` / `cacheScope` have no `omitempty`).
    #[derive(Debug, Default)]
    pub struct ListToolsResult: "mcp.ListToolsResult", "ListToolsResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub ttl_ms: i64 => "ttlMs",
        pub cache_scope: String => "cacheScope",
        pub next_cursor: String => "nextCursor,omitempty",
        pub tools: Slice<Option<Tool>> => "tools",
    }
}

go_struct! {
    both:
    /// `Resource`.
    #[derive(Debug, Default)]
    pub struct Resource: "mcp.Resource", "Resource" {
        pub meta: Meta => "_meta,omitempty",
        pub annotations: Option<Annotations> => "annotations,omitempty",
        pub description: String => "description,omitempty",
        pub mime_type: String => "mimeType,omitempty",
        pub name: String => "name",
        pub size: GoInt64 => "size,omitempty",
        pub title: String => "title,omitempty",
        pub uri: String => "uri",
        pub icons: Slice<Icon> => "icons,omitempty",
    }
}

go_struct! {
    both:
    /// `ListResourcesResult`.
    #[derive(Debug, Default)]
    pub struct ListResourcesResult: "mcp.ListResourcesResult", "ListResourcesResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub ttl_ms: i64 => "ttlMs",
        pub cache_scope: String => "cacheScope",
        pub next_cursor: String => "nextCursor,omitempty",
        pub resources: Slice<Option<Resource>> => "resources",
    }
}

go_struct! {
    both:
    /// `ResourceTemplate`.
    #[derive(Debug, Default)]
    pub struct ResourceTemplate: "mcp.ResourceTemplate", "ResourceTemplate" {
        pub meta: Meta => "_meta,omitempty",
        pub annotations: Option<Annotations> => "annotations,omitempty",
        pub description: String => "description,omitempty",
        pub mime_type: String => "mimeType,omitempty",
        pub name: String => "name",
        pub title: String => "title,omitempty",
        pub uri_template: String => "uriTemplate",
        pub icons: Slice<Icon> => "icons,omitempty",
    }
}

go_struct! {
    both:
    /// `ListResourceTemplatesResult`.
    #[derive(Debug, Default)]
    pub struct ListResourceTemplatesResult: "mcp.ListResourceTemplatesResult", "ListResourceTemplatesResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub ttl_ms: i64 => "ttlMs",
        pub cache_scope: String => "cacheScope",
        pub next_cursor: String => "nextCursor,omitempty",
        pub resource_templates: Slice<Option<ResourceTemplate>> => "resourceTemplates",
    }
}

go_struct! {
    both:
    /// `PromptArgument`.
    #[derive(Debug, Default)]
    pub struct PromptArgument: "mcp.PromptArgument", "PromptArgument" {
        pub name: String => "name",
        pub title: String => "title,omitempty",
        pub description: String => "description,omitempty",
        pub required: bool => "required,omitempty",
    }
}

go_struct! {
    both:
    /// `Prompt`.
    #[derive(Debug, Default)]
    pub struct Prompt: "mcp.Prompt", "Prompt" {
        pub meta: Meta => "_meta,omitempty",
        pub arguments: Slice<Option<PromptArgument>> => "arguments,omitempty",
        pub description: String => "description,omitempty",
        pub name: String => "name",
        pub title: String => "title,omitempty",
        pub icons: Slice<Icon> => "icons,omitempty",
    }
}

go_struct! {
    both:
    /// `ListPromptsResult`.
    #[derive(Debug, Default)]
    pub struct ListPromptsResult: "mcp.ListPromptsResult", "ListPromptsResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub ttl_ms: i64 => "ttlMs",
        pub cache_scope: String => "cacheScope",
        pub next_cursor: String => "nextCursor,omitempty",
        pub prompts: Slice<Option<Prompt>> => "prompts",
    }
}

go_struct! {
    both:
    /// `ToolCapabilities` / `PromptCapabilities`.
    #[derive(Debug, Default)]
    pub struct ListChanged: "mcp.ToolCapabilities", "ToolCapabilities" {
        pub list_changed: bool => "listChanged,omitempty",
    }
}

go_struct! {
    both:
    /// `ResourceCapabilities`.
    #[derive(Debug, Default)]
    pub struct ResourceCapabilities: "mcp.ResourceCapabilities", "ResourceCapabilities" {
        pub list_changed: bool => "listChanged,omitempty",
        pub subscribe: bool => "subscribe,omitempty",
    }
}

go_struct! {
    both:
    /// `ServerCapabilities`.
    #[derive(Debug, Default)]
    pub struct ServerCapabilities: "mcp.ServerCapabilities", "ServerCapabilities" {
        pub experimental: GoMap<GoAny> => "experimental,omitempty",
        pub extensions: GoMap<GoAny> => "extensions,omitempty",
        pub completions: Option<Empty> => "completions,omitempty",
        pub logging: Option<Empty> => "logging,omitempty",
        pub prompts: Option<ListChanged> => "prompts,omitempty",
        pub resources: Option<ResourceCapabilities> => "resources,omitempty",
        pub tools: Option<ListChanged> => "tools,omitempty",
    }
}

go_struct! {
    both:
    /// `InitializeResult`.
    #[derive(Debug, Default)]
    pub struct InitializeResult: "mcp.InitializeResult", "InitializeResult" {
        pub meta: Meta => "_meta,omitempty",
        pub capabilities: Option<ServerCapabilities> => "capabilities",
        pub instructions: String => "instructions,omitempty",
        pub protocol_version: String => "protocolVersion",
        pub server_info: Option<Implementation> => "serverInfo",
    }
}

go_struct! {
    both:
    /// `ElicitResult`.
    #[derive(Debug, Default)]
    pub struct ElicitResult: "mcp.ElicitResult", "ElicitResult" {
        pub meta: Meta => "_meta,omitempty",
        pub action: String => "action",
        pub content: GoMap<GoAny> => "content,omitempty",
    }
}

go_struct! {
    decode:
    /// `ElicitParams` (form and URL elicitation).
    #[derive(Debug, Default)]
    pub struct ElicitParams: "mcp.ElicitParams", "ElicitParams" {
        pub meta: Meta => "_meta,omitempty",
        pub mode: String => "mode",
        pub message: String => "message",
        pub requested_schema: GoAny => "requestedSchema,omitempty",
        pub url: String => "url,omitempty",
        pub elicitation_id: String => "elicitationId,omitempty",
    }
}

impl ElicitParams {
    /// `inferElicitMode`: an empty mode is `url` when a URL or an
    /// elicitation id is set, else `form`.
    pub fn inferred_mode(&self) -> &str {
        if !self.mode.is_empty() {
            &self.mode
        } else if !self.url.is_empty() || !self.elicitation_id.is_empty() {
            "url"
        } else {
            "form"
        }
    }

    fn encode_with_mode(&self, e: &mut Encoder, mode: &str) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "_meta,omitempty", &self.meta);
        e.field(&mut first, "mode", mode);
        e.field(&mut first, "message", &self.message);
        e.field(
            &mut first,
            "requestedSchema,omitempty",
            &self.requested_schema,
        );
        e.field(&mut first, "url,omitempty", &self.url);
        e.field(&mut first, "elicitationId,omitempty", &self.elicitation_id);
        e.end_object();
    }
}

/// `ElicitParams` as written (its own mode, not inferred).
impl GoEncode for ElicitParams {
    fn encode_go(&self, e: &mut Encoder) {
        self.encode_with_mode(e, &self.mode);
    }
}

go_struct! {
    both:
    /// `ListRootsParams`.
    #[derive(Debug, Default)]
    pub struct ListRootsParams: "mcp.ListRootsParams", "ListRootsParams" {
        pub meta: Meta => "_meta,omitempty",
    }
}

go_struct! {
    both:
    /// `ModelHint`.
    #[derive(Debug, Default)]
    pub struct ModelHint: "mcp.ModelHint", "ModelHint" {
        pub name: String => "name,omitempty",
    }
}

go_struct! {
    both:
    /// `ModelPreferences`.
    #[derive(Debug, Default)]
    pub struct ModelPreferences: "mcp.ModelPreferences", "ModelPreferences" {
        pub cost_priority: SegFloat => "costPriority,omitempty",
        pub hints: Slice<Option<ModelHint>> => "hints,omitempty",
        pub intelligence_priority: SegFloat => "intelligencePriority,omitempty",
        pub speed_priority: SegFloat => "speedPriority,omitempty",
    }
}

go_struct! {
    both:
    /// `ToolChoice`.
    #[derive(Debug, Default)]
    pub struct ToolChoice: "mcp.ToolChoice", "ToolChoice" {
        pub mode: String => "mode,omitempty",
    }
}

go_struct! {
    decode:
    /// `SamplingMessageV2.UnmarshalJSON`'s wire: the message's `role`, its
    /// `content` shadowed by a raw value.
    #[derive(Debug, Default)]
    struct SamplingMessageWire: "struct { mcp.msg; Content json.RawMessage \"json:\\\"content\\\"\" }", "" {
        role: String => "role",
        content: RawMessage => "content",
    }
}

/// The content types a sampling message allows (`samplingWithToolsAllow`).
const SAMPLING_ALLOW: &[&str] = &["text", "image", "audio", "tool_use", "tool_result"];

/// `unmarshalContent`: `null` or nothing is `nil content`; an array of
/// blocks, else one block.
fn unmarshal_content(raw: &[u8], allow: &[&str]) -> Result<Vec<Content>, DecodeError> {
    if raw.is_empty() || raw == b"null" {
        return Err(sdk_error("nil content"));
    }
    let mut wires: Slice<Option<WireContent>> = Slice::nil();
    if sdk_unmarshal(raw, &mut wires).is_ok() {
        return contents_from_wire(wires.into_vec(), Some(allow));
    }
    let mut wire = WireContent::default();
    sdk_unmarshal(raw, &mut wire)?;
    Ok(vec![content_from_wire(Some(wire), Some(allow))?])
}

/// `SamplingMessageV2`: content as one block or an array.
#[derive(Debug, Default)]
pub struct SamplingMessageV2 {
    pub content: Vec<Content>,
    pub role: String,
}

impl SamplingMessageV2 {
    fn fill_from_raw(&mut self, raw: &[u8]) -> Result<(), DecodeError> {
        let mut w = SamplingMessageWire::default();
        sdk_unmarshal(raw, &mut w)?;
        *self = SamplingMessageV2 {
            content: unmarshal_content(w.content.bytes(), SAMPLING_ALLOW)?,
            role: w.role,
        };
        Ok(())
    }
}

impl GoDecode for SamplingMessageV2 {
    fn go_type() -> String {
        "mcp.SamplingMessageV2".to_string()
    }
    fn go_name() -> &'static str {
        "SamplingMessageV2"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        stdlib_unreached(u);
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        self.fill_from_raw(raw.bytes())
    }
}

struct SamplingMessageBody<'a>(&'a SamplingMessageV2);

impl GoEncode for SamplingMessageBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let m = self.0;
        e.begin_object();
        let mut first = true;
        match m.content.as_slice() {
            // json.Marshal(&SamplingMessage{Content: m.Content[0], …}).
            [one] => e.field(&mut first, "content", one),
            // json.Marshal((*msg)(m)): a decoded Content is never nil.
            _ => e.field(&mut first, "content", &m.content),
        }
        e.field(&mut first, "role", &m.role);
        e.end_object();
    }
}

/// `SamplingMessageV2.MarshalJSON`: one block as a `SamplingMessage`,
/// else the array.
impl GoEncode for SamplingMessageV2 {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&SamplingMessageBody(self));
    }
}

go_struct! {
    both:
    /// `CreateMessageWithToolsParams`: what a `sampling/createMessage`
    /// input request decodes into (go-sdk's `InputRequestMap`).
    #[derive(Debug, Default)]
    pub struct CreateMessageWithToolsParams: "mcp.CreateMessageWithToolsParams", "CreateMessageWithToolsParams" {
        pub meta: Meta => "_meta,omitempty",
        pub include_context: String => "includeContext,omitempty",
        pub max_tokens: GoInt64 => "maxTokens",
        pub messages: Slice<Option<SamplingMessageV2>> => "messages",
        pub metadata: GoAny => "metadata,omitempty",
        pub model_preferences: Option<ModelPreferences> => "modelPreferences,omitempty",
        pub stop_sequences: Slice<String> => "stopSequences,omitempty",
        pub system_prompt: String => "systemPrompt,omitempty",
        pub temperature: SegFloat => "temperature,omitempty",
        pub tools: Slice<Option<Tool>> => "tools,omitempty",
        pub tool_choice: Option<ToolChoice> => "toolChoice,omitempty",
    }
}

/// One `InputRequest` (`InputRequestMap`'s values).
#[derive(Debug)]
pub enum InputRequest {
    /// `elicitation/create`.
    Elicit(ElicitParams),
    /// `sampling/createMessage`.
    Sampling(Box<CreateMessageWithToolsParams>),
    /// `roots/list`.
    Roots(ListRootsParams),
}

go_struct! {
    decode:
    /// `InputRequestMap.UnmarshalJSON`'s `raw`.
    #[derive(Debug, Default)]
    struct RawInputRequest: "mcp.raw", "raw" {
        method: String => "method",
        params: RawMessage => "params",
    }
}

impl GoElem for RawInputRequest {
    const GO_SIZE: usize = 40;
    const GO_NOSCAN: bool = false;
}

/// `InputRequestMap` (`map[string]InputRequest`): nil = absent.
#[derive(Debug, Default)]
pub struct InputRequestMap(pub Option<BTreeMap<String, InputRequest>>);

impl InputRequestMap {
    /// `InputRequestMap.UnmarshalJSON`.
    fn fill_from_raw(&mut self, data: &[u8]) -> Result<(), DecodeError> {
        let mut raw: GoMap<RawInputRequest> = GoMap(None);
        sdk_unmarshal(data, &mut raw)?;
        let Some(raw) = raw.0 else {
            return Ok(());
        };
        let mut out = BTreeMap::new();
        for (k, r) in raw {
            let req = match r.method.as_str() {
                "elicitation/create" => {
                    let mut p = ElicitParams::default();
                    // A missing params is Go's Unmarshal of no bytes: an
                    // error.
                    sdk_unmarshal(r.params.bytes(), &mut p)?;
                    InputRequest::Elicit(p)
                }
                "sampling/createMessage" => {
                    let mut p = CreateMessageWithToolsParams::default();
                    sdk_unmarshal(r.params.bytes(), &mut p)?;
                    InputRequest::Sampling(Box::new(p))
                }
                "roots/list" => {
                    let mut p = ListRootsParams::default();
                    if !r.params.bytes().is_empty() {
                        sdk_unmarshal(r.params.bytes(), &mut p)?;
                    }
                    InputRequest::Roots(p)
                }
                m => {
                    return Err(DecodeError::Other(format!(
                        "unsupported InputRequest method: {}",
                        gocompat::strconv::quote(m)
                    )))
                }
            };
            out.insert(k, req);
        }
        self.0 = Some(out);
        Ok(())
    }

    /// The requests, empty when nil.
    pub fn requests(&self) -> impl Iterator<Item = (&String, &InputRequest)> {
        self.0.iter().flat_map(|m| m.iter())
    }
}

impl GoDecode for InputRequestMap {
    fn go_type() -> String {
        "mcp.InputRequestMap".to_string()
    }
    fn go_name() -> &'static str {
        "InputRequestMap"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        if let Err(e) = self.fill_from_raw(raw.bytes()) {
            u.method_error(e.text());
        }
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        self.fill_from_raw(raw.bytes())
    }
}

struct InputRequestsBody<'a>(&'a BTreeMap<String, InputRequest>);

impl GoEncode for InputRequestsBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        for (k, req) in self.0 {
            e.key(&mut first, k);
            e.begin_object();
            let mut f2 = true;
            match req {
                InputRequest::Elicit(p) => {
                    e.field(&mut f2, "method", "elicitation/create");
                    e.key(&mut f2, "params");
                    p.encode_with_mode(e, p.inferred_mode());
                }
                InputRequest::Sampling(p) => {
                    e.field(&mut f2, "method", "sampling/createMessage");
                    e.field(&mut f2, "params", p.as_ref());
                }
                InputRequest::Roots(p) => {
                    e.field(&mut f2, "method", "roots/list");
                    e.field(&mut f2, "params", p);
                }
            }
            e.end_object();
        }
        e.end_object();
    }
}

/// `InputRequestMap.MarshalJSON` (`json.Marshal` of a `map[string]*wire`,
/// each elicitation's mode inferred).
impl GoEncode for InputRequestMap {
    fn encode_go(&self, e: &mut Encoder) {
        match &self.0 {
            None => e.null(),
            Some(m) => e.marshal_nested(&InputRequestsBody(m)),
        }
    }
    fn is_empty_go(&self) -> bool {
        self.0.as_ref().is_none_or(BTreeMap::is_empty)
    }
}

go_struct! {
    decode:
    /// `ResourceContents`.
    #[derive(Debug, Default)]
    pub struct ResourceContents: "mcp.ResourceContents", "ResourceContents" {
        pub uri: String => "uri",
        pub mime_type: String => "mimeType,omitempty",
        pub text: String => "text,omitempty",
        pub blob: SegBytes => "blob,omitzero",
        pub meta: Meta => "_meta,omitempty",
    }
}

struct ResourceContentsBody<'a>(&'a ResourceContents);

impl GoEncode for ResourceContentsBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "uri", &r.uri);
        e.field(&mut first, "mimeType,omitempty", &r.mime_type);
        if r.blob.0.is_some() {
            e.field(&mut first, "blob", &r.blob);
        } else {
            e.field(&mut first, "text", &r.text);
        }
        e.field(&mut first, "_meta,omitempty", &r.meta);
        e.end_object();
    }
}

/// `ResourceContents.MarshalJSON`: `blob` when non-nil, else `text`.
impl GoEncode for ResourceContents {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&ResourceContentsBody(self));
    }
}

go_struct! {
    both:
    /// `wireContent` (content.go): every content block's union.
    #[derive(Debug, Default)]
    pub struct WireContent: "mcp.wireContent", "wireContent" {
        pub typ: String => "type",
        pub text: String => "text,omitempty",
        pub mime_type: String => "mimeType,omitempty",
        pub data: SegBytes => "data,omitempty",
        pub resource: Option<ResourceContents> => "resource,omitempty",
        pub uri: String => "uri,omitempty",
        pub name: String => "name,omitempty",
        pub title: String => "title,omitempty",
        pub description: String => "description,omitempty",
        pub size: Option<GoInt64> => "size,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub annotations: Option<Annotations> => "annotations,omitempty",
        pub icons: Slice<Icon> => "icons,omitempty",
        pub id: String => "id,omitempty",
        pub input: GoMap<GoAny> => "input,omitempty",
        pub tool_use_id: String => "toolUseId,omitempty",
        pub nested: Slice<Option<WireContent>> => "content,omitempty",
        pub structured: GoAny => "structuredContent,omitempty",
        pub is_error: bool => "isError,omitempty",
    }
}

impl GoElem for WireContent {
    const GO_SIZE: usize = 8;
    const GO_NOSCAN: bool = false;
}

/// One content block (`mcp.Content`).
#[derive(Debug)]
pub enum Content {
    /// `TextContent`.
    Text {
        text: String,
        meta: Meta,
        annotations: Option<Annotations>,
    },
    /// `ImageContent`.
    Image {
        meta: Meta,
        annotations: Option<Annotations>,
        data: Option<Vec<u8>>,
        mime_type: String,
    },
    /// `AudioContent`.
    Audio {
        meta: Meta,
        annotations: Option<Annotations>,
        data: Option<Vec<u8>>,
        mime_type: String,
    },
    /// `ResourceLink`.
    ResourceLink {
        uri: String,
        name: String,
        title: String,
        description: String,
        mime_type: String,
        size: Option<GoInt64>,
        meta: Meta,
        annotations: Option<Annotations>,
        icons: Slice<Icon>,
    },
    /// `EmbeddedResource`.
    Resource {
        resource: Option<ResourceContents>,
        meta: Meta,
        annotations: Option<Annotations>,
    },
    /// `ToolUseContent`.
    ToolUse {
        id: String,
        name: String,
        input: GoMap<GoAny>,
        meta: Meta,
    },
    /// `ToolResultContent`.
    ToolResult {
        tool_use_id: String,
        content: Vec<Content>,
        structured_content: GoAny,
        is_error: bool,
        meta: Meta,
    },
}

impl Default for Content {
    fn default() -> Self {
        Content::Text {
            text: String::new(),
            meta: GoMap(None),
            annotations: None,
        }
    }
}

/// The content types a tool_result's nested blocks allow.
const TOOL_RESULT_ALLOW: &[&str] = &["text", "image", "audio", "resource_link", "resource"];

/// `contentFromWire` (`allow` nil = every type).
fn content_from_wire(
    wire: Option<WireContent>,
    allow: Option<&[&str]>,
) -> Result<Content, DecodeError> {
    let w = wire.ok_or_else(|| sdk_error("nil content"))?;
    if let Some(allow) = allow {
        if !allow.contains(&w.typ.as_str()) {
            return Err(DecodeError::Other(format!(
                "invalid content type {}",
                gocompat::strconv::quote(&w.typ)
            )));
        }
    }
    Ok(match w.typ.as_str() {
        "text" => Content::Text {
            text: w.text,
            meta: w.meta,
            annotations: w.annotations,
        },
        "image" => Content::Image {
            meta: w.meta,
            annotations: w.annotations,
            data: w.data.0,
            mime_type: w.mime_type,
        },
        "audio" => Content::Audio {
            meta: w.meta,
            annotations: w.annotations,
            data: w.data.0,
            mime_type: w.mime_type,
        },
        "resource_link" => Content::ResourceLink {
            uri: w.uri,
            name: w.name,
            title: w.title,
            description: w.description,
            mime_type: w.mime_type,
            size: w.size,
            meta: w.meta,
            annotations: w.annotations,
            icons: w.icons,
        },
        "resource" => Content::Resource {
            resource: w.resource,
            meta: w.meta,
            annotations: w.annotations,
        },
        "tool_use" => Content::ToolUse {
            id: w.id,
            name: w.name,
            input: w.input,
            meta: w.meta,
        },
        "tool_result" => {
            let content = if w.nested.is_nil() {
                Vec::new()
            } else {
                contents_from_wire(w.nested.into_vec(), Some(TOOL_RESULT_ALLOW)).map_err(|e| {
                    DecodeError::Other(format!("tool_result nested content: {}", e.text()))
                })?
            };
            Content::ToolResult {
                tool_use_id: w.tool_use_id,
                content,
                structured_content: w.structured,
                is_error: w.is_error,
                meta: w.meta,
            }
        }
        t => {
            return Err(DecodeError::Other(format!(
                "unrecognized content type {}",
                gocompat::strconv::quote(t)
            )))
        }
    })
}

/// `contentsFromWire`.
fn contents_from_wire(
    wires: Vec<Option<WireContent>>,
    allow: Option<&[&str]>,
) -> Result<Vec<Content>, DecodeError> {
    let mut out = Vec::with_capacity(wires.len());
    for w in wires {
        out.push(content_from_wire(w, allow)?);
    }
    Ok(out)
}

struct ContentBody<'a>(&'a Content);

impl GoEncode for ContentBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        match self.0 {
            Content::Text {
                text,
                meta,
                annotations,
            } => {
                e.field(&mut first, "type", "text");
                e.field(&mut first, "text", text);
                e.field(&mut first, "_meta,omitempty", meta);
                e.field(&mut first, "annotations,omitempty", annotations);
            }
            Content::Image {
                meta,
                annotations,
                data,
                mime_type,
            }
            | Content::Audio {
                meta,
                annotations,
                data,
                mime_type,
            } => {
                let typ = if matches!(self.0, Content::Image { .. }) {
                    "image"
                } else {
                    "audio"
                };
                // A nil Data is written as `[]byte{}`: "".
                let data = SegBytes(Some(data.clone().unwrap_or_default()));
                e.field(&mut first, "type", typ);
                e.field(&mut first, "mimeType", mime_type);
                e.field(&mut first, "data", &data);
                e.field(&mut first, "_meta,omitempty", meta);
                e.field(&mut first, "annotations,omitempty", annotations);
            }
            Content::ResourceLink {
                uri,
                name,
                title,
                description,
                mime_type,
                size,
                meta,
                annotations,
                icons,
            } => {
                // json.Marshal(&wireContent{…}): its order and omitempty.
                e.field(&mut first, "type", "resource_link");
                e.field(&mut first, "mimeType,omitempty", mime_type);
                e.field(&mut first, "uri,omitempty", uri);
                e.field(&mut first, "name,omitempty", name);
                e.field(&mut first, "title,omitempty", title);
                e.field(&mut first, "description,omitempty", description);
                e.field(&mut first, "size,omitempty", size);
                e.field(&mut first, "_meta,omitempty", meta);
                e.field(&mut first, "annotations,omitempty", annotations);
                e.field(&mut first, "icons,omitempty", icons);
            }
            Content::Resource {
                resource,
                meta,
                annotations,
            } => {
                e.field(&mut first, "type", "resource");
                e.field(&mut first, "resource,omitempty", resource);
                e.field(&mut first, "_meta,omitempty", meta);
                e.field(&mut first, "annotations,omitempty", annotations);
            }
            Content::ToolUse {
                id,
                name,
                input,
                meta,
            } => {
                e.field(&mut first, "type", "tool_use");
                e.field(&mut first, "id", id);
                e.field(&mut first, "name", name);
                e.key(&mut first, "input");
                match &input.0 {
                    Some(m) => m.encode_go(e),
                    None => {
                        e.begin_object();
                        e.end_object();
                    }
                }
                e.field(&mut first, "_meta,omitempty", meta);
            }
            Content::ToolResult {
                tool_use_id,
                content,
                structured_content,
                is_error,
                meta,
            } => {
                // Each nested block: its MarshalJSON, decoded into a
                // wireContent (segmentio), marshalled as that.
                let wires: Vec<Option<WireContent>> = content
                    .iter()
                    .map(|c| {
                        let mut w = WireContent::default();
                        // Decoding a block's own encoding never fails.
                        let _ = sdk_unmarshal(&json::marshal(c), &mut w);
                        Some(w)
                    })
                    .collect();
                e.field(&mut first, "type", "tool_result");
                e.field(&mut first, "toolUseId", tool_use_id);
                e.field(&mut first, "content", &wires);
                e.field(
                    &mut first,
                    "structuredContent,omitempty",
                    structured_content,
                );
                e.field(&mut first, "isError,omitempty", is_error);
                e.field(&mut first, "_meta,omitempty", meta);
            }
        }
        e.end_object();
    }
}

impl GoEncode for Content {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&ContentBody(self));
    }
}

/// A result type the gate relays: decoded as go-sdk's client decodes it.
pub trait SdkResult: GoEncode + Sized {
    /// `json.Unmarshal(result, &v)`.
    fn decode(data: &[u8]) -> Result<Self, DecodeError>;
}

/// Plain structs: go-sdk's `internal/json` (exact keys).
macro_rules! plain_result {
    ($($t:ty),*) => {$(
        impl SdkResult for $t {
            fn decode(data: &[u8]) -> Result<Self, DecodeError> {
                let mut v = <$t>::default();
                sdk_unmarshal(data, &mut v)?;
                Ok(v)
            }
        }
    )*};
}

plain_result!(
    ListToolsResult,
    ListResourcesResult,
    ListResourceTemplatesResult,
    ListPromptsResult,
    InitializeResult,
    ElicitResult
);

/// `internal/json.Unmarshal`'s first pass on a type with its own
/// `UnmarshalJSON` (CallToolResult, GetPromptResult, ReadResourceResult):
/// `checkMaxDepth`, then the first value parsed into a `RawMessage` that
/// the method gets (`null` included).
///
/// The decoders don't run it (Task 22 round 6: it cost a depth scan, two
/// parses and a copy of the whole result). Each runs the method's own
/// `internal/json.Unmarshal` of the same bytes right after, [`sdk_unmarshal`]
/// into the wire struct, and that repeats both steps on the same input
/// with the same options before any typed decode, while the decode into a
/// `RawMessage` of a value the parse accepted can't fail: the first pass
/// rejects nothing the second doesn't reject with the same text.
/// `first_pass_adds_no_rejection` holds that; this is its oracle.
#[cfg(test)]
fn custom_unmarshal(data: &[u8]) -> Result<(), DecodeError> {
    let mut raw = RawMessage::default();
    sdk_unmarshal(data, &mut raw)
}

go_struct! {
    decode:
    /// `CallToolResult.UnmarshalJSON`'s wire: `res`'s fields, `content`
    /// and `structuredContent` shadowed, plus `resultType`.
    #[derive(Debug, Default)]
    struct CallToolWire: "struct { mcp.res; Content []*mcp.wireContent \"json:\\\"content\\\"\"; StructuredContent jsontext.Value \"json:\\\"structuredContent\\\"\"; ResultType mcp.resultType \"json:\\\"resultType\\\"\" }", "" {
        meta: Meta => "_meta,omitempty",
        is_error: bool => "isError,omitempty",
        input_requests: InputRequestMap => "inputRequests,omitempty",
        request_state: String => "requestState,omitempty",
        content: Slice<Option<WireContent>> => "content",
        structured: RawMessage => "structuredContent",
        result_type: String => "resultType",
    }
}

/// `CallToolResult`.
#[derive(Debug, Default)]
pub struct CallToolResult {
    pub meta: Meta,
    pub content: Vec<Content>,
    /// `StructuredContent`: `Some(Value::Null)` = the present `null`
    /// (Go's `json.RawMessage("null")`), numbers as their literal.
    pub structured_content: Option<Value>,
    pub is_error: bool,
    pub input_requests: InputRequestMap,
    pub request_state: String,
    /// The unexported `resultType`.
    pub result_type: String,
}

impl CallToolResult {
    /// `NeedsInput`.
    pub fn needs_input(&self) -> bool {
        self.result_type == "input_required"
    }

    /// Ruling R12 (deny-only, main session 2026-12-26): a result go-sdk's
    /// server would label `input_required` (`annotateResultType`'s
    /// `asksForInput`: an `inputRequests` map present, even empty, or a
    /// `requestState`) whose own `resultType` isn't `input_required`. Go
    /// relays it whole, unscreened, and go-sdk's client acts on it; the
    /// gate refuses it outright (`deny:input`, Tasks 17 / 18). A correctly
    /// labelled result is [`Self::needs_input`] and keeps Go's screen.
    pub fn mislabelled_input(&self) -> bool {
        !self.needs_input() && (self.input_requests.0.is_some() || !self.request_state.is_empty())
    }
}

impl SdkResult for CallToolResult {
    fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        // go-sdk's first pass: within this one (`custom_unmarshal`).
        let mut w = CallToolWire::default();
        sdk_unmarshal(data, &mut w)?;
        let structured_content = match w.structured.0.as_deref() {
            Some(raw) if !raw.is_empty() => {
                // UnmarshalUseNumber: segmentio's `any` keeps literals.
                let mut v = Value::Null;
                sdk_unmarshal(raw, &mut v)?;
                Some(v)
            }
            _ => None,
        };
        let content = contents_from_wire(w.content.into_vec(), None)?;
        Ok(CallToolResult {
            meta: w.meta,
            content,
            structured_content,
            is_error: w.is_error,
            input_requests: w.input_requests,
            request_state: w.request_state,
            result_type: w.result_type,
        })
    }
}

struct CallToolBody<'a>(&'a CallToolResult);

impl GoEncode for CallToolBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "_meta,omitempty", &r.meta);
        e.field(&mut first, "content", &r.content);
        if let Some(v) = &r.structured_content {
            e.key(&mut first, "structuredContent");
            v.encode_go(e);
        }
        e.field(&mut first, "isError,omitempty", &r.is_error);
        e.field(&mut first, "requestState,omitempty", &r.request_state);
        e.field(&mut first, "resultType,omitempty", &r.result_type);
        if r.input_requests.0.is_some() {
            e.field(&mut first, "inputRequests", &r.input_requests);
        }
        e.end_object();
    }
}

/// `CallToolResult.MarshalJSON`.
impl GoEncode for CallToolResult {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&CallToolBody(self));
    }
}

go_struct! {
    decode:
    /// `PromptMessage.UnmarshalJSON`'s wire.
    #[derive(Debug, Default)]
    struct PromptMessageWire: "struct { mcp.msg; Content *mcp.wireContent \"json:\\\"content\\\"\" }", "" {
        content: Option<WireContent> => "content",
        role: String => "role",
    }
}

/// `PromptMessage`.
#[derive(Debug, Default)]
pub struct PromptMessage {
    pub content: Content,
    pub role: String,
}

impl PromptMessage {
    fn fill_from_raw(&mut self, raw: &[u8]) -> Result<(), DecodeError> {
        let mut w = PromptMessageWire::default();
        sdk_unmarshal(raw, &mut w)?;
        *self = PromptMessage {
            content: content_from_wire(w.content, None)?,
            role: w.role,
        };
        Ok(())
    }
}

impl GoDecode for PromptMessage {
    fn go_type() -> String {
        "mcp.PromptMessage".to_string()
    }
    fn go_name() -> &'static str {
        "PromptMessage"
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        if let Err(e) = self.fill_from_raw(raw.bytes()) {
            u.method_error(e.text());
        }
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        self.fill_from_raw(raw.bytes())
    }
}

impl GoElem for PromptMessage {
    const GO_SIZE: usize = 32;
    const GO_NOSCAN: bool = false;
}

impl GoEncode for PromptMessage {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "content", &self.content);
        e.field(&mut first, "role", &self.role);
        e.end_object();
    }
}

go_struct! {
    decode:
    /// `GetPromptResult.UnmarshalJSON`'s wire.
    #[derive(Debug, Default)]
    struct GetPromptWire: "struct { mcp.res; ResultType mcp.resultType \"json:\\\"resultType\\\"\" }", "" {
        meta: Meta => "_meta,omitempty",
        description: String => "description,omitempty",
        messages: Slice<Option<PromptMessage>> => "messages",
        input_requests: InputRequestMap => "inputRequests,omitempty",
        request_state: String => "requestState,omitempty",
        result_type: String => "resultType",
    }
}

/// `GetPromptResult`.
#[derive(Debug, Default)]
pub struct GetPromptResult {
    pub meta: Meta,
    pub description: String,
    pub messages: Slice<Option<PromptMessage>>,
    pub input_requests: InputRequestMap,
    pub request_state: String,
    pub result_type: String,
}

impl GetPromptResult {
    /// `NeedsInput`.
    pub fn needs_input(&self) -> bool {
        self.result_type == "input_required"
    }
}

impl SdkResult for GetPromptResult {
    fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        // go-sdk's first pass: within this one (`custom_unmarshal`).
        let mut w = GetPromptWire::default();
        sdk_unmarshal(data, &mut w)?;
        Ok(GetPromptResult {
            meta: w.meta,
            description: w.description,
            messages: w.messages,
            input_requests: w.input_requests,
            request_state: w.request_state,
            result_type: w.result_type,
        })
    }
}

struct GetPromptBody<'a>(&'a GetPromptResult);

impl GoEncode for GetPromptBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "_meta,omitempty", &r.meta);
        e.field(&mut first, "description,omitempty", &r.description);
        e.field(&mut first, "messages", &r.messages);
        e.field(&mut first, "requestState,omitempty", &r.request_state);
        e.field(&mut first, "resultType,omitempty", &r.result_type);
        if r.input_requests.0.is_some() {
            e.field(&mut first, "inputRequests", &r.input_requests);
        }
        e.end_object();
    }
}

/// `GetPromptResult.MarshalJSON`.
impl GoEncode for GetPromptResult {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&GetPromptBody(self));
    }
}

go_struct! {
    decode:
    /// `ReadResourceResult.UnmarshalJSON`'s wire.
    #[derive(Debug, Default)]
    struct ReadResourceWire: "struct { mcp.res; ResultType mcp.resultType \"json:\\\"resultType\\\"\" }", "" {
        meta: Meta => "_meta,omitempty",
        ttl_ms: i64 => "ttlMs",
        cache_scope: String => "cacheScope",
        contents: Slice<Option<ResourceContents>> => "contents",
        input_requests: InputRequestMap => "inputRequests,omitempty",
        request_state: String => "requestState,omitempty",
        result_type: String => "resultType",
    }
}

/// `ReadResourceResult`.
#[derive(Debug, Default)]
pub struct ReadResourceResult {
    pub meta: Meta,
    pub ttl_ms: i64,
    pub cache_scope: String,
    pub contents: Slice<Option<ResourceContents>>,
    pub input_requests: InputRequestMap,
    pub request_state: String,
    pub result_type: String,
}

impl ReadResourceResult {
    /// `NeedsInput`.
    pub fn needs_input(&self) -> bool {
        self.result_type == "input_required"
    }
}

impl SdkResult for ReadResourceResult {
    fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        // go-sdk's first pass: within this one (`custom_unmarshal`).
        let mut w = ReadResourceWire::default();
        sdk_unmarshal(data, &mut w)?;
        Ok(ReadResourceResult {
            meta: w.meta,
            ttl_ms: w.ttl_ms,
            cache_scope: w.cache_scope,
            contents: w.contents,
            input_requests: w.input_requests,
            request_state: w.request_state,
            result_type: w.result_type,
        })
    }
}

struct ReadResourceBody<'a>(&'a ReadResourceResult);

impl GoEncode for ReadResourceBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "_meta,omitempty", &r.meta);
        e.field(&mut first, "ttlMs", &r.ttl_ms);
        e.field(&mut first, "cacheScope", &r.cache_scope);
        e.field(&mut first, "contents", &r.contents);
        e.field(&mut first, "requestState,omitempty", &r.request_state);
        e.field(&mut first, "resultType,omitempty", &r.result_type);
        if r.input_requests.0.is_some() {
            e.field(&mut first, "inputRequests", &r.input_requests);
        }
        e.end_object();
    }
}

/// `ReadResourceResult.MarshalJSON`.
impl GoEncode for ReadResourceResult {
    fn encode_go(&self, e: &mut Encoder) {
        e.marshal_nested(&ReadResourceBody(self));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// The error of `T::decode` with and without go-sdk's first pass
    /// (`custom_unmarshal` before it, as go-sdk runs it).
    fn both<T: SdkResult>(d: &[u8]) -> (Option<DecodeError>, Option<DecodeError>) {
        let with = custom_unmarshal(d).and_then(|()| T::decode(d).map(|_| ()));
        let without = T::decode(d).map(|_| ());
        (with.err(), without.err())
    }

    /// The inputs of `first_pass_adds_no_rejection`: every kind of
    /// syntax error, the depth limit (in the value and after it), trailing
    /// bytes, values past segmentio's 32 KiB first read window, type
    /// errors, invalid UTF-8, and every prefix and single-byte change of
    /// a full result.
    fn first_pass_inputs() -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = [
            &b""[..],
            b" ",
            b"\n\t",
            b"null",
            b" null ",
            b"{}",
            b"[]",
            b"1",
            b"-0.5e3",
            b"\"s\"",
            b"true",
            b"{",
            b"}",
            b"[1,]",
            b"{\"a\":}",
            b"{\"a\" 1}",
            b"{\"a\":1,}",
            b"\"abc",
            b"\"\x01\"",
            b"\"\\q\"",
            b"\"\\u12\"",
            b"\"\\ud800\"",
            b"tru",
            b"nul",
            b"nulL",
            b"01",
            b"1.",
            b"-",
            b"1e",
            b"1e+",
            b"{} x",
            b"{}{",
            b"null garbage",
            b"{}}",
            b"\xef\xbb\xbf{}",
            b"{\"content\":5}",
            b"{\"content\":[{\"type\":5}]}",
            b"{\"content\":[{\"type\":\"text\",\"text\":\"\xff\xfe\"}]}",
            b"{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"x\"}}]}",
            b"{\"contents\":[{\"uri\":\"a\",\"text\":\"b\"}]}",
            b"{\"isError\":\"yes\"}",
            b"{\"structuredContent\":{\"a\":[1,2,{\"b\":null}]}}",
            b"{\"structuredContent\":{\"a\":}",
        ]
        .iter()
        .map(|b| b.to_vec())
        .collect();
        for n in [999usize, 1000, 1001, 1002] {
            v.push(format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes());
            v.push(format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n)).into_bytes());
            // Deep after the value: checkMaxDepth reads the whole input.
            v.push(format!("{{}} {}", "[".repeat(n)).into_bytes());
            // Deep and unclosed.
            v.push("[".repeat(n).into_bytes());
        }
        for n in [32_767usize, 32_768, 32_769, 40_000, 70_000] {
            v.push(format!("\"{}\"", "a".repeat(n)).into_bytes());
            v.push(format!("\"{}", "a".repeat(n)).into_bytes());
            v.push("1".repeat(n).into_bytes());
            v.push(format!("{}e", "1".repeat(n)).into_bytes());
            v.push(format!("{}x", "1".repeat(n)).into_bytes());
            v.push(format!("[{}x]", "1,".repeat(n / 2)).into_bytes());
            v.push(
                format!(
                    "{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}",
                    "a".repeat(n)
                )
                .into_bytes(),
            );
            v.push(
                format!(
                    "{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]",
                    "a".repeat(n)
                )
                .into_bytes(),
            );
        }
        let full = br#"{"_meta":{"k":[1,2.5,"x"]},"content":[{"type":"text","text":"hi \u00e9\n"},{"type":"image","data":"AAAA","mimeType":"image/png"}],"structuredContent":{"a":null},"isError":true,"resultType":"complete","messages":[],"contents":[{"uri":"u","text":"t"}]}"#;
        for k in 0..=full.len() {
            v.push(full.iter().take(k).copied().collect());
        }
        for k in 0..full.len() {
            for c in [
                b'"', b'\\', b'{', b']', b',', b':', b' ', 0u8, 0xff, b'x', b'1',
            ] {
                let m = full
                    .iter()
                    .enumerate()
                    .map(|(j, &b)| if j == k { c } else { b })
                    .collect();
                v.push(m);
            }
        }
        v
    }

    /// Ruling 4(b) (Task 22 round 6): dropping go-sdk's first pass from
    /// the three decoders changes no outcome and no error text, on every
    /// input above; go-sdk's own answers stay pinned by the oracle
    /// vectors (tests/mcpsdk_wire.rs `protocol_encode`).
    #[test]
    fn first_pass_adds_no_rejection() {
        let inputs = first_pass_inputs();
        let (mut errors, mut first) = (0usize, 0usize);
        for d in &inputs {
            for (with, without) in [
                both::<CallToolResult>(d),
                both::<GetPromptResult>(d),
                both::<ReadResourceResult>(d),
            ] {
                assert_eq!(with, without, "{}", String::from_utf8_lossy(d));
                if with.is_some() {
                    errors = errors.saturating_add(1);
                }
            }
            // And the first pass's own error, when it has one, is the
            // decoders' error (it runs first in go-sdk).
            if let Err(e) = custom_unmarshal(d) {
                assert_eq!(CallToolResult::decode(d).err(), Some(e), "{d:?}");
                first = first.saturating_add(1);
            }
        }
        // The corpus does reach the rejections, the first pass's too.
        assert!(errors > 3000 && first > 1000, "{errors} {first}");
    }

    #[test]
    fn float64_numbers_as_go_prints_them() {
        let mut v = Value::Null;
        sdk_unmarshal(
            br#"{"a":[1.0,1e2,12345678901234567890,-0,0.000001,1e21]}"#,
            &mut v,
        )
        .unwrap();
        float64_numbers(&mut v);
        assert_eq!(
            json::marshal(&v),
            br#"{"a":[1,100,12345678901234567000,-0,0.000001,1e+21]}"#
        );
    }

    #[test]
    fn nested_escapes_html() {
        let r = CallToolResult::decode(br#"{"content":[{"type":"text","text":"<&>"}]}"#).unwrap();
        assert_eq!(
            json::marshal_no_html(&r),
            br#"{"content":[{"type":"text","text":"\u003c\u0026\u003e"}]}"#
        );
        let t = ListToolsResult::decode(br#"{"tools":[{"name":"<"}]}"#).unwrap();
        assert_eq!(
            json::marshal_no_html(&t),
            br#"{"ttlMs":0,"cacheScope":"","tools":[{"inputSchema":null,"name":"<"}]}"#
        );
    }

    #[test]
    fn sampling_input_request_decodes() {
        let r = CallToolResult::decode(
            br#"{"inputRequests":{"s":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":5}}}}"#,
        )
        .unwrap();
        assert!(!r.needs_input());
        assert_eq!(
            json::marshal_no_html(&r),
            br#"{"content":[],"inputRequests":{"s":{"method":"sampling/createMessage","params":{"maxTokens":5,"messages":[{"content":{"type":"text","text":"hi"},"role":"user"}]}}}}"#
        );
        let e = CallToolResult::decode(
            br#"{"inputRequests":{"s":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"resource_link","uri":"x"}}]}}}}"#,
        )
        .unwrap_err();
        assert_eq!(e.text(), r#"invalid content type "resource_link""#);
    }

    #[test]
    fn upstream_log_text_keeps_sdk_texts_only() {
        for t in [
            "nil content",
            r#"invalid content type "x""#,
            r#"unrecognized content type "x""#,
            r#"unsupported InputRequest method: "x""#,
        ] {
            assert_eq!(upstream_log_text(t), t);
        }
        assert_eq!(
            upstream_log_text(r#"tool_result nested content: invalid content type "RDSECRET1""#),
            r#"tool_result nested content: invalid content type "RDSECRET1""#
        );
        for t in [
            "json: cannot unmarshal string into Go value of type RDSECRET2",
            "invalid character 'R' looking for beginning of value RDSECRET3",
            "",
        ] {
            assert_eq!(upstream_log_text(t), DECODER_TEXT_WITHHELD);
        }
        assert_eq!(
            upstream_log_text("tool_result nested content: json: RDSECRET4"),
            format!("{SDK_NESTED_PREFIX}{DECODER_TEXT_WITHHELD}")
        );
        // The fragment must read back as Go's quoting of it, else withheld.
        for s in ["a\u{7}\u{7f}\u{1}\u{2028}é\"\\\t", "\u{10ffff}x", ""] {
            let q = gocompat::strconv::quote(s);
            assert_eq!(go_unquote(&q).as_deref(), Some(s), "{q}");
            let t = format!("invalid content type {q}");
            assert_eq!(upstream_log_text(&t), t);
        }
        for bad in [
            r#"invalid content type "a"b""#,
            r#"invalid content type "a"#,
            r#"invalid content type "\q""#,
            r#"invalid content type "\x80""#,
            "invalid content type RDSECRET12",
        ] {
            assert_eq!(upstream_log_text(bad), DECODER_TEXT_WITHHELD, "{bad}");
        }
    }
}
