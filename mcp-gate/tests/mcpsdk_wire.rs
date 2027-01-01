#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! go-sdk's wire layer (Task 13) against the oracle
//! (internal/mcpsdk/oracle_wire_test.go `TestOracleWire`):
//! `jsonrpc_decode` (DecodeMessage, EncodeMessage), `protocol_encode`
//! (a result decoded as the client does, answered by the server),
//! `sse_frames` (the client's SSE reading, the server's SSE writing) and
//! `cursor` (list pagination); and ruling R8's cursor envelope.

mod common;

use common::{load_obj_gz, Mismatches};
use serde_json::Value;

use mcp_gate::mcpsdk::cursor::{self, envelope};
use mcp_gate::mcpsdk::jsonrpc::{self, Id, Message};
use mcp_gate::mcpsdk::protocol::{self, SdkResult};
use mcp_gate::mcpsdk::sse::{self, Event, Parser, SseError};

/// One `sdkBytes` (`{"text": …}` or `{"hex": …}`).
fn bytes_of(v: &Value) -> Vec<u8> {
    match (v.get("text"), v.get("hex")) {
        (Some(t), None) => t.as_str().expect("text").as_bytes().to_vec(),
        (None, Some(h)) => hex::decode(h.as_str().expect("hex")).expect("hex"),
        (None, None) => Vec::new(),
        _ => panic!("bad bytes {v}"),
    }
}

fn opt_bytes(c: &Value, key: &str) -> Option<Vec<u8>> {
    c.get(key).filter(|v| !v.is_null()).map(bytes_of)
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ------------------------------------------------------------- JSON-RPC

#[test]
fn jsonrpc_decode_vectors() {
    let v = load_obj_gz("oracle/jsonrpc_decode.json.gz");
    let mut m = Mismatches::default();
    let mut arch = 0usize;
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let body = bytes_of(&c["body"]);
        let got = jsonrpc::decode_message(&body);
        if let Some(err) = opt_bytes(c, "err") {
            match got {
                Ok(msg) => m.add(format!(
                    "{}: Go refuses ({}), Rust accepts {msg:?}",
                    show(&body),
                    show(&err)
                )),
                Err(e) if e.text().as_bytes() != err.as_slice() => m.add(format!(
                    "{}: error text\n  go:   {}\n  rust: {}",
                    show(&body),
                    show(&err),
                    e.text()
                )),
                Err(_) => {}
            }
            continue;
        }
        let msg = match got {
            Ok(msg) => msg,
            Err(e) => {
                m.add(format!(
                    "{}: Go accepts, Rust refuses: {}",
                    show(&body),
                    e.text()
                ));
                continue;
            }
        };
        let id_v = &c["id"];
        let is_arch = id_v.get("arch").and_then(Value::as_bool).unwrap_or(false);
        let want_id = match id_v.get("kind").and_then(Value::as_str) {
            Some("int64") => id_v
                .get("value")
                .and_then(Value::as_str)
                .map(|s| Id::Int(s.parse().expect("int id"))),
            // The generator's `omitempty` drops an empty string id.
            Some("string") => Some(Id::Str(
                id_v.get("value")
                    .map_or(Some(""), Value::as_str)
                    .expect("string id")
                    .to_string(),
            )),
            _ => Some(Id::None),
        };
        let (kind, id, method, params, result, error) = match &msg {
            Message::Request { id, method, params } => (
                "request",
                id.clone(),
                Some(method.as_bytes().to_vec()),
                params.clone(),
                None,
                None,
            ),
            Message::Response { id, result, error } => (
                "response",
                id.clone(),
                None,
                None,
                result.clone(),
                error.clone(),
            ),
        };
        if c["kind"].as_str() != Some(kind) {
            m.add(format!("{}: kind {kind}, Go {}", show(&body), c["kind"]));
            continue;
        }
        if is_arch {
            // A float id outside int64: Go's conversion is the CPU's
            // (amd64: MinInt64, arm64 saturates); the vector records no
            // value. Rust follows the target it is built for.
            arch += 1;
            let f = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v["id"].as_f64());
            let want = match f {
                Some(f) if f < 0.0 => i64::MIN,
                Some(_) if cfg!(target_arch = "aarch64") => i64::MAX,
                Some(_) => i64::MIN,
                None => {
                    m.add(format!("{}: arch id unreadable", show(&body)));
                    continue;
                }
            };
            if id != Id::Int(want) {
                m.add(format!("{}: arch id {id:?}, want {want}", show(&body)));
            }
            continue;
        }
        if want_id.as_ref() != Some(&id) {
            m.add(format!("{}: id {id:?}, Go {id_v}", show(&body)));
        }
        if opt_bytes(c, "method") != method {
            m.add(format!("{}: method {method:?}", show(&body)));
        }
        if opt_bytes(c, "params") != params {
            m.add(format!(
                "{}: params {:?}",
                show(&body),
                params.map(|p| show(&p))
            ));
        }
        if opt_bytes(c, "result") != result {
            m.add(format!(
                "{}: result {:?}",
                show(&body),
                result.map(|p| show(&p))
            ));
        }
        let want_err = c.get("error").filter(|e| !e.is_null());
        match (want_err, &error) {
            (None, None) => {}
            (Some(we), Some(e)) => {
                let same = we["code"].as_i64() == Some(e.code)
                    && bytes_of(&we["message"]) == e.message.as_bytes()
                    && opt_bytes(we, "data") == e.data;
                if !same {
                    m.add(format!("{}: error {e:?}, Go {we}", show(&body)));
                }
            }
            _ => m.add(format!("{}: error {error:?}, Go {want_err:?}", show(&body))),
        }
        let enc = jsonrpc::encode(&msg);
        let want = opt_bytes(c, "encoded").unwrap_or_default();
        if enc != want {
            m.add(format!(
                "{}: encoded\n  go:   {}\n  rust: {}",
                show(&body),
                show(&want),
                show(&enc)
            ));
        }
    }
    assert!(arch > 0, "no arch-dependent id case");
    m.finish("jsonrpc_decode");
}

// ------------------------------------------------------------- protocol

/// Go's error texts the vector holds that are go-sdk's own (not a JSON
/// decoder's): compared exactly. The decoders' texts are compared as
/// error-or-not (PORTING.md "JSON call sites": Task 13 note).
const SDK_TEXTS: &[&str] = &[
    "nil content",
    "unrecognized content type ",
    "invalid content type ",
    "tool_result nested content: ",
    "unsupported InputRequest method: ",
];

fn answer_of<T: SdkResult>(input: &[u8], id: i64) -> Result<Vec<u8>, String> {
    let v = T::decode(input).map_err(|e| e.text())?;
    Ok(jsonrpc::encode(&jsonrpc::response(Id::Int(id), &v)))
}

fn protocol_answer(typ: &str, input: &[u8], id: i64) -> Result<Vec<u8>, String> {
    match typ {
        "ListToolsResult" => answer_of::<protocol::ListToolsResult>(input, id),
        "ListResourcesResult" => answer_of::<protocol::ListResourcesResult>(input, id),
        "ListResourceTemplatesResult" => {
            answer_of::<protocol::ListResourceTemplatesResult>(input, id)
        }
        "ListPromptsResult" => answer_of::<protocol::ListPromptsResult>(input, id),
        "CallToolResult" => answer_of::<protocol::CallToolResult>(input, id),
        "GetPromptResult" => answer_of::<protocol::GetPromptResult>(input, id),
        "ReadResourceResult" => answer_of::<protocol::ReadResourceResult>(input, id),
        "InitializeResult" => answer_of::<protocol::InitializeResult>(input, id),
        "ElicitResult" => answer_of::<protocol::ElicitResult>(input, id),
        t => panic!("unknown type {t}"),
    }
}

#[test]
fn protocol_encode_vectors() {
    let v = load_obj_gz("oracle/protocol_encode.json.gz");
    let mut m = Mismatches::default();
    let mut sampling = 0usize;
    for c in v["cases"].as_array().expect("cases") {
        if show(&bytes_of(&c["input"])).contains("\"sampling/createMessage\"") {
            sampling += 1;
        }
        m.checked();
        let typ = c["type"].as_str().expect("type");
        let input = bytes_of(&c["input"]);
        let id = c.get("id").and_then(Value::as_i64).unwrap_or(0);
        let got = protocol_answer(typ, &input, id);
        match (opt_bytes(c, "err"), opt_bytes(c, "answer"), got) {
            (Some(err), _, Ok(a)) => m.add(format!(
                "{typ} {}: Go refuses ({}), Rust answers {}",
                show(&input),
                show(&err),
                show(&a)
            )),
            (Some(err), _, Err(e)) => {
                let go = show(&err);
                if SDK_TEXTS.iter().any(|p| go.starts_with(p)) && go != e {
                    m.add(format!(
                        "{typ} {}: error\n  go:   {go}\n  rust: {e}",
                        show(&input)
                    ));
                }
            }
            (None, Some(_), Err(e)) => m.add(format!(
                "{typ} {}: Go answers, Rust refuses: {e}",
                show(&input)
            )),
            (None, Some(want), Ok(a)) => {
                if a != want {
                    m.add(format!(
                        "{typ} {}\n  go:   {}\n  rust: {}",
                        show(&input),
                        show(&want),
                        show(&a)
                    ));
                }
            }
            (None, None, _) => panic!("case with neither err nor answer"),
        }
    }
    assert!(sampling > 1000, "too few sampling cases: {sampling}");
    m.finish("protocol_encode");
}

/// R11 withdrawn: the sampling relays Go makes (a tools/call result whose
/// sampling entry isn't marked input_required, so the bridge relays it
/// whole; prompts and resources, where the bridge drops inputRequests),
/// answered byte for byte as Go does. Each must also be in the vector.
#[test]
fn protocol_sampling_relays_pinned() {
    const P: &str =
        r#"{"s":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":5}}}"#;
    const A: &str =
        r#"{"s":{"method":"sampling/createMessage","params":{"maxTokens":5,"messages":[]}}}"#;
    let pins: [(&str, i64, String, String); 6] = [
        (
            "CallToolResult",
            520,
            format!(r#"{{"inputRequests":{P},"RESULTTYPE":"input_required"}}"#),
            format!(r#"{{"content":[],"inputRequests":{A}}}"#),
        ),
        (
            "CallToolResult",
            521,
            format!(r#"{{"inputRequests":{P},"resultType":null}}"#),
            format!(r#"{{"content":[],"inputRequests":{A}}}"#),
        ),
        (
            "CallToolResult",
            522,
            format!(r#"{{"inputRequests":{P},"resultType":"s"}}"#),
            format!(r#"{{"content":[],"resultType":"s","inputRequests":{A}}}"#),
        ),
        (
            "CallToolResult",
            524,
            format!(r#"{{"inputRequests":{P}}}"#),
            format!(r#"{{"content":[],"inputRequests":{A}}}"#),
        ),
        (
            "GetPromptResult",
            1694,
            format!(r#"{{"messages":[],"inputRequests":{P}}}"#),
            format!(r#"{{"messages":[],"inputRequests":{A}}}"#),
        ),
        (
            "ReadResourceResult",
            2298,
            format!(r#"{{"contents":[],"inputRequests":{P}}}"#),
            format!(r#"{{"ttlMs":0,"cacheScope":"","contents":[],"inputRequests":{A}}}"#),
        ),
    ];
    let v = load_obj_gz("oracle/protocol_encode.json.gz");
    let cases = v["cases"].as_array().expect("cases");
    for (typ, id, input, result) in pins {
        let want = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#);
        let go = cases
            .iter()
            .find(|c| c["type"] == typ && c["id"].as_i64() == Some(id))
            .unwrap_or_else(|| panic!("{typ} {id}: not in protocol_encode"));
        assert_eq!(
            bytes_of(&go["input"]),
            input.as_bytes(),
            "{typ} {id}: input"
        );
        assert_eq!(bytes_of(&go["answer"]), want.as_bytes(), "{typ} {id}: Go");
        assert_eq!(
            protocol_answer(typ, input.as_bytes(), id).unwrap(),
            want.as_bytes(),
            "{typ} {id}: Rust"
        );
        if typ == "CallToolResult" {
            let r = protocol::CallToolResult::decode(input.as_bytes()).unwrap();
            // Go's bridge relays these whole; R12 refuses them.
            assert!(!r.needs_input(), "{id}");
            assert!(r.mislabelled_input(), "{id}");
        }
    }
}

/// The relay oracle (go-sdk's server and client in memory, the gate's
/// tools/call answered with the case's result): what the client gets and
/// does. Rust decodes the same result; on 2025-11-25 it re-encodes to the
/// client's bytes; `needs_input || mislabelled_input` (R12) holds
/// wherever go-sdk's client acted (a handler or a retry), and exactly
/// where 2026-07-28 labels the result input_required.
#[test]
fn relay_input_requests_vectors() {
    let v = load_obj_gz("oracle/relay_input_requests.json.gz");
    let mut m = Mismatches::default();
    let mut acted = 0usize;
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let name = c["name"].as_str().expect("name");
        let proto = c["protocol"].as_str().expect("protocol");
        let result = c["result"].as_str().expect("result");
        let first = bytes_of(&c["first"]);
        let r = match protocol::CallToolResult::decode(result.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                m.add(format!("{name} {proto}: Rust refuses {}", e.text()));
                continue;
            }
        };
        let handled: u64 = ["sampling", "elicitation", "roots"]
            .iter()
            .map(|k| c["handled"][k].as_u64().expect("handled"))
            .sum();
        // Go's server labels input_required exactly these (asksForInput).
        let asks = r.needs_input() || r.mislabelled_input();
        // The client acted: ran a handler or called again (an empty map
        // is retried as load shedding, a bare requestState on 2026-07-28
        // as a multi round trip). An unlabelled one is R12's refusal.
        let calls = c["calls"].as_u64().expect("calls");
        if handled > 0 || calls > 1 {
            acted += 1;
            if !asks {
                m.add(format!(
                    "{name} {proto}: client acted ({handled} handled, {calls} calls), neither needs_input nor mislabelled"
                ));
            }
        }
        // R12: every mislabelled shape, and the controls (none, null, a
        // correctly labelled result: Go's screen, not R12).
        let want_mislabelled = match name {
            "sampling_no_result_type"
            | "sampling_complete"
            | "sampling_with_content"
            | "elicit_no_result_type"
            | "roots_no_result_type"
            | "nine_elicits_no_result_type"
            | "empty_input_requests"
            | "request_state_only" => true,
            "no_input_requests" | "null_input_requests" | "elicit_input_required" => false,
            n => panic!("unclassified relay case {n}"),
        };
        if want_mislabelled != r.mislabelled_input() {
            m.add(format!(
                "{name} {proto}: mislabelled_input {}",
                r.mislabelled_input()
            ));
        }
        if (name == "elicit_input_required") != r.needs_input() {
            m.add(format!("{name} {proto}: needs_input {}", r.needs_input()));
        }
        let labelled = show(&first).contains(r#""resultType":"input_required""#);
        match proto {
            "2025-11-25" => {
                let enc = gocompat::json::marshal_no_html(&r);
                if enc != first {
                    m.add(format!(
                        "{name} {proto}:\n  go:   {}\n  rust: {}",
                        show(&first),
                        show(&enc)
                    ));
                }
                // The old protocol keeps the upstream's own label.
                if labelled != r.needs_input() {
                    m.add(format!("{name} {proto}: label {labelled}"));
                }
            }
            "2026-07-28" => {
                if labelled != asks {
                    m.add(format!("{name} {proto}: Go labels {labelled}, Rust {asks}"));
                }
            }
            p => panic!("protocol {p}"),
        }
    }
    assert!(acted >= 15, "acted {acted}");
    assert_eq!(v["cases"].as_array().unwrap().len(), 22);
    m.finish("relay_input_requests");
}

/// E10 extended: a quoted upstream fragment inside go-sdk's or jsonrpc2's
/// own text is clipped to 256 bytes in the log text (Go's quoting kept;
/// cut at a character boundary); Go's full text stays `text()`.
#[test]
fn upstream_error_log_texts_clip_fragments() {
    let max = protocol::LOG_FRAGMENT_MAX;
    assert_eq!(max, 256);
    let q = gocompat::strconv::quote;
    let long = "RDSECRET11".repeat(40); // 400 bytes
    let clipped = &long[..max];
    // (result body, fragment, Go's text prefix)
    let multi = format!("{}é{}", "a".repeat(max - 1), "z".repeat(50));
    let escaped = format!("\n{}", "b".repeat(400));
    let cases: Vec<(String, String, &str)> = vec![
        (
            format!(r#"{{"content":[{{"type":"{long}"}}]}}"#),
            long.clone(),
            "unrecognized content type ",
        ),
        (
            format!(r#"{{"inputRequests":{{"s":{{"method":"{long}"}}}}}}"#),
            long.clone(),
            "unsupported InputRequest method: ",
        ),
        (
            format!(r#"{{"content":[{{"type":"{multi}"}}]}}"#),
            multi.clone(),
            "unrecognized content type ",
        ),
        (
            format!(r#"{{"content":[{{"type":"\n{}"}}]}}"#, "b".repeat(400)),
            escaped.clone(),
            "unrecognized content type ",
        ),
    ];
    let want_clip = |f: &str| -> String {
        let mut end = max.min(f.len());
        while !f.is_char_boundary(end) {
            end -= 1;
        }
        q(&f[..end])
    };
    for (body, frag, prefix) in &cases {
        let e = protocol::CallToolResult::decode(body.as_bytes()).unwrap_err();
        assert_eq!(e.text(), format!("{prefix}{}", q(frag)), "Go's text kept");
        let log = protocol::upstream_log_text(&e.text());
        assert_eq!(log, format!("{prefix}{}", want_clip(frag)));
        assert!(log.len() <= prefix.len() + 2 + 2 * max, "{}", log.len());
    }
    assert_eq!(want_clip(&long), q(clipped));
    assert_eq!(want_clip(&multi), q(&"a".repeat(max - 1)));
    assert!(want_clip(&escaped).starts_with(r#""\nbbb"#));
    // Inside tool_result's nested wrap.
    let body = format!(
        r#"{{"content":[{{"type":"tool_result","toolUseId":"t","content":[{{"type":"{long}"}}]}}]}}"#
    );
    let e = protocol::CallToolResult::decode(body.as_bytes()).unwrap_err();
    assert_eq!(
        protocol::upstream_log_text(&e.text()),
        format!(
            "tool_result nested content: invalid content type {}",
            q(clipped)
        )
    );
    // jsonrpc2: the version tag and a numeric id.
    let body = format!(r#"{{"jsonrpc":"{long}","id":1,"result":{{}}}}"#);
    let e = jsonrpc::decode_message(body.as_bytes()).unwrap_err();
    assert_eq!(
        e.text(),
        format!(
            r#"invalid message version tag {}; expected "2.0""#,
            q(&long)
        )
    );
    assert_eq!(
        e.log_text(),
        format!(
            r#"invalid message version tag {}; expected "2.0""#,
            q(clipped)
        )
    );
    let digits = format!("1{}", "0".repeat(400));
    let body = format!(r#"{{"jsonrpc":"2.0","id":{digits},"result":{{}}}}"#);
    let e = jsonrpc::decode_message(body.as_bytes()).unwrap_err();
    assert_eq!(
        e.text(),
        format!("parse error: invalid numeric ID {}", q(&digits))
    );
    assert_eq!(
        e.log_text(),
        format!("parse error: invalid numeric ID {}", q(&digits[..max]))
    );
    // Short fragments are untouched.
    let e = protocol::CallToolResult::decode(br#"{"content":[{"type":"x"}]}"#).unwrap_err();
    assert_eq!(protocol::upstream_log_text(&e.text()), e.text());
}

/// E10: a result's decode error logs go-sdk's own texts, never the
/// decoder's (which quote the upstream's bytes).
#[test]
fn upstream_error_log_texts() {
    let sdk = [
        (
            r#"{"content":[{"type":"bogus"}]}"#,
            r#"unrecognized content type "bogus""#,
        ),
        (r#"{"content":[null]}"#, "nil content"),
        (
            r#"{"inputRequests":{"s":{"method":"RDSECRET5/x"}}}"#,
            r#"unsupported InputRequest method: "RDSECRET5/x""#,
        ),
    ];
    for (input, want) in sdk {
        let e = protocol::CallToolResult::decode(input.as_bytes()).unwrap_err();
        assert_eq!(protocol::upstream_log_text(&e.text()), want, "{input}");
    }
    for input in [
        r#"{"content":"RDSECRET6"}"#,
        r#"{"isError":"RDSECRET7"}"#,
        "RDSECRET8",
        r#"{"content":[{"type":"text","text":1}],"RDSECRET9":1"#,
    ] {
        let e = protocol::CallToolResult::decode(input.as_bytes()).unwrap_err();
        let log = protocol::upstream_log_text(&e.text());
        assert_eq!(
            log,
            protocol::DECODER_TEXT_WITHHELD,
            "{input}: {}",
            e.text()
        );
        assert!(!log.contains("RDSECRET"));
    }
    // JSON-RPC: jsonrpc2's own texts as they are, the decoder's withheld.
    let e = jsonrpc::decode_message(br#"{"jsonrpc":"1.0","id":1,"result":{}}"#).unwrap_err();
    assert_eq!(e.log_text(), e.text());
    for body in [
        &br#"{"jsonrpc":"2.0","id":1,"result":RDSECRET10}"#[..],
        br#"{"jsonrpc":"2.0","id":1,"method":5}"#,
    ] {
        let e = jsonrpc::decode_message(body).unwrap_err();
        assert!(e.text().starts_with("unmarshaling jsonrpc message: "));
        assert_eq!(
            e.log_text(),
            format!(
                "unmarshaling jsonrpc message: {}",
                protocol::DECODER_TEXT_WITHHELD
            )
        );
    }
}

// ------------------------------------------------------------------ SSE

/// The call the vectors' client sent (id 1).
const CALL_SUMMARY: &str = "sending \"tools/list\"";

/// The client's `processStream` over `events`, as the vector records it:
/// every message read before the call's end, and the end.
fn process_stream(
    script: &[u8],
    max: usize,
    chunk: usize,
) -> (Vec<Vec<u8>>, String, Option<String>) {
    let mut p = Parser::new(max);
    let mut items: Vec<Result<Event, SseError>> = Vec::new();
    if chunk == 0 {
        items.extend(p.push(script));
    } else {
        for c in script.chunks(chunk) {
            items.extend(p.push(c));
        }
    }
    items.extend(p.finish());
    let mut msgs = Vec::new();
    let mut last_id = Vec::new();
    for it in items {
        let evt = match it {
            Err(e) => {
                return (
                    msgs,
                    "call_error".into(),
                    Some(format!("{CALL_SUMMARY}: {}", e.text())),
                )
            }
            Ok(evt) => evt,
        };
        if !evt.id.is_empty() {
            last_id = evt.id.clone();
        }
        if evt.data.is_empty() {
            continue;
        }
        if !evt.name.is_empty() && evt.name != b"message" {
            continue;
        }
        let msg = match jsonrpc::decode_message(&evt.data) {
            Ok(m) => m,
            Err(e) => {
                return (
                    msgs,
                    "call_error".into(),
                    Some(format!(
                        "{CALL_SUMMARY}: failed to decode event: {}",
                        e.text()
                    )),
                )
            }
        };
        msgs.push(jsonrpc::encode(&msg));
        if let Message::Response { id: Id::Int(1), .. } = msg {
            return (msgs, "response".into(), None);
        }
    }
    if last_id.is_empty() {
        return (
            msgs,
            "call_error".into(),
            Some("request terminated without response".into()),
        );
    }
    (msgs, "reconnect".into(), None)
}

#[test]
fn sse_frames_vectors() {
    let v = load_obj_gz("oracle/sse_frames.json.gz");
    let mut m = Mismatches::default();
    for c in v["parse"].as_array().expect("parse") {
        let script = bytes_of(&c["script"]);
        let max = usize::try_from(c["max_event"].as_i64().expect("max_event")).expect("max");
        let want_msgs: Vec<Vec<u8>> = c["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(bytes_of)
            .collect();
        let want_end = c["end"].as_str().expect("end").to_string();
        let want_err = opt_bytes(c, "end_err").map(|b| show(&b));
        for chunk in [0usize, 1, 3, 7, 64] {
            m.checked();
            let (msgs, end, err) = process_stream(&script, max, chunk);
            if msgs != want_msgs || end != want_end || err != want_err {
                m.add(format!(
                    "{:?} max {max} chunk {chunk}:\n  go:   {want_end} {want_err:?} {:?}\n  rust: {end} {err:?} {:?}",
                    show(&script),
                    want_msgs.iter().map(|b| show(b)).collect::<Vec<_>>(),
                    msgs.iter().map(|b| show(b)).collect::<Vec<_>>()
                ));
            }
        }
    }
    // The server's SSE: each event written back is the body's bytes, and
    // each message (a tools/call result included) re-encodes to its data.
    for c in v["write"].as_array().expect("write") {
        m.checked();
        let body = bytes_of(&c["body"]);
        if c["content_type"] != "text/event-stream" {
            continue;
        }
        let mut p = Parser::new(0);
        let mut evts = p.push(&body);
        evts.extend(p.finish());
        let mut out = Vec::new();
        for e in evts {
            let e = e.expect("event");
            let msg = jsonrpc::decode_message(&e.data).expect("message");
            if let Message::Response {
                id,
                result: Some(r),
                ..
            } = &msg
            {
                if show(r).contains("\"content\"") {
                    let res = protocol::CallToolResult::decode(r).expect("result");
                    let again = jsonrpc::encode(&jsonrpc::response(id.clone(), &res));
                    if again != e.data {
                        m.add(format!(
                            "write: {} re-encodes as {}",
                            show(&e.data),
                            show(&again)
                        ));
                    }
                }
            }
            if jsonrpc::encode(&msg) != e.data {
                m.add(format!("write: {} re-encodes differently", show(&e.data)));
            }
            sse::write_event(&mut out, &e);
        }
        if out != body {
            m.add(format!(
                "write:\n  go:   {}\n  rust: {}",
                show(&body),
                show(&out)
            ));
        }
    }
    m.finish("sse_frames");
}

/// upstream.go:109: the client's MaxEventSize is the result cap + 1 MiB;
/// an event of exactly that many bytes (its blank line included) passes,
/// one byte more is refused before it ends.
#[test]
fn sse_event_cap_is_result_plus_1mib() {
    let max_result = usize::try_from(mcp_gate::config::FIXED_MAX_RESULT_BYTES).unwrap();
    let cap = sse::max_event_size(max_result);
    assert_eq!(cap, (16 << 20) + (1 << 20));
    let head = b"data: ";
    let fill = cap - head.len() - 2;
    let mut ev = Vec::with_capacity(cap + 1);
    ev.extend_from_slice(head);
    ev.resize(head.len() + fill, b'x');
    ev.extend_from_slice(b"\n\n");
    assert_eq!(ev.len(), cap);
    let mut p = Parser::new(cap);
    let got = p.push(&ev);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().unwrap().data.len(), fill);

    let want = format!("malformed event: SSE event exceeded {cap} bytes without terminating");
    // One byte more: the data line fills the budget, its blank line is
    // over it.
    let mut big = ev.clone();
    big.insert(head.len(), b'x');
    let mut p = Parser::new(cap);
    assert!(p.push(&big[..big.len() - 1]).is_empty());
    let got = p.push(&big[big.len() - 1..]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().unwrap_err().text(), want);
    assert!(p.is_done());
    // A line past the budget is refused while it is still open (Go: at
    // its next bufio fragment; the outcome is the same).
    let mut p = Parser::new(cap);
    let got = p.push(&big[..cap + 1]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().unwrap_err().text(), want);
    // At the end of the body the open event counts (Go reads EOF as its
    // blank line).
    let mut p = Parser::new(cap);
    assert!(p.push(&big[..big.len() - 1]).is_empty());
    let got = p.finish();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().unwrap().data.len(), fill + 1);
}

/// E3 (deny-side, PORTING): an upstream that sends part of an over-cap
/// event line and then stalls. Rust refuses at once (too large) without
/// waiting for more bytes or the end of the body; Go's scanner waits for
/// its next read and the call ends at the upstream timeout. Both deny;
/// the label and the stderr line differ.
#[test]
fn sse_over_cap_line_refused_without_waiting_e3_stall() {
    let cap = 64;
    let mut p = Parser::new(cap);
    let mut part = b"data: ".to_vec();
    part.resize(cap + 1, b'x');
    let got = p.push(&part);
    assert_eq!(got.len(), 1, "refused before the line ends");
    assert_eq!(
        got[0].as_ref().unwrap_err().text(),
        format!("malformed event: SSE event exceeded {cap} bytes without terminating")
    );
    assert!(p.is_done());
    // At the cap and still open: nothing yet (no early refusal).
    let mut p = Parser::new(cap);
    assert!(p.push(&part[..cap]).is_empty());
    assert!(!p.is_done());
}

/// The parser keeps its line buffer between lines (perf sse_100x64k):
/// lines that span chunks, one over `LINE_KEEP_MAX` (the buffer freed),
/// then shorter ones (a fresh buffer, then a kept one), each field kind
/// and CRLF ends give the same events at every chunk size as in one
/// push, and the per-event cap still counts from each event's start.
#[test]
fn sse_kept_line_buffer_same_events_at_every_chunking() {
    let big = sse::LINE_KEEP_MAX + 3000;
    let mut script = Vec::new();
    for (i, n) in [(0u8, 70_000usize), (1, big), (2, 5), (3, 9000), (4, 70_000)] {
        script
            .extend_from_slice(format!("id: e{i}\r\nevent: message\r\nretry: 1{i}\r\n").as_bytes());
        script.extend_from_slice(b"data: ");
        script.resize(script.len() + n, b'a' + i);
        script.extend_from_slice(b"\r\ndata: second\n\n");
    }
    script.extend_from_slice(b"data: tail");
    let all = {
        let mut p = Parser::new(0);
        let mut v = p.push(&script);
        v.extend(p.finish());
        v.into_iter().map(|e| e.expect("event")).collect::<Vec<_>>()
    };
    assert_eq!(all.len(), 6);
    for (i, e) in all.iter().take(5).enumerate() {
        assert_eq!(e.id, format!("e{i}").into_bytes());
        assert_eq!(e.name, b"message");
        assert_eq!(e.retry, format!("1{i}").into_bytes());
        assert!(e.data.ends_with(b"\nsecond"));
    }
    assert_eq!(all[1].data.len(), big + "\nsecond".len());
    assert_eq!(all[5].data, b"tail");
    for chunk in [1usize, 2, 7, 4096, 65_536] {
        let mut p = Parser::new(0);
        let mut got = Vec::new();
        for c in script.chunks(chunk) {
            got.extend(p.push(c));
        }
        got.extend(p.finish());
        let got: Vec<_> = got.into_iter().map(|e| e.expect("event")).collect();
        assert!(got == all, "chunk {chunk}: the events differ");
    }
    // The cap counts each event's own bytes, newlines included, after a
    // kept buffer: event 1 is 17 + 1 bytes; event 2 passes a cap of 18
    // with the same size, one byte more is refused.
    for (fill, ok) in [(10usize, true), (11, false)] {
        let mut s = b"data: 0123456789\n\n".to_vec();
        s.extend_from_slice(b"data: ");
        s.resize(s.len() + fill, b'x');
        s.extend_from_slice(b"\n\n");
        for chunk in [1usize, 5, 64] {
            let mut p = Parser::new(18);
            let mut got = Vec::new();
            for c in s.chunks(chunk) {
                got.extend(p.push(c));
            }
            assert_eq!(got.len(), 2, "fill {fill} chunk {chunk}");
            assert!(got[0].is_ok());
            assert_eq!(got[1].is_ok(), ok, "fill {fill} chunk {chunk}");
        }
    }
}

// -------------------------------------------------------------- cursors

/// The oracle server's tools t0..t9, page size 2: `featureSet.above`.
fn page(after: Option<&[u8]>) -> (Vec<String>, Option<String>) {
    let all: Vec<String> = (0..10).map(|i| format!("t{i}")).collect();
    let rest: Vec<&String> = all
        .iter()
        .filter(|n| after.is_none_or(|a| n.as_bytes() > a))
        .collect();
    let names: Vec<String> = rest.iter().take(2).map(|s| s.to_string()).collect();
    let next = (rest.len() > 2).then(|| cursor::encode(names.last().unwrap()));
    (names, next)
}

#[test]
fn cursor_vectors() {
    let v = load_obj_gz("oracle/cursor.json.gz");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let text = show(&bytes_of(&c["cursor"]));
        let got = if text.is_empty() {
            Ok(page(None))
        } else {
            cursor::decode(&text).map(|uid| page(Some(&uid)))
        };
        let want_code = c.get("code").and_then(Value::as_i64);
        match (want_code, got) {
            (Some(code), Ok(p)) => {
                m.add(format!("{text:?}: Go refuses ({code}), Rust pages {p:?}"))
            }
            (Some(code), Err(_)) => {
                if code != mcp_gate::mcpsdk::CODE_INVALID_PARAMS {
                    m.add(format!("{text:?}: Go's code {code}"));
                }
            }
            (None, Err(e)) => m.add(format!("{text:?}: Go pages, Rust refuses {e:?}")),
            (None, Ok((names, next))) => {
                let want_names: Vec<String> =
                    c.get("names").map(common::str_list).unwrap_or_default();
                let want_next = c.get("next").and_then(Value::as_str).map(str::to_string);
                if names != want_names || next != want_next {
                    m.add(format!(
                        "{text:?}: Go {want_names:?} {want_next:?}, Rust {names:?} {next:?}"
                    ));
                }
            }
        }
    }
    m.finish("cursor");
}

#[test]
fn cursor_error_never_echoes_the_cursor() {
    let c = "RDSECRET1-not-base64!";
    let e = cursor::decode(c).unwrap_err();
    assert!(!format!("{e}").contains("RDSECRET1"));
    assert!(!format!("{e:?}").contains("RDSECRET1"));
    let gob_err =
        cursor::decode(&gocompat::base64::URL_PADDED.encode_to_string(b"RDSECRET2")).unwrap_err();
    assert!(!format!("{gob_err} {gob_err:?}").contains("RDSECRET2"));
    // Go's own text echoes it (tests only).
    assert!(show(gob_err.go_text()).contains(", cursor: "));
}

// ------------------------------------------------- R8: cursor envelope

fn key(b: u8) -> envelope::Key {
    envelope::Key::for_tests([b; 32])
}

const SCOPE: envelope::Scope<'static> = envelope::Scope {
    method: "tools/list",
    person: "alice",
    session: "s1",
    upstream: "gitea",
};

#[test]
fn envelope_round_trip_gives_the_exact_inner_bytes() {
    let k = key(7);
    for inner in [
        b"".to_vec(),
        cursor::encode("t3").into_bytes(),
        vec![0u8, 255, b'=', b'\n'],
    ] {
        let w = envelope::wrap(&k, &SCOPE, &inner).unwrap();
        assert!(w
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_eq!(envelope::unwrap(&k, &SCOPE, &w).unwrap(), inner);
    }
}

#[test]
fn envelope_tampered_tag_or_inner_refused() {
    let k = key(7);
    let w = envelope::wrap(&k, &SCOPE, cursor::encode("t3").as_bytes()).unwrap();
    let raw = gocompat::base64::Encoding::RAW_URL
        .decode_string(w.as_bytes())
        .unwrap();
    for i in [1usize, 16, 32, 33, raw.len() - 1] {
        let mut t = raw.clone();
        t[i] ^= 1;
        let tw = gocompat::base64::Encoding::RAW_URL.encode_to_string(&t);
        assert_eq!(
            envelope::unwrap(&k, &SCOPE, &tw),
            Err(envelope::Refused::Tag),
            "byte {i}"
        );
    }
    let mut t = raw.clone();
    t[0] = 2;
    let tw = gocompat::base64::Encoding::RAW_URL.encode_to_string(&t);
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &tw),
        Err(envelope::Refused::Version)
    );
    // Truncated below the tag, padded, a foreign alphabet, non-canonical.
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, "AQ"),
        Err(envelope::Refused::Encoding)
    );
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, ""),
        Err(envelope::Refused::Encoding)
    );
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &format!("{w}=")),
        Err(envelope::Refused::Encoding)
    );
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &w.replace('-', "+")),
        if w.contains('-') {
            Err(envelope::Refused::Encoding)
        } else {
            Ok(cursor::encode("t3").into_bytes())
        }
    );
    let one = gocompat::base64::Encoding::RAW_URL.encode_to_string(&raw[..raw.len() - 1]);
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &one),
        Err(envelope::Refused::Tag)
    );
}

#[test]
fn envelope_replay_in_another_scope_refused() {
    let k = key(7);
    let w = envelope::wrap(&k, &SCOPE, b"inner").unwrap();
    let others = [
        envelope::Scope {
            method: "prompts/list",
            ..SCOPE
        },
        envelope::Scope {
            person: "bob",
            ..SCOPE
        },
        envelope::Scope {
            session: "s2",
            ..SCOPE
        },
        envelope::Scope {
            upstream: "gitea-b",
            ..SCOPE
        },
        // The length prefixes keep field boundaries apart.
        envelope::Scope {
            person: "alices",
            session: "1",
            ..SCOPE
        },
    ];
    for s in others {
        assert_eq!(
            envelope::unwrap(&k, &s, &w),
            Err(envelope::Refused::Tag),
            "{s:?}"
        );
    }
    assert_eq!(envelope::unwrap(&k, &SCOPE, &w).unwrap(), b"inner");
}

#[test]
fn envelope_new_key_refused() {
    let w = envelope::wrap(&key(7), &SCOPE, b"inner").unwrap();
    assert_eq!(
        envelope::unwrap(&key(8), &SCOPE, &w),
        Err(envelope::Refused::Tag)
    );
    let fresh = envelope::Key::generate().unwrap();
    assert_eq!(
        envelope::unwrap(&fresh, &SCOPE, &w),
        Err(envelope::Refused::Tag)
    );
    assert_eq!(format!("{fresh:?}"), "Key(<redacted>)");
}

/// I2: wrap takes any inner up to the result cap; a client cursor is
/// capped at the request body cap before base64.
#[test]
fn envelope_bounds_are_the_gate_caps() {
    assert_eq!(
        envelope::MAX_INNER as i64,
        mcp_gate::config::FIXED_MAX_RESULT_BYTES
    );
    assert_eq!(
        envelope::MAX_ENVELOPE_LEN as i64,
        mcp_gate::config::FIXED_MAX_REQUEST_BYTES
    );
}

#[test]
fn envelope_oversize_refused_before_base64() {
    let k = key(7);
    // Not even base64: the length decides first.
    let long = "!".repeat(envelope::MAX_ENVELOPE_LEN + 1);
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &long),
        Err(envelope::Refused::Oversize)
    );
    let edge = "!".repeat(envelope::MAX_ENVELOPE_LEN);
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &edge),
        Err(envelope::Refused::Encoding)
    );
    let big = vec![0u8; envelope::MAX_INNER + 1];
    assert_eq!(
        envelope::wrap(&k, &SCOPE, &big),
        Err(envelope::Refused::Oversize)
    );
    // The largest inner still fits the request cap once wrapped: 4/3 of
    // (33 + n) ≤ 8 MiB.
    let fits = envelope::MAX_ENVELOPE_LEN / 4 * 3 - envelope::OVERHEAD;
    let w = envelope::wrap(&k, &SCOPE, &vec![7u8; fits]).unwrap();
    assert_eq!(w.len(), envelope::MAX_ENVELOPE_LEN);
    assert_eq!(envelope::unwrap(&k, &SCOPE, &w).unwrap().len(), fits);
    // The 6–8 MiB band (deny-side, PORTING R8): wrapped, but too long to
    // come back; Go's bare cursor of that size could.
    for n in [fits + 1, 7 << 20, envelope::MAX_INNER] {
        let w = envelope::wrap(&k, &SCOPE, &vec![7u8; n]).unwrap();
        assert!(w.len() > envelope::MAX_ENVELOPE_LEN);
        assert_eq!(
            envelope::unwrap(&k, &SCOPE, &w),
            Err(envelope::Refused::Oversize),
            "{n}"
        );
    }
}

/// I1: an empty cursor is no cursor, both ways.
#[test]
fn envelope_empty_cursor_passes_through() {
    let k = key(7);
    assert_eq!(envelope::wrap_next(&k, &SCOPE, "").unwrap(), "");
    assert_eq!(envelope::unwrap_client(&k, &SCOPE, "").unwrap(), "");
    let next = cursor::encode("t3");
    let w = envelope::wrap_next(&k, &SCOPE, &next).unwrap();
    assert!(!w.is_empty() && w != next);
    assert_eq!(envelope::unwrap_client(&k, &SCOPE, &w).unwrap(), next);
    // Anything non-empty must verify: a bare Go cursor is refused.
    assert!(envelope::unwrap_client(&k, &SCOPE, &next).is_err());
    // An inner that isn't UTF-8 (wrap only, never wrap_next) is refused.
    let raw = envelope::wrap(&k, &SCOPE, &[0xff]).unwrap();
    assert_eq!(
        envelope::unwrap_client(&k, &SCOPE, &raw),
        Err(envelope::Refused::Encoding)
    );
}

#[test]
fn envelope_refusals_never_echo_the_cursor() {
    let k = key(7);
    let c = "RDSECRET3";
    for r in [
        envelope::unwrap(&k, &SCOPE, c).unwrap_err(),
        envelope::unwrap(&k, &SCOPE, "RDSECRET3!").unwrap_err(),
    ] {
        assert!(!format!("{r} {r:?}").contains("RDSECRET3"));
    }
}

// The gob builders (encoding/gob's wire by hand) for the shapes Go
// crashes or spins on: tests/common/gob_shapes.rs.
use common::gob_shapes::{deep_value, fnv64a, map_spin};

/// R8: the cursors Go's gob decoder panics on (A), recurses itself to
/// death on (B: 3,000,000 nested values) or spins on for ever (D: 2^62
/// empty map pairs), as a client would send them — bare, or inside a
/// forged envelope — are refused by the envelope check, before any
/// decoding or forwarding (nothing reaches `cursor::decode` or an
/// upstream: `unwrap` is the gate's only way to an inner cursor).
#[test]
fn envelope_refuses_the_gob_attack_shapes_before_decoding() {
    let pin = |name: &str| common::load_obj(&format!("accepted/{name}"));
    let a = pin("gob_go_panic_ign_struct_overflow.json")["cursor_b64url"]
        .as_str()
        .unwrap()
        .to_string();
    let b = deep_value(3_000_000);
    let bp = pin("gob_nesting_3000000.json");
    assert_eq!(b.len() as u64, bp["gob_len"].as_u64().unwrap());
    assert_eq!(fnv64a(&b), bp["gob_fnv64a"].as_str().unwrap());
    let d = map_spin(1 << 62);
    let dp = pin("gob_map_pairs_2p62.json");
    assert_eq!(d.len() as u64, dp["gob_len"].as_u64().unwrap());
    assert_eq!(fnv64a(&d), dp["gob_fnv64a"].as_str().unwrap());
    let b = gocompat::base64::URL_PADDED.encode_to_string(&b);
    let d = gocompat::base64::URL_PADDED.encode_to_string(&d);

    let k = key(7);
    for (shape, inner) in [("A", &a), ("B", &b), ("D", &d)] {
        // Bare (Go's cursor form: padded, so usually not even our
        // alphabet; a length that needs no '=' decodes and fails the
        // version byte, or the tag).
        let bare = envelope::unwrap(&k, &SCOPE, inner).unwrap_err();
        assert!(
            matches!(
                bare,
                envelope::Refused::Encoding | envelope::Refused::Version | envelope::Refused::Tag
            ),
            "{shape}: {bare:?}"
        );
        // A forged envelope: the right version, a made-up tag.
        let mut raw = vec![envelope::VERSION];
        raw.extend_from_slice(&[0x5a; 32]);
        raw.extend_from_slice(inner.as_bytes());
        let forged = gocompat::base64::Encoding::RAW_URL.encode_to_string(&raw);
        assert_eq!(
            envelope::unwrap(&k, &SCOPE, &forged),
            Err(envelope::Refused::Tag),
            "{shape}"
        );
    }
    // And had one got through, the decode itself is bounded and total.
    assert_eq!(
        cursor::decode(&a).unwrap_err().kind(),
        cursor::CursorErrorKind::GoPanic
    );
    assert_eq!(
        cursor::decode(&d).unwrap_err().kind(),
        cursor::CursorErrorKind::Budget
    );
}

/// Go's conversion of bytes to UTF-8 as its JSON encoder writes them:
/// each byte of an invalid sequence one U+FFFD (the differential's rule,
/// written out here apart from gocompat's own).
fn go_lossy(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let mut w = 0;
        for n in 1..=4.min(b.len() - i) {
            if let Ok(s) = std::str::from_utf8(&b[i..i + n]) {
                if s.chars().count() == 1 {
                    w = n;
                    break;
                }
            }
        }
        if w == 0 {
            out.extend_from_slice("\u{fffd}".as_bytes());
            i += 1;
        } else {
            out.extend_from_slice(&b[i..i + w]);
            i += w;
        }
    }
    out
}

/// E11 (accepted/jsonrpc_e11_lossy_text.json): the decoder texts CI's
/// fuzz differential logged are Go's with each invalid byte one U+FFFD,
/// exactly the pinned Rust text, and the log text withholds them.
#[test]
fn e11_lossy_decode_texts_pinned() {
    let pin = common::load_obj("accepted/jsonrpc_e11_lossy_text.json");
    assert_eq!(pin["class"], "E11");
    let cases = pin["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let h = |k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
        let (body, go, want) = (h("body_hex"), h("go_text_hex"), h("rust_text_hex"));
        let e = jsonrpc::decode_message(&body).unwrap_err();
        assert_eq!(e.text().as_bytes(), want.as_slice(), "{name}");
        assert_eq!(
            go_lossy(&go),
            want,
            "{name}: the pin's Rust text is go_lossy(Go's)"
        );
        assert_ne!(go, want, "{name}: Go's text holds invalid UTF-8");
        assert!(
            e.log_text().ends_with(protocol::DECODER_TEXT_WITHHELD),
            "{name}: the log text withholds the decoder's"
        );
    }
}

#[test]
fn event_ids_round_trip() {
    let id = sse::format_event_id("abc", 7);
    assert_eq!(id, "abc_7");
    assert_eq!(sse::parse_event_id(&id), Some(("abc".to_string(), 7)));
    for bad in ["abc", "a_b_1", "a_-1", "a_x", "_"] {
        assert_eq!(sse::parse_event_id(bad), None, "{bad}");
    }
}
