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

/// The deny-side sampling cases (pinned by
/// accepted/protocol_r11_sampling_input_request.json): Go accepts an
/// `inputRequests` entry of method sampling/createMessage, Rust refuses.
fn is_sampling(input: &[u8]) -> bool {
    show(input).contains("\"sampling/createMessage\"")
}

#[test]
fn protocol_encode_vectors() {
    let v = load_obj_gz("oracle/protocol_encode.json.gz");
    let mut m = Mismatches::default();
    let mut sampling = 0usize;
    for c in v["cases"].as_array().expect("cases") {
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
            (None, Some(_), Err(e)) if e == protocol::ERR_SAMPLING_INPUT && is_sampling(&input) => {
                sampling += 1;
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
    assert!(sampling > 0, "no sampling deny-side case");
    println!("protocol_encode: {sampling} sampling cases refused (deny-side, pinned)");
    m.finish("protocol_encode");
}

/// The pin's request is refused by Rust and answered by Go (the answer
/// is in protocol_encode.json.gz).
#[test]
fn protocol_sampling_pin() {
    let pin = common::load_obj("accepted/protocol_r11_sampling_input_request.json");
    let v = load_obj_gz("oracle/protocol_encode.json.gz");
    let cases = v["cases"].as_array().expect("cases");
    let inputs = pin["inputs"].as_array().expect("inputs");
    assert!(!inputs.is_empty());
    for i in inputs {
        let input = i.as_str().expect("input");
        let go = cases
            .iter()
            .find(|c| c["type"] == "CallToolResult" && bytes_of(&c["input"]) == input.as_bytes())
            .unwrap_or_else(|| panic!("{input}: not in protocol_encode"));
        assert!(go.get("answer").is_some(), "{input}: Go no longer answers");
        let e = protocol::CallToolResult::decode(input.as_bytes()).unwrap_err();
        assert_eq!(e.text(), pin["rust"]["text"].as_str().unwrap(), "{input}");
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
    let max = vec![0u8; envelope::MAX_INNER];
    let w = envelope::wrap(&k, &SCOPE, &max).unwrap();
    assert_eq!(w.len(), envelope::MAX_ENVELOPE_LEN);
    assert_eq!(
        envelope::unwrap(&k, &SCOPE, &w).unwrap().len(),
        envelope::MAX_INNER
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

// The gocompat gob tests' builders (encoding/gob's wire by hand), for the
// shapes Go crashes or spins on.
fn gb_u(x: u64) -> Vec<u8> {
    if x <= 0x7f {
        return vec![x as u8];
    }
    let be = x.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    let mut v = vec![(skip as u8).wrapping_sub(8)];
    v.extend_from_slice(&be[skip..]);
    v
}

fn gb_i(i: i64) -> Vec<u8> {
    if i < 0 {
        gb_u(((!i as u64) << 1) | 1)
    } else {
        gb_u((i as u64) << 1)
    }
}

fn gb_str(s: &str) -> Vec<u8> {
    let mut v = gb_u(s.len() as u64);
    v.extend_from_slice(s.as_bytes());
    v
}

fn gb_msg(body: &[u8]) -> Vec<u8> {
    let mut v = gb_u(body.len() as u64);
    v.extend_from_slice(body);
    v
}

fn gb_struct(fs: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = -1;
    for (n, v) in fs {
        out.extend(gb_u((n - prev) as u64));
        out.extend_from_slice(v);
        prev = *n;
    }
    out.push(0);
    out
}

fn gb_def(id: i64, wire: Vec<u8>) -> Vec<u8> {
    let mut b = gb_i(-id);
    b.extend(wire);
    gb_msg(&b)
}

fn gb_common(name: &str, id: i64) -> Vec<u8> {
    gb_struct(&[(0, gb_str(name)), (1, gb_i(id))])
}

fn gb_def_slice(id: i64, elem: i64) -> Vec<u8> {
    gb_def(id, gb_struct(&[(1, gb_struct(&[(1, gb_i(elem))]))]))
}

fn gb_def_map(id: i64, key: i64, elem: i64) -> Vec<u8> {
    let m = gb_struct(&[(0, gb_common("M", id)), (1, gb_i(key)), (2, gb_i(elem))]);
    gb_def(id, gb_struct(&[(3, m)]))
}

fn gb_def_struct(id: i64, name: &str, fields: &[(&str, i64)]) -> Vec<u8> {
    let mut st = vec![(0, gb_common(name, id))];
    if !fields.is_empty() {
        let mut fl = gb_u(fields.len() as u64);
        for (n, fid) in fields {
            fl.extend(gb_struct(&[(0, gb_str(n)), (1, gb_i(*fid))]));
        }
        st.push((1, fl));
    }
    gb_def(id, gb_struct(&[(2, gb_struct(&st))]))
}

fn gb_val(id: i64, body: &[u8]) -> Vec<u8> {
    let mut v = gb_i(id);
    v.extend_from_slice(body);
    gb_msg(&v)
}

fn deep_value(k: usize) -> Vec<u8> {
    let mut body = vec![1u8];
    body.extend(std::iter::repeat_n(1u8, k - 1));
    body.extend_from_slice(&[0, 1]);
    body.extend(gb_str("deep"));
    body.push(0);
    [
        gb_def_slice(65, 65),
        gb_def_struct(64, "T", &[("X", 65), ("LastUID", 6)]),
        gb_val(64, &body),
    ]
    .concat()
}

fn map_spin(k: u64) -> Vec<u8> {
    let mut body = vec![1u8];
    body.extend(gb_u(k));
    [
        gb_def_struct(66, "E", &[]),
        gb_def_map(65, 66, 66),
        gb_def_struct(64, "T", &[("M", 65), ("LastUID", 6)]),
        gb_val(64, &body),
    ]
    .concat()
}

fn fnv64a(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in b {
        h ^= u64::from(*c);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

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

#[test]
fn event_ids_round_trip() {
    let id = sse::format_event_id("abc", 7);
    assert_eq!(id, "abc_7");
    assert_eq!(sse::parse_event_id(&id), Some(("abc".to_string(), 7)));
    for bad in ["abc", "a_b_1", "a_-1", "a_x", "_"] {
        assert_eq!(sse::parse_event_id(bad), None, "{bad}");
    }
}
