#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! The protocol checks and sdk.go's decode helpers (Task 9): the oracle's
//! `call_params` (internal/mcpsdk/oracle_sdk_test.go) and `protocol`
//! (internal/authz/oracle_authz_test.go) vectors, protocol_test.go's
//! tests, and the R5 decoy-key refusals (tests/vectors/accepted/).

mod common;

use common::{load_obj_gz, Mismatches};
use gocompat::http::Header;
use serde_json::Value;

use mcp_gate::authz::{self, ProtoRefusal};
use mcp_gate::mcpsdk;

/// A generator byte string (`{"text"}` / `{"hex"}`); JSON null = absent.
fn bytes_of(v: &Value) -> Option<Vec<u8>> {
    if v.is_null() {
        return None;
    }
    match (v.get("text"), v.get("hex")) {
        (Some(t), None) => Some(t.as_str().expect("text").as_bytes().to_vec()),
        (None, Some(h)) => Some(hex::decode(h.as_str().expect("hex")).expect("hex")),
        _ => panic!("bad byte string {v}"),
    }
}

fn show(b: &Option<Vec<u8>>) -> String {
    match b {
        None => "<nil>".to_string(),
        Some(b) => format!("{:?}", String::from_utf8_lossy(b)),
    }
}

#[test]
fn call_params_fold_vectors() {
    let v = load_obj_gz("oracle/call_params.json.gz");
    let mut m = Mismatches::default();

    for c in v["decode"].as_array().expect("decode") {
        m.checked();
        let body = bytes_of(&c["body"]).unwrap_or_default();
        let got = mcpsdk::decode(&body);
        let want_err = c["err"].as_bool().expect("err");
        match (&got, want_err) {
            (Err(_), true) => {}
            (Ok(msg), false) => {
                let req = c.get("request").and_then(Value::as_bool).unwrap_or(false);
                let method = c.get("method").map(bytes_of).unwrap_or_default();
                let params = c.get("params").map(bytes_of).unwrap_or_default();
                let got_method = msg.is_request.then(|| msg.method.as_bytes().to_vec());
                let got_params = if msg.is_request {
                    msg.params.clone()
                } else {
                    None
                };
                if msg.is_request != req
                    || (req && got_method != method)
                    || (req && got_params != params)
                {
                    m.add(format!(
                        "decode {}: got {msg:?}, want request={req} method={} params={}",
                        show(&Some(body.clone())),
                        show(&method),
                        show(&params)
                    ));
                }
            }
            _ => m.add(format!(
                "decode {}: got {got:?}, want err={want_err}",
                show(&Some(body.clone()))
            )),
        }
    }

    for c in v["name"].as_array().expect("name") {
        m.checked();
        let method = c["method"].as_str().expect("method");
        let params = bytes_of(&c["params"]);
        let got = mcpsdk::name(method, params.as_deref());
        let want_err = c["err"].as_bool().expect("err");
        let want_ok = c["ok"].as_bool().expect("ok");
        let want_name = bytes_of(&c["name"]).unwrap_or_default();
        let fine = match &got {
            Err(_) => want_err,
            Ok(None) => !want_err && !want_ok,
            Ok(Some(n)) => !want_err && want_ok && n.as_bytes() == want_name.as_slice(),
        };
        // Go returns the name it decoded so far with an error; only the
        // error decides there.
        if !fine {
            m.add(format!(
                "name {method} {}: got {:?}, want err={want_err} ok={want_ok} name={}",
                show(&params),
                got.map_err(|e| e.text()),
                show(&Some(want_name))
            ));
        }
    }

    for c in v["initialize_version"]
        .as_array()
        .expect("initialize_version")
    {
        m.checked();
        let params = bytes_of(&c["params"]);
        let got = mcpsdk::initialize_version(params.as_deref());
        let want_err = c["err"].as_bool().expect("err");
        let want = bytes_of(&c["version"]).unwrap_or_default();
        let fine = match &got {
            Err(_) => want_err,
            Ok(s) => !want_err && s.as_bytes() == want.as_slice(),
        };
        if !fine {
            m.add(format!(
                "initialize_version {}: got {:?}, want err={want_err} {}",
                show(&params),
                got.map_err(|e| e.text()),
                show(&Some(want))
            ));
        }
    }

    for c in v["call_params"].as_array().expect("call_params") {
        m.checked();
        let params = bytes_of(&c["params"]);
        let got = mcpsdk::call_params(params.as_deref());
        let want_err = c["err"].as_bool().expect("err");
        let fine = match &got {
            Err(_) => want_err,
            Ok((name, args)) => {
                !want_err
                    && Some(name.as_bytes().to_vec()) == bytes_of(&c["name"])
                    && *args == c.get("args").map(bytes_of).unwrap_or_default()
            }
        };
        if !fine {
            m.add(format!(
                "call_params {}: got {got:?}, want err={want_err} name={} args={}",
                show(&params),
                show(&c.get("name").map(bytes_of).unwrap_or_default()),
                show(&c.get("args").map(bytes_of).unwrap_or_default())
            ));
        }
    }
    m.finish("call_params");
}

// ---- CheckProtocol ----

fn headers(v: &Value) -> Header {
    let mut h = Header::new();
    for kv in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        h.add(
            kv[0].as_str().unwrap().as_bytes(),
            kv[1].as_str().unwrap().as_bytes(),
        );
    }
    h
}

fn hdr(kv: &[&str]) -> Header {
    let mut h = Header::new();
    for p in kv.chunks(2) {
        h.set(p[0].as_bytes(), p[1].as_bytes());
    }
    h
}

/// The refusal Rust adds to a case Go accepts (R5's `decoy`, R10's `r10`
/// as the oracle computed them), or None.
fn added(c: &Value) -> Option<ProtoRefusal> {
    match (c.get("decoy"), c.get("r10").and_then(Value::as_str)) {
        (Some(Value::Bool(true)), _) | (_, Some("fold")) => Some(ProtoRefusal::DecoyKey),
        (_, Some("duplicate")) => Some(ProtoRefusal::DuplicateKey),
        (None, None) => None,
        other => panic!("bad decoy / r10 marks {other:?}"),
    }
}

/// Every CheckProtocol vector: Go's refusals exactly (status, code,
/// message and main.go's answer body), Go's version where Go accepts, and
/// R5's / R10's refusal exactly where the oracle marks the case.
#[test]
fn protocol_vectors() {
    let v = load_obj_gz("oracle/protocol.json.gz");
    let mut m = Mismatches::default();
    let (mut decoys, mut folds, mut dups) = (0, 0, 0);
    for c in v["cases"].as_array().unwrap() {
        m.checked();
        let h = headers(&c["headers"]);
        let body = common::input(&c["body"]);
        let got = authz::check_protocol(&h, &body);
        let show = format!("{} {:?}", c["headers"], String::from_utf8_lossy(&body));
        let add = added(c);
        match (c["version"].as_str(), &got) {
            (Some(_), Err(r)) if add.as_ref() == Some(r) => {
                if c.get("decoy").is_some() {
                    decoys += 1;
                } else if *r == ProtoRefusal::DecoyKey {
                    folds += 1;
                } else {
                    dups += 1;
                }
            }
            (Some(want), Ok(info)) if add.is_none() && info.version == want => {}
            (None, Err(r)) => {
                let fine = u64::from(r.status()) == c["status"].as_u64().unwrap()
                    && r.code() == c["code"].as_i64().unwrap()
                    && r.message() == c["msg"].as_str().unwrap()
                    && r.body() == c["answer"].as_str().unwrap().as_bytes();
                if !fine {
                    m.add(format!(
                        "{show}: got {r:?}, want {} {} {}",
                        c["status"], c["code"], c["msg"]
                    ));
                }
            }
            _ => m.add(format!(
                "{show}: got {got:?}, want {} decoy={:?} r10={:?}",
                c["version"],
                c.get("decoy"),
                c.get("r10")
            )),
        }
    }
    assert!(decoys > 100, "{decoys} decoy cases");
    assert!(folds > 20, "{folds} R10 fold cases");
    assert!(dups > 20, "{dups} R10 duplicate cases");
    m.finish("protocol");
}

/// The case of `protocol.json.gz` with these headers and body (each pin
/// must be backed by Go's own recorded outcome).
fn vector_case<'a>(v: &'a [Value], headers: &Value, body: &[u8]) -> &'a Value {
    let want_h = headers.as_array().map(Vec::as_slice).unwrap_or_default();
    v.iter()
        .find(|c| {
            c["headers"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                == want_h
                && common::input(&c["body"]) == body
        })
        .unwrap_or_else(|| {
            panic!(
                "no protocol vector for {headers} {:?}",
                String::from_utf8_lossy(body)
            )
        })
}

/// R10's levels: Rust's tables equal the oracle's, which the generator
/// derives from the go-sdk types by reflection.
#[test]
fn r10_levels_match_go() {
    let v = load_obj_gz("oracle/protocol.json.gz");
    let want: Vec<String> = v["r10_levels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(authz::protocol::r10_paths(), want);
}

/// R10 (main session's ruling): every protocol_r10_*.json pin's case is
/// in the oracle with Go's outcome (accepted, the version, the decoy /
/// r10 marks the pin states), and Rust's outcome is the pin's: the exact
/// spelling accepted as Go, the folded key refused with
/// [`authz::DECOY_MESSAGE`], the duplicate with
/// [`authz::DUPLICATE_MESSAGE`].
#[test]
fn r10_pins() {
    let vectors = load_obj_gz("oracle/protocol.json.gz");
    let cases = vectors["cases"].as_array().unwrap();
    let dir = common::vectors().join("accepted");
    let (mut files, mut n, mut kinds) = (0, 0, std::collections::BTreeSet::new());
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("protocol_r10_") {
            continue;
        }
        files += 1;
        let pin: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(pin["class"], "R10", "{name}");
        for (kind, want) in [
            ("decoy_key", ProtoRefusal::DecoyKey),
            ("duplicate_key", ProtoRefusal::DuplicateKey),
        ] {
            let r = &pin["rust"][kind];
            assert_eq!(r["status"].as_u64().unwrap(), u64::from(want.status()));
            assert_eq!(r["code"].as_i64().unwrap(), want.code(), "{name}");
            assert_eq!(r["message"].as_str().unwrap(), want.message(), "{name}");
            assert_eq!(
                r["answer"].as_str().unwrap().as_bytes(),
                want.body(),
                "{name}"
            );
        }
        for l in pin["levels"].as_array().unwrap() {
            let h = headers(&l["headers"]);
            for c in l["cases"].as_array().unwrap() {
                n += 1;
                let body = format!(
                    "{}{}{}",
                    l["before"].as_str().unwrap(),
                    c["member"].as_str().unwrap(),
                    l["after"].as_str().unwrap()
                );
                let at = format!("{name} {}: {body}", l["level"]);
                let go = vector_case(cases, &l["headers"], body.as_bytes());
                assert_eq!(go["version"], c["version"], "Go's outcome, {at}");
                assert_eq!(go.get("decoy"), c.get("decoy"), "Go's decoy mark, {at}");
                assert_eq!(go.get("r10"), c.get("r10"), "Go's r10 mark, {at}");
                let got = authz::check_protocol(&h, body.as_bytes());
                let rust = c["rust"].as_str().unwrap();
                kinds.insert(rust.to_string());
                match rust {
                    "accepted" => assert_eq!(
                        got.map(|i| i.version).as_deref(),
                        Ok(c["version"].as_str().unwrap()),
                        "{at}"
                    ),
                    "decoy_key" => assert_eq!(got, Err(ProtoRefusal::DecoyKey), "{at}"),
                    "duplicate_key" => assert_eq!(got, Err(ProtoRefusal::DuplicateKey), "{at}"),
                    other => panic!("{at}: bad rust outcome {other}"),
                }
            }
        }
    }
    assert_eq!(files, 5, "the five R10 pin files");
    assert!(n > 100, "{n} R10 pin cases");
    assert_eq!(kinds.len(), 3, "{kinds:?}");
}

/// R5 (user ruling Q6): the pins under tests/vectors/accepted/
/// (protocol_r5_*.json): Go accepts each (the oracle's own record, marked
/// `decoy`), Rust refuses it 400 with CodeInvalidRequest and
/// [`authz::DECOY_MESSAGE`]; and the same request without the decoy key
/// passes in both.
#[test]
fn r5_decoy_keys_refused() {
    let vectors = load_obj_gz("oracle/protocol.json.gz");
    let cases = vectors["cases"].as_array().unwrap();
    let dir = common::vectors().join("accepted");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("protocol_r5_") {
            continue;
        }
        n += 1;
        let pin: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(pin["class"], "R5", "{name}");
        let h = headers(&pin["request"]["headers"]);
        let body = pin["request"]["body"].as_str().unwrap().as_bytes();
        let got = authz::check_protocol(&h, body).expect_err(&name);
        assert_eq!(got, ProtoRefusal::DecoyKey, "{name}");
        assert_eq!(got.status(), 400);
        assert_eq!(got.code(), pin["rust"]["code"].as_i64().unwrap(), "{name}");
        assert_eq!(
            got.message(),
            pin["rust"]["message"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            got.body(),
            pin["rust"]["answer"].as_str().unwrap().as_bytes(),
            "{name}"
        );
        // Go's outcome, as the protocol vectors hold it.
        assert_eq!(pin["go"]["outcome"], "accepted", "{name}");
        let go = vector_case(cases, &pin["request"]["headers"], body);
        assert_eq!(go["version"], pin["go"]["version"], "{name}: Go's version");
        assert_eq!(
            go["decoy"],
            Value::Bool(true),
            "{name}: the oracle's decoy mark"
        );
        let clean = pin["request"]["without_decoy"].as_str().unwrap().as_bytes();
        let ok =
            authz::check_protocol(&h, clean).unwrap_or_else(|e| panic!("{name}: clean body {e:?}"));
        assert_eq!(ok.version, pin["go"]["version"].as_str().unwrap(), "{name}");
    }
    assert_eq!(n, 3, "the three R5 pins");
}

const TOOLS_LIST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

/// protocol_test.go TestProtocolVersions.
#[test]
fn protocol_versions() {
    for v in ["2025-06-18", "2025-11-25", "2026-07-28"] {
        let got = authz::check_protocol(
            &hdr(&["MCP-Protocol-Version", v, "Mcp-Method", "tools/list"]),
            TOOLS_LIST.as_bytes(),
        );
        assert_eq!(got.map(|i| i.version), Ok(v.to_string()), "{v}");
    }
    for v in ["2025-03-26", "2024-11-05", "", "2026-07-28x"] {
        let got = authz::check_protocol(&hdr(&["MCP-Protocol-Version", v]), TOOLS_LIST.as_bytes());
        let e = got.expect_err(v);
        assert_eq!(
            (e.status(), e.message()),
            (400, "unsupported protocol version"),
            "{v:?}"
        );
    }
    let init = |v: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{v}","capabilities":{{}},"clientInfo":{{"name":"c","version":"1"}}}}}}"#
        )
    };
    let none = Header::new();
    assert_eq!(
        authz::check_protocol(&none, init("2025-11-25").as_bytes())
            .unwrap()
            .version,
        "2025-11-25"
    );
    let e = authz::check_protocol(&none, init("2024-11-05").as_bytes()).unwrap_err();
    assert_eq!(
        (e.status(), e.message()),
        (400, "unsupported protocol version")
    );
    assert!(authz::check_protocol(
        &hdr(&["MCP-Protocol-Version", "2025-03-26"]),
        init("2025-11-25").as_bytes()
    )
    .is_err());
    let ok = authz::check_protocol(
        &hdr(&["MCP-Protocol-Version", "2025-11-25"]),
        init("2025-11-25").as_bytes(),
    );
    assert_eq!(ok.unwrap().version, "2025-11-25");
    let e = authz::check_protocol(
        &hdr(&["MCP-Protocol-Version", "2025-06-18"]),
        init("2025-11-25").as_bytes(),
    )
    .unwrap_err();
    assert_eq!((e.status(), e.code()), (400, -32020));
    let init_meta = |v: &str, meta: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{v}","capabilities":{{}},"clientInfo":{{"name":"c","version":"1"}},"_meta":{{"io.modelcontextprotocol/protocolVersion":"{meta}"}}}}}}"#
        )
    };
    assert!(authz::check_protocol(&none, init_meta("2025-11-25", "2025-11-25").as_bytes()).is_ok());
    let e =
        authz::check_protocol(&none, init_meta("2025-11-25", "2025-06-18").as_bytes()).unwrap_err();
    assert_eq!(e.code(), -32020);
    let ok = authz::check_protocol(&hdr(&["MCP-Protocol-Version", "2025-06-18"]), b"");
    assert_eq!(ok.unwrap().version, "2025-06-18");
    for b in [
        "{".to_string(),
        format!("[{TOOLS_LIST}]"),
        r#"{"jsonrpc":"1.0","id":1,"method":"x"}"#.to_string(),
    ] {
        let e = authz::check_protocol(&hdr(&["MCP-Protocol-Version", "2025-11-25"]), b.as_bytes())
            .unwrap_err();
        assert_eq!(e.status(), 400, "{b}");
    }
}

/// protocol_test.go TestHeaderBodyMismatch.
#[test]
fn header_body_mismatch() {
    let call = |name: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
        )
    };
    let ok = hdr(&[
        "MCP-Protocol-Version",
        "2026-07-28",
        "Mcp-Method",
        "tools/call",
        "Mcp-Name",
        "a",
    ]);
    authz::check_protocol(&ok, call("a").as_bytes()).expect("matching headers");
    let meta = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}"#;
    for (name, h, body) in [
        (
            "method mismatch",
            hdr(&[
                "MCP-Protocol-Version",
                "2026-07-28",
                "Mcp-Method",
                "tools/list",
            ]),
            call("a"),
        ),
        (
            "name mismatch",
            hdr(&[
                "MCP-Protocol-Version",
                "2026-07-28",
                "Mcp-Method",
                "tools/call",
                "Mcp-Name",
                "a",
            ]),
            call("b"),
        ),
        (
            "no method",
            hdr(&["MCP-Protocol-Version", "2026-07-28"]),
            call("a"),
        ),
        (
            "no name",
            hdr(&[
                "MCP-Protocol-Version",
                "2026-07-28",
                "Mcp-Method",
                "tools/call",
            ]),
            call("a"),
        ),
        (
            "meta version",
            hdr(&[
                "MCP-Protocol-Version",
                "2026-07-28",
                "Mcp-Method",
                "tools/list",
            ]),
            meta.to_string(),
        ),
    ] {
        let e = authz::check_protocol(&h, body.as_bytes()).unwrap_err();
        assert_eq!((e.status(), e.code()), (400, -32020), "{name}");
    }
    let old = hdr(&[
        "MCP-Protocol-Version",
        "2025-11-25",
        "Mcp-Method",
        "tools/list",
    ]);
    assert!(
        authz::check_protocol(&old, call("a").as_bytes()).is_ok(),
        "2025-11-25"
    );
}

/// `{"name":"a","k0":0,…}`: `n` distinct keys after `name`.
fn many_keys(n: usize) -> String {
    let mut s = String::from(r#"{"name":"a""#);
    for i in 0..n {
        s.push_str(&format!(",\"k{i}\":0"));
    }
    s.push('}');
    s
}

/// Keys in the small run; the large run has 8 times as many.
const SMALL: usize = 20_000;

/// Fails if `f` scales worse than linear: 8 times the keys must cost
/// well under 64 times the time (linear is ~8, the old `Vec::contains`
/// checks ~64). A ratio, so a slow machine does not make it flaky.
fn assert_linear(f: impl Fn(usize)) {
    let time = |n: usize| {
        let t = std::time::Instant::now();
        f(n);
        t.elapsed()
    };
    f(SMALL); // warm up
    let small = time(SMALL).min(time(SMALL));
    let large = time(8 * SMALL);
    let ratio = large.as_secs_f64() / small.as_secs_f64().max(1e-6);
    assert!(
        ratio < 30.0,
        "{small:?} for {SMALL} keys, {large:?} for 8x: ratio {ratio:.1}"
    );
}

/// R10's duplicate check is linear (a set, as Go's map): a 2026-07-28
/// tools/call with many distinct keys (R10's three passes:
/// `PROTOCOL_META`, `CALL_TOOL` twice, plus `call_params`) is accepted
/// and scales linearly, and one repeat at the end is still refused.
#[test]
fn r10_duplicate_check_linear() {
    let h = hdr(&[
        "MCP-Protocol-Version",
        "2026-07-28",
        "Mcp-Method",
        "tools/call",
        "Mcp-Name",
        "a",
    ]);
    let call = |n: usize| {
        let params = many_keys(n);
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params}}}"#)
    };
    assert_linear(|n| {
        let body = call(n);
        let got = authz::check_protocol(&h, body.as_bytes());
        assert_eq!(got.map(|i| i.version).as_deref(), Ok("2026-07-28"));
    });
    let params = many_keys(SMALL);
    let list = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{},"k0":1}}}}"#,
        &params[..params.len() - 1]
    );
    let got = authz::check_protocol(
        &hdr(&["MCP-Protocol-Version", "2025-11-25"]),
        list.as_bytes(),
    );
    assert_eq!(got, Err(ProtoRefusal::DuplicateKey));
}

/// `uniqueFoldedKeys`' set is linear too: many distinct keys through
/// `call_params` scale linearly; a folded repeat at the end is refused.
#[test]
fn call_params_unique_keys_linear() {
    assert_linear(|n| {
        let params = many_keys(n);
        let (name, _) = mcpsdk::call_params(Some(params.as_bytes())).unwrap();
        assert_eq!(name, "a");
    });
    let params = many_keys(SMALL);
    let dup = format!("{},\"K0\":1}}", &params[..params.len() - 1]);
    assert!(mcpsdk::call_params(Some(dup.as_bytes())).is_err());
}
