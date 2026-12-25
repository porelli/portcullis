//! gocompat::json's decoders as mcp-gate's Go dependencies run them,
//! pinned by mcp-gate's `oracle_gocompat_test.go` (TestOracleGocompatJSON)
//! over one corpus (case variants, duplicates, trailing data, depth
//! 999 / 1000 / 1001 and 10000 / 10001, numbers, invalid UTF-8, BOMs,
//! `\u` surrogates, 32 KiB windows, seeded mutations), each vector
//! `<name>.json.gz` (ruling D21):
//!
//! - `json_segmentio`: go-sdk v1.9.1's `internal/json.unmarshal`
//!   (segmentio/encoding v0.5.4) into `any` (with and without UseNumber),
//!   the JSON-RPC wire message (UseNumber, as `jsonrpc2.DecodeMessage`),
//!   a JWK, a JWS header map and readBatch's `[]json.RawMessage`
//!   ([`Mode::Segmentio`]); error offsets (none: Go's is always 0).
//! - `json_jose16`: go-jose v4.1.9's `json.Unmarshal` into the same
//!   ([`Mode::Jose16`]); error offsets (Go's).
//! - `json_stdlib_mcp`: Go 1.27's `encoding/json`: `Unmarshal` into
//!   the same and into a config (`UnmarshalTypeError.Field`), `Valid`,
//!   checkShape's / uniqueFoldedKeys' Token-More-Decode walk (with and
//!   without UseNumber), canon.go's Token walk (UseNumber), `Marshal` /
//!   `MarshalIndent` of what decoded (RawMessage round trip).
//!
//! Every value is rendered as the generator's `gcRender` renders it.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::json::{
    marshal, marshal_indent, unmarshal_bytes, unmarshal_opts, valid, Any, DecodeError, DecodeOpts,
    Decoder, GoDecode, GoElem, GoMap, Int64, Mode, Number, RawMessage, Slice, Token, UnmarshalOpts,
    Value,
};

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct WireErr: "main.gcWireErr", "gcWireErr" {
        pub code: Int64 => "code",
        pub message: String => "message",
        pub data: RawMessage => "data,omitempty",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct Msg: "main.gcMsg", "gcMsg" {
        pub version_tag: String => "jsonrpc",
        pub id: Any => "id,omitempty",
        pub method: RawMessage => "method",
        pub params: RawMessage => "params,omitempty",
        pub result: RawMessage => "result,omitempty",
        pub error: Option<WireErr> => "error,omitempty",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct Jwk: "main.gcJWK", "gcJWK" {
        pub kty: String => "kty",
        pub kid: String => "kid,omitempty",
        pub use_: String => "use,omitempty",
        pub n: String => "n,omitempty",
        pub e: String => "e,omitempty",
        pub x5c: Slice<String> => "x5c,omitempty",
        pub ext: Option<bool> => "ext,omitempty",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct Res: "main.gcRes", "gcRes" {
        pub name: String => "name",
        pub port: Int64 => "port",
        pub tags: Slice<String> => "tags",
    }
}

impl GoElem for Res {
    const GO_SIZE: usize = 48;
    const GO_NOSCAN: bool = false;
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct Cfg: "main.gcCfg", "gcCfg" {
        pub resources: Slice<Res> => "resources",
        pub meta: GoMap<Res> => "meta",
    }
}

type Hdr = GoMap<Option<RawMessage>>;

gocompat::go_struct! {
    encode:
    pub struct WireErrOut: "main.gcWireErr", "gcWireErr" {
        pub code: i64 => "code",
        pub message: String => "message",
        pub data: RawMessage => "data,omitempty",
    }
}

gocompat::go_struct! {
    encode:
    pub struct MsgOut: "main.gcMsg", "gcMsg" {
        pub version_tag: String => "jsonrpc",
        pub id: Value => "id,omitempty",
        pub method: RawMessage => "method",
        pub params: RawMessage => "params,omitempty",
        pub result: RawMessage => "result,omitempty",
        pub error: Option<WireErrOut> => "error,omitempty",
    }
}

/// How an `any`'s numbers render: float64 bits or json.Number.
#[derive(Clone, Copy)]
enum Num {
    Float,
    Text,
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn render_value(v: &Value, num: Num) -> String {
    match v {
        Value::Null => "z".to_string(),
        Value::Bool(b) => format!("b{}", u8::from(*b)),
        Value::Number(n) => match num {
            Num::Text => format!("N{}", n.as_str()),
            Num::Float => format!("f{:x}", n.as_str().parse::<f64>().unwrap().to_bits()),
        },
        Value::String(s) => format!("s{}", hx(s.as_bytes())),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(|x| render_value(x, num))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, x)| format!("s{}:{}", hx(k.as_bytes()), render_value(x, num)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn raw(r: &RawMessage) -> String {
    match &r.0 {
        None => "rnil".to_string(),
        Some(b) => format!("r{}", hx(b)),
    }
}

fn strs(s: &Slice<String>) -> String {
    if s.is_nil() {
        return "lnil".to_string();
    }
    format!(
        "l[{}]",
        s.as_slice()
            .iter()
            .map(|x| format!("s{}", hx(x.as_bytes())))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn render_msg(m: &Msg, num: Num) -> String {
    let err = match &m.error {
        None => "pnil".to_string(),
        Some(w) => format!(
            "p{{Code=i{},Message=s{},Data={}}}",
            w.code.0,
            hx(w.message.as_bytes()),
            raw(&w.data)
        ),
    };
    format!(
        "{{VersionTag=s{},ID={},Method={},Params={},Result={},Error={err}}}",
        hx(m.version_tag.as_bytes()),
        render_value(&m.id.0, num),
        raw(&m.method),
        raw(&m.params),
        raw(&m.result)
    )
}

fn render_jwk(j: &Jwk) -> String {
    let ext = match j.ext {
        None => "pnil".to_string(),
        Some(b) => format!("pb{}", u8::from(b)),
    };
    format!(
        "{{Kty=s{},Kid=s{},Use=s{},N=s{},E=s{},X5c={},Ext={ext}}}",
        hx(j.kty.as_bytes()),
        hx(j.kid.as_bytes()),
        hx(j.use_.as_bytes()),
        hx(j.n.as_bytes()),
        hx(j.e.as_bytes()),
        strs(&j.x5c)
    )
}

fn render_hdr(h: &Hdr) -> String {
    let Some(m) = &h.0 else {
        return "mnil".to_string();
    };
    format!(
        "m{{{}}}",
        m.iter()
            .map(|(k, v)| {
                let v = match v {
                    None => "pnil".to_string(),
                    Some(r) => format!("p{}", raw(r)),
                };
                format!("s{}:{v}", hx(k.as_bytes()))
            })
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn render_res(r: &Res) -> String {
    format!(
        "{{Name=s{},Port=i{},Tags={}}}",
        hx(r.name.as_bytes()),
        r.port.0,
        strs(&r.tags)
    )
}

fn render_cfg(c: &Cfg) -> String {
    let res = if c.resources.is_nil() {
        "lnil".to_string()
    } else {
        format!(
            "l[{}]",
            c.resources
                .as_slice()
                .iter()
                .map(render_res)
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let meta = match &c.meta.0 {
        None => "mnil".to_string(),
        Some(m) => format!(
            "m{{{}}}",
            m.iter()
                .map(|(k, v)| format!("s{}:{}", hx(k.as_bytes()), render_res(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    format!("{{Resources={res},Meta={meta}}}")
}

fn result<T: GoDecode + Default>(
    data: &[u8],
    opts: Option<UnmarshalOpts>,
    render: impl Fn(&T) -> String,
) -> String {
    let mut v = T::default();
    let r = match opts {
        None => unmarshal_bytes(data, &mut v),
        Some(o) => unmarshal_opts(data, &mut v, o),
    };
    match r {
        Err(e) => {
            let off = match (&e, opts.map(|o| o.mode)) {
                (DecodeError::Syntax { .. } | DecodeError::Type { .. }, Some(Mode::Segmentio)) => {
                    // segmentio's Offset is always 0: no offset here.
                    match e.offset() {
                        None => "|O:0".to_string(),
                        Some(o) => format!("|O:Some({o})"),
                    }
                }
                (DecodeError::Syntax { .. } | DecodeError::Type { .. }, Some(Mode::Jose16)) => {
                    match e.offset() {
                        Some(o) => format!("|O:{o}"),
                        None => "|O:None".to_string(),
                    }
                }
                _ => String::new(),
            };
            format!("e:{}{off}", e.text())
        }
        Ok(()) => format!("ok:{}", render(&v)),
    }
}

fn render_batch(b: &Slice<RawMessage>) -> String {
    if b.is_nil() {
        return "lnil".to_string();
    }
    format!(
        "l[{}]",
        b.as_slice().iter().map(raw).collect::<Vec<_>>().join(",")
    )
}

fn input(case: &serde_json::Value) -> Vec<u8> {
    let i = &case["in"];
    let mut b = unhex(i["pre"].as_str().unwrap());
    let unit = unhex(i["unit"].as_str().unwrap());
    for _ in 0..i["n"].as_u64().unwrap() {
        b.extend_from_slice(&unit);
    }
    b.extend_from_slice(&unhex(i["post"].as_str().unwrap()));
    b
}

fn short(data: &[u8]) -> String {
    let s = String::from_utf8_lossy(&data[..data.len().min(80)]).into_owned();
    format!("{s:?} (len {})", data.len())
}

fn check(m: &mut Mismatches, data: &[u8], key: &str, got: &str, case: &serde_json::Value) {
    let want = case[key].as_str().unwrap_or_else(|| panic!("no {key}"));
    if got != want {
        m.add(format!("{} {key}: got {got:?} want {want:?}", short(data)));
    }
}

fn cases(name: &str) -> Vec<serde_json::Value> {
    let obj = load_obj_gz(name);
    let cases = obj["cases"].as_array().unwrap().clone();
    assert!(cases.len() > 2000, "{name}: {} cases", cases.len());
    cases
}

fn seg(use_number: bool) -> Option<UnmarshalOpts> {
    Some(UnmarshalOpts {
        mode: Mode::Segmentio,
        use_number,
        max_depth: 0,
    })
}

fn jose() -> Option<UnmarshalOpts> {
    Some(UnmarshalOpts {
        mode: Mode::Jose16,
        use_number: false,
        max_depth: 0,
    })
}

/// The renderers recurse (a 10000-deep `any` is in the corpus): run on a
/// big stack. The library itself never recurses on input depth.
fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn json_segmentio_vectors() {
    big_stack(segmentio_vectors);
}

#[test]
fn json_jose16_vectors() {
    big_stack(jose16_vectors);
}

#[test]
fn json_stdlib_mcp_vectors() {
    big_stack(stdlib_mcp_vectors);
}

fn segmentio_vectors() {
    let mut m = Mismatches::default();
    for case in cases("json_segmentio.json.gz") {
        let data = input(&case);
        m.checked();
        let any = result::<Any>(&data, seg(false), |v| render_value(&v.0, Num::Float));
        check(&mut m, &data, "any", &any, &case);
        let any_num = result::<Any>(&data, seg(true), |v| render_value(&v.0, Num::Text));
        check(&mut m, &data, "any_num", &any_num, &case);
        let msg = result::<Msg>(&data, seg(true), |v| render_msg(v, Num::Text));
        check(&mut m, &data, "msg", &msg, &case);
        let jwk = result::<Jwk>(&data, seg(false), render_jwk);
        check(&mut m, &data, "jwk", &jwk, &case);
        let hdr = result::<Hdr>(&data, seg(false), render_hdr);
        check(&mut m, &data, "hdr", &hdr, &case);
        let batch = result::<Slice<RawMessage>>(&data, seg(false), render_batch);
        check(&mut m, &data, "batch", &batch, &case);
    }
    m.finish("json_segmentio");
}

fn jose16_vectors() {
    let mut m = Mismatches::default();
    for case in cases("json_jose16.json.gz") {
        let data = input(&case);
        m.checked();
        let any = result::<Any>(&data, jose(), |v| render_value(&v.0, Num::Float));
        check(&mut m, &data, "any", &any, &case);
        let msg = result::<Msg>(&data, jose(), |v| render_msg(v, Num::Float));
        check(&mut m, &data, "msg", &msg, &case);
        let jwk = result::<Jwk>(&data, jose(), render_jwk);
        check(&mut m, &data, "jwk", &jwk, &case);
        let hdr = result::<Hdr>(&data, jose(), render_hdr);
        check(&mut m, &data, "hdr", &hdr, &case);
    }
    m.finish("json_jose16");
}

fn tok(r: Result<Token, DecodeError>) -> String {
    match r {
        Err(e) => format!("e:{}", e.text()),
        Ok(Token::Delim(c)) => format!("d{c}"),
        Ok(Token::String(s)) => format!("s{}", hx(s.as_bytes())),
        Ok(Token::Number(f)) => format!("n{:x}", f.to_bits()),
        Ok(Token::JsonNumber(n)) => format!("N{}", n.as_str()),
        Ok(Token::Bool(b)) => format!("b{}", u8::from(b)),
        Ok(Token::Null) => "z".to_string(),
    }
}

/// The generator's gcWalkObject.
fn walk_object(data: &[u8], use_number: bool) -> Vec<String> {
    let mut d = Decoder::new(data, DecodeOpts::default());
    if use_number {
        d.use_number();
    }
    let first = d.token();
    let open = first == Ok(Token::Delim('{'));
    let mut steps = vec![tok(first)];
    if !open || steps[0].starts_with("e:") {
        return steps;
    }
    for _ in 0..64 {
        let more = d.more();
        steps.push(if more { "M1" } else { "M0" }.to_string());
        if !more {
            break;
        }
        let t = d.token();
        let failed = t.is_err();
        steps.push(tok(t));
        if failed {
            return steps;
        }
        match d.decode_raw() {
            Err(e) => {
                steps.push(format!("e:{}", e.text()));
                return steps;
            }
            Ok(r) => steps.push(format!("r{}", hx(&r))),
        }
    }
    steps.push(tok(d.token()));
    steps.push(tok(d.token()));
    steps
}

/// The generator's gcWalkTokens (UseNumber).
fn walk_tokens(data: &[u8]) -> Vec<String> {
    let mut d = Decoder::new(data, DecodeOpts::default());
    d.use_number();
    let mut steps = Vec::new();
    for _ in 0..256 {
        let more = d.more();
        let t = d.token();
        let failed = t.is_err();
        steps.push(format!("{}{}", if more { "M1" } else { "M0" }, tok(t)));
        if failed {
            break;
        }
    }
    steps
}

/// The generator's gcHex.
fn gc_hex(b: &[u8]) -> String {
    if b.len() > 8192 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &c in b {
            h ^= u64::from(c);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        return format!("h{}:{h:016x}", b.len());
    }
    hx(b)
}

/// encoding/json's float64 text (jsonwire.AppendFloat).
fn go_float(f: f64) -> String {
    let a = f.abs();
    if a != 0.0 && (a < 1e-6 || a >= 1e21) {
        let s = format!("{f:e}");
        let (mant, exp) = s.split_once('e').unwrap();
        if exp.starts_with('-') {
            format!("{mant}e{exp}")
        } else {
            format!("{mant}e+{exp}")
        }
    } else {
        format!("{f}")
    }
}

/// An `any` decoded without UseNumber, its numbers as float64s.
fn floatify(v: &Value) -> Value {
    match v {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::String(s) => Value::String(s.clone()),
        Value::Number(n) => {
            Value::Number(Number::new(&go_float(n.as_str().parse().unwrap())).unwrap())
        }
        Value::Array(a) => Value::Array(a.iter().map(floatify).collect()),
        Value::Object(m) => {
            Value::Object(m.iter().map(|(k, x)| (k.clone(), floatify(x))).collect())
        }
    }
}

fn msg_out(m: &Msg) -> MsgOut {
    MsgOut {
        version_tag: m.version_tag.clone(),
        id: floatify(&m.id.0),
        method: m.method.clone(),
        params: m.params.clone(),
        result: m.result.clone(),
        error: m.error.as_ref().map(|w| WireErrOut {
            code: w.code.0,
            message: w.message.clone(),
            data: w.data.clone(),
        }),
    }
}

fn opt_check(
    m: &mut Mismatches,
    data: &[u8],
    case: &serde_json::Value,
    key: &str,
    got: Option<String>,
) {
    match (got, case.get(key)) {
        (None, None) => {}
        (Some(g), Some(w)) => {
            if Some(g.as_str()) != w.as_str() {
                m.add(format!("{} {key}: got {g:?} want {w}", short(data)));
            }
        }
        (g, w) => m.add(format!("{} {key}: got {g:?} want {w:?}", short(data))),
    }
}

fn stdlib_mcp_vectors() {
    let mut m = Mismatches::default();
    for case in cases("json_stdlib_mcp.json.gz") {
        let data = input(&case);
        m.checked();
        let any = result::<Any>(&data, None, |v| render_value(&v.0, Num::Float));
        check(&mut m, &data, "any", &any, &case);
        let msg = result::<Msg>(&data, None, |v| render_msg(v, Num::Float));
        check(&mut m, &data, "msg", &msg, &case);
        let jwk = result::<Jwk>(&data, None, render_jwk);
        check(&mut m, &data, "jwk", &jwk, &case);
        let hdr = result::<Hdr>(&data, None, render_hdr);
        check(&mut m, &data, "hdr", &hdr, &case);
        if case["valid"].as_bool() != Some(valid(&data)) {
            m.add(format!("{} valid: got {}", short(&data), valid(&data)));
        }
        let mut cfg = Cfg::default();
        let got = match unmarshal_bytes(&data, &mut cfg) {
            Err(e) => match &e {
                DecodeError::Type { field, .. } => format!("e:{}|F:{field}", e.text()),
                _ => format!("e:{}", e.text()),
            },
            Ok(()) => format!("ok:{}", render_cfg(&cfg)),
        };
        check(&mut m, &data, "cfg", &got, &case);
        if data.len() <= 4096 {
            for (key, steps) in [
                ("walk_obj", walk_object(&data, false)),
                ("walk_obj_num", walk_object(&data, true)),
                ("walk_tokens", walk_tokens(&data)),
            ] {
                let want: Vec<&str> = case[key]
                    .as_array()
                    .unwrap_or_else(|| panic!("no {key}"))
                    .iter()
                    .map(|s| s.as_str().unwrap())
                    .collect();
                if steps != want {
                    m.add(format!(
                        "{} {key}: got {steps:?} want {want:?}",
                        short(&data)
                    ));
                }
            }
        }
        // Marshal / MarshalIndent of the UseNumber any.
        let mut d = Decoder::new(&data, DecodeOpts::default());
        d.use_number();
        let mut v = Value::Null;
        let ok = data.len() <= 4096 && d.decode(&mut v).is_ok() && !d.more();
        let (ind, tab, mar) = if ok {
            (
                Some(gc_hex(&marshal_indent(&v, "", "  "))),
                Some(gc_hex(&marshal_indent(&v, ">", "\t"))),
                Some(gc_hex(&marshal(&v))),
            )
        } else {
            (None, None, None)
        };
        opt_check(&mut m, &data, &case, "indent", ind);
        opt_check(&mut m, &data, &case, "indent_tab", tab);
        opt_check(&mut m, &data, &case, "marshal", mar);
        // The message's round trip (RawMessage written back).
        let mut sm = Msg::default();
        let ok = data.len() <= 4096 && unmarshal_bytes(&data, &mut sm).is_ok();
        let (mm, mi) = if ok {
            let out = msg_out(&sm);
            (
                Some(gc_hex(&marshal(&out))),
                Some(gc_hex(&marshal_indent(&out, "", "  "))),
            )
        } else {
            (None, None)
        };
        opt_check(&mut m, &data, &case, "msg_marshal", mm);
        opt_check(&mut m, &data, &case, "msg_indent", mi);
    }
    m.finish("json_stdlib_mcp");
}

#[test]
fn valid_matches_go() {
    for (s, want) in [
        (&b"{}"[..], true),
        (b" [1, 2] \n", true),
        (b"{\"a\":1,\"a\":2}", true),
        (b"\"\xff\"", true),
        (b"", false),
        (b" ", false),
        (b"{} {}", false),
        (b"{}x", false),
        (b"[1,]", false),
        (b"\xef\xbb\xbf{}", false),
    ] {
        assert_eq!(valid(s), want, "{s:?}");
    }
}

#[test]
fn raw_message_round_trip() {
    let mut v = Msg::default();
    unmarshal_bytes(
        b"{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\": { \"a\" : [1, \"<&>\"] , \"n\":null}}",
        &mut v,
    )
    .unwrap();
    assert_eq!(v.params.bytes(), b"{ \"a\" : [1, \"<&>\"] , \"n\":null}");
    assert_eq!(v.result.0, None);
    let out = marshal(&msg_out(&v));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":{\"a\":[1,\"\\u003c\\u0026\\u003e\"],\"n\":null}}"
    );
    // null into a RawMessage is "null"; into a *RawMessage nil.
    for mode in [Mode::Stdlib, Mode::Segmentio, Mode::Jose16] {
        let opts = UnmarshalOpts {
            mode,
            ..UnmarshalOpts::default()
        };
        let mut r = RawMessage::default();
        unmarshal_opts(b"null", &mut r, opts).unwrap();
        assert_eq!(r.0.as_deref(), Some(&b"null"[..]), "{mode:?}");
        let mut p: Option<RawMessage> = Some(RawMessage::default());
        unmarshal_opts(b" null ", &mut p, opts).unwrap();
        assert_eq!(p, None, "{mode:?}");
    }
}

#[test]
fn marshal_indent_matches_go() {
    let mut v = Value::Null;
    unmarshal_bytes(b"{\"b\":[1,{},[]],\"a\":{\"c\":\"x\"}}", &mut v).unwrap();
    assert_eq!(
        String::from_utf8(marshal_indent(&v, "", "  ")).unwrap(),
        "{\n  \"a\": {\n    \"c\": \"x\"\n  },\n  \"b\": [\n    1,\n    {},\n    []\n  ]\n}"
    );
    assert_eq!(
        String::from_utf8(marshal_indent(&v, ">", "\t")).unwrap(),
        "{\n>\t\"a\": {\n>\t\t\"c\": \"x\"\n>\t},\n>\t\"b\": [\n>\t\t1,\n>\t\t{},\n>\t\t[]\n>\t]\n>}"
    );
}

#[test]
fn unmarshal_type_field_text() {
    let mut c = Cfg::default();
    let e = unmarshal_bytes(b"{\"meta\":{\"a/b~c\":{\"port\":true}}}", &mut c).unwrap_err();
    let DecodeError::Type { field, .. } = &e else {
        panic!("{e:?}")
    };
    assert_eq!(field, "meta.a~1b~0c.port");
    assert_eq!(
        e.text(),
        "json: cannot unmarshal bool into Go struct field gcCfg.meta.a~1b~0c.port of type int64"
    );
    let e =
        unmarshal_bytes(b"{\"resources\":[{},{\"tags\":[1]}]}", &mut Cfg::default()).unwrap_err();
    assert_eq!(
        e.text(),
        "json: cannot unmarshal number into gcCfg.resources.1.tags.0 of type string"
    );
}

#[test]
fn token_more_use_number() {
    let data = b"{\"a\":1.50,\"b\":[1e400]}";
    let mut d = Decoder::new(data, DecodeOpts::default());
    d.use_number();
    let mut got = Vec::new();
    while d.more() || got.len() < 9 {
        let t = d.token();
        let stop = t.is_err();
        got.push(tok(t));
        if stop {
            break;
        }
    }
    assert_eq!(
        got,
        ["d{", "s61", "N1.50", "s62", "d[", "N1e400", "d]", "d}", "e:EOF"]
    );
    // Without UseNumber the out-of-range number is a float64 type error.
    let mut d = Decoder::new(b"[1e400]", DecodeOpts::default());
    assert_eq!(tok(d.token()), "d[");
    assert_eq!(
        tok(d.token()),
        "e:json: cannot unmarshal number 1e400 into Go value of type float64"
    );
}

#[test]
fn modes_fail_closed_on_unsupported_types() {
    let mut t = gocompat::json::GoTime::default();
    for mode in [Mode::Segmentio, Mode::Jose16] {
        let opts = UnmarshalOpts {
            mode,
            ..UnmarshalOpts::default()
        };
        let e = unmarshal_opts(b"\"2026-01-01T00:00:00Z\"", &mut t, opts).unwrap_err();
        assert!(matches!(e, DecodeError::Other(_)), "{mode:?}: {e:?}");
    }
    let e = unmarshal_opts(
        b"1",
        &mut Any::default(),
        UnmarshalOpts {
            mode: Mode::Jose16,
            use_number: true,
            max_depth: 0,
        },
    )
    .unwrap_err();
    assert!(matches!(e, DecodeError::Other(_)));
}

#[test]
fn segmentio_max_depth_bound() {
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let opts = |max_depth| UnmarshalOpts {
        mode: Mode::Segmentio,
        use_number: false,
        max_depth,
    };
    assert!(unmarshal_opts(deep(1000).as_bytes(), &mut Any::default(), opts(0)).is_ok());
    assert_eq!(
        unmarshal_opts(deep(1001).as_bytes(), &mut Any::default(), opts(0))
            .unwrap_err()
            .text(),
        "json: exceeded maximum nesting depth of 1000"
    );
    assert!(unmarshal_opts(deep(3).as_bytes(), &mut Any::default(), opts(2)).is_err());
}
