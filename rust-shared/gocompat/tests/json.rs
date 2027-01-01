//! gocompat::json pinned by Go 1.27.4's encoding/json (vectors
//! json_decode.json and json_encode.json, enroll's deleted oracle_json_test.go).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj, records, unhex, Mismatches};
use gocompat::go_struct;
use gocompat::json::{
    self, Bytes, DecodeError, DecodeOpts, Decoder, GoDecode, GoEncode, GoStr, GoString, Slice,
    Value,
};
use std::collections::BTreeMap;

// ---------------------------------------------------------------- the request structs

go_struct! {
    decode:
    #[derive(Default)]
    pub struct BrowserCertReq: "struct { User string \"json:\\\"user\\\"\"; Days int \"json:\\\"days\\\"\"; MaxDays int \"json:\\\"max_days\\\"\"; MaxActive int \"json:\\\"max_active\\\"\" }", "" {
        user: String => "user",
        days: i64 => "days",
        max_days: i64 => "max_days",
        max_active: i64 => "max_active",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct YubiKeyIssueReq: "struct { User string \"json:\\\"user\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        user: String => "user",
        csr: String => "csr",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct YubiKeyRenewReq: "struct { User string \"json:\\\"user\\\"\"; Presented string \"json:\\\"presented\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        user: String => "user",
        presented: String => "presented",
        csr: String => "csr",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct RevokeReq: "struct { User string \"json:\\\"user\\\"\"; Serial string \"json:\\\"serial\\\"\" }", "" {
        user: String => "user",
        serial: String => "serial",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct NodeSignReq: "struct { Role string \"json:\\\"role\\\"\"; CommonName string \"json:\\\"common_name\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        role: String => "role",
        common_name: String => "common_name",
        csr: String => "csr",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct NodeRevokeReq: "struct { Serial string \"json:\\\"serial\\\"\" }", "" {
        serial: String => "serial",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct SshRoleSpec: "main.sshRoleSpec", "sshRoleSpec" {
        principals: Slice<String> => "principals",
        extensions: String => "extensions",
        source_address: Slice<String> => "source_address",
        max_ttl_s: i64 => "max_ttl_s",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct SshUserSign: "main.sshUserSign", "sshUserSign" {
        user: String => "user",
        host_group: String => "host_group",
        public_key: String => "public_key",
        principals: Slice<String> => "principals",
        valid_seconds: i64 => "valid_seconds",
        extensions: Slice<String> => "extensions",
        key_id: String => "key_id",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct SshHostSign: "main.sshHostSign", "sshHostSign" {
        public_key: String => "public_key",
        principals: Slice<String> => "principals",
        host_group: String => "host_group",
        host_id: String => "host_id",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct InviteRequest: "main.inviteRequest", "inviteRequest" {
        username: String => "username",
        ttl: String => "ttl,omitempty",
        landing: String => "landing,omitempty",
        authenticator: bool => "authenticator,omitempty",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    pub struct JsonProbe: "main.jsonProbe", "jsonProbe" {
        s: String => "s",
        n: i64 => "n",
        b: bool => "b",
        l: Slice<String> => "l",
        p: Option<String> => "p",
        q: Option<i64> => "q",
        a: Value => "a",
    }
}

// ---------------------------------------------------------------- dumps (oracle_json_test.go jsonDump)

fn fnv64(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &c in b {
        h ^= u64::from(c);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn jhx(s: &str) -> String {
    if s.len() <= 64 {
        hex::encode(s)
    } else {
        format!("h{}:{:016x}", s.len(), fnv64(s.as_bytes()))
    }
}

trait Dump {
    fn dump(&self) -> String;
}

impl Dump for String {
    fn dump(&self) -> String {
        jhx(self)
    }
}

impl Dump for i64 {
    fn dump(&self) -> String {
        self.to_string()
    }
}

impl Dump for bool {
    fn dump(&self) -> String {
        if *self { "1" } else { "0" }.to_string()
    }
}

impl Dump for Slice<String> {
    fn dump(&self) -> String {
        if self.is_nil() {
            return "nil".to_string();
        }
        let parts: Vec<String> = self.as_slice().iter().map(|s| jhx(s)).collect();
        format!("{}:{}", parts.len(), parts.join(","))
    }
}

impl<T: Dump> Dump for Option<T> {
    fn dump(&self) -> String {
        match self {
            None => "nil".to_string(),
            Some(v) => format!("&{}", v.dump()),
        }
    }
}

/// jsonAnyDump, without recursion.
impl Dump for Value {
    fn dump(&self) -> String {
        enum F<'a> {
            V(&'a Value),
            S(&'static str),
            K(&'a str),
        }
        let mut out = String::new();
        let mut todo = vec![F::V(self)];
        while let Some(f) = todo.pop() {
            match f {
                F::S(s) => out.push_str(s),
                F::K(k) => {
                    out.push_str(&jhx(k));
                    out.push(':');
                }
                F::V(v) => match v {
                    Value::Null => out.push('n'),
                    Value::Bool(true) => out.push('t'),
                    Value::Bool(false) => out.push('f'),
                    Value::Number(n) => {
                        out.push('#');
                        out.push_str(n.as_str());
                    }
                    Value::String(s) => {
                        out.push('s');
                        out.push_str(&jhx(s));
                    }
                    Value::Array(a) => {
                        out.push('[');
                        todo.push(F::S("]"));
                        for (i, e) in a.iter().enumerate().rev() {
                            todo.push(F::V(e));
                            if i > 0 {
                                todo.push(F::S(","));
                            }
                        }
                    }
                    Value::Object(m) => {
                        out.push('{');
                        todo.push(F::S("}"));
                        for (i, (k, e)) in m.iter().enumerate().rev() {
                            todo.push(F::V(e));
                            todo.push(F::K(k));
                            if i > 0 {
                                todo.push(F::S(","));
                            }
                        }
                    }
                },
            }
        }
        out
    }
}

macro_rules! dump_struct {
    ($v:expr, $($f:ident),*) => {
        [$($v.$f.dump()),*].join("|")
    };
}

// ---------------------------------------------------------------- decode records

fn err_desc(e: &DecodeError) -> String {
    let class = match e {
        DecodeError::Eof => "eof",
        DecodeError::UnexpectedEof => "ueof",
        DecodeError::Io(_) => "io",
        DecodeError::Syntax { .. } => "syntax",
        DecodeError::Type { .. } => "type",
        DecodeError::UnknownField(_) => "unknown",
        DecodeError::Method(_) => "method",
        DecodeError::Other(_) => "other",
    };
    let off = e.offset().map_or("-".to_string(), |o| o.to_string());
    format!("err {class} {off} {}", e.text())
}

fn body_of(field: &str) -> Vec<u8> {
    let b64 = |s: &str| gocompat::base64::std_decode(s.as_bytes()).unwrap();
    let Some(r) = field.strip_prefix("R:") else {
        return b64(field);
    };
    let p: Vec<&str> = r.split(':').collect();
    assert_eq!(p.len(), 6, "recipe {field}");
    let n: usize = p[2].parse().unwrap();
    let mut out = b64(p[0]);
    out.extend(b64(p[1]).repeat(n));
    out.extend(b64(p[3]));
    out.extend(b64(p[4]).repeat(n));
    out.extend(b64(p[5]));
    out
}

fn run<T: GoDecode + Default>(
    mode: &str,
    body: &[u8],
    limit: usize,
    dump: fn(&T) -> String,
) -> (String, String) {
    let data = &body[..body.len().min(limit)];
    let opts = DecodeOpts {
        disallow_unknown_fields: mode != "plain",
    };
    let mut dec = if mode == "action" && body.len() > limit {
        Decoder::with_read_error(data, opts, "http: request body too large")
    } else {
        Decoder::new(data, opts)
    };
    let v: T = match dec.decode_into() {
        Ok(v) => v,
        Err(e) => return (err_desc(&e), "-".to_string()),
    };
    let first = format!("ok {}", dump(&v));
    if mode == "invite" {
        return (first, format!("more {}", if dec.more() { 1 } else { 0 }));
    }
    let second = match dec.decode_raw() {
        Err(DecodeError::Eof) => "eof".to_string(),
        Ok(_) => "ok".to_string(),
        Err(e) => err_desc(&e),
    };
    (first, second)
}

fn run_target(id: &str, mode: &str, body: &[u8], limit: usize) -> (String, String) {
    match id {
        "browser_cert" => run::<BrowserCertReq>(mode, body, limit, |v| {
            dump_struct!(v, user, days, max_days, max_active)
        }),
        "yubikey_issue" => {
            run::<YubiKeyIssueReq>(mode, body, limit, |v| dump_struct!(v, user, csr))
        }
        "yubikey_renew" => {
            run::<YubiKeyRenewReq>(mode, body, limit, |v| dump_struct!(v, user, presented, csr))
        }
        "revoke" => run::<RevokeReq>(mode, body, limit, |v| dump_struct!(v, user, serial)),
        "node_sign" => run::<NodeSignReq>(mode, body, limit, |v| {
            dump_struct!(v, role, common_name, csr)
        }),
        "node_revoke" => run::<NodeRevokeReq>(mode, body, limit, |v| dump_struct!(v, serial)),
        "ssh_role" => run::<SshRoleSpec>(mode, body, limit, |v| {
            dump_struct!(v, principals, extensions, source_address, max_ttl_s)
        }),
        "ssh_user_sign" => run::<SshUserSign>(mode, body, limit, |v| {
            dump_struct!(
                v,
                user,
                host_group,
                public_key,
                principals,
                valid_seconds,
                extensions,
                key_id
            )
        }),
        "ssh_host_sign" => run::<SshHostSign>(mode, body, limit, |v| {
            dump_struct!(v, public_key, principals, host_group, host_id)
        }),
        "invite" => run::<InviteRequest>(mode, body, limit, |v| {
            dump_struct!(v, username, ttl, landing, authenticator)
        }),
        "probe" => run::<JsonProbe>(mode, body, limit, |v| dump_struct!(v, s, n, b, l, p, q, a)),
        "any" => run::<Value>(mode, body, limit, |v| v.dump()),
        _ => panic!("unknown target {id}"),
    }
}

fn go_names(id: &str) -> (String, &'static str) {
    match id {
        "browser_cert" => (BrowserCertReq::go_type(), BrowserCertReq::go_name()),
        "yubikey_issue" => (YubiKeyIssueReq::go_type(), YubiKeyIssueReq::go_name()),
        "yubikey_renew" => (YubiKeyRenewReq::go_type(), YubiKeyRenewReq::go_name()),
        "revoke" => (RevokeReq::go_type(), RevokeReq::go_name()),
        "node_sign" => (NodeSignReq::go_type(), NodeSignReq::go_name()),
        "node_revoke" => (NodeRevokeReq::go_type(), NodeRevokeReq::go_name()),
        "ssh_role" => (SshRoleSpec::go_type(), SshRoleSpec::go_name()),
        "ssh_user_sign" => (SshUserSign::go_type(), SshUserSign::go_name()),
        "ssh_host_sign" => (SshHostSign::go_type(), SshHostSign::go_name()),
        "invite" => (InviteRequest::go_type(), InviteRequest::go_name()),
        "probe" => (JsonProbe::go_type(), JsonProbe::go_name()),
        "any" => (Value::go_type(), Value::go_name()),
        _ => panic!("unknown target {id}"),
    }
}

#[test]
fn json_decode_vectors() {
    let obj = load_obj("json_decode.json");
    let mut modes = BTreeMap::new();
    let mut m = Mismatches::default();
    for t in records(&obj, "types") {
        let f: Vec<&str> = t.split('\t').collect();
        assert_eq!(f.len(), 5, "type {t}");
        modes.insert(
            f[0].to_string(),
            (f[1].to_string(), f[2].parse::<usize>().unwrap()),
        );
        m.checked();
        let (ty, name) = go_names(f[0]);
        if ty != f[4] || name != f[3] {
            m.add(format!(
                "{}: go type {ty:?} / {name:?}, Go {:?} / {:?}",
                f[0], f[4], f[3]
            ));
        }
    }
    assert_eq!(modes.len(), 12);
    // The stack is the default test thread's: the recipes nest 10002 deep.
    for r in records(&obj, "records") {
        let f: Vec<&str> = r.splitn(5, '\t').collect();
        assert_eq!(f.len(), 5, "record {r:.200}");
        let (mode, max) = &modes[f[0]];
        let limit: usize = f[1].parse().unwrap();
        assert!(limit <= *max || mode == "action");
        let body = body_of(f[2]);
        m.checked();
        let (first, second) = run_target(f[0], mode, &body, limit);
        if first != f[3] || second != f[4] {
            m.add(format!(
                "{} {} body {:?}:\n    got  {:.300} / {:.200}\n    want {:.300} / {:.200}",
                f[0],
                limit,
                String::from_utf8_lossy(&body[..body.len().min(300)]),
                first,
                second,
                f[3],
                f[4]
            ));
        }
    }
    m.finish("json decode");
}

#[test]
fn json_string_slice_growth() {
    let obj = load_obj("json_decode.json");
    let caps = obj["string_slice_caps"].as_str().unwrap();
    let mut m = Mismatches::default();
    let mut cap = 0usize;
    for want in caps.split(' ') {
        m.checked();
        cap = json::grow_cap(cap, 16, false);
        if cap.to_string() != want {
            m.add(format!("got cap {cap}, want {want}"));
            cap = want.parse().unwrap();
        }
    }
    m.finish("json []string growth");
}

// ---------------------------------------------------------------- the answers

go_struct! {
    encode:
    pub struct CertRecord: "main.certRecord", "certRecord" {
        user: GoString => "user",
        serial: GoString => "serial",
        kind: GoString => "kind",
        not_before: GoString => "not_before",
        not_after: GoString => "not_after",
        revoked: bool => "revoked",
    }
}

go_struct! {
    encode:
    pub struct BrowserCertAnswer: "", "" {
        p12: Bytes => "p12",
        password: GoString => "password",
        serial: GoString => "serial",
        not_after: GoString => "not_after",
        filename: GoString => "filename",
    }
}

go_struct! {
    encode:
    pub struct Issued: "", "" {
        certificate: GoString => "certificate",
        serial: GoString => "serial",
        not_after: GoString => "not_after",
    }
}

go_struct! {
    encode:
    pub struct NodeSigned: "", "" {
        certificate: GoString => "certificate",
        serial: GoString => "serial",
        not_after: GoString => "not_after",
        ca: GoString => "ca",
    }
}

go_struct! {
    encode:
    pub struct SshSigned: "main.sshSigned", "sshSigned" {
        certificate: GoString => "certificate",
        serial: GoString => "serial",
        valid_before: GoString => "valid_before",
    }
}

go_struct! {
    encode:
    pub struct SshRoleAnswer: "main.sshRoleSpec", "sshRoleSpec" {
        principals: Slice<GoString> => "principals",
        extensions: GoString => "extensions",
        source_address: Slice<GoString> => "source_address",
        max_ttl_s: i64 => "max_ttl_s",
    }
}

go_struct! {
    encode:
    pub struct SshCaView: "main.sshCAView", "sshCAView" {
        user_cas: Slice<GoString> => "user_cas",
        host_cas: Slice<GoString> => "host_cas",
        problems: Slice<GoString> => "problems",
    }
}

go_struct! {
    encode:
    pub struct InviteRequestOut: "main.inviteRequest", "inviteRequest" {
        username: GoString => "username",
        ttl: GoString => "ttl,omitempty",
        landing: GoString => "landing,omitempty",
        authenticator: bool => "authenticator,omitempty",
    }
}

go_struct! {
    encode:
    pub struct Jwk: "jose.rawJSONWebKey", "rawJSONWebKey" {
        use_: String => "use,omitempty",
        kty: String => "kty,omitempty",
        kid: String => "kid,omitempty",
        crv: String => "crv,omitempty",
        alg: String => "alg,omitempty",
        x: String => "x,omitempty",
        y: String => "y,omitempty",
    }
}

go_struct! {
    encode:
    pub struct Jwks: "jose.JSONWebKeySet", "JSONWebKeySet" {
        keys: Vec<Jwk> => "keys",
    }
}

fn gs(h: &str) -> GoString {
    GoString(unhex(h))
}

fn list(s: &str) -> Slice<GoString> {
    if s == "nil" {
        return Slice::nil();
    }
    Slice::from_vec(common::unhex_list(s).into_iter().map(GoString).collect())
}

fn encode_record(kind: &str, f: &[&str]) -> Vec<u8> {
    let map1 = |k: &str, v: GoString| {
        let mut m = BTreeMap::new();
        m.insert(k.to_string(), v);
        m
    };
    match kind {
        "error" => json::encode(&map1("error", gs(f[0]))),
        "invite_created" => {
            let mut m = map1("url", gs(f[0]));
            m.insert("expires_at".to_string(), gs(f[1]));
            json::encode(&m)
        }
        "token" => {
            let (at, exp, idt) = (gs(f[0]), f[1].parse::<i64>().unwrap(), gs(f[2]));
            let mut m: BTreeMap<String, &dyn GoEncode> = BTreeMap::new();
            m.insert("access_token".to_string(), &at);
            m.insert("token_type".to_string(), &"Bearer");
            m.insert("expires_in".to_string(), &exp);
            m.insert("id_token".to_string(), &idt);
            json::encode(&m)
        }
        "certificates" => {
            let p: Vec<&str> = f[0].split(' ').collect();
            let certs: Slice<CertRecord> = if p[0] == "nil" {
                Slice::nil()
            } else {
                Slice::from_vec(
                    p[1..]
                        .chunks(6)
                        .map(|c| CertRecord {
                            user: gs(c[0]),
                            serial: gs(c[1]),
                            kind: gs(c[2]),
                            not_before: gs(c[3]),
                            not_after: gs(c[4]),
                            revoked: c[5] == "1",
                        })
                        .collect(),
                )
            };
            let mut m: BTreeMap<String, &dyn GoEncode> = BTreeMap::new();
            m.insert("certificates".to_string(), &certs);
            json::encode(&m)
        }
        "browser_cert" => json::marshal(&BrowserCertAnswer {
            p12: Bytes(if f[0] == "nil" {
                None
            } else {
                Some(unhex(f[0]))
            }),
            password: gs(f[1]),
            serial: gs(f[2]),
            not_after: gs(f[3]),
            filename: gs(f[4]),
        }),
        "issued" => json::marshal(&Issued {
            certificate: gs(f[0]),
            serial: gs(f[1]),
            not_after: gs(f[2]),
        }),
        "node_signed" => json::marshal(&NodeSigned {
            certificate: gs(f[0]),
            serial: gs(f[1]),
            not_after: gs(f[2]),
            ca: gs(f[3]),
        }),
        "ssh_signed" => json::marshal(&SshSigned {
            certificate: gs(f[0]),
            serial: gs(f[1]),
            valid_before: gs(f[2]),
        }),
        "ssh_role" => json::marshal(&SshRoleAnswer {
            principals: list(f[0]),
            extensions: gs(f[1]),
            source_address: list(f[2]),
            max_ttl_s: f[3].parse().unwrap(),
        }),
        "ssh_roles" => {
            let mut m = BTreeMap::new();
            m.insert("roles".to_string(), list(f[0]));
            json::marshal(&m)
        }
        "ssh_ca" => json::marshal(&SshCaView {
            user_cas: list(f[0]),
            host_cas: list(f[1]),
            problems: list(f[2]),
        }),
        "invite_request" => json::marshal(&InviteRequestOut {
            username: gs(f[0]),
            ttl: gs(f[1]),
            landing: gs(f[2]),
            authenticator: f[3] == "1",
        }),
        "jwks" => {
            let k = Jwk {
                use_: "sig".to_string(),
                kty: "EC".to_string(),
                kid: String::from_utf8(unhex(f[0])).unwrap(),
                crv: "P-256".to_string(),
                alg: "ES256".to_string(),
                x: gocompat::base64::url_nopad_encode(&unhex(f[1])),
                y: gocompat::base64::url_nopad_encode(&unhex(f[2])),
            };
            json::encode(&Jwks { keys: vec![k] })
        }
        _ => panic!("unknown kind {kind}"),
    }
}

#[test]
fn json_encode_vectors() {
    let obj = load_obj("json_encode.json");
    let mut m = Mismatches::default();
    for r in records(&obj, "string") {
        let (i, o) = r.split_once('\t').unwrap();
        m.checked();
        let got = hex::encode(json::marshal(&GoStr(&unhex(i))));
        if got != o {
            m.add(format!("string {i}: got {got}, want {o}"));
        }
    }
    for r in records(&obj, "int") {
        let (i, o) = r.split_once('\t').unwrap();
        m.checked();
        let got = String::from_utf8(json::marshal(&i.parse::<i64>().unwrap())).unwrap();
        if got != o {
            m.add(format!("int {i}: got {got}, want {o}"));
        }
    }
    let mut kinds = std::collections::BTreeSet::new();
    for r in records(&obj, "records") {
        let f: Vec<&str> = r.split('\t').collect();
        let (kind, want) = (f[0], f[f.len() - 1]);
        kinds.insert(kind.to_string());
        m.checked();
        let got = gocompat::base64::std_encode(&encode_record(kind, &f[1..f.len() - 1]));
        if got != want {
            m.add(format!(
                "{kind} {:?}: got {got}, want {want}",
                &f[1..f.len() - 1]
            ));
        }
    }
    assert_eq!(kinds.len(), 13, "{kinds:?}");
    m.finish("json encode");
}

// ---------------------------------------------------------------- depth

/// Go's nesting limit (10000) on a thread with Rust's default 2 MiB stack.
#[test]
fn json_depth_limit() {
    let h = std::thread::Builder::new()
        .spawn(|| {
            let nest = |open: &str, n: usize, mid: &str, close: &str| {
                format!("{}{mid}{}", open.repeat(n), close.repeat(n))
            };
            for (n, ok) in [(9999usize, true), (10000, true), (10001, false)] {
                let body = nest("[", n, "", "]");
                let mut d = Decoder::new(body.as_bytes(), DecodeOpts::default());
                let r = d.decode_into::<Value>();
                match (ok, r) {
                    (true, Ok(v)) => {
                        assert_eq!(json::marshal(&v), body.as_bytes(), "depth {n} round trip");
                        assert_eq!(d.decode_raw(), Err(DecodeError::Eof));
                        drop(v);
                    }
                    (false, Err(e)) => {
                        assert_eq!(e.text(), "exceeded max depth");
                        assert_eq!(e.offset(), Some(10001));
                    }
                    (ok, r) => panic!("depth {n}: ok {ok}, got {:?}", r.map(|_| ())),
                }
                // Objects, and inside a struct's unknown field.
                let body = nest("{\"a\":", n, "1", "}");
                let r = Decoder::new(body.as_bytes(), DecodeOpts::default()).decode_into::<Value>();
                assert_eq!(r.is_ok(), ok, "objects depth {n}");
                let body = format!("{{\"user\":\"a\",\"zz\":{}}}", nest("[", n - 1, "", "]"));
                let r = Decoder::new(
                    body.as_bytes(),
                    DecodeOpts {
                        disallow_unknown_fields: true,
                    },
                )
                .decode_into::<RevokeReq>();
                let want = if ok {
                    "json: unknown field \"zz\""
                } else {
                    "exceeded max depth"
                };
                assert_eq!(
                    r.err().map(|e| e.text()).as_deref(),
                    Some(want),
                    "struct depth {n}"
                );
                let body = format!("{{\"a\":{}}}", nest("[", n - 1, "", "]"));
                let r =
                    Decoder::new(body.as_bytes(), DecodeOpts::default()).decode_into::<JsonProbe>();
                assert_eq!(r.is_ok(), ok, "probe any depth {n}");
                if let Ok(p) = r {
                    assert_eq!(json::marshal(&p.a), nest("[", n - 1, "", "]").as_bytes());
                }
            }
        })
        .unwrap();
    h.join().unwrap();
}

// ---------------------------------------------------------------- json.Unmarshal, int32 / float32 / int64 / any

go_struct! {
    decode:
    #[derive(Default)]
    pub struct Sized: "main.S", "S" {
        a: json::Int32 => "a",
        b: json::Float32 => "b",
        c: json::Int64 => "c",
        d: json::Any => "d",
        e: Slice<json::Any> => "e",
    }
}

/// `json.Unmarshal(in, &s)` into `struct { A int32; B float32; C int64;
/// D any; E []any }`: each text and value as Go 1.27.4 printed them (a
/// one-off run of encoding/json, linux/amd64).
#[test]
fn unmarshal_sized_numbers_and_any() {
    let cases: &[(&str, &str, (i32, f32, i64))] = &[
        ("", "unexpected end of JSON input", (0, 0.0, 0)),
        (" ", "unexpected end of JSON input", (0, 0.0, 0)),
        ("{}x", "invalid character 'x' after top-level value", (0, 0.0, 0)),
        (r#"{"a":1} {}"#, "invalid character '{' after top-level value", (0, 0.0, 0)),
        (r#"{"a":2147483648}"#, "json: cannot unmarshal number 2147483648 into Go struct field S.a of type int32", (0, 0.0, 0)),
        (r#"{"a":-2147483649}"#, "json: cannot unmarshal number -2147483649 into Go struct field S.a of type int32", (0, 0.0, 0)),
        (r#"{"a":"x"}"#, "json: cannot unmarshal string into Go struct field S.a of type int32", (0, 0.0, 0)),
        (r#"{"b":1e39}"#, "json: cannot unmarshal number 1e39 into Go struct field S.b of type float32", (0, 0.0, 0)),
        (r#"{"b":-1e39}"#, "json: cannot unmarshal number -1e39 into Go struct field S.b of type float32", (0, 0.0, 0)),
        (r#"{"b":3.4e38}"#, "", (0, 3.4e38, 0)),
        (r#"{"c":9223372036854775808}"#, "json: cannot unmarshal number 9223372036854775808 into Go struct field S.c of type int64", (0, 0.0, 0)),
        (r#"{"c":1.5}"#, "json: cannot unmarshal number 1.5 into Go struct field S.c of type int64", (0, 0.0, 0)),
        (r#"{"d":1e400}"#, "json: cannot unmarshal number 1e400 into Go struct field S.d of type float64", (0, 0.0, 0)),
        (r#"{"e":[1,{"x":[1e999]}]}"#, "json: cannot unmarshal number 1e999 into S.e.1.x.0 of type float64", (0, 0.0, 0)),
        (r#"{"d":{"k":1}}"#, "", (0, 0.0, 0)),
        (r#"{"a":1,"b":2.5,"c":-3}"#, "", (1, 2.5, -3)),
    ];
    let mut bad = Vec::new();
    for (input, want_err, want) in cases {
        let mut s = Sized::default();
        let err = match json::unmarshal_bytes(input.as_bytes(), &mut s) {
            Ok(()) => String::new(),
            Err(e) => e.text(),
        };
        let got = (s.a.0, s.b.0, s.c.0);
        if err != *want_err || got != *want {
            bad.push(format!(
                "{input:?}: got {err:?} {got:?}, want {want_err:?} {want:?}"
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A reader that returns scripted reads (count, error), then `0, EOF`,
/// and records every read's room.
struct Script {
    data: Vec<u8>,
    pos: usize,
    reads: std::collections::VecDeque<(usize, Option<gocompat::http::io::ReadError>)>,
    /// Every read past the script gives this many bytes (0 = EOF).
    then: usize,
    rooms: Vec<usize>,
}

impl Script {
    fn new(data: &[u8], reads: Vec<(usize, Option<gocompat::http::io::ReadError>)>) -> Script {
        Script {
            data: data.to_vec(),
            pos: 0,
            reads: reads.into(),
            then: 0,
            rooms: Vec::new(),
        }
    }
}

impl gocompat::http::server::AsyncGoReader for Script {
    fn read<'a>(
        &'a mut self,
        p: &'a mut [u8],
    ) -> impl std::future::Future<Output = (usize, Option<gocompat::http::io::ReadError>)> + Send + 'a
    {
        use gocompat::http::io::ReadError;
        self.rooms.push(p.len());
        let left = self.data.len() - self.pos;
        let (k, e) = self
            .reads
            .pop_front()
            .unwrap_or(if self.then > 0 && left > 0 {
                (self.then, None)
            } else {
                (0, Some(ReadError::Eof))
            });
        let n = k.min(p.len()).min(left);
        p[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        std::future::ready((n, e))
    }
}

/// `ReaderDecoder`: one `Read` per fetch with exactly the fetch's room
/// (Go's first buffer is 64 bytes, then what is left of it), short reads
/// kept, an error that comes with bytes dropped (the reader gives it
/// again), a read error with no bytes the decode's error.
#[tokio::test]
async fn reader_decoder_reads_as_go() {
    use gocompat::http::io::ReadError;
    use gocompat::json::ReaderDecoder;
    let opts = DecodeOpts::default();
    let obj = br#"{"a":"xyz"}"#;
    // A short read of 4 bytes, then the rest with EOF: the value decodes;
    // Go's fetch drops the error that came with bytes, so looking for the
    // next value reads once more, and that read's EOF ends the stream.
    let mut r = Script::new(obj, vec![(4, None), (7, Some(ReadError::Eof))]);
    let mut d = ReaderDecoder::new(&mut r, opts);
    let _: Value = d.decode_into().await.unwrap();
    assert_eq!(d.decode_raw().await, Err(DecodeError::Eof));
    // The third read's room: the buffer shifted past the value (Go's
    // copy to the front), all 64 bytes.
    assert_eq!(r.rooms, vec![64, 60, 64]);
    // A read error with no bytes is the decode's error.
    let mut r = Script::new(
        &obj[..4],
        vec![
            (4, None),
            (
                0,
                Some(ReadError::Other("http: request body too large".into())),
            ),
        ],
    );
    let mut d = ReaderDecoder::new(&mut r, opts);
    let got: Result<Value, _> = d.decode_into().await;
    assert_eq!(
        got.err(),
        Some(DecodeError::Io("http: request body too large".into()))
    );
    assert_eq!(r.rooms, vec![64, 60]);
    // `0, nil` is read again (Go's loop).
    let mut r = Script::new(obj, vec![(0, None), (0, None)]);
    r.then = 11;
    let mut d = ReaderDecoder::new(&mut r, opts);
    let _: Value = d.decode_into().await.unwrap();
    assert_eq!(r.rooms, vec![64, 64, 64]);
}

/// The decode resumes at each fetch: a body at enroll's 64 KiB limit in
/// 1-byte reads costs a few steps per byte (the decoder rebuilt after
/// every read cost about n²/2 = 2^31 here) and one read per byte.
#[tokio::test]
async fn reader_decoder_is_linear_in_one_byte_reads() {
    use gocompat::http::server::Limit;
    use gocompat::json::ReaderDecoder;
    let opts = DecodeOpts {
        disallow_unknown_fields: true,
    };
    let n = 64 * 1024;
    let long = |head: &str, tail: &str| {
        let mut b = head.as_bytes().to_vec();
        b.extend(std::iter::repeat_n(b'a', n - head.len() - tail.len()));
        b.extend(tail.as_bytes());
        b
    };
    let mut nested = "[".repeat(5000).into_bytes();
    nested.extend(std::iter::repeat_n(b' ', n - 10000 - 3));
    nested.extend(b"\"x\"");
    nested.extend("]".repeat(5000).into_bytes());
    let mut numbers = b"[".to_vec();
    while numbers.len() < n - 2 {
        numbers.extend(b"1,");
    }
    numbers.truncate(n - 2);
    numbers.extend(b"1]");
    let bodies: Vec<Vec<u8>> = vec![
        long(r#"{"user":""#, r#""}"#),
        long(r#"{"user":""#, ""), // ends inside the string
        long("", ""),             // an invalid character at once
        long(r#"{"user":"x", "pad":""#, r#""} {}"#), // a trailing value
        long(r#"    "#, "").iter().map(|_| b' ').collect(), // whitespace only
        nested,
        numbers,
    ];
    for body in bodies {
        assert_eq!(body.len(), n);
        let mut r = Script::new(&body, Vec::new());
        r.then = 1;
        let mut lr = Limit::new(&mut r, n as u64);
        let mut d = ReaderDecoder::new(&mut lr, opts);
        let _: Result<Value, _> = d.decode_into().await;
        let _ = d.decode_raw().await;
        let _ = d.more().await;
        let work = d.work();
        let (reads, pos) = (r.rooms.len(), r.pos);
        let head = String::from_utf8_lossy(&body[..16]).into_owned();
        assert!(
            work <= 8 * n as u64 + 4096,
            "{head}: {work} steps for {n} bytes"
        );
        assert!(reads <= pos + 16, "{head}: {reads} reads for {pos} bytes");
    }
    // Never past Go's position: with an error at offset 40000 (the 'x'
    // after a string that ends at 39999) of a 64 KiB body in 1-byte
    // reads, the decoder has read exactly 40001 bytes, one read each, in
    // as many steps as above.
    let depth = 40000;
    let mut body = long(r#"{"user":""#, "");
    body[depth - 1] = b'"';
    body[depth] = b'x';
    let mut r = Script::new(&body, Vec::new());
    r.then = 1;
    let mut lr = Limit::new(&mut r, n as u64);
    let mut d = ReaderDecoder::new(&mut lr, opts);
    let got: Result<Value, _> = d.decode_into().await;
    assert!(
        matches!(got, Err(DecodeError::Syntax { offset, .. }) if offset == depth as u64 + 1),
        "{got:?}"
    );
    let work = d.work();
    assert!(work <= 8 * depth as u64 + 4096, "{work} steps");
    assert_eq!((r.pos, r.rooms.len()), (depth + 1, depth + 1));
}
