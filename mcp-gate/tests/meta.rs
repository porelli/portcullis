#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/meta's tests (Task 9): meta_test.go's
//! TestProtectedResourceMetadata as `protected_resource_metadata`.

mod common;

use gocompat::http::server::{Ctx, Request as HttpRequest};
use gocompat::http::{Answer, Body, Header};
use serde_json::Value;

use mcp_gate::config::{self, Snapshot};
use mcp_gate::meta;

const PRM: &str = "/.well-known/oauth-protected-resource/mcp";

fn snapshot() -> Snapshot {
    let b =
        std::fs::read(common::vectors().join("contract").join("mcp-gate.json")).expect("vector");
    Snapshot {
        file: Some(config::parse_gate(&b).expect("mcp-gate.json")),
        ..Snapshot::default()
    }
}

fn request(method: &str, host: &str, target: &str, hdr: &[(&str, &str)]) -> HttpRequest {
    let url = gocompat::url::parse_request_uri(target.as_bytes()).expect("target");
    let mut header = Header::new();
    for (k, v) in hdr {
        header.set(k.as_bytes(), v.as_bytes());
    }
    HttpRequest {
        method: method.as_bytes().to_vec(),
        request_uri: target.as_bytes().to_vec(),
        url,
        proto: b"HTTP/1.1".to_vec(),
        proto_major: 1,
        proto_minor: 1,
        header,
        host: host.as_bytes().to_vec(),
        content_length: 0,
        transfer_encoding: Vec::new(),
        close: false,
        trailer: None,
        remote_addr: String::new(),
        ctx: Ctx::new(),
    }
}

fn body(a: &Answer) -> Vec<u8> {
    match &a.body {
        Body::Plain(b) => b.clone(),
        Body::Secret(b) => b.to_vec(),
    }
}

#[test]
fn protected_resource_metadata() {
    let sn = snapshot();
    let get = |host: &str, path: &str, hdr: &[(&str, &str)]| {
        meta::answer(&request("GET", host, path, hdr), &sn)
    };

    // Contract §15.1, byte for byte (compact form).
    let want = concat!(
        r#"{"resource":"https://gitea.example.com/mcp","#,
        r#""authorization_servers":["https://auth.example.com/realms/portcullis"],"#,
        r#""scopes_supported":["mcp:gitea.gitea"],"#,
        r#""bearer_methods_supported":["header"],"#,
        r#""resource_name":"Gitea on Portcullis"}"#,
    );
    let w = get("gitea.example.com", PRM, &[]);
    assert_eq!(w.status, 200);
    assert_eq!(String::from_utf8(body(&w)).unwrap(), want);
    assert_eq!(w.header.get(b"Content-Type"), b"application/json");
    assert_eq!(w.header.get(b"Cache-Control"), b"no-store");
    assert_eq!(w.header.get(b"X-Content-Type-Options"), b"nosniff");
    assert!(w.header.get(b"Set-Cookie").is_empty(), "a cookie was set");

    // G22: a forged X-Forwarded-Host doesn't pick another resource.
    let w = get(
        "gitea.example.com",
        PRM,
        &[("X-Forwarded-Host", "hub.example.com")],
    );
    assert_eq!(
        String::from_utf8(body(&w)).unwrap(),
        want,
        "X-Forwarded-Host was used"
    );

    // The fixed labels.
    let w = get("mcp.example.com", PRM, &[]);
    let m: Value = serde_json::from_slice(&body(&w)).unwrap();
    assert_eq!(
        m["resource_name"], "All my apps on Portcullis",
        "aggregate: {m}"
    );
    assert_eq!(
        m["resource"], "https://mcp.example.com/mcp",
        "aggregate: {m}"
    );

    for (host, path) in [
        (
            "gitea.example.com",
            "/.well-known/oauth-protected-resource/other",
        ),
        ("gitea.example.com", "/.well-known/oauth-protected-resource"),
        (
            "gitea.example.com",
            "/.well-known/oauth-protected-resource/mcp/",
        ),
        ("evil.example", PRM),
        ("gitea.example.com", "/mcp"),
    ] {
        let w = get(host, path, &[]);
        assert_eq!(w.status, 404, "{host}{path}");
        assert_eq!(body(&w), b"404 page not found\n", "{host}{path}");
    }

    let w = meta::answer(&request("POST", "gitea.example.com", PRM, &[]), &sn);
    assert_eq!(w.status, 405, "POST");
    assert_eq!(w.header.get(b"Allow"), b"GET, HEAD");
    let w = meta::answer(&request("HEAD", "gitea.example.com", PRM, &[]), &sn);
    assert_eq!(w.status, 200, "HEAD");

    // An escaped path never names a resource.
    let w = get(
        "gitea.example.com",
        "/.well-known/oauth-protected-resource/%6Dcp",
        &[],
    );
    assert_eq!(w.status, 400, "escaped path");

    // Off or corrupt: nothing is advertised (Go's nil snapshot is the
    // default one here: no file).
    let mut off_file = snapshot();
    off_file.off = true;
    for bad in [
        Snapshot {
            off: true,
            ..Snapshot::default()
        },
        Snapshot {
            err: Some("x".to_string()),
            ..Snapshot::default()
        },
        Snapshot::default(),
        off_file,
    ] {
        let w = meta::answer(&request("GET", "gitea.example.com", PRM, &[]), &bad);
        assert_eq!(w.status, 503, "off={} err={:?}", bad.off, bad.err);
        assert_eq!(body(&w), b"AI support is off on this Portcullis\n");
    }
}
