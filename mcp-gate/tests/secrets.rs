#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! Task 19 `no_secret_markers_anywhere`: the fixture secrets (every one
//! an `RDSECRET<n>` marker: the credentials, the caller secret, the Hub
//! secret, an argument value, a cookie), the bearer tokens (`eyJ`), an
//! age identity (`AGE-SECRET-KEY`) and the sign-in cookie
//! (`_oauth2_proxy`) sent through every path — allowed, minted,
//! confirmed, refused, rate limited, unloggable, the aggregate, the
//! Portcullis resources, the Hub failing, the binary's refusals — never
//! show in stderr (the log), the access log or an answer. CI's
//! mcp-gate-rust step "No secret markers in the mcp-gate test output"
//! greps the same markers (`RDSECRET|eyJ|AGE-SECRET-KEY|_oauth2_proxy`)
//! in the whole `cargo test` output, printing only line numbers.

mod common;
mod gate_env;
mod support;

use std::io::Write;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::Scratch;
use gate_env::*;

const MARKERS: [&str; 4] = ["RDSECRET", "eyJ", "AGE-SECRET-KEY", "_oauth2_proxy"];
const COOKIE: &str = "_oauth2_proxy=RDSECRET71-cookie; other=1";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// M7: a failure names the marker and its byte offset only, never the
/// text around it (it would print the secret).
fn scan(what: &str, text: &str) {
    for m in MARKERS {
        if let Some(at) = text.find(m) {
            panic!("{m:?} in {what} at byte {at} (of {})", text.len());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_markers_anywhere() {
    let cap = Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let mut answers: Vec<String> = Vec::new();
    let mut keep = |r: &Resp| {
        answers.push(format!("{} {:?} {}", r.status, r.header, r.body));
    };

    let e = Env::new(|v| v["limits"]["tool_calls_rpm"] = 4.into()).await;
    let arg = format!(r#"{{"q":"{ARG_MARKER}","repo":"{ARG_MARKER}"}}"#);
    // Minted (bob), confirmed then approved (alice), rate limited.
    let bob = e.connect("bob").await;
    let mut texts = vec![text(&call(&bob, "list_issues", Some(&arg)).await)];
    let alice = e.connect("alice").await;
    texts.push(text(&call(&alice, "delete_repo", Some(&arg)).await));
    e.hub.st.lock().unwrap().approved = true;
    texts.push(text(&call(&alice, "delete_repo", Some(&arg)).await));
    for _ in 0..4 {
        if let Ok(r) = call_res(&alice, "list_issues", Some(&arg)).await {
            texts.push(text(&r));
        }
    }
    // The aggregate and the Portcullis resources.
    let (agg, _) = e
        .connect_to(
            "mcp.example.com",
            &e.token("alice", MCP_URL, "mcp:all"),
            "",
            None,
        )
        .await
        .unwrap();
    texts.push(text(&call(&agg, "gitea__list_issues", Some(&arg)).await));
    texts.push(text(&call(&agg, "portcullis__my_apps", Some(&arg)).await));
    let (adm, _) = e
        .connect_to(
            "hub.example.com",
            &e.token("root", HUB_URL, "mcp:portcullis.admin"),
            "",
            None,
        )
        .await
        .unwrap();
    texts.push(text(&call(&adm, "list_instances", Some(&arg)).await));
    // Refusals with every secret on the request: a forged token, a valid
    // token for another resource, a broken body, a cookie, a forged
    // credential header, an unknown host.
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let forged = format!("{}RDSECRET72", &tok[..tok.len() - 10]);
    let hdrs = [
        ("Cookie", COOKIE),
        ("X-Forwarded-User", "RDSECRET73-forged-user"),
        ("Proxy-Authorization", "Basic RDSECRET74"),
    ];
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let call_body = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"list_issues","arguments":{arg}}}}}"#
    );
    for (host, t, body) in [
        ("gitea.example.com", forged.as_str(), list),
        ("gitea.example.com", "RDSECRET75-not-a-jwt", list),
        (
            "gitea.example.com",
            &e.token("alice", MCP_URL, "mcp:all") as &str,
            list,
        ),
        ("gitea.example.com", &tok, "{RDSECRET76 not json"),
        ("gitea.example.com", &tok, &call_body),
        ("evil.example", &tok, list),
        (
            "hub.example.com",
            &e.token("alice", HUB_URL, "mcp:portcullis.admin"),
            list,
        ),
    ] {
        let r = raw_try(e.addr, "POST", host, t, body, &hdrs, true).await;
        keep(&r.unwrap_or_else(|| panic!("no answer for {host} {:?}", &body[..12])));
    }
    // Unloggable.
    e.gate.act.set_healthy(Some(Arc::new(|| false)));
    keep(
        &e.raw("POST", "gitea.example.com", &tok, &call_body, &hdrs)
            .await,
    );
    e.gate.act.set_healthy(None);
    // The Hub refusing the gate's secret: a mint and a confirmation fail.
    e.hub.st.lock().unwrap().expect = "RDSECRET77-other".to_string();
    if let Ok(r) = call_res(&alice, "delete_repo", Some(r#"{"repo":"y"}"#)).await {
        texts.push(text(&r));
    }
    // The metadata documents and /healthz.
    keep(
        &raw_to(
            e.addr,
            "GET",
            "gitea.example.com",
            "",
            "",
            &[("Cookie", COOKIE)],
            false,
        )
        .await,
    );
    let lines = e.lines().await;
    assert!(lines.len() > 10, "{} lines", lines.len());
    gocompat::log::set_output(None);

    scan(
        "the access log",
        &std::fs::read_to_string(&e.log_path).unwrap(),
    );
    scan("the answers", &answers.join("\n"));
    scan("the tool results", &texts.join("\n"));
    let log = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
    assert!(
        log.contains("deny:"),
        "the refusal lines weren't captured: {log}"
    );
    scan("stderr", &log);

    // The binary: an identity file and a Hub secret that are refused.
    let d = Scratch::new("secrets-bin");
    let key = d.path().join("age.key");
    std::fs::write(
        &key,
        "AGE-SECRET-KEY-1RDSECRET78NOTAKEY\nAGE-SECRET-KEY-1RDSECRET79\n",
    )
    .unwrap();
    let sec = d.path().join("hub-secret");
    std::fs::write(&sec, "RDSECRET80-short\n").unwrap();
    let good = d.path().join("good.key");
    assert!(Command::new(env!("CARGO_BIN_EXE_mcp-gate"))
        .args(["keygen", "--out"])
        .arg(&good)
        .status()
        .unwrap()
        .success());
    for (k, s) in [(&key, &sec), (&good, &sec)] {
        let out = Command::new(env!("CARGO_BIN_EXE_mcp-gate"))
            .arg("serve")
            .env_clear()
            .env("MCP_GATE_AGE_KEY_FILE", k)
            .env("MCP_GATE_HUB_SECRET_FILE", s)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        scan("the binary's stderr", &String::from_utf8_lossy(&out.stderr));
        scan("the binary's stdout", &String::from_utf8_lossy(&out.stdout));
    }
}
