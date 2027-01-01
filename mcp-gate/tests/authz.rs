#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! authz.go's `Target`, `FromHTTP` and `Check` (Task 9): the oracle's
//! `target`, `normalize_host` and `authz_check` vectors
//! (internal/authz/oracle_authz_test.go), authz_test.go's tests as the
//! vector groups of the same name, and the exact `WWW-Authenticate`
//! challenges.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use common::{load_obj_gz, Mismatches};
use gocompat::gotime;
use gocompat::http::server::{Ctx, Request as HttpRequest};
use gocompat::http::Header;
use serde_json::{Map, Value};
use tokio::time::Instant;

use mcp_gate::authz::keyset::{Answer, Fetch, KeySet};
use mcp_gate::authz::{self, Decision};
use mcp_gate::config::{self, Snapshot};

const ISSUER_META: &str = "https://gitea.example.com/.well-known/oauth-protected-resource/mcp";

fn http_request(
    method: &str,
    host: &str,
    target: &str,
    headers: &[(String, String)],
) -> HttpRequest {
    let url = gocompat::url::parse_request_uri(target.as_bytes()).expect("target");
    let mut header = Header::new();
    for (k, v) in headers {
        header.add(k.as_bytes(), v.as_bytes());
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

#[test]
fn target_vectors() {
    let v = load_obj_gz("oracle/target.json.gz");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        let target = c["target"].as_str().unwrap();
        // A target net/http can't read never reaches Target (the server's
        // request reader refuses it: gocompat's own vectors).
        if c.get("read_err").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        m.checked();
        let r = http_request("GET", "gitea.example.com", target, &[]);
        let got = authz::target(&r);
        let want_ok = c["ok"].as_bool().unwrap();
        match (&got, want_ok) {
            (Ok(p), true) if p.as_slice() == c["path"].as_str().unwrap().as_bytes() => {}
            (Err(_), false) => {}
            _ => m.add(format!(
                "{target:?}: got {got:?}, want ok={want_ok} path={}",
                c["path"]
            )),
        }
    }
    m.finish("target");
}

#[test]
fn normalize_host_vectors() {
    let v = load_obj_gz("oracle/normalize_host.json.gz");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        m.checked();
        let host = c["host"].as_str().unwrap();
        let got = authz::normalize_host(host);
        if got != c["want"].as_str().unwrap() {
            m.add(format!("{host:?}: got {got:?}, want {}", c["want"]));
        }
    }
    m.finish("normalize_host");
}

// ---- Check ----

/// Answers every JWKS fetch with the vector's set.
struct Static(Vec<u8>);

impl Fetch for Static {
    fn get<'a>(
        &'a self,
        _url: &'a str,
        _accept: &'a str,
        _limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
        let body = self.0.clone();
        Box::pin(async move {
            Ok(Answer {
                status: 200,
                body: Ok(body),
            })
        })
    }
}

struct Fixture {
    v: Map<String, Value>,
    keys: KeySet,
}

fn fixture() -> Fixture {
    let v = load_obj_gz("oracle/authz_check.json.gz");
    let jwks = v["jwks"].as_str().unwrap().as_bytes().to_vec();
    let start = Instant::now();
    let keys = KeySet::new(
        v["jwks_url"].as_str().unwrap(),
        Arc::new(Static(jwks)),
        Arc::new(move || start),
        Arc::new(|_: &str| {}),
    );
    Fixture { v, keys }
}

fn snapshot(v: &Map<String, Value>, name: &str) -> Snapshot {
    let s = &v["snapshots"][name];
    let mut sn = Snapshot {
        off: s.get("off").and_then(Value::as_bool).unwrap_or(false),
        ..Snapshot::default()
    };
    if s.get("err").and_then(Value::as_bool).unwrap_or(false) {
        sn.err = Some("bad".to_string());
    }
    if let Some(text) = s["gate"].as_str() {
        sn.file = Some(config::parse_gate(text.as_bytes()).expect("snapshot"));
    }
    sn
}

/// The decision as the vectors record it.
fn outcome(d: &Decision) -> Value {
    let (status, reason, message, www, user, client, resource, methods) = match d {
        Decision::Allowed(a) => (
            200,
            "allow",
            String::new(),
            String::new(),
            a.user().to_string(),
            a.client().to_string(),
            Some(a.resource().url.clone()),
            a.methods(),
        ),
        Decision::Refused(r) => (
            r.status,
            r.reason.as_str(),
            r.message.clone(),
            r.www_authenticate.clone().unwrap_or_default(),
            r.user.clone(),
            r.client.clone(),
            r.resource.as_ref().map(|x| x.url.clone()),
            r.methods,
        ),
    };
    let mut ms: Vec<&str> = mcp_gate::signin::METHODS
        .iter()
        .copied()
        .filter(|m| methods.has(m))
        .collect();
    ms.sort_unstable();
    serde_json::json!({
        "status": status, "reason": reason, "message": message, "www": www,
        "user": user, "client": client, "resource": resource, "methods": ms,
    })
}

async fn run_case(f: &Fixture, c: &Value) -> Decision {
    // null = no header (Go's nil slice).
    let headers: Vec<(String, String)> = c["headers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|h| {
            (
                h[0].as_str().unwrap().to_string(),
                h[1].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let r = http_request(
        "POST",
        c["host"].as_str().unwrap(),
        c["target"].as_str().unwrap(),
        &headers,
    );
    let sn = snapshot(&f.v, c["snapshot"].as_str().unwrap());
    let now = gotime::parse_rfc3339_nano(c["now"].as_str().unwrap().as_bytes()).unwrap();
    authz::check(&authz::from_http(&r), &sn, &f.keys, now).await
}

/// Task 22 (5ed04d01): an admitted request holds the snapshot's own
/// resource, the same `Arc` as `Res::shared` (a refcount, as Go's
/// `*config.Resource`, never a copy of its roster), and keeps it across a
/// reload: the new snapshot has its own Arcs, the old one stays whole
/// after its snapshot is gone. Every allowed vector case.
#[tokio::test]
async fn admitted_shares_the_snapshots_resource_across_a_reload() {
    let f = fixture();
    let mut allowed = 0;
    for c in f.v["cases"].as_array().unwrap() {
        if c["decision"]["status"] != 200 {
            continue;
        }
        let headers: Vec<(String, String)> = c["headers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|h| {
                (
                    h[0].as_str().unwrap().to_string(),
                    h[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let r = http_request(
            "POST",
            c["host"].as_str().unwrap(),
            c["target"].as_str().unwrap(),
            &headers,
        );
        let name = c["snapshot"].as_str().unwrap();
        let sn = snapshot(&f.v, name);
        let now = gotime::parse_rfc3339_nano(c["now"].as_str().unwrap().as_bytes()).unwrap();
        let Decision::Allowed(a) = authz::check(&authz::from_http(&r), &sn, &f.keys, now).await
        else {
            panic!("{}: not allowed", c["name"]);
        };
        allowed += 1;
        let url = a.resource().url.clone();
        let of = |sn: &Snapshot| {
            sn.file
                .as_ref()
                .unwrap()
                .resources()
                .find(|x| x.r.url == url)
                .unwrap()
                .shared()
        };
        let held = a.shared_resource();
        assert!(Arc::ptr_eq(&held, &of(&sn)), "{}: a copy", c["name"]);
        assert!(std::ptr::eq(a.resource(), &*held), "{}", c["name"]);
        // The reload: a new snapshot from the same file, then the old one
        // dropped; the request's resource is the old one, still whole.
        let before = format!("{:?}", *held);
        let next = snapshot(&f.v, name);
        assert!(!Arc::ptr_eq(&held, &of(&next)), "{}", c["name"]);
        drop(sn);
        assert_eq!(format!("{:?}", *held), before, "{}", c["name"]);
        assert_eq!(a.resource().url, url);
    }
    assert!(allowed > 0);
}

/// Replays the cases of `group` ("" = every case).
async fn replay(group: &str) {
    let f = fixture();
    let mut m = Mismatches::default();
    for c in f.v["cases"].as_array().unwrap() {
        if !group.is_empty() && c["group"] != group {
            continue;
        }
        m.checked();
        let d = run_case(&f, c).await;
        let got = outcome(&d);
        if got != c["decision"] {
            m.add(format!(
                "{}/{}: got {got}, want {}",
                c["group"], c["name"], c["decision"]
            ));
        }
        if let Decision::Allowed(a) = &d {
            // The admitted token is the one the request carried.
            let auth = c["headers"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .find(|h| h[0] == "Authorization");
            let tok = auth
                .and_then(|h| h[1].as_str())
                .and_then(|h| h.get(7..))
                .unwrap_or("");
            if a.token() != tok {
                m.add(format!(
                    "{}/{}: admitted another token",
                    c["group"], c["name"]
                ));
            }
        }
        if format!("{d:?}").contains("eyJ") {
            m.add(format!(
                "{}/{}: the decision's Debug carries the token",
                c["group"], c["name"]
            ));
        }
    }
    m.finish(if group.is_empty() {
        "authz_check"
    } else {
        group
    });
}

#[tokio::test]
async fn authz_check_vectors() {
    replay("").await;
}

#[tokio::test]
async fn token_matrix() {
    replay("TestTokenMatrix").await;
}

#[tokio::test]
async fn ai_client_not_on_admin_resource() {
    replay("TestAIClientNotOnAdminResource").await;
}

#[tokio::test]
async fn jwks_only_public_signing_keys() {
    replay("TestJWKSOnlyPublicSigningKeys").await;
}

#[tokio::test]
async fn from_http_host_only() {
    replay("TestFromHTTPHostOnly").await;
    // And FromHTTP itself: Host only, one Authorization, one Origin.
    let r = http_request(
        "POST",
        "gitea.example.com",
        "/mcp?access_token=x",
        &[
            ("X-Forwarded-Host".into(), "hub.example.com".into()),
            ("X-Forwarded-Uri".into(), "/other".into()),
            ("Origin".into(), "https://claude.ai".into()),
        ],
    );
    let got = authz::from_http(&r);
    assert_eq!(got.host, b"gitea.example.com");
    assert_eq!(got.path, b"/mcp");
    assert!(got.authorization.is_empty());
    assert_eq!(got.origin, b"https://claude.ai");
    let r = http_request(
        "POST",
        "gitea.example.com",
        "/mcp",
        &[
            ("Authorization".into(), "Bearer a".into()),
            ("Authorization".into(), "Bearer b".into()),
            ("Origin".into(), "https://claude.ai".into()),
            ("Origin".into(), "https://evil.example".into()),
        ],
    );
    let got = authz::from_http(&r);
    assert!(
        got.authorization.is_empty(),
        "two Authorization headers accepted"
    );
    assert_eq!(got.origin, b"null", "two Origin headers accepted");
    assert!(
        !format!("{got:?}").contains("Bearer"),
        "Debug shows the token"
    );
}

#[tokio::test]
async fn query_token_and_kid_confusion() {
    replay("TestQueryTokenAndKidConfusion").await;
}

#[tokio::test]
async fn request_target_strict() {
    replay("TestRequestTargetStrict").await;
}

#[tokio::test]
async fn username_ascii_only() {
    replay("TestUsernameASCIIOnly").await;
}

#[tokio::test]
async fn token_never_counts_certificates() {
    replay("TestTokenNeverCountsCertificates").await;
}

#[tokio::test]
async fn population_before_sign_in_rule() {
    replay("TestPopulationBeforeSignInRule").await;
}

#[tokio::test]
async fn impersonated_token_refused() {
    replay("TestImpersonatedTokenRefused").await;
}

/// The two challenges, byte for byte (contract §15.2): every 401 carries
/// the resource's `resource_metadata` + scope challenge, the scope 403 the
/// `insufficient_scope` one, and no other refusal has one.
#[tokio::test]
async fn www_authenticate_exact() {
    let f = fixture();
    let challenge =
        format!("Bearer resource_metadata=\"{ISSUER_META}\", scope=\"mcp:gitea.gitea\"");
    let insufficient =
        format!("Bearer error=\"insufficient_scope\", scope=\"mcp:gitea.gitea\", resource_metadata=\"{ISSUER_META}\"");
    let admin = "Bearer resource_metadata=\"https://hub.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:portcullis.admin\"";
    let mut seen = (0, 0, 0);
    for c in f.v["cases"].as_array().unwrap() {
        let d = run_case(&f, c).await;
        let Decision::Refused(r) = &d else { continue };
        let host = c["host"].as_str().unwrap();
        match (r.status, r.reason) {
            (401, _) if host.starts_with("gitea") || host.starts_with("GITEA") => {
                assert_eq!(
                    r.www_authenticate.as_deref(),
                    Some(challenge.as_str()),
                    "{}",
                    c["name"]
                );
                seen.0 += 1;
            }
            (401, _) if host == "hub.example.com" => {
                assert_eq!(r.www_authenticate.as_deref(), Some(admin), "{}", c["name"]);
                seen.1 += 1;
            }
            (401, _) => assert!(r.www_authenticate.is_some(), "{}", c["name"]),
            (403, authz::DenyReason::Scope)
                if c["snapshot"] == "base" && host == "gitea.example.com" =>
            {
                assert_eq!(
                    r.www_authenticate.as_deref(),
                    Some(insufficient.as_str()),
                    "{}",
                    c["name"]
                );
                seen.2 += 1;
            }
            (403, authz::DenyReason::Scope) => assert!(r.www_authenticate.is_some()),
            _ => assert_eq!(r.www_authenticate, None, "{}/{}", c["group"], c["name"]),
        }
    }
    assert!(seen.0 > 100 && seen.1 > 0 && seen.2 > 0, "{seen:?}");
}

/// TestUnknownKidThrottled / TestRemovedKeyDropped / TestJWKSRedirectRefused
/// (their Check half; the keyset half is tests/jose.rs): a token whose key
/// the set doesn't hold, a fetch that fails or a redirect is a 401
/// bad_token with the challenge, and the throttle holds across Check.
#[tokio::test]
async fn check_401_on_keyset_failures() {
    struct Count(Arc<Mutex<usize>>, u16, Vec<u8>);
    impl Fetch for Count {
        fn get<'a>(
            &'a self,
            _url: &'a str,
            _accept: &'a str,
            _limit: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
            *self.0.lock().unwrap() += 1;
            let (status, body) = (self.1, self.2.clone());
            Box::pin(async move {
                Ok(Answer {
                    status,
                    body: Ok(body),
                })
            })
        }
    }
    let f = fixture();
    let jwks = f.v["jwks"].as_str().unwrap().as_bytes().to_vec();
    let good = f.v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["group"] == "TestTokenMatrix" && c["name"] == "valid RS256")
        .unwrap()
        .clone();
    let unknown = f.v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["group"] == "TestTokenMatrix" && c["name"] == "unknown kid")
        .unwrap()
        .clone();
    for (status, body, want) in [
        (200u16, jwks.clone(), 200u16),
        (503, b"down".to_vec(), 401),
        (302, Vec::new(), 401),
    ] {
        let n = Arc::new(Mutex::new(0usize));
        let start = Instant::now();
        let keys = KeySet::new(
            "http://jwks.test/certs",
            Arc::new(Count(n.clone(), status, body)),
            Arc::new(move || start),
            Arc::new(|_: &str| {}),
        );
        let fx = Fixture {
            v: f.v.clone(),
            keys,
        };
        let d = run_case(&fx, &good).await;
        assert_eq!(d.status(), want, "JWKS {status}");
        if let Decision::Refused(r) = &d {
            assert_eq!(r.reason, authz::DenyReason::BadToken);
            assert!(r.www_authenticate.is_some());
        }
        // 50 unknown kids within the throttle: at most one more fetch.
        let before = *n.lock().unwrap();
        for _ in 0..50 {
            let d = run_case(&fx, &unknown).await;
            assert_eq!(d.status(), 401);
        }
        assert!(
            *n.lock().unwrap() - before <= 1,
            "unknown kids fetched {} times",
            *n.lock().unwrap() - before
        );
    }
}
