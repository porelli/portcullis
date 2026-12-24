//! Request-level tests of `handler::decide` (tests/test_group_gate.py's
//! GateTest, RevocationGateTest and SigninV6Test request cases, plus the
//! Task 14 cases): a gate on temp files, the Python test's `req()` /
//! `page()` helpers, a fixed clock (the fixture certificates of
//! tests/fixtures/pki are valid 2025-01-01 – 2027-01-01).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

use group_gate::config::Config;
mod common;

use group_gate::crl::{Cas, FetchError};
use group_gate::decision::{Decision, GateRequest};
use group_gate::handler::{decide, State};
use group_gate::hosts::DENY_GROUP;
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// 2026-01-01T00:00:00Z.
const NOW: f64 = 1_767_225_600.0;
const CERT_INFO: &str = "X-Forwarded-Tls-Client-Cert-Info";
const CERT_PEM: &str = "X-Forwarded-Tls-Client-Cert";

fn standard() -> Value {
    json!({"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
                                   {"op": "any", "items": ["yubikey_cert"]}]})
}

fn strong() -> Value {
    json!({"op": "any", "items": ["security_key", "yubikey_cert"]})
}

fn base() -> Value {
    json!({
        "version": 7,
        "methods": ["passkey_device", "passkey_synced", "security_key", "yubikey_cert"],
        "templates": {"standard": standard(), "strong": strong()},
        "default": "standard",
        "hosts": {},
        "core": {"directory.example.com": "standard",
                 "hub.example.com": "strong", "metrics.example.com": "standard",
                 "people.example.com": "strong", "example.com": "standard",
                 "traefik.example.com": "standard"},
        "people": {},
        "add_stronger": false,
        "vpn": {"hosts": {}, "server_mode": false, "admin_only": false, "public_enrol": true,
                "devices_file": "vpn.json"}
    })
}

fn with_base(over: Value) -> Value {
    let mut doc = base();
    for (k, v) in over.as_object().unwrap() {
        doc[k] = v.clone();
    }
    doc
}

// ── encoders ──────────────────────────────────────────────────────────

fn b64(raw: &[u8], url: bool) -> String {
    let abc: &[u8] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= n {
                out.push(char::from(abc[((v >> (18 - 6 * i)) & 63) as usize]));
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

/// tests/test_group_gate.py `token(**claims)`.
fn token(claims: Value) -> String {
    let h = b64(br#"{"alg": "RS256", "typ": "JWT"}"#, true);
    let c = b64(serde_json::to_string(&claims).unwrap().as_bytes(), true);
    format!("{h}.{c}.c2lnbmF0dXJl")
}

fn tok(amr: &[&str], user: &str) -> String {
    token(json!({"amr": amr, "preferred_username": user}))
}

/// `urllib.parse.quote_plus`.
fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(char::from(b))
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// tests/test_group_gate.py `cert_info(*serials)`.
fn cert_info(serials: &[u64]) -> String {
    let parts: Vec<String> = serials
        .iter()
        .map(|sn| {
            format!(
                "Subject=\"CN=alice\";Issuer=\"CN=example.com Intermediate CA\";SerialNumber=\"{sn}\";NB=\"1700000000\";NA=\"1700086400\""
            )
        })
        .collect();
    quote_plus(&parts.join(","))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pki")
        .join(name)
}

/// The two certificate headers Traefik sends for a fixture leaf
/// (`cert_info_for`): the Info text and Go's QueryEscape of the base64 DER.
fn cert_headers(leaf: &str, cn: &str, serial: u64, issuer: &str) -> Vec<(String, String)> {
    let pem = std::fs::read_to_string(fixture(leaf)).unwrap();
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let info = format!(
        "Subject=\"CN={cn}\";Issuer=\"CN={issuer}\";SerialNumber=\"{serial}\";NB=\"1700000000\";NA=\"1700086400\""
    );
    vec![
        (CERT_INFO.to_string(), quote_plus(&info)),
        (CERT_PEM.to_string(), quote_plus(&body)),
    ]
}

/// The gate's two CA files (the fixture CAs, copied into its directory).
fn ca_files(dir: &Path) -> [String; 2] {
    [
        dir.join("yubikey-ca.crt").to_str().unwrap().to_string(),
        dir.join("browser-ca.crt").to_str().unwrap().to_string(),
    ]
}

// ── the gate ──────────────────────────────────────────────────────────

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Gate {
    dir: PathBuf,
    st: State,
    logs: Arc<Mutex<Vec<String>>>,
}

impl Gate {
    fn new() -> Gate {
        Gate::with_env(&[])
    }

    fn with_env(extra: &[(&str, &str)]) -> Gate {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("gg-t14-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        std::fs::copy(fixture("yubikey-ca.pem"), dir.join("yubikey-ca.crt")).unwrap();
        std::fs::copy(fixture("browser-ca.pem"), dir.join("browser-ca.crt")).unwrap();
        let mut env: Vec<(String, String)> = vec![
            (
                "GATE_MAP_FILE".into(),
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("group-gate-map.conf")
                    .to_str()
                    .unwrap()
                    .into(),
            ),
            ("GATE_POLICY_FILE".into(), p("policy.json")),
            ("GATE_REVOKED_FILE".into(), p("revoked-serials.txt")),
            ("GATE_YUBIKEY_CA_FILE".into(), p("yubikey-ca.crt")),
            ("GATE_BROWSER_CA_FILE".into(), p("browser-ca.crt")),
            ("GATE_OPENED_DIR".into(), p("opened")),
            (
                "GATE_OPENED_GID".into(),
                rustix::process::getgid().as_raw().to_string(),
            ),
            ("PORTCULLIS_DOMAIN".into(), "example.com".into()),
            ("GATE_VPN_FILE".into(), p("vpn.json")),
            ("GATE_IMPERSONATION_FILE".into(), p("impersonation.json")),
        ];
        env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let names: Vec<OsString> = env.iter().map(|(k, _)| OsString::from(k)).collect();
        let get = |name: &str| {
            env.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v))
        };
        let cfg = Config::from_env(&get, &names).unwrap();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink_logs = Arc::clone(&logs);
        let log: LogSink = Arc::new(move |l: String| sink_logs.lock().unwrap().push(l));
        let mut st = State::new(cfg, Metrics::new(), log).unwrap();
        // READY_CRL: both CAs' lists read and fresh, revoking nothing.
        let [yk, br] = ca_files(&dir);
        st.crl = Some(Arc::new(common::ready_cache(&[&yk, &br], &[], NOW)));
        let g = Gate { dir, st, logs };
        g.write_policy(json!({}));
        g
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// `write_policy(doc)`: BASE + `over`, temp file + rename.
    fn write_policy(&self, over: Value) {
        self.write_policy_raw(&serde_json::to_string(&with_base(over)).unwrap());
    }

    fn write_policy_raw(&self, text: &str) {
        let tmp = self.path("policy.json.tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, self.path("policy.json")).unwrap();
    }

    fn remove_policy(&self) {
        let _ = std::fs::remove_file(self.path("policy.json"));
    }

    fn write_revoked(&self, lines: &[&str]) {
        std::fs::write(
            self.path("revoked-serials.txt"),
            format!("{}\n", lines.join("\n")),
        )
        .unwrap();
    }

    fn write_portal(&self, doc: Option<&str>) {
        match doc {
            Some(d) => std::fs::write(self.path("portal-apps.json"), d).unwrap(),
            None => {
                let _ = std::fs::remove_file(self.path("portal-apps.json"));
            }
        }
    }

    fn decide(&self, req: &GateRequest) -> Resp {
        match decide(req, &self.st, NOW) {
            Decision::Allow { headers } => Resp {
                status: 200,
                headers,
                body: String::new(),
            },
            Decision::Page {
                status,
                headers,
                body,
            } => Resp {
                status,
                headers,
                body,
            },
            Decision::Plain {
                status,
                content_type,
                body,
            } => Resp {
                status,
                headers: vec![("Content-Type".into(), content_type)],
                body: String::from_utf8(body).unwrap(),
            },
            Decision::Internal { .. } => Resp {
                status: 500,
                headers: Vec::new(),
                body: String::new(),
            },
        }
    }

    /// GateTest.req: what portcullis-auth hands group-gate; `extra`
    /// overrides (None removes a header).
    fn full(
        &self,
        host: &str,
        groups: Option<&str>,
        extra: &[(&str, Option<&str>)],
        uri: Option<&str>,
        gate_path: &str,
    ) -> Resp {
        let t = tok(&["hwk"], "bob");
        let mut h: Vec<(String, Option<String>)> = vec![
            ("X-Forwarded-Host".into(), Some(host.into())),
            (
                "X-Auth-Request-Email".into(),
                Some("bob@example.com".into()),
            ),
            (
                "X-Auth-Request-User".into(),
                Some("8d3c0d2e-5f4b-4bd1-9a51-1f2d3c4b5a69".into()),
            ),
            (
                "X-Auth-Request-Preferred-Username".into(),
                Some("bob".into()),
            ),
            ("X-Forwarded-Access-Token".into(), Some(t)),
        ];
        if let Some(g) = groups {
            h.push(("X-Auth-Request-Groups".into(), Some(g.into())));
        }
        if let Some(u) = uri {
            h.push(("X-Forwarded-Uri".into(), Some(u.into())));
        }
        for (k, v) in extra {
            match h.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
                Some(e) => e.1 = v.map(str::to_string),
                None => h.push((k.to_string(), v.map(str::to_string))),
            }
        }
        let pairs: Vec<(&str, &str)> = h
            .iter()
            .filter_map(|(k, v)| v.as_deref().map(|v| (k.as_str(), v)))
            .collect();
        self.decide(&GateRequest::get(gate_path, &pairs))
    }

    fn req(&self, host: &str, groups: &str) -> u16 {
        self.full(host, Some(groups), &[], None, "/").status
    }

    fn req_x(&self, host: &str, groups: &str, extra: &[(&str, Option<&str>)]) -> u16 {
        self.full(host, Some(groups), extra, None, "/").status
    }

    /// SigninV6Test.page: a session with `amr` for `user`.
    fn page(
        &self,
        host: &str,
        amr: &[&str],
        user: &str,
        groups: &str,
        gate_path: &str,
        extra: &[(String, String)],
    ) -> Resp {
        let t = tok(amr, user);
        let mut h: Vec<(String, String)> = vec![
            ("X-Forwarded-Host".into(), host.into()),
            ("X-Auth-Request-Preferred-Username".into(), user.into()),
            ("X-Auth-Request-Groups".into(), groups.into()),
            ("X-Forwarded-Access-Token".into(), t),
        ];
        h.extend(extra.iter().cloned());
        let pairs: Vec<(&str, &str)> = h.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.decide(&GateRequest::get(gate_path, &pairs))
    }

    fn pg(&self, host: &str, amr: &[&str]) -> Resp {
        self.page(host, amr, "bob", "users_grafana", "/", &[])
    }

    fn portal(&self, groups: &str, doc: Option<&str>) -> Resp {
        self.write_portal(doc);
        let t = tok(&["hwk"], "bob");
        self.decide(&GateRequest::get(
            "/portal",
            &[
                ("X-Auth-Request-Preferred-Username", "bob"),
                ("X-Auth-Request-Groups", groups),
                ("X-Forwarded-Access-Token", &t),
            ],
        ))
    }

    /// `METRICS.get(name, **labels)` (labels as rendered, sorted).
    fn metric(&self, series: &str) -> u64 {
        self.st
            .render_metrics()
            .lines()
            .find_map(|l| {
                l.strip_prefix(series)
                    .and_then(|r| r.strip_prefix(' '))
                    .map(|v| v.parse::<f64>().unwrap() as u64)
            })
            .unwrap_or(0)
    }

    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn none() -> Option<&'static str> {
    None
}

// ── GateTest ──────────────────────────────────────────────────────────

#[test]
fn hub_case_and_port_variants_denied_for_non_admin() {
    let g = Gate::new();
    for host in [
        "hub.example.com",
        "HUB.example.com",
        "Hub.Example.Com",
        "hub.example.com:443",
        "Hub.example.com:443",
        "hub.example.com.",
        "HUB.EXAMPLE.COM.:443",
    ] {
        assert_eq!(g.req(host, "users_grafana"), 403, "{host}");
    }
}

#[test]
fn hub_allowed_for_admin() {
    let g = Gate::new();
    assert_eq!(
        g.req("HUB.example.com:443", "users_grafana, lldap_admin"),
        200
    );
}

#[test]
fn foreign_or_nested_host_denied() {
    let g = Gate::new();
    let long = format!("{}.example.com", "a".repeat(64));
    for host in [
        "hub.evil.com",
        "a.hub.example.com",
        "",
        "hubexample.com",
        "a.b.example.com",
        "*.example.com",
        "x_y.example.com",
        "[::1]",
        "[::1]:443",
        "127.0.0.1",
        "hub.example.com:x",
        "bob@hub.example.com",
        "hub..example.com",
        "-a.example.com",
        long.as_str(),
        "localhost",
    ] {
        assert_eq!(g.req(host, "lldap_admin"), 403, "{host}");
    }
    assert_eq!(g.req("example.com", "lldap_admin"), 200);
    assert_eq!(g.req("example.com", "users_grafana"), 403);
}

#[test]
fn group_exact_match_comma_split() {
    let g = Gate::new();
    assert_eq!(g.req("grafana.example.com", "users_grafana_x"), 403);
    assert_eq!(
        g.req("grafana.example.com", "users_grafana_x users_grafana"),
        403
    );
    assert_eq!(g.req("grafana.example.com", "a, users_grafana ,b"), 200);
}

#[test]
fn unmapped_allows_authenticated() {
    let g = Gate::new();
    assert_eq!(g.req("random.example.com", ""), 200);
    assert!(g.logs().iter().any(|l| l
        == "group-gate: ALLOW-UNMAPPED user=bob host=random.example.com (no group mapping for 'random.example.com')"));
}

#[test]
fn no_username_fails_closed_everywhere() {
    let g = Gate::new();
    for gate_path in ["/", "/anything"] {
        for v in [None, Some("  ")] {
            let extra = [("X-Auth-Request-Preferred-Username", v)];
            assert_eq!(
                g.full("random.example.com", Some(""), &extra, None, gate_path)
                    .status,
                403
            );
            assert_eq!(
                g.full(
                    "hub.example.com",
                    Some("lldap_admin"),
                    &extra,
                    None,
                    gate_path
                )
                .status,
                403
            );
        }
    }
}

#[test]
fn policy_groups_merge_but_cannot_override_core() {
    let g = Gate::new();
    g.write_policy(json!({"groups": {"newapp.example.com": "users_newapp", "hub.example.com": "users_anyone"}}));
    assert_eq!(g.req("newapp.example.com", "users_other"), 403);
    assert_eq!(g.req("NewApp.example.com", "users_newapp"), 200);
    assert_eq!(g.req("hub.example.com", "users_anyone"), 403);
}

#[test]
fn metrics_subdomain_is_core_admin_only() {
    let g = Gate::new();
    g.write_policy(json!({"groups": {"metrics.example.com": "users_anyone"},
                          "path_groups": {"metrics.example.com": [{"prefix": "/x", "group": "g"}]}}));
    assert_eq!(g.req("metrics.example.com", "users_anyone"), 403);
    assert_eq!(g.req("metrics.example.com", "lldap_admin"), 200);
    assert_eq!(
        g.full(
            "metrics.example.com",
            Some("lldap_admin"),
            &[],
            Some("/x"),
            "/"
        )
        .status,
        200
    );
}

#[test]
fn policy_file_without_groups_ok() {
    let g = Gate::new();
    assert_eq!(g.req("grafana.example.com", "users_grafana"), 200);
}

#[test]
fn malformed_policy_fails_closed() {
    let g = Gate::new();
    let docs = [
        json!({"templates": {"standard": {"op": "any", "items": ["yubikey"]}, "strong": strong()}}),
        json!({"templates": {"standard": {"op": "some", "items": ["security_key"]}, "strong": strong()}}),
        json!({"templates": {"standard": "security_key", "strong": strong()}}),
        json!({"hosts": {"grafana.example.com": "missing"}}),
        json!({"default": "missing"}),
        json!({"policies": {"grafana.example.com": {"factors": ["mtls"], "op": "any"}}}),
    ];
    for doc in docs {
        g.write_policy(doc.clone());
        assert_eq!(g.req("grafana.example.com", "users_grafana"), 403, "{doc}");
    }
    g.write_policy_raw("{not json");
    assert_eq!(g.req("grafana.example.com", "users_grafana"), 403);
}

#[test]
fn hub_default_standard() {
    let g = Gate::new();
    for (amr, want) in [
        (vec!["hwk"], 200),
        (vec!["spk"], 200),
        (vec!["dpk"], 200),
        (vec!["pwd"], 403),
        (vec!["inv"], 403),
        (vec![], 403),
        (vec!["mtls"], 403),
    ] {
        let t = tok(&amr, "bob");
        assert_eq!(
            g.req_x(
                "grafana.example.com",
                "users_grafana",
                &[("X-Forwarded-Access-Token", Some(&t))]
            ),
            want,
            "{amr:?}"
        );
    }
    assert_eq!(
        g.req_x(
            "grafana.example.com",
            "users_grafana",
            &[("X-Forwarded-Access-Token", none())]
        ),
        403
    );
}

#[test]
fn hub_service_account_is_denied() {
    let g = Gate::new();
    for gate_path in ["/", "/portal"] {
        for name in ["portcullis-hub", "Portcullis-Hub"] {
            let extra = [("X-Auth-Request-Preferred-Username", Some(name))];
            assert_eq!(
                g.full(
                    "hub.example.com",
                    Some("lldap_admin"),
                    &extra,
                    None,
                    gate_path
                )
                .status,
                403
            );
        }
    }
    assert_eq!(g.req("hub.example.com", "lldap_admin"), 200);
}

fn portal_doc() -> Value {
    json!({"version": 1, "apps": [
        {"id": "wiki", "name": "Wiki <b>", "description": "<script>x</script>", "icon": "W",
         "urls": [{"label": "Open", "url": "https://wiki.example.com/"}], "access_group": "users_wiki"},
        {"id": "open", "name": "Open app", "urls": [{"label": "Go", "url": "https://open.example.com/"},
                                                     {"label": "bad", "url": "javascript:alert(1)"},
                                                     {"label": "foreign", "url": "https://evil.org/"},
                                                     {"label": "slash", "url": "https://evil.org\\.example.com/"},
                                                     {"label": "ipv6", "url": "https://[::1].example.com/"}],
         "access_group": ""},
        {"id": "secret", "name": "Secret", "urls": [{"label": "S", "url": "https://secret.example.com/"}],
         "access_group": "users_secret"}]})
}

#[test]
fn portal_filters_and_escapes() {
    let g = Gate::new();
    let doc = portal_doc().to_string();
    let body = g.portal("users_wiki", Some(&doc)).body;
    assert!(body.contains("Wiki &lt;b&gt;"));
    assert!(!body.contains("<script>x"));
    assert!(body.contains("https://open.example.com/"));
    assert!(!body.contains("javascript:"));
    assert!(!body.contains("evil.org"));
    assert!(!body.contains(">slash<"));
    assert!(!body.contains("[::1]")); // dropped, and the page still renders
    assert!(!body.contains("Secret"));
    assert!(!body.contains("hub.example.com"));
    assert!(body.contains("Signed in as <b>bob</b>"));
    let admin = g.portal("lldap_admin, users_secret", Some(&doc)).body;
    assert!(admin.contains("https://hub.example.com/"));
    assert!(admin.contains("Secret"));
    assert!(body.contains("href=\"https://people.example.com/\""));
    assert!(!admin.contains("directory.example.com"));
    g.write_policy(json!({"expiring": [{"user": "bob", "group": "users_secret", "at": "2020-01-01T00:00:00Z"}]}));
    assert!(!g
        .portal("lldap_admin, users_secret", Some(&doc))
        .body
        .contains("Secret"));
    g.write_policy_raw(r#"{"version": 7}"#);
    assert_eq!(g.portal("users_secret", Some(&doc)).status, 403);
    g.remove_policy();
    assert_eq!(g.portal("users_secret", Some(&doc)).status, 403);
    g.write_policy(json!({}));
    let v2 = json!({"version": 2, "apps": portal_doc()["apps"]}).to_string();
    assert!(g
        .portal("users_wiki", Some(&v2))
        .body
        .contains("not available"));
    assert!(g.portal("users_wiki", None).body.contains("not available"));
    assert!(g
        .portal("users_wiki", Some("{broken"))
        .body
        .contains("not available"));
}

#[test]
fn portal_entry_without_url() {
    let g = Gate::new();
    let doc = json!({"version": 1, "apps": [
        {"id": "samba", "name": "File Sharing", "description": "Shared folders", "icon": "📁",
         "urls": [], "note": "No web page: file sharing over SMB", "access_group": "users_samba"},
        {"id": "wiki", "name": "Wiki", "urls": [{"label": "Open", "url": "https://wiki.example.com/"}],
         "access_group": "users_wiki"}]}).to_string();
    let body = g.portal("users_samba", Some(&doc)).body;
    assert!(body.contains("File Sharing"));
    assert!(body.contains("No web page: file sharing over SMB"));
    let card = body
        .split("</h3>")
        .nth(1)
        .unwrap()
        .split("</li>")
        .next()
        .unwrap();
    assert!(!card.contains("<a"));
    assert!(!body.contains("Wiki"));
    let xss = json!({"version": 1, "apps": [
        {"id": "test", "name": "Test", "urls": [], "note": "<script>alert(1)</script>", "access_group": ""}]}).to_string();
    let body = g.portal("", Some(&xss)).body;
    assert!(body.contains("&lt;script&gt;"));
    assert!(!body.contains("<script>alert"));
}

#[test]
fn portal_entry_without_url_or_note() {
    let g = Gate::new();
    let doc = json!({"version": 1, "apps": [
        {"id": "scans", "name": "Scanned Letters", "description": "Scans", "icon": "⏰",
         "urls": [], "access_group": "users_scans"}]})
    .to_string();
    let body = g.portal("users_scans", Some(&doc)).body;
    assert!(body.contains("Scanned Letters"));
    assert!(body.contains("No web page."));
    let card = body
        .split("</h3>")
        .nth(1)
        .unwrap()
        .split("</li>")
        .next()
        .unwrap();
    assert!(!card.contains("<a"));
}

#[test]
fn portal_strict_csp_allows_only_its_inline_style() {
    let g = Gate::new();
    let r = g.portal("", None);
    assert_eq!(r.status, 200);
    let csp = r.header("Content-Security-Policy").unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert_eq!(r.body.matches("<style>").count(), 1);
    assert!(!r.body.contains("<script"));
    assert!(!r.body.contains(" style=\""));
}

#[test]
fn allow_forwards_username_not_email_or_sub() {
    let g = Gate::new();
    let r = g.full("grafana.example.com", Some("users_grafana"), &[], None, "/");
    assert_eq!(r.status, 200);
    assert_eq!(r.header("X-Forwarded-User"), Some("bob"));
    assert_eq!(r.header("X-Auth-Request-User"), Some("bob"));
    assert_eq!(r.header("X-Auth-Request-Preferred-Username"), Some("bob"));
    assert_eq!(r.header("X-Forwarded-Email"), Some("bob@example.com"));
    assert_eq!(r.header("X-Auth-Request-Email"), Some("bob@example.com"));
    assert_eq!(r.header("X-Auth-Request-Groups"), Some("users_grafana"));
}

#[test]
fn email_or_sub_alone_is_no_identity() {
    let g = Gate::new();
    for extra in [
        [
            ("X-Auth-Request-Preferred-Username", None),
            ("X-Auth-Request-Email", Some("admin@example.com")),
        ],
        [
            ("X-Auth-Request-Preferred-Username", None),
            ("X-Auth-Request-User", Some("admin")),
        ],
    ] {
        assert_eq!(g.req_x("grafana.example.com", "users_grafana", &extra), 403);
    }
}

#[test]
fn identity_headers_mapping() {
    use group_gate::session::identity_headers;
    let h = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>()
    };
    assert!(identity_headers(&[], None, false).is_empty());
    assert_eq!(
        identity_headers(
            &h(&[
                ("X-Auth-Request-User", "sub-uuid"),
                ("X-Auth-Request-Email", "a@x")
            ]),
            None,
            false
        ),
        h(&[
            ("X-Forwarded-Email", "a@x"),
            ("X-Auth-Request-Email", "a@x")
        ])
    );
    assert_eq!(
        identity_headers(
            &h(&[
                ("X-Auth-Request-User", "sub-uuid"),
                ("X-Auth-Request-Email", "a@x"),
                ("X-Auth-Request-Preferred-Username", " alice ")
            ]),
            None,
            false
        ),
        h(&[
            ("X-Forwarded-User", "alice"),
            ("X-Auth-Request-User", "alice"),
            ("X-Auth-Request-Preferred-Username", "alice"),
            ("X-Forwarded-Email", "a@x"),
            ("X-Auth-Request-Email", "a@x")
        ])
    );
}

#[test]
fn deny_sentinel_group_denies_everyone() {
    let g = Gate::new();
    g.write_policy(
        json!({"groups": {"ghost.example.com": DENY_GROUP, "ok.example.com": "users_ok"}}),
    );
    for groups in ["", "users_ghost", "lldap_admin", "users_ghost,lldap_admin"] {
        assert_eq!(g.req("ghost.example.com", groups), 403, "{groups}");
    }
    assert_eq!(g.req("ok.example.com", "users_ok"), 200);
}

#[test]
fn deny_sentinel_cannot_be_satisfied_by_membership() {
    let g = Gate::new();
    g.write_policy(
        json!({"groups": {"ghost.example.com": DENY_GROUP, "ok.example.com": "users_ok"}}),
    );
    assert_eq!(g.req("ghost.example.com", DENY_GROUP), 403);
    assert_eq!(g.req("ok.example.com", "users_ok"), 200);
}

#[test]
fn user_claiming_deny_group_is_denied_everywhere() {
    let g = Gate::new();
    for host in [
        "random.example.com",
        "grafana.example.com",
        "hub.example.com",
    ] {
        assert_eq!(
            g.req(host, &format!("users_grafana,lldap_admin, {DENY_GROUP}")),
            403
        );
    }
    assert_eq!(g.req("random.example.com", "users_x"), 200);
    assert_eq!(g.req("random.example.com", DENY_GROUP), 403);
}

#[test]
fn deny_sentinel_in_path_groups() {
    let g = Gate::new();
    g.write_policy(
        json!({"path_groups": {"grafana.example.com": [{"prefix": "/x", "group": DENY_GROUP}]}}),
    );
    assert_eq!(
        g.full(
            "grafana.example.com",
            Some("users_grafana"),
            &[],
            Some("/x/1"),
            "/"
        )
        .status,
        403
    );
    assert_eq!(
        g.full(
            "grafana.example.com",
            Some("users_grafana"),
            &[],
            Some("/y"),
            "/"
        )
        .status,
        200
    );
}

#[test]
fn policy_version() {
    let g = Gate::new();
    for (version, want) in [
        (json!(7), 200),
        (json!(6), 403),
        (json!(5), 403),
        (json!(4), 403),
        (json!(3), 403),
        (json!(1), 403),
        (json!(8), 403),
        (json!("7"), 403),
        (json!(true), 403),
        (json!(0), 403),
        (json!(7.0), 403),
    ] {
        g.write_policy(json!({"version": version}));
        assert_eq!(
            g.req("grafana.example.com", "users_grafana"),
            want,
            "{version}"
        );
    }
    let mut no_version = base();
    no_version.as_object_mut().unwrap().remove("version");
    let body = no_version.to_string();
    for text in [
        "{}".to_string(),
        r#"{"groups": {}}"#.to_string(),
        format!(r#"{{"version": 7.0, {}"#, &body[1..]),
        format!(r#"{{"version": 7e0, {}"#, &body[1..]),
        body.clone(),
    ] {
        g.write_policy_raw(&text);
        assert_eq!(g.req("grafana.example.com", "users_grafana"), 403);
        assert_eq!(g.req("hub.example.com", "lldap_admin"), 403);
    }
    g.remove_policy();
    assert_eq!(g.req("grafana.example.com", "users_grafana"), 403);
    assert_eq!(g.req("hub.example.com", "lldap_admin"), 403);
}

#[test]
fn healthz() {
    let g = Gate::new();
    let r = g.decide(&GateRequest::get("/healthz", &[]));
    assert_eq!(
        (r.status, r.body.as_str(), r.header("Content-Type")),
        (200, "ok\n", Some("text/plain"))
    );
}

#[test]
fn no_authenticated_endpoint() {
    let g = Gate::new();
    for gate_path in ["/authenticated", "/authenticated/self", "/authenticatedX"] {
        assert_eq!(
            g.full("grafana.example.com", Some("users_x"), &[], None, gate_path)
                .status,
            403
        );
        assert_eq!(
            g.full(
                "grafana.example.com",
                Some("users_grafana"),
                &[],
                None,
                gate_path
            )
            .status,
            200
        );
    }
    for gate_path in ["/", "/authenticated"] {
        assert_eq!(
            g.full(
                "enroll.example.com",
                Some("lldap_admin"),
                &[],
                None,
                gate_path
            )
            .status,
            403
        );
    }
}

// ── RevocationGateTest ────────────────────────────────────────────────

#[test]
fn no_cert_unaffected_by_revocations() {
    let g = Gate::new();
    g.write_revoked(&["0a:bc"]);
    assert_eq!(g.req("random.example.com", "users_x"), 200);
}

#[test]
fn revoked_serial_from_file_denied() {
    let g = Gate::new();
    let info = |s: &[u64]| cert_info(s);
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&info(&[0xABC])))]
        ),
        200
    );
    g.write_revoked(&["0a:bc"]);
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&info(&[0xABC])))]
        ),
        403
    );
    assert_eq!(
        g.req_x(
            "hub.example.com",
            "lldap_admin",
            &[(CERT_INFO, Some(&info(&[0xABC])))]
        ),
        403
    );
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&info(&[0xABD])))]
        ),
        200
    );
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&info(&[0xABD, 0xABC])))]
        ),
        403
    );
    assert!(g
        .logs()
        .iter()
        .any(|l| l.ends_with("reason=revoked client cert serial=0a:bc")));
}

#[test]
fn unreadable_revocation_file_fails_closed_for_cert_requests() {
    let g = Gate::new();
    std::fs::create_dir(g.path("revoked-serials.txt")).unwrap();
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&cert_info(&[1])))]
        ),
        403
    );
    assert_eq!(g.req("random.example.com", "users_x"), 200);
}

#[test]
fn cert_info_without_serial_is_not_blocked() {
    let g = Gate::new();
    g.write_revoked(&["01"]);
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some("Subject%3D%22CN%3Dx%22"))]
        ),
        200
    );
}

#[test]
fn revoked_serial_from_crl_denied() {
    let mut g = Gate::new();
    let [yk, br] = ca_files(&g.dir);
    g.st.crl = Some(Arc::new(common::ready_cache(&[&yk, &br], &[0x77], NOW)));
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&cert_info(&[0x77])))]
        ),
        403
    );
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&cert_info(&[0x78])))]
        ),
        200
    );
    // Vault down / garbage: the last good list stays.
    let c = g.st.crl.clone().unwrap();
    let cas = Cas {
        cas: &g.st.cas,
        paths: &g.st.ca_paths,
    };
    // Source 2: the YubiKey CA's full list (every delta comes first).
    assert!(!c.apply(
        2,
        Ok(b"not a crl".to_vec()),
        NOW,
        cas,
        &g.st.metrics,
        &mut |_| {}
    ));
    assert!(!c.apply(
        2,
        Err(FetchError::Shared(
            "HTTPError: HTTP Error 503: Service Unavailable".into()
        )),
        NOW,
        cas,
        &g.st.metrics,
        &mut |_| {}
    ));
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[(CERT_INFO, Some(&cert_info(&[0x77])))]
        ),
        403
    );
}

// ── SigninV6Test (request cases) ──────────────────────────────────────

#[test]
fn switched_off_method_amr_ignored() {
    let g = Gate::new();
    let r = g.pg("grafana.example.com", &["pwd"]);
    assert_eq!(r.status, 403);
    assert!(r.body.contains("id=\"stepup-continue\"") || r.body.contains("id=\"needs-stronger\""));
    assert!(r
        .header("X-Stepup-URL")
        .unwrap_or_default()
        .contains("pc_method=passkey"));
    let mut methods = vec![
        "passkey_device",
        "passkey_synced",
        "security_key",
        "yubikey_cert",
        "password",
    ];
    methods.sort_unstable();
    g.write_policy(json!({"methods": methods,
                          "templates": {"standard": standard(), "strong": strong(),
                                        "basic": {"op": "any", "items": ["password", "security_key"]}},
                          "default": "basic"}));
    assert_eq!(g.pg("grafana.example.com", &["pwd"]).status, 200);
}

#[test]
fn yubikey_cert_needs_bound_cert() {
    let g = Gate::new();
    g.write_policy(json!({"hosts": {"grafana.example.com": "strong"}}));
    let r = g.pg("grafana.example.com", &["mtls"]);
    assert_eq!(r.status, 403);
    assert!(r.body.contains("id=\"present-certificate\""));
    assert!(r.header("X-Stepup-URL").is_none());
    let bob = cert_headers(
        "leaf-bob-yubikey.pem",
        "bob",
        0x10,
        "example.com Intermediate CA",
    );
    assert_eq!(
        g.page(
            "grafana.example.com",
            &["mtls"],
            "bob",
            "users_grafana",
            "/",
            &bob
        )
        .status,
        200
    );
    let alice = cert_headers(
        "leaf-alice-yubikey.pem",
        "alice",
        0x11,
        "example.com Intermediate CA",
    );
    assert_eq!(
        g.page(
            "grafana.example.com",
            &["mtls"],
            "bob",
            "users_grafana",
            "/",
            &alice
        )
        .status,
        403
    );
    // A browser certificate is not a YubiKey one; an expired one binds nothing.
    let br = cert_headers(
        "leaf-bob-browser.pem",
        "bob",
        0x12,
        "example.com Browser Certificate CA",
    );
    assert_eq!(
        g.page(
            "grafana.example.com",
            &["mtls"],
            "bob",
            "users_grafana",
            "/",
            &br
        )
        .status,
        403
    );
    let old = cert_headers(
        "leaf-expired.pem",
        "bob",
        0x15,
        "example.com Intermediate CA",
    );
    assert_eq!(
        g.page(
            "grafana.example.com",
            &["mtls"],
            "bob",
            "users_grafana",
            "/",
            &old
        )
        .status,
        403
    );
    // The same certificate revoked: denied before anything else.
    g.write_revoked(&["10"]);
    assert_eq!(
        g.page(
            "grafana.example.com",
            &["mtls"],
            "bob",
            "users_grafana",
            "/",
            &bob
        )
        .status,
        403
    );
}

#[test]
fn core_host_uses_core_map() {
    let g = Gate::new();
    let r = g.page("hub.example.com", &["spk"], "bob", "lldap_admin", "/", &[]);
    assert_eq!(r.status, 403);
    let url = r.header("X-Stepup-URL").unwrap();
    assert!(url.contains("pc_method=security_key"));
    assert!(url.starts_with("https://auth.example.com/oauth2/start?"));
    assert_eq!(
        g.page("hub.example.com", &["hwk"], "bob", "lldap_admin", "/", &[])
            .status,
        200
    );
    g.write_policy(json!({"hosts": {"hub.example.com": "standard"}}));
    assert_eq!(
        g.page("hub.example.com", &["spk"], "bob", "lldap_admin", "/", &[])
            .status,
        403
    );
    let mut core = base()["core"].clone();
    core["hub.example.com"] = json!("standard");
    g.write_policy(json!({"core": core}));
    assert_eq!(
        g.page("hub.example.com", &["spk"], "bob", "lldap_admin", "/", &[])
            .status,
        200
    );
    let mut core = base()["core"].clone();
    core.as_object_mut().unwrap().remove("people.example.com");
    g.write_policy(json!({"core": core}));
    assert_eq!(
        g.page("people.example.com", &["hwk"], "bob", "", "/", &[])
            .status,
        403
    );
    assert_eq!(
        g.page("hub.example.com", &["hwk"], "bob", "lldap_admin", "/", &[])
            .status,
        200
    );
    g.write_policy(json!({"default": "standard"}));
    let r = g.page("auth.example.com", &["spk"], "bob", "lldap_admin", "/", &[]);
    assert_eq!(r.status, 403);
    assert!(r
        .header("X-Stepup-URL")
        .unwrap_or_default()
        .contains("pc_method=security_key"));
    assert_eq!(
        g.page("auth.example.com", &["hwk"], "bob", "lldap_admin", "/", &[])
            .status,
        200
    );
    let mut core = base()["core"].clone();
    core.as_object_mut().unwrap().remove("hub.example.com");
    g.write_policy(json!({"core": core}));
    assert_eq!(
        g.page("auth.example.com", &["hwk"], "bob", "lldap_admin", "/", &[])
            .status,
        403
    );
}

#[test]
fn membership_checks_run_before_the_template() {
    let g = Gate::new();
    g.write_policy(json!({"hosts": {"grafana.example.com": "strong"},
                          "path_groups": {"grafana.example.com": [{"prefix": "/admin", "group": "admin_g"}]}}));
    let before = g.metric("group_gate_denials_total{reason=\"group\"}");
    for (groups, uri) in [("users_x", "/"), ("users_grafana", "/admin")] {
        let extra = vec![("X-Forwarded-Uri".to_string(), uri.to_string())];
        let r = g.page("grafana.example.com", &["spk"], "bob", groups, "/", &extra);
        assert_eq!(r.status, 403);
        assert!(r.header("X-Stepup-URL").is_none());
        for marker in [
            "id=\"stepup-continue\"",
            "id=\"needs-stronger\"",
            "id=\"present-certificate\"",
            "pc_method",
        ] {
            assert!(!r.body.contains(marker));
        }
    }
    assert_eq!(
        g.metric("group_gate_denials_total{reason=\"group\"}"),
        before + 1
    );
    assert!(g
        .pg("grafana.example.com", &["spk"])
        .header("X-Stepup-URL")
        .is_some());
}

#[test]
fn request_metric_names_each_page() {
    let g = Gate::new();
    let series = |r: &str| format!("group_gate_requests_total{{endpoint=\"gate\",result=\"{r}\"}}");
    g.write_policy(
        json!({"hosts": {"grafana.example.com": "strong"}, "people": {"bob": ["passkey_synced"]}}),
    );
    let n0 = g.metric(&series("needs_stronger"));
    assert!(g
        .pg("grafana.example.com", &["spk"])
        .body
        .contains("id=\"needs-stronger\""));
    assert_eq!(g.metric(&series("needs_stronger")), n0 + 1);
    g.write_policy(json!({"hosts": {"grafana.example.com": "strong"}}));
    let s0 = g.metric(&series("stepup"));
    g.pg("grafana.example.com", &["spk"]);
    assert_eq!(g.metric(&series("stepup")), s0 + 1);
    let p0 = g.metric(&series("present_certificate"));
    assert!(g
        .pg("grafana.example.com", &["mtls"])
        .body
        .contains("id=\"present-certificate\""));
    assert_eq!(g.metric(&series("present_certificate")), p0 + 1);
}

#[test]
fn portal_uses_its_core_template() {
    let g = Gate::new();
    let mut core = base()["core"].clone();
    core["example.com"] = json!("strong");
    g.write_policy(json!({"core": core}));
    let r = g.page("example.com", &["spk"], "bob", "", "/portal", &[]);
    assert_eq!(r.status, 403);
    let url = r.header("X-Stepup-URL").unwrap();
    assert!(url.contains("pc_method=security_key"));
    assert!(url.contains("rd=https%3A%2F%2Fexample.com%2F"));
    assert_eq!(
        g.page("example.com", &["hwk"], "bob", "", "/portal", &[])
            .status,
        200
    );
}

#[test]
fn stepup_returns_to_page() {
    let g = Gate::new();
    g.write_policy(json!({"hosts": {"grafana.example.com": "strong"}, "people": {"bob": ["passkey_synced", "security_key"]}}));
    let uri = "/d/abc?orgId=1&x=%20y";
    let extra = vec![
        ("X-Forwarded-Uri".to_string(), uri.to_string()),
        ("X-Forwarded-Method".to_string(), "GET".to_string()),
    ];
    let r = g.page(
        "grafana.example.com",
        &["spk"],
        "bob",
        "users_grafana",
        "/",
        &extra,
    );
    assert_eq!(
        r.header("X-Stepup-URL"),
        Some("https://auth.example.com/oauth2/start?pc_method=security_key&rd=https%3A%2F%2Fgrafana.example.com%2Fd%2Fabc%3ForgId%3D1%26x%3D%2520y")
    );
    g.write_policy(json!({"extra_domains": ["team-b.example.org"], "hosts": {"grafana.team-b.example.org": "strong"},
                          "people": {"bob": ["passkey_synced", "security_key"]}}));
    let r = g.page(
        "grafana.team-b.example.org",
        &["spk"],
        "bob",
        "",
        "/",
        &extra,
    );
    assert_eq!(
        r.header("X-Stepup-URL"),
        Some("https://grafana.team-b.example.org/oauth2/start?pc_method=security_key&rd=%2Fd%2Fabc%3ForgId%3D1%26x%3D%2520y")
    );
}

#[test]
fn stepup_one_method() {
    let g = Gate::new();
    g.write_policy(json!({"hosts": {"grafana.example.com": "strong"}, "people": {"bob": ["passkey_synced", "security_key"]}}));
    let r = g.pg("grafana.example.com", &["spk"]);
    assert_eq!(r.status, 403);
    let url = r.header("X-Stepup-URL").unwrap();
    assert_eq!(url, "https://auth.example.com/oauth2/start?pc_method=security_key&rd=https%3A%2F%2Fgrafana.example.com%2F");
    assert!(r.body.contains("id=\"stepup-continue\""));
    assert!(r
        .body
        .contains(&format!("href=\"{}\"", url.replace('&', "&amp;"))));
    assert!(r.body.contains("grafana.example.com needs a security key"));
    assert_eq!(r.header("Cache-Control"), Some("no-store"));
    assert!(g.logs().iter().any(|l| l
        == "group-gate: STEPUP user=bob host=grafana.example.com amr=['spk'] have=['passkey_synced'] pc_method=security_key"));
}

#[test]
fn people_and_add_stronger_never_decide_access() {
    let g = Gate::new();
    for people in [
        json!({}),
        json!({"bob": []}),
        json!({"bob": ["security_key"]}),
    ] {
        for add in [false, true] {
            g.write_policy(json!({"hosts": {"grafana.example.com": "strong"}, "people": people, "add_stronger": add}));
            assert_eq!(g.pg("grafana.example.com", &["spk"]).status, 403);
            assert_eq!(g.pg("grafana.example.com", &["hwk"]).status, 200);
        }
    }
}

#[test]
fn needs_stronger_log_names_set_up() {
    let g = Gate::new();
    g.write_policy(
        json!({"hosts": {"grafana.example.com": "strong"}, "people": {"bob": ["passkey_synced"]}}),
    );
    assert_eq!(g.pg("grafana.example.com", &["spk"]).status, 403);
    assert!(g.logs().iter().any(|l| l
        == "group-gate: NEEDS-STRONGER user=bob host=grafana.example.com amr=['spk'] have=['passkey_synced'] set_up={'passkey_synced'}"));
}

// ── Task 14: identity header shapes ───────────────────────────────────

/// Python's `self.headers.get` reads the first copy and allows with it
/// (checked against group-gate.py); raised to the user — until ruled,
/// Rust denies (fail closed).
#[test]
fn duplicate_username_header_denies() {
    let g = Gate::new();
    let t = tok(&["hwk"], "bob");
    for gate_path in ["/", "/portal"] {
        let req = GateRequest::get(
            gate_path,
            &[
                ("X-Forwarded-Host", "random.example.com"),
                ("X-Auth-Request-Preferred-Username", "bob"),
                ("X-Auth-Request-Preferred-Username", "alice"),
                ("X-Forwarded-Access-Token", &t),
            ],
        );
        assert_eq!(g.decide(&req).status, 403, "{gate_path}");
    }
    assert!(g.logs().iter().any(|l| l
        == "group-gate: DENIED host=random.example.com reason=more than one X-Auth-Request-Preferred-Username"));
}

/// Deny-side class (user ruling): Python takes a username that isn't UTF-8
/// as its latin-1 text and allows; Rust denies. A UTF-8 non-ASCII name is
/// still Python's latin-1 text (allowed, echoed byte for byte).
#[test]
fn non_utf8_username_denies() {
    let g = Gate::new();
    let t = token(json!({"amr": ["hwk"], "preferred_username": "b\u{e9}b"}));
    for gate_path in ["/", "/portal"] {
        let req = GateRequest {
            method: "GET".into(),
            path: gate_path.into(),
            headers: vec![
                ("X-Forwarded-Host".into(), b"random.example.com".to_vec()),
                (
                    "X-Auth-Request-Preferred-Username".into(),
                    b"b\xe9b".to_vec(),
                ),
                ("X-Forwarded-Access-Token".into(), t.clone().into_bytes()),
            ],
        };
        let r = g.decide(&req);
        assert_eq!(r.status, 403, "{gate_path}");
        assert_eq!(r.header("X-Forwarded-User"), None);
    }
    assert!(g.logs().iter().any(|l| l
        == "group-gate: DENIED host=random.example.com reason=X-Auth-Request-Preferred-Username is not UTF-8"));
    let t = token(json!({"amr": ["hwk"], "preferred_username": "b\u{c3}\u{a9}b"}));
    let req = GateRequest {
        method: "GET".into(),
        path: "/".into(),
        headers: vec![
            ("X-Forwarded-Host".into(), b"random.example.com".to_vec()),
            (
                "X-Auth-Request-Preferred-Username".into(),
                "b\u{e9}b".as_bytes().to_vec(),
            ),
            ("X-Forwarded-Access-Token".into(), t.into_bytes()),
        ],
    };
    let r = g.decide(&req);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("X-Forwarded-User"), Some("b\u{c3}\u{a9}b"));
    // Not a deny-user, whatever its bytes (the service account is ASCII).
    let req = GateRequest {
        headers: vec![
            ("X-Forwarded-Host".into(), b"hub.example.com".to_vec()),
            (
                "X-Auth-Request-Preferred-Username".into(),
                b"portcullis-hub".to_vec(),
            ),
            ("X-Auth-Request-Groups".into(), b"lldap_admin".to_vec()),
        ],
        ..req
    };
    assert_eq!(g.decide(&req).status, 403);
}

#[test]
fn claims_unreadable_denies() {
    let g = Gate::new();
    // A payload json.loads reads (NaN) and this gate can't hold: deny,
    // never the plain user.
    let payload = b64(
        br#"{"amr": ["hwk"], "preferred_username": "bob", "x": NaN}"#,
        true,
    );
    let t = format!("{}.{payload}.c2ln", b64(br#"{"alg": "RS256"}"#, true));
    assert_eq!(
        g.req_x(
            "random.example.com",
            "users_x",
            &[("X-Forwarded-Access-Token", Some(&t))]
        ),
        403
    );
    assert!(g
        .logs()
        .iter()
        .any(|l| l.ends_with("reason=access token claims unreadable")));
}

#[test]
fn attributes_unreadable_denies_allow() {
    let g = Gate::new();
    std::fs::write(
        g.path("user-attributes.json"),
        r#"{"version": 1, "x": NaN}"#,
    )
    .unwrap();
    assert_eq!(g.req("random.example.com", "users_x"), 403);
    assert!(g.logs().contains(
        &"group-gate: DENIED user=bob host=random.example.com reason=user attributes unreadable \
          (every signed-in request is denied)"
            .to_string()
    ));
    assert_eq!(
        g.metric("group_gate_denials_total{reason=\"attributes_unreadable\"}"),
        1
    );
}

/// `_record_opened`: an `app_name` that raises is counted and logged as
/// Python's `({type(e).__name__}: {e})`; the request is still allowed.
#[test]
fn opened_log_app_name_failure_logged_like_python() {
    let g = Gate::new();
    std::fs::write(
        g.path("portal-apps.json"),
        r#"{"version": 1, "apps": [{"name": "A", "urls": 5}]}"#,
    )
    .unwrap();
    let t = token(json!({"amr": ["hwk"], "preferred_username": "bob", "sid": "s1"}));
    let r = g.decide(&GateRequest::get(
        "/",
        &[
            ("X-Forwarded-Host", "random.example.com"),
            ("X-Auth-Request-Preferred-Username", "bob"),
            ("X-Forwarded-Access-Token", &t),
        ],
    ));
    assert_eq!(r.status, 200);
    assert!(
        g.logs().contains(
            &"group-gate: opened log failed (TypeError: 'int' object is not iterable)".to_string()
        ),
        "{:?}",
        g.logs()
    );
}

// ── Task 14: the other endpoints ──────────────────────────────────────

#[test]
fn metrics_endpoint() {
    let g = Gate::new();
    g.req("grafana.example.com", "users_x");
    let r = g.decide(&GateRequest::get("/metrics?x=1", &[]));
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("Content-Type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(r
        .body
        .contains("group_gate_denials_total{reason=\"group\"} 1"));
    assert!(r.body.contains("group_gate_panics_total 0"));
}

#[test]
fn unsupported_methods_get_501() {
    let g = Gate::new();
    let mut req = GateRequest::get("/", &[]);
    req.method = "POST".into();
    let r = g.decide(&req);
    assert_eq!(r.status, 501);
    assert!(r.body.contains("Unsupported method ('POST')"));
    req.method = "HEAD".into();
    let r = g.decide(&req);
    assert_eq!((r.status, r.body.as_str()), (501, ""));
}

#[test]
fn double_slash_path_collapses() {
    let g = Gate::new();
    assert_eq!(g.decide(&GateRequest::get("//healthz", &[])).body, "ok\n");
}

#[test]
fn static_pages() {
    let g = Gate::new();
    let r = g.decide(&GateRequest::get("/vpn-required", &[]));
    assert_eq!(r.status, 403);
    assert!(r.header("Content-Security-Policy").is_some());
    let r = g.decide(&GateRequest::get("/signin-unavailable", &[]));
    assert_eq!((r.status, r.header("Retry-After")), (200, Some("60")));
    let r = g.decide(&GateRequest::get("/signed-out", &[]));
    assert_eq!(r.status, 200);
    assert_eq!(
        g.metric("group_gate_requests_total{endpoint=\"signed_out\",result=\"allow\"}"),
        1
    );
}

#[test]
fn signout_guard_basic() {
    let g = Gate::new();
    let r = g.decide(&GateRequest::get(
        "/signout-guard",
        &[
            ("X-Forwarded-Method", "GET"),
            ("X-Forwarded-Uri", "/oauth2/sign_out"),
        ],
    ));
    assert_eq!((r.status, r.header("Allow")), (405, Some("POST")));
    let r = g.decide(&GateRequest::get(
        "/signout-guard",
        &[
            ("X-Forwarded-Method", "POST"),
            ("X-Forwarded-Uri", "/oauth2/sign_out"),
            ("Sec-Fetch-Site", "same-origin"),
        ],
    ));
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("X-Auth-Request-Redirect"),
        Some("https://example.com/signed-out")
    );
    let r = g.decide(&GateRequest::get(
        "/signout-guard",
        &[
            ("X-Forwarded-Method", "POST"),
            ("X-Forwarded-Uri", "/oauth2/sign_out?rd=x"),
        ],
    ));
    assert_eq!(r.status, 403);
}

#[test]
fn public_guard_basic() {
    let g = Gate::new();
    let r = g.decide(&GateRequest::get(
        "/public-guard",
        &[
            ("X-Forwarded-Host", "hub.example.com"),
            ("X-Forwarded-Uri", "/x"),
        ],
    ));
    assert_eq!(r.status, 403);
    assert!(
        g.logs()
            .iter()
            .any(|l| l
                == "group-gate: DENIED public host='hub.example.com' uri='/x' reason=core host")
    );
    g.write_policy(json!({"public_paths": {"share.example.com": {
        "paths": [{"path": "/s/{token}", "match": "prefix"}],
        "token_pattern": "^[A-Za-z0-9-]{1,32}$", "static_extensions": [],
        "credential_headers": [], "credential_cookies": [], "credential_query": []}}}));
    let ok = GateRequest::get(
        "/public-guard",
        &[
            ("X-Forwarded-Host", "share.example.com"),
            ("X-Forwarded-Uri", "/s/abc"),
        ],
    );
    let r = g.decide(&ok);
    assert_eq!((r.status, r.headers.len()), (200, 0));
    let r = g.decide(&GateRequest::get(
        "/public-guard",
        &[
            ("X-Forwarded-Host", "share.example.com"),
            ("X-Forwarded-Uri", "/admin"),
        ],
    ));
    assert_eq!(r.status, 403);
}

#[test]
fn impersonation_not_live_is_ended_page() {
    let g = Gate::new();
    // act / pc_imp claims and no impersonation.json: nothing is live.
    let t = token(json!({"amr": ["hwk"], "preferred_username": "bob",
                         "act": {"sub": "root"}, "pc_imp": {"id": "imp1", "until": NOW + 600.0}}));
    let r = g.full(
        "random.example.com",
        Some("users_x"),
        &[("X-Forwarded-Access-Token", Some(&t))],
        None,
        "/",
    );
    assert_eq!(r.status, 403);
    assert!(r.header("X-Forwarded-Impersonator").is_none());
    assert_eq!(
        g.metric("group_gate_denials_total{reason=\"impersonation_ended\"}"),
        1
    );
}

// ── Plan 10a Task 5: Access Denied pages ──────────────────────────────

/// A 403 Access Denied answer: headers exactly `Content-Type`, then one
/// `Content-Security-Policy` = `signin_csp()` (nothing else: `_deny` adds
/// no extra header), a whole document.
fn assert_deny_page(r: &Resp, what: &str) {
    assert_eq!(r.status, 403, "{what}");
    let names: Vec<&str> = r.headers.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        ["Content-Type", "Content-Security-Policy"],
        "{what}: {:?}",
        r.headers
    );
    assert_eq!(r.headers[0].1, "text/html; charset=utf-8", "{what}");
    assert_eq!(
        r.headers[1].1,
        group_gate::pages::signin_csp(),
        "{what}: the sign-in CSP"
    );
    assert!(r.headers[1].1.contains("form-action 'none'"), "{what}");
    assert!(
        r.body.starts_with("<!doctype html><html lang=\"en\">"),
        "{what}: {}",
        r.body.chars().take(80).collect::<String>()
    );
    assert!(
        r.body.contains("<h1 class=\"pc-title\">Access Denied</h1>"),
        "{what}"
    );
    assert!(
        !r.body.contains("<form"),
        "{what}: a form under form-action 'none'"
    );
}

/// Every reason `_deny` counts, one request each on a fresh gate: the 403
/// carries exactly one `Content-Security-Policy`, `signin_csp()`, right
/// after `Content-Type`; the status, the counter and the log line are
/// the deny's as before.
#[test]
fn every_deny_carries_the_signin_csp() {
    type Case = (&'static str, fn(&Gate) -> Resp);
    let cases: [Case; 14] = [
        ("group", |g| {
            g.full("grafana.example.com", Some("users_x"), &[], None, "/")
        }),
        ("path_group", |g| {
            g.write_policy(
                json!({"path_groups": {"random.example.com": [{"prefix": "/x", "group": "g"}]}}),
            );
            g.full("random.example.com", Some("users_x"), &[], Some("/x"), "/")
        }),
        ("reserved_group", |g| {
            g.full("random.example.com", Some(DENY_GROUP), &[], None, "/")
        }),
        ("revoked_cert", |g| {
            g.write_revoked(&["0a:bc"]);
            let info = cert_info(&[0xABC]);
            g.full(
                "random.example.com",
                Some("users_x"),
                &[(CERT_INFO, Some(&info))],
                None,
                "/",
            )
        }),
        ("revocation_unavailable", |g| {
            std::fs::create_dir(g.path("revoked-serials.txt")).unwrap();
            let info = cert_info(&[1]);
            g.full(
                "random.example.com",
                Some("users_x"),
                &[(CERT_INFO, Some(&info))],
                None,
                "/",
            )
        }),
        ("public_guard", |g| {
            g.decide(&GateRequest::get(
                "/public-guard",
                &[
                    ("X-Forwarded-Host", "hub.example.com"),
                    ("X-Forwarded-Uri", "/x"),
                ],
            ))
        }),
        ("unauthenticated", |g| {
            g.full(
                "random.example.com",
                Some("users_x"),
                &[("X-Auth-Request-Preferred-Username", None)],
                None,
                "/",
            )
        }),
        ("no_user", |g| g.decide(&GateRequest::get("/portal", &[]))),
        ("service_account", |g| {
            g.full(
                "hub.example.com",
                Some("lldap_admin"),
                &[("X-Auth-Request-Preferred-Username", Some("portcullis-hub"))],
                None,
                "/",
            )
        }),
        ("claims_unreadable", |g| {
            let payload = b64(
                br#"{"amr": ["hwk"], "preferred_username": "bob", "x": NaN}"#,
                true,
            );
            let t = format!("{}.{payload}.c2ln", b64(br#"{"alg": "RS256"}"#, true));
            g.full(
                "random.example.com",
                Some("users_x"),
                &[("X-Forwarded-Access-Token", Some(&t))],
                None,
                "/",
            )
        }),
        ("policy_error", |g| {
            g.write_policy_raw("{not json");
            g.full("grafana.example.com", Some("users_grafana"), &[], None, "/")
        }),
        ("attributes_unreadable", |g| {
            std::fs::write(
                g.path("user-attributes.json"),
                r#"{"version": 1, "x": NaN}"#,
            )
            .unwrap();
            g.full("random.example.com", Some("users_x"), &[], None, "/")
        }),
        ("app_unavailable", |g| {
            g.write_policy(json!({"groups": {"ghost.example.com": DENY_GROUP}}));
            g.full("ghost.example.com", Some("users_ghost"), &[], None, "/")
        }),
        ("host", |g| {
            g.full("x_y.example.com", Some("lldap_admin"), &[], None, "/")
        }),
    ];
    for (reason, run) in cases {
        let g = Gate::new();
        let r = run(&g);
        assert_deny_page(&r, reason);
        let series = format!("group_gate_denials_total{{reason=\"{reason}\"}}");
        assert_eq!(g.metric(&series), 1, "{reason}: {:?}", g.logs());
        assert!(
            g.logs()
                .iter()
                .any(|l| l.starts_with("group-gate: DENIED ")),
            "{reason}: {:?}",
            g.logs()
        );
        // The tone follows the reason (gate.html): groups and a revoked
        // certificate are a danger, the rest warn.
        let (tone, _) = group_gate::pages::deny_tone(reason);
        let class = match tone {
            group_gate::pages::Tone::Danger => "pc-alert pc-alert--danger",
            group_gate::pages::Tone::Warn => "pc-alert pc-alert--warn",
            group_gate::pages::Tone::Info => "pc-alert pc-alert--info",
        };
        assert!(
            r.body.contains(&format!("<div class=\"{class}\"")),
            "{reason}"
        );
    }
}

/// A live impersonation session (bob, by root): the impersonation file
/// the Hub writes, fresh at NOW.
fn write_live_impersonation(g: &Gate) -> String {
    let id = "0f3caaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    std::fs::write(
        g.path("impersonation.json"),
        json!({"version": 1, "allowed": true, "written": "2026-01-01T00:00:00Z",
               "clients": ["portcullis-forward-auth"], "pending": [],
               "sessions": [{"id": id, "admin": "root", "target": "bob",
                             "reason": "checking quota", "until": "2026-01-01T00:30:00Z",
                             "ended": null}]})
        .to_string(),
    )
    .unwrap();
    token(json!({"amr": ["hwk"], "preferred_username": "bob",
                 "act": {"sub": "root"}, "pc_imp": {"id": id, "until": NOW + 600.0}}))
}

/// Review focus 3: an Access Denied page while impersonated keeps the
/// banner (before the slim bar) and carries the sign-in CSP; Stop is a
/// plain link, so `form-action 'none'` blocks nothing.
#[test]
fn deny_while_impersonated_has_banner_and_csp() {
    let g = Gate::new();
    let t = write_live_impersonation(&g);
    let r = g.full(
        "grafana.example.com",
        Some("users_x"),
        &[("X-Forwarded-Access-Token", Some(&t))],
        None,
        "/",
    );
    assert_deny_page(&r, "impersonated group deny");
    assert_eq!(
        g.metric("group_gate_denials_total{reason=\"group\"}"),
        1,
        "{:?}",
        g.logs()
    );
    let banner = r.body.find("id=\"pc-imp-banner\"").expect("the banner");
    let bar = r
        .body
        .find("<header class=\"pc-top\"")
        .expect("the slim bar");
    assert!(banner < bar, "the banner comes first");
    assert!(r.body.contains("You are signed in as bob (by root)"));
    let stop = "<a id=\"pc-imp-stop\" class=\"pc-btn pc-btn--sm\" href=\"https://people.example.com/impersonation/stop\">Stop</a>";
    assert!(r.body.contains(stop), "Stop is a plain link");
    assert!(r
        .body
        .contains("User <b>bob</b> is not authorized to access <b>grafana.example.com</b>."));
}
