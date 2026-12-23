//! The fuzz harness: one function per attacker-facing input of group-gate
//! (group-gate/SECURITY.md "Fuzzing"). Each takes raw bytes, never panics
//! on its own, and checks the invariants a request must never break; a
//! panic, overflow (the fuzz build has debug assertions), stack overflow
//! or timeout inside the gate is the finding.
//!
//! Shared by the cargo-fuzz targets (`fuzz/fuzz_targets/*.rs`, nightly) and
//! the stable regression test `tests/fuzz_regressions.rs`, which replays
//! every file of `fuzz/seeds/<target>/` and `fuzz/regressions/<target>/`
//! through these same functions on every `cargo test`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use group_gate::config::Config;
use group_gate::decision::{latin1_decode, Decision, GateRequest};
use group_gate::handler::{decide, endpoint_for, gate_path, header_check, Handler, State};
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::pyjson::{py_json_load_bytes, py_json_load_bytes_unique_keys, PyValue};
use group_gate::rules::MethodSet;
use group_gate::x509::Cert;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

/// 2026-01-01T00:00:00Z: inside the fixture certificates' validity.
pub const NOW: f64 = 1_767_225_600.0;
pub const DOMAIN: &str = "example.com";

const YUBIKEY_CA: &str = include_str!("../../tests/fixtures/pki/yubikey-ca.pem");
const BROWSER_CA: &str = include_str!("../../tests/fixtures/pki/browser-ca.pem");
const MAP_CONF: &str = include_str!("../../group-gate-map.conf");

/// The targets, by name (= `fuzz_targets/<name>.rs`, `seeds/<name>/`).
/// A target: its name and the function that takes one input.
pub type Target = (&'static str, fn(&[u8]));

pub const TARGETS: &[Target] = &[
    ("client_cert", client_cert),
    ("x509_der", x509_der),
    ("token", token),
    ("request_path", request_path),
    ("public_guard", public_guard),
    ("rules", rules),
    ("json_docs", json_docs),
    ("http_response", http_response),
    ("decide", decide_request),
];

static CAS: LazyLock<[Cert; 2]> = LazyLock::new(|| {
    [
        group_gate::x509::load_pem_x509_certificate(YUBIKEY_CA.as_bytes()).unwrap(),
        group_gate::x509::load_pem_x509_certificate(BROWSER_CA.as_bytes()).unwrap(),
    ]
});

/// Header values arrive as bytes; the gate reads them as ISO-8859-1.
fn text(data: &[u8]) -> String {
    latin1_decode(data)
}

/// `Name: value` lines (a line without `: ` is a name with an empty value).
fn header_lines(data: &[u8]) -> Vec<(String, String)> {
    data.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            let l = text(l);
            match l.split_once(": ") {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (l, String::new()),
            }
        })
        .collect()
}

/// `X-Forwarded-Tls-Client-Cert` / `-Info` (Traefik's PassTLSClientCert):
/// the leaf parse, its CN, serials and issuer check.
pub fn client_cert(data: &[u8]) {
    let raw = text(data);
    let _ = group_gate::certs::decode_cert_info(&raw);
    let _ = group_gate::certs::cert_serials_from_info(&raw);
    let _ = group_gate::certs::leaf_cert_cn(&raw);
    if let Ok(Some(leaf)) = group_gate::certs::forwarded_leaf_raw(&raw) {
        let _ = group_gate::certs::leaf_user(Some(&leaf));
        cert_details(&leaf);
    }
    let headers = vec![
        ("X-Forwarded-Tls-Client-Cert".to_string(), raw.clone()),
        ("X-Forwarded-Tls-Client-Cert-Info".to_string(), raw),
    ];
    if let Ok(leaf) = group_gate::certs::forwarded_leaf(&headers) {
        let _ = group_gate::certs::leaf_user(leaf.as_ref());
    }
}

fn cert_details(cert: &Cert) {
    let _ = cert.serial_number();
    let _ = cert.not_valid_before();
    let _ = cert.not_valid_after();
    if let Ok(name) = cert.subject() {
        let _ = name.rfc4514_string();
        let _ = name.common_names();
    }
    let _ = group_gate::x509::ca_common_name(cert);
    let _ = group_gate::x509::check_ca(cert);
    for ca in CAS.iter() {
        let _ = group_gate::x509::verify_directly_issued_by(cert, ca);
    }
}

/// DER / PEM certificates and CRLs (a CRL is fetched over plain http).
pub fn x509_der(data: &[u8]) {
    if let Ok(cert) = group_gate::x509::load_der_x509_certificate(data) {
        cert_details(&cert);
    }
    if let Ok(cert) = group_gate::x509::load_pem_x509_certificate(data) {
        cert_details(&cert);
    }
    if let Ok(crl) = group_gate::x509::parse_crl(data) {
        let _ = crl.extensions();
        for ca in CAS.iter() {
            let _ = crl.signature_by(ca);
        }
    }
}

/// `X-Forwarded-Access-Token`: the unverified JWT claims and what the gate
/// reads from them (amr, the session id, impersonation).
pub fn token(data: &[u8]) {
    let raw = text(data);
    let Ok(claims) = group_gate::session::decode_jwt_payload(&raw) else {
        return;
    };
    let amr = claims
        .get("amr")
        .map(group_gate::rules::amr_strings)
        .unwrap_or_default();
    let _ = group_gate::rules::session_methods(&amr, MethodSet::ALL, MethodSet::ALL);
    let _ = group_gate::rules::held_cert_methods(&amr);
    let _ = group_gate::session::log_session_id(&claims, "alice");
    let _ = group_gate::impersonation::impersonation_claims(&claims);
}

/// The request target and `X-Forwarded-Uri` / `-Host`: the gate path, path
/// candidates (percent-decoding, dot segments), path groups, the sign-in
/// paths, the step-up return path, the VPN core classes, host names and
/// the client address in `X-Forwarded-For`.
pub fn request_path(data: &[u8]) {
    let raw = text(data);
    if let Ok(p) = gate_path(&raw) {
        let _ = endpoint_for(&p);
    }
    let rules = vec![
        ("/admin".to_string(), "admin_g".to_string()),
        ("/".to_string(), "users_g".to_string()),
        (
            "/x/y".to_string(),
            group_gate::hosts::DENY_GROUP.to_string(),
        ),
    ];
    if let Ok(candidates) = group_gate::paths::normalize_path_candidates(&raw) {
        let _ = group_gate::paths::required_path_groups(&rules, &candidates);
    }
    let _ = group_gate::paths::resolve_dot_segments(&raw);
    let _ = group_gate::paths::normalize_prefix(&raw);
    for host in ["people.example.com", "hub.example.com", "app.example.com"] {
        for imp in [false, true] {
            let _ = group_gate::paths::signin_path(DOMAIN, host, &raw, imp);
        }
        let _ = group_gate::vpn::core_class(DOMAIN, host, Some(&raw));
    }
    for method in ["GET", "POST"] {
        let rd = group_gate::session::return_path(&raw, method);
        // The step-up `rd`: the root or a same-host path, never another
        // host's (`//evil`, `/\evil`).
        assert!(
            rd == "/"
                || (rd.starts_with('/')
                    && !rd.starts_with("//")
                    && !rd.contains('\\')
                    && !rd.to_ascii_lowercase().contains("%5c")
                    && rd.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    && rd.len() <= group_gate::session::RETURN_PATH_MAX),
            "return_path let {rd:?} through"
        );
        let _ =
            group_gate::session::stepup_url(DOMAIN, "app.example.com", "security_key", false, rd);
    }
    let _ = group_gate::pyurl::urlsplit(&raw).map(|u| (u.username().map(str::len), u.hostname()));
    let host = group_gate::hosts::normalize_host(&raw);
    let _ = group_gate::hosts::valid_hostname(&host);
    let _ = group_gate::hosts::valid_hostname(&raw);
    let _ = group_gate::policy::host_kind(DOMAIN, &host, &["team-b.example.org".to_string()]);
    let xff = vec![("X-Forwarded-For".to_string(), raw.clone())];
    let _ = group_gate::vpn::client_address(&xff);
    let _ = group_gate::pyipaddress::parse_ipv4_address(&raw);
    let _ = group_gate::pyipaddress::IPv4Network::parse_non_strict(&raw);
    let _ = group_gate::public_guard::log_uri(&raw, None);
}

/// The public guard's document: two hosts with public paths, credential
/// headers, cookies and query names (the vectors' first config).
static GUARD_DOC: LazyLock<PyValue> = LazyLock::new(|| {
    py_json_load_bytes(
        br#"{"version": 7, "public_paths": {
  "cloud.example.com": {"paths": [{"path": "/s/{token}", "match": "prefix"},
      {"path": "/public.php/dav/files/{token}", "match": "prefix"},
      {"path": "/dist", "match": "static"}, {"path": "/core/mimeicon", "match": "exact"}],
    "token_pattern": "^[A-Za-z0-9-]{1,32}$", "static_extensions": ["css", "js", "svg"],
    "credential_headers": ["X-Api-Key"], "credential_cookies": ["nc_token", "nc_username"],
    "credential_query": ["auth_token", "apiKey"]},
  "files.example.com": {"paths": [{"path": "/share/{token}", "match": "prefix"},
      {"path": "/assets", "match": "static"}, {"path": "/health", "match": "exact"}],
    "token_pattern": "^(?:[A-Za-z0-9]{4}-){2}[A-Za-z0-9]{4}$", "static_extensions": ["png", "woff2"],
    "credential_headers": ["X_Token", "Api-Key", "x-session"],
    "credential_cookies": ["password", "api.key", "token", "SESSION.ID", "a.b"],
    "credential_query": ["PASSWORD", "api_key", "pass.word", "token", "x-y"]}}}"#,
    )
    .unwrap()
});

/// `/public-guard`: the first line is the X-Forwarded-Uri (path + query),
/// the rest `Name: value` headers (Cookie, credential headers): the PHP
/// cookie / query name normalisation and the public path match.
pub fn public_guard(data: &[u8]) {
    let (first, rest) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    let uri = text(first);
    let headers = header_lines(rest);
    for (name, value) in &headers {
        let _ = group_gate::public_guard::php_var_name(name);
        let _ = group_gate::public_guard::php_var_name(value);
    }
    for host in ["cloud.example.com", "files.example.com", "hub.example.com"] {
        let _ = group_gate::public_guard::public_guard_check_doc(
            &GUARD_DOC, DOMAIN, host, &headers, &uri,
        );
        if let Ok(Some(cfg)) =
            group_gate::public_guard::public_config_for_doc(&GUARD_DOC, DOMAIN, host)
        {
            let _ = group_gate::public_guard::credential_problem(&cfg, &headers, &uri);
            let _ = group_gate::public_guard::public_path_allowed(&cfg, &uri);
            let _ = group_gate::public_guard::log_uri(&uri, Some(&cfg));
        }
    }
}

/// A sign-in rule (policy JSON) against method sets: byte 0 = the switched-
/// on methods, 1 = the session's, 2 = the set-up ones, 3 = the held
/// certificates; the rest is the rule's JSON.
pub fn rules(data: &[u8]) {
    let [on, have, set_up, held, json @ ..] = data else {
        return;
    };
    let Ok(node) = py_json_load_bytes(json) else {
        return;
    };
    let on = MethodSet::from_bits(*on);
    let Ok(rule) = group_gate::rules::validate_rule(&node, on) else {
        return;
    };
    let have = MethodSet::from_bits(*have);
    let ok = group_gate::rules::rule_satisfied(&rule, have);
    let alts = group_gate::rules::alternatives(&rule);
    // Met exactly when one alternative is within the session's methods.
    assert_eq!(
        ok,
        alts.iter().any(|a| a.is_subset(have)),
        "rule_satisfied disagrees with alternatives"
    );
    let _ = group_gate::rules::choose_stepup(
        &rule,
        have,
        Some(MethodSet::from_bits(*set_up)),
        MethodSet::from_bits(*held),
    );
    let _ = group_gate::rules::choose_stepup(&rule, have, None, MethodSet::from_bits(*held));
}

/// The Hub's documents the gate reads (policy, vpn.json, impersonation,
/// user attributes): Python's json.loads semantics, depth limits, and each
/// document's own validation.
pub fn json_docs(data: &[u8]) {
    let _ = group_gate::pyjson::nesting_depth(data);
    let _ = group_gate::pyjson::py_json_loads_bytes_marked(data);
    if let Ok(doc) = py_json_load_bytes_unique_keys(data) {
        let _ = group_gate::vpn::parse_vpn_doc(&doc, NOW, &[]);
    }
    let Ok(doc) = py_json_load_bytes(data) else {
        return;
    };
    let _ = group_gate::pyfmt::py_repr_value(&doc);
    let _ = group_gate::policy::validate_policy_doc(&doc, DOMAIN);
    let _ = group_gate::impersonation::parse_impersonation_doc(&doc);
    let _ = group_gate::attributes::parse_user_attributes(
        &doc,
        "/hub-data/user-attributes.json",
        &mut |_| {},
    );
    let _ = group_gate::rules::validate_rule(&doc, MethodSet::ALL);
    let _ = group_gate::public_guard::public_config_for_doc(&doc, DOMAIN, "cloud.example.com");
}

/// A CRL server's raw HTTP answer, read as http.client would.
pub fn http_response(data: &[u8]) {
    let _ = group_gate::pyhttp::http_client_read(data, true, None);
    let _ = group_gate::pyhttp::http_client_read(data, false, Some(4096));
    if let group_gate::pyhttp::PyStep::Done(head) = group_gate::pyhttp::py_head(data, true) {
        let _ = group_gate::pyhttp::py_body(data, true, &head, None);
        let _ = group_gate::pyhttp::py_body(data, false, &head, Some(17));
    }
}

/// The gate's state for `decide`: the fixture CAs, the shipped map file,
/// a v7 policy with app hosts, path groups, public paths, an extra domain
/// and VPN hosts, both CAs' CRLs ready (nothing revoked).
///
/// Its files live in `$TMPDIR/gg-fuzz-<pid>-<n>/` (six small files) for
/// the whole process: the gate re-reads them on every request, and a
/// static is never dropped, so nothing removes the directory at exit.
/// `rust-hardening.sh fuzz` points TMPDIR at its own scratch directory,
/// removed when the run ends; a `cargo test` of tests/fuzz_regressions.rs
/// leaves one directory per run in the system temp dir.
static GATE: LazyLock<State> = LazyLock::new(|| {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "gg-fuzz-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    std::fs::write(p("yubikey-ca.crt"), YUBIKEY_CA).unwrap();
    std::fs::write(p("browser-ca.crt"), BROWSER_CA).unwrap();
    std::fs::write(p("map.conf"), MAP_CONF).unwrap();
    std::fs::write(p("revoked-serials.txt"), "").unwrap();
    std::fs::write(p("policy.json"), POLICY).unwrap();
    let env: Vec<(String, String)> = vec![
        ("GATE_MAP_FILE".into(), p("map.conf")),
        ("GATE_POLICY_FILE".into(), p("policy.json")),
        ("GATE_REVOKED_FILE".into(), p("revoked-serials.txt")),
        ("GATE_YUBIKEY_CA_FILE".into(), p("yubikey-ca.crt")),
        ("GATE_BROWSER_CA_FILE".into(), p("browser-ca.crt")),
        // Missing on purpose: an allowed request's opened-log line fails
        // (counted, rate-limited) instead of growing a file while fuzzing.
        ("GATE_OPENED_DIR".into(), p("no-such-dir/opened")),
        ("GATE_OPENED_GID".into(), "0".into()),
        ("PORTCULLIS_DOMAIN".into(), DOMAIN.into()),
        ("GATE_VPN_FILE".into(), p("vpn.json")),
        ("GATE_IMPERSONATION_FILE".into(), p("impersonation.json")),
        ("GATE_CRL_STATE_FILE".into(), p("crl-order.json")),
    ];
    let names: Vec<OsString> = env.iter().map(|(k, _)| OsString::from(k)).collect();
    let get = |name: &str| {
        env.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| OsString::from(v))
    };
    let cfg = Config::from_env(&get, &names).unwrap();
    let log: LogSink = Arc::new(|_l: String| {});
    let mut st = State::new(cfg, Metrics::new(), log).unwrap();
    st.crl = Some(Arc::new(ready_cache(&[
        &p("yubikey-ca.crt"),
        &p("browser-ca.crt"),
    ])));
    st
});

pub const POLICY: &str = r#"{"version": 7,
 "methods": ["password", "totp", "passkey_device", "passkey_synced", "security_key", "yubikey_cert", "browser_cert"],
 "templates": {"standard": {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]}, {"op": "any", "items": ["yubikey_cert"]}]},
               "strong": {"op": "any", "items": ["security_key", "yubikey_cert"]},
               "basic": {"op": "any", "items": ["password", "passkey_synced", "browser_cert"]},
               "both": {"op": "all", "items": ["password", "totp"]}},
 "default": "standard",
 "hosts": {"grafana.example.com": "strong", "cloud.example.com": "basic", "files.example.com": "both",
           "vpnapp.example.com": "standard", "grafana.team-b.example.org": "strong"},
 "core": {"directory.example.com": "standard", "hub.example.com": "strong", "metrics.example.com": "standard",
          "people.example.com": "strong", "example.com": "standard", "traefik.example.com": "standard"},
 "people": {"alice": ["security_key", "yubikey_cert"], "bob": ["password"]},
 "add_stronger": true,
 "extra_domains": ["team-b.example.org"],
 "path_groups": {"grafana.example.com": [{"prefix": "/admin", "group": "admin_g"}, {"prefix": "/x", "group": "__portcullis_deny__"}]},
 "expiring": [{"user": "bob", "group": "users_grafana", "at": "2025-06-01T00:00:00Z"}],
 "public_paths": {"cloud.example.com": {"paths": [{"path": "/s/{token}", "match": "prefix"}, {"path": "/dist", "match": "static"}],
     "token_pattern": "^[A-Za-z0-9-]{1,32}$", "static_extensions": ["css", "js"],
     "credential_headers": ["X-Api-Key"], "credential_cookies": ["nc_token"], "credential_query": ["auth_token"]}},
 "vpn": {"hosts": {"vpnapp.example.com": {"via": ["*"], "public_links": false}}, "server_mode": false, "admin_only": false,
         "public_enrol": true, "devices_file": "vpn.json"}}"#;

/// tests/common's `ready_cache`: both CAs' full and delta lists accepted
/// at NOW (fresh until 2099), revoking nothing.
fn ready_cache(ca_files: &[&str]) -> group_gate::crl::CrlCache {
    use group_gate::crl::{CrlCache, SourceState};
    let cas = group_gate::certs::CaFiles::new();
    let mut fulls = Vec::new();
    let mut deltas = Vec::new();
    let mut states = Vec::new();
    for (i, path) in ca_files.iter().enumerate() {
        let ca = cas.ca_certificate(path, &mut |l| panic!("{l}")).unwrap();
        states.push(SourceState {
            issuer: Some(ca.subject().unwrap().clone()),
            last_success: NOW,
            next_update: Some(4_102_444_799.0),
            ca_key: Some(group_gate::x509::crl_key_id(&ca).unwrap()),
            ..SourceState::default()
        });
        fulls.push(format!("http://127.0.0.1:9/v1/ca{i}/crl"));
        deltas.push(format!("http://127.0.0.1:9/v1/ca{i}/crl/delta"));
    }
    let mut all = states.clone();
    all.extend(states);
    CrlCache::new(&fulls, 60.0, &deltas).with_states(all)
}

static DECIDED: AtomicUsize = AtomicUsize::new(0);

/// A request hyper (httparse 1.10) can hand to the gate: the target's
/// bytes `!`..=0x7e or 0x80.., every header name a token, every value's
/// bytes TAB, SP..=0x7e or 0x80.. (no other control byte, no DEL).
fn on_the_wire(req: &GateRequest) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let target = req.path.chars().all(|c| {
        let c = u32::from(c);
        (0x21..=0x7e).contains(&c) || (0x80..=0xff).contains(&c)
    });
    target
        && !req.path.is_empty()
        && req.headers.iter().all(|(k, v)| {
            !k.is_empty()
                && k.bytes().all(token)
                && v.iter()
                    .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
        })
}

/// One forward-auth request: the first line is `METHOD target`, the rest
/// `Name: value` header lines (values as raw bytes), decided on the fixed
/// gate at NOW.
pub fn decide_request(data: &[u8]) {
    let (first, rest) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    let first = text(first);
    let (method, path) = first.split_once(' ').unwrap_or(("GET", first.as_str()));
    let headers: Vec<(String, Vec<u8>)> = rest
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| match l.windows(2).position(|w| w == b": ") {
            Some(i) => (text(&l[..i]), l[i + 2..].to_vec()),
            None => (text(l), Vec::new()),
        })
        .collect();
    let req = GateRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
    };
    let d = decide(&req, &GATE, NOW);
    if req.method == "GET" && on_the_wire(&req) {
        // No header injection: a header the gate builds must be sendable.
        // decide() would turn one that isn't into a silent 500 (header_check,
        // fail closed), so the invariant looks at do_get's own answer: a
        // reflected CR / LF / NUL / non-token name is the finding, the 500
        // only hides it. Only for requests hyper can deliver: a request
        // byte httparse refuses never reaches decide (400), and the gate
        // reflects header values by design.
        if let Ok(raw) = Handler::new(&req, &GATE, NOW).do_get() {
            let shown = format!("{raw:?}");
            assert!(
                header_check(raw).is_some(),
                "an unsendable header (decide answers 500): {shown}"
            );
        }
    }
    if let Decision::Allow { .. } = &d {
        // The gate's own paths (not the portal / public guard / pages):
        // never an allow without the session's username.
        let endpoint = gate_path(path).map(|p| endpoint_for(&p)).unwrap_or("gate");
        if endpoint == "gate" {
            let user = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("X-Auth-Request-Preferred-Username"))
                .map(|(_, v)| v.as_slice())
                .unwrap_or_default();
            assert!(!user.is_empty(), "allowed without a username: {req:?}");
        }
    }
    // Every metric series is a fixed name × fixed labels: the count can't
    // grow with what requests carry (a memory DoS on /metrics).
    if DECIDED.fetch_add(1, Ordering::Relaxed).is_multiple_of(512) {
        let lines = GATE.render_metrics().lines().count();
        assert!(
            lines < 400,
            "{lines} /metrics lines: a label follows the input"
        );
    }
}
