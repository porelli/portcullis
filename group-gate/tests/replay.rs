//! Every request tests/test_group_gate.py sent to the Python gate,
//! replayed through `handler::decide` (Task 14 Step 1).
//!
//! `tests/vectors/requests.json` was written by
//! `tests/gate_diff/record_requests.py` (deleted with the Python gate and
//! its suite in plan Task 20: the file is fixed now). It ran the whole Python suite with
//! `Handler.do_GET` wrapped and records, for each request in the order it was
//! handled:
//! - the request;
//! - the state it saw: the files, the CRL cache, the core VPN mode and the
//!   test's cache clears;
//! - Python's answer, the lines it printed and the counters it moved.
//!
//! This test rebuilds that state on one `State`, in the same order (the
//! Python globals persist across tests, so the Rust state does too). For
//! each request it compares the status, the headers (minus `Date` /
//! `Server`), the body's sha256, the log lines and the counter deltas.
//! For `/metrics` requests it also compares the gauge lines.
//!
//! The only differences allowed are the deny-side classes in `ALLOWED`: Rust
//! denies and Python allowed. None of them is in the suite today, so the list
//! is empty.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use group_gate::certs::{CaFiles, CaPaths};
use group_gate::config::{Config, VpnMode};
use group_gate::crl::{CrlCache, SourceState};
use group_gate::decision::{Decision, GateRequest};
use group_gate::handler::{decide, State};
use group_gate::impersonation::ImpersonationLoader;
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::policy::{HostKind, PolicyLoader, PolicyState};
use group_gate::vpn::VpnGate;
use group_gate::x509::crl_key_id;
use num_bigint::BigInt;
use serde_json::Value;
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// (Python test, why): requests where Rust may deny although Python allowed.
const ALLOWED: &[(&str, &str)] = &[];

/// The files the gate reads, as record_requests.py's FILE_KEYS, and where
/// the replay keeps them.
const FILES: &[(&str, &str, &str)] = &[
    ("policy", "GATE_POLICY_FILE", "policy.json"),
    ("portal", "GATE_PORTAL_FILE", "portal-apps.json"),
    ("attributes", "GATE_ATTRIBUTES_FILE", "user-attributes.json"),
    ("vpn", "GATE_VPN_FILE", "vpn.json"),
    (
        "impersonation",
        "GATE_IMPERSONATION_FILE",
        "impersonation.json",
    ),
    ("yubikey_ca", "GATE_YUBIKEY_CA_FILE", "yubikey-ca.crt"),
    ("browser_ca", "GATE_BROWSER_CA_FILE", "browser-ca.crt"),
    ("revoked", "GATE_REVOKED_FILE", "revoked-serials.txt"),
];

/// Counter families another thread moves (the opened log's writer, the CRL
/// refresh): their deltas aren't the request's.
const NOT_PER_REQUEST: &[&str] = &[
    "group_gate_opened_log_failures_total",
    "group_gate_crl_fetch_failures_total",
];

const GAUGES: &[&str] = &[
    "group_gate_crl_enabled",
    "group_gate_crl_last_success_timestamp_seconds",
    "group_gate_crl_next_update_timestamp_seconds",
    "group_gate_crl_revoked_serials",
    "group_gate_revoked_file_serials",
];

fn b64decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64"),
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut v = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            v |= val(c) << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((v >> (16 - 8 * i)) as u8);
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn latin1(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("latin-1"))
        .collect()
}

// ── the recorded CRL cache ────────────────────────────────────────────

/// A cache in the recorded state (`ReadyCrl` or a real `CrlCache`): the
/// recorded serials, oldest success and earliest nextUpdate on one list
/// bound to no CA, plus a fresh full and delta list of each CA the record
/// says was ready (`crl_ready(method)`), bound to that CA's current file.
fn crl_from(snap: &Value, now: f64, ca_paths: &CaPaths) -> Option<Arc<CrlCache>> {
    if snap.is_null() {
        return None;
    }
    let serials: HashSet<BigInt> = snap["serials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| BigInt::parse_bytes(s.as_str().unwrap().as_bytes(), 16).unwrap())
        .collect();
    let last = snap["last_success"].as_f64().unwrap();
    let next = snap["next_update"].as_f64();
    let rest = SourceState {
        serials: Arc::new(serials),
        last_success: last,
        next_update: next,
        ..SourceState::default()
    };
    let mut bound_states: Vec<SourceState> = Vec::new();
    let mut urls = vec!["http://127.0.0.1:9/v1/rest/crl".to_string()];
    let mut deltas = Vec::new();
    // Its own CaFiles: the gate's cache (and its once-per-change log) stays
    // as the requests leave it.
    let cas = CaFiles::new();
    for (key, path) in [
        ("ready_yubikey", &ca_paths.yubikey),
        ("ready_browser", &ca_paths.browser),
    ] {
        if !snap[key].as_bool().unwrap() {
            continue;
        }
        let Some(ca) = cas.ca_certificate(path, &mut |_| {}) else {
            continue; // ReadyCrl says ready with no CA: no certificate of it counts anyway
        };
        let (Some(ca_key), Ok(subject)) = (crl_key_id(&ca), ca.subject()) else {
            panic!("a ready CA this gate doesn't read for CRLs: {path}");
        };
        let bound = SourceState {
            issuer: Some(subject.clone()),
            last_success: if last > 0.0 { last } else { 1.0 },
            // The earliest nextUpdate stays the recorded one.
            next_update: Some(if next.is_some() { 4.0e12 } else { now }),
            ca_key: Some(ca_key),
            ..SourceState::default()
        };
        urls.push(format!("http://127.0.0.1:9/v1/{key}/crl"));
        deltas.push(format!("http://127.0.0.1:9/v1/{key}/crl/delta"));
        bound_states.push(bound);
    }
    // Source order: every delta first, then the full lists.
    let mut all = bound_states.clone();
    all.push(rest);
    all.extend(bound_states);
    let cache = CrlCache::new(&urls, 60.0, &deltas).with_states(all);
    Some(Arc::new(cache))
}

/// The suite's `ReadyCrl` stub is ready for any CA, even none (a missing
/// CA file); a real `CrlCache.ready_for(None)` is False. Its
/// PRESENT-CERTIFICATE `crl_ready=True` for a method whose CA file is
/// missing is the stub's, not the gate's: read as the real cache's False.
fn stub_ready(rec: &Value, line: String) -> String {
    if rec["crl"]["stub"] != Value::Bool(true) || !line.contains("PRESENT-CERTIFICATE") {
        return line;
    }
    for (method, file) in [
        ("yubikey_cert", "yubikey_ca"),
        ("browser_cert", "browser_ca"),
    ] {
        if line.contains(&format!(" method={method} "))
            && rec["files"][file]["kind"] != "file"
            && line.ends_with(" crl_ready=True")
        {
            return format!("{}False", line.trim_end_matches("True"));
        }
    }
    line
}

// ── the replay ────────────────────────────────────────────────────────

struct Replay {
    dir: PathBuf,
    st: State,
    logs: Arc<Mutex<Vec<String>>>,
    contents: HashMap<String, Vec<u8>>,
    /// Per file: (kind, identity, content sha).
    idents: HashMap<&'static str, (Value, Value, Value)>,
    crl: Value,
    crl_cas: (Value, Value),
    vpn: (String, bool),
    imp_clears: u64,
    vpn_warned_clears: u64,
    /// The VPN-mode warnings given since the test last cleared the set.
    vpn_warned: Vec<String>,
}

fn vpn_mode(s: &str) -> VpnMode {
    match s {
        "apps" => VpnMode::Apps,
        "admin" => VpnMode::Admin,
        "server" => VpnMode::Server,
        _ => panic!("vpn mode {s}"),
    }
}

impl Replay {
    fn new(contents: HashMap<String, Vec<u8>>) -> Replay {
        let dir = std::env::temp_dir().join(format!("gg-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let mut env: Vec<(String, String)> = vec![
            (
                "GATE_MAP_FILE".into(),
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("group-gate-map.conf")
                    .to_str()
                    .unwrap()
                    .into(),
            ),
            ("GATE_OPENED_DIR".into(), p("opened")),
            (
                "GATE_OPENED_GID".into(),
                rustix::process::getgid().as_raw().to_string(),
            ),
            ("PORTCULLIS_DOMAIN".into(), "example.com".into()),
        ];
        for (_, var, name) in FILES {
            env.push(((*var).into(), p(name)));
        }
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
        let st = State::new(cfg, Metrics::new(), log).unwrap();
        Replay {
            dir,
            st,
            logs,
            contents,
            idents: HashMap::new(),
            crl: Value::String("unset".into()),
            crl_cas: (Value::Null, Value::Null),
            vpn: ("apps".into(), true),
            imp_clears: 0,
            vpn_warned_clears: 0,
            vpn_warned: Vec::new(),
        }
    }

    fn path(&self, key: &str) -> PathBuf {
        let (_, _, name) = FILES.iter().find(|(k, _, _)| *k == key).unwrap();
        self.dir.join(name)
    }

    fn clear(path: &Path) {
        if path.is_dir() {
            std::fs::remove_dir_all(path).unwrap();
        } else if std::fs::symlink_metadata(path).is_ok() {
            std::fs::remove_file(path).unwrap();
        }
    }

    /// The recorded file, written only when its identity changed (the
    /// gates' caches key on inode / mtime / size, as the Python ones).
    fn apply_file(&mut self, key: &'static str, snap: &Value) {
        use std::os::unix::fs::PermissionsExt;
        let state = (
            snap["kind"].clone(),
            snap["ident"].clone(),
            snap["sha"].clone(),
        );
        let path = self.path(key);
        let mtime = |s: &Value| {
            SystemTime::UNIX_EPOCH + Duration::from_nanos(s["mtime_ns"].as_u64().unwrap())
        };
        if let Some(old) = self.idents.get(key) {
            if *old == state {
                return;
            }
            // chmod in place: the same inode / mtime / size (the caches
            // don't see it, as in Python).
            let kinds = (old.0.as_str().unwrap_or(""), snap["kind"].as_str().unwrap());
            if old.1 == snap["ident"] {
                let mode = match kinds {
                    ("file", "unreadable") => Some(0o000),
                    ("unreadable", "file") => Some(0o644),
                    _ => None,
                };
                if let Some(mode) = mode {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                    self.idents.insert(key, state);
                    return;
                }
                // New content under the same identity: the recording
                // host's mtime granularity (4 ms on the production image's
                // overlayfs) let a same-size rewrite keep inode / mtime /
                // size. Rewritten in place, so the caches keyed on them
                // keep their entry (as Python's did) and uncached readers
                // (portal-apps.json) see the new bytes (as Python's did).
                if kinds == ("file", "file") && old.2 != snap["sha"] {
                    let data = &self.contents[snap["sha"].as_str().unwrap()];
                    std::fs::write(&path, data).unwrap();
                    let f = std::fs::File::options().write(true).open(&path).unwrap();
                    f.set_modified(mtime(snap)).unwrap();
                    drop(f);
                    self.idents.insert(key, state);
                    return;
                }
            }
        }
        self.idents.insert(key, state);
        let tmp = self.dir.join(format!(".{key}.tmp"));
        match snap["kind"].as_str().unwrap() {
            "missing" => Self::clear(&path),
            "dir" => {
                Self::clear(&path);
                std::fs::create_dir(&path).unwrap();
            }
            "file" => {
                let data = &self.contents[snap["sha"].as_str().unwrap()];
                std::fs::write(&tmp, data).unwrap();
                let f = std::fs::File::options().write(true).open(&tmp).unwrap();
                f.set_modified(mtime(snap)).unwrap();
                drop(f);
                Self::clear(&path);
                std::fs::rename(&tmp, &path).unwrap();
            }
            "unreadable" => {
                std::fs::write(&tmp, b"").unwrap();
                let f = std::fs::File::options().write(true).open(&tmp).unwrap();
                f.set_modified(mtime(snap)).unwrap();
                drop(f);
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o000)).unwrap();
                Self::clear(&path);
                std::fs::rename(&tmp, &path).unwrap();
            }
            other => panic!("file kind {other}"),
        }
    }

    fn apply_state(&mut self, rec: &Value, now: f64) {
        for (key, _, _) in FILES {
            self.apply_file(key, &rec["files"][*key]);
        }
        // Rebuilt whenever the record or a CA file changes (a list is
        // bound to its CA's current key).
        let cas = (
            rec["files"]["yubikey_ca"].clone(),
            rec["files"]["browser_ca"].clone(),
        );
        if rec["crl"] != self.crl || cas != self.crl_cas {
            self.crl = rec["crl"].clone();
            self.crl_cas = cas;
            self.st.crl = crl_from(&rec["crl"], now, &self.st.ca_paths);
        }
        let vpn = (
            rec["vpn_mode"].as_str().unwrap().to_string(),
            rec["vpn_public_enrol"].as_bool().unwrap(),
        );
        let warned = rec["vpn_warned_clears"].as_u64().unwrap();
        if vpn != self.vpn || warned != self.vpn_warned_clears {
            if warned != self.vpn_warned_clears {
                self.vpn_warned.clear();
            }
            self.vpn = vpn;
            self.vpn_warned_clears = warned;
            let mode = vpn_mode(&self.vpn.0);
            self.st.cfg.vpn_mode = mode;
            self.st.cfg.vpn_public_enrol = self.vpn.1;
            self.st.vpn_gate = VpnGate::new("example.com", mode, self.vpn.1);
            // `_VPN_MODE_WARNED` outlives a mode change in Python.
            for line in std::mem::take(&mut self.vpn_warned) {
                self.warm(&line, now);
            }
        }
        let imp = rec["imp_clears"].as_u64().unwrap();
        if imp != self.imp_clears {
            self.imp_clears = imp;
            self.st.impersonation =
                ImpersonationLoader::new(self.path("impersonation").to_str().unwrap());
        }
    }

    /// A test called a gate function itself and it printed `line`: warm
    /// the cache that printed it, as that call did in Python.
    fn warm(&mut self, line: &str, now: f64) {
        let quiet = &mut |_: String| {};
        if line.contains("{impersonation}") {
            self.st.impersonation.load_impersonation_file(now, quiet);
        } else if let Some(rest) = line.strip_prefix("group-gate: CA file {") {
            // Only the two configured files (a test's own CA paths aren't
            // the gate's).
            let key = rest.split('}').next().unwrap();
            if key == "yubikey_ca" || key == "browser_ca" {
                let path = self.path(key);
                self.st.cas.ca_certificate(path.to_str().unwrap(), quiet);
            }
        } else if let Some(rest) = line.strip_prefix("group-gate: WARNING: the policy's VPN mode (")
        {
            // `_vpn_required(pol, core host)` with a policy of that mode.
            let (mode, rest) = rest.split_once(", public enrolment ").unwrap();
            let enrol = rest.starts_with("on");
            let mut doc: Value =
                serde_json::from_slice(&std::fs::read(self.path("policy")).unwrap()).unwrap();
            doc["vpn"]["server_mode"] = Value::Bool(mode == "server");
            doc["vpn"]["admin_only"] = Value::Bool(mode == "admin");
            doc["vpn"]["public_enrol"] = Value::Bool(enrol);
            let p = self.dir.join(".warm-policy.json");
            std::fs::write(&p, serde_json::to_vec(&doc).unwrap()).unwrap();
            let loader = PolicyLoader::new(p.to_str().unwrap(), "example.com");
            let PolicyState::Ready(policy) = loader.load() else {
                panic!("warm-up policy invalid");
            };
            self.st.vpn_gate.vpn_required(
                &policy,
                "hub.example.com",
                Some(HostKind::Core),
                "/",
                quiet,
            );
            self.vpn_warned.push(line.to_string());
        }
    }

    /// Paths as record_requests.py's `normalise` writes them.
    fn normalise(&self, text: &str) -> String {
        let mut paths: Vec<(String, String)> = FILES
            .iter()
            .map(|(k, _, _)| {
                (
                    self.path(k).to_str().unwrap().to_string(),
                    format!("{{{k}}}"),
                )
            })
            .collect();
        paths.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let mut text = text.to_string();
        for (p, k) in paths {
            text = text.replace(&p, &k);
        }
        text.replace(self.dir.to_str().unwrap(), "{TMP}")
    }
}

/// Python prints sets in hash order, Rust sorted: compare `{'a', 'b'}`
/// literals as sets.
fn canon_sets(line: &str) -> String {
    let re = regex::Regex::new(r"\{('[^'{}]*'(?:, '[^'{}]*')*)\}").unwrap();
    re.replace_all(line, |c: &regex::Captures| {
        let mut items: Vec<&str> = c[1].split(", ").collect();
        items.sort_unstable();
        format!("{{{}}}", items.join(", "))
    })
    .into_owned()
}

fn family(series: &str) -> &str {
    series.split(['{', ' ']).next().unwrap()
}

fn counters(text: &str) -> BTreeMap<String, f64> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| {
            let (series, v) = l.rsplit_once(' ')?;
            (!GAUGES.contains(&family(series)))
                .then(|| (series.to_string(), v.parse::<f64>().unwrap()))
        })
        .collect()
}

fn fmt_value(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v:?}")
    }
}

fn gauge_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.starts_with('#') && GAUGES.contains(&family(l)))
        .map(String::from)
        .collect()
}

fn answer(d: Decision) -> (u16, Vec<(String, String)>, Vec<u8>, bool) {
    match d {
        Decision::Allow { headers } => (200, headers, Vec::new(), false),
        Decision::Page {
            status,
            headers,
            body,
        } => (status, headers, body.into_bytes(), false),
        Decision::Plain {
            status,
            content_type,
            body,
        } => (
            status,
            vec![("Content-Type".into(), content_type)],
            body,
            false,
        ),
        Decision::Internal { .. } => (500, Vec::new(), Vec::new(), true),
    }
}

fn is_background_log(line: &str) -> bool {
    line.starts_with("group-gate: opened log")
}

#[test]
fn python_suite_requests_replay() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/requests.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let contents: HashMap<String, Vec<u8>> = doc["contents"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), b64decode(v.as_str().unwrap())))
        .collect();
    let mut r = Replay::new(contents);
    let mut problems: Vec<String> = Vec::new();
    let mut per_test: BTreeMap<String, usize> = BTreeMap::new();
    let mut unreachable_requests = 0usize;
    let requests = doc["requests"].as_array().unwrap();
    for (i, rec) in requests.iter().enumerate() {
        let test = format!(
            "{}.{}",
            rec["test"][0].as_str().unwrap(),
            rec["test"][1].as_str().unwrap()
        );
        let now = rec["now"].as_f64().unwrap();
        if !rec["domain_ok"].as_bool().unwrap() {
            // DOMAIN_OK patched off: Rust refuses to start with that
            // domain (config tests), so no request of it can reach Rust.
            assert!(rec["domain"].as_str().unwrap().is_empty());
            unreachable_requests += 1;
            continue;
        }
        r.apply_state(rec, now);
        if rec.get("event").is_some() {
            for line in rec["lines"].as_array().unwrap() {
                r.warm(line.as_str().unwrap(), now);
            }
            r.logs.lock().unwrap().clear();
            continue;
        }
        *per_test.entry(test.clone()).or_default() += 1;
        let req = GateRequest {
            method: "GET".into(),
            path: rec["path"].as_str().unwrap().into(),
            headers: rec["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    (
                        h[0].as_str().unwrap().to_string(),
                        latin1(h[1].as_str().unwrap()),
                    )
                })
                .collect(),
        };
        let before = counters(&r.st.render_metrics());
        r.logs.lock().unwrap().clear();
        let d = decide(&req, &r.st, now);
        let rendered = r.st.render_metrics();
        let after = counters(&rendered);
        let logs: Vec<String> = r
            .logs
            .lock()
            .unwrap()
            .drain(..)
            .filter(|l| !is_background_log(l))
            .map(|l| canon_sets(&r.normalise(&l)))
            .collect();
        r.vpn_warned.extend(
            logs.iter()
                .filter(|l| l.starts_with("group-gate: WARNING: the policy's VPN mode ("))
                .cloned(),
        );
        let (status, headers, body, internal) = answer(d);
        let mut diff: Vec<String> = Vec::new();
        if let Some(raised) = rec.get("raised") {
            if !internal {
                diff.push(format!("Python raised {raised}, Rust answered {status}"));
            }
        } else {
            let py_status = rec["status"].as_u64().unwrap() as u16;
            if internal || status != py_status {
                diff.push(format!(
                    "status py {py_status} rust {status} (internal {internal})"
                ));
            }
            let py_headers: Vec<(String, String)> = rec["resp_headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
                .filter(|(k, _): &(String, String)| {
                    !["date", "server", "connection", "content-length"]
                        .contains(&k.to_ascii_lowercase().as_str())
                })
                .collect();
            if py_headers != headers {
                diff.push(format!("headers py {py_headers:?} rust {headers:?}"));
            }
            if sha256_hex(&body) != rec["body_sha"].as_str().unwrap() {
                let rust = String::from_utf8_lossy(&body);
                if req.path.starts_with("/metrics") {
                    let py = rec["body"].as_str().unwrap();
                    if gauge_lines(py) != gauge_lines(&r.normalise(&rust)) {
                        diff.push(format!(
                            "gauges py {:?} rust {:?}",
                            gauge_lines(py),
                            gauge_lines(&rust)
                        ));
                    }
                } else {
                    diff.push(format!(
                        "body py len {} {:?} rust len {} {:?}",
                        rec["body_len"],
                        rec.get("body").map(|b| b.as_str().unwrap_or_default()),
                        body.len(),
                        rust.chars().take(400).collect::<String>()
                    ));
                }
            }
        }
        let py_logs: Vec<String> = rec["logs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| canon_sets(l.as_str().unwrap()))
            .filter(|l| !is_background_log(l))
            .map(|l| stub_ready(rec, l))
            .collect();
        if py_logs != logs {
            diff.push(format!("logs py {py_logs:?} rust {logs:?}"));
        }
        let py_metrics: BTreeSet<String> = rec["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_string())
            .filter(|m| !NOT_PER_REQUEST.contains(&family(m)))
            .collect();
        let rust_metrics: BTreeSet<String> = after
            .iter()
            .filter(|(k, v)| before.get(*k).copied().unwrap_or(0.0) != **v)
            .filter(|(k, _)| !NOT_PER_REQUEST.contains(&family(k)))
            .map(|(k, v)| {
                format!(
                    "{k} {}",
                    fmt_value(v - before.get(k).copied().unwrap_or(0.0))
                )
            })
            .collect();
        if py_metrics != rust_metrics {
            diff.push(format!("metrics py {py_metrics:?} rust {rust_metrics:?}"));
        }
        if !diff.is_empty() {
            let allowed = ALLOWED.iter().any(|(t, _)| *t == test)
                && status == 403
                && rec["status"].as_u64() == Some(200);
            if !allowed {
                problems.push(format!(
                    "#{i} {test} GET {}\n    {}",
                    req.path,
                    diff.join("\n    ")
                ));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&r.dir);
    let replayed: usize = per_test.values().sum();
    eprintln!(
        "replayed {replayed} requests from {} tests ({unreachable_requests} with no domain: Rust refuses to start)",
        per_test.len()
    );
    assert!(replayed > 3000, "too few requests replayed");
    if !problems.is_empty() {
        let shown: Vec<&String> = problems.iter().take(40).collect();
        panic!(
            "{} of {} requests differ:\n{}",
            problems.len(),
            requests.len(),
            shown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
