//! CrlVerifyTest (PR #165: CRL authenticity, order, the order state file)
//! against the real Python: `certs.json` `crl_refresh` holds scenarios the
//! oracle (`tests/gate_diff/oracle_certs.py` `crl_refresh_scenarios`) ran
//! through group-gate.py's `CrlCache` with a fake `_CRL_OPENER` and a frozen
//! clock, one per CrlVerifyTest test (same name) plus the Task 9b brief's
//! cases. Each step is re-run here on a `CrlCache`:
//!
//! - `cas`: the two CA files rewritten (or emptied / missing);
//! - `state_file`: a state file prepared (bytes, a directory, a symlink);
//! - `new`: a cache built with its state file: the log lines, each list's
//!   loaded order, or Python's crash at import = this gate refusing to start;
//! - `refresh`: every list fetched (the answers `_CRL_OPENER` gave), then
//!   the state saved: the result, the log lines, every list's state, the
//!   failure counter, the state file's bytes and mode;
//! - `ready`: `ready_for` of each CA file (and the diagnostic `ready`);
//! - `coverage`: `crl_coverage_problems`.
//!
//! `deny_side` scenarios are PORTING.md's Task 9b deny-side classes (a list
//! or state Python reads that this gate refuses): there only "Rust never
//! counts a CA Python doesn't" is checked, and that Rust does differ.
//!
//! `mutations`: seeded byte mutations of signed CRLs, each a fresh list's
//! first fetch: a list Python refuses never counts here; one it accepts
//! loads with the same serials or is refused Rust-only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::string_slice
)]

mod common;

use common::b64decode;
use group_gate::certs::{CaFiles, CaPaths};
use group_gate::crl::{crl_coverage_problems, Cas, CrlCache, FetchError, SourceState};
use group_gate::metrics::{Gauges, Metrics};
use group_gate::pyfmt::py_float_repr;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};

fn vectors() -> &'static Value {
    static V: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!("vectors/certs.json")).unwrap();
        v["crl_refresh"].clone()
    })
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn lines(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|l| normalise(s(l)))
        .collect()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("gg-t9b-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_str().unwrap().to_string()
}

fn failures(metrics: &Metrics) -> f64 {
    let text = metrics.render(&Gauges {
        crl: None,
        revoked_file_serials: None,
    });
    text.lines()
        .find_map(|l| l.strip_prefix("group_gate_crl_fetch_failures_total "))
        .map_or(0.0, |v| v.parse().unwrap())
}

/// `pem("CERTIFICATE", der)` as the oracle wrote it (base64.encodebytes).
fn pem_of(b64: &str) -> Vec<u8> {
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    let chars: Vec<char> = b64.chars().collect();
    for chunk in chars.chunks(76) {
        out.extend(chunk);
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out.into_bytes()
}

fn hex(n: &num_bigint::BigInt) -> String {
    n.to_str_radix(16)
}

/// A source's state as the oracle's `_src_snap` writes it.
fn snap(url: &str, delta: bool, st: &SourceState) -> Value {
    let mut serials: Vec<String> = st.serials.iter().map(hex).collect();
    serials.sort();
    json!({
        "url": url,
        "delta": delta,
        "serials": serials,
        "issuer": st.issuer.as_ref().map(|i| i.rfc4514_string()),
        "issuer_text": st.issuer_text,
        "number": st.number.as_ref().map(|n| n.to_str_radix(16)),
        "this_update": st.this_update.map(py_float_repr),
        "ca_key": st.ca_key.map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        "last_success": py_float_repr(st.last_success),
        "next_update": st.next_update.map(py_float_repr),
        "last_error": st.last_error,
    })
}

fn snaps(cache: &CrlCache) -> Vec<Value> {
    cache
        .sources()
        .iter()
        .zip(cache.states())
        .map(|(src, st)| snap(&src.url, src.delta, &st))
        .collect()
}

/// The fd number of `os.fdopen`'s IsADirectoryError differs per process.
/// The vectors come from the production image (Python on musl): ELOOP is
/// `[Errno 40] Symbolic link loop` there, which the production Rust build
/// (static musl) prints the same; this test's host libc may say it
/// otherwise (glibc's text, macOS's errno 62), so the image's text becomes
/// the host's.
fn host_eloop() -> String {
    let raw = rustix::io::Errno::LOOP.raw_os_error();
    let text = std::io::Error::from_raw_os_error(raw).to_string();
    let msg = text
        .rsplit_once(" (os error")
        .map_or(text.as_str(), |(m, _)| m);
    format!("[Errno {raw}] {msg}")
}

fn normalise(line: &str) -> String {
    const AT: &str = "Is a directory: ";
    let line = &line.replace("[Errno 40] Symbolic link loop", &host_eloop());
    match line.find(AT) {
        Some(i) => {
            let head = &line[..i + AT.len()];
            let rest = line[head.len()..].trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{head}{{FD}}{rest}")
        }
        None => line.to_string(),
    }
}

struct Run {
    dir: String,
    cas: CaFiles,
    paths: CaPaths,
    cache: Option<CrlCache>,
    /// The last `new` step's state file (relative), if any.
    state: Option<String>,
    metrics: Metrics,
    base: String,
    /// deny_side: Rust differed from Python somewhere.
    differed: bool,
}

impl Run {
    fn new() -> Run {
        let dir = temp_dir();
        Run {
            paths: CaPaths {
                yubikey: format!("{dir}/yubikey-ca.pem"),
                browser: format!("{dir}/browser-ca.pem"),
            },
            dir,
            cas: CaFiles::new(),
            cache: None,
            state: None,
            metrics: Metrics::new(),
            base: s(&vectors()["base"]).to_string(),
            differed: false,
        }
    }

    fn cas(&self) -> Cas<'_> {
        Cas {
            cas: &self.cas,
            paths: &self.paths,
        }
    }

    fn norm(&self, line: &str) -> String {
        normalise(&line.replace(&self.dir, "{DIR}"))
    }

    fn set_cas(&mut self, step: &Value) {
        for which in ["yubikey", "browser"] {
            let ca = s(&step[which]);
            let path = if ca == "missing" {
                format!("{}/nope.crt", self.dir)
            } else {
                format!("{}/{which}-ca.pem", self.dir)
            };
            if ca != "missing" {
                let data = if ca == "empty" {
                    Vec::new()
                } else {
                    pem_of(s(&vectors()["cas"][ca]))
                };
                let tmp = format!("{path}.tmp");
                std::fs::write(&tmp, data).unwrap();
                std::fs::rename(&tmp, &path).unwrap();
            }
            if which == "yubikey" {
                self.paths.yubikey = path;
            } else {
                self.paths.browser = path;
            }
        }
    }

    fn state_file(&self, step: &Value) {
        let path = format!("{}/{}", self.dir, s(&step["path"]));
        std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        let mut data = Vec::new();
        for seg in step["data"].as_array().unwrap() {
            let bytes = b64decode(s(&seg[0]));
            for _ in 0..seg[1].as_u64().unwrap() {
                data.extend_from_slice(&bytes);
            }
        }
        match s(&step["kind"]) {
            "bytes" => std::fs::write(&path, data).unwrap(),
            "dir" => std::fs::create_dir(&path).unwrap(),
            "symlink" => std::os::unix::fs::symlink(
                format!("{}/{}", self.dir, String::from_utf8(data).unwrap()),
                &path,
            )
            .unwrap(),
            k => panic!("state_file kind {k}"),
        }
    }

    fn new_cache(&mut self, step: &Value, deny_side: bool, what: &str) {
        let urls = |k: &str| -> Vec<String> {
            step[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| format!("{}{}", self.base, s(u)))
                .collect()
        };
        self.state = step["state"].as_str().map(str::to_string);
        let state = self
            .state
            .as_ref()
            .map_or(String::new(), |p| format!("{}/{p}", self.dir));
        let mut logs = Vec::new();
        let got =
            CrlCache::with_state_file(&urls("full"), 60.0, &urls("delta"), &state, &mut |l| {
                logs.push(l)
            });
        let logs: Vec<String> = logs.iter().map(|l| self.norm(l)).collect();
        self.cache = None;
        let cache = match (got, step.get("crash")) {
            (Err(_), Some(_)) => return,
            (Err(e), None) => {
                assert!(
                    deny_side,
                    "{what}: Rust refuses to start ({e}); Python reads the state"
                );
                self.differed = true;
                return;
            }
            (Ok(_), Some(c)) => panic!("{what}: Python dies at import ({c}); Rust starts"),
            (Ok(cache), None) => cache,
        };
        if !deny_side {
            assert_eq!(logs, lines(&step["logs"]), "{what}: logs");
            assert_eq!(
                snaps(&cache),
                *step["sources"].as_array().unwrap(),
                "{what}: sources"
            );
        }
        self.cache = Some(cache);
    }

    fn refresh(&mut self, step: &Value, deny_side: bool, what: &str) {
        let Some(cache) = self.cache.as_ref() else {
            assert!(deny_side, "{what}: no cache");
            return;
        };
        let now: f64 = s(&step["now"]).parse().unwrap();
        let answers = &step["answers"];
        let before = failures(&self.metrics);
        let mut logs = Vec::new();
        let mut all = true;
        for (index, src) in cache.sources().iter().enumerate() {
            let path = &src.url[self.base.len()..];
            let fetched = match answers.get(path) {
                Some(a) if a.get("body").is_some() => {
                    Ok(b64decode(s(&vectors()["bodies"][s(&a["body"])])))
                }
                Some(a) => Err(FetchError::Shared(s(&a["error"]).to_string())),
                None => Err(FetchError::Shared(s(&step["unanswered"]).to_string())),
            };
            let ok = cache.apply(index, fetched, now, self.cas(), &self.metrics, &mut |l| {
                logs.push(l)
            });
            all = all && ok;
        }
        cache.save_state(&mut |l| logs.push(l));
        let logs: Vec<String> = logs.iter().map(|l| self.norm(l)).collect();
        if deny_side {
            if step.get("result") != Some(&Value::Bool(all)) || logs != lines(&step["logs"]) {
                self.differed = true;
            }
            return;
        }
        if let Some(c) = step.get("crash") {
            panic!("{what}: Python's refresh dies ({c}) outside a deny-side scenario");
        }
        assert_eq!(step["result"], Value::Bool(all), "{what}: result");
        assert_eq!(logs, lines(&step["logs"]), "{what}: logs");
        assert_eq!(
            snaps(cache),
            *step["sources"].as_array().unwrap(),
            "{what}: sources"
        );
        let failed = failures(&self.metrics) - before;
        assert_eq!(
            failed,
            step["failures"].as_f64().unwrap(),
            "{what}: failures"
        );
        if let Some(doc) = step.get("state_doc") {
            let path = format!("{}/{}", self.dir, self.state.as_ref().unwrap());
            match doc.as_str() {
                Some(b64) => {
                    let have = std::fs::read(&path).unwrap();
                    assert_eq!(
                        String::from_utf8_lossy(&have),
                        String::from_utf8_lossy(&b64decode(b64)),
                        "{what}: state file"
                    );
                    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                    assert_eq!(
                        format!("0o{mode:o}"),
                        s(&step["state_mode"]),
                        "{what}: mode"
                    );
                }
                None => {
                    let meta = std::fs::symlink_metadata(&path);
                    assert!(
                        meta.map_or(true, |m| !m.is_file()),
                        "{what}: a state file Python didn't write"
                    );
                }
            }
            assert_eq!(
                std::path::Path::new(&format!("{path}.tmp")).exists(),
                step["state_tmp_left"].as_bool().unwrap(),
                "{what}: temp file"
            );
        }
    }

    fn ready(&mut self, step: &Value, deny_side: bool, what: &str) {
        let Some(cache) = self.cache.as_ref() else {
            assert!(deny_side, "{what}: no cache");
            return;
        };
        let now: f64 = s(&step["now"]).parse().unwrap();
        for (key, path) in [
            ("yubikey", &self.paths.yubikey),
            ("browser", &self.paths.browser),
        ] {
            let ca = self.cas.ca_certificate(path, &mut |_| {});
            let have = cache.ready_for(ca.as_deref(), now);
            let want = step[key].as_bool().unwrap();
            if deny_side {
                assert!(
                    !have || want,
                    "{what}: Rust counts the {key} CA, Python doesn't"
                );
                self.differed |= have != want;
            } else {
                assert_eq!(have, want, "{what}: ready_for {key}");
            }
        }
        let ready = cache.ready(now);
        if deny_side {
            assert!(!ready || step["ready"].as_bool().unwrap(), "{what}: ready");
        } else {
            assert_eq!(ready, step["ready"].as_bool().unwrap(), "{what}: ready");
        }
    }

    fn coverage(&self, step: &Value, deny_side: bool, what: &str) {
        if deny_side {
            return;
        }
        let have: Vec<String> =
            crl_coverage_problems(self.cache.as_ref(), &self.cas, &self.paths, &mut |_| {})
                .iter()
                .map(|l| self.norm(l))
                .collect();
        assert_eq!(have, lines(&step["problems"]), "{what}: coverage");
    }
}

const CRL_VERIFY_TESTS: [&str; 21] = [
    "test_vault_like_lists_accepted",
    "test_forged_signature_refused",
    "test_unknown_issuer_refused",
    "test_older_crl_number_refused_equal_and_newer_accepted",
    "test_older_this_update_refused_without_numbers",
    "test_redirect_refused",
    "test_empty_or_missing_ca_file_refuses_its_lists",
    "test_list_kind_must_match",
    "test_list_keeps_its_issuer",
    "test_new_ca_key_starts_a_new_baseline",
    "test_mount_swap_at_first_fetch_only_denies",
    "test_duplicate_issuer_first_fetch_refused",
    "test_leaf_of_a_ca_without_lists_doesnt_count",
    "test_stale_list_of_one_ca_leaves_the_other",
    "test_delta_newer_than_the_full_list_keeps_the_old_delta",
    "test_delta_base_checked_against_full_lists_of_the_same_ca_key",
    "test_order_kept_across_a_restart",
    "test_order_state_written_only_after_a_list_is_accepted",
    "test_unreadable_or_corrupt_state_starts_fresh_with_one_warning",
    "test_state_write_failure_logged_once_lists_still_count",
    "test_vault_shaped_rsa_lists",
];

#[test]
fn crl_refresh_scenarios() {
    let mut names = Vec::new();
    for rec in vectors()["scenarios"].as_array().unwrap() {
        let name = s(&rec["name"]);
        let deny_side = rec["deny_side"].as_bool().unwrap();
        let mut run = Run::new();
        for (i, step) in rec["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{name} step {i} ({})", s(&step["op"]));
            match s(&step["op"]) {
                "cas" => run.set_cas(step),
                "state_file" => run.state_file(step),
                "new" => run.new_cache(step, deny_side, &what),
                "refresh" => run.refresh(step, deny_side, &what),
                "ready" => run.ready(step, deny_side, &what),
                "coverage" => run.coverage(step, deny_side, &what),
                op => panic!("{what}: op {op}"),
            }
        }
        if deny_side {
            assert!(
                run.differed,
                "{name}: a deny-side scenario Rust now reads like Python"
            );
        }
        let _ = std::fs::remove_dir_all(&run.dir);
        names.push(name.to_string());
    }
    for t in CRL_VERIFY_TESTS {
        assert!(names.iter().any(|n| n == t), "no scenario {t}");
    }
}

/// A list Python refuses never counts here; one it accepts loads with the
/// same serials, or fails Rust-only (no certificate counts then).
#[test]
fn crl_verify_mutations() {
    let mut refused = 0;
    let mut same_text = 0;
    let mut read = 0;
    for (i, m) in vectors()["mutations"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let mut run = Run::new();
        let (yk, br) = if s(&m["config"]) == "main" {
            ("yk", "br")
        } else {
            ("vault_yk", "vault_br")
        };
        run.set_cas(&json!({"yubikey": yk, "browser": br}));
        let path = s(&m["path"]);
        let url = vec![format!("{}{path}", run.base)];
        let cache = if path.ends_with("/delta") {
            CrlCache::new(&[], 60.0, &url)
        } else {
            CrlCache::new(&url, 60.0, &[])
        };
        let data = b64decode(s(&vectors()["bodies"][s(&m["body"])]));
        let ok = cache.apply(
            0,
            Ok(data),
            1_767_225_600.0,
            run.cas(),
            &run.metrics,
            &mut |_| {},
        );
        let st = &cache.states()[0];
        let mut serials: Vec<String> = st.serials.iter().map(hex).collect();
        serials.sort();
        if m["result"] == Value::Bool(true) {
            // Task 9b carry M1: a list production Python takes must never be
            // one this gate refuses (it would keep an older list: allow side).
            assert!(
                ok,
                "mutation {i}: Python reads it, Rust refuses it: {:?}",
                st.last_error
            );
            assert_eq!(json!(serials), m["serials"], "mutation {i}");
            read += 1;
        } else {
            assert!(
                !ok,
                "mutation {i}: Python refuses it ({}), Rust reads it",
                m["last_error"]
            );
            refused += 1;
            let want = s(&m["last_error"]);
            let have = st.last_error.clone().unwrap();
            if have == want {
                same_text += 1;
            } else {
                // P5: the parsers' texts differ, the exception type doesn't;
                // a CrlRefused reason must match exactly.
                let kind = |t: &str| t.split(':').next().unwrap().to_string();
                assert!(
                    st.rust_only_failure
                        || (kind(&have) == kind(want) && !want.starts_with("CrlRefused")),
                    "mutation {i}: Python {want:?}, Rust {have:?}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&run.dir);
    }
    assert!(refused > 300, "{refused}");
    eprintln!(
        "{read} read by both, {refused} refused by both, {same_text} with Python's exact text"
    );
}

/// Integration review M5: a state file nested past pyjson's 127 levels is
/// Python's one WARNING and a fresh order, never a refused start (Python
/// reads such a file, or refuses it, on its own deeper stack; the file is
/// the gate's own, and a restore drops it anyway).
#[test]
fn state_file_nested_past_127_levels_warns_and_starts_fresh() {
    let dir = temp_dir();
    let url = "http://vault:8200/v1/pki_int/crl";
    let key = "0".repeat(64);
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let docs = [
        // A valid entry with a deep extra value (Python loads the order).
        format!(
            "{{\"version\": 1, \"lists\": {{\"full {url}\": {{\"ca_key\": \"{key}\", \"issuer\": \"CN=x\", \
\"number\": 7, \"this_update\": 1.0, \"x\": {}}}}}}}",
            deep(200)
        ),
        // A deep document of the wrong shape (Python: its WARNING).
        deep(5000),
        // A deep text json.loads refuses (truncated).
        "[".repeat(300),
    ];
    for (i, doc) in docs.iter().enumerate() {
        let path = format!("{dir}/crl-order-{i}.json");
        std::fs::write(&path, doc).unwrap();
        let mut logs = Vec::new();
        let cache =
            CrlCache::with_state_file(&[url.to_string()], 60.0, &[], &path, &mut |l| logs.push(l))
                .unwrap_or_else(|e| panic!("doc {i}: refused to start: {e}"));
        assert_eq!(logs.len(), 1, "doc {i}: {logs:?}");
        assert!(
            logs[0].starts_with(&format!(
                "group-gate: WARNING the CRL order state {path} is unreadable or corrupt (nesting deeper than 127 levels"
            )) && logs[0].ends_with("); starting fresh"),
            "doc {i}: {}",
            logs[0]
        );
        let st = &cache.states()[0];
        assert!(
            st.number.is_none() && st.this_update.is_none() && st.ca_key.is_none(),
            "doc {i}: a fresh order"
        );
    }
    // 127 levels is still read as a document (the depth limit itself).
    let path = format!("{dir}/crl-order-127.json");
    std::fs::write(&path, deep(127)).unwrap();
    let mut logs = Vec::new();
    CrlCache::with_state_file(&[url.to_string()], 60.0, &[], &path, &mut |l| logs.push(l)).unwrap();
    assert_eq!(
        logs,
        vec![format!(
            "group-gate: WARNING the CRL order state {path} is unreadable or corrupt \
(ValueError: not a version 1 document with a lists object); starting fresh"
        )]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
