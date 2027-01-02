#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice,
    clippy::too_many_arguments
)]

//! Contract §21's documents (src/docs.rs) against the shared vectors in
//! testdata/contract/<doc>/v1/ (never edited here: the released
//! `<doc>_vectors.json` and the §21.18 `compat_vectors.json`), plus the host-side rules the
//! vectors don't carry: the settings sequence, the status cap on write,
//! config.json, the maintenance file and the kernel-sample redaction.

use base64::Engine;
use hostcare::docs::{
    decode, parse_time, redact_sample, settings_apply, Apply, Config, Doc, DocError, Freshness,
    HhMm, Maintenance, Mode, Prior, Request, RunningOps, Settings, SettingsSource, Status,
    StoredSettings, Weekday, Window,
};
use hostcare::window::{due_window, first_starting_after, next_window, start_on};
use jiff::Timestamp;
use serde_json::Value;

struct Case {
    name: String,
    bytes: Vec<u8>,
    valid: bool,
    why: Option<String>,
    now: Timestamp,
    last_seq: Option<u64>,
}

/// A clock for the documents without a clock check (settings, status).
fn fixed_now() -> Timestamp {
    parse_time("2026-12-27T10:00:00Z").unwrap()
}

/// One vector file's cases, `None` when the file doesn't exist.
fn read_cases(path: &str) -> Option<Vec<Value>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => panic!("{path}: {e}"),
    };
    let root: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(root["v"], 1, "{path}");
    let cases = root["cases"].as_array().unwrap().clone();
    assert!(!cases.is_empty(), "{path}");
    Some(cases)
}

fn case_of(c: &Value, doc: &Value) -> Case {
    let bytes = match doc.get("raw_b64") {
        Some(Value::String(b64)) if doc.as_object().unwrap().len() == 1 => {
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap()
        }
        _ => serde_json::to_vec(doc).unwrap(),
    };
    Case {
        name: c["name"].as_str().unwrap().to_owned(),
        bytes,
        valid: c["valid"].as_bool().unwrap(),
        why: c.get("why").and_then(Value::as_str).map(str::to_owned),
        now: c
            .get("now")
            .and_then(Value::as_str)
            .map_or_else(fixed_now, |s| parse_time(s).unwrap()),
        last_seq: c.get("last_seq").and_then(Value::as_u64),
    }
}

/// A document's v1 cases: `<doc>/v1/<doc>_vectors.json` (the cases as first
/// released, never edited) and `<doc>/v1/compat_vectors.json` (§21.18). A
/// compat case with `supersedes` and no `doc` replaces the released case
/// of that name, with its document: the new rules changed what it expects.
fn load(file: &str) -> Vec<Case> {
    let dir = format!("{}/testdata/contract/{file}/v1", env!("CARGO_MANIFEST_DIR"));
    let base = read_cases(&format!("{dir}/{file}_vectors.json")).unwrap_or_default();
    let compat = read_cases(&format!("{dir}/compat_vectors.json"))
        .unwrap_or_else(|| panic!("{dir}/compat_vectors.json is missing"));
    let mut out: Vec<Case> = Vec::new();
    let mut superseded: Vec<String> = Vec::new();
    let mut fresh: Vec<Case> = Vec::new();
    for c in &compat {
        let name = c["name"].as_str().unwrap();
        assert!(
            !base.iter().any(|b| b["name"] == name) || c.get("supersedes").is_some(),
            "{file}: compat case {name} reuses a released name"
        );
        match c.get("supersedes").and_then(Value::as_str) {
            Some(old) => {
                assert!(
                    c.get("doc").is_none(),
                    "{file}/{name}: a superseding case has no doc"
                );
                assert!(
                    !superseded.iter().any(|s| s == old),
                    "{file}: {old} superseded twice"
                );
                let b = base
                    .iter()
                    .find(|b| b["name"] == old)
                    .unwrap_or_else(|| panic!("{file}/{name}: no released case {old}"));
                let mut case = case_of(c, &b["doc"]);
                if case.now == fixed_now() {
                    case.now = case_of(b, &b["doc"]).now;
                }
                superseded.push(old.to_owned());
                fresh.push(case);
            }
            None => fresh.push(case_of(c, &c["doc"])),
        }
    }
    for b in &base {
        if !superseded.iter().any(|s| b["name"] == s.as_str()) {
            out.push(case_of(b, &b["doc"]));
        }
    }
    out.extend(fresh);
    out
}

/// A stored settings record with `seq` whose content differs from `s`'s
/// (the README's `last_seq` cases).
fn stored_other(s: &Settings, seq: u64) -> StoredSettings {
    let mut content = s.content();
    content.mode = if content.mode == Mode::A {
        Mode::B
    } else {
        Mode::A
    };
    StoredSettings {
        seq,
        source: SettingsSource::Hub,
        content,
    }
}

fn decode_case(file: &str, case: &Case) -> Result<(), DocError> {
    match file {
        "settings" => {
            let s = decode::<Settings>(&case.bytes, case.now)?;
            if let Some(last) = case.last_seq {
                settings_apply(Some(&stored_other(&s, last)), &s).map(|_| ())
            } else {
                Ok(())
            }
        }
        "request" => decode::<Request>(&case.bytes, case.now).map(|_| ()),
        "running_ops" => decode::<RunningOps>(&case.bytes, case.now).map(|_| ()),
        "status" => decode::<Status>(&case.bytes, case.now).map(|_| ()),
        "config" => decode::<Config>(&case.bytes, case.now).map(|_| ()),
        "maintenance" => decode::<Maintenance>(&case.bytes, case.now).map(|_| ()),
        "prior" => decode::<Prior>(&case.bytes, case.now).map(|_| ()),
        _ => panic!("no decoder for {file}"),
    }
}

/// The compat cases that add to the released ones (those that supersede
/// a released case replace it).
const COMPAT_CASES: usize = 301;

/// Every §21 document with shared vectors.
const DOCS: [&str; 7] = [
    "settings",
    "request",
    "running_ops",
    "status",
    "config",
    "maintenance",
    "prior",
];

#[test]
fn contract_vectors() {
    let mut seen = 0;
    for file in DOCS {
        for case in load(file) {
            let got = decode_case(file, &case);
            assert_eq!(got.is_ok(), case.valid, "{file}/{}: {got:?}", case.name);
            if let (Err(e), Some(why)) = (&got, &case.why) {
                assert_eq!(e.id(), why, "{file}/{}", case.name);
            }
            if !case.valid {
                assert!(case.why.is_some(), "{file}/{}: no why", case.name);
            }
            seen += 1;
        }
    }
    // The released 279 (72 settings, 28 request, 41 running-ops, 138
    // status) plus the compat cases of every document.
    assert_eq!(seen, 279 + COMPAT_CASES);
}

#[test]
fn valid_status_vectors_round_trip() {
    for case in load("status").into_iter().filter(|c| c.valid) {
        let s = decode::<Status>(&case.bytes, case.now).unwrap();
        let out = s.to_bytes().unwrap();
        assert!(!out.contains(&b'\n'), "{}: not compact", case.name);
        let again = decode::<Status>(&out, case.now).unwrap();
        assert_eq!(again, s, "{}", case.name);
    }
}

#[test]
fn redact_strips_addresses() {
    assert_eq!(
        redact_sample("segfault at 7f3a1b2c3d4e ip 00005589aabbccdd sp 0x00007ffd11223344"),
        "segfault at … ip … sp …"
    );
}

#[test]
fn redact_keeps_short_hex_printable_ascii_and_200_chars() {
    assert_eq!(
        redact_sample("error 4 in libc.so.6[7f00+1d000]"),
        "error 4 in libc.so.6[7f00+1d000]"
    );
    assert_eq!(redact_sample("0X1234ABCD"), "…");
    // Only a 0x of its own is the run's prefix.
    assert_eq!(redact_sample("abc0x12345678"), "abc0x…");
    assert_eq!(redact_sample("at 0x12345678 and x12345678"), "at … and x…");
    assert_eq!(redact_sample("tab\there é\u{1b}[0m"), "tab?here ??[0m");
    let long = "a ".repeat(300);
    let out = redact_sample(&long);
    assert_eq!(out.chars().count(), 200);
    let marks = "deadbeef ".repeat(100);
    let out = redact_sample(&marks);
    assert!(out.chars().count() <= 200);
    assert!(out.chars().all(|c| c == '…' || c == ' '), "{out}");
}

fn full_status() -> Status {
    let case = load("status")
        .into_iter()
        .find(|c| c.name == "full: primary, every nullable field set but maintenance")
        .unwrap();
    decode::<Status>(&case.bytes, case.now).unwrap()
}

#[test]
fn status_cap_is_64k() {
    let mut s = full_status();
    // Every bound at its maximum, in multi-byte characters: still a valid
    // status, but its compact form is over 65 536 bytes.
    let wide = |n: usize| "é".repeat(n);
    let held = s.updates.held[0].clone();
    s.updates.held = (0..32)
        .map(|_| {
            let mut h = held.clone();
            h.name = wide(64);
            h.candidate = wide(128);
            h
        })
        .collect();
    s.reboot.services = (0..16).map(|_| wide(128)).collect();
    let group = s.kernel.groups[0].clone();
    s.kernel.groups = (0..50)
        .map(|_| {
            let mut g = group.clone();
            g.subject = wide(64);
            g.sample = "…".repeat(200);
            g
        })
        .collect();
    for c in &mut s.checks {
        c.text = wide(200);
    }
    s.validate().unwrap();
    assert_eq!(s.to_bytes(), Err(DocError::TooLarge));

    // The same status, lean, fits.
    assert!(full_status().to_bytes().unwrap().len() <= 65_536);
}

#[test]
fn status_to_bytes_refuses_an_invalid_status() {
    let mut s = full_status();
    s.tz = "Europe Rome".to_owned();
    assert_eq!(s.to_bytes(), Err(DocError::Field("bad_tz")));
}

fn settings_doc(seq: u64, mode: &str, days: &str) -> Vec<u8> {
    format!(
        r#"{{"v": 1, "seq": {seq}, "mode": "{mode}",
            "window": {{"days": [{days}], "start": "03:00", "minutes": 120}},
            "grace_days": 14, "updates": "security",
            "written_at": "2026-12-27T10:00:00Z", "actor": "alice"}}"#
    )
    .into_bytes()
}

fn stored(seq: u64, s: &Settings) -> StoredSettings {
    StoredSettings {
        seq,
        source: SettingsSource::Hub,
        content: s.content(),
    }
}

#[test]
fn settings_same_seq_same_content_accepted_silently() {
    let s = decode::<Settings>(&settings_doc(7, "C", r#""sun""#), fixed_now()).unwrap();
    let last = stored(7, &s);
    assert_eq!(settings_apply(Some(&last), &s), Ok(Apply::Same));
    // A lower seq with the same content (days in another order: the host
    // compares them sorted) is the same.
    let a = decode::<Settings>(&settings_doc(7, "C", r#""sun", "mon""#), fixed_now()).unwrap();
    let b = decode::<Settings>(&settings_doc(5, "C", r#""mon", "sun""#), fixed_now()).unwrap();
    assert_eq!(settings_apply(Some(&stored(7, &a)), &b), Ok(Apply::Same));
}

#[test]
fn settings_lower_seq_other_content_seq_not_newer() {
    let s7 = decode::<Settings>(&settings_doc(7, "C", r#""sun""#), fixed_now()).unwrap();
    let s6 = decode::<Settings>(&settings_doc(6, "A", r#""sun""#), fixed_now()).unwrap();
    let e = settings_apply(Some(&stored(7, &s7)), &s6).unwrap_err();
    assert_eq!(e, DocError::Field("seq_not_newer"));
    assert_eq!(e.id(), "seq_not_newer");
    // The same seq with other content is not newer either.
    let s7a = decode::<Settings>(&settings_doc(7, "A", r#""sun""#), fixed_now()).unwrap();
    assert!(settings_apply(Some(&stored(7, &s7)), &s7a).is_err());
}

#[test]
fn settings_newer_seq_or_none_stored_is_new() {
    let s7 = decode::<Settings>(&settings_doc(7, "C", r#""sun""#), fixed_now()).unwrap();
    let s8 = decode::<Settings>(&settings_doc(8, "C", r#""sun""#), fixed_now()).unwrap();
    assert_eq!(settings_apply(Some(&stored(7, &s7)), &s8), Ok(Apply::New));
    assert_eq!(settings_apply(None, &s7), Ok(Apply::New));
}

#[test]
fn settings_content_sorts_days() {
    let s =
        decode::<Settings>(&settings_doc(1, "C", r#""sun", "wed", "mon""#), fixed_now()).unwrap();
    let days: Vec<&str> = s.content().window.days.iter().map(|d| d.as_str()).collect();
    assert_eq!(days, ["mon", "wed", "sun"]);
}

#[test]
fn integer_with_fraction_or_exponent_refused() {
    let doc = String::from_utf8(settings_doc(1, "C", r#""sun""#)).unwrap();
    let seq = doc.replace(r#""seq": 1,"#, r#""seq": 1.0,"#);
    assert_ne!(seq, doc);
    assert_eq!(
        decode::<Settings>(seq.as_bytes(), fixed_now())
            .unwrap_err()
            .id(),
        "bad_seq"
    );
    let minutes = doc.replace(r#""minutes": 120"#, r#""minutes": 1e2"#);
    assert_ne!(minutes, doc);
    assert_eq!(
        decode::<Settings>(minutes.as_bytes(), fixed_now())
            .unwrap_err()
            .id(),
        "bad_minutes"
    );
    let grace = doc.replace(r#""grace_days": 14"#, r#""grace_days": 1.4e1"#);
    assert_eq!(
        decode::<Settings>(grace.as_bytes(), fixed_now())
            .unwrap_err()
            .id(),
        "bad_grace"
    );
}

#[test]
fn key_checks_come_before_value_checks_and_in_pass_order() {
    // §21.18: an unknown key (deeper) is ignored, so the value fault
    // (mode) is the document's.
    let doc = String::from_utf8(settings_doc(1, "D", r#""sun""#)).unwrap();
    let both = doc.replace(r#""minutes": 120"#, r#""minutes": 120, "tz": "UTC""#);
    assert_eq!(
        decode::<Settings>(both.as_bytes(), fixed_now()).unwrap_err(),
        DocError::Field("bad_mode")
    );
    // An ignored key never stands in for a missing one.
    let missing = doc.replace(r#""actor": "alice""#, r#""note": "x""#);
    assert_eq!(
        decode::<Settings>(missing.as_bytes(), fixed_now()).unwrap_err(),
        DocError::MissingKey
    );
    // A duplicate inside an ignored value comes before the missing key.
    let dup = doc.replace(r#""actor": "alice""#, r#""note": {"a": 1, "a": 2}"#);
    assert_eq!(
        decode::<Settings>(dup.as_bytes(), fixed_now()).unwrap_err(),
        DocError::DuplicateKey
    );
    // A bad v after the key checks, before the values.
    let v2 = doc.replace(r#""v": 1"#, r#""v": 2"#);
    assert_eq!(
        decode::<Settings>(v2.as_bytes(), fixed_now()).unwrap_err(),
        DocError::BadVersion
    );
    // Not JSON at all, or not an object.
    assert_eq!(
        decode::<Settings>(b"{", fixed_now()).unwrap_err().id(),
        "bad_json"
    );
    assert_eq!(
        decode::<Settings>(b"[]", fixed_now()).unwrap_err().id(),
        "bad_json"
    );
    assert_eq!(
        decode::<Settings>(b"", fixed_now()).unwrap_err().id(),
        "bad_json"
    );
}

#[test]
fn running_ops_freshness() {
    let doc = br#"{"v": 1, "written_at": "2026-12-27T10:00:30Z", "ops": []}"#;
    let now = parse_time("2026-12-27T10:01:00Z").unwrap();
    let ops = decode::<RunningOps>(doc, now).unwrap();
    assert_eq!(ops.is_fresh(now), Freshness::Fresh);
    assert_eq!(
        ops.is_fresh(parse_time("2026-12-27T10:10:31Z").unwrap()),
        Freshness::Stale
    );
    assert_eq!(
        ops.is_fresh(parse_time("2026-12-27T09:55:29Z").unwrap()),
        Freshness::Future
    );
}

fn config_doc(
    carrier: &str,
    server: &str,
    holds_core: bool,
    writer_uid: u32,
    operator: &str,
    checkout: &str,
    lock_file: &str,
    textfile: &str,
    runtime: &str,
) -> Vec<u8> {
    format!(
        r#"{{"v": 1, "carrier": "{carrier}", "server": "{server}", "holds_core": {holds_core},
            "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
            "textfile_dir": {textfile}, "writer_uid": {writer_uid}, "operator": {operator},
            "checkout": {checkout}, "lock_file": {lock_file}, "runtime": "{runtime}"}}"#
    )
    .into_bytes()
}

const OPERATOR: &str =
    r#"{"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null}"#;

fn primary_config() -> Vec<u8> {
    config_doc(
        "primary",
        "primary",
        true,
        10001,
        OPERATOR,
        r#""/srv/portcullis""#,
        r#""/srv/portcullis/.portcullis.lock""#,
        r#""/srv/portcullis/monitoring/textfile""#,
        "docker",
    )
}

#[test]
fn config_primary_example_decodes() {
    let c = decode::<Config>(&primary_config(), fixed_now()).unwrap();
    assert_eq!(c.operator.as_ref().unwrap().user, "pc");
    assert_eq!(c.writer_uid, 10001);
    // The contract's own example (rootless Podman runtime dir on docker is
    // refused: runtime_dir is null except under Podman).
    let rootless = String::from_utf8(primary_config()).unwrap().replace(
        r#""runtime_dir": null"#,
        r#""runtime_dir": "/run/user/1000""#,
    );
    assert_eq!(
        decode::<Config>(rootless.as_bytes(), fixed_now())
            .unwrap_err()
            .id(),
        "bad_runtime_dir"
    );
    let podman = rootless.replace(r#""runtime": "docker""#, r#""runtime": "podman""#);
    decode::<Config>(podman.as_bytes(), fixed_now()).unwrap();
}

#[test]
fn config_writer_uid_is_the_host_uid() {
    // Docker: ct_host_id 10001 is 10001.
    let docker = decode::<Config>(&primary_config(), fixed_now()).unwrap();
    assert_eq!(docker.writer_uid, 10001);
    // Rootless Podman: ct_host_id 10001 is a subuid (subuid_start + c - 1).
    let podman = String::from_utf8(primary_config())
        .unwrap()
        .replace(r#""runtime": "docker""#, r#""runtime": "podman""#)
        .replace(r#""writer_uid": 10001"#, r#""writer_uid": 110000"#);
    assert_eq!(
        decode::<Config>(podman.as_bytes(), fixed_now())
            .unwrap()
            .writer_uid,
        110000
    );
    let worker = config_doc(
        "worker",
        "w1",
        false,
        110007,
        OPERATOR,
        r#""/srv/portcullis""#,
        r#""/srv/portcullis/.portcullis.lock""#,
        "null",
        "podman",
    );
    assert_eq!(
        decode::<Config>(&worker, fixed_now()).unwrap().writer_uid,
        110007
    );
    // Never root on a primary or a worker; always root on kubernetes.
    let root_worker = config_doc(
        "worker",
        "w1",
        false,
        0,
        OPERATOR,
        r#""/srv/portcullis""#,
        r#""/srv/portcullis/.portcullis.lock""#,
        "null",
        "docker",
    );
    assert_eq!(
        decode::<Config>(&root_worker, fixed_now())
            .unwrap_err()
            .id(),
        "bad_writer_uid"
    );
    let node = config_doc(
        "kubernetes",
        "n1",
        false,
        10001,
        "null",
        "null",
        "null",
        "null",
        "kubernetes",
    );
    assert_eq!(
        decode::<Config>(&node, fixed_now()).unwrap_err().id(),
        "bad_writer_uid"
    );
}

#[test]
fn config_worker_requires_checkout_and_operator() {
    let worker = |operator: &str, checkout: &str, lock: &str| {
        config_doc(
            "worker", "w1", false, 10008, operator, checkout, lock, "null", "docker",
        )
    };
    let ok = worker(
        OPERATOR,
        r#""/srv/portcullis""#,
        r#""/srv/portcullis/.portcullis.lock""#,
    );
    decode::<Config>(&ok, fixed_now()).unwrap();
    // FR1: checkout null on a worker.
    let e = decode::<Config>(&worker(OPERATOR, "null", "null"), fixed_now()).unwrap_err();
    assert_eq!(e.id(), "bad_checkout");
    // operator null on a worker.
    let e = decode::<Config>(
        &worker(
            "null",
            r#""/srv/portcullis""#,
            r#""/srv/portcullis/.portcullis.lock""#,
        ),
        fixed_now(),
    )
    .unwrap_err();
    assert_eq!(e.id(), "bad_operator");
    // operator.home relative.
    let rel = OPERATOR.replace("/home/pc", "home/pc");
    let e = decode::<Config>(
        &worker(
            &rel,
            r#""/srv/portcullis""#,
            r#""/srv/portcullis/.portcullis.lock""#,
        ),
        fixed_now(),
    )
    .unwrap_err();
    assert_eq!(e.id(), "bad_home");
    // A kubernetes node that doesn't hold the core has neither.
    let node = config_doc(
        "kubernetes",
        "n1",
        false,
        0,
        "null",
        "null",
        "null",
        "null",
        "kubernetes",
    );
    decode::<Config>(&node, fixed_now()).unwrap();
    let node_op = config_doc(
        "kubernetes",
        "n1",
        false,
        0,
        OPERATOR,
        "null",
        "null",
        "null",
        "kubernetes",
    );
    assert_eq!(
        decode::<Config>(&node_op, fixed_now()).unwrap_err().id(),
        "bad_operator"
    );
}

#[test]
fn config_value_rules() {
    let base = String::from_utf8(primary_config()).unwrap();
    let refused = |from: &str, to: &str, id: &str| {
        let doc = base.replace(from, to);
        assert_ne!(doc, base, "{from}");
        assert_eq!(
            decode::<Config>(doc.as_bytes(), fixed_now())
                .unwrap_err()
                .id(),
            id,
            "{from} -> {to}"
        );
    };
    refused(
        r#""writer_uid": 10001"#,
        r#""writer_uid": 0"#,
        "bad_writer_uid",
    );
    refused(
        r#""holds_core": true"#,
        r#""holds_core": false"#,
        "bad_holds_core",
    );
    refused(r#""server": "primary""#, r#""server": "w1""#, "bad_server");
    refused("hostcare-data/hub", "hostcare-data/../hub", "bad_in_dir");
    refused("hostcare-data/host", "hostcare-data//host", "bad_out_dir");
    refused(
        r#""textfile_dir": "/srv/portcullis/monitoring/textfile""#,
        r#""textfile_dir": null"#,
        "bad_textfile_dir",
    );
    refused(r#""uid": 1000"#, r#""uid": 0"#, "bad_uid");
    refused(r#""user": "pc""#, r#""user": "Pc""#, "bad_user");
    refused(
        r#""lock_file": "/srv/portcullis/.portcullis.lock""#,
        r#""lock_file": "/tmp/.portcullis.lock""#,
        "bad_lock_file",
    );
    refused(
        r#""runtime": "docker""#,
        r#""runtime": "kubernetes""#,
        "bad_runtime",
    );
    refused(
        r#""carrier": "primary""#,
        r#""carrier": "laptop""#,
        "bad_carrier",
    );
    refused(r#""uid": 1000"#, r#""uid": 1000.0"#, "bad_uid");
    // The cap is 8 KiB, whitespace included.
    let mut big = primary_config();
    big.resize(8192, b' ');
    decode::<Config>(&big, fixed_now()).unwrap();
    big.push(b' ');
    assert_eq!(
        decode::<Config>(&big, fixed_now()).unwrap_err(),
        DocError::TooLarge
    );
}

#[test]
fn maintenance_file() {
    let now = parse_time("2026-12-27T10:05:00Z").unwrap();
    let granted = br#"{"v": 1, "state": "granted", "until": "2026-12-27T12:00:00Z", "why": null, "at": "2026-12-27T10:00:00Z", "solo": false}"#;
    let m = decode::<Maintenance>(granted, now).unwrap();
    assert!(!m.solo);
    let refused = br#"{"v": 1, "state": "refused", "until": null, "why": "outside_window: not in the window", "at": "2026-12-27T10:00:00Z", "solo": true}"#;
    decode::<Maintenance>(refused, now).unwrap();
    // granted needs until and no why; refused needs a why and no until.
    let bad = br#"{"v": 1, "state": "granted", "until": null, "why": null, "at": "2026-12-27T10:00:00Z", "solo": false}"#;
    assert_eq!(
        decode::<Maintenance>(bad, now).unwrap_err().id(),
        "bad_until"
    );
    let bad = br#"{"v": 1, "state": "refused", "until": null, "why": null, "at": "2026-12-27T10:00:00Z", "solo": false}"#;
    assert_eq!(decode::<Maintenance>(bad, now).unwrap_err().id(), "bad_why");
    // Older than 10 min is ignored (stale).
    let later = parse_time("2026-12-27T10:10:01Z").unwrap();
    assert_eq!(
        decode::<Maintenance>(granted, later).unwrap_err(),
        DocError::Stale
    );
    // The 1 KiB cap.
    let mut big = granted.to_vec();
    big.resize(1025, b' ');
    assert_eq!(
        decode::<Maintenance>(&big, now).unwrap_err(),
        DocError::TooLarge
    );
}

#[test]
fn times_are_exactly_the_contract_shape() {
    assert!(parse_time("2026-12-27T10:00:00Z").is_some());
    assert!(parse_time("2028-02-29T23:59:59Z").is_some());
    for bad in [
        "2026-12-27T10:00:00",
        "2026-12-27 10:00:00Z",
        "2026-12-27T10:00:00.0Z",
        "+2026-12-27T10:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-12-00T00:00:00Z",
        "2026-12-27T10:00:60Z",
        "2026-12-27T10:0a:00Z",
        "２026-12-27T10:00:00Z",
    ] {
        assert!(parse_time(bad).is_none(), "{bad}");
    }
}

#[test]
fn error_ids() {
    let all = [
        (DocError::BadUtf8, "bad_utf8"),
        (DocError::UnknownKey, "unknown_key"),
        (DocError::DuplicateKey, "duplicate_key"),
        (DocError::MissingKey, "missing_key"),
        (DocError::NullKey, "null_key"),
        (DocError::TrailingData, "trailing_data"),
        (DocError::TooLarge, "too_large"),
        (DocError::BadVersion, "bad_version"),
        (DocError::BadTime, "bad_time"),
        (DocError::Future, "future"),
        (DocError::Stale, "stale"),
        (DocError::Syntax, "bad_json"),
        (DocError::Field("bad_grace"), "bad_grace"),
    ];
    for (e, id) in all {
        assert_eq!(e.id(), id);
        assert_eq!(e.to_string(), id);
    }
}

// ---- §21.11 windows (window_vectors.json) -------------------------------------

/// The vector's zone from the host's tzdb. A host without a tzdb (or
/// without the zone) fails: never skipped.
fn zone(name: &str) -> jiff::tz::TimeZone {
    if name == "UTC" {
        return jiff::tz::TimeZone::UTC;
    }
    jiff::tz::TimeZone::get(name).unwrap_or_else(|e| {
        panic!("{name}: no tzdb zone on this host (TZDIR or /usr/share/zoneinfo): {e}")
    })
}

struct WindowCase {
    name: String,
    tz: String,
    now: Timestamp,
    window: Window,
    start: Timestamp,
    end: Timestamp,
}

fn window_cases() -> Vec<WindowCase> {
    let path = format!(
        "{}/testdata/contract/window/v1/window_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let root: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(root["v"], 1);
    root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let w = &c["window"];
            WindowCase {
                name: c["name"].as_str().unwrap().to_owned(),
                tz: c["tz"].as_str().unwrap().to_owned(),
                now: parse_time(c["now"].as_str().unwrap()).unwrap(),
                window: Window {
                    days: w["days"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| Weekday::parse(d.as_str().unwrap()).unwrap())
                        .collect(),
                    start: HhMm::parse(w["start"].as_str().unwrap()).unwrap(),
                    minutes: u16::try_from(w["minutes"].as_u64().unwrap()).unwrap(),
                },
                start: parse_time(c["next"]["start"].as_str().unwrap()).unwrap(),
                end: parse_time(c["next"]["end"].as_str().unwrap()).unwrap(),
            }
        })
        .collect()
}

#[test]
fn window_vectors() {
    let cases = window_cases();
    assert_eq!(cases.len(), 8);
    for c in &cases {
        let tz = zone(&c.tz);
        let got = next_window(&c.window, &tz, c.now).unwrap_or_else(|| panic!("{}", c.name));
        assert_eq!((got.start, got.end), (c.start, c.end), "{}", c.name);
        // The days in any order give the same window (the host sorts them).
        let mut rev = c.window.clone();
        rev.days.reverse();
        let got = next_window(&rev, &tz, c.now).unwrap();
        assert_eq!(
            (got.start, got.end),
            (c.start, c.end),
            "{} (reversed)",
            c.name
        );
    }
}

#[test]
fn dst_gap_starts_at_the_transition_not_jiffs_later() {
    // §21.11's example: Berlin 02:30 on 2027-03-28 starts 03:00 CEST = 01:00Z.
    // jiff's Disambiguation::Later would give 03:30 CEST = 01:30Z.
    let tz = zone("Europe/Berlin");
    let w = Window {
        days: vec![Weekday::Sun],
        start: HhMm::parse("02:30").unwrap(),
        minutes: 60,
    };
    let date = jiff::civil::date(2027, 3, 28);
    assert_eq!(
        start_on(date, &w, &tz),
        Some(parse_time("2027-03-28T01:00:00Z").unwrap())
    );
    let later = tz
        .to_ambiguous_timestamp(date.at(2, 30, 0, 0))
        .later()
        .unwrap();
    assert_eq!(later, parse_time("2027-03-28T01:30:00Z").unwrap());
    // The end is start + minutes, an absolute duration.
    let next = next_window(&w, &tz, parse_time("2027-03-27T12:00:00Z").unwrap()).unwrap();
    assert_eq!(next.end, parse_time("2027-03-28T02:00:00Z").unwrap());
    // A start in the repeat (New York 01:30 on 2027-11-07) is the first one.
    let ny = zone("America/New_York");
    let w = Window {
        days: vec![Weekday::Sun],
        start: HhMm::parse("01:30").unwrap(),
        minutes: 60,
    };
    assert_eq!(
        start_on(jiff::civil::date(2027, 11, 7), &w, &ny),
        Some(parse_time("2027-11-07T05:30:00Z").unwrap())
    );
}

#[test]
fn window_helpers() {
    let tz = jiff::tz::TimeZone::UTC;
    let w = Window {
        days: vec![Weekday::Sun],
        start: HhMm::parse("03:00").unwrap(),
        minutes: 120,
    };
    let at = |s: &str| parse_time(s).unwrap();
    // Strictly after: at the start itself, the next week's.
    assert_eq!(
        first_starting_after(&w, &tz, at("2027-01-10T03:00:00Z"))
            .unwrap()
            .start,
        at("2027-01-17T03:00:00Z")
    );
    assert_eq!(
        first_starting_after(&w, &tz, at("2027-01-10T02:59:59Z"))
            .unwrap()
            .start,
        at("2027-01-10T03:00:00Z")
    );
    // Due: starts at/after not_before, ends after now.
    assert_eq!(
        due_window(
            &w,
            &tz,
            at("2027-01-10T03:00:00Z"),
            at("2027-01-10T04:00:00Z")
        )
        .unwrap()
        .start,
        at("2027-01-10T03:00:00Z")
    );
    assert_eq!(
        due_window(
            &w,
            &tz,
            at("2027-01-01T00:00:00Z"),
            at("2027-02-10T00:00:00Z")
        )
        .unwrap()
        .start,
        at("2027-02-14T03:00:00Z")
    );
    // The far edges of jiff's range give None, never a panic.
    let _ = next_window(&w, &tz, Timestamp::MAX);
    let _ = next_window(&w, &tz, Timestamp::MIN);
    let _ = due_window(&w, &tz, Timestamp::MAX, Timestamp::MIN);
}
