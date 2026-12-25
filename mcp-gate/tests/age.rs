#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! age (Task 6): the oracle's identity files and decrypt cases
//! (internal/config/oracle_age_test.go), the C2SP testkit as the gate
//! holds it (one X25519 identity), keygen's lines and `keygen --out`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use mcp_gate::age::{self, ErrorKind, Identity};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn load(name: &str) -> Value {
    let path = vectors().join("oracle").join(name);
    let raw = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = if name.ends_with(".gz") {
        let mut s = String::new();
        flate2::read::GzDecoder::new(raw.as_slice())
            .read_to_string(&mut s)
            .expect("gunzip");
        s
    } else {
        String::from_utf8(raw).expect("utf-8")
    };
    serde_json::from_str(&text).expect("json")
}

/// The generator's segments: text or hex, repeated count times.
fn input(segs: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    for s in segs.as_array().expect("segments") {
        let one = match (s.get("text"), s.get("hex")) {
            (Some(t), None) => t.as_str().expect("text").as_bytes().to_vec(),
            (None, Some(h)) => hex::decode(h.as_str().expect("hex")).expect("hex"),
            _ => panic!("bad segment {s}"),
        };
        let n = s.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
        for _ in 0..n {
            out.extend_from_slice(&one);
        }
    }
    out
}

fn class(k: ErrorKind) -> &'static str {
    match k {
        ErrorKind::Armor => "armor",
        ErrorKind::Header => "header",
        ErrorKind::NoMatch => "no_match",
        ErrorKind::HeaderMac => "hmac",
        ErrorKind::Payload => "payload",
        ErrorKind::TooLarge => "too_large",
        ErrorKind::NotExactlyOne => "not_exactly_one",
        ErrorKind::NotX25519 => "not_x25519",
    }
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn identity(s: &str) -> Identity {
    age::parse_identities(s.as_bytes()).expect("identity")
}

/// Go's outcome vs Rust's: accept with the same plaintext (sha256 and
/// length), or refuse; `same_class` also compares the refusal class (an
/// unarmored input: Go's readers and Rust's then fail at the same point).
fn compare(
    what: &str,
    go: &Value,
    got: Result<zeroize::Zeroizing<Vec<u8>>, age::AgeError>,
    same_class: bool,
    bad: &mut Vec<String>,
) {
    let want = go["class"].as_str().expect("class");
    match (want, got) {
        ("accept", Ok(pt)) => {
            if go["sha256"].as_str() != Some(sha(&pt).as_str())
                || go["len"].as_u64() != Some(pt.len() as u64)
            {
                bad.push(format!("{what}: accepted, plaintext differs"));
            }
        }
        ("accept", Err(e)) => {
            bad.push(format!("{what}: Go accepts, Rust refuses ({:?})", e.kind()))
        }
        (w, Ok(_)) => bad.push(format!("{what}: Go refuses ({w}), RUST ACCEPTS")),
        (w, Err(e)) => {
            if same_class && class(e.kind()) != w {
                bad.push(format!("{what}: Go {w}, Rust {}", class(e.kind())));
            }
        }
    }
}

#[test]
fn age_identity_vectors() {
    let v = load("age_identity.json");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 50, "{} cases", cases.len());
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let got = age::parse_identities(&input(&c["input"]));
        let want = c["class"].as_str().expect("class");
        match (want, got) {
            ("ok", Ok(id)) => {
                if c["recipient"].as_str() != Some(id.recipient().as_str()) {
                    bad.push(format!("{name}: recipient differs"));
                }
            }
            ("ok", Err(e)) => bad.push(format!("{name}: Go ok, Rust {:?}", e.kind())),
            (w, Ok(_)) => bad.push(format!("{name}: Go {w}, RUST ACCEPTS")),
            (w, Err(e)) => {
                if class(e.kind()) != w {
                    bad.push(format!("{name}: Go {w}, Rust {}", class(e.kind())));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn age_decrypt_vectors() {
    let v = load("age_decrypt.json.gz");
    let gate = identity(v["gate_identity"].as_str().expect("gate"));
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 100, "{} cases", cases.len());
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let inp = input(&c["input"]);
        let max = usize::try_from(c["max"].as_u64().expect("max")).expect("max");
        let armored = c["armored"].as_bool().expect("armored");
        let got = if armored {
            age::decrypt_armored(&gate, &inp, max)
        } else {
            age::decrypt(&gate, &inp, max)
        };
        compare(name, c, got, !armored, &mut bad);
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// One C2SP testkit file: its header keys and the age file.
struct Cctv {
    expect: String,
    payload: Option<String>,
    identities: Vec<String>,
    armored: bool,
    file: Vec<u8>,
}

fn cctv(raw: &[u8]) -> Cctv {
    let mut v = Cctv {
        expect: String::new(),
        payload: None,
        identities: Vec::new(),
        armored: false,
        file: Vec::new(),
    };
    let mut rest = raw;
    let mut zlib = false;
    loop {
        let i = rest.iter().position(|&c| c == b'\n').expect("no payload");
        let line = std::str::from_utf8(&rest[..i]).expect("header utf-8");
        rest = &rest[i + 1..];
        if line.is_empty() {
            break;
        }
        let (k, val) = line.split_once(": ").unwrap_or((line, ""));
        match k {
            "expect" => v.expect = val.to_owned(),
            "payload" => v.payload = Some(val.to_owned()),
            "identity" => v.identities.push(val.to_owned()),
            "armored" => v.armored = true,
            "compressed" => zlib = true,
            _ => {}
        }
    }
    v.file = if zlib {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(rest)
            .read_to_end(&mut out)
            .expect("inflate");
        out
    } else {
        rest.to_vec()
    };
    v
}

#[test]
fn age_cctv_vectors() {
    let v = load("age_decrypt.json.gz");
    let gate = identity(v["gate_identity"].as_str().expect("gate"));
    let mut records: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for r in v["cctv"].as_array().expect("cctv") {
        records
            .entry(r["file"].as_str().expect("file").to_owned())
            .or_default()
            .push(r);
    }
    let dir = vectors().join("cctv/testdata");
    let mut files: Vec<String> = fs::read_dir(&dir)
        .expect("cctv dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    files.sort();
    assert_eq!(
        files,
        records.keys().cloned().collect::<Vec<_>>(),
        "every testkit file has Go's record"
    );
    assert!(files.len() >= 140, "{} testkit files", files.len());
    let (mut bad, mut accepted) = (Vec::new(), 0);
    for f in &files {
        let t = cctv(&fs::read(dir.join(f)).expect("read"));
        // The X25519 identities, in order (the hybrid ones aren't the gate's).
        let x: Vec<(i64, Identity)> = t
            .identities
            .iter()
            .enumerate()
            .filter(|(_, s)| s.starts_with("AGE-SECRET-KEY-1"))
            .map(|(i, s)| (i as i64, identity(s)))
            .collect();
        for r in &records[f] {
            let idx = r["identity"].as_i64().expect("identity");
            let id = if idx < 0 {
                assert!(x.is_empty(), "{f}: Go used the gate identity");
                &gate
            } else {
                &x.iter().find(|(i, _)| *i == idx).expect("identity index").1
            };
            let got = if t.armored {
                age::decrypt_armored(id, &t.file, usize::MAX)
            } else {
                age::decrypt(id, &t.file, usize::MAX)
            };
            if let Ok(pt) = &got {
                accepted += 1;
                // The testkit's own hash, where it expects success.
                if t.expect == "success" && t.payload.as_deref() != Some(sha(pt).as_str()) {
                    bad.push(format!("{f}: testkit payload hash differs"));
                }
            }
            compare(&format!("{f}#{idx}"), r, got, !t.armored, &mut bad);
        }
    }
    assert!(accepted >= 19, "{accepted} accepted");
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

fn run(args: &[&str]) -> (Option<i32>, Vec<u8>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mcp-gate"))
        .args(args)
        .env_clear()
        .output()
        .expect("run mcp-gate");
    (
        out.status.code(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `scripts/lib/mcpgate.sh`: `grep -q '^AGE-SECRET-KEY-1'` and
/// `grep -Eq '^# public key: age1[0-9a-z]+$'`; build-and-test-mcp-gate.sh:
/// `/^AGE-SECRET-KEY-1[0-9A-Z]+$/` once and the public key once.
fn check_keygen_text(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 3, "three lines");
    assert!(lines.iter().all(|l| l.ends_with('\n')));
    let created = lines[0].strip_prefix("# created: ").expect("created line");
    assert!(created.ends_with("Z\n") && created.len() == "2026-12-25T00:00:00Z\n".len());
    let public = lines[1]
        .strip_prefix("# public key: age1")
        .and_then(|s| s.strip_suffix('\n'))
        .expect("public key line");
    assert!(
        !public.is_empty()
            && public
                .bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
    );
    let key = lines[2]
        .strip_prefix("AGE-SECRET-KEY-1")
        .and_then(|s| s.strip_suffix('\n'))
        .expect("key line");
    assert!(
        !key.is_empty()
            && key
                .bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
    );
    // The file parses as the gate's identity file, to its own recipient.
    let id = age::parse_identities(text.as_bytes()).expect("parses");
    let recipient = format!("age1{public}");
    assert_eq!(id.recipient(), recipient);
    recipient
}

#[test]
fn keygen_lines_match_go_grep() {
    let now = SystemTime::UNIX_EPOCH + Duration::new(1_798_156_800, 999_999_999);
    let g = age::keygen(now).expect("keygen");
    let text = g.text();
    assert!(
        text.starts_with("# created: 2026-12-25T00:00:00Z\n"),
        "{:?}",
        &text[..32]
    );
    assert_eq!(check_keygen_text(&text), g.public());
    // Two runs differ (the OS RNG).
    assert_ne!(age::keygen(now).expect("keygen").public(), g.public());

    // The binary: stdout only, exit 0.
    let (code, stdout, stderr) = run(&["keygen"]);
    assert_eq!(code, Some(0));
    assert_eq!(stderr, "");
    check_keygen_text(std::str::from_utf8(&stdout).expect("utf-8"));
    // Go ignores later arguments; Rust refuses them (Q5): no key on stdout.
    let (code, stdout, stderr) = run(&["keygen", "extra"]);
    assert_eq!((code, stdout.len()), (Some(2), 0));
    assert_eq!(stderr, "usage: mcp-gate [serve|keygen|healthcheck]\n");
}

fn scratch(name: &str) -> PathBuf {
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("age-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn entries(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(d)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    v.sort();
    v
}

#[test]
fn keygen_out_atomic_0600() {
    let d = scratch("out");
    let key = d.join("age.key");
    let k = key.to_str().expect("path");

    let (code, stdout, stderr) = run(&["keygen", "--out", k]);
    assert_eq!((code, stdout.len(), stderr.as_str()), (Some(0), 0, ""));
    let meta = fs::symlink_metadata(&key).expect("written");
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    let first = fs::read_to_string(&key).expect("read");
    check_keygen_text(&first);
    assert_eq!(entries(&d), ["age.key"], "no temp file left");

    // A regular file is replaced (as the operator's `mv`), still 0600.
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("chmod");
    let (code, _, _) = run(&["keygen", "--out", k]);
    assert_eq!(code, Some(0));
    let second = fs::read_to_string(&key).expect("read");
    assert_ne!(first, second);
    assert_eq!(
        fs::metadata(&key).expect("meta").permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(entries(&d), ["age.key"]);

    // A symlink at the path is refused; it and its target are untouched.
    let target = d.join("target");
    fs::write(&target, "RDSECRET7 untouched").expect("target");
    let link = d.join("link.key");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let (code, stdout, stderr) = run(&["keygen", "--out", link.to_str().expect("path")]);
    assert_eq!((code, stdout.len()), (Some(1), 0));
    assert!(
        stderr.contains("mcp-gate: keygen: ") && stderr.contains("symlink"),
        "{stderr}"
    );
    assert!(!stderr.contains("AGE-SECRET-KEY"), "{stderr}");
    assert!(fs::symlink_metadata(&link)
        .expect("link")
        .file_type()
        .is_symlink());
    assert_eq!(
        fs::read_to_string(&target).expect("target"),
        "RDSECRET7 untouched"
    );
    assert_eq!(entries(&d), ["age.key", "link.key", "target"]);

    // A directory at the path, a missing directory: exit 1, nothing left.
    let sub = d.join("sub");
    fs::create_dir(&sub).expect("sub");
    let (code, stdout, _) = run(&["keygen", "--out", sub.to_str().expect("path")]);
    assert_eq!((code, stdout.len()), (Some(1), 0));
    assert!(entries(&sub).is_empty());
    let (code, _, _) = run(&[
        "keygen",
        "--out",
        d.join("missing/age.key").to_str().expect("path"),
    ]);
    assert_eq!(code, Some(1));

    // Anything but exactly `--out <path>`: the usage line, exit 2, no key
    // anywhere (stdout empty, nothing written at the paths named).
    let other = d.join("other.key");
    let o = other.to_str().expect("path");
    for args in [
        vec!["keygen", "--out"],
        vec!["keygen", "--out", ""],
        vec!["keygen", "--out=x"],
        vec!["keygen", "x", "--out", o],
        vec!["keygen", "-out", o],
        vec!["keygen", "--out", o, "x"],
        vec!["keygen", "--out", o, "--out", o],
        vec!["keygen", "--out", "-out"],
    ] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!((code, stdout.len()), (Some(2), 0), "{args:?}");
        assert_eq!(stderr, "usage: mcp-gate [serve|keygen|healthcheck]\n");
    }
    assert!(fs::symlink_metadata(&other).is_err(), "nothing written");
    assert_eq!(entries(&d), ["age.key", "link.key", "sub", "target"]);
    fs::remove_dir_all(&d).expect("clean");
}

/// The key-holding types wipe themselves on drop: a compile-time check
/// (chacha20poly1305's `zeroize` feature, x25519-dalek's secrets, the
/// `Zeroizing<Key>` built by `age::chacha`). What is still not wiped is in
/// PORTING.md's age row.
#[test]
fn key_types_zeroize_on_drop() {
    fn on_drop<T: zeroize::ZeroizeOnDrop>() {}
    fn wipeable<T: zeroize::Zeroize>() {}
    on_drop::<chacha20poly1305::ChaCha20Poly1305>();
    on_drop::<x25519_dalek::StaticSecret>();
    on_drop::<x25519_dalek::SharedSecret>();
    wipeable::<chacha20poly1305::Key>();
}

#[test]
fn identity_never_in_debug() {
    let v = load("age_decrypt.json.gz");
    let s = v["gate_identity"].as_str().expect("gate");
    assert!(s.contains("RDSECRET"), "fixture marker");
    let id = identity(s);
    let dbg = format!("{id:?} {id:#?}");
    assert!(
        !dbg.contains("RDSECRET") && !dbg.contains("AGE-SECRET"),
        "{dbg}"
    );
    assert_eq!(format!("{id:?}"), "Identity(<redacted>)");

    let g = age::keygen(SystemTime::now()).expect("keygen");
    let dbg = format!("{g:?} {g:#?}");
    assert!(!dbg.contains("AGE-SECRET"), "{dbg}");
    let secret = g.text().lines().nth(2).expect("key").to_owned();
    assert!(!dbg.contains(&secret[16..]));

    // Errors carry a kind, never the input: a refused identity file and a
    // refused ciphertext.
    let lower: String = s.chars().map(|c| c.to_ascii_lowercase()).collect();
    for bad in [format!("{s}x\n"), format!("{s}\n{s}\n"), lower] {
        let e = age::parse_identities(bad.as_bytes()).expect_err("refused");
        let text = format!("{e} {e:?}");
        assert!(
            !text.contains("RDSECRET") && !text.contains("AGE-SECRET"),
            "{text}"
        );
        assert_eq!(e.to_string(), "not exactly one X25519 identity");
    }
    let e = age::decrypt_armored(&id, format!("RDSECRET9 {s}").as_bytes(), 1).expect_err("refused");
    let text = format!("{e} {e:?}");
    assert!(!text.contains("RDSECRET"), "{text}");
    assert_eq!(e.to_string(), "cannot decrypt");
}
