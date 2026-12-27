//! main.go `cli` and its subcommands: `TestMainUsage`,
//! `TestHealthcheckAndStatus`, `TestGenkeyTLSAndLinkCSR` (main_test.go),
//! the oracle vectors `cli.json` (cli_oracle_test.go: argv shapes, qr,
//! key-file states, status files, vpn.json, the link-csr key corpus,
//! PKCS#8 bytes) replayed in process with the clock pinned, and the
//! binary's argv / environment handling.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use wg::gocompat::base64::{std_decode, std_encode};
use wg::goport::{csr, pkcs8, qr};

/// main.go's `usage` constant, byte for byte.
const USAGE: &str = "usage: wg <command>

  run              run the service (environment WG_*)
  genkey <path>    write a new private key into <path> (0640); prints nothing
  keypair          print {\"private_key\",\"public_key\"} (for the host CLI)
  genkey-tls <path>  write a new P-256 TLS key into <path> (0640); prints nothing
  link-csr         print a CSR for CN link.control (key: WG_LINK_TLS_KEY)
  qr               read text on stdin, print a terminal QR code
  healthcheck      exit 0 while the status file is fresh
  status           print the status file
  providers        print a summary of vpn.json's providers
";

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

/// A fresh empty directory, removed (modes repaired first) on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wg-cli-{tag}-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&p).unwrap();
        TempDir(p)
    }
}

fn repair(p: &Path) {
    if let Ok(md) = std::fs::symlink_metadata(p) {
        if md.is_dir() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    repair(&e.path());
                }
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        repair(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn is_root(dir: &Path) -> bool {
    let p = dir.join(".probe");
    std::fs::write(&p, b"").unwrap();
    let uid = std::fs::metadata(&p).unwrap().uid();
    std::fs::remove_file(&p).unwrap();
    uid == 0
}

/// One in-process `cli` run: (exit, stdout, stderr).
fn cli(args: &[&[u8]], stdin: &[u8], env: &BTreeMap<String, String>) -> (i32, Vec<u8>, Vec<u8>) {
    let args: Vec<Vec<u8>> = args.iter().map(|a| a.to_vec()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut input = stdin;
    let code = wg::cli::run(&args, &mut input, &mut out, &mut err, &|k: &str| {
        env.get(k).cloned()
    });
    (code, out, err)
}

fn no_env() -> BTreeMap<String, String> {
    BTreeMap::new()
}

// ------------------------------------------------------------ the binary

fn wg_bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wg"))
        .args(args)
        .env_clear()
        .output()
        .expect("run wg")
}

fn check(out: &Output, code: i32, stdout: &str, stderr: &str) {
    assert_eq!(out.status.code(), Some(code), "exit code");
    assert_eq!(String::from_utf8_lossy(&out.stdout), stdout, "stdout");
    assert_eq!(String::from_utf8_lossy(&out.stderr), stderr, "stderr");
}

#[test]
fn cli_usage_exit_2() {
    check(&wg_bin(&[]), 2, "", USAGE);
    check(
        &wg_bin(&["frob"]),
        2,
        "",
        &format!("wg: unknown command \"frob\"\n{USAGE}"),
    );
    check(
        &wg_bin(&["a\"b\n"]),
        2,
        "",
        &format!("wg: unknown command \"a\\\"b\\n\"\n{USAGE}"),
    );
    for h in ["help", "-h", "--help"] {
        check(&wg_bin(&[h]), 0, USAGE, "");
    }
    check(&wg_bin(&["help", "extra"]), 0, USAGE, "");
}

#[test]
fn cli_unknown_command_quotes_invalid_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let out = Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg(OsStr::from_bytes(b"x\xffy"))
        .env_clear()
        .output()
        .expect("run wg");
    check(
        &out,
        2,
        "",
        &format!("wg: unknown command \"x\\xffy\"\n{USAGE}"),
    );
}

/// Deny-side class `env-non-utf8`: a WG_* value that isn't UTF-8 refuses
/// the subcommands that read the environment; the others don't look.
#[test]
fn env_non_utf8_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_wg"))
            .args(args)
            .env_clear()
            .env("WG_STATUS_FILE", OsStr::from_bytes(b"/tmp/\xff"))
            .output()
            .expect("run wg")
    };
    for cmd in ["link-csr", "healthcheck", "status", "providers", "run"] {
        check(
            &run(&[cmd]),
            2,
            "",
            "wg: WG_STATUS_FILE must be valid UTF-8\n",
        );
    }
    check(&run(&["help"]), 0, USAGE, "");
    let out = run(&["keypair"]);
    assert_eq!(out.status.code(), Some(0));
}

/// The `env-non-utf8` pin (`accepted/env_non_utf8.json`) replayed on the
/// binary: each case's environment exactly, Rust's exit 2 and text.
#[test]
fn env_non_utf8_pinned() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let v = vectors("accepted/env_non_utf8");
    assert_eq!(v["class"], "env-non-utf8");
    let cases = v["cases"].as_array().unwrap();
    let mut cmds = BTreeSet::new();
    for c in cases {
        let cmd = c["command"].as_str().unwrap();
        cmds.insert(cmd);
        let mut command = Command::new(env!("CARGO_BIN_EXE_wg"));
        command.arg(cmd).env_clear();
        let mut non_utf8 = 0;
        for (k, h) in c["env"].as_object().unwrap() {
            let b = hex::decode(h.as_str().unwrap()).unwrap();
            if std::str::from_utf8(&b).is_err() {
                non_utf8 += 1;
            }
            command.env(k, OsStr::from_bytes(&b));
        }
        assert_eq!(non_utf8, 1, "{cmd}: one non-UTF-8 variable");
        let out = command.output().expect("run wg");
        check(
            &out,
            i32::try_from(c["rust_exit"].as_i64().unwrap()).unwrap(),
            "",
            c["rust_stderr"].as_str().unwrap(),
        );
    }
    // Every subcommand that reads the environment is pinned.
    let want: BTreeSet<&str> = wg::cli::ENV_COMMANDS
        .iter()
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    assert_eq!(cmds, want);
}

/// The binary's stdin reaches qr; stdout is flushed before exit.
#[test]
fn binary_qr_and_keypair() {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg("qr")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"HELLO").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let mut want = Vec::new();
    qr::half_block(b"HELLO", &mut want).unwrap();
    assert_eq!(out.stdout, want);
    assert!(out.stderr.is_empty());
}

// ------------------------------------------------------------ Go tests

/// Go `TestMainUsage`.
#[test]
fn main_usage() {
    for a in ["--help", "-h", "help"] {
        let (code, out, _) = cli(&[a.as_bytes()], b"", &no_env());
        assert_eq!(code, 0);
        assert!(String::from_utf8(out).unwrap().contains("genkey"));
    }
    for a in [
        &[][..],
        &["bogus"],
        &["genkey"],
        &["genkey", "a", "b"],
        &["keypair", "x"],
        &["run", "x"],
        &["qr", "x"],
    ] {
        let args: Vec<&[u8]> = a.iter().map(|s| s.as_bytes()).collect();
        assert_eq!(cli(&args, b"", &no_env()).0, 2, "{a:?}");
    }
    let (code, out, _) = cli(&[b"keypair"], b"", &no_env());
    assert_eq!(code, 0);
    check_keypair(&out);

    let dir = TempDir::new("usage");
    let p = dir.0.join("people.key");
    std::fs::write(&p, b"").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let (code, out, err) = cli(&[b"genkey", p.to_str().unwrap().as_bytes()], b"", &no_env());
    assert_eq!((code, out.as_slice()), (0, &b""[..]));
    let b = std::fs::read_to_string(&p).unwrap();
    wg::vpndoc::parse_key(b.trim()).unwrap();
    assert!(
        !String::from_utf8_lossy(&err).contains(b.trim()),
        "genkey printed the key"
    );
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        std::fs::metadata(&p).unwrap().ino(),
        ino,
        "genkey replaced the file"
    );

    let (code, out, _) = cli(&[b"qr"], b"[Interface]\nPrivateKey = x\n", &no_env());
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains('█'));
    assert_eq!(cli(&[b"qr"], &[b'x'; 5000], &no_env()).0, 2);
}

/// Go `TestHealthcheckAndStatus` (the system clock).
#[test]
fn healthcheck_and_status() {
    let dir = TempDir::new("health");
    let p = dir.0.join("status.json");
    let mut env = BTreeMap::new();
    env.insert(
        "WG_STATUS_FILE".to_string(),
        p.to_str().unwrap().to_string(),
    );
    assert_eq!(cli(&[b"healthcheck"], b"", &env).0, 1);
    let doc = wg::status::Doc {
        mode: "apps".into(),
        edge: wg::status::Role {
            ok: true,
            error: String::new(),
        },
        ..Default::default()
    };
    wg::status::write(&p, &doc, SystemTime::now()).unwrap();
    assert_eq!(cli(&[b"healthcheck"], b"", &env).0, 0);
    let (code, out, _) = cli(&[b"status"], b"", &env);
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains("\"version\":1"));
    wg::status::write(&p, &doc, SystemTime::now() - Duration::from_secs(60)).unwrap();
    assert_eq!(cli(&[b"healthcheck"], b"", &env).0, 1);
}

/// Go `TestGenkeyTLSAndLinkCSR`.
#[test]
fn genkey_tls_and_link_csr() {
    let dir = TempDir::new("tls");
    let p = dir.0.join("link-tls.key");
    std::fs::write(&p, b"").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let ps = p.to_str().unwrap().as_bytes();
    let (code, out, err) = cli(&[b"genkey-tls", ps], b"", &no_env());
    assert_eq!((code, out.len(), err.len()), (0, 0, 0));
    assert_eq!(
        std::fs::metadata(&p).unwrap().ino(),
        ino,
        "genkey-tls replaced the file"
    );
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(cli(&[b"genkey-tls"], b"", &no_env()).0, 2);
    let mut env = BTreeMap::new();
    env.insert(
        "WG_LINK_TLS_KEY".to_string(),
        p.to_str().unwrap().to_string(),
    );
    let (code, out, err) = cli(&[b"link-csr"], b"", &env);
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    let key = std::fs::read_to_string(&p).unwrap();
    let s = String::from_utf8(out.clone()).unwrap();
    assert!(
        !s.contains("PRIVATE KEY") && !s.contains(key.trim()),
        "link-csr printed the key"
    );
    let info = csr_info(&out);
    assert_eq!(info["cn"], "link.control");
    // The TBS holds the key file's public key.
    let d = key_of_pem(key.as_bytes());
    assert_eq!(info["tbs_hex"], hex::encode(csr::tbs(&d)));
    std::fs::write(&p, b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n").unwrap();
    assert_eq!(cli(&[b"link-csr"], b"", &env).0, 1);
}

// ------------------------------------------------------------ helpers

fn check_keypair(out: &[u8]) {
    let s = std::str::from_utf8(out).unwrap();
    assert_eq!(s.len(), 123, "{s:?}");
    assert!(s.starts_with("{\"private_key\":\"") && s.ends_with("\"}\n"));
    let v: Value = serde_json::from_str(s).unwrap();
    let o = v.as_object().unwrap();
    assert_eq!(o.len(), 2);
    let private = wg::vpndoc::parse_key(o["private_key"].as_str().unwrap()).unwrap();
    let public = wg::vpndoc::parse_key(o["public_key"].as_str().unwrap()).unwrap();
    assert!(private[0] & 7 == 0 && private[31] & 128 == 0 && private[31] & 64 != 0);
    assert_eq!(wg::tunnel::public_key_of(&private).unwrap(), public);
}

fn key_of_pem(b: &[u8]) -> p256::SecretKey {
    let (blk, _) = wg::gocompat::pem::decode(b).unwrap();
    match pkcs8::parse(&blk.bytes) {
        pkcs8::Parsed::P256(k) => k,
        _ => panic!("not a P-256 key"),
    }
}

/// A DER element's header length and content length at `off`.
fn der_header(b: &[u8], off: usize) -> (usize, usize) {
    let l = b[off + 1];
    if l < 0x80 {
        return (2, l as usize);
    }
    let n = (l & 0x7f) as usize;
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | b[off + 2 + i] as usize;
    }
    (2 + n, len)
}

/// Go's csrInfo: the TBS bytes, the signature algorithm, the CN and the
/// PEM header; the signature is checked to verify with the TBS's key.
fn csr_info(out: &[u8]) -> Value {
    let (blk, rest) = wg::gocompat::pem::decode(out).unwrap();
    assert!(rest.is_empty() && blk.headers.is_empty());
    assert_eq!(blk.type_, b"CERTIFICATE REQUEST");
    let der = &blk.bytes;
    let (h, len) = der_header(der, 0);
    assert_eq!(h + len, der.len());
    let (th, tl) = der_header(der, h);
    let tbs = &der[h..h + th + tl];
    let rest = &der[h + th + tl..];
    let alg = &rest[..2 + rest[1] as usize];
    let sig = &rest[alg.len()..];
    assert_eq!(sig[0], 0x03);
    let (sh, sl) = der_header(sig, 0);
    assert_eq!(sh + sl, sig.len());
    assert_eq!(sig[sh], 0, "BIT STRING padding");
    // The public key: the TBS's last BIT STRING before [0] (65 bytes).
    let point = &tbs[tbs.len() - 2 - 65..tbs.len() - 2];
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
    let s = p256::ecdsa::Signature::from_der(&sig[sh + 1..]).unwrap();
    use p256::ecdsa::signature::Verifier;
    vk.verify(tbs, &s).expect("the CSR's signature verifies");
    let cn_at = tbs
        .windows(5)
        .position(|w| w == [0x06, 0x03, 0x55, 0x04, 0x03])
        .unwrap();
    let cn_len = tbs[cn_at + 6] as usize;
    let cn = std::str::from_utf8(&tbs[cn_at + 7..cn_at + 7 + cn_len]).unwrap();
    json!({
        "tbs_hex": hex::encode(tbs),
        "sig_alg": if alg == csr::SIG_ALG { "ECDSA-SHA256" } else { "?" },
        "alg_hex": hex::encode(alg),
        "cn": cn,
        "pem_header": std::str::from_utf8(out).unwrap().split('\n').next().unwrap(),
    })
}

fn subst(s: &str, dir: &Path) -> String {
    s.replace("{dir}", dir.to_str().unwrap())
}

fn file_content(f: &Value) -> Vec<u8> {
    if let Some(b) = f.get("content_b64") {
        return std_decode(b.as_str().unwrap().as_bytes()).unwrap();
    }
    f.get("content")
        .map(|c| c.as_str().unwrap().as_bytes().to_vec())
        .unwrap_or_default()
}

fn setup_files(dir: &Path, files: &[Value]) -> BTreeMap<String, u64> {
    let mut inodes = BTreeMap::new();
    for f in files {
        let name = f["name"].as_str().unwrap();
        let p = dir.join(name);
        let mode = f.get("mode").and_then(Value::as_u64).unwrap_or(0) as u32;
        match f.get("kind").and_then(Value::as_str).unwrap_or("") {
            "dir" => {
                std::fs::create_dir(&p).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
                if mode != 0 {
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
                }
            }
            "symlink" => {
                std::os::unix::fs::symlink(f["target"].as_str().unwrap(), &p).unwrap();
            }
            _ => {
                std::fs::write(&p, file_content(f)).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o777))
                    .unwrap();
            }
        }
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            inodes.insert(name.to_string(), md.ino());
        }
    }
    inodes
}

fn is_wg_key_file(b: &[u8]) -> bool {
    if b.len() != 45 || b[44] != b'\n' {
        return false;
    }
    match wg::vpndoc::parse_key(std::str::from_utf8(&b[..44]).unwrap_or("")) {
        Ok(k) => k[0] & 7 == 0 && k[31] & 128 == 0 && k[31] & 64 != 0,
        Err(()) => false,
    }
}

fn is_tls_key_file(b: &[u8]) -> bool {
    let Some((blk, rest)) = wg::gocompat::pem::decode(b) else {
        return false;
    };
    if blk.type_ != b"PRIVATE KEY" || !rest.is_empty() || !blk.headers.is_empty() {
        return false;
    }
    match pkcs8::parse(&blk.bytes) {
        pkcs8::Parsed::P256(k) => *pkcs8::marshal_p256(&k) == blk.bytes,
        _ => false,
    }
}

/// Go's fileState.
fn file_state(
    dir: &Path,
    name: &str,
    before: &BTreeMap<String, u64>,
    orig: &BTreeMap<String, Vec<u8>>,
) -> Value {
    let p = dir.join(name);
    let Ok(md) = std::fs::symlink_metadata(&p) else {
        return json!({"exists": false});
    };
    let mut st = serde_json::Map::new();
    st.insert("exists".into(), json!(true));
    st.insert("mode".into(), json!(md.permissions().mode() & 0o777));
    if let Some(ino) = before.get(name) {
        st.insert("same_inode".into(), json!(md.ino() == *ino));
    }
    if md.is_dir() {
        st.insert("kind".into(), json!("dir"));
        return Value::Object(st);
    }
    if md.file_type().is_symlink() {
        // A symlink's own mode is the platform's: not compared (as the
        // oracle).
        st.remove("mode");
        st.insert("kind".into(), json!("symlink"));
        return Value::Object(st);
    }
    st.insert("kind".into(), json!("file"));
    st.insert("size".into(), json!(md.len()));
    let b = std::fs::read(&p).unwrap_or_default();
    let content = if b.is_empty() {
        "empty"
    } else if is_wg_key_file(&b) {
        "wgkey"
    } else if is_tls_key_file(&b) {
        "tlskey"
    } else if orig.get(name).is_some_and(|o| *o == b) {
        "same"
    } else {
        "other"
    };
    st.insert("content".into(), json!(content));
    Value::Object(st)
}

fn stdin_of(s: &Value) -> Vec<u8> {
    match s.get("fill").and_then(Value::as_str) {
        None => s
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec(),
        Some(fill) => {
            let n = s["n"].as_u64().unwrap() as usize;
            fill.as_bytes().iter().copied().cycle().take(n).collect()
        }
    }
}

/// The pinned deny-side cases of a class (`pin`: `accepted/<file>`, named
/// whole so `vectors_manifest.rs` finds it): name → (Go, Rust) answers.
fn pinned(pin: &str, class: &str) -> BTreeMap<String, Value> {
    assert!(pin.starts_with("accepted/"), "{pin}");
    let v = vectors(pin);
    assert_eq!(v["class"], class);
    let mut out = BTreeMap::new();
    for c in v["cases"].as_array().unwrap() {
        let prev = out.insert(c["name"].as_str().unwrap().to_string(), c.clone());
        assert!(prev.is_none(), "{} pinned twice", c["name"]);
    }
    out
}

/// The cli oracle's clock: 2026-11-13T10:01:00Z.
fn cli_now() -> SystemTime {
    let v = vectors("cli");
    let t =
        wg::gocompat::gotime::parse_rfc3339_nano(v["now"].as_str().unwrap().as_bytes()).unwrap();
    wg::clock::to_system_time(t)
}

/// Pins this thread's clock (test-hooks); the diffharness build has only
/// its file clock, so the clock-dependent vectors are skipped there.
fn pin_clock(t: Option<SystemTime>) {
    #[cfg(not(feature = "diffharness"))]
    wg::clock::set(t);
    #[cfg(feature = "diffharness")]
    let _ = t;
}

/// One case in a fresh directory: Go's result shape.
fn run_case(c: &Value, now: SystemTime) -> (Value, Vec<u8>) {
    let dir = TempDir::new("case");
    let files = c
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let inodes = setup_files(&dir.0, &files);
    let mut orig = BTreeMap::new();
    for f in &files {
        let kind = f.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind.is_empty() || kind == "file" {
            orig.insert(f["name"].as_str().unwrap().to_string(), file_content(f));
        }
    }
    let args: Vec<String> = c["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| subst(a.as_str().unwrap(), &dir.0))
        .collect();
    let env: BTreeMap<String, String> = c
        .get("env")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), subst(v.as_str().unwrap(), &dir.0)))
                .collect()
        })
        .unwrap_or_default();
    pin_clock(Some(now));
    let argv: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let (code, out, err) = cli(&argv, &stdin_of(&c["stdin"]), &env);
    pin_clock(None);
    let mut res = serde_json::Map::new();
    res.insert("exit".into(), json!(code));
    res.insert("stderr".into(), json!(String::from_utf8(err).unwrap()));
    let first = args.first().map(String::as_str);
    if first == Some("keypair") && code == 0 {
        check_keypair(&out);
        res.insert("stdout_shape".into(), json!("keypair"));
    } else if first == Some("link-csr") && code == 0 {
        res.insert("csr".into(), csr_info(&out));
    } else if let Ok(s) = std::str::from_utf8(&out) {
        res.insert("stdout".into(), json!(s));
    } else {
        res.insert("stdout_b64".into(), json!(std_encode(&out)));
    }
    if let Some(chk) = c.get("check").and_then(Value::as_array) {
        let mut after = serde_json::Map::new();
        for n in chk {
            let n = n.as_str().unwrap();
            after.insert(n.into(), file_state(&dir.0, n, &inodes, &orig));
        }
        res.insert("after".into(), Value::Object(after));
    }
    (Value::Object(res), out)
}

fn without(v: &Value, keys: &[&str]) -> Value {
    let mut m = v.as_object().unwrap().clone();
    for k in keys {
        m.remove(*k);
    }
    Value::Object(m)
}

// ------------------------------------------------------------ vectors

/// cli.json's cases: every argv shape, qr input, key-file state, status
/// file and vpn.json, in process with the oracle's clock.
#[test]
#[cfg_attr(feature = "diffharness", ignore = "needs the test-hooks clock")]
fn cli_vectors() {
    let v = vectors("cli");
    let now = cli_now();
    let probe = TempDir::new("probe");
    let root = is_root(&probe.0);
    let qr_pins = pinned("accepted/cli_qr_too_long", "qr-too-long");
    let mut seen_pins = BTreeSet::new();
    let mut n = 0;
    for (i, r) in v["cases"].as_array().unwrap().iter().enumerate() {
        let c = &r["case"];
        let name = c["name"].as_str().unwrap();
        if root && c.get("nonroot").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        n += 1;
        let (got, out) = run_case(c, now);
        if r.get("panic") == Some(&json!(true)) {
            // Class qr-too-long: Go panics (nothing on stdout).
            let key = format!("{name} {}", stdin_of(&c["stdin"]).len());
            let pin = qr_pins
                .get(&key)
                .unwrap_or_else(|| panic!("case {i} {key}: Go panicked, not pinned"));
            seen_pins.insert(key);
            assert_eq!(r["stdout"], "", "case {i}");
            assert_eq!(got["exit"], pin["rust_exit"], "case {i}");
            assert_eq!(got["stderr"], pin["rust_stderr"], "case {i}");
            assert_eq!(got["stdout"], "", "case {i}");
            continue;
        }
        let input = stdin_of(&c["stdin"]);
        // A Go stdin text with invalid UTF-8 reached the vector as U+FFFD
        // (JSON): the exact bytes differ, the shape is checked instead.
        let lossy = String::from_utf8_lossy(&input).contains('\u{fffd}');
        let want = without(r, &["case"]);
        if lossy {
            assert_eq!(
                without(&got, &["stdout"]),
                without(&want, &["stdout"]),
                "case {i} {name}"
            );
            assert!(qr_decode(&out).is_some(), "case {i}: undecodable");
        } else {
            assert_eq!(got, want, "case {i} {name}");
        }
    }
    assert!(n > 200, "{n} cases");
    let pinned_names: BTreeSet<String> = qr_pins.keys().cloned().collect();
    assert_eq!(
        seen_pins, pinned_names,
        "the pinned cases are exactly Go's panics"
    );
}

/// cli.json's linkcsr_keys: link-csr over the PKCS#8 corpus (Go's
/// acceptance, refusal texts and, on success, the TBS bytes).
#[test]
fn linkcsr_key_vectors() {
    let v = vectors("cli");
    let now = cli_now();
    let rsa = pinned("accepted/linkcsr_rsa_text", "linkcsr-rsa-text");
    let mut seen = BTreeSet::new();
    let mut accepted = 0;
    for (i, k) in v["linkcsr_keys"].as_array().unwrap().iter().enumerate() {
        let name = k["name"].as_str().unwrap();
        let content = std_decode(k["key_b64"].as_str().unwrap().as_bytes()).unwrap();
        let mut file = json!({"name": "k", "mode": 0o640});
        if !content.is_empty() {
            file["content_b64"] = json!(std_encode(&content));
        }
        let c = json!({"name": name, "args": ["link-csr"], "env": {"WG_LINK_TLS_KEY": "{dir}/k"},
            "stdin": {}, "files": [file]});
        let (got, _) = run_case(&c, now);
        let want = without(k, &["name", "key_b64"]);
        if let Some(pin) = rsa.get(name) {
            seen.insert(name.to_string());
            assert_eq!(want["stderr"], pin["go_stderr"], "case {i} {name}");
            assert_eq!(got["stderr"], pin["rust_stderr"], "case {i} {name}");
            assert_eq!((&got["exit"], &want["exit"]), (&json!(1), &json!(1)));
            assert_eq!(got["stdout"], "", "case {i}");
            continue;
        }
        if want.get("csr").is_some() {
            accepted += 1;
        }
        assert_eq!(got, want, "case {i} {name}");
    }
    assert!(accepted >= 10, "{accepted} accepted keys");
    let names: BTreeSet<String> = rsa.keys().cloned().collect();
    assert_eq!(seen, names, "every pinned rsa case is in the corpus");
}

/// cli.json's pkcs8: Go's MarshalPKCS8PrivateKey PEM for fixed scalars.
#[test]
fn pkcs8_bytes_match_go() {
    let v = vectors("cli");
    let cases = v["pkcs8"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let d = hex::decode(c["d_hex"].as_str().unwrap()).unwrap();
        let k = p256::SecretKey::from_slice(&d).unwrap();
        let der = pkcs8::marshal_p256(&k);
        assert_eq!(der.len(), 138);
        let pem = pkcs8::pem_private_key(&der);
        assert_eq!(
            std::str::from_utf8(&pem).unwrap(),
            c["pem"].as_str().unwrap()
        );
        // gocompat's PEM encoder agrees with the zeroing one.
        let g = wg::gocompat::pem::encode_to_memory(&wg::gocompat::pem::Block {
            type_: b"PRIVATE KEY".to_vec(),
            headers: Default::default(),
            bytes: der.to_vec(),
        })
        .unwrap();
        assert_eq!(*pem, g);
    }
}

/// The CSR for a fixed key: Go's TBS bytes, Go's algorithm, a signature
/// that verifies (the signature bytes themselves are masked: Go's are
/// randomised).
#[test]
fn link_csr_structure_matches_go() {
    let v = vectors("cli");
    let ok = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["case"]["name"] == "link-csr ok")
        .unwrap();
    let pem = ok["case"]["files"][0]["content"].as_str().unwrap();
    let k = key_of_pem(pem.as_bytes());
    let out = csr::link_csr(&k);
    let info = csr_info(&out);
    assert_eq!(info, ok["csr"]);
    // No SAN or other extension request: the attributes are empty.
    assert!(info["tbs_hex"].as_str().unwrap().ends_with("a000"));
}

/// Decodes a half-block rendering back to its text (rqrr on the grid).
fn qr_decode(out: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(out).ok()?;
    let mut rows: Vec<Vec<bool>> = Vec::new();
    for line in s.lines() {
        let (mut top, mut bottom) = (Vec::new(), Vec::new());
        for ch in line.chars() {
            let (t, b) = match ch {
                ' ' => (true, true),
                '▄' => (true, false),
                '█' => (false, false),
                '▀' => (false, true),
                _ => return None,
            };
            top.push(t);
            bottom.push(b);
        }
        rows.push(top);
        rows.push(bottom);
    }
    let h = rows.len();
    let w = rows.iter().map(Vec::len).max()?;
    const SCALE: usize = 4;
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w * SCALE, h * SCALE, |x, y| {
        let black = rows[y / SCALE].get(x / SCALE).copied().unwrap_or(false);
        if black {
            0
        } else {
            255
        }
    });
    let grids = img.detect_grids();
    let g = grids.first()?;
    let mut text = Vec::new();
    g.decode_to(&mut text).ok()?;
    Some(text)
}

/// D17: every qr output decodes to its input (and Go's equal ours byte
/// for byte where the vector holds the exact input: cli_vectors).
#[test]
fn qr_decodes_to_input() {
    let v = vectors("cli");
    let mut n = 0;
    for r in v["cases"].as_array().unwrap() {
        let c = &r["case"];
        if c["args"] != json!(["qr"]) || r.get("exit") != Some(&json!(0)) {
            continue;
        }
        let input = stdin_of(&c["stdin"]);
        let (code, out, _) = cli(&[b"qr"], &input, &no_env());
        assert_eq!(code, 0);
        assert_eq!(
            qr_decode(&out).as_deref(),
            Some(input.as_slice()),
            "{input:?}"
        );
        n += 1;
    }
    for text in [&b"\x00\xff\xfe"[..], b"0", b"A", b"x"] {
        let (code, out, _) = cli(&[b"qr"], text, &no_env());
        assert_eq!(code, 0);
        assert_eq!(qr_decode(&out).as_deref(), Some(text));
    }
    assert!(n >= 20, "{n} qr cases");
}

/// genkey / genkey-tls rewrite the file in place: the inode stays (the
/// single-file bind mount pins it), the mode becomes 0640.
#[test]
fn genkey_writes_in_place_same_inode() {
    let dir = TempDir::new("inplace");
    for (cmd, check) in [
        ("genkey", is_wg_key_file as fn(&[u8]) -> bool),
        ("genkey-tls", is_tls_key_file),
    ] {
        let p = dir.0.join(cmd);
        std::fs::write(&p, vec![b'o'; 4000]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o604)).unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        let (code, out, err) = cli(
            &[cmd.as_bytes(), p.to_str().unwrap().as_bytes()],
            b"",
            &no_env(),
        );
        assert_eq!((code, out.len(), err.len()), (0, 0, 0), "{cmd}");
        let md = std::fs::metadata(&p).unwrap();
        assert_eq!(md.ino(), ino, "{cmd} replaced the file");
        assert_eq!(md.permissions().mode() & 0o777, 0o640, "{cmd}");
        assert!(check(&std::fs::read(&p).unwrap()), "{cmd} wrote no key");
        // A second run writes a different key into the same inode.
        let before = std::fs::read(&p).unwrap();
        cli(
            &[cmd.as_bytes(), p.to_str().unwrap().as_bytes()],
            b"",
            &no_env(),
        );
        assert_ne!(
            std::fs::read(&p).unwrap(),
            before,
            "{cmd}: the same key twice"
        );
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino);
    }
}

/// Private keys never reach stdout / stderr (but keypair's own stdout),
/// the error texts or Debug output.
#[test]
fn keypair_never_logs() {
    let dir = TempDir::new("nolog");
    // keypair: the private key only in the one stdout document.
    let out = wg_bin(&["keypair"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    check_keypair(&out.stdout);
    // genkey / genkey-tls print nothing at all.
    for cmd in ["genkey", "genkey-tls"] {
        let p = dir.0.join(cmd);
        let out = wg_bin(&[cmd, p.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(0));
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "{cmd} printed"
        );
    }
    // link-csr prints the request, never the key (PEM or DER base64).
    let key = std::fs::read(dir.0.join("genkey-tls")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg("link-csr")
        .env_clear()
        .env("WG_LINK_TLS_KEY", dir.0.join("genkey-tls"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8(out.stdout).unwrap();
    let (blk, _) = wg::gocompat::pem::decode(&key).unwrap();
    let scalar_b64 = std_encode(&blk.bytes[36..68]);
    assert!(!s.contains("PRIVATE") && !s.contains(&scalar_b64[..20]));
    assert!(!s.contains(&hex::encode(&blk.bytes[36..68])));
    // A refused key file: the texts name no content.
    std::fs::write(
        dir.0.join("bad"),
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let mut env = BTreeMap::new();
    env.insert(
        "WG_LINK_TLS_KEY".into(),
        dir.0.join("bad").to_str().unwrap().into(),
    );
    let (_, _, err) = cli(&[b"link-csr"], b"", &env);
    assert_eq!(
        String::from_utf8(err).unwrap(),
        "wg link-csr: the TLS key file holds no PKCS#8 key (run wg genkey-tls)\n"
    );
    // p256's SecretKey Debug carries no key bytes; the error types carry
    // none at all. (The WireGuard key is a bare Zeroizing<[u8; 32]>, whose
    // Debug would print it: it is never formatted.)
    let k = key_of_pem(&key);
    let dbg = format!("{k:?}");
    assert!(!dbg.contains(&hex::encode(&blk.bytes[36..68])), "{dbg}");
    assert_eq!(format!("{:?}", wg::tunnel::RngError), "RngError");
    assert_eq!(format!("{:?}", wg::tunnel::KeyError), "KeyError");
}

/// `keypair-public-key` (accepted/keypair_public_key.json): no private key
/// reaches the refusal (X25519 clamps; the base point has prime order), so
/// the pin has no refused case; its `not_refused` scalars derive Go's
/// public keys.
#[test]
fn deny_side_keypair_public_key_pinned() {
    let pin: serde_json::Value =
        serde_json::from_slice(&vector_files::bytes("accepted/keypair_public_key")).unwrap();
    assert_eq!(pin["class"], "keypair-public-key");
    assert!(pin["cases"].as_array().unwrap().is_empty());
    let cases = pin["not_refused"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let k: [u8; 32] = hex::decode(c["private_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(c["go"], c["rust"], "{name}");
        assert_eq!(
            hex::encode(wg::tunnel::public_key_of(&k).unwrap()),
            c["rust"]["public_hex"].as_str().unwrap(),
            "{name}"
        );
    }
}

/// tunnel's keys: Go's clamp and X25519 with the base point.
#[test]
fn tunnel_keys() {
    let k = wg::tunnel::generate_key().unwrap();
    assert!(k[0] & 7 == 0 && k[31] & 128 == 0 && k[31] & 64 != 0);
    // RFC 7748 §6.1: Alice's key pair.
    let a =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
    let mut a32 = [0u8; 32];
    a32.copy_from_slice(&a);
    assert_eq!(
        hex::encode(wg::tunnel::public_key_of(&a32).unwrap()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(wg::tunnel::key_string(&[0u8; 32]).len(), 44);
}
