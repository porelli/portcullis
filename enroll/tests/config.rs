//! startup_vectors: config::load replayed on Go's own answers
//! (tests/vectors/startup.json, oracle_startup_test.go `generateStartup`):
//! for every env / secret-file case (defaults, empty values, every value
//! set, secret files missing, short, exactly 32 bytes, empty, trimmed by
//! Unicode spaces, multi-byte, invalid UTF-8, directories, mode 000, an
//! untraversable or file-shaped secrets dir, a trailing slash, the
//! role-id / secret-id outcomes, map files with comments, CRLF, Unicode
//! keys, unreadable or a directory, INVITE_PROTECTED_GROUPS shapes), the
//! same files are made in a temp dir and load's values must equal the
//! ones Go derived with its own functions, and its log lines must be the
//! real main()'s, in order, up to its Domain line. The Vault line between
//! them is `VaultAuth::startup_line` (main.go:574-578), against the
//! recording server of tests/support/fake_vault.rs when the case has
//! Vault answers (`Vault AppRole login OK (<addr>)` and the login's
//! failures), its requests compared with Go's.
//!
//! Plus: a non-UTF-8 env value refuses to start without printing it (the
//! recorded start-up strictness), and Debug never shows a secret.
//!
//! Must run as a non-root user (mode 000 must refuse): CI runs it as one,
//! the checks container as 65534.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use enroll::config::{self, Config, SecretBytes, StartupError};
use enroll::vault_auth::VaultAuth;
use serde_json::Value;
use support::fake_vault::{Answer, FakeVault};

mod support;

/// The secret marker of the URL refusal vectors (never in any output).
const MARKER: &str = "RDSECRET";

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/startup.json");
    serde_json::from_slice(&fs::read(&path).expect("read startup.json")).expect("parse")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("{k} is not a string"))
}

fn secret_hex(x: &Option<SecretBytes>) -> String {
    x.as_ref()
        .map(|s| hex::encode(s.expose()))
        .unwrap_or_default()
}

/// Go's secretRead of an invite secret: the value, or the error text.
fn invite_read(path: &str, sub: &dyn Fn(&str) -> String) -> (String, String) {
    match config::read_invite_secret(&config::read_file, path) {
        Ok(v) => (hex::encode(v.expose()), String::new()),
        Err(e) => (String::new(), sub(&e.to_string())),
    }
}

fn secret_file_read(path: &str, sub: &dyn Fn(&str) -> String) -> (String, String) {
    match config::read_secret_file(&config::read_file, path) {
        Ok(v) => (hex::encode(v.expose()), String::new()),
        Err(e) => (String::new(), sub(&e.to_string())),
    }
}

fn make_tree(dir: &Path, files: &[Value]) {
    fs::create_dir_all(dir).unwrap();
    for f in files {
        let p = dir.join(s(f, "path"));
        if f["dir"].as_bool().unwrap() {
            fs::create_dir(&p).unwrap();
        } else {
            fs::write(&p, hex::decode(f["data"].as_str().unwrap_or("")).unwrap()).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    // Modes last, innermost first (as the oracle).
    for f in files.iter().rev() {
        let mode = u32::try_from(f["mode"].as_u64().unwrap()).unwrap();
        fs::set_permissions(dir.join(s(f, "path")), fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn unmake_tree(dir: &Path, files: &[Value]) {
    for f in files {
        let _ = fs::set_permissions(dir.join(s(f, "path")), fs::Permissions::from_mode(0o700));
    }
    fs::remove_dir_all(dir).unwrap();
}

fn hex_list(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn startup_vectors() {
    // Every startup vector's output and error texts (the log, the refusal,
    // the derived secret-read errors) are scanned for the marker the URL
    // cases put in their user information.
    assert!(
        euid_nonzero(),
        "startup_vectors must run as a non-root user (mode 000 must refuse)"
    );
    for p in ["/run/secrets/portcullis-enroll", "/etc/group-gate/map.conf"] {
        assert!(
            fs::symlink_metadata(p).is_err(),
            "{p} exists on this host; the defaults case reads it"
        );
    }
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 30, "only {} startup vectors", cases.len());
    let root = std::env::temp_dir().join(format!("enroll-startup-{}", std::process::id()));
    let mut seen = 0;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    for (i, c) in cases.iter().enumerate() {
        let name = s(c, "name");
        let dir: PathBuf = root.join(i.to_string());
        let files = c["files"].as_array().cloned().unwrap_or_default();
        make_tree(&dir, &files);
        let d = dir.to_str().unwrap().to_string();
        // The case's Vault (none: nothing listens where it points).
        let answers: Vec<Answer> = c["vault"]
            .as_array()
            .map(|a| a.iter().map(Answer::from_json).collect())
            .unwrap_or_default();
        let srv = c["vault"]
            .is_array()
            .then(|| rt.block_on(FakeVault::start(answers)));
        let hostport = srv.as_ref().map(|s| s.hostport.clone()).unwrap_or_default();
        let sub = |t: &str| {
            let t = t.replace(&d, "$DIR");
            if hostport.is_empty() {
                t
            } else {
                t.replace(&hostport, "$HOSTPORT")
            }
        };
        let env: BTreeMap<String, String> = c["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, val)| {
                let v = val.as_str().unwrap().replace("$DIR", &d);
                (k.clone(), v.replace("$HOSTPORT", &hostport))
            })
            .collect();
        let get = |k: &str| env.get(k).map(|x| x.as_bytes().to_vec());
        let want_log: Vec<String> = hex_list(&c["log"]);
        for l in &want_log {
            assert!(!l.contains(MARKER), "{name}: a secret marker in Go's log");
        }
        if c["fatal"].as_bool() == Some(true) {
            // main refused to start: its one log.Fatal line, exit 1.
            let e = match config::load(&get, &config::read_file) {
                Err(e) => e,
                Ok(_) => panic!("{name}: Go refused to start, Rust loaded"),
            };
            let line = e.log_line();
            assert!(
                !line.contains(MARKER),
                "{name}: a secret marker in the refusal"
            );
            assert_eq!(vec![sub(&line)], want_log, "{name}: refusal line");
            if let Some(srv) = srv {
                let (_, _, problems, used) =
                    rt.block_on(srv.finish(std::time::Duration::from_millis(20)));
                assert!(problems.is_empty() && used == 0, "{name}: Vault reached");
            }
            unmake_tree(&dir, &files);
            seen += 1;
            continue;
        }
        let (cfg, lines) = config::load(&get, &config::read_file)
            .unwrap_or_else(|e| panic!("{name}: load refused: {e}"));
        let want = &c["derived"];
        check_derived(name, &cfg, want, &sub);

        // The log: load's lines, the Vault login's, then the ready lines.
        let vault_line = rt.block_on(VaultAuth::from_config(&cfg).startup_line());
        let mut got: Vec<String> = lines.iter().map(|l| sub(l)).collect();
        got.push(sub(&String::from_utf8_lossy(&vault_line)));
        if let Some(srv) = srv {
            let (reqs, _, problems, used) =
                rt.block_on(srv.finish(std::time::Duration::from_millis(20)));
            assert!(problems.is_empty(), "{name}: vault server: {problems:?}");
            let n = c["vault"].as_array().map(Vec::len).unwrap_or(0);
            assert_eq!(used, n, "{name}: vault answers used");
            let got_reqs: Vec<Value> = reqs
                .iter()
                .map(|r| serde_json::json!({"head": hex::encode(&r.head), "body": hex::encode(&r.body)}))
                .collect();
            let want_reqs = c["vault_requests"].as_array().cloned().unwrap_or_default();
            assert_eq!(got_reqs, want_reqs, "{name}: vault requests");
        }
        got.extend(cfg.ready_lines().iter().map(|l| sub(l)));
        for l in &got {
            assert!(!l.contains(MARKER), "{name}: a secret marker in the log");
        }
        assert_eq!(got, want_log, "{name}: log lines");
        unmake_tree(&dir, &files);
        seen += 1;
    }
    let _ = fs::remove_dir_all(&root);
    assert_eq!(seen, cases.len());
}

fn check_derived(name: &str, cfg: &Config, want: &Value, sub: &dyn Fn(&str) -> String) {
    let path = |p: &Path| sub(p.to_str().unwrap());
    let strings: [(&str, String); 16] = [
        ("vault_addr", sub(&cfg.vault_addr)),
        ("vault_approle_mount", cfg.vault_approle_mount.clone()),
        ("vault_role_id_file", path(&cfg.vault_role_id_file)),
        ("vault_secret_id_file", path(&cfg.vault_secret_id_file)),
        ("ldap_url", cfg.ldap_url.clone()),
        ("ldap_base_dn", cfg.ldap_base_dn.clone()),
        ("ldap_bind_dn", cfg.ldap_bind_dn.clone()),
        (
            "ldap_bind_password",
            hex::encode(cfg.ldap_bind_password.expose()),
        ),
        ("domain", cfg.domain.clone()),
        ("listen_addr", cfg.listen_addr.clone()),
        ("cert_ttl", cfg.cert_ttl.clone()),
        ("pki_role", cfg.pki_role.clone()),
        ("secrets_dir", sub(&cfg.secrets_dir)),
        ("keycloak_url", cfg.keycloak_url.clone()),
        ("keycloak_secret_file", path(&cfg.keycloak_secret_file)),
        ("invite_oidc_addr", cfg.invite_oidc_addr.clone()),
    ];
    for (k, got) in strings {
        assert_eq!(got, s(want, k), "{name}: {k}");
    }
    let dir = &cfg.secrets_dir;
    for (k, got) in [
        ("invite_client_secret", &cfg.invite_client_secret),
        ("invite_api_secret", &cfg.invite_api_secret),
        ("nodeadm_api_secret", &cfg.nodeadm_api_secret),
    ] {
        let file = k.replace('_', "-");
        let w = &want[k];
        // The value load kept (fixture bytes only: never a real secret).
        assert!(secret_hex(got) == s(w, "value"), "{name}: {k} value");
        let (val, err) = invite_read(&format!("{dir}/{file}"), sub);
        assert!(val == s(w, "value"), "{name}: {k} re-read value");
        assert!(
            !err.contains(MARKER),
            "{name}: {k}: a secret marker in the error"
        );
        assert_eq!(err, s(w, "err"), "{name}: {k} error");
    }
    for (k, p) in [
        ("role_id", &cfg.vault_role_id_file),
        ("secret_id", &cfg.vault_secret_id_file),
    ] {
        let (val, err) = secret_file_read(p.to_str().unwrap(), sub);
        assert!(val == s(&want[k], "value"), "{name}: {k} value");
        assert!(
            !err.contains(MARKER),
            "{name}: {k}: a secret marker in the error"
        );
        assert_eq!(err, s(&want[k], "err"), "{name}: {k} error");
    }
    let groups: Vec<String> = cfg.protected_groups.iter().map(hex::encode).collect();
    assert_eq!(
        groups,
        hex_list(&want["protected_groups"]),
        "{name}: protected groups"
    );
}

/// The test's own effective uid is not 0 (a file of mode 000 refuses).
fn euid_nonzero() -> bool {
    let probe = std::env::temp_dir().join(format!("enroll-euid-{}", std::process::id()));
    fs::write(&probe, b"x").unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read(&probe).is_ok();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&probe).unwrap();
    !readable
}

/// An env value Go uses as a string that isn't UTF-8 refuses to start,
/// naming the variable and never its value (recorded start-up strictness,
/// D13 class); the password and INVITE_PROTECTED_GROUPS stay bytes.
#[test]
fn non_utf8_env_refuses_to_start() {
    let none = |_: &std::path::Path| -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(2))
    };
    for key in [
        "VAULT_ADDR",
        "VAULT_APPROLE_MOUNT",
        "VAULT_ROLE_ID_FILE",
        "VAULT_SECRET_ID_FILE",
        "LLDAP_URL",
        "LLDAP_BASE_DN",
        "LLDAP_BIND_DN",
        "PORTCULLIS_DOMAIN",
        "LISTEN_ADDR",
        "CERT_TTL",
        "PKI_ROLE",
        "ENROLL_SECRETS_DIR",
        "KEYCLOAK_URL",
        "GATE_MAP_FILE",
        "INVITE_OIDC_ADDR",
    ] {
        let get = |k: &str| (k == key).then(|| b"secret\xffvalue".to_vec());
        let err = config::load(&get, &none).unwrap_err();
        assert_eq!(err, StartupError::NotUtf8(key));
        let text = err.to_string();
        assert_eq!(text, format!("{key} is not valid UTF-8"));
        assert!(!text.contains("secret"), "{text}");
    }
    let get = |k: &str| match k {
        "LLDAP_BIND_PASSWORD" => Some(b"pw\xff".to_vec()),
        "INVITE_PROTECTED_GROUPS" => Some(b"g\xff,h".to_vec()),
        _ => None,
    };
    let (cfg, _) = config::load(&get, &none).unwrap();
    assert_eq!(cfg.ldap_bind_password.expose(), b"pw\xff");
    assert!(cfg.protected_groups.contains(b"g\xff".as_slice()));
    assert!(cfg.protected_groups.contains(b"h".as_slice()));
}

/// Debug of the config (and so of any error carrying it) never shows a
/// secret; the env the loader reads is exactly Go's list (D13).
#[test]
fn secrets_never_in_debug_and_only_documented_env() {
    let seen = std::cell::RefCell::new(Vec::new());
    let get = |k: &str| {
        seen.borrow_mut().push(k.to_string());
        Some(format!("value-of-{k}-0123456789abcdef0123456789abcdef").into_bytes())
    };
    let read = |_: &std::path::Path| -> std::io::Result<Vec<u8>> {
        Ok(b"file-secret-0123456789abcdef0123456789abcdef".to_vec())
    };
    let (cfg, lines) = config::load(&get, &read).unwrap();
    assert!(lines.is_empty(), "{lines:?}");
    assert!(cfg.invite_client_secret.is_some() && cfg.nodeadm_api_secret.is_some());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("file-secret"), "{dbg}");
    assert!(!dbg.contains("value-of-LLDAP_BIND_PASSWORD"), "{dbg}");
    let mut keys = seen.into_inner();
    keys.sort();
    keys.dedup();
    let mut want = vec![
        "CERT_TTL",
        "ENROLL_SECRETS_DIR",
        "GATE_MAP_FILE",
        "INVITE_OIDC_ADDR",
        "INVITE_PROTECTED_GROUPS",
        "KEYCLOAK_URL",
        "LISTEN_ADDR",
        "LLDAP_BASE_DN",
        "LLDAP_BIND_DN",
        "LLDAP_BIND_PASSWORD",
        "LLDAP_URL",
        "PKI_ROLE",
        "PORTCULLIS_DOMAIN",
        "VAULT_ADDR",
        "VAULT_APPROLE_MOUNT",
        "VAULT_ROLE_ID_FILE",
        "VAULT_SECRET_ID_FILE",
    ];
    want.sort();
    assert_eq!(keys, want);
}

/// Go's `TestProtectedGroupsFromTheMap` (invite_test.go:334), on
/// protected_group_set itself.
#[test]
fn protected_groups_from_the_map() {
    let read = |_: &std::path::Path| -> std::io::Result<Vec<u8>> {
        Ok(b"# x\nhub=lldap_admin\nmetrics=grafana_admins\nwiki=users_wiki\n".to_vec())
    };
    let set = config::protected_group_set(b"", std::path::Path::new("/m"), &read);
    for g in ["lldap_admin", "lldap_password_manager", "grafana_admins"] {
        assert!(set.contains(g.as_bytes()), "{g}");
    }
    assert!(!set.contains(b"users_wiki".as_slice()));
}
