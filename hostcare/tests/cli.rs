#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The built `hostcare` binary's subcommands and exit codes (contract
//! §21.14), on a temp root through the `HOSTCARE_TEST_*` hooks. Task 12b's
//! `run_e2e.rs` covers the run and post-boot end to end.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const CONFIG: &str = r#"{"v": 1, "carrier": "primary", "server": "primary",
 "holds_core": true,
 "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
 "textfile_dir": "/srv/portcullis/monitoring/textfile",
 "writer_uid": 10001,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock",
 "runtime": "docker"}"#;

struct Host {
    tmp: tempfile::TempDir,
}

impl Host {
    /// A root with `/run`, `/var/lib` and a valid config.
    fn new() -> Host {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["run", "var/lib", "etc/portcullis-hostcare"] {
            fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        fs::write(
            tmp.path().join("etc/portcullis-hostcare/config.json"),
            CONFIG,
        )
        .unwrap();
        Host { tmp }
    }

    fn p(&self, host_path: &str) -> PathBuf {
        self.tmp.path().join(host_path.trim_start_matches('/'))
    }

    fn state_dir(&self) -> PathBuf {
        let d = self.p("/var/lib/portcullis-hostcare");
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    fn cmd(&self, euid: &str, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hostcare"));
        c.args(args)
            .env_clear()
            .env("HOSTCARE_TEST_ROOT", self.tmp.path())
            .env("HOSTCARE_TEST_EUID", euid)
            .stdin(Stdio::null());
        c
    }

    fn run(&self, euid: &str, args: &[&str]) -> Output {
        self.cmd(euid, args).output().unwrap()
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_and_usage() {
    let h = Host::new();
    let o = h.run("1000", &["version"]);
    assert_eq!(code(&o), 0);
    assert_eq!(
        stdout(&o),
        format!("hostcare {}\n", env!("CARGO_PKG_VERSION"))
    );
    for args in [
        &[][..],
        &["frobnicate"],
        &["request", "--kind", "reboot_now"],
        &["request", "--kind", "later", "--actor", "a"],
        &["post-boot", "--health", "maybe"],
        &["run", "--config", "relative"],
        &["status", "--bogus"],
    ] {
        let o = h.run("0", args);
        assert_eq!(code(&o), 2, "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("usage: hostcare"), "{args:?}");
    }
}

#[test]
fn check_host_unsupported_is_3() {
    let h = Host::new();
    let o = h.run("1000", &["check-host"]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stdout(&o).starts_with("unsupported "), "{}", stdout(&o));
}

#[test]
fn not_root_is_4() {
    let h = Host::new();
    for args in [
        &["enable"][..],
        &["disable"],
        &["run"],
        &["post-boot"],
        &["request", "--kind", "reboot_now", "--actor", "cli:pc"],
        &["clear-hold", "--actor", "cli:pc"],
    ] {
        let o = h.run("1000", args);
        assert_eq!(code(&o), 4, "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn bad_config_is_5() {
    let h = Host::new();
    let cfg = h.p("/etc/portcullis-hostcare/config.json");
    fs::write(&cfg, "{\"v\": 1}").unwrap();
    for args in [
        &["run"][..],
        &["post-boot"],
        &["enable"],
        &["disable"],
        &["request", "--kind", "reboot_now", "--actor", "cli:pc"],
        &["clear-hold", "--actor", "cli:pc"],
    ] {
        let o = h.run("0", args);
        assert_eq!(code(&o), 5, "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("invalid"), "{}", stderr(&o));
    }
    fs::remove_file(&cfg).unwrap();
    let o = h.run("0", &["run"]);
    assert_eq!(code(&o), 5);
    assert!(stderr(&o).contains("missing"));
    let o = h.run("0", &["run", "--config", "/etc/other.json"]);
    assert_eq!(code(&o), 5);
    // `status` has no 5: its failures are 1.
    assert_eq!(code(&h.run("1000", &["status"])), 1);
}

#[test]
fn lock_held_is_6_free_fails_closed() {
    let h = Host::new();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(h.p("/run/portcullis-hostcare.lock"))
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    for args in [
        &["run"][..],
        &["post-boot"],
        &["post-boot", "--health", "ok"],
    ] {
        let o = h.run("0", args);
        assert_eq!(code(&o), 6, "{args:?}: {}", stderr(&o));
    }
    drop(lock);
    // Free, but host care is off (no state dir): exit 1, nothing created.
    let o = h.run("0", &["run"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("nothing was checked or created"));
    assert!(!h.p("/var/lib/portcullis-hostcare").exists());
}

#[test]
fn request_and_clear_hold_store_their_files() {
    let h = Host::new();
    // Host care off: exit 1, nothing created (U3).
    let o = h.run(
        "0",
        &["request", "--kind", "reboot_now", "--actor", "cli:pc"],
    );
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(!h.p("/var/lib/portcullis-hostcare").exists());

    let d = h.state_dir();
    let o = h.run(
        "0",
        &["request", "--kind", "reboot_window", "--actor", "cli:pc"],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).starts_with("request "), "{}", stdout(&o));
    let r: serde_json::Value =
        serde_json::from_slice(&fs::read(d.join("cli-request.json")).unwrap()).unwrap();
    assert_eq!(r["kind"], "reboot_window");
    assert_eq!(r["actor"], "cli:pc");
    let mode = fs::metadata(d.join("cli-request.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let o = h.run(
        "0",
        &["request", "--kind", "reboot_now", "--actor", "Not Valid"],
    );
    assert_eq!(code(&o), 2, "{}", stderr(&o));

    // No hold: "no hold is set", nothing written (ruling C33).
    let o = h.run("0", &["clear-hold", "--actor", "alice"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), "no hold is set\n");
    assert!(!d.join("clear-hold.json").exists());

    // A hold: the file names its exact `since`.
    let st = hostcare::state::State::rebuilt("2026-12-28T08:00:00Z".parse().unwrap());
    fs::write(d.join("state.json"), serde_json::to_vec(&st).unwrap()).unwrap();
    fs::set_permissions(d.join("state.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let o = h.run("0", &["clear-hold", "--actor", "alice"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let c: serde_json::Value =
        serde_json::from_slice(&fs::read(d.join("clear-hold.json")).unwrap()).unwrap();
    assert_eq!(c["actor"], "alice");
    assert_eq!(c["hold_since"], "2026-12-28T08:00:00Z");
}

/// I2: a bad `--actor` is a usage error (2) before root (4) and config (5).
#[test]
fn bad_actor_is_2_before_root_and_config() {
    let h = Host::new();
    let bad: [&[&str]; 2] = [
        &["request", "--kind", "reboot_now", "--actor", "Not Valid"],
        &["clear-hold", "--actor", "Not Valid"],
    ];
    for args in bad {
        assert_eq!(code(&h.run("1000", args)), 2, "{args:?}");
    }
    fs::write(h.p("/etc/portcullis-hostcare/config.json"), "{}").unwrap();
    for args in bad {
        let o = h.run("0", args);
        assert_eq!(code(&o), 2, "{args:?}: {}", stderr(&o));
    }
}

/// The full status vector's document.
fn status_doc() -> Vec<u8> {
    let path = format!(
        "{}/testdata/contract/status/v1/status_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let root: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "full: primary, every nullable field set but maintenance")
        .unwrap();
    serde_json::to_vec(&case["doc"]).unwrap()
}

#[test]
fn status_prints_the_file() {
    let h = Host::new();
    let o = h.run("1000", &["status", "--json"]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("no status yet"), "{}", stderr(&o));

    let out = h.p("/srv/portcullis/hostcare-data/host");
    fs::create_dir_all(&out).unwrap();
    let doc = status_doc();
    fs::File::create(out.join("status.json"))
        .unwrap()
        .write_all(&doc)
        .unwrap();
    // Not root is fine: the status is world-readable.
    let o = h.run("1000", &["status", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(o.stdout, doc);
    let o = h.run("1000", &["status"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let text = stdout(&o);
    assert!(text.contains("host care on primary"), "{text}");
    assert!(text.contains("hold since 2026-03-29T01:21:40Z"), "{text}");

    fs::write(out.join("status.json"), b"{\"v\": 1}").unwrap();
    let o = h.run("1000", &["status", "--json"]);
    assert_eq!(code(&o), 1);
    assert!(o.stdout.is_empty());
}

#[test]
fn status_json_keys_are_the_contracts() {
    // Ruling C9: `--json` prints the bytes, so its keys are §21.6's.
    let doc: serde_json::Value = serde_json::from_slice(&status_doc()).unwrap();
    let keys: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut want = vec![
        "v",
        "server",
        "carrier",
        "written_at",
        "version",
        "tz",
        "boot_id",
        "uptime_seconds",
        "os",
        "settings",
        "updates",
        "reboot",
        "checks",
        "kernel",
        "fixes",
        "maintenance",
    ];
    let mut got = keys.clone();
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want);
}
