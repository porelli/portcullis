#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    dead_code
)]
//! Helpers shared by tests/adapters_apt.rs and tests/adapters_dnf.rs
//! (the recorded fixtures of tests/fixtures/<distro>/ through `FakeSys`).

use std::fs;
use std::path::{Path, PathBuf};

use hostcare::adapter::{adapter_for, AdapterError, AutoRun};
use hostcare::distro::{Distro, Family};
use hostcare::docs::{decode, Held, Settings};
use hostcare::exec::Output;
use hostcare::fakesys::FakeSys;
use jiff::Timestamp;

pub const APT_GET: &str = "/usr/bin/apt-get";
pub const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
pub const NEEDRESTART: &str = "/usr/sbin/needrestart";
pub const DNF: &str = "/usr/bin/dnf";
pub const DNF5: &str = "/usr/bin/dnf5";
pub const RPM: &str = "/usr/bin/rpm";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

pub const APT_SIM: &[&str] = &["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"];
pub const DPKG_FMT: &str = r"-f=${Package}\t${Version}\t${Status}\n";
pub const RPM_KERNEL: &[&str] = &[
    "-q",
    "kernel-core",
    "--qf",
    r"%{VERSION}-%{RELEASE}.%{ARCH}\n",
];

pub fn now() -> Timestamp {
    "2026-12-28T12:00:00Z".parse().unwrap()
}

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A recorded command: `<name>.txt` as stdout, `<name>.exit` (else 0).
pub fn fx(distro: &str, name: &str) -> Output {
    let dir = fixtures().join(distro);
    let stdout = fs::read(dir.join(format!("{name}.txt"))).unwrap();
    let status = fs::read_to_string(dir.join(format!("{name}.exit")))
        .map(|s| s.trim().parse().unwrap())
        .unwrap_or(0);
    Output {
        status,
        stdout,
        ..Output::default()
    }
}

pub fn fx_text(distro: &str, name: &str) -> String {
    fs::read_to_string(fixtures().join(distro).join(format!("{name}.txt"))).unwrap()
}

pub fn golden(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name),
    )
    .unwrap()
}

pub fn distro(family: Family, id: &str, version: &str, dnf5: bool) -> Distro {
    Distro {
        family,
        id: id.to_owned(),
        version_id: version.to_owned(),
        pretty_name: format!("{id} {version}"),
        dnf5,
    }
}

pub fn for_dir(dir: &str) -> Distro {
    match dir {
        "debian-12" => distro(Family::Debian, "debian", "12", false),
        "debian-13" => distro(Family::Debian, "debian", "13", false),
        "ubuntu-24.04" => distro(Family::Ubuntu, "ubuntu", "24.04", false),
        "ubuntu-26.04" => distro(Family::Ubuntu, "ubuntu", "26.04", false),
        "fedora-44" => distro(Family::Fedora, "fedora", "44", true),
        "fedora-45" => distro(Family::Fedora, "fedora", "45", true),
        "almalinux-9" => distro(Family::Rhel, "almalinux", "9.7", false),
        "almalinux-10" => distro(Family::Rhel, "almalinux", "10.1", false),
        _ => panic!("{dir}"),
    }
}

pub fn settings(updates: &str) -> Settings {
    let doc = format!(
        r#"{{"v": 1, "seq": 7, "mode": "C",
 "window": {{"days": ["sun"], "start": "03:00", "minutes": 120}},
 "grace_days": 14, "updates": "{updates}",
 "written_at": "2026-12-27T10:00:00Z", "actor": "alice"}}"#
    );
    decode::<Settings>(doc.as_bytes(), now()).unwrap()
}

pub fn fake() -> (tempfile::TempDir, FakeSys) {
    let t = tempfile::tempdir().unwrap();
    let s = FakeSys::new(t.path(), now());
    (t, s)
}

pub fn dnf_prog(dir: &str) -> &'static str {
    if dir.starts_with("fedora") {
        DNF5
    } else {
        DNF
    }
}

pub fn held(name: &str, candidate: &str) -> Held {
    Held {
        name: name.to_owned(),
        candidate: candidate.to_owned(),
    }
}

/// A managed file's bytes for the settings.
pub fn content(dir: &str, path: &str, updates: &str) -> Vec<u8> {
    let a = adapter_for(&for_dir(dir));
    let m = a
        .managed_files()
        .into_iter()
        .find(|m| m.path == path)
        .unwrap();
    (m.content)(&settings(updates))
}

/// The automatic tool's last run from `systemctl show` of `svc` (both
/// families' tests call it).
pub fn check_auto_last_run(dir: &str, svc: &str) {
    let (_t, s) = fake();
    let args = &[
        "show",
        "--timestamp=utc",
        "-p",
        "Result",
        "-p",
        "ExecMainExitTimestamp",
        svc,
    ];
    let a = adapter_for(&for_dir(dir));
    let at: Timestamp = "2026-12-27T06:12:44Z".parse().unwrap();
    s.on(SYSTEMCTL, args, Ok(fx(dir, "systemctl-show-auto")));
    assert_eq!(
        a.auto_last_run(&s).unwrap(),
        AutoRun {
            at: Some(at),
            ok: Some(true)
        }
    );
    s.on(SYSTEMCTL, args, Ok(fx(dir, "systemctl-show-auto-failed")));
    assert_eq!(
        a.auto_last_run(&s).unwrap(),
        AutoRun {
            at: Some(at),
            ok: Some(false)
        }
    );
    s.on(SYSTEMCTL, args, Ok(fx(dir, "systemctl-show-auto-never")));
    assert_eq!(a.auto_last_run(&s).unwrap(), AutoRun { at: None, ok: None });
    s.on(
        SYSTEMCTL,
        args,
        Ok(Output::ok(
            "Result=success\nExecMainExitTimestamp=Sun 2026-12-27 06:12:44 CET\n",
        )),
    );
    assert!(matches!(a.auto_last_run(&s), Err(AdapterError::Parse(_))));
}
