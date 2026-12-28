#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 7: the apt and dnf adapters against the recorded fixtures
//! (tests/fixtures/<distro>/, README there) through `FakeSys`.

use std::fs;
use std::path::{Path, PathBuf};

use hostcare::adapter::{
    adapter_for, debvercmp, rpmvercmp, AdapterError, AutoRun, RUNTIME_PACKAGES,
};
use hostcare::distro::{Distro, Family};
use hostcare::docs::{decode, Held, RebootReason, Settings, UpdatesTool};
use hostcare::exec::{ExecError, Output};
use hostcare::fakesys::FakeSys;
use hostcare::sys::Space;
use jiff::Timestamp;

const APT_GET: &str = "/usr/bin/apt-get";
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const NEEDRESTART: &str = "/usr/sbin/needrestart";
const DNF: &str = "/usr/bin/dnf";
const DNF5: &str = "/usr/bin/dnf5";
const RPM: &str = "/usr/bin/rpm";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

const APT_SIM: &[&str] = &["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"];
const DPKG_FMT: &str = r"-f=${Package}\t${Version}\t${Status}\n";
const RPM_KERNEL: &[&str] = &[
    "-q",
    "kernel-core",
    "--qf",
    r"%{VERSION}-%{RELEASE}.%{ARCH}\n",
];

fn now() -> Timestamp {
    "2026-12-28T12:00:00Z".parse().unwrap()
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A recorded command: `<name>.txt` as stdout, `<name>.exit` (else 0).
fn fx(distro: &str, name: &str) -> Output {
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

fn fx_text(distro: &str, name: &str) -> String {
    fs::read_to_string(fixtures().join(distro).join(format!("{name}.txt"))).unwrap()
}

fn golden(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name),
    )
    .unwrap()
}

fn distro(family: Family, id: &str, version: &str, dnf5: bool) -> Distro {
    Distro {
        family,
        id: id.to_owned(),
        version_id: version.to_owned(),
        pretty_name: format!("{id} {version}"),
        dnf5,
    }
}

fn for_dir(dir: &str) -> Distro {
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

fn settings(updates: &str) -> Settings {
    let doc = format!(
        r#"{{"v": 1, "seq": 7, "mode": "C",
 "window": {{"days": ["sun"], "start": "03:00", "minutes": 120}},
 "grace_days": 14, "updates": "{updates}",
 "written_at": "2026-12-27T10:00:00Z", "actor": "alice"}}"#
    );
    decode::<Settings>(doc.as_bytes(), now()).unwrap()
}

fn fake() -> (tempfile::TempDir, FakeSys) {
    let t = tempfile::tempdir().unwrap();
    let s = FakeSys::new(t.path(), now());
    (t, s)
}

fn dnf_prog(dir: &str) -> &'static str {
    if dir.starts_with("fedora") {
        DNF5
    } else {
        DNF
    }
}

fn held(name: &str, candidate: &str) -> Held {
    Held {
        name: name.to_owned(),
        candidate: candidate.to_owned(),
    }
}

// ---- the trait's fixed parts --------------------------------------------------

#[test]
fn runtime_packages_are_the_contract_list() {
    assert_eq!(
        RUNTIME_PACKAGES,
        &[
            "docker-ce",
            "docker-ce-cli",
            "containerd",
            "containerd.io",
            "podman",
            "runc",
            "crun",
            "conmon",
            "k3s",
            "k3s-selinux",
            "docker-buildx-plugin",
            "docker-compose-plugin",
        ]
    );
}

#[test]
fn adapter_for_each_family() {
    let apt = adapter_for(&for_dir("debian-13"));
    assert_eq!(apt.tool(), UpdatesTool::UnattendedUpgrades);
    assert_eq!(
        apt.units(),
        vec!["apt-daily.timer", "apt-daily-upgrade.timer"]
    );
    let paths: Vec<_> = apt.managed_files().iter().map(|m| m.path).collect();
    assert_eq!(
        paths,
        vec![
            "/etc/apt/apt.conf.d/52portcullis-hostcare",
            "/etc/needrestart/conf.d/50-portcullis-hostcare.conf"
        ]
    );

    let f = adapter_for(&for_dir("fedora-44"));
    assert_eq!(f.tool(), UpdatesTool::DnfAutomatic);
    assert_eq!(f.units(), vec!["dnf5-automatic.timer"]);
    let paths: Vec<_> = f.managed_files().iter().map(|m| m.path).collect();
    assert_eq!(paths, vec!["/etc/dnf/dnf5-plugins/automatic.conf"]);

    let r = adapter_for(&for_dir("almalinux-9"));
    assert_eq!(r.tool(), UpdatesTool::DnfAutomatic);
    assert_eq!(r.units(), vec!["dnf-automatic.timer"]);
    let paths: Vec<_> = r.managed_files().iter().map(|m| m.path).collect();
    assert_eq!(paths, vec!["/etc/dnf/automatic.conf"]);
}

// ---- pending ----------------------------------------------------------------------

fn apt_pending(dir: &str) -> hostcare::adapter::Pending {
    let (_t, s) = fake();
    s.on(APT_GET, APT_SIM, Ok(fx(dir, "apt-get-s-dist-upgrade")));
    adapter_for(&for_dir(dir)).pending(&s).unwrap()
}

#[test]
fn pending_counts_security() {
    // Debian 13: 29 Inst lines; 4 runtime packages are held, never other.
    let p = apt_pending("debian-13");
    assert_eq!((p.security, p.other), (16, 9));
    assert_eq!(
        p.held,
        vec![
            held("docker-ce-cli", "5:29.10.2-1~debian.13~trixie"),
            held("containerd.io", "2.4.3-1~debian.13~trixie"),
            held("docker-ce", "5:29.10.2-1~debian.13~trixie"),
            held("docker-compose-plugin", "5.8.1-1~debian.13~trixie"),
        ]
    );
    // docker-ce-rootless-extras is not a runtime package: it is "other".
    for (dir, sec, other) in [
        ("debian-12", 19, 11),
        ("ubuntu-24.04", 41, 42),
        ("ubuntu-26.04", 48, 49),
    ] {
        let p = apt_pending(dir);
        assert_eq!((p.security, p.other), (sec, other), "{dir}");
        let names: Vec<_> = p.held.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "docker-ce-cli",
                "containerd.io",
                "docker-ce",
                "docker-compose-plugin"
            ],
            "{dir}"
        );
    }
}

fn dnf_pending(dir: &str, check: &str) -> Result<hostcare::adapter::Pending, AdapterError> {
    let (_t, s) = fake();
    let p = dnf_prog(dir);
    s.on(p, &["-q", "check-update"], Ok(fx(dir, check)));
    if p == DNF5 {
        s.on(
            p,
            &["-q", "advisory", "list", "--updates", "--security"],
            Ok(fx(dir, "dnf-advisory-list-security")),
        );
    } else {
        s.on(
            p,
            &["-q", "updateinfo", "list", "--updates", "--security"],
            Ok(fx(dir, "dnf-updateinfo-list-security")),
        );
    }
    adapter_for(&for_dir(dir)).pending(&s)
}

#[test]
fn pending_counts_security_dnf() {
    for (dir, sec, other) in [
        ("fedora-44", 31, 31),
        ("fedora-45", 23, 27),
        ("almalinux-9", 35, 8),
        ("almalinux-10", 36, 6),
    ] {
        let p = dnf_pending(dir, "dnf-check-update").unwrap();
        assert_eq!((p.security, p.other), (sec, other), "{dir}");
        let names: Vec<_> = p.held.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["containerd.io", "docker-ce", "docker-ce-cli"],
            "{dir}"
        );
    }
    let p = dnf_pending("fedora-44", "dnf-check-update").unwrap();
    assert_eq!(p.held[1], held("docker-ce", "3:29.10.2-1.fc44"));
}

#[test]
fn dnf4_check_update_extras_are_not_pending() {
    // The obsoletes section and the running-kernel `Security:` lines.
    let p = dnf_pending("almalinux-9", "dnf-check-update-extra").unwrap();
    assert_eq!((p.security, p.other, p.held.len()), (2, 0, 0));
}

#[test]
fn dnf_check_update_error_fails_closed() {
    let (_t, s) = fake();
    s.on(
        DNF,
        &["-q", "check-update"],
        Ok(Output::failed(1, "Error: repo")),
    );
    let r = adapter_for(&for_dir("almalinux-10")).pending(&s);
    assert!(
        matches!(r, Err(AdapterError::Exit { status: 1, .. })),
        "{r:?}"
    );
}

#[test]
fn apt_lock_timeout_postpones() {
    let (_t, s) = fake();
    s.on(APT_GET, APT_SIM, Err(ExecError::Timeout));
    let r = adapter_for(&for_dir("debian-13")).pending(&s);
    assert!(
        matches!(r, Err(AdapterError::Exec(ExecError::Timeout))),
        "{r:?}"
    );
    let c = &s.calls()[0];
    assert!(c
        .env_extra
        .iter()
        .any(|(k, v)| *k == "DEBIAN_FRONTEND" && v == "noninteractive"));
    assert!(c.timeout.as_secs() > 0);
}

#[test]
fn truncated_output_fails_closed() {
    let (_t, s) = fake();
    let mut o = fx("debian-13", "apt-get-s-dist-upgrade");
    o.truncated = true;
    s.on(APT_GET, APT_SIM, Ok(o));
    let r = adapter_for(&for_dir("debian-13")).pending(&s);
    assert!(matches!(r, Err(AdapterError::Truncated(_))), "{r:?}");
}

#[test]
fn apt_malformed_inst_line_fails_closed() {
    let (_t, s) = fake();
    s.on(
        APT_GET,
        APT_SIM,
        Ok(Output::ok("Inst docker-ce [1] no-parens\n")),
    );
    let r = adapter_for(&for_dir("debian-13")).pending(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
}

// ---- reboot facts -------------------------------------------------------------------

fn apt_reboot_sys(dir: &str, needrestart: &str) -> (tempfile::TempDir, FakeSys) {
    let (t, s) = fake();
    s.on(
        DPKG_QUERY,
        &["-W", DPKG_FMT, "linux-image-*"],
        Ok(fx(dir, "dpkg-query-linux-image")),
    );
    s.on(NEEDRESTART, &["-b", "-r", "l"], Ok(fx(dir, needrestart)));
    (t, s)
}

#[test]
fn reboot_facts_reboot_required_file() {
    let (t, s) = apt_reboot_sys("debian-13", "needrestart-b-clean");
    s.set_uname(Some("6.12.122+deb13-arm64"));
    let a = adapter_for(&for_dir("debian-13"));
    let f = a.reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    assert_eq!(f.since_hint, None);

    fs::create_dir_all(t.path().join("run")).unwrap();
    let file = t.path().join("run/reboot-required");
    fs::write(&file, "*** System restart required ***\n").unwrap();
    let mtime = Timestamp::try_from(fs::metadata(&file).unwrap().modified().unwrap()).unwrap();
    let f = a.reboot_facts(&s).unwrap();
    assert_eq!(f.reasons, vec![RebootReason::RebootRequiredFile]);
    assert_eq!(f.since_hint.map(|t| t.as_second()), Some(mtime.as_second()));
    assert_eq!(f.running_kernel, "6.12.122+deb13-arm64");
    assert_eq!(f.newest_kernel.as_deref(), Some("6.12.122+deb13-arm64"));
}

#[test]
fn reboot_facts_kernel_mismatch() {
    for dir in ["debian-12", "debian-13", "ubuntu-24.04", "ubuntu-26.04"] {
        let (_t, s) = apt_reboot_sys(dir, "needrestart-b-clean");
        let running = fx_text(dir, "uname-r").trim().to_owned();
        s.set_uname(Some(&running));
        let f = adapter_for(&for_dir(dir)).reboot_facts(&s).unwrap();
        assert_eq!(f.reasons, vec![RebootReason::Kernel], "{dir}");
        assert_eq!(f.running_kernel, running);
        // The newest installed one is needrestart's expected kernel.
        let kexp = fx_text(dir, "needrestart-b")
            .lines()
            .find_map(|l| l.strip_prefix("NEEDRESTART-KEXP: "))
            .unwrap()
            .to_owned();
        assert_eq!(f.newest_kernel, Some(kexp), "{dir}");
    }
}

#[test]
fn reboot_facts_needrestart_services() {
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b");
    s.set_uname(Some("6.12.86+deb13-arm64"));
    let f = adapter_for(&for_dir("debian-13")).reboot_facts(&s).unwrap();
    assert_eq!(
        f.reasons,
        vec![RebootReason::Kernel, RebootReason::Services]
    );
    assert_eq!(
        f.services,
        vec!["cron.service", "ssh.service", "systemd-journald.service"]
    );
    // Unknown keys (UCSTA, UCCUR, UCEXP) are ignored.
    let (_t, s) = apt_reboot_sys("ubuntu-24.04", "needrestart-b-container");
    s.set_uname(Some("7.0.0-56-generic"));
    let f = adapter_for(&for_dir("ubuntu-24.04"))
        .reboot_facts(&s)
        .unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    assert!(f.services.is_empty());
}

#[test]
fn reboot_facts_fail_closed() {
    // needrestart missing or failing: no facts at all.
    let (_t, s) = fake();
    s.on(
        DPKG_QUERY,
        &["-W", DPKG_FMT, "linux-image-*"],
        Ok(fx("debian-13", "dpkg-query-linux-image")),
    );
    let r = adapter_for(&for_dir("debian-13")).reboot_facts(&s);
    assert!(
        matches!(r, Err(AdapterError::Exec(ExecError::NotFound))),
        "{r:?}"
    );
    // A line that isn't needrestart's batch format.
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b");
    s.on(NEEDRESTART, &["-b", "-r", "l"], Ok(Output::ok("garbage\n")));
    let r = adapter_for(&for_dir("debian-13")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
    // A service name that isn't a unit name.
    s.on(
        NEEDRESTART,
        &["-b", "-r", "l"],
        Ok(Output::ok("NEEDRESTART-SVC: a b;rm\n")),
    );
    let r = adapter_for(&for_dir("debian-13")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
    // No uname.
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b");
    s.set_uname(None);
    assert!(adapter_for(&for_dir("debian-13")).reboot_facts(&s).is_err());
}

#[test]
fn reboot_facts_reboot_required_symlink_counts_without_time() {
    let (t, s) = apt_reboot_sys("debian-13", "needrestart-b-clean");
    s.set_uname(Some("6.12.122+deb13-arm64"));
    fs::create_dir_all(t.path().join("run")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", t.path().join("run/reboot-required")).unwrap();
    let f = adapter_for(&for_dir("debian-13")).reboot_facts(&s).unwrap();
    assert_eq!(f.reasons, vec![RebootReason::RebootRequiredFile]);
    assert_eq!(f.since_hint, None);
}

fn dnf_reboot_sys(dir: &str, needs: &str) -> (tempfile::TempDir, FakeSys) {
    let (t, s) = fake();
    s.on(RPM, RPM_KERNEL, Ok(fx(dir, "rpm-q-kernel-core")));
    s.on(
        dnf_prog(dir),
        &["needs-restarting", "-r"],
        Ok(fx(dir, needs)),
    );
    s.set_uname(Some(fx_text(dir, "uname-r").trim()));
    (t, s)
}

#[test]
fn dnf_needs_restarting_exit1() {
    let (_t, s) = dnf_reboot_sys("fedora-44", "dnf-needs-restarting-r");
    let f = adapter_for(&for_dir("fedora-44")).reboot_facts(&s).unwrap();
    assert_eq!(
        f.reasons,
        vec![RebootReason::Kernel, RebootReason::NeedsRestarting]
    );
    assert_eq!(f.running_kernel, "7.3.9-200.fc44.aarch64");
    // rpm lists in install order; the newest is by rpm's rule.
    assert_eq!(f.newest_kernel.as_deref(), Some("7.3.11-200.fc44.aarch64"));

    for dir in ["fedora-45", "almalinux-10"] {
        let (_t, s) = dnf_reboot_sys(dir, "dnf-needs-restarting-r");
        let f = adapter_for(&for_dir(dir)).reboot_facts(&s).unwrap();
        assert!(f.reasons.contains(&RebootReason::NeedsRestarting), "{dir}");
    }
    // Exit 0: only the kernel mismatch.
    let (_t, s) = dnf_reboot_sys("almalinux-9", "dnf-needs-restarting-r");
    let f = adapter_for(&for_dir("almalinux-9"))
        .reboot_facts(&s)
        .unwrap();
    assert_eq!(f.reasons, vec![RebootReason::Kernel]);
    assert_eq!(
        f.newest_kernel.as_deref(),
        Some("5.14.0-741.38.1.el9_9.aarch64")
    );
    // Any other exit fails closed.
    s.on(
        DNF,
        &["needs-restarting", "-r"],
        Ok(Output::failed(2, "no plugin")),
    );
    let r = adapter_for(&for_dir("almalinux-9")).reboot_facts(&s);
    assert!(
        matches!(r, Err(AdapterError::Exit { status: 2, .. })),
        "{r:?}"
    );
}

#[test]
fn dnf_no_kernel_package_is_no_kernel_reason() {
    let (_t, s) = fake();
    s.on(
        RPM,
        RPM_KERNEL,
        Ok(fx("fedora-44", "rpm-q-kernel-core-none")),
    );
    s.on(
        DNF5,
        &["needs-restarting", "-r"],
        Ok(fx("fedora-44", "dnf-needs-restarting-r-clean")),
    );
    let f = adapter_for(&for_dir("fedora-44")).reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty());
    assert_eq!(f.newest_kernel, None);
}

#[test]
fn runtime_packages_reason_from_held() {
    let (_t, s) = dnf_reboot_sys("almalinux-9", "dnf-needs-restarting-r-clean");
    s.set_uname(Some("5.14.0-741.38.1.el9_9.aarch64"));
    let mut f = adapter_for(&for_dir("almalinux-9"))
        .reboot_facts(&s)
        .unwrap();
    assert!(f.reasons.is_empty());
    f.add_runtime(&[]);
    assert!(f.reasons.is_empty());
    f.reasons.push(RebootReason::Kernel);
    f.add_runtime(&[held("docker-ce", "3:29.10.2-1.el9")]);
    f.add_runtime(&[held("docker-ce", "3:29.10.2-1.el9")]);
    assert_eq!(
        f.reasons,
        vec![RebootReason::Kernel, RebootReason::RuntimePackages]
    );
}

// ---- kernels -------------------------------------------------------------------------

#[test]
fn kernels_apt_installed_only_sorted() {
    let (_t, s) = apt_reboot_sys("ubuntu-24.04", "needrestart-b");
    let k = adapter_for(&for_dir("ubuntu-24.04")).kernels(&s).unwrap();
    let v: Vec<_> = k.iter().map(|k| k.version.as_str()).collect();
    // 7.0.0-42 is config-files only; the meta packages are no kernel.
    assert_eq!(
        v,
        vec![
            "6.8.0-31-generic",
            "7.0.0-43-generic",
            "7.0.0-44-generic",
            "7.0.0-56-generic"
        ]
    );
    assert_eq!(k[3].packages, vec!["linux-image-7.0.0-56-generic"]);

    let (_t, s) = apt_reboot_sys("debian-12", "needrestart-b");
    let k = adapter_for(&for_dir("debian-12")).kernels(&s).unwrap();
    let v: Vec<_> = k.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(
        v,
        vec![
            "6.1.0-9-arm64",
            "6.1.0-29-arm64",
            "6.1.0-39-arm64",
            "6.12.122+deb12-arm64"
        ]
    );
}

#[test]
fn kernels_dnf_sorted_by_rpm_rule() {
    let (_t, s) = dnf_reboot_sys("almalinux-9", "dnf-needs-restarting-r");
    let k = adapter_for(&for_dir("almalinux-9")).kernels(&s).unwrap();
    let v: Vec<_> = k.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(
        v,
        vec![
            "5.14.0-741.14.1.el9_9.aarch64",
            "5.14.0-741.37.1.el9_9.aarch64",
            "5.14.0-741.37.2.el9_9.aarch64",
            "5.14.0-741.38.1.el9_9.aarch64"
        ]
    );
    assert_eq!(
        k[0].packages,
        vec!["kernel-core-5.14.0-741.14.1.el9_9.aarch64"]
    );
    let (_t, s) = dnf_reboot_sys("fedora-44", "dnf-needs-restarting-r");
    let k = adapter_for(&for_dir("fedora-44")).kernels(&s).unwrap();
    assert_eq!(k.first().unwrap().version, "6.19.10-300.fc44.aarch64");
}

#[test]
fn version_comparisons() {
    use std::cmp::Ordering::{Equal, Greater, Less};
    for (a, b, o) in [
        ("1.0", "1.0.1", Less),
        ("2.0~rc1", "2.0", Less),
        ("1.0a", "1.0", Greater),
        ("1.0", "1.0", Equal),
        ("1.0^git1", "1.0", Greater),
        ("1.0^git1", "1.0.1", Less),
        ("010", "10", Equal),
        ("1.a", "1.1", Less),
        ("741.38.1.el9_9", "741.37.2.el9_9", Greater),
    ] {
        assert_eq!(rpmvercmp(a, b), o, "rpm {a} {b}");
    }
    for (a, b, o) in [
        ("6.12.122-1~deb12u1", "6.1.148-1", Greater),
        ("1.0~rc1-1", "1.0-1", Less),
        ("1:0.1", "2.0", Greater),
        ("1.0-1", "1.0-1", Equal),
        ("1.0+b1", "1.0", Greater),
        ("7.0.0-56.56~24.04.1", "7.0.0-44.44~24.04.1", Greater),
        ("1.0a", "1.0", Greater),
        ("1.0", "1.0-0", Equal),
    ] {
        assert_eq!(debvercmp(a, b), o, "deb {a} {b}");
    }
}

// ---- tooling -----------------------------------------------------------------------

#[test]
fn missing_packages_apt() {
    let (_t, s) = fake();
    let args = &["-W", DPKG_FMT, "unattended-upgrades", "needrestart"];
    s.on(
        DPKG_QUERY,
        args,
        Ok(fx("debian-13", "dpkg-query-tooling-partial")),
    );
    let a = adapter_for(&for_dir("debian-13"));
    assert_eq!(a.missing_packages(&s).unwrap(), vec!["needrestart"]);
    s.on(DPKG_QUERY, args, Ok(fx("debian-13", "dpkg-query-tooling")));
    assert!(a.missing_packages(&s).unwrap().is_empty());
    // dpkg-query exits 1 for a name it has never heard of.
    s.on(
        DPKG_QUERY,
        args,
        Ok(Output {
            status: 1,
            stdout: b"unattended-upgrades\t2.12\tinstall ok installed\n".to_vec(),
            ..Output::default()
        }),
    );
    assert_eq!(a.missing_packages(&s).unwrap(), vec!["needrestart"]);
    s.on(DPKG_QUERY, args, Ok(Output::failed(2, "dpkg: error")));
    assert!(a.missing_packages(&s).is_err());
}

#[test]
fn missing_packages_dnf() {
    for (dir, tool, plugins) in [
        ("fedora-44", "dnf5-plugin-automatic", "dnf5-plugins"),
        ("almalinux-9", "dnf-automatic", "dnf-plugins-core"),
    ] {
        let (_t, s) = fake();
        s.on(RPM, &["-q", tool], Ok(fx(dir, "rpm-q-automatic-missing")));
        s.on(
            RPM,
            &["-q", plugins],
            Ok(Output::ok(format!("{plugins}-1-1.noarch\n"))),
        );
        let a = adapter_for(&for_dir(dir));
        assert_eq!(a.missing_packages(&s).unwrap(), vec![tool], "{dir}");
        s.on(RPM, &["-q", tool], Ok(fx(dir, "rpm-q-automatic")));
        assert!(a.missing_packages(&s).unwrap().is_empty(), "{dir}");
        s.on(RPM, &["-q", tool], Err(ExecError::Timeout));
        assert!(a.missing_packages(&s).is_err());
    }
}

#[test]
fn install_and_remove_only_the_tooling() {
    let (_t, s) = fake();
    let a = adapter_for(&for_dir("debian-13"));
    let install = [
        "install",
        "-y",
        "-q",
        "--no-install-recommends",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "DPkg::Lock::Timeout=300",
        "needrestart",
    ];
    s.on(APT_GET, &install, Ok(Output::ok("")));
    a.install(&s, &["needrestart"]).unwrap();
    assert!(matches!(
        a.install(&s, &["curl"]),
        Err(AdapterError::BadPackage(_))
    ));
    assert!(matches!(
        a.remove(&s, &["-oAPT::x=1".to_owned()]),
        Err(AdapterError::BadPackage(_))
    ));
    let purge = [
        "purge",
        "-y",
        "-q",
        "-o",
        "DPkg::Lock::Timeout=300",
        "unattended-upgrades",
        "needrestart",
    ];
    s.on(APT_GET, &purge, Ok(Output::ok("")));
    a.remove(
        &s,
        &["unattended-upgrades".to_owned(), "needrestart".to_owned()],
    )
    .unwrap();
    s.on(APT_GET, &purge, Ok(Output::failed(100, "E: lock")));
    assert!(matches!(
        a.remove(
            &s,
            &["unattended-upgrades".to_owned(), "needrestart".to_owned()]
        ),
        Err(AdapterError::Exit { status: 100, .. })
    ));
    // Nothing to do: no command.
    let n = s.calls().len();
    a.install(&s, &[]).unwrap();
    a.remove(&s, &[]).unwrap();
    assert_eq!(s.calls().len(), n);

    let (_t, s) = fake();
    let d = adapter_for(&for_dir("fedora-44"));
    s.on(
        DNF5,
        &[
            "-y",
            "-q",
            "install",
            "dnf5-plugin-automatic",
            "dnf5-plugins",
        ],
        Ok(Output::ok("")),
    );
    d.install(&s, &["dnf5-plugin-automatic", "dnf5-plugins"])
        .unwrap();
    assert!(d.install(&s, &["dnf-automatic"]).is_err());
    s.on(
        DNF5,
        &["-y", "-q", "remove", "dnf5-plugin-automatic"],
        Ok(Output::ok("")),
    );
    d.remove(&s, &["dnf5-plugin-automatic".to_owned()]).unwrap();
}

#[test]
fn install_runtime_exact_names() {
    let (_t, s) = fake();
    let a = adapter_for(&for_dir("debian-13"));
    let args = [
        "install",
        "-y",
        "-q",
        "--only-upgrade",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "DPkg::Lock::Timeout=300",
        "docker-ce",
        "containerd.io",
    ];
    s.on(APT_GET, &args, Ok(Output::ok("")));
    a.install_runtime(
        &s,
        &[
            held("docker-ce", "5:29.10.2-1~debian.13~trixie"),
            held("containerd.io", "2.4.3-1~debian.13~trixie"),
        ],
    )
    .unwrap();
    assert_eq!(
        s.call_lines(),
        vec![format!("{APT_GET} {}", args.join(" "))]
    );
    // A held name that isn't a runtime package is refused, nothing runs.
    let r = a.install_runtime(&s, &[held("openssl", "3")]);
    assert!(matches!(r, Err(AdapterError::BadPackage(_))), "{r:?}");
    assert_eq!(s.calls().len(), 1);
    a.install_runtime(&s, &[]).unwrap();
    assert_eq!(s.calls().len(), 1);

    let (_t, s) = fake();
    let d = adapter_for(&for_dir("almalinux-10"));
    s.on(
        DNF,
        &["-y", "-q", "upgrade", "docker-ce"],
        Ok(Output::failed(1, "x")),
    );
    let r = d.install_runtime(&s, &[held("docker-ce", "3:29.10.2-1.el10")]);
    assert!(
        matches!(r, Err(AdapterError::Exit { status: 1, .. })),
        "{r:?}"
    );
}

// ---- the automatic tool's last run -----------------------------------------------

#[test]
fn auto_last_run_from_systemctl_show() {
    for (dir, svc) in [
        ("debian-13", "apt-daily-upgrade.service"),
        ("fedora-44", "dnf5-automatic.service"),
        ("almalinux-9", "dnf-automatic.service"),
    ] {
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
}

// ---- the package cache -----------------------------------------------------------

#[test]
fn clean_cache_reports_freed_bytes() {
    let (_t, s) = fake();
    let a = adapter_for(&for_dir("debian-13"));
    s.set_space(
        Path::new("/var/cache"),
        Space {
            total: 1000,
            avail: 100,
        },
    );
    s.on(
        APT_GET,
        &["-q", "-o", "DPkg::Lock::Timeout=300", "clean"],
        Ok(Output::ok("")),
    );
    // The fake's filesystem doesn't change: nothing freed.
    assert_eq!(a.clean_cache(&s).unwrap(), 0);
    let (_t, s) = fake();
    let d = adapter_for(&for_dir("fedora-45"));
    s.on(
        DNF5,
        &["-q", "clean", "packages"],
        Ok(Output::failed(1, "")),
    );
    assert!(d.clean_cache(&s).is_err());
}

// ---- managed files ------------------------------------------------------------------

fn content(dir: &str, path: &str, updates: &str) -> Vec<u8> {
    let a = adapter_for(&for_dir(dir));
    let m = a
        .managed_files()
        .into_iter()
        .find(|m| m.path == path)
        .unwrap();
    (m.content)(&settings(updates))
}

const APT_52: &str = "/etc/apt/apt.conf.d/52portcullis-hostcare";

#[test]
fn managed_file_security_has_clear_and_blacklist() {
    let c = content("debian-13", APT_52, "security");
    assert_eq!(
        String::from_utf8(c.clone()).unwrap(),
        String::from_utf8(golden("apt-52-security.conf")).unwrap()
    );
    let t = String::from_utf8(c).unwrap();
    assert!(t.contains("#clear Unattended-Upgrade::Origins-Pattern;\n"));
    for p in RUNTIME_PACKAGES {
        let re = format!("\"^{}$\";", p.replace('.', "[.]"));
        assert!(t.contains(&re), "{p}");
    }
    assert_eq!(
        content("debian-12", APT_52, "security"),
        golden("apt-52-security.conf")
    );
    assert_eq!(
        content("ubuntu-24.04", APT_52, "security"),
        golden("apt-52-security-ubuntu.conf")
    );
}

#[test]
fn managed_file_all() {
    assert_eq!(
        content("debian-13", APT_52, "all"),
        golden("apt-52-all.conf")
    );
    assert_eq!(
        content("ubuntu-26.04", APT_52, "all"),
        golden("apt-52-all-ubuntu.conf")
    );
    let n = "/etc/needrestart/conf.d/50-portcullis-hostcare.conf";
    assert_eq!(
        content("debian-13", n, "all"),
        golden("needrestart-50.conf")
    );
    assert_eq!(
        content("debian-13", n, "security"),
        golden("needrestart-50.conf")
    );
}

#[test]
fn dnf4_automatic_conf_golden() {
    let p = "/etc/dnf/automatic.conf";
    assert_eq!(
        content("almalinux-9", p, "security"),
        golden("dnf4-automatic-security.conf")
    );
    let all = String::from_utf8(content("almalinux-10", p, "all")).unwrap();
    let want = String::from_utf8(golden("dnf4-automatic-security.conf"))
        .unwrap()
        .replace("upgrade_type = security", "upgrade_type = default");
    assert_eq!(all, want);
}

#[test]
fn dnf5_dropin_golden() {
    let p = "/etc/dnf/dnf5-plugins/automatic.conf";
    assert_eq!(
        content("fedora-44", p, "security"),
        golden("dnf5-automatic-security.conf")
    );
    let all = String::from_utf8(content("fedora-45", p, "all")).unwrap();
    let want = String::from_utf8(golden("dnf5-automatic-security.conf"))
        .unwrap()
        .replace("upgrade_type = security", "upgrade_type = default");
    assert_eq!(all, want);
}
