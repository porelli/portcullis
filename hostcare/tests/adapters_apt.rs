#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 7: the apt adapter (Debian / Ubuntu) against the recorded
//! fixtures (tests/fixtures/<distro>/, README there) through `FakeSys`.
//! The trait's fixed parts (both families) are here too.

mod common;

use std::fs;
use std::path::Path;

use common::*;
use hostcare::adapter::{
    adapter_for, debvercmp, keep_set, AdapterError, KeepSet, Kernel, RUNTIME_PACKAGES,
};
use hostcare::docs::{RebootReason, UpdatesTool};
use hostcare::exec::{ExecError, Output};
use hostcare::fakesys::FakeSys;
use hostcare::sys::Space;
use jiff::Timestamp;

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
            "moby-engine",
            "moby-cli",
            "moby-containerd",
            "moby-runc",
            "moby-buildx",
            "moby-compose",
            "moby-tini",
            "docker.io",
            "docker-cli",
            "docker-compose-v2",
            "docker-buildx",
            "docker-compose",
            "netavark",
            "aardvark-dns",
            "containers-common",
            "golang-github-containers-common",
            "passt",
            "slirp4netns",
            "catatonit",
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
    assert_eq!(
        paths,
        vec!["/etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf"]
    );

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

#[test]
fn moby_distro_docker_and_podman_pieces_are_held_never_counted() {
    // R47 / R51 / R52: debian-13's recorded simulation plus synthetic Inst
    // lines (none of these is in a recorded fixture) for a moby-* package
    // (packages.microsoft.com), the distribution's Docker (docker.io: the
    // dot) and Podman's run-time pieces, one of each kind from a security
    // origin. Every one is held like docker-ce, none is counted.
    let mut t = fx_text("debian-13", "apt-get-s-dist-upgrade");
    for line in [
        "Inst moby-engine [28.5.1-ubuntu24.04u1] (28.5.2-ubuntu24.04u1 packages.microsoft.com:noble/main [arm64])",
        "Inst moby-tini [0.19.0-ubuntu24.04u1] (0.19.1-ubuntu24.04u1 packages.microsoft.com:noble/main [arm64])",
        "Inst docker.io [26.1.5+dfsg1-9+b9] (26.1.5+dfsg1-9+deb13u1 Debian-Security:13/stable-security [arm64])",
        "Inst docker-cli [26.1.5+dfsg1-9+b9] (26.1.5+dfsg1-9+deb13u1 Debian-Security:13/stable-security [arm64])",
        "Inst netavark [1.14.0-2] (1.14.0-2+deb13u1 Debian-Security:13/stable-security [arm64])",
        "Inst golang-github-containers-common [0.62.2+ds1-2] (0.62.2+ds1-2+deb13u1 Debian:13.8/stable [arm64])",
        "Inst passt [0.0~git20250503.587980c-2] (0.0~git20250503.587980c-2+deb13u1 Debian:13.8/stable [arm64])",
        "Inst catatonit [0.2.1-2] (0.2.1-2+deb13u1 Debian:13.8/stable [arm64])",
    ] {
        t.push_str(line);
        t.push('\n');
    }
    let (_t, s) = fake();
    s.on(APT_GET, APT_SIM, Ok(Output::ok(t)));
    let p = adapter_for(&for_dir("debian-13")).pending(&s).unwrap();
    // The recorded counts are unchanged: 16 security, 9 other.
    assert_eq!((p.security, p.other), (16, 9));
    let names: Vec<_> = p.held.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "docker-ce-cli",
            "containerd.io",
            "docker-ce",
            "docker-compose-plugin",
            "moby-engine",
            "moby-tini",
            "docker.io",
            "docker-cli",
            "netavark",
            "golang-github-containers-common",
            "passt",
            "catatonit",
        ]
    );
    assert!(p
        .held
        .contains(&held("docker.io", "26.1.5+dfsg1-9+deb13u1")));
}

#[test]
fn blacklist_is_every_runtime_package_escaped() {
    // The drop-in blacklists the whole list, each anchored, dots as [.].
    let t = String::from_utf8(content("debian-13", APT_52, "security")).unwrap();
    let entries: Vec<_> = t
        .lines()
        .skip_while(|l| *l != "Unattended-Upgrade::Package-Blacklist {")
        .skip(1)
        .take_while(|l| *l != "};")
        .map(str::trim)
        .collect();
    let want: Vec<String> = RUNTIME_PACKAGES
        .iter()
        .map(|p| format!("\"^{}$\";", p.replace('.', "[.]")))
        .collect();
    assert_eq!(entries, want);
    assert!(entries.contains(&"\"^docker[.]io$\";"));
    assert_eq!(entries.len(), 31);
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

/// `/boot/vmlinuz-<release>` in the fake root.
fn boot_file(t: &tempfile::TempDir, release: &str) {
    fs::create_dir_all(t.path().join("boot")).unwrap();
    fs::write(t.path().join(format!("boot/vmlinuz-{release}")), "").unwrap();
}

/// The image of every installed `linux-image-<release>` of a fixture.
fn apt_boot_files(t: &tempfile::TempDir, dir: &str) {
    for l in fx_text(dir, "dpkg-query-linux-image").lines() {
        let f: Vec<&str> = l.split('\t').collect();
        let name = f[0].strip_prefix("linux-image-").unwrap();
        let release = name.strip_prefix("unsigned-").unwrap_or(name);
        if f[2].ends_with(" ok installed") && release.starts_with(|c: char| c.is_ascii_digit()) {
            boot_file(t, release);
        }
    }
}

fn apt_reboot_sys(dir: &str, needrestart: &str) -> (tempfile::TempDir, FakeSys) {
    let (t, s) = fake();
    apt_boot_files(&t, dir);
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
fn version_comparisons_deb() {
    use std::cmp::Ordering::{Equal, Greater, Less};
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
        assert_eq!(debvercmp(a, b).unwrap(), o, "deb {a} {b}");
    }
    // An epoch that isn't a number is an error, never epoch 0.
    for (a, b) in [
        ("x:1.0", "1.0"),
        ("1.0", ":1.0"),
        ("99999999999999999999:1", "1"),
    ] {
        assert!(
            matches!(debvercmp(a, b), Err(AdapterError::Parse(_))),
            "{a} {b}"
        );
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
fn install_and_remove_only_the_tooling() {
    let (_t, s) = fake();
    let a = adapter_for(&for_dir("debian-13"));
    let install = [
        "install",
        "-y",
        "-q",
        "--no-remove",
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
    let dry = [
        "-s",
        "-o",
        "Debug::NoLocking=1",
        "purge",
        "unattended-upgrades",
        "needrestart",
    ];
    s.on(
        APT_GET,
        &dry,
        Ok(Output::ok(
            "Reading package lists...\nPurg needrestart [3.6-4]\nPurg unattended-upgrades [2.12]\n",
        )),
    );
    s.on(APT_GET, &purge, Ok(Output::ok("")));
    let both = ["unattended-upgrades".to_owned(), "needrestart".to_owned()];
    a.remove(&s, &both).unwrap();
    let lines = s.call_lines();
    assert_eq!(
        lines[lines.len() - 2..],
        [
            format!("{APT_GET} {}", dry.join(" ")),
            format!("{APT_GET} {}", purge.join(" "))
        ]
    );
    // The dry run would remove more than the named packages: refused,
    // nothing purged.
    s.on(
        APT_GET,
        &dry,
        Ok(Output::ok(
            "Purg needrestart [3.6-4]\nPurg unattended-upgrades [2.12]\nRemv libc6:arm64 [2.41]\n",
        )),
    );
    let n = s.calls().len();
    let r = a.remove(&s, &both);
    assert!(
        matches!(r, Err(AdapterError::WouldRemove(ref p)) if p == "libc6"),
        "{r:?}"
    );
    assert_eq!(s.calls().len(), n + 1);
    s.on(APT_GET, &dry, Ok(Output::ok("Purg ../x [1]\n")));
    assert!(matches!(a.remove(&s, &both), Err(AdapterError::Parse(_))));
    s.on(
        APT_GET,
        &dry,
        Ok(Output::ok(
            "Purg needrestart [3.6-4]\nPurg unattended-upgrades [2.12]\n",
        )),
    );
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
}

#[test]
fn install_runtime_exact_names() {
    let (_t, s) = fake();
    let a = adapter_for(&for_dir("debian-13"));
    let args = [
        "install",
        "-y",
        "-q",
        "--no-remove",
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
    // Afterwards the simulation lists neither of them.
    s.on(
        APT_GET,
        APT_SIM,
        Ok(Output::ok(
            "Inst curl [8.1] (8.2 Debian:13/stable [arm64])\n\
             Inst docker-ce-rootless-extras [1] (2 Docker CE:trixie [arm64])\n",
        )),
    );
    let two = [
        held("docker-ce", "5:29.10.2-1~debian.13~trixie"),
        held("containerd.io", "2.4.3-1~debian.13~trixie"),
    ];
    a.install_runtime(&s, &two).unwrap();
    assert_eq!(
        s.call_lines(),
        vec![
            format!("{APT_GET} {}", args.join(" ")),
            format!("{APT_GET} {}", APT_SIM.join(" "))
        ]
    );
    // One is still pending after the install: runtime_install_failed.
    s.on(
        APT_GET,
        APT_SIM,
        Ok(Output::ok(
            "Inst containerd.io [2.4.2-1] (2.4.4-1 Docker CE:trixie [arm64])\n",
        )),
    );
    let r = a.install_runtime(&s, &two);
    assert!(
        matches!(r, Err(AdapterError::StillPending(ref p)) if p == &["containerd.io".to_owned()]),
        "{r:?}"
    );
    // The check itself failing fails the install too.
    s.on(APT_GET, APT_SIM, Err(ExecError::Timeout));
    assert!(a.install_runtime(&s, &two).is_err());
    let n = s.calls().len();
    // A held name that isn't a runtime package is refused, nothing runs.
    let r = a.install_runtime(&s, &[held("openssl", "3")]);
    assert!(matches!(r, Err(AdapterError::BadPackage(_))), "{r:?}");
    assert_eq!(s.calls().len(), n);
    a.install_runtime(&s, &[]).unwrap();
    assert_eq!(s.calls().len(), n);
}

// ---- the automatic tool's last run -----------------------------------------------

#[test]
fn auto_last_run_from_systemctl_show() {
    common::check_auto_last_run("debian-13", "apt-daily-upgrade.service");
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
}

// ---- managed files ------------------------------------------------------------------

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
fn apt_multiarch_inst_lines() {
    let (_t, s) = fake();
    s.on(
        APT_GET,
        APT_SIM,
        Ok(Output::ok(
            "Inst libc6:i386 [2.41-1] (2.41-2 Debian-Security:13/stable-security [i386])\n\
             Inst libc6:amd64 [2.41-1] (2.41-2 Debian-Security:13/stable-security [amd64])\n\
             Inst libc6:i386 [2.41-1] (2.41-2 Debian-Security:13/stable-security [i386])\n\
             Inst runc:amd64 [1.1] (1.2 Debian:13/stable [amd64])\n\
             Inst zlib1g:arm64 [1] (2 Debian:13/stable [arm64])\n",
        )),
    );
    let p = adapter_for(&for_dir("debian-13")).pending(&s).unwrap();
    assert_eq!((p.security, p.other), (2, 1));
    assert_eq!(p.held, vec![held("runc", "1.2")]);
    for bad in [
        "Inst libc6:I386 [1] (2 Debian:13/stable [i386])\n",
        "Inst libc6: [1] (2 Debian:13/stable [i386])\n",
        "Inst libc6:i386:x [1] (2 Debian:13/stable [i386])\n",
        "Inst :i386 [1] (2 Debian:13/stable [i386])\n",
    ] {
        s.on(APT_GET, APT_SIM, Ok(Output::ok(bad)));
        let r = adapter_for(&for_dir("debian-13")).pending(&s);
        assert!(matches!(r, Err(AdapterError::Parse(_))), "{bad:?}: {r:?}");
    }
}

#[test]
fn apt_kernels_skip_debug_and_need_an_image() {
    let (t, s) = fake();
    s.on(
        DPKG_QUERY,
        &["-W", DPKG_FMT, "linux-image-*"],
        Ok(Output::ok(
            "linux-image-6.12.86+deb13-arm64\t6.12.86-1\tinstall ok installed\n\
             linux-image-6.12.86+deb13-arm64-dbg\t6.12.86-1\tinstall ok installed\n\
             linux-image-6.12.122+deb13-arm64-dbg\t6.12.122-1\tinstall ok installed\n\
             linux-image-6.12.122+deb13-arm64-dbgsym\t6.12.122-1\tinstall ok installed\n\
             linux-image-6.12.99+deb13-arm64\t6.12.99-1\tinstall ok installed\n\
             linux-image-6.12.63+deb13-arm64\t6.12.63-1\tinstall ok installed\n",
        )),
    );
    boot_file(&t, "6.12.86+deb13-arm64");
    // 6.12.63's image is gone from /boot, its modules are still there.
    fs::create_dir_all(t.path().join("usr/lib/modules/6.12.63+deb13-arm64")).unwrap();
    // 6.12.99: neither the image nor the modules (a package without files).
    let k = adapter_for(&for_dir("debian-13")).kernels(&s).unwrap();
    let v: Vec<_> = k.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(v, vec!["6.12.63+deb13-arm64", "6.12.86+deb13-arm64"]);
    assert_eq!(k[1].packages, vec!["linux-image-6.12.86+deb13-arm64"]);
}

#[test]
fn apt_kernel_version_with_bad_epoch_fails_closed() {
    let (t, s) = fake();
    s.on(
        DPKG_QUERY,
        &["-W", DPKG_FMT, "linux-image-*"],
        Ok(Output::ok(
            "linux-image-6.12.86+deb13-arm64\tx:6.12.86-1\tinstall ok installed\n\
             linux-image-6.12.63+deb13-arm64\t6.12.63-1\tinstall ok installed\n",
        )),
    );
    boot_file(&t, "6.12.86+deb13-arm64");
    boot_file(&t, "6.12.63+deb13-arm64");
    let r = adapter_for(&for_dir("debian-13")).kernels(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
}

#[test]
fn unidentifiable_running_kernel_is_no_kernel_reason() {
    // A flavour (+64k, rt, debug) the kernel list doesn't hold: unknown,
    // never a mismatch (§21.12, ruling C12).
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b-clean");
    s.set_uname(Some("6.12.86+deb13-rt-arm64"));
    let f = adapter_for(&for_dir("debian-13")).reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    assert_eq!(f.newest_kernel.as_deref(), Some("6.12.122+deb13-arm64"));
}

// ---- Task 8: old kernels -----------------------------------------------------------

const PURGE: &[&str] = &["purge", "-y", "-q", "-o", "DPkg::Lock::Timeout=300"];
const PURGE_DRY: &[&str] = &["-s", "-o", "Debug::NoLocking=1", "purge"];

fn with<'a>(lead: &[&'a str], names: &[&'a str]) -> Vec<&'a str> {
    lead.iter().chain(names.iter()).copied().collect()
}

fn modules_query(releases: &[&str]) -> Vec<String> {
    let mut v = vec!["-W".to_owned(), DPKG_FMT.to_owned()];
    for r in releases {
        v.push(format!("linux-modules-{r}"));
        v.push(format!("linux-modules-extra-{r}"));
    }
    v
}

fn removal(ks: &KeepSet) -> Vec<Kernel> {
    match ks {
        KeepSet::Remove(v) => v.clone(),
        KeepSet::NothingUnknownRunning => panic!("unknown running"),
    }
}

#[test]
fn apt_purge_uses_exact_names() {
    // Debian 13: 6.12.38, .63, .86, .122 installed (.43 config-files only).
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b-clean");
    s.set_uname(Some("6.12.122+deb13-arm64"));
    let a = adapter_for(&for_dir("debian-13"));
    let ks = keep_set(&a.kernels(&s).unwrap(), "6.12.122+deb13-arm64");
    let gone = removal(&ks);
    let v: Vec<_> = gone.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(v, vec!["6.12.38+deb13-arm64", "6.12.63+deb13-arm64"]);

    let rel = ["6.12.38+deb13-arm64", "6.12.63+deb13-arm64"];
    let mq = modules_query(&rel);
    let mq: Vec<&str> = mq.iter().map(String::as_str).collect();
    s.on(
        DPKG_QUERY,
        &mq,
        Ok(Output::failed(1, "dpkg-query: no packages found")),
    );
    let names = [
        "linux-image-6.12.38+deb13-arm64",
        "linux-image-6.12.63+deb13-arm64",
    ];
    s.on(
        APT_GET,
        &with(PURGE_DRY, &names),
        Ok(Output::ok(
            "Purg linux-image-6.12.38+deb13-arm64 [6.12.38-1]\n\
             Purg linux-image-6.12.63+deb13-arm64 [6.12.63-1]\n",
        )),
    );
    s.on(APT_GET, &with(PURGE, &names), Ok(Output::ok("")));
    let n = s.calls().len();
    assert_eq!(a.remove_kernels(&s, &gone).unwrap(), 2);
    let lines = s.call_lines();
    assert_eq!(
        lines[n..],
        [
            format!("{DPKG_QUERY} -W {DPKG_FMT} linux-image-*"),
            format!("{DPKG_QUERY} {}", mq.join(" ")),
            format!("{APT_GET} {}", with(PURGE_DRY, &names).join(" ")),
            format!("{APT_GET} {}", with(PURGE, &names).join(" ")),
        ]
    );
    // Exact names only: no glob in the removal, no autoremove anywhere.
    for c in &lines[n + 1..] {
        assert!(
            !c.contains('*') && !c.contains('?') && !c.contains('['),
            "{c}"
        );
    }
    assert!(lines.iter().all(|c| !c.contains("autoremove")));
    // Nothing to remove: no command at all.
    let n = s.calls().len();
    assert_eq!(a.remove_kernels(&s, &[]).unwrap(), 0);
    assert_eq!(s.calls().len(), n);
}

#[test]
fn apt_purge_includes_ubuntu_modules() {
    // Ubuntu 24.04 running 7.0.0-56: 6.8.0-31 and 7.0.0-43 go.
    let (_t, s) = apt_reboot_sys("ubuntu-24.04", "needrestart-b-clean");
    s.set_uname(Some("7.0.0-56-generic"));
    let a = adapter_for(&for_dir("ubuntu-24.04"));
    let gone = removal(&keep_set(&a.kernels(&s).unwrap(), "7.0.0-56-generic"));
    let rel = ["6.8.0-31-generic", "7.0.0-43-generic"];
    let mq = modules_query(&rel);
    let mq: Vec<&str> = mq.iter().map(String::as_str).collect();
    s.on(
        DPKG_QUERY,
        &mq,
        Ok(Output {
            status: 1,
            stdout: b"linux-modules-6.8.0-31-generic\t6.8.0-31.31\tinstall ok installed\n\
linux-modules-7.0.0-43-generic\t7.0.0-43.43~24.04.1\tinstall ok installed\n\
linux-modules-extra-7.0.0-43-generic\t7.0.0-43.43~24.04.1\tdeinstall ok config-files\n"
                .to_vec(),
            ..Output::default()
        }),
    );
    let names = [
        "linux-image-6.8.0-31-generic",
        "linux-image-7.0.0-43-generic",
        "linux-modules-6.8.0-31-generic",
        "linux-modules-7.0.0-43-generic",
    ];
    let dry = with(PURGE_DRY, &names);
    s.on(
        APT_GET,
        &dry,
        Ok(Output::ok(
            "Purg linux-image-6.8.0-31-generic [6.8.0-31.31]\n\
             Purg linux-modules-6.8.0-31-generic [6.8.0-31.31]\n\
             Purg linux-image-7.0.0-43-generic [7.0.0-43.43~24.04.1]\n\
             Purg linux-modules-7.0.0-43-generic [7.0.0-43.43~24.04.1]\n",
        )),
    );
    s.on(APT_GET, &with(PURGE, &names), Ok(Output::ok("")));
    assert_eq!(a.remove_kernels(&s, &gone).unwrap(), 2);
    assert_eq!(
        s.call_lines().last().unwrap(),
        &format!("{APT_GET} {}", with(PURGE, &names).join(" "))
    );
    // The dry run would also remove the meta package: refused, nothing
    // purged.
    s.on(
        APT_GET,
        &dry,
        Ok(Output::ok(
            "Purg linux-image-6.8.0-31-generic [6.8.0-31.31]\n\
             Remv linux-image-generic [6.8.0-31.31]\n",
        )),
    );
    let n = s.calls().len();
    let r = a.remove_kernels(&s, &gone);
    assert!(
        matches!(r, Err(AdapterError::WouldRemove(ref p)) if p == "linux-image-generic"),
        "{r:?}"
    );
    assert!(s.call_lines()[n..]
        .iter()
        .all(|c| !c.starts_with(&format!("{APT_GET} purge"))));
    // A modules row it didn't ask for: refused.
    s.on(
        DPKG_QUERY,
        &mq,
        Ok(Output::ok("libc6\t2.39\tinstall ok installed\n")),
    );
    let r = a.remove_kernels(&s, &gone);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
}

#[test]
fn apt_remove_kernels_never_the_running_or_a_kept_one() {
    let (_t, s) = apt_reboot_sys("debian-13", "needrestart-b-clean");
    s.set_uname(Some("6.12.86+deb13-arm64"));
    let a = adapter_for(&for_dir("debian-13"));
    let all = a.kernels(&s).unwrap();
    // Keep {.86 running, .63 previous, .122 newest}: only .38 goes.
    let gone = removal(&keep_set(&all, "6.12.86+deb13-arm64"));
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].version, "6.12.38+deb13-arm64");
    for k in &all[1..] {
        let n = s.calls().len();
        let r = a.remove_kernels(&s, std::slice::from_ref(k));
        assert!(
            matches!(r, Err(AdapterError::KernelKept(ref v)) if *v == k.version),
            "{r:?}"
        );
        // Only the fresh listing ran: nothing removed.
        assert!(s.call_lines()[n..].iter().all(|c| !c.starts_with(APT_GET)));
    }
    // A list from an earlier keep set: now running .63, .38 is the one
    // before it and stays.
    s.set_uname(Some("6.12.63+deb13-arm64"));
    let r = a.remove_kernels(&s, &gone);
    assert!(matches!(r, Err(AdapterError::KernelKept(_))), "{r:?}");
    // A kernel no longer installed.
    s.set_uname(Some("6.12.86+deb13-arm64"));
    let mut ghost = gone[0].clone();
    ghost.version = "6.12.1+deb13-arm64".to_owned();
    assert!(matches!(
        a.remove_kernels(&s, &[ghost]),
        Err(AdapterError::KernelKept(_))
    ));
    // An unidentifiable running kernel: nothing at all.
    s.set_uname(Some("6.12.86+deb13-rt-arm64"));
    assert_eq!(
        keep_set(&all, "6.12.86+deb13-rt-arm64"),
        KeepSet::NothingUnknownRunning
    );
    assert!(matches!(
        a.remove_kernels(&s, &gone),
        Err(AdapterError::KernelKept(_))
    ));
}

/// `dpkg-query` rows of installed kernel images, each with its boot file.
fn apt_kernel_sys(rows: &[(&str, &str)]) -> (tempfile::TempDir, FakeSys) {
    let (t, s) = fake();
    let mut out = String::new();
    for (release, version) in rows {
        out.push_str(&format!(
            "linux-image-{release}\t{version}\tinstall ok installed\n"
        ));
        boot_file(&t, release);
    }
    s.on(
        DPKG_QUERY,
        &["-W", DPKG_FMT, "linux-image-*"],
        Ok(Output::ok(out.as_str())),
    );
    s.on(
        NEEDRESTART,
        &["-b", "-r", "l"],
        Ok(fx("debian-13", "needrestart-b-clean")),
    );
    (t, s)
}

/// Ruling C15: the `kernel` reason compares within the running flavour.
#[test]
fn apt_kernel_reason_within_the_running_flavour() {
    let (_t, s) = apt_kernel_sys(&[
        ("6.1.0-28-amd64", "6.1.119-1"),
        ("6.1.0-28-rt-amd64", "6.1.119-1"),
        ("6.1.0-30-amd64", "6.1.124-1"),
    ]);
    let a = adapter_for(&for_dir("debian-12"));
    let k = a.kernels(&s).unwrap();
    let fl: Vec<_> = k.iter().map(|k| k.flavour.as_str()).collect();
    assert_eq!(fl, vec!["amd64", "rt-amd64", "amd64"]);
    // The newest rt kernel is running: no reason, whatever -amd64 has.
    s.set_uname(Some("6.1.0-28-rt-amd64"));
    let f = a.reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    assert_eq!(f.newest_kernel.as_deref(), Some("6.1.0-28-rt-amd64"));
    // An older -amd64 is running: a newer -amd64 is installed.
    s.set_uname(Some("6.1.0-28-amd64"));
    let f = a.reboot_facts(&s).unwrap();
    assert_eq!(f.reasons, vec![RebootReason::Kernel]);
    assert_eq!(f.newest_kernel.as_deref(), Some("6.1.0-30-amd64"));
    // The rt kernel is never removed for the -amd64 keep set.
    assert_eq!(keep_set(&k, "6.1.0-30-amd64"), KeepSet::Remove(Vec::new()));

    let (_t, s) = apt_kernel_sys(&[
        ("6.8.0-31-generic", "6.8.0-31.31"),
        ("6.8.0-31-lowlatency", "6.8.0-31.31.1"),
        ("6.8.0-45-generic", "6.8.0-45.45"),
        ("6.8.0-50-generic", "6.8.0-50.51"),
        ("6.8.0-51-generic", "6.8.0-51.52"),
    ]);
    let a = adapter_for(&for_dir("ubuntu-24.04"));
    s.set_uname(Some("6.8.0-31-lowlatency"));
    let f = a.reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    let k = a.kernels(&s).unwrap();
    assert_eq!(
        keep_set(&k, "6.8.0-31-lowlatency"),
        KeepSet::Remove(Vec::new())
    );
    let gone = removal(&keep_set(&k, "6.8.0-51-generic"));
    let v: Vec<_> = gone.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(v, vec!["6.8.0-31-generic", "6.8.0-45-generic"]);
}

// ---- effective settings (Task 11, ruling C27) -----------------------------------

#[test]
fn apt_effective_overrides_from_apt_config_dump() {
    let deb = adapter_for(&distro(
        hostcare::distro::Family::Debian,
        "debian",
        "13",
        false,
    ));
    let ubu = adapter_for(&distro(
        hostcare::distro::Family::Ubuntu,
        "ubuntu",
        "24.04",
        false,
    ));
    let dump = ["dump"];
    let (_t, s) = fake();
    s.on(
        "/usr/bin/apt-config",
        &dump,
        Ok(fx("debian-13", "apt-config-dump")),
    );
    assert_eq!(
        deb.effective_overrides(&s, &settings("security")).unwrap(),
        Vec::<String>::new()
    );
    // The same dump read for other settings: the patterns differ.
    assert_eq!(
        deb.effective_overrides(&s, &settings("all")).unwrap(),
        ["Unattended-Upgrade::Origins-Pattern (set in a later apt.conf.d file)"]
    );
    // Ubuntu's image disables the periodic run (docker-disable-periodic-update).
    s.on(
        "/usr/bin/apt-config",
        &dump,
        Ok(fx("ubuntu-24.04", "apt-config-dump")),
    );
    assert_eq!(
        ubu.effective_overrides(&s, &settings("all")).unwrap(),
        ["APT::Periodic::Enable (set in a later apt.conf.d file)"]
    );
    // The file that sets it is named when one holds the key. For a key
    // host care writes, only files apt reads after its drop-in count
    // (Debian's 50unattended-upgrades sets Origins-Pattern before it).
    let conf = _t.path().join("etc/apt/apt.conf.d");
    fs::create_dir_all(&conf).unwrap();
    fs::write(
        conf.join("docker-disable-periodic-update"),
        "APT::Periodic::Enable \"0\";\n",
    )
    .unwrap();
    fs::write(
        conf.join("50unattended-upgrades"),
        "Unattended-Upgrade::Origins-Pattern { \"origin=Debian\"; };\nUnattended-Upgrade::Automatic-Reboot \"true\";\n",
    )
    .unwrap();
    fs::write(
        conf.join("99zz-admin"),
        "Unattended-Upgrade::Automatic-Reboot \"true\";\n",
    )
    .unwrap();
    assert_eq!(
        ubu.effective_overrides(&s, &settings("all")).unwrap(),
        ["APT::Periodic::Enable (in /etc/apt/apt.conf.d/docker-disable-periodic-update)"]
    );
    // A later file wins a scalar, drops a blacklist entry, adds an origin.
    let text = fx_text("debian-13", "apt-config-dump")
        .replace("Automatic-Reboot \"false\"", "Automatic-Reboot \"true\"")
        .replace("Unattended-Upgrade::Package-Blacklist:: \"^podman$\";\n", "")
        .replace(
            "Unattended-Upgrade::Origins-Pattern \"\";\n",
            "Unattended-Upgrade::Origins-Pattern \"\";\nUnattended-Upgrade::Allowed-Origins:: \"Debian:stable\";\n",
        );
    s.on("/usr/bin/apt-config", &dump, Ok(Output::ok(text)));
    assert_eq!(
        deb.effective_overrides(&s, &settings("security")).unwrap(),
        [
            "Unattended-Upgrade::Automatic-Reboot (in /etc/apt/apt.conf.d/99zz-admin)",
            "Unattended-Upgrade::Allowed-Origins (set in a later apt.conf.d file)",
            "Unattended-Upgrade::Package-Blacklist (set in a later apt.conf.d file)"
        ]
    );
    // A line of these keys that doesn't parse, a failed run: errors.
    s.on(
        "/usr/bin/apt-config",
        &dump,
        Ok(Output::ok("APT::Periodic::Enable 1;\n")),
    );
    assert!(deb.effective_overrides(&s, &settings("security")).is_err());
    s.on("/usr/bin/apt-config", &dump, Ok(Output::failed(100, "")));
    assert!(deb.effective_overrides(&s, &settings("security")).is_err());
    // dnf: nothing to check here (config_overrides covers dnf5).
    let dnf = adapter_for(&distro(
        hostcare::distro::Family::Fedora,
        "fedora",
        "44",
        true,
    ));
    assert!(dnf
        .effective_overrides(&s, &settings("security"))
        .unwrap()
        .is_empty());
}
