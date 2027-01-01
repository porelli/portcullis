#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 7: the dnf adapter (Fedora dnf5, the RHEL family's dnf4) against
//! the recorded fixtures (tests/fixtures/<distro>/, README there)
//! through `FakeSys`.

mod common;

use std::fs;

use common::*;
use hostcare::adapter::{adapter_for, keep_set, rpmvercmp, AdapterError, KeepSet, Kernel};
use hostcare::docs::RebootReason;
use hostcare::exec::{ExecError, Output};
use hostcare::fakesys::FakeSys;

// ---- pending ----------------------------------------------------------------------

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

// ---- reboot facts -------------------------------------------------------------------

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
    // dnf4 exits 1 for a CLI error too (the plugin missing): exit 1
    // without the "required" line fails closed.
    s.on(
        DNF,
        &["needs-restarting", "-r"],
        Ok(Output::failed(1, "No such command: needs-restarting.")),
    );
    let r = adapter_for(&for_dir("almalinux-9")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
    // Exit 0 without the "not necessary" line, and the lines swapped.
    s.on(
        DNF,
        &["needs-restarting", "-r"],
        Ok(Output::ok("something else\n")),
    );
    let r = adapter_for(&for_dir("almalinux-9")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
    s.on(
        DNF,
        &["needs-restarting", "-r"],
        Ok(Output {
            status: 1,
            stdout: b"Reboot should not be necessary.\n".to_vec(),
            ..Output::default()
        }),
    );
    let r = adapter_for(&for_dir("almalinux-9")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
    s.on(
        DNF,
        &["needs-restarting", "-r"],
        Ok(Output::ok(
            "Reboot is required to fully utilize these updates.\n",
        )),
    );
    let r = adapter_for(&for_dir("almalinux-9")).reboot_facts(&s);
    assert!(matches!(r, Err(AdapterError::Parse(_))), "{r:?}");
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
fn version_comparisons_rpm() {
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
}

// ---- tooling -----------------------------------------------------------------------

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
    let remove = [
        "-y",
        "-q",
        "--setopt=clean_requirements_on_remove=False",
        "remove",
        "dnf5-plugin-automatic",
    ];
    s.on(DNF5, &remove, Ok(Output::ok("")));
    // The dry run: rpm's dependency check of removing exactly these.
    let test = ["-e", "--test", "dnf5-plugin-automatic"];
    s.on(RPM, &test, Ok(Output::ok("")));
    d.remove(&s, &["dnf5-plugin-automatic".to_owned()]).unwrap();
    let lines = s.call_lines();
    assert_eq!(
        lines[lines.len() - 2..],
        [
            format!("{RPM} {}", test.join(" ")),
            format!("{DNF5} {}", remove.join(" "))
        ]
    );
    // Another package needs it: refused, nothing removed.
    s.on(
        RPM,
        &test,
        Ok(Output::failed(
            1,
            "error: Failed dependencies:\n\tdnf5-plugin-automatic is needed by (installed) x-1.noarch\n",
        )),
    );
    let n = s.calls().len();
    let r = d.remove(&s, &["dnf5-plugin-automatic".to_owned()]);
    assert!(matches!(r, Err(AdapterError::WouldRemove(_))), "{r:?}");
    assert_eq!(s.calls().len(), n + 1);
    s.on(RPM, &test, Ok(Output::failed(2, "")));
    let r = d.remove(&s, &["dnf5-plugin-automatic".to_owned()]);
    assert!(
        matches!(r, Err(AdapterError::Exit { status: 2, .. })),
        "{r:?}"
    );
}

#[test]
fn install_runtime_exact_names() {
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
    // dnf: the same check after the upgrade.
    s.on(
        DNF,
        &["-y", "-q", "upgrade", "docker-ce"],
        Ok(Output::ok("")),
    );
    s.on(DNF, &["-q", "check-update"], Ok(Output::ok("")));
    d.install_runtime(&s, &[held("docker-ce", "3:29.10.2-1.el10")])
        .unwrap();
    s.on(
        DNF,
        &["-q", "check-update"],
        Ok(Output {
            status: 100,
            stdout: b"\ndocker-ce.aarch64   3:29.10.3-1.el10   docker-ce-stable\n".to_vec(),
            ..Output::default()
        }),
    );
    s.on(
        DNF,
        &["-q", "updateinfo", "list", "--updates", "--security"],
        Ok(Output::ok("")),
    );
    let r = d.install_runtime(&s, &[held("docker-ce", "3:29.10.2-1.el10")]);
    assert!(matches!(r, Err(AdapterError::StillPending(_))), "{r:?}");
}

// ---- the automatic tool's last run -----------------------------------------------

#[test]
fn auto_last_run_from_systemctl_show() {
    common::check_auto_last_run("fedora-44", "dnf5-automatic.service");
    common::check_auto_last_run("almalinux-9", "dnf-automatic.service");
}

// ---- the package cache -----------------------------------------------------------

#[test]
fn clean_cache_reports_freed_bytes() {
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
    let p = "/etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf";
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

// ---- review round 1 ------------------------------------------------------------

#[test]
fn dnf_check_update_wrapped_line_is_joined() {
    // dnf4 piped: a long name.arch on its own line, version and repo on
    // the next, indented. A held runtime package wrapped so still counts.
    let (_t, s) = fake();
    s.on(
        DNF,
        &["-q", "check-update"],
        Ok(Output {
            status: 100,
            stdout: concat!(
                "\n",
                "curl.aarch64                          7.76.1-44.el9_9.1         baseos\n",
                "docker-compose-plugin.aarch64\n",
                "                                      2.40.3-1.el9              docker-ce-stable\n",
                "a-very-long-package-name-for-the-column.noarch\n",
                "                                      1.2-3.el9                 appstream\n",
            )
            .as_bytes()
            .to_vec(),
            ..Output::default()
        }),
    );
    s.on(
        DNF,
        &["-q", "updateinfo", "list", "--updates", "--security"],
        Ok(Output::ok(
            "ALSA-2026:1 Important/Sec. curl-7.76.1-44.el9_9.1.aarch64\n",
        )),
    );
    let p = adapter_for(&for_dir("almalinux-9")).pending(&s).unwrap();
    assert_eq!((p.security, p.other), (1, 1));
    assert_eq!(p.held, vec![held("docker-compose-plugin", "2.40.3-1.el9")]);
}

// ---- R47 / R51 / R52: the added runtime packages ------------------------------

#[test]
fn excludepkgs_is_every_runtime_package() {
    // Both dnf generations exclude exactly the contract list, in order.
    let want = hostcare::adapter::RUNTIME_PACKAGES.join(",");
    for (dir, p) in [
        ("almalinux-9", "/etc/dnf/automatic.conf"),
        (
            "fedora-44",
            "/etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf",
        ),
    ] {
        let t = String::from_utf8(content(dir, p, "security")).unwrap();
        let lines: Vec<_> = t
            .lines()
            .filter_map(|l| l.strip_prefix("excludepkgs = "))
            .collect();
        assert_eq!(lines, vec![want.as_str()], "{dir}");
    }
    assert_eq!(hostcare::adapter::RUNTIME_PACKAGES.len(), 31);
}

#[test]
fn moby_and_podman_pieces_are_held_never_counted() {
    // Synthetic rows (none of these is in a recorded fixture): a moby-*
    // package (packages.microsoft.com and Fedora's own moby-engine), the
    // distribution's Docker and Podman's run-time pieces, one of them a
    // security update. Each is held, none is counted; curl still is.
    let (_t, s) = fake();
    s.on(
        DNF,
        &["-q", "check-update"],
        Ok(Output {
            status: 100,
            stdout: concat!(
                "\n",
                "curl.aarch64                          7.76.1-44.el9_9.1         baseos\n",
                "moby-engine.aarch64                   28.5.2-1.el9              packages-microsoft-com-prod\n",
                "moby-tini.aarch64                     0.19.0-1.el9              packages-microsoft-com-prod\n",
                "netavark.aarch64                      2:1.16.0-1.el9            appstream\n",
                "aardvark-dns.aarch64                  2:1.16.0-1.el9            appstream\n",
                "containers-common.noarch              2:1-91.el9                appstream\n",
                "passt.aarch64                         0^20250512.g8ec1341-2.el9 appstream\n",
                "slirp4netns.aarch64                   1.3.3-1.el9               appstream\n",
                "catatonit.aarch64                     0.2.1-2.el9               appstream\n",
            )
            .as_bytes()
            .to_vec(),
            ..Output::default()
        }),
    );
    s.on(
        DNF,
        &["-q", "updateinfo", "list", "--updates", "--security"],
        Ok(Output::ok(concat!(
            "ALSA-2026:1 Important/Sec. curl-7.76.1-44.el9_9.1.aarch64\n",
            "ALSA-2026:2 Important/Sec. netavark-1.16.0-1.el9.aarch64\n",
        ))),
    );
    let p = adapter_for(&for_dir("almalinux-9")).pending(&s).unwrap();
    assert_eq!((p.security, p.other), (1, 0));
    let names: Vec<_> = p.held.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "moby-engine",
            "moby-tini",
            "netavark",
            "aardvark-dns",
            "containers-common",
            "passt",
            "slirp4netns",
            "catatonit"
        ]
    );
    assert_eq!(p.held[0], held("moby-engine", "28.5.2-1.el9"));
}

#[test]
fn dnf_check_update_unknown_lines_fail_closed() {
    for out in [
        // A stray indented line before any row.
        "\n    grub2-tools.aarch64   1:2.06-92.el9   @baseos\n",
        // A wrapped name with nothing after it.
        "\ndocker-ce.aarch64\n",
        // A wrapped name followed by another row, not its continuation.
        "\ndocker-ce.aarch64\ncurl.aarch64  7.76.1-44.el9_9.1  baseos\n",
        // A continuation with a wrong field count.
        "\ndocker-ce.aarch64\n     3:29.10.2-1.el9\n",
        // A line of a shape dnf never prints.
        "\nError: something odd here today\n",
        "\ncurl.aarch64 7.76.1-44.el9_9.1 baseos extra\n",
    ] {
        let (_t, s) = fake();
        s.on(
            DNF,
            &["-q", "check-update"],
            Ok(Output {
                status: 100,
                stdout: out.as_bytes().to_vec(),
                ..Output::default()
            }),
        );
        s.on(
            DNF,
            &["-q", "updateinfo", "list", "--updates", "--security"],
            Ok(Output::ok("")),
        );
        let r = adapter_for(&for_dir("almalinux-9")).pending(&s);
        assert!(matches!(r, Err(AdapterError::Parse(_))), "{out:?}: {r:?}");
    }
}

#[test]
fn unidentifiable_running_kernel_is_no_kernel_reason() {
    let (_t, s) = dnf_reboot_sys("fedora-44", "dnf-needs-restarting-r-clean");
    s.set_uname(Some("7.3.9-200.fc44.aarch64+64k"));
    let f = adapter_for(&for_dir("fedora-44")).reboot_facts(&s).unwrap();
    assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    assert_eq!(f.running_kernel, "7.3.9-200.fc44.aarch64+64k");
}

#[test]
fn dnf5_dropin_is_read_last_and_later_files_are_reported() {
    // dnf5 automatic reads /usr/share/…/automatic.conf(.d), the deprecated
    // /etc/dnf/dnf5-plugins/automatic.conf, /etc/dnf/automatic.conf, then
    // /etc/dnf/automatic.conf.d/*.conf in byte order: ours sorts last.
    let (t, s) = fake();
    let f = adapter_for(&for_dir("fedora-44"));
    // No drop-in directory yet: nothing overrides.
    assert!(f.config_overrides(&s).unwrap().is_empty());
    let d = t.path().join("etc/dnf/automatic.conf.d");
    fs::create_dir_all(&d).unwrap();
    for n in [
        "10-admin.conf",
        "99-site.conf",
        "zz-portcullis-hostcare.conf",
        "zzz-late.conf.rpmsave",
        "README",
    ] {
        fs::write(d.join(n), "[commands]\nreboot = when-needed\n").unwrap();
    }
    fs::write(t.path().join("etc/dnf/automatic.conf"), "[commands]\n").unwrap();
    assert!(f.config_overrides(&s).unwrap().is_empty());
    // A *.conf that sorts after ours would win: reported, whatever it sets.
    fs::write(d.join("zzz-admin.conf"), "").unwrap();
    std::os::unix::fs::symlink("/dev/null", d.join("~late.conf")).unwrap();
    assert_eq!(
        f.config_overrides(&s).unwrap(),
        vec![
            "/etc/dnf/automatic.conf.d/zzz-admin.conf",
            "/etc/dnf/automatic.conf.d/~late.conf"
        ]
    );
    // dnf4 and apt have no drop-in read after theirs.
    let (_t, s) = fake();
    assert!(adapter_for(&for_dir("almalinux-9"))
        .config_overrides(&s)
        .unwrap()
        .is_empty());
    assert!(adapter_for(&for_dir("debian-13"))
        .config_overrides(&s)
        .unwrap()
        .is_empty());
}

#[test]
fn dnf5_dropin_dir_symlink_fails_closed() {
    let (t, s) = fake();
    fs::create_dir_all(t.path().join("etc/dnf")).unwrap();
    fs::create_dir_all(t.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(
        t.path().join("elsewhere"),
        t.path().join("etc/dnf/automatic.conf.d"),
    )
    .unwrap();
    let r = adapter_for(&for_dir("fedora-44")).config_overrides(&s);
    assert!(matches!(r, Err(AdapterError::Fs(_))), "{r:?}");
}

// ---- Task 8: old kernels -----------------------------------------------------------

const NVRA_QF: &str = r"%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n";

fn removal(ks: &KeepSet) -> Vec<Kernel> {
    match ks {
        KeepSet::Remove(v) => v.clone(),
        KeepSet::NothingUnknownRunning => panic!("unknown running"),
    }
}

fn family(v: &str) -> Vec<String> {
    [
        "kernel-core",
        "kernel-modules",
        "kernel-modules-core",
        "kernel-modules-extra",
        "kernel",
    ]
    .iter()
    .map(|p| format!("{p}-{v}"))
    .collect()
}

#[test]
fn dnf_remove_uses_exact_names() {
    // AlmaLinux 9 running 741.38.1 (the newest): 741.37.2 stays as the
    // one before it, 741.14.1 and 741.37.1 go.
    let (_t, s) = dnf_reboot_sys("almalinux-9", "dnf-needs-restarting-r-clean");
    s.set_uname(Some("5.14.0-741.38.1.el9_9.aarch64"));
    let d = adapter_for(&for_dir("almalinux-9"));
    let gone = removal(&keep_set(
        &d.kernels(&s).unwrap(),
        "5.14.0-741.38.1.el9_9.aarch64",
    ));
    let v: Vec<_> = gone.iter().map(|k| k.version.as_str()).collect();
    assert_eq!(
        v,
        vec![
            "5.14.0-741.14.1.el9_9.aarch64",
            "5.14.0-741.37.1.el9_9.aarch64"
        ]
    );
    let mut wanted = family("5.14.0-741.14.1.el9_9.aarch64");
    wanted.extend(family("5.14.0-741.37.1.el9_9.aarch64"));
    let mut q = vec!["-q", "--qf", NVRA_QF];
    q.extend(wanted.iter().map(String::as_str));
    // kernel-modules-extra isn't installed (rpm prints it as asked; the
    // exit status is the count of those).
    let mut out = String::new();
    let mut names: Vec<&str> = Vec::new();
    for w in &wanted {
        if w.starts_with("kernel-modules-extra-") {
            out.push_str(&format!("package {w} is not installed\n"));
        } else {
            out.push_str(&format!("{w}\n"));
            names.push(w);
        }
    }
    s.on(
        RPM,
        &q,
        Ok(Output {
            status: 2,
            stdout: out.into_bytes(),
            ..Output::default()
        }),
    );
    let mut test = vec!["-e", "--test"];
    test.extend(names.iter().copied());
    s.on(RPM, &test, Ok(Output::ok("")));
    let mut remove = vec![
        "-y",
        "-q",
        "--setopt=clean_requirements_on_remove=False",
        "remove",
    ];
    remove.extend(names.iter().copied());
    s.on(DNF, &remove, Ok(Output::ok("")));
    let n = s.calls().len();
    assert_eq!(d.remove_kernels(&s, &gone).unwrap(), 2);
    let lines = s.call_lines();
    assert_eq!(
        lines[n..],
        [
            format!("{RPM} {}", RPM_KERNEL.join(" ")),
            format!("{RPM} {}", q.join(" ")),
            format!("{RPM} {}", test.join(" ")),
            format!("{DNF} {}", remove.join(" ")),
        ]
    );
    assert_eq!(names.len(), 8);
    for c in &lines[n..] {
        assert!(!c.contains('*') && !c.contains("autoremove"), "{c}");
    }
    // Another installed package needs one of them: nothing removed.
    s.on(
        RPM,
        &test,
        Ok(Output::failed(1, "error: Failed dependencies:\n")),
    );
    let n = s.calls().len();
    let r = d.remove_kernels(&s, &gone);
    assert!(matches!(r, Err(AdapterError::WouldRemove(_))), "{r:?}");
    assert!(s.call_lines()[n..].iter().all(|c| !c.starts_with(DNF)));
    // An rpm line it didn't ask about, or a status that doesn't match.
    s.on(RPM, &q, Ok(Output::ok("bash-5.1.8-9.el9.aarch64\n")));
    assert!(matches!(
        d.remove_kernels(&s, &gone),
        Err(AdapterError::Parse(_))
    ));
    s.on(
        RPM,
        &q,
        Ok(Output::ok(&*format!(
            "package {} is not installed\n",
            wanted[1]
        ))),
    );
    assert!(matches!(
        d.remove_kernels(&s, &gone),
        Err(AdapterError::Parse(_))
    ));
    // kernel-core itself not installed: refused.
    let all_missing: String = wanted
        .iter()
        .map(|w| format!("package {w} is not installed\n"))
        .collect();
    s.on(
        RPM,
        &q,
        Ok(Output {
            status: 10,
            stdout: all_missing.into_bytes(),
            ..Output::default()
        }),
    );
    assert!(matches!(
        d.remove_kernels(&s, &gone),
        Err(AdapterError::KernelKept(_))
    ));
}

#[test]
fn dnf_remove_kernels_never_the_running_or_a_kept_one() {
    let (_t, s) = dnf_reboot_sys("almalinux-9", "dnf-needs-restarting-r-clean");
    s.set_uname(Some("5.14.0-741.37.2.el9_9.aarch64"));
    let d = adapter_for(&for_dir("almalinux-9"));
    let all = d.kernels(&s).unwrap();
    // Running 37.2: 37.1 before it, 38.1 the newest; 14.1 goes.
    let gone = removal(&keep_set(&all, "5.14.0-741.37.2.el9_9.aarch64"));
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].version, "5.14.0-741.14.1.el9_9.aarch64");
    for k in &all[1..] {
        let n = s.calls().len();
        let r = d.remove_kernels(&s, std::slice::from_ref(k));
        assert!(
            matches!(r, Err(AdapterError::KernelKept(ref v)) if *v == k.version),
            "{r:?}"
        );
        assert_eq!(s.calls().len(), n + 1, "only the fresh listing ran");
    }
    // A +64k / +rt kernel running: the standard list doesn't hold it, so
    // nothing is removed and no kernel reason (ruling C15).
    for running in [
        "5.14.0-741.37.2.el9_9.aarch64+64k",
        "5.14.0-741.37.2.el9_9.aarch64+rt",
    ] {
        s.set_uname(Some(running));
        assert_eq!(keep_set(&all, running), KeepSet::NothingUnknownRunning);
        assert!(matches!(
            d.remove_kernels(&s, &gone),
            Err(AdapterError::KernelKept(_))
        ));
        let f = d.reboot_facts(&s).unwrap();
        assert!(f.reasons.is_empty(), "{:?}", f.reasons);
    }
    let fl: Vec<_> = all.iter().map(|k| k.flavour.as_str()).collect();
    assert_eq!(fl, vec![""; 4]);
}
