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
use hostcare::adapter::{adapter_for, rpmvercmp, AdapterError};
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
