#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 10: the status checks (contract §21.6 "Check thresholds") through
//! `FakeSys` and the recorded fixtures (tests/fixtures/<distro>/).

mod common;

use std::path::Path;

use common::*;
use hostcare::adapter::AutoRun;
use hostcare::checks::{
    checks, CheckInputs, RebootInput, RunOutcome, CHRONYC, DOCKER_DATA, RANCHER_DATA, TIMEDATECTL,
};
use hostcare::docs::{
    decode, Check, CheckId, Config, Doc, Mode, RebootReason, SettingsContent, Severity, Status,
};
use hostcare::exec::{ExecError, Output};
use hostcare::fakesys::FakeSys;
use hostcare::sys::Space;
use jiff::{SignedDuration, Timestamp};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const PODMAN_DATA: &str = "/home/pc/.local/share/containers";

fn config(runtime: &str) -> Config {
    let doc = if runtime == "kubernetes" {
        r#"{"v": 1, "carrier": "kubernetes", "server": "node-1", "holds_core": false,
            "in_dir": "/var/lib/portcullis/hostcare/in", "out_dir": "/var/lib/portcullis/hostcare/out",
            "textfile_dir": null, "writer_uid": 0, "operator": null,
            "checkout": null, "lock_file": null, "runtime": "kubernetes"}"#
            .to_owned()
    } else {
        format!(
            r#"{{"v": 1, "carrier": "primary", "server": "primary", "holds_core": true,
            "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
            "textfile_dir": "/var/lib/node_exporter", "writer_uid": 10001,
            "operator": {{"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null}},
            "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "{runtime}"}}"#
        )
    };
    decode::<Config>(doc.as_bytes(), now()).unwrap()
}

fn content(mode: Mode, grace_days: u16) -> SettingsContent {
    let mut c = settings("security").content();
    c.mode = mode;
    c.grace_days = grace_days;
    c
}

fn space(total: u64, avail: u64) -> Space {
    Space { total, avail }
}

/// `free` per mille of a ~98 GiB filesystem.
fn permille(free: u64) -> Space {
    space(1000 * 100 * MIB, free * 100 * MIB)
}

const TD_ARGS: &[&str] = &["show", "-p", "NTPSynchronized"];
const CHRONY_ARGS: &[&str] = &["-n", "tracking"];
const FAILED_ARGS: &[&str] = &["--failed", "--plain", "--no-legend"];

/// A healthy debian-13 host: every check ok.
fn healthy() -> (tempfile::TempDir, FakeSys) {
    let (t, s) = fake();
    s.set_space(Path::new("/"), permille(420));
    s.set_space(Path::new(DOCKER_DATA), permille(420));
    s.set_dev(Path::new("/"), 1);
    s.set_dev(Path::new("/boot"), 1);
    s.on(
        TIMEDATECTL,
        TD_ARGS,
        Ok(fx("debian-13", "timedatectl-show-synced")),
    );
    s.on(SYSTEMCTL, FAILED_ARGS, Ok(Output::ok("")));
    (t, s)
}

fn inputs<'a>(settings: Option<&'a SettingsContent>) -> CheckInputs<'a> {
    CheckInputs {
        run: RunOutcome::Finished,
        reboot: Some(RebootInput::default()),
        settings,
        auto_run: Some(AutoRun {
            at: Some(now() - SignedDuration::from_hours(3)),
            ok: Some(true),
        }),
        enabled_at: None,
    }
}

fn run(s: &FakeSys, cfg: &Config, f: &CheckInputs) -> Vec<Check> {
    checks(s, cfg, &for_dir("debian-13"), f)
}

fn get(cs: &[Check], id: CheckId) -> Check {
    cs.iter().find(|c| c.id == id).unwrap().clone()
}

fn one(s: &FakeSys, id: CheckId) -> Check {
    let c = content(Mode::A, 14);
    get(&run(s, &config("docker"), &inputs(Some(&c))), id)
}

fn sev(s: &FakeSys, id: CheckId) -> Severity {
    one(s, id).severity.known().unwrap()
}

/// Every check's general rules: bounded texts.
fn assert_shape(cs: &[Check]) {
    let ids: Vec<CheckId> = cs.iter().map(|c| c.id.known().unwrap()).collect();
    assert_eq!(ids, CheckId::ALL);
    for c in cs {
        assert!(c.text.chars().count() <= 200, "{c:?}");
        assert!(!c.text.is_empty(), "{c:?}");
        assert!(c
            .text
            .chars()
            .all(|ch| (' '..='~').contains(&ch) || ch == '…'));
    }
}

#[test]
fn checks_order_and_set() {
    let (_t, s) = healthy();
    let c = content(Mode::A, 14);
    let cs = run(&s, &config("docker"), &inputs(Some(&c)));
    assert_shape(&cs);
    for ch in &cs {
        assert_eq!(ch.severity, Severity::Ok, "{ch:?}");
    }
    assert_eq!(get(&cs, CheckId::DiskRoot).text, "42 % free");
    assert_eq!(get(&cs, CheckId::DiskRoot).value, Some(0.42));
    assert_eq!(get(&cs, CheckId::FailedUnits).value, Some(0.0));
    // Nothing answers: never ok where the input was unreadable.
    let (_t, bare) = fake();
    let f = CheckInputs {
        run: RunOutcome::StepFailed("updates"),
        reboot: None,
        settings: None,
        auto_run: None,
        enabled_at: None,
    };
    let cs = run(&bare, &config("docker"), &f);
    assert_shape(&cs);
    for ch in &cs {
        if ch.id != CheckId::OsEol {
            assert_ne!(ch.severity, Severity::Ok, "{ch:?}");
        }
    }
    assert_eq!(get(&cs, CheckId::Run).text, "the step updates failed");
    assert_eq!(get(&cs, CheckId::DiskRoot).text, "unreadable");
    assert_eq!(get(&cs, CheckId::DiskRoot).severity, Severity::Warning);
    assert_eq!(get(&cs, CheckId::TimeSync).severity, Severity::Note);
    assert_eq!(get(&cs, CheckId::FailedUnits).text, "unreadable");
    assert_eq!(get(&cs, CheckId::RebootPending).severity, Severity::Warning);
    assert_eq!(get(&cs, CheckId::UpdatesTool).severity, Severity::Warning);
}

#[test]
fn checks_pass_the_status_validator() {
    let path = format!(
        "{}/testdata/contract/status/v1/status_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let root: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "full: primary, every nullable field set but maintenance")
        .unwrap();
    let bytes = serde_json::to_vec(&case["doc"]).unwrap();
    let mut status = decode::<Status>(&bytes, now()).unwrap();
    let (_t, s) = healthy();
    let c = content(Mode::A, 14);
    status.checks = run(&s, &config("docker"), &inputs(Some(&c)));
    status.validate().unwrap();
    status.to_bytes().unwrap();
    let (_t, bare) = fake();
    status.checks = run(
        &bare,
        &config("docker"),
        &CheckInputs {
            run: RunOutcome::Stopped,
            reboot: None,
            settings: None,
            auto_run: None,
            enabled_at: None,
        },
    );
    assert_eq!(
        get(&status.checks, CheckId::Run).text,
        "hostcare stopped unexpectedly"
    );
    status.to_bytes().unwrap();
}

#[test]
fn disk_thresholds() {
    let (_t, s) = healthy();
    for (free, want) in [
        (110, Severity::Ok),
        (100, Severity::Ok),
        (99, Severity::Warning),
        (30, Severity::Warning),
        (29, Severity::Critical),
        (0, Severity::Critical),
    ] {
        s.set_space(Path::new("/"), permille(free));
        s.set_space(Path::new(DOCKER_DATA), permille(free));
        assert_eq!(sev(&s, CheckId::DiskRoot), want, "{free}");
        assert_eq!(sev(&s, CheckId::DiskData), want, "{free}");
    }
    s.set_space(Path::new("/"), permille(99));
    assert_eq!(one(&s, CheckId::DiskRoot).text, "9 % free");
    // An empty or impossible filesystem is unreadable, never ok.
    s.set_space(Path::new("/"), space(0, 0));
    assert_eq!(one(&s, CheckId::DiskRoot).text, "unreadable");
    s.set_space(Path::new("/"), space(10, 11));
    assert_eq!(sev(&s, CheckId::DiskRoot), Severity::Warning);
}

#[test]
fn disk_data_paths() {
    let (_t, s) = healthy();
    let c = content(Mode::A, 14);
    let data =
        |s: &FakeSys, rt: &str| get(&run(s, &config(rt), &inputs(Some(&c))), CheckId::DiskData);
    s.set_space(Path::new(DOCKER_DATA), permille(50));
    assert_eq!(data(&s, "docker").severity, Severity::Warning);
    s.set_space(Path::new(PODMAN_DATA), permille(20));
    assert_eq!(data(&s, "podman").severity, Severity::Critical);
    s.set_space(Path::new(RANCHER_DATA), permille(500));
    assert_eq!(data(&s, "kubernetes").severity, Severity::Ok);
    assert_eq!(data(&s, "kubernetes").value, Some(0.5));
    // Not created yet: the nearest existing ancestor (where it would land).
    let (_t, s) = healthy();
    s.set_space(Path::new("/home/pc"), permille(80));
    assert_eq!(data(&s, "podman").severity, Severity::Warning);
    s.set_space(Path::new("/var/lib"), permille(60));
    assert_eq!(data(&s, "kubernetes").value, Some(0.06));
    // Not the config's strings in the text.
    assert!(!data(&s, "podman").text.contains("/home"));
}

#[test]
fn boot_space_both_rules() {
    let (_t, s) = healthy();
    s.set_dev(Path::new("/boot"), 2);
    // 25 % free but only 90 MiB: critical.
    s.set_space(Path::new("/boot"), space(360 * MIB, 90 * MIB));
    let c = one(&s, CheckId::BootSpace);
    assert_eq!(c.severity, Severity::Critical);
    assert_eq!(c.value, Some(0.25));
    assert_eq!(c.text, "25 % free, 90 MiB");
    // 19 % free of a big /boot: critical.
    s.set_space(Path::new("/boot"), space(10 * GIB, 19 * GIB / 100));
    assert_eq!(sev(&s, CheckId::BootSpace), Severity::Critical);
    // 20 % and 100 MiB: ok.
    s.set_space(Path::new("/boot"), space(500 * MIB, 100 * MIB));
    assert_eq!(sev(&s, CheckId::BootSpace), Severity::Ok);
    // /boot on /: the same as disk_root (15 % of a big disk is fine).
    s.set_dev(Path::new("/boot"), 1);
    s.set_space(Path::new("/"), permille(150));
    let c = one(&s, CheckId::BootSpace);
    assert_eq!(c.severity, Severity::Ok);
    assert_eq!(c.value, Some(0.15));
    assert_eq!(c.text, "on /: 15 % free");
    s.set_space(Path::new("/"), permille(20));
    assert_eq!(sev(&s, CheckId::BootSpace), Severity::Critical);
    // Its own filesystem but its statvfs fails: unreadable.
    let (_t, s) = healthy();
    s.set_dev(Path::new("/boot"), 9);
    s.set_space(Path::new("/"), permille(150));
    assert_eq!(one(&s, CheckId::BootSpace).text, "unreadable");
    // No /boot at all: on / too.
    let (_t, s) = fake();
    s.set_space(Path::new("/"), permille(150));
    s.set_dev(Path::new("/"), 1);
    assert_eq!(one(&s, CheckId::BootSpace).text, "on /: 15 % free");
    assert_eq!(sev(&s, CheckId::BootSpace), Severity::Ok);
    // / unreadable: unreadable.
    let (_t, s) = fake();
    s.set_space(Path::new("/boot"), permille(500));
    let c = one(&s, CheckId::BootSpace);
    assert_eq!(
        (c.severity.known().unwrap(), c.text.as_str()),
        (Severity::Warning, "unreadable")
    );
}

#[test]
fn time_sync_timedatectl() {
    let (_t, s) = healthy();
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Ok);
    s.on(
        TIMEDATECTL,
        TD_ARGS,
        Ok(fx("fedora-45", "timedatectl-show-unsynced")),
    );
    // "no" is not synced; chrony isn't asked (status_clock_synced's order).
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(fx("debian-13", "chronyc-tracking")),
    );
    let c = one(&s, CheckId::TimeSync);
    assert_eq!(c.severity, Severity::Warning);
    assert_eq!(c.text, "not synced (timedatectl)");
}

#[test]
fn time_sync_chrony_fallback() {
    let (_t, s) = healthy();
    s.on(TIMEDATECTL, TD_ARGS, Err(ExecError::NotFound));
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(fx("debian-13", "chronyc-tracking")),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Ok);
    assert!(s
        .call_lines()
        .contains(&"/usr/bin/chronyc -n tracking".to_owned()));
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(fx("fedora-45", "chronyc-tracking-unsynced")),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Warning);
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(fx("debian-13", "chronyc-tracking-no-daemon")),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Note);
    // The offset: < 5 s synced, 5 s and more not.
    let tracking = fx_text("debian-13", "chronyc-tracking");
    let offset =
        |v: &str| tracking.replace("0.000021345 seconds fast", &format!("{v} seconds slow"));
    for (v, want) in [
        ("4.999999999", Severity::Ok),
        ("004.5", Severity::Ok),
        ("5.000000000", Severity::Warning),
        ("12", Severity::Warning),
        ("123456789012345678901234567890", Severity::Warning),
        ("-1.0", Severity::Note),
        ("1.", Severity::Note),
        ("abc", Severity::Note),
    ] {
        s.on(CHRONYC, CHRONY_ARGS, Ok(Output::ok(offset(v))));
        assert_eq!(sev(&s, CheckId::TimeSync), want, "{v}");
    }
    // timedatectl answering something else falls back too.
    s.on(
        TIMEDATECTL,
        TD_ARGS,
        Ok(Output::ok("NTPSynchronized=maybe\n")),
    );
    s.on(CHRONYC, CHRONY_ARGS, Ok(Output::ok(offset("0.1"))));
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Ok);
    s.on(TIMEDATECTL, TD_ARGS, Ok(Output::failed(1, "")));
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Ok);
    // No Leap status line: the offset alone decides (status_clock_synced);
    // no System time line: unknown.
    let without = |prefix: &str, text: &str| -> String {
        text.lines()
            .filter(|l| !l.starts_with(prefix))
            .map(|l| format!("{l}\n"))
            .collect()
    };
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(Output::ok(without("Leap status", &tracking))),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Ok);
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(Output::ok(without("Leap status", &offset("7.5")))),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Warning);
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(Output::ok(without("System time", &tracking))),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Note);
    // A Leap status other than Normal wins even without a System time.
    let unsynced = fx_text("fedora-45", "chronyc-tracking-unsynced");
    s.on(
        CHRONYC,
        CHRONY_ARGS,
        Ok(Output::ok(without("System time", &unsynced))),
    );
    assert_eq!(sev(&s, CheckId::TimeSync), Severity::Warning);
    s.on(CHRONYC, CHRONY_ARGS, Err(ExecError::Timeout));
    let c = one(&s, CheckId::TimeSync);
    assert_eq!(
        (c.severity.known().unwrap(), c.value),
        (Severity::Note, None)
    );
}

#[test]
fn failed_units_names_five() {
    let (_t, s) = healthy();
    s.on(
        SYSTEMCTL,
        FAILED_ARGS,
        Ok(fx("debian-13", "systemctl-failed")),
    );
    let c = one(&s, CheckId::FailedUnits);
    assert_eq!(c.severity, Severity::Warning);
    assert_eq!(c.value, Some(2.0));
    assert_eq!(
        c.text,
        "2 failed: logrotate.service, apt-daily-upgrade.service"
    );
    s.on(
        SYSTEMCTL,
        FAILED_ARGS,
        Ok(fx("fedora-45", "systemctl-failed")),
    );
    assert_eq!(one(&s, CheckId::FailedUnits).value, Some(2.0));
    let seven: String = (1..=7)
        .map(|i| format!("unit-{i}.service loaded failed failed Unit {i}\n"))
        .collect();
    s.on(SYSTEMCTL, FAILED_ARGS, Ok(Output::ok(seven)));
    let c = one(&s, CheckId::FailedUnits);
    assert_eq!(c.value, Some(7.0));
    assert_eq!(
        c.text,
        "7 failed: unit-1.service, unit-2.service, unit-3.service, unit-4.service, unit-5.service, …"
    );
    // Long names: the text stays within 200 characters.
    let long: String = (1..=5)
        .map(|i| format!("{}{i}.service loaded failed failed x\n", "a".repeat(120)))
        .collect();
    s.on(SYSTEMCTL, FAILED_ARGS, Ok(Output::ok(long)));
    let c = one(&s, CheckId::FailedUnits);
    assert!(c.text.chars().count() <= 200, "{}", c.text);
    assert!(c.text.starts_with("5 failed: "));
    // Anything but the format: unreadable, never ok.
    for bad in [
        "logrotate.service loaded\n",
        "log rotate loaded failed failed x\n",
        "/etc/passwd loaded failed failed x\n",
        "logrotate.service loaded active running x\n",
    ] {
        s.on(SYSTEMCTL, FAILED_ARGS, Ok(Output::ok(bad)));
        let c = one(&s, CheckId::FailedUnits);
        assert_eq!(
            (c.severity.known().unwrap(), c.text.as_str()),
            (Severity::Warning, "unreadable"),
            "{bad}"
        );
        assert_eq!(c.value, None);
    }
    s.on(SYSTEMCTL, FAILED_ARGS, Ok(Output::failed(1, "")));
    assert_eq!(one(&s, CheckId::FailedUnits).text, "unreadable");
    let mut cut = Output::ok("a.service loaded failed failed x\n");
    cut.truncated = true;
    s.on(SYSTEMCTL, FAILED_ARGS, Ok(cut));
    assert_eq!(one(&s, CheckId::FailedUnits).text, "unreadable");
    s.on(
        SYSTEMCTL,
        FAILED_ARGS,
        Ok(Output::ok(
            "getty@tty1.service not-found failed failed getty@tty1.service\n",
        )),
    );
    assert_eq!(one(&s, CheckId::FailedUnits).value, Some(1.0));
}

#[test]
fn os_eol_states() {
    let (_t, s) = healthy();
    let c = content(Mode::A, 14);
    let at = |s: &FakeSys, dir: &str| {
        get(
            &checks(s, &config("docker"), &for_dir(dir), &inputs(Some(&c))),
            CheckId::OsEol,
        )
    };
    let ok = at(&s, "debian-13");
    assert_eq!(ok.severity, Severity::Ok);
    assert!(ok.text.starts_with("supported until "), "{}", ok.text);
    // Fedora 44: 2027-06-02.
    s.set_now("2027-04-01T00:00:00Z".parse().unwrap());
    let soon = at(&s, "fedora-44");
    assert_eq!(soon.severity, Severity::Note);
    assert!(soon.text.contains("2027-06-02"), "{}", soon.text);
    s.set_now("2027-06-03T00:00:00Z".parse().unwrap());
    assert_eq!(at(&s, "fedora-44").severity, Severity::Critical);
    // Not os-release's strings in the text.
    let mut d = for_dir("debian-13");
    d.pretty_name = "EVIL".to_owned();
    let t = get(
        &checks(&s, &config("docker"), &d, &inputs(Some(&c))),
        CheckId::OsEol,
    )
    .text;
    assert!(!t.contains("EVIL"));
}

fn pending(reasons: &[RebootReason], days_ago: i64) -> RebootInput {
    RebootInput {
        reasons: reasons.to_vec(),
        since: Some(now() - SignedDuration::from_hours(24 * days_ago)),
        scheduled_at: None,
    }
}

fn reboot_check(s: &FakeSys, settings: Option<&SettingsContent>, r: RebootInput) -> Check {
    let mut f = inputs(settings);
    f.reboot = Some(r);
    get(&run(s, &config("docker"), &f), CheckId::RebootPending)
}

#[test]
fn reboot_pending_mode_b_overdue_warning() {
    let (_t, s) = healthy();
    let b = content(Mode::B, 7);
    let k = [RebootReason::Kernel, RebootReason::Services];
    assert_eq!(
        reboot_check(&s, Some(&b), RebootInput::default()).severity,
        Severity::Ok
    );
    let within = reboot_check(&s, Some(&b), pending(&k, 6));
    assert_eq!(within.severity, Severity::Note);
    assert!(within.text.contains("kernel, services"), "{}", within.text);
    let over = reboot_check(&s, Some(&b), pending(&k, 8));
    assert_eq!(over.severity, Severity::Warning, "{}", over.text);
    assert!(over.text.contains("7-day grace"), "{}", over.text);
    // Exactly the grace period: not longer.
    assert_eq!(
        reboot_check(&s, Some(&b), pending(&k, 7)).severity,
        Severity::Note
    );
    // Modes A and C: scheduled, a note however long.
    for m in [Mode::A, Mode::C] {
        let c = content(m, 7);
        let mut r = pending(&k, 30);
        r.scheduled_at = Some("2027-01-03T03:00:00Z".parse().unwrap());
        let ch = reboot_check(&s, Some(&c), r);
        assert_eq!(ch.severity, Severity::Note);
        assert!(ch.text.contains("2027-01-03T03:00:00Z"), "{}", ch.text);
        assert_eq!(
            reboot_check(&s, Some(&c), pending(&k, 30)).severity,
            Severity::Note
        );
    }
    // No since: pending from now.
    let mut r = pending(&k, 0);
    r.since = None;
    assert_eq!(reboot_check(&s, Some(&b), r).severity, Severity::Note);
    // No valid settings: host care won't reboot; a note.
    let ch = reboot_check(&s, None, pending(&k, 30));
    assert_eq!(ch.severity, Severity::Note);
    // All five reasons fit.
    let all = [
        RebootReason::Kernel,
        RebootReason::RebootRequiredFile,
        RebootReason::NeedsRestarting,
        RebootReason::Services,
        RebootReason::RuntimePackages,
    ];
    let ch = reboot_check(&s, Some(&b), pending(&all, 90));
    assert!(ch.text.chars().count() <= 200);
}

fn updates(s: &FakeSys, auto: Option<AutoRun>) -> Check {
    let c = content(Mode::A, 14);
    let mut f = inputs(Some(&c));
    f.auto_run = auto;
    get(&run(s, &config("docker"), &f), CheckId::UpdatesTool)
}

fn ran(hours_ago: i64, ok: bool) -> Option<AutoRun> {
    Some(AutoRun {
        at: Some(now() - SignedDuration::from_hours(hours_ago)),
        ok: Some(ok),
    })
}

#[test]
fn updates_tool_48h() {
    let (_t, s) = healthy();
    let c = updates(&s, ran(47, true));
    assert_eq!(c.severity, Severity::Ok);
    assert!(c.text.starts_with("unattended-upgrades"), "{}", c.text);
    assert_eq!(updates(&s, ran(48, true)).severity, Severity::Warning);
    assert_eq!(updates(&s, ran(49, true)).severity, Severity::Warning);
    let failed = updates(&s, ran(1, false));
    assert_eq!(failed.severity, Severity::Warning);
    assert!(failed.text.contains("failed"), "{}", failed.text);
    assert_eq!(
        updates(&s, Some(AutoRun { at: None, ok: None })).severity,
        Severity::Warning
    );
    // A run in the future (a clock jump): not trusted.
    assert_eq!(updates(&s, ran(-2, true)).severity, Severity::Warning);
    let c = updates(&s, None);
    assert_eq!(
        (c.severity.known().unwrap(), c.text.as_str()),
        (Severity::Warning, "unreadable")
    );
    // The dnf families name their tool.
    let cs = checks(&s, &config("docker"), &for_dir("fedora-45"), &inputs(None));
    assert!(get(&cs, CheckId::UpdatesTool)
        .text
        .starts_with("dnf-automatic"));
}

fn updates_enabled(s: &FakeSys, auto: Option<AutoRun>, enabled_hours_ago: Option<i64>) -> Check {
    let c = content(Mode::A, 14);
    let mut f = inputs(Some(&c));
    f.auto_run = auto;
    f.enabled_at = enabled_hours_ago.map(|h| now() - SignedDuration::from_hours(h));
    get(&run(s, &config("docker"), &f), CheckId::UpdatesTool)
}

#[test]
fn updates_tool_not_run_yet_after_enable() {
    let (_t, s) = healthy();
    let never = Some(AutoRun { at: None, ok: None });
    // Enabled an hour ago, never ran: a note.
    let c = updates_enabled(&s, never, Some(1));
    assert_eq!(c.severity, Severity::Note);
    assert_eq!(c.text, "unattended-upgrades has not run yet");
    // 48 h after the enable: a warning.
    assert_eq!(
        updates_enabled(&s, never, Some(48)).severity,
        Severity::Warning
    );
    assert_eq!(
        updates_enabled(&s, never, Some(47)).severity,
        Severity::Note
    );
    // No enable time: a warning.
    assert_eq!(updates_enabled(&s, never, None).severity, Severity::Warning);
    // An enable time in the future: not trusted.
    assert_eq!(
        updates_enabled(&s, never, Some(-1)).severity,
        Severity::Warning
    );
    // The distribution's own successful run before the enable: the same note
    // within 48 h of the enable. A failed one (or one of unknown result)
    // still warns.
    let c = updates_enabled(&s, ran(100, true), Some(2));
    assert_eq!(c.severity, Severity::Note);
    assert_eq!(c.text, "unattended-upgrades has not run yet");
    let c = updates_enabled(&s, ran(100, false), Some(2));
    assert_eq!(c.severity, Severity::Warning);
    assert!(c.text.contains("failed"), "{}", c.text);
    let unknown = Some(AutoRun {
        at: Some(now() - SignedDuration::from_hours(100)),
        ok: None,
    });
    assert_eq!(
        updates_enabled(&s, unknown, Some(2)).severity,
        Severity::Warning
    );
    assert_eq!(
        updates_enabled(&s, ran(100, true), Some(48)).severity,
        Severity::Warning
    );
    // A run after the enable is judged as usual.
    assert_eq!(
        updates_enabled(&s, ran(1, false), Some(2)).severity,
        Severity::Warning
    );
    assert_eq!(
        updates_enabled(&s, ran(1, true), Some(2)).severity,
        Severity::Ok
    );
    // Unreadable stays unreadable.
    let c = updates_enabled(&s, None, Some(1));
    assert_eq!(
        (c.severity.known().unwrap(), c.text.as_str()),
        (Severity::Warning, "unreadable")
    );
}

#[test]
fn run_outcomes() {
    let (_t, s) = healthy();
    let mut f = inputs(None);
    let c = get(&run(&s, &config("docker"), &f), CheckId::Run);
    assert_eq!(
        (c.severity.known().unwrap(), c.text.as_str()),
        (Severity::Ok, "the run finished")
    );
    f.run = RunOutcome::StepFailed("old_kernels");
    let c = get(&run(&s, &config("docker"), &f), CheckId::Run);
    assert_eq!(
        (c.severity.known().unwrap(), c.text.as_str()),
        (Severity::Warning, "the step old_kernels failed")
    );
    f.run = RunOutcome::Stopped;
    let c = get(&run(&s, &config("docker"), &f), CheckId::Run);
    assert_eq!(c.severity, Severity::Warning);
}

#[test]
fn commands_are_absolute_with_timeouts() {
    let (_t, s) = healthy();
    s.on(TIMEDATECTL, TD_ARGS, Err(ExecError::NotFound));
    let _ = run(&s, &config("docker"), &inputs(None));
    let calls = s.calls();
    assert!(!calls.is_empty());
    for c in &calls {
        assert!(c.prog.starts_with('/'), "{c:?}");
        assert!(c.timeout <= std::time::Duration::from_secs(60), "{c:?}");
        assert!(c.as_user.is_none());
    }
    let _ = Timestamp::UNIX_EPOCH;
}
