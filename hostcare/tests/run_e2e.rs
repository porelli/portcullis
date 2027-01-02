#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::field_reassign_with_default
)]

//! `hostcare run` and `hostcare post-boot` end to end (contract §21.12,
//! §21.13): the built binary (test-hooks) on a temp root, with
//! `HOSTCARE_TEST_ROOT`, a clock offset file (post-boot's 30 s waits move
//! it) and a reboot file. The host's commands are shell scripts written
//! into `<root>/usr/bin/` and `<root>/usr/sbin/`: `runuser` records its
//! arguments and plays `./portcullis` and the engine from control files
//! outside the root.
//!
//! The owner checks (`read_input_refuses_wrong_owner`, the lock file's
//! owner, kubernetes' `writer_uid` 0) need root: they skip otherwise, and
//! CI runs this file once more under `sudo -E` (job `hostcare-rust`).

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use hostcare::docs::{self, Status};
use hostcare::kernel::{group_id, Group};
use hostcare::state::{self, Container, Marker, PendingStart, State, StoredHold, StoredLast, Time};

/// A Sunday, 03:30 UTC: inside the window sun 03:00 + 120 min.
const T0: &str = "2027-01-03T03:30:00Z";
const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
const BOOT_HEX: &str = "0123abcd0123456789ab0123456789ab";
const OTHER_BOOT: &str = "ffffffffffffffffffffffffffffffff";

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

fn t(s: &str) -> jiff::Timestamp {
    docs::parse_time(s).unwrap()
}

fn fmt(ts: jiff::Timestamp) -> String {
    docs::format_time(ts)
}

fn cid(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Carrier {
    Primary,
    Worker,
    Kube,
    /// The kubernetes install host: `holds_core`, an operator, a checkout
    /// and its CLI lock (C36).
    KubeInstall,
}

struct H {
    tmp: tempfile::TempDir,
    carrier: Carrier,
    writer: u32,
    op_uid: u32,
    op_gid: u32,
}

/// The fake `runuser`: the exact §21.12 prefix (`-u pc -- /usr/bin/env -i
/// PATH=… HOME=/home/pc`), then `PORTCULLIS_LOCKED=1` (the backup only),
/// then `XDG_RUNTIME_DIR` exactly when `ctl/xdg` names one, then the
/// program. Anything else is recorded in `ctl/runuser_bad` (every test
/// fails on it) and exits 120. During a backup it records whether
/// `ctl/lock_path` is locked by someone (`held` / `free`).
const RUNUSER: &str = r#"#!/bin/sh
echo "runuser $*" >> "$CTL/runuser.log"
bad() { echo "$*" >> "$CTL/runuser_bad"; exit 120; }
[ "$1|$2|$3|$4|$5|$6|$7" = "-u|pc|--|/usr/bin/env|-i|PATH=/usr/sbin:/usr/bin:/sbin:/bin|HOME=/home/pc" ] || bad "prefix: $*"
shift 7
locked=
if [ "$1" = PORTCULLIS_LOCKED=1 ]; then locked=1; shift; fi
want_xdg=$(cat "$CTL/xdg" 2>/dev/null)
if [ -n "$want_xdg" ]; then
  [ "$1" = "XDG_RUNTIME_DIR=$want_xdg" ] || bad "xdg: $*"
  shift
fi
case "$1" in *=*) bad "env: $*" ;; esac
prog="$1"; shift
code() { cat "$CTL/$1" 2>/dev/null || echo 0; }
case "$prog $1" in
  "/srv/portcullis/portcullis backup") [ -n "$locked" ] || bad "backup without PORTCULLIS_LOCKED: $*" ;;
  *) [ -z "$locked" ] || bad "PORTCULLIS_LOCKED outside the backup: $*" ;;
esac
case "$prog" in
  */portcullis)
    case "$1" in
      backup)
        if [ -f "$CTL/lock_path" ]; then
          if flock -n "$(cat "$CTL/lock_path")" true; then echo free >> "$CTL/lock_during_backup"; else echo held >> "$CTL/lock_during_backup"; fi
        fi
        [ -f "$CTL/backup_hook" ] && sh "$CTL/backup_hook"; exit "$(code backup_exit)" ;;
      status) exit "$(code status_exit)" ;;
      worker) cat "$CTL/worker_status" 2>/dev/null; exit "$(code status_exit)" ;;
    esac
    exit 99 ;;
  docker|podman)
    [ "$prog" = "$(cat "$CTL/engine" 2>/dev/null || echo docker)" ] || bad "engine: $prog"
    case "$1" in
      ps)
        if [ -f "$CTL/ps_out" ]; then cat "$CTL/ps_out";
        elif [ -f "$CTL/containers" ]; then awk '$4 == "running" { print $1 }' "$CTL/containers"; fi
        exit "$(code ps_exit)" ;;
      inspect)
        fmt="$3"; shift 3
        case "$fmt" in
          *FinishedAt*)
            line=$(grep "^$1 " "$CTL/containers") || exit 1
            f=$(echo "$line" | cut -d' ' -f5)
            [ -n "$f" ] || exit 1
            echo "$f" ;;
          *RestartPolicy*)
            for id in "$@"; do grep "^$id " "$CTL/containers" | cut -d' ' -f1-3; done ;;
          *State*)
            line=$(grep "^$1 " "$CTL/containers") || exit 1
            case "$(echo "$line" | cut -d' ' -f4)" in
              running) echo "true false " ;;
              *) echo "false false " ;;
            esac ;;
        esac
        exit 0 ;;
      start)
        echo "$2" >> "$CTL/started"
        if [ -f "$CTL/start_exit" ]; then exit "$(cat "$CTL/start_exit")"; fi
        sed -i "s/^$2 \(.*\) exited\( [^ ]*\)\{0,1\}$/$2 \1 running/" "$CTL/containers"
        exit 0 ;;
    esac
    exit 98 ;;
esac
exit 97
"#;

const APT_GET: &str = r#"#!/bin/sh
echo "apt-get $*" >> "$CTL/calls.log"
case " $* " in
  *" -s "*)
    if [ -f "$CTL/sim_exit" ]; then exit "$(cat "$CTL/sim_exit")"; fi
    [ -f "$CTL/apt_pending" ] && cat "$CTL/apt_pending"; exit 0 ;;
  *" clean "*) exit 0 ;;
esac
if [ -f "$CTL/install_bump" ]; then
  o=$(cat "$CTL/offset"); echo $((o + $(cat "$CTL/install_bump"))) > "$CTL/offset"
fi
[ -f "$CTL/install_hook" ] && sh "$CTL/install_hook"
if [ -f "$CTL/install_exit" ]; then exit "$(cat "$CTL/install_exit")"; fi
rm -f "$CTL/apt_pending"
exit 0
"#;

/// The fake `apt-config dump`: what the managed drop-in says (its
/// `Origins-Pattern` lines, so a rewrite shows), the other managed values
/// as the drop-ins set them (`ctl/apt_dump_rest`), then `ctl/apt_override`
/// (another file's later value: the last one wins).
const APT_CONFIG: &str = r#"#!/bin/sh
echo "apt-config $*" >> "$CTL/calls.log"
[ "$*" = dump ] || exit 100
f="$CTL/../root/etc/apt/apt.conf.d/52portcullis-hostcare"
echo 'Unattended-Upgrade::Origins-Pattern "";'
[ -f "$f" ] && sed -n 's/^ *"\(origin=[^"]*\)";$/Unattended-Upgrade::Origins-Pattern:: "\1";/p' "$f"
cat "$CTL/apt_dump_rest"
[ -f "$CTL/apt_override" ] && cat "$CTL/apt_override"
exit 0
"#;

/// [`APT_CONFIG`]'s fixed part: the drop-ins' scalars and blacklist.
fn apt_dump_rest() -> String {
    let mut t = String::from("APT::Periodic::Update-Package-Lists \"1\";\n");
    t.push_str("APT::Periodic::Unattended-Upgrade \"1\";\n");
    t.push_str("Unattended-Upgrade::Package-Blacklist \"\";\n");
    for p in hostcare::adapter::RUNTIME_PACKAGES {
        t.push_str(&format!(
            "Unattended-Upgrade::Package-Blacklist:: \"^{}$\";\n",
            p.replace('.', "[.]")
        ));
    }
    t.push_str("Unattended-Upgrade::Automatic-Reboot \"false\";\n");
    t.push_str("Unattended-Upgrade::Remove-Unused-Kernel-Packages \"false\";\n");
    t
}

impl H {
    fn new(carrier: Carrier) -> H {
        let tmp = tempfile::tempdir().unwrap();
        let (writer, op_uid, op_gid) = if is_root() {
            (
                if matches!(carrier, Carrier::Kube | Carrier::KubeInstall) {
                    0
                } else {
                    10001
                },
                1000,
                1000,
            )
        } else {
            let me = rustix::process::geteuid().as_raw();
            (me, me, rustix::process::getegid().as_raw())
        };
        let h = H {
            tmp,
            carrier,
            writer,
            op_uid,
            op_gid,
        };
        fs::create_dir_all(h.ctl()).unwrap();
        for d in [
            "run",
            "var/lib",
            "etc/portcullis-hostcare",
            "etc/apt/apt.conf.d",
            "etc/needrestart/conf.d",
            "usr/bin",
            "usr/sbin",
            "proc/sys/kernel/random",
        ] {
            fs::create_dir_all(h.p(d)).unwrap();
        }
        let state_dir = h.p("/var/lib/portcullis-hostcare");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/os-release/debian-13"
            ),
            h.p("/etc/os-release"),
        )
        .unwrap();
        fs::write(h.p("/proc/sys/kernel/random/boot_id"), format!("{BOOT}\n")).unwrap();
        fs::write(h.p("/proc/uptime"), "12345.67 100.00\n").unwrap();
        for d in h.dirs() {
            fs::create_dir_all(h.p(&d)).unwrap();
        }
        fs::create_dir_all(h.p("/srv/portcullis")).unwrap();
        let cfg = h.config();
        h.write_mode("/etc/portcullis-hostcare/config.json", &cfg, 0o644);
        h.fake("/usr/sbin/runuser", RUNUSER);
        h.fake("/usr/bin/apt-get", APT_GET);
        h.fake("/usr/bin/apt-config", APT_CONFIG);
        h.set_ctl("apt_dump_rest", &apt_dump_rest());
        h.fake("/usr/bin/dpkg-query", "#!/bin/sh\nexit 1\n");
        h.fake(
            "/usr/sbin/needrestart",
            "#!/bin/sh\necho 'NEEDRESTART-VER: 3.11'\n",
        );
        h.fake(
            "/usr/bin/systemctl",
            "#!/bin/sh\ncase \"$1\" in show) printf 'Result=success\\nExecMainExitTimestamp=Sun 2027-01-03 01:00:00 UTC\\n' ;; esac\nexit 0\n",
        );
        h.fake(
            "/usr/bin/timedatectl",
            "#!/bin/sh\necho NTPSynchronized=yes\n",
        );
        h.fake("/usr/bin/journalctl", "#!/bin/sh\nexit 0\n");
        h.set_time(t(T0));
        h
    }

    fn p(&self, host: &str) -> PathBuf {
        self.tmp
            .path()
            .join("root")
            .join(host.trim_start_matches('/'))
    }

    fn ctl(&self) -> PathBuf {
        self.tmp.path().join("ctl")
    }

    fn ctl_file(&self, name: &str) -> PathBuf {
        self.ctl().join(name)
    }

    fn set_ctl(&self, name: &str, text: &str) {
        fs::write(self.ctl_file(name), text).unwrap();
    }

    fn read_ctl(&self, name: &str) -> String {
        fs::read_to_string(self.ctl_file(name)).unwrap_or_default()
    }

    /// `<in>` (and `<out>`) of the carrier.
    fn in_dir(&self) -> &'static str {
        match self.carrier {
            Carrier::Primary => "/srv/portcullis/hostcare-data/hub",
            Carrier::Worker => "/srv/portcullis/worker-data/hostcare",
            Carrier::Kube | Carrier::KubeInstall => "/var/lib/portcullis/nodeagent/hostcare",
        }
    }

    fn out_dir(&self) -> &'static str {
        match self.carrier {
            Carrier::Primary => "/srv/portcullis/hostcare-data/host",
            Carrier::Worker => "/srv/portcullis/worker-data/hostcare",
            Carrier::Kube | Carrier::KubeInstall => "/var/lib/portcullis/nodeagent/hostcare",
        }
    }

    fn dirs(&self) -> Vec<String> {
        let mut v = vec![self.in_dir().to_owned(), self.out_dir().to_owned()];
        if self.carrier == Carrier::Primary {
            v.push("/srv/portcullis/monitoring/textfile".to_owned());
        }
        v
    }

    fn config(&self) -> String {
        let op = format!(
            r#"{{"user": "pc", "uid": {}, "gid": {}, "home": "/home/pc", "runtime_dir": null}}"#,
            self.op_uid, self.op_gid
        );
        match self.carrier {
            Carrier::Primary => format!(
                r#"{{"v": 1, "carrier": "primary", "server": "primary", "holds_core": true,
 "in_dir": "{}", "out_dir": "{}", "textfile_dir": "/srv/portcullis/monitoring/textfile",
 "writer_uid": {}, "operator": {op}, "checkout": "/srv/portcullis",
 "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "docker"}}"#,
                self.in_dir(),
                self.out_dir(),
                self.writer
            ),
            Carrier::Worker => format!(
                r#"{{"v": 1, "carrier": "worker", "server": "w1", "holds_core": false,
 "in_dir": "{}", "out_dir": "{}", "textfile_dir": null,
 "writer_uid": {}, "operator": {op}, "checkout": "/srv/portcullis",
 "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "docker"}}"#,
                self.in_dir(),
                self.out_dir(),
                self.writer
            ),
            Carrier::Kube => format!(
                r#"{{"v": 1, "carrier": "kubernetes", "server": "node-1", "holds_core": false,
 "in_dir": "{}", "out_dir": "{}", "textfile_dir": null,
 "writer_uid": 0, "operator": null, "checkout": null, "lock_file": null,
 "runtime": "kubernetes"}}"#,
                self.in_dir(),
                self.out_dir()
            ),
            Carrier::KubeInstall => format!(
                r#"{{"v": 1, "carrier": "kubernetes", "server": "node-1", "holds_core": true,
 "in_dir": "{}", "out_dir": "{}", "textfile_dir": null,
 "writer_uid": 0, "operator": {op}, "checkout": "/srv/portcullis",
 "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "kubernetes"}}"#,
                self.in_dir(),
                self.out_dir()
            ),
        }
    }

    /// Rootless Podman: the runtime and the operator's `XDG_RUNTIME_DIR`
    /// (which the fake runuser then requires).
    fn use_podman(&self) {
        let cfg = self
            .config()
            .replace(
                r#""runtime_dir": null"#,
                r#""runtime_dir": "/run/user/1000""#,
            )
            .replace(r#""runtime": "docker""#, r#""runtime": "podman""#);
        self.write_mode("/etc/portcullis-hostcare/config.json", &cfg, 0o644);
        self.set_ctl("xdg", "/run/user/1000");
        self.set_ctl("engine", "podman");
    }

    /// The CLI lock file's real path (the fake runuser checks it during a
    /// backup: `ctl/lock_during_backup`).
    fn watch_lock(&self) -> PathBuf {
        let p = self.p("/srv/portcullis/.portcullis.lock");
        self.set_ctl("lock_path", &p.display().to_string());
        p
    }

    fn fake(&self, host: &str, script: &str) {
        let body = script.replacen(
            "#!/bin/sh\n",
            &format!("#!/bin/sh\nCTL='{}'\n", self.ctl().display()),
            1,
        );
        self.write_mode(host, &body, 0o755);
    }

    fn write_mode(&self, host: &str, text: &str, mode: u32) {
        let p = self.p(host);
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// An input file in `<in>`, the writer's, `0640`.
    fn input(&self, name: &str, text: &str) {
        let host = format!("{}/{name}", self.in_dir());
        self.write_mode(&host, text, 0o640);
        if is_root() {
            std::os::unix::fs::chown(self.p(&host), Some(self.writer), Some(self.writer)).unwrap();
        }
    }

    fn offset(&self) -> i64 {
        self.read_ctl("offset").trim().parse().unwrap_or(0)
    }

    fn set_time(&self, at: jiff::Timestamp) {
        let off = at.as_second() - jiff::Timestamp::now().as_second();
        self.set_ctl("offset", &format!("{off}\n"));
    }

    fn now(&self) -> jiff::Timestamp {
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + self.offset()).unwrap()
    }

    fn ops_empty(&self) {
        self.input(
            "running-ops.json",
            &format!(
                r#"{{"v": 1, "written_at": "{}", "ops": []}}"#,
                fmt(self.now())
            ),
        );
    }

    fn reboot_reason(&self) {
        fs::write(self.p("/run/reboot-required"), "").unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hostcare"));
        c.args(args)
            .env_clear()
            .env("HOSTCARE_TEST_ROOT", self.tmp.path().join("root"))
            .env("HOSTCARE_TEST_CLOCK_OFFSET_FILE", self.ctl_file("offset"))
            .env("HOSTCARE_TEST_REBOOT_FILE", self.ctl_file("reboots"))
            .env("HOSTCARE_TEST_EUID", "0")
            .stdin(Stdio::null());
        c
    }

    fn hc(&self, args: &[&str]) -> Output {
        let o = self.cmd(args).output().unwrap();
        let bad = self.read_ctl("runuser_bad");
        assert!(bad.is_empty(), "runuser called wrongly: {bad}");
        o
    }

    fn run(&self) -> Output {
        let o = self.hc(&["run"]);
        eprintln!("--- run stderr:\n{}", String::from_utf8_lossy(&o.stderr));
        o
    }

    fn state_path(&self) -> PathBuf {
        self.p("/var/lib/portcullis-hostcare/state.json")
    }

    fn put_state(&self, s: &State) {
        let p = self.state_path();
        fs::write(&p, state::to_bytes(s).unwrap()).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn state(&self) -> State {
        serde_json::from_slice(&fs::read(self.state_path()).unwrap()).unwrap()
    }

    fn status_bytes(&self) -> Vec<u8> {
        fs::read(self.p(&format!("{}/status.json", self.out_dir()))).unwrap()
    }

    fn status(&self) -> Status {
        docs::decode::<Status>(&self.status_bytes(), self.now()).unwrap()
    }

    fn reboots(&self) -> usize {
        self.read_ctl("reboots").lines().count()
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Settings stored in the state (source hub): the window sun 03:00 + 120.
fn with_settings(mode: docs::Mode) -> State {
    let mut s = State::default();
    s.settings = Some(docs::StoredSettings {
        seq: 3,
        source: docs::SettingsSource::Hub,
        content: docs::SettingsContent {
            mode,
            ..docs::SettingsContent::defaults()
        },
    });
    s.enabled_at = Some(Time::at(t("2026-12-01T00:00:00Z")));
    // The drop-ins say what the settings say (enable wrote them).
    s.drop_ins_updates = s.settings.as_ref().map(|x| x.content.updates);
    s
}

/// Mode C, announced and pending for 30 days: due in this window.
fn due_c() -> State {
    let mut s = with_settings(docs::Mode::C);
    let long_ago = Time::at(t("2026-12-04T00:00:00Z"));
    s.announced_at = Some(long_ago);
    s.announced_mode = Some(docs::Mode::C);
    s.reasons_seen
        .insert(docs::RebootReason::RebootRequiredFile, long_ago);
    s
}

fn marker(boot: &str, at: jiff::Timestamp, containers: Vec<Container>) -> Marker {
    Marker {
        boot_id_before: boot.to_owned(),
        at: Time::at(at),
        kind: docs::ScheduledKind::Auto,
        containers,
    }
}

fn pending_last(at: jiff::Timestamp) -> StoredLast {
    StoredLast {
        at: Time::at(at),
        by: docs::LastBy::Hostcare,
        result: docs::LastResult::Pending,
        detail: "rebooting (auto)".to_owned(),
    }
}

fn postponed(s: &Status) -> Option<(docs::PostponeReason, String)> {
    s.reboot
        .postponed
        .as_ref()
        .map(|p| (p.reason.known().unwrap(), p.text.clone()))
}

/// The due primary of most tests: mode C due now, a fresh empty ops file.
fn due_primary() -> H {
    let h = H::new(Carrier::Primary);
    h.put_state(&due_c());
    h.reboot_reason();
    h.ops_empty();
    h
}

// ---- the run ---------------------------------------------------------------------------

#[test]
fn run_reports_only_without_settings() {
    let h = H::new(Carrier::Primary);
    h.reboot_reason();
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let s = h.status();
    assert_eq!(s.settings.source, docs::SettingsSource::None);
    assert!(s.reboot.required);
    assert_eq!(h.reboots(), 0);
    // No fix ran: no apt-get clean, no fixes in the status.
    assert!(!h.read_ctl("calls.log").contains("clean"));
    assert!(s.fixes.is_empty());
    assert!(h.read_ctl("runuser.log").is_empty());
    // The status is 0644 and host.prom is written on a primary.
    let meta = fs::metadata(h.p("/srv/portcullis/hostcare-data/host/status.json")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o644);
    let prom = fs::read_to_string(h.p("/srv/portcullis/monitoring/textfile/host.prom")).unwrap();
    assert!(
        prom.contains("portcullis_host_reboot_required{server=\"primary\"} 1"),
        "{prom}"
    );
    assert_eq!(s.checks[0].text, "the run finished");
}

#[test]
fn run_mode_c_reboots_in_window_with_backup() {
    let h = due_primary();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let log = h.read_ctl("runuser.log");
    let backup = log
        .lines()
        .find(|l| l.ends_with("/srv/portcullis/portcullis backup"))
        .unwrap_or_else(|| panic!("no backup in {log}"));
    assert!(
        backup.starts_with(
            "runuser -u pc -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/pc PORTCULLIS_LOCKED=1 "
        ),
        "{backup}"
    );
    assert_eq!(h.reboots(), 1);
    let st = h.state();
    let m = st.marker.unwrap();
    assert_eq!(m.boot_id_before, BOOT_HEX);
    assert_eq!(m.kind, docs::ScheduledKind::Auto);
    let s = h.status();
    assert_eq!(s.reboot.last.unwrap().result, docs::LastResult::Pending);
    assert!(st.last_reboot_at.is_some());
    // Fixes ran (settings source hub).
    assert!(h.read_ctl("calls.log").contains("clean"));
    assert_eq!(s.fixes.len(), 2);
}

#[test]
fn backup_failed_postpones() {
    let h = due_primary();
    h.set_ctl("backup_exit", "1");
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let s = h.status();
    assert_eq!(postponed(&s).unwrap().0, docs::PostponeReason::BackupFailed);
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

#[test]
fn stale_ops_postpones() {
    let h = due_primary();
    let old = h
        .now()
        .checked_sub(jiff::SignedDuration::from_mins(11))
        .unwrap();
    h.input(
        "running-ops.json",
        &format!(r#"{{"v": 1, "written_at": "{}", "ops": []}}"#, fmt(old)),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::OpsFileStale
    );
    assert_eq!(h.reboots(), 0);
    assert!(!h.read_ctl("runuser.log").contains("backup"));
}

#[test]
fn cli_lock_held_postpones() {
    let h = due_primary();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(h.p("/srv/portcullis/.portcullis.lock"))
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::CliLockHeld
    );
    assert_eq!(h.reboots(), 0);
    drop(lock);
}

#[test]
fn ops_started_during_backup_postpones() {
    let h = due_primary();
    let ops = h.p(&format!("{}/running-ops.json", h.in_dir()));
    let chown = if is_root() {
        format!("chown {w}:{w} '{}'\n", ops.display(), w = h.writer)
    } else {
        String::new()
    };
    h.set_ctl(
        "backup_hook",
        &format!(
            "cat > '{p}.tmp' <<EOF\n{{\"v\": 1, \"written_at\": \"{now}\", \"ops\": [{{\"op_id\": \"a1b2c3d4e5f60718\", \"op\": \"backup\", \"key\": \"grafana\", \"started_at\": \"{now}\"}}]}}\nEOF\nchmod 0640 '{p}.tmp'\nmv '{p}.tmp' '{p}'\n{chown}",
            p = ops.display(),
            now = fmt(h.now()),
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(h.read_ctl("runuser.log").contains("backup"));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::OperationRunning
    );
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

#[test]
fn marker_records_restart_policy_containers() {
    let h = due_primary();
    let (a, b, c, d) = (cid('a'), cid('b'), cid('c'), cid('d'));
    h.set_ctl(
        "containers",
        &format!(
            "{a} /hub unless-stopped running\n{b} /tmp no running\n{c} /web always running\n{d} /old unless-stopped exited\n"
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let m = h.state().marker.unwrap();
    let names: Vec<&str> = m.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["hub", "web"]);
    assert!(h
        .read_ctl("runuser.log")
        .contains("-u pc -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/pc docker ps -q --no-trunc"));
}

#[test]
fn container_list_failed_postpones() {
    let h = due_primary();
    h.set_ctl("ps_exit", "1");
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::ContainerListFailed
    );
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

#[test]
fn announcement_survives_two_runs() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::A));
    h.reboot_reason();
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    let first = h.state().announced_at.unwrap();
    assert_eq!(h.state().announced_mode, Some(docs::Mode::A));
    h.set_time(
        h.now()
            .checked_add(jiff::SignedDuration::from_hours(1))
            .unwrap(),
    );
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.state().announced_at.unwrap(), first);
    // Announced now: the reboot is a window ≥ 24 h away, nothing today.
    assert_eq!(h.reboots(), 0);
    let s = h.status();
    assert!(s.reboot.scheduled.unwrap().at > first.0);
}

#[test]
fn reboot_now_file_outside_window_reboots() {
    // C7 addendum: 08:30, outside the window, no announcement.
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::C));
    h.set_time(t("2027-01-03T08:30:00Z"));
    h.ops_empty();
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "3f9a0c1d2e4b5a69", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
            fmt(h.now())
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(h.read_ctl("runuser.log").contains("portcullis backup"));
    assert_eq!(h.reboots(), 1);
    let s = h.status();
    assert_eq!(s.reboot.request.unwrap().state, docs::RequestState::Done);
}

#[test]
fn request_file_acted_once() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let req = format!(
        r#"{{"v": 1, "id": "00000000000000aa", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
        fmt(h.now())
    );
    h.input("request.json", &req);
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    // The new boot: post-boot clears the marker.
    fs::write(
        h.p("/proc/sys/kernel/random/boot_id"),
        "ffffffff-ffff-ffff-ffff-ffffffffffff\n",
    )
    .unwrap();
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // A day later the same file is still there: never acted on again.
    h.set_time(
        h.now()
            .checked_add(jiff::SignedDuration::from_hours(25))
            .unwrap(),
    );
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    let s = h.status();
    assert_eq!(s.reboot.request.unwrap().state, docs::RequestState::Done);
    assert!(h
        .state()
        .request_ids
        .contains(&"00000000000000aa".to_owned()));
}

#[test]
fn file_request_waits_rate_limit() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    st.last_reboot_at = Some(Time::at(
        h.now()
            .checked_sub(jiff::SignedDuration::from_hours(2))
            .unwrap(),
    ));
    h.put_state(&st);
    h.ops_empty();
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "00000000000000bb", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
            fmt(h.now())
        ),
    );
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 0);
    let s = h.status();
    let (reason, text) = postponed(&s).unwrap();
    assert_eq!(reason, docs::PostponeReason::RateLimited);
    assert!(text.contains("24 h"), "{text}");
    let r = s.reboot.request.unwrap();
    assert_eq!(r.state, docs::RequestState::Accepted);
    assert!(r.text.contains("24 h"), "{}", r.text);
}

#[test]
fn cli_request_reboots_within_24h() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    st.last_reboot_at = Some(Time::at(
        h.now()
            .checked_sub(jiff::SignedDuration::from_hours(2))
            .unwrap(),
    ));
    h.put_state(&st);
    h.ops_empty();
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    assert!(h.read_ctl("runuser.log").contains("portcullis backup"));
    let st = h.state();
    assert!(st.cli_request.is_none());
    assert_eq!(st.marker.unwrap().kind, docs::ScheduledKind::Requested);
}

/// C32: a CLI request acts once; its file is gone after the run, and the
/// same file put back (or left by a crash) never reboots again, even once
/// its id has left the last 32.
#[test]
fn cli_request_file_never_replays() {
    let h = H::new(Carrier::Primary);
    let st = with_settings(docs::Mode::B);
    h.put_state(&st);
    h.ops_empty();
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let dir = h.state_path().parent().unwrap().to_path_buf();
    let file = std::fs::read(dir.join("cli-request.json")).unwrap();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    assert!(!dir.join("cli-request.json").exists());
    assert!(!dir.join("cli-request.json.applying").exists());
    // A later run, the marker settled by hand, 32 other ids, the same file
    // left over: no second reboot.
    let mut st = h.state();
    st.marker = None;
    st.last_reboot_at = None;
    for i in 0..32_u32 {
        st.remember_request(&format!("{i:016x}"));
    }
    h.put_state(&st);
    std::fs::write(dir.join("cli-request.json.applying"), &file).unwrap();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    assert!(!dir.join("cli-request.json.applying").exists());
}

/// C40: a CLI request dated more than 5 min ahead of the run's clock is
/// refused, shown as the status's `reboot.request` refused (C38), and its
/// file removed; a fresh request afterwards is taken and reboots.
#[test]
fn cli_request_from_the_future_refused_in_status() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let dir = h.state_path().parent().unwrap().to_path_buf();
    let at = h
        .now()
        .checked_add(jiff::SignedDuration::from_mins(10))
        .unwrap();
    std::fs::write(
        dir.join("cli-request.json"),
        format!(
            r#"{{"v":1,"id":"00000000000000fa","kind":"reboot_now","at":"{}","actor":"cli:pc"}}"#,
            docs::format_time(at)
        ),
    )
    .unwrap();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    assert!(
        err(&o).contains("the CLI request 00000000000000fa was refused"),
        "{}",
        err(&o)
    );
    let r = h.status().reboot.request.unwrap();
    assert_eq!(r.id, "00000000000000fa");
    assert_eq!(r.state, docs::RequestState::Refused);
    assert!(r.text.contains("more than 5 minutes ahead"), "{}", r.text);
    assert!(r.text.ends_with("run the command again"), "{}", r.text);
    assert!(!dir.join("cli-request.json").exists());
    assert!(!dir.join("cli-request.json.applying").exists());
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
}

/// C41: a claimed CLI request hostcare can't remove (here a directory at
/// its path) blocks every CLI request: the run's step fails naming the
/// path, `hostcare request` stores nothing and says what to remove; once it
/// is removed, a request is taken and reboots.
#[test]
fn stuck_cli_request_file_blocks_until_removed() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let dir = h.state_path().parent().unwrap().to_path_buf();
    let claimed = dir.join("cli-request.json.applying");
    std::fs::create_dir(&claimed).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    let s = h.status();
    let run = s
        .checks
        .iter()
        .find(|c| c.id == docs::CheckId::Run)
        .unwrap();
    assert_eq!(
        run.text,
        format!("the step {} failed", state::STUCK_CLI_STEP),
        "{}",
        run.text
    );
    assert!(run
        .text
        .contains("/var/lib/portcullis-hostcare/cli-request.json.applying"));
    assert!(h.state().is_stuck(state::CLI_REQUEST_CLAIMED));
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        err(&o).contains("sudo rm /var/lib/portcullis-hostcare/cli-request.json.applying"),
        "{}",
        err(&o)
    );
    assert!(!dir.join("cli-request.json").exists());
    // A second run: still blocked, never read.
    assert_eq!(code(&h.run()), 1);
    assert_eq!(h.reboots(), 0);
    std::fs::remove_dir(&claimed).unwrap();
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(dir.join("cli-request.json").exists());
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    assert!(!h.state().is_stuck(state::CLI_REQUEST_CLAIMED));
}

/// C41 on the taken path, through the runner: the request is taken, then
/// its claimed file becomes unremovable before the save (the fake apt-get,
/// which the run calls after the claim, swaps it for a directory). The run
/// doesn't reboot, fails the step naming the path and lists the file; the
/// taken request stays pending and acts once (ruling C43), the file is
/// never read again, and `hostcare request` stores nothing meanwhile.
#[test]
fn cli_request_taken_then_unremovable_fails_closed() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let dir = h.state_path().parent().unwrap().to_path_buf();
    let claimed = dir.join("cli-request.json.applying");
    let swap = format!(
        "#!/bin/sh\nif [ -f '{0}' ]; then rm -f '{0}'; mkdir '{0}'; echo swapped >> \"$CTL/swap.log\"; fi\n",
        claimed.display()
    );
    h.fake(
        "/usr/bin/apt-get",
        &APT_GET.replacen("#!/bin/sh\n", &swap, 1),
    );
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = h.run();
    // The swap happened after the claim, inside this run.
    assert_eq!(h.read_ctl("swap.log"), "swapped\n");
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    assert!(err(&o).contains("no reboot this run"), "{}", err(&o));
    let run = h
        .status()
        .checks
        .into_iter()
        .find(|c| c.id == docs::CheckId::Run)
        .unwrap();
    assert_eq!(
        run.text,
        format!("the step {} failed", state::STUCK_CLI_STEP)
    );
    let st = h.state();
    assert!(st.is_stuck(state::CLI_REQUEST_CLAIMED));
    assert!(st.marker.is_none());
    assert!(st.cli_request.is_some(), "C43: still pending");
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        err(&o).contains("sudo rm /var/lib/portcullis-hostcare/cli-request.json.applying"),
        "{}",
        err(&o)
    );
    assert!(!dir.join("cli-request.json").exists());
    // The next run: the pending request acts once; the stuck file is
    // never read, and its step still fails.
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let st = h.state();
    assert!(st.is_stuck(state::CLI_REQUEST_CLAIMED));
    assert!(st.cli_request.is_none());
    assert!(claimed.is_dir());
    assert_eq!(h.read_ctl("swap.log"), "swapped\n");
}

/// A rebuilt state discards a stale CLI request and clear-hold: no reboot.
#[test]
fn rebuilt_state_discards_cli_files() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    st.hold = Some(StoredHold {
        since: Time::at(h.now()),
        why: "unhealthy".to_owned(),
    });
    h.put_state(&st);
    h.ops_empty();
    assert_eq!(code(&h.hc(&["clear-hold", "--actor", "alice"])), 0);
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    std::fs::write(h.state_path(), b"not json").unwrap();
    let o = h.run();
    assert_eq!(h.reboots(), 0, "{}", err(&o));
    assert!(err(&o).contains("discarded unapplied"), "{}", err(&o));
    let st = h.state();
    assert!(st.hold.is_some());
    assert!(st.cli_request.is_none());
    let dir = h.state_path().parent().unwrap().to_path_buf();
    assert!(!dir.join("cli-request.json").exists());
    assert!(!dir.join("clear-hold.json").exists());
}

#[test]
fn status_never_exceeds_64k() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    let now = h.now().as_second();
    let sample: String = "x".repeat(200);
    for i in 0..500 {
        let subject = format!("dev{i:03}-{}", "y".repeat(50));
        st.groups.push(Group {
            id: group_id(docs::KernelCategory::IoError, &subject, None),
            category: docs::KernelCategory::IoError,
            subject,
            container_id: None,
            count: 3,
            first_at: now - 3600 - i,
            last_at: now - i,
            sample: sample.clone(),
            recent: Vec::new(),
            peak: 0,
            first_reading: false,
        });
    }
    h.put_state(&st);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let bytes = h.status_bytes();
    assert!(bytes.len() <= 65_536, "{}", bytes.len());
    let s = h.status();
    assert!(s.kernel.groups.len() <= 50);
    assert!(s.kernel.dropped >= 450);
}

#[test]
fn run_missing_in_dir_creates_nothing() {
    let h = H::new(Carrier::Primary);
    fs::remove_dir(h.p(h.in_dir())).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains(h.in_dir()), "{}", err(&o));
    assert!(!h.p(h.in_dir()).exists());
    assert!(!h
        .p("/srv/portcullis/hostcare-data/host/status.json")
        .exists());
    assert!(!h.state_path().exists());
    // Off (no state dir): nothing created either.
    let h = H::new(Carrier::Primary);
    fs::remove_dir(h.p("/var/lib/portcullis-hostcare")).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1);
    assert!(!h.p("/var/lib/portcullis-hostcare").exists());
    assert!(!h
        .p("/srv/portcullis/hostcare-data/host/status.json")
        .exists());
}

#[test]
fn exit_codes() {
    let h = H::new(Carrier::Primary);
    h.ops_empty();
    let mut c = h.cmd(&["run"]);
    c.env("HOSTCARE_TEST_EUID", "1000");
    assert_eq!(code(&c.output().unwrap()), 4);
    assert_eq!(code(&h.hc(&["run", "--bogus"])), 2);
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(h.p("/run/portcullis-hostcare.lock"))
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    assert_eq!(code(&h.run()), 6);
    assert_eq!(code(&h.hc(&["post-boot"])), 6);
    drop(lock);
    assert_eq!(code(&h.run()), 0);
    h.write_mode("/etc/portcullis-hostcare/config.json", "{\"v\": 1}", 0o644);
    assert_eq!(code(&h.run()), 5);
}

// ---- post-boot -------------------------------------------------------------------------

fn rebooted(h: &H, containers: Vec<Container>) {
    let mut st = with_settings(docs::Mode::C);
    let at = h
        .now()
        .checked_sub(jiff::SignedDuration::from_mins(5))
        .unwrap();
    st.marker = Some(marker(OTHER_BOOT, at, containers));
    st.last = Some(pending_last(at));
    st.last_reboot_at = Some(Time::at(at));
    h.put_state(&st);
    h.ops_empty();
}

#[test]
fn post_boot_healthy_clears_marker() {
    let h = H::new(Carrier::Primary);
    rebooted(&h, Vec::new());
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let st = h.state();
    assert!(st.marker.is_none());
    assert!(st.hold.is_none());
    let last = st.last.unwrap();
    assert_eq!(last.result, docs::LastResult::Healthy);
    assert!(h
        .read_ctl("runuser.log")
        .contains("-u pc -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/pc /srv/portcullis/portcullis status --json"));
    assert_eq!(
        h.status().reboot.last.unwrap().result,
        docs::LastResult::Healthy
    );
}

#[test]
fn post_boot_unhealthy_sets_hold() {
    let h = H::new(Carrier::Primary);
    rebooted(&h, Vec::new());
    h.set_ctl("status_exit", "1");
    let before = h.offset();
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // 15 fake minutes of 30 s polls.
    assert!(h.offset() - before >= 15 * 60, "{}", h.offset() - before);
    let polls = h
        .read_ctl("runuser.log")
        .lines()
        .filter(|l| l.ends_with("status --json"))
        .count();
    assert!(polls >= 30, "{polls}");
    let st = h.state();
    assert!(st.marker.is_none());
    let hold = st.hold.unwrap();
    assert!(
        hold.why.contains("./portcullis status exited 1"),
        "{}",
        hold.why
    );
    assert_eq!(st.last.unwrap().result, docs::LastResult::Unhealthy);
    // The hold blocks every reboot, requests too.
    assert!(h.status().reboot.hold.is_some());
}

#[test]
fn post_boot_starts_exited_recorded_container() {
    let h = H::new(Carrier::Primary);
    let a = cid('a');
    h.set_ctl("containers", &format!("{a} /hub unless-stopped exited\n"));
    rebooted(
        &h,
        vec![Container {
            id: a.clone(),
            name: "hub".to_owned(),
        }],
    );
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.read_ctl("started").trim(), a);
    let st = h.state();
    let last = st.last.unwrap();
    assert_eq!(last.result, docs::LastResult::Healthy);
    assert!(last.detail.contains("hub"), "{}", last.detail);
    assert!(st.hold.is_none());
}

#[test]
fn post_boot_recorded_container_still_down_sets_hold() {
    let h = H::new(Carrier::Primary);
    let (a, b) = (cid('a'), cid('b'));
    // `broken`: a start doesn't bring it up; b is gone.
    h.set_ctl("containers", &format!("{a} /hub unless-stopped broken\n"));
    rebooted(
        &h,
        vec![
            Container {
                id: a.clone(),
                name: "hub".to_owned(),
            },
            Container {
                id: b,
                name: "gone".to_owned(),
            },
        ],
    );
    h.set_ctl("status_exit", "1");
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // Started once only.
    assert_eq!(h.read_ctl("started").lines().count(), 1);
    let st = h.state();
    let why = st.hold.unwrap().why;
    // The containers first, then the status command.
    assert!(why.contains("hub, gone"), "{why}");
    assert!(
        why.find("hub").unwrap() < why.find("status").unwrap(),
        "{why}"
    );
    assert!(st.last.unwrap().detail.contains("started: hub"));
}

#[test]
fn post_boot_never_starts_unrecorded_container() {
    let h = H::new(Carrier::Primary);
    let (a, e) = (cid('a'), cid('e'));
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped running\n{e} /other no exited\n"),
    );
    rebooted(
        &h,
        vec![Container {
            id: a,
            name: "hub".to_owned(),
        }],
    );
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(h.read_ctl("started").is_empty());
    assert!(!h.read_ctl("runuser.log").contains(&format!("start {e}")));
    assert_eq!(h.state().last.unwrap().result, docs::LastResult::Healthy);
}

#[test]
fn post_boot_worker_runs_worker_status_as_operator() {
    let h = H::new(Carrier::Worker);
    rebooted(&h, Vec::new());
    h.set_ctl(
        "worker_status",
        r#"{"agent":{"state":"ready"},"problem":false}"#,
    );
    let o = h.hc(&["post-boot"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let log = h.read_ctl("runuser.log");
    assert!(
        log.contains("runuser -u pc -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/pc /srv/portcullis/portcullis worker status --json"),
        "{log}"
    );
    assert_eq!(h.state().last.unwrap().result, docs::LastResult::Healthy);
    // Not ready → unhealthy.
    let h = H::new(Carrier::Worker);
    rebooted(&h, Vec::new());
    h.set_ctl("worker_status", r#"{"agent":{"state":"enrolling"}}"#);
    assert_eq!(code(&h.hc(&["post-boot"])), 0);
    assert!(h.state().hold.unwrap().why.contains("agent isn't ready"));
}

#[test]
fn marker_without_post_boot_handled_by_run() {
    let h = H::new(Carrier::Primary);
    rebooted(&h, Vec::new());
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let st = h.state();
    assert!(st.marker.is_none());
    assert_eq!(st.last.unwrap().result, docs::LastResult::Healthy);
}

#[test]
fn reboot_did_not_happen_after_1h() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::C);
    let at = h
        .now()
        .checked_sub(jiff::SignedDuration::from_hours(2))
        .unwrap();
    st.marker = Some(marker(BOOT_HEX, at, Vec::new()));
    st.last = Some(pending_last(at));
    h.put_state(&st);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let s = h.status();
    let (reason, text) = postponed(&s).unwrap();
    assert_eq!(reason, docs::PostponeReason::RebootMissed);
    assert_eq!(text, "the reboot did not happen");
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
    // Within the hour the run waits (no second reboot, no postponement).
    let h = H::new(Carrier::Primary);
    let mut st = due_c();
    let at = h
        .now()
        .checked_sub(jiff::SignedDuration::from_mins(10))
        .unwrap();
    st.marker = Some(marker(BOOT_HEX, at, Vec::new()));
    h.put_state(&st);
    h.reboot_reason();
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_some());
}

#[test]
fn clear_hold_records_actor() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::C);
    let at = h
        .now()
        .checked_sub(jiff::SignedDuration::from_hours(3))
        .unwrap();
    st.hold = Some(StoredHold {
        since: Time::at(at),
        why: "after the reboot not running or not healthy: hub".to_owned(),
    });
    st.last = Some(StoredLast {
        result: docs::LastResult::Unhealthy,
        ..pending_last(at)
    });
    h.put_state(&st);
    h.ops_empty();
    let o = h.hc(&["clear-hold", "--actor", "alice"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&h.run()), 0);
    let s = h.status();
    assert!(s.reboot.hold.is_none());
    assert!(s
        .reboot
        .last
        .unwrap()
        .detail
        .starts_with("hold cleared by alice at "));
}

// ---- root only: owners, kubernetes -------------------------------------------------------

macro_rules! root_only {
    () => {
        if !is_root() {
            eprintln!("skipped: needs root (CI runs it under sudo -E)");
            return;
        }
    };
}

#[test]
fn read_input_refuses_wrong_owner() {
    root_only!();
    let h = H::new(Carrier::Primary);
    h.ops_empty();
    h.input(
        "settings.json",
        r#"{"v": 1, "seq": 9, "mode": "A", "window": {"days": ["sun"], "start": "03:00", "minutes": 120}, "grace_days": 14, "updates": "security", "written_at": "2027-01-01T00:00:00Z", "actor": "alice"}"#,
    );
    std::os::unix::fs::chown(
        h.p(&format!("{}/settings.json", h.in_dir())),
        Some(4242),
        Some(4242),
    )
    .unwrap();
    assert_eq!(code(&h.run()), 0);
    let s = h.status();
    assert_eq!(s.settings.source, docs::SettingsSource::None);
    assert_eq!(s.settings.refused.unwrap().why, docs::RefusedWhy::Owner);
    // The writer's own file is applied.
    std::os::unix::fs::chown(
        h.p(&format!("{}/settings.json", h.in_dir())),
        Some(h.writer),
        Some(h.writer),
    )
    .unwrap();
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    let s = h.status();
    assert_eq!(s.settings.source, docs::SettingsSource::Hub);
    assert_eq!(s.settings.seq, Some(9));
}

#[test]
fn lock_file_created_and_chowned() {
    root_only!();
    let h = due_primary();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    let meta = fs::symlink_metadata(h.p("/srv/portcullis/.portcullis.lock")).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000));
    assert_eq!(meta.permissions().mode() & 0o777, 0o644);
}

#[test]
fn lock_file_existing_never_chowned() {
    root_only!();
    let h = due_primary();
    let lock = h.p("/srv/portcullis/.portcullis.lock");
    fs::write(&lock, "").unwrap();
    std::os::unix::fs::chown(&lock, Some(4242), Some(4242)).unwrap();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    let meta = fs::metadata(&lock).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (4242, 4242));
    // A symlinked lock file is refused (counted as held), its target untouched.
    let h = due_primary();
    let target = h.tmp.path().join("elsewhere");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::chown(&target, Some(4343), Some(4343)).unwrap();
    std::os::unix::fs::symlink(&target, h.p("/srv/portcullis/.portcullis.lock")).unwrap();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 0);
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::CliLockHeld
    );
    assert_eq!(fs::metadata(&target).unwrap().uid(), 4343);
}

/// A kubernetes node due under mode A (announced two days ago).
fn due_kube() -> H {
    due_kube_on(Carrier::Kube)
}

fn due_kube_on(carrier: Carrier) -> H {
    let h = H::new(carrier);
    let mut st = with_settings(docs::Mode::A);
    let ago = Time::at(t("2027-01-01T00:00:00Z"));
    st.announced_at = Some(ago);
    st.announced_mode = Some(docs::Mode::A);
    h.put_state(&st);
    h.reboot_reason();
    h.ops_empty();
    h
}

fn grant(h: &H, until_mins: i64) {
    let until = h
        .now()
        .checked_add(jiff::SignedDuration::from_mins(until_mins))
        .unwrap();
    h.input(
        "maintenance.json",
        &format!(
            r#"{{"v": 1, "state": "granted", "until": "{}", "why": null, "at": "{}", "solo": false}}"#,
            fmt(until),
            fmt(h.now())
        ),
    );
    fs::set_permissions(
        h.p(&format!("{}/maintenance.json", h.in_dir())),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

#[test]
fn kubernetes_wants_then_reboots_on_grant() {
    root_only!();
    let h = due_kube();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let s = h.status();
    assert_eq!(s.maintenance.unwrap().state, docs::MaintenanceState::Wanted);
    assert_eq!(h.reboots(), 0);
    grant(&h, 60);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let m = h.state().marker.unwrap();
    assert!(m.containers.is_empty());
    assert_eq!(
        h.status().maintenance.unwrap().state,
        docs::MaintenanceState::Granted
    );
    // Never the operator's code on a node without one.
    assert!(h.read_ctl("runuser.log").is_empty());
    // post-boot on kubernetes takes nodeagent's verdict.
    fs::write(
        h.p("/proc/sys/kernel/random/boot_id"),
        "ffffffff-ffff-ffff-ffff-ffffffffffff\n",
    )
    .unwrap();
    assert_eq!(code(&h.hc(&["post-boot"])), 1);
    let o = h.hc(&["post-boot", "--health", "ok"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.state().last.unwrap().result, docs::LastResult::Healthy);
}

#[test]
fn kubernetes_grant_expired_before_marker() {
    root_only!();
    let h = due_kube();
    // A runtime package pending: its install moves the clock 5 min,
    // past the grant's `until` (2 min).
    h.set_ctl(
        "apt_pending",
        "Inst docker-ce [5:29.10.0-1~debian.13~trixie] (5:29.10.2-1~debian.13~trixie Docker CE:trixie [arm64])\n",
    );
    h.set_ctl("install_bump", "300");
    grant(&h, 2);
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(h.read_ctl("calls.log").contains("docker-ce"));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::MaintenanceRefused
    );
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

#[test]
fn cluster_busy_op_postpones_nodeadm_busy() {
    root_only!();
    let h = due_kube();
    let busy = |extra: &str| {
        format!(
            r#"{{"v": 1, "written_at": "{now}", "ops": [{{"op_id": "0000000000000000", "op": "cluster_busy", "key": "_nodeadm", "started_at": "{now}"}}{extra}]}}"#,
            now = fmt(h.now())
        )
    };
    h.input("running-ops.json", &busy(""));
    grant(&h, 60);
    assert_eq!(code(&h.run()), 0);
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::NodeadmBusy
    );
    assert_eq!(h.reboots(), 0);
    // Any other op is operation_running.
    let other = format!(
        r#", {{"op_id": "a1b2c3d4e5f60718", "op": "backup", "key": "x", "started_at": "{}"}}"#,
        fmt(h.now())
    );
    h.input("running-ops.json", &busy(&other));
    assert_eq!(code(&h.run()), 0);
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::OperationRunning
    );
    assert_eq!(h.reboots(), 0);
}

#[test]
fn paths_are_rooted() {
    // The harness itself: the fake root has no host path in it.
    let h = H::new(Carrier::Primary);
    assert!(h.p("/usr/sbin/runuser").starts_with(h.tmp.path()));
    assert!(Path::new(env!("CARGO_BIN_EXE_hostcare")).is_file());
}

// ---- fix round 1 -------------------------------------------------------------------------

fn lock_free(p: &Path) -> bool {
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(p)
        .unwrap();
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok()
}

/// The primary's backup runs under the CLI lock (§21.12 step 3).
#[test]
fn primary_backup_holds_cli_lock() {
    let h = due_primary();
    let lock = h.watch_lock();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.read_ctl("lock_during_backup").trim(), "held");
    assert_eq!(h.reboots(), 1);
    assert!(lock_free(&lock));
}

/// C36: the kubernetes install host (`holds_core`) takes the CLI lock
/// before its backup, and a run that ends waiting for the grant leaves it
/// free; with the grant it takes it again before the reboot.
#[test]
fn kubernetes_install_host_backs_up_under_cli_lock() {
    root_only!();
    let h = due_kube_on(Carrier::KubeInstall);
    let lock = h.watch_lock();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let log = h.read_ctl("runuser.log");
    assert_eq!(
        log.lines()
            .filter(|l| l.ends_with("portcullis backup"))
            .count(),
        1,
        "{log}"
    );
    assert_eq!(h.read_ctl("lock_during_backup").trim(), "held");
    assert_eq!(
        h.status().maintenance.unwrap().state,
        docs::MaintenanceState::Wanted
    );
    assert_eq!(h.reboots(), 0);
    // Waiting for the window: the lock is free again.
    assert!(lock_free(&lock));
    let meta = fs::metadata(&lock).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000));
    // Granted: the backup is fresh, the reboot goes on (no second backup).
    grant(&h, 60);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    assert_eq!(
        h.read_ctl("runuser.log")
            .lines()
            .filter(|l| l.ends_with("portcullis backup"))
            .count(),
        1
    );
    assert!(h.state().marker.unwrap().containers.is_empty());
}

/// C36: a held CLI lock on the kubernetes install host postpones
/// (`cli_lock_held`) and nothing runs.
#[test]
fn kubernetes_install_host_cli_lock_held_postpones() {
    root_only!();
    let h = due_kube_on(Carrier::KubeInstall);
    let p = h.watch_lock();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    grant(&h, 60);
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::CliLockHeld
    );
    assert!(h.read_ctl("runuser.log").is_empty());
    assert_eq!(h.reboots(), 0);
    drop(lock);
}

/// The status can't be written: no reboot, no marker, exit 1.
#[test]
fn status_write_failure_never_reboots() {
    let h = due_primary();
    fs::create_dir(h.p(&format!("{}/status.json", h.out_dir()))).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("status"), "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

/// The state can't be saved (state.json turned into a directory during
/// the backup): no reboot, exit 1, the status names the step.
#[test]
fn state_save_failure_never_reboots() {
    let h = due_primary();
    let st = h.state_path();
    h.set_ctl(
        "backup_hook",
        &format!("rm -f '{p}'\nmkdir '{p}'\n", p = st.display()),
    );
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    assert!(st.is_dir());
    let s = h.status();
    assert_eq!(s.checks[0].text, "the step state failed");
    assert!(s.reboot.last.is_none());
}

/// C37: host.prom can't be written: the step `metrics` failed (exit 1, the
/// run check a warning), and the reboot still goes on.
#[test]
fn metrics_failure_is_a_step_and_reboots() {
    let h = due_primary();
    fs::create_dir(h.p("/srv/portcullis/monitoring/textfile/host.prom")).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let s = h.status();
    assert_eq!(s.checks[0].text, "the step metrics failed");
    assert_eq!(s.checks[0].severity, docs::Severity::Warning);
    assert!(h.state().marker.is_some());
}

/// C38: a request file with a readable id that the rules refuse is shown
/// `refused` and remembered; one without a readable id is dropped.
#[test]
fn request_file_refused_or_dropped() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let later = h
        .now()
        .checked_add(jiff::SignedDuration::from_hours(1))
        .unwrap();
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "00000000000000cc", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
            fmt(later)
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    let r = h.status().reboot.request.unwrap();
    assert_eq!(r.id, "00000000000000cc");
    assert_eq!(r.kind, docs::RequestKind::RebootNow);
    assert_eq!(r.state, docs::RequestState::Refused);
    assert!(r.text.contains("future"), "{}", r.text);
    assert!(h
        .state()
        .request_ids
        .contains(&"00000000000000cc".to_owned()));
    // A bad actor: refused too.
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "00000000000000dd", "kind": "reboot_window", "at": "{}", "actor": "Alice"}}"#,
            fmt(h.now())
        ),
    );
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    let r = h.status().reboot.request.unwrap();
    assert_eq!(
        (
            r.id.as_str(),
            r.kind.known().unwrap(),
            r.state.known().unwrap()
        ),
        (
            "00000000000000dd",
            docs::RequestKind::RebootWindow,
            docs::RequestState::Refused
        )
    );
    assert!(r.text.contains("bad_actor"), "{}", r.text);
    assert_eq!(h.reboots(), 0);
    // Not JSON: dropped with a line, the status's request unchanged.
    h.input("request.json", "not json");
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        err(&o).contains("request.json was refused and dropped"),
        "{}",
        err(&o)
    );
    assert_eq!(h.status().reboot.request.unwrap().id, "00000000000000dd");
    assert_eq!(h.reboots(), 0);
}

/// The fake runuser's exact argv under rootless Podman: `XDG_RUNTIME_DIR`
/// after `PORTCULLIS_LOCKED=1`, the engine `podman`.
#[test]
fn podman_runuser_argv_exact() {
    let h = due_primary();
    h.use_podman();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let log = h.read_ctl("runuser.log");
    let pre = "runuser -u pc -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/pc";
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        [
            format!("{pre} PORTCULLIS_LOCKED=1 XDG_RUNTIME_DIR=/run/user/1000 /srv/portcullis/portcullis backup"),
            format!("{pre} XDG_RUNTIME_DIR=/run/user/1000 podman ps -q --no-trunc"),
        ]
    );
}

/// C7: a `reboot_now` file outside the window still waits for running
/// operations.
#[test]
fn reboot_now_file_waits_for_running_ops() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::C));
    h.set_time(t("2027-01-03T08:30:00Z"));
    h.input(
        "running-ops.json",
        &format!(
            r#"{{"v": 1, "written_at": "{now}", "ops": [{{"op_id": "a1b2c3d4e5f60718", "op": "backup", "key": "grafana", "started_at": "{now}"}}]}}"#,
            now = fmt(h.now())
        ),
    );
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "00000000000000ee", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
            fmt(h.now())
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let s = h.status();
    assert_eq!(
        postponed(&s).unwrap().0,
        docs::PostponeReason::OperationRunning
    );
    assert_eq!(
        s.reboot.request.unwrap().state,
        docs::RequestState::Accepted
    );
    assert!(h.read_ctl("runuser.log").is_empty());
    assert_eq!(h.reboots(), 0);
}

/// P3 / §21.4: a CLI request on kubernetes waits for nodeadm's grant.
#[test]
fn kubernetes_cli_request_waits_for_grant() {
    root_only!();
    let h = H::new(Carrier::Kube);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    let o = h.hc(&["request", "--kind", "reboot_now", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    let s = h.status();
    assert_eq!(s.maintenance.unwrap().state, docs::MaintenanceState::Wanted);
    let r = s.reboot.request.unwrap();
    assert_eq!(r.state, docs::RequestState::Accepted);
    assert!(r.text.contains("maintenance window"), "{}", r.text);
    grant(&h, 60);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    assert_eq!(
        h.state().marker.unwrap().kind,
        docs::ScheduledKind::Requested
    );
}

/// §21.12 step 6: more than 512 restart-policy containers, or an id `ps`
/// shouldn't print, postpone with `container_list_failed`.
#[test]
fn container_list_cap_and_bad_id_postpone() {
    let h = due_primary();
    let list: String = (0..513)
        .map(|i| format!("{i:064x} /c{i} unless-stopped running\n"))
        .collect();
    h.set_ctl("containers", &list);
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(err(&o).contains("at most 512"), "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::ContainerListFailed
    );
    assert_eq!(h.reboots(), 0);
    let h = due_primary();
    h.set_ctl("ps_out", "not-an-id\n");
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::ContainerListFailed
    );
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
}

/// A panic inside the run (test-hooks `HOSTCARE_TEST_PANIC`): a valid
/// status whose check `run` says so, exit 1, never a reboot.
#[test]
fn panic_writes_a_stopped_status() {
    let h = due_primary();
    let o = h
        .cmd(&["run"])
        .env("HOSTCARE_TEST_PANIC", "1")
        .output()
        .unwrap();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("stopped unexpectedly"), "{}", err(&o));
    let s = h.status();
    assert_eq!(s.checks[0].id, docs::CheckId::Run);
    assert_eq!(s.checks[0].text, "hostcare stopped unexpectedly");
    assert_eq!(h.reboots(), 0);
}

// ---- final review: C44, C45, step 7, C46 ------------------------------------------

const DROP_IN: &str = "/etc/apt/apt.conf.d/52portcullis-hostcare";
const NEEDRESTART_DROP_IN: &str = "/etc/needrestart/conf.d/50-portcullis-hostcare.conf";
const DOCKER_CE_PENDING: &str = "Inst docker-ce [5:29.10.0-1~debian.13~trixie] (5:29.10.2-1~debian.13~trixie Docker CE:trixie [amd64])\n";

/// Settings stored with `updates: all` while the drop-ins were written
/// for `security`; nothing due.
fn updates_changed() -> H {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    if let Some(s) = st.settings.as_mut() {
        s.content.updates = docs::Updates::All;
    }
    st.drop_ins_updates = Some(docs::Updates::Security);
    h.put_state(&st);
    h.ops_empty();
    h
}

fn effective_updates(h: &H) -> docs::Updates {
    h.status().settings.effective.unwrap().updates
}

/// Ruling C44: a changed `updates` setting reaches the distro tool: the
/// drop-ins are rewritten (the "all" patterns), checked with apt-config,
/// and the new value recorded; the next run writes nothing.
#[test]
fn updates_setting_change_rewrites_drop_ins() {
    let h = updates_changed();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let conf = fs::read_to_string(h.p(DROP_IN)).unwrap();
    assert!(
        conf.contains("\"origin=Debian,codename=${distro_codename}-updates\";"),
        "{conf}"
    );
    assert!(
        conf.contains("\"origin=Debian,codename=${distro_codename},label=Debian\";"),
        "{conf}"
    );
    assert!(h.p(NEEDRESTART_DROP_IN).is_file());
    let mode = fs::metadata(h.p(DROP_IN)).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o644);
    assert!(h.read_ctl("calls.log").contains("apt-config dump"));
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::All));
    assert_eq!(effective_updates(&h), docs::Updates::All);
    // Recorded: the next run neither writes nor checks again.
    let written = fs::metadata(h.p(DROP_IN)).unwrap().modified().unwrap();
    h.set_ctl("calls.log", "");
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    assert!(!h.read_ctl("calls.log").contains("apt-config"));
    assert_eq!(
        fs::metadata(h.p(DROP_IN)).unwrap().modified().unwrap(),
        written
    );
}

/// C44 failing: another file overrides a managed key after the rewrite.
/// The old files are put back exactly (one restored, one never made
/// removed), the step failed (exit 1), the old value stays recorded and
/// shown, and the next run tries again.
#[test]
fn updates_setting_overridden_keeps_old_files() {
    let h = updates_changed();
    h.write_mode(DROP_IN, "// the old drop-in\n", 0o644);
    h.set_ctl("apt_override", "APT::Periodic::Unattended-Upgrade \"0\";\n");
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("overrides"), "{}", err(&o));
    assert_eq!(
        fs::read_to_string(h.p(DROP_IN)).unwrap(),
        "// the old drop-in\n"
    );
    assert!(!h.p(NEEDRESTART_DROP_IN).exists());
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::Security));
    assert_eq!(effective_updates(&h), docs::Updates::Security);
    let s = h.status();
    assert_eq!(s.checks[0].id, docs::CheckId::Run);
    assert!(
        s.checks[0].text.contains("updates setting"),
        "{}",
        s.checks[0].text
    );
    // Fixed: the next run applies it.
    fs::remove_file(h.ctl_file("apt_override")).unwrap();
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::All));
}

/// C44: a drop-in directory enable made is gone: refused, nothing made.
#[test]
fn updates_setting_missing_dir_refused() {
    let h = updates_changed();
    fs::remove_dir(h.p("/etc/needrestart/conf.d")).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(!h.p("/etc/needrestart/conf.d").exists());
    assert!(!h.p(DROP_IN).exists());
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::Security));
}

/// A rebuilt (or older) state doesn't know what the drop-ins say: the run
/// with settings writes them for the stored value.
#[test]
fn unknown_drop_ins_written_for_the_settings() {
    let h = H::new(Carrier::Primary);
    let mut st = with_settings(docs::Mode::B);
    st.drop_ins_updates = None;
    h.put_state(&st);
    h.ops_empty();
    assert_eq!(code(&h.run()), 0);
    let conf = fs::read_to_string(h.p(DROP_IN)).unwrap();
    assert!(!conf.contains("-updates\";"), "{conf}");
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::Security));
}

/// A recorded container (step 6's list) that the install stops (the
/// engine restarted): `containers` + the install hook.
fn install_stops_hub(h: &H, extra: &str) -> String {
    let a = cid('a');
    h.set_ctl("containers", &format!("{a} /hub unless-stopped running\n"));
    h.set_ctl("apt_pending", DOCKER_CE_PENDING);
    h.set_ctl(
        "install_hook",
        &format!(
            "sed -i 's/ running$/ exited {T0}/' '{}'\n{extra}",
            h.ctl_file("containers").display()
        ),
    );
    a
}

/// §21.12 step 7: the held runtime package installed, then the reboot
/// (the marker records the container; nothing started before it).
#[test]
fn runtime_install_then_reboots() {
    let h = due_primary();
    let a = install_stops_hub(&h, "");
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let calls = h.read_ctl("calls.log");
    let install = calls
        .lines()
        .find(|l| l.starts_with("apt-get") && !l.contains(" -s ") && l.contains("docker-ce"));
    assert!(install.is_some(), "{calls}");
    assert_eq!(h.reboots(), 1);
    let m = h.state().marker.unwrap();
    assert_eq!(m.containers.len(), 1);
    assert_eq!(m.containers[0].id, a);
    assert!(h.read_ctl("started").is_empty());
}

/// Step 7 fails: postponed `runtime_install_failed`, no reboot, and the
/// recorded container the failed install stopped is started again.
#[test]
fn runtime_install_failed_postpones() {
    let h = due_primary();
    let a = install_stops_hub(&h, "");
    h.set_ctl("install_exit", "100");
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::RuntimeInstallFailed
    );
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
    assert_eq!(h.read_ctl("started").trim(), a);
}

/// The hook that writes a running op into `running-ops.json` (the
/// writer's, 0640), as `ops_started_during_backup_postpones` does.
fn op_starts_hook(h: &H) -> String {
    let ops = h.p(&format!("{}/running-ops.json", h.in_dir()));
    let chown = if is_root() {
        format!("chown {w}:{w} '{}'\n", ops.display(), w = h.writer)
    } else {
        String::new()
    };
    format!(
        "cat > '{p}.tmp' <<EOF\n{{\"v\": 1, \"written_at\": \"{now}\", \"ops\": [{{\"op_id\": \"a1b2c3d4e5f60718\", \"op\": \"backup\", \"key\": \"grafana\", \"started_at\": \"{now}\"}}]}}\nEOF\nchmod 0640 '{p}.tmp'\nmv '{p}.tmp' '{p}'\n{chown}",
        p = ops.display(),
        now = fmt(h.now()),
    )
}

/// The status's check `run` names the failed step `containers`.
fn containers_step_failed(h: &H) {
    let s = h.status();
    assert_eq!(s.checks[0].id, docs::CheckId::Run);
    assert!(
        s.checks[0].text.contains("containers"),
        "{}",
        s.checks[0].text
    );
}

fn pending_ids(h: &H) -> Vec<String> {
    h.state()
        .restart_pending
        .iter()
        .map(|c| c.id.clone())
        .collect()
}

/// Step 8 after the install: an op started meanwhile postpones the
/// reboot, and (ruling C48) nothing is started while it runs: the
/// recorded container waits in `restart_pending` (the step `containers`
/// failed). The next run with no op starts it and clears the slot; an
/// unrecorded container is never started.
#[test]
fn ops_start_during_install_defers_the_restart() {
    let h = due_primary();
    let hook = op_starts_hook(&h);
    let a = install_stops_hub(&h, &hook);
    // An unrecorded container (no restart policy), stopped too.
    let b = cid('b');
    let mut list = h.read_ctl("containers");
    list.push_str(&format!("{b} /scratch no running\n"));
    h.set_ctl("containers", &list);
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::OperationRunning
    );
    containers_step_failed(&h);
    assert_eq!(h.reboots(), 0);
    assert!(h.state().marker.is_none());
    assert!(h.read_ctl("started").is_empty());
    assert_eq!(pending_ids(&h), vec![a.clone()]);
    // The op ended, nothing due any more: the next run starts hub only.
    fs::remove_file(h.p("/run/reboot-required")).unwrap();
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.read_ctl("started").trim(), a);
    assert!(h.state().restart_pending.is_empty());
    assert!(h
        .read_ctl("containers")
        .contains(&format!("{a} /hub unless-stopped running")));
    assert!(h
        .read_ctl("containers")
        .contains(&format!("{b} /scratch no exited")));
    assert_eq!(h.reboots(), 0);
}

/// C48: an op that starts after the last re-check (here during a failed
/// install, the path with no step-8 re-check) is seen by the read right
/// before the restart: nothing starts, the container waits.
#[test]
fn op_started_before_the_restart_defers_it() {
    let h = due_primary();
    let hook = op_starts_hook(&h);
    let a = install_stops_hub(&h, &hook);
    h.set_ctl("install_exit", "100");
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(
        postponed(&h.status()).unwrap().0,
        docs::PostponeReason::RuntimeInstallFailed
    );
    containers_step_failed(&h);
    assert!(h.read_ctl("started").is_empty());
    assert_eq!(pending_ids(&h), vec![a]);
    assert_eq!(h.reboots(), 0);
}

/// C45/C48: the start fails: the step `containers` failed (exit 1), the
/// container stays pending, still no reboot.
#[test]
fn restart_after_install_failure_fails_a_step() {
    let h = due_primary();
    let a = install_stops_hub(&h, "");
    h.set_ctl("install_exit", "100");
    h.set_ctl("start_exit", "1");
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    containers_step_failed(&h);
    assert_eq!(h.read_ctl("started").trim(), a);
    assert_eq!(pending_ids(&h), vec![a]);
    assert_eq!(h.reboots(), 0);
}

/// C48 (N2): a pending container that can't be found counts as failed:
/// it stays pending and the step fails, until it can be started.
#[test]
fn restart_pending_missing_stays_pending() {
    let h = H::new(Carrier::Primary);
    let a = cid('a');
    let mut st = with_settings(docs::Mode::B);
    st.restart_pending = vec![pending_start(&h, &a)];
    h.put_state(&st);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    containers_step_failed(&h);
    assert_eq!(pending_ids(&h), vec![a.clone()]);
    // It exists again (stopped by the install): started, the slot cleared.
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped exited {T0}\n"),
    );
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.read_ctl("started").trim(), a);
    assert!(h.state().restart_pending.is_empty());
}

/// A pending entry for `id` whose install ended now.
fn pending_start(h: &H, id: &str) -> PendingStart {
    PendingStart {
        id: id.to_owned(),
        name: "hub".to_owned(),
        install_end: Time::at(h.now()),
    }
}

/// C48: a stale ops file starts nothing either.
#[test]
fn restart_pending_waits_for_a_fresh_ops_file() {
    let h = H::new(Carrier::Primary);
    let a = cid('a');
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped exited {T0}\n"),
    );
    let mut st = with_settings(docs::Mode::B);
    st.restart_pending = vec![pending_start(&h, &a)];
    h.put_state(&st);
    // No running-ops.json at all.
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    containers_step_failed(&h);
    assert!(h.read_ctl("started").is_empty());
    assert_eq!(pending_ids(&h), vec![a]);
}

/// C48: a reboot clears the slot; its containers go into the marker, so
/// post-boot starts them.
#[test]
fn reboot_moves_restart_pending_into_the_marker() {
    let h = due_primary();
    let b = cid('b');
    h.set_ctl(
        "containers",
        &format!("{b} /hub unless-stopped exited {T0}\n"),
    );
    h.set_ctl("start_exit", "1");
    let mut st = due_c();
    st.restart_pending = vec![pending_start(&h, &b)];
    h.put_state(&st);
    let o = h.run();
    // The start failed (a step), the reboot still goes ahead.
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 1);
    let st = h.state();
    assert!(st.restart_pending.is_empty());
    let m = st.marker.unwrap();
    assert!(m.containers.iter().any(|c| c.id == b), "{:?}", m.containers);
}

/// C50 (N4): a later run starts nothing while someone holds the CLI lock
/// (a `./portcullis down`, `update` or `backup`): the container stays
/// pending, the step `containers` fails; once the lock is free it starts.
#[test]
fn restart_pending_waits_for_the_cli_lock() {
    let h = H::new(Carrier::Primary);
    let a = cid('a');
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped exited {T0}\n"),
    );
    let mut st = with_settings(docs::Mode::B);
    st.restart_pending = vec![pending_start(&h, &a)];
    h.put_state(&st);
    h.ops_empty();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(h.p("/srv/portcullis/.portcullis.lock"))
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("the CLI lock is held"), "{}", err(&o));
    containers_step_failed(&h);
    assert!(h.read_ctl("started").is_empty());
    assert_eq!(pending_ids(&h), vec![a.clone()]);
    drop(lock);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.read_ctl("started").trim(), a);
    assert!(h.state().restart_pending.is_empty());
}

/// C50: a container stopped after the install (an admin's stop) is never
/// started: dropped from the slot, no failed step. One whose stop time
/// can't be read isn't started either: it stays pending, the step fails.
#[test]
fn restart_pending_never_starts_a_later_stop() {
    let h = H::new(Carrier::Primary);
    let (a, b) = (cid('a'), cid('b'));
    let later = fmt(h
        .now()
        .checked_add(jiff::SignedDuration::from_hours(1))
        .unwrap());
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped exited {later}\n{b} /web unless-stopped exited\n"),
    );
    let mut st = with_settings(docs::Mode::B);
    st.restart_pending = vec![pending_start(&h, &a), pending_start(&h, &b)];
    h.put_state(&st);
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(
        err(&o).contains("stopped after the runtime install"),
        "{}",
        err(&o)
    );
    containers_step_failed(&h);
    assert!(h.read_ctl("started").is_empty());
    assert_eq!(pending_ids(&h), vec![b.clone()]);
    // b's stop time readable now, before the install's end: started.
    h.set_ctl(
        "containers",
        &format!("{a} /hub unless-stopped exited {later}\n{b} /web unless-stopped exited {T0}\n"),
    );
    h.ops_empty();
    let o = h.run();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(h.read_ctl("started").trim(), b);
    assert!(h.state().restart_pending.is_empty());
    assert!(h
        .read_ctl("containers")
        .contains(&format!("{a} /hub unless-stopped exited")));
}

/// C50: merging step 6's list into a full slot drops what's over the 512
/// bound, and says so: the step `containers` fails naming the count.
#[test]
fn restart_pending_over_the_bound_fails_a_step() {
    let h = due_primary();
    let hook = op_starts_hook(&h);
    let a = install_stops_hub(&h, &hook);
    let mut st = due_c();
    st.restart_pending = (1..=512)
        .map(|i| pending_start(&h, &format!("{i:064x}")))
        .collect();
    h.put_state(&st);
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(
        err(&o).contains("1 containers over the 512 bound are not started"),
        "{}",
        err(&o)
    );
    containers_step_failed(&h);
    let ids = pending_ids(&h);
    assert_eq!(ids.len(), 512);
    assert!(!ids.contains(&a));
}

/// C48 (N3): a managed drop-in with special mode bits is refused before
/// anything is written (it couldn't be put back).
#[test]
fn updates_setting_special_mode_refused() {
    let h = updates_changed();
    h.write_mode(DROP_IN, "// the old drop-in\n", 0o644);
    fs::set_permissions(h.p(DROP_IN), fs::Permissions::from_mode(0o1644)).unwrap();
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("special bits"), "{}", err(&o));
    assert_eq!(
        fs::read_to_string(h.p(DROP_IN)).unwrap(),
        "// the old drop-in\n"
    );
    let mode = fs::metadata(h.p(DROP_IN)).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o1644);
    assert!(!h.p(NEEDRESTART_DROP_IN).exists());
    assert_eq!(h.state().drop_ins_updates, Some(docs::Updates::Security));
}

/// m1: with settings but the host's facts unknown, a pending request says
/// what it waits for.
#[test]
fn request_waits_for_the_hosts_facts() {
    let h = H::new(Carrier::Primary);
    h.put_state(&with_settings(docs::Mode::B));
    h.ops_empty();
    h.set_ctl("sim_exit", "100");
    h.input(
        "request.json",
        &format!(
            r#"{{"v": 1, "id": "00000000000000cc", "kind": "reboot_now", "at": "{}", "actor": "alice"}}"#,
            fmt(h.now())
        ),
    );
    let o = h.run();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(h.reboots(), 0);
    let r = h.status().reboot.request.unwrap();
    assert_eq!(r.state, docs::RequestState::Accepted);
    assert_eq!(
        r.text,
        "accepted: waits for the host's facts (host care reports only)"
    );
}

/// m2 / ruling C46: a pending CLI `reboot_window` request for a later
/// window is done by an automatic reboot that comes first: never a second
/// reboot for it.
#[test]
fn cli_window_request_done_by_an_automatic_reboot() {
    let h = due_primary();
    let o = h.hc(&["request", "--kind", "reboot_window", "--actor", "cli:pc"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&h.run()), 0);
    assert_eq!(h.reboots(), 1);
    let st = h.state();
    assert_eq!(st.marker.as_ref().unwrap().kind, docs::ScheduledKind::Auto);
    assert!(st.cli_request.is_none());
    let r = h.status().reboot.request.unwrap();
    assert_eq!(r.state, docs::RequestState::Done);
    assert!(r.text.contains("automatic reboot came first"), "{}", r.text);
}
