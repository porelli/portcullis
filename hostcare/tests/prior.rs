#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! `prior.json`, `hostcare enable` (steps 1–7) and `hostcare disable`
//! (plan 01 Task 11, contract §21.9, §21.14) on a temp root through
//! `FakeSys`, with a simulated package manager and systemd.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hostcare::docs::{decode, Config, Prior, Settings};
use hostcare::exec::{Cmd, ExecError, Output};
use hostcare::fakesys::FakeSys;
use hostcare::run::{self, DisableError, EnableError};
use hostcare::sys::FsEvent;

const STATE: &str = "var/lib/portcullis-hostcare";
const APT_CONF: &str = "etc/apt/apt.conf.d/52portcullis-hostcare";
const NR_CONF: &str = "etc/needrestart/conf.d/50-portcullis-hostcare.conf";
const DNF4_CONF: &str = "etc/dnf/automatic.conf";
const PRIMARY_IN: &str = "srv/portcullis/hostcare-data/hub";
const PRIMARY_OUT: &str = "srv/portcullis/hostcare-data/host";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

// ---- the simulated host ----------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Sim {
    /// unit → (is-enabled word, active).
    units: BTreeMap<String, (String, bool)>,
    installed: BTreeSet<String>,
    /// Fail the next `systemctl <verb> …` with this verb (once).
    fail_once: Option<String>,
    /// Fail every `apt-get purge` / `dnf remove`.
    fail_remove: bool,
    /// `apt-config dump` shows `APT::Periodic::Unattended-Upgrade "0"`.
    dump_override: bool,
}

struct Host {
    _t: tempfile::TempDir,
    root: PathBuf,
    sys: FakeSys,
    sim: Arc<Mutex<Sim>>,
}

fn ok(s: impl Into<Vec<u8>>) -> Option<Result<Output, ExecError>> {
    Some(Ok(Output::ok(s)))
}

fn exit(status: i32) -> Option<Result<Output, ExecError>> {
    Some(Ok(Output {
        status,
        ..Output::default()
    }))
}

const APT_TOOLING: &[&str] = &["unattended-upgrades", "needrestart"];
const DNF4_TOOLING: &[&str] = &["dnf-automatic", "dnf-plugins-core"];

/// The effective apt configuration with hostcare's drop-in (Debian,
/// security), in `apt-config dump`'s format.
fn dump(over: bool) -> String {
    let mut t = String::from("APT \"\";\nAPT::Periodic \"\";\n");
    t.push_str("APT::Periodic::Update-Package-Lists \"1\";\n");
    t.push_str(if over {
        "APT::Periodic::Unattended-Upgrade \"0\";\n"
    } else {
        "APT::Periodic::Unattended-Upgrade \"1\";\n"
    });
    t.push_str("Unattended-Upgrade \"\";\nUnattended-Upgrade::Origins-Pattern \"\";\n");
    t.push_str("Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n");
    t.push_str("Unattended-Upgrade::Package-Blacklist \"\";\n");
    for p in hostcare::adapter::RUNTIME_PACKAGES {
        t.push_str(&format!(
            "Unattended-Upgrade::Package-Blacklist:: \"^{}$\";\n",
            p.replace('.', "[.]")
        ));
    }
    t.push_str("Unattended-Upgrade::Automatic-Reboot \"false\";\n");
    t.push_str("Unattended-Upgrade::Remove-Unused-Kernel-Packages \"false\";\n");
    t.push_str("Dir \"/\";\n");
    t
}

fn respond(sim: &Arc<Mutex<Sim>>, root: &Path, cmd: &Cmd) -> Option<Result<Output, ExecError>> {
    let args: Vec<String> = cmd
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut s = sim.lock().unwrap();
    match (cmd.prog.as_ref(), a.as_slice()) {
        ("/usr/bin/systemctl", [verb, rest @ ..]) => {
            if s.fail_once.as_deref() == Some(*verb) {
                s.fail_once = None;
                return exit(1);
            }
            let unit = (*rest.last()?).to_owned();
            let cur = s
                .units
                .get(&unit)
                .cloned()
                .unwrap_or(("not-found".to_owned(), false));
            match *verb {
                "is-enabled" => {
                    let code = if cur.0 == "enabled" || cur.0 == "static" {
                        0
                    } else {
                        1
                    };
                    Some(Ok(Output {
                        status: code,
                        stdout: format!("{}\n", cur.0).into_bytes(),
                        ..Output::default()
                    }))
                }
                "is-active" => {
                    let w = if cur.1 { "active" } else { "inactive" };
                    Some(Ok(Output {
                        status: if cur.1 { 0 } else { 3 },
                        stdout: format!("{w}\n").into_bytes(),
                        ..Output::default()
                    }))
                }
                "enable" | "disable" | "mask" | "unmask" | "start" | "stop" => {
                    if cur.0 == "not-found" {
                        return exit(1);
                    }
                    let (mut w, mut act) = cur;
                    match *verb {
                        "enable" if w == "masked" => return exit(1),
                        "enable" => {
                            w = "enabled".to_owned();
                            if rest.first() == Some(&"--now") {
                                act = true;
                            }
                        }
                        "disable" if w != "masked" => w = "disabled".to_owned(),
                        "mask" => w = "masked".to_owned(),
                        "unmask" if w == "masked" => w = "disabled".to_owned(),
                        "start" if w == "masked" => return exit(1),
                        "start" => act = true,
                        "stop" => act = false,
                        _ => {}
                    }
                    s.units.insert(unit, (w, act));
                    exit(0)
                }
                _ => None,
            }
        }
        ("/usr/bin/dpkg-query", ["-W", _fmt, names @ ..]) => {
            let mut out = String::new();
            let mut code = 0;
            for n in names {
                if s.installed.contains(*n) {
                    out.push_str(&format!("{n}\t1.0\tinstall ok installed\n"));
                } else {
                    code = 1;
                }
            }
            Some(Ok(Output {
                status: code,
                stdout: out.into_bytes(),
                ..Output::default()
            }))
        }
        ("/usr/bin/apt-get", ["install", ..]) | ("/usr/bin/dnf", ["-y", "-q", "install", ..]) => {
            for n in a
                .iter()
                .filter(|x| APT_TOOLING.contains(x) || DNF4_TOOLING.contains(x))
            {
                s.installed.insert((*n).to_owned());
                match *n {
                    "needrestart" => {
                        fs::create_dir_all(root.join("etc/needrestart/conf.d")).unwrap()
                    }
                    "unattended-upgrades" => {
                        s.units
                            .entry("apt-daily-upgrade.timer".to_owned())
                            .or_insert(("disabled".to_owned(), false));
                    }
                    "dnf-automatic" => {
                        s.units
                            .entry("dnf-automatic.timer".to_owned())
                            .or_insert(("disabled".to_owned(), false));
                        fs::write(root.join(DNF4_CONF), "[commands]\npackaged\n").unwrap();
                    }
                    _ => {}
                }
            }
            exit(0)
        }
        ("/usr/bin/apt-get", ["-s", "-o", "Debug::NoLocking=1", "purge", names @ ..]) => {
            let mut out = String::from("Reading package lists...\n");
            for n in names {
                out.push_str(&format!("Purg {n} [1.0]\n"));
            }
            ok(out)
        }
        ("/usr/bin/apt-get", ["purge", ..])
        | (
            "/usr/bin/dnf",
            ["-y", "-q", "--setopt=clean_requirements_on_remove=False", "remove", ..],
        ) => {
            if s.fail_remove {
                return exit(100);
            }
            for n in a
                .iter()
                .filter(|x| APT_TOOLING.contains(x) || DNF4_TOOLING.contains(x))
            {
                s.installed.remove(*n);
                if *n == "needrestart" {
                    let _ = fs::remove_dir_all(root.join("etc/needrestart"));
                }
            }
            exit(0)
        }
        ("/usr/bin/apt-config", ["dump"]) => ok(dump(s.dump_override)),
        ("/usr/bin/rpm", ["-q", name]) => exit(if s.installed.contains(*name) { 0 } else { 1 }),
        ("/usr/bin/rpm", ["-e", "--test", ..]) => exit(0),
        _ => None,
    }
}

fn now() -> jiff::Timestamp {
    "2026-12-28T12:00:00Z".parse().unwrap()
}

impl Host {
    fn new(os: &str, sim: Sim) -> Host {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().to_owned();
        for d in [
            "etc/apt/apt.conf.d",
            "run",
            "var/lib",
            PRIMARY_IN,
            PRIMARY_OUT,
            "srv/portcullis/monitoring/textfile",
            "srv/portcullis/worker-data/hostcare",
            "var/lib/portcullis/nodeagent/hostcare",
            "usr/local/lib/portcullis",
            "etc/portcullis-hostcare",
            "usr/bin",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::copy(
            fixtures().join("os-release").join(os),
            root.join("etc/os-release"),
        )
        .unwrap();
        fs::write(root.join("usr/local/lib/portcullis/hostcare"), "binary").unwrap();
        fs::write(root.join("etc/portcullis-hostcare/config.json"), "{}").unwrap();
        if sim.installed.contains("needrestart") {
            fs::create_dir_all(root.join("etc/needrestart/conf.d")).unwrap();
        }
        let sim = Arc::new(Mutex::new(sim));
        let sys = FakeSys::new(&root, now());
        let (s2, r2) = (sim.clone(), root.clone());
        sys.respond(move |cmd| respond(&s2, &r2, cmd));
        Host {
            _t: t,
            root,
            sys,
            sim,
        }
    }

    /// Debian 13 with known `20auto-upgrades` / `50unattended-upgrades`,
    /// needrestart installed, unattended-upgrades not; apt-daily.timer
    /// enabled and active, apt-daily-upgrade.timer disabled.
    fn debian() -> Host {
        let mut sim = Sim::default();
        sim.installed.insert("needrestart".to_owned());
        sim.units
            .insert("apt-daily.timer".to_owned(), ("enabled".to_owned(), true));
        sim.units.insert(
            "apt-daily-upgrade.timer".to_owned(),
            ("disabled".to_owned(), false),
        );
        let h = Host::new("debian-13", sim);
        h.write(
            "etc/apt/apt.conf.d/20auto-upgrades",
            b"APT::Periodic::Unattended-Upgrade \"0\";\n",
            0o644,
        );
        h.write(
            "etc/apt/apt.conf.d/50unattended-upgrades",
            b"Unattended-Upgrade::Origins-Pattern { \"origin=Debian\"; };\n",
            0o640,
        );
        h
    }

    fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn units(&self) -> BTreeMap<String, (String, bool)> {
        self.sim.lock().unwrap().units.clone()
    }

    fn installed(&self) -> BTreeSet<String> {
        self.sim.lock().unwrap().installed.clone()
    }

    fn enable(&self, cfg: &Config) -> Result<(), EnableError> {
        run::enable(&self.sys, cfg, Some(settings()))
    }

    fn disable(&self, cfg: &Config) -> Result<Vec<String>, DisableError> {
        let mut notes = Vec::new();
        run::disable(&self.sys, cfg, &mut notes).map(|()| notes)
    }

    /// Every entry below the root (but `run/`) with its kind, content
    /// digest or link target, mode and owner.
    fn snapshot(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        walk(&self.root, &self.root, &mut out);
        out
    }

    fn prior(&self) -> Prior {
        decode::<Prior>(
            &fs::read(self.p(&format!("{STATE}/prior.json"))).unwrap(),
            now(),
        )
        .unwrap()
    }

    fn calls(&self) -> Vec<String> {
        self.sys.call_lines()
    }
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        if rel == "run" {
            continue;
        }
        let m = fs::symlink_metadata(&p).unwrap();
        let what = if m.file_type().is_symlink() {
            format!("link {}", fs::read_link(&p).unwrap().display())
        } else if m.is_dir() {
            "dir".to_owned()
        } else {
            format!(
                "file {}",
                hostcare::docs::sha256_hex(&fs::read(&p).unwrap())
            )
        };
        out.insert(
            rel,
            format!("{what} {:o} {}:{}", m.mode() & 0o7777, m.uid(), m.gid()),
        );
        if m.is_dir() && !m.file_type().is_symlink() {
            walk(root, &p, out);
        }
    }
}

fn without(mut s: BTreeMap<String, String>, prefix: &str) -> BTreeMap<String, String> {
    s.retain(|k, _| !k.starts_with(prefix));
    s
}

fn settings() -> Settings {
    decode(
        br#"{"v": 1, "seq": 3, "mode": "A", "window": {"days": ["sat"], "start": "02:00", "minutes": 90},
 "grace_days": 7, "updates": "security", "written_at": "2026-12-28T11:00:00Z", "actor": "cli:pc"}"#,
        now(),
    )
    .unwrap()
}

fn primary() -> Config {
    decode(
        br#"{"v": 1, "carrier": "primary", "server": "primary", "holds_core": true,
 "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
 "textfile_dir": "/srv/portcullis/monitoring/textfile", "writer_uid": 10001,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "docker"}"#,
        now(),
    )
    .unwrap()
}

fn worker() -> Config {
    decode(
        br#"{"v": 1, "carrier": "worker", "server": "w1", "holds_core": false,
 "in_dir": "/srv/portcullis/worker-data/hostcare", "out_dir": "/srv/portcullis/worker-data/hostcare",
 "textfile_dir": null, "writer_uid": 10008,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock", "runtime": "docker"}"#,
        now(),
    )
    .unwrap()
}

fn kubernetes() -> Config {
    decode(
        br#"{"v": 1, "carrier": "kubernetes", "server": "node-1", "holds_core": false,
 "in_dir": "/var/lib/portcullis/nodeagent/hostcare", "out_dir": "/var/lib/portcullis/nodeagent/hostcare",
 "textfile_dir": null, "writer_uid": 0, "operator": null, "checkout": null, "lock_file": null,
 "runtime": "kubernetes"}"#,
        now(),
    )
    .unwrap()
}

fn failed(e: DisableError) -> String {
    match e {
        DisableError::Failed(m) => m,
        DisableError::Busy => panic!("busy"),
    }
}

// ---- the tests ------------------------------------------------------------------------

#[test]
fn enable_then_disable_restores_bytes() {
    let h = Host::debian();
    let before = without(h.snapshot(), "srv/portcullis/hostcare-data");
    let units_before = h.units();
    let cfg = primary();
    h.enable(&cfg).unwrap();

    // Enabled: the drop-ins (0644, ours), the units on, the tooling
    // recorded, the settings stored.
    let conf = fs::metadata(h.p(APT_CONF)).unwrap();
    assert_eq!(conf.mode() & 0o777, 0o644);
    assert!(fs::read_to_string(h.p(APT_CONF))
        .unwrap()
        .contains("Automatic-Reboot \"false\""));
    assert!(h.p(NR_CONF).is_file());
    assert_eq!(
        h.units()["apt-daily-upgrade.timer"],
        ("enabled".to_owned(), true)
    );
    let p = h.prior();
    assert_eq!(p.packages_installed, ["unattended-upgrades"]);
    assert_eq!(p.files.len(), 2);
    assert!(p.files.iter().all(|f| f.before.is_none()));
    assert_eq!(
        p.units
            .iter()
            .map(|u| (u.name.as_str(), u.enabled.as_str(), u.active))
            .collect::<Vec<_>>(),
        [
            ("apt-daily.timer", "enabled", true),
            ("apt-daily-upgrade.timer", "disabled", false)
        ]
    );
    let prior_meta = fs::metadata(h.p(&format!("{STATE}/prior.json"))).unwrap();
    assert_eq!(prior_meta.mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(h.p(STATE)).unwrap().mode() & 0o777, 0o700);
    let state = fs::read_to_string(h.p(&format!("{STATE}/state.json"))).unwrap();
    assert!(
        state.contains("\"source\":\"cli\"") && state.contains("\"seq\":3"),
        "{state}"
    );

    h.sys.clear_log();
    let notes = h.disable(&cfg).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(h.snapshot(), before);
    assert_eq!(h.units(), units_before);
    let calls = h.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("/usr/bin/apt-get purge -y")
                && c.ends_with(" unattended-upgrades"))
    );
    assert!(!calls
        .iter()
        .any(|c| c.contains("purge") && c.contains("needrestart")));
    assert!(h.installed().contains("needrestart"));
    assert!(!h.p(STATE).exists());
    assert!(!h.p("srv/portcullis/hostcare-data").exists());

    // Everything already installed: no purge at all.
    let mut sim = Sim::default();
    sim.installed
        .extend(APT_TOOLING.iter().map(|s| (*s).to_owned()));
    sim.units
        .insert("apt-daily.timer".to_owned(), ("enabled".to_owned(), true));
    sim.units.insert(
        "apt-daily-upgrade.timer".to_owned(),
        ("disabled".to_owned(), false),
    );
    let h = Host::new("debian-13", sim);
    h.enable(&cfg).unwrap();
    assert!(h.prior().packages_installed.is_empty());
    h.disable(&cfg).unwrap();
    assert!(!h.calls().iter().any(|c| c.contains("purge")));
    assert!(!h.calls().iter().any(|c| c.contains(" install ")));
}

#[test]
fn enable_twice_keeps_first_record() {
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    let first = fs::read(h.p(&format!("{STATE}/prior.json"))).unwrap();
    // The host changes meanwhile; the clock moves.
    h.sys.advance(jiff::SignedDuration::from_hours(5));
    h.write(APT_CONF, b"edited by hand\n", 0o600);
    h.enable(&cfg).unwrap();
    assert_eq!(
        fs::read(h.p(&format!("{STATE}/prior.json"))).unwrap(),
        first
    );
    assert_eq!(h.prior().taken_at, now());
    // The drop-in was written again.
    assert_ne!(fs::read(h.p(APT_CONF)).unwrap(), b"edited by hand\n");
    // And the disable still puts the original host back.
    let before = without(Host::debian().snapshot(), "srv/portcullis/hostcare-data");
    h.disable(&cfg).unwrap();
    assert_eq!(h.snapshot(), before);
}

#[test]
fn enable_failure_rolls_back() {
    // Step 6: the timer's enable fails.
    let h = Host::debian();
    let before = h.snapshot();
    let units = h.units();
    h.sim.lock().unwrap().fail_once = Some("enable".to_owned());
    let e = h.enable(&primary()).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let EnableError::Failed(m) = e else { panic!() };
    assert!(
        m.contains("step 6") && m.contains("everything it changed was restored"),
        "{m}"
    );
    assert_eq!(h.snapshot(), before);
    assert_eq!(h.units(), units);
    assert!(!h.installed().contains("unattended-upgrades"));
    assert!(!h.p(STATE).exists());

    // Step 5: a later apt.conf.d file overrides a key (apt-config dump).
    let h = Host::debian();
    let before = h.snapshot();
    h.sim.lock().unwrap().dump_override = true;
    let EnableError::Failed(m) = h.enable(&primary()).unwrap_err() else {
        panic!()
    };
    assert!(m.contains("APT::Periodic::Unattended-Upgrade"), "{m}");
    assert_eq!(h.snapshot(), before);
    assert!(!h.installed().contains("unattended-upgrades"));

    // Step 4: the install fails: nothing left either.
    let h = Host::debian();
    let before = h.snapshot();
    h.sys.respond({
        let (s, r) = (h.sim.clone(), h.root.clone());
        move |cmd| {
            if cmd.prog == "/usr/bin/apt-get" && cmd.args.first().is_some_and(|a| a == "install") {
                return exit(100);
            }
            respond(&s, &r, cmd)
        }
    });
    let EnableError::Failed(m) = h.enable(&primary()).unwrap_err() else {
        panic!()
    };
    assert!(m.contains("step 4"), "{m}");
    assert_eq!(h.snapshot(), before);

    // A dnf5 drop-in sorting after ours: refused at check-host, exit 3.
    let h = Host::new("fedora-44", Sim::default());
    fs::write(h.p("usr/bin/dnf5"), "").unwrap();
    h.write(
        "etc/dnf/automatic.conf.d/zzz-admin.conf",
        b"[commands]\n",
        0o644,
    );
    let before = h.snapshot();
    let e = h.enable(&primary()).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("zzz-admin.conf"), "{e}");
    assert_eq!(h.snapshot(), before);
    assert!(h.calls().iter().all(|c| !c.contains("install")));
}

#[test]
fn enable_busy_changes_nothing() {
    let h = Host::debian();
    let before = h.snapshot();
    let held = hostcare::lock::take(&h.sys).unwrap();
    let e = h.enable(&primary()).unwrap_err();
    assert_eq!(e, EnableError::Busy);
    assert_eq!(e.exit_code(), 6);
    let d = h.disable(&primary()).unwrap_err();
    assert_eq!((d.clone(), d.exit_code()), (DisableError::Busy, 6));
    drop(held);
    assert_eq!(h.snapshot(), before);
}

#[test]
fn disable_without_prior_refuses_and_changes_nothing() {
    let h = Host::debian();
    let before = h.snapshot();
    let m = failed(h.disable(&primary()).unwrap_err());
    assert!(m.contains("prior.json is missing"), "{m}");
    assert!(
        m.contains("/etc/apt/apt.conf.d/52portcullis-hostcare"),
        "{m}"
    );
    assert!(m.ends_with("nothing was changed"), "{m}");
    assert_eq!(h.snapshot(), before);
    assert!(h.calls().is_empty());
    // A state dir without prior.json: the same refusal, the dir left.
    fs::create_dir(h.p(STATE)).unwrap();
    fs::set_permissions(h.p(STATE), fs::Permissions::from_mode(0o700)).unwrap();
    let before = h.snapshot();
    let m = failed(h.disable(&primary()).unwrap_err());
    assert!(m.contains("prior.json is missing"), "{m}");
    assert_eq!(h.snapshot(), before);
}

#[test]
fn dnf4_conf_restored_exactly() {
    let mut sim = Sim::default();
    sim.installed.insert("dnf-automatic".to_owned());
    sim.units.insert(
        "dnf-automatic.timer".to_owned(),
        ("disabled".to_owned(), false),
    );
    let h = Host::new("almalinux-9", sim);
    let own = b"# the admin's own\n[commands]\nupgrade_type = default\napply_updates = no\n";
    h.write(DNF4_CONF, own, 0o640);
    let before = h.snapshot();
    let cfg = worker();
    h.enable(&cfg).unwrap();
    let written = fs::read_to_string(h.p(DNF4_CONF)).unwrap();
    assert!(
        written.contains("upgrade_type = security") && written.contains("excludepkgs = docker-ce,")
    );
    assert_eq!(fs::metadata(h.p(DNF4_CONF)).unwrap().mode() & 0o777, 0o644);
    let p = h.prior();
    assert_eq!(p.packages_installed, ["dnf-plugins-core"]);
    let b = p.files[0].before.as_ref().unwrap();
    assert_eq!((b.content.as_slice(), b.mode), (own.as_slice(), 0o640));
    h.disable(&cfg).unwrap();
    assert_eq!(fs::read(h.p(DNF4_CONF)).unwrap(), own);
    assert_eq!(
        without(h.snapshot(), "srv/portcullis/worker-data"),
        without(before, "srv/portcullis/worker-data")
    );
    assert_eq!(
        h.units()["dnf-automatic.timer"],
        ("disabled".to_owned(), false)
    );
    assert!(h
        .calls()
        .iter()
        .any(|c| c.ends_with("remove dnf-plugins-core")));
    assert!(h.installed().contains("dnf-automatic"));
}

#[test]
fn dnf5_creates_and_removes_its_drop_in_dir() {
    let mut sim = Sim::default();
    sim.installed
        .extend(["dnf5-plugin-automatic", "dnf5-plugins"].map(str::to_owned));
    sim.units.insert(
        "dnf5-automatic.timer".to_owned(),
        ("disabled".to_owned(), false),
    );
    let h = Host::new("fedora-44", sim);
    fs::write(h.p("usr/bin/dnf5"), "").unwrap();
    fs::create_dir_all(h.p("etc/dnf")).unwrap();
    let before = without(h.snapshot(), "srv/portcullis/hostcare-data");
    h.enable(&primary()).unwrap();
    let d = fs::metadata(h.p("etc/dnf/automatic.conf.d")).unwrap();
    assert_eq!(d.mode() & 0o777, 0o755);
    assert!(h
        .p("etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf")
        .is_file());
    let p = h.prior();
    assert_eq!(p.files[0].path, "/etc/dnf/automatic.conf.d");
    assert!(p.files[0].before.is_none());
    h.disable(&primary()).unwrap();
    assert_eq!(h.snapshot(), before);

    // An admin's file in it meanwhile: the directory is left, named.
    h.enable(&primary()).unwrap_or_else(|e| panic!("{e}"));
    h.write("etc/dnf/automatic.conf.d/10-admin.conf", b"x\n", 0o644);
    let notes = h.disable(&primary()).unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("/etc/dnf/automatic.conf.d")),
        "{notes:?}"
    );
    assert!(h.p("etc/dnf/automatic.conf.d/10-admin.conf").is_file());
}

#[test]
fn disable_never_removes_binary_or_config() {
    for cfg in [primary(), worker(), kubernetes()] {
        let h = Host::debian();
        h.enable(&cfg).unwrap();
        h.disable(&cfg).unwrap();
        assert_eq!(
            fs::read(h.p("usr/local/lib/portcullis/hostcare")).unwrap(),
            b"binary"
        );
        assert_eq!(
            fs::read(h.p("etc/portcullis-hostcare/config.json")).unwrap(),
            b"{}"
        );
        assert!(!h.p(STATE).exists(), "{:?}", cfg.carrier);
    }
}

#[test]
fn disable_removes_in_out_and_hostcare_data() {
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    for f in [
        "settings.json",
        "request.json",
        "running-ops.json",
        "maintenance.json",
        "off-seen",
    ] {
        h.write(&format!("{PRIMARY_IN}/{f}"), b"{}", 0o640);
    }
    h.write(&format!("{PRIMARY_OUT}/status.json"), b"{}", 0o644);
    h.write(&format!("{PRIMARY_OUT}/.status.json.tmp-1"), b"", 0o600);
    h.write("srv/portcullis/hostcare-data/stray/deep/file", b"x", 0o600);
    h.write(
        "srv/portcullis/monitoring/textfile/host.prom",
        b"x 1\n",
        0o644,
    );
    h.write(
        "srv/portcullis/monitoring/textfile/backup.prom",
        b"y 1\n",
        0o644,
    );
    h.disable(&cfg).unwrap();
    assert!(!h.p("srv/portcullis/hostcare-data").exists());
    assert!(!h.p("srv/portcullis/monitoring/textfile/host.prom").exists());
    assert!(h
        .p("srv/portcullis/monitoring/textfile/backup.prom")
        .is_file());
    assert!(h.p("srv/portcullis").is_dir());
}

#[test]
fn disable_worker_removes_in_out() {
    let h = Host::debian();
    let cfg = worker();
    h.write("srv/portcullis/worker-data/identity", b"id", 0o600);
    h.enable(&cfg).unwrap();
    h.write(
        "srv/portcullis/worker-data/hostcare/status.json",
        b"{}",
        0o644,
    );
    h.write(
        "srv/portcullis/worker-data/hostcare/settings.json",
        b"{}",
        0o640,
    );
    h.disable(&cfg).unwrap();
    assert!(!h.p("srv/portcullis/worker-data/hostcare").exists());
    assert!(h.p("srv/portcullis/worker-data/identity").is_file());
    // The primary's tree is not the worker's: left alone.
    assert!(h.p(PRIMARY_IN).is_dir());

    let h = Host::debian();
    let cfg = kubernetes();
    h.enable(&cfg).unwrap();
    h.write("var/lib/portcullis/nodeagent/hostcare/off-seen", b"", 0o600);
    h.disable(&cfg).unwrap();
    assert!(!h.p("var/lib/portcullis/nodeagent/hostcare").exists());
    assert!(h.p("var/lib/portcullis/nodeagent").is_dir());
}

#[test]
fn disable_never_follows_symlinks() {
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    h.write("etc/important", b"keep me", 0o600);
    fs::create_dir_all(h.p("srv/elsewhere")).unwrap();
    h.write("srv/elsewhere/file", b"keep me too", 0o600);
    std::os::unix::fs::symlink(
        h.p("etc/important"),
        h.p(&format!("{PRIMARY_IN}/settings.json")),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        h.p("srv/elsewhere"),
        h.p(&format!("{PRIMARY_OUT}/dir-link")),
    )
    .unwrap();
    std::os::unix::fs::symlink("/nowhere", h.p(&format!("{STATE}/dangling"))).unwrap();
    h.disable(&cfg).unwrap();
    assert!(!h.p("srv/portcullis/hostcare-data").exists());
    assert_eq!(fs::read(h.p("etc/important")).unwrap(), b"keep me");
    assert_eq!(fs::read(h.p("srv/elsewhere/file")).unwrap(), b"keep me too");
    assert!(!h.p(STATE).exists());
}

#[test]
fn disable_retries_enotempty_bounded() {
    // A writer adds a file once, at the first removal of <in>.
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    let in_host = PathBuf::from(format!("/{PRIMARY_IN}"));
    let in_dir = h.p(PRIMARY_IN);
    let once = Arc::new(Mutex::new(true));
    {
        let (in_host, in_dir, once) = (in_host.clone(), in_dir.clone(), once.clone());
        h.sys.on_fs(move |ev| {
            if *ev == FsEvent::Rmdir(&in_host)
                && std::mem::replace(&mut *once.lock().unwrap(), false)
            {
                fs::write(in_dir.join("running-ops.json"), "{}").unwrap();
            }
        });
    }
    h.disable(&cfg).unwrap();
    assert!(!h.p("srv/portcullis/hostcare-data").exists());
    assert_eq!(h.sys.sleeps(), 1);

    // One that keeps adding: exit 1 after 5 tries, prior.json kept.
    let h = Host::debian();
    h.enable(&cfg).unwrap();
    {
        let (in_host, in_dir) = (in_host.clone(), h.p(PRIMARY_IN));
        h.sys.on_fs(move |ev| {
            if *ev == FsEvent::Rmdir(&in_host) {
                fs::write(in_dir.join("running-ops.json"), "{}").unwrap();
            }
        });
    }
    let e = h.disable(&cfg).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let m = failed(e);
    assert!(
        m.starts_with(
            "disable stopped at step 6 (/srv/portcullis/hostcare-data/hub: still not empty)"
        ),
        "{m}"
    );
    assert!(m.contains("prior.json is kept"), "{m}");
    let rmdirs = h
        .sys
        .fs_events()
        .iter()
        .filter(|e| *e == &format!("rmdir {}", in_host.display()))
        .count();
    assert_eq!(rmdirs, 5);
    assert_eq!(h.sys.sleeps(), 4);
    assert!(h.p(&format!("{STATE}/prior.json")).is_file());
}

#[test]
fn disable_invalid_prior_names_field() {
    let h = Host::debian();
    let cfg = primary();
    h.write(APT_CONF, b"the admin's\n", 0o644);
    h.enable(&cfg).unwrap();
    let path = h.p(&format!("{STATE}/prior.json"));
    let good = fs::read_to_string(&path).unwrap();
    let (_, rest) = good.split_once("\"sha256\":\"").unwrap();
    let digest = rest.get(..64).unwrap();
    let bad = good.replace(digest, &"0".repeat(64));
    fs::write(&path, &bad).unwrap();
    let before = h.snapshot();
    let calls = h.calls().len();
    let m = failed(h.disable(&cfg).unwrap_err());
    assert_eq!(
        m,
        "prior.json is invalid (/etc/apt/apt.conf.d/52portcullis-hostcare: bad_sha256): fix /var/lib/portcullis-hostcare/prior.json by hand (or put back a copy of it), then run the disable again; nothing was changed"
    );
    assert_eq!(h.snapshot(), before);
    assert_eq!(h.calls().len(), calls);

    // Not JSON at all; a path outside what host care manages; a symlink.
    for (doc, want) in [
        ("{".to_owned(), "(prior.json: bad_json)"),
        (
            good.replace("/etc/apt/apt.conf.d/52portcullis-hostcare", "/etc/shadow"),
            "(/etc/shadow: bad_path)",
        ),
    ] {
        fs::write(&path, doc).unwrap();
        let m = failed(h.disable(&cfg).unwrap_err());
        assert!(m.contains(want), "{m}");
        assert!(path.is_file());
    }
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/nowhere", &path).unwrap();
    let m = failed(h.disable(&cfg).unwrap_err());
    assert!(m.contains("(prior.json: not a regular file)"), "{m}");
    assert!(fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn disable_removes_whole_state_dir() {
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    h.write(&format!("{STATE}/stray"), b"x", 0o600);
    h.write(&format!("{STATE}/sub/deeper"), b"y", 0o600);
    h.disable(&cfg).unwrap();
    assert!(!h.p(STATE).exists());
    assert!(h.p("var/lib").is_dir());
}

/// An enabled Debian host with the apt-daily-upgrade timer masked by hand
/// afterwards (so `disable` unmasks it).
fn enabled_masked() -> Host {
    let h = Host::debian();
    h.write(APT_CONF, b"// the admin's own drop-in\n", 0o644);
    h.enable(&primary()).unwrap();
    h.sim.lock().unwrap().units.insert(
        "apt-daily-upgrade.timer".to_owned(),
        ("masked".to_owned(), false),
    );
    h.write(&format!("{PRIMARY_IN}/settings.json"), b"{}", 0o640);
    h
}

#[test]
fn disable_partial_failure_reports_and_rerun_continues() {
    let clean = enabled_masked();
    clean.disable(&primary()).unwrap();
    let want = (clean.snapshot(), clean.units(), clean.installed());

    // Step 4: the first unmask fails.
    let h = enabled_masked();
    h.sim.lock().unwrap().fail_once = Some("unmask".to_owned());
    let m = failed(h.disable(&primary()).unwrap_err());
    assert_eq!(
        m,
        "disable stopped at step 4 (systemctl unmask apt-daily-upgrade.timer: exited 1): restored 2 of 2 files; left: units, packages, host.prom, /srv/portcullis/hostcare-data/hub, /srv/portcullis/hostcare-data/host, /srv/portcullis/hostcare-data, the state dir; prior.json is kept: fix the cause and run the disable again"
    );
    assert!(h.p(&format!("{STATE}/prior.json")).is_file());
    h.sys.clear_log();
    h.disable(&primary()).unwrap();
    assert!(
        !h.sys.fs_events().iter().any(|e| e.starts_with("write ")),
        "{:?}",
        h.sys.fs_events()
    );
    assert_eq!((h.snapshot(), h.units(), h.installed()), want);

    // Step 5: the package removal fails.
    let h = enabled_masked();
    h.sim.lock().unwrap().fail_remove = true;
    let m = failed(h.disable(&primary()).unwrap_err());
    assert!(
        m.starts_with("disable stopped at step 5 (removing unattended-upgrades: "),
        "{m}"
    );
    assert!(
        m.contains("restored 2 of 2 files; left: packages, host.prom,"),
        "{m}"
    );
    h.sim.lock().unwrap().fail_remove = false;
    h.sys.clear_log();
    h.disable(&primary()).unwrap();
    // The units were already back: only reads.
    assert!(h
        .calls()
        .iter()
        .filter(|c| c.starts_with("/usr/bin/systemctl"))
        .all(|c| c.contains(" is-enabled ") || c.contains(" is-active ")));
    assert_eq!((h.snapshot(), h.units(), h.installed()), want);

    // Step 6: ENOTEMPTY past the retries.
    let h = enabled_masked();
    let in_host = PathBuf::from(format!("/{PRIMARY_IN}"));
    let keep = Arc::new(Mutex::new(true));
    {
        let (in_host, in_dir, keep) = (in_host.clone(), h.p(PRIMARY_IN), keep.clone());
        h.sys.on_fs(move |ev| {
            if *ev == FsEvent::Rmdir(&in_host) && *keep.lock().unwrap() {
                fs::write(in_dir.join("running-ops.json"), "{}").unwrap();
            }
        });
    }
    let m = failed(h.disable(&primary()).unwrap_err());
    assert_eq!(
        m,
        "disable stopped at step 6 (/srv/portcullis/hostcare-data/hub: still not empty): restored 2 of 2 files; left: /srv/portcullis/hostcare-data/hub, /srv/portcullis/hostcare-data/host, /srv/portcullis/hostcare-data, the state dir; prior.json is kept: fix the cause and run the disable again"
    );
    *keep.lock().unwrap() = false;
    h.disable(&primary()).unwrap();
    assert_eq!((h.snapshot(), h.units(), h.installed()), want);
}

#[test]
fn disable_state_dir_last_prior_last_file() {
    let h = enabled_masked();
    h.write(
        "srv/portcullis/monitoring/textfile/host.prom",
        b"x 1\n",
        0o644,
    );
    h.sys.clear_log();
    h.disable(&primary()).unwrap();
    let ev = h.sys.fs_events();
    let pos = |line: &str| {
        ev.iter()
            .position(|e| e == line)
            .unwrap_or_else(|| panic!("{line} not in {ev:?}"))
    };
    let prom = pos("rm /srv/portcullis/monitoring/textfile/host.prom");
    let hub = pos("rmdir /srv/portcullis/hostcare-data/hub");
    let host = pos("rmdir /srv/portcullis/hostcare-data/host");
    let data = pos("rmdir /srv/portcullis/hostcare-data");
    let state = pos("rm /var/lib/portcullis-hostcare/state.json");
    let prior = pos("rm /var/lib/portcullis-hostcare/prior.json");
    let dir = pos("rmdir /var/lib/portcullis-hostcare");
    assert!(
        prom < hub && hub < host && host < data && data < state && state < prior && prior < dir
    );
    assert_eq!(ev.len(), dir + 1, "{ev:?}");
    assert_eq!(prior + 1, dir, "{ev:?}");

    // An ENOTEMPTY failure in <in>: prior.json stays.
    let h = enabled_masked();
    let in_host = PathBuf::from(format!("/{PRIMARY_IN}"));
    {
        let (in_host, in_dir) = (in_host.clone(), h.p(PRIMARY_IN));
        h.sys.on_fs(move |ev| {
            if *ev == FsEvent::Rmdir(&in_host) {
                fs::write(in_dir.join("x"), "{}").unwrap();
            }
        });
    }
    assert!(h.disable(&primary()).is_err());
    assert!(h.p(&format!("{STATE}/prior.json")).is_file());
    assert!(h.p(&format!("{STATE}/state.json")).is_file());
    assert!(!h
        .sys
        .fs_events()
        .iter()
        .any(|e| e.starts_with("rm /var/lib/portcullis-hostcare/")));
}

/// T11: `host.prom` is unlinked, never removed as a tree: a directory
/// there stops the disable at step 6 with what's in it kept.
#[test]
fn disable_host_prom_directory_refused() {
    let h = enabled_masked();
    // enable's first run wrote the real one.
    let _ = fs::remove_file(h.p("srv/portcullis/monitoring/textfile/host.prom"));
    h.write(
        "srv/portcullis/monitoring/textfile/host.prom/keep",
        b"x\n",
        0o644,
    );
    let e = failed(h.disable(&primary()).unwrap_err());
    assert!(e.contains("disable stopped at step 6"), "{e}");
    assert!(e.contains("host.prom"), "{e}");
    assert!(h
        .p("srv/portcullis/monitoring/textfile/host.prom/keep")
        .is_file());
    assert!(h.p(&format!("{STATE}/prior.json")).is_file());
}

#[test]
fn prior_document_round_trip_and_strict() {
    let h = Host::debian();
    h.write(APT_CONF, b"\x00binary\xff bytes\n", 0o600);
    h.enable(&primary()).unwrap();
    let bytes = fs::read(h.p(&format!("{STATE}/prior.json"))).unwrap();
    let p: Prior = decode(&bytes, now()).unwrap();
    assert_eq!(p.to_bytes().unwrap(), bytes);
    let b = p.files[0].before.as_ref().unwrap();
    assert_eq!(b.content, b"\x00binary\xff bytes\n");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with(r#"{"v":1,"taken_at":"2026-12-28T12:00:00Z","family":"debian","files":[{"path":"/etc/apt/apt.conf.d/52portcullis-hostcare","existed":true,"mode":384,"#), "{text}");
    assert!(text.contains(
        r#"{"path":"/etc/needrestart/conf.d/50-portcullis-hostcare.conf","existed":false}"#
    ));
    // existed: false carries nothing else; an unknown key is refused.
    let extra = text.replace(r#""existed":false}"#, r#""existed":false,"mode":420}"#);
    assert_eq!(
        decode::<Prior>(extra.as_bytes(), now()).unwrap_err().id(),
        "unknown_key"
    );
    let missing = text.replacen(r#""mode":384,"#, "", 1);
    assert_eq!(
        decode::<Prior>(missing.as_bytes(), now()).unwrap_err().id(),
        "missing_key"
    );
    let word = text.replace(r#""enabled":"disabled""#, r#""enabled":"masked-runtime""#);
    assert_eq!(
        decode::<Prior>(word.as_bytes(), now()).unwrap_err().id(),
        "bad_enabled"
    );
}

#[test]
fn enable_refuses_unrecordable_files_and_units() {
    let h = Host::debian();
    std::os::unix::fs::symlink(h.p("etc/os-release"), h.p(APT_CONF)).unwrap();
    let before = h.snapshot();
    let EnableError::Failed(m) = h.enable(&primary()).unwrap_err() else {
        panic!()
    };
    assert!(m.contains("is a symlink"), "{m}");
    assert_eq!(h.snapshot(), before);

    let h = Host::debian();
    h.sim.lock().unwrap().units.insert(
        "apt-daily.timer".to_owned(),
        ("enabled-runtime".to_owned(), true),
    );
    let before = h.snapshot();
    let EnableError::Failed(m) = h.enable(&primary()).unwrap_err() else {
        panic!()
    };
    assert!(m.contains("enabled-runtime"), "{m}");
    assert_eq!(h.snapshot(), before);
}

// ---- fix round 1 ----------------------------------------------------------------------

/// `disable`'s result and the notes it gave, also on a failure.
fn disable_notes(h: &Host, cfg: &Config) -> (Result<(), DisableError>, Vec<String>) {
    let mut notes = Vec::new();
    let r = run::disable(&h.sys, cfg, &mut notes);
    (r, notes)
}

fn enable_failed(e: EnableError) -> String {
    match e {
        EnableError::Failed(m) => m,
        other => panic!("{other:?}"),
    }
}

/// A `/proc/self/mountinfo` with the root mount and one more at `at` (a
/// host path below the fake root, escaped as the kernel does).
fn mountinfo(h: &Host, at: &str) -> String {
    let root = h.root.display();
    format!(
        "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
         36 22 8:1 /etc {root}{at} rw,relatime shared:9 - ext4 /dev/sda1 rw\n"
    )
}

#[test]
fn disable_refuses_a_mount_under_a_tree_or_the_state_dir() {
    for (at, named) in [
        (
            "/srv/portcullis/hostcare-data/hub/etc",
            "/srv/portcullis/hostcare-data/hub/etc",
        ),
        (
            "/srv/portcullis/hostcare-data/host",
            "/srv/portcullis/hostcare-data/host",
        ),
        (
            "/srv/portcullis/hostcare-data",
            "/srv/portcullis/hostcare-data",
        ),
        (
            "/var/lib/portcullis-hostcare/x",
            "/var/lib/portcullis-hostcare/x",
        ),
        // mountinfo's octal escapes (a space, a backslash).
        (
            "/srv/portcullis/hostcare-data/hub/my\\040disk\\134x",
            "/srv/portcullis/hostcare-data/hub/my disk\\x",
        ),
    ] {
        let h = Host::debian();
        let cfg = primary();
        h.enable(&cfg).unwrap();
        h.sys.set_mountinfo(Some(mountinfo(&h, at)));
        let before = h.snapshot();
        let units = h.units();
        h.sys.clear_log();
        let calls = h.calls().len();
        let e = h.disable(&cfg).unwrap_err();
        assert_eq!(e.exit_code(), 1);
        let m = failed(e);
        assert!(m.contains(named) && m.contains("mount"), "{at}: {m}");
        assert!(m.contains("nothing was changed"), "{m}");
        assert_eq!(h.snapshot(), before, "{at}");
        assert_eq!(h.units(), units);
        assert!(h.sys.fs_events().is_empty(), "{:?}", h.sys.fs_events());
        // Only queries ran (none, in fact: the check comes first).
        assert_eq!(h.calls().len(), calls, "{:?}", h.calls());
    }
    // A mount elsewhere (or at a parent) is fine.
    let h = Host::debian();
    h.enable(&primary()).unwrap();
    h.sys
        .set_mountinfo(Some(mountinfo(&h, "/srv/portcullis/monitoring")));
    h.disable(&primary()).unwrap();
    // mountinfo unreadable: refused (fail closed).
    let h = Host::debian();
    h.enable(&primary()).unwrap();
    h.sys.set_mountinfo(None);
    let before = h.snapshot();
    let m = failed(h.disable(&primary()).unwrap_err());
    assert!(m.contains("mountinfo"), "{m}");
    assert_eq!(h.snapshot(), before);
}

#[test]
fn shape_guard_good_shapes_pass() {
    for cfg in [primary(), worker(), kubernetes()] {
        let h = Host::debian();
        h.enable(&cfg).unwrap();
        h.disable(&cfg).unwrap();
    }
}

/// Configs whose paths aren't the shape §21.1/§21.2 give them.
fn bad_shapes() -> Vec<(Config, &'static str)> {
    let mut out = Vec::new();
    let p = primary();
    let mut c = p.clone();
    c.in_dir = "/srv/portcullis".to_owned();
    out.push((c, "/srv/portcullis"));
    let mut c = p.clone();
    c.in_dir = "/srv/portcullis/hostcare-data2/hub".to_owned();
    out.push((c, "/srv/portcullis/hostcare-data2/hub"));
    let mut c = p.clone();
    c.out_dir = "/srv/portcullis/hostcare-data2/host".to_owned();
    out.push((c, "/srv/portcullis/hostcare-data2/host"));
    let mut c = p.clone();
    c.in_dir = "/".to_owned();
    c.out_dir = "/".to_owned();
    out.push((c, "in_dir /"));
    let mut c = p.clone();
    c.textfile_dir = Some("/srv/portcullis/monitoring".to_owned());
    out.push((c, "/srv/portcullis/monitoring"));
    let mut c = p.clone();
    c.checkout = Some("/".to_owned());
    c.in_dir = "/hostcare-data/hub".to_owned();
    c.out_dir = "/hostcare-data/host".to_owned();
    c.textfile_dir = Some("/monitoring/textfile".to_owned());
    out.push((c, "checkout /"));
    let mut c = p;
    c.checkout = None;
    out.push((c, "checkout"));
    let w = worker();
    let mut c = w.clone();
    c.in_dir = "/srv/portcullis/worker-data".to_owned();
    c.out_dir = "/srv/portcullis/worker-data".to_owned();
    out.push((c, "/srv/portcullis/worker-data"));
    let mut c = w;
    c.out_dir = "/srv/portcullis/worker-data/other".to_owned();
    out.push((c, "/srv/portcullis/worker-data/other"));
    let k = kubernetes();
    let mut c = k.clone();
    c.in_dir = "/var/lib/portcullis/nodeagent".to_owned();
    c.out_dir = "/var/lib/portcullis/nodeagent".to_owned();
    out.push((c, "/var/lib/portcullis/nodeagent"));
    let mut c = k;
    c.out_dir = "/var/lib/portcullis".to_owned();
    out.push((c, "/var/lib/portcullis"));
    out
}

#[test]
fn shape_guard_refuses_enable_and_disable() {
    for (bad, named) in bad_shapes() {
        // enable: refused before anything changes.
        let h = Host::debian();
        let before = h.snapshot();
        let e = h.enable(&bad).unwrap_err();
        // C46 (m3): the config is invalid, exit 5.
        assert_eq!(e.exit_code(), 5, "{named}");
        let EnableError::Config(m) = e else {
            panic!("{named}: {e:?}")
        };
        assert!(
            m.contains(named) && m.contains("nothing was changed"),
            "{named}: {m}"
        );
        assert_eq!(h.snapshot(), before, "{named}");
        assert!(!h.p(STATE).exists());

        // disable (after a good enable): refused right after reading
        // prior.json, nothing changed.
        let good = match bad.carrier {
            hostcare::docs::Carrier::Primary => primary(),
            hostcare::docs::Carrier::Worker => worker(),
            hostcare::docs::Carrier::Kubernetes => kubernetes(),
        };
        h.enable(&good).unwrap();
        let before = h.snapshot();
        let units = h.units();
        h.sys.clear_log();
        let (r, notes) = disable_notes(&h, &bad);
        let e = r.unwrap_err();
        assert_eq!(e.exit_code(), 1);
        let m = failed(e);
        assert!(
            m.contains(named) && m.contains("nothing was changed"),
            "{named}: {m}"
        );
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(h.snapshot(), before, "{named}");
        assert_eq!(h.units(), units);
        assert!(h.sys.fs_events().is_empty());
        h.disable(&good).unwrap();
    }
}

/// One of the test user's groups other than its egid (`None`: only one).
fn other_group() -> Option<u32> {
    let egid = rustix::process::getegid().as_raw();
    if rustix::process::geteuid().is_root() {
        return Some(4321);
    }
    rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(|g| g.as_raw())
        .find(|g| *g != egid)
}

#[test]
fn disable_restores_the_exact_owner() {
    let Some(gid) = other_group() else {
        eprintln!("SKIP disable_restores_the_exact_owner: the test user has a single group");
        return;
    };
    let uid = if rustix::process::geteuid().is_root() {
        1234
    } else {
        rustix::process::geteuid().as_raw()
    };
    let h = Host::debian();
    h.write(APT_CONF, b"// the admin's own drop-in\n", 0o640);
    std::os::unix::fs::chown(h.p(APT_CONF), Some(uid), Some(gid)).unwrap();
    let before = without(h.snapshot(), "srv/portcullis/hostcare-data");
    h.enable(&primary()).unwrap();
    let m = fs::metadata(h.p(APT_CONF)).unwrap();
    assert_eq!((m.uid(), m.gid()), hostcare::sys::Sys::own_ids(&h.sys));
    let p = h.prior();
    let b = p.files[0].before.as_ref().unwrap();
    assert_eq!((b.uid, b.gid), (uid, gid));
    h.disable(&primary()).unwrap();
    let m = fs::metadata(h.p(APT_CONF)).unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o777), (uid, gid, 0o640));
    assert_eq!(h.snapshot(), before);
}

#[test]
fn disable_unit_recorded_disabled_now_static_gets_no_call() {
    for word in ["static", "indirect", "generated"] {
        let h = Host::debian();
        h.enable(&primary()).unwrap();
        h.sim.lock().unwrap().units.insert(
            "apt-daily-upgrade.timer".to_owned(),
            (word.to_owned(), false),
        );
        h.sys.clear_log();
        let calls = h.calls().len();
        h.disable(&primary()).unwrap();
        let unit_calls: Vec<String> = h.calls()[calls..]
            .iter()
            .filter(|c| c.contains("apt-daily-upgrade.timer") && !c.contains(" is-"))
            .cloned()
            .collect();
        assert!(unit_calls.is_empty(), "{word}: {unit_calls:?}");
    }
}

#[test]
fn enable_settings_refusal_says_why() {
    let h = Host::debian();
    h.enable(&primary()).unwrap();
    let mut s = settings();
    s.grace_days = 9;
    let before = h.snapshot();
    let m = enable_failed(run::enable(&h.sys, &primary(), Some(s)).unwrap_err());
    assert!(m.contains("seq_not_newer"), "{m}");
    assert!(
        m.contains("seq 3 is not newer than the stored seq 3"),
        "{m}"
    );
    assert_eq!(h.snapshot(), before);
}

#[test]
fn enable_refuses_a_foreign_prior() {
    let h = Host::debian();
    h.enable(&primary()).unwrap();
    let mut p = h.prior();
    p.files.push(hostcare::docs::PriorFile {
        path: "/etc/shadow".to_owned(),
        before: None,
    });
    fs::write(h.p(&format!("{STATE}/prior.json")), p.to_bytes().unwrap()).unwrap();
    let before = h.snapshot();
    h.sys.clear_log();
    let m = enable_failed(h.enable(&primary()).unwrap_err());
    assert!(m.contains("(/etc/shadow: bad_path)"), "{m}");
    assert!(m.contains("nothing was changed"), "{m}");
    assert_eq!(h.snapshot(), before);
    assert!(h.sys.fs_events().is_empty(), "{:?}", h.sys.fs_events());
}

#[test]
fn disable_failure_keeps_the_notes() {
    let mut sim = Sim::default();
    sim.installed
        .extend(["dnf5-plugin-automatic", "dnf5-plugins"].map(str::to_owned));
    sim.units.insert(
        "dnf5-automatic.timer".to_owned(),
        ("disabled".to_owned(), false),
    );
    let h = Host::new("fedora-44", sim);
    fs::write(h.p("usr/bin/dnf5"), "").unwrap();
    fs::create_dir_all(h.p("etc/dnf")).unwrap();
    h.enable(&primary()).unwrap();
    h.write("etc/dnf/automatic.conf.d/10-admin.conf", b"x\n", 0o644);
    // Step 4 fails (the timer's stop).
    h.sim.lock().unwrap().fail_once = Some("stop".to_owned());
    let (r, notes) = disable_notes(&h, &primary());
    let m = failed(r.unwrap_err());
    assert!(m.contains("step 4"), "{m}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("left /etc/dnf/automatic.conf.d")),
        "{notes:?}"
    );
}

#[test]
fn disable_enotempty_budget_is_shared_by_the_tree() {
    // <in>/sub refills three times, <in> always: 5 failures in all, 4
    // pauses (a per-directory budget would pause 3 + 4 times).
    let h = Host::debian();
    let cfg = primary();
    h.enable(&cfg).unwrap();
    fs::create_dir(h.p(&format!("{PRIMARY_IN}/sub"))).unwrap();
    let in_host = PathBuf::from(format!("/{PRIMARY_IN}"));
    let sub_host = in_host.join("sub");
    let in_dir = h.p(PRIMARY_IN);
    let left = Arc::new(Mutex::new(3_u32));
    {
        let (in_host, sub_host, in_dir, left) = (
            in_host.clone(),
            sub_host.clone(),
            in_dir.clone(),
            left.clone(),
        );
        h.sys.on_fs(move |ev| {
            if *ev == FsEvent::Rmdir(&sub_host) {
                let mut l = left.lock().unwrap();
                if *l > 0 {
                    *l -= 1;
                    fs::write(in_dir.join("sub/x"), "1").unwrap();
                }
            } else if *ev == FsEvent::Rmdir(&in_host) {
                fs::write(in_dir.join("y"), "1").unwrap();
            }
        });
    }
    let m = failed(h.disable(&cfg).unwrap_err());
    assert!(m.contains("still not empty"), "{m}");
    assert_eq!(h.sys.sleeps(), 4);
}

#[test]
fn second_enable_failure_keeps_the_first_record_and_says_what_is_left() {
    let h = Host::debian();
    h.enable(&primary()).unwrap();
    let first = fs::read(h.p(&format!("{STATE}/prior.json"))).unwrap();
    h.sim.lock().unwrap().fail_once = Some("enable".to_owned());
    let e = h.enable(&primary()).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let m = enable_failed(e);
    assert!(m.contains("step 6"), "{m}");
    assert!(m.contains("nothing was rolled back"), "{m}");
    assert!(m.contains("left:"), "{m}");
    assert!(m.contains("first record"), "{m}");
    assert_eq!(
        fs::read(h.p(&format!("{STATE}/prior.json"))).unwrap(),
        first
    );
}
