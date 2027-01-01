//! Debian and Ubuntu: unattended-upgrades and needrestart.
//!
//! Paths checked on the fixture images (2026-12-28, `debian:12`, `debian:13`,
//! `ubuntu:24.04`, `ubuntu:26.04`): `/usr/bin/apt-get`, `/usr/bin/dpkg-query`,
//! `/usr/sbin/needrestart` (package needrestart), `/usr/bin/systemctl`
//! (Debian 12's package lists `/bin/systemctl`; merged `/usr` makes it the
//! same file).
//!
//! The managed files are drop-ins: `52portcullis-hostcare` sorts after the
//! distribution's `20auto-upgrades` and `50unattended-upgrades` (a later
//! file wins for a scalar; a list is cleared with `#clear` first). Ubuntu's
//! `50unattended-upgrades` uses `Allowed-Origins` and Debian's
//! `Origins-Pattern`; unattended-upgrades allows a package matching either
//! list, so both are cleared and only `Origins-Pattern` is set. The
//! blacklist is appended to (an admin's own entries stay).

use std::path::Path;
use std::time::Duration;

use crate::adapter::{
    self, allowed_names, count, held_names, push_held, push_reason, run_ok, runtime_name, text,
    Adapter, AdapterError, AutoRun, AutoServices, Kernel, ManagedFile, Pending, RebootFacts,
    Result, Tool, INSTALL_TIMEOUT, LIST_CAP, MAX_SERVICES, QUERY_TIMEOUT, RUNTIME_PACKAGES,
};
use crate::docs::{Held, RebootReason, Settings, Updates};
use crate::exec::Cmd;
use crate::safefs::{self, FsError, Probe};
use crate::sys::Sys;

const APT_GET: &str = "/usr/bin/apt-get";
const APT_CONFIG: &str = "/usr/bin/apt-config";
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const NEEDRESTART: &str = "/usr/sbin/needrestart";

/// dpkg-query's format: name, version, status (`\t` / `\n` are dpkg's
/// escapes, not Rust's).
const DPKG_FMT: &str = r"-f=${Package}\t${Version}\t${Status}\n";
/// apt waits this long for the dpkg lock before failing.
const LOCK_WAIT: &str = "DPkg::Lock::Timeout=300";

/// The tooling `enable` installs.
const TOOLING: &[&str] = &["unattended-upgrades", "needrestart"];

const APT_CONF: &str = "/etc/apt/apt.conf.d/52portcullis-hostcare";
const NEEDRESTART_CONF: &str = "/etc/needrestart/conf.d/50-portcullis-hostcare.conf";

/// The automatic tool's service: `apt-daily-upgrade.timer` runs it, and
/// unattended-upgrades runs inside it. [`AutoRun::ok`] is this service's
/// result only (informational): `apt-daily.service`'s list refresh and
/// unattended-upgrades' own per-package outcome aren't in it.
const AUTO_SERVICE: &str = "apt-daily-upgrade.service";

/// Debian's security archive only.
const DEBIAN_SECURITY: &[&str] =
    &["origin=Debian,codename=${distro_codename}-security,label=Debian-Security"];
/// Debian's own default (`50unattended-upgrades` in Debian 12 and 13), plus
/// the stable updates.
const DEBIAN_ALL: &[&str] = &[
    "origin=Debian,codename=${distro_codename},label=Debian",
    "origin=Debian,codename=${distro_codename},label=Debian-Security",
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
    "origin=Debian,codename=${distro_codename}-updates",
];
/// Ubuntu's security pocket and the ESM security archives.
const UBUNTU_SECURITY: &[&str] = &[
    "origin=Ubuntu,archive=${distro_codename}-security",
    "origin=UbuntuESMApps,archive=${distro_codename}-apps-security",
    "origin=UbuntuESM,archive=${distro_codename}-infra-security",
];
/// Ubuntu's own default (`Allowed-Origins` in 24.04 and 26.04, as
/// patterns), plus `-updates`.
const UBUNTU_ALL: &[&str] = &[
    "origin=Ubuntu,archive=${distro_codename}",
    "origin=Ubuntu,archive=${distro_codename}-security",
    "origin=UbuntuESMApps,archive=${distro_codename}-apps-security",
    "origin=UbuntuESM,archive=${distro_codename}-infra-security",
    "origin=Ubuntu,archive=${distro_codename}-updates",
];

/// The apt adapter.
#[derive(Debug, Clone, Copy)]
pub struct Apt {
    ubuntu: bool,
}

impl Apt {
    /// Debian (`ubuntu` false) or Ubuntu.
    pub fn new(ubuntu: bool) -> Apt {
        Apt { ubuntu }
    }

    /// The `Origins-Pattern` list for the settings.
    fn patterns(self, s: &Settings) -> &'static [&'static str] {
        match (self.ubuntu, s.updates) {
            (false, Updates::Security) => DEBIAN_SECURITY,
            (false, Updates::All) => DEBIAN_ALL,
            (true, Updates::Security) => UBUNTU_SECURITY,
            (true, Updates::All) => UBUNTU_ALL,
        }
    }
}

/// The keys of `52portcullis-hostcare` whose effective value in
/// `apt-config dump` (`<key> "<value>";`, a list as `<key> "";` then
/// `<key>:: "<item>";` lines) isn't the one it writes: a later
/// `apt.conf.d` file overrides it. A line of these keys that doesn't
/// parse is an error.
fn overridden(dump: &str, patterns: &[&str]) -> Result<Vec<String>> {
    const SCALARS: &[(&str, &str)] = &[
        ("APT::Periodic::Update-Package-Lists", "1"),
        ("APT::Periodic::Unattended-Upgrade", "1"),
        ("Unattended-Upgrade::Automatic-Reboot", "false"),
        ("Unattended-Upgrade::Remove-Unused-Kernel-Packages", "false"),
    ];
    const ORIGINS: &str = "Unattended-Upgrade::Origins-Pattern";
    const ALLOWED: &str = "Unattended-Upgrade::Allowed-Origins";
    const BLACKLIST: &str = "Unattended-Upgrade::Package-Blacklist";
    const ENABLE: &str = "APT::Periodic::Enable";
    let mut scalars: Vec<(&str, &str)> = Vec::new();
    let mut lists: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in dump.lines() {
        if !(line.starts_with("APT::Periodic::") || line.starts_with("Unattended-Upgrade::")) {
            continue;
        }
        let (key, rest) = line
            .split_once(' ')
            .ok_or(AdapterError::Parse("apt-config line"))?;
        let value = rest
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix("\";"))
            .ok_or(AdapterError::Parse("apt-config value"))?;
        match key.strip_suffix("::") {
            Some(list) => match lists.iter_mut().find(|(k, _)| *k == list) {
                Some((_, items)) => items.push(value),
                None => lists.push((list, vec![value])),
            },
            None => {
                scalars.retain(|(k, _)| *k != key);
                scalars.push((key, value));
            }
        }
    }
    let scalar = |k: &str| scalars.iter().find(|(s, _)| *s == k).map(|(_, v)| *v);
    let list = |k: &str| -> Vec<&str> {
        lists
            .iter()
            .find(|(s, _)| *s == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let mut bad = Vec::new();
    for (k, want) in SCALARS {
        if scalar(k) != Some(*want) {
            bad.push((*k).to_owned());
        }
    }
    if scalar(ENABLE).is_some_and(|v| v != "1") {
        bad.push(ENABLE.to_owned());
    }
    let mut have = list(ORIGINS);
    have.sort_unstable();
    let mut want: Vec<&str> = patterns.to_vec();
    want.sort_unstable();
    if have != want {
        bad.push(ORIGINS.to_owned());
    }
    if !list(ALLOWED).is_empty() {
        bad.push(ALLOWED.to_owned());
    }
    let blacklist = list(BLACKLIST);
    if RUNTIME_PACKAGES
        .iter()
        .any(|p| !blacklist.contains(&blacklist_entry(p).as_str()))
    {
        bad.push(BLACKLIST.to_owned());
    }
    Ok(bad)
}

/// `apt.conf.d`, where host care's drop-in is.
const APT_CONF_DIR: &str = "/etc/apt/apt.conf.d";
/// apt's main file, read after `apt.conf.d`.
const APT_MAIN: &str = "/etc/apt/apt.conf";
/// The most of one configuration file searched for a key.
const CONF_SCAN_CAP: usize = 256 * 1024;

/// An overridden key with the file that sets it (ruling C28): the last
/// file apt reads that names the key (case-insensitively), among those
/// it reads after host care's drop-in (for `APT::Periodic::Enable`,
/// which host care doesn't write, any file). apt also reads nested
/// `A { B "v"; };` blocks, which this search doesn't see: then the key
/// alone, "set in a later apt.conf.d file". Never an error: the refusal
/// stands either way.
fn name_file(sys: &dyn Sys, key: &str) -> String {
    let ours = Path::new(APT_CONF)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let any = key == "APT::Periodic::Enable";
    let needle = key.to_ascii_lowercase();
    let holds = |dir: &safefs::Dir, name: &str| {
        safefs::read_regular(dir, name, CONF_SCAN_CAP).is_ok_and(|(b, _)| {
            String::from_utf8_lossy(&b)
                .to_ascii_lowercase()
                .contains(&needle)
        })
    };
    let mut found: Option<String> = None;
    if let Ok(dir) = safefs::open_dir(sys, Path::new(APT_CONF_DIR)) {
        let mut names = safefs::list_utf8(&dir).unwrap_or_default();
        names.sort_unstable();
        for n in names {
            if (any || n.as_str() > ours) && n != ours && holds(&dir, &n) {
                found = Some(format!("{APT_CONF_DIR}/{n}"));
            }
        }
    }
    if let Ok(dir) = safefs::open_dir(sys, Path::new("/etc/apt")) {
        if holds(&dir, "apt.conf") {
            found = Some(APT_MAIN.to_owned());
        }
    }
    match found {
        Some(f) => format!("{key} (in {f})"),
        None => format!("{key} (set in a later apt.conf.d file)"),
    }
}

/// A runtime package's `Package-Blacklist` entry: an anchored Python
/// regex; `[.]` rather than `\.` (apt's parser and the regex would both
/// read a backslash).
fn blacklist_entry(p: &str) -> String {
    format!("^{}$", p.replace('.', "[.]"))
}

/// An apt / dpkg command: `DEBIAN_FRONTEND=noninteractive`.
fn apt(prog: &'static str) -> Cmd {
    Cmd::new(prog).env("DEBIAN_FRONTEND", "noninteractive")
}

/// `apt-get install|purge …` with the given leading arguments.
fn apt_get(args: &[&str], pkgs: &[&'static str]) -> Cmd {
    apt(APT_GET)
        .args(args.iter().copied())
        .args(pkgs.iter().copied())
        .timeout(INSTALL_TIMEOUT)
}

/// `--no-remove`: apt aborts rather than remove any package to resolve
/// the install.
const INSTALL_ARGS: &[&str] = &[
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
    LOCK_WAIT,
];

/// The held runtime packages by name (the newest candidate; not
/// `--only-upgrade`, which silently skips a package it can't upgrade: the
/// pending check afterwards catches any left).
const UPGRADE_ARGS: &[&str] = &[
    "install",
    "-y",
    "-q",
    "--no-remove",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    LOCK_WAIT,
];

impl Adapter for Apt {
    fn tool(&self) -> Tool {
        Tool::UnattendedUpgrades
    }

    fn tooling(&self) -> &'static [&'static str] {
        TOOLING
    }

    fn missing_packages(&self, sys: &dyn Sys) -> Result<Vec<&'static str>> {
        let cmd = apt(DPKG_QUERY)
            .args(["-W", DPKG_FMT])
            .args(TOOLING.iter().copied())
            .timeout(QUERY_TIMEOUT);
        // Exit 1: a name dpkg has never heard of (it lists the others).
        let out = run_ok(sys, &cmd, &[0, 1])?;
        let rows = dpkg_rows(text(&out)?)?;
        Ok(TOOLING
            .iter()
            .copied()
            .filter(|p| !rows.iter().any(|r| r.name == *p && r.installed))
            .collect())
    }

    fn install(&self, sys: &dyn Sys, pkgs: &[&str]) -> Result<()> {
        let names = allowed_names(pkgs, TOOLING)?;
        if names.is_empty() {
            return Ok(());
        }
        run_ok(sys, &apt_get(INSTALL_ARGS, &names), &[0]).map(drop)
    }

    fn remove(&self, sys: &dyn Sys, pkgs: &[String]) -> Result<()> {
        let names = allowed_names(pkgs, TOOLING)?;
        if names.is_empty() {
            return Ok(());
        }
        // The dry run first: apt also removes what depends on them.
        let dry = apt(APT_GET)
            .args(["-s", "-o", "Debug::NoLocking=1", "purge"])
            .args(names.iter().copied())
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &dry, &[0])?;
        only_named_removed(text(&out)?, &names)?;
        let args = ["purge", "-y", "-q", "-o", LOCK_WAIT];
        run_ok(sys, &apt_get(&args, &names), &[0]).map(drop)
    }

    fn managed_files(&self) -> Vec<ManagedFile> {
        let apt_conf: fn(&Settings) -> Vec<u8> = if self.ubuntu {
            apt_conf_ubuntu
        } else {
            apt_conf_debian
        };
        vec![
            ManagedFile {
                path: APT_CONF,
                content: apt_conf,
            },
            ManagedFile {
                path: NEEDRESTART_CONF,
                content: needrestart_conf,
            },
        ]
    }

    fn units(&self) -> Vec<&'static str> {
        vec!["apt-daily.timer", "apt-daily-upgrade.timer"]
    }

    fn auto_services(&self) -> AutoServices {
        AutoServices {
            run: "an apt run",
            units: vec!["apt-daily.service", AUTO_SERVICE],
        }
    }

    fn config_overrides(&self, _: &dyn Sys) -> Result<Vec<String>> {
        // apt.conf.d is read in order too, but stock hosts have later
        // files (`70debconf`, `99update-notifier`, …) that don't touch
        // these keys; telling them apart would need apt's own parser.
        Ok(Vec::new())
    }

    fn effective_overrides(&self, sys: &dyn Sys, s: &Settings) -> Result<Vec<String>> {
        let cmd = apt(APT_CONFIG)
            .arg("dump")
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &cmd, &[0])?;
        let keys = overridden(text(&out)?, self.patterns(s))?;
        Ok(keys.iter().map(|k| name_file(sys, k)).collect())
    }

    fn pending(&self, sys: &dyn Sys) -> Result<Pending> {
        // A simulation takes no lock (Debug::NoLocking): a running
        // apt-daily can't block it, only its timeout can end it.
        let cmd = apt(APT_GET)
            .args(["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"])
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &cmd, &[0])?;
        parse_simulation(text(&out)?)
    }

    fn reboot_facts(&self, sys: &dyn Sys) -> Result<RebootFacts> {
        let running = adapter::running_kernel(sys)?;
        let kernels = self.kernels(sys)?;
        let newest = adapter::newest_kernel(&running, &kernels);
        let mut reasons = Vec::new();
        if adapter::kernel_mismatch(&running, &kernels) {
            push_reason(&mut reasons, RebootReason::Kernel);
        }
        let mut since_hint = None;
        if let Some(mtime) = adapter::reboot_required(sys)? {
            push_reason(&mut reasons, RebootReason::RebootRequiredFile);
            since_hint = mtime;
        }
        let services = needrestart_services(sys)?;
        if !services.is_empty() {
            push_reason(&mut reasons, RebootReason::Services);
        }
        Ok(RebootFacts {
            reasons,
            services,
            running_kernel: running,
            newest_kernel: newest,
            since_hint,
        })
    }

    fn kernels(&self, sys: &dyn Sys) -> Result<Vec<Kernel>> {
        let cmd = apt(DPKG_QUERY)
            .args(["-W", DPKG_FMT, "linux-image-*"])
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        // Exit 1: no package matches (no kernel at all, a container).
        let out = run_ok(sys, &cmd, &[0, 1])?;
        kernels_from(sys, &dpkg_rows(text(&out)?)?)
    }

    fn auto_last_run(&self, sys: &dyn Sys) -> Result<AutoRun> {
        adapter::auto_last_run(sys, AUTO_SERVICE)
    }

    fn install_runtime(&self, sys: &dyn Sys, held: &[Held]) -> Result<()> {
        let names = held_names(held)?;
        if names.is_empty() {
            return Ok(());
        }
        run_ok(sys, &apt_get(UPGRADE_ARGS, &names), &[0])?;
        adapter::still_pending(&self.pending(sys)?, &names)
    }

    fn clean_cache(&self, sys: &dyn Sys) -> Result<u64> {
        let cmd = apt(APT_GET)
            .args(["-q", "-o", LOCK_WAIT, "clean"])
            .timeout(QUERY_TIMEOUT);
        adapter::clean_and_measure(sys, &cmd)
    }

    fn remove_kernels(&self, sys: &dyn Sys, k: &[Kernel]) -> Result<u32> {
        if k.is_empty() {
            return Ok(0);
        }
        let running = adapter::running_kernel(sys)?;
        let fresh = self.kernels(sys)?;
        let gone = adapter::checked_removal(&fresh, &running, k)?;
        let names = kernel_packages(sys, &gone)?;
        // The dry run first: apt would also remove what depends on them.
        let dry = apt(APT_GET)
            .args(["-s", "-o", "Debug::NoLocking=1", "purge"])
            .args(names.iter())
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &dry, &[0])?;
        only_named_removed(text(&out)?, &names)?;
        let purge = apt(APT_GET)
            .args(["purge", "-y", "-q", "-o", LOCK_WAIT])
            .args(names.iter())
            .timeout(INSTALL_TIMEOUT);
        run_ok(sys, &purge, &[0])?;
        count(gone.len())
    }
}

/// The exact installed packages of `kernels`: their images (as listed by
/// [`Adapter::kernels`]) and, when installed, Ubuntu's
/// `linux-modules-<release>` and `linux-modules-extra-<release>` (asked by
/// exact name: dpkg-query exits 1 for a name it doesn't know).
fn kernel_packages(sys: &dyn Sys, kernels: &[Kernel]) -> Result<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    let mut modules: Vec<String> = Vec::new();
    for k in kernels {
        if !adapter::is_version(&k.version) {
            return Err(AdapterError::Parse("kernel release"));
        }
        for p in &k.packages {
            let image = [
                format!("linux-image-{}", k.version),
                format!("linux-image-unsigned-{}", k.version),
                format!("linux-image-{}-unsigned", k.version),
            ]
            .contains(p);
            if !image || !adapter::is_package_name(p) {
                return Err(AdapterError::BadPackage(p.clone()));
            }
            names.push(p.clone());
        }
        modules.push(format!("linux-modules-{}", k.version));
        modules.push(format!("linux-modules-extra-{}", k.version));
    }
    if names.is_empty() {
        return Ok(names);
    }
    let cmd = apt(DPKG_QUERY)
        .args(["-W", DPKG_FMT])
        .args(modules.iter())
        .timeout(QUERY_TIMEOUT)
        .out_cap(LIST_CAP);
    let out = run_ok(sys, &cmd, &[0, 1])?;
    for r in dpkg_rows(text(&out)?)?.iter().filter(|r| r.installed) {
        if !modules.iter().any(|m| m == r.name) {
            return Err(AdapterError::Parse("dpkg-query row not asked for"));
        }
        if !names.iter().any(|n| n == r.name) {
            names.push(r.name.to_owned());
        }
    }
    Ok(names)
}

// ---- parsing ---------------------------------------------------------------------

/// `apt-get -s dist-upgrade`'s `Inst` lines:
/// `Inst <name> [<old>] (<candidate> <origin>[, <origin>…] [<arch>]) […]`.
/// An origin ending in `-security` (`Debian-Security:13/stable-security`,
/// `Ubuntu:24.04/noble-security`, `UbuntuESM:24.04/noble-infra-security`)
/// makes it a security update. Runtime packages are held, never counted.
fn parse_simulation(t: &str) -> Result<Pending> {
    let mut seen: Vec<&str> = Vec::new();
    let (mut security, mut other) = (0usize, 0usize);
    let mut held = Vec::new();
    for line in t.lines() {
        let Some(rest) = line.strip_prefix("Inst ") else {
            continue;
        };
        // `name` or `name:arch` (multiarch); counted once per name:arch.
        let full = rest.split(' ').next().unwrap_or_default();
        let name = package_of(full).ok_or(AdapterError::Parse("Inst package name"))?;
        let inner = rest
            .split_once('(')
            .and_then(|(_, r)| r.split_once(')'))
            .map(|(i, _)| i)
            .ok_or(AdapterError::Parse("Inst line"))?;
        let (candidate, origins) = inner
            .split_once(' ')
            .ok_or(AdapterError::Parse("Inst candidate"))?;
        if seen.contains(&full) {
            continue;
        }
        seen.push(full);
        if let Some(rt) = runtime_name(name) {
            push_held(&mut held, rt, candidate)?;
            continue;
        }
        // Drop the trailing ` [arch]`.
        let origins = origins.rsplit_once(" [").map_or(origins, |(o, _)| o);
        if origins.split(", ").any(|o| o.trim().ends_with("-security")) {
            security = security.saturating_add(1);
        } else {
            other = other.saturating_add(1);
        }
    }
    Ok(Pending {
        security: count(security)?,
        other: count(other)?,
        held,
    })
}

/// The package of `name[:arch]` (apt's multiarch form), checked: the
/// name a package name, the arch `[a-z0-9-]+`.
fn package_of(full: &str) -> Option<&str> {
    let (name, arch) = match full.split_once(':') {
        Some((n, a)) => (n, Some(a)),
        None => (full, None),
    };
    let arch_ok = arch.is_none_or(|a| {
        !a.is_empty()
            && a.len() <= 32
            && a.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    });
    (arch_ok && adapter::is_package_name(name)).then_some(name)
}

/// A removal's dry run (`Purg` / `Remv` lines): every package it would
/// remove must be one of `names`.
fn only_named_removed<S: AsRef<str>>(t: &str, names: &[S]) -> Result<()> {
    for line in t.lines() {
        let Some(rest) = line
            .strip_prefix("Purg ")
            .or_else(|| line.strip_prefix("Remv "))
        else {
            continue;
        };
        let full = rest.split(' ').next().unwrap_or_default();
        let name = package_of(full).ok_or(AdapterError::Parse("removal package name"))?;
        if !names.iter().any(|n| n.as_ref() == name) {
            return Err(AdapterError::WouldRemove(name.to_owned()));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct DpkgRow<'a> {
    name: &'a str,
    version: &'a str,
    installed: bool,
}

/// dpkg-query rows `name\tversion\tstatus`; installed = status
/// `<want> ok installed` (`install`, `hold`).
fn dpkg_rows(t: &str) -> Result<Vec<DpkgRow<'_>>> {
    t.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut it = l.split('\t');
            let (Some(name), Some(version), Some(status), None) =
                (it.next(), it.next(), it.next(), it.next())
            else {
                return Err(AdapterError::Parse("dpkg-query row"));
            };
            if !adapter::is_package_name(name) {
                return Err(AdapterError::Parse("dpkg-query package name"));
            }
            let installed = status.ends_with(" ok installed");
            if installed && !adapter::is_version(version) {
                return Err(AdapterError::Parse("dpkg-query version"));
            }
            Ok(DpkgRow {
                name,
                version,
                installed,
            })
        })
        .collect()
}

/// Installed `linux-image-<release>` and `linux-image-unsigned-<release>` /
/// `linux-image-<release>-unsigned` packages grouped by release, oldest
/// first by dpkg's rule on the package version. No kernel: meta packages
/// (`linux-image-amd64`, `linux-image-generic`: no digit after the
/// prefix), config-files leftovers, debug symbols (`-dbg`, `-dbgsym`), and
/// a release with neither `/boot/vmlinuz-<release>` nor
/// `/usr/lib/modules/<release>` (`/lib` is a symlink to it on merged
/// `/usr`, and the walk follows none).
fn kernels_from(sys: &dyn Sys, rows: &[DpkgRow<'_>]) -> Result<Vec<Kernel>> {
    let mut found: Vec<(adapter::DebVersion<'_>, Kernel)> = Vec::new();
    for r in rows.iter().filter(|r| r.installed) {
        let Some(rest) = r.name.strip_prefix("linux-image-") else {
            continue;
        };
        if rest.ends_with("-dbg") || rest.ends_with("-dbgsym") {
            continue;
        }
        let rest = rest.strip_prefix("unsigned-").unwrap_or(rest);
        let release = rest.strip_suffix("-unsigned").unwrap_or(rest);
        if !release.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        if !adapter::is_version(release) {
            return Err(AdapterError::Parse("kernel release"));
        }
        let version = adapter::deb_split(r.version)?;
        match found.iter_mut().find(|(_, k)| k.version == release) {
            Some((_, k)) => k.packages.push(r.name.to_owned()),
            None => {
                if !kernel_files(sys, release)? {
                    continue;
                }
                found.push((
                    version,
                    Kernel {
                        version: release.to_owned(),
                        flavour: adapter::deb_flavour(release),
                        packages: vec![r.name.to_owned()],
                    },
                ));
            }
        }
    }
    found.sort_by(|(a, ka), (b, kb)| a.cmp_with(b).then_with(|| ka.version.cmp(&kb.version)));
    Ok(found.into_iter().map(|(_, k)| k).collect())
}

/// Whether `/boot/vmlinuz-<release>` or `/usr/lib/modules/<release>`
/// exists (a symlink counts, never followed). A directory that is missing
/// is "no"; any other failure is an `Err`.
fn kernel_files(sys: &dyn Sys, release: &str) -> Result<bool> {
    for (dir, name) in [
        ("/boot", format!("vmlinuz-{release}")),
        ("/usr/lib/modules", release.to_owned()),
    ] {
        let d = match safefs::open_dir(sys, Path::new(dir)) {
            Ok(d) => d,
            Err(FsError::Missing) => continue,
            Err(e) => return Err(AdapterError::Fs(format!("{dir}: {e}"))),
        };
        match safefs::probe(&d, &name) {
            Ok(Probe::Absent) => {}
            Ok(Probe::Present(_)) => return Ok(true),
            Err(e) => return Err(AdapterError::Fs(format!("{dir}/{name}: {e}"))),
        }
    }
    Ok(false)
}

/// `needrestart -b -r l` (list only): the `NEEDRESTART-SVC` units. Every
/// line must be `NEEDRESTART-<KEY>: <value>`; keys it doesn't use
/// (VER, KCUR, KEXP, KSTA, UCSTA, …) are ignored.
fn needrestart_services(sys: &dyn Sys) -> Result<Vec<String>> {
    let cmd = apt(NEEDRESTART)
        .args(["-b", "-r", "l"])
        .timeout(Duration::from_secs(300));
    let out = run_ok(sys, &cmd, &[0])?;
    let mut services: Vec<String> = Vec::new();
    for line in text(&out)?.lines().filter(|l| !l.is_empty()) {
        let (key, value) = line
            .strip_prefix("NEEDRESTART-")
            .and_then(|l| l.split_once(':'))
            .ok_or(AdapterError::Parse("needrestart line"))?;
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_uppercase()) {
            return Err(AdapterError::Parse("needrestart key"));
        }
        if key != "SVC" {
            continue;
        }
        let unit = value.trim();
        if !adapter::is_unit_name(unit) {
            return Err(AdapterError::Parse("needrestart service"));
        }
        if services.len() < MAX_SERVICES && !services.iter().any(|s| s == unit) {
            services.push(unit.to_owned());
        }
    }
    Ok(services)
}

// ---- managed files ------------------------------------------------------------

const APT_HEADER: &str =
    "// Managed by Portcullis host care: written by hostcare enable and at every
// settings change, removed by hostcare disable. Do not edit by hand.
";

fn apt_conf_debian(s: &Settings) -> Vec<u8> {
    apt_conf(match s.updates {
        Updates::Security => DEBIAN_SECURITY,
        Updates::All => DEBIAN_ALL,
    })
}

fn apt_conf_ubuntu(s: &Settings) -> Vec<u8> {
    apt_conf(match s.updates {
        Updates::Security => UBUNTU_SECURITY,
        Updates::All => UBUNTU_ALL,
    })
}

fn apt_conf(patterns: &[&str]) -> Vec<u8> {
    let mut t = String::from(APT_HEADER);
    t.push_str("APT::Periodic::Update-Package-Lists \"1\";\n");
    t.push_str("APT::Periodic::Unattended-Upgrade \"1\";\n");
    t.push_str("#clear Unattended-Upgrade::Origins-Pattern;\n");
    t.push_str("#clear Unattended-Upgrade::Allowed-Origins;\n");
    t.push_str("Unattended-Upgrade::Origins-Pattern {\n");
    for p in patterns {
        t.push_str("        \"");
        t.push_str(p);
        t.push_str("\";\n");
    }
    t.push_str("};\n");
    t.push_str("Unattended-Upgrade::Package-Blacklist {\n");
    for p in RUNTIME_PACKAGES {
        t.push_str("        \"");
        t.push_str(&blacklist_entry(p));
        t.push_str("\";\n");
    }
    t.push_str("};\n");
    t.push_str("Unattended-Upgrade::Automatic-Reboot \"false\";\n");
    // hostcare removes old kernels itself (§21.12 safe fixes).
    t.push_str("Unattended-Upgrade::Remove-Unused-Kernel-Packages \"false\";\n");
    t.into_bytes()
}

fn needrestart_conf(_: &Settings) -> Vec<u8> {
    b"# Managed by Portcullis host care: written by hostcare enable, removed by
# hostcare disable. Do not edit by hand.
# List the services that need a restart, never restart them (host care
# reboots in the maintenance window), and no kernel hints.
$nrconf{restart} = 'l';
$nrconf{kernelhints} = 0;
"
    .to_vec()
}
