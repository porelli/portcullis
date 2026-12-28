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

use std::time::Duration;

use crate::adapter::{
    self, allowed_names, count, held_names, push_held, push_reason, run_ok, runtime_name, text,
    Adapter, AdapterError, AutoRun, Kernel, ManagedFile, Pending, RebootFacts, Result, Tool,
    INSTALL_TIMEOUT, LIST_CAP, MAX_SERVICES, QUERY_TIMEOUT, RUNTIME_PACKAGES,
};
use crate::docs::{Held, RebootReason, Settings, Updates};
use crate::exec::Cmd;
use crate::sys::Sys;

const APT_GET: &str = "/usr/bin/apt-get";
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
/// unattended-upgrades runs inside it.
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

const INSTALL_ARGS: &[&str] = &[
    "install",
    "-y",
    "-q",
    "--no-install-recommends",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    LOCK_WAIT,
];

const UPGRADE_ARGS: &[&str] = &[
    "install",
    "-y",
    "-q",
    "--only-upgrade",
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
        let newest = kernels.last().map(|k| k.version.clone());
        let mut reasons = Vec::new();
        if newest.as_ref().is_some_and(|n| *n != running) {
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
        kernels_from(&dpkg_rows(text(&out)?)?)
    }

    fn auto_last_run(&self, sys: &dyn Sys) -> Result<AutoRun> {
        adapter::auto_last_run(sys, AUTO_SERVICE)
    }

    fn install_runtime(&self, sys: &dyn Sys, held: &[Held]) -> Result<()> {
        let names = held_names(held)?;
        if names.is_empty() {
            return Ok(());
        }
        run_ok(sys, &apt_get(UPGRADE_ARGS, &names), &[0]).map(drop)
    }

    fn clean_cache(&self, sys: &dyn Sys) -> Result<u64> {
        let cmd = apt(APT_GET)
            .args(["-q", "-o", LOCK_WAIT, "clean"])
            .timeout(QUERY_TIMEOUT);
        adapter::clean_and_measure(sys, &cmd)
    }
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
        let name = rest
            .split(' ')
            .next()
            .filter(|n| adapter::is_package_name(n))
            .ok_or(AdapterError::Parse("Inst package name"))?;
        let inner = rest
            .split_once('(')
            .and_then(|(_, r)| r.split_once(')'))
            .map(|(i, _)| i)
            .ok_or(AdapterError::Parse("Inst line"))?;
        let (candidate, origins) = inner
            .split_once(' ')
            .ok_or(AdapterError::Parse("Inst candidate"))?;
        if seen.contains(&name) {
            continue;
        }
        seen.push(name);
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
/// first by dpkg's rule on the package version. Meta packages
/// (`linux-image-amd64`, `linux-image-generic`: no digit after the prefix)
/// and config-files leftovers are no kernel.
fn kernels_from(rows: &[DpkgRow<'_>]) -> Result<Vec<Kernel>> {
    let mut found: Vec<(&str, Kernel)> = Vec::new();
    for r in rows.iter().filter(|r| r.installed) {
        let Some(rest) = r.name.strip_prefix("linux-image-") else {
            continue;
        };
        let rest = rest.strip_prefix("unsigned-").unwrap_or(rest);
        let release = rest.strip_suffix("-unsigned").unwrap_or(rest);
        if !release.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        if !adapter::is_version(release) {
            return Err(AdapterError::Parse("kernel release"));
        }
        match found.iter_mut().find(|(_, k)| k.version == release) {
            Some((_, k)) => k.packages.push(r.name.to_owned()),
            None => found.push((
                r.version,
                Kernel {
                    version: release.to_owned(),
                    packages: vec![r.name.to_owned()],
                },
            )),
        }
    }
    found.sort_by(|(a, ka), (b, kb)| {
        adapter::debvercmp(a, b).then_with(|| ka.version.cmp(&kb.version))
    });
    Ok(found.into_iter().map(|(_, k)| k).collect())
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
        // An anchored Python regex; `[.]` rather than `\.` (apt's parser
        // and the regex would both read a backslash).
        t.push_str("        \"^");
        t.push_str(&p.replace('.', "[.]"));
        t.push_str("$\";\n");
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
