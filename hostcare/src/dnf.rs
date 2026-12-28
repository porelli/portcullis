//! Fedora (dnf5) and the RHEL family (dnf4): dnf-automatic.
//!
//! Checked on the fixture images (2026-12-28):
//! - Paths: Fedora 44 / 45 `/usr/bin/dnf5` (`/usr/bin/dnf` is a symlink to
//!   it); AlmaLinux 9 / 10 `/usr/bin/dnf` (a symlink to `dnf-3`, dnf4);
//!   `/usr/bin/rpm`, `/usr/bin/systemctl` everywhere.
//! - dnf5 (`dnf5-plugin-automatic` 5.4.10): the units are
//!   `dnf5-automatic.timer` / `.service`; `dnf-automatic.timer` is only a
//!   symlink alias of it (`rpm -ql`, `ls -l /usr/lib/systemd/system`), so
//!   `dnf5-automatic.timer` is the one to enable on every supported Fedora.
//!   Its defaults are `/usr/share/dnf5/dnf5-plugins/automatic.conf` ("do
//!   not edit"); `/etc/dnf/dnf5-plugins/automatic.conf` is a `%ghost`
//!   config the package doesn't ship. Tried on the image: a `[base]
//!   excludepkgs` there is honoured, and one in `/etc/dnf/automatic.conf`
//!   or `/etc/dnf/automatic.conf.d/*.conf` is added to it (list options
//!   append), so another file can't drop the runtime packages' exclusion.
//! - dnf4 (`dnf-automatic` 4.14 / 4.20): the unit is `dnf-automatic.timer`
//!   (plus `-download`, `-install`, `-notifyonly` variants hostcare leaves
//!   alone) and the only config is `/etc/dnf/automatic.conf`, which the
//!   package ships: hostcare rewrites the whole file from its template and
//!   `disable` puts back the recorded bytes (planner's call).
//! - `needs-restarting` is a plugin: `dnf5-plugins` (Fedora), and
//!   `dnf-plugins-core` (RHEL family), so they are tooling too.

use std::time::Duration;

use crate::adapter::{
    self, allowed_names, count, held_names, push_held, push_reason, run_ok, runtime_name, text,
    Adapter, AdapterError, AutoRun, Kernel, ManagedFile, Pending, RebootFacts, Result, Tool,
    INSTALL_TIMEOUT, LIST_CAP, QUERY_TIMEOUT, RUNTIME_PACKAGES,
};
use crate::docs::{Held, RebootReason, Settings, Updates};
use crate::exec::Cmd;
use crate::sys::Sys;

const DNF: &str = "/usr/bin/dnf";
const DNF5: &str = "/usr/bin/dnf5";
const RPM: &str = "/usr/bin/rpm";

const DNF4_TOOLING: &[&str] = &["dnf-automatic", "dnf-plugins-core"];
const DNF5_TOOLING: &[&str] = &["dnf5-plugin-automatic", "dnf5-plugins"];

const DNF4_CONF: &str = "/etc/dnf/automatic.conf";
const DNF5_CONF: &str = "/etc/dnf/dnf5-plugins/automatic.conf";

/// The dnf adapter.
#[derive(Debug, Clone, Copy)]
pub struct Dnf {
    dnf5: bool,
}

impl Dnf {
    /// dnf5 (Fedora) or dnf4 (the RHEL family).
    pub fn new(dnf5: bool) -> Dnf {
        Dnf { dnf5 }
    }

    fn prog(self) -> &'static str {
        if self.dnf5 {
            DNF5
        } else {
            DNF
        }
    }

    fn tooling(self) -> &'static [&'static str] {
        if self.dnf5 {
            DNF5_TOOLING
        } else {
            DNF4_TOOLING
        }
    }

    fn dnf(self, args: &[&str]) -> Cmd {
        Cmd::new(self.prog()).args(args.iter().copied())
    }

    fn change(self, sys: &dyn Sys, verb: &'static str, names: &[&'static str]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let cmd = self
            .dnf(&["-y", "-q", verb])
            .args(names.iter().copied())
            .timeout(INSTALL_TIMEOUT);
        run_ok(sys, &cmd, &[0]).map(drop)
    }

    /// The security updates' `(name, arch)`.
    fn security_set(self, sys: &dyn Sys) -> Result<Vec<(String, String)>> {
        let list = if self.dnf5 { "advisory" } else { "updateinfo" };
        let cmd = self
            .dnf(&["-q", list, "list", "--updates", "--security"])
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &cmd, &[0])?;
        let mut set = Vec::new();
        for line in text(&out)?.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            // dnf5: `Name Type Severity Package Issued(date time)`, a header
            // first; dnf4: `ID Severity/Sec. Package`.
            let nevra = match (self.dnf5, f.as_slice()) {
                (_, []) => continue,
                (true, [first, ..]) if *first == "Name" => continue,
                (true, [_, _, _, p, _, _]) => *p,
                (false, [_, _, p]) => *p,
                _ => return Err(AdapterError::Parse("advisory line")),
            };
            let na = nevra_name_arch(nevra).ok_or(AdapterError::Parse("advisory package"))?;
            if !set.contains(&na) {
                set.push(na);
            }
        }
        Ok(set)
    }
}

impl Adapter for Dnf {
    fn tool(&self) -> Tool {
        Tool::DnfAutomatic
    }

    fn missing_packages(&self, sys: &dyn Sys) -> Result<Vec<&'static str>> {
        let mut missing = Vec::new();
        for p in self.tooling() {
            let cmd = Cmd::new(RPM).args(["-q", p]).timeout(QUERY_TIMEOUT);
            // Exit 1: "package … is not installed".
            if run_ok(sys, &cmd, &[0, 1])?.status != 0 {
                missing.push(*p);
            }
        }
        Ok(missing)
    }

    fn install(&self, sys: &dyn Sys, pkgs: &[&str]) -> Result<()> {
        let names = allowed_names(pkgs, self.tooling())?;
        self.change(sys, "install", &names)
    }

    fn remove(&self, sys: &dyn Sys, pkgs: &[String]) -> Result<()> {
        let names = allowed_names(pkgs, self.tooling())?;
        self.change(sys, "remove", &names)
    }

    fn managed_files(&self) -> Vec<ManagedFile> {
        vec![if self.dnf5 {
            ManagedFile {
                path: DNF5_CONF,
                content: dnf5_conf,
            }
        } else {
            ManagedFile {
                path: DNF4_CONF,
                content: dnf4_conf,
            }
        }]
    }

    fn units(&self) -> Vec<&'static str> {
        vec![if self.dnf5 {
            "dnf5-automatic.timer"
        } else {
            "dnf-automatic.timer"
        }]
    }

    fn pending(&self, sys: &dyn Sys) -> Result<Pending> {
        let cmd = self
            .dnf(&["-q", "check-update"])
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        // 0: nothing pending; 100: updates listed.
        let out = run_ok(sys, &cmd, &[0, 100])?;
        let updates = parse_check_update(text(&out)?)?;
        if updates.is_empty() {
            return Ok(Pending::default());
        }
        let security_set = self.security_set(sys)?;
        let (mut security, mut other) = (0usize, 0usize);
        let mut held = Vec::new();
        for u in &updates {
            if let Some(rt) = runtime_name(&u.name) {
                push_held(&mut held, rt, &u.version)?;
            } else if security_set
                .iter()
                .any(|(n, a)| *n == u.name && *a == u.arch)
            {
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

    fn reboot_facts(&self, sys: &dyn Sys) -> Result<RebootFacts> {
        let running = adapter::running_kernel(sys)?;
        let kernels = self.kernels(sys)?;
        let newest = kernels.last().map(|k| k.version.clone());
        let mut reasons = Vec::new();
        if newest.as_ref().is_some_and(|n| *n != running) {
            push_reason(&mut reasons, RebootReason::Kernel);
        }
        let cmd = self
            .dnf(&["needs-restarting", "-r"])
            .timeout(Duration::from_secs(300));
        // Exit 1: "Reboot is required".
        if run_ok(sys, &cmd, &[0, 1])?.status == 1 {
            push_reason(&mut reasons, RebootReason::NeedsRestarting);
        }
        Ok(RebootFacts {
            reasons,
            services: Vec::new(),
            running_kernel: running,
            newest_kernel: newest,
            since_hint: None,
        })
    }

    fn kernels(&self, sys: &dyn Sys) -> Result<Vec<Kernel>> {
        let cmd = Cmd::new(RPM)
            .args([
                "-q",
                "kernel-core",
                "--qf",
                r"%{VERSION}-%{RELEASE}.%{ARCH}\n",
            ])
            .timeout(QUERY_TIMEOUT)
            .out_cap(LIST_CAP);
        let out = run_ok(sys, &cmd, &[0, 1])?;
        if out.status == 1 {
            // "package kernel-core is not installed" (a container).
            return Ok(Vec::new());
        }
        let mut kernels: Vec<Kernel> = Vec::new();
        for v in text(&out)?.lines().filter(|l| !l.is_empty()) {
            if !adapter::is_version(v) || !v.contains('-') {
                return Err(AdapterError::Parse("kernel-core release"));
            }
            if kernels.iter().all(|k| k.version != v) {
                kernels.push(Kernel {
                    version: v.to_owned(),
                    packages: vec![format!("kernel-core-{v}")],
                });
            }
        }
        // rpm lists in install order.
        kernels.sort_by(|a, b| adapter::rpm_vr_cmp(&a.version, &b.version));
        Ok(kernels)
    }

    fn auto_last_run(&self, sys: &dyn Sys) -> Result<AutoRun> {
        adapter::auto_last_run(
            sys,
            if self.dnf5 {
                "dnf5-automatic.service"
            } else {
                "dnf-automatic.service"
            },
        )
    }

    fn install_runtime(&self, sys: &dyn Sys, held: &[Held]) -> Result<()> {
        // The exclusion is in dnf-automatic's config only: a plain dnf
        // upgrades them.
        let names = held_names(held)?;
        self.change(sys, "upgrade", &names)
    }

    fn clean_cache(&self, sys: &dyn Sys) -> Result<u64> {
        let cmd = self
            .dnf(&["-q", "clean", "packages"])
            .timeout(QUERY_TIMEOUT);
        adapter::clean_and_measure(sys, &cmd)
    }
}

// ---- parsing ---------------------------------------------------------------------

#[derive(Debug)]
struct Update {
    name: String,
    arch: String,
    version: String,
}

/// `dnf -q check-update`: `name.arch  [epoch:]version-release  repo` rows,
/// each `name.arch` once. dnf5 prints an `Upgrades` header; dnf4 a blank
/// line first, and on a booted host an `Obsoleting Packages` section (its
/// indented rows are the obsoleted packages) and `Security: …` notices
/// about installed kernels: none of those is one more pending update.
fn parse_check_update(t: &str) -> Result<Vec<Update>> {
    let mut updates: Vec<Update> = Vec::new();
    for line in t.lines() {
        if line.starts_with("Obsoleting") {
            break;
        }
        if line.starts_with([' ', '\t']) || line.starts_with("Security:") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [na, version, _repo] = f.as_slice() else {
            // Blank lines and the header.
            continue;
        };
        let (name, arch) = na
            .rsplit_once('.')
            .filter(|(n, a)| adapter::is_package_name(n) && adapter::is_package_name(a))
            .ok_or(AdapterError::Parse("check-update package"))?;
        if !adapter::is_version(version) {
            return Err(AdapterError::Parse("check-update version"));
        }
        if !updates.iter().any(|u| u.name == name && u.arch == arch) {
            updates.push(Update {
                name: name.to_owned(),
                arch: arch.to_owned(),
                version: (*version).to_owned(),
            });
        }
    }
    Ok(updates)
}

/// `name-[epoch:]version-release.arch` → `(name, arch)`.
fn nevra_name_arch(nevra: &str) -> Option<(String, String)> {
    let (nevr, arch) = nevra.rsplit_once('.')?;
    let (nev, _release) = nevr.rsplit_once('-')?;
    let (name, _ev) = nev.rsplit_once('-')?;
    (adapter::is_package_name(name) && adapter::is_package_name(arch))
        .then(|| (name.to_owned(), arch.to_owned()))
}

// ---- managed files ------------------------------------------------------------

fn upgrade_type(s: &Settings) -> &'static str {
    match s.updates {
        Updates::Security => "security",
        Updates::All => "default",
    }
}

fn excludepkgs() -> String {
    RUNTIME_PACKAGES.join(",")
}

fn dnf4_conf(s: &Settings) -> Vec<u8> {
    format!(
        "# Managed by Portcullis host care: written by hostcare enable and at every
# settings change; hostcare disable puts back the file that was here.
# Do not edit by hand.

[commands]
upgrade_type = {}
random_sleep = 0
network_online_timeout = 60
download_updates = yes
apply_updates = yes
reboot = never

[emitters]
emit_via = stdio

[base]
debuglevel = 1
excludepkgs = {}
",
        upgrade_type(s),
        excludepkgs()
    )
    .into_bytes()
}

fn dnf5_conf(s: &Settings) -> Vec<u8> {
    format!(
        "# Managed by Portcullis host care: written by hostcare enable and at every
# settings change, removed by hostcare disable. Do not edit by hand.
# It overrides /usr/share/dnf5/dnf5-plugins/automatic.conf.

[commands]
upgrade_type = {}
download_updates = yes
apply_updates = yes
reboot = never

[emitters]
emit_via = stdio

[base]
excludepkgs = {}
",
        upgrade_type(s),
        excludepkgs()
    )
    .into_bytes()
}
