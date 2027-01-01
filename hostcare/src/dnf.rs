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
//!   It reads, later files winning for a scalar (dnf5-automatic(8)
//!   "Configuration Precedence", and tried on fedora:44 with conflicting
//!   `download_updates` in each, 2026-12-28; fedora:45 has the same
//!   5.4.10): `/usr/share/dnf5/dnf5-plugins/automatic.conf`, its `.d/*.conf`,
//!   `/etc/dnf/dnf5-plugins/automatic.conf` (deprecated: a warning at every
//!   run), `/etc/dnf/automatic.conf`, then `/etc/dnf/automatic.conf.d/*.conf`
//!   in byte order (only `*.conf`). So hostcare's file is the drop-in
//!   `/etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf`, read last;
//!   a `*.conf` there sorting after it would win, and
//!   [`Adapter::config_overrides`] reports it. List options such as
//!   `excludepkgs` append across files, but an empty value clears them, so
//!   a later file could also drop the runtime packages' exclusion.
//! - dnf4 (`dnf-automatic` 4.14 / 4.20): the unit is `dnf-automatic.timer`
//!   (plus `-download`, `-install`, `-notifyonly` variants hostcare leaves
//!   alone) and the only config is `/etc/dnf/automatic.conf`, which the
//!   package ships: hostcare rewrites the whole file from its template and
//!   `disable` puts back the recorded bytes (planner's call).
//! - `needs-restarting` is a plugin: `dnf5-plugins` (Fedora), and
//!   `dnf-plugins-core` (RHEL family), so they are tooling too.

use std::path::Path;
use std::time::Duration;

use crate::adapter::{
    self, allowed_names, count, held_names, push_held, push_reason, run_ok, runtime_name, text,
    Adapter, AdapterError, AutoRun, AutoServices, Kernel, ManagedFile, Pending, RebootFacts,
    Result, Tool, INSTALL_TIMEOUT, LIST_CAP, QUERY_TIMEOUT, RUNTIME_PACKAGES,
};
use crate::docs::{Held, RebootReason, Settings, Updates};
use crate::exec::Cmd;
use crate::safefs::{self, FsError};
use crate::sys::Sys;

const DNF: &str = "/usr/bin/dnf";
const DNF5: &str = "/usr/bin/dnf5";
const RPM: &str = "/usr/bin/rpm";

const DNF4_TOOLING: &[&str] = &["dnf-automatic", "dnf-plugins-core"];
const DNF5_TOOLING: &[&str] = &["dnf5-plugin-automatic", "dnf5-plugins"];

const DNF4_CONF: &str = "/etc/dnf/automatic.conf";
const DNF5_CONF_DIR: &str = "/etc/dnf/automatic.conf.d";
const DNF5_CONF_NAME: &str = "zz-portcullis-hostcare.conf";
const DNF5_CONF: &str = "/etc/dnf/automatic.conf.d/zz-portcullis-hostcare.conf";

/// needs-restarting's verdict lines (dnf4 and dnf5's plugin).
const REBOOT_REQUIRED: &str = "Reboot is required to fully utilize these updates.";
const REBOOT_NOT_NEEDED: &str = "Reboot should not be necessary.";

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

    /// The automatic tool's service (its timer starts it).
    fn auto_service(self) -> &'static str {
        if self.dnf5 {
            "dnf5-automatic.service"
        } else {
            "dnf-automatic.service"
        }
    }

    fn dnf(self, args: &[&str]) -> Cmd {
        Cmd::new(self.prog()).args(args.iter().copied())
    }

    /// Removes exactly `names` (installed packages). The dry run: rpm's
    /// dependency check of removing exactly these (exit 1: another
    /// installed package needs one). dnf then runs without removing unused
    /// dependencies, so it removes only them.
    fn remove_exact<S: AsRef<str>>(self, sys: &dyn Sys, names: &[S]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        let test = Cmd::new(RPM)
            .args(["-e", "--test"])
            .args(names.iter().copied())
            .timeout(QUERY_TIMEOUT);
        let out = run_ok(sys, &test, &[0, 1])?;
        if out.status == 1 {
            return Err(AdapterError::WouldRemove(
                "a package that needs them".to_owned(),
            ));
        }
        let cmd = self
            .dnf(&[
                "-y",
                "-q",
                "--setopt=clean_requirements_on_remove=False",
                "remove",
            ])
            .args(names.iter().copied())
            .timeout(INSTALL_TIMEOUT);
        run_ok(sys, &cmd, &[0]).map(drop)
    }

    fn change(self, sys: &dyn Sys, args: &[&'static str], names: &[&'static str]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let cmd = self
            .dnf(&["-y", "-q"])
            .args(args.iter().copied())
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

    fn tooling(&self) -> &'static [&'static str] {
        Dnf::tooling(*self)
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
        self.change(sys, &["install"], &names)
    }

    fn remove(&self, sys: &dyn Sys, pkgs: &[String]) -> Result<()> {
        let names = allowed_names(pkgs, self.tooling())?;
        self.remove_exact(sys, &names)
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

    fn auto_services(&self) -> AutoServices {
        AutoServices {
            run: "a dnf-automatic run",
            units: vec![self.auto_service()],
        }
    }

    fn config_overrides(&self, sys: &dyn Sys) -> Result<Vec<String>> {
        // dnf4's dnf-automatic reads /etc/dnf/automatic.conf alone.
        if !self.dnf5 {
            return Ok(Vec::new());
        }
        let dir = match safefs::open_dir(sys, Path::new(DNF5_CONF_DIR)) {
            Ok(d) => d,
            Err(FsError::Missing) => return Ok(Vec::new()),
            Err(e) => return Err(AdapterError::Fs(format!("{DNF5_CONF_DIR}: {e}"))),
        };
        let names =
            safefs::list(&dir).map_err(|e| AdapterError::Fs(format!("{DNF5_CONF_DIR}: {e}")))?;
        Ok(names
            .into_iter()
            .filter(|n| n.ends_with(".conf") && n.as_str() > DNF5_CONF_NAME)
            .map(|n| format!("{DNF5_CONF_DIR}/{n}"))
            .collect())
    }

    fn effective_overrides(&self, _: &dyn Sys, _: &Settings) -> Result<Vec<String>> {
        // dnf5: a later drop-in is what config_overrides reports; dnf4
        // reads its one file.
        Ok(Vec::new())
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
        let newest = adapter::newest_kernel(&running, &kernels);
        let mut reasons = Vec::new();
        if adapter::kernel_mismatch(&running, &kernels) {
            push_reason(&mut reasons, RebootReason::Kernel);
        }
        let cmd = self
            .dnf(&["needs-restarting", "-r"])
            .timeout(Duration::from_secs(300));
        // Exit 1 is also dnf4's CLI error ("No such command"), so the exit
        // code counts only with its verdict line; anything else fails
        // closed.
        let out = run_ok(sys, &cmd, &[0, 1])?;
        let verdict = |l: &str| text(&out).is_ok_and(|t| t.lines().any(|x| x.trim() == l));
        match out.status {
            1 if verdict(REBOOT_REQUIRED) && !verdict(REBOOT_NOT_NEEDED) => {
                push_reason(&mut reasons, RebootReason::NeedsRestarting);
            }
            0 if verdict(REBOOT_NOT_NEEDED) && !verdict(REBOOT_REQUIRED) => {}
            _ => return Err(AdapterError::Parse("needs-restarting verdict")),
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
                    flavour: adapter::rpm_flavour(v),
                    packages: vec![format!("kernel-core-{v}")],
                });
            }
        }
        // rpm lists in install order.
        kernels.sort_by(|a, b| adapter::rpm_vr_cmp(&a.version, &b.version));
        Ok(kernels)
    }

    fn auto_last_run(&self, sys: &dyn Sys) -> Result<AutoRun> {
        adapter::auto_last_run(sys, self.auto_service())
    }

    fn install_runtime(&self, sys: &dyn Sys, held: &[Held]) -> Result<()> {
        // The exclusion is in dnf-automatic's config only: a plain dnf
        // upgrades them.
        let names = held_names(held)?;
        if names.is_empty() {
            return Ok(());
        }
        self.change(sys, &["upgrade"], &names)?;
        adapter::still_pending(&self.pending(sys)?, &names)
    }

    fn clean_cache(&self, sys: &dyn Sys) -> Result<u64> {
        let cmd = self
            .dnf(&["-q", "clean", "packages"])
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
        let names = installed_kernel_packages(sys, &gone)?;
        self.remove_exact(sys, &names)?;
        count(gone.len())
    }
}

/// A kernel's packages, by exact NVRA (`kernel-core-<v>`, …): the
/// standard kernel's family. `kernel-modules-extra` depends on
/// `kernel-modules`, so it goes with it when installed.
const KERNEL_PACKAGES: &[&str] = &[
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
    "kernel",
];

/// The installed ones of `kernels`' [`KERNEL_PACKAGES`]:
/// `rpm -q --qf <NVRA> <names…>` prints each installed one as asked and
/// `package <name> is not installed` for the others (its exit status is
/// their count). `kernel-core-<v>` must be installed.
fn installed_kernel_packages(sys: &dyn Sys, kernels: &[Kernel]) -> Result<Vec<String>> {
    let mut wanted: Vec<String> = Vec::new();
    for k in kernels {
        if !adapter::is_version(&k.version) || !k.version.contains('-') {
            return Err(AdapterError::Parse("kernel-core release"));
        }
        for p in KERNEL_PACKAGES {
            wanted.push(format!("{p}-{}", k.version));
        }
    }
    if wanted.is_empty() {
        return Ok(wanted);
    }
    let cmd = Cmd::new(RPM)
        .args(["-q", "--qf", r"%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n"])
        .args(wanted.iter())
        .timeout(QUERY_TIMEOUT)
        .out_cap(LIST_CAP);
    let ok: Vec<i32> = (0..=255).collect();
    let out = run_ok(sys, &cmd, &ok)?;
    let mut installed: Vec<&str> = Vec::new();
    let mut missing = 0usize;
    for line in text(&out)?.lines().filter(|l| !l.is_empty()) {
        if let Some(name) = line
            .strip_prefix("package ")
            .and_then(|l| l.strip_suffix(" is not installed"))
        {
            if !wanted.iter().any(|w| w == name) {
                return Err(AdapterError::Parse("rpm -q line"));
            }
            missing = missing.saturating_add(1);
        } else if wanted.iter().any(|w| w == line) {
            installed.push(line);
        } else {
            return Err(AdapterError::Parse("rpm -q line"));
        }
    }
    if (missing == 0) != (out.status == 0) {
        return Err(AdapterError::Parse("rpm -q status"));
    }
    for k in kernels {
        let core = format!("kernel-core-{}", k.version);
        if !installed.contains(&core.as_str()) {
            return Err(AdapterError::KernelKept(k.version.clone()));
        }
    }
    Ok(wanted
        .into_iter()
        .filter(|w| installed.contains(&w.as_str()))
        .collect())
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
/// dnf4 wraps a long `name.arch` onto its own line, the version and repo
/// on the next, indented: the two are joined. Any other line (a stray
/// indented one included) fails closed: a dropped row would be an update
/// (maybe a held runtime package) nobody sees.
fn parse_check_update(t: &str) -> Result<Vec<Update>> {
    let mut updates: Vec<Update> = Vec::new();
    let mut lines = t.lines();
    while let Some(line) = lines.next() {
        if line.starts_with("Obsoleting") {
            break;
        }
        if line.trim().is_empty()
            || line == "Upgrades"
            || line.starts_with("Security:")
            || line.starts_with("Last metadata expiration check:")
        {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(AdapterError::Parse("check-update indented line"));
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let (na, version) = match f.as_slice() {
            [na, version, _repo] => (*na, *version),
            [na] => {
                let next = lines
                    .next()
                    .filter(|l| l.starts_with([' ', '\t']))
                    .ok_or(AdapterError::Parse("check-update wrapped line"))?;
                let g: Vec<&str> = next.split_whitespace().collect();
                let [version, _repo] = g.as_slice() else {
                    return Err(AdapterError::Parse("check-update wrapped line"));
                };
                (*na, *version)
            }
            _ => return Err(AdapterError::Parse("check-update line")),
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
# dnf5 automatic reads it last (it sorts after the other files here), so it
# overrides /usr/share/dnf5/dnf5-plugins/automatic.conf(.d) and
# /etc/dnf/automatic.conf.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_services_name_each_dnf_s_service() {
        let four = Dnf::new(false).auto_services();
        assert_eq!(four.run, "a dnf-automatic run");
        assert_eq!(four.units, vec!["dnf-automatic.service"]);
        let five = Dnf::new(true).auto_services();
        assert_eq!(five.units, vec!["dnf5-automatic.service"]);
    }
}
