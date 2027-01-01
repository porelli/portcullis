//! The distribution adapters (plan 01 Task 7): what `hostcare` asks of the
//! package manager. They read update facts, give the managed config files
//! that set up the distribution's automatic updates (content only: Task 11
//! writes them), and hold the container-runtime packages back from the
//! automatic tool (contract §21.12).
//!
//! Every command runs through [`Sys::run`] by absolute path with a timeout
//! and an output cap. A timeout, a failure, an unexpected exit code, a
//! truncated output or one that doesn't parse is an `Err` (fail closed).
//! Package names on a command line are only ever a [`RUNTIME_PACKAGES`]
//! entry or the adapter's own tooling (static strings): a name from an
//! output or a file is matched against those lists, never passed on.

use std::cmp::Ordering;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;

use crate::distro::{Distro, Family};
use crate::docs::{self, Held, RebootReason, Settings, UpdatesTool};
use crate::exec::{Cmd, ExecError, Output};
use crate::safefs::{self, FsError, Probe};
use crate::sys::{Sys, SYSTEMCTL};
use crate::{apt, dnf};

/// The automatic-update tool (§21.6 `updates.tool`).
pub type Tool = UpdatesTool;

/// Contract §21.12's runtime packages, exactly (ruling C3; no globs). The
/// distribution's automatic tool never installs them; `hostcare` installs
/// the pending ones right before a reboot.
///
/// In order: Docker's own packages, the distributions' containerd / runc /
/// Podman / crun / conmon and k3s; the `moby-*` family (ruling R47:
/// packages.microsoft.com's ubuntu/24.04 and rhel/9 indexes list exactly
/// these seven, and Fedora's own engine is `moby-engine`); the
/// distributions' own Docker (ruling R51: `docker.io`,
/// `docker-compose-v2`, `docker-buildx`, `docker-compose`; `docker-cli`
/// came with R52's additions); and Podman's
/// run-time pieces (`netavark`, `aardvark-dns`, `containers-common` and its
/// Debian / Ubuntu name `golang-github-containers-common`, `passt` — also
/// rootless Podman's network at run time: holding it only keeps it out of
/// the automatic tool —, `slirp4netns`, `catatonit`) (ruling R52; every
/// name checked against the supported distributions' indexes).
pub const RUNTIME_PACKAGES: &[&str] = &[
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
];

/// [`Adapter::auto_services`]: the services and what to call one of their
/// runs in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoServices {
    /// `an apt run`, `a dnf-automatic run`.
    pub run: &'static str,
    /// The services, in a fixed order.
    pub units: Vec<&'static str>,
}

/// At most this many `reboot.services` (§21.6).
pub const MAX_SERVICES: usize = 16;

/// Query commands (simulations, lists).
pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(600);
/// Installs and removals.
pub(crate) const INSTALL_TIMEOUT: Duration = Duration::from_secs(1800);
/// The output cap of a listing (an `apt-get -s` with firmware packages is
/// far over the 64 KiB default).
pub(crate) const LIST_CAP: usize = 4 * 1024 * 1024;

/// Pending updates (§21.6 `updates`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Pending {
    /// Security updates (runtime packages excluded).
    pub security: u32,
    /// Every other update (runtime packages excluded).
    pub other: u32,
    /// The pending runtime packages, in the tool's order, each once.
    pub held: Vec<Held>,
}

/// Why a reboot is pending (§21.6 `reboot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebootFacts {
    /// In the contract's order, each once. `runtime_packages` comes from
    /// [`Pending::held`]: add it with [`RebootFacts::add_runtime`].
    pub reasons: Vec<RebootReason>,
    /// needrestart's services (Debian / Ubuntu), at most [`MAX_SERVICES`].
    pub services: Vec<String>,
    /// `uname -r`.
    pub running_kernel: String,
    /// The newest installed kernel by the distribution's version rule;
    /// `None` when no kernel package is installed (a container).
    pub newest_kernel: Option<String>,
    /// `/run/reboot-required`'s mtime, when it is a regular file.
    pub since_hint: Option<Timestamp>,
}

impl RebootFacts {
    /// Adds `runtime_packages` when `held` isn't empty (kept in order, once).
    pub fn add_runtime(&mut self, held: &[Held]) {
        if !held.is_empty() {
            push_reason(&mut self.reasons, RebootReason::RuntimePackages);
        }
    }
}

/// One installed kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kernel {
    /// Its release as `uname -r` prints it (`6.12.86+deb13-arm64`,
    /// `7.3.9-200.fc44.aarch64`).
    pub version: String,
    /// Its flavour (ruling C15): Debian / Ubuntu the release's suffix after
    /// the ABI number ([`deb_flavour`]), rpm the `+variant` suffix
    /// ([`rpm_flavour`]). Kernels of one flavour replace each other; the
    /// keep set and the `kernel` reason look at the running one's only.
    pub flavour: String,
    /// Its installed packages, exact names.
    pub packages: Vec<String>,
}

/// What the old-kernel fix removes (contract §21.12 "Safe fixes").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepSet {
    /// These kernels go, oldest first (maybe none).
    Remove(Vec<Kernel>),
    /// The running kernel isn't one of the installed kernels (or the list
    /// names a release twice and can't be trusted): nothing is removed.
    NothingUnknownRunning,
}

/// The keep set of `kernels` (as [`Adapter::kernels`] returns them: oldest
/// first by the distribution's version rule; an error there means no list
/// and so no removal): within the running kernel's flavour, the running
/// kernel, the newest installed one and the newest one older than the
/// running one stay, every other kernel of that flavour goes. Another
/// flavour's kernels are never removed (ruling C15).
pub fn keep_set(kernels: &[Kernel], running: &str) -> KeepSet {
    let twice = kernels.iter().enumerate().any(|(i, k)| {
        kernels
            .iter()
            .skip(i)
            .skip(1)
            .any(|o| o.version == k.version)
    });
    if twice {
        return KeepSet::NothingUnknownRunning;
    }
    let Some((pos, run)) = kernels
        .iter()
        .enumerate()
        .find(|(_, k)| k.version == running)
    else {
        return KeepSet::NothingUnknownRunning;
    };
    let family: Vec<(usize, &Kernel)> = kernels
        .iter()
        .enumerate()
        .filter(|(_, k)| k.flavour == run.flavour)
        .collect();
    let newest = family.last().map(|(i, _)| *i);
    let previous = family.iter().rev().map(|(i, _)| *i).find(|i| *i < pos);
    KeepSet::Remove(
        family
            .into_iter()
            .filter(|(i, k)| {
                *i != pos && Some(*i) != newest && Some(*i) != previous && k.version != running
            })
            .map(|(_, k)| k.clone())
            .collect(),
    )
}

/// A Debian / Ubuntu kernel release's flavour: what follows the upstream
/// version and the ABI number (`6.1.0-28-rt-amd64` → `rt-amd64`,
/// `6.12.86+deb13-arm64` → `arm64`, `6.8.0-45-generic` → `generic`,
/// `6.1.0-0.deb11.17-amd64` → `amd64`); empty when nothing does.
pub fn deb_flavour(release: &str) -> String {
    let mut parts = release.split('-').skip(1).peekable();
    if parts
        .peek()
        .is_some_and(|p| p.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        parts.next();
    }
    parts.collect::<Vec<_>>().join("-")
}

/// An rpm kernel release's flavour: the `+variant` suffix `uname -r`
/// carries (`…aarch64+64k` → `64k`, `…x86_64+rt` → `rt`); empty for the
/// standard kernel.
pub fn rpm_flavour(release: &str) -> String {
    release
        .rsplit_once('+')
        .map(|(_, f)| f)
        .filter(|f| !f.is_empty() && f.bytes().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_default()
        .to_owned()
}

/// The automatic tool's last run (`systemctl show` of its service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoRun {
    /// When it last finished; `None`: never.
    pub at: Option<Timestamp>,
    /// Whether that run succeeded; `None` when it never ran.
    pub ok: Option<bool>,
}

/// A file `hostcare enable` writes (0644 root:root) and `disable` restores.
#[derive(Debug, Clone, Copy)]
pub struct ManagedFile {
    /// The absolute host path.
    pub path: &'static str,
    /// Its bytes for the settings.
    pub content: fn(&Settings) -> Vec<u8>,
}

/// Why an adapter call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    /// The command didn't finish (`Timeout`: e.g. an apt lock held past it).
    /// `Spawn` may also mean it ran and its leader was lost: never assume
    /// nothing happened.
    Exec(ExecError),
    /// It exited with an unexpected code.
    Exit {
        /// The program.
        prog: String,
        /// Its exit code.
        status: i32,
    },
    /// Its output was over the cap.
    Truncated(String),
    /// Its output (or a file) didn't parse: what was wrong.
    Parse(&'static str),
    /// A package name that isn't one this call may pass.
    BadPackage(String),
    /// A file check failed.
    Fs(String),
    /// A removal would also remove this package (its dry run): refused.
    WouldRemove(String),
    /// These held runtime packages are still pending after their install
    /// (`runtime_install_failed`).
    StillPending(Vec<String>),
    /// A kernel removal was refused: this kernel isn't in the current keep
    /// set's removal list (the running one, a kept one, another flavour's,
    /// or one no longer installed), or the running kernel is unknown.
    KernelKept(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdapterError::Exec(e) => write!(f, "command {e}"),
            AdapterError::Exit { prog, status } => write!(f, "{prog} exited {status}"),
            AdapterError::Truncated(p) => write!(f, "{p}: output over the cap"),
            AdapterError::Parse(what) => write!(f, "unexpected output: {what}"),
            AdapterError::BadPackage(p) => write!(f, "refused package name {p:?}"),
            AdapterError::Fs(e) => write!(f, "{e}"),
            AdapterError::WouldRemove(p) => write!(f, "the removal would also remove {p:?}"),
            AdapterError::StillPending(p) => {
                write!(f, "still pending after the install: {}", p.join(", "))
            }
            AdapterError::KernelKept(k) => write!(f, "refused to remove kernel {k:?}"),
        }
    }
}

impl std::error::Error for AdapterError {}

/// An adapter result.
pub type Result<T> = std::result::Result<T, AdapterError>;

/// One distribution family's package manager.
pub trait Adapter {
    /// The automatic-update tool.
    fn tool(&self) -> Tool;
    /// Every tooling package `enable` may install (and so `disable` may
    /// remove), in a fixed order.
    fn tooling(&self) -> &'static [&'static str];
    /// The tooling packages that aren't installed, in a fixed order.
    fn missing_packages(&self, sys: &dyn Sys) -> Result<Vec<&'static str>>;
    /// Installs tooling packages (each must be one of this adapter's).
    fn install(&self, sys: &dyn Sys, pkgs: &[&str]) -> Result<()>;
    /// Removes tooling packages (`prior.json`'s `packages_installed`; each
    /// must be one of this adapter's).
    fn remove(&self, sys: &dyn Sys, pkgs: &[String]) -> Result<()>;
    /// The files `enable` writes.
    fn managed_files(&self) -> Vec<ManagedFile>;
    /// The units `enable` enables and starts.
    fn units(&self) -> Vec<&'static str>;
    /// The services [`Adapter::units`]' timers start: the automatic tool's
    /// runs, which read [`Adapter::managed_files`]. `disable` waits for
    /// them to be idle before it puts those files back (ruling R71).
    fn auto_services(&self) -> AutoServices;
    /// Files the automatic tool reads after [`Adapter::managed_files`],
    /// which could override them (host paths). Not empty: report them and
    /// don't enable (fail closed); an `Err` likewise.
    fn config_overrides(&self, sys: &dyn Sys) -> Result<Vec<String>>;
    /// After [`Adapter::managed_files`] are written for `s`: the settings
    /// keys whose effective value isn't the one written (another file the
    /// tool reads later overrides it; apt: `apt-config dump`, ruling C27).
    /// Not empty: `enable` undoes everything (fail closed); an `Err`
    /// likewise.
    fn effective_overrides(&self, sys: &dyn Sys, s: &Settings) -> Result<Vec<String>>;
    /// Pending updates.
    fn pending(&self, sys: &dyn Sys) -> Result<Pending>;
    /// Reboot reasons (without `runtime_packages`, see
    /// [`RebootFacts::add_runtime`]).
    fn reboot_facts(&self, sys: &dyn Sys) -> Result<RebootFacts>;
    /// Installed kernels, oldest first by the distribution's version rule.
    fn kernels(&self, sys: &dyn Sys) -> Result<Vec<Kernel>>;
    /// The automatic tool's last run.
    fn auto_last_run(&self, sys: &dyn Sys) -> Result<AutoRun>;
    /// Installs exactly the held runtime packages (each must be a
    /// [`RUNTIME_PACKAGES`] name), then checks with [`Adapter::pending`]
    /// that none of them is still pending ([`AdapterError::StillPending`]);
    /// nothing runs when `held` is empty.
    fn install_runtime(&self, sys: &dyn Sys, held: &[Held]) -> Result<()>;
    /// Cleans the package cache; the bytes freed (0 when unknown).
    fn clean_cache(&self, sys: &dyn Sys) -> Result<u64>;
    /// Removes old kernels (§21.12 safe fixes): `k` as [`keep_set`]'s
    /// `Remove` gave them. It reads the kernels and `uname -r` again, and
    /// every one of `k` must still be in that fresh keep set's removal list
    /// ([`AdapterError::KernelKept`] otherwise, nothing removed). Their
    /// packages go by exact name, after a dry run that must remove nothing
    /// else ([`AdapterError::WouldRemove`]); no glob, no autoremove. The
    /// number of kernels removed.
    fn remove_kernels(&self, sys: &dyn Sys, k: &[Kernel]) -> Result<u32>;
}

/// The adapter for a detected distribution.
pub fn adapter_for(d: &Distro) -> Box<dyn Adapter> {
    match d.family {
        Family::Debian => Box::new(apt::Apt::new(false)),
        Family::Ubuntu => Box::new(apt::Apt::new(true)),
        Family::Fedora | Family::Rhel => Box::new(dnf::Dnf::new(d.dnf5)),
    }
}

// ---- shared helpers ------------------------------------------------------------

/// Runs `cmd`; any exit code outside `ok` (or a truncated output) is an
/// error.
pub(crate) fn run_ok(sys: &dyn Sys, cmd: &Cmd, ok: &[i32]) -> Result<Output> {
    let out = sys.run(cmd).map_err(AdapterError::Exec)?;
    if out.truncated {
        return Err(AdapterError::Truncated(cmd.prog.to_string()));
    }
    if !ok.contains(&out.status) {
        return Err(AdapterError::Exit {
            prog: cmd.prog.to_string(),
            status: out.status,
        });
    }
    Ok(out)
}

/// The output as text (the command environment is `LC_ALL=C`).
pub(crate) fn text(out: &Output) -> Result<&str> {
    std::str::from_utf8(&out.stdout).map_err(|_| AdapterError::Parse("not UTF-8"))
}

/// A package name: an ASCII letter or digit, then letters, digits and
/// `. _ + -`, at most 64 bytes (§21.6 `held[].name`).
pub(crate) fn is_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// A version or kernel release: printable, `[A-Za-z0-9.+~:^_-]`, 1–128.
pub(crate) fn is_version(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b':' | b'^' | b'_' | b'-')
        })
}

/// A systemd unit name: `[A-Za-z0-9:_.@\\-]`, 1–128.
pub(crate) fn is_unit_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// The [`RUNTIME_PACKAGES`] entry equal to `name`.
pub(crate) fn runtime_name(name: &str) -> Option<&'static str> {
    RUNTIME_PACKAGES.iter().copied().find(|p| *p == name)
}

/// Maps each name to the equal entry of `allowed` (the static string goes
/// on the command line), or refuses the whole call.
pub(crate) fn allowed_names<S: AsRef<str>>(
    names: &[S],
    allowed: &[&'static str],
) -> Result<Vec<&'static str>> {
    names
        .iter()
        .map(|n| {
            let n = n.as_ref();
            allowed
                .iter()
                .copied()
                .find(|a| *a == n)
                .ok_or_else(|| AdapterError::BadPackage(n.to_owned()))
        })
        .collect()
}

/// The held runtime packages as static names (refusing any other).
pub(crate) fn held_names(held: &[Held]) -> Result<Vec<&'static str>> {
    let names: Vec<&str> = held.iter().map(|h| h.name.as_str()).collect();
    allowed_names(&names, RUNTIME_PACKAGES)
}

/// Adds a held entry once (by name).
pub(crate) fn push_held(held: &mut Vec<Held>, name: &str, candidate: &str) -> Result<()> {
    if !is_version(candidate) {
        return Err(AdapterError::Parse("held candidate"));
    }
    if !held.iter().any(|h| h.name == name) {
        held.push(Held {
            name: name.to_owned(),
            candidate: candidate.to_owned(),
        });
    }
    Ok(())
}

/// After a runtime install: `Err(StillPending)` when any of `names` is
/// still among `pending`'s held packages.
pub(crate) fn still_pending(pending: &Pending, names: &[&'static str]) -> Result<()> {
    let left: Vec<String> = pending
        .held
        .iter()
        .filter(|h| names.contains(&h.name.as_str()))
        .map(|h| h.name.clone())
        .collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(AdapterError::StillPending(left))
    }
}

/// The `kernel` reason (§21.12): the running kernel is one of `kernels`
/// and isn't the newest of its flavour (ruling C15). A running release the
/// list doesn't hold (a flavour the adapter doesn't list, such as `+64k`,
/// a debug kernel) is unidentifiable: no reason (ruling C12).
pub(crate) fn kernel_mismatch(running: &str, kernels: &[Kernel]) -> bool {
    kernels
        .iter()
        .find(|k| k.version == running)
        .and_then(|r| kernels.iter().rfind(|k| k.flavour == r.flavour))
        .is_some_and(|n| n.version != running)
}

/// The status's `newest_kernel`: the newest of the running kernel's
/// flavour; when the running kernel isn't listed, the newest of all.
pub(crate) fn newest_kernel(running: &str, kernels: &[Kernel]) -> Option<String> {
    let newest = match kernels.iter().find(|k| k.version == running) {
        Some(r) => kernels.iter().rfind(|k| k.flavour == r.flavour),
        None => kernels.last(),
    };
    newest.map(|k| k.version.clone())
}

/// The kernels of `k` checked against a fresh keep set (`fresh`, the
/// current `kernels()`, and `running`): each must be in its removal list;
/// the fresh entries (their current packages) are returned. Nothing to do
/// when `k` is empty.
pub(crate) fn checked_removal(
    fresh: &[Kernel],
    running: &str,
    k: &[Kernel],
) -> Result<Vec<Kernel>> {
    let KeepSet::Remove(allowed) = keep_set(fresh, running) else {
        return Err(AdapterError::KernelKept(running.to_owned()));
    };
    let mut out: Vec<Kernel> = Vec::new();
    for want in k {
        if want.version == running {
            return Err(AdapterError::KernelKept(want.version.clone()));
        }
        let Some(have) = allowed.iter().find(|a| a.version == want.version) else {
            return Err(AdapterError::KernelKept(want.version.clone()));
        };
        if !out.iter().any(|o| o.version == have.version) {
            out.push(have.clone());
        }
    }
    Ok(out)
}

pub(crate) fn push_reason(reasons: &mut Vec<RebootReason>, r: RebootReason) {
    if !reasons.contains(&r) {
        reasons.push(r);
        reasons.sort();
    }
}

/// A count as the status's integer type.
pub(crate) fn count(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| AdapterError::Parse("count"))
}

/// The running kernel (`uname -r`), checked.
pub(crate) fn running_kernel(sys: &dyn Sys) -> Result<String> {
    let r = sys
        .uname_release()
        .map_err(|e| AdapterError::Fs(format!("uname: {e}")))?;
    if !is_version(&r) {
        return Err(AdapterError::Parse("uname release"));
    }
    Ok(r)
}

/// `/run/reboot-required` (contract: `/var/run/reboot-required`; `/var/run`
/// is a symlink to `/run`, and the walk below [`Sys::root`] follows none):
/// `None` absent, `Some(mtime)` present.
pub(crate) fn reboot_required(sys: &dyn Sys) -> Result<Option<Option<Timestamp>>> {
    let dir = match safefs::open_dir(sys, Path::new("/run")) {
        Ok(d) => d,
        Err(FsError::Missing) => return Ok(None),
        Err(e) => return Err(AdapterError::Fs(format!("/run: {e}"))),
    };
    match safefs::probe(&dir, "reboot-required") {
        Ok(Probe::Absent) => Ok(None),
        Ok(Probe::Present(t)) => Ok(Some(t)),
        Err(e) => Err(AdapterError::Fs(format!("/run/reboot-required: {e}"))),
    }
}

/// `systemctl show --timestamp=utc -p Result -p ExecMainExitTimestamp <svc>`.
pub(crate) fn auto_last_run(sys: &dyn Sys, service: &'static str) -> Result<AutoRun> {
    let cmd = Cmd::new(SYSTEMCTL)
        .args([
            "show",
            "--timestamp=utc",
            "-p",
            "Result",
            "-p",
            "ExecMainExitTimestamp",
            service,
        ])
        .timeout(Duration::from_secs(60));
    let out = run_ok(sys, &cmd, &[0])?;
    parse_show(text(&out)?)
}

fn parse_show(t: &str) -> Result<AutoRun> {
    let mut result = None;
    let mut at = None;
    for line in t.lines() {
        if let Some(v) = line.strip_prefix("Result=") {
            result = Some(v == "success");
        } else if let Some(v) = line.strip_prefix("ExecMainExitTimestamp=") {
            at = Some(if v.is_empty() {
                None
            } else {
                Some(parse_utc(v).ok_or(AdapterError::Parse("ExecMainExitTimestamp"))?)
            });
        }
    }
    let (Some(result), Some(at)) = (result, at) else {
        return Err(AdapterError::Parse("systemctl show"));
    };
    Ok(match at {
        None => AutoRun { at: None, ok: None },
        Some(t) => AutoRun {
            at: Some(t),
            ok: Some(result),
        },
    })
}

/// `Sun 2026-12-27 06:12:44 UTC` (`--timestamp=utc`).
fn parse_utc(v: &str) -> Option<Timestamp> {
    let mut it = v.split(' ');
    let (_day, date, time, zone) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || zone != "UTC" {
        return None;
    }
    docs::parse_time(&format!("{date}T{time}Z"))
}

/// Runs a cache clean and reports the free space gained on `/var/cache`
/// (0 when it can't be measured).
pub(crate) fn clean_and_measure(sys: &dyn Sys, cmd: &Cmd) -> Result<u64> {
    let cache = Path::new("/var/cache");
    let before = sys.statvfs(cache).ok();
    run_ok(sys, cmd, &[0])?;
    let after = sys.statvfs(cache).ok();
    Ok(match (before, after) {
        (Some(b), Some(a)) => a.avail.saturating_sub(b.avail),
        _ => 0,
    })
}

// ---- version comparison ----------------------------------------------------------

/// rpm's `rpmvercmp` (lib/rpmvercmp.c): `~` sorts before anything, `^`
/// after the end but before anything else, digit runs numerically and
/// newer than letter runs, a longer remainder newer.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (mut x, mut y) = (a.as_bytes(), b.as_bytes());
    let sep = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'~' && *c != b'^';
    loop {
        while x.first().is_some_and(sep) {
            x = x.get(1..).unwrap_or_default();
        }
        while y.first().is_some_and(sep) {
            y = y.get(1..).unwrap_or_default();
        }
        let (cx, cy) = (x.first().copied(), y.first().copied());
        if cx == Some(b'~') || cy == Some(b'~') {
            if cx != Some(b'~') {
                return Ordering::Greater;
            }
            if cy != Some(b'~') {
                return Ordering::Less;
            }
            x = x.get(1..).unwrap_or_default();
            y = y.get(1..).unwrap_or_default();
            continue;
        }
        if cx == Some(b'^') || cy == Some(b'^') {
            if cx.is_none() {
                return Ordering::Less;
            }
            if cy.is_none() {
                return Ordering::Greater;
            }
            if cx != Some(b'^') {
                return Ordering::Greater;
            }
            if cy != Some(b'^') {
                return Ordering::Less;
            }
            x = x.get(1..).unwrap_or_default();
            y = y.get(1..).unwrap_or_default();
            continue;
        }
        let (Some(fx), Some(_)) = (cx, cy) else {
            break;
        };
        let numeric = fx.is_ascii_digit();
        let class = |c: &u8| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let nx = x.iter().take_while(|c| class(c)).count();
        let ny = y.iter().take_while(|c| class(c)).count();
        let (sx, rx) = x.split_at(nx);
        let (sy, ry) = y.split_at(ny);
        if sy.is_empty() {
            // Different segment types: a number is newer.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let o = if numeric {
            let tx = trim_zeros(sx);
            let ty = trim_zeros(sy);
            tx.len().cmp(&ty.len()).then_with(|| tx.cmp(ty))
        } else {
            sx.cmp(sy)
        };
        if o != Ordering::Equal {
            return o;
        }
        x = rx;
        y = ry;
    }
    match (x.is_empty(), y.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|c| **c == b'0').count();
    s.get(n..).unwrap_or_default()
}

/// Compares two rpm `version-release[.arch]` strings: the version, then
/// the rest, each by [`rpmvercmp`].
pub fn rpm_vr_cmp(a: &str, b: &str) -> Ordering {
    let (va, ra) = a.split_once('-').unwrap_or((a, ""));
    let (vb, rb) = b.split_once('-').unwrap_or((b, ""));
    rpmvercmp(va, vb).then_with(|| rpmvercmp(ra, rb))
}

/// dpkg's version comparison (`dpkg --compare-versions`, lib/dpkg/version.c):
/// `[epoch:]upstream[-revision]`, `~` before anything (the end included),
/// letters before other characters, digit runs numerically. An epoch that
/// isn't a number (or is out of range) is `Err(Parse)`, never 0.
pub fn debvercmp(a: &str, b: &str) -> Result<Ordering> {
    Ok(deb_split(a)?.cmp_with(&deb_split(b)?))
}

/// A Debian version split into its parts (checked).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DebVersion<'a> {
    epoch: u64,
    upstream: &'a str,
    revision: &'a str,
}

impl DebVersion<'_> {
    pub(crate) fn cmp_with(&self, o: &DebVersion<'_>) -> Ordering {
        self.epoch
            .cmp(&o.epoch)
            .then_with(|| verrevcmp(self.upstream.as_bytes(), o.upstream.as_bytes()))
            .then_with(|| verrevcmp(self.revision.as_bytes(), o.revision.as_bytes()))
    }
}

pub(crate) fn deb_split(v: &str) -> Result<DebVersion<'_>> {
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) => {
            if e.is_empty() || !e.bytes().all(|c| c.is_ascii_digit()) {
                return Err(AdapterError::Parse("version epoch"));
            }
            let epoch = e
                .parse()
                .map_err(|_| AdapterError::Parse("version epoch"))?;
            (epoch, r)
        }
        None => (0, v),
    };
    let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
    Ok(DebVersion {
        epoch,
        upstream,
        revision,
    })
}

fn deb_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(b'~') => -1,
        Some(c) => i32::from(c).saturating_add(256),
    }
}

fn verrevcmp(mut a: &[u8], mut b: &[u8]) -> Ordering {
    let digit = |c: &u8| c.is_ascii_digit();
    while !a.is_empty() || !b.is_empty() {
        while a.first().is_some_and(|c| !digit(c)) || b.first().is_some_and(|c| !digit(c)) {
            let (oa, ob) = (deb_order(a.first().copied()), deb_order(b.first().copied()));
            if oa != ob {
                return oa.cmp(&ob);
            }
            a = a.get(1..).unwrap_or_default();
            b = b.get(1..).unwrap_or_default();
        }
        a = trim_zeros(a);
        b = trim_zeros(b);
        let na = a.iter().take_while(|c| digit(c)).count();
        let nb = b.iter().take_while(|c| digit(c)).count();
        let (da, ra) = a.split_at(na);
        let (db, rb) = b.split_at(nb);
        let o = da.len().cmp(&db.len()).then_with(|| da.cmp(db));
        if o != Ordering::Equal {
            return o;
        }
        a = ra;
        b = rb;
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::as_conversions
    )]

    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    /// Every runtime package name is `^[a-z0-9][a-z0-9.-]*$`: apt's
    /// blacklist escapes only `.` (`[.]`), dnf's excludepkgs and the
    /// harness's command lines take the names as they are. A name with
    /// `+` (or anything else) fails here until that escaping is extended.
    #[test]
    fn runtime_package_names_are_plain() {
        for p in RUNTIME_PACKAGES {
            let mut cs = p.chars();
            let first = cs.next().expect("a non-empty name");
            assert!(
                first.is_ascii_lowercase() || first.is_ascii_digit(),
                "{p}: the first character"
            );
            assert!(
                cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
                "{p}: only [a-z0-9.-]"
            );
        }
    }

    fn k(version: &str, flavour: &str) -> Kernel {
        Kernel {
            version: version.to_owned(),
            flavour: flavour.to_owned(),
            packages: vec![format!("linux-image-{version}")],
        }
    }

    fn removed(ks: &KeepSet) -> Vec<&str> {
        match ks {
            KeepSet::Remove(v) => v.iter().map(|k| k.version.as_str()).collect(),
            KeepSet::NothingUnknownRunning => panic!("unknown running"),
        }
    }

    /// The test server: 31 kernels, running 6.12.74 (two older ones and
    /// 28 newer, up to 7.2.12).
    #[test]
    fn keep_set_test_server_case() {
        let mut all = vec![k("6.12.72", ""), k("6.12.73", ""), k("6.12.74", "")];
        for minor in 75..=99 {
            all.push(k(&format!("6.12.{minor}"), ""));
        }
        for v in ["7.2.10", "7.2.11", "7.2.12"] {
            all.push(k(v, ""));
        }
        assert_eq!(all.len(), 31);
        let ks = keep_set(&all, "6.12.74");
        let r = removed(&ks);
        assert_eq!(r.len(), 28);
        for kept in ["6.12.74", "6.12.73", "7.2.12"] {
            assert!(!r.contains(&kept), "{kept}");
        }
        assert!(r.contains(&"6.12.72"));
        assert!(r.contains(&"7.2.11"));
        // Oldest first, as given.
        assert_eq!(r.first(), Some(&"6.12.72"));
        assert_eq!(r.last(), Some(&"7.2.11"));
    }

    #[test]
    fn keep_set_running_not_installed() {
        let all = vec![k("6.1.0-9-arm64", "arm64"), k("6.1.0-29-arm64", "arm64")];
        assert_eq!(
            keep_set(&all, "6.1.0-30-arm64"),
            KeepSet::NothingUnknownRunning
        );
        assert_eq!(
            keep_set(&[], "6.1.0-30-arm64"),
            KeepSet::NothingUnknownRunning
        );
        // A list naming a release twice can't be trusted.
        let dup = vec![k("1", ""), k("2", ""), k("2", ""), k("3", ""), k("4", "")];
        assert_eq!(keep_set(&dup, "3"), KeepSet::NothingUnknownRunning);
    }

    /// The keep set has at most three kernels, but only two when the
    /// running kernel is the newest (or the oldest): §21.12 removes every
    /// other kernel of the flavour, so a third one goes then.
    #[test]
    fn keep_set_three_or_fewer_removes_nothing() {
        for n in 1..=2 {
            let all: Vec<Kernel> = (1..=n).map(|i| k(&i.to_string(), "")).collect();
            for running in 1..=n {
                assert_eq!(
                    keep_set(&all, &running.to_string()),
                    KeepSet::Remove(Vec::new()),
                    "{n} {running}"
                );
            }
        }
        let three: Vec<Kernel> = (1..=3).map(|i| k(&i.to_string(), "")).collect();
        // Running the middle one: all three are the keep set.
        assert_eq!(keep_set(&three, "2"), KeepSet::Remove(Vec::new()));
        // Running the newest: it and the one before it stay.
        assert_eq!(removed(&keep_set(&three, "3")), vec!["1"]);
        // Running the oldest: nothing is older, so it and the newest stay.
        assert_eq!(removed(&keep_set(&three, "1")), vec!["2"]);
        let five: Vec<Kernel> = (1..=5).map(|i| k(&i.to_string(), "")).collect();
        assert_eq!(removed(&keep_set(&five, "5")), vec!["1", "2", "3"]);
        assert_eq!(removed(&keep_set(&five, "1")), vec!["2", "3", "4"]);
        assert_eq!(removed(&keep_set(&five, "3")), vec!["1", "4"]);
    }

    /// Ruling C15: the keep set is the running flavour's; another
    /// flavour's kernels are never removed.
    #[test]
    fn keep_set_by_flavour() {
        // Debian: -amd64 and -rt-amd64.
        let all = vec![
            k("6.12.70+deb13-amd64", "amd64"),
            k("6.12.70+deb13-rt-amd64", "rt-amd64"),
            k("6.12.71+deb13-amd64", "amd64"),
            k("6.12.71+deb13-rt-amd64", "rt-amd64"),
            k("6.12.72+deb13-amd64", "amd64"),
            k("6.12.72+deb13-rt-amd64", "rt-amd64"),
            k("6.12.73+deb13-amd64", "amd64"),
            k("6.12.73+deb13-rt-amd64", "rt-amd64"),
        ];
        assert_eq!(
            removed(&keep_set(&all, "6.12.72+deb13-amd64")),
            vec!["6.12.70+deb13-amd64"]
        );
        assert_eq!(
            removed(&keep_set(&all, "6.12.73+deb13-rt-amd64")),
            vec!["6.12.70+deb13-rt-amd64", "6.12.71+deb13-rt-amd64"]
        );
        // Ubuntu: -generic and -lowlatency.
        let all = vec![
            k("6.8.0-31-generic", "generic"),
            k("6.8.0-31-lowlatency", "lowlatency"),
            k("6.8.0-40-lowlatency", "lowlatency"),
            k("6.8.0-45-generic", "generic"),
            k("6.8.0-50-generic", "generic"),
            k("6.8.0-51-generic", "generic"),
            k("6.8.0-52-lowlatency", "lowlatency"),
        ];
        assert_eq!(
            removed(&keep_set(&all, "6.8.0-51-generic")),
            vec!["6.8.0-31-generic", "6.8.0-45-generic"]
        );
        assert_eq!(
            removed(&keep_set(&all, "6.8.0-40-lowlatency")),
            Vec::<&str>::new()
        );
        // rpm: the standard kernel and +64k / +rt.
        let all = vec![
            k("6.19.10-300.fc44.aarch64", ""),
            k("6.19.10-300.fc44.aarch64+64k", "64k"),
            k("7.1.4-200.fc44.aarch64", ""),
            k("7.2.3-200.fc44.aarch64", ""),
            k("7.3.9-200.fc44.aarch64", ""),
            k("7.3.9-200.fc44.aarch64+64k", "64k"),
        ];
        assert_eq!(
            removed(&keep_set(&all, "7.3.9-200.fc44.aarch64")),
            vec!["6.19.10-300.fc44.aarch64", "7.1.4-200.fc44.aarch64"]
        );
        assert_eq!(
            removed(&keep_set(&all, "7.3.9-200.fc44.aarch64+64k")),
            Vec::<&str>::new()
        );
    }

    /// A small deterministic generator (no crate): xorshift64.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Property: whatever the list, the running kernel is never removed,
    /// neither is the running flavour's newest nor its newest older one,
    /// no other flavour's kernel is, and every other kernel of the running
    /// flavour is.
    #[test]
    fn keep_set_never_removes_the_running_kernel() {
        let flavours = ["", "amd64", "rt-amd64", "64k"];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for case in 0..20_000 {
            let n = (rng.next() % 12) as usize;
            let all: Vec<Kernel> = (0..n)
                .map(|i| k(&format!("v{i}"), flavours[(rng.next() % 4) as usize]))
                .collect();
            let running = if n == 0 || rng.next().is_multiple_of(10) {
                "not-installed".to_owned()
            } else {
                format!("v{}", rng.next() % n as u64)
            };
            let ks = keep_set(&all, &running);
            let Some(pos) = all.iter().position(|k| k.version == running) else {
                assert_eq!(ks, KeepSet::NothingUnknownRunning, "case {case}");
                continue;
            };
            let KeepSet::Remove(r) = ks else {
                panic!("case {case}: running {running} is installed");
            };
            let fl = &all[pos].flavour;
            let same: Vec<usize> = (0..n).filter(|i| all[*i].flavour == *fl).collect();
            let newest = *same.last().unwrap();
            let previous = same.iter().copied().rev().find(|i| *i < pos);
            for x in &r {
                assert_ne!(x.version, running, "case {case}");
                assert_eq!(x.flavour, *fl, "case {case}");
                assert_ne!(x.version, all[newest].version, "case {case}");
                if let Some(p) = previous {
                    assert_ne!(x.version, all[p].version, "case {case}");
                }
            }
            let kept = same.len() - r.len();
            assert!((1..=3).contains(&kept), "case {case}");
            let want = same
                .iter()
                .filter(|i| **i != pos && **i != newest && Some(**i) != previous)
                .count();
            assert_eq!(r.len(), want, "case {case}");
        }
    }

    #[test]
    fn flavours() {
        for (r, f) in [
            ("6.12.74-amd64", "amd64"),
            ("6.12.86+deb13-arm64", "arm64"),
            ("6.12.86+deb13-rt-arm64", "rt-arm64"),
            ("6.12.86+deb13-arm64-16k", "arm64-16k"),
            ("6.1.0-28-amd64", "amd64"),
            ("6.1.0-28-rt-amd64", "rt-amd64"),
            ("6.1.0-28-cloud-amd64", "cloud-amd64"),
            ("6.1.0-0.deb11.17-amd64", "amd64"),
            ("6.8.0-45-generic", "generic"),
            ("6.8.0-45-lowlatency", "lowlatency"),
            ("6.8.0-1012-aws", "aws"),
            ("7.0.0-56-generic-64k", "generic-64k"),
            ("6.12.74", ""),
        ] {
            assert_eq!(deb_flavour(r), f, "{r}");
        }
        for (r, f) in [
            ("7.3.9-200.fc44.aarch64", ""),
            ("7.3.9-200.fc44.aarch64+64k", "64k"),
            ("5.14.0-427.el9.x86_64+rt", "rt"),
            ("6.19.10-300.fc44.x86_64+debug", "debug"),
            ("5.14.0-741.38.1.el9_9.aarch64", ""),
        ] {
            assert_eq!(rpm_flavour(r), f, "{r}");
        }
    }

    /// rpm's own cases (tests/rpmvercmp.at), plus 1.0 < 1.0.0.
    #[test]
    fn rpmvercmp_pairs() {
        for (a, b, o) in [
            ("1.0", "1.0.1", Less),
            ("2.0~rc1", "2.0", Less),
            ("1.0a", "1.0", Greater),
            ("1.0", "1.0.0", Less),
            ("1.0", "1.0", Equal),
            ("1.0", "2.0", Less),
            ("2.0", "1.0", Greater),
            ("2.0.1", "2.0.1", Equal),
            ("2.0", "2.0.1", Less),
            ("2.0.1", "2.0", Greater),
            ("2.0.1a", "2.0.1a", Equal),
            ("2.0.1a", "2.0.1", Greater),
            ("2.0.1", "2.0.1a", Less),
            ("5.5p1", "5.5p1", Equal),
            ("5.5p1", "5.5p2", Less),
            ("5.5p2", "5.5p1", Greater),
            ("5.5p10", "5.5p10", Equal),
            ("5.5p1", "5.5p10", Less),
            ("5.5p10", "5.5p1", Greater),
            ("10xyz", "10.1xyz", Less),
            ("10.1xyz", "10xyz", Greater),
            ("xyz10", "xyz10", Equal),
            ("xyz10", "xyz10.1", Less),
            ("xyz10.1", "xyz10", Greater),
            ("xyz.4", "xyz.4", Equal),
            ("xyz.4", "8", Less),
            ("8", "xyz.4", Greater),
            ("xyz.4", "2", Less),
            ("2", "xyz.4", Greater),
            ("5.5p2", "5.6p1", Less),
            ("5.6p1", "5.5p2", Greater),
            ("5.6p1", "6.5p1", Less),
            ("6.5p1", "5.6p1", Greater),
            ("6.0.rc1", "6.0", Greater),
            ("6.0", "6.0.rc1", Less),
            ("10b2", "10a1", Greater),
            ("10a2", "10b2", Less),
            ("1.0aa", "1.0aa", Equal),
            ("1.0a", "1.0aa", Less),
            ("1.0aa", "1.0a", Greater),
            ("10.0001", "10.0001", Equal),
            ("10.0001", "10.1", Equal),
            ("10.1", "10.0001", Equal),
            ("10.0001", "10.0039", Less),
            ("10.0039", "10.0001", Greater),
            ("4.999.9", "5.0", Less),
            ("5.0", "4.999.9", Greater),
            ("20101121", "20101121", Equal),
            ("20101121", "20101122", Less),
            ("20101122", "20101121", Greater),
            ("2_0", "2_0", Equal),
            ("2.0", "2_0", Equal),
            ("2_0", "2.0", Equal),
            ("a", "a", Equal),
            ("a+", "a+", Equal),
            ("a+", "a_", Equal),
            ("a_", "a+", Equal),
            ("+a", "+a", Equal),
            ("+a", "_a", Equal),
            ("_a", "+a", Equal),
            ("+_", "+_", Equal),
            ("_+", "+_", Equal),
            ("_+", "_+", Equal),
            ("+", "_", Equal),
            ("_", "+", Equal),
            ("1.0~rc1", "1.0~rc1", Equal),
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0~rc1", Greater),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~rc2", "1.0~rc1", Greater),
            ("1.0~rc1~git123", "1.0~rc1~git123", Equal),
            ("1.0~rc1~git123", "1.0~rc1", Less),
            ("1.0~rc1", "1.0~rc1~git123", Greater),
            ("1.0^", "1.0^", Equal),
            ("1.0^", "1.0", Greater),
            ("1.0", "1.0^", Less),
            ("1.0^git1", "1.0^git1", Equal),
            ("1.0^git1", "1.0", Greater),
            ("1.0", "1.0^git1", Less),
            ("1.0^git1", "1.0^git2", Less),
            ("1.0^git2", "1.0^git1", Greater),
            ("1.0^git1", "1.01", Less),
            ("1.01", "1.0^git1", Greater),
            ("1.0^20160101", "1.0^20160101", Equal),
            ("1.0^20160101", "1.0.1", Less),
            ("1.0.1", "1.0^20160101", Greater),
            ("1.0^20160101^git1", "1.0^20160101^git1", Equal),
            ("1.0^20160102", "1.0^20160101^git1", Greater),
            ("1.0^20160101^git1", "1.0^20160102", Less),
            ("1.0~rc1^git1", "1.0~rc1^git1", Equal),
            ("1.0~rc1^git1", "1.0~rc1", Greater),
            ("1.0~rc1", "1.0~rc1^git1", Less),
            ("1.0^git1~pre", "1.0^git1~pre", Equal),
            ("1.0^git1", "1.0^git1~pre", Greater),
            ("1.0^git1~pre", "1.0^git1", Less),
        ] {
            assert_eq!(rpmvercmp(a, b), o, "rpmvercmp {a} {b}");
        }
    }

    /// Debian policy §5.6.12: epoch, then upstream, then revision; `~`
    /// before everything (the end included), letters before non-letters.
    #[test]
    fn debvercmp_policy_pairs() {
        for (a, b, o) in [
            // Epoch.
            ("1:1.0", "2.0", Greater),
            ("0:1.0", "1.0", Equal),
            ("1:1.0", "1:1.0", Equal),
            ("2:0.1", "1:9.9", Greater),
            ("10:1", "9:1", Greater),
            // Tilde.
            ("1.0~rc1", "1.0", Less),
            ("1.0~~", "1.0~~a", Less),
            ("1.0~~a", "1.0~", Less),
            ("1.0~", "1.0", Less),
            ("1.0", "1.0a", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0-1~bpo12+1", "1.0-1", Less),
            // Revision.
            ("1.0-1", "1.0-2", Less),
            ("1.0-10", "1.0-9", Greater),
            ("1.0-1ubuntu1", "1.0-1", Greater),
            ("1.0-1+deb12u1", "1.0-1", Greater),
            ("1.0", "1.0-0", Equal),
            ("1.0-2-3", "1.0-2-2", Greater),
            ("1.0-2-1", "1.0-1-9", Greater),
            // Upstream.
            ("2.30-1", "2.4-1", Greater),
            ("1.0.0", "1.0", Greater),
            ("1.0a", "1.0+", Less),
            ("1.0+", "1.0.", Less),
            ("1.001", "1.1", Equal),
            ("6.12.122-1~deb12u1", "6.1.148-1", Greater),
        ] {
            assert_eq!(debvercmp(a, b).unwrap(), o, "debvercmp {a} {b}");
            let back = debvercmp(b, a).unwrap();
            assert_eq!(back, o.reverse(), "debvercmp {b} {a}");
        }
        assert!(debvercmp("a:1", "1").is_err());
    }
}
