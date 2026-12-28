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
];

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
    /// Its installed packages, exact names.
    pub packages: Vec<String>,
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
    /// Files the automatic tool reads after [`Adapter::managed_files`],
    /// which could override them (host paths). Not empty: report them and
    /// don't enable (fail closed); an `Err` likewise.
    fn config_overrides(&self, sys: &dyn Sys) -> Result<Vec<String>>;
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
/// and isn't the newest. A running release the list doesn't hold (a
/// flavour such as `+64k`, `rt`, a debug kernel) is unidentifiable: no
/// reason (ruling C12).
pub(crate) fn kernel_mismatch(running: &str, kernels: &[Kernel]) -> bool {
    kernels.iter().any(|k| k.version == running)
        && kernels.last().is_some_and(|n| n.version != running)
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
