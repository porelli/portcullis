//! `prior.json` (contract §21.9): what `enable` found before it changed
//! anything (the managed files' bytes, mode and owner, the units'
//! enablement and active state, the tooling it installed), so `disable`
//! puts it back exactly.
//!
//! Every file is read and written through a directory descriptor
//! ([`crate::safefs`]): a symlink anywhere refuses. A managed path that
//! holds a symlink, a directory or another non-regular file, a file over
//! 64 KiB or one with a setuid, setgid or sticky bit can't be recorded
//! exactly, so `enable` refuses it (fail closed).
//!
//! Each restore step is idempotent against the record: a file already
//! equal to its recorded bytes, mode and owner is left alone (and a file
//! that didn't exist and is gone is fine), a unit already in its recorded
//! state gets no call, a recorded package no longer installed is skipped.
//! The units' enablement goes first with every timer kept stopped, the
//! files only once the automatic tool's services are idle, and the timers
//! the record marks active start last ([`restore`], ruling R71).

use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::adapter::{Adapter, AdapterError, AutoServices};
use crate::distro::Family;
use crate::docs::{self, FileBefore, Prior, PriorFile, PriorUnit, PRIOR_FILE_CAP, V1};
use crate::exec::Cmd;
use crate::safefs::{self, Dir, FsError, Kind};
use crate::sys::{FsEvent, Sys, SYSTEMCTL};

/// `prior.json`'s name in the state dir.
pub const PRIOR_NAME: &str = "prior.json";

/// Directories `enable` may create for a managed file when they are
/// missing (ruling C27: dnf5's drop-in directory, `0:0` `0755`). Such a
/// directory is recorded as a path that didn't exist (`"existed": false`,
/// before the file in it), so `disable` removes it again, and only while
/// it is empty.
pub const CREATABLE_DIRS: &[&str] = &["/etc/dnf/automatic.conf.d"];

/// `systemctl` calls.
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(120);

/// A record or restore failure: what failed, for stderr. It never carries
/// a command's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorError(pub String);

impl fmt::Display for PriorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PriorError {}

/// A record or restore result.
pub type Result<T> = std::result::Result<T, PriorError>;

fn err(msg: impl Into<String>) -> PriorError {
    PriorError(msg.into())
}

/// A host path's parent directory and last component.
pub(crate) fn split(path: &str) -> Result<(&Path, &str)> {
    let p = Path::new(path);
    match (p.parent(), p.file_name().and_then(|n| n.to_str())) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(err(format!("{path}: not a file path"))),
    }
}

/// Opens a host path's directory; `None` when it (or a parent) is missing.
fn open_parent(sys: &dyn Sys, parent: &Path) -> Result<Option<Dir>> {
    match safefs::open_dir(sys, parent) {
        Ok(d) => Ok(Some(d)),
        Err(FsError::Missing) => Ok(None),
        Err(e) => Err(err(format!("{}: {e}", parent.display()))),
    }
}

// ---- record -------------------------------------------------------------------

/// Records the host before `enable` changes it: every managed file of `a`
/// (a creatable directory that is missing first), every unit, no package
/// yet (`enable` adds what it installs).
pub fn record(sys: &dyn Sys, a: &dyn Adapter, family: Family) -> Result<Prior> {
    let mut files: Vec<PriorFile> = Vec::new();
    for m in a.managed_files() {
        record_path(sys, &mut files, m.path)?;
    }
    let mut units = Vec::new();
    for u in a.units() {
        units.push(record_unit(sys, u)?);
    }
    Ok(Prior {
        v: V1,
        taken_at: sys.now(),
        family,
        files,
        units,
        packages_installed: Vec::new(),
    })
}

/// Adds the records a managed path needs that `files` doesn't hold yet
/// (its missing creatable directory, then the file). `enable` run again
/// uses it for a path its first record lacks; a recorded path is never
/// recorded again.
pub fn record_path(sys: &dyn Sys, files: &mut Vec<PriorFile>, path: &str) -> Result<()> {
    let (parent, _) = split(path)?;
    if let Some(dir) = parent.to_str().filter(|d| CREATABLE_DIRS.contains(d)) {
        if !files.iter().any(|f| f.path == dir) && open_parent(sys, parent)?.is_none() {
            files.push(PriorFile {
                path: dir.to_owned(),
                before: None,
            });
        }
    }
    if !files.iter().any(|f| f.path == path) {
        files.push(record_file(sys, path)?);
    }
    Ok(())
}

/// The record of one managed file.
fn record_file(sys: &dyn Sys, path: &str) -> Result<PriorFile> {
    let (parent, name) = split(path)?;
    let Some(dir) = open_parent(sys, parent)? else {
        return Ok(PriorFile {
            path: path.to_owned(),
            before: None,
        });
    };
    let refuse = |why: &str| {
        err(format!(
            "{path} is {why}: host care can't record it exactly"
        ))
    };
    match safefs::lstat(&dir, name).map_err(|e| err(format!("{path}: {e}")))? {
        None => Ok(PriorFile {
            path: path.to_owned(),
            before: None,
        }),
        Some(Kind::File) => {
            let (content, meta) = match safefs::read_regular(&dir, name, PRIOR_FILE_CAP) {
                Ok(r) => r,
                Err(FsError::TooLarge) => return Err(refuse("over 64 KiB")),
                Err(e) => return Err(err(format!("{path}: {e}"))),
            };
            if meta.mode > 0o777 {
                return Err(refuse("setuid, setgid or sticky"));
            }
            Ok(PriorFile {
                path: path.to_owned(),
                before: Some(FileBefore {
                    mode: meta.mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    content,
                }),
            })
        }
        Some(Kind::Symlink) => Err(refuse("a symlink")),
        Some(Kind::Dir) => Err(refuse("a directory")),
        Some(Kind::Other) => Err(refuse("not a regular file")),
    }
}

/// A unit's state: `systemctl is-enabled`'s word and whether it is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    /// `is-enabled`'s word (`not-found` for a unit systemd doesn't know).
    pub enabled: String,
    /// `is-active` said `active`, `activating` or `reloading`.
    pub active: bool,
}

fn word(bytes: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(bytes).ok()?.trim();
    let ok =
        !t.is_empty() && t.len() <= 32 && t.bytes().all(|c| c.is_ascii_lowercase() || c == b'-');
    ok.then(|| t.to_owned())
}

fn systemctl(args: &[&str]) -> Cmd {
    Cmd::new(SYSTEMCTL)
        .args(args.iter().copied())
        .timeout(SYSTEMCTL_TIMEOUT)
}

/// Reads a unit's state. `is-enabled` exits non-zero for every state but
/// the enabled ones, so its word decides; a unit systemd doesn't know
/// prints `not-found` (systemd ≥ 254) or, on older ones, nothing on stdout
/// and "No such file or directory" on stderr. Anything else is an error.
pub fn unit_state(sys: &dyn Sys, unit: &str) -> Result<UnitState> {
    let fail = |what: &str| err(format!("systemctl {what} {unit}: unexpected answer"));
    let out = sys
        .run(&systemctl(&["is-enabled", unit]))
        .map_err(|e| err(format!("systemctl is-enabled {unit}: {e}")))?;
    let enabled = match word(&out.stdout) {
        Some(w) => w,
        None if out.stdout.iter().all(u8::is_ascii_whitespace)
            && out.status != 0
            && String::from_utf8_lossy(&out.stderr).contains("No such file or directory") =>
        {
            "not-found".to_owned()
        }
        None => return Err(fail("is-enabled")),
    };
    let out = sys
        .run(&systemctl(&["is-active", unit]))
        .map_err(|e| err(format!("systemctl is-active {unit}: {e}")))?;
    let state = word(&out.stdout).ok_or_else(|| fail("is-active"))?;
    let active = matches!(state.as_str(), "active" | "activating" | "reloading");
    Ok(UnitState { enabled, active })
}

fn record_unit(sys: &dyn Sys, unit: &str) -> Result<PriorUnit> {
    let s = unit_state(sys, unit)?;
    if !docs::PRIOR_ENABLED_WORDS.contains(&s.enabled.as_str()) {
        return Err(err(format!(
            "{unit} is {}: host care can't record that state; set it to enabled, disabled or masked first",
            s.enabled
        )));
    }
    Ok(PriorUnit {
        name: unit.to_owned(),
        enabled: s.enabled,
        active: s.active,
    })
}

/// Runs one `systemctl <verb> <unit>`; a non-zero exit is an error named
/// as the command.
pub fn systemctl_do(sys: &dyn Sys, args: &[&str]) -> Result<()> {
    let line = format!("systemctl {}", args.join(" "));
    match sys.run(&systemctl(args)) {
        Ok(out) if out.status == 0 => Ok(()),
        Ok(out) => Err(err(format!("{line}: exited {}", out.status))),
        Err(e) => Err(err(format!("{line}: {e}"))),
    }
}

// ---- checks against the adapter ---------------------------------------------------

/// The bad field when `p` names a path, unit or package the adapter for
/// its family doesn't manage (`disable` never touches anything else, even
/// for a record root wrote by hand).
pub fn foreign(p: &Prior, a: &dyn Adapter) -> Option<(String, &'static str)> {
    let paths: Vec<&str> = a.managed_files().iter().map(|m| m.path).collect();
    for f in &p.files {
        if !paths.contains(&f.path.as_str()) && !CREATABLE_DIRS.contains(&f.path.as_str()) {
            return Some((f.path.clone(), "bad_path"));
        }
    }
    let units = a.units();
    if let Some(u) = p.units.iter().find(|u| !units.contains(&u.name.as_str())) {
        return Some((u.name.clone(), "bad_name"));
    }
    let tooling = a.tooling();
    if let Some(pk) = p
        .packages_installed
        .iter()
        .find(|pk| !tooling.contains(&pk.as_str()))
    {
        return Some((pk.clone(), "bad_packages_installed"));
    }
    None
}

// ---- restore ---------------------------------------------------------------------

/// Where a restore stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// `disable`'s step: 3 units, 4 files, 5 packages.
    pub step: u8,
    /// Files restored before it stopped (all of them after step 4).
    pub files_done: usize,
    /// What failed.
    pub error: PriorError,
}

/// How [`wait_idle`] gave up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitEnd {
    /// Still running after [`MAX_POLLS`] polls.
    Busy(Vec<&'static str>),
    /// A state that can't be read (never taken for idle or for a run):
    /// the service and why.
    Unreadable(&'static str, String),
}

/// Ruling R71: why [`restore`] refused before any file changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A recorded unit's enablement word now isn't one [`put_back`] could
    /// restore (checked before anything changes).
    Unrestorable {
        /// The unit.
        unit: String,
        /// Its `is-enabled` word.
        word: String,
    },
    /// The wait gave up; `back` is how putting the units back as this
    /// restore found them went.
    Wait {
        /// [`AutoServices::run`].
        run: &'static str,
        /// How the wait ended.
        end: WaitEnd,
        /// The put-back's outcome (the failures named).
        back: std::result::Result<(), String>,
    },
}

/// `journalctl -u` hint's unit: the first busy one.
fn first<'a>(busy: &[&'a str]) -> &'a str {
    busy.first().copied().unwrap_or_default()
}

impl Refusal {
    /// `disable`'s message (R58's wording, caller-neutral: the carrier
    /// says its own command). Nothing of the record was changed, the
    /// units are back as the disable found them (or the text says they
    /// couldn't be).
    pub fn disable_text(&self) -> String {
        let secs = RUN_WAIT.as_secs();
        match self {
            Refusal::Unrestorable { unit, word } => format!(
                "{unit} is {word}: disable may have to put the timers back as they are now, and it can't put that state back; set it to enabled, disabled or masked, then run the disable again; nothing was changed"
            ),
            Refusal::Wait { run, end, back } => match (end, back) {
                (WaitEnd::Busy(busy), Ok(())) => format!(
                    "{run} ({}) is still going after {secs} s: the timers are back as this disable found them; no file was changed; wait for it to finish (journalctl -u {}) and run the disable again",
                    busy.join(", "),
                    first(busy)
                ),
                (WaitEnd::Busy(busy), Err(e)) => format!(
                    "{run} ({}) is still going after {secs} s, and the timers couldn't be put back as they were ({e}): nothing else was changed (the package manager's configuration is still host care's); put them back by hand, or wait for the run to finish, then run the disable again",
                    busy.join(", ")
                ),
                (WaitEnd::Unreadable(u, why), Ok(())) => format!(
                    "the state of {u} can't be read ({why}): the timers are back as this disable found them; no file was changed; run the disable again"
                ),
                (WaitEnd::Unreadable(u, why), Err(e)) => format!(
                    "the state of {u} can't be read ({why}), and the timers couldn't be put back as they were ({e}): nothing else was changed (the package manager's configuration is still host care's); put them back by hand, then run the disable again"
                ),
            },
        }
    }

    /// A failed first enable's rollback: the enable's own changes are
    /// still in place, so this says what is kept (the caller adds that
    /// `prior.json` is kept and to run `hostcare disable`).
    pub fn rollback_text(&self) -> String {
        let secs = RUN_WAIT.as_secs();
        let kept = "the drop-ins and other files enable wrote are kept";
        match self {
            Refusal::Unrestorable { unit, word } => format!(
                "{unit} is {word}: putting the host back can't restore that state, so it didn't start; {kept}, the timers as enable left them"
            ),
            Refusal::Wait { run, end, back } => match (end, back) {
                (WaitEnd::Busy(busy), Ok(())) => format!(
                    "{run} ({}) is still going after {secs} s: {kept}, the timers as enable left them; wait for it to finish (journalctl -u {})",
                    busy.join(", "),
                    first(busy)
                ),
                (WaitEnd::Busy(busy), Err(e)) => format!(
                    "{run} ({}) is still going after {secs} s, and the timers couldn't be put back as enable left them ({e}): {kept}; put the timers back by hand, or wait for the run to finish (journalctl -u {})",
                    busy.join(", "),
                    first(busy)
                ),
                (WaitEnd::Unreadable(u, why), Ok(())) => format!(
                    "the state of {u} can't be read ({why}): {kept}, the timers as enable left them"
                ),
                (WaitEnd::Unreadable(u, why), Err(e)) => format!(
                    "the state of {u} can't be read ({why}), and the timers couldn't be put back as enable left them ({e}): {kept}; put the timers back by hand"
                ),
            },
        }
    }
}

/// Ruling R71's last step: every file and package is back, but these
/// units the record marks active didn't start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotStarted {
    /// Files restored (all of them).
    pub files_done: usize,
    /// The units that didn't start, in record order.
    pub units: Vec<String>,
    /// Each failure, named as its command.
    pub errors: Vec<String>,
}

/// Why [`restore`] didn't finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreError {
    /// A step failed part-way: nothing is rolled back, a re-run continues
    /// from what is left.
    Stopped(Stopped),
    /// Refused before any file changed; the units are back as they were
    /// before this restore (or [`Refusal::Wait`]'s `back` says they
    /// couldn't be).
    Refused(Refusal),
    /// The last step: the timers the record marks active didn't all
    /// start (every other unit call, file and package done); a re-run
    /// starts them.
    NotStarted(NotStarted),
}

/// [`restore`]'s notes (a recorded-missing directory left because
/// something else is in it now), in order.
pub type Notes = Vec<String>;

/// Ruling R71 (R58's bound and poll): how long [`restore`] waits for the
/// automatic tool's services to be idle, and how often it reads them.
pub const RUN_WAIT: Duration = Duration::from_secs(3600);
/// [`RUN_WAIT`]'s poll.
pub const RUN_POLL: Duration = Duration::from_secs(5);
/// The wait's bound as a count: at most this many [`RUN_POLL`] sleeps
/// (= [`RUN_WAIT`]), so a clock step can neither cut it short nor stretch
/// it.
pub const MAX_POLLS: u32 = 720;

/// Restores `p` (§21.9), in the order ruling R71 sets:
/// 3. each unit's recorded enablement, with every unit stopped (the
///    timers start no new run of the automatic tool), then a bounded wait
///    ([`MAX_POLLS`] × [`RUN_POLL`]) until every
///    [`Adapter::auto_services`] is idle — a run never stopped, a queued
///    start job counted as a run;
/// 4. only then the files (the drop-ins holding the runtime packages
///    back among them: no run reads the pre-host-care configuration while
///    host care's units are still on, and none reads a half-restored one);
/// 5. the packages, and last the units the record marks active started
///    (after the package removal, so no run of the automatic tool overlaps
///    the purge).
///
/// A run still going after the bound, or a state that can't be read, puts
/// the units back as they were before this call and refuses
/// ([`RestoreError::Refused`]) with every file untouched. `notes` gets the
/// notes as they come, so a caller prints them on a failure too.
///
/// An interrupt (SIGINT, SIGTERM, SIGHUP) ends the process where it is
/// (the crate has no signal handler: `unsafe_code` is forbidden): during
/// the wait that leaves the units stopped at their recorded enablement and
/// every file in place, a state a re-run continues from (R75).
pub fn restore(
    sys: &dyn Sys,
    a: &dyn Adapter,
    p: &Prior,
    notes: &mut Notes,
) -> std::result::Result<(), RestoreError> {
    let stop = |step: u8, files_done: usize| {
        move |error: PriorError| {
            RestoreError::Stopped(Stopped {
                step,
                files_done,
                error,
            })
        }
    };
    // Step 3.
    let before = snapshot_units(sys, p)?;
    for u in &p.units {
        let held = PriorUnit {
            name: u.name.clone(),
            enabled: u.enabled.clone(),
            active: false,
        };
        if let Err(e) = restore_unit(sys, &held) {
            // As on a refused wait: the units back as this call found
            // them, the result named.
            let text = match put_back(sys, &before) {
                Ok(()) => format!("{e}; the timers were put back as they were before this step"),
                Err(b) => format!("{e}; putting the timers back as they were failed too ({b})"),
            };
            return Err(stop(3, 0)(PriorError(text)));
        }
    }
    let svc = a.auto_services();
    if let Err(end) = wait_idle(sys, &svc) {
        let back = put_back(sys, &before);
        return Err(RestoreError::Refused(Refusal::Wait {
            run: svc.run,
            end,
            back,
        }));
    }
    // Step 4.
    let done = restore_files(sys, p, notes).map_err(|(files_done, error)| {
        RestoreError::Stopped(Stopped {
            step: 4,
            files_done,
            error,
        })
    })?;
    // Step 5.
    remove_packages(sys, a, p).map_err(stop(5, done))?;
    start_units(sys, p).map_err(|(units, errors)| {
        RestoreError::NotStarted(NotStarted {
            files_done: done,
            units,
            errors,
        })
    })
}

/// Starts every unit the record marks active (and not masked) that isn't
/// running; every one is tried, the failures named.
fn start_units(sys: &dyn Sys, p: &Prior) -> std::result::Result<(), (Vec<String>, Vec<String>)> {
    let (mut units, mut errors) = (Vec::new(), Vec::new());
    for u in p
        .units
        .iter()
        .filter(|u| u.active && want(&u.enabled) != Want::Masked)
    {
        if let Err(e) = restore_unit(sys, u) {
            units.push(u.name.clone());
            errors.push(e.0);
        }
    }
    if units.is_empty() {
        Ok(())
    } else {
        Err((units, errors))
    }
}

/// The recorded units as they are now (what [`put_back`] restores). A
/// state that can't be put back exactly refuses before anything changes.
fn snapshot_units(sys: &dyn Sys, p: &Prior) -> std::result::Result<Vec<PriorUnit>, RestoreError> {
    let mut out = Vec::new();
    for u in &p.units {
        let s = unit_state(sys, &u.name).map_err(|error| {
            RestoreError::Stopped(Stopped {
                step: 3,
                files_done: 0,
                error,
            })
        })?;
        if s.enabled != "not-found" && !docs::PRIOR_ENABLED_WORDS.contains(&s.enabled.as_str()) {
            return Err(RestoreError::Refused(Refusal::Unrestorable {
                unit: u.name.clone(),
                word: s.enabled,
            }));
        }
        out.push(PriorUnit {
            name: u.name.clone(),
            enabled: s.enabled,
            active: s.active,
        });
    }
    Ok(out)
}

/// Puts the units back as [`snapshot_units`] found them; every failure
/// named.
fn put_back(sys: &dyn Sys, before: &[PriorUnit]) -> std::result::Result<(), String> {
    let mut failed = Vec::new();
    for u in before {
        if let Err(e) = restore_unit(sys, u) {
            failed.push(e.0);
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

/// Waits, bounded by [`MAX_POLLS`] sleeps, until every service of `svc`
/// is idle.
fn wait_idle(sys: &dyn Sys, svc: &AutoServices) -> std::result::Result<(), WaitEnd> {
    let mut slept: u32 = 0;
    loop {
        let mut busy = Vec::new();
        for u in &svc.units {
            match run_state(sys, u) {
                Ok(RunState::Idle) => {}
                Ok(RunState::Busy) => busy.push(*u),
                Err(e) => return Err(WaitEnd::Unreadable(u, e.0)),
            }
        }
        if busy.is_empty() {
            return Ok(());
        }
        if slept >= MAX_POLLS {
            return Err(WaitEnd::Busy(busy));
        }
        if slept == 0 {
            say(&format!(
                "waiting for {} ({}) to finish before the package manager's configuration is put back (at most {} s; a run is never stopped mid-way)",
                svc.run,
                busy.join(", "),
                RUN_WAIT.as_secs()
            ));
        }
        sys.sleep(RUN_POLL);
        slept = slept.saturating_add(1);
    }
}

fn say(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "hostcare: {text}");
}

/// A service's run state ([`run_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// `ActiveState` inactive or failed, and no job queued.
    Idle,
    /// Anything running, starting, stopping, or a queued job (a start a
    /// timer queued isn't cancelled by stopping the timer).
    Busy,
}

/// `systemctl show -p ActiveState -p Job <unit>` (R58's reading, plus the
/// queued job): `ActiveState` exactly once — inactive / failed idle;
/// active, activating, deactivating, reloading, refreshing, maintenance
/// busy —, `Job` empty or absent (none) or a number (queued: busy). A
/// unit systemd doesn't know reads inactive. Any other line or word, a
/// non-zero exit or a truncated output is an error.
pub fn run_state(sys: &dyn Sys, unit: &str) -> Result<RunState> {
    let line = format!("systemctl show -p ActiveState -p Job {unit}");
    let out = sys
        .run(&systemctl(&[
            "show",
            "-p",
            "ActiveState",
            "-p",
            "Job",
            unit,
        ]))
        .map_err(|e| err(format!("{line}: {e}")))?;
    if out.status != 0 {
        return Err(err(format!("{line}: exited {}", out.status)));
    }
    if out.truncated {
        return Err(err(format!("{line}: output over the cap")));
    }
    let bad = || err(format!("{line}: unexpected answer"));
    let text = std::str::from_utf8(&out.stdout).map_err(|_| bad())?;
    let (mut state, mut job) = (None, false);
    for l in text.lines().filter(|l| !l.is_empty()) {
        if let Some(v) = l.strip_prefix("ActiveState=") {
            if state.is_some() {
                return Err(bad());
            }
            state = Some(match v {
                "inactive" | "failed" => RunState::Idle,
                "active" | "activating" | "deactivating" | "reloading" | "refreshing"
                | "maintenance" => RunState::Busy,
                _ => return Err(bad()),
            });
        } else if let Some(v) = l.strip_prefix("Job=") {
            if !v.bytes().all(|c| c.is_ascii_digit()) || v.len() > 10 {
                return Err(bad());
            }
            job = !v.is_empty() && v.bytes().any(|c| c != b'0');
        } else {
            return Err(bad());
        }
    }
    match state {
        None => Err(bad()),
        Some(_) if job => Ok(RunState::Busy),
        Some(s) => Ok(s),
    }
}

/// Restores every recorded file, last recorded first (a file before the
/// directory it was created in). The count restored, or the count so far
/// and the error.
pub fn restore_files(
    sys: &dyn Sys,
    p: &Prior,
    notes: &mut Notes,
) -> std::result::Result<usize, (usize, PriorError)> {
    let mut done: usize = 0;
    for f in p.files.iter().rev() {
        restore_file(sys, f, notes).map_err(|e| (done, e))?;
        done = done.saturating_add(1);
    }
    Ok(done)
}

fn restore_file(sys: &dyn Sys, f: &PriorFile, notes: &mut Notes) -> Result<()> {
    let (parent, name) = split(&f.path)?;
    let ctx = |e: FsError| err(format!("{}: {e}", f.path));
    match &f.before {
        Some(b) => {
            let dir = open_parent(sys, parent)?
                .ok_or_else(|| err(format!("{}: its directory is missing", f.path)))?;
            if let Ok((bytes, meta)) = safefs::read_regular(&dir, name, PRIOR_FILE_CAP) {
                if bytes == b.content
                    && meta.mode == b.mode
                    && meta.uid == b.uid
                    && meta.gid == b.gid
                {
                    return Ok(());
                }
            }
            sys.fs_event(&FsEvent::Write(Path::new(&f.path)));
            safefs::write_atomic(&dir, name, &b.content, b.mode, b.uid, b.gid).map_err(ctx)
        }
        None => {
            let Some(dir) = open_parent(sys, parent)? else {
                return Ok(());
            };
            match safefs::lstat(&dir, name).map_err(ctx)? {
                None => Ok(()),
                Some(Kind::Dir) => match safefs::rmdir(sys, &dir, name) {
                    Err(FsError::NotEmpty) => {
                        notes.push(format!(
                            "left {}: host care created it, but it holds other files now",
                            f.path
                        ));
                        Ok(())
                    }
                    other => other.map_err(ctx),
                },
                Some(_) => safefs::unlink(sys, &dir, name).map_err(ctx),
            }
        }
    }
}

/// What a recorded `is-enabled` word asks of the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    Enabled,
    Disabled,
    Masked,
    /// `static`, `indirect`, `generated`: no enablement call, only not
    /// masked.
    Leave,
}

fn want(word: &str) -> Want {
    match word {
        "enabled" => Want::Enabled,
        "disabled" | "not-found" => Want::Disabled,
        "masked" => Want::Masked,
        _ => Want::Leave,
    }
}

/// Puts every unit back to its recorded enablement and active state; a
/// unit already there gets no call.
pub fn restore_units(sys: &dyn Sys, p: &Prior) -> Result<()> {
    for u in &p.units {
        restore_unit(sys, u)?;
    }
    Ok(())
}

fn restore_unit(sys: &dyn Sys, u: &PriorUnit) -> Result<()> {
    let cur = unit_state(sys, &u.name)?;
    let w = want(&u.enabled);
    let name = u.name.as_str();
    let enabled_ok = cur.enabled == u.enabled
        || match w {
            // Not enableable now (static, indirect, generated) is as
            // disabled as it gets: no call.
            Want::Disabled => matches!(
                cur.enabled.as_str(),
                "disabled" | "not-found" | "static" | "indirect" | "generated"
            ),
            Want::Leave => cur.enabled != "masked" && cur.enabled != "enabled",
            Want::Enabled | Want::Masked => false,
        };
    if !u.active && cur.active {
        systemctl_do(sys, &["stop", name])?;
    }
    if !enabled_ok {
        if w != Want::Masked && cur.enabled == "masked" {
            systemctl_do(sys, &["unmask", name])?;
        }
        match w {
            Want::Enabled => systemctl_do(sys, &["enable", name])?,
            Want::Disabled => systemctl_do(sys, &["disable", name])?,
            Want::Masked => systemctl_do(sys, &["mask", name])?,
            Want::Leave if cur.enabled == "enabled" => systemctl_do(sys, &["disable", name])?,
            Want::Leave => {}
        }
    }
    if u.active && !cur.active && w != Want::Masked {
        systemctl_do(sys, &["start", name])?;
    }
    Ok(())
}

/// Removes the recorded packages that are still installed.
pub fn remove_packages(sys: &dyn Sys, a: &dyn Adapter, p: &Prior) -> Result<()> {
    if p.packages_installed.is_empty() {
        return Ok(());
    }
    let adapter_err = |what: &str, e: AdapterError| err(format!("{what}: {e}"));
    let missing = a
        .missing_packages(sys)
        .map_err(|e| adapter_err("listing the installed tooling", e))?;
    let installed: Vec<String> = p
        .packages_installed
        .iter()
        .filter(|pk| !missing.contains(&pk.as_str()))
        .cloned()
        .collect();
    if installed.is_empty() {
        return Ok(());
    }
    a.remove(sys, &installed)
        .map_err(|e| adapter_err(&format!("removing {}", installed.join(" ")), e))
}

// ---- the file ----------------------------------------------------------------------

/// Why `prior.json` couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// Nothing at its path (neither `-e` nor `-L`): the state dir is
    /// missing, or holds no entry by that name.
    Missing,
    /// Something is there that isn't a valid `prior.json`: `file` is the
    /// record's entry at fault (its path) or `prior.json`, `field` the
    /// reader id or what is wrong.
    Invalid {
        /// The file the fault is in.
        file: String,
        /// The bad field.
        field: String,
    },
}

fn invalid(file: &str, field: impl Into<String>) -> ReadError {
    ReadError::Invalid {
        file: file.to_owned(),
        field: field.into(),
    }
}

/// Reads `prior.json` from the state dir (`None`: no state dir).
pub fn read(sys: &dyn Sys, dir: Option<&Dir>) -> std::result::Result<Prior, ReadError> {
    let Some(dir) = dir else {
        return Err(ReadError::Missing);
    };
    match safefs::lstat(dir, PRIOR_NAME) {
        Ok(None) => return Err(ReadError::Missing),
        Ok(Some(Kind::File)) => {}
        Ok(Some(_)) => return Err(invalid(PRIOR_NAME, "not a regular file")),
        Err(e) => return Err(invalid(PRIOR_NAME, e.to_string())),
    }
    let bytes = match safefs::read_regular(dir, PRIOR_NAME, docs::PRIOR_CAP) {
        Ok((b, _)) => b,
        Err(FsError::TooLarge) => return Err(invalid(PRIOR_NAME, "too_large")),
        Err(e) => return Err(invalid(PRIOR_NAME, e.to_string())),
    };
    docs::decode::<Prior>(&bytes, sys.now()).map_err(|e| {
        let file = docs::prior_fault_file(&bytes).unwrap_or_else(|| PRIOR_NAME.to_owned());
        invalid(&file, e.id())
    })
}

/// Writes `prior.json` (`0600`, [`Sys::own_ids`]) atomically.
pub fn write(sys: &dyn Sys, dir: &Dir, p: &Prior) -> Result<()> {
    let bytes = p
        .to_bytes()
        .map_err(|e| err(format!("{PRIOR_NAME}: {}", e.id())))?;
    let (uid, gid) = sys.own_ids();
    sys.fs_event(&FsEvent::Write(&dir.path().join(PRIOR_NAME)));
    safefs::write_atomic(dir, PRIOR_NAME, &bytes, 0o600, uid, gid)
        .map_err(|e| err(format!("{}/{PRIOR_NAME}: {e}", dir.path().display())))
}

/// Removes `prior.json`.
pub fn remove(sys: &dyn Sys, dir: &Dir) -> Result<()> {
    safefs::unlink(sys, dir, PRIOR_NAME)
        .map_err(|e| err(format!("{}/{PRIOR_NAME}: {e}", dir.path().display())))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::exec::{ExecError, Output};
    use crate::fakesys::FakeSys;

    #[test]
    fn the_poll_bound_is_the_wait() {
        assert_eq!(RUN_POLL.checked_mul(MAX_POLLS), Some(RUN_WAIT));
    }

    fn read(answer: std::result::Result<Output, ExecError>) -> Result<RunState> {
        let sys = FakeSys::new(Path::new("/nonexistent"), jiff::Timestamp::UNIX_EPOCH);
        sys.on(
            SYSTEMCTL,
            &["show", "-p", "ActiveState", "-p", "Job", "x.service"],
            answer,
        );
        run_state(&sys, "x.service")
    }

    /// R71: R58's ActiveState words, plus the queued job; anything else
    /// (an empty word, an unknown line, a duplicate, a non-zero exit, a
    /// truncated output, no answer) is an error, never idle.
    #[test]
    fn run_state_reads_active_state_and_the_job() {
        for (text, want) in [
            ("ActiveState=inactive\nJob=\n", RunState::Idle),
            ("ActiveState=failed\n", RunState::Idle),
            ("Job=\nActiveState=inactive\n", RunState::Idle),
            ("ActiveState=inactive\nJob=0\n", RunState::Idle),
            ("ActiveState=inactive\nJob=12\n", RunState::Busy),
            ("ActiveState=failed\nJob=3\n", RunState::Busy),
            ("ActiveState=active\nJob=\n", RunState::Busy),
            ("ActiveState=activating\n", RunState::Busy),
            ("ActiveState=deactivating\n", RunState::Busy),
            ("ActiveState=reloading\n", RunState::Busy),
            ("ActiveState=refreshing\n", RunState::Busy),
            ("ActiveState=maintenance\n", RunState::Busy),
        ] {
            assert_eq!(read(Ok(Output::ok(text))).unwrap(), want, "{text:?}");
        }
        for text in [
            "",
            "\n",
            "ActiveState=\n",
            "ActiveState=unknown\n",
            "ActiveState=Inactive\n",
            "Job=\n",
            "ActiveState=inactive\nActiveState=inactive\n",
            "ActiveState=inactive\nJob=x\n",
            "ActiveState=inactive\nJob=12345678901\n",
            "ActiveState=inactive\nLoadState=loaded\n",
            "ActiveState=inactive \n",
        ] {
            assert!(read(Ok(Output::ok(text))).is_err(), "{text:?}");
        }
        let exit3 = Output {
            status: 3,
            stdout: b"ActiveState=inactive\n".to_vec(),
            ..Output::default()
        };
        assert!(read(Ok(exit3)).is_err());
        let cut = Output {
            truncated: true,
            ..Output::ok("ActiveState=inactive\n")
        };
        assert!(read(Ok(cut)).is_err());
        assert!(read(Err(ExecError::NotFound)).is_err());
    }
}
