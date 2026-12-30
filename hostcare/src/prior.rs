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

use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::adapter::{Adapter, AdapterError};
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
    /// `disable`'s step: 3 files, 4 units, 5 packages.
    pub step: u8,
    /// Files restored before it stopped (all of them after step 3).
    pub files_done: usize,
    /// What failed.
    pub error: PriorError,
}

/// [`restore`]'s notes (a recorded-missing directory left because
/// something else is in it now), in order.
pub type Notes = Vec<String>;

/// Restores `p` (§21.9): files, then units, then the packages. `notes`
/// gets the notes as they come, so a caller prints them on a failure too.
pub fn restore(
    sys: &dyn Sys,
    a: &dyn Adapter,
    p: &Prior,
    notes: &mut Notes,
) -> std::result::Result<(), Stopped> {
    let done = restore_files(sys, p, notes).map_err(|(files_done, error)| Stopped {
        step: 3,
        files_done,
        error,
    })?;
    let stop = |step: u8| {
        move |error: PriorError| Stopped {
            step,
            files_done: done,
            error,
        }
    };
    restore_units(sys, p).map_err(stop(4))?;
    remove_packages(sys, a, p).map_err(stop(5))?;
    Ok(())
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
