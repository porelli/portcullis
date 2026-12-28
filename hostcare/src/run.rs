//! The subcommands that change the host (contract §21.14). Task 11:
//! `check-host`'s checks, `enable` (steps 1–7; Task 12 adds step 8, the
//! one `run`) and `disable`.

use std::fmt;
use std::path::Path;

use jiff::Timestamp;

use crate::adapter::{adapter_for, Adapter};
use crate::distro::{self, Distro, Family};
use crate::docs::{
    self, Carrier, Config, Prior, Settings, SettingsContent, SettingsSource, StoredSettings, V1,
};
use crate::lock::{self, LockError, RunLock};
use crate::prior::{self, PriorError, ReadError, Stopped, CREATABLE_DIRS};
use crate::safefs::{self, Dir, FsError};
use crate::state::{self, StateError, STATE_DIR, STATE_DIR_NAME, STATE_PARENT};
use crate::sys::{FsEvent, Sys};

/// `enable`'s failure: its exit code is [`EnableError::exit_code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableError {
    /// The host isn't supported, or another file would override host
    /// care's settings (exit 3, nothing changed).
    Unsupported(String),
    /// A step failed (exit 1); what this enable changed was undone, or the
    /// message says what is left.
    Failed(String),
    /// Another `hostcare` holds the run lock (exit 6, nothing changed).
    Busy,
}

impl EnableError {
    /// §21.14's exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            EnableError::Unsupported(_) => 3,
            EnableError::Failed(_) => 1,
            EnableError::Busy => 6,
        }
    }
}

impl fmt::Display for EnableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnableError::Unsupported(why) => write!(f, "unsupported {why}"),
            EnableError::Failed(why) => f.write_str(why),
            EnableError::Busy => LockError::Busy.fmt(f),
        }
    }
}

impl std::error::Error for EnableError {}

/// `disable`'s failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisableError {
    /// Exit 1: stderr is the message (what was done and what is left, or
    /// why nothing was changed).
    Failed(String),
    /// Another `hostcare` holds the run lock (exit 6, nothing changed).
    Busy,
}

impl DisableError {
    /// §21.14's exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            DisableError::Failed(_) => 1,
            DisableError::Busy => 6,
        }
    }
}

impl fmt::Display for DisableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisableError::Failed(why) => f.write_str(why),
            DisableError::Busy => LockError::Busy.fmt(f),
        }
    }
}

impl std::error::Error for DisableError {}

// ---- check-host -------------------------------------------------------------------

/// A supported host: its distribution and adapter.
pub struct Host {
    /// The distribution.
    pub distro: Distro,
    /// Its package manager.
    pub adapter: Box<dyn Adapter>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("distro", &self.distro)
            .finish()
    }
}

/// `check-host` (§21.14), also `enable`'s step 1: the distribution is
/// supported, and no file the automatic tool reads after host care's
/// drop-in could override it (ruling C27: a listed file, or a failure to
/// list them, refuses). Changes nothing, needs no config. `Err` is the
/// reason `check-host` prints after `unsupported `.
pub fn check_host(sys: &dyn Sys) -> Result<Host, String> {
    let distro = distro::detect(sys).map_err(|u| u.0)?;
    let adapter = adapter_for(&distro);
    match adapter.config_overrides(sys) {
        Ok(files) if files.is_empty() => Ok(Host { distro, adapter }),
        Ok(files) => Err(format!(
            "{} would override host care's settings for the automatic updates: move it before host care's drop-in or remove it",
            files.join(", ")
        )),
        Err(e) => Err(format!(
            "the automatic tool's configuration can't be checked: {e}"
        )),
    }
}

// ---- enable ---------------------------------------------------------------------------

/// A settings document with `c`'s content (the managed files' content
/// functions read the document).
fn settings_doc(c: &SettingsContent, seq: u64, now: Timestamp) -> Settings {
    Settings {
        v: V1,
        seq,
        mode: c.mode,
        window: c.window.clone(),
        grace_days: c.grace_days,
        updates: c.updates,
        written_at: now,
        actor: "cli:root".to_owned(),
    }
}

/// `hostcare enable [--settings-stdin]` (§21.14), steps 1–7:
/// 1. `check-host` ([`check_host`]);
/// 2. the run lock;
/// 3. without a `prior.json`: record the host and write it before
///    anything changes (with one, keep it: never re-record over a live
///    one, only add a path or unit it lacks);
/// 4. install the missing tooling (added to `packages_installed` before
///    the install, so an install that fails half-way is still undone);
/// 5. write the managed files (`0644`, root's), then check their keys'
///    effective values ([`Adapter::effective_overrides`], ruling C27);
/// 6. `systemctl enable --now` the units (unmasked first);
/// 7. store `settings` with source `cli` in `state.json`.
///
/// A failure in steps 4–7 of an enable that wrote `prior.json` restores
/// the host from it, removes it (and the state dir, when this enable made
/// it) and fails: nothing of host care is left. When `prior.json` was
/// already there (enable run again), nothing is undone: host care stays
/// on with its first record, and the message says so.
pub fn enable(sys: &dyn Sys, cfg: &Config, settings: Option<Settings>) -> Result<(), EnableError> {
    let _ = cfg;
    let host = check_host(sys).map_err(EnableError::Unsupported)?;
    let a = host.adapter.as_ref();
    let _lock: RunLock = lock::take(sys).map_err(|e| match e {
        LockError::Busy => EnableError::Busy,
        e @ LockError::Fs(_) => EnableError::Failed(e.to_string()),
    })?;
    let failed = |e: &dyn fmt::Display| EnableError::Failed(e.to_string());

    // Step 3 (and the checks that must pass before anything changes).
    let (dir, made_dir) = state::create(sys).map_err(|e| failed(&e))?;
    let mut st = state::load(&dir).map_err(|e| {
        undo_dir(sys, made_dir);
        failed(&e)
    })?;
    if let Some(s) = &settings {
        docs::settings_apply(st.settings.as_ref(), s).map_err(|e| {
            undo_dir(sys, made_dir);
            EnableError::Failed(format!(
                "the settings were refused ({}): a newer seq is stored",
                e.id()
            ))
        })?;
    }
    let (mut record, fresh) = match prior::read(sys, Some(&dir)) {
        Ok(p) => (p, false),
        Err(ReadError::Missing) => {
            let p = prior::record(sys, a, host.distro.family).map_err(|e| {
                undo_dir(sys, made_dir);
                failed(&e)
            })?;
            (p, true)
        }
        Err(ReadError::Invalid { file, field }) => {
            return Err(EnableError::Failed(format!(
                "{} is invalid ({file}: {field}): fix it by hand (or put back a copy of it), then run the enable again; nothing was changed",
                prior_path()
            )))
        }
    };
    if !fresh && record.family != host.distro.family {
        return Err(EnableError::Failed(format!(
            "{} was recorded on {}, this host is {}: run hostcare disable first; nothing was changed",
            prior_path(),
            record.family,
            host.distro.family
        )));
    }
    let extended = extend(sys, a, &mut record).map_err(|e| {
        if fresh {
            undo_dir(sys, made_dir);
        }
        failed(&e)
    })?;
    if fresh || extended {
        prior::write(sys, &dir, &record).map_err(|e| {
            if fresh {
                undo_dir(sys, made_dir);
            }
            failed(&e)
        })?;
    }

    // Steps 4–7.
    let content = match &settings {
        Some(s) => s.content(),
        None => st
            .settings
            .as_ref()
            .map_or_else(SettingsContent::defaults, |s| s.content.clone()),
    };
    let doc = settings_doc(&content, 1, sys.now());
    let changed = enable_steps(sys, a, &dir, &mut record, &doc).and_then(|()| {
        if let Some(s) = &settings {
            st.settings = Some(StoredSettings {
                seq: s.seq,
                source: SettingsSource::Cli,
                content: s.content(),
            });
            state::save(sys, &dir, &st).map_err(|e| PriorError(format!("step 7: {e}")))?;
        }
        Ok(())
    });
    let Err(e) = changed else {
        return Ok(());
    };
    if !fresh {
        return Err(EnableError::Failed(format!(
            "enable failed at {e}; host care stays on with its first record ({}) kept: fix the cause and run the enable again, or run hostcare disable",
            prior_path()
        )));
    }
    match rollback(sys, a, &dir, made_dir, &record) {
        Ok(()) => Err(EnableError::Failed(format!(
            "enable failed at {e}; everything it changed was restored"
        ))),
        Err(r) => Err(EnableError::Failed(format!(
            "enable failed at {e}, and putting the host back failed too ({r}); {} is kept: run hostcare disable",
            prior_path()
        ))),
    }
}

fn prior_path() -> String {
    format!("{STATE_DIR}/{}", prior::PRIOR_NAME)
}

/// Adds the records an existing `prior.json` lacks (a managed path or
/// unit of this adapter); `true` when it added any.
fn extend(sys: &dyn Sys, a: &dyn Adapter, p: &mut Prior) -> Result<bool, PriorError> {
    let before = (p.files.len(), p.units.len());
    for m in a.managed_files() {
        prior::record_path(sys, &mut p.files, m.path)?;
    }
    for u in a.units() {
        if !p.units.iter().any(|r| r.name == u) {
            let s = prior::unit_state(sys, u)?;
            if !docs::PRIOR_ENABLED_WORDS.contains(&s.enabled.as_str()) {
                return Err(PriorError(format!(
                    "{u} is {}: host care can't record that state",
                    s.enabled
                )));
            }
            p.units.push(docs::PriorUnit {
                name: u.to_owned(),
                enabled: s.enabled,
                active: s.active,
            });
        }
    }
    Ok((p.files.len(), p.units.len()) != before)
}

/// Removes the state dir again when this enable made it and it is empty.
fn undo_dir(sys: &dyn Sys, made: bool) {
    if made {
        if let Ok(parent) = safefs::open_dir(sys, Path::new(STATE_PARENT)) {
            let _ = safefs::rmdir(sys, &parent, STATE_DIR_NAME);
        }
    }
}

/// Steps 4–6.
fn enable_steps(
    sys: &dyn Sys,
    a: &dyn Adapter,
    dir: &Dir,
    record: &mut Prior,
    doc: &Settings,
) -> Result<(), PriorError> {
    // 4: recorded before the install.
    let missing = a
        .missing_packages(sys)
        .map_err(|e| PriorError(format!("step 4 (listing the tooling): {e}")))?;
    let new: Vec<&str> = missing
        .iter()
        .copied()
        .filter(|m| !record.packages_installed.iter().any(|p| p == m))
        .collect();
    if !new.is_empty() {
        record
            .packages_installed
            .extend(new.iter().map(|s| (*s).to_owned()));
        prior::write(sys, dir, record).map_err(|e| PriorError(format!("step 4: {e}")))?;
    }
    if !missing.is_empty() {
        a.install(sys, &missing)
            .map_err(|e| PriorError(format!("step 4 (installing {}): {e}", missing.join(" "))))?;
    }
    // 5.
    let (uid, gid) = sys.own_ids();
    for m in a.managed_files() {
        write_managed(sys, m.path, &(m.content)(doc), uid, gid)
            .map_err(|e| PriorError(format!("step 5 ({}): {e}", m.path)))?;
    }
    let over = a
        .effective_overrides(sys, doc)
        .map_err(|e| PriorError(format!("step 5 (checking the effective settings): {e}")))?;
    if !over.is_empty() {
        return Err(PriorError(format!(
            "step 5: another configuration file overrides {}: find it with apt-config dump and remove the setting",
            over.join(", ")
        )));
    }
    // 6.
    for u in a.units() {
        let cur = prior::unit_state(sys, u).map_err(|e| PriorError(format!("step 6 ({e})")))?;
        if cur.enabled == "masked" {
            prior::systemctl_do(sys, &["unmask", u])
                .map_err(|e| PriorError(format!("step 6 ({e})")))?;
        }
        prior::systemctl_do(sys, &["enable", "--now", u])
            .map_err(|e| PriorError(format!("step 6 ({e})")))?;
    }
    Ok(())
}

/// Writes one managed file (`0644`), making its creatable directory
/// (`0755`) when missing.
fn write_managed(
    sys: &dyn Sys,
    path: &str,
    bytes: &[u8],
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    let (parent, name) = prior::split(path).map_err(|e| e.0)?;
    let dir = match safefs::open_dir(sys, parent) {
        Ok(d) => d,
        Err(FsError::Missing) if parent.to_str().is_some_and(|p| CREATABLE_DIRS.contains(&p)) => {
            let (gp, dname) = prior::split(parent.to_str().unwrap_or_default()).map_err(|e| e.0)?;
            let up = safefs::open_dir(sys, gp).map_err(|e| format!("{}: {e}", gp.display()))?;
            safefs::mkdir(sys, &up, dname, 0o755, uid, gid)
                .map_err(|e| format!("{}: {e}", parent.display()))?;
            up.subdir(dname)
                .map_err(|e| format!("{}: {e}", parent.display()))?
        }
        Err(e) => return Err(format!("{}: {e}", parent.display())),
    };
    sys.fs_event(&FsEvent::Write(Path::new(path)));
    safefs::write_atomic(&dir, name, bytes, 0o644, uid, gid).map_err(|e| e.to_string())
}

/// Undoes a fresh enable: the host from `record`, then `state.json`,
/// `prior.json` and the state dir when this enable made it.
fn rollback(
    sys: &dyn Sys,
    a: &dyn Adapter,
    dir: &Dir,
    made_dir: bool,
    record: &Prior,
) -> Result<(), String> {
    // Step 7 is the last one and writes state.json atomically: a failed
    // enable never wrote it.
    prior::restore(sys, a, record).map_err(|s| s.error.0)?;
    prior::remove(sys, dir).map_err(|e| e.0)?;
    undo_dir(sys, made_dir);
    Ok(())
}

// ---- disable ---------------------------------------------------------------------------

/// The adapter for a recorded family: dnf5 when `/usr/bin/dnf5` is there
/// (as [`distro::detect`] decides).
fn adapter_for_family(sys: &dyn Sys, family: Family) -> Box<dyn Adapter> {
    let dnf5 = sys.root().join("usr/bin/dnf5").symlink_metadata().is_ok();
    adapter_for(&Distro {
        family,
        id: String::new(),
        version_id: String::new(),
        pretty_name: String::new(),
        dnf5,
    })
}

/// The trees `disable` removes (§21.1): `<in>` and `<out>` (one on a
/// worker and on kubernetes), and the primary's common parent when it is
/// named `hostcare-data`.
struct Trees {
    dirs: Vec<String>,
    parent: Option<String>,
    notes: Vec<String>,
}

fn trees(cfg: &Config) -> Trees {
    let mut dirs = vec![cfg.in_dir.clone()];
    if cfg.out_dir != cfg.in_dir {
        dirs.push(cfg.out_dir.clone());
    }
    let mut notes = Vec::new();
    let mut parent = None;
    if cfg.carrier == Carrier::Primary {
        let pin = Path::new(&cfg.in_dir).parent();
        let pout = Path::new(&cfg.out_dir).parent();
        match (pin, pout) {
            (Some(a), Some(b))
                if a == b
                    && cfg.in_dir != cfg.out_dir
                    && a.file_name().is_some_and(|n| n == "hostcare-data") =>
            {
                parent = a.to_str().map(str::to_owned);
            }
            (Some(a), _) => notes.push(format!(
                "left {}: not the common hostcare-data parent of {} and {}",
                a.display(),
                cfg.in_dir,
                cfg.out_dir
            )),
            (None, _) => {}
        }
    }
    Trees {
        dirs,
        parent,
        notes,
    }
}

/// Removes the tree at a host path through its parent's descriptor.
fn remove_path(sys: &dyn Sys, path: &str) -> Result<(), String> {
    let (parent, name) = prior::split(path).map_err(|e| e.0)?;
    let dir = match safefs::open_dir(sys, parent) {
        Ok(d) => d,
        Err(FsError::Missing) => return Ok(()),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    safefs::remove_tree(sys, &dir, name).map_err(|e| format!("{path}: {e}"))
}

/// `hostcare disable` (§21.14, §21.9):
/// 1. the run lock;
/// 2. `prior.json` (missing or invalid: exit 1, nothing changed, the
///    record never removed);
/// 3. the files (bytes, mode, owner; `existed: false` unlinked);
/// 4. the units;
/// 5. the packages `enable` installed;
/// 6. `host.prom`, `<in>` and `<out>` with everything in them (on a
///    primary their `hostcare-data` parent too), last the state dir:
///    every other file first, `prior.json` the last one, then the
///    directory.
///
/// A failure in steps 3–6 doesn't roll back: the message says which step
/// stopped, what was done and what is left. `prior.json` stays while
/// anything else does, so a re-run continues from what is left. It never
/// removes its binary, `config.json` or the units: the carrier does.
/// `notes` gets the lines to print on success (what was left alone).
pub fn disable(sys: &dyn Sys, cfg: &Config, notes: &mut Vec<String>) -> Result<(), DisableError> {
    let _lock: RunLock = lock::take(sys).map_err(|e| match e {
        LockError::Busy => DisableError::Busy,
        e @ LockError::Fs(_) => DisableError::Failed(e.to_string()),
    })?;
    let path = prior_path();
    let bad = |file: &str, field: &str| {
        DisableError::Failed(format!(
            "prior.json is invalid ({file}: {field}): fix {path} by hand (or put back a copy of it), then run the disable again; nothing was changed"
        ))
    };
    let dir = match state::open(sys) {
        Ok(d) => d,
        Err(StateError::Fs(FsError::NotDir)) => return Err(bad(STATE_DIR, "not a directory")),
        Err(e) => return Err(bad(STATE_DIR, &e.to_string())),
    };
    let record = match prior::read(sys, dir.as_ref()) {
        Ok(p) => p,
        Err(ReadError::Missing) => return Err(missing_prior(sys)),
        Err(ReadError::Invalid { file, field }) => return Err(bad(&file, &field)),
    };
    let a = adapter_for_family(sys, record.family);
    if let Some((what, field)) = prior::foreign(&record, a.as_ref()) {
        return Err(bad(&what, field));
    }
    let Some(dir) = dir else {
        return Err(missing_prior(sys));
    };
    let t = trees(cfg);
    let host_prom = cfg
        .textfile_dir
        .as_ref()
        .filter(|_| cfg.carrier == Carrier::Primary)
        .map(|d| format!("{d}/host.prom"));
    let total = record.files.len();
    let left = |from: u8| -> String {
        let mut l: Vec<String> = Vec::new();
        if from <= 3 && total > 0 {
            l.push("files".to_owned());
        }
        if from <= 4 && !record.units.is_empty() {
            l.push("units".to_owned());
        }
        if from <= 5 && !record.packages_installed.is_empty() {
            l.push("packages".to_owned());
        }
        l.extend(host_prom.iter().map(|_| "host.prom".to_owned()));
        l.extend(t.dirs.iter().cloned());
        l.extend(t.parent.iter().cloned());
        l.push("the state dir".to_owned());
        l.join(", ")
    };
    let stopped = |s: Stopped, left: String| {
        DisableError::Failed(format!(
            "disable stopped at step {} ({}): restored {} of {total} files; left: {left}; prior.json is kept: fix the cause and run the disable again",
            s.step, s.error, s.files_done
        ))
    };

    // Steps 3–5.
    let mut restore_notes = prior::restore(sys, a.as_ref(), &record).map_err(|s| {
        let l = left(s.step);
        stopped(s, l)
    })?;
    notes.append(&mut restore_notes);

    // Step 6.
    let step6 = |e: String, left: String| {
        DisableError::Failed(format!(
            "disable stopped at step 6 ({e}): restored {total} of {total} files; left: {left}; prior.json is kept: fix the cause and run the disable again"
        ))
    };
    let mut remaining: Vec<String> = Vec::new();
    remaining.extend(host_prom.iter().map(|_| "host.prom".to_owned()));
    remaining.extend(t.dirs.iter().cloned());
    remaining.extend(t.parent.iter().cloned());
    remaining.push("the state dir".to_owned());
    let mut done: usize = 0;
    let left6 = |done: usize| {
        remaining
            .iter()
            .skip(done)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    if let Some(hp) = &host_prom {
        remove_file_path(sys, hp).map_err(|e| step6(e, left6(done)))?;
        done = done.saturating_add(1);
    }
    for d in &t.dirs {
        remove_path(sys, d).map_err(|e| step6(e, left6(done)))?;
        done = done.saturating_add(1);
    }
    if let Some(p) = &t.parent {
        remove_path(sys, p).map_err(|e| step6(e, left6(done)))?;
    }
    notes.extend(t.notes.iter().cloned());
    for name in safefs::list(&dir).map_err(|e| step6(format!("{STATE_DIR}: {e}"), left6(done)))? {
        if name != prior::PRIOR_NAME {
            safefs::remove_tree(sys, &dir, &name)
                .map_err(|e| step6(format!("{STATE_DIR}/{name}: {e}"), left6(done)))?;
        }
    }
    // Past this point prior.json is gone: a failure leaves only the
    // (empty) state dir, which a re-run's missing record leaves to the
    // carrier.
    prior::remove(sys, &dir).map_err(|e| step6(e.0, left6(done)))?;
    drop(dir);
    let parent = safefs::open_dir(sys, Path::new(STATE_PARENT))
        .map_err(|e| DisableError::Failed(format!("disable stopped at step 6 ({STATE_PARENT}: {e}) after removing prior.json: left: the empty state dir {STATE_DIR}")))?;
    safefs::remove_tree(sys, &parent, STATE_DIR_NAME).map_err(|e| {
        DisableError::Failed(format!(
            "disable stopped at step 6 ({STATE_DIR}: {e}) after removing prior.json: left: the state dir {STATE_DIR}"
        ))
    })?;
    Ok(())
}

/// Unlinks the file at a host path (missing is fine).
fn remove_file_path(sys: &dyn Sys, path: &str) -> Result<(), String> {
    let (parent, name) = prior::split(path).map_err(|e| e.0)?;
    let dir = match safefs::open_dir(sys, parent) {
        Ok(d) => d,
        Err(FsError::Missing) => return Ok(()),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    safefs::remove_tree(sys, &dir, name).map_err(|e| format!("{path}: {e}"))
}

/// The refusal without a `prior.json`, naming the files it would touch.
fn missing_prior(sys: &dyn Sys) -> DisableError {
    let files = distro::detect(sys).map_or_else(
        |_| "the package manager's drop-ins".to_owned(),
        |d| {
            adapter_for(&d)
                .managed_files()
                .iter()
                .map(|m| m.path)
                .collect::<Vec<_>>()
                .join(", ")
        },
    );
    DisableError::Failed(format!(
        "{} is missing: hostcare disable has no record to restore {files} from; nothing was changed",
        prior_path()
    ))
}
