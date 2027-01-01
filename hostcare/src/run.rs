//! The subcommands that change the host (contract §21.14): `check-host`'s
//! checks, `enable` (steps 1–8, the last one `run`), `disable`, and the
//! entry points of `run` and `post-boot` (their steps are in
//! [`crate::runner`]).

use std::fmt;
use std::path::Path;

use jiff::Timestamp;

use crate::adapter::{adapter_for, Adapter};
use crate::distro::{self, Distro, Family};
use crate::docs::{
    self, Carrier, Config, Prior, Settings, SettingsContent, SettingsSource, StoredSettings, V1,
};
use crate::lock::{self, LockError, RunLock};
use crate::mounts;
use crate::prior::{self, PriorError, ReadError, RestoreError, Stopped, CREATABLE_DIRS};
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
    /// `config.json`'s paths don't match the carrier's layout (exit 5,
    /// the config is invalid for enable; nothing changed; ruling C46).
    Config(String),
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
            EnableError::Config(_) => 5,
            EnableError::Busy => 6,
        }
    }
}

impl fmt::Display for EnableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnableError::Unsupported(why) => write!(f, "unsupported {why}"),
            EnableError::Failed(why) | EnableError::Config(why) => f.write_str(why),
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
pub(crate) fn settings_doc(c: &SettingsContent, seq: u64, now: Timestamp) -> Settings {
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
/// 7. store `settings` with source `cli` (and, the first time, the
///    enable time) in `state.json`.
///
/// A failure in steps 4–7 of an enable that wrote `prior.json` restores
/// the host from it, removes it (and the state dir, when this enable made
/// it) and fails: nothing of host care is left. When `prior.json` was
/// already there (enable run again), nothing is undone: host care stays
/// on with its first record, and the message says so.
pub fn enable(sys: &dyn Sys, cfg: &Config, settings: Option<Settings>) -> Result<(), EnableError> {
    let host = check_host(sys).map_err(EnableError::Unsupported)?;
    check_shape(cfg).map_err(|e| EnableError::Config(format!("{e}; nothing was changed")))?;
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
            EnableError::Failed(settings_refusal(e.id(), s, st.settings.as_ref()))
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
    if !fresh {
        // The same check as disable's: never act on a record naming
        // something this adapter doesn't manage (edited by hand).
        if let Some((what, field)) = prior::foreign(&record, a) {
            return Err(EnableError::Failed(format!(
                "{} is invalid ({what}: {field}): fix it by hand (or put back a copy of it), then run the enable again; nothing was changed",
                prior_path()
            )));
        }
    }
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
        }
        // What the drop-ins now say (ruling C44: a run rewrites them when
        // the stored settings' `updates` differs).
        st.drop_ins_updates = Some(content.updates);
        // The first enable's time (checks' `enabled_at`, ruling C26).
        if st.enabled_at.is_none() {
            st.enabled_at = Some(state::Time::at(sys.now()));
        }
        state::save(sys, &dir, &st).map_err(|e| PriorError(format!("step 7: {e}")))?;
        Ok(())
    });
    let Err(e) = changed else {
        // Step 8: one run (under this lock). Host care is on whatever it
        // finds: a failed run is a warning here (the status says which
        // step), and the timer runs again within the hour.
        match crate::runner::run_locked(sys, cfg, crate::runner::Mode::Run) {
            Ok(crate::checks::RunOutcome::Finished) => {}
            Ok(crate::checks::RunOutcome::StepFailed(step)) => warn_line(&format!(
                "the first run's step {step} failed (the status says why); host care is on"
            )),
            Ok(crate::checks::RunOutcome::Stopped) => {
                warn_line("the first run stopped unexpectedly; host care is on")
            }
            Err(e) => warn_line(&format!("the first run failed: {e}; host care is on")),
        }
        return Ok(());
    };
    if !fresh {
        // Ruling C29, an exception to §21.14's "exit 1 = what it changed
        // was restored": an enable run again on a host that already has
        // host care on rolls nothing back. Rolling back would mean a
        // restore from the first record, i.e. a disable the admin didn't
        // ask for; the first record is the one that matters, and it is
        // kept, so `hostcare disable` still puts back the host as it was
        // before the first enable.
        return Err(EnableError::Failed(format!(
            "enable failed at {e}; nothing was rolled back (host care was already on): left: what this run changed before it stopped (the tooling it installed, the drop-ins it wrote, the units it switched on) and host care on; the first record {} is kept: fix the cause and run the enable again, or run hostcare disable to put the host back as it was before the first enable",
            prior_path()
        )));
    }
    match rollback(sys, a, &dir, made_dir, &record) {
        Ok(notes) if notes.is_empty() => Err(EnableError::Failed(format!(
            "enable failed at {e}; everything it changed was restored"
        ))),
        Ok(notes) => Err(EnableError::Failed(format!(
            "enable failed at {e}; everything it changed was restored but: {}",
            notes.join("; ")
        ))),
        Err(r) => Err(EnableError::Failed(format!(
            "enable failed at {e}, and putting the host back failed too ({r}); {} is kept: run hostcare disable",
            prior_path()
        ))),
    }
}

fn warn_line(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "hostcare: {text}");
}

/// Why `enable` refused its settings, from the fault id.
fn settings_refusal(id: &str, s: &Settings, stored: Option<&StoredSettings>) -> String {
    match (id, stored) {
        ("seq_not_newer", Some(l)) => format!(
            "the settings were refused (seq_not_newer): seq {} is not newer than the stored seq {} and the content differs; nothing was changed",
            s.seq, l.seq
        ),
        (id, _) => format!("the settings were refused ({id}); nothing was changed"),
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

/// A managed file as it was before [`rewrite_drop_ins`] wrote it.
struct Before {
    path: &'static str,
    /// Its bytes, mode and owner; `None`: it didn't exist.
    old: Option<(Vec<u8>, safefs::FileMeta)>,
}

/// The managed files' cap when they are read back (they are host care's
/// own drop-ins and `prior.json`'s 64 KiB recorded originals).
const MANAGED_CAP: usize = 64 * 1024;

/// Ruling C44: the run's rewrite of the managed files for a changed
/// `updates` setting, through enable's own write path ([`write_managed`],
/// `0644`, root's), then enable's check of the effective values
/// ([`Adapter::effective_overrides`]). Every file is read first; on any
/// failure (a read, a write, the check, or a key another file overrides)
/// each file is put back as it was (bytes, mode, owner; removed when it
/// didn't exist), and the error says what failed and whether putting back
/// failed too. Only `prior.json`'s recorded paths are ever written
/// (`managed_files()`, the same list enable recorded); a missing parent
/// directory, anything there but a regular file, or a file with a mode
/// above `0o777` (setuid / setgid / sticky: it couldn't be put back,
/// ruling C48) is refused with nothing changed (never created or replaced
/// by a run).
pub(crate) fn rewrite_drop_ins(
    sys: &dyn Sys,
    a: &dyn Adapter,
    doc: &Settings,
) -> Result<(), String> {
    let mut before = Vec::new();
    for m in a.managed_files() {
        let (parent, name) = prior::split(m.path).map_err(|e| e.0)?;
        let old = match safefs::open_dir(sys, parent) {
            Ok(dir) => match safefs::read_regular(&dir, name, MANAGED_CAP) {
                // C48 (N3): setuid / setgid / sticky can't be put back
                // (write_atomic takes 0o777 at most): refused up front.
                Ok((_, meta)) if meta.mode > 0o777 => {
                    return Err(format!(
                        "{} has mode {:o} (special bits): nothing was changed",
                        m.path, meta.mode
                    ))
                }
                Ok(x) => Some(x),
                Err(FsError::Missing) => None,
                Err(e) => return Err(format!("{}: {e}; nothing was changed", m.path)),
            },
            // enable made it (recorded in prior.json for disable): a run
            // never makes a directory disable wouldn't know about.
            Err(FsError::Missing) => {
                return Err(format!(
                    "{} is missing: run hostcare enable again; nothing was changed",
                    parent.display()
                ))
            }
            Err(e) => return Err(format!("{}: {e}; nothing was changed", parent.display())),
        };
        before.push(Before { path: m.path, old });
    }
    let (uid, gid) = sys.own_ids();
    let attempt = (|| -> Result<(), String> {
        for m in a.managed_files() {
            write_managed(sys, m.path, &(m.content)(doc), uid, gid)
                .map_err(|e| format!("{}: {e}", m.path))?;
        }
        let over = a
            .effective_overrides(sys, doc)
            .map_err(|e| format!("checking the effective settings: {e}"))?;
        if over.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "another configuration file overrides {}",
                over.join(", ")
            ))
        }
    })();
    let Err(e) = attempt else {
        return Ok(());
    };
    let mut left = Vec::new();
    for b in &before {
        let put = (|| -> Result<(), String> {
            let (parent, name) = prior::split(b.path).map_err(|e| e.0)?;
            let dir = match safefs::open_dir(sys, parent) {
                Ok(d) => d,
                // Never made: nothing to put back.
                Err(FsError::Missing) if b.old.is_none() => return Ok(()),
                Err(e) => return Err(e.to_string()),
            };
            match &b.old {
                Some((bytes, meta)) => {
                    sys.fs_event(&FsEvent::Write(Path::new(b.path)));
                    safefs::write_atomic(&dir, name, bytes, meta.mode, meta.uid, meta.gid)
                        .map_err(|e| e.to_string())
                }
                None => match safefs::unlink(sys, &dir, name) {
                    Ok(()) | Err(FsError::Missing) => Ok(()),
                    Err(e) => Err(e.to_string()),
                },
            }
        })();
        if let Err(r) = put {
            left.push(format!("{} ({r})", b.path));
        }
    }
    if left.is_empty() {
        Err(format!("{e}; the files were put back as they were"))
    } else {
        Err(format!(
            "{e}; putting back failed too for {}: run hostcare enable again",
            left.join(", ")
        ))
    }
}

/// Undoes a fresh enable: the host from `record`, then `state.json`,
/// `prior.json` and the state dir when this enable made it.
fn rollback(
    sys: &dyn Sys,
    a: &dyn Adapter,
    dir: &Dir,
    made_dir: bool,
    record: &Prior,
) -> Result<Vec<String>, String> {
    // Step 7 is the last one and writes state.json atomically: a failed
    // enable never wrote it.
    // The same order as disable's (R71): the units' enablement with the
    // timers stopped, the wait for the automatic tool's runs, the
    // drop-ins, the packages, the timers started.
    let mut notes = Vec::new();
    prior::restore(sys, a, record, &mut notes).map_err(|e| match e {
        RestoreError::Stopped(s) => s.error.0,
        RestoreError::Refused(r) => r.rollback_text(),
        RestoreError::NotStarted(n) => format!(
            "the timers the rollback held stopped didn't start again ({}): the files and packages are back; start them by hand (sudo systemctl start {})",
            n.errors.join("; "),
            n.units.join(" ")
        ),
    })?;
    prior::remove(sys, dir).map_err(|e| e.0)?;
    undo_dir(sys, made_dir);
    Ok(notes)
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
/// worker and on kubernetes), and on a primary their parent
/// `<checkout>/hostcare-data`.
struct Trees {
    dirs: Vec<String>,
    parent: Option<String>,
}

/// The kubernetes carrier's `<in>` = `<out>` (§21.1).
const KUBE_DIR: &str = "/var/lib/portcullis/nodeagent/hostcare";

/// Ruling C28: `disable` removes `<in>` / `<out>` (and a primary's
/// `hostcare-data`) whole, so their paths must be exactly the ones
/// §21.1 / §21.2 give each carrier (string equality on the clean paths
/// `config.json`'s check already holds): `<checkout>/hostcare-data/hub`
/// and `/host` and `<checkout>/monitoring/textfile` on a primary,
/// `<checkout>/worker-data/hostcare` on a worker,
/// [`KUBE_DIR`] on kubernetes; a checkout `/` (or none, on a primary or
/// a worker) refuses. `Err` names the path.
fn check_shape(cfg: &Config) -> Result<Trees, String> {
    let checkout = || -> Result<&str, String> {
        match cfg.checkout.as_deref() {
            None => Err(
                "config.json's checkout is null: host care can't tell where its directories are"
                    .to_owned(),
            ),
            Some("/") => {
                Err("config.json's checkout / can't hold host care's directories".to_owned())
            }
            Some(c) => Ok(c),
        }
    };
    let want = |key: &str, got: &str, want: &str| -> Result<(), String> {
        if got == want {
            Ok(())
        } else {
            Err(format!(
                "config.json's {key} {got} isn't {want}: disable removes it whole, so host care only takes the path its carrier gives it"
            ))
        }
    };
    match cfg.carrier {
        Carrier::Primary => {
            let c = checkout()?;
            let data = format!("{c}/hostcare-data");
            want("in_dir", &cfg.in_dir, &format!("{data}/hub"))?;
            want("out_dir", &cfg.out_dir, &format!("{data}/host"))?;
            want(
                "textfile_dir",
                cfg.textfile_dir.as_deref().unwrap_or("null"),
                &format!("{c}/monitoring/textfile"),
            )?;
            Ok(Trees {
                dirs: vec![cfg.in_dir.clone(), cfg.out_dir.clone()],
                parent: Some(data),
            })
        }
        Carrier::Worker => {
            let c = checkout()?;
            let dir = format!("{c}/worker-data/hostcare");
            want("in_dir", &cfg.in_dir, &dir)?;
            want("out_dir", &cfg.out_dir, &dir)?;
            Ok(Trees {
                dirs: vec![dir],
                parent: None,
            })
        }
        Carrier::Kubernetes => {
            want("in_dir", &cfg.in_dir, KUBE_DIR)?;
            want("out_dir", &cfg.out_dir, KUBE_DIR)?;
            Ok(Trees {
                dirs: vec![KUBE_DIR.to_owned()],
                parent: None,
            })
        }
    }
}

/// Refuses a mount at or under a tree `disable` removes, or the state dir
/// (§21.15), before anything changes.
fn check_mounts(sys: &dyn Sys, t: &Trees) -> Result<(), String> {
    let mut roots: Vec<&str> = t.dirs.iter().map(String::as_str).collect();
    roots.extend(t.parent.as_deref());
    roots.push(STATE_DIR);
    match mounts::first_under(sys, &roots) {
        Ok(None) => Ok(()),
        Ok(Some(p)) => Err(format!(
            "{} is a mount point inside what disable removes: host care never removes across a mount; unmount it (or move it), then run the disable again; nothing was changed",
            p.display()
        )),
        Err(e) => Err(format!(
            "the mounts can't be listed ({e}): disable refuses without knowing none is inside what it removes; nothing was changed"
        )),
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
/// 3. the units' recorded enablement, every timer kept stopped, then a
///    bounded wait (720 polls, every 5 s: 1 h) until the automatic tool's
///    services are idle (ruling R71, [`prior::restore`]): a run still
///    going, or a state that can't be read, puts the units back as this
///    disable found them and refuses (exit 1) with every file untouched;
/// 4. the files (bytes, mode, owner; `existed: false` unlinked): the
///    drop-ins holding the runtime packages back go only now;
/// 5. the packages `enable` installed, then the timers the record marks
///    active started (a failure: exit 1 naming them, a re-run starts them);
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
    let t =
        check_shape(cfg).map_err(|e| DisableError::Failed(format!("{e}; nothing was changed")))?;
    let a = adapter_for_family(sys, record.family);
    if let Some((what, field)) = prior::foreign(&record, a.as_ref()) {
        return Err(bad(&what, field));
    }
    let Some(dir) = dir else {
        return Err(missing_prior(sys));
    };
    check_mounts(sys, &t).map_err(DisableError::Failed)?;
    let host_prom = cfg
        .textfile_dir
        .as_ref()
        .filter(|_| cfg.carrier == Carrier::Primary)
        .map(|d| format!("{d}/host.prom"));
    let total = record.files.len();
    // R71: after step 3 the units the record marks active (and not masked)
    // are held stopped until the end of step 5.
    let held: Vec<&str> = record
        .units
        .iter()
        .filter(|u| u.active && u.enabled != "masked")
        .map(|u| u.name.as_str())
        .collect();
    let left = |from: u8| -> String {
        let mut l: Vec<String> = Vec::new();
        if from <= 3 && !record.units.is_empty() {
            l.push("units".to_owned());
        }
        if from <= 4 && total > 0 {
            l.push("files".to_owned());
        }
        if from <= 5 && !record.packages_installed.is_empty() {
            l.push("packages".to_owned());
        }
        if (from == 4 || from == 5) && !held.is_empty() {
            l.push(format!("starting {}", held.join(" ")));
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
    prior::restore(sys, a.as_ref(), &record, notes).map_err(|e| match e {
        RestoreError::Stopped(s) => {
            let l = left(s.step);
            stopped(s, l)
        }
        RestoreError::Refused(r) => DisableError::Failed(r.disable_text()),
        RestoreError::NotStarted(n) => {
            let names = n.units.join(" ");
            let l = left(6);
            DisableError::Failed(format!(
                "disable stopped at step 5 (starting the timers the record marks active: {}): restored {} of {total} files; left: starting {names} (a re-run starts them, or by hand: sudo systemctl start {names}), {l}; prior.json is kept: fix the cause and run the disable again",
                n.errors.join("; "),
                n.files_done
            ))
        }
    })?;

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

/// Unlinks the file at a host path (missing is fine; a directory there is
/// refused, never removed with what's in it).
fn remove_file_path(sys: &dyn Sys, path: &str) -> Result<(), String> {
    let (parent, name) = prior::split(path).map_err(|e| e.0)?;
    let dir = match safefs::open_dir(sys, parent) {
        Ok(d) => d,
        Err(FsError::Missing) => return Ok(()),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    safefs::unlink(sys, &dir, name).map_err(|e| format!("{path}: {e}"))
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

// ---- run and post-boot (Task 12b fills them in) -----------------------------------

/// `run`'s and `post-boot`'s failure: [`RunError::exit_code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// Exit 1: stderr says what (the status, when written, says which
    /// step).
    Failed(String),
    /// Another `hostcare` holds the run lock (exit 6, nothing changed).
    Busy,
}

impl RunError {
    /// §21.14's exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            RunError::Failed(_) => 1,
            RunError::Busy => 6,
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Failed(why) => f.write_str(why),
            RunError::Busy => LockError::Busy.fmt(f),
        }
    }
}

impl std::error::Error for RunError {}

/// `post-boot --health ok|unhealthy` (kubernetes: nodeagent's own check,
/// §21.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// `ok`.
    Ok,
    /// `unhealthy`.
    Unhealthy,
}

impl Health {
    /// The argument's value, exactly.
    #[must_use]
    pub fn parse(s: &str) -> Option<Health> {
        match s {
            "ok" => Some(Health::Ok),
            "unhealthy" => Some(Health::Unhealthy),
            _ => None,
        }
    }
}

fn take_run_lock(sys: &dyn Sys) -> Result<RunLock, RunError> {
    lock::take(sys).map_err(|e| match e {
        LockError::Busy => RunError::Busy,
        e @ LockError::Fs(_) => RunError::Failed(e.to_string()),
    })
}

/// `hostcare run` (§21.12 "Every run", [`crate::runner`]): the run lock
/// first (busy → exit 6). `Ok(Finished)` → exit 0, `Ok(StepFailed |
/// Stopped)` → exit 1 (the status says which step).
pub fn run(sys: &dyn Sys, cfg: &Config) -> Result<crate::checks::RunOutcome, RunError> {
    let _lock = take_run_lock(sys)?;
    crate::runner::run_locked(sys, cfg, crate::runner::Mode::Run)
}

/// `hostcare post-boot [--health ok|unhealthy]` (§21.13,
/// [`crate::runner`]): the run lock first (busy → exit 6). It acts only
/// when the marker's boot id differs from this boot's; then the status.
pub fn post_boot(sys: &dyn Sys, cfg: &Config, health: Option<Health>) -> Result<(), RunError> {
    let _lock = take_run_lock(sys)?;
    crate::runner::post_boot_locked(sys, cfg, health)
}
