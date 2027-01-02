//! `hostcare run` and `hostcare post-boot` (contract §21.12 "Every run",
//! §21.13), behind [`crate::run::run`] / [`crate::run::post_boot`] (which
//! take the run lock) and `enable`'s step 8 (which holds it already).
//!
//! Every run, in order: config (the caller), the state and the CLI's
//! files, the settings (a changed `updates` rewrites the drop-ins, ruling
//! C44), the facts (updates, reboot reasons, the kernel
//! since the cursor), the safe fixes (settings source ≠ `none`, each at
//! most once per 24 h), the post-boot follow-up, `decide`, the acting
//! steps (backup, containers, runtime packages, re-check, marker, reboot)
//! with `decide` again after each, then `state.json`, the status and, on
//! a primary, `host.prom`.
//!
//! Off means off (ruling U3): without the state dir, `<in>` or `<out>`
//! the run fails (exit 1) before anything is read or written, and creates
//! none of them. Fail closed: facts that can't be read make the run
//! report only (no reboot, no runtime-package install), and a step that
//! failed is named in the status check `run`.

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::Duration;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

use crate::adapter::{adapter_for, keep_set, Adapter, AutoRun, KeepSet, Pending, RebootFacts};
use crate::checks::{self, CheckInputs, RebootInput, RunOutcome};
use crate::cli::STATUS_NAME;
use crate::decide::{self, Facts, Memory, OpsState, Plan, RequestOrigin};
use crate::distro::{self, Distro};
use crate::docs::{
    self, AutoResult, Carrier, Config, Doc, EolState, FixId, FixResult, LastBy, LastResult,
    Maintenance, MaintenanceGrant, MaintenanceState, Open, PostponeReason, RebootReason, Refused,
    RefusedWhy, Request, RequestKind, RequestRef, RequestState, RunningOps, Scheduled,
    ScheduledKind, Settings, SettingsSource, Status, StatusMaintenance, StatusOs, StatusReboot,
    StatusSettings, StatusUpdates, StoredSettings, WindowNext, V1,
};
use crate::eol;
use crate::kernel::{self, Engine};
use crate::metrics;
use crate::operator::{self, CState, CliLock, CliLockError};
use crate::run::{rewrite_drop_ins, settings_doc, Health, RunError};
use crate::safefs::{self, Dir, FsError, InputError, Kind};
use crate::state::{
    self, cap_text, Container, Marker, PendingStart, RequestRecord, State, StoredFix, StoredHold,
    StoredLast, Time,
};
use crate::sys::{FsEvent, Sys};
use crate::window::{first_starting_after, next_window};

/// `<in>`'s files (§21.1).
const SETTINGS_NAME: &str = "settings.json";
const REQUEST_NAME: &str = "request.json";
const OPS_NAME: &str = "running-ops.json";
const MAINTENANCE_NAME: &str = "maintenance.json";
/// `host.prom` in `textfile_dir` (§21.10, primary only).
const PROM_NAME: &str = "host.prom";
/// §21.13: the post-boot health wait and its poll.
const HEALTH_WAIT: SignedDuration = SignedDuration::from_secs(15 * 60);
const HEALTH_POLL: Duration = Duration::from_secs(30);
/// §21.13: a marker this old with the same boot id: the reboot didn't
/// happen.
const MISSED_AFTER: SignedDuration = SignedDuration::from_secs(3600);
/// §21.12 "Every run" step 4: each safe fix at most once per 24 h.
const FIX_EVERY: SignedDuration = SignedDuration::from_secs(24 * 3600);
/// §21.6 `kernel.since`: at most 30 days back.
const HISTORY: SignedDuration = SignedDuration::from_secs(30 * 86_400);
/// §21.6: texts are ≤ 200 characters.
const TEXT_MAX: usize = 200;
/// The longest acting sequence (lock, backup, lock again, reboot):
/// a guard against a loop, never reached.
const MAX_STEPS: usize = 8;
/// nodeagent's `cluster_busy` op (§21.5, ruling U4).
const BUSY_OP: (&str, &str, &str) = ("0000000000000000", "cluster_busy", "_nodeadm");

/// What the caller asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `hostcare run` (and `enable`'s step 8): everything.
    Run,
    /// `hostcare post-boot [--health …]`: the post-boot check, then the
    /// status (never a fix, never an acting step).
    PostBoot(Option<Health>),
}

fn warn(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "hostcare: {text}");
}

/// The three directories a run needs.
struct Dirs {
    state: Dir,
    input: Dir,
    out: Dir,
}

/// Opens the state dir, `<in>` and `<out>`. Any of them missing fails the
/// run with nothing created (U3).
fn open_dirs(sys: &dyn Sys, cfg: &Config) -> Result<Dirs, RunError> {
    let failed = RunError::Failed;
    let st = match state::open(sys) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return Err(failed(format!(
                "host care is off on this host ({} is missing): nothing was checked or created",
                state::STATE_DIR
            )))
        }
        Err(e) => return Err(failed(format!("{e}; nothing was checked or changed"))),
    };
    let open = |path: &str, what: &str| -> Result<Dir, RunError> {
        match safefs::open_dir(sys, Path::new(path)) {
            Ok(d) => Ok(d),
            Err(FsError::Missing) => Err(failed(format!(
                "{what} {path} is missing: hostcare never creates it (it exists only while host care is on); nothing was checked or created"
            ))),
            Err(e) => Err(failed(format!(
                "{what} {path}: {e}; nothing was checked or changed"
            ))),
        }
    };
    Ok(Dirs {
        state: st,
        input: open(&cfg.in_dir, "<in>")?,
        out: open(&cfg.out_dir, "<out>")?,
    })
}

/// The run (the run lock already held). A panic inside ends it with the
/// status check `run` "hostcare stopped unexpectedly" (when a status can
/// still be written) and [`RunOutcome::Stopped`]: never a reboot.
pub fn run_locked(sys: &dyn Sys, cfg: &Config, mode: Mode) -> Result<RunOutcome, RunError> {
    let dirs = open_dirs(sys, cfg)?;
    match catch_unwind(AssertUnwindSafe(|| every_run(sys, cfg, &dirs, mode))) {
        Ok(r) => r,
        Err(_) => {
            write_stopped_status(sys, cfg, &dirs);
            Ok(RunOutcome::Stopped)
        }
    }
}

// ---- the parts of a run -----------------------------------------------------------

/// The first failed step's name (check `run`).
#[derive(Default)]
struct Failed(Option<&'static str>);

impl Failed {
    fn step(&mut self, name: &'static str, why: &str) {
        warn(&format!("{name}: {why}"));
        if self.0.is_none() {
            self.0 = Some(name);
        }
    }

    fn outcome(&self) -> RunOutcome {
        match self.0 {
            None => RunOutcome::Finished,
            Some(s) => RunOutcome::StepFailed(s),
        }
    }
}

/// The server's time zone (§21.11): `/etc/localtime` resolved to an IANA
/// name (the part after `zoneinfo/` of its link), `UTC` without one. A
/// zone that can't be named or loaded is an error (the run reports only).
fn server_tz(sys: &dyn Sys) -> Result<(String, TimeZone), String> {
    let utc = || Ok(("UTC".to_owned(), TimeZone::UTC));
    let etc = match safefs::open_dir(sys, Path::new("/etc")) {
        Ok(d) => d,
        Err(FsError::Missing) => return utc(),
        Err(e) => return Err(format!("/etc: {e}")),
    };
    let name = match safefs::lstat(&etc, "localtime") {
        Ok(None) => return utc(),
        Ok(Some(Kind::Symlink)) => {
            let target = rustix::fs::readlinkat(etc.fd(), "localtime", Vec::new())
                .map_err(|e| format!("/etc/localtime: {}", std::io::Error::from(e)))?;
            let target = target
                .to_str()
                .map_err(|_| "/etc/localtime: not UTF-8".to_owned())?
                .to_owned();
            match target.rfind("zoneinfo/") {
                Some(i) => target
                    .get(i.saturating_add("zoneinfo/".len())..)
                    .unwrap_or_default()
                    .to_owned(),
                None => return Err("/etc/localtime doesn't point into a zoneinfo tree".to_owned()),
            }
        }
        Ok(Some(_)) => {
            // A copy, not a link: Debian's /etc/timezone names it.
            let b = safefs::read_small(&etc, "timezone", 128)
                .map_err(|e| format!("/etc/localtime is a copy and /etc/timezone: {e}"))?;
            String::from_utf8_lossy(&b).trim().to_owned()
        }
        Err(e) => return Err(format!("/etc/localtime: {e}")),
    };
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'/' | b'-'));
    if !ok {
        return Err("/etc/localtime names no valid zone".to_owned());
    }
    let tz = jiff::tz::db()
        .get(&name)
        .map_err(|_| format!("the zone {name} isn't in the tzdb"))?;
    Ok((name, tz))
}

/// `/proc/uptime`'s whole seconds (0 when unreadable).
fn uptime(sys: &dyn Sys) -> u64 {
    safefs::open_dir(sys, Path::new("/proc"))
        .and_then(|d| safefs::read_small(&d, "uptime", 128))
        .ok()
        .and_then(|b| {
            let t = String::from_utf8(b).ok()?;
            let first = t.split([' ', '.']).next()?;
            first.parse::<u64>().ok()
        })
        .unwrap_or(0)
}

/// §21.3's host-side rules for `<in>/settings.json`: a newer seq is
/// stored, the same content is accepted silently, otherwise the refusal.
fn read_settings(cfg: &Config, input: &Dir, st: &mut State, now: Timestamp) -> Option<Refused> {
    match safefs::read_input::<Settings>(input, SETTINGS_NAME, cfg.writer_uid, now) {
        Err(InputError::Missing) => None,
        Err(e) => Some(Refused {
            seq: None,
            why: RefusedWhy::parse(safefs::refused_why(&e))
                .unwrap_or(RefusedWhy::Invalid)
                .into(),
        }),
        Ok(s) => match docs::settings_apply(st.settings.as_ref(), &s) {
            Ok(docs::Apply::New) => {
                st.settings = Some(StoredSettings {
                    seq: s.seq,
                    source: match cfg.carrier {
                        Carrier::Kubernetes => SettingsSource::Nodeadm,
                        Carrier::Primary | Carrier::Worker => SettingsSource::Hub,
                    },
                    content: s.content(),
                });
                None
            }
            Ok(docs::Apply::Same) => None,
            Err(_) => Some(Refused {
                seq: Some(s.seq),
                why: RefusedWhy::SeqNotNewer.into(),
            }),
        },
    }
}

/// `<in>/running-ops.json` → (§21.5 running, nodeadm's `busy`). Only
/// nodeagent's own `cluster_busy` op, on kubernetes, is `nodeadm_busy`
/// (U4); every other op is `operation_running`; a missing, refused, stale
/// or future file is `ops_file_stale`.
fn read_ops(cfg: &Config, input: &Dir, now: Timestamp) -> (OpsState, bool) {
    match safefs::read_input::<RunningOps>(input, OPS_NAME, cfg.writer_uid, now) {
        Ok(o) if o.ops.is_empty() => (OpsState::None, false),
        Ok(o) => {
            let busy_only = cfg.carrier == Carrier::Kubernetes
                && o.ops
                    .iter()
                    .all(|op| (op.op_id.as_str(), op.op.as_str(), op.key.as_str()) == BUSY_OP);
            if busy_only {
                (OpsState::None, true)
            } else {
                (OpsState::Running, false)
            }
        }
        Err(_) => (OpsState::Stale, false),
    }
}

/// `<in>/maintenance.json` (kubernetes only): refused or stale = none.
fn read_maintenance(cfg: &Config, input: &Dir, now: Timestamp) -> Option<Maintenance> {
    if cfg.carrier != Carrier::Kubernetes {
        return None;
    }
    safefs::read_input::<Maintenance>(input, MAINTENANCE_NAME, cfg.writer_uid, now).ok()
}

/// What `<in>/request.json` gave this run (§21.4, ruling C38).
enum FileRequest {
    /// None, or one dropped (no readable id).
    None,
    Valid(Request),
    /// Read, with a readable `id` and `kind`, but refused by §21.4's rules
    /// (`why` = the reader id).
    Refused {
        id: String,
        kind: RequestKind,
        why: &'static str,
    },
}

/// The `id` and `kind` of a request file that doesn't decode, when both
/// are readable (an object with a 16-hex `id` and a known `kind`).
fn request_id_kind(bytes: &[u8]) -> Option<(String, RequestKind)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let id = v.get("id")?.as_str()?;
    if id.len() != 16 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let kind = match v.get("kind")?.as_str()? {
        "reboot_now" => RequestKind::RebootNow,
        "reboot_window" => RequestKind::RebootWindow,
        _ => return None,
    };
    Some((id.to_owned(), kind))
}

fn read_request(cfg: &Config, input: &Dir, now: Timestamp) -> FileRequest {
    let dropped = |why: &str| {
        warn(&format!(
            "{REQUEST_NAME} was refused and dropped ({why}): it has no readable id"
        ));
        FileRequest::None
    };
    let bytes = match safefs::read_input_bytes(input, REQUEST_NAME, cfg.writer_uid, Request::CAP) {
        Ok(b) => b,
        Err(InputError::Missing) => return FileRequest::None,
        Err(e) => return dropped(&e.to_string()),
    };
    match docs::decode::<Request>(&bytes, now) {
        Ok(r) => FileRequest::Valid(r),
        Err(e) => match request_id_kind(&bytes) {
            Some((id, kind)) => FileRequest::Refused {
                id,
                kind,
                why: e.id(),
            },
            None => dropped(e.id()),
        },
    }
}

/// Whether someone else holds the operator's CLI lock (§21.5): tried and
/// released at once, never created (a missing file is nobody's lock). A
/// lock that can't be opened counts as held.
fn cli_lock_held(sys: &dyn Sys, cfg: &Config) -> bool {
    if cfg.lock_file.is_none() || cfg.operator.is_none() {
        return false;
    }
    match operator::probe_cli_lock(sys, cfg) {
        Ok(held) => held,
        Err(e) => {
            warn(&format!("{e}: counted as held"));
            true
        }
    }
}

/// The kernel facts (carry: `read_ext4` → `read_events` → `merge`); the
/// cursor is kept when the journal can't be read. `false` then.
fn kernel_facts(sys: &dyn Sys, cfg: &Config, st: &mut State, now: Timestamp) -> Result<(), String> {
    let counters = kernel::read_ext4(sys);
    let (events, res) = match kernel::read_events(sys, &st.journal) {
        Ok((events, pos)) => {
            st.journal = pos;
            (events, Ok(()))
        }
        Err(e) => (Vec::new(), Err(format!("the kernel journal: {e}"))),
    };
    kernel::merge(
        &mut st.groups,
        &events,
        now,
        Engine::from_config(cfg),
        &counters,
        &mut st.ext4,
    );
    if st.kernel_since.is_none() {
        st.kernel_since = Some(Time::at(now));
    }
    res
}

/// Keeps the first time each pending reason was seen; a reason gone is
/// forgotten. `reboot.since` is the earliest kept.
fn reasons_since(st: &mut State, r: &RebootFacts, now: Timestamp) -> Option<Timestamp> {
    st.reasons_seen.retain(|k, _| r.reasons.contains(k));
    for reason in &r.reasons {
        let first = match (reason, r.since_hint) {
            (RebootReason::RebootRequiredFile, Some(t)) => t.min(now),
            _ => now,
        };
        st.reasons_seen
            .entry(*reason)
            .or_insert_with(|| Time::at(first));
    }
    st.reasons_seen.values().map(|t| t.0).min()
}

fn fix_due(st: &State, id: FixId, now: Timestamp) -> bool {
    st.fix(id)
        .is_none_or(|f| f.at.0.checked_add(FIX_EVERY).is_ok_and(|next| now >= next))
}

/// Free bytes on `/` plus `/boot` when it is its own filesystem.
fn free_space(sys: &dyn Sys) -> Option<u64> {
    let root = sys.statvfs(Path::new("/")).ok()?.avail;
    let boot = match sys.same_filesystem(Path::new("/"), Path::new("/boot")) {
        Ok(false) => sys.statvfs(Path::new("/boot")).ok().map_or(0, |s| s.avail),
        _ => 0,
    };
    root.checked_add(boot)
}

/// §21.12 "Safe fixes" (settings source ≠ `none`, each at most once per
/// 24 h): the old kernels by the keep set, then the package cache. A
/// failed fix is stored only in `fixes[]` (with a journal warning), never
/// a failed run step: the run goes on, its exit code unchanged, and the
/// fix is tried again 24 h after this attempt.
fn safe_fixes(
    sys: &dyn Sys,
    a: &dyn Adapter,
    st: &mut State,
    running: Option<&str>,
    now: Timestamp,
) {
    let at = Time::at(now);
    if fix_due(st, FixId::OldKernels, now) {
        let fix = |result, detail: &str, freed| StoredFix {
            id: FixId::OldKernels,
            at,
            result,
            detail: Some(cap_text(detail)),
            freed_bytes: freed,
        };
        let running = running
            .map(str::to_owned)
            .or_else(|| sys.uname_release().ok());
        let f = match (a.kernels(sys), running) {
            (Ok(ks), Some(running)) => match keep_set(&ks, &running) {
                KeepSet::Remove(gone) if gone.is_empty() => {
                    fix(FixResult::Ok, "no old kernel to remove", Some(0))
                }
                KeepSet::Remove(gone) => {
                    let before = free_space(sys);
                    match a.remove_kernels(sys, &gone) {
                        Ok(n) => {
                            let freed = match (before, free_space(sys)) {
                                (Some(b), Some(a)) => Some(a.saturating_sub(b)),
                                _ => None,
                            };
                            fix(FixResult::Ok, &format!("removed {n} kernels"), freed)
                        }
                        Err(e) => fix(FixResult::Failed, &e.to_string(), None),
                    }
                }
                KeepSet::NothingUnknownRunning => fix(
                    FixResult::Skipped,
                    "the running kernel isn't one of the installed kernels: nothing removed",
                    None,
                ),
            },
            (Err(e), _) => fix(
                FixResult::Failed,
                &format!("listing the kernels: {e}"),
                None,
            ),
            (_, None) => fix(FixResult::Skipped, "the running kernel is unknown", None),
        };
        if f.result == FixResult::Failed {
            warn(&format!(
                "old kernels: {}",
                f.detail.as_deref().unwrap_or("")
            ));
        }
        st.set_fix(f);
    }
    if fix_due(st, FixId::PackageCache, now) {
        let f = match a.clean_cache(sys) {
            Ok(freed) => StoredFix {
                id: FixId::PackageCache,
                at,
                result: FixResult::Ok,
                detail: None,
                freed_bytes: Some(freed),
            },
            Err(e) => {
                warn(&format!("package cache: {e}"));
                StoredFix {
                    id: FixId::PackageCache,
                    at,
                    result: FixResult::Failed,
                    detail: Some(cap_text(&e.to_string())),
                    freed_bytes: None,
                }
            }
        };
        st.set_fix(f);
    }
}

// ---- post-boot -----------------------------------------------------------------------

/// The post-boot follow-up's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Follow {
    /// No marker.
    Nothing,
    /// The boot after hostcare's reboot was checked (the marker is gone).
    Checked,
    /// A marker this run leaves alone: the reboot is under way (same boot,
    /// < 1 h), or on kubernetes the new boot waits for nodeagent's
    /// `post-boot --health`. The run reports only.
    Waiting,
    /// Same boot id, marker older than 1 h (`reboot_missed`).
    Missed,
}

/// `prefix` + as many of `names` as fit in 200 characters with `suffix`,
/// then "and N more".
fn names_fit(prefix: &str, names: &[String], suffix: &str) -> String {
    let compose = |k: usize| {
        let mut s = prefix.to_owned();
        s.push_str(&names.iter().take(k).cloned().collect::<Vec<_>>().join(", "));
        let rest = names.len().saturating_sub(k);
        if rest > 0 {
            if k > 0 {
                s.push(' ');
            }
            s.push_str(&format!("and {rest} more"));
        }
        s.push_str(suffix);
        s
    };
    for k in (0..=names.len()).rev() {
        let s = compose(k);
        if s.chars().count() <= TEXT_MAX {
            return s;
        }
    }
    cap_text(&compose(0))
}

/// §21.13's health on a primary or worker: the health command, and every
/// recorded container running (and healthy when it has a healthcheck),
/// polled every 30 s for 15 min. A recorded container that exists but
/// doesn't run is started once, as the operator; no other container is
/// ever started. `Ok(started)` healthy, `Err((why, started))` unhealthy.
fn check_boot(
    sys: &dyn Sys,
    cfg: &Config,
    containers: &[Container],
) -> Result<Vec<String>, (String, Vec<String>)> {
    let deadline = sys.now().checked_add(HEALTH_WAIT).ok();
    let worker = cfg.carrier == Carrier::Worker;
    let mut tried: BTreeSet<&str> = BTreeSet::new();
    let mut started: Vec<String> = Vec::new();
    loop {
        let status = operator::health(sys, cfg, worker);
        let mut bad: Vec<String> = Vec::new();
        for c in containers {
            match operator::container_state(sys, cfg, &c.id) {
                CState::Up => {}
                CState::Down if !tried.contains(c.id.as_str()) => {
                    tried.insert(c.id.as_str());
                    match operator::start_container(sys, cfg, &c.id) {
                        Ok(()) => started.push(c.name.clone()),
                        Err(e) => warn(&format!("starting {}: {e}", c.name)),
                    }
                    bad.push(c.name.clone());
                }
                CState::Down | CState::Unhealthy | CState::Missing => bad.push(c.name.clone()),
            }
        }
        if status.is_ok() && bad.is_empty() {
            return Ok(started);
        }
        if deadline.is_none_or(|d| sys.now() >= d) {
            let why = match (&status, bad.is_empty()) {
                (Err(e), true) => cap_text(&format!("unhealthy after the reboot: {e}")),
                (Err(e), false) => {
                    let with = names_fit(
                        "after the reboot not running or not healthy: ",
                        &bad,
                        &format!("; {e}"),
                    );
                    if with.ends_with(e.as_str()) {
                        with
                    } else {
                        names_fit("after the reboot not running or not healthy: ", &bad, "")
                    }
                }
                (Ok(()), _) => names_fit("after the reboot not running or not healthy: ", &bad, ""),
            };
            return Err((why, started));
        }
        sys.sleep(HEALTH_POLL);
    }
}

/// §21.12 step 5 / §21.13: what to do with a reboot marker. `health` is
/// nodeagent's `--health` (kubernetes); `missed` whether this caller
/// judges a reboot that didn't happen (the run, not post-boot).
fn follow_up(
    sys: &dyn Sys,
    cfg: &Config,
    st: &mut State,
    boot_id: &str,
    health: Option<Health>,
    missed: bool,
) -> Follow {
    let Some(m) = st.marker.clone() else {
        return Follow::Nothing;
    };
    if m.boot_id_before == boot_id {
        if !missed {
            return Follow::Waiting;
        }
        let late =
            m.at.0
                .checked_add(MISSED_AFTER)
                .is_ok_and(|t| sys.now() >= t);
        if !late {
            return Follow::Waiting;
        }
        st.marker = None;
        st.last = Some(StoredLast {
            at: m.at,
            by: LastBy::Hostcare,
            result: LastResult::Unhealthy,
            detail: decide::postpone_text(PostponeReason::RebootMissed, cfg.carrier),
        });
        return Follow::Missed;
    }
    let verdict = match cfg.carrier {
        Carrier::Kubernetes => match health {
            Some(Health::Ok) => Ok(Vec::new()),
            Some(Health::Unhealthy) => Err((
                "nodeagent found the node unhealthy after the reboot".to_owned(),
                Vec::new(),
            )),
            None => return Follow::Waiting,
        },
        Carrier::Primary | Carrier::Worker => check_boot(sys, cfg, &m.containers),
    };
    let now = Time::at(sys.now());
    let (result, detail) = match verdict {
        Ok(started) if started.is_empty() => {
            (LastResult::Healthy, "healthy after the reboot".to_owned())
        }
        Ok(started) => (
            LastResult::Healthy,
            names_fit("healthy after the reboot; started: ", &started, ""),
        ),
        Err((why, started)) => {
            st.hold = Some(StoredHold {
                since: now,
                why: cap_text(&why),
            });
            let detail = if started.is_empty() {
                cap_text(&why)
            } else {
                names_fit("unhealthy after the reboot; started: ", &started, "")
            };
            (LastResult::Unhealthy, detail)
        }
    };
    st.last = Some(StoredLast {
        at: m.at,
        by: LastBy::Hostcare,
        result,
        detail,
    });
    st.marker = None;
    Follow::Checked
}

// ---- deciding and acting ---------------------------------------------------------------

/// What one `decide` needs besides the facts.
struct Decider<'a> {
    mem: &'a Memory,
    settings: Option<&'a Settings>,
    tz: &'a TimeZone,
}

impl Decider<'_> {
    fn decide(&self, f: &Facts, now: Timestamp) -> Plan {
        decide::decide(self.mem, self.settings, f, self.tz, now)
    }

    /// One of the run's own postponements (§21.12 steps 4, 6, 7).
    fn postpone(
        &self,
        scheduled: &Scheduled,
        reason: PostponeReason,
        f: &Facts,
        now: Timestamp,
    ) -> Plan {
        let until = self
            .settings
            .and_then(|s| first_starting_after(&s.content().window, self.tz, now))
            .map(|w| w.start);
        Plan::Postpone {
            scheduled: scheduled.clone(),
            reason,
            text: decide::postpone_text(reason, f.carrier),
            until,
        }
    }
}

/// The acting steps' result.
struct Acted {
    /// The plan the status shows.
    plan: Plan,
    /// Step 9 is next: the marker's containers.
    reboot: Option<Vec<Container>>,
    /// Ruling C45: the recorded containers that didn't start again after
    /// a runtime install with no reboot (a failed step `containers`).
    restart_failed: Vec<String>,
    /// The CLI lock, held until the reboot.
    _lock: Option<CliLock>,
}

fn backup_age(at: Timestamp, now: Timestamp) -> Duration {
    Duration::try_from(now.duration_since(at)).unwrap_or(Duration::MAX)
}

/// §21.12 steps 3 (the CLI lock), 4 (the backup), 6 (the containers),
/// 7 (the runtime packages) and 8 (the re-check), with `decide` after
/// each. Step 9 is the caller's (marker, status, reboot).
#[allow(clippy::too_many_arguments)]
fn act(
    sys: &dyn Sys,
    cfg: &Config,
    a: &dyn Adapter,
    input: &Dir,
    st: &mut State,
    facts: &mut Facts,
    d: &Decider<'_>,
    held: &[docs::Held],
    mut plan: Plan,
) -> Acted {
    // C36: every host with a CLI lock (a primary, a worker, the kubernetes
    // install host), for this run only: a run that ends waiting (for the
    // grant, say) lets it go, the next one takes it again.
    let needs_lock = cfg.lock_file.is_some();
    let mut lock: Option<CliLock> = None;
    let mut backup_at: Option<Timestamp> = None;
    let mut restart: Vec<String> = Vec::new();
    let refresh = |facts: &mut Facts, backup_at: Option<Timestamp>, st: &State| {
        let now = sys.now();
        let (ops, busy) = read_ops(cfg, input, now);
        facts.ops = ops;
        facts.nodeadm_busy = busy;
        facts.maintenance = read_maintenance(cfg, input, now);
        facts.backup_age = if cfg.carrier == Carrier::Kubernetes {
            st.last_backup_at.map(|t| backup_age(t.0, now))
        } else {
            backup_at.map(|t| backup_age(t, now))
        };
        now
    };
    for _ in 0..MAX_STEPS {
        match &plan {
            Plan::Backup { .. } | Plan::Reboot { .. } if needs_lock && lock.is_none() => {
                match operator::take_cli_lock(sys, cfg) {
                    Ok(l) => {
                        lock = Some(l);
                        facts.cli_lock_held = false;
                    }
                    Err(e) => {
                        if e != CliLockError::Busy {
                            warn(&format!("{e}: counted as held"));
                        }
                        facts.cli_lock_held = true;
                        plan = d.decide(facts, sys.now());
                        if matches!(plan, Plan::Backup { .. } | Plan::Reboot { .. }) {
                            // Never acting without the lock.
                            break;
                        }
                    }
                }
            }
            Plan::Backup { scheduled } if backup_at.is_none() => {
                let start = sys.now();
                facts.acting_since.get_or_insert(start);
                match operator::backup(sys, cfg) {
                    Err(e) => {
                        warn(&e);
                        plan =
                            d.postpone(scheduled, PostponeReason::BackupFailed, facts, sys.now());
                        break;
                    }
                    Ok(()) => {
                        let done = sys.now();
                        backup_at = Some(done);
                        st.last_backup_at = Some(Time::at(done));
                        let now = refresh(facts, backup_at, st);
                        plan = d.decide(facts, now);
                    }
                }
            }
            Plan::Reboot {
                scheduled,
                install_runtime,
            } => {
                let scheduled = scheduled.clone();
                let install = *install_runtime;
                facts.acting_since.get_or_insert(sys.now());
                // 6. Before anything can stop them.
                let containers = match operator::running_containers(sys, cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        warn(&format!("listing the running containers: {e}"));
                        plan = d.postpone(
                            &scheduled,
                            PostponeReason::ContainerListFailed,
                            facts,
                            sys.now(),
                        );
                        break;
                    }
                };
                // 7.
                let mut end = install_end(sys.now());
                if install {
                    let installed = a.install_runtime(sys, held);
                    end = install_end(sys.now());
                    if let Err(e) = installed {
                        warn(&format!("installing the runtime packages: {e}"));
                        plan = d.postpone(
                            &scheduled,
                            PostponeReason::RuntimeInstallFailed,
                            facts,
                            sys.now(),
                        );
                        // C45 (a failed install may have restarted the
                        // engine too): no reboot follows. C48: only with
                        // no op running, else pending. The CLI lock is
                        // held (taken for the reboot plan).
                        restart = restart_recorded(sys, cfg, input, st, containers, end);
                        break;
                    }
                }
                // 8. The CLI lock is our own by now.
                facts.cli_lock_held = false;
                let now = refresh(facts, backup_at, st);
                let again = d.decide(facts, now);
                if matches!(again, Plan::Reboot { .. }) {
                    return Acted {
                        plan: again,
                        reboot: Some(containers),
                        restart_failed: Vec::new(),
                        _lock: lock,
                    };
                }
                // Ruling C45: the install may have stopped the recorded
                // containers (the engine restarted) and no reboot follows
                // to bring them back: §21.13's start path, but (C48) only
                // with no op running (re-read just before), else pending.
                if install {
                    restart = restart_recorded(sys, cfg, input, st, containers, end);
                }
                plan = again;
                break;
            }
            _ => break,
        }
    }
    if matches!(plan, Plan::Backup { .. } | Plan::Reboot { .. }) {
        // Not acted on (no lock, or a second backup within one run, which
        // is never made): shown as scheduled, the next run goes on.
        plan = Plan::Nothing {
            scheduled: plan_scheduled(&plan).cloned(),
        };
    }
    Acted {
        plan,
        reboot: None,
        restart_failed: restart,
        _lock: lock,
    }
}

/// Ruling C48: the failed step `containers` while the recorded containers
/// wait for no op running.
const RESTART_WAITS: &str = "the containers stopped by the runtime install wait to be started: an operation is running or the operations file isn't fresh";

/// Ruling C50: the same while the CLI lock can't be taken.
const RESTART_LOCKED: &str =
    "the containers stopped by the runtime install wait to be started: the CLI lock is held";

/// The install's end, rounded up to the second (the state keeps whole
/// seconds): a container stopped by the install stopped at or before it.
fn install_end(now: Timestamp) -> Time {
    Time::at(now.checked_add(SignedDuration::from_secs(1)).unwrap_or(now))
}

/// Ruling C50: cuts `list` to [`state::CONTAINERS_MAX`]; the text of the
/// failed step `containers` when anything was cut (never started).
fn over_bound<T>(list: &mut Vec<T>) -> Option<String> {
    let over = list.len().saturating_sub(state::CONTAINERS_MAX);
    list.truncate(state::CONTAINERS_MAX);
    (over > 0).then(|| {
        format!(
            "{over} containers over the {} bound are not started",
            state::CONTAINERS_MAX
        )
    })
}

/// Rulings C45, C48, C50: starts `list` (step 6's recorded containers,
/// stopped by the install that ended at `end`) and
/// [`State::restart_pending`] after a runtime install that no reboot
/// followed. The caller holds the CLI lock. `running-ops.json` is read
/// again right before: anything running, or the file stale or unreadable,
/// starts nothing and keeps the whole list pending. Otherwise
/// [`start_recorded`]. The texts are the failed step `containers`' (none:
/// all done).
fn restart_recorded(
    sys: &dyn Sys,
    cfg: &Config,
    input: &Dir,
    st: &mut State,
    list: Vec<Container>,
    end: Time,
) -> Vec<String> {
    let mut errs = Vec::new();
    let (ops, busy) = read_ops(cfg, input, sys.now());
    let mut pending = std::mem::take(&mut st.restart_pending);
    for c in list {
        match pending.iter_mut().find(|p| p.id == c.id) {
            // Stopped again by this later install: its end counts.
            Some(p) => p.install_end = p.install_end.max(end),
            None => pending.push(PendingStart {
                id: c.id,
                name: c.name,
                install_end: end,
            }),
        }
    }
    errs.extend(over_bound(&mut pending));
    if ops != OpsState::None || busy {
        st.restart_pending = pending;
        errs.push(RESTART_WAITS.to_owned());
        return errs;
    }
    if let Err((left, why)) = start_recorded(sys, cfg, pending) {
        st.restart_pending = left;
        errs.push(why);
    }
    errs
}

/// Every container of `list` that exists, doesn't run and stopped at or
/// before its install's end is started once, as the operator (§21.13's
/// start path; no other container is ever started). One that stopped
/// later was stopped by someone else: left stopped and dropped (ruling
/// C50). `Err` keeps the ones whose start failed, the missing ones (an
/// inspect that found nothing or failed) and the ones whose stop time
/// can't be read, with the text naming them.
fn start_recorded(
    sys: &dyn Sys,
    cfg: &Config,
    list: Vec<PendingStart>,
) -> Result<(), (Vec<PendingStart>, String)> {
    let mut left: Vec<PendingStart> = Vec::new();
    for c in list {
        match operator::container_state(sys, cfg, &c.id) {
            CState::Up | CState::Unhealthy => {}
            CState::Down => match operator::container_finished_at(sys, cfg, &c.id) {
                None => {
                    warn(&format!("{}: its stop time can't be read", c.name));
                    left.push(c);
                }
                Some(t) if t > c.install_end.0 => warn(&format!(
                    "{} was stopped after the runtime install: left stopped",
                    c.name
                )),
                Some(_) => {
                    if let Err(e) = operator::start_container(sys, cfg, &c.id) {
                        warn(&format!("starting {}: {e}", c.name));
                        left.push(c);
                    }
                }
            },
            CState::Missing => {
                warn(&format!("{} can't be found to start it", c.name));
                left.push(c);
            }
        }
    }
    if left.is_empty() {
        Ok(())
    } else {
        let names: Vec<String> = left.iter().map(|c| c.name.clone()).collect();
        let why = names_fit(
            "after the runtime install, not started (the start failed, it can't be found, or its stop time can't be read): ",
            &names,
            "",
        );
        Err((left, why))
    }
}

fn plan_scheduled(p: &Plan) -> Option<&Scheduled> {
    match p {
        Plan::Nothing { scheduled } => scheduled.as_ref(),
        Plan::Postpone { scheduled, .. }
        | Plan::WantMaintenance { scheduled }
        | Plan::Backup { scheduled }
        | Plan::Reboot { scheduled, .. } => Some(scheduled),
    }
}

// ---- the status ---------------------------------------------------------------------------

/// Everything the status is made of; `None` where the run couldn't read it.
struct View<'a> {
    distro: &'a Distro,
    tz_name: &'a str,
    boot_id: &'a str,
    uptime: u64,
    now: Timestamp,
    st: &'a State,
    refused: Option<Refused>,
    pending: Option<&'a Pending>,
    auto: Option<AutoRun>,
    reboot: Option<&'a RebootFacts>,
    since: Option<Timestamp>,
    window_next: Option<WindowNext>,
    plan: Option<&'a Plan>,
    request: Option<RequestRef>,
    maintenance: Option<StatusMaintenance>,
    outcome: RunOutcome,
}

fn status_os(d: &Distro, now: Timestamp) -> StatusOs {
    let (eol_date, eol_state, next_step) = match eol::eol(d) {
        Some(e) => {
            let s = eol::eol_state(e, now);
            let next = (s != EolState::Supported).then(|| e.next_step.to_owned());
            (Some(e.date), s, next)
        }
        None => (
            None,
            EolState::Unknown,
            Some("no end-of-life date is known for this release: check the distribution's support page".to_owned()),
        ),
    };
    StatusOs {
        id: d.id.clone(),
        version_id: d.version_id.clone(),
        pretty_name: d.pretty_name.clone(),
        family: d.family.into(),
        eol_date,
        eol_state: eol_state.into(),
        next_step,
    }
}

fn build_status(sys: &dyn Sys, cfg: &Config, v: &View<'_>) -> Status {
    let st = v.st;
    let a = adapter_for(v.distro);
    let settings = match &st.settings {
        Some(s) => StatusSettings {
            source: s.source.into(),
            seq: Some(s.seq),
            // C44: `updates` is what the drop-ins say (the stored value
            // until a rewrite succeeded; unknown after a rebuild).
            effective: Some(docs::SettingsContent {
                updates: st.drop_ins_updates.unwrap_or(s.content.updates),
                ..s.content.clone()
            }),
            refused: v.refused.clone(),
        },
        None => StatusSettings {
            source: SettingsSource::None.into(),
            seq: None,
            effective: None,
            refused: v.refused.clone(),
        },
    };
    let updates = StatusUpdates {
        tool: a.tool().into(),
        security_pending: v.pending.map_or(0, |p| u64::from(p.security)),
        other_pending: v.pending.map_or(0, |p| u64::from(p.other)),
        held: v.pending.map_or_else(Vec::new, |p| p.held.clone()),
        checked_at: v.pending.map(|_| v.now),
        auto_last_run_at: v.auto.and_then(|r| r.at),
        auto_last_result: match v.auto.and_then(|r| r.ok) {
            Some(true) => AutoResult::Ok.into(),
            Some(false) => AutoResult::Failed.into(),
            None => AutoResult::Unknown.into(),
        },
    };
    let reasons = v.reboot.map_or_else(Vec::new, |r| r.reasons.clone());
    let scheduled = v.plan.and_then(plan_scheduled).cloned();
    let postponed = match v.plan {
        Some(Plan::Postpone {
            reason,
            text,
            until,
            ..
        }) => Some(docs::Postponed {
            at: v.now,
            until: *until,
            reason: (*reason).into(),
            text: text.clone(),
        }),
        _ => None,
    };
    let reboot = StatusReboot {
        required: !reasons.is_empty(),
        since: if reasons.is_empty() {
            None
        } else {
            v.since.or(Some(v.now))
        },
        reasons: reasons.iter().copied().map(Open::from).collect(),
        running_kernel: v.reboot.map(|r| r.running_kernel.clone()),
        newest_kernel: v.reboot.and_then(|r| r.newest_kernel.clone()),
        services: v.reboot.map_or_else(Vec::new, |r| r.services.clone()),
        window_next: v.window_next.clone(),
        scheduled: scheduled.clone(),
        postponed,
        hold: st.hold.as_ref().map(StoredHold::to_status),
        last: st.last.as_ref().map(StoredLast::to_status),
        request: v.request.clone(),
    };
    let checks = checks::checks(
        sys,
        cfg,
        v.distro,
        &CheckInputs {
            run: v.outcome,
            reboot: v.reboot.map(|_| RebootInput {
                reasons,
                since: v.since,
                scheduled_at: scheduled.as_ref().map(|s| s.at),
            }),
            settings: st.settings.as_ref().map(|s| &s.content),
            auto_run: v.auto,
            enabled_at: st.enabled_at.map(|t| t.0),
        },
    );
    let floor = v.now.checked_sub(HISTORY).unwrap_or(v.now);
    let history = st.kernel_since.map_or(v.now, |t| t.0).max(floor);
    Status {
        v: V1,
        server: cfg.server.clone(),
        carrier: cfg.carrier,
        written_at: v.now,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        tz: v.tz_name.to_owned(),
        boot_id: v.boot_id.to_owned(),
        uptime_seconds: v.uptime,
        os: status_os(v.distro, v.now),
        settings,
        updates,
        reboot,
        checks,
        kernel: kernel::status_kernel(&st.groups, v.now, history),
        fixes: st.fixes.iter().map(StoredFix::to_status).collect(),
        maintenance: v.maintenance.clone(),
    }
}

/// The status's bytes (≤ 64 KiB: kernel groups dropped, newest kept,
/// until it fits).
fn status_bytes(s: &mut Status) -> Result<Vec<u8>, String> {
    loop {
        match s.to_bytes() {
            Ok(b) => return Ok(b),
            Err(docs::DocError::TooLarge) if !s.kernel.groups.is_empty() => {
                let keep = s.kernel.groups.len() / 2;
                let gone = s.kernel.groups.len().saturating_sub(keep);
                s.kernel.groups.truncate(keep);
                s.kernel.dropped = s
                    .kernel
                    .dropped
                    .saturating_add(u64::try_from(gone).unwrap_or(u64::MAX));
            }
            Err(e) => return Err(format!("the status is invalid ({})", e.id())),
        }
    }
}

/// Writes `<out>/status.json` (`0644`).
fn write_status(sys: &dyn Sys, cfg: &Config, out: &Dir, mut s: Status) -> Result<(), String> {
    let bytes = status_bytes(&mut s)?;
    let (uid, gid) = sys.own_ids();
    sys.fs_event(&FsEvent::Write(&out.path().join(STATUS_NAME)));
    safefs::write_atomic(out, STATUS_NAME, &bytes, 0o644, uid, gid)
        .map_err(|e| format!("{}/{STATUS_NAME}: {e}", cfg.out_dir))
}

/// On a primary, `<textfile_dir>/host.prom` (`0644`, `server="primary"`,
/// §21.10); nothing elsewhere.
fn write_metrics(sys: &dyn Sys, cfg: &Config, s: &Status) -> Result<(), String> {
    if cfg.carrier != Carrier::Primary {
        return Ok(());
    }
    let Some(dir) = &cfg.textfile_dir else {
        return Ok(());
    };
    let (uid, gid) = sys.own_ids();
    let text = metrics::render_metrics(s, true);
    let d = safefs::open_dir(sys, Path::new(dir)).map_err(|e| format!("{dir}: {e}"))?;
    sys.fs_event(&FsEvent::Write(&d.path().join(PROM_NAME)));
    safefs::write_atomic(&d, PROM_NAME, text.as_bytes(), 0o644, uid, gid)
        .map_err(|e| format!("{dir}/{PROM_NAME}: {e}"))
}

/// After a panic: a status whose check `run` says "hostcare stopped
/// unexpectedly", from the state on disk and no facts (best effort).
fn write_stopped_status(sys: &dyn Sys, cfg: &Config, d: &Dirs) {
    let attempt = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let distro = distro::detect(sys).map_err(|e| e.0)?;
        let boot_id = sys.boot_id().map_err(|e| e.to_string())?;
        let now = sys.now();
        let st = state::load(&d.state).unwrap_or_default();
        let (tz_name, _) = server_tz(sys).unwrap_or_else(|_| ("UTC".to_owned(), TimeZone::UTC));
        let v = View {
            distro: &distro,
            tz_name: &tz_name,
            boot_id: &boot_id,
            uptime: uptime(sys),
            now,
            st: &st,
            refused: None,
            pending: None,
            auto: None,
            reboot: None,
            since: None,
            window_next: None,
            plan: None,
            request: st.request.as_ref().map(RequestRecord::to_status),
            maintenance: (cfg.carrier == Carrier::Kubernetes).then_some(StatusMaintenance {
                state: MaintenanceState::None,
                until: None,
                why: None,
            }),
            outcome: RunOutcome::Stopped,
        };
        let status = build_status(sys, cfg, &v);
        if let Err(e) = write_metrics(sys, cfg, &status) {
            warn(&format!("the metrics after the stop: {e}"));
        }
        write_status(sys, cfg, &d.out, status)
    }));
    match attempt {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn(&format!("the status after the stop: {e}")),
        Err(_) => warn("the status after the stop couldn't be written"),
    }
}

/// The status's `maintenance` (kubernetes only).
fn maintenance_view(
    cfg: &Config,
    plan: &Plan,
    f: &Facts,
    rebooting: bool,
    now: Timestamp,
) -> Option<StatusMaintenance> {
    if cfg.carrier != Carrier::Kubernetes {
        return None;
    }
    let none = StatusMaintenance {
        state: MaintenanceState::None,
        until: None,
        why: None,
    };
    let grant = f
        .maintenance
        .as_ref()
        .filter(|m| m.state == MaintenanceGrant::Granted && m.until.is_some_and(|u| now < u));
    Some(match plan {
        Plan::WantMaintenance { .. } => StatusMaintenance {
            state: MaintenanceState::Wanted,
            until: None,
            why: None,
        },
        Plan::Postpone {
            reason: PostponeReason::MaintenanceRefused,
            text,
            ..
        } => StatusMaintenance {
            state: MaintenanceState::Refused,
            until: None,
            why: Some(text.clone()),
        },
        Plan::Postpone { reason, .. }
            if !matches!(
                reason,
                PostponeReason::OperationRunning
                    | PostponeReason::OpsFileStale
                    | PostponeReason::NodeadmBusy
                    | PostponeReason::CliLockHeld
                    | PostponeReason::Hold
                    | PostponeReason::RateLimited
                    | PostponeReason::WindowEnded
                    | PostponeReason::RebootMissed
            ) =>
        {
            grant.map_or(none, |g| StatusMaintenance {
                state: MaintenanceState::Granted,
                until: g.until,
                why: None,
            })
        }
        Plan::Reboot { .. } | Plan::Backup { .. } if rebooting || grant.is_some() => {
            grant.map_or(none, |g| StatusMaintenance {
                state: MaintenanceState::Granted,
                until: g.until,
                why: None,
            })
        }
        _ => none,
    })
}

/// The pending request's outcome this run (the status's
/// `reboot.request`, kept in the state): done when this run reboots,
/// whatever the reboot's kind (ruling C46: the reboot it asked for
/// happened), expired past §21.4's validity (both remembered: acted on
/// once), else accepted. `settings` is `decide`'s, or what it waits for
/// (report only).
fn settle_request(
    st: &mut State,
    mem: &Memory,
    settings: Result<&Settings, &'static str>,
    tz: &TimeZone,
    plan: &Plan,
    rebooting: bool,
    now: Timestamp,
) {
    let Some((r, origin)) = &mem.pending_request else {
        // The writer took its request back: no `accepted` left over.
        if st
            .request
            .as_ref()
            .is_some_and(|r| r.state == RequestState::Accepted)
        {
            st.request = None;
        }
        return;
    };
    let requested = plan_scheduled(plan).is_some_and(|s| s.kind == ScheduledKind::Requested);
    let (state, text) = match decide::request_state(mem, settings.ok(), tz, now) {
        None => return,
        Some(RequestState::Expired) => (
            RequestState::Expired,
            "expired before it could run".to_owned(),
        ),
        Some(_) if rebooting && requested => (
            RequestState::Done,
            format!("rebooted at {}", docs::format_time(now)),
        ),
        // C46: an automatic reboot came first; the request is met by it
        // (never a second reboot for it later).
        Some(_) if rebooting => (
            RequestState::Done,
            format!(
                "rebooted at {} (an automatic reboot came first)",
                docs::format_time(now)
            ),
        ),
        Some(_) => {
            let text = match plan {
                Plan::Postpone { text, .. } if requested => format!("accepted: {text}"),
                Plan::WantMaintenance { .. } if requested => {
                    "accepted: waits for nodeadm's maintenance window".to_owned()
                }
                _ if settings.is_err() => format!(
                    "accepted: waits for {} (host care reports only)",
                    settings.err().unwrap_or_default()
                ),
                _ => match plan_scheduled(plan) {
                    Some(s) if requested => {
                        format!("accepted: scheduled at {}", docs::format_time(s.at))
                    }
                    _ => "accepted".to_owned(),
                },
            };
            (RequestState::Accepted, text)
        }
    };
    st.request = Some(RequestRecord {
        id: r.id.clone(),
        kind: r.kind,
        state,
        text: cap_text(&text),
    });
    if state != RequestState::Accepted {
        st.remember_request(&r.id);
        if *origin == RequestOrigin::Cli {
            st.cli_request = None;
        }
    }
}

// ---- every run --------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn every_run(sys: &dyn Sys, cfg: &Config, d: &Dirs, mode: Mode) -> Result<RunOutcome, RunError> {
    let distro = distro::detect(sys)
        .map_err(|u| RunError::Failed(format!("unsupported host: {u}; nothing was changed")))?;
    let a = adapter_for(&distro);
    let boot_id = sys.boot_id().map_err(|e| {
        RunError::Failed(format!(
            "the boot id can't be read ({e}); nothing was changed"
        ))
    })?;
    let mut failed = Failed::default();
    let mut now = sys.now();

    // The state and the CLI's files.
    let loaded = state::load_or_rebuild(&d.state, now);
    if let Some(w) = &loaded.rebuilt {
        warn(w);
    }
    let mut st = loaded.state;
    sys.panic_point();
    let cli_inputs = state::apply_cli_inputs(&d.state, &mut st, loaded.rebuilt.is_some(), now);
    for w in &cli_inputs.lines {
        warn(w);
    }
    // C41: a side file that can't be removed is a failed step naming it.
    for &step in &cli_inputs.stuck {
        failed.step(step, "nothing of its kind is taken until it is removed");
    }

    // 2. Settings.
    let (tz_name, tz, tz_ok) = match server_tz(sys) {
        Ok((n, z)) => (n, z, true),
        Err(e) => {
            failed.step("time zone", &e);
            ("UTC".to_owned(), TimeZone::UTC, false)
        }
    };
    let refused = read_settings(cfg, &d.input, &mut st, now);
    // Ruling C44: a changed `updates` setting reaches the distro tool (the
    // drop-ins enable wrote, rewritten through its own write path). A
    // failure keeps the old files, and the status keeps saying what they
    // say ([`build_status`]).
    if mode == Mode::Run {
        if let Some(s) = &st.settings {
            let want = s.content.updates;
            if st.drop_ins_updates != Some(want) {
                let doc = settings_doc(&s.content, s.seq, now);
                match rewrite_drop_ins(sys, a.as_ref(), &doc) {
                    Ok(()) => st.drop_ins_updates = Some(want),
                    Err(e) => failed.step("updates setting", &e),
                }
            }
        }
    }

    // 3. Facts.
    let pending = a
        .pending(sys)
        .map_err(|e| failed.step("updates", &e.to_string()))
        .ok();
    let mut rfacts = a
        .reboot_facts(sys)
        .map_err(|e| failed.step("reboot facts", &e.to_string()))
        .ok();
    if let (Some(r), Some(p)) = (rfacts.as_mut(), pending.as_ref()) {
        r.add_runtime(&p.held);
    }
    // Reasons are known only with both (runtime_packages comes from the
    // updates): otherwise report only.
    let known = rfacts.is_some() && pending.is_some();
    let auto = a.auto_last_run(sys).ok();
    if let Err(e) = kernel_facts(sys, cfg, &mut st, now) {
        failed.step("kernel", &e);
    }
    let since = match (&rfacts, known) {
        (Some(r), true) => reasons_since(&mut st, r, now),
        _ => st.reasons_seen.values().map(|t| t.0).min(),
    };

    // 4. Safe fixes.
    if mode == Mode::Run && st.settings.is_some() {
        safe_fixes(
            sys,
            a.as_ref(),
            &mut st,
            rfacts.as_ref().map(|r| r.running_kernel.as_str()),
            now,
        );
    }

    // 5. The post-boot follow-up.
    let health = match mode {
        Mode::Run => None,
        Mode::PostBoot(h) => h,
    };
    let follow = follow_up(sys, cfg, &mut st, &boot_id, health, mode == Mode::Run);
    now = sys.now();

    // 6. Decide.
    let doc = st
        .settings
        .as_ref()
        .map(|s| settings_doc(&s.content, s.seq, now));
    let decided = if known && tz_ok { doc.as_ref() } else { None };
    // What a request waits for while `decide` has nothing (m1).
    let decided_or = decided.ok_or(if doc.is_none() {
        "valid settings"
    } else if !known {
        "the host's facts"
    } else {
        "the server's time zone"
    });
    let (file_request, refused_request) = match read_request(cfg, &d.input, now) {
        FileRequest::None => (None, None),
        FileRequest::Valid(r) => (Some(r), None),
        FileRequest::Refused { id, kind, why } => (None, Some((id, kind, why))),
    };
    let mem = st.memory(file_request.as_ref());
    let (ops, nodeadm_busy) = read_ops(cfg, &d.input, now);
    let mut facts = Facts {
        reboot_reasons: if known {
            rfacts.as_ref().map_or_else(Vec::new, |r| r.reasons.clone())
        } else {
            Vec::new()
        },
        since,
        ops,
        cli_lock_held: cli_lock_held(sys, cfg),
        nodeadm_busy,
        maintenance: read_maintenance(cfg, &d.input, now),
        carrier: cfg.carrier,
        holds_core: cfg.holds_core,
        backup_age: if cfg.carrier == Carrier::Kubernetes {
            st.last_backup_at.map(|t| backup_age(t.0, now))
        } else {
            None
        },
        acting_since: None,
    };
    if decided.is_some() {
        let ann = decide::announced_at(&mem, decided, &facts, now);
        st.announced_at = ann.map(Time::at);
        st.announced_mode = ann.and(decided.map(|s| s.mode));
    }
    let decider = Decider {
        mem: &mem,
        settings: decided,
        tz: &tz,
    };
    let mut plan = decider.decide(&facts, now);

    // Ruling C48: containers an earlier run's install stopped, started
    // once no op runs (the ops file read again inside), and (C50) only
    // under the CLI lock (§21.5 counts it as running): a `./portcullis
    // down`, `update` or `backup` keeps them pending. The lock goes before
    // step 7, which takes it again for itself.
    if mode == Mode::Run && !st.restart_pending.is_empty() {
        let lock = match cfg.lock_file {
            Some(_) => operator::take_cli_lock(sys, cfg).map(Some),
            None => Ok(None),
        };
        match lock {
            Ok(_lock) => {
                let end = Time::at(now);
                for e in restart_recorded(sys, cfg, &d.input, &mut st, Vec::new(), end) {
                    failed.step("containers", &e);
                }
            }
            Err(e) => {
                if e != CliLockError::Busy {
                    warn(&format!("{e}: counted as held"));
                }
                failed.step("containers", RESTART_LOCKED);
            }
        }
    }

    // 7. Act.
    let may_act = mode == Mode::Run && matches!(follow, Follow::Nothing | Follow::Checked);
    let mut reboot: Option<Vec<Container>> = None;
    let mut _cli_lock: Option<CliLock> = None;
    if follow == Follow::Missed {
        let scheduled = plan_scheduled(&plan).cloned().unwrap_or(Scheduled {
            at: now,
            kind: ScheduledKind::Auto.into(),
            announced_at: None,
            sign_in_down: cfg.holds_core,
        });
        plan = decider.postpone(&scheduled, PostponeReason::RebootMissed, &facts, now);
    } else if may_act {
        let held = pending.as_ref().map_or(&[][..], |p| p.held.as_slice());
        let acted = act(
            sys,
            cfg,
            a.as_ref(),
            &d.input,
            &mut st,
            &mut facts,
            &decider,
            held,
            plan,
        );
        for e in &acted.restart_failed {
            failed.step("containers", e);
        }
        plan = acted.plan;
        reboot = acted.reboot;
        _cli_lock = acted._lock;
    } else if matches!(plan, Plan::Backup { .. } | Plan::Reboot { .. }) {
        plan = Plan::Nothing {
            scheduled: plan_scheduled(&plan).cloned(),
        };
    }
    now = sys.now();
    st.scheduled_at = plan_scheduled(&plan).map(|s| Time::at(s.at));

    // 9 (state side): the marker.
    let before = st.clone();
    let mut rebooting = reboot.is_some();
    if let (Some(containers), Some(s)) = (&reboot, plan_scheduled(&plan)) {
        let at = Time::at(now);
        // C48: the containers still pending go into the marker, so
        // post-boot starts them with the others.
        let mut recorded = containers.clone();
        for c in &st.restart_pending {
            if !recorded.iter().any(|r| r.id == c.id) {
                recorded.push(c.container());
            }
        }
        if let Some(e) = over_bound(&mut recorded) {
            failed.step("containers", &e);
        }
        st.marker = Some(Marker {
            boot_id_before: boot_id.clone(),
            at,
            kind: s.kind.known().unwrap_or(ScheduledKind::Auto),
            containers: recorded,
        });
        st.last = Some(StoredLast {
            at,
            by: LastBy::Hostcare,
            result: LastResult::Pending,
            detail: format!("rebooting ({})", s.kind),
        });
        st.last_reboot_at = Some(at);
        st.announced_at = None;
        st.announced_mode = None;
        // C48: the reboot covers them (post-boot, the marker's list).
        st.restart_pending.clear();
    }
    let settle = |st: &mut State, plan: &Plan, rebooting: bool| {
        settle_request(st, &mem, decided_or, &tz, plan, rebooting, now);
        // C38: a refused file with a readable id, once.
        if let Some((id, kind, why)) = &refused_request {
            if !st.request_ids.contains(id) {
                st.remember_request(id);
                if mem.pending_request.is_none() {
                    st.request = Some(RequestRecord {
                        id: id.clone(),
                        kind: *kind,
                        state: RequestState::Refused,
                        text: cap_text(&format!("refused: {REQUEST_NAME} is invalid ({why})")),
                    });
                }
            }
        }
        // C40 + C38: a CLI request refused by the floor or the clock (its id
        // is remembered already, the file gone: once).
        if let Some(r) = &cli_inputs.refused {
            if mem.pending_request.is_none() {
                st.request = Some(RequestRecord {
                    id: r.id.clone(),
                    kind: r.kind,
                    state: RequestState::Refused,
                    text: r.text.clone(),
                });
            }
        }
    };
    settle(&mut st, &plan, rebooting);

    // State, status and metrics.
    let saved = state::save(sys, &d.state, &st);
    if let Err(e) = &saved {
        failed.step("state", &e.to_string());
    }
    // The claimed CLI request goes only once the state holds it (C32).
    let cli_done = match &saved {
        Ok(()) => state::finish_cli_inputs(&d.state, &cli_inputs),
        Err(_) => Ok(()),
    };
    if let Err(e) = &cli_done {
        failed.step(state::STUCK_CLI_STEP, e);
    }
    if rebooting && (saved.is_err() || cli_done.is_err()) {
        // Never reboot without the marker on disk, nor while a taken CLI
        // request's file is still there (C32): this run didn't reboot, and
        // its state and status say so.
        rebooting = false;
        st = before.clone();
        plan = Plan::Nothing {
            scheduled: plan_scheduled(&plan).cloned(),
        };
        settle(&mut st, &plan, false);
        // Best effort: the step `state` is failed already, or this is the
        // CLI request's file (its warning above).
        let _ = state::save(sys, &d.state, &st);
    }
    if cli_done.is_err() {
        // C41: listed, so no later run reads the file again (best effort:
        // its id is the never-evicted last one meanwhile).
        st.mark_stuck(state::CLI_REQUEST_CLAIMED);
        let _ = state::save(sys, &d.state, &st);
    }
    let window_next = doc
        .as_ref()
        .and_then(|s| next_window(&s.content().window, &tz, now));
    let maintenance = maintenance_view(cfg, &plan, &facts, rebooting, now);
    let mut view = View {
        distro: &distro,
        tz_name: &tz_name,
        boot_id: &boot_id,
        uptime: uptime(sys),
        now,
        st: &st,
        refused,
        pending: pending.as_ref(),
        auto,
        reboot: if known { rfacts.as_ref() } else { None },
        since,
        window_next,
        plan: Some(&plan),
        request: st.request.as_ref().map(RequestRecord::to_status),
        maintenance,
        outcome: failed.outcome(),
    };
    let mut status = build_status(sys, cfg, &view);
    // C37: host.prom is a step of its own and never blocks the reboot
    // (it can't show its own failure; the status does).
    if let Err(e) = write_metrics(sys, cfg, &status) {
        failed.step("metrics", &e);
        view.outcome = failed.outcome();
        status = build_status(sys, cfg, &view);
    }
    let written = write_status(sys, cfg, &d.out, status);
    if let Err(e) = &written {
        failed.step("status", e);
    }
    if !rebooting {
        return Ok(failed.outcome());
    }
    if written.is_err() {
        // Never reboot without the status on disk: the marker goes again.
        let _ = state::save(sys, &d.state, &before);
        return Ok(failed.outcome());
    }
    // 9. The reboot (the CLI lock is held until the process ends).
    if let Err(e) = sys.reboot() {
        failed.step("reboot", &e.to_string());
        view.outcome = failed.outcome();
        if let Err(e) = write_status(sys, cfg, &d.out, build_status(sys, cfg, &view)) {
            warn(&e);
        }
    }
    Ok(failed.outcome())
}

/// `post-boot`'s check, without the run lock (the caller holds it).
pub fn post_boot_locked(
    sys: &dyn Sys,
    cfg: &Config,
    health: Option<Health>,
) -> Result<(), RunError> {
    if cfg.carrier == Carrier::Kubernetes && health.is_none() {
        return Err(RunError::Failed(
            "post-boot on kubernetes needs --health ok|unhealthy (nodeagent's check); nothing was changed"
                .to_owned(),
        ));
    }
    if cfg.carrier != Carrier::Kubernetes && health.is_some() {
        warn("--health is nodeagent's (kubernetes): ignored, host care checks the server itself");
    }
    let h = if cfg.carrier == Carrier::Kubernetes {
        health
    } else {
        None
    };
    match run_locked(sys, cfg, Mode::PostBoot(h))? {
        RunOutcome::Finished => Ok(()),
        RunOutcome::StepFailed(s) => Err(RunError::Failed(format!(
            "post-boot's step {s} failed (the status says why)"
        ))),
        RunOutcome::Stopped => Err(RunError::Failed("hostcare stopped unexpectedly".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn names_fit_200() {
        let names: Vec<String> = (0..40).map(|i| format!("container-{i:02}")).collect();
        let s = names_fit("down: ", &names, "");
        assert!(s.chars().count() <= 200, "{s}");
        assert!(s.starts_with("down: container-00, container-01"));
        assert!(s.contains(" and ") && s.ends_with(" more"), "{s}");
        assert_eq!(
            names_fit("down: ", &names[..2], ""),
            "down: container-00, container-01"
        );
        assert_eq!(names_fit("x", &[], ""), "x");
    }

    /// #257: the VM e2e moved hostcare's clock (the test-hooks offset) a
    /// day or two on while the Hub kept writing `running-ops.json` at the
    /// real time. Every offset past 10 min reads that file as stale, so
    /// decide's step 3 postpones `ops_file_stale` (decide's
    /// `postpone_ops_stale`) and the reboot never comes. The e2e now
    /// leaves the clock alone and moves `state.json`'s times back.
    #[test]
    fn ops_at_the_writers_clock_read_stale_under_an_offset_clock() {
        let tmp = tempfile::tempdir().unwrap();
        let real = docs::parse_time("2027-01-03T03:30:00Z").unwrap();
        let mut cfg: Config = docs::decode(
            br#"{"v": 1, "carrier": "primary", "server": "primary", "holds_core": true,
 "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
 "textfile_dir": "/srv/portcullis/monitoring/textfile", "writer_uid": 10001,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock",
 "runtime": "docker"}"#,
            real,
        )
        .unwrap();
        // The file is the test user's: the writer's uid check passes.
        cfg.writer_uid = rustix::process::geteuid().as_raw();
        let hub = tmp.path().join("srv/portcullis/hostcare-data/hub");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(
            hub.join(OPS_NAME),
            format!(
                r#"{{"v": 1, "written_at": "{}", "ops": []}}"#,
                docs::format_time(real)
            ),
        )
        .unwrap();
        let sys = crate::fakesys::FakeSys::new(tmp.path(), real);
        let input = safefs::open_dir(&sys, Path::new(&cfg.in_dir)).unwrap();
        // No offset: the Hub's file is fresh, nothing runs.
        assert_eq!(read_ops(&cfg, &input, sys.now()), (OpsState::None, false));
        // hc_hub_reboot_request's +1 d, hc_reboot_window's +2 d, and the
        // first offset past STALE_AFTER: stale.
        for secs in [86_400, 2 * 86_400, 10 * 60 + 1] {
            sys.set_now(real.checked_add(SignedDuration::from_secs(secs)).unwrap());
            assert_eq!(
                read_ops(&cfg, &input, sys.now()),
                (OpsState::Stale, false),
                "offset {secs} s"
            );
        }
    }
}
