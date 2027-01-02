//! The status checks (contract §21.6 `checks[]` and "Check thresholds"):
//! exactly the nine ids, in the contract's order, each from what the host
//! answers now. Fail closed: an input that can't be read is never `ok` —
//! a disk or the failed units are a `warning` "unreadable" (ruling C23 /
//! C24), the clock is `unknown` (a `note`).
//!
//! Texts are ≤ 200 characters and carry no input-file strings except
//! validated unit names (ruling C24): no os-release name, no config path.
//! `value` is a free ratio (disks, `/boot`) or a count (failed units),
//! otherwise `null`.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use crate::adapter::{adapter_for, AutoRun};
use crate::distro::Distro;
use crate::docs::{
    format_time, Check, CheckId, Config, EolState, Mode, RebootReason, Runtime, SettingsContent,
    Severity,
};
use crate::eol;
use crate::exec::Cmd;
use crate::sys::{Space, Sys, SYSTEMCTL};

/// `timedatectl show -p NTPSynchronized`.
pub const TIMEDATECTL: &str = "/usr/bin/timedatectl";
/// `chronyc -n tracking`.
pub const CHRONYC: &str = "/usr/bin/chronyc";
/// Docker's data root (`disk_data` under runtime docker).
pub const DOCKER_DATA: &str = "/var/lib/docker";
/// k3s's data root (`disk_data` on kubernetes).
pub const RANCHER_DATA: &str = "/var/lib/rancher";
/// Rootless Podman's storage below the operator's home.
pub const PODMAN_DATA: &str = ".local/share/containers";

/// §21.6: every check `text` is ≤ 200 characters.
const TEXT_MAX: usize = 200;
/// The time tools' timeout.
const TIME_TIMEOUT: Duration = Duration::from_secs(10);
/// `systemctl --failed`'s timeout.
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(30);
/// `updates_tool`: the automatic tool must have run in the last 48 h.
const AUTO_MAX_AGE: SignedDuration = SignedDuration::from_secs(48 * 3600);
/// `boot_space`: critical under 100 MiB free.
const BOOT_MIN_FREE: u64 = 100 * 1024 * 1024;
/// `failed_units` names at most five.
const MAX_NAMED: usize = 5;
/// The longest unit name accepted (systemd's `UNIT_NAME_MAX`).
const UNIT_NAME_MAX: usize = 255;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const DAY_SECS: i64 = 86_400;

/// How the run went (the caller knows; check `run`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// The run finished.
    Finished,
    /// A step failed: its name (hostcare's own, never an input string).
    StepFailed(&'static str),
    /// The run panicked (`main`'s `catch_unwind`).
    Stopped,
}

/// The reboot facts the run read (check `reboot_pending`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RebootInput {
    /// The status's `reboot.reasons` (empty: no reboot needed).
    pub reasons: Vec<RebootReason>,
    /// `reboot.since`: when they were first seen (`None`: now).
    pub since: Option<Timestamp>,
    /// `reboot.scheduled.at`, when a reboot is scheduled.
    pub scheduled_at: Option<Timestamp>,
}

/// What the run already knows, for the checks that don't ask the host.
#[derive(Debug, Clone)]
pub struct CheckInputs<'a> {
    /// Check `run`.
    pub run: RunOutcome,
    /// Check `reboot_pending`; `None`: the reboot facts were unreadable.
    pub reboot: Option<RebootInput>,
    /// The last good settings (`None`: none valid).
    pub settings: Option<&'a SettingsContent>,
    /// Check `updates_tool` (`Adapter::auto_last_run`); `None`: unreadable.
    pub auto_run: Option<AutoRun>,
    /// When host care was enabled on this host (`prior.json` / state);
    /// `None`: unknown. Within 48 h of it, the automatic tool not having
    /// run yet is a note, not a warning (ruling C26).
    pub enabled_at: Option<Timestamp>,
}

/// The nine checks, in §21.6's order. `disk_root`, `disk_data`,
/// `boot_space`, `time_sync` and `failed_units` ask the host through
/// `sys`; the rest come from `f`, `d` and the clock.
pub fn checks(sys: &dyn Sys, cfg: &Config, d: &Distro, f: &CheckInputs) -> Vec<Check> {
    let now = sys.now();
    let root = disk(CheckId::DiskRoot, &sys.statvfs(Path::new("/")));
    let data = match data_root(cfg) {
        Some(p) => disk(CheckId::DiskData, &statvfs_nearest(sys, &p)),
        None => unreadable(CheckId::DiskData),
    };
    let boot = boot_space(sys, &root);
    vec![
        run_check(f.run),
        root,
        data,
        boot,
        time_sync(sys),
        failed_units(sys),
        os_eol(d, now),
        reboot_pending(f, now),
        updates_tool(d, f.auto_run, f.enabled_at, now),
    ]
}

/// `disk_data`'s path (ruling C23): the engine's data root, or
/// `/var/lib/rancher` on kubernetes; `None` for podman without an operator
/// (config.json's rule forbids it).
#[must_use]
pub fn data_root(cfg: &Config) -> Option<PathBuf> {
    match cfg.runtime {
        Runtime::Docker => Some(PathBuf::from(DOCKER_DATA)),
        Runtime::Kubernetes => Some(PathBuf::from(RANCHER_DATA)),
        Runtime::Podman => cfg
            .operator
            .as_ref()
            .map(|o| Path::new(&o.home).join(PODMAN_DATA)),
    }
}

fn check(id: CheckId, severity: Severity, text: &str, value: Option<f64>) -> Check {
    Check {
        id: id.into(),
        severity: severity.into(),
        text: clip(text),
        value,
    }
}

fn unreadable(id: CheckId) -> Check {
    check(id, Severity::Warning, "unreadable", None)
}

/// At most 200 characters (the last one `…` when cut).
fn clip(s: &str) -> String {
    if s.chars().count() <= TEXT_MAX {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(TEXT_MAX.saturating_sub(1)).collect();
    out.push('…');
    out
}

// ---- run ---------------------------------------------------------------------

fn run_check(run: RunOutcome) -> Check {
    match run {
        RunOutcome::Finished => check(CheckId::Run, Severity::Ok, "the run finished", None),
        RunOutcome::StepFailed(step) => check(
            CheckId::Run,
            Severity::Warning,
            &format!("the step {step} failed"),
            None,
        ),
        RunOutcome::Stopped => check(
            CheckId::Run,
            Severity::Warning,
            "hostcare stopped unexpectedly",
            None,
        ),
    }
}

// ---- disks ---------------------------------------------------------------------

/// statvfs of `path`, or of its nearest existing ancestor when it doesn't
/// exist yet (where its data would land, ruling C23).
fn statvfs_nearest(sys: &dyn Sys, path: &Path) -> io::Result<Space> {
    let mut p = path;
    loop {
        match sys.statvfs(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match p.parent() {
                Some(up) => p = up,
                None => return Err(e),
            },
            other => return other,
        }
    }
}

/// A usable answer: a non-empty filesystem with avail ≤ total.
fn usable(sp: &io::Result<Space>) -> Option<Space> {
    match sp {
        Ok(s) if s.total > 0 && s.avail <= s.total => Some(*s),
        _ => None,
    }
}

/// avail < `pct` % of total (exact integer maths).
fn below(s: Space, pct: u128) -> bool {
    u128::from(s.avail).saturating_mul(100) < u128::from(s.total).saturating_mul(pct)
}

/// The free percentage, rounded down.
fn percent(s: Space) -> u128 {
    u128::from(s.avail)
        .saturating_mul(100)
        .checked_div(u128::from(s.total))
        .unwrap_or(0)
}

/// The free ratio to 4 decimals.
fn ratio(s: Space) -> Option<f64> {
    s.free_ratio().map(|r| (r * 10_000.0).round() / 10_000.0)
}

fn size(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{} GiB", bytes.checked_div(GIB).unwrap_or(0))
    } else {
        format!("{} MiB", bytes.checked_div(MIB).unwrap_or(0))
    }
}

/// `disk_root` / `disk_data`: ok ≥ 10 % free, warning < 10 %, critical < 3 %.
fn disk(id: CheckId, sp: &io::Result<Space>) -> Check {
    let Some(s) = usable(sp) else {
        return unreadable(id);
    };
    let severity = if below(s, 3) {
        Severity::Critical
    } else if below(s, 10) {
        Severity::Warning
    } else {
        Severity::Ok
    };
    check(id, severity, &format!("{} % free", percent(s)), ratio(s))
}

/// `boot_space`: `/boot` on its own filesystem is critical under 20 % or
/// 100 MiB free; on `/` (or absent) it is `disk_root`'s result.
fn boot_space(sys: &dyn Sys, root: &Check) -> Check {
    // `disk_root`'s result; a readable one says it is `/`'s.
    let on_root = || Check {
        id: CheckId::BootSpace.into(),
        text: if root.value.is_some() {
            clip(&format!("on /: {}", root.text))
        } else {
            root.text.clone()
        },
        ..root.clone()
    };
    // A btrfs subvolume mounted at /boot has its own st_dev (and btrfs
    // mixes the subvolume id into statvfs's f_fsid too), so it is judged as
    // its own filesystem: the stricter /boot rule on the pool's numbers.
    // That errs towards an alert, never towards ok.
    match sys.same_filesystem(Path::new("/boot"), Path::new("/")) {
        Ok(true) => on_root(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => on_root(),
        Err(_) => unreadable(CheckId::BootSpace),
        Ok(false) => {
            let Some(s) = usable(&sys.statvfs(Path::new("/boot"))) else {
                return unreadable(CheckId::BootSpace);
            };
            let severity = if below(s, 20) || s.avail < BOOT_MIN_FREE {
                Severity::Critical
            } else {
                Severity::Ok
            };
            let text = format!("{} % free, {}", percent(s), size(s.avail));
            check(CheckId::BootSpace, severity, &text, ratio(s))
        }
    }
}

// ---- time sync -----------------------------------------------------------------

/// stdout of a command that exited 0, whole and UTF-8.
fn stdout(sys: &dyn Sys, cmd: &Cmd) -> Option<String> {
    let out = sys.run(cmd).ok()?;
    if out.status != 0 || out.truncated {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// `timedatectl show -p NTPSynchronized`: exactly `yes` / `no`.
fn timedatectl(sys: &dyn Sys) -> Option<bool> {
    let cmd = Cmd::new(TIMEDATECTL)
        .args(["show", "-p", "NTPSynchronized"])
        .timeout(TIME_TIMEOUT);
    match stdout(sys, &cmd)?.as_str() {
        "NTPSynchronized=yes\n" => Some(true),
        "NTPSynchronized=no\n" => Some(false),
        _ => None,
    }
}

/// `chronyc -n tracking`: a `Leap status` other than `Normal` is not
/// synced; else `System time : <s> seconds fast|slow of NTP time` under
/// 5 s is synced. Anything else (a line without `:`, a key twice, no
/// System time line, another number shape) is unknown.
fn chrony(sys: &dyn Sys) -> Option<bool> {
    let cmd = Cmd::new(CHRONYC)
        .args(["-n", "tracking"])
        .timeout(TIME_TIMEOUT);
    parse_chrony(&stdout(sys, &cmd)?)
}

fn parse_chrony(t: &str) -> Option<bool> {
    let mut leap = None;
    let mut system = None;
    for line in t.lines() {
        let (k, v) = line.split_once(':')?;
        let slot = match k.trim_end() {
            "Leap status" => &mut leap,
            "System time" => &mut system,
            _ => continue,
        };
        if slot.replace(v.trim()).is_some() {
            return None;
        }
    }
    // No Leap status line: the offset alone decides (status_clock_synced).
    if leap.is_some_and(|l| l != "Normal") {
        return Some(false);
    }
    let words: Vec<&str> = system?.split(' ').collect();
    let [num, "seconds", "fast" | "slow", "of", "NTP", "time"] = words.as_slice() else {
        return None;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let int = match num.split_once('.') {
        Some((i, frac)) if digits(i) && digits(frac) => i,
        None if digits(num) => num,
        _ => return None,
    };
    let int = int.trim_start_matches('0');
    Some(int.is_empty() || (int.len() == 1 && int < "5"))
}

/// `time_sync`, `status_clock_synced`'s order: timedatectl's answer, else
/// chrony's, else unknown.
fn time_sync(sys: &dyn Sys) -> Check {
    let id = CheckId::TimeSync;
    match timedatectl(sys) {
        Some(true) => return check(id, Severity::Ok, "synced (timedatectl)", None),
        Some(false) => {
            return check(id, Severity::Warning, "not synced (timedatectl)", None);
        }
        None => {}
    }
    match chrony(sys) {
        Some(true) => check(id, Severity::Ok, "synced (chrony, offset under 5 s)", None),
        Some(false) => check(id, Severity::Warning, "not synced (chrony)", None),
        None => check(
            id,
            Severity::Note,
            "unknown: neither timedatectl nor chronyc answered",
            None,
        ),
    }
}

// ---- failed units --------------------------------------------------------------

/// A systemd unit name: `[A-Za-z0-9:_.@\-\\]`, a type suffix, ≤ 255.
fn unit_name(s: &str) -> bool {
    let ok =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-' | b'\\');
    s.len() <= UNIT_NAME_MAX
        && !s.starts_with('.')
        && s.contains('.')
        && !s.ends_with('.')
        && s.bytes().all(ok)
}

/// `systemctl --failed --plain --no-legend`: one unit a line, `UNIT LOAD
/// ACTIVE SUB DESCRIPTION…`, one of the three states `failed`.
fn parse_failed(t: &str) -> Option<Vec<&str>> {
    let mut units = Vec::new();
    for line in t.lines() {
        let mut w = line.split_whitespace();
        let (Some(name), Some(load), Some(active), Some(sub)) =
            (w.next(), w.next(), w.next(), w.next())
        else {
            return None;
        };
        if !unit_name(name) || ![load, active, sub].contains(&"failed") {
            return None;
        }
        units.push(name);
    }
    Some(units)
}

fn failed_units(sys: &dyn Sys) -> Check {
    let id = CheckId::FailedUnits;
    let cmd = Cmd::new(SYSTEMCTL)
        .args(["--failed", "--plain", "--no-legend"])
        .timeout(SYSTEMCTL_TIMEOUT);
    let out = stdout(sys, &cmd);
    let Some(units) = out.as_deref().and_then(parse_failed) else {
        return unreadable(id);
    };
    let n = units.len();
    let value = Some(f64::from(u32::try_from(n).unwrap_or(u32::MAX)));
    if n == 0 {
        return check(id, Severity::Ok, "no failed units", value);
    }
    // Names while they fit, room kept for ", …".
    let mut text = format!("{n} failed: ");
    let mut named = 0usize;
    for u in units.iter().take(MAX_NAMED) {
        let sep = if named == 0 { "" } else { ", " };
        let len = text.len().saturating_add(sep.len()).saturating_add(u.len());
        if len > TEXT_MAX.saturating_sub(3) {
            break;
        }
        text.push_str(sep);
        text.push_str(u);
        named = named.saturating_add(1);
    }
    if named < n {
        text.push_str(if named == 0 { "…" } else { ", …" });
    }
    check(id, Severity::Warning, &text, value)
}

// ---- os_eol --------------------------------------------------------------------

fn os_eol(d: &Distro, now: Timestamp) -> Check {
    let id = CheckId::OsEol;
    let Some(e) = eol::eol(d) else {
        return check(id, Severity::Note, "end of life unknown", None);
    };
    match eol::eol_state(e, now) {
        EolState::Supported => check(
            id,
            Severity::Ok,
            &format!("supported until {}", e.date),
            None,
        ),
        EolState::Soon => check(
            id,
            Severity::Note,
            &format!("end of life on {}: {}", e.date, e.next_step),
            None,
        ),
        EolState::Past => check(
            id,
            Severity::Critical,
            &format!("past its end of life ({}): {}", e.date, e.next_step),
            None,
        ),
        EolState::Unknown => check(id, Severity::Note, "end of life unknown", None),
    }
}

// ---- reboot_pending ----------------------------------------------------------

fn reboot_pending(f: &CheckInputs, now: Timestamp) -> Check {
    let id = CheckId::RebootPending;
    let Some(r) = &f.reboot else {
        return unreadable(id);
    };
    if r.reasons.is_empty() {
        return check(id, Severity::Ok, "no reboot needed", None);
    }
    let why = r
        .reasons
        .iter()
        .map(|x| x.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    // From `since`, else now. decide.rs's grace start falls back to the
    // announcement instead (`since.unwrap_or(announced)`); the run always
    // passes `since` with reasons pending, so the two agree in practice.
    let age = r
        .since
        .map_or(SignedDuration::ZERO, |s| now.duration_since(s))
        .max(SignedDuration::ZERO);
    let Some(c) = f.settings else {
        return check(
            id,
            Severity::Note,
            &format!(
                "a reboot is needed ({why}); host care has no valid settings, so it won't reboot"
            ),
            None,
        );
    };
    if c.mode != Mode::B {
        let text = match r.scheduled_at {
            Some(t) => format!(
                "a reboot is needed ({why}); scheduled for {}",
                format_time(t)
            ),
            None => format!(
                "a reboot is needed ({why}); host care reboots in a maintenance window (mode {})",
                c.mode.as_str()
            ),
        };
        return check(id, Severity::Note, &text, None);
    }
    let g = c.grace_days;
    let grace = SignedDuration::from_secs(i64::from(g).saturating_mul(DAY_SECS));
    if age > grace {
        let days = age.as_secs().checked_div(DAY_SECS).unwrap_or(0);
        check(
            id,
            Severity::Warning,
            &format!(
                "a reboot is needed ({why}) for {days} days, past the {g}-day grace period; mode B: reboot it yourself"
            ),
            None,
        )
    } else {
        check(
            id,
            Severity::Note,
            &format!("a reboot is needed ({why}); mode B: reboot it yourself within the {g}-day grace period"),
            None,
        )
    }
}

// ---- updates_tool --------------------------------------------------------------

/// `updates_tool`. Ruling C26: within 48 h of host care's enable (an
/// `enabled_at` not in the future), no run since the enable (none at all,
/// or only the distribution's own successful run before it) is a note.
fn updates_tool(
    d: &Distro,
    auto: Option<AutoRun>,
    enabled_at: Option<Timestamp>,
    now: Timestamp,
) -> Check {
    let id = CheckId::UpdatesTool;
    let tool = adapter_for(d).tool().as_str();
    let Some(a) = auto else {
        return unreadable(id);
    };
    let fresh_enable = enabled_at.filter(|e| *e <= now && now.duration_since(*e) < AUTO_MAX_AGE);
    let not_yet = || check(id, Severity::Note, &format!("{tool} has not run yet"), None);
    let Some(at) = a.at else {
        if fresh_enable.is_some() {
            return not_yet();
        }
        return check(
            id,
            Severity::Warning,
            &format!("{tool} has never run"),
            None,
        );
    };
    // Only a successful pre-enable run becomes the note; a failed one (or
    // one of unknown result) warns as usual.
    if fresh_enable.is_some_and(|e| at < e) && a.ok == Some(true) {
        return not_yet();
    }
    let when = format_time(at);
    let (severity, text) = if at > now {
        (
            Severity::Warning,
            format!("{tool}'s last run is in the future ({when})"),
        )
    } else if a.ok != Some(true) {
        (Severity::Warning, format!("{tool} failed at {when}"))
    } else if now.duration_since(at) >= AUTO_MAX_AGE {
        (
            Severity::Warning,
            format!("{tool} hasn't run for 48 h (last {when})"),
        )
    } else {
        (Severity::Ok, format!("{tool} ran at {when}"))
    };
    check(id, severity, &text, None)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn checks_clip_and_units() {
        assert_eq!(clip("abc"), "abc");
        let long = clip(&"x".repeat(300));
        assert_eq!(long.chars().count(), 200);
        assert!(long.ends_with('…'));
        assert!(unit_name("getty@tty1.service"));
        assert!(unit_name(r"dev-disk-by\x2duuid-1.device"));
        for bad in [
            "",
            ".service",
            "a",
            "a.",
            "a b.service",
            "a/b.service",
            "é.service",
        ] {
            assert!(!unit_name(bad), "{bad}");
        }
        assert_eq!(parse_failed("").unwrap().len(), 0);
        assert_eq!(parse_chrony("Leap status : Normal\n"), None);
        assert_eq!(parse_chrony("garbage\n"), None);
        assert_eq!(
            parse_chrony("Leap status : Normal\nLeap status : Normal\nSystem time : 0.1 seconds fast of NTP time\n"),
            None
        );
    }
}
