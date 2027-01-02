//! The reboot decision (contract §21.12): a pure function of hostcare's
//! memory (the slice of `state.json` it reads), the last good settings, the
//! run's facts, the zone and `now`. No clock read, no I/O.
//!
//! The run calls [`decide`] once after its facts, then again after each
//! acting step it took (a backup, the containers, the runtime install), with
//! fresh facts: a backup done gives `Reboot`; an operation that started
//! meanwhile gives `Postpone` (step 8's re-check).
//!
//! The steps `decide` checks, in order, once due (§21.12 "When due"):
//! the window (window-bound kinds only), 1 the hold, 2 the 24 h limit (not
//! for a CLI request), 3 no operation running, 4 the backup (when
//! `holds_core`), 5 on kubernetes nodeadm's maintenance grant. Steps 6–9
//! (containers, runtime packages, re-check, marker and reboot) are the
//! run's, under [`Plan::Reboot`]; their failures (`backup_failed`,
//! `container_list_failed`, `runtime_install_failed`) and `reboot_missed`
//! are the run's postponements too ([`postpone_text`] gives their texts).

use std::time::Duration;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

use crate::docs::{
    format_time, Carrier, Hold, Maintenance, MaintenanceGrant, Mode, PostponeReason, RebootReason,
    Request, RequestKind, RequestState, Scheduled, ScheduledKind, Settings, Window,
};
use crate::window::{due_window, first_starting_after, inside, Span2};

/// §21.12 step 2: at most one reboot per 24 h.
const RATE_LIMIT: SignedDuration = SignedDuration::from_secs(24 * 3600);
/// §21.12 "Due", modes A and C: the announcement comes 24 h before.
const ANNOUNCE: SignedDuration = SignedDuration::from_secs(24 * 3600);
/// §21.4: a `reboot_now` stays valid for 6 h after its `at`.
const REBOOT_NOW_VALID: SignedDuration = SignedDuration::from_secs(6 * 3600);
/// §21.12 step 4: on kubernetes the backup must be < 2 h old at the reboot.
const BACKUP_MAX_AGE: Duration = Duration::from_secs(2 * 3600);
/// §21.7: a maintenance file whose `at` is older than 10 min is ignored.
const MAINTENANCE_FRESH: SignedDuration = SignedDuration::from_secs(600);
/// §21.6: every postponement `text` is ≤ 200 characters.
const TEXT_MAX: usize = 200;

/// §21.5 "Running", as the run read `running-ops.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpsState {
    /// A fresh, valid file with no ops (on kubernetes: none but nodeagent's
    /// `cluster_busy`, which is [`Facts::nodeadm_busy`], ruling U4).
    None,
    /// A fresh, valid file listing ops (`operation_running`).
    Running,
    /// Missing, unreadable, invalid, stale or future (`ops_file_stale`).
    Stale,
}

/// Where the pending reboot request came from (user ruling U1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestOrigin {
    /// `<in>/request.json` (the Hub, the agent, nodeagent): rate-limited.
    File,
    /// `hostcare request` (`./portcullis host reboot`): never rate-limited,
    /// but its reboot sets [`Memory::last_reboot`].
    Cli,
}

/// What the run found this time (§21.12 "Every run", step 3).
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    /// The status's `reboot.reasons` (`runtime_packages` counts, §21.12).
    pub reboot_reasons: Vec<RebootReason>,
    /// `reboot.since`: when the current reasons were first seen (the grace
    /// start). `None` with reasons pending reads as the announcement time.
    pub since: Option<Timestamp>,
    /// `running-ops.json`.
    pub ops: OpsState,
    /// The operator's CLI lock is held by someone else (`cli_lock_held`).
    /// At step 8 the lock is hostcare's own: pass `false` there.
    pub cli_lock_held: bool,
    /// nodeagent's `cluster_busy` op is listed (kubernetes, `nodeadm_busy`).
    pub nodeadm_busy: bool,
    /// `maintenance.json` (kubernetes only), as decoded; one whose `at` is
    /// more than 10 min before `now` is ignored here too.
    pub maintenance: Option<Maintenance>,
    /// config.json's `carrier`.
    pub carrier: Carrier,
    /// config.json's `holds_core`.
    pub holds_core: bool,
    /// The age of the backup step 4 counts. Primary and worker: the backup
    /// this run made (`None` before it). Kubernetes: the last backup
    /// hostcare made, from any run (its time kept in `state.json`).
    pub backup_age: Option<Duration>,
    /// When this run's first acting step (the backup, the containers) began;
    /// `None` on the run's first `decide`. A window-bound reboot whose steps
    /// began in a window that has since ended is postponed `window_ended`.
    pub acting_since: Option<Timestamp>,
}

/// The slice of `state.json` (§21.8) that `decide` reads.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Memory {
    /// The announcement: the first run that saw a reboot reason under mode A
    /// or C with valid settings. The run stores [`announced_at`]'s value.
    pub announced_at: Option<Timestamp>,
    /// The mode `announced_at` was made under. A change of mode starts a
    /// new announcement (§21.12: "the first run that saw a reboot reason
    /// under mode C"). The run stores the settings' mode with it.
    pub announced_mode: Option<Mode>,
    /// The time of the last reboot hostcare started, of any kind (U1).
    pub last_reboot: Option<Timestamp>,
    /// The boot-loop hold.
    pub hold: Option<Hold>,
    /// The last 32 request ids acted on (rebooted, refused or expired).
    pub seen_requests: Vec<String>,
    /// The request to act on, when its id isn't in `seen_requests`.
    pub pending_request: Option<(Request, RequestOrigin)>,
}

/// What the run does next.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    /// Nothing to do now. `scheduled` is the coming reboot, if any.
    Nothing { scheduled: Option<Scheduled> },
    /// Due, but a step failed: the status's `reboot.postponed`. `until` is
    /// the next window start (§21.12 "A postponement").
    Postpone {
        scheduled: Scheduled,
        reason: PostponeReason,
        text: String,
        until: Option<Timestamp>,
    },
    /// Kubernetes: ask nodeagent for a maintenance window (status
    /// `maintenance.state` `wanted`), then end the run.
    WantMaintenance { scheduled: Scheduled },
    /// Run step 4's backup, then `decide` again.
    Backup { scheduled: Scheduled },
    /// Steps 6–9: record the containers, install the pending runtime
    /// packages when `install_runtime`, re-check (`decide` again), write the
    /// marker and reboot. The run marks a pending live request `done` and
    /// sets `last_reboot` when it reboots.
    Reboot {
        scheduled: Scheduled,
        install_runtime: bool,
    },
}

/// One thing that may be due: the automatic reboot or the request.
struct Candidate {
    scheduled: Scheduled,
    /// The window it must reboot in; `None` for a `reboot_now` (ruling C7).
    window: Option<Span2>,
    /// `None` for the automatic reboot.
    origin: Option<RequestOrigin>,
}

/// The announcement time to keep in `state.json` after this run (with the
/// settings' mode as [`Memory::announced_mode`]): under mode A or C, with
/// valid settings and a reason pending, the stored one when it was made
/// under the same mode, else `now` (this run is the first to see it under
/// this mode); otherwise `None` (cleared).
#[must_use]
pub fn announced_at(
    m: &Memory,
    s: Option<&Settings>,
    f: &Facts,
    now: Timestamp,
) -> Option<Timestamp> {
    let s = s?;
    if s.mode == Mode::B || f.reboot_reasons.is_empty() {
        return None;
    }
    match (m.announced_at, m.announced_mode) {
        (Some(a), Some(mode)) if mode == s.mode => Some(a),
        _ => Some(now),
    }
}

/// The pending request's §21.6 `reboot.request.state` at `now`: `None`
/// without one or once its id is in `seen_requests` (the run keeps the state
/// it recorded then), `Expired` past §21.4's validity, else `Accepted` (also
/// while postponed, U1, and while there are no valid settings).
#[must_use]
pub fn request_state(
    m: &Memory,
    s: Option<&Settings>,
    tz: &TimeZone,
    now: Timestamp,
) -> Option<RequestState> {
    let (r, _) = m.pending_request.as_ref()?;
    if m.seen_requests.contains(&r.id) {
        return None;
    }
    let live = match r.kind {
        RequestKind::RebootNow => {
            r.at.checked_add(REBOOT_NOW_VALID)
                .is_ok_and(|end| now <= end)
        }
        RequestKind::RebootWindow => match s {
            None => true,
            Some(s) => {
                first_starting_after(&s.content().window, tz, r.at).is_some_and(|w| now < w.end)
            }
        },
    };
    Some(if live {
        RequestState::Accepted
    } else {
        RequestState::Expired
    })
}

/// The pending request as a candidate, while it is live.
fn request_candidate(
    m: &Memory,
    s: &Settings,
    w: &Window,
    tz: &TimeZone,
    now: Timestamp,
    sign_in_down: bool,
) -> Option<Candidate> {
    if request_state(m, Some(s), tz, now)? != RequestState::Accepted {
        return None;
    }
    let (r, origin) = m.pending_request.as_ref()?;
    let (at, window) = match r.kind {
        // Due at once, not window-bound (ruling C7).
        RequestKind::RebootNow => (r.at, None),
        RequestKind::RebootWindow => {
            let win = first_starting_after(w, tz, r.at)?;
            (win.start, Some(win))
        }
    };
    Some(Candidate {
        scheduled: Scheduled {
            at,
            kind: ScheduledKind::Requested.into(),
            announced_at: None,
            sign_in_down,
        },
        window,
        origin: Some(*origin),
    })
}

/// The automatic reboot as a candidate (§21.12 "Due", modes A and C).
fn auto_candidate(
    s: &Settings,
    f: &Facts,
    w: &Window,
    tz: &TimeZone,
    announced: Timestamp,
    now: Timestamp,
    sign_in_down: bool,
) -> Option<Candidate> {
    let mut not_before = announced.checked_add(ANNOUNCE).ok()?;
    if s.mode == Mode::C {
        let grace = SignedDuration::from_secs(i64::from(s.grace_days).checked_mul(86_400)?);
        let grace_end = f.since.unwrap_or(announced).checked_add(grace).ok()?;
        not_before = not_before.max(grace_end);
    }
    let win = due_window(w, tz, not_before, now)?;
    Some(Candidate {
        scheduled: Scheduled {
            at: win.start,
            kind: ScheduledKind::Auto.into(),
            announced_at: Some(announced),
            sign_in_down,
        },
        window: Some(win),
        origin: None,
    })
}

/// A maintenance file that counts at `now` (§21.7: `at` ≤ 10 min old).
fn fresh_maintenance(f: &Facts, now: Timestamp) -> Option<&Maintenance> {
    let m = f.maintenance.as_ref()?;
    let limit = m.at.checked_add(MAINTENANCE_FRESH).ok()?;
    (now <= limit).then_some(m)
}

/// Cut `s` to §21.6's 200 characters.
fn cap(s: String) -> String {
    if s.chars().count() <= TEXT_MAX {
        s
    } else {
        s.chars().take(TEXT_MAX).collect()
    }
}

/// The postponement text for `reason` without run-specific detail (the
/// run's own postponements use it too). The hold's is carrier-aware
/// (ruling C8).
#[must_use]
pub fn postpone_text(reason: PostponeReason, carrier: Carrier) -> String {
    let t = match reason {
        PostponeReason::OperationRunning => "an operation is running",
        PostponeReason::OpsFileStale => {
            "the running-operations file is missing, stale or invalid"
        }
        PostponeReason::CliLockHeld => "a ./portcullis command is running (the CLI lock is held)",
        PostponeReason::NodeadmBusy => "the cluster is busy (nodeadm)",
        PostponeReason::BackupFailed => "the backup before the reboot failed",
        PostponeReason::WindowEnded => {
            "the maintenance window ended before the reboot could start"
        }
        PostponeReason::MaintenanceRefused => "nodeadm refused the maintenance window",
        PostponeReason::RateLimited => "waits for the 24 h reboot limit",
        PostponeReason::RuntimeInstallFailed => "installing the runtime packages failed",
        PostponeReason::Hold => match carrier {
            Carrier::Kubernetes => {
                "a boot-loop hold is set: sudo /usr/local/lib/portcullis/hostcare clear-hold --actor <you>"
            }
            Carrier::Primary | Carrier::Worker => {
                "a boot-loop hold is set: sudo ./portcullis host clear-hold"
            }
        },
        PostponeReason::RebootMissed => "the reboot did not happen",
        PostponeReason::ContainerListFailed => "listing the running containers failed",
    };
    t.to_owned()
}

/// §21.12: what to do now.
#[must_use]
pub fn decide(m: &Memory, s: Option<&Settings>, f: &Facts, tz: &TimeZone, now: Timestamp) -> Plan {
    // Never any valid settings: report only (§21.3).
    let Some(s) = s else {
        return Plan::Nothing { scheduled: None };
    };
    let w = s.content().window;
    let kube = f.carrier == Carrier::Kubernetes;
    let grant = if kube {
        fresh_maintenance(f, now)
    } else {
        None
    };
    let solo = grant.is_some_and(|g| g.state == MaintenanceGrant::Granted && g.solo);
    let sign_in_down = f.holds_core || solo;

    let auto = announced_at(m, Some(s), f, now)
        .and_then(|a| auto_candidate(s, f, &w, tz, a, now, sign_in_down));
    let req = request_candidate(m, s, &w, tz, now, sign_in_down);
    // A live request that is due now always wins (a CLI request must never
    // be swallowed by a rate-limited automatic reboot, U1); otherwise the
    // earlier one, on a tie the request (it skips the announcement).
    let chosen = match (auto, req) {
        (Some(a), Some(r)) => {
            let r_due = r.window.as_ref().is_none_or(|win| inside(win, now));
            if r_due || r.scheduled.at <= a.scheduled.at {
                r
            } else {
                a
            }
        }
        (Some(a), None) => a,
        (None, Some(r)) => r,
        (None, None) => return Plan::Nothing { scheduled: None },
    };
    let scheduled = chosen.scheduled.clone();
    let until = first_starting_after(&w, tz, now).map(|n| n.start);
    let postpone = |reason: PostponeReason, text: String| Plan::Postpone {
        scheduled: scheduled.clone(),
        reason,
        text: cap(text),
        until,
    };

    // The window (window-bound kinds only).
    if let Some(win) = &chosen.window {
        // `win` is already the window that ends after `now` (due_window rolls
        // forward; a reboot_window's expires at its end), so steps begun
        // before its start began in an earlier window that has ended.
        if f.acting_since.is_some_and(|t| t < win.start) && !inside(win, now) {
            return postpone(
                PostponeReason::WindowEnded,
                postpone_text(PostponeReason::WindowEnded, f.carrier),
            );
        }
        if !inside(win, now) {
            return Plan::Nothing {
                scheduled: Some(scheduled),
            };
        }
    }
    // A `reboot_now` is due at once, even with an `at` a little ahead
    // (≤ 5 min, §21.4): not window-bound (ruling C7).

    // 1. The hold: requests too.
    if m.hold.is_some() {
        return postpone(
            PostponeReason::Hold,
            postpone_text(PostponeReason::Hold, f.carrier),
        );
    }

    // 2. The 24 h limit: automatic reboots and request files, never a CLI
    //    request (U1). A last reboot in the future (the clock went back)
    //    limits too, and so does an overflow: fail closed.
    if chosen.origin != Some(RequestOrigin::Cli) {
        if let Some(last) = m.last_reboot {
            match last.checked_add(RATE_LIMIT) {
                Ok(free) if now >= free => {}
                Ok(free) => {
                    return postpone(
                        PostponeReason::RateLimited,
                        format!(
                            "waits for the 24 h reboot limit, until {}",
                            format_time(free)
                        ),
                    );
                }
                Err(_) => {
                    return postpone(
                        PostponeReason::RateLimited,
                        postpone_text(PostponeReason::RateLimited, f.carrier),
                    );
                }
            }
        }
    }

    // 3. No operation running (§21.5).
    let busy = match f.ops {
        OpsState::Running => Some(PostponeReason::OperationRunning),
        OpsState::Stale => Some(PostponeReason::OpsFileStale),
        OpsState::None if f.cli_lock_held => Some(PostponeReason::CliLockHeld),
        OpsState::None if f.nodeadm_busy => Some(PostponeReason::NodeadmBusy),
        OpsState::None => None,
    };
    if let Some(reason) = busy {
        return postpone(reason, postpone_text(reason, f.carrier));
    }

    // 4. The backup, when this server holds core: before the maintenance
    //    request on kubernetes, and < 2 h old at the reboot.
    if f.holds_core && f.backup_age.is_none_or(|a| a >= BACKUP_MAX_AGE) {
        return Plan::Backup { scheduled };
    }

    // 5. Kubernetes: nodeadm's grant, with `until` in the future.
    if kube {
        match grant {
            None => return Plan::WantMaintenance { scheduled },
            Some(g) if g.state == MaintenanceGrant::Refused => {
                let text = match &g.why {
                    Some(why) => format!("nodeadm refused the maintenance window: {why}"),
                    None => postpone_text(PostponeReason::MaintenanceRefused, f.carrier),
                };
                return postpone(PostponeReason::MaintenanceRefused, text);
            }
            Some(g) => {
                let open = g.until.is_some_and(|u| now < u);
                if !open {
                    // Mid-steps (step 8) the window ended under us; at the
                    // start of a run it is time to ask again.
                    if f.acting_since.is_some() {
                        return postpone(
                            PostponeReason::MaintenanceRefused,
                            "the maintenance window ended before the reboot".to_owned(),
                        );
                    }
                    return Plan::WantMaintenance { scheduled };
                }
            }
        }
    }

    Plan::Reboot {
        scheduled,
        install_runtime: f.reboot_reasons.contains(&RebootReason::RuntimePackages),
    }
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
    use crate::docs::{parse_time, HhMm, Updates, Weekday, V1};

    fn t(s: &str) -> Timestamp {
        parse_time(s).unwrap()
    }

    fn h(n: i64) -> SignedDuration {
        SignedDuration::from_hours(n)
    }

    /// Settings with window sun 03:00 + 120 min (UTC in these tests).
    fn settings(mode: Mode, grace_days: u16) -> Settings {
        Settings {
            v: V1,
            seq: 1,
            mode,
            window: Window {
                days: vec![Weekday::Sun],
                start: HhMm::new(3, 0).unwrap(),
                minutes: 120,
            },
            grace_days,
            updates: Updates::Security,
            written_at: t("2026-12-27T10:00:00Z"),
            actor: "alice".to_owned(),
        }
    }

    fn facts() -> Facts {
        Facts {
            reboot_reasons: vec![RebootReason::Kernel],
            since: None,
            ops: OpsState::None,
            cli_lock_held: false,
            nodeadm_busy: false,
            maintenance: None,
            carrier: Carrier::Primary,
            holds_core: true,
            backup_age: None,
            acting_since: None,
        }
    }

    fn kube_facts() -> Facts {
        Facts {
            carrier: Carrier::Kubernetes,
            holds_core: false,
            ..facts()
        }
    }

    fn request(kind: RequestKind, at: Timestamp) -> Request {
        Request {
            v: V1,
            id: "3f9a0c1d2e4b5a69".to_owned(),
            kind,
            at,
            actor: "alice".to_owned(),
        }
    }

    fn with_request(kind: RequestKind, at: Timestamp, origin: RequestOrigin) -> Memory {
        Memory {
            pending_request: Some((request(kind, at), origin)),
            ..Memory::default()
        }
    }

    fn maintenance(
        state: MaintenanceGrant,
        until: Option<Timestamp>,
        at: Timestamp,
    ) -> Maintenance {
        let granted = state == MaintenanceGrant::Granted;
        Maintenance {
            v: V1,
            state,
            until,
            why: (!granted).then(|| "outside_window: not in the window".to_owned()),
            at,
            solo: false,
        }
    }

    fn utc() -> TimeZone {
        TimeZone::UTC
    }

    fn run(m: &Memory, s: &Settings, f: &Facts, now: Timestamp) -> Plan {
        decide(m, Some(s), f, &utc(), now)
    }

    fn sched(p: &Plan) -> Scheduled {
        match p {
            Plan::Nothing { scheduled: Some(s) }
            | Plan::Postpone { scheduled: s, .. }
            | Plan::WantMaintenance { scheduled: s }
            | Plan::Backup { scheduled: s }
            | Plan::Reboot { scheduled: s, .. } => s.clone(),
            Plan::Nothing { scheduled: None } => panic!("nothing scheduled: {p:?}"),
        }
    }

    fn reason(p: &Plan) -> PostponeReason {
        match p {
            Plan::Postpone { reason, .. } => *reason,
            _ => panic!("not a postponement: {p:?}"),
        }
    }

    fn is_backup(p: &Plan) -> bool {
        matches!(p, Plan::Backup { .. })
    }

    /// Mode A, announced long ago, inside the Sunday 2027-01-10 window.
    fn due_auto() -> (Memory, Settings, Timestamp) {
        let m = Memory {
            announced_at: Some(t("2027-01-01T00:00:00Z")),
            announced_mode: Some(Mode::A),
            ..Memory::default()
        };
        (m, settings(Mode::A, 14), t("2027-01-10T03:30:00Z"))
    }

    #[test]
    fn mode_c_due_first_window_after_grace() {
        let s = settings(Mode::C, 14);
        let since = t("2027-01-04T10:00:00Z");
        let m = Memory {
            announced_at: Some(since),
            announced_mode: Some(Mode::C),
            ..Memory::default()
        };
        let f = Facts {
            since: Some(since),
            ..facts()
        };
        // Grace ends Mon 18th 10:00: the 17th is too early.
        for now in ["2027-01-05T00:00:00Z", "2027-01-17T03:30:00Z"] {
            let p = run(&m, &s, &f, t(now));
            assert!(matches!(p, Plan::Nothing { .. }), "{now}: {p:?}");
            assert_eq!(sched(&p).at, t("2027-01-24T03:00:00Z"));
            assert_eq!(sched(&p).kind, ScheduledKind::Auto);
        }
        let p = run(&m, &s, &f, t("2027-01-24T03:10:00Z"));
        assert!(is_backup(&p), "{p:?}");
        assert_eq!(sched(&p).at, t("2027-01-24T03:00:00Z"));
        assert!(sched(&p).sign_in_down);
    }

    #[test]
    fn mode_c_announced_at_first_run_seen() {
        let s = settings(Mode::C, 14);
        let since = t("2027-01-04T10:00:00Z");
        let f = Facts {
            since: Some(since),
            ..facts()
        };
        // First run to see it: announced now, never `since`.
        let now = t("2027-01-20T12:00:00Z");
        let m = Memory::default();
        assert_eq!(announced_at(&m, Some(&s), &f, now), Some(now));
        let p = run(&m, &s, &f, now);
        assert_eq!(sched(&p).announced_at, Some(now));
        assert_eq!(sched(&p).at, t("2027-01-24T03:00:00Z"));
        // The next run keeps it.
        let m = Memory {
            announced_at: Some(now),
            announced_mode: Some(Mode::C),
            ..Memory::default()
        };
        let later = t("2027-01-21T12:00:00Z");
        assert_eq!(announced_at(&m, Some(&s), &f, later), Some(now));
        assert_eq!(sched(&run(&m, &s, &f, later)).announced_at, Some(now));
        // The 24 h after the announcement can bind over the grace: first
        // seen Sat 23rd 04:00 → the 24th 03:00 is 23 h later → the 31st.
        let now = t("2027-01-23T04:00:00Z");
        let p = run(&Memory::default(), &s, &f, now);
        assert_eq!(sched(&p).at, t("2027-01-31T03:00:00Z"));
        // Mode B and no reasons clear the announcement.
        let b = settings(Mode::B, 14);
        assert_eq!(announced_at(&m, Some(&b), &f, now), None);
        let none = Facts {
            reboot_reasons: vec![],
            ..facts()
        };
        assert_eq!(announced_at(&m, Some(&s), &none, now), None);
        assert_eq!(announced_at(&m, None, &f, now), None);
    }

    #[test]
    fn mode_c_late_announcement_waits_24h() {
        let s = settings(Mode::C, 14);
        let now = t("2027-01-09T04:00:00Z");
        let f = Facts {
            since: Some(now.checked_sub(h(30 * 24)).unwrap()),
            ..facts()
        };
        let p = run(&Memory::default(), &s, &f, now);
        assert_eq!(sched(&p).announced_at, Some(now));
        assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
        // On the 10th, inside its window, it still waits.
        let m = Memory {
            announced_at: Some(now),
            announced_mode: Some(Mode::C),
            ..Memory::default()
        };
        let p = run(&m, &s, &f, t("2027-01-10T03:30:00Z"));
        assert!(matches!(p, Plan::Nothing { .. }), "{p:?}");
    }

    #[test]
    fn mode_a_waits_24h_after_announcement() {
        let s = settings(Mode::A, 14);
        let m = Memory {
            announced_at: Some(t("2027-01-09T04:00:00Z")),
            announced_mode: Some(Mode::A),
            ..Memory::default()
        };
        for now in ["2027-01-09T05:00:00Z", "2027-01-10T03:30:00Z"] {
            let p = run(&m, &s, &facts(), t(now));
            assert!(matches!(p, Plan::Nothing { .. }), "{now}: {p:?}");
            assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
        }
        assert!(is_backup(&run(&m, &s, &facts(), t("2027-01-17T03:00:00Z"))));
    }

    #[test]
    fn mode_b_never_schedules() {
        let s = settings(Mode::B, 14);
        let start = t("2027-01-01T00:00:00Z");
        let f = Facts {
            since: Some(start),
            ..facts()
        };
        let m = Memory {
            announced_at: Some(start),
            announced_mode: Some(Mode::B),
            ..Memory::default()
        };
        for i in 0..(100 * 4) {
            let now = start.checked_add(h(6 * i)).unwrap();
            assert_eq!(
                run(&m, &s, &f, now),
                Plan::Nothing { scheduled: None },
                "{now}"
            );
        }
    }

    fn postponed_by(f: Facts, want: PostponeReason) {
        let (m, s, now) = due_auto();
        let p = run(&m, &s, &f, now);
        assert_eq!(reason(&p), want, "{p:?}");
        match p {
            Plan::Postpone { until, text, .. } => {
                assert_eq!(until, Some(t("2027-01-17T03:00:00Z")));
                assert!(!text.is_empty() && text.chars().count() <= 200);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn postpone_operation_running() {
        postponed_by(
            Facts {
                ops: OpsState::Running,
                ..facts()
            },
            PostponeReason::OperationRunning,
        );
    }

    #[test]
    fn postpone_ops_stale() {
        postponed_by(
            Facts {
                ops: OpsState::Stale,
                ..facts()
            },
            PostponeReason::OpsFileStale,
        );
    }

    #[test]
    fn postpone_cli_lock() {
        postponed_by(
            Facts {
                cli_lock_held: true,
                ..facts()
            },
            PostponeReason::CliLockHeld,
        );
    }

    #[test]
    fn postpone_nodeadm_busy() {
        postponed_by(
            Facts {
                nodeadm_busy: true,
                ..kube_facts()
            },
            PostponeReason::NodeadmBusy,
        );
    }

    #[test]
    fn outside_window_does_nothing() {
        let (m, s, _) = due_auto();
        let p = run(&m, &s, &facts(), t("2027-01-10T05:01:00Z"));
        assert!(matches!(p, Plan::Nothing { .. }), "{p:?}");
        assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
        // Exactly at the end is outside too ([start, end)).
        let p = run(&m, &s, &facts(), t("2027-01-10T05:00:00Z"));
        assert!(matches!(p, Plan::Nothing { .. }), "{p:?}");
    }

    #[test]
    fn window_ended_mid_steps() {
        let (m, s, _) = due_auto();
        let start = t("2027-01-10T04:58:00Z");
        assert!(is_backup(&run(&m, &s, &facts(), start)));
        let f = Facts {
            acting_since: Some(start),
            backup_age: Some(Duration::from_secs(180)),
            ..facts()
        };
        let p = run(&m, &s, &f, t("2027-01-10T05:01:00Z"));
        assert_eq!(reason(&p), PostponeReason::WindowEnded, "{p:?}");
        match p {
            Plan::Postpone { until, .. } => assert_eq!(until, Some(t("2027-01-17T03:00:00Z"))),
            _ => unreachable!(),
        }
        // Done in time, it reboots.
        let p = run(&m, &s, &f, t("2027-01-10T04:59:00Z"));
        assert!(matches!(p, Plan::Reboot { .. }), "{p:?}");
    }

    #[test]
    fn hold_blocks_requests_too() {
        let s = settings(Mode::A, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::File);
        m.hold = Some(Hold {
            since: t("2027-01-12T00:00:00Z"),
            why: "status failed".to_owned(),
        });
        let p = run(&m, &s, &facts(), now);
        assert_eq!(reason(&p), PostponeReason::Hold);
        match &p {
            Plan::Postpone { text, .. } => assert_eq!(
                text,
                "a boot-loop hold is set: sudo ./portcullis host clear-hold"
            ),
            _ => unreachable!(),
        }
        // The automatic reboot too.
        let (mut a, s, due) = due_auto();
        a.hold = m.hold.clone();
        assert_eq!(reason(&run(&a, &s, &facts(), due)), PostponeReason::Hold);
    }

    #[test]
    fn hold_text_on_kubernetes() {
        let (mut m, s, now) = due_auto();
        m.hold = Some(Hold {
            since: t("2027-01-09T00:00:00Z"),
            why: "unhealthy".to_owned(),
        });
        match run(&m, &s, &kube_facts(), now) {
            Plan::Postpone { reason, text, .. } => {
                assert_eq!(reason, PostponeReason::Hold);
                assert_eq!(
                    text,
                    "a boot-loop hold is set: sudo /usr/local/lib/portcullis/hostcare clear-hold --actor <you>"
                );
            }
            p => panic!("{p:?}"),
        }
        assert_eq!(
            postpone_text(PostponeReason::Hold, Carrier::Worker),
            "a boot-loop hold is set: sudo ./portcullis host clear-hold"
        );
        for r in PostponeReason::ALL {
            for c in Carrier::ALL {
                let text = postpone_text(*r, *c);
                assert!(!text.is_empty() && text.chars().count() <= 200, "{r}");
            }
        }
        assert_eq!(
            postpone_text(PostponeReason::RebootMissed, Carrier::Primary),
            "the reboot did not happen"
        );
    }

    #[test]
    fn rate_limit_24h() {
        let (mut m, s, now) = due_auto();
        m.last_reboot = Some(now.checked_sub(h(23)).unwrap());
        let p = run(&m, &s, &facts(), now);
        assert_eq!(reason(&p), PostponeReason::RateLimited);
        match &p {
            Plan::Postpone { text, .. } => assert_eq!(
                text,
                "waits for the 24 h reboot limit, until 2027-01-10T04:30:00Z"
            ),
            _ => unreachable!(),
        }
        // 24 h on, inside the same window, it goes ahead.
        m.last_reboot = Some(now.checked_sub(h(24)).unwrap());
        assert!(is_backup(&run(&m, &s, &facts(), now)));
    }

    #[test]
    fn file_request_rate_limited() {
        let s = settings(Mode::A, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::File);
        let last = now.checked_sub(h(23)).unwrap();
        m.last_reboot = Some(last);
        let p = run(&m, &s, &facts(), now);
        assert_eq!(reason(&p), PostponeReason::RateLimited);
        assert_eq!(sched(&p).kind, ScheduledKind::Requested);
        assert_eq!(
            request_state(&m, Some(&s), &utc(), now),
            Some(RequestState::Accepted)
        );
        // 24 h 1 min after the last reboot: 1 h 1 min into the request's 6 h.
        let later = last
            .checked_add(SignedDuration::from_mins(24 * 60 + 1))
            .unwrap();
        assert_eq!(
            request_state(&m, Some(&s), &utc(), later),
            Some(RequestState::Accepted)
        );
        assert!(is_backup(&run(&m, &s, &facts(), later)));
    }

    #[test]
    fn cli_request_never_rate_limited() {
        let s = settings(Mode::B, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::Cli);
        m.last_reboot = Some(now.checked_sub(h(1)).unwrap());
        assert!(is_backup(&run(&m, &s, &facts(), now)));
    }

    #[test]
    fn cli_reboot_time_limits_next_auto() {
        // `last_reboot` was set by a CLI reboot 23 h ago (U1).
        let (mut m, s, now) = due_auto();
        m.last_reboot = Some(now.checked_sub(h(23)).unwrap());
        assert_eq!(
            reason(&run(&m, &s, &facts(), now)),
            PostponeReason::RateLimited
        );
        // A file request too.
        let mut r = with_request(RequestKind::RebootNow, now, RequestOrigin::File);
        r.last_reboot = m.last_reboot;
        assert_eq!(
            reason(&run(&r, &s, &facts(), now)),
            PostponeReason::RateLimited
        );
    }

    #[test]
    fn cli_request_still_needs_safety_steps() {
        let s = settings(Mode::A, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::Cli);
        m.hold = Some(Hold {
            since: now,
            why: "x".to_owned(),
        });
        assert_eq!(reason(&run(&m, &s, &facts(), now)), PostponeReason::Hold);
        m.hold = None;
        let f = Facts {
            ops: OpsState::Running,
            ..facts()
        };
        assert_eq!(
            reason(&run(&m, &s, &f, now)),
            PostponeReason::OperationRunning
        );
        let f = Facts {
            cli_lock_held: true,
            ..facts()
        };
        assert_eq!(reason(&run(&m, &s, &f, now)), PostponeReason::CliLockHeld);
    }

    #[test]
    fn request_now_skips_announcement() {
        let s = settings(Mode::A, 14);
        let now = t("2027-01-13T12:00:00Z");
        let m = with_request(RequestKind::RebootNow, now, RequestOrigin::File);
        // Reasons pending but never announced, and none at all.
        for reasons in [vec![RebootReason::Kernel], vec![]] {
            let f = Facts {
                reboot_reasons: reasons,
                ..facts()
            };
            let p = run(&m, &s, &f, now);
            assert!(is_backup(&p), "{p:?}");
            assert_eq!(sched(&p).kind, ScheduledKind::Requested);
            assert_eq!(sched(&p).announced_at, None);
        }
        // An `at` up to 5 min ahead is due at once as well.
        let ahead = with_request(
            RequestKind::RebootNow,
            now.checked_add(SignedDuration::from_mins(4)).unwrap(),
            RequestOrigin::File,
        );
        assert!(is_backup(&run(&ahead, &s, &facts(), now)));
    }

    /// Ruling C7 addendum: a file `reboot_now` outside any window with no
    /// announcement backs up, then reboots; still rate-limited; still
    /// postponed by ops running.
    #[test]
    fn file_request_now_outside_window() {
        let s = settings(Mode::C, 14);
        let now = t("2027-01-13T12:00:00Z"); // a Wednesday
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::File);
        let f = Facts {
            reboot_reasons: vec![],
            ..facts()
        };
        assert!(is_backup(&run(&m, &s, &f, now)));
        let after = now.checked_add(SignedDuration::from_mins(10)).unwrap();
        let done = Facts {
            backup_age: Some(Duration::from_secs(300)),
            acting_since: Some(now),
            ..f.clone()
        };
        let p = run(&m, &s, &done, after);
        assert!(
            matches!(
                p,
                Plan::Reboot {
                    install_runtime: false,
                    ..
                }
            ),
            "{p:?}"
        );
        assert_eq!(sched(&p).kind, ScheduledKind::Requested);
        m.last_reboot = Some(now.checked_sub(h(23)).unwrap());
        assert_eq!(reason(&run(&m, &s, &f, now)), PostponeReason::RateLimited);
        m.last_reboot = None;
        let busy = Facts {
            ops: OpsState::Running,
            ..f
        };
        let p = run(&m, &s, &busy, now);
        assert_eq!(reason(&p), PostponeReason::OperationRunning);
        match p {
            Plan::Postpone { until, .. } => assert_eq!(until, Some(t("2027-01-17T03:00:00Z"))),
            _ => unreachable!(),
        }
    }

    #[test]
    fn request_now_expires_after_6h() {
        let s = settings(Mode::B, 14);
        let at = t("2027-01-13T12:00:00Z");
        let m = with_request(RequestKind::RebootNow, at, RequestOrigin::File);
        let edge = at.checked_add(h(6)).unwrap();
        assert!(is_backup(&run(&m, &s, &facts(), edge)));
        let past = edge.checked_add(SignedDuration::from_mins(1)).unwrap();
        assert_eq!(
            run(&m, &s, &facts(), past),
            Plan::Nothing { scheduled: None }
        );
        assert_eq!(
            request_state(&m, Some(&s), &utc(), past),
            Some(RequestState::Expired)
        );
    }

    #[test]
    fn request_window_expires_after_window() {
        let s = settings(Mode::B, 14);
        let m = with_request(
            RequestKind::RebootWindow,
            t("2027-01-09T12:00:00Z"),
            RequestOrigin::File,
        );
        let p = run(&m, &s, &facts(), t("2027-01-09T13:00:00Z"));
        assert!(matches!(p, Plan::Nothing { .. }), "{p:?}");
        assert_eq!(sched(&p).at, t("2027-01-10T03:00:00Z"));
        assert_eq!(sched(&p).kind, ScheduledKind::Requested);
        let p = run(&m, &s, &facts(), t("2027-01-10T03:30:00Z"));
        assert!(is_backup(&p), "{p:?}");
        let end = t("2027-01-10T05:00:00Z");
        assert_eq!(
            run(&m, &s, &facts(), end),
            Plan::Nothing { scheduled: None }
        );
        assert_eq!(
            request_state(&m, Some(&s), &utc(), end),
            Some(RequestState::Expired)
        );
        // Made inside a window, it waits for the next one (§21.4: the first
        // window that starts after `at`).
        let inside = with_request(
            RequestKind::RebootWindow,
            t("2027-01-10T03:10:00Z"),
            RequestOrigin::File,
        );
        let p = run(&inside, &s, &facts(), t("2027-01-10T03:20:00Z"));
        assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
    }

    #[test]
    fn seen_request_is_ignored() {
        let s = settings(Mode::B, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::Cli);
        m.seen_requests = vec!["3f9a0c1d2e4b5a69".to_owned()];
        assert_eq!(
            run(&m, &s, &facts(), now),
            Plan::Nothing { scheduled: None }
        );
        assert_eq!(request_state(&m, Some(&s), &utc(), now), None);
    }

    #[test]
    fn no_settings_never_reboots() {
        let now = t("2027-01-10T03:30:00Z");
        let (mut m, _, _) = due_auto();
        m.pending_request = Some((request(RequestKind::RebootNow, now), RequestOrigin::Cli));
        assert_eq!(
            decide(&m, None, &facts(), &utc(), now),
            Plan::Nothing { scheduled: None }
        );
    }

    #[test]
    fn kubernetes_needs_grant() {
        let (m, s, now) = due_auto();
        let mut f = kube_facts();
        assert!(matches!(run(&m, &s, &f, now), Plan::WantMaintenance { .. }));
        f.maintenance = Some(maintenance(MaintenanceGrant::Refused, None, now));
        let p = run(&m, &s, &f, now);
        assert_eq!(reason(&p), PostponeReason::MaintenanceRefused);
        match p {
            Plan::Postpone { text, .. } => assert_eq!(
                text,
                "nodeadm refused the maintenance window: outside_window: not in the window"
            ),
            _ => unreachable!(),
        }
        // A refusal older than 10 min is ignored: ask again.
        let old = now.checked_sub(SignedDuration::from_mins(11)).unwrap();
        f.maintenance = Some(maintenance(MaintenanceGrant::Refused, None, old));
        assert!(matches!(run(&m, &s, &f, now), Plan::WantMaintenance { .. }));
        let until = now.checked_add(h(1)).unwrap();
        f.maintenance = Some(maintenance(MaintenanceGrant::Granted, Some(until), now));
        let p = run(&m, &s, &f, now);
        assert!(matches!(p, Plan::Reboot { .. }), "{p:?}");
        assert!(!sched(&p).sign_in_down);
        // Granted, `until` passed (a fresh file: nodeagent rewrites it at
        // every poll): ask again.
        f.maintenance = Some(maintenance(MaintenanceGrant::Granted, Some(until), until));
        let p = run(&m, &s, &f, until);
        assert!(matches!(p, Plan::WantMaintenance { .. }), "{p:?}");
        // …but mid-steps (step 8) that is a refusal.
        let mid = Facts {
            acting_since: Some(now),
            ..f.clone()
        };
        assert_eq!(
            reason(&run(&m, &s, &mid, until)),
            PostponeReason::MaintenanceRefused
        );
        // A solo window takes sign-in down.
        let mut solo = maintenance(MaintenanceGrant::Granted, Some(until), now);
        solo.solo = true;
        f.maintenance = Some(solo);
        assert!(sched(&run(&m, &s, &f, now)).sign_in_down);
    }

    #[test]
    fn kubernetes_cli_request_still_needs_grant() {
        let s = settings(Mode::A, 14);
        let now = t("2027-01-13T12:00:00Z");
        let mut m = with_request(RequestKind::RebootNow, now, RequestOrigin::Cli);
        m.last_reboot = Some(now.checked_sub(h(1)).unwrap());
        let mut f = kube_facts();
        let p = run(&m, &s, &f, now);
        assert!(matches!(p, Plan::WantMaintenance { .. }), "{p:?}");
        for why in [
            "outside_window: not in the window",
            "rate_limited: once per 24 h",
        ] {
            let mut r = maintenance(MaintenanceGrant::Refused, None, now);
            r.why = Some(why.to_owned());
            f.maintenance = Some(r);
            assert_eq!(
                reason(&run(&m, &s, &f, now)),
                PostponeReason::MaintenanceRefused
            );
        }
    }

    #[test]
    fn kubernetes_backup_before_window() {
        let (m, s, now) = due_auto();
        let mut f = Facts {
            holds_core: true,
            backup_age: Some(Duration::from_secs(3 * 3600)),
            ..kube_facts()
        };
        assert!(is_backup(&run(&m, &s, &f, now)));
        f.backup_age = Some(Duration::from_secs(3600));
        assert!(matches!(run(&m, &s, &f, now), Plan::WantMaintenance { .. }));
        let until = now.checked_add(h(1)).unwrap();
        f.maintenance = Some(maintenance(MaintenanceGrant::Granted, Some(until), now));
        let p = run(&m, &s, &f, now);
        assert!(matches!(p, Plan::Reboot { .. }), "{p:?}");
        assert!(sched(&p).sign_in_down);
        // Granted, but the backup is 2 h old by now: back up again first.
        f.backup_age = Some(BACKUP_MAX_AGE);
        assert!(is_backup(&run(&m, &s, &f, now)));
    }

    #[test]
    fn runtime_packages_count_as_pending() {
        let (m, s, now) = due_auto();
        let f = Facts {
            reboot_reasons: vec![RebootReason::RuntimePackages],
            backup_age: Some(Duration::from_secs(60)),
            ..facts()
        };
        assert_eq!(
            announced_at(&Memory::default(), Some(&s), &f, now),
            Some(now)
        );
        let p = run(&m, &s, &f, now);
        assert!(
            matches!(
                p,
                Plan::Reboot {
                    install_runtime: true,
                    ..
                }
            ),
            "{p:?}"
        );
        let k = Facts {
            reboot_reasons: vec![RebootReason::Kernel],
            ..f
        };
        assert!(matches!(
            run(&m, &s, &k, now),
            Plan::Reboot {
                install_runtime: false,
                ..
            }
        ));
    }

    #[test]
    fn clock_backwards_keeps_schedule() {
        let s = settings(Mode::A, 14);
        let announced = t("2027-01-09T04:00:00Z");
        let m = Memory {
            announced_at: Some(announced),
            announced_mode: Some(Mode::A),
            ..Memory::default()
        };
        let back = announced.checked_sub(h(2)).unwrap();
        let p = run(&m, &s, &facts(), back);
        assert!(matches!(p, Plan::Nothing { .. }), "{p:?}");
        assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
        assert_eq!(sched(&p).announced_at, Some(announced));
        // A last reboot "in the future" still limits: fail closed.
        let (mut d, s, now) = due_auto();
        d.last_reboot = Some(now.checked_add(h(48)).unwrap());
        assert_eq!(
            reason(&run(&d, &s, &facts(), now)),
            PostponeReason::RateLimited
        );
        // Extremes overflow nothing: no window, so nothing happens.
        let far = Memory {
            announced_at: Some(Timestamp::MAX),
            announced_mode: Some(Mode::C),
            last_reboot: Some(Timestamp::MAX),
            ..Memory::default()
        };
        let f = Facts {
            since: Some(Timestamp::MIN),
            ..facts()
        };
        for now in [Timestamp::MIN, Timestamp::MAX, now] {
            let _ = run(&far, &settings(Mode::C, 90), &f, now);
            let _ = run(&d, &settings(Mode::C, 90), &f, now);
        }
    }

    /// Review fix: a request due now wins over an automatic reboot due in
    /// the same window, so a CLI request is never rate-limited (U1).
    #[test]
    fn request_due_now_wins_over_auto() {
        let (mut m, s, _) = due_auto();
        let now = t("2027-01-10T03:30:00Z"); // window start + 30 min
        m.last_reboot = Some(now.checked_sub(h(23)).unwrap());
        m.pending_request = Some((request(RequestKind::RebootNow, now), RequestOrigin::Cli));
        let p = run(&m, &s, &facts(), now);
        assert!(is_backup(&p), "{p:?}");
        assert_eq!(sched(&p).kind, ScheduledKind::Requested);
        m.pending_request = Some((request(RequestKind::RebootNow, now), RequestOrigin::File));
        let p = run(&m, &s, &facts(), now);
        assert_eq!(reason(&p), PostponeReason::RateLimited);
        assert_eq!(sched(&p).kind, ScheduledKind::Requested);
        // A reboot_window request whose window is now open wins too.
        m.last_reboot = None;
        m.pending_request = Some((
            request(RequestKind::RebootWindow, t("2027-01-09T12:00:00Z")),
            RequestOrigin::File,
        ));
        assert_eq!(
            sched(&run(&m, &s, &facts(), now)).kind,
            ScheduledKind::Requested
        );
    }

    /// Review fix: an announcement made under mode A doesn't carry over to
    /// mode C (§21.12: the first run that saw a reason under mode C).
    #[test]
    fn mode_change_restarts_announcement() {
        let c = settings(Mode::C, 1);
        let f = Facts {
            since: Some(t("2027-01-01T00:00:00Z")),
            ..facts()
        };
        let m = Memory {
            announced_at: Some(t("2027-01-01T00:00:00Z")),
            announced_mode: Some(Mode::A),
            ..Memory::default()
        };
        let now = t("2027-01-09T04:00:00Z");
        assert_eq!(announced_at(&m, Some(&c), &f, now), Some(now));
        let p = run(&m, &c, &f, now);
        assert_eq!(sched(&p).announced_at, Some(now));
        assert_eq!(sched(&p).at, t("2027-01-17T03:00:00Z"));
        // Under the same mode it is kept; without a stored mode, restarted.
        let a = settings(Mode::A, 1);
        assert_eq!(
            announced_at(&m, Some(&a), &f, now),
            Some(t("2027-01-01T00:00:00Z"))
        );
        let no_mode = Memory {
            announced_mode: None,
            ..m.clone()
        };
        assert_eq!(announced_at(&no_mode, Some(&a), &f, now), Some(now));
    }
}
