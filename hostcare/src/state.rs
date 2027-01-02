//! `hostcare`'s state directory and `state.json` (contract §21.1, §21.8).
//!
//! The format is internal to `hostcare` and versioned ([`STATE_VERSION`]).
//! It holds everything §21.8 lists, plus what the run needs to carry
//! between runs (task 12's carried requirements): the last applied
//! settings (source, seq), the enable time, the kernel journal position,
//! the ext4 counters and the kernel groups (≤ [`kernel::STATE_CAP`]), the
//! history start, the first time each reboot reason was seen, the
//! announcement (`announced_at` with the mode it was made under, and
//! `scheduled_at`), the last [`REQUEST_IDS_MAX`] request ids and the last
//! request's outcome, the pending CLI request, the reboot marker (with the
//! recorded containers, ≤ [`CONTAINERS_MAX`]), the containers still to be
//! started after a runtime install (ruling C48, the same bound), the
//! drop-ins' `updates` value (C44), the hold, `reboot.last`,
//! the time of the last reboot `hostcare` started (the 24 h limit), the
//! last backup (kubernetes' 2 h rule) and the last safe fixes (their own
//! 24 h limit).
//!
//! **Size.** Never over [`STATE_CAP`] (1 MiB): [`save`] drops kernel
//! groups oldest first until it fits (§21.8), and refuses a state that
//! still doesn't.
//!
//! **Reading fails closed** ([`load_or_rebuild`]). A missing `state.json`
//! is the empty state (the first run after `enable`). Anything else that
//! isn't a valid state of this version — unreadable, a symlink or another
//! type of file, over 1 MiB, unparseable, an unknown key, another version,
//! out of bounds — is **rebuilt**: the run starts from the empty state
//! with two guards set, so a lost history can never permit a reboot that
//! the old state would have refused (its hold, its 24 h limit, its marker,
//! the request ids it already acted on):
//! - a **hold** (`why` says the state was rebuilt): no reboot, requests
//!   included, until an admin runs `clear-hold`;
//! - **`last_reboot_at` = now**: after the hold is cleared, an automatic
//!   or file-requested reboot still waits 24 h (a CLI request, an admin's
//!   own, is never limited, U1).
//!
//! The settings are lost with it (source `none`: report only, §21.3) until
//! the writer sends them again. The caller saves the rebuilt state at the
//! end of the run, so the warning is given once.
//!
//! **CLI inputs.** `hostcare request` and `hostcare clear-hold` never
//! write `state.json` (a run may hold it in memory and save over them, and
//! their exit codes have no "busy"): each writes its own small file in the
//! state dir ([`CLI_REQUEST_NAME`], [`CLEAR_HOLD_NAME`]) atomically, and
//! every run claims and applies them right after loading the state
//! ([`apply_cli_inputs`], [`finish_cli_inputs`]). Neither can act twice
//! (rulings C32, C33, C40): a CLI request is never taken twice (its id is
//! remembered, the last one never evicted; no clock decides it), and one
//! made before a rebuild or dated ahead of the clock is refused visibly;
//! a clear-hold names the exact
//! `since` of the hold it clears and is removed before it applies. A
//! rebuild discards them unapplied. These files are internal (written by
//! the `hostcare` CLI only); the writers' §21.4 `request.json` is not one
//! of them.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use rustix::fs::Mode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::decide::{Memory, RequestOrigin};
use crate::docs::{
    self, format_time, parse_time, FixId, FixResult, LastBy, LastResult, Mode as SettingsMode,
    RebootReason, Request, RequestKind, RequestState, ScheduledKind, StoredSettings, Updates, V1,
};
use crate::kernel::{self, Ext4Seen, Group, JournalPos};
use crate::safefs::{self, Dir, FsError};
use crate::sys::{FsEvent, Sys};

/// `/var/lib/portcullis-hostcare/`, `0:0` `0700`.
pub const STATE_DIR: &str = "/var/lib/portcullis-hostcare";
/// Its parent.
pub const STATE_PARENT: &str = "/var/lib";
/// Its name in [`STATE_PARENT`].
pub const STATE_DIR_NAME: &str = "portcullis-hostcare";
/// `state.json`'s name.
pub const STATE_NAME: &str = "state.json";
/// §21.8's cap.
pub const STATE_CAP: usize = 1024 * 1024;
/// This format's version (`state.json`'s `v`). Another version is
/// rebuilt (no migrations before a release).
pub const STATE_VERSION: u32 = 1;
/// §21.4: `state.json` keeps the last 32 request ids.
pub const REQUEST_IDS_MAX: usize = 32;
/// §21.8: the marker's containers, at most 512.
pub const CONTAINERS_MAX: usize = 512;
/// `hostcare request`'s file in the state dir.
pub const CLI_REQUEST_NAME: &str = "cli-request.json";
/// `hostcare clear-hold`'s file in the state dir.
pub const CLEAR_HOLD_NAME: &str = "clear-hold.json";
/// [`CLI_REQUEST_NAME`] once a run claimed it.
pub const CLI_REQUEST_CLAIMED: &str = "cli-request.json.applying";
/// [`CLEAR_HOLD_NAME`] once a run claimed it.
pub const CLEAR_HOLD_CLAIMED: &str = "clear-hold.json.applying";
/// The cap of either CLI file.
pub const CLI_FILE_CAP: usize = 1024;
/// The failed step (§21.6 check `run`) while [`CLI_REQUEST_CLAIMED`] can't
/// be removed (ruling C41): fixed text naming the path.
pub const STUCK_CLI_STEP: &str = "CLI request (hostcare can't remove /var/lib/portcullis-hostcare/cli-request.json.applying: remove it by hand)";
/// The same for [`CLEAR_HOLD_CLAIMED`].
pub const STUCK_CLEAR_STEP: &str = "clear-hold (hostcare can't remove /var/lib/portcullis-hostcare/clear-hold.json.applying: remove it by hand)";
/// The same for an unclaimed [`CLI_REQUEST_NAME`] a rebuild could neither
/// claim nor remove (C42).
pub const STUCK_CLI_NAME_STEP: &str = "CLI request (hostcare can't remove /var/lib/portcullis-hostcare/cli-request.json: remove it by hand)";
/// The same for an unclaimed [`CLEAR_HOLD_NAME`].
pub const STUCK_CLEAR_NAME_STEP: &str = "clear-hold (hostcare can't remove /var/lib/portcullis-hostcare/clear-hold.json: remove it by hand)";
/// §21.6: every status text (`why`, `detail`, `text`) is ≤ 200 characters.
const TEXT_MAX: usize = 200;
/// A container name's bound in the marker (Docker and Podman names are
/// far shorter).
const CONTAINER_NAME_MAX: usize = 255;
/// The hold's `why` when the state was rebuilt.
pub const REBUILT_WHY: &str =
    "state.json was unreadable or invalid and was rebuilt: host care lost its reboot history; check the host, then clear the hold";

// ---- times --------------------------------------------------------------------------

/// A time in `state.json`: §21.1's RFC 3339 UTC form, seconds precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(pub Timestamp);

impl Time {
    /// `t` cut to whole seconds (the form survives a save and a load).
    #[must_use]
    pub fn at(t: Timestamp) -> Time {
        Time(Timestamp::from_second(t.as_second()).unwrap_or(t))
    }
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_time(self.0))
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_time(&s)
            .map(Time)
            .ok_or_else(|| serde::de::Error::custom("bad_time"))
    }
}

/// Serde: an `Option` whose key must be present (§21.1's strictness: a
/// missing key is refused, `null` is `None`).
pub(crate) fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// Serde: a map that refuses a duplicate key (serde_json keeps the last
/// one otherwise).
pub(crate) fn unique_map<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Unique<K, V>(std::marker::PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> serde::de::Visitor<'de> for Unique<K, V> {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map without duplicate keys")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut a: A,
        ) -> Result<Self::Value, A::Error> {
            let mut m = BTreeMap::new();
            while let Some((k, v)) = a.next_entry::<K, V>()? {
                if m.insert(k, v).is_some() {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
            }
            Ok(m)
        }
    }
    d.deserialize_map(Unique(std::marker::PhantomData))
}

// ---- the parts ----------------------------------------------------------------------

/// A request as stored: the CLI's (and the form the run may keep a file's
/// in), with where it came from (U1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRequest {
    /// 16 lowercase hex.
    pub id: String,
    /// `reboot_now` | `reboot_window`.
    pub kind: RequestKind,
    /// When it was made.
    pub at: Time,
    /// §21.3's actor.
    pub actor: String,
    /// `cli` (never rate-limited) or `file`.
    pub origin: RequestOrigin,
}

impl StoredRequest {
    /// The §21.4 document it stands for.
    #[must_use]
    pub fn to_request(&self) -> Request {
        Request {
            v: V1,
            id: self.id.clone(),
            kind: self.kind,
            at: self.at.0,
            actor: self.actor.clone(),
        }
    }
}

/// The last request's outcome once it was acted on (the status's
/// `reboot.request` keeps it: [`decide::request_state`] answers `None`
/// for a seen id).
///
/// [`decide::request_state`]: crate::decide::request_state
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecord {
    /// The request's id.
    pub id: String,
    /// Its kind.
    pub kind: RequestKind,
    /// `done`, `refused` or `expired` (or `accepted` while pending).
    pub state: RequestState,
    /// ≤ 200.
    pub text: String,
}

impl RequestRecord {
    /// The status's `reboot.request`.
    #[must_use]
    pub fn to_status(&self) -> docs::RequestRef {
        docs::RequestRef {
            id: self.id.clone(),
            kind: self.kind.into(),
            state: self.state.into(),
            text: self.text.clone(),
        }
    }
}

/// A container recorded at §21.12 step 6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    /// The full id (64 lowercase hex).
    pub id: String,
    /// The name, without a leading `/`.
    pub name: String,
}

/// A recorded container still to be started after a runtime install
/// (rulings C48, C50: [`State::restart_pending`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingStart {
    /// The full id (64 lowercase hex).
    pub id: String,
    /// The name, without a leading `/`.
    pub name: String,
    /// When the install that may have stopped it ended (rounded up to the
    /// second): a container that stopped later was stopped by someone
    /// else and is never started (C50).
    pub install_end: Time,
}

impl PendingStart {
    /// The container part.
    #[must_use]
    pub fn container(&self) -> Container {
        Container {
            id: self.id.clone(),
            name: self.name.clone(),
        }
    }
}

/// The reboot marker (§21.8, §21.12 step 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    /// The boot id before the reboot (32 lowercase hex).
    pub boot_id_before: String,
    /// When the marker was written.
    pub at: Time,
    /// `auto` or `requested`.
    pub kind: ScheduledKind,
    /// Step 6's list (empty on kubernetes), ≤ [`CONTAINERS_MAX`].
    pub containers: Vec<Container>,
}

/// The boot-loop hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredHold {
    /// When it was set.
    pub since: Time,
    /// ≤ 200: every writer cuts it with [`cap_text`] ([`State::check`]
    /// refuses more, so a longer one makes [`save`] fail).
    pub why: String,
}

impl StoredHold {
    /// The status's (and `decide`'s) `reboot.hold`.
    #[must_use]
    pub fn to_status(&self) -> docs::Hold {
        docs::Hold {
            since: self.since.0,
            why: self.why.clone(),
        }
    }
}

/// The status's `reboot.last`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredLast {
    /// When the reboot started.
    pub at: Time,
    /// `hostcare` or `other`.
    pub by: LastBy,
    /// `pending`, `healthy` or `unhealthy`.
    pub result: LastResult,
    /// ≤ 200: every writer cuts it with [`cap_text`] ([`State::check`]
    /// refuses more, so a longer one makes [`save`] fail).
    pub detail: String,
}

impl StoredLast {
    /// The status's `reboot.last`.
    #[must_use]
    pub fn to_status(&self) -> docs::LastReboot {
        docs::LastReboot {
            at: self.at.0,
            by: self.by.into(),
            result: self.result,
            detail: self.detail.clone(),
        }
    }
}

/// A safe fix's last outcome (the status's `fixes[]`; its `at` is the
/// fixes' own 24 h limit, §21.12 "Every run" step 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredFix {
    /// `old_kernels` | `package_cache`.
    pub id: FixId,
    /// When it ran.
    pub at: Time,
    /// `ok`, `failed` or `skipped`.
    pub result: FixResult,
    /// ≤ 200 or `None`.
    #[serde(deserialize_with = "required")]
    pub detail: Option<String>,
    /// Bytes freed, when known.
    #[serde(deserialize_with = "required")]
    pub freed_bytes: Option<u64>,
}

impl StoredFix {
    /// The status's `fixes[]` entry.
    #[must_use]
    pub fn to_status(&self) -> docs::Fix {
        docs::Fix {
            id: self.id.into(),
            at: self.at.0,
            result: self.result.into(),
            detail: self.detail.clone(),
            freed_bytes: self.freed_bytes,
        }
    }
}

// ---- the state ------------------------------------------------------------------------

/// `state.json`. Every key is written; unknown keys are refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// [`STATE_VERSION`].
    pub v: u32,
    /// The last applied settings, their source and seq (§21.8).
    #[serde(deserialize_with = "required")]
    pub settings: Option<StoredSettings>,
    /// When `enable` turned host care on (checks' `enabled_at`, ruling
    /// C26).
    #[serde(deserialize_with = "required")]
    pub enabled_at: Option<Time>,
    /// The kernel journal position (cursor and last realtime).
    pub journal: JournalPos,
    /// ext4's recorded error counters (rulings C22, C25).
    pub ext4: Ext4Seen,
    /// The kernel groups, newest `last_at` first, ≤ [`kernel::STATE_CAP`].
    pub groups: Vec<Group>,
    /// The status's `kernel.since`: when the kernel history starts.
    #[serde(deserialize_with = "required")]
    pub kernel_since: Option<Time>,
    /// The first time each pending reboot reason was seen (the earliest
    /// is `reboot.since`, the grace start).
    #[serde(deserialize_with = "unique_map")]
    pub reasons_seen: BTreeMap<RebootReason, Time>,
    /// The announcement (§21.12 "Due"), with the mode it was made under
    /// (a change of mode starts a new one).
    #[serde(deserialize_with = "required")]
    pub announced_at: Option<Time>,
    /// [`Memory::announced_mode`].
    #[serde(deserialize_with = "required")]
    pub announced_mode: Option<SettingsMode>,
    /// The scheduled reboot's start, as last announced.
    #[serde(deserialize_with = "required")]
    pub scheduled_at: Option<Time>,
    /// The last [`REQUEST_IDS_MAX`] request ids acted on, oldest first.
    pub request_ids: Vec<String>,
    /// The last request's outcome (the status's `reboot.request`).
    #[serde(deserialize_with = "required")]
    pub request: Option<RequestRecord>,
    /// The pending CLI request (`hostcare request`, origin `cli`).
    #[serde(deserialize_with = "required")]
    pub cli_request: Option<StoredRequest>,
    /// The reboot marker.
    #[serde(deserialize_with = "required")]
    pub marker: Option<Marker>,
    /// The boot-loop hold.
    #[serde(deserialize_with = "required")]
    pub hold: Option<StoredHold>,
    /// The status's `reboot.last`.
    #[serde(deserialize_with = "required")]
    pub last: Option<StoredLast>,
    /// The last reboot `hostcare` started, of any kind, CLI requests
    /// included (the 24 h limit, §21.12 step 2).
    #[serde(deserialize_with = "required")]
    pub last_reboot_at: Option<Time>,
    /// The last backup `hostcare` made (kubernetes: it must be < 2 h old
    /// at the reboot, §21.12 step 4).
    #[serde(deserialize_with = "required")]
    pub last_backup_at: Option<Time>,
    /// The safe fixes' last outcomes, at most one per id.
    pub fixes: Vec<StoredFix>,
    /// The last CLI request taken, its id and `at` (never evicted, unlike
    /// `request_ids`): a CLI request file with this id is never acted on
    /// again (rulings C32, C40). The `at` is only reported (`hostcare
    /// request` warns when it is ahead of the clock); it never decides.
    #[serde(deserialize_with = "required")]
    pub last_cli_request: Option<LastCliRequest>,
    /// Set only by [`State::rebuilt`] (the rebuild time): a CLI request
    /// whose `at` isn't strictly later is refused (ruling C40), so a file
    /// older than the lost history can't act.
    #[serde(deserialize_with = "required")]
    pub cli_floor: Option<Time>,
    /// The claimed side files ([`CLI_REQUEST_CLAIMED`],
    /// [`CLEAR_HOLD_CLAIMED`]) hostcare acted on or refused but couldn't
    /// remove (ruling C41), and the unclaimed ones ([`CLI_REQUEST_NAME`],
    /// [`CLEAR_HOLD_NAME`]) a rebuild could neither claim nor remove (C42):
    /// while one is listed, a run never reads it again, only retries the
    /// removal, and takes no new file of its kind; the status names it
    /// ([`STUCK_CLI_STEP`], [`STUCK_CLEAR_STEP`], [`STUCK_CLI_NAME_STEP`],
    /// [`STUCK_CLEAR_NAME_STEP`]) and the CLI stores nothing of that kind.
    /// Once a claimed name is gone, a `cli-request.json` /
    /// `clear-hold.json` written meanwhile (before the listing) is taken by
    /// the next run as usual. A listed plain name is removed unread by the
    /// next run whatever is there, so the CLI refuses while it is listed,
    /// even when it is gone.
    pub stuck_files: Vec<String>,
    /// The last clear-hold applied (ruling C33/C34): also the record when
    /// there was no `reboot.last` to note it in.
    #[serde(deserialize_with = "required")]
    pub last_clear_hold_applied: Option<ClearRecord>,
    /// The `updates` value the managed drop-ins were last written for
    /// (by `enable`, or by a run applying a changed setting, ruling C44).
    /// `None`: not known (a rebuilt state), so the next run with settings
    /// writes them again.
    #[serde(deserialize_with = "required")]
    pub drop_ins_updates: Option<Updates>,
    /// Ruling C48: step 6's recorded containers still to be started after
    /// a runtime install that no reboot followed (an op was running, the
    /// ops file was stale, the CLI lock was held, or a start failed). Each
    /// later run with no op running, under the CLI lock (C50), starts the
    /// ones that are down and stopped no later than their install, then
    /// clears it; a reboot clears it (post-boot starts the marker's). At
    /// most [`CONTAINERS_MAX`], checked like the marker's.
    pub restart_pending: Vec<PendingStart>,
}

/// The last CLI request taken ([`State::last_cli_request`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastCliRequest {
    /// Its id.
    pub id: String,
    /// Its `at` (reported only).
    pub at: Time,
}

/// A clear-hold the run applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearRecord {
    /// The cleared hold's `since` (the file named it exactly).
    pub hold_since: Time,
    /// Who asked.
    pub actor: String,
    /// When they asked.
    pub at: Time,
}

impl Default for State {
    fn default() -> Self {
        State {
            v: STATE_VERSION,
            settings: None,
            enabled_at: None,
            journal: JournalPos::default(),
            ext4: Ext4Seen::default(),
            groups: Vec::new(),
            kernel_since: None,
            reasons_seen: BTreeMap::new(),
            announced_at: None,
            announced_mode: None,
            scheduled_at: None,
            request_ids: Vec::new(),
            request: None,
            cli_request: None,
            marker: None,
            hold: None,
            last: None,
            last_reboot_at: None,
            last_backup_at: None,
            fixes: Vec::new(),
            last_cli_request: None,
            cli_floor: None,
            stuck_files: Vec::new(),
            last_clear_hold_applied: None,
            drop_ins_updates: None,
            restart_pending: Vec::new(),
        }
    }
}

/// A recorded container list as the marker holds it: at most
/// [`CONTAINERS_MAX`], full ids, printable names.
fn containers_ok<'a>(list: impl ExactSizeIterator<Item = (&'a str, &'a str)>) -> bool {
    list.len() <= CONTAINERS_MAX
        && list.into_iter().all(|(id, name)| {
            lower_hex(id, 64)
                && !name.is_empty()
                && name.len() <= CONTAINER_NAME_MAX
                && name.bytes().all(|b| b.is_ascii_graphic())
        })
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn text_ok(s: &str) -> bool {
    s.chars().count() <= TEXT_MAX
}

/// Cuts `s` to §21.6's 200 characters.
#[must_use]
pub fn cap_text(s: &str) -> String {
    s.chars().take(TEXT_MAX).collect()
}

impl State {
    /// The fail-closed state after an unreadable or invalid `state.json`
    /// (the module's "Reading fails closed"): empty, with a hold and the
    /// 24 h limit counted from `now`.
    #[must_use]
    pub fn rebuilt(now: Timestamp) -> State {
        let now = Time::at(now);
        State {
            hold: Some(StoredHold {
                since: now,
                why: REBUILT_WHY.to_owned(),
            }),
            last_reboot_at: Some(now),
            // A CLI request file made before the rebuild is refused.
            cli_floor: Some(now),
            ..State::default()
        }
    }

    /// The bounds a valid state keeps; `Err` names the first broken one.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.v != STATE_VERSION {
            return Err("v");
        }
        if let Some(s) = &self.settings {
            if s.seq < 1 || s.seq > docs::MAX_SAFE || s.content.check().is_err() {
                return Err("settings");
            }
        }
        if self.groups.len() > kernel::STATE_CAP {
            return Err("groups");
        }
        if self.request_ids.len() > REQUEST_IDS_MAX
            || !self.request_ids.iter().all(|id| lower_hex(id, 16))
        {
            return Err("request_ids");
        }
        if let Some(r) = &self.request {
            if !lower_hex(&r.id, 16) || !text_ok(&r.text) {
                return Err("request");
            }
        }
        if let Some(r) = &self.cli_request {
            if !lower_hex(&r.id, 16) || !docs::valid_actor(&r.actor) {
                return Err("cli_request");
            }
        }
        if self
            .last_cli_request
            .as_ref()
            .is_some_and(|l| !lower_hex(&l.id, 16))
        {
            return Err("last_cli_request");
        }
        let stuck_ok = self.stuck_files.iter().enumerate().all(|(i, n)| {
            [
                CLI_REQUEST_CLAIMED,
                CLEAR_HOLD_CLAIMED,
                CLI_REQUEST_NAME,
                CLEAR_HOLD_NAME,
            ]
            .contains(&n.as_str())
                && !self.stuck_files.iter().take(i).any(|m| m == n)
        });
        if !stuck_ok {
            return Err("stuck_files");
        }
        if let Some(m) = &self.marker {
            let list = m
                .containers
                .iter()
                .map(|c| (c.id.as_str(), c.name.as_str()));
            if !lower_hex(&m.boot_id_before, 32) || !containers_ok(list) {
                return Err("marker");
            }
        }
        let pending = self
            .restart_pending
            .iter()
            .map(|c| (c.id.as_str(), c.name.as_str()));
        if !containers_ok(pending) {
            return Err("restart_pending");
        }
        if self.hold.as_ref().is_some_and(|h| !text_ok(&h.why)) {
            return Err("hold");
        }
        if self.last.as_ref().is_some_and(|l| !text_ok(&l.detail)) {
            return Err("last");
        }
        let fixes_ok = self.fixes.len() <= FixId::ALL.len()
            && self.fixes.iter().enumerate().all(|(i, f)| {
                f.detail.as_deref().is_none_or(text_ok)
                    && !self.fixes.iter().take(i).any(|g| g.id == f.id)
            });
        if !fixes_ok {
            return Err("fixes");
        }
        Ok(())
    }

    /// Lists a claimed side file that couldn't be removed (ruling C41).
    pub fn mark_stuck(&mut self, claimed: &str) {
        if !self.stuck_files.iter().any(|n| n == claimed) {
            self.stuck_files.push(claimed.to_owned());
        }
    }

    /// Whether `claimed` is listed as stuck ([`State::mark_stuck`]).
    #[must_use]
    pub fn is_stuck(&self, claimed: &str) -> bool {
        self.stuck_files.iter().any(|n| n == claimed)
    }

    /// Records a request id as acted on: kept once, the last
    /// [`REQUEST_IDS_MAX`] only (oldest dropped first).
    pub fn remember_request(&mut self, id: &str) {
        self.request_ids.retain(|i| i != id);
        self.request_ids.push(id.to_owned());
        let extra = self.request_ids.len().saturating_sub(REQUEST_IDS_MAX);
        self.request_ids.drain(..extra);
    }

    /// The fix `id`'s last outcome.
    #[must_use]
    pub fn fix(&self, id: FixId) -> Option<&StoredFix> {
        self.fixes.iter().find(|f| f.id == id)
    }

    /// Stores a fix's outcome, replacing the one with its id.
    pub fn set_fix(&mut self, f: StoredFix) {
        self.fixes.retain(|g| g.id != f.id);
        self.fixes.push(f);
        self.fixes.sort_by_key(|g| g.id);
    }

    /// The slice `decide` reads. The pending request is the CLI one while
    /// its id isn't acted on yet, else `file` (`<in>/request.json`, as
    /// this run decoded it) while its id isn't: an admin's own request on
    /// the host wins over a writer's.
    #[must_use]
    pub fn memory(&self, file: Option<&Request>) -> Memory {
        let unseen = |id: &str| !self.request_ids.iter().any(|i| i == id);
        let pending = match &self.cli_request {
            Some(c) if unseen(&c.id) => Some((c.to_request(), RequestOrigin::Cli)),
            _ => file
                .filter(|r| unseen(&r.id))
                .map(|r| (r.clone(), RequestOrigin::File)),
        };
        Memory {
            announced_at: self.announced_at.map(|t| t.0),
            announced_mode: self.announced_mode,
            last_reboot: self.last_reboot_at.map(|t| t.0),
            hold: self.hold.as_ref().map(StoredHold::to_status),
            seen_requests: self.request_ids.clone(),
            pending_request: pending,
        }
    }
}

// ---- errors ---------------------------------------------------------------------------

/// A state directory or file failure.
#[derive(Debug)]
pub enum StateError {
    /// A file operation.
    Fs(FsError),
    /// The state dir isn't `hostcare`'s own (owner, or a group or other
    /// bit).
    NotOurs,
    /// `state.json` doesn't decode, or breaks a bound ([`State::check`]).
    Invalid,
    /// `state.json` would be over [`STATE_CAP`].
    TooLarge,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Fs(e) => write!(f, "{STATE_DIR}: {e}"),
            StateError::NotOurs => write!(f, "{STATE_DIR} is not root's own 0700 directory"),
            StateError::Invalid => write!(f, "{STATE_DIR}/{STATE_NAME} is invalid"),
            StateError::TooLarge => write!(f, "{STATE_DIR}/{STATE_NAME} would be over 1 MiB"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<FsError> for StateError {
    fn from(e: FsError) -> Self {
        StateError::Fs(e)
    }
}

// ---- the directory --------------------------------------------------------------------

/// Opens the state dir; `None` when it doesn't exist. Anything there that
/// isn't `hostcare`'s own directory (a symlink, another owner, a group or
/// other bit) is an error.
pub fn open(sys: &dyn Sys) -> Result<Option<Dir>, StateError> {
    let dir = match safefs::open_dir(sys, Path::new(STATE_DIR)) {
        Ok(d) => d,
        Err(FsError::Missing) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_ours(sys, &dir)?;
    Ok(Some(dir))
}

/// Opens the state dir, creating it (`0700`, [`Sys::own_ids`]) when
/// missing; `true` when this call created it.
pub fn create(sys: &dyn Sys) -> Result<(Dir, bool), StateError> {
    let parent = safefs::open_dir(sys, Path::new(STATE_PARENT))?;
    let (uid, gid) = sys.own_ids();
    // Only an absent dir is made (a present one gets no mkdir attempt).
    let created = match safefs::lstat(&parent, STATE_DIR_NAME)? {
        None => safefs::mkdir(sys, &parent, STATE_DIR_NAME, 0o700, uid, gid)?,
        Some(_) => false,
    };
    let dir = parent.subdir(STATE_DIR_NAME)?;
    check_ours(sys, &dir)?;
    Ok((dir, created))
}

fn check_ours(sys: &dyn Sys, dir: &Dir) -> Result<(), StateError> {
    let st = rustix::fs::fstat(dir.fd())
        .map_err(|e| StateError::Fs(FsError::Io("stat", std::io::Error::from(e))))?;
    let open_to_others = Mode::from_raw_mode(st.st_mode).intersects(Mode::RWXG | Mode::RWXO);
    if st.st_uid != sys.own_ids().0 || open_to_others {
        return Err(StateError::NotOurs);
    }
    Ok(())
}

// ---- reading and writing ----------------------------------------------------------------

/// Decodes and checks `state.json`'s bytes.
fn decode(bytes: &[u8]) -> Result<State, StateError> {
    let s: State = serde_json::from_slice(bytes).map_err(|_| StateError::Invalid)?;
    s.check().map_err(|_| StateError::Invalid)?;
    Ok(s)
}

/// Reads `state.json` in the state dir strictly; missing is the empty
/// state. Any other failure is an error (`enable` refuses on it; the run
/// uses [`load_or_rebuild`]).
pub fn load(dir: &Dir) -> Result<State, StateError> {
    match safefs::read_regular(dir, STATE_NAME, STATE_CAP) {
        Ok((bytes, _)) => decode(&bytes),
        Err(FsError::Missing) => Ok(State::default()),
        Err(FsError::TooLarge) => Err(StateError::TooLarge),
        Err(e) => Err(e.into()),
    }
}

/// [`load_or_rebuild`]'s answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded {
    /// The state to run with.
    pub state: State,
    /// `Some` when `state.json` was unreadable or invalid and the state
    /// was rebuilt ([`State::rebuilt`]): the warning for stderr (never
    /// the file's content).
    pub rebuilt: Option<String>,
}

/// The run's read (the module's "Reading fails closed"): the state, the
/// empty one when `state.json` is missing, or [`State::rebuilt`] at `now`
/// with a warning when it is anything but a valid state of this version.
#[must_use]
pub fn load_or_rebuild(dir: &Dir, now: Timestamp) -> Loaded {
    match load(dir) {
        Ok(state) => Loaded {
            state,
            rebuilt: None,
        },
        Err(e) => Loaded {
            state: State::rebuilt(now),
            rebuilt: Some(format!(
                "{e}: rebuilt; a hold is set and no reboot happens until clear-hold (the 24 h limit counts from now)"
            )),
        },
    }
}

/// The bytes [`save`] writes: `s` checked, its groups cut to
/// [`kernel::STATE_CAP`] newest, then the oldest groups dropped until it
/// fits [`STATE_CAP`] (§21.8). `TooLarge` when even no groups don't fit.
pub fn to_bytes(s: &State) -> Result<Vec<u8>, StateError> {
    let mut t = s.clone();
    t.groups
        .sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id)));
    t.groups.truncate(kernel::STATE_CAP);
    t.check().map_err(|_| StateError::Invalid)?;
    let bytes = serde_json::to_vec(&t).map_err(|_| StateError::Invalid)?;
    if bytes.len() <= STATE_CAP {
        return Ok(bytes);
    }
    // The most groups that fit: a binary search over how many to keep
    // (`lo` always fits, `hi` never does).
    let all = std::mem::take(&mut t.groups);
    let mut encode = |k: usize| -> Result<Option<Vec<u8>>, StateError> {
        t.groups = all.iter().take(k).cloned().collect();
        let b = serde_json::to_vec(&t).map_err(|_| StateError::Invalid)?;
        Ok((b.len() <= STATE_CAP).then_some(b))
    };
    let mut best = encode(0)?.ok_or(StateError::TooLarge)?;
    let (mut lo, mut hi) = (0_usize, all.len());
    while hi.saturating_sub(lo) > 1 {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        match encode(mid)? {
            Some(b) => {
                lo = mid;
                best = b;
            }
            None => hi = mid,
        }
    }
    Ok(best)
}

/// Writes `state.json` (`0600`, [`Sys::own_ids`]) atomically
/// ([`to_bytes`]'s bytes).
pub fn save(sys: &dyn Sys, dir: &Dir, s: &State) -> Result<(), StateError> {
    let bytes = to_bytes(s)?;
    let (uid, gid) = sys.own_ids();
    sys.fs_event(&FsEvent::Write(&dir.path().join(STATE_NAME)));
    safefs::write_atomic(dir, STATE_NAME, &bytes, 0o600, uid, gid)?;
    Ok(())
}

// ---- the CLI inputs -------------------------------------------------------------------

/// [`CLI_REQUEST_NAME`]: what `hostcare request` stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliRequest {
    /// [`STATE_VERSION`].
    pub v: u32,
    /// 16 lowercase hex, made by `hostcare request`.
    pub id: String,
    /// The kind.
    pub kind: RequestKind,
    /// When it was made.
    pub at: Time,
    /// §21.3's actor.
    pub actor: String,
}

/// [`CLEAR_HOLD_NAME`]: what `hostcare clear-hold` stored, bound to the
/// hold it saw (ruling C33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearHold {
    /// [`STATE_VERSION`].
    pub v: u32,
    /// The `since` of the hold to clear, exactly.
    pub hold_since: Time,
    /// When it was asked.
    pub at: Time,
    /// §21.3's actor.
    pub actor: String,
}

fn write_small<T: Serialize>(
    sys: &dyn Sys,
    dir: &Dir,
    name: &str,
    doc: &T,
) -> Result<(), StateError> {
    let bytes = serde_json::to_vec(doc).map_err(|_| StateError::Invalid)?;
    if bytes.len() > CLI_FILE_CAP {
        return Err(StateError::TooLarge);
    }
    let (uid, gid) = sys.own_ids();
    sys.fs_event(&FsEvent::Write(&dir.path().join(name)));
    safefs::write_atomic(dir, name, &bytes, 0o600, uid, gid)?;
    Ok(())
}

/// Stores a CLI request (replacing any earlier one not yet claimed).
pub fn write_cli_request(sys: &dyn Sys, dir: &Dir, r: &CliRequest) -> Result<(), StateError> {
    if r.v != STATE_VERSION || !lower_hex(&r.id, 16) || !docs::valid_actor(&r.actor) {
        return Err(StateError::Invalid);
    }
    write_small(sys, dir, CLI_REQUEST_NAME, r)
}

/// Stores a clear-hold (replacing any earlier one not yet claimed).
pub fn write_clear_hold(sys: &dyn Sys, dir: &Dir, c: &ClearHold) -> Result<(), StateError> {
    if c.v != STATE_VERSION || !docs::valid_actor(&c.actor) {
        return Err(StateError::Invalid);
    }
    write_small(sys, dir, CLEAR_HOLD_NAME, c)
}

/// Reads one claimed CLI file: `Ok(None)` when it vanished.
fn read_small<T: serde::de::DeserializeOwned>(dir: &Dir, name: &str) -> Result<Option<T>, String> {
    match safefs::read_regular(dir, name, CLI_FILE_CAP) {
        Ok((bytes, _)) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| format!("{STATE_DIR}/{name} is invalid")),
        Err(FsError::Missing) => Ok(None),
        Err(e) => Err(format!("{STATE_DIR}/{name}: {e}")),
    }
}

/// Claims `name` for this run: renamed to `claimed` through the state
/// dir's descriptor (`renameat`, a symlink renamed as itself, never
/// followed), so a `hostcare request` / `clear-hold` writing meanwhile
/// makes a fresh `name` this run never touches. A `claimed` left by a
/// crashed run is taken as it is (and `name` waits for the next run).
/// `Ok(false)`: nothing to claim.
fn claim(dir: &Dir, name: &str, claimed: &str) -> Result<bool, String> {
    if safefs::lstat(dir, claimed)
        .map_err(|e| format!("{STATE_DIR}/{claimed}: {e}"))?
        .is_some()
    {
        return Ok(true);
    }
    match rustix::fs::renameat(dir.fd(), name, dir.fd(), claimed) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(format!(
            "{STATE_DIR}/{name} can't be claimed ({})",
            std::io::Error::from(e)
        )),
    }
}

fn unlink(dir: &Dir, name: &str) -> Result<(), String> {
    safefs::remove(dir, name).map_err(|e| format!("{STATE_DIR}/{name} can't be removed ({e})"))
}

/// [`apply_cli_inputs`]'s answer: the lines for stderr (the journal) and
/// what [`finish_cli_inputs`] must remove once the state is saved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliInputs {
    /// Fixed lines (hostcare's own text and validated values only).
    pub lines: Vec<String>,
    /// A CLI request was taken from [`CLI_REQUEST_CLAIMED`]: remove it
    /// after the save ([`finish_cli_inputs`]).
    pub request_taken: bool,
    /// A CLI request refused by the floor or the clock (ruling C40): the
    /// run shows it as the status's `reboot.request` `refused` (C38) while
    /// no request is pending. Its id is remembered already.
    pub refused: Option<RefusedCli>,
    /// The failed steps for the status (ruling C41): a claimed side file
    /// that can't be removed ([`STUCK_CLI_STEP`], [`STUCK_CLEAR_STEP`]).
    pub stuck: Vec<&'static str>,
}

fn stuck_step(name: &str) -> &'static str {
    match name {
        CLI_REQUEST_CLAIMED => STUCK_CLI_STEP,
        CLI_REQUEST_NAME => STUCK_CLI_NAME_STEP,
        CLEAR_HOLD_NAME => STUCK_CLEAR_NAME_STEP,
        _ => STUCK_CLEAR_STEP,
    }
}

/// [`retry_stuck`] for both names of one kind (the claimed one and the
/// unclaimed one a rebuild couldn't claim, C42): each is retried, and
/// `true` while either is still there.
fn retry_stuck_kind(dir: &Dir, st: &mut State, names: [&str; 2], out: &mut CliInputs) -> bool {
    let [a, b] = names;
    let a = retry_stuck(dir, st, a, out);
    let b = retry_stuck(dir, st, b, out);
    a || b
}

/// Removes a claimed file that couldn't be removed before (C41), without
/// reading it. `true`: it is still there, so nothing of its kind is taken
/// this run (the step is failed); `false`: it is gone (or was never
/// stuck), and the run goes on.
fn retry_stuck(dir: &Dir, st: &mut State, claimed: &str, out: &mut CliInputs) -> bool {
    if !st.is_stuck(claimed) {
        return false;
    }
    let gone = match safefs::lstat(dir, claimed) {
        Ok(None) => Ok("is gone"),
        Ok(Some(_)) => unlink(dir, claimed).map(|()| "was removed unread"),
        Err(e) => Err(format!("{STATE_DIR}/{claimed}: {e}")),
    };
    match gone {
        Ok(how) => {
            st.stuck_files.retain(|n| n != claimed);
            out.lines.push(format!(
                "{STATE_DIR}/{claimed} {how} (never read again): its kind is taken again"
            ));
            false
        }
        Err(e) => {
            out.lines.push(format!(
                "{e}: never read again; nothing of its kind is taken"
            ));
            out.stuck.push(stuck_step(claimed));
            true
        }
    }
}

/// A claimed file couldn't be removed after it was acted on or refused:
/// listed (C41) and its step failed.
fn stuck(st: &mut State, claimed: &str, out: &mut CliInputs, e: String) {
    st.mark_stuck(claimed);
    out.lines.push(e);
    out.stuck.push(stuck_step(claimed));
}

/// A CLI request [`apply_cli_inputs`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedCli {
    /// Its id.
    pub id: String,
    /// Its kind.
    pub kind: RequestKind,
    /// The status's `text` (≤ 200 characters, ends "run the command again").
    pub text: String,
}

/// How far ahead of the run's clock a CLI request's `at` may be (§21.4's
/// `future` rule, ruling C40).
pub const CLI_FUTURE_MAX: SignedDuration = SignedDuration::from_mins(5);

/// Applies the CLI's files to `st`, every run right after loading it
/// (rulings C31–C34, C40). Each file is claimed first ([`claim`]).
///
/// **The CLI request.** The replay key is clock-free (C40): a valid file
/// whose id is in `request_ids` or is `last_cli_request`'s id (never
/// evicted) was taken already and is removed silently. A claimed file left
/// by a crashed run is always the one not yet taken or the last one taken
/// (a claimed file is taken before any new one), so the last id is enough.
/// Otherwise it is **refused** when its `at` isn't strictly later than
/// `cli_floor` (set only by a rebuild) or is more than [`CLI_FUTURE_MAX`]
/// ahead of `now`: removed, its id remembered, a journal line and
/// [`CliInputs::refused`]. Else it is **taken**: the pending CLI request
/// (origin `cli`, U1) and `last_cli_request`, both in the state the run
/// saves; the claimed file is removed by [`finish_cli_inputs`] after that
/// save. A failed claim takes nothing (no reboot from it this run). An
/// invalid file is removed and does nothing.
///
/// **The clear-hold.** Applied only when its `hold_since` is exactly the
/// current hold's `since`; the claimed file is removed FIRST, and when
/// that fails nothing is cleared (the hold is kept). A clear-hold that
/// doesn't match does nothing and is removed. An applied one clears the
/// hold, is recorded in `last_clear_hold_applied`, noted in
/// `reboot.last.detail` when there is a `reboot.last` (C34), and always
/// gives a journal line.
///
/// **Stuck files** (C41): a claimed file acted on or refused that can't be
/// removed is listed in `stuck_files`; later runs never read it, only retry
/// its removal, and take nothing of its kind until it is gone
/// ([`CliInputs::stuck`] fails the status step naming the path). Once it
/// is gone, a queued `cli-request.json` / `clear-hold.json` of its kind is
/// taken in the same run, as usual.
///
/// **After a rebuild** (`rebuilt`, C42): every CLI request file is claimed,
/// its id recorded as refused and the file removed; clear-hold files are
/// removed unapplied; a file that can't be claimed is removed unread; one
/// that can't be removed is stuck, and so is its claimed name when that
/// can't be checked (the claim failed on its lstat). Otherwise a
/// `cli_floor` more than [`CLI_FUTURE_MAX`] ahead of `now` is set to now
/// (once: the saved floor is no longer ahead).
pub fn apply_cli_inputs(dir: &Dir, st: &mut State, rebuilt: bool, now: Timestamp) -> CliInputs {
    let mut out = CliInputs::default();
    if rebuilt {
        rebuild_claim(dir, st, &mut out);
        return out;
    }
    // C42: a floor set while the clock ran ahead (a rebuild a year in the
    // future) is brought back to now once; the leftovers it guarded were
    // claimed and removed at that rebuild.
    if let Ok(limit) = now.checked_add(CLI_FUTURE_MAX) {
        if let Some(f) = st.cli_floor.filter(|f| f.0 > limit) {
            st.cli_floor = Some(Time::at(now));
            out.lines.push(format!(
                "the CLI request floor {} was more than 5 minutes ahead of the clock ({}): set to now",
                format_time(f.0),
                format_time(Time::at(now).0)
            ));
        }
    }
    apply_request(dir, st, &mut out, now);
    apply_clear_hold(dir, st, &mut out);
    out
}

/// A rebuild couldn't claim `name` as `claimed` (C42): it is removed
/// unread instead, so no later run takes a file made before the rebuild;
/// one that can't be removed either is listed as stuck (C41) and its step
/// failed. A `claimed` that isn't known to be absent is listed as well.
fn unclaimed_away(
    dir: &Dir,
    st: &mut State,
    [name, claimed]: [&str; 2],
    out: &mut CliInputs,
    e: &str,
) {
    // The claim may have failed on `claimed` itself (its lstat): one from
    // before the rebuild that can't be checked is listed too, so no later
    // run reads it (C41; a later run retries its removal).
    if !matches!(safefs::lstat(dir, claimed), Ok(None)) {
        stuck(
            st,
            claimed,
            out,
            format!("{STATE_DIR}/{claimed} can't be checked or claimed; never read: state.json was rebuilt"),
        );
    }
    match unlink(dir, name) {
        Ok(()) => out.lines.push(format!(
            "{e}: {STATE_DIR}/{name} removed unread: state.json was rebuilt"
        )),
        Err(u) => stuck(
            st,
            name,
            out,
            format!("{e}; {u}; never read: state.json was rebuilt"),
        ),
    }
}

/// After a rebuild (C42): every CLI request file there is claimed, its id
/// recorded as refused (never acted on) and removed; every clear-hold file
/// is removed unapplied. A file that can't be claimed is removed unread
/// ([`unclaimed_away`]). One that can't be removed is listed as stuck
/// (C41) and the claiming stops there.
fn rebuild_claim(dir: &Dir, st: &mut State, out: &mut CliInputs) {
    // At most twice: a claimed file left over, then the fresh one.
    for _ in 0..2 {
        match claim(dir, CLI_REQUEST_NAME, CLI_REQUEST_CLAIMED) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                unclaimed_away(dir, st, [CLI_REQUEST_NAME, CLI_REQUEST_CLAIMED], out, &e);
                break;
            }
        }
        if let Ok(Some(r)) = read_small::<CliRequest>(dir, CLI_REQUEST_CLAIMED) {
            if lower_hex(&r.id, 16) {
                st.remember_request(&r.id);
                out.refused = Some(RefusedCli {
                    id: r.id,
                    kind: r.kind,
                    text: "refused: made before state.json was rebuilt; run the command again"
                        .to_owned(),
                });
            }
        }
        match unlink(dir, CLI_REQUEST_CLAIMED) {
            Ok(()) => out.lines.push(format!(
                "{STATE_DIR}/{CLI_REQUEST_NAME} refused unapplied: state.json was rebuilt"
            )),
            Err(e) => {
                stuck(
                    st,
                    CLI_REQUEST_CLAIMED,
                    out,
                    format!("{e}; not applied: state.json was rebuilt"),
                );
                break;
            }
        }
    }
    for _ in 0..2 {
        match claim(dir, CLEAR_HOLD_NAME, CLEAR_HOLD_CLAIMED) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                unclaimed_away(dir, st, [CLEAR_HOLD_NAME, CLEAR_HOLD_CLAIMED], out, &e);
                break;
            }
        }
        match unlink(dir, CLEAR_HOLD_CLAIMED) {
            Ok(()) => out.lines.push(format!(
                "{STATE_DIR}/{CLEAR_HOLD_NAME} discarded unapplied: state.json was rebuilt"
            )),
            Err(e) => {
                stuck(
                    st,
                    CLEAR_HOLD_CLAIMED,
                    out,
                    format!("{e}; not applied: state.json was rebuilt"),
                );
                break;
            }
        }
    }
}

/// Why a valid, unseen CLI request is refused (C40), if it is: the
/// status's text.
fn cli_refusal(st: &State, r: &CliRequest, now: Timestamp) -> Option<String> {
    if let Some(f) = st.cli_floor.filter(|f| r.at <= *f) {
        return Some(format!(
            "refused: made at {}, not after state.json was rebuilt at {}; run the command again",
            format_time(r.at.0),
            format_time(f.0)
        ));
    }
    // An overflow can't happen for a valid time; it refuses nothing.
    let ahead = now
        .checked_add(CLI_FUTURE_MAX)
        .is_ok_and(|limit| r.at.0 > limit);
    ahead.then(|| {
        format!(
            "refused: made at {}, more than 5 minutes ahead of the server's clock ({}); run the command again",
            format_time(r.at.0),
            format_time(Time::at(now).0)
        )
    })
}

fn apply_request(dir: &Dir, st: &mut State, out: &mut CliInputs, now: Timestamp) {
    if retry_stuck_kind(dir, st, [CLI_REQUEST_CLAIMED, CLI_REQUEST_NAME], out) {
        return;
    }
    match claim(dir, CLI_REQUEST_NAME, CLI_REQUEST_CLAIMED) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            out.lines.push(format!("{e}: no reboot from it this run"));
            return;
        }
    }
    let why = match read_small::<CliRequest>(dir, CLI_REQUEST_CLAIMED) {
        Ok(None) => return,
        Ok(Some(r))
            if r.v == STATE_VERSION && lower_hex(&r.id, 16) && docs::valid_actor(&r.actor) =>
        {
            let seen = st.request_ids.contains(&r.id)
                || st.last_cli_request.as_ref().is_some_and(|l| l.id == r.id);
            if seen {
                format!("the CLI request {} was already taken: ignored", r.id)
            } else if let Some(text) = cli_refusal(st, &r, now) {
                let text = cap_text(&text);
                st.remember_request(&r.id);
                let line = format!("the CLI request {} was {text}", r.id);
                out.refused = Some(RefusedCli {
                    id: r.id,
                    kind: r.kind,
                    text,
                });
                line
            } else {
                st.last_cli_request = Some(LastCliRequest {
                    id: r.id.clone(),
                    at: r.at,
                });
                st.cli_request = Some(StoredRequest {
                    id: r.id,
                    kind: r.kind,
                    at: r.at,
                    actor: r.actor,
                    origin: RequestOrigin::Cli,
                });
                out.request_taken = true;
                return;
            }
        }
        Ok(Some(_)) => format!("{STATE_DIR}/{CLI_REQUEST_CLAIMED} is invalid: ignored"),
        Err(e) => format!("{e}: ignored"),
    };
    out.lines.push(why);
    if let Err(e) = unlink(dir, CLI_REQUEST_CLAIMED) {
        stuck(st, CLI_REQUEST_CLAIMED, out, e);
    }
}

fn apply_clear_hold(dir: &Dir, st: &mut State, out: &mut CliInputs) {
    if retry_stuck_kind(dir, st, [CLEAR_HOLD_CLAIMED, CLEAR_HOLD_NAME], out) {
        return;
    }
    match claim(dir, CLEAR_HOLD_NAME, CLEAR_HOLD_CLAIMED) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            out.lines.push(format!("{e}: the hold is kept"));
            return;
        }
    }
    let read = read_small::<ClearHold>(dir, CLEAR_HOLD_CLAIMED);
    // Removed before anything is cleared: a clear-hold acts at most once.
    if let Err(e) = unlink(dir, CLEAR_HOLD_CLAIMED) {
        stuck(
            st,
            CLEAR_HOLD_CLAIMED,
            out,
            format!("{e}: the hold is kept"),
        );
        return;
    }
    let c = match read {
        Ok(None) => return,
        Ok(Some(c)) if c.v == STATE_VERSION && docs::valid_actor(&c.actor) => c,
        Ok(Some(_)) => {
            out.lines
                .push(format!("{STATE_DIR}/{CLEAR_HOLD_NAME} is invalid: ignored"));
            return;
        }
        Err(e) => {
            out.lines.push(format!("{e}: ignored"));
            return;
        }
    };
    if !st.hold.as_ref().is_some_and(|h| h.since == c.hold_since) {
        out.lines.push(format!(
            "clear-hold {} by {} doesn't match the current hold; ignored",
            format_time(c.at.0),
            c.actor
        ));
        return;
    }
    st.hold = None;
    let note = format!("hold cleared by {} at {}", c.actor, format_time(c.at.0));
    if let Some(l) = st.last.as_mut() {
        l.detail = cap_text(&format!("{note}; {}", l.detail));
    }
    out.lines.push(format!(
        "{note} (the hold since {})",
        format_time(c.hold_since.0)
    ));
    st.last_clear_hold_applied = Some(ClearRecord {
        hold_since: c.hold_since,
        actor: c.actor,
        at: c.at,
    });
}

/// After `state.json` was saved: removes the claimed CLI request the run
/// took. `Err` (a fixed line): it couldn't be removed, so the run must not
/// reboot this time (ruling C32; the request stays pending in the state,
/// and the file can't be taken again: its id is `last_cli_request`'s); the
/// caller lists it as stuck ([`State::mark_stuck`], C41), fails the step
/// [`STUCK_CLI_STEP`] and saves again.
pub fn finish_cli_inputs(dir: &Dir, inputs: &CliInputs) -> Result<(), String> {
    if inputs.request_taken {
        unlink(dir, CLI_REQUEST_CLAIMED).map_err(|e| format!("{e}: no reboot this run"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::field_reassign_with_default
    )]

    use super::*;
    use crate::docs::{KernelCategory, SettingsContent, SettingsSource};
    use crate::fakesys::FakeSys;

    fn t(s: &str) -> Timestamp {
        parse_time(s).unwrap()
    }

    /// The fake host's clock.
    const NOW: &str = "2026-12-28T10:00:00Z";

    fn host() -> (tempfile::TempDir, FakeSys) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("var/lib")).unwrap();
        let sys = FakeSys::new(tmp.path(), t("2026-12-28T10:00:00Z"));
        (tmp, sys)
    }

    fn group(i: u32, last_at: i64) -> Group {
        let subject = format!("sd{i}");
        Group {
            id: kernel::group_id(KernelCategory::IoError, &subject, None),
            category: KernelCategory::IoError,
            subject,
            container_id: None,
            count: 1,
            first_at: last_at,
            last_at,
            sample: "I/O error, dev sda, sector … op 0x0:(READ)".to_owned(),
            recent: Vec::new(),
            peak: 0,
            first_reading: false,
        }
    }

    /// Every carried field set (task-12-carry.md).
    fn full() -> State {
        let mut ext4 = Ext4Seen::default();
        ext4.devices.insert(
            "sdb1".to_owned(),
            kernel::Ext4Record {
                errors_count: 3,
                last_error_time: Some(1_776_567_730),
            },
        );
        let mut reasons = BTreeMap::new();
        reasons.insert(RebootReason::Kernel, Time(t("2026-12-20T03:00:00Z")));
        reasons.insert(
            RebootReason::RuntimePackages,
            Time(t("2026-12-21T03:00:00Z")),
        );
        State {
            v: STATE_VERSION,
            settings: Some(StoredSettings {
                seq: 7,
                source: SettingsSource::Hub,
                content: SettingsContent::defaults(),
            }),
            enabled_at: Some(Time(t("2026-12-01T00:00:00Z"))),
            journal: JournalPos {
                cursor: Some("s=abc;i=1".to_owned()),
                last_realtime_us: Some(1_776_567_730_000_000),
            },
            ext4,
            groups: vec![group(1, 1_776_567_730)],
            kernel_since: Some(Time(t("2026-12-01T00:00:00Z"))),
            reasons_seen: reasons,
            announced_at: Some(Time(t("2026-12-20T03:00:00Z"))),
            announced_mode: Some(SettingsMode::C),
            scheduled_at: Some(Time(t("2027-01-03T02:00:00Z"))),
            request_ids: vec!["3f9a0c1d2e4b5a69".to_owned()],
            request: Some(RequestRecord {
                id: "3f9a0c1d2e4b5a69".to_owned(),
                kind: RequestKind::RebootNow,
                state: RequestState::Done,
                text: "rebooted".to_owned(),
            }),
            cli_request: Some(StoredRequest {
                id: "00000000000000aa".to_owned(),
                kind: RequestKind::RebootWindow,
                at: Time(t("2026-12-28T09:00:00Z")),
                actor: "cli:pc".to_owned(),
                origin: RequestOrigin::Cli,
            }),
            marker: Some(Marker {
                boot_id_before: "6c1f0e9a2b3d4c5e8f7a6b5c4d3e2f10".to_owned(),
                at: Time(t("2026-12-27T02:00:00Z")),
                kind: ScheduledKind::Auto,
                containers: vec![Container {
                    id: "4f2c8e1a9b7d6c5e3f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d1e"
                        .to_owned(),
                    name: "portcullis-hub-1".to_owned(),
                }],
            }),
            hold: Some(StoredHold {
                since: Time(t("2026-12-27T02:20:00Z")),
                why: "unhealthy after the host-care reboot".to_owned(),
            }),
            last: Some(StoredLast {
                at: Time(t("2026-12-27T02:00:00Z")),
                by: LastBy::Hostcare,
                result: LastResult::Unhealthy,
                detail: "./portcullis status --json exited 1".to_owned(),
            }),
            last_reboot_at: Some(Time(t("2026-12-27T02:00:00Z"))),
            last_backup_at: Some(Time(t("2026-12-27T01:50:00Z"))),
            fixes: vec![StoredFix {
                id: FixId::OldKernels,
                at: Time(t("2026-12-27T01:00:00Z")),
                result: FixResult::Ok,
                detail: Some("removed 2 kernels".to_owned()),
                freed_bytes: Some(412_090_368),
            }],
            last_cli_request: Some(LastCliRequest {
                id: "00000000000000c1".to_owned(),
                at: Time(t("2026-12-28T09:00:00Z")),
            }),
            cli_floor: Some(Time(t("2026-12-01T00:00:00Z"))),
            stuck_files: Vec::new(),
            last_clear_hold_applied: Some(ClearRecord {
                hold_since: Time(t("2026-12-20T00:00:00Z")),
                actor: "alice".to_owned(),
                at: Time(t("2026-12-21T00:00:00Z")),
            }),
            drop_ins_updates: Some(Updates::Security),
            restart_pending: vec![PendingStart {
                id: "5a3d9f2b0c8e7d6f4a2b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f1a2b4c6d8e0f".to_owned(),
                name: "portcullis-traefik-1".to_owned(),
                install_end: Time(t("2026-12-27T01:55:00Z")),
            }],
        }
    }

    #[test]
    fn state_round_trips_every_carried_field() {
        let (tmp, sys) = host();
        let (dir, made) = create(&sys).unwrap();
        assert!(made);
        let s = full();
        save(&sys, &dir, &s).unwrap();
        assert_eq!(load(&dir).unwrap(), s);
        use std::os::unix::fs::PermissionsExt;
        let real = tmp
            .path()
            .join("var/lib/portcullis-hostcare")
            .join(STATE_NAME);
        assert_eq!(
            std::fs::metadata(real).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn state_missing_is_empty_without_warning() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let l = load_or_rebuild(&dir, sys.now());
        assert_eq!(l.state, State::default());
        assert!(l.rebuilt.is_none());
    }

    fn write_raw(tmp: &tempfile::TempDir, bytes: &[u8]) {
        std::fs::write(
            tmp.path()
                .join("var/lib/portcullis-hostcare")
                .join(STATE_NAME),
            bytes,
        )
        .unwrap();
    }

    /// Unreadable, invalid, another version, unknown key, out of bounds,
    /// too large, a symlink: rebuilt with a hold and the 24 h limit from
    /// now, so nothing reboots this run.
    #[test]
    fn state_invalid_is_rebuilt_with_hold_and_rate_limit() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut v2 = serde_json::to_value(State::default()).unwrap();
        v2["v"] = 2.into();
        let mut unknown = serde_json::to_value(State::default()).unwrap();
        unknown["extra"] = 1.into();
        let mut ids = State::default();
        ids.request_ids = (0..33).map(|i| format!("{i:016x}")).collect();
        let too_many_ids = serde_json::to_vec(&ids).unwrap();
        let big = vec![b' '; STATE_CAP + 1];
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("garbage", b"{not json".to_vec()),
            ("v2", serde_json::to_vec(&v2).unwrap()),
            ("unknown key", serde_json::to_vec(&unknown).unwrap()),
            ("33 ids", too_many_ids),
            ("too large", big),
            ("empty", Vec::new()),
        ];
        let now = sys.now();
        for (name, bytes) in cases {
            write_raw(&tmp, &bytes);
            let l = load_or_rebuild(&dir, now);
            assert!(l.rebuilt.is_some(), "{name}");
            assert_eq!(l.state, State::rebuilt(now), "{name}");
            let m = l.state.memory(None);
            assert_eq!(m.hold.as_ref().unwrap().why, REBUILT_WHY, "{name}");
            assert_eq!(m.last_reboot, Some(now), "{name}");
            assert!(l.state.settings.is_none(), "{name}");
        }
        // A symlink is never followed.
        let real = tmp
            .path()
            .join("var/lib/portcullis-hostcare")
            .join(STATE_NAME);
        std::fs::remove_file(&real).unwrap();
        std::fs::write(
            tmp.path().join("elsewhere"),
            serde_json::to_vec(&full()).unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &real).unwrap();
        let l = load_or_rebuild(&dir, now);
        assert!(l.rebuilt.is_some());
        assert!(l.state.hold.is_some());
        // The rebuilt state saves and loads back (the warning is given once).
        save(&sys, &dir, &l.state).unwrap();
        assert!(load_or_rebuild(&dir, now).rebuilt.is_none());
        assert!(REBUILT_WHY.chars().count() <= 200);
    }

    #[test]
    fn state_rebuilt_blocks_every_reboot() {
        use crate::decide::{decide, Facts, OpsState, Plan};
        use crate::docs::{Carrier, Settings};
        let now = t("2026-12-27T02:30:00Z"); // a Sunday window, 03:30 Rome
        let st = State::rebuilt(now);
        let settings = Settings {
            v: V1,
            seq: 1,
            mode: SettingsMode::A,
            window: SettingsContent::defaults().window,
            grace_days: 14,
            updates: docs::Updates::Security,
            written_at: now,
            actor: "alice".to_owned(),
        };
        let req = Request {
            v: V1,
            id: "1111111111111111".to_owned(),
            kind: RequestKind::RebootNow,
            at: now,
            actor: "alice".to_owned(),
        };
        let f = Facts {
            reboot_reasons: vec![RebootReason::Kernel],
            since: Some(t("2026-12-01T00:00:00Z")),
            ops: OpsState::None,
            cli_lock_held: false,
            nodeadm_busy: false,
            maintenance: None,
            carrier: Carrier::Primary,
            holds_core: true,
            backup_age: None,
            acting_since: None,
        };
        let tz = jiff::tz::TimeZone::UTC;
        let mut m = st.memory(Some(&req));
        m.announced_at = Some(t("2026-12-01T00:00:00Z"));
        m.announced_mode = Some(SettingsMode::A);
        let plan = decide(&m, Some(&settings), &f, &tz, now);
        assert!(
            !matches!(plan, Plan::Backup { .. } | Plan::Reboot { .. }),
            "{plan:?}"
        );
    }

    #[test]
    fn state_save_drops_oldest_groups_past_the_cap() {
        let mut s = State::default();
        // 600 groups with a long sample each: over 500, and big.
        s.groups = (0..600)
            .map(|i| {
                let mut g = group(i, 1_700_000_000 + i64::from(i));
                g.sample = "x".repeat(200);
                g
            })
            .collect();
        let bytes = to_bytes(&s).unwrap();
        let back = decode(&bytes).unwrap();
        assert_eq!(back.groups.len(), kernel::STATE_CAP);
        // The newest kept.
        assert_eq!(back.groups[0].last_at, 1_700_000_000 + 599);
        assert!(back.groups.iter().all(|g| g.last_at >= 1_700_000_000 + 100));

        // Over 1 MiB with the groups: the oldest go until it fits.
        let mut s = State::default();
        s.groups = (0..500)
            .map(|i| {
                let mut g = group(i, 1_700_000_000 + i64::from(i));
                g.recent = vec![1_700_000_000; 400];
                g
            })
            .collect();
        assert!(serde_json::to_vec(&s).unwrap().len() > STATE_CAP);
        let bytes = to_bytes(&s).unwrap();
        assert!(bytes.len() <= STATE_CAP);
        let back = decode(&bytes).unwrap();
        assert!(back.groups.len() < 500 && !back.groups.is_empty());
        let oldest_kept = back.groups.iter().map(|g| g.last_at).min().unwrap();
        let n = i64::try_from(back.groups.len()).unwrap();
        assert_eq!(oldest_kept, 1_700_000_000 + 500 - n);
    }

    #[test]
    fn state_request_ids_keep_last_32() {
        let mut s = State::default();
        for i in 0..40_u32 {
            s.remember_request(&format!("{i:016x}"));
        }
        s.remember_request(&format!("{:016x}", 39));
        assert_eq!(s.request_ids.len(), REQUEST_IDS_MAX);
        assert_eq!(s.request_ids[0], format!("{:016x}", 8));
        assert_eq!(s.request_ids[31], format!("{:016x}", 39));
        assert!(s.check().is_ok());
    }

    #[test]
    fn state_memory_carries_announcement_and_cli_origin() {
        let s = full();
        let file = Request {
            v: V1,
            id: "2222222222222222".to_owned(),
            kind: RequestKind::RebootNow,
            at: t("2026-12-28T09:30:00Z"),
            actor: "alice".to_owned(),
        };
        let m = s.memory(Some(&file));
        assert_eq!(m.announced_at, Some(t("2026-12-20T03:00:00Z")));
        assert_eq!(m.announced_mode, Some(SettingsMode::C));
        assert_eq!(m.last_reboot, Some(t("2026-12-27T02:00:00Z")));
        let (r, o) = m.pending_request.unwrap();
        assert_eq!((r.id.as_str(), o), ("00000000000000aa", RequestOrigin::Cli));
        // The CLI one acted on: the file's is next.
        let mut s2 = s.clone();
        s2.remember_request("00000000000000aa");
        let (r, o) = s2.memory(Some(&file)).pending_request.unwrap();
        assert_eq!(
            (r.id.as_str(), o),
            ("2222222222222222", RequestOrigin::File)
        );
        // A seen file id: none.
        s2.remember_request("2222222222222222");
        assert!(s2.memory(Some(&file)).pending_request.is_none());
    }

    /// The announcement survives two runs (task 3's carry): stored with
    /// its mode, decide's `announced_at` keeps it on the second run.
    #[test]
    fn state_announcement_survives_two_runs() {
        use crate::decide::{announced_at, Facts, OpsState};
        use crate::docs::{Carrier, Settings};
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let settings = Settings {
            v: V1,
            seq: 1,
            mode: SettingsMode::C,
            window: SettingsContent::defaults().window,
            grace_days: 14,
            updates: docs::Updates::Security,
            written_at: t("2026-12-01T00:00:00Z"),
            actor: "alice".to_owned(),
        };
        let f = Facts {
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
        };
        let first = t("2026-12-20T03:00:00Z");
        let mut st = load(&dir).unwrap();
        let a = announced_at(&st.memory(None), Some(&settings), &f, first);
        st.announced_at = a.map(Time::at);
        st.announced_mode = Some(settings.mode);
        save(&sys, &dir, &st).unwrap();
        let st = load(&dir).unwrap();
        let later = t("2026-12-20T04:00:00Z");
        let a2 = announced_at(&st.memory(None), Some(&settings), &f, later);
        assert_eq!(a2, Some(first));
    }

    fn cli_req(id: &str, at: &str) -> CliRequest {
        CliRequest {
            v: STATE_VERSION,
            id: id.to_owned(),
            kind: RequestKind::RebootNow,
            at: Time(t(at)),
            actor: "cli:pc".to_owned(),
        }
    }

    fn sd(tmp: &tempfile::TempDir) -> std::path::PathBuf {
        tmp.path().join("var/lib/portcullis-hostcare")
    }

    fn clear(since: &str, at: &str) -> ClearHold {
        ClearHold {
            v: STATE_VERSION,
            hold_since: Time(t(since)),
            at: Time(t(at)),
            actor: "alice".to_owned(),
        }
    }

    fn hold(since: &str) -> Option<StoredHold> {
        Some(StoredHold {
            since: Time(t(since)),
            why: "unhealthy".to_owned(),
        })
    }

    #[test]
    fn cli_request_taken_once_with_cli_origin_then_removed_after_save() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        assert_eq!(
            apply_cli_inputs(&dir, &mut st, false, t(NOW)),
            CliInputs::default()
        );
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken && ci.lines.is_empty(), "{ci:?}");
        let c = st.cli_request.clone().unwrap();
        assert_eq!(
            (c.id.as_str(), c.origin),
            ("00000000000000a1", RequestOrigin::Cli)
        );
        assert_eq!(
            st.last_cli_request,
            Some(LastCliRequest {
                id: c.id.clone(),
                at: c.at
            })
        );
        // Claimed, not yet removed: the state isn't saved.
        assert!(!sd(&tmp).join(CLI_REQUEST_NAME).exists());
        assert!(sd(&tmp).join(CLI_REQUEST_CLAIMED).exists());
        save(&sys, &dir, &st).unwrap();
        finish_cli_inputs(&dir, &ci).unwrap();
        assert!(!sd(&tmp).join(CLI_REQUEST_CLAIMED).exists());
    }

    /// S1: the id evicted from the last 32, the file left over (a crash
    /// before the removal): never taken again.
    #[test]
    fn cli_request_evicted_id_and_leftover_file_act_once() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        let r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        write_cli_request(&sys, &dir, &r).unwrap();
        assert!(apply_cli_inputs(&dir, &mut st, false, t(NOW)).request_taken);
        // Acted on, then 32 other ids evict it.
        st.cli_request = None;
        st.remember_request(&r.id);
        for i in 0..32_u32 {
            st.remember_request(&format!("{i:016x}"));
        }
        assert!(!st.request_ids.contains(&r.id));
        save(&sys, &dir, &st).unwrap();
        // The claimed file is still there (the run crashed): not again.
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && st.cli_request.is_none(), "{ci:?}");
        assert!(!sd(&tmp).join(CLI_REQUEST_CLAIMED).exists());
        // Nor the same file written back again.
        write_cli_request(&sys, &dir, &r).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && st.cli_request.is_none());
        assert!(st.memory(None).pending_request.is_none());
    }

    /// C40: a last CLI `at` a year ahead (a clock that went back) never
    /// blocks a new request: no clock decides the replay.
    #[test]
    fn cli_request_last_at_far_ahead_does_not_block() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        st.last_cli_request = Some(LastCliRequest {
            id: "00000000000000f0".to_owned(),
            at: Time(t("2027-12-28T10:00:00Z")),
        });
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:59:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken && ci.refused.is_none(), "{ci:?}");
        assert_eq!(st.cli_request.unwrap().id, "00000000000000a1");
        assert_eq!(st.last_cli_request.unwrap().id, "00000000000000a1");
    }

    /// C40: a claimed file left by a crashed run is the untaken one (taken
    /// now, once) or the last taken one (never again), whatever the times.
    #[test]
    fn cli_request_leftover_claimed_never_replays() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let claimed = sd(&tmp).join(CLI_REQUEST_CLAIMED);
        let r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        // Untaken: the crash came before the claim was applied.
        std::fs::write(&claimed, serde_json::to_vec(&r).unwrap()).unwrap();
        let mut st = State::default();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken, "{ci:?}");
        // The state was saved, the run crashed before the removal; the
        // request was acted on meanwhile (cli_request gone, not in ids).
        st.cli_request = None;
        save(&sys, &dir, &st).unwrap();
        assert!(claimed.exists());
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && ci.refused.is_none(), "{ci:?}");
        assert!(st.cli_request.is_none() && !claimed.exists());
        assert!(ci.lines[0].contains("already taken"), "{ci:?}");
        // A claimed one ahead of a fresh file: the fresh one waits.
        std::fs::write(&claimed, serde_json::to_vec(&r).unwrap()).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a2", "2026-12-28T09:30:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && st.cli_request.is_none());
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken);
        assert_eq!(st.cli_request.unwrap().id, "00000000000000a2");
    }

    /// C40: after a rebuild a file not newer than the floor is refused,
    /// visibly, once; a newer one is taken.
    #[test]
    fn cli_request_floor_after_rebuild_refuses_older() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::rebuilt(t("2026-12-28T09:00:00Z"));
        assert_eq!(st.cli_floor, Some(Time(t("2026-12-28T09:00:00Z"))));
        assert!(st.last_cli_request.is_none());
        for at in ["2026-12-28T08:00:00Z", "2026-12-28T09:00:00Z"] {
            write_cli_request(&sys, &dir, &cli_req("00000000000000b1", at)).unwrap();
            let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
            assert!(!ci.request_taken && st.cli_request.is_none(), "{at}");
            assert!(!sd(&tmp).join(CLI_REQUEST_CLAIMED).exists());
            if at.starts_with("2026-12-28T08") {
                let r = ci.refused.unwrap();
                assert_eq!(
                    (r.id.as_str(), r.kind),
                    ("00000000000000b1", RequestKind::RebootNow)
                );
                assert!(r.text.starts_with("refused: made at 2026-12-28T08:00:00Z, not after state.json was rebuilt at 2026-12-28T09:00:00Z"), "{}", r.text);
                assert!(r.text.ends_with("run the command again") && r.text.chars().count() <= 200);
                assert!(st.request_ids.contains(&r.id));
            } else {
                // The same id again: remembered, dropped silently.
                assert!(ci.refused.is_none());
            }
        }
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000b2", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        assert!(apply_cli_inputs(&dir, &mut st, false, t(NOW))
            .refused
            .is_some());
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000b3", "2026-12-28T09:00:01Z"),
        )
        .unwrap();
        assert!(apply_cli_inputs(&dir, &mut st, false, t(NOW)).request_taken);
    }

    /// C40: more than 5 minutes ahead of the run's clock is refused.
    #[test]
    fn cli_request_future_refused() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000d1", "2026-12-28T10:05:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken);
        finish_cli_inputs(&dir, &ci).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000d2", "2026-12-28T10:05:01Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        let r = ci.refused.unwrap();
        assert!(
            r.text
                .contains("more than 5 minutes ahead of the server's clock (2026-12-28T10:00:00Z)"),
            "{}",
            r.text
        );
        assert!(
            ci.lines[0].starts_with("the CLI request 00000000000000d2 was refused"),
            "{:?}",
            ci.lines
        );
        // The pending one is untouched.
        assert_eq!(st.cli_request.unwrap().id, "00000000000000d1");
    }

    /// A symlink at `cli-request.json` or `clear-hold.json.applying` is
    /// never followed: the link is removed, its target untouched.
    #[test]
    fn cli_inputs_symlinks_never_followed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let target = tmp.path().join("target.json");
        let r = cli_req("00000000000000e1", "2026-12-28T09:00:00Z");
        std::fs::write(&target, serde_json::to_vec(&r).unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, sd(&tmp).join(CLI_REQUEST_NAME)).unwrap();
        let mut st = full();
        st.hold = hold("2026-12-20T00:00:00Z");
        st.cli_request = None;
        let c = clear("2026-12-20T00:00:00Z", "2026-12-28T09:00:00Z");
        let ctarget = tmp.path().join("ctarget.json");
        std::fs::write(&ctarget, serde_json::to_vec(&c).unwrap()).unwrap();
        std::os::unix::fs::symlink(&ctarget, sd(&tmp).join(CLEAR_HOLD_CLAIMED)).unwrap();
        let before = st.clone();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && ci.refused.is_none(), "{ci:?}");
        assert_eq!(ci.lines.len(), 2, "{ci:?}");
        assert_eq!(st, before);
        for n in [
            CLI_REQUEST_NAME,
            CLI_REQUEST_CLAIMED,
            CLEAR_HOLD_NAME,
            CLEAR_HOLD_CLAIMED,
        ] {
            assert!(std::fs::symlink_metadata(sd(&tmp).join(n)).is_err(), "{n}");
        }
        assert_eq!(
            std::fs::read(&target).unwrap(),
            serde_json::to_vec(&r).unwrap()
        );
        assert_eq!(
            std::fs::read(&ctarget).unwrap(),
            serde_json::to_vec(&c).unwrap()
        );
    }

    /// A `hostcare request` written after the claim survives the run and
    /// is taken by the next one.
    #[test]
    fn cli_request_written_after_the_claim_survives() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a2", "2026-12-28T09:10:00Z"),
        )
        .unwrap();
        save(&sys, &dir, &st).unwrap();
        finish_cli_inputs(&dir, &ci).unwrap();
        assert!(sd(&tmp).join(CLI_REQUEST_NAME).exists());
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken);
        assert_eq!(st.cli_request.unwrap().id, "00000000000000a2");
    }

    /// The claimed request can't be removed after the save: `Err`, so the
    /// run doesn't reboot (and the file can't be taken again).
    #[test]
    fn cli_request_unlink_failure_fails_closed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken);
        std::fs::remove_file(sd(&tmp).join(CLI_REQUEST_CLAIMED)).unwrap();
        std::fs::create_dir(sd(&tmp).join(CLI_REQUEST_CLAIMED)).unwrap();
        let e = finish_cli_inputs(&dir, &ci).unwrap_err();
        assert!(e.ends_with("no reboot this run"), "{e}");
    }

    #[test]
    fn cli_inputs_invalid_do_nothing_and_are_removed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        std::fs::write(sd(&tmp).join(CLI_REQUEST_NAME), b"{\"v\":1}").unwrap();
        std::fs::write(sd(&tmp).join(CLEAR_HOLD_NAME), b"[]").unwrap();
        let mut st = full();
        st.cli_request = None;
        let before = st.clone();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert_eq!(ci.lines.len(), 2, "{ci:?}");
        assert!(!ci.request_taken);
        assert_eq!(st, before);
        for n in [
            CLI_REQUEST_NAME,
            CLI_REQUEST_CLAIMED,
            CLEAR_HOLD_NAME,
            CLEAR_HOLD_CLAIMED,
        ] {
            assert!(!sd(&tmp).join(n).exists(), "{n}");
        }
        // A bad actor is refused on write.
        let mut r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        r.actor = "Bad Actor".to_owned();
        assert!(matches!(
            write_cli_request(&sys, &dir, &r),
            Err(StateError::Invalid)
        ));
    }

    /// S2/C33: only the exact hold is cleared, once, and the file goes.
    #[test]
    fn clear_hold_exact_match_clears_once_and_records_actor() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = full();
        st.hold = hold("2026-12-27T02:20:00Z");
        write_clear_hold(
            &sys,
            &dir,
            &clear("2026-12-27T02:20:00Z", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(st.hold.is_none());
        assert_eq!(
            ci.lines,
            ["hold cleared by alice at 2026-12-28T09:00:00Z (the hold since 2026-12-27T02:20:00Z)"]
        );
        let detail = &st.last.as_ref().unwrap().detail;
        assert!(
            detail.starts_with("hold cleared by alice at 2026-12-28T09:00:00Z; "),
            "{detail}"
        );
        assert!(detail.chars().count() <= 200);
        assert_eq!(
            st.last_clear_hold_applied,
            Some(ClearRecord {
                hold_since: Time(t("2026-12-27T02:20:00Z")),
                actor: "alice".to_owned(),
                at: Time(t("2026-12-28T09:00:00Z")),
            })
        );
        assert!(!sd(&tmp).join(CLEAR_HOLD_NAME).exists());
        assert!(!sd(&tmp).join(CLEAR_HOLD_CLAIMED).exists());
        // A new hold later: nothing left to clear it.
        st.hold = hold("2026-12-28T10:00:00Z");
        apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(st.hold.is_some());
    }

    /// An old clear-hold (made at or after a newer hold's `since`, the
    /// old rule) never clears a hold it didn't name; it is removed.
    #[test]
    fn clear_hold_not_matching_is_ignored_and_removed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = full();
        st.hold = hold("2026-12-28T08:00:00Z");
        write_clear_hold(
            &sys,
            &dir,
            &clear("2026-12-27T02:20:00Z", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let before = st.clone();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert_eq!(st, before);
        assert_eq!(
            ci.lines,
            ["clear-hold 2026-12-28T09:00:00Z by alice doesn't match the current hold; ignored"]
        );
        assert!(!sd(&tmp).join(CLEAR_HOLD_CLAIMED).exists());
    }

    /// The claimed clear-hold can't be removed: the hold is kept.
    #[test]
    fn clear_hold_unlink_failure_keeps_the_hold() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = full();
        st.hold = hold("2026-12-27T02:20:00Z");
        std::fs::create_dir(sd(&tmp).join(CLEAR_HOLD_CLAIMED)).unwrap();
        std::fs::write(sd(&tmp).join(CLEAR_HOLD_CLAIMED).join("x"), b"x").unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(st.hold.is_some());
        assert!(ci.lines[0].ends_with("the hold is kept"), "{ci:?}");
    }

    /// C34: on a rebuilt state (no `reboot.last`), the clear is recorded
    /// in the state and the journal line, no `last` is made up.
    #[test]
    fn clear_hold_on_rebuilt_state_records_without_last() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::rebuilt(t("2026-12-28T08:00:00Z"));
        save(&sys, &dir, &st).unwrap();
        write_clear_hold(
            &sys,
            &dir,
            &clear("2026-12-28T08:00:00Z", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(st.hold.is_none());
        assert!(st.last.is_none());
        assert_eq!(st.last_clear_hold_applied.unwrap().actor, "alice");
        assert_eq!(ci.lines.len(), 1);
        assert!(ci.lines[0].starts_with("hold cleared by alice at "));
    }

    /// Makes `name` in the state dir unremovable by `unlinkat` (a
    /// directory: EISDIR / EPERM, also as root).
    fn unremovable(tmp: &tempfile::TempDir, name: &str) {
        let p = sd(tmp).join(name);
        let _ = std::fs::remove_file(&p);
        std::fs::create_dir(&p).unwrap();
    }

    /// The state dir made read-only (0500) while held: nothing in it can be
    /// removed, renamed or created, but its regular files can still be read
    /// and rewritten in place. Put back to 0700 on drop. `None` as root
    /// (root ignores the mode): the caller skips.
    struct Locked(std::path::PathBuf);

    impl Locked {
        fn new(tmp: &tempfile::TempDir) -> Option<Locked> {
            Locked::with_mode(tmp, 0o500)
        }

        /// The same with `mode` (0600: not even an lstat in it works).
        fn with_mode(tmp: &tempfile::TempDir, mode: u32) -> Option<Locked> {
            if rustix::process::geteuid().is_root() {
                eprintln!("skipped as root: the state dir's mode doesn't stop root");
                return None;
            }
            let p = sd(tmp);
            set_mode(&p, mode);
            Some(Locked(p))
        }
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            set_mode(&self.0, 0o700);
        }
    }

    fn set_mode(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Rewrites a side file in place (the dir may be locked).
    fn rewrite<T: Serialize>(tmp: &tempfile::TempDir, name: &str, v: &T) {
        std::fs::write(sd(tmp).join(name), serde_json::to_vec(v).unwrap()).unwrap();
    }

    fn read_req(tmp: &tempfile::TempDir, name: &str) -> CliRequest {
        serde_json::from_slice(&std::fs::read(sd(tmp).join(name)).unwrap()).unwrap()
    }

    /// C41: a claimed CLI request (a regular file) that can't be removed
    /// after it was refused is stuck: never read again — rewritten in place
    /// as a request that would be taken, with every id list cleared, it is
    /// still not taken —, nothing new taken while it is there, the step
    /// names the path; once gone, the queued request is taken.
    #[test]
    fn c41_stuck_cli_request_blocks_until_removed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        assert!(STUCK_CLI_STEP.contains(&format!("{STATE_DIR}/{CLI_REQUEST_CLAIMED}")));
        assert!(STUCK_CLEAR_STEP.contains(&format!("{STATE_DIR}/{CLEAR_HOLD_CLAIMED}")));
        assert!(STUCK_CLI_NAME_STEP.contains(&format!("{STATE_DIR}/{CLI_REQUEST_NAME}:")));
        assert!(STUCK_CLEAR_NAME_STEP.contains(&format!("{STATE_DIR}/{CLEAR_HOLD_NAME}:")));
        for step in [
            STUCK_CLI_STEP,
            STUCK_CLEAR_STEP,
            STUCK_CLI_NAME_STEP,
            STUCK_CLEAR_NAME_STEP,
        ] {
            assert!(format!("the step {step} failed").chars().count() <= 200);
        }
        let queued = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        write_cli_request(&sys, &dir, &queued).unwrap();
        // A leftover claimed request from the future: refused, then its
        // removal fails.
        rewrite(
            &tmp,
            CLI_REQUEST_CLAIMED,
            &cli_req("00000000000000a0", "2026-12-28T11:00:00Z"),
        );
        let Some(lock) = Locked::new(&tmp) else {
            return;
        };
        let mut st = State::default();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert_eq!(ci.refused.as_ref().unwrap().id, "00000000000000a0");
        assert!(!ci.request_taken, "{ci:?}");
        assert_eq!(ci.stuck, vec![STUCK_CLI_STEP]);
        assert!(st.is_stuck(CLI_REQUEST_CLAIMED));
        // Rewritten in place as a request that would be taken.
        let bait = cli_req("00000000000000c1", "2026-12-28T09:30:00Z");
        rewrite(&tmp, CLI_REQUEST_CLAIMED, &bait);
        let mut lock = Some(lock);
        for round in 0..3 {
            st.request_ids.clear();
            st.last_cli_request = None;
            let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
            assert!(
                !ci.request_taken && ci.refused.is_none() && st.cli_request.is_none(),
                "{round}: {ci:?}"
            );
            assert_eq!(ci.stuck, vec![STUCK_CLI_STEP], "{round}");
            assert!(st.is_stuck(CLI_REQUEST_CLAIMED));
            // Both files wait, untouched.
            assert_eq!(read_req(&tmp, CLI_REQUEST_CLAIMED), bait, "{round}");
            assert_eq!(read_req(&tmp, CLI_REQUEST_NAME), queued, "{round}");
            // The listing survives a save and a load.
            drop(lock.take());
            save(&sys, &dir, &st).unwrap();
            st = load(&dir).unwrap();
            lock = Locked::new(&tmp);
        }
        drop(lock);
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken && ci.stuck.is_empty(), "{ci:?}");
        assert!(!st.is_stuck(CLI_REQUEST_CLAIMED));
        // The queued one, never the stuck one.
        assert_eq!(st.cli_request.as_ref().unwrap().id, "00000000000000a1");
    }

    /// C41 on the taken path: the claimed file (a regular file) can't be
    /// removed after the save; listed stuck, it is never read again (even
    /// once its id leaves every list) and blocks new requests until removed.
    #[test]
    fn c41_taken_then_unremovable_never_replays() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        let r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        write_cli_request(&sys, &dir, &r).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.request_taken);
        let Some(_lock) = Locked::new(&tmp) else {
            return;
        };
        assert!(finish_cli_inputs(&dir, &ci).is_err());
        st.mark_stuck(CLI_REQUEST_CLAIMED);
        st.cli_request = None;
        st.last_cli_request = None;
        st.request_ids.clear();
        for _ in 0..2 {
            let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
            assert!(
                !ci.request_taken && ci.refused.is_none() && st.cli_request.is_none(),
                "{ci:?}"
            );
            assert_eq!(ci.stuck, vec![STUCK_CLI_STEP]);
            assert_eq!(read_req(&tmp, CLI_REQUEST_CLAIMED), r);
        }
    }

    /// C41 for clear-hold: a claimed clear-hold (a regular file matching the
    /// hold) that can't be removed keeps the hold, is never read again,
    /// blocks new clear-holds until removed; then the queued one clears it.
    #[test]
    fn c41_stuck_clear_hold_blocks_until_removed() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        st.hold = hold("2026-12-20T00:00:00Z");
        let c = clear("2026-12-20T00:00:00Z", "2026-12-28T09:00:00Z");
        write_clear_hold(&sys, &dir, &c).unwrap();
        rewrite(&tmp, CLEAR_HOLD_CLAIMED, &c);
        let Some(lock) = Locked::new(&tmp) else {
            return;
        };
        for _ in 0..3 {
            let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
            assert_eq!(ci.stuck, vec![STUCK_CLEAR_STEP], "{ci:?}");
            assert!(st.hold.is_some() && st.is_stuck(CLEAR_HOLD_CLAIMED));
            assert!(st.last_clear_hold_applied.is_none());
            assert!(sd(&tmp).join(CLEAR_HOLD_NAME).exists());
            assert!(sd(&tmp).join(CLEAR_HOLD_CLAIMED).exists());
        }
        drop(lock);
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.stuck.is_empty(), "{ci:?}");
        assert!(st.hold.is_none() && !st.is_stuck(CLEAR_HOLD_CLAIMED));
    }

    /// C42 + I2: at a rebuild, a side file that can't be claimed is removed
    /// unread; one that can't be removed either is stuck under its own name
    /// (never read, nothing of its kind taken), and once it can be removed
    /// it is, unread: the rebuild's hold stays and no request is taken.
    #[test]
    fn c42_rebuild_unclaimable_files_are_stuck() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        write_clear_hold(
            &sys,
            &dir,
            &clear("2026-12-28T10:00:00Z", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        write_raw(&tmp, b"garbage");
        let lock = Locked::new(&tmp);
        if lock.is_none() {
            return;
        }
        let l = load_or_rebuild(&dir, t(NOW));
        let mut st = l.state;
        let ci = apply_cli_inputs(&dir, &mut st, true, t(NOW));
        assert_eq!(
            ci.stuck,
            vec![STUCK_CLI_NAME_STEP, STUCK_CLEAR_NAME_STEP],
            "{ci:?}"
        );
        assert!(st.is_stuck(CLI_REQUEST_NAME) && st.is_stuck(CLEAR_HOLD_NAME));
        assert!(st.check().is_ok());
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(!ci.request_taken && st.cli_request.is_none(), "{ci:?}");
        assert_eq!(ci.stuck, vec![STUCK_CLI_NAME_STEP, STUCK_CLEAR_NAME_STEP]);
        assert!(st.hold.is_some());
        drop(lock);
        save(&sys, &dir, &st).unwrap();
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.stuck.is_empty() && st.stuck_files.is_empty(), "{ci:?}");
        assert!(!ci.request_taken && ci.refused.is_none() && st.cli_request.is_none());
        assert!(st.hold.is_some() && st.last_clear_hold_applied.is_none());
        assert!(!sd(&tmp).join(CLI_REQUEST_NAME).exists());
        assert!(!sd(&tmp).join(CLEAR_HOLD_NAME).exists());
    }

    /// C42: a rebuild whose claim fails on the claimed name itself (its
    /// lstat: the dir can't be searched) lists that name too, so the
    /// pre-rebuild `.applying` is never read; once the dir is readable
    /// again, both names of each kind are removed unread and nothing acts.
    #[test]
    fn c42_rebuild_claim_failing_on_lstat_lists_the_claimed_name() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        write_cli_request(&sys, &dir, &r).unwrap();
        rewrite(&tmp, CLI_REQUEST_CLAIMED, &r);
        let c = clear("2026-12-28T10:00:00Z", "2026-12-28T09:00:00Z");
        write_clear_hold(&sys, &dir, &c).unwrap();
        rewrite(&tmp, CLEAR_HOLD_CLAIMED, &c);
        let Some(lock) = Locked::with_mode(&tmp, 0o600) else {
            return;
        };
        let mut st = State::rebuilt(t(NOW));
        let ci = apply_cli_inputs(&dir, &mut st, true, t(NOW));
        assert_eq!(
            ci.stuck,
            vec![
                STUCK_CLI_STEP,
                STUCK_CLI_NAME_STEP,
                STUCK_CLEAR_STEP,
                STUCK_CLEAR_NAME_STEP
            ],
            "{ci:?}"
        );
        for n in [
            CLI_REQUEST_CLAIMED,
            CLI_REQUEST_NAME,
            CLEAR_HOLD_CLAIMED,
            CLEAR_HOLD_NAME,
        ] {
            assert!(st.is_stuck(n), "{n}");
        }
        assert!(st.check().is_ok());
        assert!(ci.refused.is_none() && st.request_ids.is_empty());
        drop(lock);
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(ci.stuck.is_empty() && st.stuck_files.is_empty(), "{ci:?}");
        assert!(!ci.request_taken && st.cli_request.is_none(), "{ci:?}");
        assert!(st.hold.is_some() && st.last_clear_hold_applied.is_none());
        assert_eq!(
            ci.lines
                .iter()
                .filter(|l| l.contains("was removed unread (never read again)"))
                .count(),
            4,
            "{ci:?}"
        );
        for n in [
            CLI_REQUEST_CLAIMED,
            CLI_REQUEST_NAME,
            CLEAR_HOLD_CLAIMED,
            CLEAR_HOLD_NAME,
        ] {
            assert!(!sd(&tmp).join(n).exists(), "{n}");
        }
    }

    /// C42: a rebuild with the clock a year ahead claims the leftovers
    /// (ids refused), sets the floor a year ahead; once the clock is
    /// corrected the floor is brought back to now once, a new request is
    /// taken, and a leftover from before the rebuild never acts.
    #[test]
    fn c42_rebuild_clock_ahead_then_corrected() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let before = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        write_cli_request(&sys, &dir, &before).unwrap();
        std::fs::write(
            sd(&tmp).join(CLI_REQUEST_CLAIMED),
            serde_json::to_vec(&cli_req("00000000000000a0", "2026-12-28T08:00:00Z")).unwrap(),
        )
        .unwrap();
        write_raw(&tmp, b"garbage");
        let ahead = t("2027-12-28T10:00:00Z");
        let l = load_or_rebuild(&dir, ahead);
        let mut st = l.state;
        let ci = apply_cli_inputs(&dir, &mut st, true, ahead);
        assert!(!ci.request_taken && st.cli_request.is_none(), "{ci:?}");
        assert!(st.request_ids.contains(&"00000000000000a0".to_owned()));
        assert!(st.request_ids.contains(&"00000000000000a1".to_owned()));
        assert_eq!(ci.refused.unwrap().id, "00000000000000a1");
        assert!(!sd(&tmp).join(CLI_REQUEST_NAME).exists());
        assert!(!sd(&tmp).join(CLI_REQUEST_CLAIMED).exists());
        assert_eq!(st.cli_floor, Some(Time(ahead)));
        save(&sys, &dir, &st).unwrap();
        // The clock is corrected: the floor comes back to now, logged once.
        let now = t("2026-12-28T10:01:00Z");
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, now);
        assert_eq!(st.cli_floor, Some(Time(now)));
        assert!(ci.lines.iter().any(|l| l.contains("floor")), "{ci:?}");
        save(&sys, &dir, &st).unwrap();
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, now);
        assert!(ci.lines.is_empty(), "{ci:?}");
        // The leftover from before the rebuild, written back: never acts.
        write_cli_request(&sys, &dir, &before).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, now);
        assert!(!ci.request_taken && st.cli_request.is_none(), "{ci:?}");
        // A new request is taken.
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000b1", "2026-12-28T10:02:00Z"),
        )
        .unwrap();
        assert!(apply_cli_inputs(&dir, &mut st, false, now).request_taken);
        assert_eq!(st.cli_request.unwrap().id, "00000000000000b1");
    }

    /// C42 + C41: a leftover that can't be removed at the rebuild is stuck
    /// (never read again), and the fresh one behind it is never claimed.
    #[test]
    fn c42_rebuild_unremovable_leftover_is_stuck() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        unremovable(&tmp, CLI_REQUEST_CLAIMED);
        let l = load_or_rebuild(&dir, t("2027-12-28T10:00:00Z"));
        let mut st = l.state;
        let ci = apply_cli_inputs(&dir, &mut st, true, t("2027-12-28T10:00:00Z"));
        assert_eq!(ci.stuck, vec![STUCK_CLI_STEP], "{ci:?}");
        assert!(st.is_stuck(CLI_REQUEST_CLAIMED));
        assert!(sd(&tmp).join(CLI_REQUEST_NAME).exists());
        save(&sys, &dir, &st).unwrap();
        let mut st = load(&dir).unwrap();
        let ci = apply_cli_inputs(&dir, &mut st, false, t(NOW));
        assert!(
            !ci.request_taken && ci.stuck == vec![STUCK_CLI_STEP],
            "{ci:?}"
        );
    }

    /// A rebuild discards every CLI file unapplied: no reboot from a
    /// stale request, no clear of the rebuild's hold.
    #[test]
    fn rebuild_discards_cli_files() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        std::fs::write(sd(&tmp).join(CLI_REQUEST_CLAIMED), b"{}").unwrap();
        write_clear_hold(
            &sys,
            &dir,
            &clear("2026-12-28T10:00:00Z", "2026-12-28T10:00:00Z"),
        )
        .unwrap();
        write_raw(&tmp, b"garbage");
        let l = load_or_rebuild(&dir, t("2026-12-28T10:00:00Z"));
        let mut st = l.state;
        let ci = apply_cli_inputs(&dir, &mut st, l.rebuilt.is_some(), t(NOW));
        assert_eq!(ci.lines.len(), 3, "{ci:?}");
        assert!(!ci.request_taken);
        assert!(st.request_ids.contains(&"00000000000000a1".to_owned()));
        assert!(st.hold.is_some());
        assert!(st.memory(None).pending_request.is_none());
        for n in [
            CLI_REQUEST_NAME,
            CLI_REQUEST_CLAIMED,
            CLEAR_HOLD_NAME,
            CLEAR_HOLD_CLAIMED,
        ] {
            assert!(!sd(&tmp).join(n).exists(), "{n}");
        }
        // A request file from before the rebuild is refused later too.
        save(&sys, &dir, &st).unwrap();
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a3", "2026-12-28T09:30:00Z"),
        )
        .unwrap();
        let mut st = load(&dir).unwrap();
        assert!(!apply_cli_inputs(&dir, &mut st, false, t(NOW)).request_taken);
    }

    /// M1, M3: a missing key (an `Option` too) and a duplicate key are
    /// refused.
    #[test]
    fn state_refuses_missing_and_duplicate_keys() {
        let ok = serde_json::to_string(&full()).unwrap();
        assert!(decode(ok.as_bytes()).is_ok());
        for key in [
            "\"hold\":",
            "\"last_cli_request\":",
            "\"cli_floor\":",
            "\"stuck_files\":",
            "\"drop_ins_updates\":",
            "\"restart_pending\":",
            "\"cursor\":",
            "\"container_id\":",
            "\"last_error_time\":",
            "\"recent\":",
        ] {
            let mut v: serde_json::Value = serde_json::from_str(&ok).unwrap();
            let k = key.trim_matches(|c| c == '"' || c == ':');
            let removed = match k {
                "cursor" => v["journal"].as_object_mut().unwrap().remove(k),
                "container_id" | "recent" => v["groups"][0].as_object_mut().unwrap().remove(k),
                "last_error_time" => v["ext4"]["devices"]["sdb1"]
                    .as_object_mut()
                    .unwrap()
                    .remove(k),
                _ => v.as_object_mut().unwrap().remove(k),
            };
            assert!(removed.is_some(), "{k}");
            assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err(), "{k}");
        }
        let dup_map = ok.replacen(
            "\"reasons_seen\":{",
            "\"reasons_seen\":{\"kernel\":\"2026-12-01T00:00:00Z\",",
            1,
        );
        assert!(decode(dup_map.as_bytes()).is_err());
        let dup_dev = ok.replacen(
            "\"devices\":{",
            "\"devices\":{\"sdb1\":{\"errors_count\":0,\"last_error_time\":null},",
            1,
        );
        assert!(decode(dup_dev.as_bytes()).is_err());
        let dup_field = ok.replacen("{\"v\":1,", "{\"v\":1,\"v\":1,", 1);
        assert!(decode(dup_field.as_bytes()).is_err());
        // The side files too.
        assert!(serde_json::from_str::<ClearHold>(
            "{\"v\":1,\"at\":\"2026-12-28T09:00:00Z\",\"actor\":\"alice\"}"
        )
        .is_err());
    }

    /// M4: a `why` / `detail` over 200 never reaches the disk.
    #[test]
    fn state_texts_over_200_never_saved() {
        let mut s = full();
        s.last.as_mut().unwrap().detail = "x".repeat(201);
        assert!(matches!(to_bytes(&s), Err(StateError::Invalid)));
        s.last.as_mut().unwrap().detail = cap_text(&"x".repeat(300));
        assert!(to_bytes(&s).is_ok());
    }

    #[test]
    fn state_check_refuses_out_of_bounds() {
        let mut s = full();
        s.marker.as_mut().unwrap().containers = (0..513)
            .map(|i| Container {
                id: format!("{i:064x}"),
                name: format!("c{i}"),
            })
            .collect();
        assert_eq!(s.check(), Err("marker"));
        // C48: restart_pending is bounded and checked like the marker's.
        let mut s = full();
        s.restart_pending = (0..513)
            .map(|i| PendingStart {
                id: format!("{i:064x}"),
                name: format!("c{i}"),
                install_end: Time(t("2026-12-27T01:55:00Z")),
            })
            .collect();
        assert_eq!(s.check(), Err("restart_pending"));
        let mut s = full();
        s.restart_pending[0].id = "not-hex".to_owned();
        assert_eq!(s.check(), Err("restart_pending"));
        let mut s = full();
        s.restart_pending[0].name = "a b".to_owned();
        assert_eq!(s.check(), Err("restart_pending"));
        let mut s = full();
        s.hold.as_mut().unwrap().why = "x".repeat(201);
        assert_eq!(s.check(), Err("hold"));
        let mut s = full();
        s.fixes.push(s.fixes[0].clone());
        assert_eq!(s.check(), Err("fixes"));
        let mut s = full();
        s.v = 2;
        assert_eq!(s.check(), Err("v"));
        let mut s = full();
        s.stuck_files = vec!["state.json".to_owned()];
        assert_eq!(s.check(), Err("stuck_files"));
        s.stuck_files = vec![CLI_REQUEST_CLAIMED.to_owned(); 2];
        assert_eq!(s.check(), Err("stuck_files"));
        s.stuck_files = vec![
            CLI_REQUEST_CLAIMED.to_owned(),
            CLEAR_HOLD_CLAIMED.to_owned(),
            CLI_REQUEST_NAME.to_owned(),
            CLEAR_HOLD_NAME.to_owned(),
        ];
        assert!(s.check().is_ok());
        s.stuck_files = vec![CLI_REQUEST_NAME.to_owned(); 2];
        assert_eq!(s.check(), Err("stuck_files"));
        assert!(full().check().is_ok());
    }

    #[test]
    fn state_fixes_one_per_id() {
        let mut s = State::default();
        let f = |id, at: &str| StoredFix {
            id,
            at: Time(t(at)),
            result: FixResult::Ok,
            detail: None,
            freed_bytes: None,
        };
        s.set_fix(f(FixId::PackageCache, "2026-12-27T01:00:00Z"));
        s.set_fix(f(FixId::OldKernels, "2026-12-27T01:00:00Z"));
        s.set_fix(f(FixId::PackageCache, "2026-12-28T01:00:00Z"));
        assert_eq!(s.fixes.len(), 2);
        assert_eq!(s.fixes[0].id, FixId::OldKernels);
        assert_eq!(
            s.fix(FixId::PackageCache).unwrap().at,
            Time(t("2026-12-28T01:00:00Z"))
        );
        assert!(s.check().is_ok());
    }
}
