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
//! recorded containers, ≤ [`CONTAINERS_MAX`]), the hold, `reboot.last`,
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
//! every run applies them right after loading the state
//! ([`apply_cli_inputs`]). Applying is idempotent: a request acts once per
//! id, a clear-hold clears only a hold set at or before its time.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use jiff::Timestamp;
use rustix::fs::Mode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::decide::{Memory, RequestOrigin};
use crate::docs::{
    self, format_time, parse_time, FixId, FixResult, LastBy, LastResult, Mode as SettingsMode,
    RebootReason, Request, RequestKind, RequestState, ScheduledKind, StoredSettings, V1,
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
/// The cap of either CLI file.
pub const CLI_FILE_CAP: usize = 1024;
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
            kind: self.kind,
            state: self.state,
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
    /// ≤ 200.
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
    /// ≤ 200.
    pub detail: String,
}

impl StoredLast {
    /// The status's `reboot.last`.
    #[must_use]
    pub fn to_status(&self) -> docs::LastReboot {
        docs::LastReboot {
            at: self.at.0,
            by: self.by,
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
    pub detail: Option<String>,
    /// Bytes freed, when known.
    pub freed_bytes: Option<u64>,
}

impl StoredFix {
    /// The status's `fixes[]` entry.
    #[must_use]
    pub fn to_status(&self) -> docs::Fix {
        docs::Fix {
            id: self.id,
            at: self.at.0,
            result: self.result,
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
    pub settings: Option<StoredSettings>,
    /// When `enable` turned host care on (checks' `enabled_at`, ruling
    /// C26).
    pub enabled_at: Option<Time>,
    /// The kernel journal position (cursor and last realtime).
    pub journal: JournalPos,
    /// ext4's recorded error counters (rulings C22, C25).
    pub ext4: Ext4Seen,
    /// The kernel groups, newest `last_at` first, ≤ [`kernel::STATE_CAP`].
    pub groups: Vec<Group>,
    /// The status's `kernel.since`: when the kernel history starts.
    pub kernel_since: Option<Time>,
    /// The first time each pending reboot reason was seen (the earliest
    /// is `reboot.since`, the grace start).
    pub reasons_seen: BTreeMap<RebootReason, Time>,
    /// The announcement (§21.12 "Due"), with the mode it was made under
    /// (a change of mode starts a new one).
    pub announced_at: Option<Time>,
    /// [`Memory::announced_mode`].
    pub announced_mode: Option<SettingsMode>,
    /// The scheduled reboot's start, as last announced.
    pub scheduled_at: Option<Time>,
    /// The last [`REQUEST_IDS_MAX`] request ids acted on, oldest first.
    pub request_ids: Vec<String>,
    /// The last request's outcome (the status's `reboot.request`).
    pub request: Option<RequestRecord>,
    /// The pending CLI request (`hostcare request`, origin `cli`).
    pub cli_request: Option<StoredRequest>,
    /// The reboot marker.
    pub marker: Option<Marker>,
    /// The boot-loop hold.
    pub hold: Option<StoredHold>,
    /// The status's `reboot.last`.
    pub last: Option<StoredLast>,
    /// The last reboot `hostcare` started, of any kind, CLI requests
    /// included (the 24 h limit, §21.12 step 2).
    pub last_reboot_at: Option<Time>,
    /// The last backup `hostcare` made (kubernetes: it must be < 2 h old
    /// at the reboot, §21.12 step 4).
    pub last_backup_at: Option<Time>,
    /// The safe fixes' last outcomes, at most one per id.
    pub fixes: Vec<StoredFix>,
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
        }
    }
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
        if let Some(m) = &self.marker {
            let containers_ok = m.containers.len() <= CONTAINERS_MAX
                && m.containers.iter().all(|c| {
                    lower_hex(&c.id, 64)
                        && !c.name.is_empty()
                        && c.name.len() <= CONTAINER_NAME_MAX
                        && c.name.bytes().all(|b| b.is_ascii_graphic())
                });
            if !lower_hex(&m.boot_id_before, 32) || !containers_ok {
                return Err("marker");
            }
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

/// [`CLEAR_HOLD_NAME`]: what `hostcare clear-hold` stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearHold {
    /// [`STATE_VERSION`].
    pub v: u32,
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

/// Stores a CLI request (replacing any earlier one).
pub fn write_cli_request(sys: &dyn Sys, dir: &Dir, r: &CliRequest) -> Result<(), StateError> {
    if r.v != STATE_VERSION || !lower_hex(&r.id, 16) || !docs::valid_actor(&r.actor) {
        return Err(StateError::Invalid);
    }
    write_small(sys, dir, CLI_REQUEST_NAME, r)
}

/// Stores a clear-hold (replacing any earlier one).
pub fn write_clear_hold(sys: &dyn Sys, dir: &Dir, c: &ClearHold) -> Result<(), StateError> {
    if c.v != STATE_VERSION || !docs::valid_actor(&c.actor) {
        return Err(StateError::Invalid);
    }
    write_small(sys, dir, CLEAR_HOLD_NAME, c)
}

/// Reads one CLI file: `Ok(None)` when missing.
fn read_small<T: serde::de::DeserializeOwned>(dir: &Dir, name: &str) -> Result<Option<T>, String> {
    match safefs::read_regular(dir, name, CLI_FILE_CAP) {
        Ok((bytes, _)) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| format!("{STATE_DIR}/{name} is invalid: ignored")),
        Err(FsError::Missing) => Ok(None),
        Err(e) => Err(format!("{STATE_DIR}/{name}: {e}: ignored")),
    }
}

/// Applies the CLI's files to `st` (every run, right after loading it):
/// - a CLI request whose id isn't acted on yet becomes the pending CLI
///   request (origin `cli`, never rate-limited, U1), replacing an earlier
///   one;
/// - a clear-hold made at or after the hold's `since` clears the hold and
///   is recorded in `reboot.last.detail` ("hold cleared by <actor> at
///   <time>", before the earlier detail, cut to 200). An older one (a hold
///   set again since) clears nothing.
///
/// An unreadable or invalid file does nothing (fail closed) and gives a
/// warning; the files are left in place (applying again changes nothing).
pub fn apply_cli_inputs(dir: &Dir, st: &mut State) -> Vec<String> {
    let mut warnings = Vec::new();
    match read_small::<CliRequest>(dir, CLI_REQUEST_NAME) {
        Ok(Some(r))
            if r.v == STATE_VERSION && lower_hex(&r.id, 16) && docs::valid_actor(&r.actor) =>
        {
            let seen = st.request_ids.contains(&r.id);
            let same = st.cli_request.as_ref().is_some_and(|c| c.id == r.id);
            if !seen && !same {
                st.cli_request = Some(StoredRequest {
                    id: r.id,
                    kind: r.kind,
                    at: r.at,
                    actor: r.actor,
                    origin: RequestOrigin::Cli,
                });
            }
        }
        Ok(Some(_)) => warnings.push(format!(
            "{STATE_DIR}/{CLI_REQUEST_NAME} is invalid: ignored"
        )),
        Ok(None) => {}
        Err(w) => warnings.push(w),
    }
    match read_small::<ClearHold>(dir, CLEAR_HOLD_NAME) {
        Ok(Some(c)) if c.v == STATE_VERSION && docs::valid_actor(&c.actor) => {
            if st.hold.as_ref().is_some_and(|h| h.since <= c.at) {
                st.hold = None;
                let note = format!("hold cleared by {} at {}", c.actor, format_time(c.at.0));
                if let Some(l) = st.last.as_mut() {
                    l.detail = cap_text(&format!("{note}; {}", l.detail));
                }
            }
        }
        Ok(Some(_)) => warnings.push(format!("{STATE_DIR}/{CLEAR_HOLD_NAME} is invalid: ignored")),
        Ok(None) => {}
        Err(w) => warnings.push(w),
    }
    warnings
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

    #[test]
    fn cli_request_applied_once_with_cli_origin() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = State::default();
        assert!(apply_cli_inputs(&dir, &mut st).is_empty());
        assert!(st.cli_request.is_none());
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a1", "2026-12-28T09:00:00Z"),
        )
        .unwrap();
        assert!(apply_cli_inputs(&dir, &mut st).is_empty());
        let c = st.cli_request.clone().unwrap();
        assert_eq!(
            (c.id.as_str(), c.origin),
            ("00000000000000a1", RequestOrigin::Cli)
        );
        // Acted on: applying again doesn't bring it back.
        st.cli_request = None;
        st.remember_request("00000000000000a1");
        apply_cli_inputs(&dir, &mut st);
        assert!(st.cli_request.is_none());
        // A new one replaces it.
        write_cli_request(
            &sys,
            &dir,
            &cli_req("00000000000000a2", "2026-12-28T09:10:00Z"),
        )
        .unwrap();
        apply_cli_inputs(&dir, &mut st);
        assert_eq!(st.cli_request.unwrap().id, "00000000000000a2");
    }

    #[test]
    fn cli_inputs_invalid_do_nothing() {
        let (tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let sd = tmp.path().join("var/lib/portcullis-hostcare");
        std::fs::write(sd.join(CLI_REQUEST_NAME), b"{\"v\":1}").unwrap();
        std::fs::write(sd.join(CLEAR_HOLD_NAME), b"[]").unwrap();
        let mut st = full();
        st.cli_request = None;
        let before = st.clone();
        let w = apply_cli_inputs(&dir, &mut st);
        assert_eq!(w.len(), 2, "{w:?}");
        assert_eq!(st, before);
        // A bad actor is refused on write.
        let mut r = cli_req("00000000000000a1", "2026-12-28T09:00:00Z");
        r.actor = "Bad Actor".to_owned();
        assert!(matches!(
            write_cli_request(&sys, &dir, &r),
            Err(StateError::Invalid)
        ));
    }

    #[test]
    fn clear_hold_records_actor_and_never_clears_a_newer_hold() {
        let (_tmp, sys) = host();
        let (dir, _) = create(&sys).unwrap();
        let mut st = full();
        let c = ClearHold {
            v: STATE_VERSION,
            at: Time(t("2026-12-28T09:00:00Z")),
            actor: "cli:pc".to_owned(),
        };
        write_clear_hold(&sys, &dir, &c).unwrap();
        apply_cli_inputs(&dir, &mut st);
        assert!(st.hold.is_none());
        let detail = &st.last.as_ref().unwrap().detail;
        assert!(
            detail.starts_with("hold cleared by cli:pc at 2026-12-28T09:00:00Z; "),
            "{detail}"
        );
        assert!(detail.chars().count() <= 200);
        // Applying again changes nothing.
        let once = st.clone();
        apply_cli_inputs(&dir, &mut st);
        assert_eq!(st, once);
        // A hold set after the clear-hold stays.
        st.hold = Some(StoredHold {
            since: Time(t("2026-12-28T10:00:00Z")),
            why: "unhealthy".to_owned(),
        });
        apply_cli_inputs(&dir, &mut st);
        assert!(st.hold.is_some());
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
        let mut s = full();
        s.hold.as_mut().unwrap().why = "x".repeat(201);
        assert_eq!(s.check(), Err("hold"));
        let mut s = full();
        s.fixes.push(s.fixes[0].clone());
        assert_eq!(s.check(), Err("fixes"));
        let mut s = full();
        s.v = 2;
        assert_eq!(s.check(), Err("v"));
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
