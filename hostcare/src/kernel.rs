//! Kernel errors (contract §21.6 `kernel`): read the kernel's journal
//! entries since the last run, classify the known error lines, merge them
//! into groups.
//!
//! **Reading.** One `journalctl` call ([`read_events`]): the kernel
//! transport (`_TRANSPORT=kernel`, every boot the journal keeps, so the
//! errors logged just before a crash are read after it; `-k` would read
//! the current boot only), priorities 0–6 (`info`: the kernel prints
//! segfaults, the OOM summary with the container's cgroup, "Machine check
//! events logged" and EDAC CE lines below `err`), JSON with `MESSAGE` and
//! `PRIORITY` only (journalctl always adds `__CURSOR` and the timestamps),
//! after our cursor or, on the first run, the last 24 h. 30 s, 4 MiB: a
//! longer answer is read up to its last whole line and the next run goes on
//! from there. Lines that aren't journal objects are skipped.
//!
//! **Classifying.** [`classify`]: anchored byte regexes (no Unicode tables,
//! ruling C1), at least two kernel variants each (fixtures in
//! `tests/fixtures/kernel/`). A line no pattern knows is ignored, whatever
//! its priority. The OOM summary (`oom-kill:…task_memcg=…`) gives the
//! container id; its "Killed process" line follows it and they count as
//! one kill ([`merge`]).
//!
//! **Groups.** One per `(category, subject, container_id)`, id = the first
//! 16 hex of sha256(category ‖ 0 ‖ subject ‖ 0 ‖ container id or ""),
//! kept 30 days after `last_at`, at most [`STATE_CAP`] in the state and
//! [`STATUS_CAP`] in the status (newest `last_at` first, the rest counted
//! in `dropped`). The sample is the newest line, redacted
//! ([`docs::redact_sample`]).

use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

use jiff::Timestamp;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::docs::{self, KernelCategory, Severity};
use crate::exec::{Cmd, ExecError};
use crate::sys::Sys;

/// journalctl (merged `/usr` on every supported release).
pub const JOURNALCTL: &str = "/usr/bin/journalctl";
/// The journalctl call's timeout.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// The journalctl call's output cap.
pub const OUT_CAP: usize = 4 * 1024 * 1024;
/// The arguments before the position (`--after-cursor=…` / `--since=…`).
pub const BASE_ARGS: &[&str] = &[
    "_TRANSPORT=kernel",
    "--priority=info",
    "--output=json",
    "--output-fields=MESSAGE,PRIORITY",
    "--no-pager",
    "--quiet",
];
/// The first run's position: the last 24 h.
pub const FIRST_SINCE: &str = "--since=-24h";
/// A cursor longer than this is not ours.
pub const CURSOR_MAX: usize = 256;
/// A group is kept this long after its `last_at`.
pub const KEEP_SECONDS: i64 = 30 * DAY;
/// Groups in the status.
pub const STATUS_CAP: usize = 50;
/// Groups in the state (§21.8).
pub const STATE_CAP: usize = 500;
/// A subject's length.
pub const SUBJECT_MAX: usize = 64;
/// Segfaults of one process within 24 h that make a warning.
pub const SEGFAULT_WARNING: usize = 5;

const DAY: i64 = 86_400;

/// One kernel journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// `__CURSOR`.
    pub cursor: String,
    /// `__REALTIME_TIMESTAMP`, µs since the epoch.
    pub realtime_us: u64,
    /// `PRIORITY` (0–7), when present.
    pub priority: Option<u8>,
    /// `MESSAGE` (a byte array decoded lossily).
    pub message: String,
}

/// Where the last read stopped (kept in the state, §21.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPos {
    /// The last entry's cursor.
    pub cursor: Option<String>,
    /// The newest entry's `__REALTIME_TIMESTAMP` (the retry's start when
    /// the cursor is refused).
    pub last_realtime_us: Option<u64>,
}

/// Why the kernel facts are unknown this run (the position is unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    /// journalctl didn't run or finish.
    Exec(ExecError),
    /// journalctl exited with this code.
    Failed(i32),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KernelError::Exec(e) => write!(f, "journalctl: {e}"),
            KernelError::Failed(n) => write!(f, "journalctl exited {n}"),
        }
    }
}

impl std::error::Error for KernelError {}

/// A group's subject: ≤ 64 bytes of printable ASCII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject(String);

impl Subject {
    /// Every character outside printable ASCII (an invalid byte
    /// included) becomes one `?`, at most 64.
    fn from_bytes(b: &[u8]) -> Subject {
        Subject(
            String::from_utf8_lossy(b)
                .chars()
                .take(SUBJECT_MAX)
                .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
                .collect(),
        )
    }

    /// The subject.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A container id: 64 lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerId(String);

impl ContainerId {
    /// `None` unless `s` is 64 lowercase hex.
    pub fn new(s: &str) -> Option<ContainerId> {
        lower_hex(s, 64).then(|| ContainerId(s.to_owned()))
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// One group (the state's form; [`status_kernel`] makes the status's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// [`group_id`].
    pub id: String,
    /// The category.
    pub category: KernelCategory,
    /// The subject.
    pub subject: String,
    /// The container id (OOM kills only).
    pub container_id: Option<String>,
    /// How many lines.
    pub count: u64,
    /// The oldest line's time, Unix seconds.
    pub first_at: i64,
    /// The newest line's time, Unix seconds.
    pub last_at: i64,
    /// The newest line, redacted.
    pub sample: String,
    /// Segfaults only: the newest times (Unix seconds, ascending, at most
    /// [`SEGFAULT_WARNING`]) within 24 h of the newest.
    #[serde(default)]
    pub recent: Vec<i64>,
    /// Segfaults only: the most lines seen within 24 h (capped at
    /// [`SEGFAULT_WARNING`]).
    #[serde(default)]
    pub peak: u64,
}

impl Group {
    /// The status bounds (§21.6), and the id matching the key.
    pub fn valid(&self) -> bool {
        let subject_ok = !self.subject.is_empty()
            && self.subject.len() <= SUBJECT_MAX
            && self.subject.bytes().all(|c| (0x20..=0x7e).contains(&c));
        let sample_ok = self.sample.chars().count() <= 200
            && self
                .sample
                .chars()
                .all(|c| (' '..='~').contains(&c) || c == '…');
        subject_ok
            && sample_ok
            && self
                .container_id
                .as_deref()
                .is_none_or(|c| lower_hex(c, 64))
            && self.id == group_id(self.category, &self.subject, self.container_id.as_deref())
            && self.first_at <= self.last_at
            && Timestamp::from_second(self.first_at).is_ok()
            && Timestamp::from_second(self.last_at).is_ok()
    }
}

/// The first 16 hex of sha256(category ‖ 0 ‖ subject ‖ 0 ‖ container id
/// or "").
#[must_use]
pub fn group_id(category: KernelCategory, subject: &str, container_id: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(category.as_str().as_bytes());
    h.update([0]);
    h.update(subject.as_bytes());
    h.update([0]);
    h.update(container_id.unwrap_or("").as_bytes());
    let digest = h.finalize();
    digest
        .iter()
        .take(8)
        .fold(String::with_capacity(16), |mut s, b| {
            use fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A group's severity (§21.6): `fs_readonly` and `machine_check`
/// critical, `io_error` and `oom_kill` warning, `segfault` a note until
/// one process crashed [`SEGFAULT_WARNING`] times within 24 h, then a
/// warning (for as long as the group is kept).
#[must_use]
pub fn severity(g: &Group) -> Severity {
    match g.category {
        KernelCategory::FsReadonly | KernelCategory::MachineCheck => Severity::Critical,
        KernelCategory::IoError | KernelCategory::OomKill => Severity::Warning,
        KernelCategory::Segfault => {
            let in_day = u64::try_from(g.recent.len()).unwrap_or(u64::MAX);
            if g.peak.max(in_day) >= u64::try_from(SEGFAULT_WARNING).unwrap_or(u64::MAX) {
                Severity::Warning
            } else {
                Severity::Note
            }
        }
    }
}

// ---- reading -------------------------------------------------------------------

/// Our cursor's alphabet (`s=…;i=…;b=…;m=…;t=…;x=…`), ≤ 256.
fn valid_cursor(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= CURSOR_MAX
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b';' | b'_' | b'-'))
}

fn journal(sys: &dyn Sys, position: &str) -> Result<(Vec<u8>, bool), KernelError> {
    let cmd = Cmd::new(JOURNALCTL)
        .args(BASE_ARGS)
        .arg(position)
        .timeout(TIMEOUT)
        .out_cap(OUT_CAP);
    let out = sys.run(&cmd).map_err(KernelError::Exec)?;
    if out.success() {
        Ok((out.stdout, out.truncated))
    } else {
        Err(KernelError::Failed(out.status))
    }
}

/// Reads the kernel entries after `pos` (contract §21.12 "Every run" step 3; ruling
/// C17). A cursor that isn't one of ours is ignored. A cursor journalctl
/// refuses (rotated away) gets one retry from the last entry's second
/// (`--since=@<s>`, else the last 24 h), dropping the entries up to the
/// last one seen. Any other failure is an error and the caller keeps
/// `pos`. Returns the events and the new position.
pub fn read_events(
    sys: &dyn Sys,
    pos: &JournalPos,
) -> Result<(Vec<Event>, JournalPos), KernelError> {
    let cursor = pos.cursor.as_deref().filter(|c| valid_cursor(c));
    let fallback = pos
        .last_realtime_us
        .and_then(|us| us.checked_div(1_000_000))
        .map_or_else(|| FIRST_SINCE.to_owned(), |s| format!("--since=@{s}"));
    let (out, kept_cursor, dedupe) = match cursor {
        Some(c) => match journal(sys, &format!("--after-cursor={c}")) {
            Ok(out) => (out, Some(c), None),
            Err(KernelError::Failed(_)) => (journal(sys, &fallback)?, None, pos.last_realtime_us),
            Err(e) => return Err(e),
        },
        None => (journal(sys, &fallback)?, None, pos.last_realtime_us),
    };
    let (events, last) = parse_output(&out.0, out.1, dedupe);
    let new = match last {
        Some((c, us)) => JournalPos {
            cursor: Some(c),
            last_realtime_us: Some(pos.last_realtime_us.map_or(us, |l| l.max(us))),
        },
        None => JournalPos {
            cursor: kept_cursor.map(str::to_owned),
            last_realtime_us: pos.last_realtime_us,
        },
    };
    Ok((events, new))
}

/// journalctl's output → the events (entries newer than `after_us`, when
/// given) and the last entry's cursor and time. A truncated output's last
/// line is dropped (it is cut).
fn parse_output(
    out: &[u8],
    truncated: bool,
    after_us: Option<u64>,
) -> (Vec<Event>, Option<(String, u64)>) {
    let whole = if truncated {
        out.iter()
            .rposition(|b| *b == b'\n')
            .and_then(|i| out.get(..i))
            .unwrap_or(&[])
    } else {
        out
    };
    let mut events = Vec::new();
    let mut last = None;
    for line in whole.split(|b| *b == b'\n') {
        let Some((cursor, us, priority, message)) = parse_entry(line) else {
            continue;
        };
        last = Some((cursor.clone(), us));
        if after_us.is_some_and(|a| us <= a) {
            continue;
        }
        if let Some(message) = message {
            events.push(Event {
                cursor,
                realtime_us: us,
                priority,
                message,
            });
        }
    }
    (events, last)
}

type Entry = (String, u64, Option<u8>, Option<String>);

/// One line: a journal object with a cursor of ours and a time, else
/// `None`. `MESSAGE` is a string or a byte array (anything else: none).
fn parse_entry(line: &[u8]) -> Option<Entry> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let o = v.as_object()?;
    let cursor = o.get("__CURSOR")?.as_str().filter(|c| valid_cursor(c))?;
    let us: u64 = o.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
    let priority = o
        .get("PRIORITY")
        .and_then(Value::as_str)
        .and_then(|p| p.parse::<u8>().ok())
        .filter(|p| *p <= 7);
    let message = match o.get("MESSAGE") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect::<Option<Vec<u8>>>()
            .map(|b| String::from_utf8_lossy(&b).into_owned()),
        _ => None,
    };
    Some((cursor.to_owned(), us, priority, message))
}

// ---- classifying -----------------------------------------------------------------

/// How a pattern names its subject.
#[derive(Clone, Copy)]
enum Name {
    /// Capture group 1.
    Group,
    /// Capture group 1, lowercased (`MC0` → `mc0`).
    Lower,
    /// `CPU <capture 1>`.
    Cpu,
    /// A fixed name.
    Fixed(&'static str),
    /// The OOM summary: subject 2, memcg 1, pid 3.
    OomSummary,
    /// "Killed process": pid 1, subject 2.
    OomKilled,
}

struct Pattern {
    category: KernelCategory,
    re: Regex,
    name: Name,
}

const PATTERNS: &[(KernelCategory, &str, Name)] = {
    use KernelCategory::{FsReadonly, IoError, MachineCheck, OomKill, Segfault};
    &[
        // Block layer (blk_print_req_error; 5.x prefixed blk_update_request).
        (
            IoError,
            r"^(?:blk_update_request: )?(?:I/O|critical medium|critical target|critical nexus|critical space allocation|recoverable transport|timeout|protection) error, dev ([^ ,]+), sector ",
            Name::Group,
        ),
        (IoError, r"^Buffer I/O error on dev ([^ ,]+), ", Name::Group),
        // nvme_log_error: "<disk>: <op>(0x<n>) @ LBA <n>, <n> blocks, …".
        (
            IoError,
            r"^(nvme[0-9]+n[0-9]+): [A-Za-z ]+\(0x[0-9a-f]+\) @ LBA [0-9]+, [0-9]+ blocks, ",
            Name::Group,
        ),
        // nvme_timeout, 6.1 ("I/O 707 QID 3 timeout") and later ("I/O tag …").
        (
            IoError,
            r"^nvme (nvme[0-9]+): I/O (?:tag )?[0-9]+ .*timeout",
            Name::Group,
        ),
        (
            IoError,
            r"^nvme (nvme[0-9]+): controller is down",
            Name::Group,
        ),
        (
            IoError,
            r"^(ata[0-9]+(?:\.[0-9]+)?): (?:failed command|exception Emask)",
            Name::Group,
        ),
        (
            FsReadonly,
            r"^EXT4-fs \(([^ )]+)\): Remounting filesystem read-only",
            Name::Group,
        ),
        (
            FsReadonly,
            r"^EXT4-fs error \(device ([^ )]+)\)",
            Name::Group,
        ),
        (
            FsReadonly,
            r"^XFS \(([^ )]+)\): .*(?:Corruption|[Ss]hutting down|shut down)",
            Name::Group,
        ),
        // 6.x adds ": state <letters>" after the device.
        (
            FsReadonly,
            r"^BTRFS[a-z: ]* \(device ([^ :)]+)(?:: state [A-Za-z]+)?\): forced readonly",
            Name::Group,
        ),
        (
            FsReadonly,
            r"^BTRFS: error \(device ([^ :)]+)(?:: state [A-Za-z]+)?\) in ",
            Name::Group,
        ),
        (
            FsReadonly,
            r"^[A-Za-z0-9]+-fs \(([^ )]+)\): (?:Remounting filesystem read-only|Filesystem has been set read-only)",
            Name::Group,
        ),
        (
            OomKill,
            r"^oom-kill:.*,task_memcg=([^,]*),task=([^,]+),pid=([0-9]+),",
            Name::OomSummary,
        ),
        (
            OomKill,
            r"^(?:Memory cgroup out of memory|Out of memory(?: \(oom_kill_allocating_task\))?): Killed process ([0-9]+) \((.{1,64}?)\)(?: |,|$)",
            Name::OomKilled,
        ),
        (
            MachineCheck,
            r"^(?:mce: )?\[Hardware Error\]: CPU ([0-9]+): Machine Check",
            Name::Cpu,
        ),
        (
            MachineCheck,
            r"^(?:mce: )?\[Hardware Error\]: Machine check events logged",
            Name::Fixed("mce"),
        ),
        (
            MachineCheck,
            r"^EDAC (MC[0-9]+): [0-9]+ (?:CE|UE) ",
            Name::Lower,
        ),
        (
            MachineCheck,
            r"^\{[0-9]+\}\[Hardware Error\]: Hardware error from APEI ",
            Name::Fixed("apei"),
        ),
        // The process name may hold spaces ("Web Content").
        (
            Segfault,
            r"^(.{1,64}?)\[[0-9]+\]: segfault at ",
            Name::Group,
        ),
        (
            Segfault,
            r"^traps: (.{1,64}?)\[[0-9]+\] general protection fault",
            Name::Group,
        ),
    ]
};

/// The compiled patterns; `None` if one doesn't compile (a test holds
/// that they do), which classifies nothing.
fn patterns() -> Option<&'static [Pattern]> {
    static P: OnceLock<Option<Vec<Pattern>>> = OnceLock::new();
    P.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|(category, re, name)| {
                Regex::new(&format!("(?-u){re}")).ok().map(|re| Pattern {
                    category: *category,
                    re,
                    name: *name,
                })
            })
            .collect()
    })
    .as_deref()
}

fn container_re() -> Option<&'static Regex> {
    static P: OnceLock<Option<Regex>> = OnceLock::new();
    P.get_or_init(|| {
        Regex::new(
            r"(?-u)(?:^|/)(?:docker|libpod|cri-containerd|crio)-([0-9a-f]{64})\.scope(?:/|$)",
        )
        .ok()
    })
    .as_ref()
}

/// The container id in an OOM summary's `task_memcg` (Docker, Podman,
/// containerd and CRI-O scopes). hostcare never asks an engine.
fn container_of(memcg: &[u8]) -> Option<ContainerId> {
    let caps = container_re()?.captures(memcg)?;
    let id = std::str::from_utf8(caps.get(1)?.as_bytes()).ok()?;
    ContainerId::new(id)
}

/// The OOM lines' pid: a summary's or a "Killed process" line's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OomLine {
    Summary(u64),
    Killed(u64),
}

struct Hit {
    category: KernelCategory,
    subject: Subject,
    container: Option<ContainerId>,
    oom: Option<OomLine>,
}

fn pid(b: Option<regex::bytes::Match<'_>>) -> Option<u64> {
    std::str::from_utf8(b?.as_bytes()).ok()?.parse().ok()
}

fn classify_hit(msg: &str) -> Option<Hit> {
    let bytes = msg.as_bytes();
    for p in patterns()? {
        let Some(c) = p.re.captures(bytes) else {
            continue;
        };
        let one = || c.get(1).map(|m| m.as_bytes());
        let (subject, container, oom) = match p.name {
            Name::Group => (Subject::from_bytes(one()?), None, None),
            Name::Lower => (
                Subject::from_bytes(&one()?.to_ascii_lowercase()),
                None,
                None,
            ),
            Name::Cpu => {
                let mut s = b"CPU ".to_vec();
                s.extend_from_slice(one()?);
                (Subject::from_bytes(&s), None, None)
            }
            Name::Fixed(s) => (Subject::from_bytes(s.as_bytes()), None, None),
            Name::OomSummary => (
                Subject::from_bytes(c.get(2)?.as_bytes()),
                container_of(one()?),
                Some(OomLine::Summary(pid(c.get(3))?)),
            ),
            Name::OomKilled => (
                Subject::from_bytes(c.get(2)?.as_bytes()),
                None,
                Some(OomLine::Killed(pid(c.get(1))?)),
            ),
        };
        if subject.as_str().is_empty() {
            return None;
        }
        return Some(Hit {
            category: p.category,
            subject,
            container,
            oom,
        });
    }
    None
}

/// A kernel line's category, subject and (OOM kills) container id, or
/// `None` for a line no pattern knows.
#[must_use]
pub fn classify(msg: &str) -> Option<(KernelCategory, Subject, Option<ContainerId>)> {
    classify_hit(msg).map(|h| (h.category, h.subject, h.container))
}

// ---- merging ---------------------------------------------------------------------

fn seconds(us: u64) -> i64 {
    i64::try_from(us.checked_div(1_000_000).unwrap_or(0)).unwrap_or(i64::MAX)
}

fn add(groups: &mut Vec<Group>, hit: Hit, at: i64, message: &str) {
    let container = hit.container.as_ref().map(|c| c.as_str().to_owned());
    let id = group_id(hit.category, hit.subject.as_str(), container.as_deref());
    let sample = docs::redact_sample(message);
    let g = match groups.iter_mut().find(|g| g.id == id) {
        Some(g) => {
            g.count = g.count.saturating_add(1);
            g.first_at = g.first_at.min(at);
            if at >= g.last_at {
                g.last_at = at;
                g.sample = sample;
            }
            g
        }
        None => {
            groups.push(Group {
                id,
                category: hit.category,
                subject: hit.subject.as_str().to_owned(),
                container_id: container,
                count: 1,
                first_at: at,
                last_at: at,
                sample,
                recent: Vec::new(),
                peak: 0,
            });
            match groups.last_mut() {
                Some(g) => g,
                None => return,
            }
        }
    };
    if g.category == KernelCategory::Segfault {
        g.recent.push(at);
        g.recent.sort_unstable();
        let newest = g.recent.last().copied().unwrap_or(at);
        let from = newest.saturating_sub(DAY);
        g.recent.retain(|t| *t > from);
        let extra = g.recent.len().saturating_sub(SEGFAULT_WARNING);
        g.recent.drain(..extra);
        g.peak = g
            .peak
            .max(u64::try_from(g.recent.len()).unwrap_or(u64::MAX));
    }
}

/// Merges `events` into `groups` at `now`: OOM summaries paired with their
/// "Killed process" line (same pid, next OOM line) as one kill with the
/// summary's container id, then the 30-day expiry, then the state cap
/// ([`STATE_CAP`], newest `last_at` kept). `groups` ends sorted newest
/// first. A group that breaks the bounds (a damaged state) is dropped.
pub fn merge(groups: &mut Vec<Group>, events: &[Event], now: Timestamp) {
    let cutoff = now.as_second().saturating_sub(KEEP_SECONDS);
    groups.retain(Group::valid);
    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by_key(|e| e.realtime_us);
    let mut pending: Option<(u64, Hit, &Event)> = None;
    for e in sorted {
        let Some(mut hit) = classify_hit(&e.message) else {
            continue;
        };
        match hit.oom {
            Some(OomLine::Summary(p)) => {
                if let Some((_, h, pe)) = pending.take() {
                    add(groups, h, seconds(pe.realtime_us), &pe.message);
                }
                pending = Some((p, hit, e));
                continue;
            }
            Some(OomLine::Killed(p)) => {
                if let Some((sp, h, pe)) = pending.take() {
                    if sp == p && h.subject == hit.subject {
                        hit.container = h.container;
                    } else {
                        add(groups, h, seconds(pe.realtime_us), &pe.message);
                    }
                }
            }
            None => {}
        }
        add(groups, hit, seconds(e.realtime_us), &e.message);
    }
    if let Some((_, h, pe)) = pending {
        add(groups, h, seconds(pe.realtime_us), &pe.message);
    }
    groups.retain(|g| g.last_at >= cutoff);
    groups.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id)));
    groups.truncate(STATE_CAP);
}

/// The status's `kernel` (§21.6): the [`STATUS_CAP`] newest valid groups
/// (newest `last_at` first), the others counted in `dropped`; `since` =
/// `history_start`, at most 30 days back.
#[must_use]
pub fn status_kernel(groups: &[Group], now: Timestamp, history_start: Timestamp) -> docs::Kernel {
    let mut ok: Vec<&Group> = groups.iter().filter(|g| g.valid()).collect();
    ok.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id)));
    let mut out = Vec::new();
    for g in ok.into_iter().take(STATUS_CAP) {
        if let (Ok(first_at), Ok(last_at)) = (
            Timestamp::from_second(g.first_at),
            Timestamp::from_second(g.last_at),
        ) {
            out.push(docs::KernelGroup {
                id: g.id.clone(),
                category: g.category,
                subject: g.subject.clone(),
                container_id: g.container_id.clone(),
                severity: severity(g),
                count: g.count,
                first_at,
                last_at,
                sample: g.sample.clone(),
            });
        }
    }
    let dropped = groups.len().saturating_sub(out.len());
    let floor = Timestamp::from_second(now.as_second().saturating_sub(KEEP_SECONDS)).unwrap_or(now);
    docs::Kernel {
        groups: out,
        dropped: u64::try_from(dropped).unwrap_or(u64::MAX),
        since: history_start.max(floor),
    }
}
#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::string_slice
    )]

    use super::*;
    use crate::docs::{decode, parse_time, Doc, Status};
    use crate::exec::Output;
    use crate::fakesys::FakeSys;
    use std::path::Path;

    use KernelCategory::{FsReadonly, IoError, MachineCheck, OomKill, Segfault};

    const DEBIAN_12: &str = include_str!("../tests/fixtures/kernel/debian-12.jsonl");
    const DEBIAN_13: &str = include_str!("../tests/fixtures/kernel/debian-13.jsonl");
    const UBUNTU_2404: &str = include_str!("../tests/fixtures/kernel/ubuntu-24.04.jsonl");
    const FEDORA_44: &str = include_str!("../tests/fixtures/kernel/fedora-44.jsonl");
    const NOISE: &str = include_str!("../tests/fixtures/kernel/noise.jsonl");
    const STATUS_VECTORS: &str = include_str!("../testdata/contract/status_vectors.json");

    const DOCKER: &str = "4f2c8e1a9b7d6c5e3f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d1e";
    const LIBPOD: &str = "9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9";
    const CRI: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

    fn t(s: &str) -> Timestamp {
        parse_time(s).unwrap()
    }

    fn events(jsonl: &str) -> Vec<Event> {
        let (ev, _) = parse_output(jsonl.as_bytes(), false, None);
        ev
    }

    fn event(at: Timestamp, msg: &str) -> Event {
        let us = u64::try_from(at.as_microsecond()).unwrap();
        Event {
            cursor: format!("s=0;i={us:x}"),
            realtime_us: us,
            priority: Some(3),
            message: msg.to_owned(),
        }
    }

    type Want = Option<(KernelCategory, &'static str, Option<&'static str>)>;

    fn check(file: &str, jsonl: &str, want: &[Want]) {
        let ev = events(jsonl);
        assert_eq!(ev.len(), want.len(), "{file}: line count");
        for (e, w) in ev.iter().zip(want) {
            let got = classify(&e.message);
            let got = got
                .as_ref()
                .map(|(c, s, id)| (*c, s.as_str(), id.as_ref().map(ContainerId::as_str)));
            assert_eq!(got, *w, "{file}: {}", e.message);
        }
    }

    #[test]
    fn classifier_variants() {
        check(
            "debian-12",
            DEBIAN_12,
            &[
                Some((IoError, "sda", None)),
                Some((IoError, "nvme0", None)),
                Some((FsReadonly, "sdb1", None)),
                Some((FsReadonly, "sdb1", None)),
                Some((MachineCheck, "mce", None)),
                Some((Segfault, "python3", None)),
                Some((OomKill, "postgres", Some(DOCKER))),
                Some((OomKill, "postgres", None)),
            ],
        );
        check(
            "debian-13",
            DEBIAN_13,
            &[
                Some((IoError, "ata3.00", None)),
                Some((IoError, "ata3.00", None)),
                Some((MachineCheck, "mc0", None)),
                Some((OomKill, "java", None)),
                Some((OomKill, "java", None)),
                Some((Segfault, "nginx", None)),
            ],
        );
        check(
            "ubuntu-24.04",
            UBUNTU_2404,
            &[
                Some((IoError, "nvme0n1", None)),
                Some((FsReadonly, "nvme0n1p2", None)),
                Some((MachineCheck, "CPU 3", None)),
                Some((Segfault, "Web Content", None)),
                Some((OomKill, "redis-server", Some(CRI))),
                Some((OomKill, "redis-server", None)),
            ],
        );
        check(
            "fedora-44",
            FEDORA_44,
            &[
                Some((IoError, "dm-0", None)),
                Some((IoError, "sdc", None)),
                Some((IoError, "nvme1", None)),
                Some((FsReadonly, "dm-2", None)),
                Some((FsReadonly, "dm-2", None)),
                Some((FsReadonly, "vda3", None)),
                Some((FsReadonly, "vda3", None)),
                Some((OomKill, "node", Some(LIBPOD))),
                Some((OomKill, "node", None)),
                Some((Segfault, "php-fpm", None)),
                Some((MachineCheck, "apei", None)),
                Some((MachineCheck, "mc1", None)),
            ],
        );
        // The brief's older forms (5.x kernels) still match.
        let old = classify(
            "blk_update_request: I/O error, dev sdb, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0",
        )
        .unwrap();
        assert_eq!((old.0, old.1.as_str()), (IoError, "sdb"));
        let fat = classify("FAT-fs (sdc1): Filesystem has been set read-only").unwrap();
        assert_eq!((fat.0, fat.1.as_str()), (FsReadonly, "sdc1"));
        let mce = classify("[Hardware Error]: Machine check events logged").unwrap();
        assert_eq!((mce.0, mce.1.as_str()), (MachineCheck, "mce"));
        // Every category has at least two distinct variants in the fixtures.
        let all: Vec<Event> = [DEBIAN_12, DEBIAN_13, UBUNTU_2404, FEDORA_44]
            .iter()
            .flat_map(|f| events(f))
            .collect();
        for cat in KernelCategory::ALL {
            let n = all
                .iter()
                .filter(|e| classify(&e.message).is_some_and(|c| c.0 == *cat))
                .count();
            assert!(n >= 2, "{cat:?}: {n}");
        }
    }

    #[test]
    fn oom_container_id_docker_and_podman() {
        let now = t("2026-04-30T00:00:00Z");
        let mut groups = Vec::new();
        let mut ev = events(DEBIAN_12);
        ev.extend(events(FEDORA_44));
        ev.extend(events(DEBIAN_13));
        merge(&mut groups, &ev, now);
        let ooms: Vec<&Group> = groups.iter().filter(|g| g.category == OomKill).collect();
        // The summary and its "Killed process" line are one kill.
        assert_eq!(ooms.len(), 3, "{ooms:#?}");
        let by = |s: &str| ooms.iter().find(|g| g.subject == s).unwrap();
        assert_eq!(by("postgres").container_id.as_deref(), Some(DOCKER));
        assert_eq!(by("postgres").count, 1);
        assert!(by("postgres")
            .sample
            .starts_with("Memory cgroup out of memory: Killed process 48211 (postgres)"));
        assert_eq!(by("node").container_id.as_deref(), Some(LIBPOD));
        assert_eq!(by("node").count, 1);
        assert_eq!(by("java").container_id, None);
        assert_eq!(by("java").count, 1);
        // The contract vectors' id for a Docker postgres OOM.
        let vec_id = "4f2c8e1a9b7d6c5e3f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d1e";
        assert_eq!(
            group_id(OomKill, "postgres", Some(vec_id)),
            "8119dd37facbddcb"
        );

        // Each engine's scope shape, and nothing else.
        let memcg = |m: &str| {
            classify(&format!(
                "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg={m},task_memcg={m},task=app,pid=7,uid=0"
            ))
            .and_then(|c| c.2)
            .map(|c| c.as_str().to_owned())
        };
        let id = "ab".repeat(32);
        for shape in [
            "docker-{}.scope",
            "libpod-{}.scope",
            "cri-containerd-{}.scope",
            "crio-{}.scope",
        ] {
            let m = format!("/system.slice/{}", shape.replace("{}", &id));
            assert_eq!(memcg(&m).as_deref(), Some(id.as_str()), "{shape}");
        }
        assert_eq!(
            memcg(&format!("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope/container")).as_deref(),
            Some(id.as_str())
        );
        assert_eq!(memcg("/system.slice/tomcat10.service"), None);
        assert_eq!(
            memcg(&format!("/system.slice/docker-{}.scope", &id[..62])),
            None
        );
        assert_eq!(
            memcg(&format!("/system.slice/docker-{}.scope", id.to_uppercase())),
            None
        );
        assert_eq!(memcg(&format!("/system.slice/lxc-{id}.scope")), None);
        assert_eq!(memcg(&format!("/system.slice/docker-{id}.scopex")), None);
        // A Killed line whose pid doesn't match the summary isn't paired.
        let mut g = Vec::new();
        let a = t("2026-04-29T00:00:00Z");
        merge(
            &mut g,
            &[
                event(a, &format!("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg=/d,task_memcg=/system.slice/docker-{id}.scope,task=app,pid=7,uid=0")),
                event(a, "Memory cgroup out of memory: Killed process 8 (app) total-vm:1kB"),
            ],
            now,
        );
        assert_eq!(g.len(), 2);
    }

    #[test]
    fn unknown_err_line_ignored() {
        let ev = events(NOISE);
        assert_eq!(ev.len(), 8);
        for e in &ev {
            assert_eq!(classify(&e.message), None, "{}", e.message);
        }
        let mut groups = Vec::new();
        merge(&mut groups, &ev, t("2026-04-30T00:00:00Z"));
        assert!(groups.is_empty());
        // Lines that aren't journal objects are skipped; the cursor still
        // follows the last entry read.
        let out = format!(
            "not json\n[1,2]\n{{\"MESSAGE\":\"I/O error, dev sda, sector 1 op\"}}\n{}\n\n{}\n",
            NOISE.lines().next().unwrap(),
            r#"{"__CURSOR":"s=1;i=9","__REALTIME_TIMESTAMP":"1776985700000000","PRIORITY":"3"}"#
        );
        let (ev, last) = parse_output(out.as_bytes(), false, None);
        assert_eq!(ev.len(), 1);
        assert_eq!(last, Some(("s=1;i=9".to_owned(), 1_776_985_700_000_000)));
    }

    #[test]
    fn merge_groups_repeats() {
        let start = t("2026-04-17T08:00:00Z");
        let ev: Vec<Event> = (0..12)
            .map(|i| {
                let at = start.checked_add(jiff::SignedDuration::from_hours(6 * i)).unwrap();
                event(
                    at,
                    &format!("nvme0n1: Read(0x2) @ LBA {}, 8 blocks, Unrecovered Read Error (sct 0x2 / sc 0x81) DNR", 409_600 + i),
                )
            })
            .collect();
        let now = t("2026-04-20T09:00:12Z");
        let mut groups = Vec::new();
        // In two runs: the count carries over.
        merge(&mut groups, &ev[..5], now);
        merge(&mut groups, &ev[5..], now);
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        assert_eq!(g.category, IoError);
        assert_eq!(g.subject, "nvme0n1");
        assert_eq!(g.count, 12);
        assert_eq!(g.first_at, start.as_second());
        assert_eq!(g.last_at, t("2026-04-20T02:00:00Z").as_second());
        assert_eq!(g.id, group_id(IoError, "nvme0n1", None));
        assert_eq!(severity(g), Severity::Warning);
        // The newest line is the sample.
        assert!(g.sample.contains("LBA 409611"), "{}", g.sample);
        // The contract vectors' ids.
        assert_eq!(group_id(IoError, "nvme0n1", None), "e1e373b5f9b22328");
        assert_eq!(group_id(FsReadonly, "sdb1", None), "19f221e0252821d2");
        assert_eq!(group_id(Segfault, "python3", None), "0892215970df3681");
        // Severities per category.
        let mut all = Vec::new();
        let mut ev = events(DEBIAN_12);
        ev.extend(events(FEDORA_44));
        merge(&mut all, &ev, t("2026-04-30T00:00:00Z"));
        for g in &all {
            let want = match g.category {
                FsReadonly | MachineCheck => Severity::Critical,
                IoError | OomKill => Severity::Warning,
                Segfault => Severity::Note,
            };
            assert_eq!(severity(g), want, "{}", g.subject);
        }
    }

    #[test]
    fn segfault_note_then_warning_at_5_in_24h() {
        let start = t("2026-04-20T00:00:00Z");
        let now = t("2026-04-22T00:00:00Z");
        let crash = |h: i64, who: &str| {
            event(
                start.checked_add(jiff::SignedDuration::from_hours(h)).unwrap(),
                &format!("{who}[4242]: segfault at 0 ip 00007f3a1b2c3d4e sp 00007ffd11223344 error 4 in libc.so.6[7f3a1b228000+155000] likely on CPU 2 (core 2, socket 0)"),
            )
        };
        let mut groups = Vec::new();
        merge(&mut groups, &[crash(0, "worker")], now);
        assert_eq!(severity(&groups[0]), Severity::Note);
        merge(
            &mut groups,
            &[crash(5, "worker"), crash(10, "worker"), crash(15, "worker")],
            now,
        );
        assert_eq!(groups[0].count, 4);
        assert_eq!(severity(&groups[0]), Severity::Note);
        // A fifth within 24 h of the first: warning, and it stays one.
        merge(&mut groups, &[crash(23, "worker")], now);
        assert_eq!(groups[0].count, 5);
        assert_eq!(severity(&groups[0]), Severity::Warning);
        merge(&mut groups, &[crash(47, "worker")], now);
        assert_eq!(severity(&groups[0]), Severity::Warning);
        // Five spread over five days: a note. Other processes don't count.
        let mut slow = Vec::new();
        let ev: Vec<Event> = (0..5).map(|d| crash(d * 25, "slow")).collect();
        merge(&mut slow, &ev, t("2026-04-26T00:00:00Z"));
        assert_eq!(slow.len(), 1);
        assert_eq!(slow[0].count, 5);
        assert_eq!(severity(&slow[0]), Severity::Note);
        let mut mixed = Vec::new();
        let ev: Vec<Event> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|w| crash(1, w))
            .collect();
        merge(&mut mixed, &ev, now);
        assert_eq!(mixed.len(), 5);
        assert!(mixed.iter().all(|g| severity(g) == Severity::Note));
        // Out of order inside one batch: sorted first.
        let mut ooo = Vec::new();
        let ev: Vec<Event> = [4, 3, 2, 1, 0].iter().map(|h| crash(*h, "ooo")).collect();
        merge(&mut ooo, &ev, now);
        assert_eq!(severity(&ooo[0]), Severity::Warning);
        assert_eq!(ooo[0].first_at, start.as_second());
    }

    #[test]
    fn groups_expire_after_30_days() {
        let at = t("2026-04-01T12:00:00Z");
        let mut groups = Vec::new();
        merge(
            &mut groups,
            &[event(at, "EXT4-fs (sdb1): Remounting filesystem read-only")],
            at,
        );
        assert_eq!(groups.len(), 1);
        // 30 days after last_at: still kept; a second later: gone.
        merge(&mut groups, &[], t("2026-05-01T12:00:00Z"));
        assert_eq!(groups.len(), 1);
        merge(&mut groups, &[], t("2026-05-01T12:00:01Z"));
        assert!(groups.is_empty());
        // A repeat moves last_at, so the group lives on.
        let mut g = Vec::new();
        merge(
            &mut g,
            &[event(at, "EXT4-fs (sdb1): Remounting filesystem read-only")],
            at,
        );
        let later = t("2026-04-25T00:00:00Z");
        merge(
            &mut g,
            &[event(
                later,
                "EXT4-fs (sdb1): Remounting filesystem read-only",
            )],
            later,
        );
        merge(&mut g, &[], t("2026-05-20T00:00:00Z"));
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].first_at, at.as_second());
        // An event already older than 30 days never makes a group.
        let mut old = Vec::new();
        merge(
            &mut old,
            &[event(at, "EXT4-fs (sdb1): Remounting filesystem read-only")],
            t("2026-06-01T00:00:00Z"),
        );
        assert!(old.is_empty());
    }

    fn many(n: i64, now: Timestamp) -> Vec<Group> {
        let base = t("2026-04-10T00:00:00Z");
        let ev: Vec<Event> = (0..n)
            .map(|i| {
                event(
                    base.checked_add(jiff::SignedDuration::from_secs(60 * i))
                        .unwrap(),
                    &format!(
                        "Buffer I/O error on dev dm-{i}, logical block {i}, lost async page write"
                    ),
                )
            })
            .collect();
        let mut groups = Vec::new();
        merge(&mut groups, &ev, now);
        groups
    }

    #[test]
    fn status_cap_50_newest_with_dropped() {
        let now = t("2026-04-20T09:00:12Z");
        let groups = many(60, now);
        assert_eq!(groups.len(), 60);
        let k = status_kernel(&groups, now, t("2026-01-01T00:00:00Z"));
        assert_eq!(k.groups.len(), 50);
        assert_eq!(k.dropped, 10);
        // Newest first; the ten oldest (dm-0 … dm-9) are the dropped ones.
        assert_eq!(k.groups[0].subject, "dm-59");
        assert_eq!(k.groups[49].subject, "dm-10");
        assert!(k.groups.windows(2).all(|w| w[0].last_at >= w[1].last_at));
        // since: at most 30 days back, else the history's start.
        assert_eq!(k.since, t("2026-03-21T09:00:12Z"));
        let k2 = status_kernel(&groups, now, t("2026-04-18T06:28:00Z"));
        assert_eq!(k2.since, t("2026-04-18T06:28:00Z"));

        // The status validator accepts it.
        let root: serde_json::Value = serde_json::from_str(STATUS_VECTORS).unwrap();
        let case = root["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["valid"] == true)
            .unwrap();
        let bytes = serde_json::to_vec(&case["doc"]).unwrap();
        let mut st: Status = decode(&bytes, now).unwrap();
        st.kernel = k;
        st.validate().unwrap();
        let out = st.to_bytes().unwrap();
        assert_eq!(decode::<Status>(&out, now).unwrap().kernel.groups.len(), 50);
        // Every fixture line's group validates too.
        let mut all = Vec::new();
        for f in [DEBIAN_12, DEBIAN_13, UBUNTU_2404, FEDORA_44] {
            merge(&mut all, &events(f), t("2026-04-30T00:00:00Z"));
        }
        st.kernel = status_kernel(&all, t("2026-04-30T00:00:00Z"), t("2026-04-01T00:00:00Z"));
        assert_eq!(st.kernel.dropped, 0);
        st.validate().unwrap();

        // The state keeps 500 at most, newest first.
        let state = many(520, now);
        assert_eq!(state.len(), STATE_CAP);
        assert_eq!(state[0].subject, "dm-519");
        assert_eq!(state[499].subject, "dm-20");
        // A group that breaks the bounds (a hand-edited state) is dropped.
        let mut bad = many(3, now);
        bad[0].subject = "x".repeat(65);
        bad[1].container_id = Some("XYZ".to_owned());
        let k = status_kernel(&bad, now, now);
        assert_eq!(k.groups.len(), 1);
        assert_eq!(k.dropped, 2);
        merge(&mut bad, &[], now);
        assert_eq!(bad.len(), 1);
    }

    #[test]
    fn sample_redacted() {
        let ev = events(DEBIAN_12);
        let mut groups = Vec::new();
        merge(&mut groups, &ev, t("2026-04-30T00:00:00Z"));
        let seg = groups.iter().find(|g| g.category == Segfault).unwrap();
        assert_eq!(
            seg.sample,
            "python3[51234]: segfault at 0 ip … sp … error 4 in libc.so.6[…+155000] likely on CPU 2 (core 2, socket 0)"
        );
        // A summary-only OOM keeps the container ids out of the sample.
        let mut g = Vec::new();
        merge(&mut g, &ev[6..7], t("2026-04-30T00:00:00Z"));
        assert!(!g[0].sample.contains(DOCKER), "{}", g[0].sample);
        assert_eq!(g[0].container_id.as_deref(), Some(DOCKER));
        // Long and non-ASCII lines: 200 characters, printable ASCII + '…'.
        let long = format!(
            "EXT4-fs error (device sdb1): é\u{1b}[0m {}",
            "a ".repeat(300)
        );
        let mut g = Vec::new();
        merge(
            &mut g,
            &[event(t("2026-04-29T00:00:00Z"), &long)],
            t("2026-04-30T00:00:00Z"),
        );
        assert_eq!(g[0].sample.chars().count(), 200);
        assert!(g[0]
            .sample
            .starts_with("EXT4-fs error (device sdb1): ??[0m a a"));
        assert!(g[0]
            .sample
            .chars()
            .all(|c| (' '..='~').contains(&c) || c == '…'));
        // A non-ASCII process name: '?' in the subject, never dropped.
        let c = classify("prozeß[12]: segfault at 0 ip 0 sp 0 error 4").unwrap();
        assert_eq!(c.1.as_str(), "proze?");
        let c = classify(&format!("{}[12]: segfault at 0", "p".repeat(80)));
        assert!(c.is_none() || c.unwrap().1.as_str().len() <= 64);
    }

    fn sys() -> FakeSys {
        FakeSys::new(Path::new("/nonexistent"), t("2026-04-30T00:00:00Z"))
    }

    fn argv(pos: &str) -> Vec<&str> {
        let mut v = BASE_ARGS.to_vec();
        v.push(pos);
        v
    }

    #[test]
    fn read_events_first_run_reads_24h_then_follows_the_cursor() {
        let s = sys();
        s.on(JOURNALCTL, &argv("--since=-24h"), Ok(Output::ok(DEBIAN_12)));
        let (ev, pos) = read_events(&s, &JournalPos::default()).unwrap();
        assert_eq!(ev.len(), 8);
        let last = events(DEBIAN_12).pop().unwrap();
        assert_eq!(pos.cursor.as_deref(), Some(last.cursor.as_str()));
        assert_eq!(pos.last_realtime_us, Some(last.realtime_us));
        let calls = s.calls();
        assert_eq!(calls[0].timeout, Duration::from_secs(30));
        assert_eq!(calls[0].out_cap, 4 * 1024 * 1024);
        assert!(calls[0].env_extra.is_empty());

        // The next run: --after-cursor; nothing new keeps the position.
        let after = format!("--after-cursor={}", last.cursor);
        s.on(JOURNALCTL, &argv(&after), Ok(Output::ok("")));
        let (ev, pos2) = read_events(&s, &pos).unwrap();
        assert!(ev.is_empty());
        assert_eq!(pos2, pos);
        assert_eq!(s.call_lines().len(), 2);
    }

    #[test]
    fn read_events_cursor_rules() {
        let s = sys();
        // A cursor that isn't one of ours never reaches argv.
        for bad in ["s=1;i=2 --since", "s=1\n", &"a".repeat(257), "", "s=1;i=é"] {
            let pos = JournalPos {
                cursor: Some(bad.to_owned()),
                last_realtime_us: None,
            };
            s.on(JOURNALCTL, &argv("--since=-24h"), Ok(Output::ok("")));
            let (_, out) = read_events(&s, &pos).unwrap();
            assert_eq!(out.cursor, None, "{bad:?}");
        }
        assert!(s.call_lines().iter().all(|l| l.ends_with("--since=-24h")));

        // A rejected cursor (rotated away): one retry from the last
        // event's second, events up to the last seen dropped.
        let s = sys();
        let ev = events(DEBIAN_13);
        let seen = &ev[2];
        let pos = JournalPos {
            cursor: Some(seen.cursor.clone()),
            last_realtime_us: Some(seen.realtime_us),
        };
        let after = format!("--after-cursor={}", seen.cursor);
        s.on(
            JOURNALCTL,
            &argv(&after),
            Ok(Output::failed(1, "Failed to seek to cursor")),
        );
        let since = format!("--since=@{}", seen.realtime_us / 1_000_000);
        s.on(JOURNALCTL, &argv(&since), Ok(Output::ok(DEBIAN_13)));
        let (got, out) = read_events(&s, &pos).unwrap();
        assert_eq!(got, ev[3..].to_vec());
        assert_eq!(out.cursor.as_deref(), Some(ev[5].cursor.as_str()));
        assert_eq!(s.call_lines().len(), 2);

        // The retry failing too, a timeout, a missing journalctl: errors.
        let s = sys();
        s.on(JOURNALCTL, &argv(&after), Ok(Output::failed(1, "")));
        s.on(JOURNALCTL, &argv(&since), Ok(Output::failed(1, "")));
        assert_eq!(read_events(&s, &pos), Err(KernelError::Failed(1)));
        let s = sys();
        s.on(JOURNALCTL, &argv(&after), Err(ExecError::Timeout));
        assert_eq!(
            read_events(&s, &pos),
            Err(KernelError::Exec(ExecError::Timeout))
        );
        assert_eq!(s.call_lines().len(), 1);
        let s = sys();
        assert_eq!(
            read_events(&s, &JournalPos::default()),
            Err(KernelError::Exec(ExecError::NotFound))
        );
        // Without a cursor but with a last time: from that second, deduped.
        let s = sys();
        s.on(JOURNALCTL, &argv(&since), Ok(Output::ok(DEBIAN_13)));
        let pos = JournalPos {
            cursor: None,
            last_realtime_us: Some(seen.realtime_us),
        };
        let (got, _) = read_events(&s, &pos).unwrap();
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn read_events_truncated_and_byte_messages() {
        let s = sys();
        let mut out = Output::ok(format!("{}{}", DEBIAN_12, &DEBIAN_13[..100]));
        out.truncated = true;
        s.on(JOURNALCTL, &argv("--since=-24h"), Ok(out));
        let (ev, pos) = read_events(&s, &JournalPos::default()).unwrap();
        // The cut line is dropped; the next run starts after the last whole one.
        assert_eq!(ev.len(), 8);
        assert_eq!(pos.cursor, Some(ev[7].cursor.clone()));

        // MESSAGE as a byte array (journald does that for non-UTF-8).
        let mut bytes: Vec<String> = b"app\xff[9]: segfault at 0 ip 0 sp 0 error 4"
            .iter()
            .map(u8::to_string)
            .collect();
        let line = format!(
            r#"{{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1776985600000000","PRIORITY":"6","MESSAGE":[{}]}}"#,
            bytes.join(",")
        );
        let (ev, _) = parse_output(line.as_bytes(), false, None);
        assert_eq!(ev.len(), 1);
        let c = classify(&ev[0].message).unwrap();
        assert_eq!((c.0, c.1.as_str()), (Segfault, "app?"));
        bytes.push("300".to_owned());
        let line = format!(
            r#"{{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1776985600000000","MESSAGE":[{}]}}"#,
            bytes.join(",")
        );
        assert!(parse_output(line.as_bytes(), false, None).0.is_empty());
    }
}
