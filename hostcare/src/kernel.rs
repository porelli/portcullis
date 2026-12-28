//! Kernel errors (contract §21.6 `kernel`): read the kernel's journal
//! entries since the last run, classify the known error lines, merge them
//! into groups.
//!
//! **Reading.** One `journalctl` call ([`read_events`]): the kernel
//! transport (`_TRANSPORT=kernel`, every boot the journal keeps, so the
//! errors logged just before a crash are read after it; `-k` would read
//! the current boot only), priorities 0–6 (`info`: the kernel prints
//! segfaults, the OOM summary with the container's cgroup, "Machine check
//! events logged" and EDAC CE lines below `err`), JSON with `MESSAGE`,
//! `PRIORITY`, `SYSLOG_FACILITY`, `_KERNEL_SUBSYSTEM` and `_KERNEL_DEVICE`
//! only (journalctl always adds `__CURSOR` and the timestamps), after our
//! cursor or, on the first run, the last 24 h. 30 s, 4 MiB: a longer answer
//! ends the call at the cap (`stop_at_cap`), is read up to its last whole
//! line and the next run goes on from there. Lines that aren't journal
//! objects are skipped.
//!
//! **Classifying.** [`classify`]: anchored byte regexes (no Unicode tables,
//! ruling C1), at least two kernel variants each (fixtures in
//! `tests/fixtures/kernel/`), each bound to the priority the kernel logs
//! it at, kernel facility only, and hardened against the text a process
//! controls (its comm, a file name, a cgroup name, a netfilter log
//! prefix; see the classifying section, with its residuals). OOM container
//! ids come only from this host's engine's own cgroup shape ([`Engine`]). A line no pattern knows is ignored, whatever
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
    "--output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,_KERNEL_SUBSYSTEM,_KERNEL_DEVICE",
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
    /// `SYSLOG_FACILITY` (0 for the kernel's own lines), when present.
    pub facility: Option<u8>,
    /// `_KERNEL_SUBSYSTEM` (dev_printk lines only), when present.
    pub subsystem: Option<String>,
    /// `_KERNEL_DEVICE` (dev_printk lines only), when present.
    pub device: Option<String>,
    /// `MESSAGE`'s bytes (a string's, or a byte array's as journald
    /// writes a non-UTF-8 one). Classified as bytes; decoded (lossily)
    /// only for the sample.
    pub message: Vec<u8>,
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
        .out_cap(OUT_CAP)
        .stop_at_cap();
    let out = sys.run(&cmd).map_err(KernelError::Exec)?;
    // Stopped at the cap (journalctl then dies of the signal or of EPIPE):
    // a partial success, read up to its last whole line.
    if out.success() || out.stdout_truncated {
        Ok((out.stdout, out.stdout_truncated))
    } else {
        Err(KernelError::Failed(out.status))
    }
}

/// Reads the kernel entries after `pos` (contract §21.12 "Every run" step 3; ruling
/// C17). A cursor that isn't one of ours is ignored. A cursor journalctl
/// refuses (rotated away) gets one retry from the last entry's second
/// (`--since=@<s>`, else the last 24 h), dropping the entries up to the
/// last one seen. Any other failure is an error and the caller keeps
/// `pos`. An answer longer than [`OUT_CAP`] ends the call there
/// ([`Cmd::stop_at_cap`]): the entries up to its last whole line count and
/// the next run goes on after them. Returns the events and the new
/// position.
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
        let Some((cursor, us, message, ev)) = parse_entry(line) else {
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
                message,
                ..ev
            });
        }
    }
    (events, last)
}

/// A parsed line: cursor, time, message, and the other fields in an
/// [`Event`] whose cursor, time and message are empty.
type Entry = (String, u64, Option<Vec<u8>>, Event);

/// One line: a journal object with a cursor of ours and a time, else
/// `None`. `MESSAGE` is a string or a byte array (anything else: none).
fn parse_entry(line: &[u8]) -> Option<Entry> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let o = v.as_object()?;
    let cursor = o.get("__CURSOR")?.as_str().filter(|c| valid_cursor(c))?;
    let us: u64 = o.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
    let small = |k: &str, max: u8| {
        o.get(k)
            .and_then(Value::as_str)
            .and_then(|p| p.parse::<u8>().ok())
            .filter(|p| *p <= max)
    };
    let text = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 64)
            .map(str::to_owned)
    };
    let ev = Event {
        cursor: String::new(),
        realtime_us: 0,
        priority: small("PRIORITY", 7),
        facility: small("SYSLOG_FACILITY", 23),
        subsystem: text("_KERNEL_SUBSYSTEM"),
        device: text("_KERNEL_DEVICE"),
        message: Vec::new(),
    };
    let message = match o.get("MESSAGE") {
        Some(Value::String(s)) => Some(s.clone().into_bytes()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect::<Option<Vec<u8>>>(),
        _ => None,
    };
    Some((cursor.to_owned(), us, message, ev))
}

// ---- classifying -----------------------------------------------------------------
//
// Who controls what (the security review of round 1): a process controls
// its comm (≤ 15 bytes), printed at the START of the segfault and `traps:`
// lines, and the faulting file's basename (≤ 255 bytes) at their END. A
// cgroup name is free text in any delegated tree (every user@.service).
// So, in this order:
// 1. the comm-led patterns are tried first, and a line with a comm-led
//    shape is a segfault or nothing;
// 2. every pattern has the priority the kernel logs it with (the source
//    line is next to each), and the entry must have `SYSLOG_FACILITY` 0 (a
//    write to /dev/kmsg from userspace can't set facility 0: kernel
//    `devkmsg_write` only takes a non-zero facility from the prefix);
// 3. the two dev_printk lines (nvme controller) need `_KERNEL_SUBSYSTEM`
//    `nvme`; the others are plain printk and carry none;
// 4. no `.*` before a fixed prefix of more than 16 bytes, so a comm can't
//    reach any later text; the OOM summary's markers must each be there
//    once;
// 5. a netfilter log line (its rule's prefix is free text at any level,
//    facility 0) is never classified, recognised only in its structural
//    position ([`NF_LOG`]) and only on the kernel's own text ([`Nf`],
//    ruling C21): the comm-led lines and the two OOM lines, exact to their
//    end, always win; ext4 errors are checked before their " comm ";
// 6. a container id only from this host's configured engine's exact memcg
//    path, the rootless one bound to the operator's uid ([`Engine`], ruling
//    C20);
// 7. the raw MESSAGE bytes are classified (`(?s-u)`: `.` takes any byte, a
//    newline too); lossy decoding is for the sample only.
//
// Residuals: a holder of CAP_NET_ADMIN in the host network namespace (or
// any, with `net.netfilter.nf_log_all_netns=1`) writes kernel lines with a
// chosen prefix. They carry netfilter's tail (rule 5), so the cost is
// noise, except where C21 lets process text win: a prefix shaped like a
// segfault / `traps:` line counts as one (a note), and one shaped like an
// ext4 error up to and including its " comm " field counts as that error
// (no structure tells it from a real line whose path holds the tail).
// Hiding is never possible: process text can't hide its own line. Another kernel source that prints
// user text at a line's start would need its own rule. The rootless
// operator's own processes can name any id in their own tree (they are the
// operator); the Hub maps ids to its instances.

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
    /// The OOM summary: subject 1, pid 2 (the memcg from the markers).
    OomSummary,
    /// "Killed process": pid 1, subject 2.
    OomKilled,
}

struct Pattern {
    category: KernelCategory,
    re: Regex,
    name: Name,
    /// The highest (numerically) syslog priority the kernel logs it at.
    max_priority: u8,
    /// The `_KERNEL_SUBSYSTEM` it must carry (dev_printk lines).
    subsystem: Option<&'static str>,
    /// Where a netfilter log line's shape refuses a match.
    nf: Nf,
}

/// Where [`NF_LOG`] is checked on a matched line (ruling C21).
#[derive(Clone, Copy)]
enum Nf {
    /// Never: a comm-led line, or one exact to its end (the OOM lines).
    Wins,
    /// The whole message (no process text in it).
    Line,
    /// The text before the first " comm " (ext4: the process's comm and
    /// path follow it).
    BeforeComm,
}

type Spec = (
    KernelCategory,
    &'static str,
    Name,
    u8,
    Option<&'static str>,
    Nf,
);

// Priorities: 0 emerg, 1 alert, 2 crit, 3 err, 4 warning, 6 info. Source
// references are to upstream Linux (6.1 – 6.18 unless noted).
const PATTERNS: &[Spec] = {
    use KernelCategory::{FsReadonly, IoError, MachineCheck, OomKill, Segfault};
    &[
        // Comm-led, first. arch/x86/mm/fault.c show_signal_msg(): loglvl =
        // KERN_INFO, KERN_EMERG for pid 1: "%s%s[%d]: segfault at %lx ip
        // %px sp %px error %lx".
        (
            Segfault,
            r"^(.{1,16}?)\[[0-9]+\]: segfault at [0-9a-f]+ ip ",
            Name::Group,
            6,
            None,
            Nf::Wins,
        ),
        // arch/x86/kernel/traps.c show_signal(): pr_info("%s[%d] %s%s
        // ip:%lx sp:%lx error:%lx"), pr_fmt "traps: ".
        (
            Segfault,
            r"^traps: (.{1,16}?)\[[0-9]+\] general protection fault ip:",
            Name::Group,
            6,
            None,
            Nf::Wins,
        ),
        // block/blk-mq.c blk_print_req_error(): printk_ratelimited(KERN_ERR
        // "%s error, dev %s, sector %llu op 0x%x:(%s) …"); 5.x:
        // blk_update_request(), KERN_ERR, "blk_update_request: " prefix.
        (
            IoError,
            r"^(?:blk_update_request: )?(?:I/O|critical medium|critical target|critical nexus|critical space allocation|recoverable transport|timeout|protection) error, dev ([^ ,]+), sector [0-9]+ op 0x[0-9a-f]+:",
            Name::Group,
            3,
            None,
            Nf::Line,
        ),
        // fs/buffer.c buffer_io_error(): printk_ratelimited(KERN_ERR
        // "Buffer I/O error on dev %pg, logical block %llu%s").
        (
            IoError,
            r"^Buffer I/O error on dev ([^ ,]+), logical block [0-9]+",
            Name::Group,
            3,
            None,
            Nf::Line,
        ),
        // drivers/nvme/host/core.c nvme_log_error(): pr_err_ratelimited("%s:
        // %s(0x%x) @ LBA %llu, %u blocks, %s (sct 0x%x / sc 0x%x) %s%s").
        (
            IoError,
            r"^(nvme[0-9]+n[0-9]+): [A-Za-z ]+\(0x[0-9a-f]+\) @ LBA [0-9]+, [0-9]+ blocks, [^(]+ \(sct 0x[0-9a-f]+ / sc 0x[0-9a-f]+\)",
            Name::Group,
            3,
            None,
            Nf::Line,
        ),
        // drivers/nvme/host/pci.c nvme_timeout(): dev_warn(dev->ctrl.device,
        // "I/O %d QID %d timeout, aborting") (6.1), later "I/O tag %d (%04x)
        // opcode %#x (%s) QID %d timeout, …" (`%#x` of 0 is "0": Flush).
        // dev_printk: _KERNEL_SUBSYSTEM
        // = the nvme class.
        (
            IoError,
            r"^nvme (nvme[0-9]+): I/O (?:tag [0-9]+ \([0-9a-f]{4}\) opcode (?:0|0x[0-9a-f]+) \([A-Za-z ]+\) |[0-9]+ )QID [0-9]+ timeout, ",
            Name::Group,
            4,
            Some("nvme"),
            Nf::Line,
        ),
        // drivers/nvme/host/pci.c nvme_timeout(): dev_warn(…, "controller is
        // down; will reset: CSTS=0x%x, PCI_STATUS=0x%hx").
        (
            IoError,
            r"^nvme (nvme[0-9]+): controller is down; will reset: CSTS=0x",
            Name::Group,
            4,
            Some("nvme"),
            Nf::Line,
        ),
        // drivers/ata/libata-eh.c ata_eh_link_report(): ata_dev_err() /
        // ata_link_err() "exception Emask 0x%x SAct 0x%x SErr 0x%x action
        // 0x%x" and ata_dev_err(qc->dev, "failed command: %s"); the
        // ata_*_printk macros are pr_err() (include/linux/libata.h), not
        // dev_printk.
        (
            IoError,
            r"^(ata[0-9]+(?:\.[0-9]+)?): (?:failed command: [A-Z]|exception Emask 0x[0-9a-f]+ SAct )",
            Name::Group,
            3,
            None,
            Nf::Line,
        ),
        // fs/ext4/super.c ext4_handle_error(): ext4_msg(sb, KERN_CRIT,
        // "Remounting filesystem read-only").
        (
            FsReadonly,
            r"^EXT4-fs \(([^ )]+)\): Remounting filesystem read-only$",
            Name::Group,
            2,
            None,
            Nf::Line,
        ),
        // fs/ext4/super.c __ext4_error(): printk(KERN_CRIT "EXT4-fs error
        // (device %s): %s:%d: comm %s: %pV"); __ext4_error_inode() /
        // __ext4_error_file() add "inode #%lu: [block %llu: ]" before the
        // comm and "path %pd: " after it: the process's text starts at
        // " comm ".
        (
            FsReadonly,
            r"^EXT4-fs error \(device ([^ )]+)\): [a-z0-9_]+:[0-9]+: ",
            Name::Group,
            2,
            None,
            Nf::BeforeComm,
        ),
        // fs/xfs/xfs_error.c xfs_corruption_error() / xfs_verifier_error():
        // xfs_alert(mp, "Corruption detected. Unmount and run xfs_repair").
        (
            FsReadonly,
            r"^XFS \(([^ )]+)\): Corruption detected\. Unmount and run xfs_repair$",
            Name::Group,
            1,
            None,
            Nf::Line,
        ),
        // fs/xfs/xfs_fsops.c xfs_do_force_shutdown(): xfs_alert_tag(mp, tag,
        // "%s (0x%x) detected at %pS (%s:%d).  Shutting down filesystem."),
        // `why` from its fixed list; "Error" / "error" both accepted (the
        // strings' case has changed between releases).
        (
            FsReadonly,
            r"^XFS \(([^ )]+)\): (?:Log I/O [Ee]rror|Metadata I/O [Ee]rror|I/O [Ee]rror|Corruption of in-memory data|Corruption of on-disk metadata|Metadata corruption detected|Block device removal) \(0x[0-9a-f]+\) detected at [!-~]+(?: \[[a-z0-9_]+\])? \([!-~]+:[0-9]+\)\.  Shutting down filesystem\.$",
            Name::Group,
            1,
            None,
            Nf::Line,
        ),
        // fs/btrfs/messages.c __btrfs_handle_fs_error(): pr_crit("BTRFS:
        // error (device %s%s) in %s:%d: errno=%d %s") (6.x adds ": state
        // …").
        (
            FsReadonly,
            r"^BTRFS: error \(device ([^ :)]+)(?:: state [A-Za-z]+)?\) in [a-z0-9_]+:[0-9]+: errno=-?[0-9]+ ",
            Name::Group,
            2,
            None,
            Nf::Line,
        ),
        // The same function: btrfs_info(fs_info, "forced readonly").
        (
            FsReadonly,
            r"^BTRFS info \(device ([^ :)]+)(?:: state [A-Za-z]+)?\): forced readonly$",
            Name::Group,
            6,
            None,
            Nf::Line,
        ),
        // fs/fat/misc.c __fat_fs_error(): fat_msg(sb, KERN_ERR, "Filesystem
        // has been set read-only") (FAT, exFAT's "exFAT-fs").
        (
            FsReadonly,
            r"^[A-Za-z0-9]+-fs \(([^ )]+)\): Filesystem has been set read-only$",
            Name::Group,
            3,
            None,
            Nf::Line,
        ),
        // mm/oom_kill.c dump_oom_victim(): pr_info("oom-kill:constraint=%s,
        // nodemask=%*pbl", …), kernel/cgroup/cpuset.c
        // cpuset_print_current_mems_allowed() (CONFIG_CPUSETS) pr_cont
        // ",cpuset=%s,mems_allowed=%*pbl", mm/memcontrol.c
        // mem_cgroup_print_oom_context() [",oom_memcg=<path>" |
        // ",global_oom"] ",task_memcg=<path>", then ",task=%s,pid=%d,uid=%d".
        // Exact to the end, so it wins over the netfilter check (ruling
        // C21). The memcg comes from [`oom_memcg`].
        (
            OomKill,
            r"^oom-kill:constraint=CONSTRAINT_[A-Z_]+,nodemask=(?:\(null\)|[0-9,-]*)(?:,cpuset=.*,mems_allowed=[0-9,-]*)?,(?:oom_memcg=/.*|global_oom),task_memcg=/.*,task=(.{1,16}),pid=([0-9]+),uid=-?[0-9]+$",
            Name::OomSummary,
            6,
            None,
            Nf::Wins,
        ),
        // mm/oom_kill.c __oom_kill_process(): pr_err("%s: Killed process %d
        // (%s) total-vm:%lukB, anon-rss:%lukB, file-rss:%lukB,
        // shmem-rss:%lukB, UID:%u pgtables:%lukB oom_score_adj:%hd"),
        // message "Out of memory" / "Memory cgroup out of memory" (no
        // pgtables before 5.10). Exact to the end, so it wins over the
        // netfilter check (ruling C21).
        (
            OomKill,
            r"^(?:Memory cgroup out of memory|Out of memory(?: \(oom_kill_allocating_task\))?): Killed process ([0-9]+) \((.{1,16})\) total-vm:[0-9]+kB, anon-rss:[0-9]+kB, file-rss:[0-9]+kB, shmem-rss:[0-9]+kB, UID:[0-9]+(?: pgtables:[0-9]+kB)? oom_score_adj:-?[0-9]+$",
            Name::OomKilled,
            3,
            None,
            Nf::Wins,
        ),
        // arch/x86/kernel/cpu/mce/core.c __print_mce(): pr_emerg(HW_ERR "CPU
        // %d: Machine Check%s: %Lx Bank %d: %016Lx"), pr_fmt "mce: ".
        (
            MachineCheck,
            r"^mce: \[Hardware Error\]: CPU ([0-9]+): Machine Check(?: Exception)?: [0-9a-f]+ Bank [0-9]+: [0-9a-f]{16}$",
            Name::Cpu,
            0,
            None,
            Nf::Line,
        ),
        // The same file, mce_notify_irq(): pr_info(HW_ERR "Machine check
        // events logged").
        (
            MachineCheck,
            r"^(?:mce: )?\[Hardware Error\]: Machine check events logged$",
            Name::Fixed("mce"),
            6,
            None,
            Nf::Line,
        ),
        // drivers/edac/edac_mc.c edac_raw_mc_handle_error(): edac_mc_printk(
        // mci, KERN_WARNING, "%d CE %s%son %s (…)") and KERN_EMERG for UE;
        // edac_mc_printk is printk(level "EDAC MC%d: " …) (edac_mc.h). The
        // message may be empty ("1 CE on …"), the label may hold spaces
        // ("DIMM A1").
        (
            MachineCheck,
            r"^EDAC (MC[0-9]+): [0-9]+ (?:CE|UE) (?:[A-Za-z][^\[\n]* )?on [^\n(\[]+ \([^\n]*\)$",
            Name::Lower,
            4,
            None,
            Nf::Line,
        ),
        // drivers/acpi/apei/ghes.c __ghes_print_estatus(): "%s{%u}" HW_ERR
        // "Hardware error from APEI Generic Hardware Error Source: %d" at
        // KERN_WARNING (corrected) or KERN_ERR.
        (
            MachineCheck,
            r"^\{[0-9]+\}\[Hardware Error\]: Hardware error from APEI Generic Hardware Error Source: [0-9]+$",
            Name::Fixed("apei"),
            4,
            None,
            Nf::Line,
        ),
    ]
};

/// A comm-led line (a segfault / `traps:` shape): whatever follows is
/// the process's own text.
const COMM_LED: &str = r"^(?:traps: )?.{1,16}\[[0-9]+\]:? ";

/// A netfilter log line, in its structural position only (ruling C21):
/// the rule's prefix (nftables / xt_LOG: `NF_LOG_PREFIXLEN` 128 with the
/// NUL, so ≤ 127 bytes; ebt_log ≤ 29), any level, facility 0, then what
/// the kernel prints next. net/netfilter/nf_log_syslog.c
/// nf_log_dump_packet_common(): "%c%sIN=%s OUT=%s " (interface names ≤ 15
/// bytes, no space), with bridge netfilter "PHYSIN=%s " / "PHYSOUT=%s ";
/// dump_mac_header(): "MACSRC=%pM MACDST=%pM " [nf_log_dump_vlan()
/// "VPROTO=%04x VID=%u "] "MACPROTO=%04x " or "MAC=" + ':'-joined hex +
/// " "; dump_ipv6_mac_header()'s "TUNNEL=%pI4->%pI4 "; then
/// dump_ipv4_packet() / dump_ipv6_packet() "SRC=%pI4|%pI6 DST=… " and
/// "LEN=", dump_arp_packet() "ARP HTYPE=", "TRUNCATED" for a short header,
/// or nothing (nf_log_unknown_packet() ends after the MAC). ebt_log.c
/// ebt_log_packet(): "%c%s IN=%s OUT=%s MAC source = %pM …". A comm (≤ 15
/// bytes) can't hold any of those tails but the bare end of line, and is
/// never checked: [`Nf`].
const NF_LOG: &str = r"^.{0,127}?IN=[^ ]{0,15} OUT=[^ ]{0,15}(?: |$)(?:PHYSIN=[^ ]{0,15} )?(?:PHYSOUT=[^ ]{0,15} )?(?:(?:MACSRC=[0-9a-f:]{17} MACDST=[0-9a-f:]{17} (?:VPROTO=[0-9a-f]{4} VID=[0-9]+ )?MACPROTO=[0-9a-f]{4}|MAC=[0-9a-f:]*)(?: |$))?(?:TUNNEL=[0-9.]+->[0-9.]+ )?(?:SRC=[0-9a-f.:]+ DST=[0-9a-f.:]+ LEN=|ARP HTYPE=|TRUNCATED|MAC source = |$)";

struct Compiled {
    patterns: Vec<Pattern>,
    comm_led: Regex,
    nf_log: Regex,
    docker: Regex,
    podman: Regex,
    kubernetes: Regex,
}

/// Whose container ids this host's OOM lines may name (ruling C20): only
/// the configured engine's own `task_memcg` shape, so an id never comes
/// from a cgroup tree another user controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// No container ids (no engine, or rootless Podman without an
    /// operator).
    None,
    /// Docker (systemd cgroup driver): `/system.slice/docker-<id>.scope`.
    Docker,
    /// Rootless Podman as the operator `uid`:
    /// `/user.slice/user-<uid>.slice/user@<uid>.service/user.slice/libpod-<id>.scope[/container]`.
    Podman {
        /// `config.operator.uid`.
        uid: u32,
    },
    /// Kubernetes (systemd driver): the kubepods `cri-containerd-` /
    /// `crio-` scopes.
    Kubernetes,
}

impl Engine {
    /// The engine of a §21.2 config: its `runtime`, Podman bound to the
    /// operator's uid (none without an operator).
    #[must_use]
    pub fn from_config(c: &docs::Config) -> Engine {
        match c.runtime {
            docs::Runtime::Docker => Engine::Docker,
            docs::Runtime::Podman => c
                .operator
                .as_ref()
                .map_or(Engine::None, |o| Engine::Podman { uid: o.uid }),
            docs::Runtime::Kubernetes => Engine::Kubernetes,
        }
    }
}

/// The engines' exact `task_memcg` paths (systemd cgroup driver), capture
/// 1 the id (rootless Podman: 1 and 2 the user, 3 the id). Nothing nested,
/// no other parent.
const MEMCG_DOCKER: &str = r"^/system\.slice/docker-([0-9a-f]{64})\.scope$";
const MEMCG_PODMAN: &str = r"^/user\.slice/user-([0-9]+)\.slice/user@([0-9]+)\.service/user\.slice/libpod-([0-9a-f]{64})\.scope(?:/container)?$";
const MEMCG_KUBERNETES: &str = r"^/kubepods\.slice/(?:kubepods-(?:burstable|besteffort)\.slice/)?kubepods-(?:(?:burstable|besteffort)-)?pod[0-9a-f_]{36}\.slice/(?:cri-containerd|crio)-([0-9a-f]{64})\.scope$";

/// The compiled patterns; `None` if one doesn't compile (a test holds
/// that they do), which classifies nothing.
fn compiled() -> Option<&'static Compiled> {
    static P: OnceLock<Option<Compiled>> = OnceLock::new();
    P.get_or_init(|| {
        // Bytes, no Unicode classes (C1), `.` matches a newline too (a
        // comm may hold one).
        let re = |s: &str| Regex::new(&format!("(?s-u){s}")).ok();
        let patterns = PATTERNS
            .iter()
            .map(|(category, s, name, max_priority, subsystem, nf)| {
                re(s).map(|re| Pattern {
                    category: *category,
                    re,
                    name: *name,
                    max_priority: *max_priority,
                    subsystem: *subsystem,
                    nf: *nf,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Compiled {
            patterns,
            comm_led: re(COMM_LED)?,
            nf_log: re(NF_LOG)?,
            docker: re(MEMCG_DOCKER)?,
            podman: re(MEMCG_PODMAN)?,
            kubernetes: re(MEMCG_KUBERNETES)?,
        })
    })
    .as_ref()
}

/// A dev_printk `_KERNEL_DEVICE` for a character device: `c<major>:<minor>`
/// (systemd's journal-fields(7); the nvme controller is `/dev/nvmeN`).
fn char_device(d: &str) -> bool {
    d.strip_prefix('c')
        .and_then(|r| r.split_once(':'))
        .is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        })
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// An OOM summary's `task_memcg`: the text between its `,task_memcg=` and
/// `,task=` markers, each present exactly once (a cgroup or comm that
/// repeats one makes the line ambiguous: no memcg).
fn oom_memcg(line: &[u8]) -> Option<&[u8]> {
    const MEMCG_KEY: &[u8] = b",task_memcg=";
    const TASK_KEY: &[u8] = b",task=";
    if count(line, MEMCG_KEY) != 1 || count(line, TASK_KEY) != 1 {
        return None;
    }
    let start = find(line, MEMCG_KEY)?.checked_add(MEMCG_KEY.len())?;
    let end = find(line, TASK_KEY)?;
    line.get(start..end)
}

fn text(m: Option<regex::bytes::Match<'_>>) -> Option<&str> {
    std::str::from_utf8(m?.as_bytes()).ok()
}

/// The container id of a `task_memcg`: the configured engine's exact path
/// only (ruling C20). hostcare never asks an engine.
fn container_of(c: &Compiled, engine: Engine, memcg: &[u8]) -> Option<ContainerId> {
    let id = match engine {
        Engine::None => return None,
        Engine::Docker => text(c.docker.captures(memcg)?.get(1))?,
        Engine::Kubernetes => text(c.kubernetes.captures(memcg)?.get(1))?,
        Engine::Podman { uid } => {
            let caps = c.podman.captures(memcg)?;
            // Both the slice and the user manager are the operator's (as
            // written: no leading zeros).
            let uid = uid.to_string();
            if text(caps.get(1))? != uid || text(caps.get(2))? != uid {
                return None;
            }
            text(caps.get(3))?
        }
    };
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

/// The text before the first " comm " (all of it without one).
fn before_comm(b: &[u8]) -> &[u8] {
    b.windows(6)
        .position(|w| w == b" comm ")
        .and_then(|i| b.get(..i))
        .unwrap_or(b)
}

fn classify_hit(ev: &Event, engine: Engine) -> Option<Hit> {
    let c = compiled()?;
    // Kernel entries only (facility 0), with a priority.
    if ev.facility != Some(0) {
        return None;
    }
    let priority = ev.priority?;
    let bytes = ev.message.as_slice();
    let comm_led = c.comm_led.is_match(bytes);
    for p in &c.patterns {
        if comm_led && p.category != KernelCategory::Segfault {
            // A comm-led line is a segfault or nothing.
            return None;
        }
        if priority > p.max_priority {
            continue;
        }
        if p.subsystem.is_some()
            && (ev.subsystem.as_deref() != p.subsystem
                || !ev.device.as_deref().is_some_and(char_device))
        {
            continue;
        }
        let Some(caps) = p.re.captures(bytes) else {
            continue;
        };
        // A netfilter log line shaped like this one (ruling C21), checked
        // only on the kernel's own text.
        let kernel_text = match p.nf {
            Nf::Wins => None,
            Nf::Line => Some(bytes),
            Nf::BeforeComm => Some(before_comm(bytes)),
        };
        if kernel_text.is_some_and(|t| c.nf_log.is_match(t)) {
            return None;
        }
        let one = || caps.get(1).map(|m| m.as_bytes());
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
                Subject::from_bytes(one()?),
                oom_memcg(bytes).and_then(|m| container_of(c, engine, m)),
                Some(OomLine::Summary(pid(caps.get(2))?)),
            ),
            Name::OomKilled => (
                Subject::from_bytes(caps.get(2)?.as_bytes()),
                None,
                Some(OomLine::Killed(pid(caps.get(1))?)),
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

/// A kernel entry's category, subject and (OOM kills) container id, or
/// `None` for an entry no pattern knows: the message's shape, the
/// priority the kernel logs that line with, `SYSLOG_FACILITY` 0 and, for
/// the nvme controller lines, `_KERNEL_SUBSYSTEM` `nvme`; never a
/// netfilter log line (in its structural position, on the kernel's own
/// text: ruling C21). The container id only from `engine`'s own cgroup
/// shape.
#[must_use]
pub fn classify(
    ev: &Event,
    engine: Engine,
) -> Option<(KernelCategory, Subject, Option<ContainerId>)> {
    classify_hit(ev, engine).map(|h| (h.category, h.subject, h.container))
}

// ---- merging ---------------------------------------------------------------------

fn seconds(us: u64) -> i64 {
    i64::try_from(us.checked_div(1_000_000).unwrap_or(0)).unwrap_or(i64::MAX)
}

fn add(groups: &mut Vec<Group>, hit: Hit, at: i64, message: &[u8]) {
    let container = hit.container.as_ref().map(|c| c.as_str().to_owned());
    let id = group_id(hit.category, hit.subject.as_str(), container.as_deref());
    let sample = docs::redact_sample(&String::from_utf8_lossy(message));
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
/// Container ids only from `engine`'s own cgroup shape ([`Engine`]).
pub fn merge(groups: &mut Vec<Group>, events: &[Event], now: Timestamp, engine: Engine) {
    let cutoff = now.as_second().saturating_sub(KEEP_SECONDS);
    // A time past `now` (a clock that went back) counts as `now`.
    let at = |e: &Event| seconds(e.realtime_us).min(now.as_second());
    groups.retain(Group::valid);
    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by_key(|e| e.realtime_us);
    let mut pending: Option<(u64, Hit, &Event)> = None;
    for e in sorted {
        let Some(mut hit) = classify_hit(e, engine) else {
            continue;
        };
        match hit.oom {
            Some(OomLine::Summary(p)) => {
                if let Some((_, h, pe)) = pending.take() {
                    add(groups, h, at(pe), &pe.message);
                }
                pending = Some((p, hit, e));
                continue;
            }
            Some(OomLine::Killed(p)) => {
                if let Some((sp, h, pe)) = pending.take() {
                    if sp == p && h.subject == hit.subject {
                        hit.container = h.container;
                    } else {
                        add(groups, h, at(pe), &pe.message);
                    }
                }
            }
            None => {}
        }
        add(groups, hit, at(e), &e.message);
    }
    if let Some((_, h, pe)) = pending {
        add(groups, h, at(pe), &pe.message);
    }
    groups.retain(|g| g.last_at >= cutoff);
    groups.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id)));
    groups.truncate(STATE_CAP);
}

/// The status's `kernel` (§21.6): the [`STATUS_CAP`] newest valid groups
/// (newest `last_at` first), the others counted in `dropped` (past the cap
/// or failing [`Group::valid`], e.g. a damaged state); `since` =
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

    /// The fixtures' rootless operator.
    const PODMAN: Engine = Engine::Podman { uid: 1000 };

    // The tests that don't care about the engine: a Docker host.
    fn classify(ev: &Event) -> Option<(KernelCategory, Subject, Option<ContainerId>)> {
        super::classify(ev, Engine::Docker)
    }

    fn merge(groups: &mut Vec<Group>, events: &[Event], now: Timestamp) {
        super::merge(groups, events, now, Engine::Docker);
    }

    fn text_of(e: &Event) -> String {
        String::from_utf8_lossy(&e.message).into_owned()
    }

    fn events(jsonl: &str) -> Vec<Event> {
        let (ev, _) = parse_output(jsonl.as_bytes(), false, None);
        ev
    }

    /// A kernel entry at `at`, priority 0 (passes every pattern's bound).
    fn event(at: Timestamp, msg: &str) -> Event {
        event_p(at, 0, msg)
    }

    fn event_p(at: Timestamp, priority: u8, msg: &str) -> Event {
        let us = u64::try_from(at.as_microsecond()).unwrap();
        Event {
            cursor: format!("s=0;i={us:x}"),
            realtime_us: us,
            priority: Some(priority),
            facility: Some(0),
            subsystem: None,
            device: None,
            message: msg.as_bytes().to_vec(),
        }
    }

    /// A kernel entry at a fixed time with this priority.
    fn line(priority: u8, msg: &str) -> Event {
        event_p(t("2026-04-29T00:00:00Z"), priority, msg)
    }

    type Want = Option<(KernelCategory, &'static str, Option<&'static str>)>;

    fn check(file: &str, jsonl: &str, engine: Engine, want: &[Want]) {
        let ev = events(jsonl);
        assert_eq!(ev.len(), want.len(), "{file}: line count");
        for (e, w) in ev.iter().zip(want) {
            let got = super::classify(e, engine);
            let got = got
                .as_ref()
                .map(|(c, s, id)| (*c, s.as_str(), id.as_ref().map(ContainerId::as_str)));
            assert_eq!(got, *w, "{file}: {}", text_of(e));
        }
    }

    #[test]
    fn classifier_variants() {
        check(
            "debian-12",
            DEBIAN_12,
            Engine::Docker,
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
            Engine::Docker,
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
            Engine::Kubernetes,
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
            PODMAN,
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
                Some((IoError, "nvme1", None)),
                Some((MachineCheck, "mc0", None)),
                Some((FsReadonly, "dm-3", None)),
            ],
        );
        // The brief's older forms (5.x kernels) still match.
        let old = classify(&line(
            3,
            "blk_update_request: I/O error, dev sdb, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0",
        ))
        .unwrap();
        assert_eq!((old.0, old.1.as_str()), (IoError, "sdb"));
        let fat = classify(&line(3, "FAT-fs (sdc1): Filesystem has been set read-only")).unwrap();
        assert_eq!((fat.0, fat.1.as_str()), (FsReadonly, "sdc1"));
        let mce = classify(&line(6, "[Hardware Error]: Machine check events logged")).unwrap();
        assert_eq!((mce.0, mce.1.as_str()), (MachineCheck, "mce"));
        // Every category has at least two distinct variants in the fixtures.
        let all: Vec<Event> = [DEBIAN_12, DEBIAN_13, UBUNTU_2404, FEDORA_44]
            .iter()
            .flat_map(|f| events(f))
            .collect();
        for cat in KernelCategory::ALL {
            let n = all
                .iter()
                .filter(|e| classify(e).is_some_and(|c| c.0 == *cat))
                .count();
            assert!(n >= 2, "{cat:?}: {n}");
        }
    }

    #[test]
    fn oom_container_id_docker_and_podman() {
        let now = t("2026-04-30T00:00:00Z");
        let mut groups = Vec::new();
        super::merge(&mut groups, &events(DEBIAN_12), now, Engine::Docker);
        super::merge(&mut groups, &events(FEDORA_44), now, PODMAN);
        super::merge(&mut groups, &events(DEBIAN_13), now, Engine::Docker);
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
        // A Killed line whose pid doesn't match the summary isn't paired.
        let id = "ab".repeat(32);
        let mut g = Vec::new();
        let a = t("2026-04-29T00:00:00Z");
        merge(
            &mut g,
            &[
                event(a, &format!("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg=/d,task_memcg=/system.slice/docker-{id}.scope,task=app,pid=7,uid=0")),
                event(a, &killed("Memory cgroup out of memory", 8, "app")),
            ],
            now,
        );
        assert_eq!(g.len(), 2);
    }

    /// The container id an OOM summary with this `task_memcg` gets on a
    /// host running `engine`.
    fn memcg_id(engine: Engine, m: &str) -> Option<String> {
        let ev = line(6, &format!(
            "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg={m},task_memcg={m},task=app,pid=7,uid=0"
        ));
        // (A memcg without its leading '/' isn't a summary at all.)
        let (cat, _, id) = super::classify(&ev, engine)?;
        assert_eq!(cat, OomKill, "{m}");
        id.map(|c| c.as_str().to_owned())
    }

    #[test]
    fn container_id_only_from_this_hosts_engine() {
        let id = "ab".repeat(32);
        let pod = "kubepods-burstable-pod0e1f2a3b_4c5d_6e7f_8091_a2b3c4d5e6f7.slice";
        let docker = format!("/system.slice/docker-{id}.scope");
        let rootless = |u1: u32, u2: u32, tail: &str| {
            format!(
                "/user.slice/user-{u1}.slice/user@{u2}.service/user.slice/libpod-{id}.scope{tail}"
            )
        };
        let rootful = format!("/machine.slice/libpod-{id}.scope");
        let cri =
            format!("/kubepods.slice/kubepods-burstable.slice/{pod}/cri-containerd-{id}.scope");
        let crio = format!("/kubepods.slice/kubepods-burstable.slice/{pod}/crio-{id}.scope");
        let crio_guaranteed = format!(
            "/kubepods.slice/kubepods-pod0e1f2a3b_4c5d_6e7f_8091_a2b3c4d5e6f7.slice/crio-{id}.scope"
        );
        let want = Some(id.clone());
        // Each engine's own shape.
        assert_eq!(memcg_id(Engine::Docker, &docker), want);
        assert_eq!(memcg_id(PODMAN, &rootless(1000, 1000, "")), want);
        assert_eq!(memcg_id(PODMAN, &rootless(1000, 1000, "/container")), want);
        for m in [&cri, &crio, &crio_guaranteed] {
            assert_eq!(memcg_id(Engine::Kubernetes, m), want, "{m}");
        }
        // Another user's slice, the uids unequal, the operator's uid in
        // one position only, leading zeros: no id.
        for m in [
            rootless(1001, 1001, ""),
            rootless(1000, 1001, ""),
            rootless(1001, 1000, ""),
            format!("/user.slice/user-01000.slice/user@01000.service/user.slice/libpod-{id}.scope"),
        ] {
            assert_eq!(memcg_id(PODMAN, &m), None, "{m}");
        }
        // Another engine's shape on this host: no id.
        for m in [&rootless(1000, 1000, ""), &rootful, &cri, &crio] {
            assert_eq!(memcg_id(Engine::Docker, m), None, "docker host {m}");
        }
        for m in [&docker, &rootful, &cri, &crio] {
            assert_eq!(memcg_id(PODMAN, m), None, "podman host {m}");
        }
        for m in [&docker, &rootless(1000, 1000, ""), &rootful] {
            assert_eq!(memcg_id(Engine::Kubernetes, m), None, "kubernetes host {m}");
        }
        for m in [&docker, &rootless(1000, 1000, ""), &cri] {
            assert_eq!(memcg_id(Engine::None, m), None, "no engine {m}");
        }
        // Nothing nested, no other parent, a leading slash, the exact name.
        for m in [
            format!("system.slice/docker-{id}.scope"),
            format!("docker-{id}.scope"),
            format!("/user.slice/user-1000.slice/user@1000.service/app.slice/docker-{id}.scope"),
            format!(
                "/system.slice/docker-{}.scope/docker-{id}.scope",
                "cd".repeat(32)
            ),
            format!("/system.slice/docker-{}.scope", &id[..62]),
            format!("/system.slice/docker-{}.scope", id.to_uppercase()),
            format!("/system.slice/docker-{id}.scopex"),
            "/system.slice/tomcat10.service".to_owned(),
        ] {
            assert_eq!(memcg_id(Engine::Docker, &m), None, "{m}");
        }
        for m in [
            rootless(1000, 1000, "/container/x"),
            format!(
                "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-{id}.scope"
            ),
        ] {
            assert_eq!(memcg_id(PODMAN, &m), None, "{m}");
        }
        // Merged on the wrong engine: the kill still counts, without an id.
        let mut g = Vec::new();
        super::merge(
            &mut g,
            &events(FEDORA_44),
            t("2026-04-30T00:00:00Z"),
            Engine::Docker,
        );
        let node = g.iter().find(|g| g.subject == "node").unwrap();
        assert_eq!((node.count, node.container_id.as_deref()), (1, None));
    }

    #[test]
    fn engine_from_config() {
        let mut c = docs::Config {
            v: docs::V1,
            carrier: docs::Carrier::Primary,
            server: "primary".to_owned(),
            holds_core: true,
            in_dir: "/in".to_owned(),
            out_dir: "/out".to_owned(),
            textfile_dir: None,
            writer_uid: 10001,
            operator: Some(docs::Operator {
                user: "op".to_owned(),
                uid: 1234,
                gid: 1234,
                home: "/home/op".to_owned(),
                runtime_dir: None,
            }),
            checkout: None,
            lock_file: None,
            runtime: docs::Runtime::Podman,
        };
        assert_eq!(Engine::from_config(&c), Engine::Podman { uid: 1234 });
        c.runtime = docs::Runtime::Docker;
        assert_eq!(Engine::from_config(&c), Engine::Docker);
        c.runtime = docs::Runtime::Kubernetes;
        assert_eq!(Engine::from_config(&c), Engine::Kubernetes);
        c.runtime = docs::Runtime::Podman;
        c.operator = None;
        assert_eq!(Engine::from_config(&c), Engine::None);
    }

    #[test]
    fn netfilter_log_lines_never_classify() {
        // The tails netfilter prints after the rule's prefix (synthetic
        // values in the kernel's formats): nf_log_syslog.c ip / ip6 / arp,
        // the bridge / netdev MAC decode (with a VLAN), netdev's unknown
        // protocol, ebt_log.c.
        let tails = [
            "IN=eth0 OUT= MAC=52:54:00:12:34:56:52:54:00:65:43:21:08:00 SRC=192.0.2.1 DST=192.0.2.2 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=1 DPT=2 WINDOW=1 RES=0x00 SYN URGP=0",
            "IN= OUT=eth0 SRC=2001:0db8:0000:0000:0000:0000:0000:0001 DST=2001:0db8:0000:0000:0000:0000:0000:0002 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=0 PROTO=UDP SPT=1 DPT=2 LEN=40",
            "IN=eth0 OUT= ARP HTYPE=1 PTYPE=0x0800 OPCODE=1 MACSRC=52:54:00:12:34:56 IPSRC=192.0.2.1 MACDST=00:00:00:00:00:00 IPDST=192.0.2.2",
            "IN=br0 OUT=br0 PHYSIN=veth1 PHYSOUT=veth2 MACSRC=52:54:00:12:34:56 MACDST=52:54:00:65:43:21 VPROTO=8100 VID=7 MACPROTO=0800 SRC=192.0.2.1 DST=192.0.2.2 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1",
            "IN=eth0 OUT= MACSRC=52:54:00:12:34:56 MACDST=01:80:c2:00:00:0e MACPROTO=88cc ",
            "IN=eth0 OUT= MAC= ",
            "IN=eth0 OUT= TRUNCATED",
        ];
        // The round-2 forgeries: a rule prefix (≤ 127 bytes) shaped like
        // one of our lines.
        let prefixes = [
            "",
            "nft-drop: ",
            "I/O error, dev sda, sector 1 op 0x0:",
            "Buffer I/O error on dev sda1, logical block 1, ",
            "EXT4-fs error (device sda): a:1: ",
            "ata1: failed command: R",
            "ata1.00: exception Emask 0x0 SAct ",
            "BTRFS: error (device sda) in f:1: errno=-5 ",
            "Out of memory: Killed process 1 (x) total-vm:",
            "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),global_oom,task_memcg=/x,task=a,pid=1,uid=0 ",
            "EDAC MC0: 1 CE x on y (z) ",
            "mce: [Hardware Error]: Machine check events logged ",
            "XFS (sda): Corruption detected. Unmount and run xfs_repair ",
        ];
        for prefix in prefixes {
            assert!(prefix.len() <= 127);
            for tail in tails {
                let m = format!("{prefix}{tail}");
                for p in 0..=7 {
                    assert!(classify(&line(p, &m)).is_none(), "{p} {m}");
                }
            }
            // ebt_log: "%s IN=%s OUT=%s MAC source = %pM MAC dest = %pM
            // proto = 0x%04x" (its prefix ≤ 29 bytes, but any is refused).
            let ebt = format!("{prefix} IN=veth1 OUT=veth2 MAC source = 52:54:00:12:34:56 MAC dest = 52:54:00:65:43:21 proto = 0x0800");
            assert!(classify(&line(0, &ebt)).is_none(), "{ebt}");
        }
        // Only in its structural position: `IN=` within the first 128
        // bytes, then netfilter's own fields. Past that, or with other
        // text after `OUT=`, the line is ours.
        let far = format!(
            "I/O error, dev sda, sector 1 op 0x0:(READ) {}{}",
            "x".repeat(100),
            tails[0]
        );
        assert_eq!(classify(&line(3, &far)).unwrap().0, IoError);
        let loose = "I/O error, dev sda, sector 1 op 0x0:(READ) IN= OUT= SRC=1 DST=2";
        assert_eq!(classify(&line(3, loose)).unwrap().0, IoError);
        // A comm-led prefix always wins (ruling C21): a forged segfault is
        // the accepted cost (a note), never a hidden one.
        let seg = format!("python3[1]: segfault at 0 ip {}", tails[0]);
        assert_eq!(classify(&line(6, &seg)).unwrap().0, Segfault);
    }

    /// A "Killed process" line in the kernel's exact format.
    fn killed(head: &str, pid: u32, comm: &str) -> String {
        format!("{head}: Killed process {pid} ({comm}) total-vm:1048576kB, anon-rss:524288kB, file-rss:0kB, shmem-rss:0kB, UID:999 pgtables:1232kB oom_score_adj:0")
    }

    #[test]
    fn process_text_never_hides_a_line() {
        // Ruling C21: a comm, basename, task or cgroup name that looks like
        // netfilter's `IN= OUT=` never hides the process's own line.
        let cases: &[(u8, &str, KernelCategory, &str)] = &[
            (6, "IN= OUT=[42]: segfault at 0 ip 00007f0000001000 sp 00007ffc00000000 error 4 in x[7f0000000000+1000]", Segfault, "IN= OUT="),
            (6, "traps: IN= OUT=[42] general protection fault ip:7f0000001000 sp:7ffc00000000 error:0 in x[7f0000000000+1000]", Segfault, "IN= OUT="),
            (6, "python3[42]: segfault at 0 ip 00007f0000001000 sp 00007ffc00000000 error 4 in IN= OUT= SRC=1 DST=2[7f0000000000+1000]", Segfault, "python3"),
            (6, "python3[42]: segfault at 0 ip 00007f0000001000 sp 00007ffc00000000 error 4 in IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 LEN=60 TOS=0x00[7f0000000000+1000]", Segfault, "python3"),
            (2, "EXT4-fs error (device sda1): ext4_lookup:1855: inode #2: comm IN= OUT=: deleted inode referenced: 12", FsReadonly, "sda1"),
            (2, "EXT4-fs error (device sda1): ext4_readdir:253: inode #2: block 9: comm ls: path /home/IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 LEN=60: bad entry in directory", FsReadonly, "sda1"),
        ];
        for (p, m, cat, subject) in cases {
            let (c, s, _) = classify(&line(*p, m)).unwrap_or_else(|| panic!("{m}"));
            assert_eq!((c, s.as_str()), (*cat, *subject), "{m}");
        }
        let (c, s, _) = classify(&line(3, &killed("Out of memory", 42, "IN= OUT="))).unwrap();
        assert_eq!((c, s.as_str()), (OomKill, "IN= OUT="));
        let (c, s, _) = classify(&line(
            3,
            &killed("Memory cgroup out of memory", 42, "IN= OUT= SRC=1"),
        ))
        .unwrap();
        assert_eq!((c, s.as_str()), (OomKill, "IN= OUT= SRC=1"));
        // The OOM summary: a memcg or task with netfilter's text is a
        // kill, the id only from the engine's exact path.
        let summary = |memcg: &str, task: &str| {
            classify(&line(6, &format!("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg={memcg},task_memcg={memcg},task={task},pid=7,uid=0")))
        };
        let evil = "/user.slice/user-1000.slice/user@1000.service/IN= OUT= SRC=1 DST=2";
        let (c, s, id) = summary(evil, "app").unwrap();
        assert_eq!((c, s.as_str(), id), (OomKill, "app", None));
        let ok = format!("/system.slice/docker-{}.scope", "ab".repeat(32));
        let (c, s, id) = summary(&ok, "IN= OUT=").unwrap();
        assert_eq!((c, s.as_str()), (OomKill, "IN= OUT="));
        assert_eq!(id.unwrap().as_str(), "ab".repeat(32));
        // Without CONFIG_CPUSETS, and a global OOM: still structured.
        let g = "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),global_oom,task_memcg=/IN= OUT= SRC=1 DST=2,task=a,pid=7,uid=0";
        assert_eq!(classify(&line(6, g)).unwrap().0, OomKill);
        // The OOM lines are exact: a partial or extended one is nothing.
        for m in [
            "Out of memory: Killed process 1 (x) total-vm:1kB",
            "Out of memory: Killed process 1 (x) total-vm:1kB, anon-rss:0kB",
            &format!("{} IN=eth0 OUT=", killed("Out of memory", 1, "x")),
            "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),task_memcg=/x,task=a,pid=7,uid=0",
            "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),global_oom,task_memcg=/x,task=a,pid=7,uid=0 IN=eth0 OUT=",
        ] {
            assert!(classify(&line(3, m)).is_none(), "{m}");
        }
        // Older kernels print no pgtables field.
        let old = "Out of memory: Killed process 9 (java) total-vm:8kB, anon-rss:4kB, file-rss:0kB, shmem-rss:0kB, UID:997 oom_score_adj:0";
        assert_eq!(classify(&line(3, old)).unwrap().0, OomKill);
    }

    #[test]
    fn raw_bytes_and_newlines_in_a_comm() {
        // journald unescapes "\x0a": a comm can hold a newline. `.` matches
        // it (?s), so the line is still comm-led: a segfault or nothing.
        let nl = line(
            6,
            "EDAC MC0:\n1 CE[42]: segfault at 0 ip 0 sp 0 error 4 in x on y (z)",
        );
        let (cat, subject, _) = classify(&nl).unwrap();
        assert_eq!((cat, subject.as_str()), (Segfault, "EDAC MC0:?1 CE"));
        let nl = line(
            0,
            "XFS (sda): x\n[42]: Corruption detected. Unmount and run xfs_repair",
        );
        assert!(classify(&nl).is_none());
        // A non-UTF-8 comm is classified on its bytes: 16 bytes at most,
        // never grown by the lossy decoding.
        let mut raw = vec![0xffu8; 16];
        raw.extend_from_slice(b"[42]: segfault at 0 ip 0 sp 0 error 4");
        let ev = Event {
            message: raw.clone(),
            ..line(6, "")
        };
        let (cat, subject, _) = classify(&ev).unwrap();
        assert_eq!(cat, Segfault);
        assert_eq!(subject.as_str(), "?".repeat(16));
        let mut long = vec![0xffu8; 17];
        long.extend_from_slice(b"[42]: segfault at 0 ip 0 sp 0 error 4");
        assert!(classify(&Event {
            message: long,
            ..line(6, "")
        })
        .is_none());
        // A non-UTF-8 byte before a real pattern's structure: bytes match.
        let mut dev = b"Buffer I/O error on dev sd".to_vec();
        dev.push(0xfe);
        dev.extend_from_slice(b", logical block 1, async page read");
        let (cat, subject, _) = classify(&Event {
            message: dev,
            ..line(3, "")
        })
        .unwrap();
        assert_eq!((cat, subject.as_str()), (IoError, "sd?"));
    }

    #[test]
    fn unknown_err_line_ignored() {
        let ev = events(NOISE);
        assert_eq!(ev.len(), 8);
        for e in &ev {
            assert_eq!(classify(e), None, "{}", text_of(e));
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
            "EXT4-fs error (device sdb1): ext4_find_entry:1683: é\u{1b}[0m {}",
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
            .starts_with("EXT4-fs error (device sdb1): ext4_find_entry:1683: ??[0m a a"));
        assert!(g[0]
            .sample
            .chars()
            .all(|c| (' '..='~').contains(&c) || c == '…'));
        // A non-ASCII process name: '?' in the subject, never dropped.
        let c = classify(&line(6, "prozeß[12]: segfault at 0 ip 0 sp 0 error 4")).unwrap();
        assert_eq!(c.1.as_str(), "proze?");
        // A comm is at most 15 bytes (TASK_COMM_LEN 16): 16 still matches,
        // a longer one isn't a kernel segfault line at all.
        let c = classify(&line(
            6,
            &format!("{}[12]: segfault at 0 ip 0 sp 0 error 4", "p".repeat(16)),
        ));
        assert_eq!(c.unwrap().1.as_str(), "p".repeat(16));
        assert!(classify(&line(
            6,
            &format!("{}[12]: segfault at 0 ip 0 sp 0 error 4", "p".repeat(17))
        ))
        .is_none());
        // A 64-character device name is a 64-character subject; longer is cut to 64.
        for (n, want) in [(64, 64), (80, 64)] {
            let msg = format!(
                "Buffer I/O error on dev {}, logical block 1, async page read",
                "d".repeat(n)
            );
            let c = classify(&line(3, &msg)).unwrap();
            assert_eq!(c.1.as_str(), "d".repeat(want));
        }
    }

    /// A segfault line with a chosen comm (≤ 15 bytes, the line's start)
    /// and faulting file (≤ 255 bytes, its end), as the kernel prints it.
    fn seg(comm: &str, file: &str) -> Event {
        line(6, &format!("{comm}[4242]: segfault at 0 ip 00007f3a1b2c3d4e sp 00007ffd11223344 error 4 in {file}[7f3a1b228000+155000] likely on CPU 2 (core 2, socket 0)"))
    }

    fn gp(comm: &str, file: &str) -> Event {
        line(6, &format!("traps: {comm}[4242] general protection fault ip:7f8a9b0c1d2e sp:7ffe3c4d5e6f error:0 in {file}[7f8a9a000000+2a0000]"))
    }

    #[test]
    fn forged_comm_lines_never_spoof_a_category() {
        let hex = "ab".repeat(32);
        let memcg = format!(",task_memcg=/system.slice/docker-{hex}.scope,task=postgres,pid=1,");
        let xfs = "Corruption detected. Unmount and run xfs_repair";
        let long = format!(
            "{}{}",
            ") Corruption Shutting down shut down ".repeat(6),
            "x".repeat(20)
        );
        assert!(long.len() <= 255);
        let comms: &[(&str, &str)] = &[
            // The review's three verified forgeries.
            ("EDAC MC0: 1 CE ", "libc.so.6"),
            ("XFS (sda): x", "Corruption"),
            ("oom-kill:x", &memcg),
            // One per category and shape.
            ("I/O error, dev ", "sda, sector 1 op 0x0:(READ)"),
            ("Buffer I/O erro", "r on dev sda, logical block 1"),
            (
                "nvme0n1: Read(0",
                "x2) @ LBA 1, 8 blocks, X (sct 0x2 / sc 0x81)",
            ),
            ("nvme nvme0: I/O", " 1 QID 1 timeout, aborting"),
            ("ata1.00: failed", " command: READ"),
            ("ata1.00: except", "ion Emask 0x0 SAct 0x0"),
            ("EXT4-fs (sda1):", " Remounting filesystem read-only"),
            ("EXT4-fs error (", "device sda1): f:1: x"),
            ("XFS (sda): ", xfs),
            ("BTRFS: error (d", "evice sda) in f:1: errno=-5 x"),
            ("BTRFS info (dev", "ice sda): forced readonly"),
            ("FAT-fs (sda1): ", "Filesystem has been set read-only"),
            (
                "Out of memory: ",
                "Killed process 1 (postgres) total-vm:1kB",
            ),
            (
                "Memory cgroup o",
                "ut of memory: Killed process 1 (x) total-vm:",
            ),
            ("mce: [Hardware ", "Error]: Machine check events logged"),
            ("[Hardware Error", "]: Machine check events logged"),
            (
                "mce: [Hardware ",
                "Error]: CPU 1: Machine Check: 0 Bank 1: be00000000800400",
            ),
            (
                "{1}[Hardware Er",
                "ror]: Hardware error from APEI Generic Hardware Error Source: 0",
            ),
            ("EDAC MC0: 1 UE ", "memory read error on x (y)"),
            // A long basename full of other patterns' words.
            ("x", &long),
            ("XFS (dm-0): ", &long),
        ];
        for (comm, file) in comms {
            for ev in [seg(comm, file), gp(comm, file)] {
                // Also as if logged at every priority.
                for p in 0..=7 {
                    let ev = Event {
                        priority: Some(p),
                        ..ev.clone()
                    };
                    if let Some((cat, _, id)) = classify(&ev) {
                        assert_eq!((cat, id), (Segfault, None), "{p} {}", text_of(&ev));
                    }
                }
                let (cat, subject, id) = classify(&ev).unwrap();
                assert_eq!((cat, id), (Segfault, None), "{}", text_of(&ev));
                assert_eq!(subject.as_str(), *comm);
            }
        }
        // Merged: segfault groups only, no container id anywhere.
        let mut g = Vec::new();
        let ev: Vec<Event> = comms.iter().map(|(c, f)| seg(c, f)).collect();
        merge(&mut g, &ev, t("2026-04-30T00:00:00Z"));
        assert!(g
            .iter()
            .all(|g| g.category == Segfault && g.container_id.is_none()));
        // Any other line with a comm-led shape is nothing.
        assert!(classify(&line(0, "EDAC MC0: 1 CE [12]: x on y (z)")).is_none());
        assert!(classify(&line(
            0,
            "traps: XFS (sda)[1] Corruption detected. Unmount and run xfs_repair"
        ))
        .is_none());
    }

    #[test]
    fn priority_facility_and_subsystem_bound_each_pattern() {
        let real: &[(u8, &str)] = &[
            (4, "EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0 (channel:1 slot:0)"),
            (1, "XFS (dm-2): Corruption detected. Unmount and run xfs_repair"),
            (2, "EXT4-fs (sdb1): Remounting filesystem read-only"),
            (3, "I/O error, dev sda, sector 1 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0"),
            (3, "Memory cgroup out of memory: Killed process 1 (x) total-vm:1kB, anon-rss:0kB, file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:4kB oom_score_adj:0"),
            (0, "mce: [Hardware Error]: CPU 3: Machine Check: 0 Bank 5: be00000000800400"),
            (6, "python3[1]: segfault at 0 ip 0 sp 0 error 4"),
        ];
        for (max, msg) in real {
            for p in 0..=7u8 {
                let got = classify(&line(p, msg)).is_some();
                assert_eq!(got, p <= *max, "{p} {msg}");
            }
            // Not facility 0 (a userspace write to /dev/kmsg), or none: nothing.
            for f in [Some(1), Some(3), None] {
                let ev = Event {
                    facility: f,
                    ..line(0, msg)
                };
                assert!(classify(&ev).is_none(), "{f:?} {msg}");
            }
            assert!(classify(&Event {
                priority: None,
                ..line(0, msg)
            })
            .is_none());
        }
        // The nvme controller lines are dev_printk: subsystem nvme and a
        // character device, else nothing.
        let nvme = |sub: Option<&str>, dev: Option<&str>| {
            classify(&Event {
                subsystem: sub.map(str::to_owned),
                device: dev.map(str::to_owned),
                ..line(4, "nvme nvme0: I/O 707 QID 3 timeout, aborting")
            })
            .map(|c| c.1.as_str().to_owned())
        };
        assert_eq!(nvme(Some("nvme"), Some("c240:0")).as_deref(), Some("nvme0"));
        for (sub, dev) in [
            (None, Some("c240:0")),
            (Some("block"), Some("c240:0")),
            (Some("nvme"), None),
            (Some("nvme"), Some("b259:0")),
            (Some("nvme"), Some("+pci:0000:01:00.0")),
            (Some("nvme"), Some("c240:")),
        ] {
            assert_eq!(nvme(sub, dev), None, "{sub:?} {dev:?}");
        }
        // The OOM summary's markers must each be there once.
        let id = "ab".repeat(32);
        let summary = |memcg: &str, task: &str| {
            classify(&line(6, &format!("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg=/x,task_memcg={memcg},task={task},pid=7,uid=0")))
        };
        let ok = format!("/system.slice/docker-{id}.scope");
        assert!(summary(&ok, "app").unwrap().2.is_some());
        let evil = format!("/user.slice/user-1000.slice/user@1000.service/x,task_memcg={ok}");
        let c = summary(&evil, "app").unwrap();
        assert_eq!((c.0, c.2), (OomKill, None));
        assert!(summary(&ok, "a,task=b").unwrap().2.is_none());
        assert!(summary(&format!("{ok},task=y"), "app").unwrap().2.is_none());
        // The summary needs its fixed prefix and a '/' memcg.
        assert!(classify(&line(
            6,
            &format!("oom-kill:x,task_memcg={ok},task=app,pid=7,uid=0")
        ))
        .is_none());
        assert!(classify(&line(6, &format!("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),task_memcg=docker-{id}.scope,task=app,pid=7,uid=0"))).is_none());
    }

    #[test]
    fn future_times_count_as_now() {
        let now = t("2026-04-20T00:00:00Z");
        let mut g = Vec::new();
        merge(
            &mut g,
            &[event(
                t("2027-01-01T00:00:00Z"),
                "EXT4-fs (sdb1): Remounting filesystem read-only",
            )],
            now,
        );
        assert_eq!(
            (g[0].first_at, g[0].last_at),
            (now.as_second(), now.as_second())
        );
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
        assert!(calls[0].stop_at_cap);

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
        out.stdout_truncated = true;
        s.on(JOURNALCTL, &argv("--since=-24h"), Ok(out));
        let (ev, pos) = read_events(&s, &JournalPos::default()).unwrap();
        // The cut line is dropped; the next run starts after the last whole one.
        assert_eq!(ev.len(), 8);
        assert_eq!(pos.cursor, Some(ev[7].cursor.clone()));
        // Stopped at the cap: killed by the signal (or EPIPE), truncated: a
        // partial success, never an error, never a cursor retry.
        for status in [143, 137, 1] {
            let s = sys();
            let after = format!("--after-cursor={}", ev[0].cursor);
            let out = Output {
                status,
                stdout: format!("{}{}", DEBIAN_12, &DEBIAN_13[..100]).into_bytes(),
                stderr: Vec::new(),
                truncated: true,
                stdout_truncated: true,
            };
            s.on(JOURNALCTL, &argv(&after), Ok(out));
            let pos = JournalPos {
                cursor: Some(ev[0].cursor.clone()),
                last_realtime_us: Some(ev[0].realtime_us),
            };
            let (got, next) = read_events(&s, &pos).unwrap();
            assert_eq!(got.len(), 8, "{status}");
            assert_eq!(next.cursor, Some(ev[7].cursor.clone()));
            assert_eq!(s.call_lines().len(), 1);
        }
        // Not truncated and killed: still an error (the position stays).
        let s = sys();
        s.on(
            JOURNALCTL,
            &argv("--since=-24h"),
            Ok(Output::failed(143, "")),
        );
        assert_eq!(
            read_events(&s, &JournalPos::default()),
            Err(KernelError::Failed(143))
        );
        // A failure with a long stderr alone isn't a partial success: the
        // refused cursor gets its retry.
        let s = sys();
        let after = format!("--after-cursor={}", ev[0].cursor);
        let mut failed = Output::failed(1, vec![b'e'; 100]);
        failed.truncated = true;
        s.on(JOURNALCTL, &argv(&after), Ok(failed));
        let since = format!("--since=@{}", ev[0].realtime_us / 1_000_000);
        s.on(JOURNALCTL, &argv(&since), Ok(Output::ok(DEBIAN_12)));
        let pos = JournalPos {
            cursor: Some(ev[0].cursor.clone()),
            last_realtime_us: Some(ev[0].realtime_us),
        };
        let (got, _) = read_events(&s, &pos).unwrap();
        assert_eq!(got.len(), 7);
        assert_eq!(s.call_lines().len(), 2);

        // MESSAGE as a byte array (journald does that for non-UTF-8).
        let mut bytes: Vec<String> = b"app\xff[9]: segfault at 0 ip 0 sp 0 error 4"
            .iter()
            .map(u8::to_string)
            .collect();
        let line = format!(
            r#"{{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1776985600000000","PRIORITY":"6","SYSLOG_FACILITY":"0","MESSAGE":[{}]}}"#,
            bytes.join(",")
        );
        let (ev, _) = parse_output(line.as_bytes(), false, None);
        assert_eq!(ev.len(), 1);
        let c = classify(&ev[0]).unwrap();
        assert_eq!((c.0, c.1.as_str()), (Segfault, "app?"));
        bytes.push("300".to_owned());
        let line = format!(
            r#"{{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1776985600000000","MESSAGE":[{}]}}"#,
            bytes.join(",")
        );
        assert!(parse_output(line.as_bytes(), false, None).0.is_empty());
    }
}
