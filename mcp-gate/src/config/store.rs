//! store.go: the snapshot of the three files and the store that re-reads
//! them when their (device, inode, size, mtime ns) change.
//!
//! Stamps come from `std::fs::metadata` (stat: symlinks followed, as Go's
//! os.Stat), never `symlink_metadata`. A reload stats before reading, so a
//! write racing the read is seen by the next poll. Every reload whose
//! build is refused logs `mcp-gate: every AI resource answers 503 until
//! this is fixed: <err>` once (as Go: a reload happens at open and when a
//! stamp changes, so an unchanged broken file logs once).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use super::attrs::{parse_attrs, Attributes};
use super::creds::{parse_creds, Cred, CredKey};
use super::validate::{normalize_host, GateFile, Res};
use super::{Log, ATTRS_FILE, CREDS_FILE, GATE_FILE};
use crate::age::Identity;
use crate::secret::Secret;

/// How often the files are stat'ed (§4.2, G21).
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Files larger than this are refused (they are a few hundred KB at most).
pub const MAX_FILE_BYTES: usize = 64 << 20;

/// One consistent view of the three files; immutable (a reload builds a
/// new one).
#[derive(Debug, Default)]
pub struct Snapshot {
    /// A file exists but can't be read, decoded or decrypted: every
    /// request is refused (503) and `file` is None.
    pub err: Option<String>,
    /// mcp-gate.json is missing or says enabled: false (503 "AI support
    /// is off on this Portcullis"); `file` is set in the second case.
    pub off: bool,
    pub file: Option<GateFile>,
    /// Active credentials of companions in `file`.
    pub creds: BTreeMap<CredKey, Cred>,
    /// Decrypted caller secrets by ref of identity_headers companions.
    pub secrets: BTreeMap<String, Secret>,
    /// user-attributes.json; None when missing or malformed (no attribute
    /// headers, never a deny).
    pub attrs: Option<Attributes>,
}

impl Snapshot {
    fn refused(err: String) -> Snapshot {
        Snapshot {
            err: Some(err),
            ..Snapshot::default()
        }
    }

    /// `Resource`: the resource for the request's Host (lowercased, a
    /// numeric `:<port>` and trailing dots stripped) and the exact path.
    pub fn resource(&self, host: impl AsRef<[u8]>, path: &str) -> Option<Res<'_>> {
        if self.err.is_some() {
            return None;
        }
        let h = normalize_host(host.as_ref());
        if h.is_empty() {
            return None;
        }
        self.file.as_ref()?.lookup(&h, path)
    }
}

/// A file's stat (Go's `stamp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    missing: bool,
    err: String,
}

fn stat_stamp(path: &Path) -> Stamp {
    match std::fs::metadata(path) {
        Ok(m) => Stamp {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ..Stamp::default()
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Stamp {
            missing: true,
            ..Stamp::default()
        },
        Err(e) => Stamp {
            err: e.to_string(),
            ..Stamp::default()
        },
    }
}

enum ReadError {
    NotExist,
    Other,
}

/// `readFile`: at most [`MAX_FILE_BYTES`].
fn read_file(path: &Path) -> Result<Vec<u8>, ReadError> {
    let f = std::fs::File::open(path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            ReadError::NotExist
        } else {
            ReadError::Other
        }
    })?;
    let mut b = Vec::new();
    let limit = u64::try_from(MAX_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    f.take(limit)
        .read_to_end(&mut b)
        .map_err(|_| ReadError::Other)?;
    if b.len() > MAX_FILE_BYTES {
        return Err(ReadError::Other); // "too large": build says "cannot read"
    }
    Ok(b)
}

/// `build`: one snapshot of the three files (mcp-gate.json,
/// mcp-credentials.json, user-attributes.json), without the store's
/// 503 line.
pub fn build(p: &[PathBuf; 3], ident: Option<&Identity>, log: &Log) -> Snapshot {
    let [gate_p, creds_p, attrs_p] = p;
    let b = match read_file(gate_p) {
        Ok(b) => b,
        Err(ReadError::NotExist) => {
            return Snapshot {
                off: true,
                ..Snapshot::default()
            }
        }
        Err(ReadError::Other) => return Snapshot::refused(format!("{GATE_FILE}: cannot read")),
    };
    let gate = match super::parse_gate(&b) {
        Ok(g) => g,
        Err(e) => return Snapshot::refused(format!("{GATE_FILE}: {e}")),
    };
    if !gate.file().enabled {
        return Snapshot {
            off: true,
            file: Some(gate),
            ..Snapshot::default()
        };
    }
    let creds = match read_file(creds_p) {
        // No credential yet: companions mint on first use.
        Err(ReadError::NotExist) => Default::default(),
        Err(ReadError::Other) => return Snapshot::refused(format!("{CREDS_FILE}: cannot read")),
        Ok(b) => match parse_creds(&b, &gate, ident) {
            Ok(c) => c,
            Err(e) => return Snapshot::refused(format!("{CREDS_FILE}: {e}")),
        },
    };
    let attrs = match read_file(attrs_p) {
        Ok(b) => parse_attrs(&b, log),
        Err(ReadError::NotExist) => None,
        Err(ReadError::Other) => {
            log(&format!(
                "mcp-gate: cannot read {ATTRS_FILE} (no attribute headers)"
            ));
            None
        }
    };
    Snapshot {
        err: None,
        off: false,
        file: Some(gate),
        creds: creds.creds,
        secrets: creds.secrets,
        attrs,
    }
}

/// Holds the current snapshot and re-reads the files when their stamps
/// change.
pub struct Store {
    paths: [PathBuf; 3],
    ident: Option<Identity>,
    cur: RwLock<Arc<Snapshot>>,
    /// Serialises poll; the stamps of the last reload.
    stamps: Mutex<[Stamp; 3]>,
    log: Log,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

fn errno_text(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    }
}

impl Store {
    /// `Open`: load the files in `dir` (logging to the standard logger).
    /// `ident` decrypts mcp-credentials.json; None means any entry the
    /// gate would open refuses the file. Call [`Store::run`] to poll.
    pub fn open(dir: &Path, ident: Option<Identity>) -> Result<Store, String> {
        Store::open_with_log(dir, ident, Arc::new(gocompat::log::printf))
    }

    /// [`Store::open`] with its own log.
    pub fn open_with_log(dir: &Path, ident: Option<Identity>, log: Log) -> Result<Store, String> {
        let m = std::fs::metadata(dir)
            .map_err(|e| format!("stat {}: {}", dir.display(), errno_text(&e)))?;
        if !m.is_dir() {
            return Err(format!("{}: not a directory", dir.display()));
        }
        let s = Store {
            paths: [
                dir.join(GATE_FILE),
                dir.join(CREDS_FILE),
                dir.join(ATTRS_FILE),
            ],
            ident,
            cur: RwLock::new(Arc::new(Snapshot::default())),
            stamps: Mutex::new(Default::default()),
            log,
        };
        {
            let mut stamps = s.lock_stamps();
            s.reload(&mut stamps);
        }
        Ok(s)
    }

    /// The current view.
    pub fn current(&self) -> Arc<Snapshot> {
        match self.cur.read() {
            Ok(g) => Arc::clone(&g),
            // A writer only ever swaps a whole Arc: the value is complete.
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    fn lock_stamps(&self) -> std::sync::MutexGuard<'_, [Stamp; 3]> {
        match self.stamps.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// `poll`: re-read everything when any file's stamp changed; true if
    /// so.
    pub fn poll(&self) -> bool {
        let mut stamps = self.lock_stamps();
        let [g, c, a] = &self.paths;
        let now: [Stamp; 3] = [stat_stamp(g), stat_stamp(c), stat_stamp(a)];
        if now == *stamps {
            return false;
        }
        self.reload(&mut stamps);
        true
    }

    /// `reload`: stat (before reading), rebuild, swap. Caller holds the
    /// stamps lock.
    fn reload(&self, stamps: &mut [Stamp; 3]) {
        for (s, p) in stamps.iter_mut().zip(&self.paths) {
            *s = stat_stamp(p);
        }
        let sn = build(&self.paths, self.ident.as_ref(), &self.log);
        if let Some(e) = &sn.err {
            (self.log)(&format!(
                "mcp-gate: every AI resource answers 503 until this is fixed: {e}"
            ));
        }
        let sn = Arc::new(sn);
        match self.cur.write() {
            Ok(mut g) => *g = sn,
            Err(p) => {
                let mut g = p.into_inner();
                *g = sn;
            }
        }
    }

    /// `loop`: poll every `every` (production: [`POLL_INTERVAL`]) until
    /// the task is dropped. Each poll runs on the blocking pool.
    pub async fn run(self: Arc<Store>, every: Duration) {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t.tick().await; // the first tick is immediate; Go's ticker waits
        loop {
            t.tick().await;
            let s = Arc::clone(&self);
            // A panicking poll (none is expected) keeps the last snapshot
            // and the loop going.
            let _ = tokio::task::spawn_blocking(move || s.poll()).await;
        }
    }
}
