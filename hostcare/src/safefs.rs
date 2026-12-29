//! Symlink-proof file access (contract §21.1). `hostcare` runs as root and
//! reads files a container wrote, so no path is ever opened by name from
//! `/`: [`open_dir`] walks it component by component with
//! `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` (`openat`), and every file is opened
//! relative to that [`Dir`] with `O_NOFOLLOW`. A symlink anywhere refuses
//! the read or write.
//!
//! The walk starts at [`Sys::root`]: `/` in a release build. Under
//! `test-hooks` the root is a temp directory, opened as given (it is the
//! test's own; on macOS a temp path goes through the `/var` symlink), and
//! the walk below it is the same as on a host.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use jiff::Timestamp;
use rustix::fs::{mkdirat, openat, renameat, statat, unlinkat, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::docs::{self, Doc, DocError};
use crate::sys::{FsEvent, Sys};

/// An open directory, reached without following a symlink.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

impl Dir {
    /// The host path it was opened as (for messages).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The descriptor.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Opens the child directory `name` (one component, not followed).
    pub fn subdir(&self, name: &str) -> Result<Dir, FsError> {
        check_name(name)?;
        let fd = openat(&self.fd, name, dir_flags(), Mode::empty())
            .map_err(|e| FsError::from_errno("open", e))?;
        Ok(Dir {
            fd,
            path: self.path.join(name),
        })
    }
}

/// A failed directory or file operation.
#[derive(Debug)]
pub enum FsError {
    /// Not an absolute path of plain components (no `..`), or a name that
    /// isn't one plain component.
    BadPath,
    /// A mode beyond `0o777` (no setuid, setgid or sticky bit).
    BadMode,
    /// A symlink, or not a directory, where a directory was walked.
    NotDir,
    /// It doesn't exist.
    Missing,
    /// A symlink (never followed) or not a regular file, where a file was
    /// read ([`read_small`]).
    NotRegular,
    /// More bytes than the reader's cap ([`read_small`]).
    TooLarge,
    /// A directory still not empty at its removal ([`remove_tree`], after
    /// its retries).
    NotEmpty,
    /// Another filesystem is mounted at or under a directory being
    /// removed ([`remove_tree`] never crosses a mount).
    Mount,
    /// Any other failure: the operation and the OS error.
    Io(&'static str, io::Error),
}

impl FsError {
    fn from_errno(op: &'static str, e: Errno) -> FsError {
        match e {
            Errno::NOENT => FsError::Missing,
            // ELOOP: O_NOFOLLOW met a symlink; ENOTDIR: O_DIRECTORY met a
            // non-directory (Linux gives ENOTDIR for a symlink with both).
            Errno::LOOP | Errno::NOTDIR => FsError::NotDir,
            e => FsError::Io(op, io::Error::from(e)),
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::BadPath => f.write_str("not a plain absolute path"),
            FsError::BadMode => f.write_str("bad file mode"),
            FsError::NotDir => f.write_str("a symlink or not a directory"),
            FsError::Missing => f.write_str("missing"),
            FsError::NotRegular => f.write_str("a symlink or not a regular file"),
            FsError::TooLarge => f.write_str("larger than its cap"),
            FsError::NotEmpty => f.write_str("still not empty"),
            FsError::Mount => f.write_str("another filesystem is mounted there"),
            FsError::Io(op, e) => write!(f, "{op}: {e}"),
        }
    }
}

impl std::error::Error for FsError {}

/// Why an input file was refused (§21.1 "Reading an input file"). A
/// refused file is treated as missing; [`refused_why`] gives the §21.3
/// reason.
#[derive(Debug)]
pub enum InputError {
    /// It doesn't exist.
    Missing,
    /// An open or read failure, a symlink (`ELOOP` from `O_NOFOLLOW`)
    /// included (ruling C2).
    Unreadable,
    /// Its owner isn't `writer_uid`.
    Owner,
    /// It has a group or other write bit.
    Mode,
    /// Not a regular file (a directory, a fifo, …), reached without
    /// following.
    NotRegular,
    /// Over the document's cap.
    TooLarge,
    /// It doesn't decode.
    Doc(DocError),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::Missing => f.write_str("missing"),
            InputError::Unreadable => f.write_str("unreadable"),
            InputError::Owner => f.write_str("wrong owner"),
            InputError::Mode => f.write_str("group or other writable"),
            InputError::NotRegular => f.write_str("not a regular file"),
            InputError::TooLarge => f.write_str("too large"),
            InputError::Doc(e) => write!(f, "invalid: {}", e.id()),
        }
    }
}

impl std::error::Error for InputError {}

/// §21.3 `settings.refused.why` for a reader outcome (R15). `Missing` has
/// no reason (a missing file is not refused); it maps to `unreadable` only
/// so the function is total.
pub fn refused_why(e: &InputError) -> &'static str {
    match e {
        InputError::TooLarge | InputError::Doc(DocError::TooLarge) => "too_large",
        InputError::Owner | InputError::Mode | InputError::NotRegular => "owner",
        InputError::Missing | InputError::Unreadable => "unreadable",
        InputError::Doc(DocError::Field("seq_not_newer")) => "seq_not_newer",
        InputError::Doc(_) => "invalid",
    }
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// One plain path component: not empty, no `/`, not `.` / `..`, no NUL.
fn check_name(name: &str) -> Result<(), FsError> {
    let ok = !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0']);
    if ok {
        Ok(())
    } else {
        Err(FsError::BadPath)
    }
}

/// Opens the absolute host path `path` below `sys.root()`, one component
/// at a time, never following a symlink.
pub fn open_dir(sys: &dyn Sys, path: &Path) -> Result<Dir, FsError> {
    if !path.is_absolute() {
        return Err(FsError::BadPath);
    }
    // The root itself: `/` (release), or the test's temp root.
    let fd = rustix::fs::open(
        sys.root(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| FsError::from_errno("open root", e))?;
    let mut dir = Dir {
        fd,
        path: PathBuf::from("/"),
    };
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                let name = name.to_str().ok_or(FsError::BadPath)?;
                dir = dir.subdir(name)?;
            }
            Component::ParentDir | Component::Prefix(_) => return Err(FsError::BadPath),
        }
    }
    Ok(dir)
}

/// Reads and decodes the input file `name` in `dir` (§21.1): opened with
/// `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` (a fifo can't hang the run, a
/// terminal never becomes ours), then
/// `fstat` on the descriptor: a regular file, owned by `writer_uid`, no
/// group or other write bit, at most `T::CAP` bytes; at most `CAP + 1`
/// bytes are read. `now` is the clock for the document's clock checks
/// ([`docs::decode`]); the caller passes `sys.now()`.
pub fn read_input<T: Doc>(
    dir: &Dir,
    name: &str,
    writer_uid: u32,
    now: Timestamp,
) -> Result<T, InputError> {
    let bytes = read_input_bytes(dir, name, writer_uid, T::CAP)?;
    docs::decode::<T>(&bytes, now).map_err(InputError::Doc)
}

/// [`read_input`]'s checks without the decoding: the file's bytes (at most
/// `cap`).
pub fn read_input_bytes(
    dir: &Dir,
    name: &str,
    writer_uid: u32,
    cap: usize,
) -> Result<Vec<u8>, InputError> {
    check_name(name).map_err(|_| InputError::Unreadable)?;
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = match openat(&dir.fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(InputError::Missing),
        Err(_) => return Err(InputError::Unreadable),
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| InputError::Unreadable)?;
    if !meta.file_type().is_file() {
        return Err(InputError::NotRegular);
    }
    if meta.uid() != writer_uid {
        return Err(InputError::Owner);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(InputError::Mode);
    }
    let cap64 = u64::try_from(cap).map_err(|_| InputError::TooLarge)?;
    if meta.len() > cap64 {
        return Err(InputError::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(cap64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| InputError::Unreadable)?;
    if bytes.len() > cap {
        // It grew after the fstat.
        return Err(InputError::TooLarge);
    }
    Ok(bytes)
}

/// Writes `name` in `dir` atomically (§21.1): a temp `.<name>.tmp-<pid>`
/// (`O_CREAT|O_EXCL|O_NOFOLLOW`), `fchown` `uid:gid`, `fchmod` `mode`,
/// the bytes, `fsync`, `renameat` over `name`, `fsync` of the directory.
/// On any failure the temp file is removed.
pub fn write_atomic(
    dir: &Dir,
    name: &str,
    bytes: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(), FsError> {
    check_name(name)?;
    if mode > 0o777 {
        return Err(FsError::BadMode);
    }
    let tmp = format!(".{name}.tmp-{}", std::process::id());
    // A temp left by a crashed run with the same pid: unlinkat removes the
    // name itself (a symlink is never followed).
    match unlinkat(&dir.fd, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(FsError::Io("remove stale temp", io::Error::from(e))),
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir.fd, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR)
        .map_err(|e| FsError::Io("create temp", io::Error::from(e)))?;
    let result = fill_and_rename(dir, File::from(fd), &tmp, name, bytes, mode, uid, gid);
    if result.is_err() {
        let _ = unlinkat(&dir.fd, tmp.as_str(), AtFlags::empty());
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn fill_and_rename(
    dir: &Dir,
    mut file: File,
    tmp: &str,
    name: &str,
    bytes: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(), FsError> {
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
        .map_err(|e| FsError::Io("chown temp", e))?;
    // After the chown: chown clears setuid / setgid bits.
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| FsError::Io("chmod temp", e))?;
    file.write_all(bytes)
        .map_err(|e| FsError::Io("write temp", e))?;
    file.sync_all().map_err(|e| FsError::Io("fsync temp", e))?;
    drop(file);
    renameat(&dir.fd, tmp, &dir.fd, name).map_err(|e| FsError::Io("rename", io::Error::from(e)))?;
    rustix::fs::fsync(&dir.fd).map_err(|e| FsError::Io("fsync dir", io::Error::from(e)))
}

/// Removes the file `name` in `dir` (`unlinkat`; a symlink is removed, not
/// followed). A missing file is ok.
pub fn remove(dir: &Dir, name: &str) -> Result<(), FsError> {
    check_name(name)?;
    match unlinkat(&dir.fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(FsError::Io("remove", io::Error::from(e))),
    }
}

/// What [`probe`] found at a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Nothing there.
    Absent,
    /// Something there: a regular file's modification time, `None` for
    /// anything else (a symlink, never followed, a directory, …).
    Present(Option<Timestamp>),
}

/// Whether `name` exists in `dir`, and a regular file's mtime. A symlink
/// counts as present and is never followed; the open is
/// `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY`, so a fifo can't hang it.
pub fn probe(dir: &Dir, name: &str) -> Result<Probe, FsError> {
    check_name(name)?;
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = match openat(&dir.fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Probe::Absent),
        // ELOOP: O_NOFOLLOW met a symlink.
        Err(Errno::LOOP) => return Ok(Probe::Present(None)),
        Err(e) => return Err(FsError::Io("probe", io::Error::from(e))),
    };
    let meta = File::from(fd)
        .metadata()
        .map_err(|e| FsError::Io("probe stat", e))?;
    if !meta.file_type().is_file() {
        return Ok(Probe::Present(None));
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| Timestamp::try_from(t).ok());
    Ok(Probe::Present(mtime))
}

/// The names in `dir` (without `.` and `..`), sorted by byte. Nothing is
/// opened or followed; a name that isn't UTF-8 refuses the listing
/// (`BadPath`).
pub fn list(dir: &Dir) -> Result<Vec<String>, FsError> {
    let entries =
        rustix::fs::Dir::read_from(&dir.fd).map_err(|e| FsError::from_errno("list", e))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| FsError::Io("list", io::Error::from(e)))?;
        let name = entry.file_name().to_str().map_err(|_| FsError::BadPath)?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// The names in `dir` that are UTF-8 (without `.` and `..`), sorted by
/// byte; any other name is skipped, not refused (a directory the kernel
/// fills, such as `/sys/fs/ext4`, where one odd name must not hide the
/// rest). Nothing is opened or followed.
pub fn list_utf8(dir: &Dir) -> Result<Vec<String>, FsError> {
    let entries =
        rustix::fs::Dir::read_from(&dir.fd).map_err(|e| FsError::from_errno("list", e))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| FsError::Io("list", io::Error::from(e)))?;
        if let Ok(name) = entry.file_name().to_str() {
            if name != "." && name != ".." {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Reads the small file `name` in `dir` whole: opened with
/// `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` (a symlink is refused, a
/// fifo can't hang it), a regular file by `fstat`, at most `cap` bytes
/// (`cap + 1` are read; more refuses it). The size `fstat` reports isn't
/// used: sysfs files report a page whatever they hold. No owner or mode
/// check: for files the kernel serves (sysfs), not input files
/// ([`read_input`]).
pub fn read_small(dir: &Dir, name: &str, cap: usize) -> Result<Vec<u8>, FsError> {
    read_regular(dir, name, cap).map(|(bytes, _)| bytes)
}

/// What is at a name, never followed ([`lstat`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symlink (never followed).
    Symlink,
    /// Anything else (a fifo, a socket, a device).
    Other,
}

/// What is at `name` in `dir` (`fstatat` with `AT_SYMLINK_NOFOLLOW`), or
/// `None` when nothing is.
pub fn lstat(dir: &Dir, name: &str) -> Result<Option<Kind>, FsError> {
    check_name(name)?;
    match statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(match FileType::from_raw_mode(st.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            FileType::Symlink => Kind::Symlink,
            _ => Kind::Other,
        })),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(FsError::Io("stat", io::Error::from(e))),
    }
}

/// A regular file's permission bits and owner ([`read_regular`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    /// `st_mode & 0o7777`.
    pub mode: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
}

/// Reads the regular file `name` in `dir` whole, with its mode and owner:
/// opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` (a symlink is
/// [`FsError::NotRegular`]), at most `cap` bytes ([`FsError::TooLarge`]).
pub fn read_regular(dir: &Dir, name: &str, cap: usize) -> Result<(Vec<u8>, FileMeta), FsError> {
    check_name(name)?;
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = match openat(&dir.fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(FsError::Missing),
        Err(Errno::LOOP) => return Err(FsError::NotRegular),
        Err(e) => return Err(FsError::Io("open", io::Error::from(e))),
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| FsError::Io("stat", e))?;
    if !meta.file_type().is_file() {
        return Err(FsError::NotRegular);
    }
    let limit = u64::try_from(cap)
        .map_err(|_| FsError::TooLarge)?
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| FsError::Io("read", e))?;
    if bytes.len() > cap {
        return Err(FsError::TooLarge);
    }
    let fm = FileMeta {
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
    };
    Ok((bytes, fm))
}

/// Creates the directory `name` in `dir` (`mkdirat`), then sets its owner
/// and mode through a descriptor opened without following. `Ok(false)`:
/// something was already there (left as it is; [`Dir::subdir`] then
/// refuses anything but a directory).
pub fn mkdir(
    sys: &dyn Sys,
    dir: &Dir,
    name: &str,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<bool, FsError> {
    check_name(name)?;
    if mode > 0o777 {
        return Err(FsError::BadMode);
    }
    sys.fs_event(&FsEvent::Mkdir(&dir.path.join(name)));
    match mkdirat(&dir.fd, name, Mode::RWXU) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Ok(false),
        Err(e) => return Err(FsError::from_errno("mkdir", e)),
    }
    let sub = dir.subdir(name)?;
    let file = File::from(sub.fd);
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid)).map_err(|e| FsError::Io("chown", e))?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| FsError::Io("chmod", e))?;
    rustix::fs::fsync(&dir.fd).map_err(|e| FsError::Io("fsync dir", io::Error::from(e)))?;
    Ok(true)
}

/// Removes the empty directory `name` in `dir` (`unlinkat` with
/// `AT_REMOVEDIR`). Missing is ok; not empty is [`FsError::NotEmpty`].
pub fn rmdir(sys: &dyn Sys, dir: &Dir, name: &str) -> Result<(), FsError> {
    check_name(name)?;
    sys.fs_event(&FsEvent::Rmdir(&dir.path.join(name)));
    match unlinkat(&dir.fd, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(Errno::NOTEMPTY | Errno::EXIST) => Err(FsError::NotEmpty),
        Err(e) => Err(FsError::from_errno("rmdir", e)),
    }
}

/// Removes the file (or symlink, never followed) `name` in `dir`, telling
/// `sys` first. Missing is ok.
pub fn unlink(sys: &dyn Sys, dir: &Dir, name: &str) -> Result<(), FsError> {
    check_name(name)?;
    sys.fs_event(&FsEvent::Unlink(&dir.path.join(name)));
    remove(dir, name)
}

/// [`remove_tree`]'s tries of a directory that a writer refills.
pub const RMDIR_TRIES: u32 = 5;
/// [`remove_tree`]'s pause between them.
pub const RMDIR_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// Removes `name` in `parent` with everything in it, through directory
/// descriptors: a file or symlink is unlinked (a symlink's target is never
/// touched), a directory is opened `O_NOFOLLOW|O_DIRECTORY`, emptied the
/// same way, then removed. A directory in another mount than its parent
/// (another filesystem, or a bind mount of the same one) is refused
/// ([`FsError::Mount`]): the whole tree is checked first, so a mount
/// anywhere in it refuses before anything is removed, and again as it
/// goes. A directory that is not empty at its removal (a writer added a
/// file) is emptied again and retried; the tree shares one budget of
/// [`RMDIR_TRIES`] such failures, [`RMDIR_PAUSE`] apart, then
/// [`FsError::NotEmpty`]. Nothing there is ok.
pub fn remove_tree(sys: &dyn Sys, parent: &Dir, name: &str) -> Result<(), FsError> {
    check_tree(parent, name)?;
    let mut failures: u32 = 0;
    remove_in(sys, parent, name, &mut failures)
}

/// Refuses a mount anywhere in the tree at `name` (no change).
fn check_tree(parent: &Dir, name: &str) -> Result<(), FsError> {
    if lstat(parent, name)? != Some(Kind::Dir) {
        return Ok(());
    }
    let sub = parent.subdir(name)?;
    same_fs(parent, &sub)?;
    for n in list(&sub)? {
        check_tree(&sub, &n)?;
    }
    Ok(())
}

fn remove_in(sys: &dyn Sys, parent: &Dir, name: &str, failures: &mut u32) -> Result<(), FsError> {
    match lstat(parent, name)? {
        None => Ok(()),
        Some(Kind::Dir) => {
            let sub = parent.subdir(name)?;
            same_fs(parent, &sub)?;
            loop {
                for n in list(&sub)? {
                    remove_in(sys, &sub, &n, failures)?;
                }
                match rmdir(sys, parent, name) {
                    Err(FsError::NotEmpty) => {
                        *failures = failures.saturating_add(1);
                        if *failures >= RMDIR_TRIES {
                            return Err(FsError::NotEmpty);
                        }
                        sys.sleep(RMDIR_PAUSE);
                    }
                    other => return other,
                }
            }
        }
        Some(_) => unlink(sys, parent, name),
    }
}

/// Removes everything in `dir` ([`remove_tree`] for each name).
pub fn empty_dir(sys: &dyn Sys, dir: &Dir) -> Result<(), FsError> {
    for name in list(dir)? {
        remove_tree(sys, dir, &name)?;
    }
    Ok(())
}

/// [`FsError::Mount`] unless both directories are in one mount: on Linux
/// the same `statx` mount id (a bind mount shares its source's `st_dev`;
/// a kernel that doesn't report the id refuses), elsewhere the same
/// `st_dev`.
#[cfg(target_os = "linux")]
fn same_fs(a: &Dir, b: &Dir) -> Result<(), FsError> {
    use rustix::fs::{statx, StatxFlags};
    let id = |d: &Dir| -> Result<u64, FsError> {
        let st = statx(&d.fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
            .map_err(|e| FsError::Io("statx", io::Error::from(e)))?;
        if st.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
            return Err(FsError::Io(
                "statx",
                io::Error::new(io::ErrorKind::Unsupported, "no mount id"),
            ));
        }
        Ok(st.stx_mnt_id)
    };
    if id(a)? == id(b)? {
        Ok(())
    } else {
        Err(FsError::Mount)
    }
}

/// [`FsError::Mount`] unless both directories are on one filesystem.
#[cfg(not(target_os = "linux"))]
fn same_fs(a: &Dir, b: &Dir) -> Result<(), FsError> {
    let sa = rustix::fs::fstat(&a.fd).map_err(|e| FsError::Io("stat", io::Error::from(e)))?;
    let sb = rustix::fs::fstat(&b.fd).map_err(|e| FsError::Io("stat", io::Error::from(e)))?;
    if sa.st_dev == sb.st_dev {
        Ok(())
    } else {
        Err(FsError::Mount)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::docs::{Request, Settings};
    use crate::fakesys::FakeSys;

    const SETTINGS: &str = r#"{"v": 1, "seq": 7, "mode": "C",
 "window": {"days": ["sun"], "start": "03:00", "minutes": 120},
 "grace_days": 14, "updates": "security",
 "written_at": "2026-12-27T10:00:00Z", "actor": "alice"}"#;

    fn now() -> Timestamp {
        "2026-12-27T12:00:00Z".parse().unwrap()
    }

    fn me() -> (u32, u32) {
        (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        )
    }

    /// A temp root with `in/` holding `settings.json` (0640, ours).
    fn setup() -> (tempfile::TempDir, FakeSys) {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("in")).unwrap();
        let f = t.path().join("in/settings.json");
        fs::write(&f, SETTINGS).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let sys = FakeSys::new(t.path(), now());
        (t, sys)
    }

    #[test]
    fn read_input_reads_a_valid_file() {
        let (_t, sys) = setup();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        let s: Settings = read_input(&d, "settings.json", me().0, now()).unwrap();
        assert_eq!(s.seq, 7);
        assert!(matches!(
            read_input::<Settings>(&d, "request.json", me().0, now()),
            Err(InputError::Missing)
        ));
    }

    #[test]
    fn read_input_refuses_symlink() {
        let (t, sys) = setup();
        fs::rename(
            t.path().join("in/settings.json"),
            t.path().join("real.json"),
        )
        .unwrap();
        symlink(
            t.path().join("real.json"),
            t.path().join("in/settings.json"),
        )
        .unwrap();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        let e = read_input::<Settings>(&d, "settings.json", me().0, now()).unwrap_err();
        assert!(matches!(e, InputError::Unreadable), "{e:?}");
        assert_eq!(refused_why(&e), "unreadable");
        // A relative link too.
        fs::remove_file(t.path().join("in/settings.json")).unwrap();
        symlink("../real.json", t.path().join("in/settings.json")).unwrap();
        assert!(matches!(
            read_input::<Settings>(&d, "settings.json", me().0, now()),
            Err(InputError::Unreadable)
        ));
    }

    #[test]
    fn read_input_refuses_wrong_owner() {
        // Runs unprivileged: the file is ours, the expected writer another
        // uid. As root (Linux) the file is also chowned away from root.
        let (t, sys) = setup();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        let other = me().0.checked_add(1).unwrap();
        let e = read_input::<Settings>(&d, "settings.json", other, now()).unwrap_err();
        assert!(matches!(e, InputError::Owner), "{e:?}");
        if me().0 == 0 {
            std::os::unix::fs::chown(t.path().join("in/settings.json"), Some(10001), Some(10001))
                .unwrap();
            assert!(matches!(
                read_input::<Settings>(&d, "settings.json", 0, now()),
                Err(InputError::Owner)
            ));
            let s: Settings = read_input(&d, "settings.json", 10001, now()).unwrap();
            assert_eq!(s.seq, 7);
        }
    }

    #[test]
    fn read_input_refuses_group_write() {
        let (t, sys) = setup();
        let f = t.path().join("in/settings.json");
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        for m in [0o660, 0o642, 0o646] {
            fs::set_permissions(&f, fs::Permissions::from_mode(m)).unwrap();
            let e = read_input::<Settings>(&d, "settings.json", me().0, now()).unwrap_err();
            assert!(matches!(e, InputError::Mode), "{m:o}: {e:?}");
        }
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_input::<Settings>(&d, "settings.json", me().0, now()).is_ok());
    }

    #[test]
    fn read_input_refuses_non_regular_and_large() {
        let (t, sys) = setup();
        fs::create_dir(t.path().join("in/request.json")).unwrap();
        fs::set_permissions(
            t.path().join("in/request.json"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        let e = read_input::<Request>(&d, "request.json", me().0, now()).unwrap_err();
        assert!(matches!(e, InputError::NotRegular), "{e:?}");

        // Over Settings' 4 KiB cap (whitespace counts).
        let big = format!("{SETTINGS}{}", " ".repeat(4096));
        let f = t.path().join("in/settings.json");
        fs::write(&f, big).unwrap();
        let e = read_input::<Settings>(&d, "settings.json", me().0, now()).unwrap_err();
        assert!(matches!(e, InputError::TooLarge), "{e:?}");

        // Invalid JSON → Doc.
        fs::write(&f, b"{").unwrap();
        let e = read_input::<Settings>(&d, "settings.json", me().0, now()).unwrap_err();
        assert!(matches!(e, InputError::Doc(_)), "{e:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_input_fifo_does_not_hang() {
        let (t, sys) = setup();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        rustix::fs::mknodat(
            d.fd(),
            "request.json",
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let _ = t;
        let e = read_input::<Request>(&d, "request.json", me().0, now()).unwrap_err();
        assert!(matches!(e, InputError::NotRegular), "{e:?}");
    }

    #[test]
    fn write_refuses_symlinked_dir() {
        let (t, sys) = setup();
        fs::create_dir(t.path().join("elsewhere")).unwrap();
        symlink(t.path().join("elsewhere"), t.path().join("out")).unwrap();
        assert!(matches!(
            open_dir(&sys, Path::new("/out")),
            Err(FsError::NotDir)
        ));
        // A symlink in the middle of the path, and a relative one.
        fs::create_dir(t.path().join("elsewhere/x")).unwrap();
        assert!(open_dir(&sys, Path::new("/out/x")).is_err());
        symlink("elsewhere", t.path().join("rel")).unwrap();
        assert!(open_dir(&sys, Path::new("/rel")).is_err());
        // A file where a directory is walked; `..`; relative paths.
        assert!(matches!(
            open_dir(&sys, Path::new("/in/settings.json")),
            Err(FsError::NotDir)
        ));
        assert!(matches!(
            open_dir(&sys, Path::new("/in/../in")),
            Err(FsError::BadPath)
        ));
        assert!(matches!(
            open_dir(&sys, Path::new("in")),
            Err(FsError::BadPath)
        ));
        assert!(matches!(
            open_dir(&sys, Path::new("/nope")),
            Err(FsError::Missing)
        ));
        assert!(open_dir(&sys, Path::new("/elsewhere/x")).is_ok());
        assert!(open_dir(&sys, Path::new("/")).is_ok());
    }

    #[test]
    fn write_atomic_writes_mode_owner_and_replaces() {
        let (t, sys) = setup();
        let (uid, gid) = me();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        write_atomic(&d, "status.json", b"one", 0o644, uid, gid).unwrap();
        write_atomic(&d, "status.json", b"two", 0o600, uid, gid).unwrap();
        let p = t.path().join("in/status.json");
        assert_eq!(fs::read(&p).unwrap(), b"two");
        let m = fs::metadata(&p).unwrap();
        assert_eq!((m.mode() & 0o7777, m.uid(), m.gid()), (0o600, uid, gid));
        assert!(matches!(
            write_atomic(&d, "../x", b"", 0o600, uid, gid),
            Err(FsError::BadPath)
        ));
        assert!(matches!(
            write_atomic(&d, "x", b"", 0o4755, uid, gid),
            Err(FsError::BadMode)
        ));

        // A symlink at the name is replaced (renamed over), its target kept.
        fs::write(t.path().join("target"), b"keep").unwrap();
        symlink(t.path().join("target"), t.path().join("in/link.json")).unwrap();
        write_atomic(&d, "link.json", b"new", 0o644, uid, gid).unwrap();
        assert_eq!(fs::read(t.path().join("target")).unwrap(), b"keep");
        assert!(fs::symlink_metadata(t.path().join("in/link.json"))
            .unwrap()
            .file_type()
            .is_file());
    }

    #[test]
    fn write_atomic_leaves_no_temp_on_error() {
        let (t, sys) = setup();
        let (uid, gid) = me();
        // The rename fails: a non-empty directory holds the name.
        fs::create_dir(t.path().join("in/status.json")).unwrap();
        fs::write(t.path().join("in/status.json/x"), b"").unwrap();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        assert!(write_atomic(&d, "status.json", b"{}", 0o644, uid, gid).is_err());
        // A temp planted as a symlink is removed, never written through.
        let tmp = format!(".state.json.tmp-{}", std::process::id());
        fs::write(t.path().join("victim"), b"keep").unwrap();
        symlink(t.path().join("victim"), t.path().join("in").join(&tmp)).unwrap();
        write_atomic(&d, "state.json", b"s", 0o600, uid, gid).unwrap();
        assert_eq!(fs::read(t.path().join("victim")).unwrap(), b"keep");
        let names: Vec<String> = fs::read_dir(t.path().join("in"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(!names.iter().any(|n| n.contains(".tmp-")), "{names:?}");
    }

    #[test]
    fn remove_is_ok_when_missing_and_never_follows() {
        let (t, sys) = setup();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        remove(&d, "settings.json").unwrap();
        remove(&d, "settings.json").unwrap();
        fs::write(t.path().join("target"), b"keep").unwrap();
        symlink(t.path().join("target"), t.path().join("in/l")).unwrap();
        remove(&d, "l").unwrap();
        assert!(t.path().join("target").exists());
        assert!(matches!(remove(&d, ".."), Err(FsError::BadPath)));
    }

    #[test]
    fn refused_why_maps_reader_outcomes() {
        // §21.3, row by row.
        assert_eq!(refused_why(&InputError::TooLarge), "too_large");
        assert_eq!(
            refused_why(&InputError::Doc(DocError::TooLarge)),
            "too_large"
        );
        assert_eq!(refused_why(&InputError::Owner), "owner");
        assert_eq!(refused_why(&InputError::Mode), "owner");
        assert_eq!(refused_why(&InputError::NotRegular), "owner");
        assert_eq!(refused_why(&InputError::Unreadable), "unreadable");
        assert_eq!(
            refused_why(&InputError::Doc(DocError::Field("seq_not_newer"))),
            "seq_not_newer"
        );
        for e in [
            DocError::BadUtf8,
            DocError::UnknownKey,
            DocError::DuplicateKey,
            DocError::MissingKey,
            DocError::NullKey,
            DocError::TrailingData,
            DocError::BadVersion,
            DocError::BadTime,
            DocError::Future,
            DocError::Stale,
            DocError::Syntax,
            DocError::Field("bad_seq"),
            DocError::Field("bad_grace"),
            DocError::Field("duplicate_day"),
        ] {
            assert_eq!(refused_why(&InputError::Doc(e)), "invalid");
        }
        // Every value is one of §21.6's RefusedWhy.
        for w in [
            "too_large",
            "owner",
            "unreadable",
            "seq_not_newer",
            "invalid",
        ] {
            assert!(crate::docs::RefusedWhy::parse(w).is_some(), "{w}");
        }
    }

    #[test]
    fn read_small_and_list_utf8() {
        let (t, sys) = setup();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        fs::write(t.path().join("in/count"), "3\n").unwrap();
        fs::write(t.path().join("in/big"), "x".repeat(40)).unwrap();
        symlink("count", t.path().join("in/link")).unwrap();
        fs::create_dir(t.path().join("in/sub")).unwrap();
        assert_eq!(read_small(&d, "count", 16).unwrap(), b"3\n");
        // More than the cap: refused, never cut.
        assert!(matches!(read_small(&d, "big", 16), Err(FsError::TooLarge)));
        assert_eq!(read_small(&d, "big", 40).unwrap().len(), 40);
        assert!(matches!(
            read_small(&d, "link", 16),
            Err(FsError::NotRegular)
        ));
        assert!(matches!(
            read_small(&d, "sub", 16),
            Err(FsError::NotRegular)
        ));
        assert!(matches!(read_small(&d, "nope", 16), Err(FsError::Missing)));
        assert!(matches!(read_small(&d, "..", 16), Err(FsError::BadPath)));
        assert_eq!(
            list_utf8(&d).unwrap(),
            ["big", "count", "link", "settings.json", "sub"]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn list_utf8_skips_names_that_are_not_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let (t, sys) = setup();
        fs::write(t.path().join("in").join(OsStr::from_bytes(b"bad\xff")), "").unwrap();
        let d = open_dir(&sys, Path::new("/in")).unwrap();
        assert!(matches!(list(&d), Err(FsError::BadPath)));
        assert_eq!(list_utf8(&d).unwrap(), ["settings.json"]);
    }

    /// A bind mount on the same filesystem has the parent's `st_dev`: the
    /// mount id tells it apart. The Linux test container mounts `/target`
    /// and `/cargo-home` from one filesystem (equal `st_dev`).
    #[cfg(target_os = "linux")]
    #[test]
    fn same_fs_tells_a_bind_mount_by_its_mount_id() {
        let sys = FakeSys::new(Path::new("/"), now());
        let Ok(root) = open_dir(&sys, Path::new("/")) else {
            return;
        };
        let (Ok(target), Ok(cargo_home)) = (root.subdir("target"), root.subdir("cargo-home"))
        else {
            eprintln!("SKIP same_fs_tells_a_bind_mount_by_its_mount_id: no /target and /cargo-home mounts");
            return;
        };
        let (a, b) = (
            rustix::fs::fstat(&target.fd).unwrap(),
            rustix::fs::fstat(&cargo_home.fd).unwrap(),
        );
        if a.st_dev != b.st_dev {
            eprintln!("SKIP same_fs_tells_a_bind_mount_by_its_mount_id: /target and /cargo-home differ in st_dev");
            return;
        }
        assert!(matches!(same_fs(&target, &cargo_home), Err(FsError::Mount)));
        // Two directories in one mount pass.
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("sub")).unwrap();
        let top = open_dir(&sys, t.path()).unwrap();
        let sub = top.subdir("sub").unwrap();
        same_fs(&top, &sub).unwrap();
    }
}
