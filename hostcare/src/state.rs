//! `hostcare`'s state directory and `state.json` (contract §21.1, §21.8).
//! The format is internal; it must not exceed 1 MiB. Task 11 brings the
//! directory and the settings `enable` stores (source `cli`); Task 12 adds
//! the rest of §21.8's contents.

use std::fmt;
use std::path::Path;

use rustix::fs::Mode;
use serde::{Deserialize, Serialize};

use crate::docs::StoredSettings;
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

/// `state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// The last applied settings, their source and seq (§21.8).
    pub settings: Option<StoredSettings>,
}

/// A state directory or file failure.
#[derive(Debug)]
pub enum StateError {
    /// A file operation.
    Fs(FsError),
    /// The state dir isn't `hostcare`'s own (owner, or a group or other
    /// bit).
    NotOurs,
    /// `state.json` doesn't decode.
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

/// Reads `state.json` in the state dir; missing is the empty state.
pub fn load(dir: &Dir) -> Result<State, StateError> {
    match safefs::read_regular(dir, STATE_NAME, STATE_CAP) {
        Ok((bytes, _)) => serde_json::from_slice(&bytes).map_err(|_| StateError::Invalid),
        Err(FsError::Missing) => Ok(State::default()),
        Err(e) => Err(e.into()),
    }
}

/// Writes `state.json` (`0600`, [`Sys::own_ids`]) atomically.
pub fn save(sys: &dyn Sys, dir: &Dir, s: &State) -> Result<(), StateError> {
    let bytes = serde_json::to_vec(s).map_err(|_| StateError::Invalid)?;
    if bytes.len() > STATE_CAP {
        return Err(StateError::TooLarge);
    }
    let (uid, gid) = sys.own_ids();
    sys.fs_event(&FsEvent::Write(&dir.path().join(STATE_NAME)));
    safefs::write_atomic(dir, STATE_NAME, &bytes, 0o600, uid, gid)?;
    Ok(())
}
