//! The mount points `/proc/self/mountinfo` lists ([`Sys::mountinfo`]):
//! `disable` refuses a mount at or under a tree it removes (§21.15),
//! before anything changes.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use crate::sys::Sys;

/// Why the mounts can't be listed (the check fails closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountsError(pub String);

impl fmt::Display for MountsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MountsError {}

/// Undoes mountinfo's octal escapes (`\040` a space, `\011` a tab, `\012`
/// a newline, `\134` a backslash); `None` for a malformed one.
fn unescape(field: &str) -> Option<OsString> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i: usize = 0;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            let digits = b.get(i.checked_add(1)?..i.checked_add(4)?)?;
            let mut v: u32 = 0;
            for d in digits {
                if !(b'0'..=b'7').contains(d) {
                    return None;
                }
                v = v
                    .checked_mul(8)?
                    .checked_add(u32::from(d.checked_sub(b'0')?))?;
            }
            out.push(u8::try_from(v).ok()?);
            i = i.checked_add(4)?;
        } else {
            out.push(c);
            i = i.checked_add(1)?;
        }
    }
    Some(OsString::from_vec(out))
}

/// Every mount point, as a host path (below [`Sys::root`]; mounts outside
/// it are left out). A line that doesn't parse is an error.
pub fn mount_points(sys: &dyn Sys) -> Result<Vec<PathBuf>, MountsError> {
    let text = sys
        .mountinfo()
        .map_err(|e| MountsError(format!("/proc/self/mountinfo: {e}")))?;
    let root = sys.root();
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let point = line
            .split(' ')
            .nth(4)
            .and_then(unescape)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| MountsError("/proc/self/mountinfo: a line doesn't parse".to_owned()))?;
        if root == Path::new("/") {
            out.push(point);
        } else if let Ok(rest) = point.strip_prefix(root) {
            out.push(Path::new("/").join(rest));
        }
    }
    Ok(out)
}

/// The first mount point at or under one of `trees` (host paths), in
/// `trees`' order.
pub fn first_under(sys: &dyn Sys, trees: &[&str]) -> Result<Option<PathBuf>, MountsError> {
    let points = mount_points(sys)?;
    for t in trees {
        if let Some(p) = points.iter().find(|p| p.starts_with(t)) {
            return Ok(Some(p.clone()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::fakesys::FakeSys;

    #[test]
    fn mountinfo_escapes_and_root() {
        assert_eq!(unescape("a\\040b\\134c").unwrap(), "a b\\c");
        assert!(unescape("a\\04").is_none());
        assert!(unescape("a\\08x").is_none());
        let sys = FakeSys::new(Path::new("/r"), "2026-12-28T12:00:00Z".parse().unwrap());
        sys.set_mountinfo(Some(
            "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:1 / /r/srv/x\\040y rw - ext4 /dev/sda1 rw\n"
                .to_owned(),
        ));
        assert_eq!(mount_points(&sys).unwrap(), [PathBuf::from("/srv/x y")]);
        assert_eq!(
            first_under(&sys, &["/srv/a", "/srv"]).unwrap(),
            Some(PathBuf::from("/srv/x y"))
        );
        assert_eq!(first_under(&sys, &["/srv/x"]).unwrap(), None);
        sys.set_mountinfo(Some("1 0 8:1\n".to_owned()));
        assert!(mount_points(&sys).is_err());
        sys.set_mountinfo(None);
        assert!(mount_points(&sys).is_err());
    }
}
