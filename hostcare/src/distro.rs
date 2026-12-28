//! Which distribution this host runs (contract §21.14 `check-host`), from
//! `<root>/etc/os-release` in the freedesktop format. Supported: a release
//! with a row in the end-of-life table (`eol.rs`); anything else, or a file
//! that can't be read or parsed, is [`Unsupported`].

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use rustix::fs::{openat, readlinkat, Mode, OFlags};
use rustix::io::Errno;

use crate::docs::OsFamily;
use crate::eol;
use crate::safefs::{open_dir, Dir};
use crate::sys::Sys;

/// §21.6 `os.family`.
pub type Family = OsFamily;

const NAME: &str = "os-release";

/// The largest os-release read.
const CAP: usize = 64 * 1024;

/// A supported host. The strings fit §21.6's `os` bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distro {
    pub family: Family,
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
    /// `/usr/bin/dnf5` exists.
    pub dnf5: bool,
}

/// Why the host is unsupported: `check-host` prints `unsupported <reason>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

/// Detects the distribution. The reason of a refusal ends with the
/// supported list.
pub fn detect(sys: &dyn Sys) -> Result<Distro, Unsupported> {
    identify(sys).map_err(|why| Unsupported(format!("{why} (host care supports {})", supported())))
}

/// [`detect`], with the bare reason.
fn identify(sys: &dyn Sys) -> Result<Distro, String> {
    let bytes = read_os_release(sys).map_err(|e| format!("os-release is {e}"))?;
    let os = std::str::from_utf8(&bytes)
        .ok()
        .and_then(parse)
        .ok_or("os-release is malformed")?;
    // Validated before they are echoed or reported (§21.6 `os`).
    let id = os
        .id
        .filter(|v| fits(v, |b| b.is_ascii_lowercase() || b.is_ascii_digit()))
        .ok_or("os-release has no valid ID")?;
    let version_id = os
        .version_id
        .filter(|v| fits(v, |b| b.is_ascii_alphanumeric()))
        .ok_or("os-release has no valid VERSION_ID")?;
    let family = match id.as_str() {
        "debian" => Some(OsFamily::Debian),
        "ubuntu" => Some(OsFamily::Ubuntu),
        "fedora" => Some(OsFamily::Fedora),
        "rhel" | "almalinux" | "rocky" => Some(OsFamily::Rhel),
        _ => None,
    };
    let family = family
        .filter(|f| eol::lookup(*f, eol::row_version(*f, &version_id)).is_some())
        .ok_or_else(|| format!("{id} {version_id}"))?;
    let pretty_name = os
        .pretty_name
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("{id} {version_id}"))
        .chars()
        .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
        .take(128)
        .collect();
    // A lookup only: the distributions ship it as a file or a symlink.
    let dnf5 = sys.root().join("usr/bin/dnf5").symlink_metadata().is_ok();
    Ok(Distro {
        family,
        id,
        version_id,
        pretty_name,
        dnf5,
    })
}

/// `Debian 12/13, …`, from the end-of-life table's rows.
fn supported() -> String {
    let mut out = String::new();
    let mut last = None;
    for r in eol::TABLE {
        if last == Some(r.family) {
            out.push('/');
        } else {
            if last.is_some() {
                out.push_str(", ");
            }
            out.push_str(match r.family {
                OsFamily::Debian => "Debian ",
                OsFamily::Ubuntu => "Ubuntu ",
                OsFamily::Fedora => "Fedora ",
                OsFamily::Rhel => "RHEL-family ",
            });
            last = Some(r.family);
        }
        out.push_str(r.version);
    }
    out
}

/// 1–32 bytes, each accepted by `class` or one of `.`, `_`, `-`.
fn fits(v: &str, class: fn(u8) -> bool) -> bool {
    (1..=32).contains(&v.len())
        && v.bytes()
            .all(|b| class(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// Why os-release couldn't be read.
enum ReadError {
    Missing,
    Unreadable,
    TooLarge,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReadError::Missing => "missing",
            ReadError::Unreadable => "unreadable",
            ReadError::TooLarge => "too large",
        })
    }
}

/// `/etc/os-release`, else `/usr/lib/os-release` (os-release(5)). Every
/// distribution ships the first as a link to the second: that link, and no
/// other, is followed (by opening its target without following).
fn read_os_release(sys: &dyn Sys) -> Result<Vec<u8>, ReadError> {
    let etc = open_dir(sys, Path::new("/etc")).map_err(|_| ReadError::Unreadable)?;
    match readlinkat(etc.fd(), NAME, Vec::new()) {
        Ok(target) => {
            let standard = [b"../usr/lib/os-release".as_slice(), b"/usr/lib/os-release"];
            if !standard.contains(&target.to_bytes()) {
                return Err(ReadError::Unreadable);
            }
        }
        // Not a link.
        Err(Errno::INVAL) => return read_capped(&etc),
        Err(Errno::NOENT) => {}
        Err(_) => return Err(ReadError::Unreadable),
    }
    let lib = open_dir(sys, Path::new("/usr/lib")).map_err(|_| ReadError::Unreadable)?;
    read_capped(&lib)
}

/// The regular file `os-release` in `dir`, not followed, at most [`CAP`]
/// bytes.
fn read_capped(dir: &Dir) -> Result<Vec<u8>, ReadError> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = openat(dir.fd(), NAME, flags, Mode::empty()).map_err(|e| match e {
        Errno::NOENT => ReadError::Missing,
        _ => ReadError::Unreadable,
    })?;
    let file = File::from(fd);
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(ReadError::Unreadable);
    }
    let cap = u64::try_from(CAP).map_err(|_| ReadError::TooLarge)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ReadError::Unreadable)?;
    if bytes.len() > CAP {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

/// The keys used.
#[derive(Default)]
struct OsRelease {
    id: Option<String>,
    version_id: Option<String>,
    pretty_name: Option<String>,
}

/// Parses the freedesktop format; `None` for any malformed line. A key given
/// twice keeps its last value (a shell would).
fn parse(text: &str) -> Option<OsRelease> {
    let mut os = OsRelease::default();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, raw) = line.split_once('=')?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let value = unquote(raw)?;
        match key {
            "ID" => os.id = Some(value),
            "VERSION_ID" => os.version_id = Some(value),
            "PRETTY_NAME" => os.pretty_name = Some(value),
            _ => {}
        }
    }
    Some(os)
}

/// A value: bare, `'literal'`, or `"quoted"` with the escapes `\$`, `\"`,
/// `\\` and ``\` ``.
fn unquote(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let value = rest.strip_suffix('\'')?;
        return (!value.contains('\'')).then(|| value.to_owned());
    }
    let Some(rest) = raw.strip_prefix('"') else {
        return Some(raw.to_owned());
    };
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            // The closing quote ends the line.
            '"' => return chars.next().is_none().then_some(out),
            '\\' => {
                let next = chars.next()?;
                if !matches!(next, '$' | '"' | '\\' | '`') {
                    out.push('\\');
                }
                out.push(next);
            }
            c => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;
    use crate::eol::EolState;
    use crate::fakesys::FakeSys;

    fn fixture(name: &str) -> String {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/os-release");
        fs::read_to_string(dir.join(name)).unwrap()
    }

    /// A temp root laid out as the distributions ship it:
    /// `/etc/os-release -> ../usr/lib/os-release`.
    fn host(content: &[u8]) -> (tempfile::TempDir, FakeSys) {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("etc")).unwrap();
        fs::create_dir_all(t.path().join("usr/lib")).unwrap();
        fs::create_dir_all(t.path().join("usr/bin")).unwrap();
        fs::write(t.path().join("usr/lib/os-release"), content).unwrap();
        symlink("../usr/lib/os-release", t.path().join("etc/os-release")).unwrap();
        let sys = FakeSys::new(t.path(), "2026-12-28T12:00:00Z".parse().unwrap());
        (t, sys)
    }

    fn detect_text(content: &str) -> Result<Distro, Unsupported> {
        let (_t, sys) = host(content.as_bytes());
        detect(&sys)
    }

    const LIST: &str = "(host care supports Debian 12/13, Ubuntu 24.04/26.04, Fedora 44/45, \
                        RHEL-family 9/10)";

    #[test]
    fn detect_each_supported() {
        use OsFamily::{Debian, Fedora, Rhel, Ubuntu};
        let cases = [
            ("debian-12", Debian, "debian", "12", "2028-06-30"),
            ("debian-13", Debian, "debian", "13", "2030-06-30"),
            ("ubuntu-24.04", Ubuntu, "ubuntu", "24.04", "2029-05-31"),
            ("ubuntu-26.04", Ubuntu, "ubuntu", "26.04", "2031-05-29"),
            ("fedora-44", Fedora, "fedora", "44", "2027-06-02"),
            ("fedora-45", Fedora, "fedora", "45", "2027-12-08"),
            ("rhel-9", Rhel, "rhel", "9.9", "2032-05-31"),
            ("rhel-10", Rhel, "rhel", "10.3", "2035-05-31"),
            ("almalinux-9", Rhel, "almalinux", "9.9", "2032-05-31"),
            ("almalinux-10", Rhel, "almalinux", "10.3", "2035-05-31"),
            ("rocky-9", Rhel, "rocky", "9.9", "2032-05-31"),
            ("rocky-10", Rhel, "rocky", "10.3", "2035-05-31"),
        ];
        for (name, family, id, version_id, date) in cases {
            let d = detect_text(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                (d.family, d.id.as_str(), d.version_id.as_str(), d.dnf5),
                (family, id, version_id, false),
                "{name}"
            );
            assert!(!d.pretty_name.is_empty(), "{name}");
            let e = eol::eol(&d).unwrap_or_else(|| panic!("{name}: no row"));
            assert_eq!(e.date.to_string(), date, "{name}");
        }
        let d = detect_text(&fixture("debian-13")).unwrap();
        assert_eq!(d.pretty_name, "Debian GNU/Linux 13 (trixie)");
        let now = "2026-12-28T12:00:00Z".parse().unwrap();
        assert_eq!(
            eol::eol_state(eol::eol(&d).unwrap(), now),
            EolState::Supported
        );
    }

    #[test]
    fn detect_refuses_centos_stream() {
        let e = detect_text(&fixture("centos-9")).unwrap_err();
        assert_eq!(e.0, format!("centos 9 {LIST}"));
    }

    #[test]
    fn detect_refuses_debian_11() {
        let e = detect_text(&fixture("debian-11")).unwrap_err();
        assert_eq!(e.0, format!("debian 11 {LIST}"));
    }

    #[test]
    fn detect_refuses_other_versions() {
        for text in [
            "ID=ubuntu\nVERSION_ID=\"25.10\"\n",
            "ID=ubuntu\nVERSION_ID=24\n",
            "ID=debian\nVERSION_ID=12.1\n",
            "ID=fedora\nVERSION_ID=43\n",
            "ID=rhel\nVERSION_ID=8.10\n",
            "ID=rocky\nVERSION_ID=90\n",
            "ID=rhel\nVERSION_ID=9.junk\n",
            "ID=rhel\nVERSION_ID=9.\n",
            "ID=rocky\nVERSION_ID=10.0junk\n",
            "ID=almalinux\nVERSION_ID=9.5.1\n",
            "ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID=24.04\n",
        ] {
            let e = detect_text(text).unwrap_err();
            assert!(e.0.ends_with(LIST), "{text}: {e}");
        }
    }

    #[test]
    fn detect_takes_the_rhel_family_major() {
        for version_id in ["10", "10.0"] {
            let d = detect_text(&format!("ID=rhel\nVERSION_ID={version_id}\n")).unwrap();
            assert_eq!(d.version_id, version_id);
            let e = eol::eol(&d).unwrap();
            assert_eq!(e.date.to_string(), "2035-05-31");
        }
    }

    #[test]
    fn detect_takes_a_duplicate_keys_last_value() {
        let d = detect_text("ID=centos\nVERSION_ID=12\nID=debian\nVERSION_ID=13\n").unwrap();
        assert_eq!((d.id.as_str(), d.version_id.as_str()), ("debian", "13"));
        assert!(detect_text("ID=debian\nVERSION_ID=13\nVERSION_ID=11\n").is_err());
    }

    #[test]
    fn detect_parses_the_freedesktop_format() {
        let text = "# c\n\n  ID='debian'\nVERSION_ID=\"13\"\nX_UNKNOWN=\"a b\"\n\
                    PRETTY_NAME=\"a \\\"b\\\" \\$c \\\\ \\` \\n é\"\n";
        let d = detect_text(text).unwrap();
        assert_eq!(d.id, "debian");
        assert_eq!(d.version_id, "13");
        // Only \$ \" \\ \` are escapes; non-ASCII is replaced (§21.6).
        assert_eq!(d.pretty_name, "a \"b\" $c \\ ` \\n ?");

        let d = detect_text("ID=debian\nVERSION_ID=13\n").unwrap();
        assert_eq!(d.pretty_name, "debian 13");
        let long = format!(
            "ID=debian\nVERSION_ID=13\nPRETTY_NAME={}\n",
            "a".repeat(300)
        );
        assert_eq!(detect_text(&long).unwrap().pretty_name.len(), 128);
    }

    #[test]
    fn detect_fails_closed() {
        let large = format!("ID=debian\nVERSION_ID=13\n#{}\n", "a".repeat(CAP));
        let cases: [(&[u8], &str); 10] = [
            (b"", "os-release has no valid ID"),
            (b"VERSION_ID=13\n", "os-release has no valid ID"),
            (b"ID=debian\n", "os-release has no valid VERSION_ID"),
            (
                b"ID=\"De bian\"\nVERSION_ID=13\n",
                "os-release has no valid ID",
            ),
            (
                b"ID=debian\nVERSION_ID=\"1\x1b[2J\"\n",
                "os-release has no valid VERSION_ID",
            ),
            (b"ID=debian\nVERSION_ID=\"13\n", "os-release is malformed"),
            (b"ID=debian\nVERSION_ID='13'x\n", "os-release is malformed"),
            (
                b"ID=debian\nVERSION_ID=13\nnonsense\n",
                "os-release is malformed",
            ),
            (
                b"ID=debian\nVERSION_ID=13\nX=\xff\n",
                "os-release is malformed",
            ),
            (large.as_bytes(), "os-release is too large"),
        ];
        for (content, why) in cases {
            let (_t, sys) = host(content);
            let e = detect(&sys).unwrap_err();
            assert!(e.0.starts_with(why), "{why}: {e}");
            assert!(e.0.ends_with(LIST), "{e}");
        }
    }

    #[test]
    fn detect_reads_only_the_standard_places() {
        let content = "ID=debian\nVERSION_ID=13\n";
        let (t, sys) = host(content.as_bytes());
        let etc = t.path().join("etc/os-release");
        // The absolute link, a regular file, and no /etc file at all.
        fs::remove_file(&etc).unwrap();
        symlink("/usr/lib/os-release", &etc).unwrap();
        assert!(detect(&sys).is_ok());
        fs::remove_file(&etc).unwrap();
        assert!(detect(&sys).is_ok());
        fs::write(&etc, "ID=debian\nVERSION_ID=12\n").unwrap();
        assert_eq!(detect(&sys).unwrap().version_id, "12");
        // A link elsewhere is not followed, and there is no fallback.
        fs::remove_file(&etc).unwrap();
        fs::write(t.path().join("etc/other"), content).unwrap();
        symlink("other", &etc).unwrap();
        let e = detect(&sys).unwrap_err();
        assert!(e.0.starts_with("os-release is unreadable"), "{e}");
        // A directory.
        fs::remove_file(&etc).unwrap();
        fs::create_dir(&etc).unwrap();
        assert!(detect(&sys).is_err());
        // The fallback file is itself a link: not followed, from either way in.
        fs::remove_dir(&etc).unwrap();
        let lib = t.path().join("usr/lib/os-release");
        fs::write(t.path().join("usr/lib/other"), content).unwrap();
        fs::remove_file(&lib).unwrap();
        symlink("other", &lib).unwrap();
        for linked in [false, true] {
            if linked {
                symlink("../usr/lib/os-release", &etc).unwrap();
            }
            let e = detect(&sys).unwrap_err();
            assert!(e.0.starts_with("os-release is unreadable"), "{e}");
        }
        // Neither file.
        fs::remove_file(&etc).unwrap();
        fs::remove_file(t.path().join("usr/lib/os-release")).unwrap();
        let e = detect(&sys).unwrap_err();
        assert!(e.0.starts_with("os-release is missing"), "{e}");
    }

    #[test]
    fn detect_finds_dnf5() {
        let (t, sys) = host(fixture("fedora-45").as_bytes());
        assert!(!detect(&sys).unwrap().dnf5);
        // A symlink counts, dangling under the temp root or not.
        symlink("/usr/libexec/dnf5", t.path().join("usr/bin/dnf5")).unwrap();
        assert!(detect(&sys).unwrap().dnf5);
    }
}
