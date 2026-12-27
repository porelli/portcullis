//! syscall — errno text from Go's Linux errno tables.
//!
//! The errno strings are Go 1.27.4's Linux errno tables for amd64 and
//! arm64 (they differ at 133), pinned by tests/vectors/syscall_errno_amd64.json
//! and syscall_errno_arm64.json; syscall_table.rs's header records the
//! one-off command that produced them from those vector files.

include!("syscall_table.rs");

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "gocompat::syscall has Go's errno tables for x86_64 (amd64) and aarch64 (arm64) only"
);

/// The table of the architecture this is built for (Go's GOARCH).
#[cfg(target_arch = "x86_64")]
const ERRNO_STRINGS: &[(i32, &str)] = ERRNO_AMD64;
#[cfg(target_arch = "aarch64")]
const ERRNO_STRINGS: &[(i32, &str)] = ERRNO_ARM64;

fn lookup(table: &[(i32, &str)], errno: i32) -> String {
    for &(num, text) in table {
        if num == errno {
            return text.to_string();
        }
    }
    format!("errno {}", errno)
}

/// errno_text returns Go's `syscall.Errno(errno).Error()` on linux for the
/// architecture this is built for. Unknown errno numbers return "errno N".
pub fn errno_text(errno: i32) -> String {
    lookup(ERRNO_STRINGS, errno)
}

/// Go's text from the table of `goarch` (`"amd64"` or `"arm64"`; None for
/// any other), so the tests check both tables on any host.
#[doc(hidden)]
pub fn errno_text_for_goarch(goarch: &str, errno: i32) -> Option<String> {
    match goarch {
        "amd64" => Some(lookup(ERRNO_AMD64, errno)),
        "arm64" => Some(lookup(ERRNO_ARM64, errno)),
        _ => None,
    }
}
