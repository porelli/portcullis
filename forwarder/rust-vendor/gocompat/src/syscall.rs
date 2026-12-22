//! syscall — errno text from Go's Linux errno table.
//!
//! The errno strings are Go 1.27.4's Linux errno table, pinned by
//! tests/vectors/syscall_errno.json; syscall_table.rs's header records the
//! one-off command that produced it from that vector file.

include!("syscall_table.rs");

/// errno_text returns the error string for the given Linux errno number.
/// Unknown errno numbers return "errno N".
pub fn errno_text(errno: i32) -> String {
    for &(num, text) in ERRNO_STRINGS {
        if num == errno {
            return text.to_string();
        }
    }
    format!("errno {}", errno)
}
