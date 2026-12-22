//! syscall — errno text from Go's Linux errno table.
//!
//! The errno strings are from Go's Linux errno table, extracted once from
//! $(go env GOROOT)/src/syscall/zerrors_linux_amd64.go and pinned by
//! tests/vectors/syscall_errno.json. The table is generated into
//! syscall_table.rs by: `python3 /tmp/gen_errno_table.py > src/syscall_table.rs`
//! from the vector file, then included here.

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
