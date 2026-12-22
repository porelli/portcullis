//! Tests for gocompat::syscall pinned by Go oracle vectors.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, Mismatches};

#[test]
fn errno_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("syscall_errno.json").iter().enumerate() {
        m.checked();
        let errno = i32::try_from(v["in"].as_i64().expect("in")).expect("errno fits i32");
        let want = v["out"].as_str().expect("out");
        let got = gocompat::syscall::errno_text(errno);
        if got != want {
            m.add(format!("#{i} errno {errno}: want {want:?}, got {got:?}"));
        }
    }
    m.finish("syscall_errno");
}
