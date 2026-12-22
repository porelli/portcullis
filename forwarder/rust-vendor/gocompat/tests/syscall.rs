//! Tests for gocompat::syscall pinned by Go oracle vectors (one file per
//! GOARCH the image ships).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, Mismatches};

fn check(goarch: &str) {
    let mut m = Mismatches::default();
    for (i, v) in load(&format!("syscall_errno_{goarch}.json"))
        .iter()
        .enumerate()
    {
        m.checked();
        let errno = i32::try_from(v["in"].as_i64().expect("in")).expect("errno fits i32");
        let want = v["out"].as_str().expect("out");
        let got = gocompat::syscall::errno_text_for_goarch(goarch, errno).expect("goarch");
        if got != want {
            m.add(format!("#{i} errno {errno}: want {want:?}, got {got:?}"));
        }
    }
    m.finish(&format!("syscall_errno_{goarch}"));
}

#[test]
fn errno_vectors_amd64() {
    check("amd64");
}

#[test]
fn errno_vectors_arm64() {
    check("arm64");
}

/// errno_text is the table of the architecture it was built for.
#[test]
fn errno_text_is_the_build_arch_table() {
    let goarch = if cfg!(target_arch = "x86_64") {
        "amd64"
    } else {
        "arm64"
    };
    for errno in 1..=133 {
        assert_eq!(
            Some(gocompat::syscall::errno_text(errno)),
            gocompat::syscall::errno_text_for_goarch(goarch, errno),
            "errno {errno}"
        );
    }
}
