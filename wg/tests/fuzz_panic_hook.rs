//! libFuzzer's view of a panic (wg/PORTING.md "Fuzzing"): libfuzzer-sys
//! installs a panic hook in `LLVMFuzzerInitialize` that aborts the
//! process on EVERY panic, a caught one too, so a panic the harness
//! expects (the people role's test-hooks Host, caught by the redirect
//! handler's `catch_unwind` and answered 500) is a "deadly signal" there.
//! Here a hook installed first, as libfuzzer-sys's is, counts every panic
//! it sees; every people_http seed and regression must leave it at 0. A
//! test binary of its own: the panic hook is process-wide. Any other
//! panic, the same text raised outside src/people.rs included, must still
//! reach that hook (a real bug still aborts the fuzzer).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

// Only people_http is used here.
#[allow(dead_code)]
#[path = "../fuzz/src/harness.rs"]
mod harness;

use std::path::Path;
use std::sync::Mutex;

/// Every panic the stand-in for libfuzzer-sys's hook saw: where and what.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[test]
fn people_http_never_reaches_the_fuzzer_panic_hook() {
    // libfuzzer-sys's hook (abort) stands in as a counter.
    std::panic::set_hook(Box::new(|info| {
        SEEN.lock().unwrap().push(info.to_string());
    }));
    let mut bad = Vec::new();
    let mut n = 0;
    let mut hook_inputs = 0;
    for kind in ["seeds", "regressions"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join(kind)
            .join("people_http");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().is_some_and(|f| f != ".gitkeep"))
            .collect();
        files.sort();
        for p in files {
            let data = std::fs::read(&p).unwrap();
            if data
                .windows(wg::people::PANIC_HOST.len())
                .any(|w| w == wg::people::PANIC_HOST.as_bytes())
            {
                hook_inputs += 1;
            }
            harness::people_http(&data);
            let seen: Vec<String> = SEEN.lock().unwrap().drain(..).collect();
            if !seen.is_empty() {
                bad.push(format!("{}: {seen:?}", p.display()));
            }
            n += 1;
        }
    }
    // Any other panic (a real bug) still reaches the fuzzer's hook, also
    // one with the same text raised elsewhere.
    let other = std::panic::catch_unwind(|| panic!("another panic"));
    let same_text_elsewhere =
        std::panic::catch_unwind(|| std::panic::panic_any(wg::people::PANIC_MESSAGE));
    let passed: Vec<String> = SEEN.lock().unwrap().drain(..).collect();
    // The default hook back, so the assertions below print.
    let _ = std::panic::take_hook();
    assert!(other.is_err() && same_text_elsewhere.is_err());
    assert_eq!(
        passed.len(),
        2,
        "other panics must reach the hook: {passed:?}"
    );
    assert!(
        bad.is_empty(),
        "a panic reached the fuzzer's panic hook (libFuzzer aborts):\n{}",
        bad.join("\n")
    );
    assert!(n >= 5, "{n} inputs");
    assert!(hook_inputs >= 1, "no input reaches the test-hooks Host");
}
