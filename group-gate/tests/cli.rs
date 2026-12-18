#![allow(clippy::expect_used)]

use std::process::Command;

#[test]
fn cli_unknown_subcommand_exits_2() {
    let binary_path = env!("CARGO_BIN_EXE_group-gate");
    let output = Command::new(binary_path)
        .arg("frob")
        .output()
        .expect("failed to execute group-gate");

    assert_eq!(
        output.status.code(),
        Some(2),
        "Expected exit code 2, got {:?}",
        output.status.code()
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("usage: group-gate"),
        "stderr should contain 'usage: group-gate', got: {}",
        stderr
    );
}
