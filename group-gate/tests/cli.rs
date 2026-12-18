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

#[test]
fn cli_no_args_not_implemented() {
    let binary_path = env!("CARGO_BIN_EXE_group-gate");
    let output = Command::new(binary_path)
        .output()
        .expect("failed to execute group-gate");

    assert_eq!(
        output.status.code(),
        Some(2),
        "Expected exit code 2, got {:?}",
        output.status.code()
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.trim(),
        "not yet implemented",
        "stderr should be 'not yet implemented', got: {}",
        stderr
    );
    assert!(
        !stderr.contains("usage:"),
        "stderr should not contain 'usage:', got: {}",
        stderr
    );
}

#[test]
fn cli_healthcheck_not_implemented() {
    let binary_path = env!("CARGO_BIN_EXE_group-gate");
    let output = Command::new(binary_path)
        .arg("healthcheck")
        .output()
        .expect("failed to execute group-gate");

    assert_eq!(output.status.code(), Some(2));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.trim(), "not yet implemented");
    assert!(!stderr.contains("usage:"));
}

#[test]
fn cli_policy_version_not_implemented() {
    let binary_path = env!("CARGO_BIN_EXE_group-gate");
    let output = Command::new(binary_path)
        .arg("policy-version")
        .output()
        .expect("failed to execute group-gate");

    assert_eq!(output.status.code(), Some(2));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.trim(), "not yet implemented");
    assert!(!stderr.contains("usage:"));
}

#[test]
fn cli_policy_check_not_implemented() {
    let binary_path = env!("CARGO_BIN_EXE_group-gate");
    let output = Command::new(binary_path)
        .arg("policy-check")
        .output()
        .expect("failed to execute group-gate");

    assert_eq!(output.status.code(), Some(2));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.trim(), "not yet implemented");
    assert!(!stderr.contains("usage:"));
}
