#![allow(clippy::expect_used)]

use std::process::Command;

#[test]
fn cli_runs_and_refuses_without_edge() {
    let output = Command::new(env!("CARGO_BIN_EXE_forwarder"))
        .env_clear()
        .output()
        .expect("Failed to execute forwarder");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)\n"
    );
}
