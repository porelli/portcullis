#![allow(clippy::expect_used)]

//! The argv dispatch (main.go `main`, invite.go `runInviteCommand`): the
//! refusals that never reach the network. Expected texts are Go 1.27.4's
//! own output (enroll built from enroll/*.go, run on linux).

use std::process::Command;

const USAGE: &str = "usage: enroll invite <user> [-ttl 24h] [-landing https://...]\n";

// flag.FlagSet("invite", ContinueOnError).defaultUsage → PrintDefaults.
const FLAG_USAGE: &str = "Usage of invite:\n  -landing string\n    \thttps URL to land on after the passkey registration (default https://<domain>/)\n  -ttl string\n    \tlifetime (Go duration, default 72h, max 168h)\n";

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_enroll"))
        .args(args)
        .env_clear()
        .output()
        .expect("run enroll");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_usage_exit_2() {
    let flag_error = |msg: &str| format!("{msg}\n{FLAG_USAGE}");
    let cases: Vec<(Vec<&str>, String)> = vec![
        (vec!["invite"], USAGE.to_owned()),
        (vec!["invite", "a", "b"], USAGE.to_owned()),
        (vec!["invite", "-ttl", "1h"], USAGE.to_owned()),
        (vec!["invite", "a", "-ttl", "1h", "b"], USAGE.to_owned()),
        (
            vec!["invite", "-ttl"],
            flag_error("flag needs an argument: -ttl"),
        ),
        (
            vec!["invite", "-x"],
            flag_error("flag provided but not defined: -x"),
        ),
        (vec!["invite", "--=x"], flag_error("bad flag syntax: --=x")),
        (vec!["invite", "-h"], FLAG_USAGE.to_owned()),
    ];
    for (args, stderr) in cases {
        assert_eq!(run(&args), (Some(2), String::new(), stderr), "{args:?}");
    }
}
