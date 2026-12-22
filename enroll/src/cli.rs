//! cli — the argv dispatch (main.go `main`), `enroll invite …`
//! (invite.go `runInviteCommand`) and `enroll healthcheck` (D11).
//!
//! Task 1 is the skeleton: the dispatch and the invite argv checks with
//! Go's `flag` texts. The POST to the loopback listener, the request body
//! and the healthcheck come in Task 7.

use std::ffi::OsString;
use std::io::Write;

/// invite.go `runInviteCommand`'s own usage line.
pub const INVITE_USAGE: &str = "usage: enroll invite <user> [-ttl 24h] [-landing https://...]";

/// What `enroll <argv>` runs.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `enroll invite …` (Go: `len(os.Args) > 1 && os.Args[1] == "invite"`).
    Invite,
    /// `enroll healthcheck` (D11: replaces the image's `wget`).
    Healthcheck,
    /// Anything else, no arguments included: Go starts the server and
    /// ignores the arguments.
    Serve,
}

/// Picks the command from the whole argv (`args[0]` is the program).
pub fn command(args: &[OsString]) -> Command {
    match args.get(1).map(|a| a.as_encoded_bytes()) {
        Some(b"invite") => Command::Invite,
        Some(b"healthcheck") => Command::Healthcheck,
        _ => Command::Serve,
    }
}

/// The invite command's parsed argv.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InviteArgs {
    pub user: String,
    pub ttl: String,
    pub landing: String,
}

/// flag.FlagSet("invite", ContinueOnError)'s defaultUsage: "Usage of
/// invite:" and PrintDefaults (flags sorted by name; a string flag's
/// default "" is its zero value, so no "(default …)" suffix).
const FLAG_USAGE: &str = "Usage of invite:\n  -landing string\n    \thttps URL to land on after the passkey registration (default https://<domain>/)\n  -ttl string\n    \tlifetime (Go duration, default 72h, max 168h)\n";

fn stderr(text: &str) {
    // Go's fmt.Fprint* to os.Stderr ignore write errors.
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// One `FlagSet.parseOne` failure: prints the message and the usage
/// (`failf` → `sprintf` + `usage`).
fn flag_fail(msg: &str) -> i32 {
    stderr(&format!("{msg}\n{FLAG_USAGE}"));
    2
}

/// `fs.Parse(args)` for the two string flags `-ttl` and `-landing`
/// (flag.go `parseOne`). Returns the arguments left after the flags.
fn parse_flags<'a>(mut args: &'a [String], out: &mut InviteArgs) -> Result<&'a [String], i32> {
    loop {
        let Some((s, rest)) = args.split_first() else {
            return Ok(args);
        };
        // A non-flag ("", "-", "x…") stops parsing; it stays an argument.
        let Some(after_dash) = s.strip_prefix('-').filter(|a| !a.is_empty()) else {
            return Ok(args);
        };
        let name = match after_dash.strip_prefix('-') {
            // "--" ends the flags and is consumed.
            Some("") => return Ok(rest),
            Some(n) => n,
            None => after_dash,
        };
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return Err(flag_fail(&format!("bad flag syntax: {s}")));
        }
        args = rest;
        let (name, inline) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (name, None),
        };
        let slot = match name {
            "ttl" => &mut out.ttl,
            "landing" => &mut out.landing,
            "help" | "h" => {
                // flag.ErrHelp: the usage alone; runInviteCommand exits 2.
                stderr(FLAG_USAGE);
                return Err(2);
            }
            _ => {
                return Err(flag_fail(&format!(
                    "flag provided but not defined: -{name}"
                )))
            }
        };
        let value = match inline {
            Some(v) => v.to_owned(),
            None => match args.split_first() {
                Some((v, rest)) => {
                    args = rest;
                    v.clone()
                }
                None => return Err(flag_fail(&format!("flag needs an argument: -{name}"))),
            },
        };
        // stringValue.Set never fails; a repeated flag keeps the last value.
        *slot = value;
    }
}

/// runInviteCommand's argv checks: the user before or after the flags,
/// exactly one user. `Err(code)` after printing Go's text.
pub fn parse_invite_args(args: &[String]) -> Result<InviteArgs, i32> {
    let mut out = InviteArgs::default();
    let mut args = args;
    // Accept the user before or after the flags.
    if let Some((first, rest)) = args.split_first() {
        if !first.starts_with('-') {
            out.user = first.clone();
            args = rest;
        }
    }
    let rest = parse_flags(args, &mut out)?;
    match rest {
        [only] if out.user.is_empty() => out.user = only.clone(),
        [] if !out.user.is_empty() => {}
        _ => {
            stderr(&format!("{INVITE_USAGE}\n"));
            return Err(2);
        }
    }
    Ok(out)
}

/// `enroll invite …`. Task 1: the argv checks only; the POST to
/// 127.0.0.1:8446 is Task 7, so a well-formed invocation fails closed.
pub fn run_invite(args: &[String]) -> i32 {
    match parse_invite_args(args) {
        Err(code) => code,
        Ok(_) => {
            stderr("enroll invite: not ported yet\n");
            1
        }
    }
}

/// `enroll healthcheck` (D11). Task 7; until then it fails closed.
pub fn healthcheck() -> i32 {
    stderr("enroll healthcheck: not ported yet\n");
    1
}
