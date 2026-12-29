//! The `hostcare` command (contract §21.14): `hostcare <subcommand>
//! [--config PATH]`, argv only. It reads no environment but
//! `HOSTCARE_TEST_*` in a `test-hooks` build (`RealSys`).
//!
//! Exit codes: 0 ok, 1 failed (stderr says what), 2 usage, 3 unsupported
//! host, 4 not root, 5 config missing or invalid, 6 another `hostcare`
//! holds the run lock. The checks go in that order: usage, root, config,
//! then the subcommand (which takes the lock).

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use hostcare::checks::RunOutcome;
use hostcare::cli::{self, CONFIG_PATH};
use hostcare::docs::{self, Config, Doc, RequestKind, Settings};
use hostcare::run::{self, Health};
use hostcare::sys::{RealSys, Sys};

const USAGE: &str = "usage: hostcare <subcommand> [--config PATH]
  version
  check-host
  enable [--settings-stdin]
  disable
  run
  post-boot [--health ok|unhealthy]
  request --kind reboot_now|reboot_window --actor <a>
  clear-hold --actor <a>
  status [--json]";

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sub {
    Help,
    Version,
    CheckHost,
    Enable { settings_stdin: bool },
    Disable,
    Run,
    PostBoot { health: Option<Health> },
    Request { kind: RequestKind, actor: String },
    ClearHold { actor: String },
    Status { json: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cli {
    sub: Sub,
    config: PathBuf,
}

fn set_once<T>(slot: &mut Option<T>, v: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} given twice"));
    }
    *slot = Some(v);
    Ok(())
}

fn utf8(v: OsString, name: &str) -> Result<String, String> {
    v.into_string()
        .map_err(|_| format!("{name}: not valid UTF-8"))
}

/// Parses argv (without the program name).
fn parse(args: Vec<OsString>) -> Result<Cli, String> {
    use lexopt::prelude::*;
    let mut p = lexopt::Parser::from_args(args);
    let err = |e: lexopt::Error| e.to_string();
    let sub = match p.next().map_err(err)? {
        Some(Value(v)) => utf8(v, "subcommand")?,
        Some(Long("help") | Short('h')) => "help".to_owned(),
        Some(a) => return Err(a.unexpected().to_string()),
        None => return Err("a subcommand is required".to_owned()),
    };
    let mut config: Option<PathBuf> = None;
    let mut settings_stdin = false;
    let mut json = false;
    let mut health: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut actor: Option<String> = None;
    while let Some(arg) = p.next().map_err(err)? {
        match (sub.as_str(), arg) {
            (_, Long("config")) => {
                let v = PathBuf::from(p.value().map_err(err)?);
                set_once(&mut config, v, "--config")?;
            }
            (_, Long("help") | Short('h')) => {
                return Ok(Cli {
                    sub: Sub::Help,
                    config: PathBuf::from(CONFIG_PATH),
                })
            }
            ("enable", Long("settings-stdin")) if !settings_stdin => settings_stdin = true,
            ("status", Long("json")) if !json => json = true,
            ("post-boot", Long("health")) => {
                let v = utf8(p.value().map_err(err)?, "--health")?;
                set_once(&mut health, v, "--health")?;
            }
            ("request", Long("kind")) => {
                let v = utf8(p.value().map_err(err)?, "--kind")?;
                set_once(&mut kind, v, "--kind")?;
            }
            ("request" | "clear-hold", Long("actor")) => {
                let v = utf8(p.value().map_err(err)?, "--actor")?;
                set_once(&mut actor, v, "--actor")?;
            }
            (_, a) => return Err(a.unexpected().to_string()),
        }
    }
    let config = config.unwrap_or_else(|| PathBuf::from(CONFIG_PATH));
    if !config.is_absolute() {
        return Err("--config must be an absolute path".to_owned());
    }
    let need_actor = |a: Option<String>| match a {
        None => Err("--actor is required".to_owned()),
        Some(a) if docs::valid_actor(&a) => Ok(a),
        Some(_) => Err(
            "--actor must be an LLDAP username (^[a-z0-9._-]+$, at most 64 bytes) or cli:<user>"
                .to_owned(),
        ),
    };
    let sub = match sub.as_str() {
        "help" => Sub::Help,
        "version" => Sub::Version,
        "check-host" => Sub::CheckHost,
        "enable" => Sub::Enable { settings_stdin },
        "disable" => Sub::Disable,
        "run" => Sub::Run,
        "post-boot" => Sub::PostBoot {
            health: match health {
                None => None,
                Some(h) => Some(
                    Health::parse(&h).ok_or_else(|| "--health is ok or unhealthy".to_owned())?,
                ),
            },
        },
        "request" => {
            let kind = kind.ok_or_else(|| "--kind is required".to_owned())?;
            Sub::Request {
                kind: RequestKind::parse(&kind)
                    .ok_or_else(|| "--kind is reboot_now or reboot_window".to_owned())?,
                actor: need_actor(actor)?,
            }
        }
        "clear-hold" => Sub::ClearHold {
            actor: need_actor(actor)?,
        },
        "status" => Sub::Status { json },
        other => return Err(format!("unknown subcommand {other:?}")),
    };
    Ok(Cli { sub, config })
}

fn out(text: &str) -> u8 {
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn say(text: &str) -> u8 {
    out(&format!("{text}\n"))
}

fn fail(code: u8, text: &str) -> u8 {
    // Nowhere to report a failed write: the exit code says it.
    let _ = writeln!(std::io::stderr(), "hostcare: {text}");
    code
}

/// `request` / `clear-hold`'s answer: stderr lines, then stdout's; exit 0
/// (§21.14 gives them no other code for these; rulings C40, C41).
fn said_out(said: cli::Said) -> u8 {
    for w in &said.err {
        fail(0, w);
    }
    said.out.map_or(0, |line| say(&line))
}

fn needs_root(sub: &Sub) -> bool {
    matches!(
        sub,
        Sub::Enable { .. }
            | Sub::Disable
            | Sub::Run
            | Sub::PostBoot { .. }
            | Sub::Request { .. }
            | Sub::ClearHold { .. }
    )
}

/// `enable --settings-stdin`'s document (at most its cap + 1 bytes read).
fn settings_from_stdin(sys: &dyn Sys) -> Result<Settings, String> {
    let mut bytes = Vec::new();
    let cap = u64::try_from(Settings::CAP)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    std::io::stdin()
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading the settings on stdin: {e}; nothing was changed"))?;
    docs::decode::<Settings>(&bytes, sys.now()).map_err(|e| {
        format!(
            "the settings on stdin were refused ({}); nothing was changed",
            e.id()
        )
    })
}

fn real_main(args: Vec<OsString>) -> u8 {
    let cli = match parse(args) {
        Ok(c) => c,
        Err(e) => return fail(2, &format!("{e}\n{USAGE}")),
    };
    let sys = match RealSys::new() {
        Ok(s) => s,
        Err(e) => return fail(1, &e.to_string()),
    };
    match &cli.sub {
        Sub::Help => return say(USAGE),
        Sub::Version => return say(&format!("hostcare {}", env!("CARGO_PKG_VERSION"))),
        Sub::CheckHost => {
            return match run::check_host(&sys) {
                Ok(h) => say(&format!(
                    "supported {} {} {}",
                    h.distro.family, h.distro.id, h.distro.version_id
                )),
                Err(why) => match say(&format!("unsupported {why}")) {
                    0 => 3,
                    c => c,
                },
            }
        }
        _ => {}
    }
    if needs_root(&cli.sub) && sys.euid() != 0 {
        return fail(4, "must run as root");
    }
    let cfg: Config = match cli::read_config(&sys, &cli.config) {
        Ok(c) => c,
        // `status` has no exit 5 (§21.14): its failures are 1.
        Err(e) if matches!(cli.sub, Sub::Status { .. }) => return fail(1, &e),
        Err(e) => return fail(5, &e),
    };
    match cli.sub {
        Sub::Help | Sub::Version | Sub::CheckHost => 0,
        Sub::Enable { settings_stdin } => {
            let settings = if settings_stdin {
                match settings_from_stdin(&sys) {
                    Ok(s) => Some(s),
                    Err(e) => return fail(1, &e),
                }
            } else {
                None
            };
            match run::enable(&sys, &cfg, settings) {
                Ok(()) => say("host care is on"),
                Err(e) => fail(e.exit_code(), &e.to_string()),
            }
        }
        Sub::Disable => {
            let mut notes = Vec::new();
            match run::disable(&sys, &cfg, &mut notes) {
                Ok(()) => {
                    for n in &notes {
                        let _ = say(n);
                    }
                    say("host care is off")
                }
                Err(e) => fail(e.exit_code(), &e.to_string()),
            }
        }
        Sub::Run => match run::run(&sys, &cfg) {
            Ok(RunOutcome::Finished) => 0,
            Ok(RunOutcome::StepFailed(step)) => fail(
                1,
                &format!("the run's step {step} failed (the status says why)"),
            ),
            Ok(RunOutcome::Stopped) => fail(1, "hostcare stopped unexpectedly"),
            Err(e) => fail(e.exit_code(), &e.to_string()),
        },
        Sub::PostBoot { health } => match run::post_boot(&sys, &cfg, health) {
            Ok(()) => 0,
            Err(e) => fail(e.exit_code(), &e.to_string()),
        },
        Sub::Request { kind, actor } => match cli::request(&sys, &cfg, kind, &actor) {
            // Exit 0 with or without the stderr lines (§21.14 allows
            // `request` 0, 2, 4, 5 only; ruling C40).
            Ok(said) => said_out(said),
            Err(e) => fail(e.exit_code(), &e.to_string()),
        },
        Sub::ClearHold { actor } => match cli::clear_hold(&sys, &cfg, &actor) {
            Ok(said) => said_out(said),
            Err(e) => fail(e.exit_code(), &e.to_string()),
        },
        Sub::Status { json } => match cli::read_status(&sys, &cfg) {
            // `--json`: the file's bytes exactly (ruling C9: §21.6's keys).
            Ok((bytes, _)) if json => match std::io::stdout().write_all(&bytes) {
                Ok(()) => 0,
                Err(_) => 1,
            },
            Ok((_, s)) => out(&cli::status_text(&s)),
            Err(e) => fail(1, &e),
        },
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // A panic never reboots: it ends the command with exit 1 (Task 12b's
    // run also writes its status check `run` from its own guard).
    let code = std::panic::catch_unwind(move || real_main(args))
        .unwrap_or_else(|_| fail(1, "hostcare stopped unexpectedly"));
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn p(args: &[&str]) -> Result<Cli, String> {
        parse(args.iter().map(OsString::from).collect())
    }

    #[test]
    fn parses_every_subcommand() {
        let def = PathBuf::from(CONFIG_PATH);
        let ok = |args: &[&str], sub: Sub| {
            assert_eq!(
                p(args).unwrap(),
                Cli {
                    sub,
                    config: def.clone()
                },
                "{args:?}"
            );
        };
        ok(&["version"], Sub::Version);
        ok(&["check-host"], Sub::CheckHost);
        ok(
            &["enable"],
            Sub::Enable {
                settings_stdin: false,
            },
        );
        ok(
            &["enable", "--settings-stdin"],
            Sub::Enable {
                settings_stdin: true,
            },
        );
        ok(&["disable"], Sub::Disable);
        ok(&["run"], Sub::Run);
        ok(&["post-boot"], Sub::PostBoot { health: None });
        ok(
            &["post-boot", "--health", "ok"],
            Sub::PostBoot {
                health: Some(Health::Ok),
            },
        );
        ok(
            &["post-boot", "--health=unhealthy"],
            Sub::PostBoot {
                health: Some(Health::Unhealthy),
            },
        );
        ok(
            &["request", "--kind", "reboot_now", "--actor", "cli:pc"],
            Sub::Request {
                kind: RequestKind::RebootNow,
                actor: "cli:pc".to_owned(),
            },
        );
        ok(
            &["request", "--actor", "alice", "--kind", "reboot_window"],
            Sub::Request {
                kind: RequestKind::RebootWindow,
                actor: "alice".to_owned(),
            },
        );
        ok(
            &["clear-hold", "--actor", "alice"],
            Sub::ClearHold {
                actor: "alice".to_owned(),
            },
        );
        ok(&["status"], Sub::Status { json: false });
        ok(&["status", "--json"], Sub::Status { json: true });
        assert_eq!(
            p(&["run", "--config", "/tmp/c.json"]).unwrap().config,
            PathBuf::from("/tmp/c.json")
        );
    }

    #[test]
    fn usage_errors() {
        for args in [
            &[][..],
            &["nope"],
            &["version", "extra"],
            &["run", "--json"],
            &["enable", "--settings-stdin", "--settings-stdin"],
            &["status", "--json", "--json"],
            &["post-boot", "--health", "maybe"],
            &["post-boot", "--health"],
            &["request", "--kind", "reboot_now"],
            &["request", "--actor", "a"],
            &["request", "--kind", "soon", "--actor", "a"],
            &[
                "request",
                "--kind",
                "reboot_now",
                "--kind",
                "reboot_now",
                "--actor",
                "a",
            ],
            &["clear-hold"],
            &["run", "--config", "relative.json"],
            &["run", "--config", "/a", "--config", "/b"],
            &["disable", "--actor", "a"],
        ] {
            assert!(p(args).is_err(), "{args:?}");
        }
    }
}
