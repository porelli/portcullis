//! What `hostcare` does as, or for, the operator (contract §21.12 steps 3,
//! 4 and 6, §21.13): the operator's CLI lock, `./portcullis backup`, the
//! post-boot health command, and the operator's engine (the running
//! containers recorded before a reboot, their state after it).
//!
//! Root never runs the operator's code: every command here is
//! `runuser -u <operator> -- env -i PATH=… HOME=<home> […]
//! [XDG_RUNTIME_DIR=<runtime_dir>] <program> …`, in `<checkout>`.
//! Nothing on argv comes from an input file: the config's operator,
//! home, runtime dir and checkout, and container ids that passed
//! [`is_container_id`].

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use rustix::fs::{
    fchmod, flock, fstat, openat, unlinkat, AtFlags, FileType, FlockOperation, Mode, OFlags,
};
use rustix::io::Errno;

use crate::docs::{Config, Operator, Runtime};
use crate::exec::{Cmd, ExecError, Output, User, FIXED_ENV};
use crate::safefs;
use crate::state::{Container, CONTAINERS_MAX};
use crate::sys::Sys;

/// `env`, which empties the operator's environment (`env -i`).
pub const ENV: &str = "/usr/bin/env";
/// §21.12 step 4: the backup's timeout.
pub const BACKUP_TIMEOUT: Duration = Duration::from_secs(2 * 3600);
/// The health command's timeout (one poll).
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(300);
/// An engine command's timeout.
pub const ENGINE_TIMEOUT: Duration = Duration::from_secs(120);
/// An engine listing's output cap (512 ids and names are ~100 KiB).
const LIST_CAP: usize = 1024 * 1024;
/// A container name's bound (the marker's, [`crate::state`]).
const NAME_MAX: usize = 255;

// ---- the CLI lock ----------------------------------------------------------------

/// The operator's CLI lock (`config.lock_file`), held until dropped (the
/// descriptor closes) or the process ends (the reboot).
#[derive(Debug)]
pub struct CliLock {
    _fd: OwnedFd,
}

/// Why the CLI lock wasn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliLockError {
    /// Another process holds it (`cli_lock_held`).
    Busy,
    /// It couldn't be opened or created (a symlink included: refused).
    /// Fail closed: the run treats it as held.
    Fs(String),
}

impl fmt::Display for CliLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliLockError::Busy => f.write_str("the CLI lock is held"),
            CliLockError::Fs(e) => write!(f, "the CLI lock: {e}"),
        }
    }
}

fn errno_text(e: Errno) -> String {
    if e == Errno::LOOP {
        "a symlink (refused)".to_owned()
    } else {
        std::io::Error::from(e).to_string()
    }
}

/// Takes the CLI lock without waiting (§21.12 step 3): `config.lock_file`
/// relative to its directory's descriptor (walked without following a
/// symlink). A missing file is created `O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW`,
/// mode `0644`, and `fchown`ed to the operator: the only file whose owner
/// `hostcare` changes is one it created this way. On `EEXIST` it is
/// opened `O_RDWR|O_NOFOLLOW` and its owner is never touched. Then
/// `flock(LOCK_EX|LOCK_NB)`.
pub fn take_cli_lock(sys: &dyn Sys, cfg: &Config) -> Result<CliLock, CliLockError> {
    lock_open(sys, cfg, true)?.ok_or_else(|| CliLockError::Fs("vanished".to_owned()))
}

/// Whether someone holds the CLI lock, without creating its file: a
/// missing file is nobody's lock (`Ok(false)`); otherwise as
/// [`take_cli_lock`] (opened `O_RDWR|O_NOFOLLOW`, never `fchown`ed),
/// tried and released at once.
pub fn probe_cli_lock(sys: &dyn Sys, cfg: &Config) -> Result<bool, CliLockError> {
    match lock_open(sys, cfg, false) {
        Ok(_probe) => Ok(false),
        Err(CliLockError::Busy) => Ok(true),
        Err(e) => Err(e),
    }
}

/// `create`: [`take_cli_lock`]'s open. Without it a missing file is
/// `Ok(None)`.
fn lock_open(sys: &dyn Sys, cfg: &Config, create: bool) -> Result<Option<CliLock>, CliLockError> {
    let fs = CliLockError::Fs;
    let (Some(path), Some(op)) = (cfg.lock_file.as_deref(), cfg.operator.as_ref()) else {
        return Err(fs("config.json names no lock file".to_owned()));
    };
    let p = Path::new(path);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        return Err(fs(format!("{path}: not a file path")));
    };
    let dir =
        safefs::open_dir(sys, parent).map_err(|e| fs(format!("{}: {e}", parent.display())))?;
    let base = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH;
    let first = if create {
        openat(dir.fd(), name, base | OFlags::CREATE | OFlags::EXCL, mode)
    } else {
        Err(Errno::EXIST)
    };
    let fd = match first {
        Ok(fd) => {
            // Ours: created just now. The umask may have cut the mode.
            let owned = fchmod(&fd, mode)
                .map_err(|e| format!("{path}: chmod: {}", errno_text(e)))
                .and_then(|()| {
                    std::os::unix::fs::fchown(&fd, Some(op.uid), Some(op.gid))
                        .map_err(|e| format!("{path}: chown: {e}"))
                });
            if let Err(e) = owned {
                // Never left behind with root's owner: the file just made
                // goes again.
                let _ = unlinkat(dir.fd(), name, AtFlags::empty());
                return Err(fs(e));
            }
            fd
        }
        Err(Errno::EXIST) => match openat(dir.fd(), name, base, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(e) => return Err(fs(format!("{path}: {}", errno_text(e)))),
        },
        Err(e) => return Err(fs(format!("{path}: {}", errno_text(e)))),
    };
    let st = fstat(&fd).map_err(|e| fs(format!("{path}: {}", errno_text(e))))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(fs(format!("{path}: not a regular file")));
    }
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(CliLock { _fd: fd })),
        Err(Errno::WOULDBLOCK) => Err(CliLockError::Busy),
        Err(e) => Err(fs(format!("{path}: flock: {}", errno_text(e)))),
    }
}

// ---- commands as the operator ---------------------------------------------------------

/// `<as operator> <prog> <args…>` in `<checkout>`: `runuser -u <operator>
/// -- env -i PATH=… HOME=<home> <extra…> [XDG_RUNTIME_DIR=<runtime_dir>]
/// <prog> <args…>`. `None` without an operator or a checkout (a node that
/// runs no `./portcullis`) or with a user name `runuser` must not get.
pub fn as_operator(cfg: &Config, extra: &[&str], prog: &str, args: &[&str]) -> Option<Cmd> {
    let op: &Operator = cfg.operator.as_ref()?;
    let checkout = cfg.checkout.as_deref()?;
    let user = User::new(&op.user)?;
    let mut argv: Vec<OsString> = vec!["-i".into()];
    let path = FIXED_ENV
        .iter()
        .find(|(k, _)| *k == "PATH")
        .map_or("/usr/sbin:/usr/bin:/sbin:/bin", |(_, v)| *v);
    argv.push(format!("PATH={path}").into());
    argv.push(format!("HOME={}", op.home).into());
    argv.extend(extra.iter().map(OsString::from));
    if let Some(rt) = &op.runtime_dir {
        argv.push(format!("XDG_RUNTIME_DIR={rt}").into());
    }
    argv.push(prog.into());
    argv.extend(args.iter().map(OsString::from));
    Some(Cmd::new(ENV).args(argv).as_user(user).cwd(checkout))
}

/// `<checkout>/portcullis`.
fn portcullis(cfg: &Config) -> Option<String> {
    cfg.checkout.as_deref().map(|c| {
        if c == "/" {
            "/portcullis".to_owned()
        } else {
            format!("{c}/portcullis")
        }
    })
}

/// Copies a command's output to hostcare's stderr (the journal), never
/// into the status.
fn to_journal(what: &str, out: &Output) {
    let mut e = std::io::stderr().lock();
    for (stream, bytes) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        if !bytes.is_empty() {
            let _ = writeln!(e, "hostcare: {what} ({stream}):");
            let _ = e.write_all(bytes);
            if !bytes.ends_with(b"\n") {
                let _ = writeln!(e);
            }
        }
    }
}

/// §21.12 step 4: `./portcullis backup` as the operator with
/// `PORTCULLIS_LOCKED=1` (hostcare holds the CLI lock), timeout 2 h. Its
/// output goes to the journal only. `Err` says why (no output in it).
pub fn backup(sys: &dyn Sys, cfg: &Config) -> Result<(), String> {
    let prog = portcullis(cfg).ok_or("config.json names no checkout")?;
    let cmd = as_operator(cfg, &["PORTCULLIS_LOCKED=1"], &prog, &["backup"])
        .ok_or("config.json names no operator")?
        .timeout(BACKUP_TIMEOUT);
    match sys.run(&cmd) {
        Ok(out) => {
            to_journal("./portcullis backup", &out);
            if out.success() {
                Ok(())
            } else {
                Err(format!("./portcullis backup exited {}", out.status))
            }
        }
        Err(e) => Err(format!("./portcullis backup {e}")),
    }
}

/// §21.13's health command (primary and worker): `./portcullis status
/// --json` exits 0; on a worker `./portcullis worker status --json` exits
/// 0 and reports the agent `ready`. `Err` names what failed.
pub fn health(sys: &dyn Sys, cfg: &Config, worker: bool) -> Result<(), String> {
    let prog = portcullis(cfg).ok_or("config.json names no checkout")?;
    let (args, shown): (&[&str], &str) = if worker {
        (
            &["worker", "status", "--json"],
            "./portcullis worker status",
        )
    } else {
        (&["status", "--json"], "./portcullis status")
    };
    let cmd = as_operator(cfg, &[], &prog, args)
        .ok_or("config.json names no operator")?
        .timeout(HEALTH_TIMEOUT);
    let out = sys.run(&cmd).map_err(|e| format!("{shown} {e}"))?;
    if !out.success() {
        return Err(format!("{shown} exited {}", out.status));
    }
    if worker && !agent_ready(&out.stdout) {
        return Err(format!("{shown}: the agent isn't ready"));
    }
    Ok(())
}

/// `worker status --json`'s `agent.state` is `ready`.
#[must_use]
pub fn agent_ready(stdout: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(stdout).is_ok_and(|v| {
        v.get("agent")
            .and_then(|a| a.get("state"))
            .and_then(serde_json::Value::as_str)
            == Some("ready")
    })
}

// ---- the operator's engine ------------------------------------------------------------

/// `docker` or `podman` (`None` on kubernetes: the kubelet restarts pods).
fn engine(cfg: &Config) -> Option<&'static str> {
    match cfg.runtime {
        Runtime::Docker => Some("docker"),
        Runtime::Podman => Some("podman"),
        Runtime::Kubernetes => None,
    }
}

/// A full container id: 64 lowercase hex.
#[must_use]
pub fn is_container_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn engine_cmd(cfg: &Config, args: &[&str]) -> Result<Cmd, String> {
    let e = engine(cfg).ok_or("no container engine on this carrier")?;
    Ok(as_operator(cfg, &[], e, args)
        .ok_or("config.json names no operator")?
        .timeout(ENGINE_TIMEOUT)
        .out_cap(LIST_CAP))
}

fn run_engine(sys: &dyn Sys, cmd: &Cmd, what: &str) -> Result<Output, String> {
    match sys.run(cmd) {
        Ok(out) if out.success() && !out.truncated => Ok(out),
        Ok(out) if out.truncated => Err(format!("{what}: output over the cap")),
        Ok(out) => Err(format!("{what} exited {}", out.status)),
        Err(ExecError::NotFound) => Err(format!("{what}: the engine's command is missing")),
        Err(e) => Err(format!("{what} {e}")),
    }
}

/// `ps -q --no-trunc`'s ids, each checked.
#[must_use]
pub fn parse_ps(stdout: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut ids = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if !is_container_id(line) {
            return None;
        }
        if !ids.iter().any(|i| i == line) {
            ids.push(line.to_owned());
        }
    }
    Some(ids)
}

/// `inspect --format '{{.Id}} {{.Name}} {{.HostConfig.RestartPolicy.Name}}'`
/// for `ids`: one line per id, in order; the ones whose policy is
/// `unless-stopped` or `always` (name without its leading `/`).
#[must_use]
pub fn parse_inspect_policies(stdout: &[u8], ids: &[String]) -> Option<Vec<Container>> {
    let text = std::str::from_utf8(stdout).ok()?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    if lines.len() != ids.len() {
        return None;
    }
    let mut keep = Vec::new();
    for (line, want) in lines.iter().zip(ids) {
        let mut it = line.splitn(3, ' ');
        let (id, name, policy) = (it.next()?, it.next()?, it.next().unwrap_or(""));
        let name = name.strip_prefix('/').unwrap_or(name);
        let name_ok = !name.is_empty()
            && name.len() <= NAME_MAX
            && name.bytes().all(|b| b.is_ascii_graphic());
        if id != want.as_str() || !name_ok {
            return None;
        }
        if matches!(policy, "unless-stopped" | "always") {
            keep.push(Container {
                id: id.to_owned(),
                name: name.to_owned(),
            });
        }
    }
    Some(keep)
}

/// §21.12 step 6: the operator's engine's running containers whose
/// restart policy is `unless-stopped` or `always`, listed as the operator.
/// Kubernetes: empty. `Err` (`container_list_failed`): either command
/// failed, its output didn't parse, or more than [`CONTAINERS_MAX`].
pub fn running_containers(sys: &dyn Sys, cfg: &Config) -> Result<Vec<Container>, String> {
    if engine(cfg).is_none() {
        return Ok(Vec::new());
    }
    let ps = engine_cmd(cfg, &["ps", "-q", "--no-trunc"])?;
    let out = run_engine(sys, &ps, "ps")?;
    let ids = parse_ps(&out.stdout).ok_or("ps: unexpected output")?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut args: Vec<&str> = vec![
        "inspect",
        "--format",
        "{{.Id}} {{.Name}} {{.HostConfig.RestartPolicy.Name}}",
    ];
    args.extend(ids.iter().map(String::as_str));
    let inspect = engine_cmd(cfg, &args)?;
    let out = run_engine(sys, &inspect, "inspect")?;
    let keep = parse_inspect_policies(&out.stdout, &ids).ok_or("inspect: unexpected output")?;
    if keep.len() > CONTAINERS_MAX {
        return Err(format!(
            "{} containers with a restart policy (at most {CONTAINERS_MAX})",
            keep.len()
        ));
    }
    Ok(keep)
}

/// A recorded container's state after the reboot (§21.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CState {
    /// Running, not restarting, and healthy when it has a healthcheck.
    Up,
    /// It exists but isn't running (or is restarting).
    Down,
    /// Running, but its healthcheck isn't `healthy` (yet).
    Unhealthy,
    /// `inspect` failed: missing (or the engine didn't answer).
    Missing,
}

/// `inspect --format '{{.State.Running}} {{.State.Restarting}}
/// {{if .State.Health}}{{.State.Health.Status}}{{end}}'`'s line.
#[must_use]
pub fn parse_state(stdout: &[u8]) -> CState {
    let Ok(text) = std::str::from_utf8(stdout) else {
        return CState::Missing;
    };
    let line = text.trim_end_matches('\n');
    let mut it = line.split(' ');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some("true"), Some("false"), Some(""), None) => CState::Up,
        (Some("true"), Some("false"), Some("healthy"), None) => CState::Up,
        (Some("true"), Some("false"), Some(_), None) => CState::Unhealthy,
        (Some("true" | "false"), Some("true" | "false"), Some(_), None) => CState::Down,
        _ => CState::Missing,
    }
}

/// One recorded container's state, asked as the operator.
pub fn container_state(sys: &dyn Sys, cfg: &Config, id: &str) -> CState {
    if !is_container_id(id) {
        return CState::Missing;
    }
    let Ok(cmd) = engine_cmd(
        cfg,
        &[
            "inspect",
            "--format",
            "{{.State.Running}} {{.State.Restarting}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
            id,
        ],
    ) else {
        return CState::Missing;
    };
    match sys.run(&cmd) {
        Ok(out) if out.success() => parse_state(&out.stdout),
        _ => CState::Missing,
    }
}

/// `inspect --format '{{.State.FinishedAt}}'`'s line (ruling C50): Docker
/// prints RFC 3339 (`2027-01-03T03:30:00.123456789Z`), Podman Go's time
/// format (`2027-01-03 03:30:00.123456789 +0000 UTC`). `None`: anything
/// else, or the zero time (never stopped): never a reason to start.
#[must_use]
pub fn parse_finished_at(stdout: &[u8]) -> Option<jiff::Timestamp> {
    let text = std::str::from_utf8(stdout).ok()?.trim_end_matches('\n');
    if text.contains('\n') {
        return None;
    }
    let mut it = text.split(' ');
    let t = match (it.next(), it.next(), it.next(), it.next(), it.next()) {
        (Some(one), None, None, None, None) => one.parse::<jiff::Timestamp>().ok()?,
        (Some(date), Some(time), Some(off), Some(_zone), None) => {
            let (sign, hh, mm) = (off.get(..1)?, off.get(1..3)?, off.get(3..5)?);
            if off.len() != 5 || !matches!(sign, "+" | "-") {
                return None;
            }
            format!("{date}T{time}{sign}{hh}:{mm}")
                .parse::<jiff::Timestamp>()
                .ok()?
        }
        _ => return None,
    };
    (t.as_second() > 0).then_some(t)
}

/// When one recorded container last stopped, asked as the operator
/// ([`parse_finished_at`]; `None` when the inspect fails).
pub fn container_finished_at(sys: &dyn Sys, cfg: &Config, id: &str) -> Option<jiff::Timestamp> {
    if !is_container_id(id) {
        return None;
    }
    let cmd = engine_cmd(cfg, &["inspect", "--format", "{{.State.FinishedAt}}", id]).ok()?;
    match sys.run(&cmd) {
        Ok(out) if out.success() && !out.truncated => parse_finished_at(&out.stdout),
        _ => None,
    }
}

/// Starts one recorded container as the operator (`<engine> start <id>`).
pub fn start_container(sys: &dyn Sys, cfg: &Config, id: &str) -> Result<(), String> {
    if !is_container_id(id) {
        return Err("not a container id".to_owned());
    }
    let cmd = engine_cmd(cfg, &["start", id])?;
    run_engine(sys, &cmd, "start").map(|_| ())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn id(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    /// C50: Docker's and Podman's FinishedAt; anything else, or the zero
    /// time, is unknown.
    #[test]
    fn finished_at_both_engines() {
        let want: jiff::Timestamp = "2027-01-03T03:30:00.123456789Z".parse().unwrap();
        assert_eq!(
            parse_finished_at(b"2027-01-03T03:30:00.123456789Z\n"),
            Some(want)
        );
        assert_eq!(
            parse_finished_at(b"2027-01-03 03:30:00.123456789 +0000 UTC\n"),
            Some(want)
        );
        assert_eq!(
            parse_finished_at(b"2027-01-03 04:30:00.123456789 +0100 CET\n"),
            Some(want)
        );
        for bad in [
            &b""[..],
            b"0001-01-01T00:00:00Z\n",
            b"0001-01-01 00:00:00 +0000 UTC\n",
            b"yesterday\n",
            b"2027-01-03 03:30:00 +00 UTC\n",
            b"2027-01-03 03:30:00 x0000 UTC\n",
            b"2027-01-03T03:30:00Z\n2027-01-03T03:30:00Z\n",
            b"\xff\n",
        ] {
            assert_eq!(parse_finished_at(bad), None, "{bad:?}");
        }
    }

    /// A lock file whose chown fails (the operator isn't us, and we aren't
    /// root) is removed again: never left behind with our owner.
    #[test]
    fn lock_file_unlinked_when_chown_fails() {
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root's chown never fails here");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("srv/pc")).unwrap();
        let sys = crate::fakesys::FakeSys::new(tmp.path(), jiff::Timestamp::UNIX_EPOCH);
        let me = rustix::process::geteuid().as_raw();
        let other = if me == 4242 { 4343 } else { 4242 };
        let cfg = crate::docs::decode::<Config>(
            format!(
                r#"{{"v": 1, "carrier": "worker", "server": "w1", "holds_core": false,
 "in_dir": "/srv/pc/worker-data/hostcare", "out_dir": "/srv/pc/worker-data/hostcare",
 "textfile_dir": null, "writer_uid": 10001,
 "operator": {{"user": "pc", "uid": {other}, "gid": {other}, "home": "/home/pc", "runtime_dir": null}},
 "checkout": "/srv/pc", "lock_file": "/srv/pc/.portcullis.lock", "runtime": "docker"}}"#
            )
            .as_bytes(),
            jiff::Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        let e = take_cli_lock(&sys, &cfg).err().unwrap();
        assert!(e.to_string().contains("chown"), "{e}");
        assert!(!tmp.path().join("srv/pc/.portcullis.lock").exists());
        // The probe never creates it either.
        assert_eq!(probe_cli_lock(&sys, &cfg), Ok(false));
        assert!(!tmp.path().join("srv/pc/.portcullis.lock").exists());
    }

    #[test]
    fn ps_ids_checked() {
        let a = id('a');
        let b = id('b');
        let out = format!("{a}\n{b}\n{a}\n");
        assert_eq!(parse_ps(out.as_bytes()), Some(vec![a.clone(), b]));
        assert_eq!(parse_ps(b""), Some(vec![]));
        assert_eq!(parse_ps(b"abc\n"), None);
        assert_eq!(parse_ps(format!("{}\n", a.to_uppercase()).as_bytes()), None);
    }

    #[test]
    fn inspect_keeps_restart_policies() {
        let (a, b, c) = (id('a'), id('b'), id('c'));
        let out = format!("{a} /hub unless-stopped\n{b} /tmp no\n{c} web always\n");
        let ids = vec![a.clone(), b.clone(), c.clone()];
        let keep = parse_inspect_policies(out.as_bytes(), &ids).unwrap();
        assert_eq!(
            keep,
            vec![
                Container {
                    id: a.clone(),
                    name: "hub".to_owned()
                },
                Container {
                    id: c.clone(),
                    name: "web".to_owned()
                }
            ]
        );
        // Podman: an empty policy.
        let out = format!("{b} tmp \n");
        assert_eq!(
            parse_inspect_policies(out.as_bytes(), std::slice::from_ref(&b)),
            Some(vec![])
        );
        // Wrong count, wrong id, empty name.
        assert_eq!(parse_inspect_policies(b"", std::slice::from_ref(&a)), None);
        let out = format!("{b} /hub always\n");
        assert_eq!(
            parse_inspect_policies(out.as_bytes(), std::slice::from_ref(&a)),
            None
        );
        let out = format!("{a} / always\n");
        assert_eq!(parse_inspect_policies(out.as_bytes(), &[a]), None);
    }

    #[test]
    fn container_states() {
        assert_eq!(parse_state(b"true false \n"), CState::Up);
        assert_eq!(parse_state(b"true false healthy\n"), CState::Up);
        assert_eq!(parse_state(b"true false starting\n"), CState::Unhealthy);
        assert_eq!(parse_state(b"true false unhealthy\n"), CState::Unhealthy);
        assert_eq!(parse_state(b"false false \n"), CState::Down);
        assert_eq!(parse_state(b"true true \n"), CState::Down);
        assert_eq!(parse_state(b"false true healthy\n"), CState::Down);
        assert_eq!(parse_state(b""), CState::Missing);
        assert_eq!(parse_state(b"yes\n"), CState::Missing);
    }

    #[test]
    fn worker_agent_ready() {
        assert!(agent_ready(
            br#"{"agent":{"state":"ready"},"problem":false}"#
        ));
        assert!(!agent_ready(br#"{"agent":{"state":"enrolling"}}"#));
        assert!(!agent_ready(br#"{"agent":null}"#));
        assert!(!agent_ready(b"not json"));
    }
}
