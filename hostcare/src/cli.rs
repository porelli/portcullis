//! The small subcommands of `hostcare` (contract §21.14) and what `main`
//! needs around them: reading `config.json`, `request`, `clear-hold` and
//! `status`.
//!
//! `request` and `clear-hold` never write `state.json` (see `state.rs`,
//! "CLI inputs"): each stores its own file in the state dir, which the
//! next run applies first. So neither waits for, nor fails on, a run that
//! holds the run lock (their exit codes have no "busy").

use std::fmt;
use std::path::Path;

use crate::docs::{self, decode, Carrier, Config, Doc, RequestKind, Status};
use crate::safefs::{self, FsError};
use crate::state::{self, ClearHold, CliRequest, Time, STATE_VERSION};
use crate::sys::Sys;

/// `config.json`'s default path (§21.14).
pub const CONFIG_PATH: &str = "/etc/portcullis-hostcare/config.json";
/// The status file's name in `<out>` (§21.1).
pub const STATUS_NAME: &str = "status.json";

/// A failure of `request` / `clear-hold`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// A bad argument (exit 2).
    Usage(String),
    /// Exit 1: stderr says what.
    Failed(String),
}

impl CliError {
    /// §21.14's exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Failed(_) => 1,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(m) | CliError::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for CliError {}

/// Reads `config.json` at the host path `path` (§21.2): opened through
/// directory descriptors without following a symlink, a regular file
/// owned by root ([`Sys::own_ids`]) without a group or other write bit,
/// at most 8 KiB, decoded strictly. `Err` (exit 5) says why, never the
/// content.
pub fn read_config(sys: &dyn Sys, path: &Path) -> Result<Config, String> {
    let shown = path.display();
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(format!("{shown}: not a file path"));
    };
    if !path.is_absolute() {
        return Err(format!("{shown}: not an absolute path"));
    }
    let dir = safefs::open_dir(sys, parent).map_err(|e| format!("{shown}: {e}"))?;
    let (bytes, meta) = match safefs::read_regular(&dir, name, Config::CAP) {
        Ok(r) => r,
        Err(FsError::Missing) => return Err(format!("{shown} is missing")),
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    if meta.uid != sys.own_ids().0 || meta.mode & 0o022 != 0 {
        return Err(format!(
            "{shown} must be root's own file without a group or other write bit"
        ));
    }
    decode::<Config>(&bytes, sys.now()).map_err(|e| format!("{shown} is invalid ({})", e.id()))
}

fn state_dir(sys: &dyn Sys) -> Result<safefs::Dir, CliError> {
    match state::open(sys) {
        Ok(Some(d)) => Ok(d),
        Ok(None) => Err(CliError::Failed(format!(
            "host care is off on this host ({} is missing): turn it on first; nothing was stored",
            state::STATE_DIR
        ))),
        Err(e) => Err(CliError::Failed(format!("{e}; nothing was stored"))),
    }
}

fn check_actor(actor: &str) -> Result<(), CliError> {
    if docs::valid_actor(actor) {
        Ok(())
    } else {
        Err(CliError::Usage(
            "--actor must be an LLDAP username (^[a-z0-9._-]+$, at most 64 bytes) or cli:<user>"
                .to_owned(),
        ))
    }
}

/// A new CLI request id: 16 lowercase hex from the time, the pid and the
/// request (unique per call; not a secret).
fn new_id(sys: &dyn Sys, kind: RequestKind, actor: &str) -> String {
    let seed = format!(
        "{}:{}:{kind}:{actor}",
        sys.now().as_nanosecond(),
        std::process::id()
    );
    docs::sha256_hex(seed.as_bytes()).chars().take(16).collect()
}

/// `hostcare request --kind … --actor …` (§21.14, §21.4): stores a CLI
/// request (origin `cli`: never held back by the 24 h limit, U1, but its
/// reboot counts toward it; on kubernetes nodeadm's grant still applies,
/// P3). The next run acts on it once. `Ok` is the line to print.
pub fn request(
    sys: &dyn Sys,
    cfg: &Config,
    kind: RequestKind,
    actor: &str,
) -> Result<String, CliError> {
    check_actor(actor)?;
    let dir = state_dir(sys)?;
    let r = CliRequest {
        v: STATE_VERSION,
        id: new_id(sys, kind, actor),
        kind,
        at: Time::at(sys.now()),
        actor: actor.to_owned(),
    };
    state::write_cli_request(sys, &dir, &r)
        .map_err(|e| CliError::Failed(format!("{e}; nothing was stored")))?;
    let grant = if cfg.carrier == Carrier::Kubernetes {
        " (it still waits for nodeadm's maintenance window)"
    } else {
        ""
    };
    Ok(format!(
        "request {} ({kind}) stored: the next run acts on it{grant}",
        r.id
    ))
}

/// `hostcare clear-hold --actor …` (§21.14): reads `state.json`
/// read-only and stores a clear-hold bound to the current hold's exact
/// `since` (ruling C33); the next run clears that hold, and only that one,
/// and records the actor (in `reboot.last.detail` when there is one, and
/// always in the state and the journal, C34). Without a hold it stores
/// nothing. `Ok` is the line to print.
pub fn clear_hold(sys: &dyn Sys, _cfg: &Config, actor: &str) -> Result<String, CliError> {
    check_actor(actor)?;
    let dir = state_dir(sys)?;
    let st = state::load(&dir).map_err(|e| {
        CliError::Failed(format!(
            "{e}: the hold can't be read; nothing was stored (the next run rebuilds the state)"
        ))
    })?;
    let Some(hold) = st.hold else {
        return Ok("no hold is set".to_owned());
    };
    let c = ClearHold {
        v: STATE_VERSION,
        hold_since: hold.since,
        at: Time::at(sys.now()),
        actor: actor.to_owned(),
    };
    state::write_clear_hold(sys, &dir, &c)
        .map_err(|e| CliError::Failed(format!("{e}; nothing was stored")))?;
    Ok(format!(
        "clear-hold by {actor} stored for the hold since {}: the next run clears it",
        docs::format_time(hold.since.0)
    ))
}

/// `hostcare status`'s read (§21.14): `<out>/status.json`'s bytes and the
/// document (decoded strictly, so what is printed is a valid status).
/// `Err` (exit 1): none yet, unreadable or invalid.
pub fn read_status(sys: &dyn Sys, cfg: &Config) -> Result<(Vec<u8>, Status), String> {
    let path = format!("{}/{STATUS_NAME}", cfg.out_dir);
    let dir = match safefs::open_dir(sys, Path::new(&cfg.out_dir)) {
        Ok(d) => d,
        Err(FsError::Missing) => return Err(format!("no status yet ({path})")),
        Err(e) => return Err(format!("{}: {e}", cfg.out_dir)),
    };
    let bytes = match safefs::read_regular(&dir, STATUS_NAME, Status::CAP) {
        Ok((b, _)) => b,
        Err(FsError::Missing) => return Err(format!("no status yet ({path})")),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let s = decode::<Status>(&bytes, sys.now())
        .map_err(|e| format!("{path} is invalid ({})", e.id()))?;
    Ok((bytes, s))
}

/// `hostcare status` without `--json`: a short human summary.
#[must_use]
pub fn status_text(s: &Status) -> String {
    let mut out = vec![format!(
        "host care on {} ({}), status written {}",
        s.server,
        s.carrier,
        docs::format_time(s.written_at)
    )];
    out.push(format!(
        "settings: {}{}",
        s.settings.source,
        s.settings
            .effective
            .as_ref()
            .map(|e| format!(", mode {}", e.mode))
            .unwrap_or_default()
    ));
    let r = &s.reboot;
    out.push(if r.required {
        let reasons: Vec<&str> = r.reasons.iter().map(|x| x.as_str()).collect();
        format!("reboot: required ({})", reasons.join(", "))
    } else {
        "reboot: not required".to_owned()
    });
    if let Some(sc) = &r.scheduled {
        out.push(format!(
            "scheduled: {} ({})",
            docs::format_time(sc.at),
            sc.kind
        ));
    }
    if let Some(p) = &r.postponed {
        out.push(format!("postponed: {} ({})", p.text, p.reason));
    }
    if let Some(h) = &r.hold {
        out.push(format!(
            "hold since {}: {}",
            docs::format_time(h.since),
            h.why
        ));
    }
    for c in s.checks.iter().filter(|c| c.severity != docs::Severity::Ok) {
        out.push(format!("check {}: {} ({})", c.id, c.text, c.severity));
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::field_reassign_with_default
    )]

    use super::*;
    use crate::decide::RequestOrigin;
    use crate::docs::{parse_time, LastBy, LastResult};
    use crate::fakesys::FakeSys;
    use crate::state::{StoredHold, StoredLast, CLEAR_HOLD_NAME, CLI_REQUEST_NAME};

    const CONFIG: &str = r#"{"v": 1, "carrier": "primary", "server": "primary",
 "holds_core": true,
 "in_dir": "/srv/portcullis/hostcare-data/hub", "out_dir": "/srv/portcullis/hostcare-data/host",
 "textfile_dir": "/srv/portcullis/monitoring/textfile",
 "writer_uid": 10001,
 "operator": {"user": "pc", "uid": 1000, "gid": 1000, "home": "/home/pc", "runtime_dir": null},
 "checkout": "/srv/portcullis", "lock_file": "/srv/portcullis/.portcullis.lock",
 "runtime": "docker"}"#;

    fn host() -> (tempfile::TempDir, FakeSys, Config) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("var/lib")).unwrap();
        std::fs::create_dir_all(tmp.path().join("etc/portcullis-hostcare")).unwrap();
        std::fs::write(
            tmp.path().join("etc/portcullis-hostcare/config.json"),
            CONFIG,
        )
        .unwrap();
        let sys = FakeSys::new(tmp.path(), parse_time("2026-12-28T10:00:00Z").unwrap());
        let cfg = read_config(&sys, Path::new(CONFIG_PATH)).unwrap();
        (tmp, sys, cfg)
    }

    #[test]
    fn config_read_fails_closed() {
        let (tmp, sys, _) = host();
        let p = tmp.path().join("etc/portcullis-hostcare/config.json");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_config(&sys, Path::new(CONFIG_PATH)).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&p, "{}").unwrap();
        assert!(read_config(&sys, Path::new(CONFIG_PATH))
            .unwrap_err()
            .contains("invalid"));
        std::fs::remove_file(&p).unwrap();
        assert!(read_config(&sys, Path::new(CONFIG_PATH))
            .unwrap_err()
            .contains("missing"));
        std::os::unix::fs::symlink(tmp.path().join("nowhere"), &p).unwrap();
        assert!(read_config(&sys, Path::new(CONFIG_PATH)).is_err());
    }

    #[test]
    fn request_stored_with_cli_origin() {
        let (_tmp, sys, cfg) = host();
        // Host care off: nothing created.
        let e = request(&sys, &cfg, RequestKind::RebootNow, "cli:pc").unwrap_err();
        assert_eq!(e.exit_code(), 1);
        assert!(state::open(&sys).unwrap().is_none());

        let (dir, _) = state::create(&sys).unwrap();
        let line = request(&sys, &cfg, RequestKind::RebootNow, "cli:pc").unwrap();
        assert!(line.starts_with("request "), "{line}");
        let mut st = state::State::default();
        let ci = state::apply_cli_inputs(&dir, &mut st, false);
        assert!(ci.request_taken && ci.lines.is_empty(), "{ci:?}");
        let c = st.cli_request.clone().unwrap();
        assert_eq!(c.origin, RequestOrigin::Cli);
        assert_eq!(c.kind, RequestKind::RebootNow);
        assert_eq!(c.actor, "cli:pc");
        assert_eq!(c.id.len(), 16);
        let m = st.memory(None);
        assert_eq!(m.pending_request.unwrap().1, RequestOrigin::Cli);
        assert!(safefs::lstat(&dir, state::CLI_REQUEST_CLAIMED)
            .unwrap()
            .is_some());
        assert!(safefs::lstat(&dir, CLI_REQUEST_NAME).unwrap().is_none());
    }

    #[test]
    fn request_refuses_bad_actor() {
        let (_tmp, sys, cfg) = host();
        state::create(&sys).unwrap();
        for a in ["", "Alice", "cli:", "a b", &"a".repeat(65)] {
            let e = request(&sys, &cfg, RequestKind::RebootWindow, a).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{a}");
            let e = clear_hold(&sys, &cfg, a).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{a}");
        }
    }

    #[test]
    fn clear_hold_records_actor() {
        let (_tmp, sys, cfg) = host();
        let (dir, _) = state::create(&sys).unwrap();
        let mut st = state::State::default();
        st.hold = Some(StoredHold {
            since: Time(parse_time("2026-12-27T02:20:00Z").unwrap()),
            why: "unhealthy after the host-care reboot".to_owned(),
        });
        st.last = Some(StoredLast {
            at: Time(parse_time("2026-12-27T02:00:00Z").unwrap()),
            by: LastBy::Hostcare,
            result: LastResult::Unhealthy,
            detail: "./portcullis status --json exited 1".to_owned(),
        });
        state::save(&sys, &dir, &st).unwrap();
        let line = clear_hold(&sys, &cfg, "alice").unwrap();
        assert!(
            line.contains("for the hold since 2026-12-27T02:20:00Z"),
            "{line}"
        );
        assert!(safefs::lstat(&dir, CLEAR_HOLD_NAME).unwrap().is_some());
        state::apply_cli_inputs(&dir, &mut st, false);
        assert!(st.hold.is_none());
        assert_eq!(
            st.last.unwrap().detail,
            "hold cleared by alice at 2026-12-28T10:00:00Z; ./portcullis status --json exited 1"
        );
    }

    /// C33: no hold → "no hold is set", nothing written.
    #[test]
    fn clear_hold_without_hold_writes_nothing() {
        let (_tmp, sys, cfg) = host();
        let (dir, _) = state::create(&sys).unwrap();
        assert_eq!(clear_hold(&sys, &cfg, "alice").unwrap(), "no hold is set");
        assert!(safefs::lstat(&dir, CLEAR_HOLD_NAME).unwrap().is_none());
        state::save(&sys, &dir, &state::State::default()).unwrap();
        assert_eq!(clear_hold(&sys, &cfg, "alice").unwrap(), "no hold is set");
        assert!(safefs::lstat(&dir, CLEAR_HOLD_NAME).unwrap().is_none());
    }

    #[test]
    fn status_none_yet_then_bytes() {
        let (tmp, sys, cfg) = host();
        assert!(read_status(&sys, &cfg)
            .unwrap_err()
            .contains("no status yet"));
        let out = tmp.path().join("srv/portcullis/hostcare-data/host");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join(STATUS_NAME), b"{\"v\":1}").unwrap();
        assert!(read_status(&sys, &cfg).unwrap_err().contains("invalid"));
    }
}
