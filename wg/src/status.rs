//! internal/status: `wg_data/status.json` v1 (contract §16), read by the
//! Hub (older than 30 s = wg down) and by `wg status` / `wg healthcheck`.
//! Public data only: modes, role health, public keys, last handshakes.
//! Pinned by `tests/vectors/status_json.json` (`cli_oracle_test.go`).
//!
//! Recorded differences (PORTING.md): the people role's peers are written
//! sorted by public key (D18: one of Go's possible map orders); `close(2)`
//! errors of the temp file aren't observed (Rust's `File` drop ignores
//! them; the rename still only happens after a complete write).

use std::future::Future;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use gocompat::gotime::{format_rfc3339_nano, Time};
use gocompat::json::{self, GoElem, GoTime, Slice};

/// Go `Version`.
pub const VERSION: i64 = 1;
/// Go `Interval` between writes.
pub const INTERVAL: Duration = Duration::from_secs(10);
/// Go `MaxAge` (30 s) in nanoseconds: older (or that far in the future)
/// counts as stale.
pub const MAX_AGE_NS: i64 = 30_000_000_000;
/// Go `SharedGID`: the group the Hub (and group-gate) read through.
pub const SHARED_GID: u32 = 10001;

/// Go `Role`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub ok: bool,
    pub error: String,
}

/// Go `Peer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub public_key: String,
    pub last_handshake: Option<Time>,
}

/// Go `People` (its `Role` embedded: the fields sit at its level).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct People {
    pub role: Role,
    pub public_key: String,
    pub port: i64,
    pub subnet: String,
    pub mtu: i64,
    pub peers: Vec<Peer>,
}

/// Go `LinkPeer`: one worker server of the link role (contract §17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPeer {
    pub id: String,
    pub ip: String,
    pub handshake: Option<Time>,
    pub rx: i64,
    pub tx: i64,
}

/// Go `Link`; `None` in the document while the role is off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub role: Role,
    pub public_key: String,
    pub port: i64,
    pub peers: Vec<LinkPeer>,
}

/// Go `Doc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc {
    pub version: i64,
    pub written: Time,
    pub mode: String,
    pub edge: Role,
    pub people: Option<People>,
    pub link: Option<Link>,
}

impl Default for Doc {
    fn default() -> Self {
        Doc {
            version: 0,
            written: GoTime::default().0,
            mode: String::new(),
            edge: Role::default(),
            people: None,
            link: None,
        }
    }
}

// ------------------------------------------------------------ encoding

gocompat::go_struct! {
    encode:
    struct RoleJ: "status.Role", "Role" {
        ok: bool => "ok",
        error: String => "error",
    }
}

gocompat::go_struct! {
    encode:
    struct PeerJ: "status.Peer", "Peer" {
        public_key: String => "public_key",
        last_handshake: Option<String> => "last_handshake",
    }
}

gocompat::go_struct! {
    encode:
    struct PeopleJ: "status.People", "People" {
        ok: bool => "ok",
        error: String => "error",
        public_key: String => "public_key",
        port: i64 => "port",
        subnet: String => "subnet",
        mtu: i64 => "mtu",
        peers: Vec<PeerJ> => "peers",
    }
}

gocompat::go_struct! {
    encode:
    struct LinkPeerJ: "status.LinkPeer", "LinkPeer" {
        id: String => "id",
        ip: String => "ip",
        handshake: Option<String> => "handshake",
        rx: i64 => "rx",
        tx: i64 => "tx",
    }
}

gocompat::go_struct! {
    encode:
    struct LinkJ: "status.Link", "Link" {
        ok: bool => "ok",
        error: String => "error",
        public_key: String => "public_key",
        port: i64 => "port",
        peers: Vec<LinkPeerJ> => "peers",
    }
}

gocompat::go_struct! {
    encode:
    struct DocJ: "status.Doc", "Doc" {
        version: i64 => "version",
        written: String => "written",
        mode: String => "mode",
        edge: RoleJ => "edge",
        people: Option<PeopleJ> => "people",
        link: Option<LinkJ> => "link",
    }
}

const MARSHAL_PREFIX: &str = "json: error calling MarshalJSON for type *time.Time: ";

/// Go `Time.MarshalJSON` (`appendStrictRFC3339`): RFC 3339 with
/// nanoseconds in the time's own offset; a year outside 0–9999 or a zone
/// hour of 24 or more is an error.
pub fn marshal_time(t: Time) -> Result<String, String> {
    let year_err = || format!("{MARSHAL_PREFIX}year outside of range [0,9999]");
    let local = Time {
        unix: t
            .unix
            .checked_add(i64::from(t.offset))
            .ok_or_else(year_err)?,
        nsec: t.nsec,
        offset: 0,
    };
    let mut s = format_rfc3339_nano(local);
    let b = s.as_bytes();
    let four_digits = b.get(..4).is_some_and(|y| y.iter().all(u8::is_ascii_digit));
    if !four_digits || b.get(4) != Some(&b'-') {
        return Err(year_err());
    }
    if t.offset != 0 {
        s.pop(); // the 'Z'
        let zone = t.offset / 60;
        s.push(if zone < 0 { '-' } else { '+' });
        let zone = zone.unsigned_abs();
        let (hh, mm) = (zone / 60, zone % 60);
        if hh >= 24 {
            return Err(format!(
                "{MARSHAL_PREFIX}timezone hour outside of range [0,23]"
            ));
        }
        s.push_str(&format!("{hh:02}:{mm:02}"));
    }
    Ok(s)
}

fn opt_time(t: &Option<Time>) -> Result<Option<String>, String> {
    t.map(marshal_time).transpose()
}

/// `json.Marshal(d)` of a document Write prepared.
fn marshal(d: &Doc) -> Result<Vec<u8>, String> {
    let written = marshal_time(d.written)?;
    let people = match &d.people {
        None => None,
        Some(p) => Some(PeopleJ {
            ok: p.role.ok,
            error: p.role.error.clone(),
            public_key: p.public_key.clone(),
            port: p.port,
            subnet: p.subnet.clone(),
            mtu: p.mtu,
            peers: p
                .peers
                .iter()
                .map(|x| {
                    Ok(PeerJ {
                        public_key: x.public_key.clone(),
                        last_handshake: opt_time(&x.last_handshake)?,
                    })
                })
                .collect::<Result<_, String>>()?,
        }),
    };
    let link = match &d.link {
        None => None,
        Some(l) => Some(LinkJ {
            ok: l.role.ok,
            error: l.role.error.clone(),
            public_key: l.public_key.clone(),
            port: l.port,
            peers: l
                .peers
                .iter()
                .map(|x| {
                    Ok(LinkPeerJ {
                        id: x.id.clone(),
                        ip: x.ip.clone(),
                        handshake: opt_time(&x.handshake)?,
                        rx: x.rx,
                        tx: x.tx,
                    })
                })
                .collect::<Result<_, String>>()?,
        }),
    };
    Ok(json::marshal(&DocJ {
        version: d.version,
        written,
        mode: d.mode.clone(),
        edge: RoleJ {
            ok: d.edge.ok,
            error: d.edge.error.clone(),
        },
        people,
        link,
    }))
}

/// Go `Time.UTC().Truncate(time.Second)`.
fn truncate_second(now: SystemTime) -> Time {
    let t = Time::from_system_time(now);
    Time {
        unix: t.unix,
        nsec: 0,
        offset: 0,
    }
}

/// The bytes `write` puts into the file (the document + "\n"), or Go's
/// marshal error: version 1, written = `now` in UTC truncated to the
/// second, the people peers sorted by public key (D18).
pub fn document(d: &Doc, now: SystemTime) -> Result<Vec<u8>, String> {
    let mut d = d.clone();
    d.version = VERSION;
    d.written = truncate_second(now);
    if let Some(p) = d.people.as_mut() {
        p.peers
            .sort_by(|a, b| a.public_key.as_bytes().cmp(b.public_key.as_bytes()));
    }
    let mut b = marshal(&d)?;
    b.push(b'\n');
    Ok(b)
}

fn errno_text(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    }
}

/// Go `Write(path, d, now)`: a temp file `.status-<n>.json` in the same
/// directory (0600 at creation, then 0640: the setgid directory gives it
/// group 10001), the document, then rename over `path`. Errors are Go's
/// texts (`PathError` / `LinkError` forms).
pub fn write(path: &Path, d: &Doc, now: SystemTime) -> Result<(), String> {
    let b = document(d, now)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (tmp, mut f) = create_temp(&dir)?;
    let res = (|| {
        f.write_all(&b)
            .map_err(|e| format!("write {}: {}", tmp.display(), errno_text(&e)))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o640))
            .map_err(|e| format!("chmod {}: {}", tmp.display(), errno_text(&e)))?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|e| {
            format!(
                "rename {} {}: {}",
                tmp.display(),
                path.display(),
                errno_text(&e)
            )
        })
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Go `os.CreateTemp(dir, ".status-*.json")`: O_EXCL, 0600, a random
/// decimal in the name, up to 10000 tries on a name collision.
fn create_temp(dir: &Path) -> Result<(PathBuf, std::fs::File), String> {
    let mut last = None;
    for _ in 0..10_000 {
        let mut r = [0u8; 4];
        getrandom::getrandom(&mut r).map_err(|_| "status: no randomness".to_string())?;
        let name = dir.join(format!(".status-{}.json", u32::from_ne_bytes(r)));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&name)
        {
            Ok(f) => return Ok((name, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => {
                return Err(format!(
                    "createtemp {}: {}",
                    dir.join(".status-*.json").display(),
                    errno_text(&e)
                ))
            }
        }
    }
    let e = last.map(|e| errno_text(&e)).unwrap_or_default();
    Err(format!(
        "createtemp {}: {e}",
        dir.join(".status-*.json").display()
    ))
}

/// Go `CheckDir(dir)`: the directory must have group 10001 and the
/// setgid bit, or the Hub can't read what wg writes there.
pub fn check_dir(dir: &Path) -> Result<(), String> {
    let md = std::fs::metadata(dir)
        .map_err(|_| "status: the status directory is missing".to_string())?;
    if md.gid() != SHARED_GID || md.mode() & 0o2000 == 0 {
        return Err(format!("status: {} must be group {SHARED_GID} with the setgid bit (2750; ./portcullis up sets it), or the Hub can't read status.json", dir.display()));
    }
    Ok(())
}

// ------------------------------------------------------------ decoding

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RoleD: "status.Role", "Role" {
        ok: bool => "ok",
        error: String => "error",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct PeerD: "status.Peer", "Peer" {
        public_key: String => "public_key",
        last_handshake: Option<GoTime> => "last_handshake",
    }
}

impl GoElem for PeerD {
    const GO_SIZE: usize = 24;
    const GO_NOSCAN: bool = false;
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct PeopleD: "status.People", "People" {
        ok: bool => "ok",
        error: String => "error",
        public_key: String => "public_key",
        port: i64 => "port",
        subnet: String => "subnet",
        mtu: i64 => "mtu",
        peers: Slice<PeerD> => "peers",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct LinkPeerD: "status.LinkPeer", "LinkPeer" {
        id: String => "id",
        ip: String => "ip",
        handshake: Option<GoTime> => "handshake",
        rx: i64 => "rx",
        tx: i64 => "tx",
    }
}

impl GoElem for LinkPeerD {
    const GO_SIZE: usize = 56;
    const GO_NOSCAN: bool = false;
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct LinkD: "status.Link", "Link" {
        ok: bool => "ok",
        error: String => "error",
        public_key: String => "public_key",
        port: i64 => "port",
        peers: Slice<LinkPeerD> => "peers",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct DocD: "status.Doc", "Doc" {
        version: i64 => "version",
        written: GoTime => "written",
        mode: String => "mode",
        edge: RoleD => "edge",
        people: Option<PeopleD> => "people",
        link: Option<LinkD> => "link",
    }
}

/// Go `Read(path)`: "status: unreadable" or "status: invalid" (a JSON
/// error or a version other than 1).
pub fn read(path: &Path) -> Result<Doc, String> {
    let b = std::fs::read(path).map_err(|_| "status: unreadable".to_string())?;
    parse(&b)
}

/// `Read` on bytes.
pub fn parse(b: &[u8]) -> Result<Doc, String> {
    let mut d = DocD::default();
    if json::unmarshal_bytes(b, &mut d).is_err() || d.version != VERSION {
        return Err("status: invalid".to_string());
    }
    let role = |r: &RoleD| Role {
        ok: r.ok,
        error: r.error.clone(),
    };
    Ok(Doc {
        version: d.version,
        written: d.written.0,
        mode: d.mode.clone(),
        edge: role(&d.edge),
        people: d.people.as_ref().map(|p| People {
            role: Role {
                ok: p.ok,
                error: p.error.clone(),
            },
            public_key: p.public_key.clone(),
            port: p.port,
            subnet: p.subnet.clone(),
            mtu: p.mtu,
            peers: p
                .peers
                .as_slice()
                .iter()
                .map(|x| Peer {
                    public_key: x.public_key.clone(),
                    last_handshake: x.last_handshake.as_ref().map(|t| t.0),
                })
                .collect(),
        }),
        link: d.link.as_ref().map(|l| Link {
            role: Role {
                ok: l.ok,
                error: l.error.clone(),
            },
            public_key: l.public_key.clone(),
            port: l.port,
            peers: l
                .peers
                .as_slice()
                .iter()
                .map(|x| LinkPeer {
                    id: x.id.clone(),
                    ip: x.ip.clone(),
                    handshake: x.handshake.as_ref().map(|t| t.0),
                    rx: x.rx,
                    tx: x.tx,
                })
                .collect(),
        }),
    })
}

/// Go `Run(ctx, path, every, build, now, onErr)`: writes `build()` at once
/// and every `every` (a missed tick fires once, as Go's ticker does) until
/// `stop` completes.
pub async fn run<B, N, E, S>(
    path: PathBuf,
    every: Duration,
    mut build: B,
    now: N,
    mut on_err: E,
    stop: S,
) where
    B: FnMut() -> Doc,
    N: Fn() -> SystemTime,
    E: FnMut(String),
    S: Future<Output = ()>,
{
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now()
            .checked_add(every)
            .unwrap_or_else(tokio::time::Instant::now),
        every,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::pin!(stop);
    loop {
        if let Err(e) = write(&path, &build(), now()) {
            on_err(e);
        }
        tokio::select! {
            _ = &mut stop => return,
            _ = tick.tick() => {}
        }
    }
}
