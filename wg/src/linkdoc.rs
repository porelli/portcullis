//! internal/linkdoc: the `link.json` reader (link.json v1, the link_doc
//! volume, contract §17) and its lookups (linkdoc.go). link.json is the
//! Hub's list of worker servers (link peers) and relay token hashes for
//! wg's link role: public data only (public keys, tunnel addresses, states
//! and sha256 hashes).
//!
//! It fails closed exactly where Go does: an unknown version, an unknown,
//! missing, null or duplicate key, a parse error, a peer outside
//! 10.214.0.0/24's .10–.250, a duplicate id, key or address, a relay
//! naming a server that isn't a ready peer, or too many entries refuses
//! the whole file, so the role has no peers and refuses every CONNECT.
//! Errors are Go's `err.Error()` texts, which name JSON paths, never values.
//!
//! The steps are Go's, in Go's order: the size cap, `checkShape` (the
//! strict walker on gocompat's `json::Decoder::token` / `more` /
//! `decode_raw`; `time.Time`'s own `UnmarshalJSON` on the raw value, which
//! doesn't unescape), gocompat's `json` decode with v1's rules, `More`
//! ("trailing data"), then `validate`. Two differences, both recorded in
//! `PORTING.md`:
//!
//! - deny-side class `linkdoc-trailing-close`: a document followed by a
//!   `}` or `]` (Go's `Decoder.More` is false there, so Go goes on and may
//!   accept) is refused here as "link.json: trailing data" (pinned in
//!   `tests/vectors/accepted/linkdoc_trailing_close.json`);
//! - D3: with several keys of one object missing, Go names one picked by
//!   map order (random); Rust names the alphabetically first.
//!
//! Pinned by `tests/vectors/linkdoc_parse.json` and `linkdoc_patterns.json`
//! (internal/linkdoc/oracle_test.go).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use gocompat::base64::Encoding;
use gocompat::gotime::{parse_rfc3339, Time};
use gocompat::json::{self, DecodeError, DecodeOpts, Decoder, GoElem, GoTime, Slice, Token};
use gocompat::netip::{self, Addr, Prefix};
use gocompat::regexp::Pattern;
use gocompat::strconv::quote;
use gocompat::strings::trim_space;

/// Go `Version`: the only link.json version this reader accepts.
pub const VERSION: i64 = 1;
/// Go `Subnet`'s text: the link tunnel subnet, fixed in v1 (ruling P3).
pub const SUBNET: &str = "10.214.0.0/24";
/// Go `LinkAddr`'s text: the link role's own tunnel address (.1).
pub const LINK_ADDR: &str = "10.214.0.1";
/// Go `FirstPeerHost`: worker addresses start at .10.
pub const FIRST_PEER_HOST: u8 = 10;
/// Go `LastPeerHost`: worker addresses end at .250.
pub const LAST_PEER_HOST: u8 = 250;
/// Go `StateEnrolling`.
pub const STATE_ENROLLING: &str = "enrolling";
/// Go `StateReady`.
pub const STATE_READY: &str = "ready";
/// Go `MaxPeers`.
pub const MAX_PEERS: usize = 250;
/// Go `MaxRelays`.
pub const MAX_RELAYS: usize = 4096;
/// Go `MaxSize`: 1 MiB.
pub const MAX_SIZE: usize = 1 << 20;
/// Go `MaxInstanceLen`.
pub const MAX_INSTANCE_LEN: usize = 64;
/// Go `ReservedServerID`: the local engine's name; no peer may take it.
pub const RESERVED_SERVER_ID: &str = "primary";

/// Go `IDRe`'s pattern (the Hub's servers.IDRe).
pub const ID_PATTERN: &str = r"^[a-z][a-z0-9-]{0,30}$";
/// Go `InstanceRe`'s pattern (lowercase labels joined by single hyphens).
pub const INSTANCE_PATTERN: &str = r"^[a-z0-9]+(-[a-z0-9]+)*$";
/// Go `tokenRe`'s pattern.
pub const TOKEN_PATTERN: &str = r"^[0-9a-f]{64}$";

// A pattern that doesn't compile matches nothing (fail closed); the tests
// prove all three compile and match as Go's.
static ID_RE: LazyLock<Option<Pattern>> = LazyLock::new(|| Pattern::new(ID_PATTERN).ok());
static INSTANCE_RE: LazyLock<Option<Pattern>> =
    LazyLock::new(|| Pattern::new(INSTANCE_PATTERN).ok());
static TOKEN_RE: LazyLock<Option<Pattern>> = LazyLock::new(|| Pattern::new(TOKEN_PATTERN).ok());

fn matches(re: &LazyLock<Option<Pattern>>, s: &str) -> bool {
    re.as_ref().is_some_and(|p| p.is_match(s.as_bytes()))
}

/// Go `IDRe.MatchString(s)`.
pub fn valid_id(s: &str) -> bool {
    matches(&ID_RE, s)
}

/// Go `ValidInstance`: an instance id link.json may name (at most 64
/// bytes, `InstanceRe`).
pub fn valid_instance(s: &str) -> bool {
    s.len() <= MAX_INSTANCE_LEN && matches(&INSTANCE_RE, s)
}

/// Go `tokenRe.MatchString(s)`.
pub fn valid_token_hash(s: &str) -> bool {
    matches(&TOKEN_RE, s)
}

static SUBNET_PREFIX: LazyLock<Option<Prefix>> = LazyLock::new(|| netip::parse_prefix(SUBNET).ok());

/// Go `Subnet` (a constant that parses; None would refuse every peer and
/// every document).
pub fn subnet() -> Option<Prefix> {
    SUBNET_PREFIX.clone()
}

/// Go `LinkAddr`.
pub fn link_addr() -> Addr {
    Addr::from4([10, 214, 0, 1])
}

/// Go `PeerAddr`: `a` is a worker address (IPv4, inside the subnet,
/// .10–.250).
pub fn peer_addr(a: &Addr) -> bool {
    if !a.is4() || !SUBNET_PREFIX.as_ref().is_some_and(|p| p.contains(a)) {
        return false;
    }
    a.as4()
        .is_some_and(|b| (FIRST_PEER_HOST..=LAST_PEER_HOST).contains(&b[3]))
}

/// Go `TokenSHA256`: the hex sha256 link.json stores for a relay token.
/// It takes the digest, never the token.
pub fn token_sha256(sum: &[u8; 32]) -> String {
    hex::encode(sum)
}

/// Go `Doc`, with the derived lookups.
#[derive(Debug, Clone)]
pub struct Doc {
    pub version: i64,
    pub written_at: Time,
    pub subnet: String,
    pub peers: Vec<Peer>,
    pub relays: Vec<Relay>,
    by_id: HashMap<String, usize>,
    by_addr: HashMap<IpAddr, usize>,
    by_token: HashMap<String, usize>,
}

/// Go `Peer`, with its parsed key and address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub public_key: String,
    pub ip: String,
    pub state: String,
    key: [u8; 32],
    addr: Option<Addr>,
}

/// Go `Relay`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Relay {
    pub token_sha256: String,
    pub instance: String,
    pub server: String,
}

impl Peer {
    /// Go `Key`: the parsed public key.
    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// Go `Addr`: the parsed tunnel address (set on every peer of an
    /// accepted document).
    pub fn addr(&self) -> Option<&Addr> {
        self.addr.as_ref()
    }
}

impl Doc {
    /// Go `PeerByID`.
    pub fn peer_by_id(&self, id: &str) -> Option<&Peer> {
        self.peers.get(*self.by_id.get(id)?)
    }

    /// Go `PeerByAddr` (Go's map key is the whole `netip.Addr`: a zoned or
    /// 4-in-6 address never equals a worker's).
    pub fn peer_by_addr(&self, a: &Addr) -> Option<&Peer> {
        if a.zone.is_some() {
            return None;
        }
        self.peers.get(*self.by_addr.get(&a.ip)?)
    }

    /// Go `RelayByToken`: the relay whose token hashes to `sha` (lowercase
    /// hex).
    pub fn relay_by_token(&self, sha: &str) -> Option<&Relay> {
        self.relays.get(*self.by_token.get(sha)?)
    }
}

// --- the decode structs (Go's field order and tags) ---

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawPeer: "linkdoc.Peer", "Peer" {
        id: String => "id",
        public_key: String => "public_key",
        ip: String => "ip",
        state: String => "state",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawRelay: "linkdoc.Relay", "Relay" {
        token_sha256: String => "token_sha256",
        instance: String => "instance",
        server: String => "server",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawDoc: "linkdoc.Doc", "Doc" {
        version: i64 => "version",
        written_at: GoTime => "written_at",
        subnet: String => "subnet",
        peers: Slice<RawPeer> => "peers",
        relays: Slice<RawRelay> => "relays",
    }
}

// The Go element sizes (64-bit) for Go's slice growth; not observable here.
impl GoElem for RawPeer {
    const GO_SIZE: usize = 120;
    const GO_NOSCAN: bool = false;
}
impl GoElem for RawRelay {
    const GO_SIZE: usize = 48;
    const GO_NOSCAN: bool = false;
}

impl From<RawDoc> for Doc {
    fn from(r: RawDoc) -> Doc {
        Doc {
            version: r.version,
            written_at: r.written_at.0,
            subnet: r.subnet,
            peers: r
                .peers
                .into_vec()
                .into_iter()
                .map(|p| Peer {
                    id: p.id,
                    public_key: p.public_key,
                    ip: p.ip,
                    state: p.state,
                    key: [0; 32],
                    addr: None,
                })
                .collect(),
            relays: r
                .relays
                .into_vec()
                .into_iter()
                .map(|x| Relay {
                    token_sha256: x.token_sha256,
                    instance: x.instance,
                    server: x.server,
                })
                .collect(),
            by_id: HashMap::new(),
            by_addr: HashMap::new(),
            by_token: HashMap::new(),
        }
    }
}

// --- parse ---

/// Go `Parse`: decode and validate a link.json document. Errors are Go's
/// texts (paths, never values).
pub fn parse(b: &[u8]) -> Result<Doc, String> {
    if b.len() > MAX_SIZE {
        return Err("link.json: too large".to_string());
    }
    check_shape(b, Ty::Struct(DOC), "$").map_err(|e| format!("link.json: {e}"))?;
    let mut dec = Decoder::new(b, DecodeOpts::default());
    let mut raw = RawDoc::default();
    if dec.decode(&mut raw).is_err() {
        return Err("link.json: malformed".to_string());
    }
    if dec.more() {
        return Err("link.json: trailing data".to_string());
    }
    // Deny-side class linkdoc-trailing-close (PORTING.md): Go's More is
    // false before a `}` or `]` too, and Go goes on; only the end of the
    // input is the end of the document here.
    if !matches!(dec.token(), Err(DecodeError::Eof)) {
        return Err("link.json: trailing data".to_string());
    }
    let mut d = Doc::from(raw);
    d.validate().map_err(|e| format!("link.json: {e}"))?;
    Ok(d)
}

/// Go `parseKey`: a strict standard base64 32-byte key, not all zero.
fn parse_key(s: &str) -> Option<[u8; 32]> {
    let b = Encoding::STD.strict().decode_string(s.as_bytes()).ok()?;
    let k = <[u8; 32]>::try_from(b.as_slice()).ok()?;
    (k != [0; 32]).then_some(k)
}

/// Go `Load`: read and parse `path` once.
pub fn load(path: &Path) -> Result<Doc, String> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("link.json: missing".to_string())
        }
        Err(_) => return Err("link.json: unreadable".to_string()),
    };
    // Go reads the whole file and then refuses one over MaxSize; one byte
    // past it decides the same without holding the rest.
    let mut b = Vec::new();
    let limit = u64::try_from(MAX_SIZE)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if f.take(limit).read_to_end(&mut b).is_err() {
        return Err("link.json: unreadable".to_string());
    }
    parse(&b)
}

impl Doc {
    /// Go `validate`, in Go's order.
    fn validate(&mut self) -> Result<(), String> {
        if self.version != VERSION {
            return Err(format!("version {}, want {VERSION}", self.version));
        }
        if GoTime(self.written_at).is_zero() {
            return Err("written_at: not set".to_string());
        }
        if self.written_at.offset != 0 {
            return Err("written_at: must be UTC (Z)".to_string());
        }
        let sn = SUBNET_PREFIX.as_ref();
        if sn.is_none() || netip::parse_prefix(&self.subnet).ok().as_ref() != sn {
            return Err(format!("subnet: must be {SUBNET}"));
        }
        if self.peers.len() > MAX_PEERS {
            return Err(format!("peers: more than {MAX_PEERS}"));
        }
        if self.relays.len() > MAX_RELAYS {
            return Err(format!("relays: more than {MAX_RELAYS}"));
        }
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut by_addr: HashMap<IpAddr, usize> = HashMap::new();
        let mut keys: HashSet<[u8; 32]> = HashSet::new();
        for (i, p) in self.peers.iter_mut().enumerate() {
            if !valid_id(&p.id) || p.id == RESERVED_SERVER_ID {
                return Err(format!("peers[{i}].id: not a server id"));
            }
            if by_id.contains_key(&p.id) {
                return Err(format!("peers[{i}].id: duplicate id"));
            }
            let Some(k) = parse_key(&p.public_key) else {
                return Err(format!("peers[{i}].public_key: not a WireGuard key"));
            };
            if keys.contains(&k) {
                return Err(format!("peers[{i}].public_key: duplicate key"));
            }
            let a = netip::parse_addr(&p.ip)
                .ok()
                .filter(|a| a.is4() && a.to_string() == p.ip && peer_addr(a))
                .ok_or_else(|| {
                    format!(
                        "peers[{i}].ip: not a worker address ({SUBNET} .{FIRST_PEER_HOST}–.{LAST_PEER_HOST})"
                    )
                })?;
            if by_addr.contains_key(&a.ip) {
                return Err(format!("peers[{i}].ip: duplicate address"));
            }
            match p.state.as_str() {
                STATE_ENROLLING | STATE_READY => {}
                _ => return Err(format!("peers[{i}].state: enrolling or ready")),
            }
            keys.insert(k);
            by_id.insert(p.id.clone(), i);
            by_addr.insert(a.ip, i);
            p.key = k;
            p.addr = Some(a);
        }
        self.by_id = by_id;
        self.by_addr = by_addr;
        let mut by_token: HashMap<String, usize> = HashMap::new();
        for (i, r) in self.relays.iter().enumerate() {
            if !valid_token_hash(&r.token_sha256) {
                return Err(format!(
                    "relays[{i}].token_sha256: not 64 lowercase hex digits"
                ));
            }
            if by_token.contains_key(&r.token_sha256) {
                return Err(format!("relays[{i}].token_sha256: duplicate token"));
            }
            if !valid_instance(&r.instance) {
                return Err(format!("relays[{i}].instance: not an instance id"));
            }
            let ready = self
                .by_id
                .get(&r.server)
                .and_then(|&j| self.peers.get(j))
                .is_some_and(|p| p.state == STATE_READY);
            if !ready {
                return Err(format!("relays[{i}].server: not a ready peer"));
            }
            by_token.insert(r.token_sha256.clone(), i);
        }
        self.by_token = by_token;
        Ok(())
    }
}

// --- checkShape: unknown / missing / duplicate / case-folded keys, nulls ---

/// The reflect.Type shapes checkShape walks.
#[derive(Clone, Copy)]
enum Ty {
    Str,
    Int,
    /// `time.Time` (a json.Unmarshaler).
    Time,
    Struct(&'static [(&'static str, Ty)]),
    Slice(&'static Ty),
}

const PEER: &[(&str, Ty)] = &[
    ("id", Ty::Str),
    ("public_key", Ty::Str),
    ("ip", Ty::Str),
    ("state", Ty::Str),
];
const RELAY: &[(&str, Ty)] = &[
    ("token_sha256", Ty::Str),
    ("instance", Ty::Str),
    ("server", Ty::Str),
];
const DOC: &[(&str, Ty)] = &[
    ("version", Ty::Int),
    ("written_at", Ty::Time),
    ("subnet", Ty::Str),
    ("peers", Ty::Slice(&Ty::Struct(PEER))),
    ("relays", Ty::Slice(&Ty::Struct(RELAY))),
];

/// Go `Time.UnmarshalJSON(raw)` called directly (time.go): a value
/// between two quotes, parsed by `parseStrictRFC3339` (= `Parse(RFC3339)`
/// with strict checks off in Go 1.27) without unescaping.
fn time_unmarshal_json(raw: &[u8]) -> bool {
    match raw {
        [b'"', inner @ .., b'"'] => parse_rfc3339(inner).is_ok(),
        _ => false,
    }
}

/// Go `checkShape(raw, t, path)`. The recursion follows the schema (three
/// levels), never the input's nesting.
fn check_shape(raw: &[u8], t: Ty, path: &str) -> Result<(), String> {
    if trim_space(raw) == b"null" {
        return Err(format!("{path}: null"));
    }
    match t {
        Ty::Time => {
            if time_unmarshal_json(raw) {
                Ok(())
            } else {
                Err(format!("{path}: not an RFC 3339 time"))
            }
        }
        Ty::Struct(fields) => {
            let (keys, vals) = object(raw, path)?;
            for (k, v) in keys.iter().zip(vals.iter()) {
                let Some((_, ft)) = fields.iter().find(|(name, _)| name == k) else {
                    return Err(format!("{path}: unknown key {}", quote(k)));
                };
                check_shape(v, *ft, &format!("{path}.{k}"))?;
            }
            // Go ranges over a map here (random order); with several keys
            // missing Rust names the alphabetically first (D3).
            let mut missing: Vec<&str> = fields
                .iter()
                .map(|(name, _)| *name)
                .filter(|name| !keys.iter().any(|k| k == name))
                .collect();
            missing.sort_unstable();
            match missing.first() {
                Some(name) => Err(format!("{path}: missing key {}", quote(name))),
                None => Ok(()),
            }
        }
        Ty::Slice(elem) => {
            let items = list(raw).ok_or_else(|| format!("{path}: not a list"))?;
            for (i, it) in items.iter().enumerate() {
                check_shape(it, *elem, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Ty::Str => {
            let mut s = String::new();
            json::unmarshal_bytes(raw, &mut s).map_err(|_| format!("{path}: not a string"))
        }
        Ty::Int => {
            let mut n = 0i64;
            json::unmarshal_bytes(raw, &mut n).map_err(|_| format!("{path}: not an integer"))
        }
    }
}

/// Go `json.Unmarshal(raw, &[]json.RawMessage)` of one valid value: its
/// items, or None when it isn't an array.
fn list(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    if dec.token().ok()? != Token::Delim('[') {
        return None;
    }
    let mut items = Vec::new();
    while dec.more() {
        items.push(dec.decode_raw().ok()?);
    }
    dec.token().ok()?;
    Some(items)
}

/// Go `object(raw, path)`: the keys and raw values of an object, refusing
/// a duplicate key (after unescaping).
fn object(raw: &[u8], path: &str) -> Result<(Vec<String>, Vec<Vec<u8>>), String> {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    match dec.token() {
        Ok(Token::Delim('{')) => {}
        _ => return Err(format!("{path}: not an object")),
    }
    let malformed = || format!("{path}: malformed object");
    let mut keys: Vec<String> = Vec::new();
    let mut vals: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    while dec.more() {
        let k = match dec.token().map_err(|_| malformed())? {
            Token::String(s) => s,
            _ => String::new(),
        };
        if seen.contains(&k) {
            return Err(format!("{path}: duplicate key {}", quote(&k)));
        }
        seen.insert(k.clone());
        let v = dec.decode_raw().map_err(|_| malformed())?;
        keys.push(k);
        vals.push(v);
    }
    dec.token().map_err(|_| malformed())?;
    Ok((keys, vals))
}

// --- the watcher ---

/// Go `Watcher`: polls a link.json path by stat and calls back on every
/// change (also when the file appears, disappears or stops parsing); the
/// first poll always calls back.
#[derive(Debug, Clone)]
pub struct Watcher {
    pub path: PathBuf,
    /// Zero = 2 s.
    pub every: Duration,
}

impl Watcher {
    /// Go `Run`: poll until the future is dropped. `f` gets the parsed
    /// document or the error (a stat error = "link.json: unreadable").
    pub async fn run(&self, mut f: impl FnMut(Result<Doc, String>)) {
        crate::watch::run(&self.path, self.every, |stamp| {
            if stamp.is_error() {
                f(Err("link.json: unreadable".to_string()));
            } else {
                f(load(&self.path));
            }
        })
        .await;
    }
}
