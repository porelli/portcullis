//! Shadow branch only (`shadow/wg-rust`, feat/rust-wg + one commit, never
//! merged): the wg passive shadow (spec "Shadow run (test server, after
//! the harness is green)", wg part 1; Q3). Go stays authoritative.
//!
//! `wg shadow` ([`run`]) binds no socket and writes no file. Every
//! [`Opts::every`] it:
//! - reads `vpn.json` / `link.json` read-only ([`vpndoc::load`],
//!   [`linkdoc::load`], unchanged) and keeps each published version's
//!   accept-or-refuse and text;
//! - reads Go's `status.json` (read-only `wg_data`, [`status::read`]) and
//!   compares its `edge` / `people` / `link` parts with what Rust computes
//!   from the same documents ([`predict`]) once Go has had time to apply
//!   the current versions ([`STATUS_SETTLE_NS`]);
//! - scrapes Go's `/metrics` on `portcullis-metrics-wg` (the one connect,
//!   [`Net::scrape`], to the configured literal address only) and compares
//!   the families with Rust's ([`compare_metrics`]).
//!
//! Its output is only `SHADOW-DIFF {json}` lines and `shadow: ` lines. A
//! diff line holds a kind, the edge port (or null), an outcome pair from
//! a fixed vocabulary, field / family names from fixed tables and sha256
//! hex of the differing values: never a text, key, token, address or
//! payload byte from the inputs.
//!
//! `wg shadow-tap` is [`tap`]: the edge decisions from the packet tap.

pub mod pcap;
pub mod tap;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::goport::expfmt;
use crate::goport::prom::{Collector, MetricType};
use crate::metrics::{LinkMetrics, Metrics};
use crate::status;
use crate::vpndoc::{self, Reserved};
use crate::watch::Stamp;
use crate::{linkdoc, tunnel};

/// Go's metrics address (`<ipv4>:<port>`, a literal: a name lookup would
/// be a socket of its own).
pub const GO_METRICS_ENV: &str = "WG_SHADOW_GO_METRICS";
/// Rounds to run (tests; unset = until stopped).
pub const ROUNDS_ENV: &str = "WG_SHADOW_ROUNDS";
/// The round interval in ms (tests; unset = 2000).
pub const EVERY_ENV: &str = "WG_SHADOW_EVERY_MS";

/// Go applies a document within its 2 s watcher + 1 s tick and writes
/// status every 10 s: a status written this long after the last change
/// is compared.
pub const STATUS_SETTLE_NS: i64 = 5_000_000_000;
/// /metrics reflects the last status build: one more interval.
pub const METRICS_SETTLE_NS: i64 = 15_000_000_000;
/// valid_until this close to the status write is inconclusive.
pub const EXPIRY_BAND_NS: i64 = 2_000_000_000;
/// The scrape body's cap.
pub const MAX_SCRAPE: u64 = 8 << 20;
/// Scrape every this many rounds.
pub const METRICS_EVERY: u64 = 15;
/// A summary line every this many rounds.
pub const SUMMARY_EVERY: u64 = 300;

/// The shadow's only network access.
pub trait Net {
    /// `GET /metrics` from Go's wg at `addr`: the body.
    fn scrape(&self, addr: SocketAddrV4) -> Result<Vec<u8>, String>;
}

/// The production [`Net`]: one plain TCP connect to exactly the
/// configured address (anything else refused), HTTP/1.0, no bind.
#[derive(Debug, Clone, Copy)]
pub struct ScrapeOnly {
    pub allowed: SocketAddrV4,
}

impl Net for ScrapeOnly {
    fn scrape(&self, addr: SocketAddrV4) -> Result<Vec<u8>, String> {
        if addr != self.allowed {
            return Err("shadow: scrape address refused".into());
        }
        let t = Duration::from_secs(5);
        let mut s = TcpStream::connect_timeout(&SocketAddr::V4(addr), t)
            .map_err(|_| "shadow: scrape connect failed".to_string())?;
        let _ = s.set_read_timeout(Some(t));
        let _ = s.set_write_timeout(Some(t));
        s.write_all(b"GET /metrics HTTP/1.0\r\nHost: wg-metrics\r\n\r\n")
            .map_err(|_| "shadow: scrape write failed".to_string())?;
        let mut b = Vec::new();
        s.take(MAX_SCRAPE.saturating_add(1))
            .read_to_end(&mut b)
            .map_err(|_| "shadow: scrape read failed".to_string())?;
        if u64::try_from(b.len()).unwrap_or(u64::MAX) > MAX_SCRAPE {
            return Err("shadow: scrape too large".into());
        }
        let Some(at) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("shadow: scrape answer malformed".into());
        };
        let head = b.get(..at).unwrap_or(&[]);
        if !(head.starts_with(b"HTTP/1.0 200") || head.starts_with(b"HTTP/1.1 200")) {
            return Err("shadow: scrape status not 200".into());
        }
        Ok(b.get(at.saturating_add(4)..).unwrap_or(&[]).to_vec())
    }
}

/// The shadow's knobs (beyond wg's own WG_* configuration).
#[derive(Debug, Clone)]
pub struct Opts {
    pub go_metrics: Option<SocketAddrV4>,
    pub rounds: Option<u64>,
    pub every: Duration,
}

impl Opts {
    pub fn from_env(getenv: &dyn Fn(&str) -> Option<String>) -> Result<Opts, String> {
        let go_metrics = match getenv(GO_METRICS_ENV).filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => Some(
                v.parse::<SocketAddrV4>()
                    .map_err(|_| format!("{GO_METRICS_ENV} must be <ipv4>:<port>"))?,
            ),
        };
        let num = |k: &str| -> Result<Option<u64>, String> {
            match getenv(k).filter(|v| !v.is_empty()) {
                None => Ok(None),
                Some(v) => v
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| format!("{k} must be a number")),
            }
        };
        Ok(Opts {
            go_metrics,
            rounds: num(ROUNDS_ENV)?,
            every: Duration::from_millis(num(EVERY_ENV)?.unwrap_or(2000)),
        })
    }
}

// ------------------------------------------------------------ diff lines

/// sha256 hex of `b`.
pub fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// One differing value: a name from a fixed table and both sides' hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Differing {
    pub name: &'static str,
    pub go: String,
    pub rust: String,
}

impl Differing {
    pub(crate) fn of(name: &'static str, go: Option<&str>, rust: Option<&str>) -> Differing {
        let h = |v: Option<&str>| v.map_or_else(|| "absent".to_string(), |v| sha_hex(v.as_bytes()));
        Differing {
            name,
            go: h(go),
            rust: h(rust),
        }
    }
}

/// A `SHADOW-DIFF` line: every part fixed vocabulary, a number or a hash.
pub fn diff_line(
    kind: &'static str,
    port: Option<u16>,
    go: &'static str,
    rust: &'static str,
    diffs: &[Differing],
) -> String {
    let port = port.map_or_else(|| "null".to_string(), |p| p.to_string());
    let names: Vec<String> = diffs.iter().map(|d| format!("\"{}\"", d.name)).collect();
    let shas: Vec<String> = diffs
        .iter()
        .map(|d| {
            format!(
                "\"{}\":{{\"go\":\"{}\",\"rust\":\"{}\"}}",
                d.name, d.go, d.rust
            )
        })
        .collect();
    format!(
        "SHADOW-DIFF {{\"kind\":\"{kind}\",\"port\":{port},\"go\":\"{go}\",\"rust\":\"{rust}\",\"names\":[{}],\"sha256\":{{{}}}}}",
        names.join(","),
        shas.join(",")
    )
}

// ------------------------------------------------------------ status

const EXPIRED: &str = "vpn.json: past valid_until (the Hub hasn't republished it)";

/// The compared fields of status.json, by name (fixed table).
pub type Fields = Vec<(&'static str, String)>;

fn b(v: bool) -> String {
    if v { "true" } else { "false" }.to_string()
}

/// The people role's state from the document (people.go `applyLocked`'s
/// checks, in its order; `own` = the public key Go reports, which is
/// public): (ok, error, the peer keys it configures).
fn people_role(
    cfg: &Config,
    vpn: &Result<vpndoc::Doc, String>,
    own: &str,
    at: SystemTime,
) -> (bool, String, Vec<String>) {
    let d = match vpn {
        Err(e) => return (false, e.clone(), Vec::new()),
        Ok(d) => d,
    };
    if !d.valid(at) {
        return (false, EXPIRED.to_string(), Vec::new());
    }
    let Some(bi) = d.builtin.as_ref() else {
        return (true, String::new(), Vec::new());
    };
    if !bi.server_public_key.is_empty() && bi.server_public_key != own {
        return (
            false,
            "vpn.json: builtin.server_public_key isn't this server's key".into(),
            Vec::new(),
        );
    }
    if bi.subnet_prefix() != Some(&cfg.subnet) {
        return (
            false,
            "vpn.json: builtin.subnet isn't this server's subnet".into(),
            Vec::new(),
        );
    }
    let peers = d.builtin_peers(at);
    let own_key = vpndoc::parse_key(own).ok();
    let mut keys: Vec<String> = Vec::new();
    let mut ips = BTreeSet::new();
    for p in &peers {
        let k = tunnel::key_string(&p.public_key);
        if keys.contains(&k) || !ips.insert(p.ip.to_string()) {
            return (
                false,
                "tunnel: duplicate peer key or address".into(),
                Vec::new(),
            );
        }
        if own_key == Some(p.public_key) {
            return (
                false,
                "tunnel: a peer has the stack's own key".into(),
                Vec::new(),
            );
        }
        keys.push(k);
    }
    keys.sort();
    (true, String::new(), keys)
}

/// What Rust computes for status.json's compared fields at `at` (Go's
/// `written`) from the same documents.
pub fn predict(
    cfg: &Config,
    vpn: &Result<vpndoc::Doc, String>,
    link: Option<&Result<linkdoc::Doc, String>>,
    go: &status::Doc,
    at: SystemTime,
) -> Fields {
    let mut f: Fields = vec![("mode", cfg.mode.clone())];
    let (ok, err) = match vpn {
        Err(e) => (false, e.clone()),
        Ok(d) if !d.valid(at) => (false, EXPIRED.to_string()),
        Ok(_) => (true, String::new()),
    };
    f.push(("edge.ok", b(ok)));
    f.push(("edge.error", err));
    // A role on in the configuration may still be off in Go (no key):
    // only Go reporting a role the configuration has off is a diff.
    f.push(("people", b(cfg.people && go.people.is_some())));
    if let (true, Some(gp)) = (cfg.people, &go.people) {
        let (ok, err, peers) = people_role(cfg, vpn, &gp.public_key, at);
        f.push(("people.ok", b(ok)));
        f.push(("people.error", err));
        f.push(("people.port", cfg.port.to_string()));
        f.push(("people.subnet", cfg.subnet.to_string()));
        f.push(("people.mtu", crate::serve::PEOPLE_MTU.to_string()));
        f.push(("people.peers", peers.join(",")));
    }
    f.push(("link", b(cfg.link && go.link.is_some())));
    if let (true, Some(_), Some(l)) = (cfg.link, &go.link, link) {
        let (ok, err, peers) = match l {
            Err(e) => (false, e.clone(), String::new()),
            Ok(d) => {
                let mut p: Vec<String> = d
                    .peers
                    .iter()
                    .map(|p| format!("{}={}", p.id, p.ip))
                    .collect();
                p.sort();
                (true, String::new(), p.join(","))
            }
        };
        f.push(("link.ok", b(ok)));
        f.push(("link.error", err));
        f.push(("link.port", cfg.link_port.to_string()));
        f.push(("link.peers", peers));
    }
    f
}

/// Go's value of a compared field.
fn go_field(name: &str, g: &status::Doc) -> Option<String> {
    let p = g.people.as_ref();
    let l = g.link.as_ref();
    Some(match name {
        "mode" => g.mode.clone(),
        "edge.ok" => b(g.edge.ok),
        "edge.error" => g.edge.error.clone(),
        "people" => b(p.is_some()),
        "people.ok" => b(p?.role.ok),
        "people.error" => p?.role.error.clone(),
        "people.port" => p?.port.to_string(),
        "people.subnet" => p?.subnet.clone(),
        "people.mtu" => p?.mtu.to_string(),
        "people.peers" => {
            let mut k: Vec<String> = p?.peers.iter().map(|x| x.public_key.clone()).collect();
            k.sort();
            k.join(",")
        }
        "link" => b(l.is_some()),
        "link.ok" => b(l?.role.ok),
        "link.error" => l?.role.error.clone(),
        "link.port" => l?.port.to_string(),
        "link.peers" => {
            let mut k: Vec<String> = l?
                .peers
                .iter()
                .map(|x| format!("{}={}", x.id, x.ip))
                .collect();
            k.sort();
            k.join(",")
        }
        _ => return None,
    })
}

/// The differing fields of Go's status against the prediction.
pub fn compare_status(pred: &Fields, go: &status::Doc) -> Vec<Differing> {
    pred.iter()
        .filter_map(|(name, rv)| {
            let gv = go_field(name, go);
            (gv.as_deref() != Some(rv.as_str()))
                .then(|| Differing::of(name, gv.as_deref(), Some(rv)))
        })
        .collect()
}

// ------------------------------------------------------------ metrics

/// When a family must be in Go's /metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Always,
    /// The document has providers.
    Providers,
    /// Present once something happened (counters, the link's peers).
    Optional,
}

/// wg's families as Rust declares them: (name, type, help, when).
fn families() -> Vec<(&'static str, MetricType, String, Need)> {
    let m = Metrics::new();
    let l = LinkMetrics::new();
    let help = |c: &dyn Collector| {
        c.describe()
            .first()
            .map(|d| d.help.clone())
            .unwrap_or_default()
    };
    let dh = |d: &crate::goport::prom::Desc| d.help.clone();
    use MetricType::{Counter, Gauge};
    vec![
        (
            "wg_edge_rejected_total",
            Counter,
            help(&*m.edge_rejected),
            Need::Optional,
        ),
        (
            "wg_edge_accepted_total",
            Counter,
            help(&*m.edge_accepted),
            Need::Optional,
        ),
        (
            "wg_edge_closed_total",
            Counter,
            help(&*m.edge_closed),
            Need::Optional,
        ),
        (
            "wg_provider_stale",
            Gauge,
            help(&*m.provider_stale),
            Need::Providers,
        ),
        ("wg_role_up", Gauge, help(&*m.role_up), Need::Always),
        (
            "wg_people_peers",
            Gauge,
            help(&*m.people_peers),
            Need::Always,
        ),
        (
            "wg_mode_restricted",
            Gauge,
            help(&*m.mode_restricted),
            Need::Always,
        ),
        (
            "wg_link_connect_rejected_total",
            Counter,
            help(&*l.rejected),
            Need::Optional,
        ),
        (
            "wg_link_streams_closed_total",
            Counter,
            help(&*l.closed),
            Need::Optional,
        ),
        (
            "wg_link_peer_handshake_age_seconds",
            Gauge,
            dh(&l.handshake),
            Need::Optional,
        ),
        (
            "wg_link_peer_rx_bytes_total",
            Counter,
            dh(&l.rx),
            Need::Optional,
        ),
        (
            "wg_link_peer_tx_bytes_total",
            Counter,
            dh(&l.tx),
            Need::Optional,
        ),
        ("wg_link_open_streams", Gauge, dh(&l.open), Need::Optional),
        ("wg_link_peer_ready", Gauge, dh(&l.ready), Need::Optional),
    ]
}

/// Rust-only families (D24, Task M): never in Go's output.
pub const RUST_ONLY: [&str; 4] = [
    "wg_panics_total",
    "wg_governor_bytes",
    "wg_governor_shared_bytes",
    "wg_governor_refused_total",
];

/// The metrics comparison: differing family names (fixed table, or
/// `unknown_family`), how many non-wg (agent) families were skipped.
pub fn compare_metrics(
    body: &[u8],
    mode: &str,
    has_providers: bool,
) -> Result<(Vec<Differing>, usize), String> {
    let lim = expfmt::Limits {
        families: 8192,
        series: 200_000,
        labels: 64,
    };
    let go = expfmt::parse_text_limited(body, lim)
        .map_err(|_| "shadow: Go's /metrics doesn't parse".to_string())?;
    let table = families();
    let sig = |t: MetricType, h: &str| format!("{}\n{h}", t.name());
    let mut diffs = Vec::new();
    let mut agent = 0usize;
    let mut unknown = 0usize;
    for (name, fam) in &go {
        if !name.starts_with("wg_") {
            agent = agent.saturating_add(1);
            continue;
        }
        let gs = sig(fam.typ, fam.help.as_deref().unwrap_or(""));
        match table.iter().find(|(n, ..)| n == name) {
            Some((n, t, h, _)) => {
                let rs = sig(*t, h);
                if gs != rs {
                    diffs.push(Differing::of(n, Some(&gs), Some(&rs)));
                }
                if *n == "wg_mode_restricted" {
                    let want = if mode == "apps" { 0.0 } else { 1.0 };
                    let got = fam.metric.first().and_then(|m| match &m.value {
                        crate::goport::prom::Value::Gauge { value } => *value,
                        _ => None,
                    });
                    if got != Some(want) {
                        let g = got.map(|v| v.to_string());
                        diffs.push(Differing::of(
                            "wg_mode_restricted.value",
                            g.as_deref(),
                            Some(&want.to_string()),
                        ));
                    }
                }
            }
            None => {
                unknown = unknown.saturating_add(1);
                // The name and type from Go hashed, never printed.
                diffs.push(Differing::of(
                    "unknown_family",
                    Some(&format!("{name}\n{gs}")),
                    None,
                ));
            }
        }
    }
    let _ = unknown;
    for (n, t, h, need) in &table {
        let required = match need {
            Need::Always => true,
            Need::Providers => has_providers,
            Need::Optional => false,
        };
        if required && !go.contains_key(*n) {
            diffs.push(Differing::of(n, None, Some(&sig(*t, h))));
        }
    }
    Ok((diffs, agent))
}

// ------------------------------------------------------------ the loop

/// One watched document: its stamp and the change's interval.
#[derive(Debug, Clone, Default)]
struct Watched {
    stamp: Option<Stamp>,
    hi_ns: i64,
    version: u64,
}

impl Watched {
    /// Polls `path`; true when it changed (or on the first poll).
    fn poll(&mut self, path: &Path, now: i64) -> bool {
        let s = Stamp::of(path).ok();
        if self.version > 0 && s == self.stamp {
            return false;
        }
        // The first read: the change happened at the file's mtime.
        self.hi_ns = if self.version == 0 {
            s.filter(|s| !s.missing).map_or(now, |s| s.mtime.min(now))
        } else {
            now
        };
        self.stamp = s;
        self.version = self.version.saturating_add(1);
        true
    }
}

/// The passive shadow's state.
pub struct Shadow {
    cfg: Config,
    reserved: Reserved,
    vpn: Watched,
    vpn_doc: Result<vpndoc::Doc, String>,
    link: Watched,
    link_doc: Option<Result<linkdoc::Doc, String>>,
    status: Option<Stamp>,
    compared_vpn_version: u64,
    last_lines: BTreeMap<&'static str, String>,
    pub counts: BTreeMap<&'static str, u64>,
    round: u64,
}

fn count(m: &mut BTreeMap<&'static str, u64>, k: &'static str) {
    let e = m.entry(k).or_insert(0);
    *e = e.saturating_add(1);
}

impl Shadow {
    pub fn new(cfg: Config) -> Shadow {
        Shadow {
            reserved: Reserved::new(&cfg.core_subnets),
            cfg,
            vpn: Watched::default(),
            vpn_doc: Err("vpn.json: not read yet".into()),
            link: Watched::default(),
            link_doc: None,
            status: None,
            compared_vpn_version: 0,
            last_lines: BTreeMap::new(),
            counts: BTreeMap::new(),
            round: 0,
        }
    }

    /// Emits a diff line unless it repeats the last one of its kind.
    fn emit(&mut self, kind: &'static str, line: String, out: &mut dyn Write) {
        if self.last_lines.get(kind) != Some(&line) {
            let _ = writeln!(out, "{line}");
            self.last_lines.insert(kind, line);
        }
    }

    fn settled_ns(&self) -> i64 {
        let mut hi = self.vpn.hi_ns;
        if self.cfg.link {
            hi = hi.max(self.link.hi_ns);
        }
        hi
    }

    /// One round at `now`.
    pub fn round(&mut self, now: SystemTime, opts: &Opts, net: &dyn Net, out: &mut dyn Write) {
        let now_ns = crate::edge::admit::unix_ns(now);
        let vpn_path = std::path::PathBuf::from(&self.cfg.vpn_file);
        if self.vpn.poll(&vpn_path, now_ns) {
            self.vpn_doc = vpndoc::load(&vpn_path, now, &self.reserved);
            let verdict = if self.vpn_doc.is_ok() {
                "accept"
            } else {
                "refuse"
            };
            let _ = writeln!(
                out,
                "shadow: vpn.json version {}: rust {verdict}",
                self.vpn.version
            );
        }
        if self.cfg.link {
            let p = std::path::PathBuf::from(&self.cfg.link_file);
            if self.link.poll(&p, now_ns) {
                let r = linkdoc::load(&p);
                let verdict = if r.is_ok() { "accept" } else { "refuse" };
                let _ = writeln!(
                    out,
                    "shadow: link.json version {}: rust {verdict}",
                    self.link.version
                );
                self.link_doc = Some(r);
            }
        }
        self.compare_status_file(out);
        if let Some(addr) = opts.go_metrics {
            if self.round.is_multiple_of(METRICS_EVERY) {
                self.compare_metrics_now(addr, now_ns, net, out);
            }
        }
        self.round = self.round.saturating_add(1);
        if self.round.is_multiple_of(SUMMARY_EVERY) {
            let _ = writeln!(out, "{}", self.summary_line());
        }
    }

    fn compare_status_file(&mut self, out: &mut dyn Write) {
        let path = std::path::PathBuf::from(&self.cfg.status_file);
        let s = Stamp::of(&path).ok();
        if s.is_none() || s == self.status {
            return;
        }
        self.status = s;
        let go = match status::read(&path) {
            Ok(g) => g,
            Err(_) => {
                count(&mut self.counts, "status_unreadable");
                return;
            }
        };
        let written = crate::clock::to_system_time(go.written);
        let written_ns = crate::edge::admit::unix_ns(written);
        if written_ns < self.settled_ns().saturating_add(STATUS_SETTLE_NS) {
            count(&mut self.counts, "status_unsettled");
            return;
        }
        if let Ok(d) = &self.vpn_doc {
            let vu = d
                .valid_until
                .map(|t| crate::edge::admit::unix_ns(crate::clock::to_system_time(t)));
            // abs_diff: unix_ns saturates (i64::MIN before 1677), where a
            // subtraction's abs overflows.
            let band = u64::try_from(EXPIRY_BAND_NS).unwrap_or(0);
            if vu.is_some_and(|v| v.abs_diff(written_ns) < band) {
                count(&mut self.counts, "status_inconclusive_expiry");
                return;
            }
        }
        let pred = predict(
            &self.cfg,
            &self.vpn_doc,
            self.link_doc.as_ref(),
            &go,
            written,
        );
        let diffs = compare_status(&pred, &go);
        count(&mut self.counts, "status_compared");
        let accept = |ok: bool| if ok { "accept" } else { "refuse" };
        let (edge, rest): (Vec<Differing>, Vec<Differing>) =
            diffs.into_iter().partition(|d| d.name.starts_with("edge."));
        let (link, rest): (Vec<Differing>, Vec<Differing>) = rest
            .into_iter()
            .partition(|d| d.name == "link.ok" || d.name == "link.error");
        if self.compared_vpn_version != self.vpn.version {
            self.compared_vpn_version = self.vpn.version;
            let _ = writeln!(
                out,
                "shadow: vpn.json version {}: go {}, {}",
                self.vpn.version,
                accept(go.edge.ok),
                if edge.is_empty() { "agrees" } else { "differs" }
            );
        }
        if edge.is_empty() && link.is_empty() && rest.is_empty() {
            count(&mut self.counts, "status_agree");
            return;
        }
        if !edge.is_empty() {
            count(&mut self.counts, "vpn_json_diff");
            let line = diff_line(
                "vpn_json",
                None,
                accept(go.edge.ok),
                accept(self.vpn_doc.is_ok()),
                &edge,
            );
            self.emit("vpn_json", line, out);
        }
        if !link.is_empty() {
            count(&mut self.counts, "link_json_diff");
            let rok = matches!(self.link_doc, Some(Ok(_)));
            let gok = go.link.as_ref().is_some_and(|l| l.role.ok);
            let line = diff_line("link_json", None, accept(gok), accept(rok), &link);
            self.emit("link_json", line, out);
        }
        if !rest.is_empty() {
            count(&mut self.counts, "status_diff");
            let line = diff_line("status", None, "reported", "predicted", &rest);
            self.emit("status", line, out);
        }
    }

    fn compare_metrics_now(
        &mut self,
        addr: SocketAddrV4,
        now_ns: i64,
        net: &dyn Net,
        out: &mut dyn Write,
    ) {
        let body = match net.scrape(addr) {
            Ok(b) => b,
            Err(_) => {
                count(&mut self.counts, "scrape_failed");
                return;
            }
        };
        if now_ns < self.settled_ns().saturating_add(METRICS_SETTLE_NS) {
            count(&mut self.counts, "metrics_unsettled");
            return;
        }
        let has_providers = self.vpn_doc.as_ref().is_ok_and(|d| !d.providers.is_empty());
        match compare_metrics(&body, &self.cfg.mode, has_providers) {
            Err(_) => count(&mut self.counts, "metrics_unparsable"),
            Ok((diffs, _agent)) => {
                count(&mut self.counts, "metrics_compared");
                if diffs.is_empty() {
                    count(&mut self.counts, "metrics_agree");
                } else {
                    count(&mut self.counts, "metrics_diff");
                    let line = diff_line("metrics", None, "scraped", "predicted", &diffs);
                    self.emit("metrics", line, out);
                }
            }
        }
    }

    /// The `shadow: summary {…}` line.
    pub fn summary_line(&self) -> String {
        let parts: Vec<String> = self
            .counts
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect();
        format!(
            "shadow: summary {{\"rounds\":{},\"vpn_versions\":{},\"link_versions\":{},{}}}",
            self.round,
            self.vpn.version,
            self.link.version,
            parts.join(",")
        )
        .replace(",}", "}")
    }
}

/// `wg shadow`'s loop: rounds every `opts.every` (forever, or
/// `opts.rounds`), the clock and the sleep given.
pub fn run(
    cfg: Config,
    opts: &Opts,
    net: &dyn Net,
    clock: &dyn Fn() -> SystemTime,
    sleep: &dyn Fn(Duration),
    out: &mut dyn Write,
) -> i32 {
    let _ = writeln!(
        out,
        "shadow: passive shadow started (binds nothing, writes nothing; Go's /metrics {})",
        if opts.go_metrics.is_some() {
            "scraped"
        } else {
            "not scraped"
        }
    );
    let mut s = Shadow::new(cfg);
    let mut n = 0u64;
    loop {
        s.round(clock(), opts, net, out);
        n = n.saturating_add(1);
        if opts.rounds.is_some_and(|r| n >= r) {
            break;
        }
        sleep(opts.every);
    }
    let _ = writeln!(out, "{}", s.summary_line());
    0
}

/// `wg shadow` from the CLI.
pub fn cli_shadow(getenv: &dyn Fn(&str) -> Option<String>, stderr: &mut dyn Write) -> i32 {
    let cfg = match crate::config::load(getenv) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(stderr, "shadow: {e}");
            return 2;
        }
    };
    let opts = match Opts::from_env(getenv) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(stderr, "shadow: {e}");
            return 2;
        }
    };
    let net = ScrapeOnly {
        allowed: opts
            .go_metrics
            .unwrap_or(SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0)),
    };
    run(
        cfg,
        &opts,
        &net,
        &crate::clock::now,
        &std::thread::sleep,
        stderr,
    )
}

/// `wg shadow-tap` from the CLI: the pcap on stdin.
pub fn cli_tap(getenv: &dyn Fn(&str) -> Option<String>, stderr: &mut dyn Write) -> i32 {
    let cfg = match crate::config::load(getenv) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(stderr, "shadow: {e}");
            return 2;
        }
    };
    tap::run(&cfg, Box::new(std::io::stdin()), stderr)
}
