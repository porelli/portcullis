//! One enroll as main wires it (`server::start_state` from `config::load`
//! with a test environment, `server::serve_with` on four loopback
//! listeners) over the recording fakes: FakePki as Vault, the fake LDAP
//! directory as LLDAP, Keycloak a closed port. Every secret embeds
//! `RDSECRET`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use enroll::config;
use enroll::server::{self, Listener, Listeners, State, Tuning};

use super::fake_ldap::{FakeLdap, Mode};
use super::pki::FakePki;

/// The vectors' bearer (cert_api.json, ssh.json, nodes.json).
pub const API_SECRET: &str = "0123456789abcdef0123456789abcdef-api";
/// nodes.json's nodeadm bearer.
pub const NODEADM_SECRET: &str = "fedcba9876543210fedcba9876543210-nodeadm";
pub const CLIENT_SECRET: &str = "0123456789abcdef0123456789abcdef-client-RDSECRET";
pub const LDAP_PW: &str = "ldap-bind-RDSECRET";
pub const BIND_DN: &str = "uid=admin,ou=people,dc=portcullis,dc=local";
pub const BASE_DN: &str = "dc=portcullis,dc=local";

pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    })
}

/// The log is process-wide: one test at a time.
pub fn serial() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
pub struct Sink(pub Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct World {
    pub fp: Arc<FakePki>,
    pub ldap: Option<FakeLdap>,
    pub state: State,
    /// public, oidc, api, local.
    pub addrs: HashMap<&'static str, String>,
    pub logs: Sink,
    dir: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
        if let Some(l) = self.ldap.take() {
            drop(l.close());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fresh scratch directory under the temp dir (removed by the World).
pub fn scratch(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "enroll-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The environment main reads, as a map (config::load's getter).
pub fn test_env(dir: &std::path::Path, vault: &str, ldap: &str) -> HashMap<String, Vec<u8>> {
    let sec = dir.join("secrets");
    std::fs::create_dir_all(&sec).unwrap();
    for (name, v) in [
        ("invite-client-secret", CLIENT_SECRET),
        ("invite-api-secret", API_SECRET),
        ("nodeadm-api-secret", NODEADM_SECRET),
        ("keycloak-client-secret", "kc-client-RDSECRET"),
        ("role-id", "role-RDSECRET"),
        ("secret-id", "secret-RDSECRET"),
    ] {
        std::fs::write(sec.join(name), v).unwrap();
    }
    let s = |p: &str| sec.join(p).to_string_lossy().into_owned();
    let mut env: HashMap<String, Vec<u8>> = HashMap::new();
    for (k, v) in [
        ("VAULT_ADDR", vault.to_string()),
        ("VAULT_ROLE_ID_FILE", s("role-id")),
        ("VAULT_SECRET_ID_FILE", s("secret-id")),
        ("LLDAP_URL", format!("ldap://{ldap}")),
        ("LLDAP_BIND_PASSWORD", LDAP_PW.to_string()),
        ("PORTCULLIS_DOMAIN", "example.org".to_string()),
        ("ENROLL_SECRETS_DIR", sec.to_string_lossy().into_owned()),
        ("KEYCLOAK_URL", "http://127.0.0.1:9".to_string()),
        ("GATE_MAP_FILE", "/nonexistent/map.conf".to_string()),
    ] {
        env.insert(k.to_string(), v.into_bytes());
    }
    env
}

impl World {
    pub fn new() -> World {
        World::tuned(Tuning::go())
    }

    pub fn tuned(tuning: Tuning) -> World {
        let rt = runtime();
        let logs = Sink(Arc::new(Mutex::new(Vec::new())));
        enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
        let fp = FakePki::new();
        let vault = fp.serve(rt);
        let ldap = FakeLdap::tcp(
            Mode::Directory {
                bind_dn: BIND_DN.as_bytes().to_vec(),
                bind_pw: LDAP_PW.as_bytes().to_vec(),
                base: BASE_DN.as_bytes().to_vec(),
            },
            Duration::from_secs(30),
        );
        let dir = scratch("world");
        let env = test_env(&dir, &vault, &ldap.addr);
        let get = |k: &str| env.get(k).cloned();
        let (cfg, _lines) = config::load(&get, &config::read_file).unwrap();
        let state = server::start_state_tuned(cfg, tuning).unwrap();
        let mut addrs = HashMap::new();
        let ls = rt.block_on(async {
            let b = || server::bind("127.0.0.1:0").unwrap();
            Listeners {
                public: b(),
                oidc: b(),
                api: b(),
                local: b(),
            }
        });
        for (l, t) in [
            (Listener::Public, &ls.public),
            (Listener::Oidc, &ls.oidc),
            (Listener::Api, &ls.api),
            (Listener::Local, &ls.local),
        ] {
            addrs.insert(l.name(), t.local_addr().unwrap().to_string());
        }
        let st = state.clone();
        rt.block_on(async move {
            server::serve_with(st, ls);
        });
        World {
            fp,
            ldap: Some(ldap),
            state,
            addrs,
            logs,
            dir,
        }
    }

    pub fn addr(&self, l: Listener) -> &str {
        &self.addrs[l.name()]
    }

    pub fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }

    pub fn ldap_conns(&self) -> usize {
        self.ldap.as_ref().map(|l| l.clients().len()).unwrap_or(0)
    }
}

/// One raw exchange: the bytes sent, then everything read until the
/// server closes (`closed`), or, on a connection the server keeps open,
/// until whole answers are in and nothing more arrives for 300 ms
/// (`closed` false). A read error, or a timeout before a whole answer, is
/// a test failure (an interrupted read is retried). The write's error is
/// ignored: a server that answers before reading the whole body may
/// refuse the rest (Go's client in the oracle ignores it too).
pub fn raw(addr: &str, req: &[u8]) -> (Vec<u8>, bool) {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return (out, true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && complete(&out) =>
            {
                return (out, false);
            }
            Err(e) => panic!(
                "raw {addr}: {e} after {} bytes: {:?}",
                out.len(),
                String::from_utf8_lossy(&out[..out.len().min(300)])
            ),
        }
        if complete(&out) {
            c.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
        }
    }
}

/// [`raw`] for a request that ends with `Connection: close` (every
/// exchange the tests replay): the server must close after answering.
pub fn exchange(addr: &str, req: &[u8]) -> Vec<u8> {
    let (out, closed) = raw(addr, req);
    assert!(
        closed,
        "{addr}: the server kept the connection open after {:?}",
        String::from_utf8_lossy(&out[..out.len().min(300)])
    );
    out
}

/// The length of the answer at the start of `b` (its head and its body,
/// framed by chunked encoding or Content-Length; a 1xx, 204 or 304 has no
/// body), or None while it isn't all there or isn't framed (a
/// close-delimited body).
fn answer_len(b: &[u8]) -> Option<usize> {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    let status = head.get(9..12)?;
    if status.starts_with('1') || status == "204" || status == "304" {
        return Some(end);
    }
    let lines: Vec<&str> = head.split("\r\n").collect();
    if lines.iter().any(|l| {
        l.strip_prefix("transfer-encoding:")
            .is_some_and(|v| v.trim() == "chunked")
    }) {
        let mut at = end;
        loop {
            let e = b[at..].windows(2).position(|w| w == b"\r\n")?;
            let line = std::str::from_utf8(&b[at..at + e]).ok()?;
            let size = line.split(';').next()?.trim();
            let n = usize::from_str_radix(size, 16).ok()?;
            at += e + 2;
            if n == 0 {
                // Trailers, then the empty line.
                loop {
                    let e = b[at..].windows(2).position(|w| w == b"\r\n")?;
                    at += e + 2;
                    if e == 0 {
                        return Some(at);
                    }
                }
            }
            if b.len() < at + n + 2 || &b[at + n..at + n + 2] != b"\r\n" {
                return None;
            }
            at += n + 2;
        }
    }
    for l in &lines {
        if let Some(v) = l.strip_prefix("content-length:") {
            let n: usize = v.trim().parse().ok()?;
            return (b.len() >= end + n).then_some(end + n);
        }
    }
    None
}

/// Whether `b` is whole answers only, the last of them a final (non-1xx)
/// one: interim 100 Continue heads are skipped.
fn complete(b: &[u8]) -> bool {
    let mut at = 0;
    let mut last_final = false;
    while at < b.len() {
        let Some(n) = answer_len(&b[at..]) else {
            return false;
        };
        last_final = b.get(at + 9) != Some(&b'1');
        at += n;
    }
    last_final
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub code: u16,
    /// (name, value) in wire order.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Parses one HTTP/1.1 answer (Content-Length or chunked or to the end).
pub fn parse(b: &[u8]) -> Resp {
    parse_answer(b, false)
}

/// [`parse`] for the answer to a HEAD request (no body, whatever its
/// Content-Length says).
pub fn parse_head(b: &[u8]) -> Resp {
    parse_answer(b, true)
}

fn parse_answer(b: &[u8], head_request: bool) -> Resp {
    let end = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head: {:?}", String::from_utf8_lossy(b)));
    let head = &b[..end];
    let mut rest = &b[end + 4..];
    let mut lines = head.split(|&c| c == b'\n');
    let status = String::from_utf8_lossy(lines.next().unwrap()).into_owned();
    let code: u16 = status.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    for l in lines {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        let i = l.iter().position(|&c| c == b':').unwrap();
        let v = &l[i + 1..];
        let v = v.strip_prefix(b" ").unwrap_or(v);
        headers.push((String::from_utf8_lossy(&l[..i]).into_owned(), v.to_vec()));
    }
    let mut r = Resp {
        code,
        headers,
        body: Vec::new(),
    };
    if head_request {
        assert!(rest.is_empty(), "a body after a HEAD answer");
    } else if r.header("Transfer-Encoding") == Some(b"chunked") {
        let mut body = Vec::new();
        loop {
            let e = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let n = usize::from_str_radix(std::str::from_utf8(&rest[..e]).unwrap(), 16).unwrap();
            rest = &rest[e + 2..];
            if n == 0 {
                break;
            }
            body.extend_from_slice(&rest[..n]);
            rest = &rest[n + 2..];
        }
        r.body = body;
    } else if let Some(n) = r.header("Content-Length") {
        let n: usize = std::str::from_utf8(n).unwrap().parse().unwrap();
        assert!(
            rest.len() >= n,
            "short body: Content-Length {n}, {} bytes",
            rest.len()
        );
        r.body = rest[..n].to_vec();
    } else {
        r.body = rest.to_vec();
    }
    r
}

/// A request with `Connection: close` (and Content-Length for a body or
/// a POST / PUT).
pub fn request(method: &str, path: &str, body: &str, hdr: &[(&str, &str)]) -> Vec<u8> {
    let mut r =
        format!("{method} {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n");
    for (k, v) in hdr {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        r.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    r.push_str("\r\n");
    r.push_str(body);
    r.into_bytes()
}

pub fn send(addr: &str, method: &str, path: &str, body: &str, hdr: &[(&str, &str)]) -> Resp {
    parse(&exchange(addr, &request(method, path, body, hdr)))
}

/// Go's log lines with the timestamp and loopback ports masked
/// (oracle_test.go's mask).
pub fn log_mask(logs: &[u8]) -> Vec<u8> {
    let ts = |l: &[u8]| {
        l.len() >= 20
            && l[..20].iter().enumerate().all(|(i, &b)| match i {
                4 | 7 => b == b'/',
                10 | 19 => b == b' ',
                13 | 16 => b == b':',
                _ => b.is_ascii_digit(),
            })
    };
    let mut out = Vec::new();
    for l in logs.split_inclusive(|&b| b == b'\n') {
        out.extend_from_slice(if ts(l) { &l[20..] } else { l });
    }
    enroll::gocompat::regexp::Pattern::new(r"127\.0\.0\.1:[0-9]+")
        .unwrap()
        .replace_all_literal(&out, b"127.0.0.1:*")
        .unwrap()
}

pub fn date_mask(b: &[u8]) -> Vec<u8> {
    enroll::gocompat::regexp::Pattern::new("\r\nDate: [^\r\n]*\r\n")
        .unwrap()
        .replace_all_literal(b, b"\r\nDate: *\r\n")
        .unwrap()
}
