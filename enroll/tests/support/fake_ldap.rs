//! A recording LDAP server on loopback (tcp or a unix socket): the Rust
//! twin of oracle_ldap_test.go's `ldServer`. Each connection reads one
//! BER element at a time (definite lengths, as go-ldap sends), records
//! it, and answers either from a script (one step per request; past the
//! script it closes) or as a small LLDAP-like directory (`answer`): bind
//! DN matched case-insensitively with the password, searches under
//! `ou=people,` / `ou=groups,` as LLDAP v0.6.4 answers them (uid
//! matched case-insensitively; a member filter's uid value taken
//! literally, never unescaped, and one holding `=` matching nothing;
//! memberOf on the user's entry, present even when empty, values
//! `cn=<group>,ou=groups,<base>` unescaped), the requested attributes
//! echoed in the request's order, other bases "No such object". A connection idle for
//! `idle` is closed ("idle"), one the client closed is "eof", one closed
//! by the script "close", an unreadable element "garbage".

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use enroll::gocompat::strings::equal_fold;

/// One scripted answer: the bytes written after a request, then maybe close.
#[derive(Clone, Debug, Default)]
pub struct Step {
    pub reply: Vec<u8>,
    pub close: bool,
}

/// How the server answers.
#[derive(Clone, Debug)]
pub enum Mode {
    Script(Vec<Step>),
    Directory {
        bind_dn: Vec<u8>,
        bind_pw: Vec<u8>,
        base: Vec<u8>,
    },
}

/// A connection as the server saw it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conn {
    pub requests: Vec<Vec<u8>>,
    pub replies: Vec<Vec<u8>>,
    pub end: String,
}

struct Shared {
    conns: Mutex<Vec<Arc<Mutex<Conn>>>>,
    clients: Mutex<Vec<String>>,
    stop: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

pub struct FakeLdap {
    /// "127.0.0.1:port" or the socket path.
    pub addr: String,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

trait Stream: Read + Write + Send {
    fn set_timeout(&self, d: Duration);
}
impl Stream for TcpStream {
    fn set_timeout(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}
impl Stream for UnixStream {
    fn set_timeout(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}

impl FakeLdap {
    /// A tcp server on 127.0.0.1.
    pub fn tcp(mode: Mode, idle: Duration) -> FakeLdap {
        let ln = TcpListener::bind("127.0.0.1:0").expect("listen");
        let addr = ln.local_addr().expect("addr").to_string();
        FakeLdap::start(Listener::Tcp(ln), addr, mode, idle)
    }

    /// A server on the unix socket `path`.
    pub fn unix(path: &Path, mode: Mode, idle: Duration) -> FakeLdap {
        let ln = UnixListener::bind(path).expect("listen unix");
        FakeLdap::start(
            Listener::Unix(ln),
            path.to_string_lossy().into_owned(),
            mode,
            idle,
        )
    }

    fn start(ln: Listener, addr: String, mode: Mode, idle: Duration) -> FakeLdap {
        let shared = Arc::new(Shared {
            conns: Mutex::new(Vec::new()),
            clients: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
            threads: Mutex::new(Vec::new()),
        });
        match &ln {
            Listener::Tcp(l) => l.set_nonblocking(true).expect("nonblocking"),
            Listener::Unix(l) => l.set_nonblocking(true).expect("nonblocking"),
        }
        let sh = shared.clone();
        let accept = std::thread::spawn(move || loop {
            // Read before the accept: once stopping, every connection
            // already queued is still accepted and recorded (a client that
            // connected and closed before close() counts, as in Go's
            // ldServer), and the loop ends at the first WouldBlock.
            let stopping = sh.stop.load(Ordering::SeqCst);
            let got: Option<(Box<dyn Stream>, String)> = match &ln {
                Listener::Tcp(l) => match l.accept() {
                    Ok((s, peer)) => {
                        s.set_nonblocking(false).expect("blocking");
                        Some((Box::new(s), peer.to_string()))
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => None,
                    Err(e) => panic!("accept: {e}"),
                },
                Listener::Unix(l) => match l.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(false).expect("blocking");
                        Some((Box::new(s), String::new()))
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => None,
                    Err(e) => panic!("accept: {e}"),
                },
            };
            let Some((s, peer)) = got else {
                if stopping {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            let rec = Arc::new(Mutex::new(Conn::default()));
            sh.conns.lock().unwrap().push(rec.clone());
            sh.clients.lock().unwrap().push(peer);
            let mode = mode.clone();
            let t = std::thread::spawn(move || serve(s, &rec, &mode, idle));
            sh.threads.lock().unwrap().push(t);
        });
        FakeLdap {
            addr,
            shared,
            accept: Some(accept),
        }
    }

    /// Stops accepting, waits for every connection to end, and returns
    /// them in accept order.
    pub fn close(mut self) -> Vec<Conn> {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(a) = self.accept.take() {
            a.join().expect("accept thread");
        }
        let threads: Vec<_> = self.shared.threads.lock().unwrap().drain(..).collect();
        for t in threads {
            t.join().expect("conn thread");
        }
        self.shared
            .conns
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.lock().unwrap().clone())
            .collect()
    }

    /// The client ends' addresses seen so far.
    pub fn clients(&self) -> Vec<String> {
        self.shared.clients.lock().unwrap().clone()
    }
}

/// Why reading an element stopped.
enum ReadEnd {
    Idle,
    Eof,
    Garbage,
}

fn read_byte(s: &mut dyn Stream) -> Result<u8, ReadEnd> {
    let mut b = [0u8; 1];
    loop {
        return match s.read(&mut b) {
            Ok(0) => Err(ReadEnd::Eof),
            Ok(_) => Ok(b[0]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Err(ReadEnd::Idle)
            }
            Err(_) => Err(ReadEnd::Garbage),
        };
    }
}

/// `ldReadElem`: a first-byte EOF is "eof", a short element "garbage"
/// (Go's io.ErrUnexpectedEOF), a timeout anywhere "idle".
fn read_elem(s: &mut dyn Stream) -> Result<Vec<u8>, ReadEnd> {
    let more = |r: Result<u8, ReadEnd>| match r {
        Err(ReadEnd::Eof) => Err(ReadEnd::Garbage),
        x => x,
    };
    let mut raw = Vec::new();
    let b = read_byte(s)?;
    raw.push(b);
    if b & 0x1f == 0x1f {
        loop {
            let c = more(read_byte(s))?;
            raw.push(c);
            if c & 0x80 == 0 {
                break;
            }
        }
    }
    let l = more(read_byte(s))?;
    raw.push(l);
    let mut n = usize::from(l);
    if l & 0x80 != 0 {
        let k = l & 0x7f;
        if k == 0 || k > 4 {
            return Err(ReadEnd::Garbage);
        }
        n = 0;
        for _ in 0..k {
            let c = more(read_byte(s))?;
            raw.push(c);
            n = n << 8 | usize::from(c);
        }
    }
    let mut content = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match s.read(&mut content[got..]) {
            Ok(0) => return Err(ReadEnd::Garbage),
            Ok(k) => got += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(ReadEnd::Idle)
            }
            Err(_) => return Err(ReadEnd::Garbage),
        }
    }
    raw.extend_from_slice(&content);
    Ok(raw)
}

fn serve(mut s: Box<dyn Stream>, rec: &Mutex<Conn>, mode: &Mode, idle: Duration) {
    let end = |e: &str| rec.lock().unwrap().end = e.to_string();
    let mut i = 0usize;
    loop {
        s.set_timeout(idle);
        let raw = match read_elem(s.as_mut()) {
            Ok(r) => r,
            Err(ReadEnd::Idle) => return end("idle"),
            Err(ReadEnd::Eof) => return end("eof"),
            Err(ReadEnd::Garbage) => return end("garbage"),
        };
        let (reply, close) = match mode {
            Mode::Directory {
                bind_dn,
                bind_pw,
                base,
            } => (answer(&raw, bind_dn, bind_pw, base), false),
            Mode::Script(steps) => match steps.get(i) {
                Some(st) => (st.reply.clone(), st.close),
                None => (Vec::new(), true),
            },
        };
        i += 1;
        {
            let mut r = rec.lock().unwrap();
            r.requests.push(raw);
            r.replies.push(reply.clone());
        }
        if !reply.is_empty() && s.write_all(&reply).is_err() {
            return end("garbage");
        }
        if close {
            return end("close");
        }
    }
}

// ---- BER (the server side)

#[derive(Clone, Debug, Default)]
pub struct Elem {
    pub class: u8,
    pub tag: u64,
    pub constructed: bool,
    pub content: Vec<u8>,
    pub children: Vec<Elem>,
}

/// `ldParse`: one element and the rest.
pub fn parse(b: &[u8]) -> Option<(Elem, &[u8])> {
    if b.len() < 2 {
        return None;
    }
    let mut e = Elem {
        class: b[0] >> 6,
        constructed: b[0] & 0x20 != 0,
        tag: u64::from(b[0] & 0x1f),
        ..Elem::default()
    };
    let mut i = 1;
    if e.tag == 0x1f {
        e.tag = 0;
        loop {
            let c = *b.get(i)?;
            i += 1;
            e.tag = e.tag << 7 | u64::from(c & 0x7f);
            if c & 0x80 == 0 {
                break;
            }
        }
    }
    let mut n = usize::from(*b.get(i)?);
    i += 1;
    if n & 0x80 != 0 {
        let k = n & 0x7f;
        n = 0;
        for _ in 0..k {
            n = n << 8 | usize::from(*b.get(i)?);
            i += 1;
        }
    }
    if i + n > b.len() {
        return None;
    }
    e.content = b[i..i + n].to_vec();
    if e.constructed {
        let mut rest: &[u8] = &b[i..i + n];
        while !rest.is_empty() {
            let (c, r) = parse(rest)?;
            e.children.push(c);
            rest = r;
        }
    }
    Some((e, &b[i + n..]))
}

/// `ldTLV`.
pub fn tlv(id: u8, content: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = content.concat();
    let n = body.len();
    let mut out = vec![id];
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else if n < 0x10000 {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(&body);
    out
}

pub fn int(id: u8, mut v: i64) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::new();
    loop {
        b.insert(0, v as u8);
        if (-0x80..0x80).contains(&v) || b.len() == 8 {
            break;
        }
        v >>= 8;
    }
    tlv(id, &[&b])
}

pub fn oct(s: &[u8]) -> Vec<u8> {
    tlv(0x04, &[s])
}

fn msg(id: i64, op: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&int(0x02, id), op])
}

fn result_op(app: u8, code: i64, matched: &[u8], diag: &[u8]) -> Vec<u8> {
    tlv(0x60 | app, &[&int(0x0a, code), &oct(matched), &oct(diag)])
}

pub fn bind_resp(id: i64, code: i64, diag: &[u8]) -> Vec<u8> {
    msg(id, &result_op(1, code, b"", diag))
}

pub fn done(id: i64, code: i64, matched: &[u8], diag: &[u8]) -> Vec<u8> {
    msg(id, &result_op(5, code, matched, diag))
}

pub fn attr(name: &[u8], vals: &[&[u8]]) -> Vec<u8> {
    let vs: Vec<Vec<u8>> = vals.iter().map(|v| oct(v)).collect();
    let refs: Vec<&[u8]> = vs.iter().map(Vec::as_slice).collect();
    tlv(0x30, &[&oct(name), &tlv(0x31, &refs)])
}

pub fn entry(id: i64, dn: &[u8], attrs: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    msg(id, &tlv(0x64, &[&oct(dn), &tlv(0x30, &refs)]))
}

// ---- the LLDAP-like directory (ldPeople / ldGroups)

/// (uid, mail, givenName, sn).
type Person = (&'static [u8], &'static [u8], &'static [u8], &'static [u8]);

const PEOPLE: &[Person] = &[
    (b"bob", b"bob@example.com", b"Bob", b"Builder"),
    (b"alice", b"alice@example.com", b"Alice", b"Liddell"),
    (b"admin", b"admin@example.com", b"", b""),
    (b"carol", b"", b"", b""),
    (b"*", b"star@example.com", b"Star", b""),
    (b"(", b"", b"", b""),
    (b")", b"", b"", b""),
    (b"\\", b"", b"", b""),
    (b"a\x00b", b"", b"", b""),
    (b",", b"", b"", b""),
    (b"+", b"", b"", b""),
    (b"=", b"", b"", b""),
    (
        "é".as_bytes(),
        b"e@example.com",
        "É".as_bytes(),
        "Ü".as_bytes(),
    ),
    (b"ad,min", b"", b"", b""),
    (b"ad+min", b"", b"", b""),
    (b"#bob", b"", b"", b""),
    (b" bob", b"", b"", b""),
    (b"x\"y<z>;", b"", b"", b""),
    (b"a=b", b"", b"", b""),
    (b"a,b", b"", b"", b""),
    (b"a+b", b"", b"", b""),
    (b"a\\b", b"", b"", b""),
    (b"#a", b"", b"", b""),
    (b"a\"b", b"", b"", b""),
    (b"a;b", b"", b"", b""),
];

const GROUPS: &[(&[u8], &[&[u8]])] = &[
    (
        b"lldap_admin",
        &[
            b"admin", b"ad,min", b"a=b", b"a,b", b"a+b", b"a\\b", b"#a", b"a\"b", b"a;b",
        ],
    ),
    (
        b"staff",
        &[
            b"bob",
            b"alice",
            b"*",
            b"(",
            b")",
            b"\\",
            b"a\x00b",
            b",",
            b"+",
            b"=",
            "é".as_bytes(),
            b"ad+min",
            b"#bob",
            b" bob",
            b"x\"y<z>;",
        ],
    ),
    (b"devs", &[b"bob", b"*"]),
    (b"lldap_password_manager", &[b"ad+min"]),
];

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    [a, b].concat()
}

/// `ldAnswer`: the directory's reply to one request element.
pub fn answer(raw: &[u8], bind_dn: &[u8], bind_pw: &[u8], base: &[u8]) -> Vec<u8> {
    let Some((m, _)) = parse(raw) else {
        return Vec::new();
    };
    if m.children.len() < 2 {
        return Vec::new();
    }
    let mut id: i64 = 0;
    for &c in &m.children[0].content {
        id = id.wrapping_shl(8) | i64::from(c);
    }
    let op = &m.children[1];
    if op.class == 1 && op.tag == 0 && op.children.len() == 3 {
        let dn = &op.children[1].content;
        let pw = &op.children[2].content;
        if equal_fold(dn, bind_dn) && pw == bind_pw {
            return bind_resp(id, 0, b"");
        }
        return bind_resp(id, 49, b"Invalid credentials");
    }
    if !(op.class == 1 && op.tag == 3 && op.children.len() == 8) {
        return Vec::new();
    }
    let sbase = &op.children[0].content;
    let f = &op.children[6];
    let attrs: Vec<&[u8]> = op.children[7]
        .children
        .iter()
        .map(|a| a.content.as_slice())
        .collect();
    if f.class != 2 || f.tag != 3 || f.children.len() != 2 {
        return done(id, 53, b"", b"unsupported filter");
    }
    let (fattr, fval) = (&f.children[0].content, &f.children[1].content);
    let mut out = Vec::new();
    if equal_fold(sbase, &concat(b"ou=people,", base)) && equal_fold(fattr, b"uid") {
        for p in PEOPLE {
            if !equal_fold(p.0, fval) {
                continue;
            }
            let mut as_ = Vec::new();
            for a in &attrs {
                if equal_fold(a, b"memberOf") {
                    let mut of: Vec<Vec<u8>> = Vec::new();
                    for (cn, members) in GROUPS {
                        if members.iter().any(|mb| equal_fold(mb, p.0)) {
                            of.push([b"cn=", *cn, b",ou=groups,", base].concat());
                        }
                    }
                    let refs: Vec<&[u8]> = of.iter().map(Vec::as_slice).collect();
                    as_.push(attr(a, &refs));
                    continue;
                }
                let v: &[u8] = match a.to_ascii_lowercase().as_slice() {
                    b"uid" => p.0,
                    b"mail" => p.1,
                    b"givenname" => p.2,
                    b"sn" => p.3,
                    _ => b"",
                };
                if !v.is_empty() {
                    as_.push(attr(a, &[v]));
                }
            }
            let dn = [b"uid=", p.0, b",ou=people,", base].concat();
            out.extend_from_slice(&entry(id, &dn, &as_));
        }
    } else if equal_fold(sbase, &concat(b"ou=groups,", base)) && equal_fold(fattr, b"member") {
        let suffix = concat(b",ou=people,", base);
        let mut uid = Vec::new();
        let mut ok = fval.len() > suffix.len() + 4
            && equal_fold(&fval[..4], b"uid=")
            && equal_fold(&fval[fval.len() - suffix.len()..], &suffix);
        if ok {
            // LLDAP v0.6.4: the value as written, never unescaped; one
            // holding `=` matches nothing.
            uid = fval[4..fval.len() - suffix.len()].to_vec();
            ok = !uid.contains(&b'=');
        }
        for (cn, members) in GROUPS {
            if ok && members.iter().any(|mb| equal_fold(mb, &uid)) {
                let dn = [b"cn=", *cn, b",ou=groups,", base].concat();
                out.extend_from_slice(&entry(id, &dn, &[attr(b"cn", &[cn])]));
            }
        }
    } else {
        return done(id, 32, b"", b"No such object");
    }
    out.extend_from_slice(&done(id, 0, b"", b""));
    out
}

/// A fresh directory for a unix socket under the temp dir.
pub fn sock_dir() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("ldt-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}
