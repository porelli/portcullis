//! The replay fake LDAP: a port of the (deleted) tests/enroll_diff/fake_ldap.py (its BER
//! reader, `answer` and the per-connection records) on
//! 127.0.0.1:LDAP_PORT, its directory from the export's set-ups. Like the
//! Go oracle's ldServer.settle / ldWantConns, `wait` blocks until the
//! expected connections and records are in: a replay never takes a step's
//! transcript early, and never drains a socket until WouldBlock.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::latin1;

pub type Rec = BTreeMap<String, Value>;

/// (mail, givenName, sn).
pub type Person = (Vec<u8>, Vec<u8>, Vec<u8>);

/// people: uid -> (mail, givenName, sn); groups: cn -> members; errors:
/// the uids whose group search answers resultCode 1 (operationsError).
#[derive(Debug, Clone)]
pub struct Directory {
    pub people: BTreeMap<Vec<u8>, Person>,
    pub groups: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    pub errors: Vec<Vec<u8>>,
}

/// `default_directory()`.
pub fn default_directory() -> Directory {
    let p = |u: &str, m: &str, g: &str, s: &str| {
        (
            u.as_bytes().to_vec(),
            (
                m.as_bytes().to_vec(),
                g.as_bytes().to_vec(),
                s.as_bytes().to_vec(),
            ),
        )
    };
    Directory {
        people: BTreeMap::from([
            p("alice", "alice@example.org", "Alice", "Liddell"),
            p("bob", "bob@example.org", "Bob", "Builder"),
            p("a_b", "a_b@example.org", "", ""),
            p("admin", "admin@example.org", "", ""),
            p("carl", "carl@example.org", "Carl", ""),
        ]),
        groups: BTreeMap::from([
            (b"lldap_admin".to_vec(), vec![b"admin".to_vec()]),
            (
                b"users_photos".to_vec(),
                vec![b"alice".to_vec(), b"bob".to_vec()],
            ),
        ]),
        errors: Vec::new(),
    }
}

/// fake_ldap.py `_b`: a str as utf-8 (the export holds no lone
/// surrogate: JSON can't carry one), bytes ({"hex"}) as they are.
fn bytes_of(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(m) => hex::decode(m["hex"].as_str().expect("hex")).expect("hex"),
        o => panic!("a directory value that is neither str nor bytes: {o}"),
    }
}

/// A set-up's `ldap.directory` in its JSON form (fake_ldap.py
/// `directory_bytes`: {"people": {uid: [mail, givenName, sn]}, "groups":
/// {cn: [uid]}, "errors": [uid]}, each missing part empty); None / null =
/// the default.
pub fn directory_of(v: Option<&Value>) -> Directory {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return default_directory();
    };
    let d = v.as_object().expect("a directory is an object");
    let mut out = Directory {
        people: BTreeMap::new(),
        groups: BTreeMap::new(),
        errors: Vec::new(),
    };
    let part = |k: &str| d.get(k).filter(|x| !x.is_null());
    for (uid, t) in part("people")
        .map(|p| p.as_object().expect("people"))
        .into_iter()
        .flatten()
    {
        let t = t.as_array().expect("person");
        out.people.insert(
            bytes_of(&Value::String(uid.clone())),
            (bytes_of(&t[0]), bytes_of(&t[1]), bytes_of(&t[2])),
        );
    }
    for (cn, m) in part("groups")
        .map(|g| g.as_object().expect("groups"))
        .into_iter()
        .flatten()
    {
        out.groups.insert(
            bytes_of(&Value::String(cn.clone())),
            m.as_array()
                .expect("members")
                .iter()
                .map(bytes_of)
                .collect(),
        );
    }
    out.errors = part("errors")
        .map(|e| e.as_array().expect("errors"))
        .into_iter()
        .flatten()
        .map(bytes_of)
        .collect();
    out
}

// ---------------------------------------------------------------- BER

#[derive(Debug, Clone)]
struct El {
    tag: u8,
    content: Vec<u8>,
    kids: Option<Vec<El>>,
    end: usize,
}

/// `parse(b, at)`.
fn parse(b: &[u8], at: usize) -> Option<El> {
    if at + 2 > b.len() {
        return None;
    }
    let tag = b[at];
    let mut n = usize::from(b[at + 1]);
    let mut at = at + 2;
    if n & 0x80 != 0 {
        let k = n & 0x7f;
        if k == 0 || k > 4 || at + k > b.len() {
            return None;
        }
        n = b[at..at + k]
            .iter()
            .fold(0usize, |a, x| (a << 8) | usize::from(*x));
        at += k;
    }
    if at + n > b.len() {
        return None;
    }
    let content = b[at..at + n].to_vec();
    let mut kids = None;
    if tag & 0x20 != 0 {
        let mut v = Vec::new();
        let mut i = 0;
        let mut ok = true;
        while i < content.len() {
            match parse(&content, i) {
                None => {
                    ok = false;
                    break;
                }
                Some(e) => {
                    i = e.end;
                    v.push(e);
                }
            }
        }
        kids = ok.then_some(v);
    }
    Some(El {
        tag,
        content,
        kids,
        end: at + n,
    })
}

fn ber_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let b: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|x| *x == 0)
        .collect();
    let mut out = vec![0x80 | b.len() as u8];
    out.extend(b);
    out
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// `ber_int`: `v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)`.
fn ber_int(tag: u8, v: i64) -> Vec<u8> {
    let bits = 64 - v.unsigned_abs().leading_zeros() as usize;
    let n = ((bits + 8) / 8).max(1);
    let all = v.to_be_bytes();
    tlv(tag, &all[8 - n.min(8)..])
}

fn octets(s: &[u8]) -> Vec<u8> {
    tlv(0x04, s)
}

fn msg(mid: i64, op: &[u8]) -> Vec<u8> {
    tlv(0x30, &[ber_int(0x02, mid), op.to_vec()].concat())
}

fn result(app: u8, mid: i64, code: u8, diag: &[u8]) -> Vec<u8> {
    msg(
        mid,
        &tlv(
            app,
            &[tlv(0x0a, &[code]), octets(b""), octets(diag)].concat(),
        ),
    )
}

fn attr(name: &[u8], vals: &[Vec<u8>]) -> Vec<u8> {
    let set: Vec<u8> = vals.iter().flat_map(|v| octets(v)).collect();
    tlv(0x30, &[octets(name), tlv(0x31, &set)].concat())
}

fn entry(mid: i64, dn: &[u8], attrs: &[Vec<u8>]) -> Vec<u8> {
    msg(
        mid,
        &tlv(0x64, &[octets(dn), tlv(0x30, &attrs.concat())].concat()),
    )
}

fn fold(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn hexs(b: &[u8]) -> String {
    hex::encode(b)
}

fn rec(pairs: Vec<(&str, Value)>) -> Rec {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// `FakeLdap.answer`: (reply bytes, record).
fn answer(
    raw: &[u8],
    dir: &Directory,
    bind_dn: &[u8],
    bind_pw: &[u8],
    base: &[u8],
) -> (Vec<u8>, Rec) {
    let e = parse(raw, 0);
    let Some(kids0) = e
        .as_ref()
        .and_then(|e| e.kids.clone())
        .filter(|k| k.len() >= 2)
    else {
        return (
            Vec::new(),
            rec(vec![("op", json!("garbage")), ("len", json!(raw.len()))]),
        );
    };
    let idb = &kids0[0].content;
    let mid = if idb.is_empty() {
        0
    } else {
        // int.from_bytes(.., signed=True), for what fits.
        let neg = idb[0] & 0x80 != 0;
        idb.iter()
            .fold(if neg { -1i64 } else { 0 }, |a, x| (a << 8) | i64::from(*x))
    };
    let op = &kids0[1];
    let tag = op.tag;
    let kids = op.kids.clone().unwrap_or_default();
    let ctrls = kids0.len() > 2;
    if tag == 0x42 {
        return (
            Vec::new(),
            rec(vec![("op", json!("unbind")), ("id", json!(mid))]),
        );
    }
    if tag == 0x60 && kids.len() == 3 {
        let (dn, pw) = (&kids[1].content, &kids[2].content);
        let r = rec(vec![
            ("op", json!("bind")),
            ("id", json!(mid)),
            ("dn", json!(latin1(dn))),
            ("password", json!(!pw.is_empty())),
            ("password_ok", json!(pw.as_slice() == bind_pw)),
            ("controls", json!(ctrls)),
        ]);
        if fold(dn, bind_dn) && pw.as_slice() == bind_pw {
            return (result(0x61, mid, 0, b""), r);
        }
        return (result(0x61, mid, 49, b"Invalid credentials"), r);
    }
    if !(tag == 0x63 && kids.len() == 8) {
        return (
            Vec::new(),
            rec(vec![
                ("op", json!("other")),
                ("tag", json!(tag)),
                ("id", json!(mid)),
            ]),
        );
    }
    let sbase = &kids[0].content;
    let f = &kids[6];
    let attrs: Vec<Vec<u8>> = kids[7]
        .kids
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.content)
        .collect();
    let mut r = rec(vec![
        ("op", json!("search")),
        ("id", json!(mid)),
        ("base", json!(latin1(sbase))),
        ("scope", json!(hexs(&kids[1].content))),
        ("deref", json!(hexs(&kids[2].content))),
        ("size", json!(hexs(&kids[3].content))),
        ("time", json!(hexs(&kids[4].content))),
        ("types_only", json!(hexs(&kids[5].content))),
        ("filter", json!(hexs(&f.content))),
        (
            "attrs",
            json!(attrs.iter().map(|a| latin1(a)).collect::<Vec<_>>()),
        ),
        ("controls", json!(ctrls)),
    ]);
    let fk = f.kids.clone().unwrap_or_default();
    if f.tag != 0xa3 || fk.len() != 2 {
        return (result(0x65, mid, 53, b"unsupported filter"), r);
    }
    let (fattr, fval) = (&fk[0].content, &fk[1].content);
    let mut out = Vec::new();
    let mut count = 0;
    let people_base = [b"ou=people,".as_slice(), base].concat();
    let groups_base = [b"ou=groups,".as_slice(), base].concat();
    if fold(sbase, &people_base) && fold(fattr, b"uid") {
        for (uid, (mail, given, sn)) in &dir.people {
            if !fold(uid, fval) {
                continue;
            }
            let mut al = Vec::new();
            for a in &attrs {
                if fold(a, b"memberOf") {
                    let of: Vec<Vec<u8>> = dir
                        .groups
                        .iter()
                        .filter(|(_, m)| m.iter().any(|x| fold(x, uid)))
                        .map(|(cn, _)| [b"cn=".as_slice(), cn, b",ou=groups,", base].concat())
                        .collect();
                    al.push(attr(a, &of));
                    continue;
                }
                let v: &[u8] = match a.to_ascii_lowercase().as_slice() {
                    b"uid" => uid,
                    b"mail" => mail,
                    b"givenname" => given,
                    b"sn" => sn,
                    _ => b"",
                };
                if !v.is_empty() {
                    al.push(attr(a, &[v.to_vec()]));
                }
            }
            out.extend(entry(
                mid,
                &[b"uid=".as_slice(), uid, b",ou=people,", base].concat(),
                &al,
            ));
            count += 1;
        }
    } else if fold(sbase, &groups_base) && fold(fattr, b"member") {
        let suffix = [b",ou=people,".as_slice(), base].concat();
        let mut ok = fval.len() > suffix.len() + 4
            && fold(&fval[..4], b"uid=")
            && fold(&fval[fval.len() - suffix.len()..], &suffix);
        let uid = if ok {
            fval[4..fval.len() - suffix.len()].to_vec()
        } else {
            Vec::new()
        };
        ok = ok && !uid.contains(&b'=');
        if ok && dir.errors.iter().any(|x| fold(x, &uid)) {
            r.insert("error".into(), json!(1));
            return (result(0x65, mid, 1, b"operations error"), r);
        }
        for (cn, m) in &dir.groups {
            if ok && m.iter().any(|x| fold(x, &uid)) {
                out.extend(entry(
                    mid,
                    &[b"cn=".as_slice(), cn, b",ou=groups,", base].concat(),
                    &[attr(b"cn", std::slice::from_ref(cn))],
                ));
                count += 1;
            }
        }
    } else {
        return (result(0x65, mid, 32, b"No such object"), r);
    }
    r.insert("entries".into(), json!(count));
    out.extend(result(0x65, mid, 0, b""));
    (out, r)
}

// ---------------------------------------------------------------- server

struct Shared {
    dir: Directory,
    down: bool,
    log: Vec<Rec>,
    conns: usize,
}

pub struct ReplayLdap {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    port: u16,
    accept: Option<thread::JoinHandle<()>>,
}

fn push(sh: &Mutex<Shared>, n: usize, mut r: Rec) {
    r.insert("conn".into(), json!(n));
    sh.lock().unwrap().log.push(r);
}

fn serve(mut c: TcpStream, n: usize, sh: Arc<Mutex<Shared>>, creds: (Vec<u8>, Vec<u8>, Vec<u8>)) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(60)));
    let mut buf: Vec<u8> = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        let mut e = parse(&buf, 0);
        while e.is_none() {
            match c.read(&mut b) {
                Ok(0) => {
                    push(&sh, n, rec(vec![("op", json!("eof"))]));
                    return;
                }
                Ok(k) => buf.extend_from_slice(&b[..k]),
                Err(_) => {
                    push(&sh, n, rec(vec![("op", json!("reset"))]));
                    return;
                }
            }
            e = parse(&buf, 0);
        }
        let end = e.unwrap().end;
        let raw: Vec<u8> = buf.drain(..end).collect();
        let dir = sh.lock().unwrap().dir.clone();
        let (out, r) = answer(&raw, &dir, &creds.0, &creds.1, &creds.2);
        let unbind = r.get("op") == Some(&json!("unbind"));
        push(&sh, n, r);
        if unbind {
            let _ = c.shutdown(Shutdown::Both);
            return;
        }
        if !out.is_empty() && c.write_all(&out).is_err() {
            push(&sh, n, rec(vec![("op", json!("reset"))]));
            return;
        }
    }
}

/// fake_ldap.py `_refuse` (down): the client's first message is read
/// whole, then the connection is closed with nothing unread (a clean EOF).
fn refuse(mut c: TcpStream) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut b = [0u8; 65536];
    while parse(&buf, 0).is_none() {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(k) => buf.extend_from_slice(&b[..k]),
        }
    }
    drop(c);
}

impl ReplayLdap {
    pub fn start(port: u16, bind_dn: &[u8], bind_pw: &[u8], base: &[u8]) -> ReplayLdap {
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind the replay LDAP port");
        let shared = Arc::new(Mutex::new(Shared {
            dir: default_directory(),
            down: false,
            log: Vec::new(),
            conns: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (sh, st) = (shared.clone(), stop.clone());
        let creds = (bind_dn.to_vec(), bind_pw.to_vec(), base.to_vec());
        let accept = thread::spawn(move || {
            for c in l.incoming() {
                if st.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(c) = c else { continue };
                let (n, down) = {
                    let mut g = sh.lock().unwrap();
                    g.conns += 1;
                    (g.conns, g.down)
                };
                if down {
                    push(&sh, n, rec(vec![("op", json!("refused"))]));
                    thread::spawn(move || refuse(c));
                    continue;
                }
                let (sh, creds) = (sh.clone(), creds.clone());
                thread::spawn(move || serve(c, n, sh, creds));
            }
        });
        ReplayLdap {
            shared,
            stop,
            port,
            accept: Some(accept),
        }
    }

    /// `set_directory(d, down)`.
    pub fn set_directory(&self, d: Directory, down: bool) {
        let mut g = self.shared.lock().unwrap();
        g.dir = d;
        g.down = down;
    }

    pub fn take(&self) -> Vec<Rec> {
        std::mem::take(&mut self.shared.lock().unwrap().log)
    }

    /// ldServer.settle: waits until at least `conns` connections were
    /// accepted in all and `records` records are in (false at the deadline).
    pub fn wait(&self, conns: usize, records: usize, deadline: Instant) -> bool {
        loop {
            {
                let g = self.shared.lock().unwrap();
                if g.conns >= conns && g.log.len() >= records {
                    return true;
                }
            }
            if Instant::now() > deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for ReplayLdap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(a) = self.accept.take() {
            let _ = a.join();
        }
    }
}
