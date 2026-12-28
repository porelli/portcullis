//! internal/people (people_test.go: `TestPeopleRoleSyncsPeers`,
//! `TestExpiredPeerDroppedByClock`, `TestPeopleHTTPRedirect`,
//! `TestLoadKey`, `TestPeersDroppedAtValidUntil`) and the oracle's
//! vectors (wg/internal/people/oracle_test.go against Go's role):
//! people_redirect.json (`redirect_vectors`, over the tunnel through
//! `Role::serve`) and people_apply.json (`apply_failure_texts_verbatim`).
//! The serve vectors and the panic path read the global log:
//! tests/people_serve.rs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/people.rs"]
mod support;
#[path = "support/vectors.rs"]
mod vector_files;

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use support::*;
use wg::people::{self, Role};
use wg::tunnel;
use wg::vpndoc::{self, Doc, Reserved};

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

/// Go `TestPeopleRoleSyncsPeers`.
#[tokio::test]
async fn test_people_role_syncs_peers() {
    let c = TestClock::new(pt0());
    let (r, s) = new_role(&c);
    let (a, b, cc) = (key_pair(), key_pair(), key_pair());
    let join = |ks: &[&String]| {
        let mut v: Vec<&String> = ks.to_vec();
        v.sort();
        v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")
    };
    r.set_doc(Some(doc(&s.public_key(), &[&a, &b])), None);
    assert_eq!(peer_keys(&s), join(&[&a, &b]));
    assert_eq!(r.status(), (true, String::new()));
    r.set_doc(Some(doc(&s.public_key(), &[&b, &cc])), None); // a removed, c added
    assert_eq!(peer_keys(&s), join(&[&b, &cc]));
    // Another server's key: no peers at all, role not ok.
    r.set_doc(Some(doc(&key_pair(), &[&a, &b])), None);
    assert_eq!(peer_keys(&s), "", "peers kept under a foreign server key");
    let (ok, e) = r.status();
    assert!(!ok && e.contains("server_public_key"), "{ok} {e}");
    // A broken document: no peers, not ok.
    r.set_doc(Some(doc(&s.public_key(), &[&a])), None);
    r.set_doc(None, Some("vpn.json: missing".to_string()));
    assert_eq!(peer_keys(&s), "", "peers kept without a document");
    assert_eq!(r.status(), (false, "vpn.json: missing".to_string()));
    // Another subnet than this role's: refused.
    let d = parse(&format!(
        r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{{"subnet":"10.99.0.0/22","server_public_key":"{}","domains":[],"peers":[]}},"providers":[{{"id":"builtin","source":"builtin","ranges":["10.99.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}}],"devices":[]}}"#,
        s.public_key()
    ));
    r.set_doc(Some(d), None);
    assert!(!r.status().0, "foreign subnet accepted");
}

/// Go `TestExpiredPeerDroppedByClock` (Review Focus 4): the document never
/// changes, the peer's expires passes: the next tick drops it.
#[tokio::test(flavor = "multi_thread")]
async fn test_expired_peer_dropped_by_clock() {
    let c = TestClock::new(pt0());
    let (r, s) = new_role(&c);
    let (a, b) = (key_pair(), key_pair());
    r.set_doc(
        Some(doc_raw(
            &s.public_key(),
            &format!(
                r#"{{"ip":"10.213.0.5","public_key":"{a}","device_id":"d1","expires":"2026-11-13T10:00:05Z"}},{{"ip":"10.213.0.6","public_key":"{b}","device_id":"d2","expires":null}}"#
            ),
        )),
        None,
    );
    assert!(peer_keys(&s).contains(&a), "peer missing before expiry");
    let rr = r.clone();
    let run = tokio::spawn(async move { rr.run(Duration::from_millis(10)).await });
    c.set(pt0() + Duration::from_secs(6));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if peer_keys(&s) == b {
            run.abort();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    run.abort();
    panic!("expired peer kept: {}", peer_keys(&s));
}

/// httptest.NewRequest(method, "http://"+host+target) with req.Host = host.
fn request(host: &str, target: &str) -> gocompat::http::server::Request {
    let url = gocompat::url::parse_request_uri(format!("http://{host}{target}").as_bytes())
        .unwrap_or_else(|_| gocompat::url::parse_request_uri(b"http://x/").unwrap());
    gocompat::http::server::Request {
        method: b"GET".to_vec(),
        request_uri: format!("http://{host}{target}").into_bytes(),
        url,
        proto: b"HTTP/1.1".to_vec(),
        proto_major: 1,
        proto_minor: 1,
        header: gocompat::http::Header::new(),
        host: host.as_bytes().to_vec(),
        content_length: 0,
        transfer_encoding: Vec::new(),
        close: false,
        trailer: None,
        remote_addr: "192.0.2.1:1234".to_string(),
        ctx: gocompat::http::server::Ctx::new(),
    }
}

/// Go `TestPeopleHTTPRedirect`.
#[test]
fn test_people_http_redirect() {
    for (host, target, want) in [
        (
            "app.example.org",
            "/x/y?z=1",
            "https://app.example.org/x/y?z=1",
        ),
        ("app.example.org:80", "/", "https://app.example.org/"),
    ] {
        let a = people::redirect_answer(&request(host, target));
        assert_eq!(a.status, 308, "{host}{target}");
        assert_eq!(a.header.get(b"Location"), want.as_bytes(), "{host}{target}");
    }
    let mut req = request("x", "/");
    req.host = Vec::new();
    assert_eq!(people::redirect_answer(&req).status, 400, "no host");
    // Beyond Go's test: the handler's own refusals (Go's server refuses
    // these Hosts as malformed before the handler: people_redirect.json),
    // after the port is split off.
    for h in ["a/b", "a\\b", "a@b", "a b", "a b:80", ":80", "[]:80"] {
        let mut req = request("x", "/");
        req.host = h.as_bytes().to_vec();
        let a = people::redirect_answer(&req);
        assert_eq!(a.status, 400, "{h:?}");
        assert_eq!(a.body.as_bytes(), b"no host\n", "{h:?}");
    }
}

/// A scratch directory under the target dir, removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("people-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Go `TestLoadKey`.
#[test]
fn test_load_key() {
    let dir = TempDir::new("loadkey");
    let p = dir.0.join("people.key");
    std::fs::write(&p, b"").unwrap();
    assert!(matches!(people::load_key(&p), Ok(None)), "empty");
    let k = tunnel::generate_key().unwrap();
    std::fs::write(&p, format!("{}\n", tunnel::key_string(&k))).unwrap();
    let got = people::load_key(&p).unwrap().expect("key");
    assert_eq!(*got, *k);
    std::fs::write(&p, b"garbage\n").unwrap();
    let e = people::load_key(&p).unwrap_err();
    assert!(!e.contains("garbage"), "{e}");
    assert_eq!(e, "people: the key file holds no WireGuard key");
    let e = people::load_key(&dir.0.join("none")).unwrap_err();
    assert_eq!(e, "people: the key file is unreadable");
    // Go's TrimSpace (Unicode spaces too) and ParseKey's CR / LF skipping.
    let ks = tunnel::key_string(&k);
    let (h, t) = ks.split_at(20);
    std::fs::write(&p, format!("\u{a0} \t{h}\r\n{t}\u{2003}\n")).unwrap();
    assert_eq!(*people::load_key(&p).unwrap().expect("key"), *k);
    std::fs::write(&p, b" \n\t \r\n").unwrap();
    assert!(matches!(people::load_key(&p), Ok(None)), "whitespace only");
    std::fs::write(&p, b"\xff\xfe").unwrap();
    assert_eq!(
        people::load_key(&p).unwrap_err(),
        "people: the key file holds no WireGuard key"
    );
    // A directory is unreadable as a file.
    assert_eq!(
        people::load_key(&dir.0).unwrap_err(),
        "people: the key file is unreadable"
    );
}

/// Go `loadLinkKey` (B-m2: now through the people key's zeroed reader and
/// decoder; the same answers as before).
#[test]
fn test_load_link_key() {
    use wg::link_role::load_link_key;
    let dir = TempDir::new("loadlinkkey");
    let p = dir.0.join("link.key");
    std::fs::write(&p, b" \n").unwrap();
    assert_eq!(
        load_link_key(&p).unwrap_err(),
        "link: no key (run ./portcullis link init)"
    );
    let k = tunnel::generate_key().unwrap();
    let ks = tunnel::key_string(&k);
    let (h, t) = ks.split_at(20);
    std::fs::write(&p, format!("\u{a0}{h}\r\n{t}\n")).unwrap();
    assert_eq!(*load_link_key(&p).unwrap(), *k);
    for bad in [&b"garbage\n"[..], b"\xff\xfe", b"AAAA"] {
        std::fs::write(&p, bad).unwrap();
        assert_eq!(
            load_link_key(&p).unwrap_err(),
            "link: the key file holds no WireGuard key"
        );
    }
    for gone in [dir.0.join("none"), dir.0.clone()] {
        assert_eq!(
            load_link_key(&gone).unwrap_err(),
            "link: the key file is unreadable"
        );
    }
}

/// Go `TestPeersDroppedAtValidUntil`: past valid_until every peer is
/// removed and the role says why, although no peer expired.
#[tokio::test]
async fn test_peers_dropped_at_valid_until() {
    let c = TestClock::new(pt0());
    let (r, s) = new_role(&c);
    let a = key_pair();
    let d = parse(&format!(
        r#"{{"version":2,"valid_until":"2026-11-13T10:00:05Z","builtin":{{"subnet":"10.213.0.0/22","server_public_key":"{}","domains":[],"peers":[{{"ip":"10.213.0.5","public_key":"{a}","device_id":"d1","expires":null}}]}},"providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}}],"devices":[]}}"#,
        s.public_key()
    ));
    r.set_doc(Some(d), None);
    assert_eq!(peer_keys(&s), a, "peers before valid_until");
    c.set(pt0() + Duration::from_secs(5));
    r.tick();
    assert_eq!(peer_keys(&s), "", "peers kept past valid_until");
    let (ok, msg) = r.status();
    assert!(!ok && msg.contains("valid_until"), "{ok} {msg}");
}

/// Go's apply texts (people.go applyLocked / fail, tunnel.go SyncPeers):
/// every one people_apply.json must show verbatim.
const APPLY_TEXTS: &[&str] = &[
    "vpn.json: not read yet",
    "vpn.json: unavailable",
    "vpn.json: missing",
    "vpn.json: past valid_until (the Hub hasn't republished it)",
    "vpn.json: builtin.server_public_key isn't this server's key",
    "vpn.json: builtin.subnet isn't this server's subnet",
    "tunnel: duplicate peer key or address",
    "tunnel: a peer has the stack's own key",
];

/// The document Go's Role got for `text`, and whether Rust's parser
/// refuses it. Rust's vpndoc refuses two built-in peers whose key strings
/// name the same 32 bytes (deny-side class vpndoc-duplicate-key-bytes,
/// PORTING.md); Go parses them and its Role refuses them in SyncPeers. To
/// replay Go's Role on Go's document, such a document is parsed with a
/// placeholder key in each later duplicate, whose original string is put
/// back afterwards (vpndoc's fields are Go's: `builtin_peers` decodes the
/// strings again, so the role sees the same 32 bytes twice, as Go's).
fn go_doc(text: &str) -> (Arc<Doc>, bool) {
    match vpndoc::parse_at(text.as_bytes(), pt0(), &Reserved::default()) {
        Ok(d) => (Arc::new(d), false),
        Err(e) => {
            assert!(e.ends_with(".public_key: duplicate key"), "fixture: {e:?}");
            let mut v: Value = serde_json::from_str(text).unwrap();
            let mut seen = std::collections::BTreeSet::new();
            let mut put_back = Vec::new();
            for (i, p) in v["builtin"]["peers"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .enumerate()
            {
                let k = p["public_key"].as_str().unwrap().to_string();
                if !seen.insert(vpndoc::parse_key(&k).unwrap()) {
                    p["public_key"] = Value::String(key_pair());
                    put_back.push((i, k));
                }
            }
            let mut d = vpndoc::parse_at(v.to_string().as_bytes(), pt0(), &Reserved::default())
                .expect("placeholder doc");
            let b = d.builtin.as_mut().unwrap();
            for (i, k) in put_back {
                b.peers[i].public_key = k;
            }
            (Arc::new(d), true)
        }
    }
}

/// The class's own input check, written apart from vpndoc: two built-in
/// peers whose key strings differ but decode (CR / LF skipped, as Go's
/// base64 decoder does) to the same 32 bytes.
fn has_crlf_duplicate_key(text: &str) -> bool {
    fn decode(s: &str) -> Option<Vec<u8>> {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let s: Vec<u8> = s.bytes().filter(|b| *b != b'\r' && *b != b'\n').collect();
        if s.len() != 44 || !s.ends_with(b"=") || s[..43].contains(&b'=') {
            return None;
        }
        let mut bits = 0u32;
        let mut nb = 0;
        let mut out = Vec::new();
        for b in &s[..43] {
            bits = (bits << 6) | A.iter().position(|a| a == b)? as u32;
            nb += 6;
            if nb >= 8 {
                nb -= 8;
                out.push((bits >> nb) as u8);
                bits &= (1 << nb) - 1;
            }
        }
        (out.len() == 32 && bits == 0).then_some(out)
    }
    let v: Value = serde_json::from_str(text).unwrap();
    let keys: Vec<&str> = v["builtin"]["peers"]
        .as_array()
        .map(|ps| ps.iter().filter_map(|p| p["public_key"].as_str()).collect())
        .unwrap_or_default();
    keys.iter().enumerate().any(|(i, a)| {
        keys[i + 1..]
            .iter()
            .any(|b| a != b && decode(a).is_some() && decode(a) == decode(b))
    })
}

/// One role's state after a step: (ok, error, configured peers).
type Answer = (bool, String, String);

fn answer(v: &Value) -> Answer {
    (
        v["ok"].as_bool().unwrap(),
        v["error"].as_str().unwrap().to_string(),
        v["peers"].as_str().unwrap().to_string(),
    )
}

/// people_apply.json: Go's Role over the same steps on a stack with the
/// same key: the status and the configured peers after every step. Pins
/// the failure texts verbatim, and what SyncPeers does with two built-in
/// peers whose key strings differ only by CR / LF (the same 32 bytes):
/// "tunnel: duplicate peer key or address", every peer removed.
///
/// Two roles run every case. The first gets the document Go's Role got
/// (`go_doc`) and must give Go's answer at every step. The second takes
/// the daemon's path, every step (ticks too): Rust's parser at the step's
/// time, a refused document set as no document with the parser's text
/// (Go's main does the same with Go's parser's error). Where its answer
/// differs from Go's, the step must be pinned in
/// accepted/vpndoc_duplicate_key_bytes.json `people_apply` with exactly
/// that answer and Go's, and the steps that differ must be exactly the
/// pinned ones (deny-side class `vpndoc-duplicate-key-bytes`: Rust
/// refuses, never allows, where Go allows).
#[tokio::test]
async fn apply_failure_texts_verbatim() {
    let v = vectors("people_apply");
    let key: [u8; 32] = hex::decode(v["server_private"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let pin = vectors("accepted/vpndoc_duplicate_key_bytes");
    assert_eq!(pin["class"], "vpndoc-duplicate-key-bytes");
    let mut pinned = std::collections::BTreeMap::new();
    let mut pinned_at = std::collections::BTreeMap::new();
    for c in pin["people_apply"]["cases"].as_array().unwrap() {
        for st in c["steps"].as_array().unwrap() {
            let k = (
                c["name"].as_str().unwrap().to_string(),
                st["step"].as_u64().unwrap() as usize,
            );
            let prev = pinned.insert(k.clone(), (answer(&st["go"]), answer(&st["rust"])));
            assert!(prev.is_none(), "{k:?} pinned twice");
            pinned_at.insert(k, (st["op"].clone(), st["at_ms"].clone()));
        }
    }
    let mut differ = std::collections::BTreeMap::new();
    let mut refused_cases = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut n = 0;
    let subnet = prefix(v["subnet"].as_str().unwrap());
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let s = stack_with(key, "10.213.0.1");
        let s2 = stack_with(key, "10.213.0.1");
        let c = TestClock::new(pt0());
        let r = Role::new(s.clone(), subnet.clone(), c.clock());
        let r2 = Role::new(s2.clone(), subnet.clone(), c.clock());
        for (i, st) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = st["at_ms"].as_i64().unwrap();
            let now = pt0() + Duration::from_millis(at as u64);
            c.set(now);
            match st["op"].as_str().unwrap() {
                "set" => {
                    let d = st["doc"].as_str().unwrap_or("");
                    if d.is_empty() {
                        let e = st["err"].as_str().unwrap_or("");
                        let e = (!e.is_empty()).then(|| e.to_string());
                        r.set_doc(None, e.clone());
                        r2.set_doc(None, e);
                    } else {
                        r.set_doc(Some(go_doc(d).0), None);
                        match vpndoc::parse_at(d.as_bytes(), now, &Reserved::default()) {
                            Ok(doc) => r2.set_doc(Some(Arc::new(doc)), None),
                            Err(e) => {
                                // Only this class's inputs are refused.
                                assert!(
                                    has_crlf_duplicate_key(d),
                                    "{name} step {i}: refused outside the class: {e}"
                                );
                                refused_cases.insert(name.to_string());
                                r2.set_doc(None, Some(e));
                            }
                        }
                    }
                }
                "tick" => {
                    r.tick();
                    r2.tick();
                }
                "status" => {}
                op => panic!("op {op}"),
            }
            if let Some((op, at_ms)) = pinned_at.get(&(name.to_string(), i)) {
                assert_eq!(
                    (op, at_ms),
                    (&st["op"], &st["at_ms"]),
                    "{name} step {i}: pin"
                );
            }
            let want = answer(st);
            let (ok, e) = r.status();
            assert_eq!((ok, e, peer_keys(&s)), want, "{name} step {i}: Go's role");
            let (ok, e) = r2.status();
            let daemon = (ok, e, peer_keys(&s2));
            if daemon != want {
                // Deny-side only: never ok, never a peer Go lacks.
                assert!(
                    !daemon.0 && daemon.2.is_empty(),
                    "{name} step {i}: {daemon:?}"
                );
                differ.insert((name.to_string(), i), (want.clone(), daemon));
            }
            seen.insert(want.1);
            n += 1;
        }
        s.close().await;
        s2.close().await;
    }
    for t in APPLY_TEXTS {
        assert!(seen.contains(*t), "people_apply.json never shows {t:?}");
    }
    assert_eq!(n, 48, "steps");
    assert_eq!(
        differ, pinned,
        "the daemon path's differences from Go must be exactly the pinned steps"
    );
    let pinned_cases: std::collections::BTreeSet<String> =
        pinned.keys().map(|(c, _)| c.clone()).collect();
    assert_eq!(refused_cases, pinned_cases, "refused cases");
    let want_cases: std::collections::BTreeSet<String> = [
        "crlf_duplicate_key",
        "lf_duplicate_key_reordered",
        "crlf_duplicate_one_expired",
        "duplicate_before_own_key",
        "own_key_before_duplicate",
    ]
    .map(String::from)
    .into();
    assert_eq!(refused_cases, want_cases, "refused cases");
}

/// `norm_date` masks exactly the oracle's Date pattern, nothing looser.
#[test]
fn norm_date_is_the_oracle_pattern() {
    let ok = b"HTTP/1.1 308\r\nDate: Wed, 23 Dec 2026 19:05:61 GMT\r\nX: y\r\n";
    assert_eq!(
        norm_date(ok),
        b"HTTP/1.1 308\r\nDate: *\r\nX: y\r\n".to_vec()
    );
    for bad in [
        &b"Date: Wed, 23 Dec 2026 19:05:05 UTC\r\n"[..],
        b"Date: Wex, 23 Dec 2026 19:05:05 GMT\r\n",
        b"Date: Wed, 43 Dec 2026 19:05:05 GMT\r\n",
        b"Date: Wed, 23 Dez 2026 19:05:05 GMT\r\n",
        b"Date: Wed, 23 Dec 20x6 19:05:05 GMT\r\n",
        b"Date: Wed, 23 Dec 2026 39:05:05 GMT\r\n",
        b"Date: Wed, 23 Dec 2026 19:65:05 GMT\r\n",
        b"Date: Wed, 23 Dec 2026 19:05:75 GMT\r\n",
        b"Date: Wed; 23 Dec 2026 19:05:05 GMT\r\n",
        b"Date: Wed, 23 Dec 2026 19:05:05 GMT\n\n",
        b"Date: xxxxxxxxxxxxxxxxxxxxxxxxxxGMT\r\n",
        b"Date: Wed, 23 Dec 2026 19:05:05 GMT",
    ] {
        assert_eq!(
            norm_date(bad),
            bad.to_vec(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

/// Carry-over: the server's peers have no endpoint and no keepalive (Go's
/// people role passes neither), and `peers()` is sorted by key (D18) with
/// the last handshake truncated to the second once a client shook hands.
#[tokio::test(flavor = "multi_thread")]
async fn peers_sorted_no_endpoint_and_handshake() {
    let sv = served(None).await;
    let _conn = sv.dial(80).await;
    let info = sv.srv.peers();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].keepalive, 0);
    // The endpoint is learned from the client's handshake only.
    assert!(info[0].endpoint.is_some());
    let ps = sv.role.peers();
    assert_eq!(ps.len(), 1);
    let hs = ps[0].last_handshake.expect("handshake");
    assert_eq!(hs.nsec, 0, "truncated to the second");
    assert_eq!(sv.role.count(), 1);
    sv.ctx.cancel();
    assert_eq!(sv.serve.await.unwrap(), Ok(()));
    // Many peers: sorted by key, none with a handshake.
    let c = TestClock::new(pt0());
    let (r, s) = new_role(&c);
    let keys: Vec<String> = (0..12).map(|_| key_pair()).collect();
    let refs: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
    r.set_doc(Some(doc(&s.public_key(), &refs)), None);
    let got: Vec<String> = r.peers().into_iter().map(|p| p.public_key).collect();
    let mut want = keys.clone();
    want.sort();
    assert_eq!(got, want);
    assert!(r.peers().iter().all(|p| p.last_handshake.is_none()));
    assert!(s
        .peers()
        .iter()
        .all(|p| p.endpoint.is_none() && p.keepalive == 0));
}

/// The deny-side pin `people-redirect-target`
/// (`accepted/people_redirect_target.json`): name → its case.
fn redirect_target_pins() -> std::collections::BTreeMap<String, Value> {
    let v = vectors("accepted/people_redirect_target");
    assert_eq!(v["class"], "people-redirect-target");
    let mut out = std::collections::BTreeMap::new();
    for c in v["cases"].as_array().unwrap() {
        let prev = out.insert(c["name"].as_str().unwrap().to_string(), c.clone());
        assert!(prev.is_none(), "{} pinned twice", c["name"]);
    }
    out
}

/// people_redirect.json: Go's RedirectHandler behind an http.Server with
/// Serve's :80 settings, answering each raw request; here the same bytes
/// go through the tunnel to `Role::serve`'s :80 server (G-W1 serve_conn on
/// TunnelStream). Out (Date lines normalised) and the end must be Go's,
/// except the cases of the deny-side class `people-redirect-target`
/// (`accepted/people_redirect_target.json`: Go's 308 put request-target
/// bytes into the Location's authority), which must give exactly the
/// pinned Rust answer, with Go's answer as pinned.
#[tokio::test(flavor = "multi_thread")]
async fn redirect_vectors() {
    let v = vectors("people_redirect");
    let pins = Arc::new(redirect_target_pins());
    let sv = Arc::new(served(None).await);
    let cases = v["cases"].as_array().unwrap().clone();
    assert!(cases.len() >= 130, "{} cases", cases.len());
    let sem = Arc::new(tokio::sync::Semaphore::new(32));
    let mut set = tokio::task::JoinSet::new();
    for c in cases {
        let (sv, sem, pins) = (sv.clone(), sem.clone(), pins.clone());
        set.spawn(async move {
            let _p = sem.acquire().await.unwrap();
            let name = c["name"].as_str().unwrap().to_string();
            let req = hex::decode(c["request"].as_str().unwrap()).unwrap();
            let wait = Duration::from_millis(c["wait_ms"].as_u64().unwrap());
            let conn = sv.dial(80).await;
            let (out, end) = exchange(conn, &req, c["shut"].as_bool().unwrap(), wait).await;
            let mut errs = Vec::new();
            let (want_out, want_end) = match pins.get(&name) {
                Some(p) => {
                    if p["request"] != c["request"]
                        || p["go_out"] != c["out"]
                        || p["go_end"] != c["end"]
                    {
                        errs.push(format!("{name}: the pin's Go answer isn't the vector's"));
                    }
                    (&p["rust_out"], &p["rust_end"])
                }
                None => (&c["out"], &c["end"]),
            };
            let want = hex::decode(want_out.as_str().unwrap()).unwrap();
            let got = norm_date(&out);
            if got != want {
                errs.push(format!(
                    "{name}: out\n got  {:?}\n want {:?}",
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&want)
                ));
            }
            if end != want_end.as_str().unwrap() {
                errs.push(format!("{name}: end {end}, want {want_end}"));
            }
            (name, errs)
        });
    }
    let mut errs = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    while let Some(r) = set.join_next().await {
        let (name, e) = r.unwrap();
        names.insert(name);
        errs.extend(e);
    }
    for p in pins.keys() {
        if !names.contains(p) {
            errs.push(format!("pinned case {p} isn't in people_redirect.json"));
        }
    }
    sv.ctx.cancel();
    assert!(
        errs.is_empty(),
        "{} mismatches:\n{}",
        errs.len(),
        errs.join("\n")
    );
}

/// The answers a request target gets on :80 (Host app.example.org).
async fn redirect_for(sv: &Served, target: &[u8]) -> (Vec<u8>, &'static str) {
    let mut req = b"GET ".to_vec();
    req.extend_from_slice(target);
    req.extend_from_slice(b" HTTP/1.1\r\nHost: app.example.org\r\n\r\n");
    let conn = sv.dial(80).await;
    let (out, end) = exchange(conn, &req, false, Duration::from_millis(800)).await;
    (norm_date(&out), end)
}

/// Deny-side class `people-redirect-target` (wg/PORTING.md): every
/// redirect is `https://<validated host>` followed by a path that starts
/// with exactly one `/`; any other request target is refused, either by
/// the server (a target Go's server refuses) or by the handler's `no
/// host` 400. Never a Location whose authority holds target bytes.
#[tokio::test(flavor = "multi_thread")]
async fn redirect_target_is_origin_safe() {
    const NO_HOST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: *\r\nContent-Length: 8\r\n\r\nno host\n";
    const SERVER_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";
    fn redirect(loc: &str) -> Vec<u8> {
        format!("HTTP/1.1 308 Permanent Redirect\r\nLocation: {loc}\r\nDate: *\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }
    let sv = served(None).await;
    let cases: Vec<(&[u8], Vec<u8>, &str)> = vec![
        (b"@evil.example/x", SERVER_400.to_vec(), "eof"),
        (b"http:@evil.example/x", NO_HOST.to_vec(), "open"),
        (b"http:.evil.example/", NO_HOST.to_vec(), "open"),
        (b"//evil.example/x", NO_HOST.to_vec(), "open"),
        (b"\\\\evil.example", SERVER_400.to_vec(), "eof"),
        (b"", SERVER_400.to_vec(), "eof"),
        (
            b"http://other.example/x",
            redirect("https://other.example/x"),
            "open",
        ),
        (b"/x?q", redirect("https://app.example.org/x?q"), "open"),
    ];
    let mut errs = Vec::new();
    for (target, want, want_end) in cases {
        let (got, end) = redirect_for(&sv, target).await;
        if got != want || end != want_end {
            errs.push(format!(
                "{:?}: got {:?} ({end}), want {:?} ({want_end})",
                String::from_utf8_lossy(target),
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(&want)
            ));
        }
    }
    sv.ctx.cancel();
    assert!(errs.is_empty(), "{}", errs.join("\n"));
}
