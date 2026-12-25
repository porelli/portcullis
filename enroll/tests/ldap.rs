//! ldap_transcript_vectors: enroll's LLDAP reads (`getUser`,
//! `userGroups`, `existingUser`) replayed on Go's own transcripts
//! (tests/vectors/ldap_transcript.json, oracle_ldap_test.go
//! `generateLDAPTranscript`, go-ldap v3.4.15). Each case runs against
//! the recording server (support/fake_ldap.rs, the twin of the oracle's
//! `ldServer`): scripted cases get the recorded script, directory cases
//! the LLDAP-like directory. Every connection must carry the same
//! requests byte for byte (bind, search: message ids, escaping, the
//! filter, attributes) and get the same replies, end the same way (the
//! client closed, the script closed, idle, garbage), and the result must
//! be the same user / groups / error text / errNoUser / opError status.
//!
//! The hostile usernames (`*`, `(`, `)`, `\`, NUL, `,`, `+`, `=`,
//! non-ASCII and neighbours) are in the directory cases: the filter and
//! the member DN sent for each are pinned by these requests.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

mod support;

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use enroll::config::SecretBytes;
use enroll::ldap::{existing_user, Directory, LdapError, User};
use serde_json::{json, Value};
use support::fake_ldap::{self, FakeLdap, Mode, Step};
use zeroize::Zeroizing;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/ldap_transcript.json");
    serde_json::from_slice(&fs::read(&path).expect("read ldap_transcript.json")).expect("parse")
}

/// The accepted deny-side differences (tests/vectors/accepted/).
fn accepted() -> Vec<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted/ldap_transcript.json");
    let v: Value = serde_json::from_slice(&fs::read(&path).expect("read accepted")).expect("parse");
    v["cases"].as_array().unwrap().clone()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).expect("hex")
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

fn replace(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return b.to_vec();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// `scrubDead`: the dead port's address to $DEADPORT, any other
/// 127.0.0.1:<port> to $CLIENT.
fn scrub_dead(s: &[u8], dead: &[u8]) -> Vec<u8> {
    const P: &[u8] = b"127.0.0.1:";
    let mut out = Vec::new();
    let mut s = s;
    loop {
        let Some(i) = s.windows(P.len()).position(|w| w == P) else {
            out.extend_from_slice(s);
            return out;
        };
        let mut j = i + P.len();
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        out.extend_from_slice(&s[..i]);
        if &s[i..j] == dead {
            out.extend_from_slice(b"$DEADPORT");
        } else {
            out.extend_from_slice(b"$CLIENT");
        }
        s = &s[j..];
    }
}

fn dead_port() -> String {
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ln.local_addr().unwrap().to_string()
}

fn user_json(u: &User) -> Value {
    json!({
        "username": hex::encode(&u.username),
        "email": hex::encode(&u.email),
        "first_name": hex::encode(&u.first_name),
        "last_name": hex::encode(&u.last_name),
        "dn": hex::encode(&u.dn),
    })
}

/// One case: its connections and result as the oracle writes them.
async fn run_case(c: Value, idle: Duration) -> (Value, Value) {
    let mode = if c["directory"].as_bool().unwrap() {
        Mode::Directory {
            bind_dn: c["bind_dn"].as_str().unwrap().as_bytes().to_vec(),
            bind_pw: unhex(&c["bind_pw"]),
            base: c["base_dn"].as_str().unwrap().as_bytes().to_vec(),
        }
    } else {
        Mode::Script(
            c["script"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| Step {
                    reply: s["reply"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(unhex)
                        .collect(),
                    close: s["close"].as_bool().unwrap(),
                })
                .collect(),
        )
    };
    let mut url = c["url"].as_str().unwrap().to_string();
    let mut sock = String::new();
    let mut dead = String::new();
    let mut dir = None;
    let srv = if url.contains("$SOCK") || url.contains("$NOSOCK") {
        let d = fake_ldap::sock_dir();
        let path = d.join("s");
        sock = path.to_string_lossy().into_owned();
        let srv = if url.contains("$SOCK") {
            url = url.replace("$SOCK", &sock.replace('/', "%2F"));
            FakeLdap::unix(&path, mode, idle)
        } else {
            url = url.replace("$NOSOCK", &sock.replace('/', "%2F"));
            FakeLdap::tcp(mode, idle)
        };
        dir = Some(d);
        srv
    } else {
        let srv = FakeLdap::tcp(mode, idle);
        if url.contains("$DEADPORT") {
            dead = dead_port();
            url = url.replace("$DEADPORT", &dead);
        }
        url = url.replace("$HOSTPORT", &srv.addr);
        srv
    };
    let d = Directory::new(
        &url,
        c["base_dn"].as_str().unwrap().as_bytes(),
        c["bind_dn"].as_str().unwrap().as_bytes(),
        SecretBytes::new(Zeroizing::new(unhex(&c["bind_pw"]))),
    );
    let user = unhex(&c["user"]);
    let mut r = json!({"user": null, "groups": null, "err": "", "is_err": false, "no_user": false, "status": 0});
    let set_err = |r: &mut Value, text: Vec<u8>, no_user: bool, status: u16| {
        r["is_err"] = json!(true);
        r["err"] = json!(hex::encode(text));
        r["no_user"] = json!(no_user);
        r["status"] = json!(status);
    };
    let lerr = |r: &mut Value, e: LdapError| set_err(r, e.text(), e.is_no_user(), 0);
    match c["op"].as_str().unwrap() {
        "get_user" => match d.get_user(&user).await {
            Ok(u) => r["user"] = user_json(&u),
            Err(e) => lerr(&mut r, e),
        },
        "existing_user" => match existing_user(&d, &user).await {
            Ok(u) => r["user"] = user_json(&u),
            Err(e) => set_err(&mut r, e.text(), false, e.status()),
        },
        "user_groups" => match d.user_groups(&user).await {
            Ok(g) => r["groups"] = json!(g.iter().map(hex::encode).collect::<Vec<_>>()),
            Err(e) => lerr(&mut r, e),
        },
        op => panic!("op {op}"),
    }
    drop(d);
    let clients = srv.clients();
    let addr = srv.addr.clone();
    let conns = tokio::task::spawn_blocking(move || srv.close())
        .await
        .unwrap();
    if r["is_err"].as_bool().unwrap() {
        let mut e = unhex(&r["err"]);
        for cl in &clients {
            if !cl.is_empty() && cl != "@" {
                e = replace(&e, cl.as_bytes(), b"$CLIENT");
            }
        }
        if !sock.is_empty() {
            e = replace(&e, sock.as_bytes(), b"$SOCK");
        }
        e = replace(&e, addr.as_bytes(), b"$HOSTPORT");
        if !dead.is_empty() {
            e = scrub_dead(&e, dead.as_bytes());
        }
        r["err"] = json!(hex::encode(e));
    }
    if let Some(d) = dir {
        let _ = fs::remove_dir_all(d);
    }
    let conns = json!(conns
        .iter()
        .map(|c| json!({
            "requests": c.requests.iter().map(hex::encode).collect::<Vec<_>>(),
            "replies": c.replies.iter().map(hex::encode).collect::<Vec<_>>(),
            "end": c.end,
        }))
        .collect::<Vec<_>>());
    (conns, r)
}

#[test]
fn ldap_transcript_vectors() {
    let v = vectors();
    let idle = Duration::from_millis(v["idle_ms"].as_u64().unwrap());
    let cases = v["cases"].as_array().unwrap().clone();
    assert!(cases.len() > 1000, "{} cases", cases.len());
    let rt = rt();
    let sem = Arc::new(tokio::sync::Semaphore::new(48));
    let results = rt.block_on(async {
        let mut hs = Vec::new();
        for c in cases.iter().cloned() {
            let sem = sem.clone();
            hs.push(tokio::spawn(async move {
                let _p = sem.acquire().await.unwrap();
                run_case(c, idle).await
            }));
        }
        let mut out = Vec::new();
        for h in hs {
            out.push(h.await.unwrap());
        }
        out
    });
    let accepted = accepted();
    let mut used = 0;
    let mut bad = Vec::new();
    for (c, (conns, r)) in cases.iter().zip(results) {
        let name = c["name"].as_str().unwrap();
        if let Some(a) = accepted.iter().find(|a| a["name"] == name) {
            // A pinned deny-side difference: both fail, the same
            // connections, each side's text exactly as recorded.
            used += 1;
            let text = |v: &Value| String::from_utf8_lossy(&unhex(&v["err"])).into_owned();
            assert_eq!(&conns, &c["connections"], "{name}: connections");
            assert!(
                c["result"]["is_err"].as_bool().unwrap(),
                "{name}: Go no longer fails"
            );
            assert!(
                r["is_err"].as_bool().unwrap(),
                "{name}: Rust no longer fails"
            );
            assert_eq!(
                text(&c["result"]),
                a["go_err"].as_str().unwrap(),
                "{name}: Go's text"
            );
            assert_eq!(
                text(&r),
                a["rust_err"].as_str().unwrap(),
                "{name}: Rust's text"
            );
            continue;
        }
        let want_r = &c["result"];
        let want_conns = &c["connections"];
        if &conns != want_conns {
            bad.push(format!(
                "{name}: connections\n  got  {conns}\n  want {want_conns}"
            ));
        }
        if &r != want_r {
            let txt = |v: &Value| String::from_utf8_lossy(&unhex(&v["err"])).into_owned();
            bad.push(format!(
                "{name}: result\n  got  {r} ({})\n  want {want_r} ({})",
                txt(&r),
                txt(want_r)
            ));
        }
    }
    assert_eq!(
        used,
        accepted.len(),
        "an accepted case is not in the vectors"
    );
    if !bad.is_empty() {
        let n = bad.len();
        bad.truncate(30);
        panic!("{n} differences:\n{}", bad.join("\n"));
    }
}

/// The directory logic of the fake answers the recorded directory
/// replies for every recorded request (it is the oracle's ldAnswer).
#[test]
fn fake_directory_is_the_oracles() {
    let v = vectors();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        if !c["directory"].as_bool().unwrap() {
            continue;
        }
        let pw = unhex(&c["bind_pw"]);
        for conn in c["connections"].as_array().unwrap() {
            for (q, a) in conn["requests"]
                .as_array()
                .unwrap()
                .iter()
                .zip(conn["replies"].as_array().unwrap())
            {
                let got = fake_ldap::answer(
                    &unhex(q),
                    c["bind_dn"].as_str().unwrap().as_bytes(),
                    &pw,
                    c["base_dn"].as_str().unwrap().as_bytes(),
                );
                assert_eq!(hex::encode(got), a.as_str().unwrap(), "{}", c["name"]);
                n += 1;
            }
        }
    }
    assert!(n > 100, "{n} directory requests");
}

/// The hostile usernames the brief pins are all in the vectors, for
/// every operation.
#[test]
fn hostile_usernames_are_pinned() {
    let v = vectors();
    let have: std::collections::HashSet<(String, Vec<u8>)> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["directory"].as_bool().unwrap())
        .map(|c| (c["op"].as_str().unwrap().to_string(), unhex(&c["user"])))
        .collect();
    for u in [
        &b"*"[..],
        b"(",
        b")",
        b"\\",
        b"\x00",
        b",",
        b"+",
        b"=",
        "é".as_bytes(),
        // Task 9b: the protected-group fail-open names and invalid UTF-8.
        b"a=b",
        b"a,b",
        b"a+b",
        b"a\\b",
        b"#a",
        b"a\"b",
        b"a;b",
        b"a\xffb",
    ] {
        for op in ["get_user", "user_groups", "existing_user"] {
            assert!(have.contains(&(op.to_string(), u.to_vec())), "{op} {u:?}");
        }
    }
}

/// Task 9b (security, ruling A + B): userGroups also reads memberOf from
/// the user's own entry. The meaning, not only Go's bytes: each name
/// LLDAP's member search can't match still shows lldap_admin; a group
/// found only through memberOf counts; memberOf missing, a value of
/// another shape, two entries or a failed search is an error.
#[test]
fn member_of_vouches_for_the_fail_open_names() {
    let v = vectors();
    let idle = Duration::from_millis(v["idle_ms"].as_u64().unwrap());
    let cases = v["cases"].as_array().unwrap();
    let by_user = |u: &[u8]| {
        cases
            .iter()
            .find(|c| {
                c["directory"].as_bool().unwrap()
                    && c["op"] == "user_groups"
                    && unhex(&c["user"]) == u
                    && c["base_dn"] == "dc=portcullis,dc=local"
            })
            .unwrap_or_else(|| panic!("no directory case for {u:?}"))
            .clone()
    };
    let by_name = |n: &str| {
        cases
            .iter()
            .find(|c| c["name"] == n)
            .unwrap_or_else(|| panic!("no case {n}"))
            .clone()
    };
    let groups = |r: &Value| -> Vec<Vec<u8>> {
        r["groups"]
            .as_array()
            .map(|g| g.iter().map(unhex).collect())
            .unwrap_or_default()
    };
    let rt = rt();
    rt.block_on(async {
        for u in [&b"a=b"[..], b"a,b", b"a+b", b"a\\b", b"#a", b"a\"b", b"a;b"] {
            let (conns, r) = run_case(by_user(u), idle).await;
            assert!(groups(&r).contains(&b"lldap_admin".to_vec()), "{u:?}: {r}");
            // The member search (request 2) found nothing: memberOf vouched.
            let replies = conns[0]["replies"].as_array().unwrap();
            let member = unhex(&replies[1]);
            assert!(
                !String::from_utf8_lossy(&member).contains("lldap_admin"),
                "{u:?}"
            );
        }
        let (_, r) = run_case(by_name("memberof_only_source"), idle).await;
        assert_eq!(groups(&r), vec![b"lldap_password_manager".to_vec()]);
        for n in [
            "memberof_missing",
            "memberof_no_attrs",
            "memberof_two_entries",
            "memberof_search_error",
            "memberof_size_limit",
            "memberof_eof",
            "memberof_other_base",
            "memberof_people_dn",
            "memberof_empty_name",
            "memberof_bad_then_good",
            "memberof_value_integer",
        ] {
            let (_, r) = run_case(by_name(n), idle).await;
            assert!(r["is_err"].as_bool().unwrap(), "{n}: {r}");
        }
        let (_, r) = run_case(by_name("memberof_no_entry"), idle).await;
        assert_eq!(groups(&r), vec![b"staff".to_vec()]);
    });
}
