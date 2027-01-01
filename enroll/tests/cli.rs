#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

//! The argv dispatch (main.go `main`, invite.go `runInviteCommand`): the
//! refusals that never reach the network. Expected texts are Go 1.27.4's
//! own output (the Go enroll, since deleted, built and run on linux).

use std::process::Command;

const USAGE: &str = "usage: enroll invite <user> [-ttl 24h] [-landing https://...]\n";

// flag.FlagSet("invite", ContinueOnError).defaultUsage → PrintDefaults.
const FLAG_USAGE: &str = "Usage of invite:\n  -landing string\n    \thttps URL to land on after the passkey registration (default https://<domain>/)\n  -ttl string\n    \tlifetime (Go duration, default 72h, max 168h)\n";

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_enroll"))
        .args(args)
        .env_clear()
        .output()
        .expect("run enroll");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_usage_exit_2() {
    let flag_error = |msg: &str| format!("{msg}\n{FLAG_USAGE}");
    let cases: Vec<(Vec<&str>, String)> = vec![
        (vec!["invite"], USAGE.to_owned()),
        (vec!["invite", "a", "b"], USAGE.to_owned()),
        (vec!["invite", "-ttl", "1h"], USAGE.to_owned()),
        (vec!["invite", "a", "-ttl", "1h", "b"], USAGE.to_owned()),
        (
            vec!["invite", "-ttl"],
            flag_error("flag needs an argument: -ttl"),
        ),
        (
            vec!["invite", "-x"],
            flag_error("flag provided but not defined: -x"),
        ),
        (vec!["invite", "--=x"], flag_error("bad flag syntax: --=x")),
        (vec!["invite", "-h"], FLAG_USAGE.to_owned()),
    ];
    for (args, stderr) in cases {
        assert_eq!(run(&args), (Some(2), String::new(), stderr), "{args:?}");
    }
}

// ---- Task 7: the POST, Go's vectors, the healthcheck ----

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use enroll::cli;
use zeroize::Zeroizing;

/// A loopback port nothing listens on while the returned socket lives: it
/// is bound (without SO_REUSEADDR) but never listening, so a connect is
/// refused and no other test's `bind("127.0.0.1:0")` can be given it. A
/// listener bound and dropped frees its port at once: the tests run in
/// parallel, and another test's listener could get it before the connect
/// (seen in CI: "connection reset by peer" from a listener dropped with the
/// connection in its backlog). Linux answers a SYN to a bound, not
/// listening socket with a reset (macOS drops it; the expected texts are
/// Linux's errno texts anyway).
fn closed_port() -> (socket2::Socket, SocketAddr) {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    s.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let addr = s.local_addr().unwrap().as_socket().unwrap();
    (s, addr)
}

fn vectors() -> serde_json::Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/cli_invite.json");
    serde_json::from_slice(&std::fs::read(&path).expect("read cli_invite.json")).expect("parse")
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn args_of(c: &serde_json::Value) -> Vec<Vec<u8>> {
    c["args"].as_array().unwrap().iter().map(unhex).collect()
}

/// cli_invite_vectors: run_invite on Go's 200 argv shapes
/// (tests/vectors/cli_invite.json, oracle_startup_test.go
/// `generateCLIInvite`: runInviteCommand against a recording server with
/// seven answer shapes — 201 JSON, 400, 409, 500 empty, a chunked 201,
/// 200, an empty 201): the exit code, stdout, stderr and the body POSTed
/// (or that nothing was sent) must be Go's.
#[test]
fn cli_invite_vectors() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 200);
    let mut sent_count = 0;
    for c in cases {
        let args = args_of(c);
        let sent: RefCell<Option<Vec<u8>>> = RefCell::new(None);
        let answer = c["answer"].clone();
        let post = |body: &[u8]| {
            assert!(sent.borrow().is_none(), "{args:?}: posted twice");
            *sent.borrow_mut() = Some(body.to_vec());
            assert!(!answer.is_null(), "{args:?}: Go sent nothing");
            let status = u16::try_from(answer["status"].as_u64().unwrap()).unwrap();
            Ok((status, Zeroizing::new(unhex(&answer["body"]))))
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli::run_invite_io(&args, &post, &mut out, &mut err);
        assert_eq!(i64::from(code), c["exit"].as_i64().unwrap(), "{args:?}");
        assert_eq!(out, unhex(&c["stdout"]), "{args:?}: stdout");
        assert_eq!(
            String::from_utf8_lossy(&err),
            String::from_utf8_lossy(&unhex(&c["stderr"])),
            "{args:?}: stderr"
        );
        assert_eq!(err, unhex(&c["stderr"]), "{args:?}: stderr bytes");
        let want = (!c["request"].is_null()).then(|| unhex(&c["request"]["body"]));
        if want.is_some() {
            sent_count += 1;
        }
        assert_eq!(sent.into_inner(), want, "{args:?}: body");
    }
    assert!(
        sent_count > 40,
        "only {sent_count} cases reached the server"
    );
}

/// The Go test `TestCLINeverAuthenticator` (invite_test.go:546), its CLI
/// half: the body has no `authenticator` member, for any argv. (Its
/// listener half — the loopback API refusing `authenticator` — is Task 10's
/// invite API.)
#[test]
fn cli_never_sends_authenticator() {
    let body = cli::invite_command_body(b"admin", b"1h", b"https://hub.example.org/");
    let m: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(m.get("authenticator").is_none(), "{m}");
    assert_eq!(
        m,
        serde_json::json!({"username": "admin", "ttl": "1h", "landing": "https://hub.example.org/"})
    );
    for args in [
        vec!["alice", "-authenticator"],
        vec!["alice", "-authenticator=true"],
        vec!["alice", "--authenticator", "true"],
        vec!["alice", "-landing", "x\",\"authenticator\":true,\"y\":\""],
    ] {
        let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        let sent = RefCell::new(Vec::new());
        let post = |b: &[u8]| {
            sent.borrow_mut().push(b.to_vec());
            Ok((201, Zeroizing::new(Vec::new())))
        };
        let _ = cli::run_invite_io(&args, &post, &mut Vec::new(), &mut Vec::new());
        for b in sent.into_inner() {
            let m: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert!(m.get("authenticator").is_none(), "{args:?}: {m}");
        }
    }
}

/// A one-shot server: reads one request (head + Content-Length body),
/// answers `resp` and closes. Returns the head lines and the body.
/// What one_shot saw: the head lines and the body.
type Seen = std::thread::JoinHandle<(Vec<String>, Vec<u8>)>;

fn one_shot(resp: Vec<u8>) -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s);
        let mut head = Vec::new();
        let mut len = 0usize;
        loop {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let line = line.trim_end_matches("\r\n").to_string();
            if line.is_empty() {
                break;
            }
            if let Some(v) = line.strip_prefix("Content-Length: ") {
                len = v.parse().unwrap();
            }
            head.push(line);
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).unwrap();
        let mut s = r.into_inner();
        s.write_all(&resp).unwrap();
        (head, body)
    });
    (addr, h)
}

/// post_to sends what Go's http.Post sends (the request the recording
/// server saw in Go: method, target, Host, the four headers, the body) and
/// reads the answer's body however it is framed (Content-Length, chunked,
/// close-delimited, after a 100 Continue).
#[test]
fn post_to_sends_gos_request_and_reads_every_framing() {
    let v = vectors();
    let go = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| !c["request"].is_null())
        .unwrap()
        .clone();
    let body = unhex(&go["request"]["body"]);
    let answers: Vec<(Vec<u8>, u16, Vec<u8>)> = vec![
        (b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhello".to_vec(), 201, b"hello".to_vec()),
        (b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n4;x=y\r\ndefg\r\n0\r\n\r\n".to_vec(), 201, b"abcdefg".to_vec()),
        (b"HTTP/1.0 400 Bad Request\r\n\r\nclose-delimited".to_vec(), 400, b"close-delimited".to_vec()),
        (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 409 Conflict\r\nContent-Length: 2\r\n\r\nno".to_vec(), 409, b"no".to_vec()),
        (b"HTTP/1.1 201 Created\r\nContent-Length: 10\r\n\r\nshort".to_vec(), 201, b"short".to_vec()),
        // Go decompresses only gzip: any other encoding is the raw body.
        (b"HTTP/1.1 409 Conflict\r\nContent-Encoding: deflate\r\nContent-Length: 3\r\n\r\nraw".to_vec(), 409, b"raw".to_vec()),
        (b"HTTP/1.1 201 Created\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nok".to_vec(), 201, b"ok".to_vec()),
        (b"HTTP/1.1 201 Created\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok".to_vec(), 201, b"ok".to_vec()),
        // A gzip encoding without a body has nothing to decompress.
        (b"HTTP/1.1 201 Created\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".to_vec(), 201, b"".to_vec()),
    ];
    for (resp, want_status, want_body) in answers {
        let (addr, h) = one_shot(resp);
        let (status, got) = cli::post_to(addr, &body).unwrap();
        assert_eq!((status, got.to_vec()), (want_status, want_body));
        let (head, sent) = h.join().unwrap();
        assert_eq!(sent, body);
        assert_eq!(
            head[0],
            format!(
                "{} {} HTTP/1.1",
                go["request"]["method"].as_str().unwrap(),
                go["request"]["uri"].as_str().unwrap()
            )
        );
        let host = format!("Host: {addr}");
        assert_eq!(head[1], host);
        let mut fields: Vec<String> = head[2..].to_vec();
        fields.sort();
        let want: Vec<String> = go["request"]["header"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_string())
            .collect();
        assert_eq!(fields, want);
        assert_eq!(go["request"]["host"], "127.0.0.1:8446");
    }
}

/// A gzip answer (any case) is decompressed as Go's transport does (the
/// port's gunzip, shared with gocompat's HTTP client); a corrupt one ends the body
/// there, ReadAll's error ignored.
#[test]
fn post_to_decompresses_gzip() {
    use std::io::Write as _;
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(b"{\"link\":\"x\"}\n").unwrap();
    let gz = z.finish().unwrap();
    for enc in ["gzip", "GZIP", "Gzip"] {
        let mut resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        resp.extend_from_slice(&gz);
        let (addr, h) = one_shot(resp);
        let (status, body) = cli::post_to(addr, b"{}").unwrap();
        assert_eq!(
            (status, body.as_slice()),
            (201, b"{\"link\":\"x\"}\n".as_slice())
        );
        let _ = h.join();
    }
    let mut resp =
        b"HTTP/1.1 201 Created\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n".to_vec();
    resp.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00]);
    let (addr, h) = one_shot(resp);
    let (status, body) = cli::post_to(addr, b"{}").unwrap();
    assert_eq!((status, body.as_slice()), (201, b"".as_slice()));
    let _ = h.join();
}

/// Nothing listening: Go's exact text (with the port swapped for the
/// test's) and exit 1.
#[test]
fn cli_refused_is_gos_text() {
    let v = vectors();
    let r = &v["refused"];
    let (_held, addr) = closed_port();
    let post = |b: &[u8]| cli::post_to(addr, b);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run_invite_io(&args_of(r), &post, &mut out, &mut err);
    let want = String::from_utf8(unhex(&r["stderr"]))
        .unwrap()
        .replace("127.0.0.1:8446", &addr.to_string());
    assert_eq!(i64::from(code), r["exit"].as_i64().unwrap());
    assert_eq!(String::from_utf8(err).unwrap(), want);
    assert_eq!(out, unhex(&r["stdout"]));
}

/// A server that answers each connection with `resp` (None: accepts and
/// never answers).
fn serve_forever(resp: Option<&'static [u8]>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            match resp {
                Some(r) => {
                    let _ = s.write_all(r);
                }
                None => held.push(s),
            }
        }
    });
    addr
}

/// D11: `enroll healthcheck` exits 0 only on a 200 from /healthz, within
/// 3 s; a refusal, another status, garbage or a silent server is 1.
#[test]
fn healthcheck_ok_and_down() {
    let limit = Duration::from_secs(3);
    let ok = serve_forever(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"));
    assert_eq!(cli::healthcheck_at(ok, limit), 0);
    let e204 = serve_forever(Some(b"HTTP/1.1 204 No Content\r\n\r\n"));
    assert_eq!(cli::healthcheck_at(e204, limit), 1);
    let e500 = serve_forever(Some(b"HTTP/1.1 500 Internal Server Error\r\n\r\n"));
    assert_eq!(cli::healthcheck_at(e500, limit), 1);
    let junk = serve_forever(Some(b"SSH-2.0-OpenSSH\r\n"));
    assert_eq!(cli::healthcheck_at(junk, limit), 1);
    let (_held, closed) = closed_port();
    assert_eq!(cli::healthcheck_at(closed, limit), 1);
    let silent = serve_forever(None);
    let t = Instant::now();
    assert_eq!(cli::healthcheck_at(silent, limit), 1);
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(2900) && took < Duration::from_secs(5),
        "{took:?}"
    );

    // The binary on its fixed address, 127.0.0.1:8443: down, then up.
    let (code, out, err) = run(&["healthcheck"]);
    assert_eq!((code, out.as_str(), err.as_str()), (Some(1), "", ""));
    let l = TcpListener::bind("127.0.0.1:8443").expect("127.0.0.1:8443 must be free for this test");
    let seen = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 512];
        while !req.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
            .unwrap();
        req
    });
    let (code, out, err) = run(&["healthcheck"]);
    assert_eq!((code, out.as_str(), err.as_str()), (Some(0), "", ""));
    let req = String::from_utf8(seen.join().unwrap()).unwrap();
    assert!(
        req.starts_with("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n"),
        "{req:?}"
    );
}

fn run_env(args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_enroll"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run enroll");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// main.go's start-up URL refusal (security fix): a URL setting with user
/// information or one that doesn't parse exits 1 with the one fixed line,
/// and the value (the RDSECRET marker) is nowhere in the output — neither
/// when serving nor from the healthcheck.
#[test]
fn serve_refuses_url_credentials() {
    let stamp = |l: &str| {
        let b = l.as_bytes();
        b.len() > 20 && b[4] == b'/' && b[7] == b'/' && b[10] == b' ' && b[19] == b' '
    };
    for (key, value, want) in [
        (
            "VAULT_ADDR",
            "http://user:RDSECRETVAULT@vault:8200",
            "VAULT_ADDR must not carry user information",
        ),
        (
            "VAULT_ADDR",
            "http://RDSECRETVAULT@vault:8200",
            "VAULT_ADDR must not carry user information",
        ),
        (
            "VAULT_ADDR",
            "http://:RDSECRETVAULT@vault:8200",
            "VAULT_ADDR must not carry user information",
        ),
        (
            "VAULT_ADDR",
            "http://user:RDSECRETVAULT@[::1",
            "VAULT_ADDR is not a valid URL",
        ),
        (
            "VAULT_ADDR",
            "http://RDSECRET VAULT@vault:8200",
            "VAULT_ADDR is not a valid URL",
        ),
        (
            "LLDAP_URL",
            "ldap://uid=svc:RDSECRETLDAP@lldap:3890",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldaps://RDSECRETLDAP@lldap:6360",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldap://u:RDSECRETLDAP@%zz",
            "LLDAP_URL is not a valid URL",
        ),
        (
            "LLDAP_URL",
            "ldapi://u:RDSECRETLDAP@%2Frun%2Fldapi",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldapi://RDSECRETLDAP%zz",
            "LLDAP_URL is not a valid URL",
        ),
        (
            "LLDAP_URL",
            "ldapi://u%3ARDSECRETLDAP%40%2Frun%2Fldapi",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldapi:///run/u:RDSECRETLDAP@ldapi",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldapi:///run/RDSECRETLDAP%40ldapi",
            "LLDAP_URL must not carry user information",
        ),
        (
            "LLDAP_URL",
            "ldapi:///run/RDSECRETLDAP%zz",
            "LLDAP_URL is not a valid URL",
        ),
        (
            "KEYCLOAK_URL",
            "http://kc:RDSECRETKC@keycloak:8080",
            "KEYCLOAK_URL must not carry user information",
        ),
        (
            "KEYCLOAK_URL",
            "http://RDSECRETKC@keycloak:8080",
            "KEYCLOAK_URL must not carry user information",
        ),
        (
            "KEYCLOAK_URL",
            "http://u:RDSECRETKC@[::1",
            "KEYCLOAK_URL is not a valid URL",
        ),
    ] {
        let (code, out, err) = run_env(&[], &[(key, value)]);
        assert_eq!(code, Some(1), "{want}");
        let lines: Vec<&str> = err.lines().collect();
        assert!(
            lines.len() == 1 && stamp(lines[0]) && &lines[0][20..] == want,
            "{want}: {lines:?}"
        );
        assert!(
            !(out + &err).contains("RDSECRET"),
            "{want}: the value reached the output"
        );
        let (_, out, err) = run_env(&["healthcheck"], &[(key, value)]);
        assert!(
            !(out + &err).contains("RDSECRET"),
            "healthcheck: the value reached the output"
        );
    }
}
