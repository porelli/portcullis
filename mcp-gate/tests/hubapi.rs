#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/hubapi's client_test.go ported (TestMint, TestFailClosed,
//! TestNewRefuses, TestCreateConfirmation, TestConsumeConfirmation), the
//! oracle vector `hubapi_answers.json.gz` replayed against a raw scripted
//! Hub, the secret's confinement to its header, and the 25 s default
//! deadline on tokio's paused clock.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::Instant;
use zeroize::Zeroizing;

use common::{load_obj_gz, Mismatches};
use gocompat::strings::equal_fold;
use mcp_gate::hubapi::{
    Client, ConfirmRequest, ConsumeOutcome, ConsumeRequest, HubError, MintRequest,
};
use mcp_gate::secret::Secret;

/// A fixture secret (marker RDSECRET12), ≥ 32 printable ASCII characters.
const SECRET: &str = "RDSECRET12-0123456789abcdef0123456789abcdef-hub";
const GITEA: &str = "https://gitea.example.com/mcp";
const CID: &str = "7Q2MK7WXABCDEFGHIJKLMNOPQR";

fn secret(s: &str) -> Secret {
    Secret::new(Zeroizing::new(s.to_string()))
}

/// What the scripted Hub writes on a connection.
#[derive(Clone)]
struct Script {
    parts: Vec<Vec<u8>>,
    hang: bool,
    /// Like the Go fake Hub: 401 unless the secret header is this.
    want_secret: Option<String>,
}

#[derive(Default)]
struct State {
    script: Option<Script>,
    reqs: Vec<Vec<u8>>,
    conns: usize,
    open: usize,
}

/// A raw HTTP/1.1 Hub on a loopback port: reads one request (its
/// head and Content-Length body), records its bytes, writes the script's
/// parts 10 ms apart, then closes or holds the connection until the
/// client goes.
struct FakeHub {
    addr: String,
    st: Arc<Mutex<State>>,
    idle: Arc<Notify>,
}

async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let cl = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| equal_fold(k.trim().as_bytes(), b"content-length"))
                .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
            if buf.len() >= end + 4 + cl {
                return buf;
            }
        }
        match s.read(&mut tmp).await {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

fn header_value(req: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(req);
    let head = text.split("\r\n\r\n").next()?;
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| equal_fold(k.as_bytes(), name.as_bytes()))
        .map(|(_, v)| v.trim().to_string())
}

impl FakeHub {
    async fn start() -> FakeHub {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let st: Arc<Mutex<State>> = Arc::default();
        let idle = Arc::new(Notify::new());
        let (st2, idle2) = (Arc::clone(&st), Arc::clone(&idle));
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let script = {
                    let mut g = st2.lock().unwrap();
                    g.conns += 1;
                    g.open += 1;
                    g.script.clone()
                };
                let (st3, idle3) = (Arc::clone(&st2), Arc::clone(&idle2));
                tokio::spawn(async move {
                    let req = read_request(&mut s).await;
                    let mut script = script.unwrap_or(Script {
                        parts: vec![status(500, "")],
                        hang: false,
                        want_secret: None,
                    });
                    if let Some(w) = &script.want_secret {
                        if header_value(&req, "X-Portcullis-MCP-Secret").as_deref() != Some(w) {
                            script.parts = vec![status(401, "")];
                            script.hang = false;
                        }
                    }
                    st3.lock().unwrap().reqs.push(req);
                    for (i, p) in script.parts.iter().enumerate() {
                        if i > 0 {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        if s.write_all(p).await.is_err() {
                            break;
                        }
                    }
                    if script.hang {
                        let mut sink = [0u8; 1024];
                        let _ = tokio::time::timeout(Duration::from_secs(5), async {
                            while let Ok(n) = s.read(&mut sink).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        })
                        .await;
                    }
                    drop(s);
                    let mut g = st3.lock().unwrap();
                    g.open -= 1;
                    drop(g);
                    idle3.notify_waiters();
                });
            }
        });
        FakeHub { addr, st, idle }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn set(&self, script: Script) {
        let mut g = self.st.lock().unwrap();
        g.script = Some(script);
        g.reqs.clear();
        g.conns = 0;
    }

    /// A Content-Length answer, checking the secret like client_test.go's
    /// fake Hub.
    fn answer(&self, code: u16, body: &str) {
        self.set(Script {
            parts: vec![status(code, body)],
            hang: false,
            want_secret: Some(SECRET.to_string()),
        });
    }

    fn hang(&self) {
        self.set(Script {
            parts: Vec::new(),
            hang: true,
            want_secret: None,
        });
    }

    fn reqs(&self) -> Vec<Vec<u8>> {
        self.st.lock().unwrap().reqs.clone()
    }

    fn conns(&self) -> usize {
        self.st.lock().unwrap().conns
    }

    /// Waits until every connection handler is done.
    async fn settle(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let n = self.idle.notified();
            if self.st.lock().unwrap().open == 0 {
                return;
            }
            assert!(Instant::now() < deadline, "the fake Hub never settled");
            let _ = tokio::time::timeout(Duration::from_millis(50), n).await;
        }
    }

    fn last_body(&self) -> String {
        let r = self.reqs().pop().expect("no request");
        let i = r.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        String::from_utf8(r[i + 4..].to_vec()).unwrap()
    }

    fn last_line(&self) -> String {
        let r = self.reqs().pop().expect("no request");
        String::from_utf8_lossy(&r)
            .lines()
            .next()
            .unwrap()
            .to_string()
    }
}

fn status(code: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} Status\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn client(h: &FakeHub, sec: &str) -> Client {
    let mut c = Client::new(&h.url(), &secret(sec)).expect("client");
    c.set_timeout_for_tests(Duration::from_secs(2));
    c
}

fn mint_req() -> MintRequest {
    MintRequest {
        resource: GITEA.to_string(),
        user: "alice".to_string(),
    }
}

fn is_unavailable<T>(r: &Result<T, HubError>) -> bool {
    matches!(r, Err(HubError::Unavailable(_)))
}

#[tokio::test]
async fn mint() {
    let h = FakeHub::start().await;
    let c = client(&h, SECRET);
    h.answer(200, r#"{"id":"7"}"#);
    let a = c.credentials(&mint_req(), None).await.expect("200");
    assert_eq!(a.id, "7");
    assert_eq!(h.last_line(), "POST /internal/credentials HTTP/1.1");
    let r = h.reqs().pop().unwrap();
    assert_eq!(
        header_value(&r, "Content-Type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        h.last_body(),
        r#"{"resource":"https://gitea.example.com/mcp","user":"alice"}"#
    );
    for hd in ["Authorization", "Cookie", "X-Forwarded-User"] {
        assert!(header_value(&r, hd).is_none(), "{hd} sent");
    }

    h.answer(
        409,
        r#"{"code":"no_account","app_url":"https://gitea.example.com"}"#,
    );
    match c.credentials(&mint_req(), None).await {
        Err(HubError::NoAccount { app_url }) => assert_eq!(app_url, "https://gitea.example.com"),
        other => panic!("409 no_account: {other:?}"),
    }

    let long = format!(r#"{{"id":"{}"}}"#, "a".repeat(70000));
    let table: Vec<(u16, &str, &str)> = vec![
        (403, "", "not_allowed"),
        (404, "", "unknown_resource"),
        (502, r#"{"code":"mint_failed"}"#, "mint_failed"),
        // G26: everything not listed fails closed.
        (502, r#"{"code":"other"}"#, "unavailable"),
        (502, "", "unavailable"),
        (500, r#"{"id":"7"}"#, "unavailable"),
        (503, "", "unavailable"),
        (201, r#"{"id":"7"}"#, "unavailable"),
        (204, "", "unavailable"),
        (409, r#"{"code":"pending"}"#, "unavailable"),
        (409, r#"{"code":"no_account"}"#, "unavailable"),
        (
            409,
            r#"{"code":"no_account","app_url":"javascript:alert(1)"}"#,
            "unavailable",
        ),
        (200, r#"{"id":""}"#, "unavailable"),
        (200, r#"{"id":"7","credential":"x"}"#, "unavailable"),
        (200, r#"{"id":"7"} {}"#, "unavailable"),
        (200, r#"{"id":"7""#, "unavailable"),
        (200, r#"{"id":7}"#, "unavailable"),
        (200, r#"{"id":"has space"}"#, "unavailable"),
        (200, r#"{"ID":"7"}"#, "unavailable"),
        (200, r#"{"id":"7","id":"8"}"#, "unavailable"),
        (200, "null", "unavailable"),
        (200, &long, "unavailable"),
    ];
    for (code, body, want) in table {
        h.answer(code, body);
        let got = c.credentials(&mint_req(), None).await;
        let kind = match &got {
            Err(e) => kind(e),
            Ok(_) => "",
        };
        assert_eq!(kind, want, "{code} {:.40}: {got:?}", body);
    }
}

// G26: wrong secret, Hub down, timeouts and redirects all fail closed;
// errors never carry the secret or the Hub's body.
#[tokio::test]
async fn fail_closed() {
    let h = FakeHub::start().await;
    h.answer(200, r#"{"id":"7"}"#);
    let wrong = client(&h, &"x".repeat(40));
    assert!(
        is_unavailable(&wrong.credentials(&mint_req(), None).await),
        "wrong secret"
    );
    let creq = ConsumeRequest {
        user: "alice".into(),
        resource: GITEA.into(),
        tool: "delete_repo".into(),
        args_sha256: "0".repeat(64),
    };
    assert!(
        is_unavailable(&wrong.consume(&creq, None).await),
        "wrong secret consume"
    );

    let mut c = client(&h, SECRET);
    h.hang();
    c.set_timeout_for_tests(Duration::from_millis(200));
    let start = Instant::now();
    let r = c.credentials(&mint_req(), None).await;
    assert_eq!(r, Err(HubError::Unavailable("timeout".into())));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "timeout after {:?}",
        start.elapsed()
    );
    c.set_timeout_for_tests(Duration::from_secs(10));
    let r = c
        .credentials(
            &mint_req(),
            Some(Instant::now() + Duration::from_millis(100)),
        )
        .await;
    assert_eq!(
        r,
        Err(HubError::Unavailable("timeout".into())),
        "caller deadline"
    );
    drop(c);
    h.settle().await;

    // A redirect is never followed.
    let target = FakeHub::start().await;
    target.answer(200, r#"{"id":"7"}"#);
    let redir = FakeHub::start().await;
    redir.set(Script {
        parts: vec![format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}/internal/credentials\r\nContent-Length: 0\r\n\r\n",
            target.url()
        )
        .into_bytes()],
        hang: false,
        want_secret: None,
    });
    let rc = Client::new(&redir.url(), &secret(SECRET)).unwrap();
    assert!(
        is_unavailable(&rc.credentials(&mint_req(), None).await),
        "redirect"
    );
    assert_eq!(target.conns(), 0, "redirect target hit");

    // The Hub down.
    let down = Client::new("http://127.0.0.1:1", &secret(SECRET)).unwrap();
    let e = down.credentials(&mint_req(), None).await.unwrap_err();
    assert!(matches!(e, HubError::Unavailable(_)), "down: {e:?}");
    assert!(!e.to_string().contains(SECRET), "the secret is in an error");
    h.answer(500, &format!(r#"{{"secret":"{SECRET}","detail":"boom"}}"#));
    let c = client(&h, SECRET);
    let e = c.credentials(&mint_req(), None).await.unwrap_err();
    let t = format!("{e} {e:?}");
    assert!(
        !t.contains("boom") && !t.contains(SECRET),
        "Hub body in the error: {t}"
    );
}

/// I1: a caller deadline already past sends nothing, not even on a pooled
/// connection (Go's `Do` returns `ctx.Err()` before writing): one request
/// pools the connection, the expired calls answer `timeout` and the Hub
/// sees no second request.
#[tokio::test]
async fn expired_deadline_sends_nothing() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let reqs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let conns: Arc<Mutex<usize>> = Arc::default();
    let (reqs2, conns2) = (Arc::clone(&reqs), Arc::clone(&conns));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            *conns2.lock().unwrap() += 1;
            let reqs3 = Arc::clone(&reqs2);
            tokio::spawn(async move {
                loop {
                    let req = read_request(&mut s).await;
                    if req.is_empty() {
                        return;
                    }
                    reqs3.lock().unwrap().push(req);
                    let body = r#"{"id":"7"}"#;
                    let a = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(a.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let c = Client::new(&format!("http://{addr}"), &secret(SECRET)).unwrap();
    assert_eq!(c.credentials(&mint_req(), None).await.unwrap().id, "7");
    let past = Instant::now() - Duration::from_millis(1);
    let creq = ConsumeRequest {
        user: "alice".into(),
        resource: GITEA.into(),
        tool: "delete_repo".into(),
        args_sha256: "0".repeat(64),
    };
    let timeout = HubError::Unavailable("timeout".into());
    assert_eq!(
        c.consume(&creq, Some(past)).await.err(),
        Some(timeout.clone()),
        "consume"
    );
    assert_eq!(
        c.credentials(&mint_req(), Some(Instant::now())).await.err(),
        Some(timeout.clone()),
        "credentials"
    );
    assert_eq!(
        c.create_confirmation(&valid_confirm(), Some(past))
            .await
            .err(),
        Some(timeout),
        "create_confirmation"
    );
    // The pooled connection is still usable: the next live call goes on it.
    assert_eq!(c.credentials(&mint_req(), None).await.unwrap().id, "7");
    assert_eq!(reqs.lock().unwrap().len(), 2, "an expired call was sent");
    assert_eq!(*conns.lock().unwrap(), 1, "an expired call dialed");
}

#[test]
fn new_refuses() {
    for (u, sec) in [
        ("http://hub:8890", "a".repeat(31)),
        ("http://hub:8890", "a".repeat(32) + "\n"),
        ("http://hub:8890", "a".repeat(32) + "\x00"),
        ("http://hub:8890/x", SECRET.to_string()),
        ("http://hub:8890?x=1", SECRET.to_string()),
        ("ftp://hub:8890", SECRET.to_string()),
        ("http://user:pw@hub:8890", SECRET.to_string()),
        ("hub:8890", SECRET.to_string()),
    ] {
        match Client::new(u, &secret(&sec)) {
            Ok(_) => panic!("New({u:?}, {} chars) accepted", sec.len()),
            Err(e) => assert!(!e.contains(&sec), "secret in the error"),
        }
    }
    Client::new("http://hub:8890", &secret(SECRET)).expect("plain");
    Client::new("http://hub:8890/", &secret(SECRET)).expect("slash");
    // R1: Go accepts an https hub URL and a non-ASCII host (raw or
    // %-escaped); Rust refuses them at start, naming the variable.
    let e = Client::new("https://hub:8890", &secret(SECRET)).unwrap_err();
    assert!(e.contains("https is not supported"), "{e}");
    assert!(e.contains("MCP_GATE_HUB_URL"), "{e}");
    for u in ["http://hüb:8890", "http://h%C3%BCb:8890"] {
        let e = Client::new(u, &secret(SECRET)).unwrap_err();
        assert!(e.contains("non-ASCII host"), "{u}: {e}");
        assert!(e.contains("MCP_GATE_HUB_URL"), "{u}: {e}");
    }
}

fn valid_confirm() -> ConfirmRequest {
    ConfirmRequest {
        user: "alice".into(),
        client: "portcullis-ai-claude".into(),
        resource: GITEA.into(),
        tool: "delete_repo".into(),
        args_sha256: "a1".repeat(32),
        args_preview: r#"{"repo":"x"}"#.into(),
        reason: "confirm".into(),
    }
}

fn created(id: &str, url: &str, exp: &str) -> String {
    format!(r#"{{"id":"{id}","url":"{url}","expires_at":"{exp}"}}"#)
}

#[tokio::test]
async fn create_confirmation() {
    let h = FakeHub::start().await;
    let c = client(&h, SECRET);
    let exp = "2026-11-05T10:26:02Z";
    let cu = format!("https://people.example.com/confirm/{CID}");
    h.answer(201, &created(CID, &cu, exp));
    let got = c
        .create_confirmation(&valid_confirm(), None)
        .await
        .expect("201");
    assert_eq!(got.id, CID);
    assert_eq!(got.url, cu);
    assert_eq!(
        (got.expires_at.unix, got.expires_at.nsec),
        (1_793_874_362, 0)
    );
    assert_eq!(h.last_line(), "POST /internal/confirmations HTTP/1.1");
    assert_eq!(
        h.last_body(),
        format!(
            r#"{{"user":"alice","client":"portcullis-ai-claude","resource":"https://gitea.example.com/mcp","tool":"delete_repo","args_sha256":"{}","args_preview":"{{\"repo\":\"x\"}}","reason":"confirm"}}"#,
            "a1".repeat(32)
        )
    );
    // The dashed display form is accepted when the URL names the same id.
    let dashed = "7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR";
    h.answer(
        201,
        &created(
            dashed,
            &format!("https://people.example.com/confirm/{dashed}"),
            exp,
        ),
    );
    assert_eq!(
        c.create_confirmation(&valid_confirm(), None)
            .await
            .expect("dashed")
            .id,
        dashed
    );

    let table: Vec<(u16, String, &str)> = vec![
        (403, String::new(), "not_allowed"),
        (404, String::new(), "unknown_resource"),
        (400, String::new(), "not_confirmable"),
        (429, r#"{"code":"too_many"}"#.into(), "too_many"),
        (429, "{}".into(), "unavailable"),
        (200, created(CID, &cu, exp), "unavailable"),
        (
            201,
            created(CID, "https://people.example.com/confirm/OTHER", exp),
            "unavailable",
        ),
        (
            201,
            created(
                CID,
                &format!("http://people.example.com/confirm/{CID}"),
                exp,
            ),
            "unavailable",
        ),
        (
            201,
            created(
                CID,
                &format!("https://u@people.example.com/confirm/{CID}"),
                exp,
            ),
            "unavailable",
        ),
        (201, created(CID, &format!("{cu}?x"), exp), "unavailable"),
        (
            201,
            created("short", "https://people.example.com/confirm/short", exp),
            "unavailable",
        ),
        (201, created(CID, &cu, "soon"), "unavailable"),
        (
            201,
            format!(r#"{{"id":"{CID}","url":"{cu}"}}"#),
            "unavailable",
        ),
        (500, String::new(), "unavailable"),
    ];
    for (code, body, want) in table {
        h.answer(code, &body);
        let got = c.create_confirmation(&valid_confirm(), None).await;
        let k = match &got {
            Err(e) => kind(e),
            Ok(_) => "",
        };
        assert_eq!(k, want, "{code} {body:.60}: {got:?}");
    }

    // Requests the gate must never send are refused before the Hub.
    let n = h.reqs().len();
    type Mut = fn(&mut ConfirmRequest);
    let muts: Vec<(&str, Mut)> = vec![
        ("reason", |r| r.reason = "other".into()),
        ("digest", |r| r.args_sha256 = "A1".repeat(32)),
        ("short", |r| r.args_sha256 = "ab".into()),
        ("preview", |r| r.args_preview = "x".repeat(4097)),
        ("user", |r| r.user = String::new()),
        ("tool", |r| r.tool = String::new()),
        ("resource", |r| r.resource = String::new()),
    ];
    for (name, m) in muts {
        let mut req = valid_confirm();
        m(&mut req);
        assert_eq!(
            c.create_confirmation(&req, None).await,
            Err(HubError::BadRequest),
            "{name}: accepted"
        );
    }
    assert_eq!(h.reqs().len(), n, "an invalid request reached the Hub");
}

#[tokio::test]
async fn consume_confirmation() {
    let h = FakeHub::start().await;
    let c = client(&h, SECRET);
    let req = ConsumeRequest {
        user: "alice".into(),
        resource: GITEA.into(),
        tool: "delete_repo".into(),
        args_sha256: "0f".repeat(32),
    };
    h.answer(200, &format!(r#"{{"id":"{CID}"}}"#));
    let got = c.consume(&req, None).await.expect("200");
    assert_eq!(got, ConsumeOutcome::Consumed { id: CID.into() });
    assert_eq!(got.state(), "consumed");
    assert_eq!(
        h.last_line(),
        "POST /internal/confirmations/consume HTTP/1.1"
    );
    assert_eq!(
        h.last_body(),
        format!(
            r#"{{"user":"alice","resource":"https://gitea.example.com/mcp","tool":"delete_repo","args_sha256":"{}"}}"#,
            "0f".repeat(32)
        )
    );
    let table: Vec<(u16, String, Option<ConsumeOutcome>)> = vec![
        (404, String::new(), Some(ConsumeOutcome::None)),
        (
            409,
            r#"{"state":"pending"}"#.into(),
            Some(ConsumeOutcome::Pending),
        ),
        (
            409,
            r#"{"state":"declined"}"#.into(),
            Some(ConsumeOutcome::Declined),
        ),
        (409, r#"{"state":"approved"}"#.into(), None),
        (409, "{}".into(), None),
        (200, r#"{"id":""}"#.into(), None),
        (200, "{}".into(), None),
        (201, format!(r#"{{"id":"{CID}"}}"#), None),
        (403, String::new(), None),
        (500, String::new(), None),
        (502, String::new(), None),
    ];
    for (code, body, want) in table {
        h.answer(code, &body);
        let got = c.consume(&req, None).await;
        match want {
            Some(w) => assert_eq!(got, Ok(w), "{code} {body}"),
            None => assert!(is_unavailable(&got), "{code} {body}: {got:?}"),
        }
    }
    let mut bad = req.clone();
    bad.args_sha256 = "x".into();
    assert_eq!(
        c.consume(&bad, None).await,
        Err(HubError::BadRequest),
        "bad digest accepted"
    );
}

/// The secret is in exactly one place on the wire, the
/// X-Portcullis-Mcp-Secret header line, and in no error, Debug or Display
/// of anything the client returns or is.
#[tokio::test]
async fn secret_header_never_logged() {
    let sec = "hubapi-test-RDSECRET11-0123456789abcdef";
    let h = FakeHub::start().await;
    let mut c = Client::new(&h.url(), &secret(sec)).unwrap();
    c.set_timeout_for_tests(Duration::from_millis(300));
    let dbg = format!("{c:?}");
    assert!(!dbg.contains(sec) && dbg.contains("<redacted>"), "{dbg}");

    let mut texts = Vec::new();
    // Answers that hold the secret, none of them accepted.
    let answers: Vec<(u16, String)> = vec![
        (200, format!(r#"{{"id":"{sec} x"}}"#)),
        (409, format!(r#"{{"code":"{sec}","app_url":"https://x"}}"#)),
        (500, format!(r#"{{"secret":"{sec}"}}"#)),
        (502, format!(r#"{{"code":"{sec}"}}"#)),
        (
            201,
            created(
                CID,
                &format!("https://people.example.com/confirm/{CID}?{sec}"),
                "x",
            ),
        ),
        (409, format!(r#"{{"state":"{sec}"}}"#)),
        (307, format!(r#"{{"location":"{sec}"}}"#)),
    ];
    let push = |texts: &mut Vec<String>, e: Option<HubError>| {
        let e = e.expect("refused");
        texts.push(format!("{e:?}"));
        texts.push(e.to_string());
    };
    for (code, body) in &answers {
        h.set(Script {
            parts: vec![status(*code, body)],
            hang: false,
            want_secret: None,
        });
        push(&mut texts, c.credentials(&mint_req(), None).await.err());
        push(
            &mut texts,
            c.create_confirmation(&valid_confirm(), None).await.err(),
        );
        let creq = ConsumeRequest {
            user: "alice".into(),
            resource: GITEA.into(),
            tool: "t".into(),
            args_sha256: "0".repeat(64),
        };
        push(&mut texts, c.consume(&creq, None).await.err());
        for r in h.reqs() {
            let s = String::from_utf8_lossy(&r).to_string();
            let line = format!("X-Portcullis-Mcp-Secret: {sec}\r\n");
            assert_eq!(
                s.matches(sec).count(),
                1,
                "the secret once per request: {s}"
            );
            assert!(s.contains(&line), "the secret only in its header line");
        }
    }
    h.hang();
    texts.push(format!("{:?}", c.credentials(&mint_req(), None).await));
    let down = Client::new("http://127.0.0.1:1", &secret(sec)).unwrap();
    texts.push(format!("{:?}", down.credentials(&mint_req(), None).await));
    texts.push(format!("{down:?}"));
    for (u, s) in [
        ("http://hub", format!("{sec}\n")),
        ("ftp://hub", sec.to_string()),
        ("https://hub", sec.to_string()),
    ] {
        texts.push(Client::new(u, &secret(&s)).unwrap_err());
    }
    for t in &texts {
        // The Hub's answers carried the secret too: an error with any of
        // the body in it would show it.
        assert!(
            !t.contains(sec) && !t.contains("RDSECRET11"),
            "secret in {t}"
        );
    }
}

/// The production deadline is client.go's `defaultLimit`, 25 s (the
/// timeout tests above run on a short test value, as Go's do).
#[test]
fn default_deadline_25s() {
    let c = Client::new("http://hub:8890", &secret(SECRET)).unwrap();
    assert_eq!(c.timeout_for_tests(), Duration::from_secs(25));
}

fn kind(e: &HubError) -> &'static str {
    match e {
        HubError::Unavailable(_) => "unavailable",
        HubError::NoAccount { .. } => "no_account",
        HubError::MintFailed => "mint_failed",
        HubError::NotAllowed => "not_allowed",
        HubError::UnknownResource => "unknown_resource",
        HubError::NotConfirmable => "not_confirmable",
        HubError::TooMany => "too_many",
        HubError::BadRequest => "bad_request",
    }
}

fn s(m: &Map<String, Value>, k: &str) -> String {
    m.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn put(o: &mut Map<String, Value>, k: &str, v: &str) {
    if !v.is_empty() {
        o.insert(k.into(), Value::String(v.into()));
    }
}

/// One vector case through Rust, as the generator's `haOut`.
async fn run_case(h: &FakeHub, secret_text: &str, c: &Map<String, Value>) -> Value {
    let op = s(c, "op");
    let mut out = Map::new();
    if op == "new" {
        match Client::new(&s(c, "base"), &secret(&s(c, "secret"))) {
            Ok(cl) => {
                out.insert("err".into(), json!(""));
                put(&mut out, "base", &String::from_utf8(cl.base()).unwrap());
            }
            Err(e) => {
                out.insert("err".into(), json!(e));
            }
        }
        out.insert("kind".into(), json!(""));
        out.insert("sent".into(), json!(false));
        return Value::Object(out);
    }
    let base = match s(c, "base") {
        b if b.is_empty() => "http://HOST".to_string(),
        b => b,
    };
    let mut cl = Client::new(&base.replace("HOST", &h.addr), &secret(secret_text))
        .unwrap_or_else(|e| panic!("{}: New: {e}", s(c, "name")));
    if let Some(ms) = c.get("timeout_ms").and_then(Value::as_u64) {
        cl.set_timeout_for_tests(Duration::from_millis(ms));
    }
    // A negative caller_ms is a deadline already past.
    let deadline = c.get("caller_ms").and_then(Value::as_i64).map(|ms| {
        if ms < 0 {
            Instant::now() - Duration::from_millis(ms.unsigned_abs())
        } else {
            Instant::now() + Duration::from_millis(ms.unsigned_abs())
        }
    });
    let parts: Vec<Vec<u8>> = c
        .get("resp")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| hex::decode(p.as_str().unwrap()).unwrap())
                .collect()
        })
        .unwrap_or_default();
    h.set(Script {
        parts,
        hang: s(c, "then") == "hang",
        want_secret: None,
    });
    let req = c
        .get("req")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let err: Option<HubError> = match op.as_str() {
        "mint" => {
            let r = MintRequest {
                resource: s(&req, "resource"),
                user: s(&req, "user"),
            };
            match cl.credentials(&r, deadline).await {
                Ok(a) => {
                    put(&mut out, "id", &a.id);
                    None
                }
                Err(e) => {
                    if let HubError::NoAccount { app_url } = &e {
                        put(&mut out, "app_url", app_url);
                    }
                    Some(e)
                }
            }
        }
        "create" => {
            let r = ConfirmRequest {
                user: s(&req, "user"),
                client: s(&req, "client"),
                resource: s(&req, "resource"),
                tool: s(&req, "tool"),
                args_sha256: s(&req, "args_sha256"),
                args_preview: s(&req, "args_preview"),
                reason: s(&req, "reason"),
            };
            match cl.create_confirmation(&r, deadline).await {
                Ok(a) => {
                    put(&mut out, "id", &a.id);
                    put(&mut out, "url", &a.url);
                    out.insert(
                        "exp".into(),
                        json!({"unix": a.expires_at.unix, "nsec": a.expires_at.nsec, "offset": a.expires_at.offset}),
                    );
                    None
                }
                Err(e) => Some(e),
            }
        }
        "consume" => {
            let r = ConsumeRequest {
                user: s(&req, "user"),
                resource: s(&req, "resource"),
                tool: s(&req, "tool"),
                args_sha256: s(&req, "args_sha256"),
            };
            match cl.consume(&r, deadline).await {
                Ok(o) => {
                    if let ConsumeOutcome::Consumed { id } = &o {
                        put(&mut out, "id", id);
                    }
                    put(&mut out, "state", o.state());
                    None
                }
                Err(e) => Some(e),
            }
        }
        _ => panic!("op {op}"),
    };
    drop(cl);
    out.insert(
        "err".into(),
        json!(err.as_ref().map(ToString::to_string).unwrap_or_default()),
    );
    out.insert(
        "kind".into(),
        json!(err.as_ref().map(kind).unwrap_or_default()),
    );
    h.settle().await;
    let sent = h.conns() > 0;
    out.insert("sent".into(), json!(sent));
    if sent {
        let raw: Vec<u8> = h.reqs().concat();
        let text = hex::encode(replace(&raw, h.addr.as_bytes(), b"HOST"));
        put(&mut out, "request", &text);
    }
    Value::Object(out)
}

fn replace(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// The R1 classes of a `new` case (only those Go accepted count): an
/// https base URL, else a host with a non-ASCII byte, raw or %-escaped
/// (`%8x`–`%Fx`: url.Parse unescapes it). The text Rust must refuse with.
fn r1(c: &Map<String, Value>) -> Option<&'static str> {
    if s(c, "op") != "new" {
        return None;
    }
    let b = s(c, "base");
    if b.to_ascii_lowercase().starts_with("https:") {
        return Some(
            "hubapi: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)",
        );
    }
    let raw = b.as_bytes();
    let escaped = raw
        .windows(3)
        .any(|w| w[0] == b'%' && matches!(w[1], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    if !b.is_ascii() || escaped {
        return Some(
            "hubapi: MCP_GATE_HUB_URL must name an ASCII host (a non-ASCII host is not supported)",
        );
    }
    None
}

/// R1's pins (`tests/vectors/accepted/hubapi_*.json`): Go's recorded
/// acceptance in the vector, Rust's refusal at `Client::new`.
#[test]
fn hubapi_accepted_pins() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted");
    let v = load_obj_gz("oracle/hubapi_answers.json.gz");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).expect("accepted/") {
        let file = e.unwrap().file_name().into_string().unwrap();
        if !(file.starts_with("hubapi_") && file.ends_with(".json")) {
            continue;
        }
        n += 1;
        let p: Value = serde_json::from_slice(&std::fs::read(dir.join(&file)).unwrap()).unwrap();
        let p = p.as_object().unwrap();
        assert_eq!(s(p, "class"), "R1", "{file}");
        let vec = s(p, "vector");
        let case = vec
            .strip_prefix("mcp-gate/tests/vectors/oracle/hubapi_answers.json.gz cases[name=")
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or_else(|| panic!("{file}: vector {vec}"));
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == case)
            .unwrap_or_else(|| panic!("{file}: no case {case}"))
            .as_object()
            .unwrap();
        assert_eq!(s(c, "op"), "new", "{file}");
        assert_eq!(s(c, "base"), s(p, "input"), "{file}");
        let go = p["go"].as_object().unwrap();
        assert_eq!(s(go, "outcome"), "accepted", "{file}");
        assert_eq!(c["want"]["err"], json!(""), "{file}: Go refused");
        assert_eq!(c["want"]["base"], go["base"], "{file}: Go's base");
        let rust = p["rust"].as_object().unwrap();
        assert_eq!(
            r1(c),
            Some(s(rust, "text").as_str()),
            "{file}: the R1 class"
        );
        match Client::new(&s(p, "input"), &secret(&s(c, "secret"))) {
            Ok(_) => panic!("{file}: Rust accepted"),
            Err(e) => assert_eq!(e, s(rust, "text"), "{file}"),
        }
    }
    assert_eq!(n, 2, "the hubapi R1 pins");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hubapi_answer_vectors() {
    let v = load_obj_gz("oracle/hubapi_answers.json.gz");
    let sec = v["secret"].as_str().unwrap().to_string();
    let h = FakeHub::start().await;
    let mut mm = Mismatches::default();
    let (mut r1_https, mut r1_host) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let c = c.as_object().unwrap();
        let name = s(c, "name");
        let mut want = c["want"].clone();
        let wo = want.as_object_mut().unwrap();
        wo.entry("err").or_insert(json!(""));
        wo.entry("kind").or_insert(json!(""));
        wo.entry("sent").or_insert(json!(false));
        let got = run_case(&h, &sec, c).await;
        mm.checked();
        if let Some(text) = r1(c).filter(|_| want.get("base").is_some()) {
            if text.contains("https") {
                r1_https += 1;
            } else {
                r1_host += 1;
            }
            // Deny-side: Go accepted, Rust refuses with nothing sent.
            let refused = json!({"err": text, "kind": "", "sent": false});
            if got != refused {
                mm.add(format!(
                    "{name}: R1: Rust must refuse with {refused}, got {got}"
                ));
            }
            continue;
        }
        if got != want {
            mm.add(format!("{name}:\n    go   {want}\n    rust {got}"));
        }
    }
    assert!(r1_https >= 3, "the R1 https cases are in the vector");
    assert!(
        r1_host >= 2,
        "the R1 non-ASCII host cases are in the vector"
    );
    mm.finish("hubapi_answers");
}
