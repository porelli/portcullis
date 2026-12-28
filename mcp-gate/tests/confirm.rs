#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/confirm's digest and preview (Task 9): confirm_test.go's
//! TestArgsDigestCanonical and TestPreview, and the oracle's
//! `confirm_preview` vectors (internal/confirm/oracle_confirm_test.go).

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use common::{load_obj_gz, Mismatches};

use gocompat::gotime::Time;
use mcp_gate::bridge::identity::SnapshotSource;
use mcp_gate::bridge::{Call, Outcome};
use mcp_gate::config::{self, Resource, Snapshot};
use mcp_gate::hubapi::{ConfirmRequest, Confirmation, ConsumeOutcome, ConsumeRequest, HubError};
use mcp_gate::mcpsdk::protocol::{Content, ElicitParams, ElicitResult};
use mcp_gate::mcpsdk::server;
use mcp_gate::mcpsdk::streamable_client::BoxFuture;
use mcp_gate::{canon, confirm};

/// Go's `ArgsDigest(raw)`: canon, then the digest.
fn digest(s: &[u8]) -> Option<String> {
    canon::arguments(s).ok().map(|a| confirm::args_digest(&a))
}

/// Go's `Preview(raw)`: `Err(None)` = canon refused, `Err(Some)` = too long.
fn preview(s: &[u8]) -> Result<String, Option<confirm::TooLong>> {
    let a = canon::arguments(s).map_err(|_| None)?;
    confirm::preview(&a).map_err(Some)
}

#[test]
fn confirm_preview_vectors() {
    let v = load_obj_gz("oracle/confirm_preview.json.gz");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let input = match c["input"].as_object() {
            None => Vec::new(),
            Some(o) => match (o.get("text"), o.get("hex")) {
                (Some(t), None) => t.as_str().unwrap().as_bytes().to_vec(),
                (None, Some(h)) => hex::decode(h.as_str().unwrap()).unwrap(),
                _ => panic!("bad input"),
            },
        };
        let show = String::from_utf8_lossy(&input);
        let show = show.get(..80).unwrap_or(&show);
        let want_digest = c["digest"].as_str().map(str::to_string);
        if digest(&input) != want_digest {
            m.add(format!(
                "{show:?}: digest {:?}, want {want_digest:?}",
                digest(&input)
            ));
        }
        let too_long = c.get("too_long").and_then(|t| t.as_bool()).unwrap_or(false);
        let got = preview(&input);
        let fine = match (&got, c["preview"].as_str()) {
            (Ok(p), Some(w)) => p == w,
            (Err(Some(_)), None) => too_long,
            (Err(None), None) => !too_long,
            _ => false,
        };
        if !fine {
            m.add(format!(
                "{show:?}: preview {:?}, too_long={too_long}",
                got.map(|p| p.len())
            ));
        }
    }
    m.finish("confirm_preview");
}

/// confirm_test.go TestArgsDigestCanonical.
#[test]
fn args_digest_canonical() {
    let d = |s: &str| {
        let h = digest(s.as_bytes()).unwrap_or_else(|| panic!("{s}: refused"));
        assert!(
            h.len() == 64
                && h.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "{h}"
        );
        h
    };
    let a = d(r#"{"b":1,"a":"é"}"#);
    assert_eq!(a, d(r#"{"a":"é","b":1.0}"#), "canonical forms differ");
    assert_ne!(a, d(r#"{"a":"é","b":2}"#), "changed arguments, same digest");
    let empty = d("{}");
    assert_eq!(d("null"), empty);
    assert_eq!(d(""), empty);
    assert_eq!(d(" null "), empty);
    assert_eq!(
        empty,
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert!(digest(br#"{"a":"#).is_none(), "broken JSON digested");
}

/// confirm_test.go TestPreview.
#[test]
fn preview_whole_or_refused() {
    assert_eq!(
        preview(br#"{"b":1,"a":"x"}"#).unwrap(),
        r#"{"a":"x","b":1}"#
    );
    assert_eq!(preview(b"").unwrap(), "{}");
    let long = format!(r#"{{"a":"{}"}}"#, "é".repeat(3000));
    assert!(
        matches!(preview(long.as_bytes()), Err(Some(_))),
        "clipped preview"
    );
    assert_eq!(
        confirm::TooLong.to_string(),
        "these arguments are too long to confirm safely"
    );
}

// ------------------------------------------------- the Gate (Before)

const CONFIRM_ID: &str = "7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR";

/// confirm_test.go's fakeHub.
#[derive(Default)]
struct FakeHub {
    st: Mutex<HubSt>,
}

struct HubSt {
    creates: Vec<ConfirmRequest>,
    consumes: Vec<ConsumeRequest>,
    /// The consume answer.
    state: ConsumeOutcome,
    cons_err: Option<HubError>,
    create_id: String,
    url: String,
    cr_err: Option<HubError>,
}

impl Default for HubSt {
    fn default() -> HubSt {
        HubSt {
            creates: Vec::new(),
            consumes: Vec::new(),
            state: ConsumeOutcome::None,
            cons_err: None,
            create_id: CONFIRM_ID.to_string(),
            url: String::new(),
            cr_err: None,
        }
    }
}

impl confirm::Hub for FakeHub {
    fn create_confirmation<'a>(
        &'a self,
        r: &'a ConfirmRequest,
    ) -> BoxFuture<'a, Result<Confirmation, HubError>> {
        Box::pin(async move {
            let mut s = self.st.lock().unwrap();
            s.creates.push(r.clone());
            if let Some(e) = &s.cr_err {
                return Err(e.clone());
            }
            let url = if s.url.is_empty() {
                format!("https://people.example.com/confirm/{}", s.create_id)
            } else {
                s.url.clone()
            };
            Ok(Confirmation {
                id: s.create_id.clone(),
                url,
                expires_at: Time::from_unix(4_000_000_000, 0),
            })
        })
    }

    fn consume_confirmation<'a>(
        &'a self,
        r: &'a ConsumeRequest,
    ) -> BoxFuture<'a, Result<ConsumeOutcome, HubError>> {
        Box::pin(async move {
            let mut s = self.st.lock().unwrap();
            s.consumes.push(r.clone());
            if let Some(e) = &s.cons_err {
                return Err(e.clone());
            }
            Ok(s.state.clone())
        })
    }
}

/// confirm_test.go's `lim`.
struct Lim {
    n: AtomicI64,
    max: AtomicI64,
}

impl confirm::Limits for Lim {
    fn allow_confirm(&self, _: &str) -> bool {
        self.n.fetch_add(1, Ordering::SeqCst) < self.max.load(Ordering::SeqCst)
    }
}

fn snap() -> SnapshotSource {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/internal/config/testdata/mcp-gate.json"
    );
    let f = config::parse_gate(&std::fs::read(p).unwrap()).unwrap();
    let sn = Arc::new(Snapshot {
        file: Some(f),
        ..Snapshot::default()
    });
    Arc::new(move || Some(Arc::clone(&sn)))
}

fn args(s: &str) -> canon::CanonArgs {
    canon::arguments(s.as_bytes()).unwrap()
}

/// confirm_test.go `setup`.
fn setup() -> (confirm::Gate, Arc<FakeHub>, Arc<Lim>, Call) {
    let h = Arc::new(FakeHub::default());
    let l = Arc::new(Lim {
        n: AtomicI64::new(0),
        max: AtomicI64::new(10),
    });
    let hh: Arc<dyn confirm::Hub> = h.clone();
    let ll: Arc<dyn confirm::Limits> = l.clone();
    let g = confirm::Gate {
        hub: Some(hh),
        limits: Some(ll),
        snapshot: snap(),
    };
    let c = Call {
        user: "alice".to_string(),
        client: "portcullis-ai-claude".to_string(),
        resource: std::sync::Arc::new(Resource {
            url: "https://gitea.example.com/mcp".to_string(),
            label: "Gitea".to_string(),
            kind: "companion".to_string(),
            ..Resource::default()
        }),
        tool: "delete_repo".to_string(),
        args: args(r#"{"repo":"x","b":1}"#),
        reason: "confirm",
        elicited: None,
    };
    (g, h, l, c)
}

fn text(o: &Outcome) -> String {
    match o.answer.as_ref().map(|a| a.content.as_slice()) {
        Some([Content::Text { text, .. }]) => text.clone(),
        _ => String::new(),
    }
}

fn is_err(o: &Outcome) -> bool {
    o.answer.as_ref().is_some_and(|a| a.is_error)
}

fn ctx() -> server::Ctx {
    server::Ctx::default()
}

fn copy(c: &Call) -> Call {
    Call {
        user: c.user.clone(),
        client: c.client.clone(),
        resource: c.resource.clone(),
        tool: c.tool.clone(),
        args: args(r#"{"repo":"x","b":1}"#),
        reason: c.reason,
        elicited: None,
    }
}

/// confirm_test.go TestConfirmBinding.
#[tokio::test]
async fn confirm_binding() {
    let (g, h, _, c) = setup();
    let digest = confirm::args_digest(&c.args);
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(!out.proceed && is_err(&out), "first: {out:?}");
    assert_eq!(text(&out), format!("This needs your confirmation in your browser: open https://people.example.com/confirm/{CONFIRM_ID}, then ask me to try again."));
    assert_eq!(out.decision, format!("confirm:{CONFIRM_ID}"));
    {
        let s = h.st.lock().unwrap();
        assert_eq!(s.consumes.len(), 1);
        let k = &s.consumes[0];
        assert_eq!(
            (&*k.user, &*k.resource, &*k.tool, &*k.args_sha256),
            (
                "alice",
                "https://gitea.example.com/mcp",
                "delete_repo",
                &*digest
            )
        );
        assert_eq!(s.creates.len(), 1);
        let r = &s.creates[0];
        assert_eq!(
            (
                &*r.user,
                &*r.client,
                &*r.resource,
                &*r.tool,
                &*r.args_sha256,
                &*r.args_preview,
                &*r.reason
            ),
            (
                "alice",
                "portcullis-ai-claude",
                "https://gitea.example.com/mcp",
                "delete_repo",
                &*digest,
                r#"{"b":1,"repo":"x"}"#,
                "confirm"
            )
        );
    }
    // Approved → consumed → proceed.
    h.st.lock().unwrap().state = ConsumeOutcome::Consumed {
        id: CONFIRM_ID.to_string(),
    };
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(out.proceed && out.decision.is_empty(), "consumed: {out:?}");
    assert_eq!(h.st.lock().unwrap().creates.len(), 1);
    // Pending / declined.
    h.st.lock().unwrap().state = ConsumeOutcome::Pending;
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(!out.proceed && is_err(&out));
    assert_eq!(
        text(&out),
        "Still waiting for your confirmation in your browser"
    );
    assert_eq!(out.decision, "deny:pending");
    h.st.lock().unwrap().state = ConsumeOutcome::Declined;
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(!out.proceed);
    assert_eq!(text(&out), "You declined this in your browser");
    assert_eq!(out.decision, "deny:declined");
    // Changed arguments → a different binding.
    h.st.lock().unwrap().state = ConsumeOutcome::None;
    let mut c2 = copy(&c);
    c2.args = args(r#"{"repo":"y","b":1}"#);
    let _ = g.before(&ctx(), c2).await;
    assert_ne!(
        h.st.lock().unwrap().creates.last().unwrap().args_sha256,
        digest
    );
    // The destructive reason is passed on.
    let mut c3 = copy(&c);
    c3.reason = "destructive";
    let _ = g.before(&ctx(), c3).await;
    assert_eq!(
        h.st.lock().unwrap().creates.last().unwrap().reason,
        "destructive"
    );
}

/// confirm_test.go TestConfirmFailClosed (G26). Go's "unknown state" row
/// is hubapi's: an unknown 409 state is `ErrUnavailable` there
/// (tests/hubapi.rs), so it reaches the gate as a consume error. Go's
/// broken-arguments row can't be built: a [`Call`] carries canonical
/// arguments.
#[tokio::test]
async fn confirm_fail_closed() {
    type Mut = fn(&mut HubSt);
    let rows: [(&str, Mut); 6] = [
        ("consume unavailable", |s| {
            s.cons_err = Some(HubError::Unavailable("x".into()))
        }),
        ("create unavailable", |s| {
            s.cr_err = Some(HubError::Unavailable("x".into()))
        }),
        ("foreign url", |s| {
            s.url = "https://evil.example/confirm/x".into()
        }),
        ("hub url", |s| {
            s.url = format!("https://hub.example.com/confirm/{}", s.create_id)
        }),
        ("other id", |s| {
            s.url = "https://people.example.com/confirm/AAAA".into()
        }),
        ("unknown state", |s| {
            s.cons_err = Some(HubError::Unavailable("unknown state".into()))
        }),
    ];
    for (name, m) in rows {
        let (g, h, _, c) = setup();
        m(&mut h.st.lock().unwrap());
        let r = g.before(&ctx(), c).await;
        assert!(r.is_err(), "{name}: {r:?}");
    }
    let (mut g, _, _, c) = setup();
    g.snapshot = Arc::new(|| None);
    assert!(g.before(&ctx(), c).await.is_err(), "no snapshot proceeded");
}

/// confirm_test.go TestConfirmRateLimit.
#[tokio::test]
async fn confirm_rate_limit() {
    let (g, h, l, c) = setup();
    l.max.store(0, Ordering::SeqCst);
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(!out.proceed);
    assert_eq!(
        text(&out),
        "Too many confirmations requested; try again later"
    );
    assert_eq!(out.decision, "rate_limited");
    assert!(h.st.lock().unwrap().creates.is_empty());
    h.st.lock().unwrap().state = ConsumeOutcome::Consumed {
        id: CONFIRM_ID.to_string(),
    };
    assert!(g.before(&ctx(), copy(&c)).await.unwrap().proceed);
    {
        let mut s = h.st.lock().unwrap();
        s.state = ConsumeOutcome::None;
        s.cr_err = Some(HubError::TooMany);
    }
    l.max.store(100, Ordering::SeqCst);
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert_eq!(
        text(&out),
        "Too many confirmations requested; try again later"
    );
    assert_eq!(out.decision, "rate_limited");
    h.st.lock().unwrap().cr_err = Some(HubError::NotAllowed);
    let out = g.before(&ctx(), copy(&c)).await.unwrap();
    assert!(!out.proceed && is_err(&out));
    assert_eq!(out.decision, "deny:population");
}

/// confirm_test.go TestConfirmTooLong.
#[tokio::test]
async fn confirm_too_long() {
    let (g, h, _, mut c) = setup();
    c.args = args(&format!(r#"{{"a":"{}"}}"#, "x".repeat(4090)));
    let out = g.before(&ctx(), c).await.unwrap();
    assert!(!out.proceed && is_err(&out));
    assert_eq!(text(&out), "these arguments are too long to confirm safely");
    assert_eq!(out.decision, "deny:too_long");
    {
        let s = h.st.lock().unwrap();
        assert!(s.creates.is_empty() && s.consumes.is_empty());
    }
    let (g, h, _, mut c) = setup();
    c.args = args(&format!(r#"{{"a":"{}"}}"#, "x".repeat(4096 - 8)));
    g.before(&ctx(), c).await.unwrap();
    let s = h.st.lock().unwrap();
    assert_eq!(s.creates.len(), 1);
    assert_eq!(s.creates[0].args_preview.len(), 4096);
    drop(s);
    assert!(preview(format!(r#"{{"a":"{}"}}"#, "x".repeat(5000)).as_bytes()).is_err());
}

/// confirm_test.go TestConfirmNotConfirmable.
#[tokio::test]
async fn confirm_not_confirmable() {
    for (e, dec) in [
        (HubError::NotConfirmable, "deny:not_confirmable"),
        (HubError::UnknownResource, "deny:off"),
    ] {
        let (g, h, _, c) = setup();
        h.st.lock().unwrap().cr_err = Some(e.clone());
        let out = g.before(&ctx(), c).await.unwrap();
        assert!(!out.proceed && is_err(&out), "{e:?}");
        assert_eq!(text(&out), "Portcullis can't confirm this tool");
        assert_eq!(out.decision, dec);
    }
}

/// confirm_test.go TestConfirmationShape.
#[tokio::test]
async fn confirmation_shape() {
    let (g, _, _, c) = setup();
    let out = g.before(&ctx(), c).await.unwrap();
    assert!(!out.proceed && is_err(&out));
    assert_eq!(text(&out), format!("This needs your confirmation in your browser: open https://people.example.com/confirm/{CONFIRM_ID}, then ask me to try again."));
    let e = out.elicit.expect("no URL elicitation offered");
    assert_eq!(e.mode, "url");
    assert_eq!(
        e.url,
        format!("https://people.example.com/confirm/{CONFIRM_ID}")
    );
    assert_eq!(
        e.message,
        "delete_repo on Gitea needs your confirmation in your browser."
    );
    assert_eq!(e.elicitation_id, CONFIRM_ID);
    assert_eq!(
        format!("{:?}", e.requested_schema),
        format!("{:?}", ElicitParams::default().requested_schema)
    );
    for st in [
        ConsumeOutcome::Pending,
        ConsumeOutcome::Declined,
        ConsumeOutcome::Consumed {
            id: CONFIRM_ID.to_string(),
        },
    ] {
        let (g, h, _, c) = setup();
        h.st.lock().unwrap().state = st.clone();
        let out = g.before(&ctx(), c).await.unwrap();
        assert!(out.elicit.is_none(), "{st:?}");
    }
}

/// confirm_test.go TestConfirmElicitationAnswer.
#[tokio::test]
async fn confirm_elicitation_answer() {
    for action in ["decline", "cancel", "", "weird"] {
        let (g, h, _, mut c) = setup();
        h.st.lock().unwrap().state = ConsumeOutcome::Consumed {
            id: CONFIRM_ID.to_string(),
        };
        c.elicited = Some(ElicitResult {
            action: action.to_string(),
            ..ElicitResult::default()
        });
        let out = g.before(&ctx(), c).await.unwrap();
        assert!(!out.proceed && is_err(&out), "{action:?}");
        assert_eq!(out.decision, "deny:declined");
        assert_eq!(
            text(&out),
            "You cancelled the confirmation; nothing was done"
        );
        let s = h.st.lock().unwrap();
        assert_eq!(s.consumes.len() + s.creates.len(), 0, "{action:?}");
    }
    let (g, h, _, c) = setup();
    h.st.lock().unwrap().state = ConsumeOutcome::Pending;
    let accept = || {
        Some(ElicitResult {
            action: "accept".to_string(),
            ..ElicitResult::default()
        })
    };
    let mut c1 = copy(&c);
    c1.elicited = accept();
    let out = g.before(&ctx(), c1).await.unwrap();
    assert!(!out.proceed);
    assert_eq!(
        text(&out),
        "Still waiting for your confirmation in your browser"
    );
    assert_eq!(h.st.lock().unwrap().consumes.len(), 1);
    h.st.lock().unwrap().state = ConsumeOutcome::Consumed {
        id: CONFIRM_ID.to_string(),
    };
    let mut c2 = copy(&c);
    c2.elicited = accept();
    assert!(g.before(&ctx(), c2).await.unwrap().proceed);
}

/// confirm_test.go TestConsumedConfirmationID.
#[tokio::test]
async fn consumed_confirmation_id() {
    let (g, h, _, c) = setup();
    h.st.lock().unwrap().state = ConsumeOutcome::Consumed {
        id: CONFIRM_ID.to_string(),
    };
    let out = g.before(&ctx(), c).await.unwrap();
    assert!(out.proceed);
    assert_eq!(out.confirmation_id, CONFIRM_ID);
}
