#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 19 fix round 2 (I-B): a source guard for the single send
//! invariant (src/drain.rs `at`). Every upstream round trip of the gate is
//! one of the reviewed `RoundTrip` impls below, and each send point still
//! calls the invariant. A new transport, or a send point that stops
//! deciding, fails here until it is reviewed; tests/shutdown.rs holds the
//! behaviour (each of its mutations shown failing in the fix round's
//! report).

use std::path::{Path, PathBuf};

/// The reviewed `impl RoundTrip for` sites: (file, type).
const ROUND_TRIPS: &[(&str, &str)] = &[
    // The send point of the companions' requests (Commit).
    ("src/drain.rs", "DrainRt"),
    // The send point of the people requests to the Hub (Commit).
    ("src/portcullis.rs", "PeopleRt"),
    // Begin, before the identity (so before any mint), over DrainRt.
    ("src/bridge/identity.rs", "IdentityTransport"),
    // The HTTP client itself: only ever below one of the above.
    ("src/mcpsdk/streamable_client.rs", "goclient::Client"),
];

/// Each send point's call of the invariant (whitespace removed).
const SEND_POINTS: &[(&str, &str)] = &[
    ("src/drain.rs", "matchat_send(Some(&drain),req.method){"),
    (
        "src/portcullis.rs",
        "matchcrate::drain::at_send(drain.as_deref(),out.method){",
    ),
    (
        "src/bridge/identity.rs",
        "self.gate.begin_rt(req.method).await?;",
    ),
    ("src/bridge/identity.rs", "matchself.begin(){"),
    (
        "src/confirm.rs",
        "crate::drain::at_send(None,\"POST\")!=crate::drain::At::Send",
    ),
    ("src/server.rs", "d.claim(r2.ctx.clone()).send()"),
    ("src/server.rs", "d.stream(req.ctx.clone());"),
    (
        "src/bridge/serve.rs",
        "base=Arc::new(crate::drain::DrainRt{",
    ),
    ("src/bridge/serve.rs", ".with_drain(cfg.drain.clone())"),
    // via_hub ignores its claim's result: Hub::serve's biased select on
    // the request's context is what sends nothing once it is cancelled.
    ("src/portcullis.rs", "biased;()=inbound.client_gone()=>"),
    // Task 17W: a stalled answer cuts its request's claims; what Go's
    // cancel path would send then goes through a watching claim (the
    // call's notifications/cancelled) or isn't answered at all (a
    // companion's in-band request relayed to the person).
    ("src/drain.rs", "ifc.is_cut(){returnAt::Refuse;}"),
    (
        "src/mcpsdk/client.rs",
        ".with_claim(ctx.claim().map(crate::drain::Claim::watch))",
    ),
    (
        "src/mcpsdk/client.rs",
        "letanswer=!matches!(&res,Err(e)ife.is_unanswered());",
    ),
    (
        "src/bridge/upstream.rs",
        ".ok_or_else(server::RpcError::unanswered)",
    ),
    // Task 17W fix 1 (C-1): the request's claim exists before its
    // in-flight entry, is armed only where it was made before, and an
    // unarmed claim never sends; a relayed request whose own write
    // stalled is never answered, whatever the claim.
    (
        "src/bridge/forward.rs",
        "letclaim=self.claim_pending(&ctx.cancel,&ev.request_id);let_leave=l.enter(ctx,&ev.client,&ev.request_id,claim.as_ref());",
    ),
    ("src/bridge/forward.rs", "ifletSome(c)=&claim{c.arm();}"),
    (
        "src/drain.rs",
        "ifself.0.drain.stopping()||!self.0.armed.load(Ordering::SeqCst){",
    ),
    ("src/bridge/upstream.rs", "Asked::WriteTimedOut=>None,"),
    (
        "src/bridge/upstream.rs",
        "Err(f)iff.write_timed_out=>Asked::WriteTimedOut,",
    ),
    (
        "src/mcpsdk/streamable_server.rs",
        "letres=ifw.write_timed_out(){Ack::Stalled}",
    ),
    ("src/server.rs", "a2.write_timeout(rid);d2.cut(rid);"),
];

/// R-1: every HTTP client the gate builds, (file, construction, count).
/// A new client (so a new way to send outside the reviewed round trips)
/// fails until it is reviewed.
const CLIENT_SITES: &[(&str, &str, usize)] = &[
    // The Hub API (credentials, confirmations): its callers decide
    // (MintGate, confirm::under).
    ("src/hubapi.rs", "goclient::Client::new(", 1),
    // The Hub proxy and the people transport (PeopleRt).
    ("src/portcullis.rs", "goclient::Client::new(", 1),
    // The companions' base round trip (default_base), under DrainRt.
    ("src/bridge/serve.rs", "HttpClient::new(", 1),
    ("src/bridge/serve.rs", "Client::new(ClientConfig", 1),
    // The JWKS fetch (read-only, Keycloak; outside the drain: PORTING C2).
    ("src/authz/keyset.rs", "Client::new(ClientConfig", 1),
    // `mcp-gate healthcheck` (its own process, the gate's /healthz).
    ("src/cli.rs", "Client::new(ClientConfig", 1),
    // #[cfg(test)] only.
    (
        "src/mcpsdk/streamable_client.rs",
        "goclient::Client::new(",
        1,
    ),
];

/// R-1: the direct sends on those clients, (file, call): each exactly
/// once, and no other `http.` / `client.` send in src/.
const DIRECT_SENDS: &[(&str, &str)] = &[
    ("src/hubapi.rs", "self.http.send(req,Some(dl))"),
    (
        "src/portcullis.rs",
        "self.http.send_method(method,out,Some(dl))",
    ),
    ("src/portcullis.rs", "http.send(out,deadline)"),
    ("src/authz/keyset.rs", "self.client.send(req,deadline)"),
    ("src/cli.rs", "client.send(req,Some(deadline))"),
];

/// R-1: hubapi's requests to the Hub, each decided by its caller.
/// Every `async fn` of hubapi.rs, whatever its visibility (Task 17W fix
/// 1, M-2): the one send (`post`) and its three reviewed callers.
const HUBAPI_METHODS: &[&str] = &["post", "credentials", "create_confirmation", "consume"];

/// The reviewed callers' uses of `post` (M-2).
const HUBAPI_POSTS: usize = 3;

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn every_round_trip_is_reviewed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rs_files(&root.join("src"), &mut files);
    let mut found = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = squeeze(&std::fs::read_to_string(&f).unwrap());
        for (i, _) in src.match_indices("RoundTripfor") {
            let rest = src.get(i + "RoundTripfor".len()..).unwrap();
            let ty: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            found.push((rel.clone(), ty));
        }
    }
    found.sort();
    let mut want: Vec<(String, String)> = ROUND_TRIPS
        .iter()
        .map(|(f, t)| ((*f).to_string(), (*t).to_string()))
        .collect();
    want.sort();
    assert_eq!(
        found, want,
        "a RoundTrip impl outside the reviewed send points (C2: decide it with drain::at)"
    );
}

/// Every src/ file, relative to the crate, with its text squeezed.
fn sources() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rs_files(&root.join("src"), &mut files);
    files
        .into_iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (rel, squeeze(&std::fs::read_to_string(&f).unwrap()))
        })
        .collect()
}

#[test]
fn every_http_client_is_reviewed() {
    let mut found = Vec::new();
    for (rel, src) in sources() {
        for needle in [
            "goclient::Client::new(",
            "HttpClient::new(",
            "Client::new(ClientConfig",
        ] {
            let n = src.matches(needle).count();
            if n > 0 {
                found.push((rel.clone(), needle.to_string(), n));
            }
        }
    }
    found.sort();
    let mut want: Vec<(String, String, usize)> = CLIENT_SITES
        .iter()
        .map(|(f, n, c)| ((*f).to_string(), (*n).to_string(), *c))
        .collect();
    want.sort();
    assert_eq!(
        found, want,
        "an HTTP client outside the reviewed sites (C2: its sends need a drain::at decision)"
    );
}

/// The call starting at `i` up to its closing parenthesis.
fn call_at(src: &str, i: usize) -> String {
    let rest = src.get(i..).unwrap();
    let open = rest.find('(').unwrap();
    let mut depth = 0usize;
    for (k, c) in rest.char_indices().skip(open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return rest.get(..=k).unwrap().to_string();
                }
            }
            _ => {}
        }
    }
    rest.to_string()
}

#[test]
fn every_direct_send_is_reviewed() {
    let mut found = Vec::new();
    for (rel, src) in sources() {
        for recv in ["http", "client"] {
            for m in [".send(", ".send_method("] {
                let needle = format!("{recv}{m}");
                for (i, _) in src.match_indices(&needle) {
                    // The receiver is the whole identifier (not `xhttp`).
                    let before = src.get(..i).unwrap().chars().last();
                    if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        continue;
                    }
                    let start = if src.get(..i).unwrap().ends_with("self.") {
                        i - "self.".len()
                    } else {
                        i
                    };
                    found.push((rel.clone(), call_at(&src, start)));
                }
            }
        }
    }
    found.sort();
    let mut want: Vec<(String, String)> = DIRECT_SENDS
        .iter()
        .map(|(f, c)| ((*f).to_string(), (*c).to_string()))
        .collect();
    want.sort();
    assert_eq!(found, want, "a direct HTTP send outside the reviewed ones");
}

#[test]
fn hubapi_methods_are_reviewed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = squeeze(&std::fs::read_to_string(root.join("src/hubapi.rs")).unwrap());
    let found: Vec<String> = src
        .match_indices("asyncfn")
        .map(|(i, _)| {
            src.get(i + "asyncfn".len()..)
                .unwrap()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        })
        .collect();
    assert_eq!(
        found, HUBAPI_METHODS,
        "a hubapi request to the Hub outside the reviewed ones (its callers decide it with drain::at)"
    );
    assert_eq!(
        src.matches(".http.").count(),
        1,
        "hubapi's client used outside its one send"
    );
    assert_eq!(
        src.matches("self.post(").count(),
        HUBAPI_POSTS,
        "a hubapi send through `post` outside the reviewed callers"
    );
    // No other way to name it (a stored fn pointer, `Self::post`).
    assert_eq!(
        src.matches("post(").count() - src.matches("asyncfnpost(").count(),
        HUBAPI_POSTS,
        "`post` named outside `self.post(`"
    );
}

#[test]
fn every_send_point_decides() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for (f, needle) in SEND_POINTS {
        let src = squeeze(&std::fs::read_to_string(root.join(f)).unwrap());
        assert_eq!(
            src.matches(needle).count(),
            1,
            "{f}: the send point `{needle}` is gone or doubled"
        );
    }
}
