//! bridge.go `callTool`, `screenElicitQuiet`, `deliverConfirmation`:
//! annotations (fetched first if the link has none), the confirmation
//! seam, then the upstream call with every input request the companion
//! makes screened (§15.5): sampling / roots refuse the call, a URL
//! elicitation outside the allowed hosts is declined, the rest goes to the
//! person — passed down to a 2026-07-28 client as input_required, asked of
//! an older client's session by the gate itself.
//!
//! Go ranges over the companion's `InputRequestMap` in Go's random map
//! order; which refusal a round mixing roots and sampling requests gets
//! (and which elicitations are screened before it) is therefore Go's
//! choice per run (D3). Rust goes in key order.

use std::collections::BTreeMap;
use std::sync::Arc;

use gocompat::json::{self, GoMap, Value};

use super::dispatch::CallP;
use super::failure::Fail;
use super::gatestate::{
    binding_of, user_of_bind, Kind, State, CONFIRM_INPUT_KEY, GATE_STATE_PREFIX,
};
use super::identity::lookup_url;
use super::policy::{call_decision, fold, url_elicitation_allowed, Policy};
use super::serve::{lock, Bridge};
use super::upstream::{Link, ELICIT_WAIT};
use super::{is_error_result, rpc_error, Call, Event, MAX_INPUT_REQUESTS, MAX_INPUT_ROUNDS};
use crate::config::Resource;
use crate::mcpsdk::client::{CallToolParams, ClientSession, Ctx as ClientCtx};
use crate::mcpsdk::params;
use crate::mcpsdk::protocol::{
    self, CallToolResult, ElicitParams, ElicitResult, GoAny, InputRequest, InputRequestMap,
    SdkResult,
};
use crate::mcpsdk::server::{
    self, Request, ServerResult, ServerSession, CODE_INTERNAL, META_KEY_CLIENT_CAPABILITIES,
    META_KEY_PROTOCOL_VERSION,
};
use crate::mcpsdk::streamable_client::Keep;

/// I3: the charges of one input round's result. [`Round::next`] lets the
/// previous round's go (it was handled: its answers are in the next
/// request); dropping it hands the last round's to the request's
/// [`Keep`] (that result is the answer, or what is left of it).
struct Round {
    cur: Keep,
    answer: Option<Keep>,
}

impl Round {
    fn next(&mut self) {
        self.cur.release();
    }
}

impl Drop for Round {
    fn drop(&mut self) {
        match &self.answer {
            Some(a) => self.cur.move_to(a),
            None => self.cur.release(),
        }
    }
}

/// `mcp.ProtocolStateless`.
const PROTOCOL_STATELESS: &str = "2026-07-28";
/// `mcp.ProtocolSessionElicitURL`.
const PROTOCOL_SESSION_ELICIT_URL: &str = "2025-11-25";

/// `decline`.
fn decline() -> ElicitResult {
    ElicitResult {
        action: "decline".to_string(),
        ..ElicitResult::default()
    }
}

/// An `InputResponseMap` of elicitation answers as go-sdk's client sends
/// it (`omitempty`: an empty map is left out).
fn encode_answers(m: BTreeMap<String, ElicitResult>) -> Option<Vec<u8>> {
    if m.is_empty() {
        return None;
    }
    Some(json::marshal_no_html(&GoMap(Some(m))))
}

/// `ServerRequest.ProtocolVersion()`: the request's `_meta` first, then
/// the session's initialize params.
fn request_version(req: &Request) -> String {
    let raw = req.params.as_deref().map(Vec::as_slice);
    if let Some(m) = server::extract_request_meta(raw) {
        if let Some(GoAny(Value::String(s))) = m.get(META_KEY_PROTOCOL_VERSION) {
            return s.clone();
        }
    }
    req.session
        .initialize_params()
        .map(|p| p.protocol_version)
        .unwrap_or_default()
}

/// `ServerRequest.ClientCapabilities().Elicitation.URL != nil`.
fn request_elicit_url(req: &Request) -> bool {
    let raw = req.params.as_deref().map(Vec::as_slice);
    if let Some(m) = server::extract_request_meta(raw) {
        if let Some(c) = m
            .get(META_KEY_CLIENT_CAPABILITIES)
            .filter(|c| !c.0.is_null())
        {
            // `decodeMetaValue`: remarshal into clientCapabilitiesV2.
            let mut cc = params::ClientCapabilities::default();
            if protocol::sdk_unmarshal(&json::marshal(&c.0), &mut cc).is_ok() {
                return cc.elicitation.is_some_and(|e| e.url.is_some());
            }
        }
    }
    req.session
        .initialize_params()
        .filter(|p| p.has_capabilities)
        .and_then(|p| p.elicitation)
        .is_some_and(|(_, url)| url)
}

/// `mcp.InputRequired(reqs, state)`: the result built through JSON, as
/// the gate's helper does.
fn input_required(key: &str, el: &ElicitParams, state: &str) -> Option<CallToolResult> {
    let mut m = BTreeMap::new();
    let mut p = ElicitParams::default();
    // A deep copy of the params (no Clone: GoAny), through their encoding.
    protocol::sdk_unmarshal(&json::marshal_no_html(el), &mut p).ok()?;
    m.insert(key.to_string(), InputRequest::Elicit(p));
    let mut body = BTreeMap::new();
    body.insert("resultType", json::marshal_no_html("input_required"));
    body.insert(
        "inputRequests",
        json::marshal_no_html(&InputRequestMap(Some(m))),
    );
    let mut b = Vec::from(&b"{"[..]);
    b.extend_from_slice(b"\"resultType\":");
    b.extend_from_slice(body.get("resultType")?);
    b.extend_from_slice(b",\"inputRequests\":");
    b.extend_from_slice(body.get("inputRequests")?);
    if !state.is_empty() {
        b.extend_from_slice(b",\"requestState\":");
        b.extend_from_slice(&json::marshal_no_html(state));
    }
    b.push(b'}');
    let r = CallToolResult::decode(&b).ok()?;
    let n = r.input_requests.requests().count();
    (r.needs_input() && n == 1 && r.request_state == state).then_some(r)
}

impl Bridge {
    /// `screenElicitQuiet`: screenElicit without logging (already logged).
    fn screen_elicit_quiet(&self, url: &str, p: &ElicitParams) -> bool {
        match p.inferred_mode() {
            "form" => p.url.is_empty(),
            "url" => {
                let Some(sn) = self.snapshot() else {
                    return false;
                };
                if sn.err.is_some() {
                    return false;
                }
                let Some(f) = sn.file.as_ref() else {
                    return false;
                };
                lookup_url(&sn, url).is_some_and(|res| {
                    url_elicitation_allowed(res.hosts.as_slice(), &f.file().main_domain, &p.url)
                })
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_tool(
        &self,
        cctx: &ClientCtx,
        ctx: &server::Ctx,
        ev: &mut Event,
        req: &Request,
        r: &Arc<Resource>,
        l: &Link,
        cs: &ClientSession,
        mut p: CallP,
        ss: &Arc<ServerSession>,
    ) -> Result<ServerResult, Fail> {
        let bind = binding_of(&ev.user, &r.url, &p.name, &p.args);
        // The gate's own request state: never forwarded, nor are the input
        // responses that answer the gate.
        let mut elicited: Option<ElicitResult> = None;
        let mut continued = false;
        if p.request_state.starts_with(GATE_STATE_PREFIX) {
            let st = self.0.states.take(&p.request_state, &bind, self.now());
            let mut inputs = std::mem::take(&mut p.input_responses);
            p.request_state = String::new();
            match st {
                Some(st) if st.kind == Kind::Confirm => {
                    // No answer is no confirmation.
                    elicited =
                        Some(
                            inputs
                                .remove(CONFIRM_INPUT_KEY)
                                .unwrap_or_else(|| ElicitResult {
                                    action: "cancel".to_string(),
                                    ..ElicitResult::default()
                                }),
                        );
                }
                Some(st) => {
                    p.request_state = st.upstream;
                    p.input_responses = inputs;
                    continued = true;
                    ev.confirmation = st.confirmation;
                    self.log(&format!(
                        "mcp-gate: {} tool {} user={}: continues the call that consumed confirmation {}",
                        r.url,
                        gocompat::strconv::quote(&p.name),
                        gocompat::strconv::quote(&ev.user),
                        ev.confirmation
                    ));
                }
                None => {}
            }
        }
        let pol = Policy::of(r);
        let mut d = call_decision(&pol, &p.name, &p.args, None);
        if !d.confirm {
            let ann = l.annotation(cctx, cs, &p.name).await.map_err(Fail::Ann)?;
            d = call_decision(&pol, &p.name, &p.args, ann.as_ref());
            if d.reason == "destructive" {
                let mut k = r.url.as_bytes().to_vec();
                k.push(0);
                k.extend_from_slice(&fold(&p.name));
                if lock(&self.0.warned).insert(k) {
                    self.log(&format!(
                        "mcp-gate: template warning: {} tool {} is annotated destructiveHint but no confirm pattern matches it; it needs a confirmation",
                        r.url,
                        gocompat::strconv::quote(&p.name)
                    ));
                }
            }
        }
        let (mut confirm, reason) = (d.confirm, d.reason);
        // This call consumed a confirmation (or continues one that did).
        let mut confirmed = false;
        if confirm && continued {
            confirm = false;
            confirmed = true;
        }
        if confirm {
            let Some(c) = self.0.cfg.confirm.clone() else {
                ev.decision = "deny:confirm_unavailable".to_string();
                ev.upstream_status = 0;
                return Ok(ServerResult::CallTool(is_error_result(
                    "This needs your confirmation in your browser, which this Portcullis can't ask for yet; nothing was done.",
                )));
            };
            // C2: the confirmation's Hub requests are this call's, under its
            // claim (confirm.rs `under`).
            let out = crate::drain::scope(
                cctx.claim().cloned(),
                c.before(
                    ctx,
                    Call {
                        user: ev.user.clone(),
                        client: ev.client.clone(),
                        resource: Arc::clone(r),
                        tool: p.name.clone(),
                        args: p.args.clone(),
                        reason,
                        elicited,
                    },
                ),
            )
            .await;
            let Ok(out) = out else {
                ev.decision = "deny:hub_unavailable".to_string();
                ev.upstream_status = 0;
                return Ok(ServerResult::CallTool(is_error_result(
                    "can't check this right now; try again",
                )));
            };
            if !out.proceed {
                ev.decision = if out.decision.is_empty() {
                    "confirm".to_string()
                } else {
                    out.decision
                };
                ev.upstream_status = 0;
                let answer = out.answer.unwrap_or_else(|| {
                    is_error_result("This needs your confirmation in your browser.")
                });
                return Ok(ServerResult::CallTool(
                    self.deliver_confirmation(ctx, req, ss, &bind, out.elicit, answer)
                        .await,
                ));
            }
            confirmed = true;
            ev.confirmation = out.confirmation_id;
        }
        // One copy of the canonical bytes per round's params (round 5).
        let mut params = CallToolParams {
            name: p.name.clone(),
            arguments: Some(p.args.bytes().to_vec()),
            input_responses: encode_answers(std::mem::take(&mut p.input_responses)),
            request_state: std::mem::take(&mut p.request_state),
            ..CallToolParams::default()
        };
        // Sessionless 2026-07-28: input goes down as input_required.
        let new_client = ss.id().is_empty();
        // I3: each round's result is charged on its own; a round that
        // asks for input is let go once the next round starts, and only
        // the result that leaves this function (the answer) is kept until
        // the answer is written.
        let mut round = Round {
            cur: Keep::default(),
            answer: cctx.keep().cloned(),
        };
        for _ in 0..MAX_INPUT_ROUNDS {
            round.next();
            let rctx = cctx.clone().with_keep(round.cur.clone());
            let mut res = cs.call_tool(&rctx, &params).await.map_err(Fail::Client)?;
            drop(rctx);
            // R12 (deny-only): a result go-sdk's server would label
            // input_required whose own resultType says otherwise.
            if res.mislabelled_input() {
                ev.decision = "deny:input".to_string();
                return Err(Fail::Rpc(rpc_error(
                    CODE_INTERNAL,
                    &format!(
                        "{} asked for input here, which Portcullis doesn't pass on",
                        r.label
                    ),
                )));
            }
            if !res.needs_input() {
                return Ok(ServerResult::CallTool(res));
            }
            let n = res.input_requests.requests().count();
            if n == 0 {
                return Err(Fail::Rpc(rpc_error(
                    CODE_INTERNAL,
                    &format!("{} is busy; try again", r.label),
                )));
            }
            if n > MAX_INPUT_REQUESTS {
                ev.decision = "deny:too_many_inputs".to_string();
                return Ok(ServerResult::CallTool(is_error_result(&format!(
                    "{} asked for more than {} answers at once; Portcullis refused the request",
                    r.label, MAX_INPUT_REQUESTS
                ))));
            }
            let mut declined = false;
            for (_, ir) in res.input_requests.requests() {
                match ir {
                    InputRequest::Elicit(x) => {
                        if !l.screen_elicit(x) {
                            declined = true;
                        }
                    }
                    InputRequest::Roots(_) => {
                        ev.decision = "deny:roots".to_string();
                        return Ok(ServerResult::CallTool(is_error_result(&format!(
                            "{} asked to see your files; Portcullis doesn't allow that",
                            r.label
                        ))));
                    }
                    InputRequest::Sampling(_) => {
                        ev.decision = "deny:sampling".to_string();
                        return Ok(ServerResult::CallTool(is_error_result(&format!(
                            "{} asked to use your AI model; Portcullis doesn't allow that",
                            r.label
                        ))));
                    }
                }
            }
            if new_client && !declined {
                if !confirmed {
                    // The person's client answers and retries.
                    return Ok(ServerResult::CallTool(res));
                }
                // A confirmed call continues on the gate's own single-use
                // state, which holds the companion's: the retry isn't
                // confirmed again, and can't be replayed.
                let st = State::new(
                    Kind::Continue,
                    &ev.user,
                    &bind,
                    &res.request_state,
                    &ev.confirmation,
                );
                let Ok(tok) = self.0.states.put(st, self.now()) else {
                    return Err(Fail::Rpc(rpc_error(
                        CODE_INTERNAL,
                        "Portcullis is busy; try again",
                    )));
                };
                res.request_state = tok;
                return Ok(ServerResult::CallTool(res));
            }
            let mut answers = BTreeMap::new();
            for (id, ir) in res.input_requests.requests() {
                let InputRequest::Elicit(ep) = ir else {
                    continue;
                };
                if declined && new_client {
                    // A sessionless round is declined whole.
                    answers.insert(id.clone(), decline());
                    continue;
                }
                if !self.screen_elicit_quiet(&r.url, ep) {
                    answers.insert(id.clone(), decline());
                    continue;
                }
                // Each wait is bounded (final review M6): a client that
                // never answers declines.
                let er = ss.elicit(ctx, ep, ELICIT_WAIT).await;
                answers.insert(id.clone(), er.unwrap_or_else(|_| decline()));
            }
            params = CallToolParams {
                name: p.name.clone(),
                arguments: params.arguments.take(),
                input_responses: encode_answers(answers),
                request_state: res.request_state.clone(),
                ..CallToolParams::default()
            };
        }
        Err(Fail::Rpc(rpc_error(
            CODE_INTERNAL,
            &format!("{} asked for input too many times", r.label),
        )))
    }

    /// `deliverConfirmation`: a 2026-07-28 client that declared
    /// elicitation.url gets an input_required result with the page's
    /// URL-mode elicitation and the gate's single-use state; a 2025-11-25
    /// session that declared it gets an elicitation/create request, then
    /// the text; everyone else the text only. Never form mode.
    pub(crate) async fn deliver_confirmation(
        &self,
        ctx: &server::Ctx,
        req: &Request,
        ss: &Arc<ServerSession>,
        bind: &str,
        el: Option<ElicitParams>,
        answer: CallToolResult,
    ) -> CallToolResult {
        let Some(el) = el else {
            return answer;
        };
        if el.mode != "url" || el.url.is_empty() || !el.requested_schema.0.is_null() {
            return answer;
        }
        if !request_elicit_url(req) {
            return answer;
        }
        let sessionless = ss.id().is_empty();
        let v = request_version(req);
        if v == PROTOCOL_STATELESS && sessionless {
            let st = State::new(Kind::Confirm, user_of_bind(bind), bind, "", "");
            let Ok(tok) = self.0.states.put(st, self.now()) else {
                return answer;
            };
            return match input_required(CONFIRM_INPUT_KEY, &el, &tok) {
                Some(res) => res,
                None => {
                    let _ = self.0.states.take(&tok, bind, self.now());
                    answer
                }
            };
        }
        if v == PROTOCOL_SESSION_ELICIT_URL && !sessionless {
            // Whatever the person answers, the call isn't made now: the
            // text follows, and the retry consumes the approved
            // confirmation.
            let _ = ss.elicit(ctx, &el, ELICIT_WAIT).await;
        }
        answer
    }
}
