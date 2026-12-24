//! `class Handler(BaseHTTPRequestHandler)` (group-gate.py ~3934–4595):
//! the decision for one request on the gate port.
//!
//! Every Python method is a Rust method of the same name (leading `_`
//! dropped): `_deny` → `deny`, `do_GET` → `do_get`, … Each returns the
//! `Decision` where Python writes the answer. Where Python raises an
//! uncaught exception (`Crash`, `PageError`, `ClaimsOverflow`, a
//! `stepup_url` ValueError, a header value `send_header` can't encode),
//! the method returns `Err(Raised)` at that point and `decide` answers
//! `Decision::Internal` (R8) — never an allow. Metrics and log lines are
//! written in Python's order as the request goes.

use crate::attributes::AttributesLoader;
use crate::certs::{
    bound_cert_method, cert_serials_from_info, format_serial, forwarded_leaf, header, leaf_method,
    leaf_user, CaFiles, CaPaths, Crash, Revocation, RevokedFile, CERT_INFO_HEADER,
};
use crate::config::Config;
use crate::crl::CrlCache;
use crate::decision::{latin1_encode, unsupported_method_body, Decision, GateRequest};
use crate::hosts::{
    build_group_map, is_deny_user, normalize_host, valid_hostname, ANY_SIGNED_IN, DENY_GROUP,
};
use crate::impersonation::{
    impersonation_claims, ClaimsOverflow, ImpSession, ImpersonationLoader, IMPERSONATION_HEADERS,
};
use crate::metrics::Metrics;
use crate::opened_log::{log_field, LogSink, OpenedEntry, OpenedLog, VpnFields};
use crate::pages::{
    app_name, html_escape, portal_csp, render_banner, render_certificate_page, render_deny_page,
    render_ended_page, render_needs_page, render_portal, render_signed_out_page,
    render_signin_unavailable_page, render_signout_page, render_stepup_page, render_vpn_page,
    signed_out_csp, signin_csp, signout_csp, PageError, SIGNIN_UNAVAILABLE_PATH,
};
use crate::paths::{normalize_path_candidates, path_rules_for, required_path_groups, signin_path};
use crate::policy::{load_portal_apps, HostKind, Policy, PolicyLoader, PolicyState};
use crate::policy_error::PolicyError;
use crate::public_guard::{log_uri, public_config_for, public_guard_check, PublicConfig};
use crate::pyfmt::{py_repr_list, py_repr_opt, py_repr_str, py_repr_value};
use crate::pyipaddress::ipv4_to_string;
use crate::pyjson::{PyMap, PyValue};
use crate::pyunicode::{py_lower, py_strip};
use crate::pyurl::urlsplit;
use crate::rules::{
    amr_strings, choose_stepup, held_cert_methods, rule_satisfied, session_methods, Method,
    MethodSet, Rule, CERT_METHODS, PASSKEY_KINDS,
};
use crate::session::{
    decode_jwt_payload, header_values, identity_headers, log_session_id, return_path,
    session_username, signed_out_url, signout_refusal, stepup_url, ClaimsUnreadable,
    NotStepupMethod, SIGNED_OUT_PATH, SIGNOUT_GUARD_PATH, USERNAME_HEADER,
};
use crate::vpn::{
    client_address, VpnDevice, VpnGate, VpnLoader, VPN_AUTH_PATH, VPN_PORTAL_PATH,
    VPN_PUBLIC_GUARD_PATH, VPN_REQUIRED_TEXT,
};
use hyper::header::{HeaderName, HeaderValue};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Python raised here: the request is answered with R8's 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised;

impl From<Crash> for Raised {
    fn from(_: Crash) -> Raised {
        Raised
    }
}
impl From<PageError> for Raised {
    fn from(_: PageError) -> Raised {
        Raised
    }
}
impl From<ClaimsOverflow> for Raised {
    fn from(_: ClaimsOverflow) -> Raised {
        Raised
    }
}
impl From<NotStepupMethod> for Raised {
    fn from(_: NotStepupMethod) -> Raised {
        Raised
    }
}

type Answer = Result<Decision, Raised>;
/// `True` (answered: the decision) / `False` (go on) of Python's checks.
type Answered = Result<Option<Decision>, Raised>;

/// The module-level state group-gate.py keeps in globals: configuration,
/// caches, metrics, the opened log. Shared by every request.
pub struct State {
    pub cfg: Config,
    pub metrics: Metrics,
    /// Where `print(..., flush=True)` goes (one whole line per call).
    pub log: LogSink,
    pub policy: PolicyLoader,
    pub attributes: AttributesLoader,
    pub vpn_gate: VpnGate,
    pub vpn_loader: VpnLoader,
    pub impersonation: ImpersonationLoader,
    pub cas: CaFiles,
    pub ca_paths: CaPaths,
    pub revoked_file: RevokedFile,
    /// CRL_CACHE (None: no list configured).
    pub crl: Option<Arc<CrlCache>>,
    pub opened: OpenedLog,
    /// SIGNIN_CSP, SIGNOUT_CSP, PORTAL_CSP, SIGNED_OUT_CSP (computed once).
    pub signin_csp: String,
    pub signout_csp: String,
    pub portal_csp: String,
    pub signed_out_csp: String,
}

impl State {
    /// The import-time globals of group-gate.py for `cfg`: the CRL cache
    /// from the configured lists (its refresh loop is the server's), the
    /// opened log started (`generation` = a log port is set). Err: the CRL
    /// order state can't be used (`crl_from`) — no state without it, so no
    /// caller can start with an order the state file didn't produce.
    pub fn new(cfg: Config, metrics: Metrics, log: LogSink) -> Result<State, String> {
        let crl = State::crl_from(&cfg, &log)?;
        Ok(State::with_crl(cfg, metrics, log, crl))
    }

    /// `CRL_CACHE` for `cfg` (built at import in Python: its state-file
    /// WARNING comes before the listening line). Err: Python dies at import
    /// or this gate can't hold the state file — refuse to start.
    pub fn crl_from(cfg: &Config, log: &LogSink) -> Result<Option<Arc<CrlCache>>, String> {
        CrlCache::from_config(
            &cfg.crl_urls,
            cfg.crl_refresh_seconds,
            &cfg.delta_crl_urls,
            &cfg.crl_state_file,
            &mut |l| (log)(l),
        )
        .map(|c| c.map(Arc::new))
    }

    /// `State::new` with the CRL cache already built (`crl_from`).
    pub fn with_crl(
        cfg: Config,
        metrics: Metrics,
        log: LogSink,
        crl: Option<Arc<CrlCache>>,
    ) -> State {
        let opened = OpenedLog::start(
            &cfg.opened_dir,
            cfg.opened_gid,
            cfg.opened_prune_days_number(),
            !cfg.log_port.is_empty(),
            metrics.clone(),
            log.clone(),
        );
        State {
            policy: PolicyLoader::new(&cfg.policy_file, &cfg.domain),
            attributes: AttributesLoader::new(&cfg.attributes_file),
            vpn_gate: VpnGate::new(&cfg.domain, cfg.vpn_mode, cfg.vpn_public_enrol),
            vpn_loader: VpnLoader::new(&cfg.vpn_file),
            impersonation: ImpersonationLoader::new(&cfg.impersonation_file),
            cas: CaFiles::new(),
            ca_paths: CaPaths {
                yubikey: cfg.yubikey_ca_file.clone(),
                browser: cfg.browser_ca_file.clone(),
            },
            revoked_file: RevokedFile::new(&cfg.revoked_file),
            crl,
            opened,
            signin_csp: signin_csp(),
            signout_csp: signout_csp(&cfg.domain),
            portal_csp: portal_csp(&cfg.domain),
            signed_out_csp: signed_out_csp(),
            cfg,
            metrics,
            log,
        }
    }

    fn print(&self, line: String) {
        (self.log)(line);
    }

    fn revocation(&self) -> Revocation<'_> {
        Revocation {
            cas: &self.cas,
            paths: &self.ca_paths,
            revoked_file: &self.revoked_file,
            crl: self.crl.as_deref(),
        }
    }

    /// `METRICS.render()` with the CRL / revoked-file gauges.
    pub fn render_metrics(&self) -> String {
        self.metrics
            .render(&crate::crl::gauges(self.crl.as_deref(), &self.revoked_file))
    }
}

/// `http.server`'s request path: a target starting with `//` is collapsed
/// to one `/` (`parse_request`), then `urlsplit(self.path).path`.
pub fn gate_path(target: &str) -> Result<String, Raised> {
    let collapsed;
    let target = if target.starts_with("//") {
        collapsed = format!("/{}", target.trim_start_matches('/'));
        collapsed.as_str()
    } else {
        target
    };
    urlsplit(target).map(|u| u.path).map_err(|_| Raised)
}

/// The `_endpoint` label a request to `gate_path` runs under (R8's log
/// line when it panics).
pub fn endpoint_for(gate_path: &str) -> &'static str {
    match gate_path {
        "/portal" | VPN_PORTAL_PATH => "portal",
        "/public-guard" | VPN_PUBLIC_GUARD_PATH => "public_guard",
        "/vpn-required" => "vpn_required",
        SIGNIN_UNAVAILABLE_PATH => "signin_unavailable",
        SIGNOUT_GUARD_PATH => "signout_guard",
        SIGNED_OUT_PATH => "signed_out",
        _ => "gate",
    }
}

/// The answer to `req` at time `now` (Unix seconds): `do_GET` for a GET,
/// `send_error(501)` for any other method (Handler has no other `do_*`).
/// Never panics on input it is built for; the server still wraps it in
/// `catch_unwind` (R8).
pub fn decide(req: &GateRequest, st: &State, now: f64) -> Decision {
    if req.method != "GET" {
        let body = if req.method == "HEAD" {
            Vec::new()
        } else {
            unsupported_method_body(&req.method).into_bytes()
        };
        return Decision::Plain {
            status: 501,
            content_type: "text/html;charset=utf-8".to_string(),
            body,
        };
    }
    let mut h = Handler::new(req, st, now);
    match h.do_get() {
        Ok(d) => match header_check(d) {
            Some(d) => d,
            None => Decision::Internal {
                endpoint: h.endpoint,
            },
        },
        Err(Raised) => Decision::Internal {
            endpoint: h.endpoint,
        },
    }
}

/// `send_header` encodes each value as latin-1 and raises past U+00FF:
/// such a decision is a 500, never sent. A header the server can't send
/// either (a name that isn't a token, a value byte below 0x20 other than
/// TAB, or DEL: hyper's `HeaderName` / `HeaderValue` refuse it) is the same
/// 500, decided here so `answer()` counts and logs it like R8 (source
/// review M1) instead of `to_response` swapping in a silent 500.
pub fn header_check(d: Decision) -> Option<Decision> {
    let sendable = |k: &str, v: &str| {
        let name = latin1_encode(k).is_some_and(|b| HeaderName::from_bytes(&b).is_ok());
        let value = latin1_encode(v).is_some_and(|b| HeaderValue::from_bytes(&b).is_ok());
        name && value
    };
    let ok = |hs: &[(String, String)]| hs.iter().all(|(k, v)| sendable(k, v));
    match &d {
        Decision::Allow { headers } | Decision::Page { headers, .. } if !ok(headers) => None,
        Decision::Plain { content_type, .. } if !sendable("Content-Type", content_type) => None,
        _ => Some(d),
    }
}

/// One request's handler (Python's per-request attributes).
pub struct Handler<'a> {
    st: &'a State,
    /// `self.headers` (values latin-1 decoded, duplicates kept).
    headers: Vec<(String, String)>,
    path: &'a str,
    now: f64,
    endpoint: &'static str,
    have: MethodSet,
    claims: PyMap,
    imp: Option<ImpSession>,
    banner: String,
    vpn: Option<VpnDevice>,
}

fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

fn addr_text(addr: Option<u32>) -> String {
    addr.map_or_else(|| "None".to_string(), ipv4_to_string)
}

/// `str(set_up)` of a set of method ids (None / `set()` / `{'a', 'b'}`;
/// Python's set order is its hash order, here the canonical one).
fn set_repr(set_up: Option<MethodSet>) -> String {
    match set_up {
        None => "None".to_string(),
        Some(s) if s.is_empty() => "set()".to_string(),
        Some(s) => format!(
            "{{{}}}",
            s.ids()
                .iter()
                .map(|m| py_repr_str(m))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn groups_of(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(py_strip)
        .filter(|g| !g.is_empty())
        .map(str::to_string)
        .collect()
}

fn sorted_repr(set: &BTreeSet<String>) -> String {
    py_repr_list(&set.iter().map(String::as_str).collect::<Vec<_>>())
}

impl<'a> Handler<'a> {
    pub fn new(req: &'a GateRequest, st: &'a State, now: f64) -> Handler<'a> {
        Handler {
            st,
            headers: req.decoded_headers(),
            path: &req.path,
            now,
            endpoint: "gate",
            have: MethodSet::default(),
            claims: PyMap::default(),
            imp: None,
            banner: String::new(),
            vpn: None,
        }
    }

    /// `print(...)` for the earlier modules' log callbacks.
    fn out(&self) -> impl FnMut(String) + 'a {
        let st = self.st;
        move |l| st.print(l)
    }

    /// `self.headers.get(name, "")`.
    fn hdr(&self, name: &str) -> &str {
        header(&self.headers, name)
    }

    fn inc(&self, name: &str, labels: &[(&str, &str)]) {
        self.st.metrics.inc(name, labels);
    }

    fn domain(&self) -> &str {
        &self.st.cfg.domain
    }

    /// `_deny(title, body_html, log, reason, extra_headers)`.
    fn deny(
        &self,
        title: &str,
        body_html: &str,
        log: &str,
        reason: &str,
        extra: &[(&str, &str)],
    ) -> Decision {
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", self.endpoint), ("result", "deny")],
        );
        self.inc("group_gate_denials_total", &[("reason", reason)]);
        // Plan 10a Task 5: the sign-in pages' CSP (`form-action 'none'`:
        // a deny page has no form; Stop in the banner is a link).
        let mut headers = vec![
            (
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            (
                "Content-Security-Policy".to_string(),
                self.st.signin_csp.clone(),
            ),
        ];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let body = render_deny_page(title, body_html, &self.banner, self.domain(), reason);
        self.st.print(format!("group-gate: {log}"));
        Decision::Page {
            status: 403,
            headers,
            body,
        }
    }

    /// `_allow(groups_header, username, host)`.
    fn allow(&self, groups_header: Option<&str>, username: &str, host: &str) -> Answer {
        // Rust only (Task 8 ruling): an attributes file this gate can't
        // read the way Python does denies every signed-in request.
        let attrs = if username.is_empty() {
            Vec::new()
        } else {
            let got = self
                .st
                .attributes
                .user_attribute_headers(username, host, &mut self.out());
            match got {
                Ok(a) => a,
                Err(_) => {
                    return Ok(self.deny(
                        "Access Denied",
                        "<p>The user attributes can't be read, so access is denied. \
                         Ask an administrator to check the Hub.</p>",
                        &format!(
                            "DENIED user={username} host={host} reason=user attributes unreadable \
                             (every signed-in request is denied)"
                        ),
                        "attributes_unreadable",
                        &[],
                    ))
                }
            }
        };
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", self.endpoint), ("result", "allow")],
        );
        let mut headers = identity_headers(&self.headers, groups_header, groups_header.is_some());
        for (name, value) in attrs {
            // value.encode("utf-8").decode("latin-1")
            headers.push((name, crate::decision::latin1_decode(value.as_bytes())));
        }
        if let Some(rec) = &self.imp {
            headers.push((IMPERSONATION_HEADERS[0].to_string(), rec.admin.clone()));
            headers.push((IMPERSONATION_HEADERS[1].to_string(), rec.id.clone()));
        }
        Ok(Decision::Allow { headers })
    }

    /// `_deny_policy(user, host, reason)`.
    fn deny_policy(&self, user: &str, host: &str, reason: &str) -> Decision {
        self.inc("group_gate_policy_load_errors_total", &[]);
        self.deny(
            "Access Denied",
            "<p>The access policy for this app is misconfigured, so access is denied. \
             Ask an administrator to fix it in the Hub.</p>",
            &format!("DENIED user={user} host={host} reason=malformed policy: {reason}"),
            "policy_error",
            &[],
        )
    }

    /// `_signin_answer(body, reason, log, stepup_url_value)`.
    fn signin_answer(
        &self,
        body: String,
        reason: &str,
        log: &str,
        stepup_url_value: &str,
    ) -> Decision {
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", self.endpoint), ("result", reason)],
        );
        self.inc("group_gate_stepups_total", &[("reason", reason)]);
        let mut headers = vec![
            (
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            ("Cache-Control".to_string(), "no-store".to_string()),
            (
                "Content-Security-Policy".to_string(),
                self.st.signin_csp.clone(),
            ),
        ];
        if !stepup_url_value.is_empty() {
            headers.push(("X-Stepup-URL".to_string(), stepup_url_value.to_string()));
        }
        self.st.print(format!("group-gate: {log}"));
        Decision::Page {
            status: 403,
            headers,
            body,
        }
    }

    /// Rust only (Task 10 ruling): the access token's claims are JSON this
    /// gate can't hold (Python may read them): deny.
    fn deny_claims_unreadable(&self, username: &str, host: &str) -> Decision {
        self.deny(
            "Access Denied",
            "<p>Your sign-in can't be read. Sign in again.</p>",
            &format!("DENIED user={username} host={host} reason=access token claims unreadable"),
            "claims_unreadable",
            &[],
        )
    }

    /// The token's claims (X-Forwarded-Access-Token only).
    fn token_claims(&self) -> Result<PyMap, ClaimsUnreadable> {
        decode_jwt_payload(self.hdr("X-Forwarded-Access-Token"))
    }

    /// `_impersonation(username, host)`: Ok(None) = not impersonated or
    /// live (`self.imp` / `self.banner` set), Ok(Some) = answered.
    fn impersonation(&mut self, username: &str, host: &str) -> Answered {
        self.imp = None;
        self.banner = String::new();
        let claims = match self.token_claims() {
            Ok(c) => c,
            Err(ClaimsUnreadable) => return Ok(Some(self.deny_claims_unreadable(username, host))),
        };
        let (present, imp) = impersonation_claims(&claims)?;
        if !present {
            return Ok(None);
        }
        let now = self.now;
        let mut rec = None;
        let mut why = "malformed act / pc_imp claims";
        if let Some(imp) = &imp {
            why = "not live";
            if claims.get("preferred_username") == Some(&PyValue::String(username.to_string())) {
                rec = self
                    .st
                    .impersonation
                    .live_impersonation(imp, username, now, &mut self.out());
            }
        }
        let banner = rec
            .as_ref()
            .map(|r| render_banner(r, now, self.domain()))
            .unwrap_or_default();
        let Some(rec) = rec.filter(|_| !banner.is_empty()) else {
            let body = render_ended_page(username, self.domain());
            self.inc(
                "group_gate_requests_total",
                &[("endpoint", self.endpoint), ("result", "deny")],
            );
            self.inc(
                "group_gate_denials_total",
                &[("reason", "impersonation_ended")],
            );
            let (id, admin) = imp
                .as_ref()
                .map_or(("-", "-"), |i| (i.id.as_str(), i.admin.as_str()));
            self.st.print(format!(
                "group-gate: DENIED user={username} host={host} imp={id} act={admin} \
                 reason=impersonation_ended ({why})"
            ));
            return Ok(Some(Decision::Page {
                status: 403,
                headers: vec![
                    (
                        "Content-Type".to_string(),
                        "text/html; charset=utf-8".to_string(),
                    ),
                    ("Cache-Control".to_string(), "no-store".to_string()),
                    (
                        "Content-Security-Policy".to_string(),
                        self.st.signin_csp.clone(),
                    ),
                ],
                body,
            }));
        };
        self.imp = Some(rec);
        self.banner = banner;
        Ok(None)
    }

    /// `app_name(host)` (portal-apps.json read per call, like Python).
    fn app_name(&self, host: &str) -> Result<String, PageError> {
        let (apps, _) = load_portal_apps(&self.st.cfg.portal_file)?;
        app_name(apps.as_deref(), host)
    }

    /// `_signin_check(doc, host, kind, username, cert_ok, raw_uri, rec)`.
    #[allow(clippy::too_many_arguments)]
    fn signin_check(
        &mut self,
        doc: &Policy,
        host: &str,
        kind: HostKind,
        username: &str,
        cert_ok: bool,
        raw_uri: &str,
        rec: Option<&ImpSession>,
    ) -> Answered {
        let signin_rule;
        let rule: &Rule = if signin_path(self.domain(), host, raw_uri, rec.is_some()) {
            let on = doc.methods();
            if on.is_empty() {
                return Ok(Some(self.deny_policy(
                    username,
                    host,
                    "no sign-in method is switched on",
                )));
            }
            signin_rule = Rule::Any(on.iter().map(Rule::Method).collect());
            &signin_rule
        } else {
            match doc.rule_for_host(host) {
                Some(r) => r,
                None => {
                    return Ok(Some(self.deny_policy(
                        username,
                        host,
                        "no sign-in template for this host",
                    )))
                }
            }
        };
        let claims = match self.token_claims() {
            Ok(c) => c,
            Err(ClaimsUnreadable) => return Ok(Some(self.deny_claims_unreadable(username, host))),
        };
        let amr_raw = match claims.get("amr") {
            Some(v @ PyValue::Array(_)) => v.clone(),
            _ => PyValue::Array(Vec::new()),
        };
        let amr = amr_strings(&amr_raw);
        let mut out = self.out();
        let leaf = forwarded_leaf(&self.headers)?;
        let cert_cn = leaf_user(leaf.as_ref())?;
        let kind_of_cert = leaf_method(leaf.as_ref(), &self.st.cas, &self.st.ca_paths, &mut out);
        let mut bound = MethodSet::default();
        let cert_user = rec.map_or(username, |r| r.admin.as_str());
        let token_user = claims.get("preferred_username");
        if cert_ok
            && kind_of_cert.is_some()
            && token_user == Some(&PyValue::String(username.to_string()))
            && bound_cert_method(
                leaf.as_ref(),
                cert_user,
                self.now,
                &self.st.revocation(),
                &mut out,
            )? == kind_of_cert
        {
            if let Some(m) = kind_of_cert {
                bound = MethodSet::single(m);
            }
        }
        let enabled = doc.methods();
        let have = session_methods(&amr, enabled, bound);
        if rule_satisfied(rule, have) {
            self.have = have;
            self.claims = claims;
            return Ok(None);
        }
        let app = self.app_name(host)?;
        let what = format!(
            "user={username} host={host} amr={} have={}",
            py_repr_value(&amr_raw),
            py_repr_list(&have.ids())
        );
        let kind_text = py_repr_opt_method(kind_of_cert);
        let cn_repr = py_repr_opt(cert_cn.as_deref());
        if let Some(rec) = rec {
            let body = render_needs_page(
                &app,
                have,
                rule,
                None,
                false,
                self.domain(),
                Some(rec),
                self.now,
            );
            let log = format!(
                "NEEDS-STRONGER {what} imp={} act={} cert_kind={kind_text} cert_cn={cn_repr}",
                rec.id, rec.admin
            );
            return Ok(Some(self.signin_answer(body, "needs_stronger", &log, "")));
        }
        let held = held_cert_methods(&amr);
        let unbound: Vec<Method> = CERT_METHODS
            .into_iter()
            .filter(|&m| held.contains(m) && enabled.contains(m) && !bound.contains(m))
            .collect();
        let mut ask = unbound
            .iter()
            .copied()
            .find(|&m| rule_satisfied(rule, have.union(MethodSet::single(m))));
        if ask.is_none() && !unbound.is_empty() {
            let all: MethodSet = unbound.iter().copied().collect();
            if rule_satisfied(rule, have.union(all)) {
                ask = unbound.first().copied();
            }
        }
        if let Some(ask) = ask {
            let body = render_certificate_page(&app, ask.id(), "", self.domain())?;
            let token_repr = token_user.map_or_else(|| "None".to_string(), py_repr_value);
            let crl_ready = self
                .st
                .revocation()
                .crl_ready(ask, self.now, &mut self.out());
            let log = format!(
                "PRESENT-CERTIFICATE {what} method={} cert_kind={kind_text} cert_cn={cn_repr} \
                 token_user={token_repr} cert_ok={} crl_ready={}",
                ask.id(),
                py_bool(cert_ok),
                py_bool(crl_ready)
            );
            return Ok(Some(self.signin_answer(
                body,
                "present_certificate",
                &log,
                "",
            )));
        }
        let inv = amr.iter().any(|a| a == "inv");
        let set_up = if inv {
            None
        } else {
            doc.people(&py_lower(username))
        };
        if let Some(method) = choose_stepup(rule, have, set_up, held) {
            let path = return_path(raw_uri, self.hdr("X-Forwarded-Method"));
            let url = stepup_url(self.domain(), host, &method, kind == HostKind::Extra, path)?;
            let after_setup =
                inv && (method == "passkey" || PASSKEY_KINDS.iter().any(|k| k.id() == method));
            let body = render_stepup_page(&app, &method, &url, "", after_setup, self.domain())?;
            let log = format!("STEPUP {what} pc_method={method}");
            return Ok(Some(self.signin_answer(body, "stepup", &log, &url)));
        }
        let body = render_needs_page(
            &app,
            have,
            rule,
            set_up,
            doc.add_stronger(),
            self.domain(),
            None,
            self.now,
        );
        let log = format!("NEEDS-STRONGER {what} set_up={}", set_repr(set_up));
        Ok(Some(self.signin_answer(body, "needs_stronger", &log, "")))
    }

    /// `_vpn_answer(reason, text, log)`.
    fn vpn_answer(&self, reason: &str, text: &str, log: &str) -> Decision {
        let body = render_vpn_page(text, self.domain());
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", self.endpoint), ("result", "deny")],
        );
        self.inc("group_gate_denials_total", &[("reason", reason)]);
        self.st.print(format!("group-gate: {log}"));
        Decision::Page {
            status: 403,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    "Content-Security-Policy".to_string(),
                    self.st.signin_csp.clone(),
                ),
            ],
            body,
        }
    }

    /// `_vpn_gate(policy_doc, host, kind, raw_uri, username, vpn_path)`:
    /// Some = denied (`self.vpn` = the bound device otherwise).
    fn vpn_gate(
        &mut self,
        doc: &Policy,
        host: &str,
        kind: HostKind,
        raw_uri: &str,
        username: Option<&str>,
        vpn_path: bool,
    ) -> Option<Decision> {
        self.vpn = None;
        let addr = client_address(&self.headers);
        let mut out = self.out();
        let needed = self
            .st
            .vpn_gate
            .vpn_required(doc, host, Some(kind), raw_uri, &mut out)
            .is_some();
        let vdoc = if needed && vpn_path {
            self.st
                .vpn_loader
                .load_vpn_file(self.now, &self.st.cfg.vpn_reserved, &mut out)
        } else {
            None
        };
        let b = self.st.vpn_gate.vpn_binding(
            doc,
            vdoc.as_deref(),
            host,
            Some(kind),
            raw_uri,
            addr,
            username,
            self.now,
            vpn_path,
            &mut out,
        );
        if let Some(reason) = b.reason {
            let log = format!(
                "DENIED user={} host={host} addr={} vpn_path={} reason={reason}",
                username.filter(|u| !u.is_empty()).unwrap_or("-"),
                addr_text(addr),
                py_bool(vpn_path)
            );
            return Some(self.vpn_answer(reason, b.text, &log));
        }
        self.vpn = b.device;
        None
    }

    /// `_page(status, body, csp, extra)`.
    fn page(&self, status: u16, body: String, csp: &str, extra: &[(&str, &str)]) -> Decision {
        let mut headers = vec![
            (
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            ),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("Content-Security-Policy".to_string(), csp.to_string()),
        ];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        Decision::Page {
            status,
            headers,
            body,
        }
    }

    /// `_signout_guard()`.
    fn signout_guard(&self) -> Decision {
        let method = self.hdr("X-Forwarded-Method").to_uppercase();
        let raw_uri = self.hdr("X-Forwarded-Uri");
        let origin = || {
            let o = self.hdr("Origin");
            py_repr_str(&log_field(if o.is_empty() { "-" } else { o }, 80))
        };
        match signout_refusal(&method, raw_uri, &self.headers, self.domain()) {
            None => {
                self.inc(
                    "group_gate_requests_total",
                    &[("endpoint", "signout_guard"), ("result", "allow")],
                );
                let site = self.hdr("Sec-Fetch-Site");
                let site = py_repr_str(&log_field(if site.is_empty() { "-" } else { site }, 16));
                self.st.print(format!(
                    "group-gate: SIGNOUT allowed site={site} origin={}",
                    origin()
                ));
                Decision::Allow {
                    headers: vec![(
                        "X-Auth-Request-Redirect".to_string(),
                        signed_out_url(self.domain()),
                    )],
                }
            }
            Some(why) => {
                self.inc(
                    "group_gate_requests_total",
                    &[("endpoint", "signout_guard"), ("result", "deny")],
                );
                if method == "GET" || method == "HEAD" {
                    return self.page(
                        405,
                        render_signout_page(self.domain(), false),
                        &self.st.signout_csp,
                        &[("Allow", "POST")],
                    );
                }
                self.inc("group_gate_denials_total", &[("reason", "signout_refused")]);
                let d = self.page(
                    403,
                    render_signout_page(self.domain(), true),
                    &self.st.signout_csp,
                    &[],
                );
                self.st.print(format!(
                    "group-gate: DENIED sign-out reason={why} origin={}",
                    origin()
                ));
                d
            }
        }
    }

    /// `_vpn_required_page()`.
    fn vpn_required_page(&self) -> Decision {
        let body = render_vpn_page(VPN_REQUIRED_TEXT, self.domain());
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", "vpn_required"), ("result", "deny")],
        );
        Decision::Page {
            status: 403,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    "Content-Security-Policy".to_string(),
                    self.st.signin_csp.clone(),
                ),
            ],
            body,
        }
    }

    /// `_record_opened(username, host)`: never fails the request.
    fn record_opened(&self, username: &str, host: &str) {
        let session = log_session_id(&self.claims, username);
        if session.is_empty() || self.st.opened.seen(&session, host) {
            return;
        }
        let app = match self.app_name(host) {
            Ok(a) => a,
            Err(e) => {
                self.inc("group_gate_opened_log_failures_total", &[]);
                // Python: `({type(e).__name__}: {e})`.
                let apps = load_portal_apps(&self.st.cfg.portal_file)
                    .ok()
                    .and_then(|(apps, _)| apps);
                let text = crate::pages::app_name_failure(apps.as_deref())
                    .unwrap_or_else(|| e.to_string());
                self.st
                    .print(format!("group-gate: opened log failed ({text})"));
                return;
            }
        };
        self.st.opened.record(&OpenedEntry {
            user: py_lower(username),
            session,
            host: host.to_string(),
            app,
            methods: self.have,
            ip: self.hdr("X-Real-Ip").to_string(),
            ua: self.hdr("User-Agent").to_string(),
            act: self
                .imp
                .as_ref()
                .map(|r| r.admin.clone())
                .unwrap_or_default(),
            now: None,
            vpn: self.vpn.as_ref().map(|d| VpnFields {
                provider: d.provider.clone(),
                device: d.device_id.clone(),
            }),
        });
    }

    /// `_request_cert_serials()`.
    fn request_cert_serials(&self) -> Result<Vec<crate::x509::Serial>, Raised> {
        let mut serials = cert_serials_from_info(self.hdr(CERT_INFO_HEADER))?;
        if let Some(leaf) = forwarded_leaf(&self.headers)? {
            if !serials.contains(leaf.serial_number()) {
                serials.push(leaf.serial_number().clone());
            }
        }
        Ok(serials)
    }

    /// `_cert_ok(cert_serials)`.
    fn cert_ok(&self, serials: &[crate::x509::Serial]) -> bool {
        match self.st.revocation().revoked_serials() {
            Err(_) => false,
            Ok(revoked) => !serials.is_empty() && !serials.iter().any(|s| revoked.contains(s)),
        }
    }

    /// Rust only (user rulings, Task 14 completion round): Python reads the
    /// FIRST of several X-Auth-Request-Preferred-Username headers and may
    /// allow with it, and takes a username that isn't UTF-8 as its latin-1
    /// text; Rust denies both. The values are latin-1 decoded, so encoding
    /// them back gives the bytes on the wire.
    fn username_problem(&self) -> Option<String> {
        let values = header_values(&self.headers, USERNAME_HEADER);
        if values.len() > 1 {
            return Some(format!("more than one {USERNAME_HEADER}"));
        }
        let not_utf8 = values
            .first()
            .is_some_and(|v| latin1_encode(v).is_none_or(|b| std::str::from_utf8(&b).is_err()));
        not_utf8.then(|| format!("{USERNAME_HEADER} is not UTF-8"))
    }

    fn deny_username_problem(&self, host: &str, problem: &str) -> Decision {
        self.deny(
            "Access Denied",
            "<p>Not signed in.</p>",
            &format!("DENIED host={host} reason={problem}"),
            "unauthenticated",
            &[],
        )
    }

    /// `_portal(vpn_path)`.
    fn portal(&mut self, vpn_path: bool) -> Answer {
        let user = session_username(&self.headers).to_string();
        let mut groups = groups_of(self.hdr("X-Auth-Request-Groups"));
        let domain = self.domain().to_string();
        if user.is_empty() {
            return Ok(self.deny(
                "Access Denied",
                "<p>Not signed in.</p>",
                "DENIED portal reason=no username",
                "no_user",
                &[],
            ));
        }
        if let Some(problem) = self.username_problem() {
            return Ok(self.deny_username_problem(&domain, &problem));
        }
        if is_deny_user(&self.st.cfg.deny_users, &user) {
            return Ok(self.deny(
                "Access Denied",
                "<p>This account is a service account and cannot sign in.</p>",
                &format!("DENIED portal user={user} reason=service account"),
                "service_account",
                &[],
            ));
        }
        if let Some(d) = self.impersonation(&user, &domain)? {
            return Ok(d);
        }
        let rec = self.imp.clone();
        let serials = self.request_cert_serials()?;
        // DOMAIN_OK always holds: Config refuses to start otherwise.
        let state = self.st.policy.load();
        let doc = match state.policy() {
            Ok(d) => d,
            Err(e) => return Ok(self.deny_policy(&user, &domain, &e.to_string())),
        };
        if let Some(d) = self.vpn_gate(doc, &domain, HostKind::Core, "/", Some(&user), vpn_path) {
            return Ok(d);
        }
        let cert_ok = !serials.is_empty() && self.cert_ok(&serials);
        if let Some(d) = self.signin_check(
            doc,
            &domain,
            HostKind::Core,
            &user,
            cert_ok,
            "",
            rec.as_ref(),
        )? {
            return Ok(d);
        }
        match doc.expired_groups(&user, self.now) {
            Ok(expired) => groups.retain(|g| !expired.contains(g)),
            Err(e) => return Ok(self.deny_policy(&user, &domain, &e.to_string())),
        }
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", "portal"), ("result", "allow")],
        );
        self.record_opened(&user, &domain);
        let (apps, domains) = load_portal_apps(&self.st.cfg.portal_file)?;
        let body = render_portal(
            &user,
            &groups,
            apps.as_deref(),
            &domain,
            &domains,
            &self.banner,
            self.imp.is_some(),
        )?;
        Ok(Decision::Page {
            status: 200,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    "Content-Security-Policy".to_string(),
                    self.st.portal_csp.clone(),
                ),
            ],
            body,
        })
    }

    /// `doc["vpn"]["hosts"].get(host)` … `public_links is not True` (the
    /// M3 ruling's check); the text Python's `except` would log.
    fn public_links_reason(doc: &Policy, host: &str) -> Option<String> {
        let hosts = match doc.doc().get("vpn").and_then(|v| v.get("hosts")) {
            Some(PyValue::Object(m)) => m,
            _ => return Some("vpn check failed (KeyError)".to_string()),
        };
        match hosts.get(host) {
            None => None,
            Some(PyValue::Object(entry)) => match entry.get("public_links") {
                Some(PyValue::Bool(true)) => None,
                _ => Some("VPN: public links aren't published for this VPN-only host".to_string()),
            },
            Some(_) => Some("vpn check failed (AttributeError)".to_string()),
        }
    }

    /// `_public_guard(vpn_path)`.
    fn public_guard(&mut self, vpn_path: bool) -> Decision {
        let raw_host = self.hdr("X-Forwarded-Host").to_string();
        let host = normalize_host(&raw_host);
        let raw_uri = self.hdr("X-Forwarded-Uri").to_string();
        let mut cfg: Option<PublicConfig> = None;
        let state = self.st.policy.load();
        let reason: Option<String> = match state.policy() {
            Err(e) => Some(format!("policy: {e}")),
            Ok(doc) => match doc.host_kind(&host) {
                Some(kind @ (HostKind::Main | HostKind::Extra)) => {
                    let mut reason = public_guard_check(doc, &host, &self.headers, &raw_uri);
                    if reason.is_none() && !vpn_path {
                        reason = Self::public_links_reason(doc, &host);
                    }
                    if reason.is_none() && vpn_path {
                        let mut out = self.out();
                        let need = self
                            .st
                            .vpn_gate
                            .vpn_required(doc, &host, Some(kind), &raw_uri, &mut out)
                            .is_some();
                        let vdoc = if need {
                            self.st.vpn_loader.load_vpn_file(
                                self.now,
                                &self.st.cfg.vpn_reserved,
                                &mut out,
                            )
                        } else {
                            None
                        };
                        let b = self.st.vpn_gate.vpn_binding(
                            doc,
                            vdoc.as_deref(),
                            &host,
                            Some(kind),
                            &raw_uri,
                            client_address(&self.headers),
                            None,
                            self.now,
                            vpn_path,
                            &mut out,
                        );
                        if let Some(vr) = b.reason {
                            reason = Some(format!("VPN: {vr}"));
                        }
                    }
                    cfg = public_config_for(doc, &host).ok().flatten();
                    reason
                }
                Some(HostKind::Core) => Some("core host".to_string()),
                None => Some("host not served by Portcullis".to_string()),
            },
        };
        if let Some(reason) = reason.filter(|r| !r.is_empty()) {
            return self.deny(
                "Access Denied",
                "<p>This public link can't be opened with these request details. If you are \
                 signed in to the app in this browser, open the link in a private window.</p>",
                &format!(
                    "DENIED public host={} uri={} reason={reason}",
                    py_repr_str(&raw_host),
                    py_repr_str(&log_uri(&raw_uri, cfg.as_ref()))
                ),
                "public_guard",
                &[],
            );
        }
        self.inc(
            "group_gate_requests_total",
            &[("endpoint", self.endpoint), ("result", "allow")],
        );
        Decision::Allow {
            headers: Vec::new(),
        }
    }

    /// `do_GET()`.
    pub fn do_get(&mut self) -> Answer {
        self.have = MethodSet::default();
        self.claims = PyMap::default();
        self.imp = None;
        self.banner = String::new();
        self.vpn = None;
        let gate_path = gate_path(self.path)?;
        let gate_path = gate_path.as_str();
        if gate_path == "/metrics" {
            return Ok(Decision::Plain {
                status: 200,
                content_type: "text/plain; version=0.0.4; charset=utf-8".to_string(),
                body: self.st.render_metrics().into_bytes(),
            });
        }
        if gate_path == "/healthz" {
            return Ok(Decision::Plain {
                status: 200,
                content_type: "text/plain".to_string(),
                body: b"ok\n".to_vec(),
            });
        }
        if gate_path == "/portal" || gate_path == VPN_PORTAL_PATH {
            self.endpoint = "portal";
            return self.portal(gate_path == VPN_PORTAL_PATH);
        }
        if gate_path == "/public-guard" || gate_path == VPN_PUBLIC_GUARD_PATH {
            self.endpoint = "public_guard";
            return Ok(self.public_guard(gate_path == VPN_PUBLIC_GUARD_PATH));
        }
        if gate_path == "/vpn-required" {
            return Ok(self.vpn_required_page());
        }
        if gate_path == SIGNIN_UNAVAILABLE_PATH {
            self.inc(
                "group_gate_requests_total",
                &[("endpoint", "signin_unavailable"), ("result", "deny")],
            );
            return Ok(self.page(
                200,
                render_signin_unavailable_page(self.domain()),
                &self.st.signin_csp,
                &[("Retry-After", "60")],
            ));
        }
        if gate_path == SIGNOUT_GUARD_PATH {
            return Ok(self.signout_guard());
        }
        if gate_path == SIGNED_OUT_PATH {
            self.inc(
                "group_gate_requests_total",
                &[("endpoint", "signed_out"), ("result", "allow")],
            );
            return Ok(self.page(
                200,
                render_signed_out_page(self.domain()),
                &self.st.signed_out_csp,
                &[],
            ));
        }
        self.endpoint = "gate";
        let vpn_path = gate_path == VPN_AUTH_PATH;
        self.gate(vpn_path)
    }

    /// The rest of `do_GET` (every other path: the full checks).
    fn gate(&mut self, vpn_path: bool) -> Answer {
        let raw_host = self.hdr("X-Forwarded-Host").to_string();
        let host = normalize_host(&raw_host);
        let username = session_username(&self.headers).to_string();
        let user = if username.is_empty() {
            "unknown".to_string()
        } else {
            username.clone()
        };
        let e_user = html_escape(&user);

        // DOMAIN_OK always holds (Config refuses to start otherwise).
        if !valid_hostname(&host) {
            return Ok(self.deny(
                "Access Denied",
                "<p>Unrecognised host.</p>",
                &format!(
                    "DENIED user={user} host={} reason=not a valid hostname",
                    py_repr_str(&raw_host)
                ),
                "host",
                &[],
            ));
        }
        let e_host = html_escape(&host);

        let groups_raw = self.hdr("X-Auth-Request-Groups").to_string();
        let mut groups = groups_of(&groups_raw);
        if groups.contains(DENY_GROUP) {
            return Ok(self.deny(
                "Access Denied",
                "<p>Your account carries a reserved group name. Ask an administrator to remove it.</p>",
                &format!("DENIED user={user} host={host} reason=user claims reserved group {}", py_repr_str(DENY_GROUP)),
                "reserved_group",
                &[],
            ));
        }

        // --- Client-cert revocation (before anything else) ---
        let cert_info = self.hdr(CERT_INFO_HEADER).to_string();
        let cert_serials = self.request_cert_serials()?;
        if !cert_info.is_empty() || !cert_serials.is_empty() {
            if cert_serials.is_empty() {
                self.st.print(format!(
                    "group-gate: WARNING {CERT_INFO_HEADER} has no SerialNumber — revocation \
                     cannot be checked (enable info.serialNumber in client-headers@file)"
                ));
            } else {
                let revoked =
                    match self.st.revocation().revoked_serials() {
                        Ok(r) => r,
                        Err(e) => return Ok(self.deny(
                            "Access Denied",
                            "<p>The certificate revocation list is unavailable, so certificates \
                             cannot be accepted right now.</p>",
                            &format!(
                                "DENIED user={user} host={host} reason=revocation list error: {e}"
                            ),
                            "revocation_unavailable",
                            &[],
                        )),
                    };
                if let Some(hit) = cert_serials.iter().find(|s| revoked.contains(*s)) {
                    return Ok(self.deny(
                        "Access Denied",
                        "<p>Your certificate has been <b>revoked</b>. Remove it from this browser \
                         (or use another YubiKey) and sign in another way.</p>",
                        &format!(
                            "DENIED user={user} host={host} reason=revoked client cert serial={}",
                            format_serial(hit)
                        ),
                        "revoked_cert",
                        &[],
                    ));
                }
            }
        }

        // --- Identity ---
        if username.is_empty() {
            return Ok(self.deny(
                "Access Denied",
                "<p>Not signed in.</p>",
                &format!("DENIED host={host} reason=no {USERNAME_HEADER} (router without portcullis-auth@docker?)"),
                "unauthenticated",
                &[],
            ));
        }
        if let Some(problem) = self.username_problem() {
            return Ok(self.deny_username_problem(&host, &problem));
        }
        if is_deny_user(&self.st.cfg.deny_users, &username) {
            return Ok(self.deny(
                "Access Denied",
                "<p>This account is a service account and cannot sign in.</p>",
                &format!("DENIED user={user} host={host} reason=service account"),
                "service_account",
                &[],
            ));
        }

        // --- Impersonation ---
        if let Some(d) = self.impersonation(&username, &host)? {
            return Ok(d);
        }
        let imp_rec = self.imp.clone();

        // --- Per-request policy reload ---
        let state = self.st.policy.load();
        let loaded = self.load_request_policy(&state, &host, &username);
        let (doc, kind, gate, path_rules, expired) = match loaded {
            Ok(x) => x,
            Err(e) => return Ok(self.deny_policy(&user, &host, &e.to_string())),
        };
        let Some(kind) = kind else {
            return Ok(self.deny(
                "Access Denied",
                "<p>Unrecognised host.</p>",
                &format!(
                    "DENIED user={user} host={} reason=host not served by Portcullis (domain={}, extra_domains={})",
                    py_repr_str(&raw_host),
                    py_repr_str(self.domain()),
                    py_repr_list(&doc.extra_domains().iter().map(String::as_str).collect::<Vec<_>>())
                ),
                "host",
                &[],
            ));
        };

        // --- VPN binding ---
        let raw_uri = self.hdr("X-Forwarded-Uri").to_string();
        if let Some(d) = self.vpn_gate(doc, &host, kind, &raw_uri, Some(&username), vpn_path) {
            return Ok(d);
        }

        // --- Temporary memberships ---
        let mut groups_header: Option<String> = None;
        if groups.iter().any(|g| expired.contains(g)) {
            groups.retain(|g| !expired.contains(g));
            groups_header = Some(
                groups_raw
                    .split(',')
                    .map(py_strip)
                    .filter(|g| !g.is_empty() && groups.contains(*g))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            self.st.print(format!(
                "group-gate: user={user} expired memberships ignored: {} (token headers withheld)",
                sorted_repr(&expired)
            ));
        }

        // --- Group check ---
        let required_group = gate.get(&host).map(String::as_str);
        if required_group == Some(DENY_GROUP) {
            return Ok(self.deny(
                "Access Denied",
                &format!(
                    "<p>The configuration of <b>{e_host}</b> is unavailable, so access is denied. \
                     Ask an administrator to check the app in the Hub.</p>"
                ),
                &format!("DENIED user={user} host={host} reason=app configuration unavailable ({DENY_GROUP})"),
                "app_unavailable",
                &[],
            ));
        }
        match required_group {
            Some(ANY_SIGNED_IN) => {}
            None | Some("") => self.st.print(format!(
                "group-gate: ALLOW-UNMAPPED user={user} host={host} (no group mapping for {})",
                py_repr_str(&host)
            )),
            Some(need) if !groups.contains(need) => {
                return Ok(self.deny(
                    "Access Denied",
                    &format!(
                        "<p>User <b>{e_user}</b> is not authorized to access <b>{e_host}</b>.</p>\
                         <p>Required group: <code>{}</code></p>",
                        html_escape(need)
                    ),
                    &format!(
                        "DENIED user={user} host={host} need={need} have={}",
                        sorted_repr(&groups)
                    ),
                    "group",
                    &[],
                ));
            }
            Some(_) => {}
        }

        // --- Path groups ---
        if !path_rules.is_empty() {
            let candidates = match normalize_path_candidates(&raw_uri) {
                Ok(c) => c,
                Err(e) => {
                    return Ok(self.deny(
                        "Access Denied",
                        "<p>The request path is not acceptable.</p>",
                        &format!(
                            "DENIED user={user} host={host} uri={} reason=path: {e}",
                            py_repr_str(&log_uri(&raw_uri, None))
                        ),
                        "path_invalid",
                        &[],
                    ))
                }
            };
            for need in required_path_groups(&path_rules, &candidates) {
                if need == DENY_GROUP || !groups.contains(&need) {
                    let first = candidates.first().map(String::as_str).unwrap_or_default();
                    return Ok(self.deny(
                        "Access Denied",
                        &format!(
                            "<p>User <b>{e_user}</b> is not authorized to access this part of <b>{e_host}</b>.</p>\
                             <p>Required group: <code>{}</code></p>",
                            html_escape(&need)
                        ),
                        &format!(
                            "DENIED user={user} host={host} path={} need={need} have={}",
                            py_repr_str(&log_uri(first, None)),
                            sorted_repr(&groups)
                        ),
                        "path_group",
                        &[],
                    ));
                }
            }
        }

        // --- Sign-in template ---
        if let Some(d) = self.signin_check(
            doc,
            &host,
            kind,
            &username,
            !cert_serials.is_empty(),
            &raw_uri,
            imp_rec.as_ref(),
        )? {
            return Ok(d);
        }

        let d = self.allow(groups_header.as_deref(), &username, &host)?;
        if matches!(d, Decision::Allow { .. }) {
            self.record_opened(&username, &host);
        }
        Ok(d)
    }

    /// do_GET's `try:` block: load_policy_file, host_kind, build_group_map,
    /// path_rules_for, expired_groups (each may raise PolicyError).
    #[allow(clippy::type_complexity)]
    fn load_request_policy<'p>(
        &self,
        state: &'p PolicyState,
        host: &str,
        username: &str,
    ) -> Result<
        (
            &'p Policy,
            Option<HostKind>,
            BTreeMap<String, String>,
            Vec<(String, String)>,
            BTreeSet<String>,
        ),
        PolicyError,
    > {
        let doc = state.policy().map_err(Clone::clone)?;
        let kind = doc.host_kind(host);
        let mut out = self.out();
        let gate = build_group_map(
            self.domain(),
            &self.st.cfg.map_file,
            Some(&self.st.cfg.gate_map),
            doc.doc(),
            &mut out,
        )?;
        let path_rules = path_rules_for(doc, host, &mut out)?;
        let expired = doc.expired_groups(username, self.now)?;
        Ok((doc, kind, gate, path_rules, expired))
    }
}

/// `str(kind_of_cert)`: the method id or None.
fn py_repr_opt_method(m: Option<Method>) -> String {
    m.map_or_else(|| "None".to_string(), |m| m.id().to_string())
}
