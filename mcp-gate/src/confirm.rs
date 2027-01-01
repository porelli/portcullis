//! internal/confirm: companion tool calls that need a confirmation
//! (integration contract §15.6) through the Hub's internal API (§15.7):
//! consume an approved confirmation bound to (person, resource, tool,
//! args_sha256), else create one and answer with its link. It fails
//! closed (G26): any Hub error is returned and the bridge answers "can't
//! check this right now; try again" without calling the upstream.
//! digest.go: the arguments digest and preview, both from the one
//! canonical form ([`crate::canon::CanonArgs`]).

use std::sync::Arc;

use tokio::time::Instant;

use crate::bridge::identity::SnapshotSource;
use crate::bridge::{Call, ConfirmError, Confirmer, Outcome};
use crate::canon::CanonArgs;
use crate::hubapi::{self, ConfirmRequest, Confirmation, ConsumeOutcome, ConsumeRequest, HubError};
use crate::mcpsdk::protocol::{CallToolResult, Content, ElicitParams};
use crate::mcpsdk::server;
use crate::mcpsdk::streamable_client::BoxFuture;

/// digest.go's `maxPreview`: 4 KiB.
const MAX_PREVIEW: usize = 4 << 10;

/// digest.go's `ErrTooLong`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("these arguments are too long to confirm safely")
    }
}

impl std::error::Error for TooLong {}

/// `ArgsDigest`: lowercase hex of the canonical arguments' SHA-256 (the
/// access log's `args_sha256`, the Hub's confirmation key).
pub fn args_digest(args: &CanonArgs) -> String {
    args.sha256_hex()
}

/// `Preview`: the whole canonical text, or [`TooLong`] past 4 KiB; never
/// clipped (a clipped preview could hide what runs).
pub fn preview(args: &CanonArgs) -> Result<String, TooLong> {
    if args.bytes().len() > MAX_PREVIEW {
        return Err(TooLong);
    }
    String::from_utf8(args.bytes().to_vec()).map_err(|_| TooLong)
}

// Texts of §15.6.
const TEXT_PENDING: &str = "Still waiting for your confirmation in your browser";
const TEXT_DECLINED: &str = "You declined this in your browser";
const TEXT_TOO_MANY: &str = "Too many confirmations requested; try again later";
const TEXT_NOT_CONFIRMABLE: &str = "Portcullis can't confirm this tool";
const TEXT_CANCELLED: &str = "You cancelled the confirmation; nothing was done";

/// `Hub`: the part of [`hubapi::Client`] the gate uses. The deadline is
/// the client's own (25 s); the request's context cancels the call by
/// dropping it ([`Gate`] selects on it).
pub trait Hub: Send + Sync + 'static {
    fn create_confirmation<'a>(
        &'a self,
        r: &'a ConfirmRequest,
    ) -> BoxFuture<'a, Result<Confirmation, HubError>>;
    fn consume_confirmation<'a>(
        &'a self,
        r: &'a ConsumeRequest,
    ) -> BoxFuture<'a, Result<ConsumeOutcome, HubError>>;
}

impl Hub for hubapi::Client {
    fn create_confirmation<'a>(
        &'a self,
        r: &'a ConfirmRequest,
    ) -> BoxFuture<'a, Result<Confirmation, HubError>> {
        Box::pin(hubapi::Client::create_confirmation(
            self,
            r,
            None::<Instant>,
        ))
    }

    fn consume_confirmation<'a>(
        &'a self,
        r: &'a ConsumeRequest,
    ) -> BoxFuture<'a, Result<ConsumeOutcome, HubError>> {
        Box::pin(hubapi::Client::consume(self, r, None::<Instant>))
    }
}

/// `Limits`: the gate's confirmations_per_hour.
pub trait Limits: Send + Sync + 'static {
    fn allow_confirm(&self, user: &str) -> bool;
}

impl Limits for crate::limits::Limits {
    fn allow_confirm(&self, user: &str) -> bool {
        crate::limits::Limits::allow_confirm(self, user)
    }
}

/// `Gate`: the bridge's [`Confirmer`].
#[derive(Clone)]
pub struct Gate {
    pub hub: Option<Arc<dyn Hub>>,
    pub limits: Option<Arc<dyn Limits>>,
    pub snapshot: SnapshotSource,
}

fn is_error(msg: &str) -> Option<CallToolResult> {
    Some(CallToolResult {
        content: vec![Content::Text {
            text: msg.to_string(),
            meta: gocompat::json::GoMap(None),
            annotations: None,
        }],
        is_error: true,
        ..CallToolResult::default()
    })
}

fn refused(msg: &str, decision: &str) -> Result<Outcome, ConfirmError> {
    Ok(Outcome {
        answer: is_error(msg),
        decision: decision.to_string(),
        ..Outcome::default()
    })
}

/// A Hub call under the request's context: Go's `Do` returns
/// `context.Canceled` once it is done (the call is dropped).
async fn under<T>(
    ctx: &server::Ctx,
    f: BoxFuture<'_, Result<T, HubError>>,
) -> Result<Result<T, HubError>, ConfirmError> {
    let cancelled = || ConfirmError("context canceled".to_string());
    // C2: a Hub request of the call, decided by the send invariant under
    // the call's claim (call.rs scopes it). Held = the claim's context is
    // cancelled: Go's cancel path.
    if crate::drain::at_send(None, "POST") != crate::drain::At::Send {
        ctx.cancel.done().await;
        return Err(cancelled());
    }
    // Biased: a context already done sends nothing.
    tokio::select! {
        biased;
        () = ctx.cancel.done() => Err(cancelled()),
        r = f => Ok(r),
    }
}

impl Gate {
    /// `Before`: consume a matching approved confirmation (proceed), else
    /// report a pending or declined one, else create one within the
    /// limits. Go's nil-resource and broken-arguments refusals can't
    /// happen here: [`Call`] carries a resource and canonical arguments.
    pub async fn before(&self, ctx: &server::Ctx, c: Call) -> Result<Outcome, ConfirmError> {
        let Some(hub) = self.hub.as_ref() else {
            return Err(ConfirmError("confirm: not configured".to_string()));
        };
        let sn = (self.snapshot)();
        let main_domain = match sn.as_ref().and_then(|s| s.file.as_ref()) {
            Some(f) if !f.file().main_domain.is_empty() => f.file().main_domain.clone(),
            _ => return Err(ConfirmError("confirm: no configuration".to_string())),
        };
        let digest = args_digest(&c.args);
        // The whole canonical arguments must fit the preview the person
        // approves; checked before the Hub is asked at all.
        let preview = match preview(&c.args) {
            Ok(p) => p,
            Err(TooLong) => return refused(&TooLong.to_string(), "deny:too_long"),
        };
        // The person declined or dismissed the gate's own elicitation: no
        // call, and an approved confirmation stays unconsumed.
        if c.elicited.as_ref().is_some_and(|e| e.action != "accept") {
            return refused(TEXT_CANCELLED, "deny:declined");
        }
        let creq = ConsumeRequest {
            user: c.user.clone(),
            resource: c.resource.url.clone(),
            tool: c.tool.clone(),
            args_sha256: digest.clone(),
        };
        match under(ctx, hub.consume_confirmation(&creq))
            .await?
            .map_err(|e| ConfirmError(e.to_string()))?
        {
            ConsumeOutcome::Consumed { id } => {
                return Ok(Outcome {
                    proceed: true,
                    confirmation_id: id,
                    ..Outcome::default()
                })
            }
            ConsumeOutcome::Pending => return refused(TEXT_PENDING, "deny:pending"),
            ConsumeOutcome::Declined => return refused(TEXT_DECLINED, "deny:declined"),
            ConsumeOutcome::None => {}
        }
        if let Some(l) = self.limits.as_ref() {
            if !l.allow_confirm(&c.user) {
                return refused(TEXT_TOO_MANY, "rate_limited");
            }
        }
        let req = ConfirmRequest {
            user: c.user.clone(),
            client: c.client.clone(),
            resource: c.resource.url.clone(),
            tool: c.tool.clone(),
            args_sha256: digest,
            args_preview: preview,
            reason: c.reason.to_string(),
        };
        let conf = match under(ctx, hub.create_confirmation(&req)).await? {
            Ok(conf) => conf,
            Err(HubError::TooMany) => return refused(TEXT_TOO_MANY, "rate_limited"),
            Err(HubError::NotAllowed) => {
                return refused(
                    &format!("you don't have access to {}", c.resource.label),
                    "deny:population",
                )
            }
            // Final answers, never the transient "try again": the Hub won't
            // confirm this tool (400), or the resource isn't a current
            // companion of its configuration (404).
            Err(HubError::NotConfirmable) => {
                return refused(TEXT_NOT_CONFIRMABLE, "deny:not_confirmable")
            }
            Err(HubError::UnknownResource) => return refused(TEXT_NOT_CONFIRMABLE, "deny:off"),
            Err(e) => return Err(ConfirmError(e.to_string())),
        };
        // The link must be the people listener's page for exactly this id
        // (§15.6): never a link the Hub answer could point elsewhere.
        let want = format!(
            "https://people.{main_domain}/confirm/{}",
            String::from_utf8_lossy(&gocompat::url::path_escape(conf.id.as_bytes()))
        );
        if conf.url != want {
            return Err(ConfirmError(
                "confirm: the Hub's link is not the people confirmation page".to_string(),
            ));
        }
        Ok(Outcome {
            answer: is_error(&format!(
                "This needs your confirmation in your browser: open {}, then ask me to try again.",
                conf.url
            )),
            decision: format!("confirm:{}", conf.id),
            elicit: Some(ElicitParams {
                mode: "url".to_string(),
                message: format!(
                    "{} on {} needs your confirmation in your browser.",
                    c.tool, c.resource.label
                ),
                url: conf.url.clone(),
                elicitation_id: conf.id.clone(),
                ..ElicitParams::default()
            }),
            ..Outcome::default()
        })
    }
}

impl Confirmer for Gate {
    fn before<'a>(
        &'a self,
        ctx: &'a server::Ctx,
        c: Call,
    ) -> BoxFuture<'a, Result<Outcome, ConfirmError>> {
        Box::pin(Gate::before(self, ctx, c))
    }
}
