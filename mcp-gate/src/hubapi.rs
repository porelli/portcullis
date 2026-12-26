//! internal/hubapi (client.go): the gate's client of the Hub's internal
//! MCP API (integration contract §15.7). Mint a person's credential for a
//! companion ([`Client::credentials`]), create a confirmation
//! ([`Client::create_confirmation`]), consume an approved one
//! ([`Client::consume`]). Every request carries `X-Portcullis-MCP-Secret`.
//!
//! It fails closed (G26): a transport error, a timeout, a redirect, a 401
//! (wrong secret), any 5xx other than the mint's 502 `mint_failed`, and any
//! answer whose status or body is not exactly one the contract lists is
//! [`HubError::Unavailable`], and the caller never calls the upstream.
//! Errors carry neither the secret nor the Hub's body.
//!
//! Go's `ctx`: the caller's deadline is the `deadline` argument (Go's
//! `context.WithTimeout(ctx, c.timeout)` takes the earlier of the two); a
//! caller that goes away drops the future. The answers are read with
//! encoding/json's stdlib semantics (JSON mode `stdlib`, M9): client.go's
//! `strict` and `dupKeys` line by line over gocompat's `json.Decoder`.
//!
//! One difference, R1 (reviewed exception, Q3): an `https://` hub URL is
//! refused here, at start (the gate has no TLS stack); Go accepts it.

use std::fmt;
use std::time::Duration;

use gocompat::go_struct;
use gocompat::gotime::{self, Time};
use gocompat::http::client::{
    self as goclient, Body, ClientConfig, ClientError, Request, SecretHeader,
};
use gocompat::http::Header;
use gocompat::json::{self, DecodeError, DecodeOpts, Decoder, GoDecode, GoMap, RawMessage, Token};
use gocompat::url::{self, Url};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::secret::Secret;

/// `SecretHeader` as client.go names it; Go's `Header.Set` writes its
/// canonical form, [`SECRET_HEADER_WIRE`].
pub const SECRET_HEADER: &str = "X-Portcullis-MCP-Secret";
/// The header key on the wire (`CanonicalMIMEHeaderKey`).
const SECRET_HEADER_WIRE: &[u8] = b"X-Portcullis-Mcp-Secret";

/// Consume states (client.go's constants).
pub const STATE_CONSUMED: &str = "consumed";
pub const STATE_NONE: &str = "none";
pub const STATE_PENDING: &str = "pending";
pub const STATE_DECLINED: &str = "declined";

const MIN_SECRET: usize = 32;
const MAX_ANSWER: usize = 64 << 10;
const MAX_PREVIEW: usize = 4 << 10;
/// `defaultLimit`: > the 20 s mint wait; the caller's deadline usually
/// ends first.
const DEFAULT_LIMIT: Duration = Duration::from_secs(25);

const ERR_SECRET: &str = "hubapi: the hub secret must be at least 32 printable ASCII characters";
const ERR_URL: &str = "hubapi: the hub URL must be http(s)://host[:port]";
/// R1: Go accepts an https hub URL; the gate has no TLS stack.
const ERR_HTTPS: &str = "hubapi: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)";
/// R1: Go accepts a non-ASCII host (raw or %-escaped, which url.Parse
/// unescapes); the Hub's address is an ASCII name or an IP.
const ERR_HOST: &str =
    "hubapi: MCP_GATE_HUB_URL must name an ASCII host (a non-ASCII host is not supported)";

/// The outcomes: Go's sentinel errors (`errors.Is`), `Display` = Go's
/// `err.Error()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    /// `ErrUnavailable` wrapped with what failed (`hub unavailable: <what>`;
    /// never the Hub's body or the secret): fail closed.
    Unavailable(String),
    /// `ErrNoAccount` (mint 409): never signed in to the app; the app's URL.
    NoAccount { app_url: String },
    /// `ErrMintFailed` (mint 502 `mint_failed`).
    MintFailed,
    /// `ErrNotAllowed` (403 on mint / create).
    NotAllowed,
    /// `ErrUnknownResource` (404 on mint / create).
    UnknownResource,
    /// `ErrNotConfirmable` (create 400).
    NotConfirmable,
    /// `ErrTooMany` (create 429 `too_many`).
    TooMany,
    /// `errBadRequest`: a field the gate must never send; nothing sent.
    BadRequest,
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HubError::Unavailable(what) => write!(f, "hub unavailable: {what}"),
            HubError::NoAccount { .. } => f.write_str("no_account"),
            HubError::MintFailed => f.write_str("mint_failed"),
            HubError::NotAllowed => f.write_str("not in the population"),
            HubError::UnknownResource => f.write_str("not a current companion resource"),
            HubError::NotConfirmable => f.write_str("the Hub refused to confirm this tool"),
            HubError::TooMany => f.write_str("too many confirmations"),
            HubError::BadRequest => f.write_str("hubapi: request not sent: invalid field"),
        }
    }
}

impl std::error::Error for HubError {}

fn unavailable(what: &str) -> HubError {
    HubError::Unavailable(what.to_string())
}

/// POST /internal/credentials' body.
#[derive(Debug, Clone, Default)]
pub struct MintRequest {
    pub resource: String,
    pub user: String,
}

/// A mint's 200: the id of the active entry now in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintOutcome {
    pub id: String,
}

go_struct! {
    encode:
    /// POST /internal/confirmations' body; `reason` is "confirm" or
    /// "destructive".
    #[derive(Debug, Clone, Default)]
    pub struct ConfirmRequest: "hubapi.ConfirmRequest", "ConfirmRequest" {
        pub user: String => "user",
        pub client: String => "client",
        pub resource: String => "resource",
        pub tool: String => "tool",
        pub args_sha256: String => "args_sha256",
        pub args_preview: String => "args_preview",
        pub reason: String => "reason",
    }
}

go_struct! {
    encode:
    #[derive(Debug, Clone, Default)]
    pub struct ConsumeRequest: "hubapi.ConsumeRequest", "ConsumeRequest" {
        pub user: String => "user",
        pub resource: String => "resource",
        pub tool: String => "tool",
        pub args_sha256: String => "args_sha256",
    }
}

go_struct! {
    encode:
    struct MintBody: "struct { Resource string \"json:\\\"resource\\\"\"; User string \"json:\\\"user\\\"\" }", "" {
        resource: String => "resource",
        user: String => "user",
    }
}

/// A created confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    pub id: String,
    /// `https://people.<d>/confirm/<id>`; the caller checks the host.
    pub url: String,
    pub expires_at: Time,
}

/// A consume's answer (Go's `(id, state)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// 200: an approved match, now consumed: proceed.
    Consumed { id: String },
    /// 404: no match: create a new one.
    None,
    /// 409 `pending`.
    Pending,
    /// 409 `declined`.
    Declined,
}

impl ConsumeOutcome {
    /// Go's state string.
    pub fn state(&self) -> &'static str {
        match self {
            ConsumeOutcome::Consumed { .. } => STATE_CONSUMED,
            ConsumeOutcome::None => STATE_NONE,
            ConsumeOutcome::Pending => STATE_PENDING,
            ConsumeOutcome::Declined => STATE_DECLINED,
        }
    }
}

// The answers' typed decodes (client.go's anonymous structs).
go_struct! {
    decode:
    #[derive(Default)]
    struct IdAnswer: "struct { ID string \"json:\\\"id\\\"\" }", "" {
        id: String => "id",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    struct NoAccountAnswer: "struct { Code string \"json:\\\"code\\\"\"; AppURL string \"json:\\\"app_url\\\"\" }", "" {
        code: String => "code",
        app_url: String => "app_url",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    struct CodeAnswer: "struct { Code string \"json:\\\"code\\\"\" }", "" {
        code: String => "code",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    struct CreatedAnswer: "struct { ID string \"json:\\\"id\\\"\"; URL string \"json:\\\"url\\\"\"; ExpiresAt string \"json:\\\"expires_at\\\"\" }", "" {
        id: String => "id",
        url: String => "url",
        expires_at: String => "expires_at",
    }
}

go_struct! {
    decode:
    #[derive(Default)]
    struct StateAnswer: "struct { State string \"json:\\\"state\\\"\" }", "" {
        state: String => "state",
    }
}

/// The Hub's MCP listener client (HUB_MCP_ADDR). `Debug` never shows the
/// secret.
pub struct Client {
    base: Url,
    secret: Secret,
    http: goclient::Client,
    timeout: Duration,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base", &String::from_utf8_lossy(&self.base.string()))
            .field("secret", &self.secret)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// `printable` = `^[\x21-\x7e]+$`.
fn printable(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_user(s: &str) -> bool {
    s.len() <= 64 && printable(s)
}

fn valid_tool(s: &str) -> bool {
    s.len() <= 128 && printable(s)
}

fn valid_url(s: &str) -> bool {
    match url::parse(s.as_bytes()) {
        Ok(u) => u.scheme == b"https" && !u.host.is_empty() && u.user.is_none() && s.len() <= 2048,
        Err(_) => false,
    }
}

/// `credID` = `^[A-Za-z0-9._:-]{1,128}$` (§15.4).
fn cred_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `digestR` = `^[0-9a-f]{64}$`.
fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `validConfirmID`: `confirmR` = `^[A-Za-z2-7]{4}(-?[A-Za-z2-7]{1,4})*$`
/// (base32 runs split by single dashes, the first run at least 4 long)
/// and 26 characters without the dashes (§15.6).
fn valid_confirm_id(s: &str) -> bool {
    let b32 = |b: u8| b.is_ascii_alphabetic() || (b'2'..=b'7').contains(&b);
    s.split('-').next().is_some_and(|r| r.len() >= 4)
        && s.split('-').all(|r| !r.is_empty() && r.bytes().all(b32))
        && s.bytes().filter(|&b| b != b'-').count() == 26
}

/// client.go's `strict`: exactly one JSON object decoded into `T` — no
/// unknown, duplicate or case-variant keys, no trailing data, every listed
/// key present.
fn strict<T: GoDecode + Default>(b: &[u8], keys: &[&str]) -> Option<T> {
    let mut dec = Decoder::new(b, DecodeOpts::default());
    let mut raw: GoMap<RawMessage> = GoMap::default();
    if dec.decode(&mut raw).is_err() {
        return None;
    }
    let m = raw.0.as_ref()?;
    if dec.more() {
        return None;
    }
    if !matches!(dec.token(), Err(DecodeError::Eof)) {
        return None;
    }
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return None;
    }
    if dup_keys(b) {
        return None;
    }
    let mut d2 = Decoder::new(
        b,
        DecodeOpts {
            disallow_unknown_fields: true,
        },
    );
    d2.decode_into::<T>().ok()
}

/// `dupKeys`: a repeated top-level key (encoding/json keeps the last).
fn dup_keys(b: &[u8]) -> bool {
    let mut dec = Decoder::new(b, DecodeOpts::default());
    if !matches!(dec.token(), Ok(Token::Delim('{'))) {
        return true;
    }
    let mut seen = std::collections::BTreeSet::new();
    while dec.more() {
        let k = match dec.token() {
            Ok(Token::String(s)) => s,
            Ok(_) => String::new(),
            Err(_) => return true,
        };
        if !seen.insert(k) {
            return true;
        }
        if dec.decode_raw().is_err() {
            return true;
        }
    }
    false
}

/// The transport (client.go `New`): Proxy nil, a 5 s dialer (keep-alive
/// Go's default 15 s), MaxIdleConns 16, IdleConnTimeout 90 s,
/// ResponseHeaderTimeout 25 s, DisableCompression; CheckRedirect =
/// ErrUseLastResponse (gocompat never follows one).
fn transport() -> ClientConfig {
    ClientConfig {
        name: "mcp-gate",
        service: "Hub",
        dial_timeout: Duration::from_secs(5),
        keep_alive: Duration::from_secs(15),
        disable_compression: true,
        max_idle_conns: 16,
        max_idle_conns_per_host: 0,
        idle_conn_timeout: Duration::from_secs(90),
        response_header_timeout: Some(DEFAULT_LIMIT),
    }
}

impl Client {
    /// `New`: `base_url` is `http://host[:port]` (MCP_GATE_HUB_URL; Go also
    /// takes https and a non-ASCII host, R1: refused here after Go's own
    /// checks); `secret` is HUB_MCP_GATE_SECRET (≥ 32 printable
    /// ASCII characters). The error texts are Go's and never hold the
    /// secret.
    pub fn new(base_url: &str, secret: &Secret) -> Result<Client, String> {
        if secret.expose().len() < MIN_SECRET || !printable(secret.expose()) {
            return Err(ERR_SECRET.to_string());
        }
        let mut u = match url::parse(base_url.as_bytes()) {
            Ok(u) => u,
            Err(_) => return Err(ERR_URL.to_string()),
        };
        if (u.scheme != b"http" && u.scheme != b"https")
            || u.host.is_empty()
            || u.user.is_some()
            || (!u.path.is_empty() && u.path != b"/")
            || !u.raw_query.is_empty()
            || !u.fragment.is_empty()
            || !u.opaque.is_empty()
        {
            return Err(ERR_URL.to_string());
        }
        if u.scheme == b"https" {
            return Err(ERR_HTTPS.to_string());
        }
        if !u.host.is_ascii() {
            return Err(ERR_HOST.to_string());
        }
        u.path.clear();
        Ok(Client {
            base: u,
            secret: secret.clone(),
            http: goclient::Client::new(transport()),
            timeout: DEFAULT_LIMIT,
        })
    }

    /// Go's `c.base.String()`.
    pub fn base(&self) -> Vec<u8> {
        self.base.string()
    }

    /// Go's tests' `c.timeout = …` (the production value is 25 s).
    #[cfg(feature = "test-hooks")]
    pub fn set_timeout_for_tests(&mut self, d: Duration) {
        self.timeout = d;
    }

    /// The deadline `post` adds (tests).
    #[cfg(feature = "test-hooks")]
    pub fn timeout_for_tests(&self) -> Duration {
        self.timeout
    }

    /// `post`: the JSON body to `path`; the status and the answer
    /// (≤ 64 KiB). Any transport problem is `Unavailable`.
    async fn post(
        &self,
        path: &str,
        body: Vec<u8>,
        deadline: Option<Instant>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), HubError> {
        let own = Instant::now().checked_add(self.timeout);
        let dl = match (own, deadline) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, d) => d.unwrap_or_else(Instant::now),
        };
        // Go's `Do` on a done ctx returns before anything is written
        // (Transport.roundTrip's ctx check); the client checks it too, this
        // keeps it out of the request's build.
        if Instant::now() >= dl {
            return Err(unavailable("timeout"));
        }
        let mut u = self.base.clone();
        u.path = path.as_bytes().to_vec();
        let mut header = Header::new();
        header.set(b"Content-Type", b"application/json");
        header.set(b"Accept", b"application/json");
        let req = Request {
            method: "POST",
            url: u,
            host: Vec::new(),
            header,
            secret_header: vec![SecretHeader::new(
                SECRET_HEADER_WIRE,
                self.secret.expose().as_bytes(),
            )],
            body: Body::InMemory(Zeroizing::new(body)),
        };
        let resp = match self.http.send(req, Some(dl)).await {
            Ok(r) => r,
            // Go: `if ctx.Err() != nil` → timeout, else transport.
            Err(ClientError::Deadline) => return Err(unavailable("timeout")),
            Err(_) if Instant::now() >= dl => return Err(unavailable("timeout")),
            Err(_) => return Err(unavailable("transport")),
        };
        let status = resp.status;
        let mut stream = resp.body;
        // io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1)).
        let mut ans: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        while ans.len() <= MAX_ANSWER {
            match stream.next_chunk(Some(dl)).await {
                Ok(Some(c)) => {
                    let room = MAX_ANSWER.saturating_add(1).saturating_sub(ans.len());
                    ans.extend_from_slice(c.get(..room.min(c.len())).unwrap_or_default());
                }
                Ok(None) => break,
                Err(_) => return Err(unavailable("reading the answer")),
            }
        }
        if ans.len() > MAX_ANSWER {
            return Err(unavailable("answer too large"));
        }
        Ok((status, ans))
    }

    /// `Mint`: POST /internal/credentials `{"resource", "user"}` → 200
    /// `{"id"}` (an active entry is in the file), 409 `{"code":
    /// "no_account", "app_url"}`, 403, 404, 502 `{"code": "mint_failed"}`.
    pub async fn credentials(
        &self,
        req: &MintRequest,
        deadline: Option<Instant>,
    ) -> Result<MintOutcome, HubError> {
        if !valid_url(&req.resource) || !valid_user(&req.user) {
            return Err(HubError::BadRequest);
        }
        // stdlib mode (encoding/json Marshal).
        let body = json::marshal(&MintBody {
            resource: req.resource.clone(),
            user: req.user.clone(),
        });
        let (code, b) = self.post("/internal/credentials", body, deadline).await?;
        match code {
            200 => match strict::<IdAnswer>(&b, &["id"]) {
                Some(a) if cred_id(&a.id) => return Ok(MintOutcome { id: a.id }),
                _ => return Err(unavailable("malformed mint answer")),
            },
            409 => match strict::<NoAccountAnswer>(&b, &["code", "app_url"]) {
                Some(a) if a.code == "no_account" && valid_url(&a.app_url) => {
                    return Err(HubError::NoAccount { app_url: a.app_url })
                }
                _ => return Err(unavailable("malformed 409")),
            },
            403 => return Err(HubError::NotAllowed),
            404 => return Err(HubError::UnknownResource),
            502 if strict::<CodeAnswer>(&b, &["code"]).is_some_and(|a| a.code == "mint_failed") => {
                return Err(HubError::MintFailed)
            }
            _ => {}
        }
        Err(HubError::Unavailable(format!("status {code}")))
    }

    /// `CreateConfirmation`: → 201 `{"id", "url", "expires_at"}` | 403 |
    /// 404 | 400 (not a tool the Hub confirms) | 429 `{"code": "too_many"}`.
    pub async fn create_confirmation(
        &self,
        r: &ConfirmRequest,
        deadline: Option<Instant>,
    ) -> Result<Confirmation, HubError> {
        // utf8.ValidString(r.ArgsPreview): a Rust string always is.
        if !valid_user(&r.user)
            || !valid_url(&r.resource)
            || !valid_tool(&r.tool)
            || !digest(&r.args_sha256)
            || r.args_preview.len() > MAX_PREVIEW
            || (r.reason != "confirm" && r.reason != "destructive")
            || r.client.len() > 256
        {
            return Err(HubError::BadRequest);
        }
        // stdlib mode (encoding/json Marshal).
        let (code, b) = self
            .post("/internal/confirmations", json::marshal(r), deadline)
            .await?;
        match code {
            201 => {
                let a = match strict::<CreatedAnswer>(&b, &["id", "url", "expires_at"]) {
                    Some(a) if valid_confirm_id(&a.id) => a,
                    _ => return Err(unavailable("malformed confirmation")),
                };
                let ok = match url::parse(a.url.as_bytes()) {
                    Ok(u) => {
                        let mut want = b"/confirm/".to_vec();
                        want.extend_from_slice(a.id.as_bytes());
                        u.scheme == b"https"
                            && u.user.is_none()
                            && u.port().is_empty()
                            && !u.host.is_empty()
                            && u.raw_query.is_empty()
                            && !u.force_query
                            && u.fragment.is_empty()
                            && u.raw_path.is_empty()
                            && u.path == want
                    }
                    Err(_) => false,
                };
                if !ok {
                    return Err(unavailable("malformed confirmation URL"));
                }
                let exp = match gotime::parse_rfc3339(a.expires_at.as_bytes()) {
                    Ok(t) => t,
                    Err(_) => return Err(unavailable("malformed expires_at")),
                };
                return Ok(Confirmation {
                    id: a.id,
                    url: a.url,
                    expires_at: exp,
                });
            }
            403 => return Err(HubError::NotAllowed),
            404 => return Err(HubError::UnknownResource),
            400 => return Err(HubError::NotConfirmable),
            429 if strict::<CodeAnswer>(&b, &["code"]).is_some_and(|a| a.code == "too_many") => {
                return Err(HubError::TooMany)
            }
            _ => {}
        }
        Err(HubError::Unavailable(format!("status {code}")))
    }

    /// `ConsumeConfirmation`: → 200 `{"id"}` (consumed: proceed) | 404
    /// (none) | 409 `{"state": "pending" | "declined"}`. Anything else is an
    /// error.
    pub async fn consume(
        &self,
        r: &ConsumeRequest,
        deadline: Option<Instant>,
    ) -> Result<ConsumeOutcome, HubError> {
        if !valid_user(&r.user)
            || !valid_url(&r.resource)
            || !valid_tool(&r.tool)
            || !digest(&r.args_sha256)
        {
            return Err(HubError::BadRequest);
        }
        // stdlib mode (encoding/json Marshal).
        let (code, b) = self
            .post(
                "/internal/confirmations/consume",
                json::marshal(r),
                deadline,
            )
            .await?;
        match code {
            200 => match strict::<IdAnswer>(&b, &["id"]) {
                Some(a) if valid_confirm_id(&a.id) => Ok(ConsumeOutcome::Consumed { id: a.id }),
                _ => Err(unavailable("malformed consume answer")),
            },
            404 => Ok(ConsumeOutcome::None),
            409 => match strict::<StateAnswer>(&b, &["state"]) {
                Some(a) if a.state == STATE_PENDING => Ok(ConsumeOutcome::Pending),
                Some(a) if a.state == STATE_DECLINED => Ok(ConsumeOutcome::Declined),
                _ => Err(unavailable("malformed 409")),
            },
            _ => Err(HubError::Unavailable(format!("status {code}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_id_shape() {
        let cid = "7Q2MK7WXABCDEFGHIJKLMNOPQR";
        assert!(valid_confirm_id(cid));
        assert!(valid_confirm_id("7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR"));
        assert!(valid_confirm_id("7Q2MK-7WXABCDEFGHIJKLMNOPQR"));
        assert!(!valid_confirm_id("7Q2-MK7WXABCDEFGHIJKLMNOPQR"));
        assert!(!valid_confirm_id("7Q2M--K7WXABCDEFGHIJKLMNOPQR"));
        assert!(!valid_confirm_id("7Q2MK7WXABCDEFGHIJKLMNOPQR-"));
        assert!(!valid_confirm_id("7Q2MK7WXABCDEFGHIJKLMNOP01"));
        assert!(!valid_confirm_id("short"));
    }

    #[test]
    fn strict_decoder() {
        assert_eq!(
            strict::<IdAnswer>(br#"{"id":"7"}"#, &["id"]).map(|a| a.id),
            Some("7".into())
        );
        for b in [
            &br#"{"id":"7"} {}"#[..],
            br#"{"id":"7","id":"8"}"#,
            br#"{"ID":"7"}"#,
            br#"null"#,
            br#"{"id":7}"#,
            br#"{"id":"7","x":1}"#,
            br#"{"id":"7"}x"#,
            b"",
        ] {
            assert!(
                strict::<IdAnswer>(b, &["id"]).is_none(),
                "{}",
                String::from_utf8_lossy(b)
            );
        }
    }
}
