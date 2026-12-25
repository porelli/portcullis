//! ssh — SSH roles and certificates (ssh.go, contract §18.7, §18.8) on the
//! Hub's internal listener (:8444, never the loopback one): same bearer,
//! strict JSON (≤ 64 KiB; the role PUT ≤ 512 KiB), the 15 s deadline.
//!
//! ```text
//! PUT    /internal/ssh-roles/{hg}         {"principals","extensions","source_address","max_ttl_s"}
//!        → 200 the role as Vault reads it back (same shape)
//! DELETE /internal/ssh-roles/{hg}         → 204
//! GET    /internal/ssh-roles              → {"roles": ["hg-…"]}
//! POST   /internal/ssh-certificates       {"user","host_group","public_key","principals","valid_seconds","extensions","key_id"}
//!        → 201 {"certificate","serial","valid_before"}
//! POST   /internal/ssh-host-certificates  {"public_key","principals","host_group","host_id"}
//!        → 201 {"certificate","serial","valid_before"}
//! GET    /internal/ssh-ca                 → {"user_cas","host_cas","problems"}
//! ```
//!
//! The Go code is the spec; each item names its Go original. Every value
//! is checked here before Vault is called; Vault's role and enroll's
//! policy are the second fence. Vault's answer is checked too
//! ([`check_signed_cert`]: signed by enroll's CA for that kind, type,
//! key, key id, principals, extensions, lifetime). enroll logs what it
//! signs (user, host group, principals, serial, key fingerprint), never a
//! key or certificate. Keys are parsed with [`gocompat::ssh`], the port
//! of x/crypto/ssh's acceptance.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gocompat::http::server::{Body, Reply, Request};
use gocompat::http::{Answer, Body as AnswerBody, Header};
use gocompat::json::{Encoder, GoEncode, GoStr, Slice, Value};
use gocompat::ssh::{Certificate, PublicKey};
use gocompat::strconv::quote_bytes;
use zeroize::Zeroizing;

use crate::answer::{json_error, write_created};
use crate::certapi::{
    action_user, api_authorized, clip_text, decode_action, existing, go_fmt_v, with_deadline,
    Authorized, CertConfig, Discard, HubBearer, OpCtx, OpError, OpFuture, CERT_OP_TIMEOUT,
    MAX_ACTION_BODY,
};
use crate::vault::{Secret, Token, Vault, VaultError};
use crate::vault_auth::{Clock, VaultAuth};

// The SSH grammars (ssh.go:69-77). Proven on Go's answers by
// tests/regexp.rs.

/// Go `sshHostGroupRE` (ssh.go:70).
pub const SSH_HOST_GROUP_RE: &str = r"^[a-z][a-z0-9-]{0,30}$";
/// Go `sshPrincipalRE` (ssh.go:73), `FindStringSubmatch`.
pub const SSH_PRINCIPAL_RE: &str = r"^([us])p?:([a-z_][a-z0-9._-]{0,31})@([a-z][a-z0-9-]{0,30})$";
/// Go `sshKeyIDRE` (ssh.go:74), `FindStringSubmatch`.
pub const SSH_KEY_ID_RE: &str =
    r"^pc:([a-z0-9][a-z0-9._-]{0,63}):([a-z][a-z0-9-]{0,30}):([0-9a-f]{16})$";
/// Go `sshHostIDRE` (ssh.go:75).
pub const SSH_HOST_ID_RE: &str = r"^[a-z0-9][a-z0-9-]{0,62}$";
/// Go `sshDNSLabelRE` (ssh.go:76).
pub const SSH_DNS_LABEL_RE: &str = r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$";

/// Go `sshUserMount` / `sshHostMount`.
pub const SSH_USER_MOUNT: &str = "ssh_user";
pub const SSH_HOST_MOUNT: &str = "ssh_host";
/// Go `sshUserCap` / `sshHostCap`: the mounts' max_lease_ttl (§18.7).
pub const SSH_USER_CAP: i64 = 43200;
pub const SSH_HOST_CAP: i64 = 7_776_000;
/// Go `sshMaxPrincipals` (§18.8).
pub const SSH_MAX_PRINCIPALS: usize = 4096;
/// Go `sshMaxRoleBody`: the role PUT's body cap (512 KiB).
pub const SSH_MAX_ROLE_BODY: u64 = 512 << 10;
/// Go `sshMaxCIDRs`, `sshMaxHostPrincipals`.
pub const SSH_MAX_CIDRS: usize = 16;
pub const SSH_MAX_HOST_PRINCIPALS: usize = 64;
/// Go `sshMinValidSeconds` / `sshMaxValidSeconds`.
pub const SSH_MIN_VALID_SECONDS: i64 = 300;
pub const SSH_MAX_VALID_SECONDS: i64 = 43200;
/// Go `sshClockSlack` (60 s): Vault backdates ValidAfter by 30 s; the
/// answer's ValidBefore may be this much past now + valid_seconds.
pub const SSH_CLOCK_SLACK_SECS: u64 = 60;
/// Go `sshHostRoleMaxTTL`: ssh_host/roles/host's max_ttl (2160h, written
/// by scripts/lib/pki.sh; tests/ssh.rs checks it equals Go's and pki.sh's).
pub const SSH_HOST_ROLE_MAX_TTL: i64 = 7_776_000;
/// Go `signSkew` (5 min) in seconds: how far ahead ValidAfter may be.
pub const SIGN_SKEW_SECS: u64 = 300;

/// Go `sshExtensionSets`: the four canonical extension sets, in this order.
pub const SSH_EXTENSION_SETS: [&str; 4] = [
    "permit-pty",
    "permit-pty,permit-port-forwarding",
    "permit-pty,permit-agent-forwarding",
    "permit-pty,permit-port-forwarding,permit-agent-forwarding",
];

/// Go `sshUserKeyLengths` (sorted by type, as json.Marshal writes the
/// map): the four accepted key types and their allowed lengths.
pub const SSH_USER_KEY_LENGTHS: [(&str, u32); 4] = [
    ("ecdsa-sha2-nistp256", 256),
    ("sk-ecdsa-sha2-nistp256@openssh.com", 256),
    ("sk-ssh-ed25519@openssh.com", 0),
    ("ssh-ed25519", 0),
];

/// The routes' patterns (ssh.go:847-852), in registration order.
pub const ROUTE_SSH_PUT_ROLE: &str = "PUT /internal/ssh-roles/{hg}";
pub const ROUTE_SSH_DELETE_ROLE: &str = "DELETE /internal/ssh-roles/{hg}";
pub const ROUTE_SSH_LIST_ROLES: &str = "GET /internal/ssh-roles";
pub const ROUTE_SSH_SIGN_USER: &str = "POST /internal/ssh-certificates";
pub const ROUTE_SSH_SIGN_HOST: &str = "POST /internal/ssh-host-certificates";
pub const ROUTE_SSH_CA: &str = "GET /internal/ssh-ca";
pub const ROUTES: [&str; 6] = [
    ROUTE_SSH_PUT_ROLE,
    ROUTE_SSH_DELETE_ROLE,
    ROUTE_SSH_LIST_ROLES,
    ROUTE_SSH_SIGN_USER,
    ROUTE_SSH_SIGN_HOST,
    ROUTE_SSH_CA,
];

fn log(parts: &[&[u8]]) {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    gocompat::log::printf_bytes(&v);
}

/// A pattern that fails to compile matches nothing (fail closed).
fn pattern(
    cell: &'static OnceLock<Option<gocompat::regexp::Pattern>>,
    p: &'static str,
) -> Option<&'static gocompat::regexp::Pattern> {
    cell.get_or_init(|| gocompat::regexp::Pattern::new(p).ok())
        .as_ref()
}

fn host_group_re(s: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, SSH_HOST_GROUP_RE).is_some_and(|p| p.is_match(s))
}

/// `sshPrincipalRE.FindStringSubmatch(p)`: (base kind, name, host group).
fn principal_parts(s: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    let m = pattern(&RE, SSH_PRINCIPAL_RE)?.find_submatch(s)?;
    Some((m.get(1)?.to_vec(), m.get(2)?.to_vec(), m.get(3)?.to_vec()))
}

/// `sshKeyIDRE.FindStringSubmatch(id)`: (user, host group).
fn key_id_parts(s: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    let m = pattern(&RE, SSH_KEY_ID_RE)?.find_submatch(s)?;
    Some((m.get(1)?.to_vec(), m.get(2)?.to_vec()))
}

fn host_id_re(s: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, SSH_HOST_ID_RE).is_some_and(|p| p.is_match(s))
}

fn dns_label_re(s: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, SSH_DNS_LABEL_RE).is_some_and(|p| p.is_match(s))
}

/// Go `sshPrincipalRE.MatchString`.
pub fn principal_ok(s: &[u8]) -> bool {
    principal_parts(s).is_some()
}

/// Go `sshRoundRoleTTL` (ssh.go:97): seconds outside
/// 1..`SSH_MAX_VALID_SECONDS` refused before rounding (the Go fix), else
/// rounded up to the hour.
pub fn ssh_round_role_ttl(seconds: i64) -> (i64, bool) {
    if seconds <= 0 || seconds > SSH_MAX_VALID_SECONDS {
        return (0, false);
    }
    // seconds ≤ 43200: no arithmetic below can overflow.
    let h = seconds.saturating_add(3599) / 3600;
    (h.saturating_mul(3600), true)
}

/// Go `validSSHHostGroup` (ssh.go:105).
pub fn valid_ssh_host_group(hg: &[u8]) -> bool {
    host_group_re(hg) && !hg.starts_with(b"portcullis-")
}

/// Go `validSSHExtensions` (ssh.go:109).
pub fn valid_ssh_extensions(s: &[u8]) -> bool {
    SSH_EXTENSION_SETS.iter().any(|e| e.as_bytes() == s)
}

/// Go `validSSHHostPrincipal` (ssh.go:113): a DNS name (no wildcard) or
/// an IP address without a zone.
pub fn valid_ssh_host_principal(s: &str) -> bool {
    if let Ok(a) = gocompat::netip::parse_addr(s) {
        return a.zone.is_none();
    }
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|l| dns_label_re(l.as_bytes()))
}

// ---------------------------------------------------------------- roles

/// Go `sshRoleSpec` (ssh.go:129): a role as the Hub compiles it and as
/// enroll reads it back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleSpec {
    pub principals: Vec<String>,
    pub extensions: String,
    pub source_address: Vec<String>,
    pub max_ttl_seconds: i64,
}

impl GoEncode for RoleSpec {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "principals", &self.principals);
        e.field(&mut first, "extensions", self.extensions.as_str());
        e.field(&mut first, "source_address", &self.source_address);
        e.field(&mut first, "max_ttl_s", &self.max_ttl_seconds);
        e.end_object();
    }
}

impl Discard for RoleSpec {
    fn discard(&mut self) {}
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct RoleSpecReq: "main.sshRoleSpec", "sshRoleSpec" {
        pub principals: Slice<String> => "principals",
        pub extensions: String => "extensions",
        pub source_address: Slice<String> => "source_address",
        pub max_ttl_s: i64 => "max_ttl_s",
    }
}

/// Go `checkRole` (ssh.go:138): validates the role for host group `hg`
/// and rounds its TTL (400 texts), in Go's order.
pub fn check_role(hg: &[u8], spec: &RoleSpecReq) -> Result<RoleSpec, OpError> {
    let r400 = |m: Vec<u8>| OpError::refuse(400, m);
    if !valid_ssh_host_group(hg) {
        return Err(r400(b"invalid host group id".to_vec()));
    }
    let principals = spec.principals.as_slice();
    if principals.len() > SSH_MAX_PRINCIPALS {
        return Err(r400(
            format!("more than {SSH_MAX_PRINCIPALS} principals").into_bytes(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for p in principals {
        match principal_parts(p.as_bytes()) {
            Some((_, _, g)) if g == hg => {}
            _ => {
                let hgs = String::from_utf8_lossy(hg);
                return Err(r400(
                    format!(
                        "principal {} isn't u:/up:<user>@{hgs} or s:/sp:<account>@{hgs}",
                        quote_bytes(&clip_text(p.as_bytes()))
                    )
                    .into_bytes(),
                ));
            }
        }
        if !seen.insert(p.as_str()) {
            return Err(r400(
                format!("principal {} twice", quote_bytes(p.as_bytes())).into_bytes(),
            ));
        }
    }
    if !valid_ssh_extensions(spec.extensions.as_bytes()) {
        return Err(r400(
            b"extensions must be one of the four canonical sets".to_vec(),
        ));
    }
    let cidrs = spec.source_address.as_slice();
    if cidrs.len() > SSH_MAX_CIDRS {
        return Err(r400(
            format!("more than {SSH_MAX_CIDRS} source addresses").into_bytes(),
        ));
    }
    for c in cidrs {
        let canonical = gocompat::netip::parse_prefix(c)
            .map(|p| p.masked().to_string() == *c)
            .unwrap_or(false);
        if !canonical {
            return Err(r400(
                format!(
                    "source address {} isn't a canonical CIDR",
                    quote_bytes(&clip_text(c.as_bytes()))
                )
                .into_bytes(),
            ));
        }
    }
    let (ttl, ok) = ssh_round_role_ttl(spec.max_ttl_s);
    if !ok {
        return Err(r400(
            "max_ttl_s must be 1–43200 (rounded up to the hour)"
                .as_bytes()
                .to_vec(),
        ));
    }
    Ok(RoleSpec {
        principals: principals.to_vec(),
        extensions: spec.extensions.clone(),
        source_address: cidrs.to_vec(),
        max_ttl_seconds: ttl,
    })
}

/// Go `sshRoleWrite` (ssh.go:184): the Vault write for `spec`, every
/// scalar a string, the three maps maps; json.Marshal's sorted keys.
pub struct RoleWrite<'a>(pub &'a RoleSpec);

struct KeyLengths;

impl GoEncode for KeyLengths {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        for (k, v) in SSH_USER_KEY_LENGTHS {
            e.field(&mut first, k, &vec![i64::from(v)]);
        }
        e.end_object();
    }
}

struct EmptyMap;

impl GoEncode for EmptyMap {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        e.end_object();
    }
}

/// `map[string]any{k: v}` (a one-entry string map).
struct OneString<'a>(&'a str, &'a str);

impl GoEncode for OneString<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, self.0, self.1);
        e.end_object();
    }
}

impl GoEncode for RoleWrite<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let spec = self.0;
        let joined = spec.source_address.join(",");
        let ttl = spec.max_ttl_seconds.to_string();
        let users = spec.principals.join(",");
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "allow_host_certificates", "false");
        e.field(&mut first, "allow_user_certificates", "true");
        e.field(&mut first, "allow_user_key_ids", "true");
        if spec.source_address.is_empty() {
            e.field(&mut first, "allowed_critical_options", "");
        } else {
            e.field(&mut first, "allowed_critical_options", "source-address");
        }
        e.field(&mut first, "allowed_extensions", spec.extensions.as_str());
        e.field(&mut first, "allowed_user_key_lengths", &KeyLengths);
        e.field(&mut first, "allowed_users", users.as_str());
        if spec.source_address.is_empty() {
            e.field(&mut first, "default_critical_options", &EmptyMap);
        } else {
            e.field(
                &mut first,
                "default_critical_options",
                &OneString("source-address", &joined),
            );
        }
        e.field(&mut first, "default_extensions", &EmptyMap);
        e.field(&mut first, "key_type", "ca");
        e.field(&mut first, "max_ttl", ttl.as_str());
        e.field(&mut first, "ttl", ttl.as_str());
        e.end_object();
    }
}

/// Go `numberOf` (ssh.go:212) for a value as Vault's decoder gives it
/// (UseNumber: a `json.Number`, never a float64) or a decimal string.
pub fn number_of(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.int64().ok(),
        Some(Value::String(s)) => gocompat::strconv::parse_int(s.as_bytes(), 10, 64).ok(),
        _ => None,
    }
}

/// Go `splitList` (ssh.go:230): comma-split, each part `strings.TrimSpace`d,
/// empty parts dropped.
pub fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(gocompat::strings::trim_space_str)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

fn as_bool(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

fn as_string(v: Option<&Value>) -> &str {
    match v {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    }
}

/// Go `sshRoleRead` (ssh.go:242): Vault's read-back as the spec shape; a
/// role that isn't a user CA role at all is an error.
pub fn ssh_role_read(data: Option<&BTreeMap<String, Value>>) -> Result<RoleSpec, OpError> {
    let Some(data) = data else {
        return Err(OpError::failed("the role reads back empty"));
    };
    let kt = as_string(data.get("key_type"));
    if kt != "ca" {
        return Err(OpError::failed(format!(
            "the role reads back with key_type {}",
            quote_bytes(kt.as_bytes())
        )));
    }
    if as_bool(data.get("allow_host_certificates")) {
        return Err(OpError::failed(
            "the role reads back allowing host certificates",
        ));
    }
    if let Some(Value::Object(de)) = data.get("default_extensions") {
        if !de.is_empty() {
            return Err(OpError::failed(
                "the role reads back with default extensions",
            ));
        }
    }
    if as_bool(data.get("allowed_users_template")) {
        return Err(OpError::failed(
            "the role reads back with allowed_users_template",
        ));
    }
    let users = as_string(data.get("allowed_users"));
    let ext = as_string(data.get("allowed_extensions"));
    let Some(ttl) = number_of(data.get("max_ttl")) else {
        return Err(OpError::failed("the role reads back without a max_ttl"));
    };
    let mut out = RoleSpec {
        principals: split_list(users),
        extensions: ext.to_string(),
        source_address: Vec::new(),
        max_ttl_seconds: ttl,
    };
    for p in &out.principals {
        if !principal_ok(p.as_bytes()) {
            return Err(OpError::failed(format!(
                "the role reads back with the principal {}",
                quote_bytes(&clip_text(p.as_bytes()))
            )));
        }
    }
    if let Some(Value::Object(dc)) = data.get("default_critical_options") {
        let sa = as_string(dc.get("source-address"));
        if !sa.is_empty() {
            out.source_address = split_list(sa);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- signing

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct UserSignReq: "main.sshUserSign", "sshUserSign" {
        pub user: String => "user",
        pub host_group: String => "host_group",
        pub public_key: String => "public_key",
        pub principals: Slice<String> => "principals",
        pub valid_seconds: i64 => "valid_seconds",
        pub extensions: Slice<String> => "extensions",
        pub key_id: String => "key_id",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct HostSignReq: "main.sshHostSign", "sshHostSign" {
        pub public_key: String => "public_key",
        pub principals: Slice<String> => "principals",
        pub host_group: String => "host_group",
        pub host_id: String => "host_id",
    }
}

/// Go `sshUserSign` (ssh.go:279) as the operation gets it (the user
/// already through `actionUser`).
#[derive(Debug, Clone, Default)]
pub struct UserSign {
    pub user: String,
    pub host_group: String,
    pub public_key: String,
    pub principals: Vec<String>,
    pub valid_seconds: i64,
    pub extensions: Vec<String>,
    pub key_id: String,
}

/// Go `sshHostSign` (ssh.go:290).
#[derive(Debug, Clone, Default)]
pub struct HostSign {
    pub public_key: String,
    pub principals: Vec<String>,
    pub host_group: String,
    pub host_id: String,
}

/// Go `sshSigned` (ssh.go:298): a signed certificate (public: no key).
#[derive(Debug, Clone, Default)]
pub struct Signed {
    pub certificate: String,
    pub serial: String,
    pub valid_before: String,
}

impl GoEncode for Signed {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(
            &mut first,
            "certificate",
            &GoStr(self.certificate.as_bytes()),
        );
        e.field(&mut first, "serial", &GoStr(self.serial.as_bytes()));
        e.field(
            &mut first,
            "valid_before",
            &GoStr(self.valid_before.as_bytes()),
        );
        e.end_object();
    }
}

impl Discard for Signed {
    fn discard(&mut self) {}
}

fn marshal_line(k: &PublicKey) -> String {
    let line = gocompat::ssh::marshal_authorized_key(k);
    String::from_utf8_lossy(gocompat::strings::trim_space(&line)).into_owned()
}

/// Go `parseSSHKey` (ssh.go:306): one authorized_keys key of an accepted
/// type (no certificate, no options, nothing after it), re-encoded as
/// "type base64".
pub fn parse_ssh_key(line: &str, types: &[&str]) -> Result<(PublicKey, String), OpError> {
    if line.contains(['\r', '\n']) {
        return Err(OpError::refuse(400, "public_key must be one line"));
    }
    let k = match gocompat::ssh::parse_authorized_key(line.as_bytes()) {
        Ok(a) if a.options.is_empty() && a.rest.is_none_or(<[u8]>::is_empty) => a.key,
        _ => {
            return Err(OpError::refuse(
                400,
                "public_key isn't an SSH public key line",
            ))
        }
    };
    if !types.contains(&k.type_()) {
        return Err(OpError::refuse(
            400,
            format!(
                "key type {} isn't accepted (ed25519, ECDSA P-256 or their security-key forms)",
                k.type_()
            ),
        ));
    }
    let norm = marshal_line(&k);
    Ok((k, norm))
}

fn user_key_types() -> Vec<&'static str> {
    SSH_USER_KEY_LENGTHS.iter().map(|(t, _)| *t).collect()
}

/// Go `checkUserSign` (ssh.go:322): 400 texts in Go's order (the user's
/// protection and existence are the handler's).
pub fn check_user_sign(r: &UserSign) -> Result<(PublicKey, String), OpError> {
    let r400 = |m: String| OpError::refuse(400, m);
    let hg = r.host_group.as_str();
    if !valid_ssh_host_group(hg.as_bytes()) {
        return Err(r400("invalid host group id".into()));
    }
    let (k, norm) = parse_ssh_key(&r.public_key, &user_key_types())?;
    if r.principals.is_empty() || r.principals.len() > SSH_MAX_PRINCIPALS {
        return Err(r400(format!("1–{SSH_MAX_PRINCIPALS} principals")));
    }
    let mut seen = std::collections::HashSet::new();
    for p in &r.principals {
        let Some((kind, name, g)) =
            principal_parts(p.as_bytes()).filter(|(_, _, g)| g == hg.as_bytes())
        else {
            return Err(r400(format!(
                "principal {} isn't u:/up:<user>@{hg} or s:/sp:<account>@{hg}",
                quote_bytes(&clip_text(p.as_bytes()))
            )));
        };
        let _ = g;
        // A person's own-account principal names that person only.
        if kind == b"u" && name != r.user.as_bytes() {
            return Err(r400(format!(
                "principal {} is another person's account",
                quote_bytes(p.as_bytes())
            )));
        }
        if !seen.insert(p.as_str()) {
            return Err(r400(format!(
                "principal {} twice",
                quote_bytes(p.as_bytes())
            )));
        }
    }
    if r.valid_seconds < SSH_MIN_VALID_SECONDS || r.valid_seconds > SSH_MAX_VALID_SECONDS {
        return Err(r400(format!(
            "valid_seconds must be {SSH_MIN_VALID_SECONDS}–{SSH_MAX_VALID_SECONDS}"
        )));
    }
    if !valid_ssh_extensions(r.extensions.join(",").as_bytes()) {
        return Err(r400(
            "extensions must be one of the four canonical sets".into(),
        ));
    }
    match key_id_parts(r.key_id.as_bytes()) {
        Some((u, g)) if u == r.user.as_bytes() && g == hg.as_bytes() => {}
        _ => return Err(r400(format!("key_id must be pc:{}:{hg}:<16 hex>", r.user))),
    }
    Ok((k, norm))
}

/// Go `checkHostSign` (ssh.go:361).
pub fn check_host_sign(r: &HostSign) -> Result<(PublicKey, String), OpError> {
    let r400 = |m: String| OpError::refuse(400, m);
    if !valid_ssh_host_group(r.host_group.as_bytes()) {
        return Err(r400("invalid host group id".into()));
    }
    if !host_id_re(r.host_id.as_bytes()) {
        return Err(r400("invalid host id".into()));
    }
    let (k, norm) = parse_ssh_key(&r.public_key, &[gocompat::ssh::KEY_ALGO_ED25519])?;
    if r.principals.is_empty() || r.principals.len() > SSH_MAX_HOST_PRINCIPALS {
        return Err(r400(format!("1–{SSH_MAX_HOST_PRINCIPALS} host names")));
    }
    for p in &r.principals {
        if !valid_ssh_host_principal(p) {
            return Err(r400(format!(
                "{} isn't a DNS name or an IP address",
                quote_bytes(&clip_text(p.as_bytes()))
            )));
        }
    }
    Ok((k, norm))
}

/// Go `time.Now().Unix()` clamped at 0 (`max(now.Unix(), 0)`).
fn unix_now(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Go `checkSignedCert` (ssh.go:396): Vault's `signed_key` refused unless
/// it is exactly the certificate asked for, signed by enroll's own CA for
/// that kind (`ca`, read from `<mount>/config/ca`), in this order:
///
/// 1. it parses (`ParseAuthorizedKey`) and is a certificate;
/// 2. its signature key byte-equals `ca`;
/// 3. the signature format is exactly `ssh-ed25519` and `ca` is an
///    ed25519 key;
/// 4. the signature over the certificate's signed bytes verifies with
///    `ca` ([`gocompat::ssh::verify_ed25519_strict`]);
/// 5. its type, key, key id, principals (sorted), and for a user
///    certificate (`ext` Some) its extensions and critical options (only
///    `source-address`);
/// 6. ValidBefore ≤ now + `valid_seconds` + 60 s, ValidAfter ≤ now +
///    5 min, ValidBefore > ValidAfter (uint64 seconds; Ruling A).
///
/// Every refusal is a fixed text (Vault's body is never echoed).
#[allow(clippy::too_many_arguments)]
pub fn check_signed_cert(
    signed: &[u8],
    ca: Option<&PublicKey>,
    want: &PublicKey,
    cert_type: u32,
    principals: &[String],
    key_id: &str,
    ext: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
    valid_seconds: i64,
    now: SystemTime,
) -> Result<Certificate, OpError> {
    let pk = gocompat::ssh::parse_authorized_key(signed)
        .map_err(|e| OpError::failed(format!("vault's certificate doesn't parse: {e}")))?
        .key;
    let PublicKey::Cert(c) = pk else {
        return Err(OpError::failed("vault's answer isn't a certificate"));
    };
    let c = *c;
    let Some(ca) = ca.filter(|ca| c.signature_key.marshal() == ca.marshal()) else {
        return Err(OpError::failed(
            "vault's certificate isn't signed by enroll's CA",
        ));
    };
    let PublicKey::Ed25519(ca_bytes) = ca else {
        return Err(OpError::failed(
            "vault's certificate isn't signed with ed25519",
        ));
    };
    if c.signature.format != gocompat::ssh::KEY_ALGO_ED25519.as_bytes() {
        return Err(OpError::failed(
            "vault's certificate isn't signed with ed25519",
        ));
    }
    if !gocompat::ssh::verify_ed25519_strict(ca_bytes, &c.bytes_for_signing(), &c.signature.blob) {
        return Err(OpError::failed(
            "vault's certificate signature doesn't verify",
        ));
    }
    if c.cert_type != cert_type {
        return Err(OpError::failed(format!(
            "vault's certificate has type {}",
            c.cert_type
        )));
    }
    if c.key.marshal() != want.marshal() {
        return Err(OpError::failed("vault's certificate is for another key"));
    }
    if c.key_id != key_id.as_bytes() {
        return Err(OpError::failed("vault's certificate has another key id"));
    }
    let mut got: Vec<&[u8]> = c.valid_principals.iter().map(Vec::as_slice).collect();
    let mut exp: Vec<&[u8]> = principals.iter().map(|p| p.as_bytes()).collect();
    got.sort_unstable();
    exp.sort_unstable();
    if got != exp {
        return Err(OpError::failed(
            "vault's certificate names other principals",
        ));
    }
    if let Some(ext) = ext {
        if c.extensions != *ext {
            return Err(OpError::failed("vault's certificate has other extensions"));
        }
        // Go ranges over a map (any order); with more than one other
        // option the named one may differ (a log text only).
        if let Some(k) = c
            .critical_options
            .keys()
            .find(|k| k.as_slice() != b"source-address")
        {
            let mut t = b"vault's certificate has the critical option ".to_vec();
            t.extend_from_slice(k);
            return Err(OpError::failed(t));
        }
    }
    // The lifetime in uint64 seconds as the certificate holds it; a bound
    // that would overflow refuses (fail closed; unreachable for the
    // callers' values).
    let now_s = unix_now(now);
    let limit = u64::try_from(valid_seconds)
        .ok()
        .and_then(|v| now_s.checked_add(v))
        .and_then(|v| v.checked_add(SSH_CLOCK_SLACK_SECS));
    if limit.is_none_or(|l| c.valid_before > l) {
        return Err(OpError::failed(
            "vault's certificate lives longer than asked",
        ));
    }
    if now_s
        .checked_add(SIGN_SKEW_SECS)
        .is_none_or(|l| c.valid_after > l)
    {
        return Err(OpError::failed("vault's certificate isn't valid yet"));
    }
    if c.valid_before <= c.valid_after {
        return Err(OpError::failed("vault's certificate is valid for no time"));
    }
    Ok(c)
}

/// Go `signedAnswer` (ssh.go:540).
pub fn signed_answer(c: &Certificate) -> Signed {
    let cert = PublicKey::Cert(Box::new(c.clone()));
    // ValidBefore is bounded by check_signed_cert (≤ now + 2160h + 60 s).
    let vb = i64::try_from(c.valid_before).unwrap_or(i64::MAX);
    Signed {
        certificate: marshal_line(&cert),
        serial: c.serial.to_string(),
        valid_before: gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_unix(vb, 0)),
    }
}

// ---------------------------------------------------------------- Vault

/// Go `sshCAView` (ssh.go:456).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaView {
    pub user_cas: Vec<String>,
    pub host_cas: Vec<String>,
    pub problems: Vec<String>,
}

impl GoEncode for CaView {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "user_cas", &self.user_cas);
        e.field(&mut first, "host_cas", &self.host_cas);
        e.field(&mut first, "problems", &self.problems);
        e.end_object();
    }
}

impl Discard for CaView {
    fn discard(&mut self) {}
}

/// The role list's result (`[]string`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roles(pub Vec<String>);

impl Discard for Roles {
    fn discard(&mut self) {}
}

/// Go `sshBackend` (ssh.go:447): what the endpoints need from Vault (a
/// fake in tests).
pub trait SshBackend: Send + Sync + 'static {
    fn put_role(&self, ctx: OpCtx, hg: String, spec: RoleSpec) -> OpFuture<RoleSpec>;
    fn delete_role(&self, ctx: OpCtx, hg: String) -> OpFuture<()>;
    fn list_roles(&self, ctx: OpCtx) -> OpFuture<Roles>;
    fn sign_user(&self, ctx: OpCtx, r: UserSign, key: PublicKey, norm: String) -> OpFuture<Signed>;
    fn sign_host(&self, ctx: OpCtx, r: HostSign, key: PublicKey, norm: String) -> OpFuture<Signed>;
    fn ca(&self, ctx: OpCtx) -> OpFuture<CaView>;
}

/// Go `vault.do` (main.go:384) with the closure's steps: `f` with an
/// authenticated client, the whole of it once more after a fresh login
/// when Vault answers 403.
async fn vault_do<T, F, Fut>(auth: &VaultAuth, mut f: F) -> Result<T, VaultError>
where
    F: FnMut(Vault, Token) -> Fut,
    Fut: std::future::Future<Output = Result<T, VaultError>>,
{
    let (v, t) = auth.client(false).await?;
    match f(v, t).await {
        Err(e) if e.is_forbidden() => {
            gocompat::log::printf("vault: 403 with cached token, logging in again");
            let (v, t) = auth.client(true).await?;
            f(v, t).await
        }
        r => r,
    }
}

fn role_path(hg: &str) -> String {
    format!("{SSH_USER_MOUNT}/roles/hg-{hg}")
}

fn data_of(s: Option<&Secret>) -> Option<&BTreeMap<String, Value>> {
    s.and_then(|s| s.data.0.as_ref())
}

/// Go `(*Config).putSSHRole` (ssh.go:466): the write and the read-back in
/// one `vault.do`, then `sshRoleRead`.
pub async fn put_ssh_role(
    auth: &VaultAuth,
    ctx: &OpCtx,
    hg: &str,
    spec: &RoleSpec,
) -> Result<RoleSpec, OpError> {
    let path = role_path(hg);
    let back = vault_do(auth, |v, t| {
        let path = path.as_bytes();
        async move {
            let body = RoleWrite(spec);
            ctx.vault(|d| v.write(&t, path, &body, d)).await?;
            ctx.vault(|d| v.read(&t, path, d)).await
        }
    })
    .await
    .map_err(|e| OpError::from(e.wrap(&format!("vault ssh role hg-{hg}: "))))?;
    let Some(back) = back else {
        return Err(OpError::failed(format!(
            "vault ssh role hg-{hg}: missing after the write"
        )));
    };
    ssh_role_read(data_of(Some(&back)))
}

/// Go `(*Config).deleteSSHRole` (ssh.go:485).
pub async fn delete_ssh_role(auth: &VaultAuth, ctx: &OpCtx, hg: &str) -> Result<(), OpError> {
    let path = role_path(hg);
    vault_do(auth, |v, t| {
        let path = path.as_bytes();
        async move { ctx.vault(|d| v.delete(&t, path, d)).await }
    })
    .await
    .map_err(|e| OpError::from(e.wrap(&format!("vault ssh role hg-{hg} delete: "))))?;
    Ok(())
}

/// Go `(*Config).listSSHRoles` (ssh.go:496): the `hg-<valid group>` keys,
/// sorted.
pub async fn list_ssh_roles(auth: &VaultAuth, ctx: &OpCtx) -> Result<Vec<String>, OpError> {
    let path = format!("{SSH_USER_MOUNT}/roles");
    let s = vault_do(auth, |v, t| {
        let path = path.as_bytes();
        async move { ctx.vault(|d| v.list(&t, path, d)).await }
    })
    .await
    .map_err(|e| OpError::from(e.wrap("vault ssh roles list: ")))?;
    let mut out = Vec::new();
    if let Some(Value::Array(keys)) = data_of(s.as_ref()).and_then(|d| d.get("keys")) {
        for k in keys {
            if let Value::String(n) = k {
                if let Some(g) = n.strip_prefix("hg-") {
                    if valid_ssh_host_group(g.as_bytes()) {
                        out.push(n.clone());
                    }
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// A Vault sign body (`map[string]any`, json.Marshal's sorted keys).
enum SignBody<'a> {
    User {
        norm: &'a str,
        principals: String,
        ttl: String,
        extensions: &'a [String],
        key_id: &'a str,
    },
    Host {
        norm: &'a str,
        principals: String,
        key_id: &'a str,
    },
}

/// `map[string]any{e: ""}` for each extension (sorted, a repeat once).
struct ExtMap<'a>(&'a [String]);

impl GoEncode for ExtMap<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let m: BTreeMap<String, &str> = self.0.iter().map(|x| (x.clone(), "")).collect();
        m.encode_go(e);
    }
}

impl GoEncode for SignBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        match self {
            SignBody::User {
                norm,
                principals,
                ttl,
                extensions,
                key_id,
            } => {
                e.field(&mut first, "extensions", &ExtMap(extensions));
                e.field(&mut first, "key_id", *key_id);
                e.field(&mut first, "public_key", *norm);
                e.field(&mut first, "ttl", ttl.as_str());
                e.field(&mut first, "valid_principals", principals.as_str());
            }
            SignBody::Host {
                norm,
                principals,
                key_id,
            } => {
                // The host role refuses Vault's default (user); the policy
                // takes exactly this value (spike S4b).
                e.field(&mut first, "cert_type", "host");
                e.field(&mut first, "key_id", *key_id);
                e.field(&mut first, "public_key", *norm);
                e.field(&mut first, "valid_principals", principals.as_str());
            }
        }
        e.end_object();
    }
}

/// Go `(*Config).sshSign` (ssh.go:520): the write, then its `signed_key`.
async fn ssh_sign(
    auth: &VaultAuth,
    ctx: &OpCtx,
    path: &str,
    body: &SignBody<'_>,
) -> Result<String, OpError> {
    let s = vault_do(auth, |v, t| {
        let p = path.as_bytes();
        async move { ctx.vault(|d| v.write(&t, p, body, d)).await }
    })
    .await
    .map_err(|e| OpError::from(e.wrap(&format!("vault {path}: "))))?;
    let Some(d) = data_of(s.as_ref()) else {
        return Err(OpError::failed(format!("vault {path}: empty response")));
    };
    let signed = as_string(d.get("signed_key"));
    if signed.is_empty() {
        return Err(OpError::failed(format!("vault {path}: no signed_key")));
    }
    Ok(signed.to_string())
}

/// Go `(*Config).sshCAKey`: `mount`'s CA public key as `sshCA` reads it
/// (`<mount>/config/ca`'s public_key, trimmed, one authorized_keys key).
pub async fn ssh_ca_key(auth: &VaultAuth, ctx: &OpCtx, mount: &str) -> Result<PublicKey, OpError> {
    let path = format!("{mount}/config/ca");
    let s = vault_do(auth, |v, t| {
        let p = path.as_bytes();
        async move { ctx.vault(|d| v.read(&t, p, d)).await }
    })
    .await
    .map_err(|e| OpError::from(e.wrap(&format!("vault {mount}/config/ca: "))))?;
    let pub_ = as_string(data_of(s.as_ref()).and_then(|d| d.get("public_key")));
    let pub_ = gocompat::strings::trim_space_str(pub_);
    if pub_.is_empty() {
        return Err(OpError::failed(format!("vault {mount}/config/ca: no CA")));
    }
    gocompat::ssh::parse_authorized_key(pub_.as_bytes())
        .map(|a| a.key)
        .map_err(|_| OpError::failed(format!("vault {mount}/config/ca: the CA key doesn't parse")))
}

fn now_of(clock: &Clock) -> SystemTime {
    clock()
}

/// Go `(*Config).signSSHUser` (ssh.go:548): ssh_user's CA, then
/// `ssh_user/sign/hg-<group>` with the principals, `<valid_seconds>s`,
/// the extensions and the key id, the answer through
/// [`check_signed_cert`] (the clock read before the sign).
pub async fn sign_ssh_user(
    auth: &VaultAuth,
    clock: &Clock,
    ctx: &OpCtx,
    r: &UserSign,
    key: &PublicKey,
    norm: &str,
) -> Result<Signed, OpError> {
    let ext: BTreeMap<Vec<u8>, Vec<u8>> = r
        .extensions
        .iter()
        .map(|e| (e.as_bytes().to_vec(), Vec::new()))
        .collect();
    let ca = ssh_ca_key(auth, ctx, SSH_USER_MOUNT).await?;
    let now = now_of(clock);
    let path = format!("{SSH_USER_MOUNT}/sign/hg-{}", r.host_group);
    let body = SignBody::User {
        norm,
        principals: r.principals.join(","),
        ttl: format!("{}s", r.valid_seconds),
        extensions: &r.extensions,
        key_id: &r.key_id,
    };
    let signed = ssh_sign(auth, ctx, &path, &body).await?;
    let c = check_signed_cert(
        signed.as_bytes(),
        Some(&ca),
        key,
        gocompat::ssh::USER_CERT,
        &r.principals,
        &r.key_id,
        Some(&ext),
        r.valid_seconds,
        now,
    )?;
    Ok(signed_answer(&c))
}

/// Go `(*Config).signSSHHost` (ssh.go:573): ssh_host's CA, then
/// `ssh_host/sign/host` with `cert_type=host` and the key id
/// `pc-host:<id>`, the answer through [`check_signed_cert`] against the
/// host role's max_ttl.
pub async fn sign_ssh_host(
    auth: &VaultAuth,
    clock: &Clock,
    ctx: &OpCtx,
    r: &HostSign,
    key: &PublicKey,
    norm: &str,
) -> Result<Signed, OpError> {
    let key_id = format!("pc-host:{}", r.host_id);
    let ca = ssh_ca_key(auth, ctx, SSH_HOST_MOUNT).await?;
    let path = format!("{SSH_HOST_MOUNT}/sign/host");
    let body = SignBody::Host {
        norm,
        principals: r.principals.join(","),
        key_id: &key_id,
    };
    let signed = ssh_sign(auth, ctx, &path, &body).await?;
    let c = check_signed_cert(
        signed.as_bytes(),
        Some(&ca),
        key,
        gocompat::ssh::HOST_CERT,
        &r.principals,
        &key_id,
        None,
        SSH_HOST_ROLE_MAX_TTL,
        now_of(clock),
    )?;
    Ok(signed_answer(&c))
}

/// Go `(*Config).sshCA`'s `read` (ssh.go:597).
/// `read`'s answer: the secret whose `Data` is non-nil, else Err ("nothing
/// there" or Vault's error; sshCA only tells them apart from success).
async fn ca_read(ctx: &OpCtx, v: &Vault, t: &Token, path: &str) -> Result<Secret, ()> {
    match ctx.vault(|d| v.read(t, path.as_bytes(), d)).await {
        Ok(Some(s)) if s.data.0.is_some() => Ok(s),
        _ => Err(()),
    }
}

fn ca_data(s: &Secret) -> &BTreeMap<String, Value> {
    static EMPTY: BTreeMap<String, Value> = BTreeMap::new();
    s.data.0.as_ref().unwrap_or(&EMPTY)
}

async fn ssh_ca_with(ctx: &OpCtx, v: &Vault, t: &Token) -> CaView {
    let mut view = CaView::default();
    for (mount, cap, human) in [
        (SSH_USER_MOUNT, SSH_USER_CAP, "12h"),
        (SSH_HOST_MOUNT, SSH_HOST_CAP, "2160h"),
    ] {
        match ca_read(ctx, v, t, &format!("sys/mounts/{mount}/tune")).await {
            Err(()) => view
                .problems
                .push(format!("{mount}: the mount is missing or unreadable")),
            Ok(s) => {
                let d = ca_data(&s);
                if number_of(d.get("max_lease_ttl")) != Some(cap) {
                    let shown = go_fmt_v(d.get("max_lease_ttl").unwrap_or(&Value::Null));
                    view.problems.push(format!(
                        "{mount}: max_lease_ttl is {} s, not {human}",
                        String::from_utf8_lossy(&shown)
                    ));
                }
            }
        }
        let d = ca_read(ctx, v, t, &format!("{mount}/config/ca")).await;
        let pub_ = d
            .as_ref()
            .map(|s| as_string(ca_data(s).get("public_key")))
            .unwrap_or_default();
        let pub_ = gocompat::strings::trim_space_str(pub_);
        if d.is_err() || pub_.is_empty() {
            view.problems.push(format!("{mount}: no CA"));
            continue;
        }
        let Ok(k) = gocompat::ssh::parse_authorized_key(pub_.as_bytes()).map(|a| a.key) else {
            view.problems
                .push(format!("{mount}: the CA key doesn't parse"));
            continue;
        };
        if k.type_() != gocompat::ssh::KEY_ALGO_ED25519 {
            view.problems
                .push(format!("{mount}: the CA key is {}, not ed25519", k.type_()));
        }
        let line = marshal_line(&k);
        if mount == SSH_USER_MOUNT {
            view.user_cas.push(line);
        } else {
            view.host_cas.push(line);
        }
    }
    let Ok(s) = ca_read(ctx, v, t, &format!("{SSH_HOST_MOUNT}/roles/host")).await else {
        view.problems
            .push("ssh_host/roles/host: missing or unreadable".into());
        return view;
    };
    let d = ca_data(&s);
    if as_string(d.get("key_type")) != "ca" {
        view.problems
            .push("ssh_host/roles/host: key_type isn't ca".into());
    }
    if !as_bool(d.get("allow_host_certificates")) {
        view.problems
            .push("ssh_host/roles/host: allow_host_certificates isn't true".into());
    }
    if as_bool(d.get("allow_user_certificates")) {
        view.problems
            .push("ssh_host/roles/host: allow_user_certificates isn't false".into());
    }
    if !as_bool(d.get("allow_user_key_ids")) {
        // Without it Vault refuses the key_id pc-host:<id> (live test).
        view.problems
            .push("ssh_host/roles/host: allow_user_key_ids isn't true".into());
    }
    view
}

/// Go `(*Config).sshCA` (ssh.go:595): the two CA keys and every §18.7
/// difference enroll can see. Only a Vault that can't be reached at all
/// (no client) is an error; the closure never fails, so no 403 retry.
pub async fn ssh_ca(auth: &VaultAuth, ctx: &OpCtx) -> Result<CaView, OpError> {
    let (v, t) = auth
        .client(false)
        .await
        .map_err(|e| OpError::from(e.wrap("vault ssh CA: ")))?;
    Ok(ssh_ca_with(ctx, &v, &t).await)
}

/// The Vault backend (Go's `*Config`): Vault and the clock.
pub struct VaultSsh {
    pub vault: Arc<VaultAuth>,
    pub clock: Clock,
}

impl SshBackend for VaultSsh {
    fn put_role(&self, ctx: OpCtx, hg: String, spec: RoleSpec) -> OpFuture<RoleSpec> {
        let a = self.vault.clone();
        Box::pin(async move { put_ssh_role(&a, &ctx, &hg, &spec).await })
    }
    fn delete_role(&self, ctx: OpCtx, hg: String) -> OpFuture<()> {
        let a = self.vault.clone();
        Box::pin(async move { delete_ssh_role(&a, &ctx, &hg).await })
    }
    fn list_roles(&self, ctx: OpCtx) -> OpFuture<Roles> {
        let a = self.vault.clone();
        Box::pin(async move { list_ssh_roles(&a, &ctx).await.map(Roles) })
    }
    fn sign_user(&self, ctx: OpCtx, r: UserSign, key: PublicKey, norm: String) -> OpFuture<Signed> {
        let (a, c) = (self.vault.clone(), self.clock.clone());
        Box::pin(async move { sign_ssh_user(&a, &c, &ctx, &r, &key, &norm).await })
    }
    fn sign_host(&self, ctx: OpCtx, r: HostSign, key: PublicKey, norm: String) -> OpFuture<Signed> {
        let (a, c) = (self.vault.clone(), self.clock.clone());
        Box::pin(async move { sign_ssh_host(&a, &c, &ctx, &r, &key, &norm).await })
    }
    fn ca(&self, ctx: OpCtx) -> OpFuture<CaView> {
        let a = self.vault.clone();
        Box::pin(async move { ssh_ca(&a, &ctx).await })
    }
}

// ---------------------------------------------------------------- the routes

/// Go `sshUserExists func(string) error`: nil = the user exists, a 404
/// refusal = no such user, anything else a failure.
pub type UserExistsOp = Arc<dyn Fn(String) -> OpFuture<()> + Send + Sync>;

/// Go's injected fields (invite.go:176-177); None = 503.
#[derive(Default, Clone)]
pub struct SshOps {
    pub backend: Option<Arc<dyn SshBackend>>,
    pub user_exists: Option<UserExistsOp>,
}

/// main.go:686-687 `inv.ssh = &cfg`, `inv.sshUserExists = func(u) {
/// cfg.existingUser(u) }`.
pub fn wire_ssh(cfg: &Arc<CertConfig>, ops: &mut SshOps) {
    ops.backend = Some(Arc::new(VaultSsh {
        vault: cfg.vault.clone(),
        clock: cfg.clock.clone(),
    }));
    let c = cfg.clone();
    ops.user_exists = Some(Arc::new(move |u: String| {
        let c = c.clone();
        Box::pin(async move { existing(&c, &u).await.map(|_| ()) })
    }));
}

/// Go `sshFailed` (ssh.go:693): `actionFailed` with an SSH log prefix.
pub fn ssh_failed(route: &str, action: &[u8], err: OpError) -> Reply {
    match err {
        OpError::Refused { status, msg } => {
            log(&[
                b"SSH ",
                action,
                b" refused (",
                status.to_string().as_bytes(),
                b"): ",
                &msg,
            ]);
            json_error(status, &clip_text(&msg))
        }
        OpError::Failed { text, ctx } => {
            log(&[b"SSH ", action, b": ", &text]);
            if ctx.is_some() {
                json_error(503, b"the SSH certificate authority did not answer in time")
            } else {
                json_error(503, b"the SSH certificate authority is unavailable")
            }
        }
        OpError::Panicked => crate::server::recovered_panic(route),
    }
}

/// Go `writeJSONStatus` (ssh.go:676) for a status other than 201:
/// json.Marshal (no newline), `Content-Type`, `Cache-Control: no-store`.
fn write_json_status<T: GoEncode + ?Sized>(status: u16, v: &T) -> Reply {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    header.set(b"Cache-Control", b"no-store");
    Answer {
        status,
        header,
        body: AnswerBody::Plain(gocompat::json::marshal(v)),
    }
    .into()
}

/// `map[string][]string{"roles": roles}`.
struct RolesAnswer<'a>(&'a [String]);

impl GoEncode for RolesAnswer<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "roles", &self.0.to_vec());
        e.end_object();
    }
}

fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = a.to_vec();
    v.extend_from_slice(b);
    v
}

/// The SSH routes (Go `inviteService`'s SSH part).
pub struct SshApi {
    api_secret: Zeroizing<Vec<u8>>,
    ops: SshOps,
    op_timeout: Duration,
}

impl SshApi {
    pub fn new(api_secret: Zeroizing<Vec<u8>>, ops: SshOps) -> SshApi {
        SshApi {
            api_secret,
            ops,
            op_timeout: CERT_OP_TIMEOUT,
        }
    }

    /// Go's tests set `certOpTimeout` (a var there).
    #[cfg(feature = "test-hooks")]
    pub fn with_timeout(mut self, op: Duration) -> SshApi {
        self.op_timeout = op;
        self
    }

    /// Go `sshReady` (ssh.go:665): the bearer, then the backend (503).
    fn ready(&self, req: &Request) -> Result<(Authorized<HubBearer>, Arc<dyn SshBackend>), Reply> {
        let auth = api_authorized(req, &self.api_secret)?;
        let Some(b) = self.ops.backend.clone() else {
            return Err(json_error(503, b"SSH certificates unavailable"));
        };
        Ok((auth, b))
    }

    /// Go `handleSSHPutRole` (ssh.go:709).
    pub async fn put_role(&self, hg: &[u8], req: &Request, body: &mut Body<'_>) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let spec: RoleSpecReq = match decode_action(body, SSH_MAX_ROLE_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let action = cat(b"role ", hg);
        let spec = match check_role(hg, &spec) {
            Ok(s) => s,
            Err(e) => return ssh_failed(ROUTE_SSH_PUT_ROLE, &action, e),
        };
        // check_role admitted hg: ASCII.
        let hgs = String::from_utf8_lossy(hg).into_owned();
        let res = with_deadline(&auth, ROUTE_SSH_PUT_ROLE, &req.ctx, self.op_timeout, {
            let (hgs, spec) = (hgs.clone(), spec.clone());
            move |ctx| b.put_role(ctx, hgs, spec)
        })
        .await;
        let back = match res {
            Ok(v) => v,
            Err(e) => return ssh_failed(ROUTE_SSH_PUT_ROLE, &action, e),
        };
        log(&[format!(
            "SSH role hg-{hgs} written: {} principals, {}, {} source addresses, {} s",
            spec.principals.len(),
            spec.extensions,
            spec.source_address.len(),
            spec.max_ttl_seconds
        )
        .as_bytes()]);
        write_json_status(200, &back)
    }

    /// Go `handleSSHDeleteRole` (ssh.go:733).
    pub async fn delete_role(&self, hg: &[u8], req: &Request) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        if !valid_ssh_host_group(hg) {
            return json_error(400, b"invalid host group id");
        }
        let hgs = String::from_utf8_lossy(hg).into_owned();
        let res = with_deadline(&auth, ROUTE_SSH_DELETE_ROLE, &req.ctx, self.op_timeout, {
            let hgs = hgs.clone();
            move |ctx| b.delete_role(ctx, hgs)
        })
        .await;
        if let Err(e) = res {
            return ssh_failed(
                ROUTE_SSH_DELETE_ROLE,
                format!("role {hgs} delete").as_bytes(),
                e,
            );
        }
        log(&[format!("SSH role hg-{hgs} deleted").as_bytes()]);
        let mut header = Header::new();
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 204,
            header,
            body: AnswerBody::default(),
        }
        .into()
    }

    /// Go `handleSSHListRoles` (ssh.go:753).
    pub async fn list_roles(&self, req: &Request) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let res = with_deadline(
            &auth,
            ROUTE_SSH_LIST_ROLES,
            &req.ctx,
            self.op_timeout,
            move |ctx| b.list_roles(ctx),
        )
        .await;
        match res {
            Err(e) => ssh_failed(ROUTE_SSH_LIST_ROLES, b"roles list", e),
            Ok(Roles(roles)) => write_json_status(200, &RolesAnswer(&roles)),
        }
    }

    /// Go `handleSSHSignUser` (ssh.go:767).
    pub async fn sign_user(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let r: UserSignReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let user = match action_user(r.user.as_bytes()) {
            Ok(u) => u,
            Err(a) => return a,
        };
        // usernameRe admits ASCII only.
        let user = String::from_utf8_lossy(&user).into_owned();
        let req_s = UserSign {
            user: user.clone(),
            host_group: r.host_group,
            public_key: r.public_key,
            principals: r.principals.as_slice().to_vec(),
            valid_seconds: r.valid_seconds,
            extensions: r.extensions.as_slice().to_vec(),
            key_id: r.key_id,
        };
        let action = format!("certificate for {user}");
        let (key, norm) = match check_user_sign(&req_s) {
            Ok(v) => v,
            Err(e) => return ssh_failed(ROUTE_SSH_SIGN_USER, action.as_bytes(), e),
        };
        let Some(exists) = self.ops.user_exists.clone() else {
            return json_error(503, b"the directory is unavailable");
        };
        if let Err(e) = exists(user.clone()).await {
            let e = match e {
                OpError::Refused { status: 404, .. } => OpError::refuse(409, "no such user"),
                e => e,
            };
            return ssh_failed(ROUTE_SSH_SIGN_USER, action.as_bytes(), e);
        }
        let fp = gocompat::ssh::fingerprint_sha256(&key);
        let res = with_deadline(&auth, ROUTE_SSH_SIGN_USER, &req.ctx, self.op_timeout, {
            let r2 = req_s.clone();
            move |ctx| b.sign_user(ctx, r2, key, norm)
        })
        .await;
        let res = match res {
            Ok(v) => v,
            Err(e) => return ssh_failed(ROUTE_SSH_SIGN_USER, action.as_bytes(), e),
        };
        log(&[format!(
            "SSH certificate {} for {user} on {}: principals {}, key {fp}, until {}",
            res.serial,
            req_s.host_group,
            req_s.principals.join(","),
            res.valid_before
        )
        .as_bytes()]);
        write_created(&res)
    }

    /// Go `handleSSHSignHost` (ssh.go:809).
    pub async fn sign_host(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let r: HostSignReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let req_s = HostSign {
            public_key: r.public_key,
            principals: r.principals.as_slice().to_vec(),
            host_group: r.host_group,
            host_id: r.host_id,
        };
        let (key, norm) = match check_host_sign(&req_s) {
            Ok(v) => v,
            Err(e) => return ssh_failed(ROUTE_SSH_SIGN_HOST, b"host certificate", e),
        };
        let fp = gocompat::ssh::fingerprint_sha256(&key);
        let res = with_deadline(&auth, ROUTE_SSH_SIGN_HOST, &req.ctx, self.op_timeout, {
            let r2 = req_s.clone();
            move |ctx| b.sign_host(ctx, r2, key, norm)
        })
        .await;
        let res = match res {
            Ok(v) => v,
            Err(e) => {
                return ssh_failed(
                    ROUTE_SSH_SIGN_HOST,
                    format!("host certificate for {}", req_s.host_id).as_bytes(),
                    e,
                )
            }
        };
        log(&[format!(
            "SSH host certificate {} for {} ({}): names {}, key {fp}, until {}",
            res.serial,
            req_s.host_id,
            req_s.host_group,
            req_s.principals.join(","),
            res.valid_before
        )
        .as_bytes()]);
        write_created(&res)
    }

    /// Go `handleSSHCA` (ssh.go:833).
    pub async fn ca(&self, req: &Request) -> Reply {
        let (auth, b) = match self.ready(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let res = with_deadline(&auth, ROUTE_SSH_CA, &req.ctx, self.op_timeout, move |ctx| {
            b.ca(ctx)
        })
        .await;
        match res {
            Err(e) => ssh_failed(ROUTE_SSH_CA, b"CA", e),
            Ok(v) => write_json_status(200, &v),
        }
    }

    /// Runs the route `pattern` (one of [`ROUTES`]) with the `{hg}`
    /// wildcard's value (`r.PathValue("hg")`; empty for the others); None
    /// = not one of this module's.
    pub async fn dispatch(
        &self,
        pattern: &str,
        hg: &[u8],
        req: &Request,
        body: &mut Body<'_>,
    ) -> Option<Reply> {
        Some(match pattern {
            ROUTE_SSH_PUT_ROLE => self.put_role(hg, req, body).await,
            ROUTE_SSH_DELETE_ROLE => self.delete_role(hg, req).await,
            ROUTE_SSH_LIST_ROLES => self.list_roles(req).await,
            ROUTE_SSH_SIGN_USER => self.sign_user(req, body).await,
            ROUTE_SSH_SIGN_HOST => self.sign_host(req, body).await,
            ROUTE_SSH_CA => self.ca(req).await,
            _ => return None,
        })
    }
}
