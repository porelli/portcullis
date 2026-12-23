//! nodes — node certificates for multiple servers (nodes.go, contract
//! §17): `checkNodeRequest`, `signNodeCert`, `revokeNodeCert`,
//! `nodeadmMayHold`, and the two routes on the Hub's internal listener
//! (:8444, never the loopback one):
//!
//! ```text
//! POST /internal/nodes/sign   {"role","common_name","csr"}
//!      → 201 {"certificate","serial","not_after","ca"}
//! POST /internal/nodes/revoke {"serial"} → 204
//! ```
//!
//! The Go code is the spec; each item names its Go original. Every handler
//! runs Go's checks in Go's order: the bearer ([`node_authorized`]: the
//! invites' one, or nodeadm's own, which signs and revokes only nodeadm's
//! three roles), the operation being wired (else 503), the strict body
//! ([`decode_action`]), then (sign) [`check_node_request`] before any
//! Vault call, then the operation under the 15 s deadline
//! ([`with_deadline`]) and Go's answer for its error ([`action_failed`]).
//! pki_node is its own self-signed root: [`sign_node_cert`] checks Vault's
//! answer with `sign_on` (issuer = pki_node's CA, not a CA, exactly the
//! role's extended key usages, validity, serial) and the node roles'
//! SANs here; CSRs and certificates never reach a log.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use gocompat::gotime::Time;
use gocompat::http::server::{Body, Reply, Request};
use gocompat::http::{Answer, Body as AnswerBody, Header};
use gocompat::json::{Encoder, GoEncode, GoStr};
use gocompat::x509::{
    parse_certificate, parse_csr, Cert, Curve, PublicKey, EXT_KEY_USAGE_CLIENT_AUTH,
    EXT_KEY_USAGE_SERVER_AUTH, KEY_USAGE_CERT_SIGN,
};
use zeroize::Zeroizing;

use crate::browsercert::{sign_on, vault_cn_san, vault_dns_san, SignWant};
pub use crate::certapi::node_authorized;
use crate::certapi::{
    action_failed, ca_cert, decode_action, err_cert_expired, err_revoke_unconfirmed,
    expired_beyond_skew, near_expiry, revoke_confirmed, revoke_refused_expired, rotate_crl,
    vault_write, with_deadline, Authorized, CertConfig, Discard, NodeBearer, OpCtx, OpError,
    OpFuture, CERT_OP_TIMEOUT, MAX_ACTION_BODY, SERIAL_RE,
};
use crate::csr::{issued_by, supported_csr_key};
use crate::self_renew::lookup_issued;

/// Go `nodeClusterCNRe` (nodes.go:66). Proven on Go's answers by
/// tests/regexp.rs.
pub const NODE_CLUSTER_CN_RE: &str = r"^[a-z][a-z0-9-]{0,30}\.cluster\.portcullis\.internal$";

/// Go `nodeWorkerCNRe` (nodes.go:75), `FindStringSubmatch`. Proven on Go's
/// answers by tests/regexp.rs.
pub const NODE_WORKER_CN_RE: &str = r"^([a-z][a-z0-9-]{0,30})\.node\.portcullis\.internal$";

/// Go `mountNode` (nodes.go:46).
pub const MOUNT_NODE: &str = "pki_node";
/// Go `roleNodeWorker` / `roleNodeControl` (nodes.go:47-48).
pub const ROLE_NODE_WORKER: &str = "node-worker";
pub const ROLE_NODE_CONTROL: &str = "node-control";
/// Go `nodeTTL` (nodes.go:50): both roles' lifetime.
pub const NODE_TTL: &str = "720h";
/// Go `nodeDomain` (nodes.go:52).
pub const NODE_DOMAIN: &str = "node.portcullis.internal";
/// Go `controlCN` (nodes.go:54).
pub const CONTROL_CN: &str = "hub.control";
/// HA (contract §17.5): nodeadm's three roles (nodes.go:57-62).
pub const ROLE_NODE_CLUSTER: &str = "node-cluster";
pub const ROLE_NODE_FRONTDOOR: &str = "node-frontdoor";
pub const ROLE_NODE_NODEADM: &str = "node-nodeadm";
pub const FRONTDOOR_CN: &str = "frontdoor.control";
pub const NODEADM_CN: &str = "nodeadm.control";
pub const NODEADM_SAN: &str = "nodeadm.portcullis-nodeadm.svc";

/// Go `nodeRoleEKU` (nodes.go): the extended key usages
/// scripts/lib/pki.sh's `_pki_write_node_roles` gives each role enroll
/// signs (client_flag=true always, server_flag for node-worker,
/// node-cluster and node-nodeadm), in Vault 2.2.2's order (server auth,
/// then client auth). `None` for any other role (node-link included: the
/// CLI signs it, never enroll).
pub fn node_role_eku(role: &str) -> Option<&'static [i32]> {
    const SERVER_CLIENT: &[i32] = &[EXT_KEY_USAGE_SERVER_AUTH, EXT_KEY_USAGE_CLIENT_AUTH];
    const CLIENT: &[i32] = &[EXT_KEY_USAGE_CLIENT_AUTH];
    match role {
        ROLE_NODE_WORKER | ROLE_NODE_CLUSTER | ROLE_NODE_NODEADM => Some(SERVER_CLIENT),
        ROLE_NODE_CONTROL | ROLE_NODE_FRONTDOOR => Some(CLIENT),
        _ => None,
    }
}

/// Go `x509.KeyUsageCRLSign` (gocompat names only keyCertSign).
const KEY_USAGE_CRL_SIGN: i32 = 64;

/// Go `caLeaf` (nodes.go): `c` could act as a CA — basicConstraints
/// CA:true, or keyCertSign or cRLSign in its key usage.
pub fn ca_leaf(c: &Cert) -> bool {
    c.is_ca || c.key_usage & (KEY_USAGE_CERT_SIGN | KEY_USAGE_CRL_SIGN) != 0
}

/// Go `clientRoleLeaf` (nodes.go): what the client-cert and browser-cert
/// roles issue, as `sign_on` checks Vault's answer — a CN, not a CA
/// (`ca_leaf`) and exactly client auth (`exact_eku`). Stricter than
/// `client_leaf`, which the listing and the revoke keep, so a stored
/// leaf Vault signed but `sign_on` refused stays visible to its user and
/// revocable.
pub fn client_role_leaf(c: &Cert) -> bool {
    !c.subject.common_name.is_empty() && !ca_leaf(c) && exact_eku(c, &[EXT_KEY_USAGE_CLIENT_AUTH])
}

/// Go `exactEKU` (nodes.go): `c`'s extended key usages are exactly `want`
/// as a set (`want` has no repeats): each once, nothing else, no OID Go
/// doesn't know. Vault's order isn't relied on.
pub fn exact_eku(c: &Cert, want: &[i32]) -> bool {
    if !c.unknown_ext_key_usage.is_empty() || c.ext_key_usage.len() != want.len() {
        return false;
    }
    want.iter()
        .all(|u| c.ext_key_usage.iter().filter(|h| *h == u).count() == 1)
}

/// The routes' patterns (invite.go:894-895).
pub const ROUTE_NODE_SIGN: &str = "POST /internal/nodes/sign";
pub const ROUTE_NODE_REVOKE: &str = "POST /internal/nodes/revoke";
/// Every route of this module, in invite.go's registration order.
pub const ROUTES: [&str; 2] = [ROUTE_NODE_SIGN, ROUTE_NODE_REVOKE];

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

fn cluster_cn(cn: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, NODE_CLUSTER_CN_RE).is_some_and(|p| p.is_match(cn))
}

/// `nodeWorkerCNRe.FindStringSubmatch(cn)`'s server id (`m[1]`).
fn worker_id(cn: &[u8]) -> Option<Vec<u8>> {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, NODE_WORKER_CN_RE)
        .and_then(|p| p.find_submatch(cn))
        .and_then(|m| m.get(1).map(|g| g.to_vec()))
}

fn serial_ok(s: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(&RE, SERIAL_RE).is_some_and(|p| p.is_match(s))
}

/// Go `nodeadmMayHold` (nodes.go:69): a CN nodeadm's bearer may sign or
/// revoke.
pub fn nodeadm_may_hold(cn: &str) -> bool {
    cluster_cn(cn.as_bytes()) || cn == FRONTDOOR_CN || cn == NODEADM_CN
}

const NOT_ONE_CSR: &str = "csr must be one PEM CERTIFICATE REQUEST block";
const NOT_P256: &str = "the csr's key must be ECDSA P-256";
const NO_ALT_NAMES: &str = "the csr must carry no alternative names";
/// Go `oidSAN` (nodes.go:145).
const OID_SAN: [u32; 4] = [2, 5, 29, 17];

/// Go `checkNodeRequest` (nodes.go:93): refuses (before Vault) a role the
/// bearer may not sign (the invites' bearer: node-worker / node-control;
/// nodeadm's: node-cluster, node-frontdoor, node-nodeadm; 403), a CN
/// outside the role's pattern (400), and any CSR but one signed P-256
/// request whose subject is exactly that CN with no SANs (400), in Go's
/// order with Go's texts. The CSR parser's own error text is discarded,
/// as Go does.
pub fn check_node_request(
    role: &str,
    cn: &str,
    csr_pem: &[u8],
    auth: &Authorized<NodeBearer>,
) -> Result<(), OpError> {
    let nodeadm = auth.is_nodeadm();
    let ha = role == ROLE_NODE_CLUSTER || role == ROLE_NODE_FRONTDOOR || role == ROLE_NODE_NODEADM;
    if nodeadm && !ha {
        return Err(OpError::refuse(
            403,
            "nodeadm's bearer signs only node-cluster, node-frontdoor and node-nodeadm",
        ));
    }
    if !nodeadm && ha {
        return Err(OpError::refuse(
            403,
            format!("only nodeadm's bearer signs {role}"),
        ));
    }
    match role {
        ROLE_NODE_CLUSTER => {
            if !cluster_cn(cn.as_bytes()) {
                return Err(OpError::refuse(
                    400,
                    "common_name must be <server id>.cluster.portcullis.internal",
                ));
            }
        }
        ROLE_NODE_FRONTDOOR => {
            if cn != FRONTDOOR_CN {
                return Err(OpError::refuse(
                    400,
                    format!("common_name must be {FRONTDOOR_CN}"),
                ));
            }
        }
        ROLE_NODE_NODEADM => {
            if cn != NODEADM_CN {
                return Err(OpError::refuse(
                    400,
                    format!("common_name must be {NODEADM_CN}"),
                ));
            }
        }
        ROLE_NODE_WORKER => match worker_id(cn.as_bytes()) {
            Some(id) if id != b"primary" => {}
            _ => {
                return Err(OpError::refuse(
                    400,
                    format!("common_name must be <server id>.{NODE_DOMAIN}"),
                ))
            }
        },
        ROLE_NODE_CONTROL => {
            if cn != CONTROL_CN {
                return Err(OpError::refuse(
                    400,
                    format!("common_name must be {CONTROL_CN}"),
                ));
            }
        }
        _ => {
            return Err(OpError::refuse(
                403,
                "only the node-worker and node-control roles are signed here",
            ))
        }
    }
    let Some((b, rest)) = gocompat::pem::decode(csr_pem) else {
        return Err(OpError::refuse(400, NOT_ONE_CSR));
    };
    if b.type_ != b"CERTIFICATE REQUEST" || !gocompat::strings::trim_space(rest).is_empty() {
        return Err(OpError::refuse(400, NOT_ONE_CSR));
    }
    let Ok(csr) = parse_csr(&b.bytes) else {
        return Err(OpError::refuse(400, NOT_ONE_CSR));
    };
    // A key outside supportedCSRKey is refused before its signature is
    // checked (P-224 and ML-DSA verify in Go but not in the Rust port).
    if !supported_csr_key(csr.public_key.as_ref()) {
        return Err(OpError::refuse(400, NOT_P256));
    }
    if csr.check_signature().is_err() {
        return Err(OpError::refuse(400, NOT_ONE_CSR));
    }
    if !matches!(
        csr.public_key,
        Some(PublicKey::Ecdsa {
            curve: Curve::P256,
            ..
        })
    ) {
        return Err(OpError::refuse(400, NOT_P256));
    }
    if csr.subject.common_name != cn || csr.subject.names.len() != 1 {
        return Err(OpError::refuse(
            400,
            format!("the csr's subject must be exactly CN={cn}"),
        ));
    }
    if !csr.dns_names.is_empty()
        || !csr.ip_addresses.is_empty()
        || !csr.email_addresses.is_empty()
        || !csr.uris.is_empty()
    {
        return Err(OpError::refuse(400, NO_ALT_NAMES));
    }
    if csr.extensions.iter().any(|e| e.id.is(&OID_SAN)) {
        return Err(OpError::refuse(400, NO_ALT_NAMES));
    }
    Ok(())
}

/// Go `nodeCertResult` (nodes.go:79): a signed node certificate and the
/// pki_node CA.
#[derive(Debug, Clone)]
pub struct NodeCertResult {
    pub pem: String,
    pub serial: String,
    pub not_after: Time,
    pub ca: String,
}

impl Discard for NodeCertResult {
    fn discard(&mut self) {}
}

fn pem_cert(der: &[u8]) -> String {
    let block = gocompat::pem::Block {
        type_: b"CERTIFICATE".to_vec(),
        headers: Default::default(),
        bytes: der.to_vec(),
    };
    let pem = gocompat::pem::encode_to_memory(&block).unwrap_or_default();
    String::from_utf8_lossy(&pem).into_owned()
}

/// Go `(*Config).signNodeCert` (nodes.go:149): `check_node_request`, then
/// pki_node's CA (`ca_cert`), then `pki_node/sign/<role>` for `cn` with
/// `NODE_TTL` (node-nodeadm adds its one fixed `alt_names` and
/// `exclude_cn_from_sans`), the answer checked by `sign_on` (issuer =
/// pki_node's CA, not a CA and exactly the role's extended key usages
/// (`node_role_eku`), validity, serial; no client shape) and here: no IP,
/// exactly the role's SANs (`vault_cn_san` of the CN, node-nodeadm
/// `vault_dns_san` of `NODEADM_SAN`).
pub async fn sign_node_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    role: &str,
    cn: &str,
    csr_pem: &str,
    auth: &Authorized<NodeBearer>,
) -> Result<NodeCertResult, OpError> {
    check_node_request(role, cn, csr_pem.as_bytes(), auth)?;
    // Every role check_node_request admits has its usages; any other is
    // refused as check_node_request refuses it.
    let Some(eku) = node_role_eku(role) else {
        return Err(OpError::refuse(
            403,
            "only the node-worker and node-control roles are signed here",
        ));
    };
    let ca = ca_cert(cfg, ctx, MOUNT_NODE).await?;
    let mut extra: Vec<(&str, &[u8])> = Vec::new();
    if role == ROLE_NODE_NODEADM {
        // Its serving name is its one SAN (the Hub and the front door
        // verify it); enroll's policy admits exactly these two values.
        extra.push(("alt_names", NODEADM_SAN.as_bytes()));
        extra.push(("exclude_cn_from_sans", &b"true"[..]));
    }
    let signed = sign_on(
        &cfg.vault,
        &cfg.clock,
        ctx,
        MOUNT_NODE,
        role,
        cn,
        csr_pem.as_bytes(),
        NODE_TTL,
        SignWant {
            ca: Some(&ca),
            client: false,
            node: true,
            eku,
        },
        &extra,
    )
    .await?;
    let leaf = &signed.leaf;
    // Exactly the role's SANs: one non-critical SAN extension holding
    // only DNS:<cn> (Vault adds the CN, a hostname for every node role),
    // or for node-nodeadm only DNS:nodeadm.portcullis-nodeadm.svc.
    let san_ok = if role == ROLE_NODE_NODEADM {
        vault_dns_san(leaf, NODEADM_SAN)
    } else {
        vault_cn_san(leaf, cn)
    };
    if !san_ok {
        return Err(OpError::failed(format!(
            "vault sign on {MOUNT_NODE}: the certificate names other alternative names"
        )));
    }
    log(&[
        b"node certificate ",
        signed.serial.as_bytes(),
        b" for ",
        cn.as_bytes(),
        b" (",
        role.as_bytes(),
        b")",
    ]);
    Ok(NodeCertResult {
        pem: pem_cert(&leaf.raw),
        serial: signed.serial.clone(),
        not_after: leaf.not_after,
        ca: pem_cert(&ca.raw),
    })
}

/// `revoke`'s body: `map[string]interface{}{"serial_number": s}`.
struct RevokeBody<'a>(&'a [u8]);

impl GoEncode for RevokeBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "serial_number", &GoStr(self.0));
        e.end_object();
    }
}

/// Go `(*Config).revokeNodeCert` (nodes.go:200): revokes `serial` on
/// pki_node. Not Vault's serial form or unknown: 404; already revoked: a
/// log line, nothing written (before any role check); a certificate that
/// doesn't chain to pki_node's root: 403; with nodeadm's bearer one
/// nodeadm may not hold ([`nodeadm_may_hold`]): 403; expired more than
/// `SIGN_SKEW` ago: 409 without a revoke; otherwise Vault is asked, its
/// own expired answer is the 409 near the certificate's end, an answer
/// that doesn't confirm it 503; then pki_node's CRL is rotated (a failure
/// is only logged). Any node role's certificate is accepted (node-worker,
/// node-control, node-link, nodeadm's).
pub async fn revoke_node_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    serial: &str,
    auth: &Authorized<NodeBearer>,
) -> Result<(), OpError> {
    let s = gocompat::strings::to_lower(gocompat::strings::trim_space(serial.as_bytes()));
    let not_found = || OpError::refuse(404, "no such certificate");
    if !serial_ok(&s) {
        return Err(not_found());
    }
    // serialRe admits ASCII only.
    let s = String::from_utf8_lossy(&s).into_owned();
    let Some(ic) = lookup_issued(&cfg.vault, ctx, MOUNT_NODE, &s).await? else {
        return Err(not_found());
    };
    // Idempotent: already revoked succeeds before any role check.
    if ic.revoked {
        log(&[b"node certificate ", s.as_bytes(), b": already revoked"]);
        return Ok(());
    }
    let cert = parse_certificate(&ic.der)
        .map_err(|e| OpError::failed(format!("parsing certificate {s}: {e}")))?;
    let ca = ca_cert(cfg, ctx, MOUNT_NODE).await?;
    if !issued_by(&cert, &ca) {
        return Err(OpError::refuse(
            403,
            "the certificate doesn't chain to pki_node",
        ));
    }
    if auth.is_nodeadm() && !nodeadm_may_hold(&cert.subject.common_name) {
        return Err(OpError::refuse(
            403,
            "nodeadm's bearer revokes only node-cluster, node-frontdoor and node-nodeadm certificates",
        ));
    }
    if expired_beyond_skew(Time::from_system_time((cfg.clock)()), &cert) {
        return Err(err_cert_expired());
    }
    let path = format!("{MOUNT_NODE}/revoke");
    let answer = vault_write(&cfg.vault, ctx, path.as_bytes(), &RevokeBody(s.as_bytes()))
        .await
        .map_err(|e| OpError::from(e).wrap(&format!("revoke {s} on {MOUNT_NODE}: ")))?;
    if revoke_refused_expired(answer.as_ref(), &s)
        && near_expiry(Time::from_system_time((cfg.clock)()), &cert)
    {
        return Err(err_cert_expired());
    }
    if !revoke_confirmed(answer.as_ref()) {
        return Err(err_revoke_unconfirmed());
    }
    log(&[b"revoked node certificate ", s.as_bytes()]);
    if let Err(e) = rotate_crl(&cfg.vault, ctx, MOUNT_NODE).await {
        log(&[
            b"WARNING: ",
            MOUNT_NODE.as_bytes(),
            b"/crl/rotate after revoking ",
            s.as_bytes(),
            b" failed: ",
            &e,
        ]);
    }
    Ok(())
}

// ---------------------------------------------------------------- the routes

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct NodeSignReq: "struct { Role string \"json:\\\"role\\\"\"; CommonName string \"json:\\\"common_name\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        pub role: String => "role",
        pub common_name: String => "common_name",
        pub csr: String => "csr",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct NodeRevokeReq: "struct { Serial string \"json:\\\"serial\\\"\" }", "" {
        pub serial: String => "serial",
    }
}

/// `signNode(ctx, role, cn, csrPEM, nodeadm)`: Go's `nodeadm` flag is the
/// request's proof ([`node_authorized`]).
pub type NodeSignOp = Arc<
    dyn Fn(OpCtx, String, String, String, Authorized<NodeBearer>) -> OpFuture<NodeCertResult>
        + Send
        + Sync,
>;
/// `revokeNode(ctx, serial, nodeadm)`, the flag likewise the proof.
pub type NodeRevokeOp =
    Arc<dyn Fn(OpCtx, String, Authorized<NodeBearer>) -> OpFuture<()> + Send + Sync>;

/// Go's injected function fields (invite.go:179-180); None = 503.
#[derive(Default, Clone)]
pub struct NodeOps {
    pub sign: Option<NodeSignOp>,
    pub revoke: Option<NodeRevokeOp>,
}

/// main.go:694-695 `inv.signNode = cfg.signNodeCert`, `inv.revokeNode =
/// cfg.revokeNodeCert`.
pub fn wire_nodes(cfg: &Arc<CertConfig>, ops: &mut NodeOps) {
    let c = cfg.clone();
    ops.sign = Some(Arc::new(
        move |ctx: OpCtx, role: String, cn: String, csr: String, auth: Authorized<NodeBearer>| {
            let c = c.clone();
            Box::pin(async move { sign_node_cert(&c, &ctx, &role, &cn, &csr, &auth).await })
        },
    ));
    let c = cfg.clone();
    ops.revoke = Some(Arc::new(
        move |ctx: OpCtx, serial: String, auth: Authorized<NodeBearer>| {
            let c = c.clone();
            Box::pin(async move { revoke_node_cert(&c, &ctx, &serial, &auth).await })
        },
    ));
}

/// handleNodeSign's answer struct (nodes.go:303).
struct NodeAnswer<'a>(&'a NodeCertResult);

impl GoEncode for NodeAnswer<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "certificate", &GoStr(r.pem.as_bytes()));
        e.field(&mut first, "serial", &GoStr(r.serial.as_bytes()));
        e.field(
            &mut first,
            "not_after",
            gocompat::gotime::format_rfc3339(r.not_after).as_str(),
        );
        e.field(&mut first, "ca", &GoStr(r.ca.as_bytes()));
        e.end_object();
    }
}

/// The node routes (Go `inviteService`'s node part).
pub struct NodeApi {
    api_secret: Zeroizing<Vec<u8>>,
    nodeadm_secret: Zeroizing<Vec<u8>>,
    ops: NodeOps,
    op_timeout: Duration,
}

impl NodeApi {
    /// `nodeadm_secret` empty = nodeadm's bearer off (Go's "").
    pub fn new(
        api_secret: Zeroizing<Vec<u8>>,
        nodeadm_secret: Zeroizing<Vec<u8>>,
        ops: NodeOps,
    ) -> NodeApi {
        NodeApi {
            api_secret,
            nodeadm_secret,
            ops,
            op_timeout: CERT_OP_TIMEOUT,
        }
    }

    /// Go's tests set `certOpTimeout` (a var there).
    #[cfg(feature = "test-hooks")]
    pub fn with_timeout(mut self, op: Duration) -> NodeApi {
        self.op_timeout = op;
        self
    }

    /// Go `handleNodeSign` (nodes.go:273).
    pub async fn sign(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match node_authorized(req, &self.api_secret, &self.nodeadm_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.sign.clone() else {
            return crate::answer::json_error(503, b"node certificates unavailable");
        };
        let r: NodeSignReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        // Refused before Vault (and before op), with the request's own text.
        if let Err(e) = check_node_request(&r.role, &r.common_name, r.csr.as_bytes(), &auth) {
            return action_failed(ROUTE_NODE_SIGN, "node sign", b"a node", e);
        }
        let cn = r.common_name.clone();
        let (role, csr) = (r.role, r.csr);
        let proof = auth.clone();
        let res = with_deadline(&auth, ROUTE_NODE_SIGN, &req.ctx, self.op_timeout, {
            let cn = cn.clone();
            move |ctx| op(ctx, role, cn, csr, proof)
        })
        .await;
        match res {
            Err(e) => action_failed(ROUTE_NODE_SIGN, "node sign", cn.as_bytes(), e),
            Ok(res) => crate::answer::write_created(&NodeAnswer(&res)),
        }
    }

    /// Go `handleNodeRevoke` (nodes.go:311).
    pub async fn revoke(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match node_authorized(req, &self.api_secret, &self.nodeadm_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.revoke.clone() else {
            return crate::answer::json_error(503, b"node revocation unavailable");
        };
        let r: NodeRevokeReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let serial = r.serial;
        let proof = auth.clone();
        let res = with_deadline(
            &auth,
            ROUTE_NODE_REVOKE,
            &req.ctx,
            self.op_timeout,
            move |ctx| op(ctx, serial, proof),
        )
        .await;
        if let Err(e) = res {
            return action_failed(ROUTE_NODE_REVOKE, "node revoke", b"a node", e);
        }
        let mut header = Header::new();
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 204,
            header,
            body: AnswerBody::default(),
        }
        .into()
    }

    /// Runs the route `pattern` (one of [`ROUTES`]); None = not one of
    /// this module's.
    pub async fn dispatch(
        &self,
        pattern: &str,
        req: &Request,
        body: &mut Body<'_>,
    ) -> Option<Reply> {
        Some(match pattern {
            ROUTE_NODE_SIGN => self.sign(req, body).await,
            ROUTE_NODE_REVOKE => self.revoke(req, body).await,
            _ => return None,
        })
    }
}
