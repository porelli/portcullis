//! internal/authz: the request target ([`target`]), the token check
//! ([`check`], authz.go), the protocol checks ([`protocol`], protocol.go)
//! and the JWKS keyset ([`keyset`], keyset.go).

pub mod check;
pub mod keyset;
pub mod protocol;
pub mod target;

#[cfg(feature = "test-hooks")]
pub use check::token_shape_ok;
pub use check::{
    check, Admitted, Decision, DenyReason, Refusal, IMPERSONATED_MESSAGE, OFF_MESSAGE,
};
pub use protocol::{check_protocol, ProtoInfo, ProtoRefusal, DECOY_MESSAGE, DUPLICATE_MESSAGE};
pub use target::{from_http, normalize_host, target, BadTarget, Request};
