//! internal/mcpsdk and go-sdk v1.9.1: the gate's one place for the SDK.
//!
//! Task 9 ports sdk.go's decode helpers ([`sdk`]) and the param types
//! they decode into ([`params`]). Task 13 ports go-sdk's wire layer:
//! JSON-RPC messages ([`jsonrpc`]), the result types the gate relays
//! ([`protocol`]), SSE framing ([`sse`]) and list cursors with the gate's
//! cursor envelope ([`cursor`], ruling R8). Task 14 ports the server
//! ([`server`], [`streamable_server`], [`features`], [`elicit_schema`]),
//! Task 15 the client and its streamable HTTP transport ([`client`],
//! [`streamable_client`]).

pub mod auth;
pub mod client;
pub mod cursor;
pub mod elicit_schema;
pub mod features;
pub mod jsonrpc;
pub mod params;
pub mod protocol;
pub mod sdk;
pub mod server;
pub mod sse;
pub mod streamable_client;
pub mod streamable_server;

pub use sdk::{
    call_params, decode, initialize_version, name, CallParamsError, DecodeFailed, Message,
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_PARSE_ERROR,
    CODE_UNSUPPORTED_PROTOCOL_VERSION, META_KEY_PROTOCOL_VERSION,
};
