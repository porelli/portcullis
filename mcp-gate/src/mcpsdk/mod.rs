//! internal/mcpsdk and go-sdk v1.9.1: the gate's one place for the SDK.
//!
//! Task 9 ports sdk.go's decode helpers ([`sdk`]) and the param types
//! they decode into ([`params`]); the server side (jsonrpc framing, SSE,
//! cursors) lands with its own task.

pub mod params;
pub mod sdk;

pub use sdk::{
    call_params, decode, initialize_version, name, CallParamsError, DecodeFailed, Message,
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_PARSE_ERROR,
    CODE_UNSUPPORTED_PROTOCOL_VERSION, META_KEY_PROTOCOL_VERSION,
};
