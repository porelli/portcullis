#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| mcp_gate_fuzz::harness::hubapi_answers(data));
