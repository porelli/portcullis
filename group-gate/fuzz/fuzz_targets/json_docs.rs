#![no_main]
//! `group_gate_fuzz::harness::json_docs` (seeds: `fuzz/seeds/json_docs/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::json_docs(data));
