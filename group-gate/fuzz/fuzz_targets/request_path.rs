#![no_main]
//! `group_gate_fuzz::harness::request_path` (seeds: `fuzz/seeds/request_path/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::request_path(data));
