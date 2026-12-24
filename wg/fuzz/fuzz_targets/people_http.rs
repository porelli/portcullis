#![no_main]
//! `wg_fuzz::harness::people_http` (seeds: `fuzz/seeds/people_http/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::people_http(data));
