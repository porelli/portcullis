#![no_main]
//! `wg_fuzz::harness::link_connect` (seeds: `fuzz/seeds/link_connect/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::link_connect(data));
