#![no_main]
//! `wg_fuzz::harness::netstack_inbound` (seeds: `fuzz/seeds/netstack_inbound/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::netstack_inbound(data));
