# Accepted differences

Each file pins one case where Rust refuses what Go does differently (PORTING.md "Deny-side classes" and "Reviewed exceptions"): the input (a cursor's base64url and hex, or a recipe with its length and FNV-1a 64), Go's outcome, Rust's refusal kind and text, and the test that replays it. Never regenerated.

| File | Class | Go | Rust | Test |
|------|-------|----|------|------|
| `gob_go_panic_ign_struct_overflow.json` | E1 | the cursor panics in encoding/gob; the process dies | refused with Go's panic text | rust-shared/gocompat/tests/gob.rs `gob_accepted_pins`, `gob_go_panic_rust_refuses` |
| `gob_budget_shared_chain.json` | R6 | accepted after 1.5 s of CPU | refused past 2^24 compile steps | `gob_accepted_pins`, `gob_budget_refused_r6` |
| `gob_nesting_10001.json` | R6 | accepted | refused past 10,000 nested values | `gob_accepted_pins`, `gob_value_nesting_edge` |
| `gob_nesting_3000000.json` | R6 | fatal stack overflow; the process dies | refused past 10,000 nested values | `gob_accepted_pins`, `gob_value_nesting_edge` |
| `gob_map_pairs_2p24_plus1.json` | R6 | accepted after 0.14 s of CPU | refused past 2^24 empty map pairs | `gob_accepted_pins`, `gob_map_pairs_edge` |
| `gob_map_pairs_2p62.json` | R6 | spins for ever | refused past 2^24 empty map pairs | `gob_accepted_pins`, `gob_map_pairs_edge` |
| `jose_akp_private_seed_mismatch.json` | R7 | JWKS refused (`not a JWK set`): the old set kept | the empty set: nothing verifies until the next refresh | mcp-gate/tests/jose.rs `jose_accepted_pins`, `jwks_vectors` |
| `jose_akp_private_ok_beside_rsa.json` | R7 | accepted: r1 kept, the private ML-DSA key dropped | the empty set: r1's tokens refused until the next refresh | `jose_accepted_pins`, `jwks_vectors` |
| `jose_akp_private_mismatch_beside_rsa.json` | R7 | JWKS refused (`not a JWK set`): the old set kept | the empty set: nothing verifies until the next refresh | `jose_accepted_pins`, `jwks_vectors` |
| `protocol_r5_initialize_protocolversion.json` | R5 | accepted: checks `PROTOCOLVERSION` 2025-06-18, the SDK reads `protocolVersion` 2026-07-28x | 400, -32600, the decoy-key text | mcp-gate/tests/protocol.rs `r5_decoy_keys_refused`, `protocol_vectors` |
| `protocol_r5_meta.json` | R5 | accepted: the `_meta` check reads `_META`'s 2025-11-25 (maps merged), the SDK `_meta`'s 2026-07-28 | 400, -32600, the decoy-key text | `r5_decoy_keys_refused`, `protocol_vectors` |
| `protocol_r5_mcp_name.json` | R5 | accepted: `Mcp-Name: b` checked against `NAME`, the SDK serves `name` a | 400, -32600, the decoy-key text | `r5_decoy_keys_refused`, `protocol_vectors` |
