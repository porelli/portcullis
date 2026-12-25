# Accepted differences

Each file pins one case where Rust refuses what Go does differently (PORTING.md "Deny-side classes" and "Reviewed exceptions"): the input, Go's outcome, Rust's outcome, and the test that holds it. Never regenerated.

| File | Class | Go | Rust |
|------|-------|----|------|
| `gob_go_panic_ign_struct_overflow.json` | E1 | the cursor panics in encoding/gob; the process dies | refused with Go's panic text |
| `gob_budget_shared_chain.json` | R6 | accepted after 1.49 s of CPU | refused past 2^24 compile steps |
