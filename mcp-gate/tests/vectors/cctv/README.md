# C2SP age testkit (data)

`testdata/` is a byte copy of the 147 vectors of `c2sp.org/CCTV/age`
v0.0.0-20260829155415-4448f2097b2d (https://github.com/C2SP/CCTV, subdir
`age`, commit 4448f2097b2daa812c91a26141f9f36c2096b9ca), the module
filippo.io/age v1.4.0 tests against (`testkit_test.go`), copied from the
local Go module cache. Never edited or regenerated here; `.gitattributes`
keeps the files byte-exact.

Licence: the vectors are available under 0BSD, CC0 1.0 or the Unlicense
(the module's README); `LICENSE` is the module's BSD-3-Clause licence
(`internal/LICENSE`, The age Authors / The C2SP Authors), kept with the copy.

Used by `tests/age.rs` `age_cctv_vectors` (Rust) and
`internal/config/oracle_age_test.go` (Go's outcome per file, in
`tests/vectors/oracle/age_decrypt.json.gz`). The gate holds one X25519
identity, so each file is decrypted with each of its X25519 identities
alone (the gate's own identity when it lists none): the result is compared
with Go's, not with the file's `expect`, which assumes all its identities
at once.
