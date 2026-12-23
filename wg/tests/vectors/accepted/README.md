# Accepted deny-side classes

Each file here pins one deny-side class of `PORTING.md` "Deny-side
classes": inputs where Rust refuses although Go accepts (or refuses with
another text). The Rust tests compare every oracle case with Go's answer
and allow a difference only for the cases pinned here, with exactly the
answers pinned here. These files are written by hand, never by the oracle
(`oracleNonVectors` in `wg/oracle_test.go`).

| File | Class | Tests |
|------|-------|-------|
| `linkdoc_trailing_close.json` | `linkdoc-trailing-close`: a link.json document followed by `}` or `]` → "link.json: trailing data" | `tests/linkdoc.rs` (`linkdoc_parse_vectors`, `deny_side_trailing_close_pinned`) |
