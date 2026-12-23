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
| `vpndoc_trailing_close.json` | `vpndoc-trailing-close`: a vpn.json document followed by `}` or `]` → "vpn.json: trailing data" | `tests/vpndoc.rs` (`vpndoc_parse_vectors`, `vpndoc_lookup_vectors`, `deny_side_classes_pinned`) |
| `vpndoc_duplicate_key_bytes.json` | `vpndoc-duplicate-key-bytes`: two built-in peers whose keys decode to the same 32 bytes → "vpn.json: builtin.peers[<i>].public_key: duplicate key" | `tests/vpndoc.rs` (same tests) |
| `cli_qr_too_long.json` | `qr-too-long`: `wg qr` input no QR code holds → "wg qr: the text is too long for a QR code", exit 2 (Go panics, exit 2) | `tests/cli.rs` (`cli_vectors`) |
| `linkcsr_rsa_text.json` | `linkcsr-rsa-text`: an rsaEncryption PKCS#8 envelope with a PKCS#1 key Go refuses → "the TLS key isn't a P-256 key" (Go: "… holds no PKCS#8 key …"), exit 1 both | `tests/cli.rs` (`linkcsr_key_vectors`) |
| `env_non_utf8.json` | `env-non-utf8`: a non-UTF-8 WG_* value with an env-reading subcommand → "wg: <name> must be valid UTF-8", exit 2 (Go uses the bytes; recorded outcomes per case) | `tests/cli.rs` (`env_non_utf8_pinned`) |
