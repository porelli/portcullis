# hostcare: security

`hostcare` keeps a server's host patched (contract §21). A systemd timer runs
it **as root**, so a bug an attacker can reach would be a way onto the host
itself. These are the rules the crate is held to and how each is checked. The
defences shared with the other Rust crates are described in
`/group-gate/SECURITY.md`.

## Rules

- **Never a daemon, never the network.** One run, then it exits. It opens no
  socket of any kind.
- **argv only.** It reads no configuration from the environment; the
  `test-hooks` build's `HOSTCARE_TEST_*` variables are the one exception, and
  a release build with that feature doesn't compile (`src/lib.rs`).
- **Fail closed.** Unknown, unreadable or invalid input means report only and
  never reboot.
- **No unsafe code**, and no panics on input: `[lints]` in `Cargo.toml`.

## Checks

| Defence | What it stops | Checked by |
|---|---|---|
| Security lints | panics on input, silent overflow / truncation, unsafe code | CI `hostcare-rust`: clippy `-D warnings`; `[lints]` = `/.github/ci/rust-lints.toml` |
| Supply chain (cargo-deny, `/deny.toml`) | known-vulnerable, unmaintained or yanked crates; non-crates.io sources; incompatible licences | CI `hostcare-rust` |
| Release build without test hooks | a hook in the shipped binary | `compile_error!` in `src/lib.rs`; CI `hostcare-rust` release clippy and image build |
| Image | anything but the two binaries; a writable or dynamically linked one; missing RELRO / NX stack | CI `hostcare-rust`: `.github/ci/hostcare-image.sh` |

The image (`Dockerfile`) is `FROM scratch` with `/hostcare-linux-amd64` and
`/hostcare-linux-arm64`. It is never run as a service: the installer creates a
container from it and copies the host's binary out.
