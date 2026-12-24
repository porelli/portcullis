# group-gate: security hardening

group-gate decides every forward-auth request, so a bug that an attacker can
reach must not become a way in, a crash or a resource sink. This file lists
the defences that keep that true in the Rust gate and how each is checked.
The checks are written to be reused: enroll, wg and mcp-gate get the same
ones when they are ported to Rust. The docs site's *Testing* page
(`docs/operations/testing.md`, "Rust hardening") is the operator-facing
summary.

| Defence | What it stops | Where | Checked by |
|---|---|---|---|
| Supply chain (cargo-deny) | known-vulnerable, unmaintained, unsound or yanked crates; non-crates.io sources; incompatible licences | `/deny.toml` (repo root, shared) | CI `gate-rust` "Rust hardening (clippy, lints, cargo deny, fuzz lock, seeds)" |
| Security lints | panics on input, silent overflow / truncation, unsafe code | `[lints]` in `Cargo.toml` = `/.github/ci/rust-lints.toml` | CI `gate-rust` "Rust hardening (clippy, lints, cargo deny, fuzz lock, seeds)" |
| Fuzzing | crashes, hangs and invariant breaks in the attacker-facing parsers | `fuzz/` (cargo-fuzz targets, seeds, harness) | CI `gate-fuzz` (60 s a target); `cargo test` replays seeds and regressions |
| Container | a foothold after a compromise | `Dockerfile` (scratch), compose / chart wiring | CI `gate-rust` image check, `build-and-test` runtime check, `tests/k8s_hardening.py` |

The shared script `.github/ci/rust-hardening.sh` runs every check that is the
same for all Rust crates: `install-deny`, `install-fuzz`, `deny <crate>`,
`clippy <crate>`, `lints <crate>`, `locks <crate>`, `seeds <crate>`,
`container <spec> <service>` and `fuzz <crate> <secs>`. A ported crate adds
its calls to its own CI job. `tests/lint_rust_ci.sh` (unit-tests) fails when
one of group-gate's hardening steps leaves its job. `.github/ci/rust-image-check.sh <image> <uid:gid> <binary>
[<extra>…]` is the shared image check.

## Supply chain

`/deny.toml` sits at the repo root and is shared by every Rust crate. CI runs
it on `group-gate/Cargo.lock` and on `group-gate/fuzz/Cargo.lock`:

- **advisories**: any RustSec advisory fails the build. That covers
  vulnerabilities, and also unmaintained and unsound crates
  (`unmaintained = "all"`, `unsound = "all"`). A yanked version fails too.
  The advisory database is fetched on every run.
- **sources**: only the crates.io index is allowed (`unknown-registry` and
  `unknown-git` are `deny`, and no git source is allowed).
- **licenses**: MIT, Apache-2.0 (with or without the LLVM exception),
  BSD-2/3-Clause, ISC, MPL-2.0, Unicode-3.0 and Zlib are allowed. This
  matches the dependency rule in CLAUDE.md (MIT / BSD / Apache-2.0 / MPL-2.0;
  the repo has no LICENSE file of its own). Anything else fails, and so does
  an unknown or missing licence. Our own crates are `publish = false` and
  are skipped.
- **bans**: wildcard versions are refused, and so is any second crypto
  stack or C TLS library: `openssl`, `openssl-sys`, `openssl-src`,
  `native-tls`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `boring`,
  `boring-sys`, `mbedtls`, `mbedtls-sys` and `mbedtls-sys-auto` (the gate
  uses ring and the vendored pyca parser only). Duplicate versions are reported but don't fail; the one
  duplicate today is windows-sys, which is never built for the Linux targets.
- `[graph] targets` limits the check to what ships (x86_64 / aarch64 musl)
  and to the CI runner (x86_64 gnu).

**Exceptions** (each one also has its reason in `deny.toml`):

| Exception | Why |
|---|---|
| `libfuzzer-sys`: NCSA licence | It bundles LLVM's libFuzzer, which is under the University of Illinois/NCSA licence (permissive, BSD-style). Only the fuzz targets link it, and they are never built into an image. |

There are no advisory ignores.

**Pinned tools** (`.github/ci/rust-tools.env`): cargo-deny **0.22.3** and
cargo-fuzz **0.13.2** are the Linux x86_64 musl release assets, and each
download must match its sha256 before it is unpacked. cargo-deny's hash comes
from its release's `.sha256` asset. cargo-fuzz publishes no hash, so its hash
was recorded from the release asset when it was pinned. They install into `$RUST_TOOLS_DIR` (default `$RUNNER_TEMP/rust-tools`, with no shared fallback such as /tmp). That directory must be owned by the current user and not group- or world-writable. The tools run by absolute path; only `fuzz` puts the directory on PATH, after that check, so cargo finds `cargo fuzz`. The fuzz toolchain
is **nightly-2026-12-15** (cargo-fuzz needs nightly for its sanitizer
flags), installed by rustup. Nothing nightly-built ever ships. To bump a
tool, change its version and hash together.

## Lints

These lints live in the `[lints]` table of `Cargo.toml`. CI fails if the table
differs from the shared `.github/ci/rust-lints.toml` by even one entry
(Cargo has no lint inheritance without a workspace, and each crate builds
alone in its own image). Clippy runs with `--all-targets -- -D warnings`, so
every lint below is an error:

| Lint | Why (request paths) |
|---|---|
| `unsafe_code = "forbid"` | No unsafe block anywhere. The vendored `cryptography-x509` forbids it too (its `lib.rs`), so `forbid` holds with no `deny` fallback. |
| `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`, `unimplemented` | No panic on any input. A request that hit one would be a 500 (the server catches it, R8), and it would also be a bug class we don't want. |
| `indexing_slicing`, `get_unwrap` | No out-of-bounds panic on slices: use `get`, `split_at_checked` or iterators. |
| `string_slice` | `&s[a..b]` on a `str` panics at a non-char boundary. Clippy's `indexing_slicing` doesn't cover `str`, and header values are attacker-chosen. |
| `arithmetic_side_effects` | No overflow or division by zero: use checked or saturating arithmetic. Release builds also keep `overflow-checks = true`. |
| `as_conversions` | No silent truncation or sign change: use `try_from`, `u32::from(char)`, or `num_traits::ToPrimitive` for floats. |
| `unchecked_time_subtraction` | `Instant - Duration` panics on underflow. |
| `mem_forget`, `dbg_macro` | No leaks, no debug output left behind. |

Test code relaxes the panic and indexing lints with a crate-level
`#![allow(…)]` in each `tests/*.rs` and in `#[cfg(test)]` modules: fixed
vectors are the input there, not requests.

**What turning them on found and fixed** (no behaviour change: the
vectors, `tests/diff_fixed.rs` and `tests/diff_fixed_answers.rs` are
unchanged and green):

- `as_conversions` (27 sites in `src/`): `char as u32` became `u32::from`
  (pyfmt, paths, pyjson, pynum, pyprintable, pyunicode). Integer widenings
  became `try_from` (pages' base64, rules `MethodSet::len`, session's
  base64url, pyhttp's read lengths). The float conversions became
  `num_traits::ToPrimitive` (metrics' gauges and their integral formatting,
  pages' `py_int_text`, x509's timestamps; `to_i64` truncates like `as`
  inside the checked ranges and maps -0.0 to 0 as before). That removed the
  last `cast_possible_truncation` / `cast_precision_loss` allows.
- `string_slice` (4 sites, `pyfmt::py_float_repr`): the mantissa and
  exponent slices around the `e` became `split_once('e')`. They were safe
  (ASCII from `format!`), but now nothing has to prove it.
- `unchecked_time_subtraction` and `mem_forget`: test code only
  (`tests/log_port.rs`, and the deliberate leak of a hostile rule in
  `tests/rules.rs`), allowed there.
- The existing lints (`unwrap_used` … `arithmetic_side_effects`) were
  already clean.

## Fuzzing

`fuzz/` is a cargo-fuzz crate (its own workspace and Cargo.lock). Its targets
are thin wrappers around `fuzz/src/harness.rs`, which feeds raw bytes to
what group-gate parses from a request or from the network:

| Target | Input | Invariant checked besides "no panic / overflow / hang" |
|---|---|---|
| `client_cert` | `X-Forwarded-Tls-Client-Cert` / `-Info` (URL-encoded PEM, the Info text): leaf parse, CN, serials, issuer check | — |
| `x509_der` | DER / PEM certificates and CRLs (a CRL comes over plain http): parse, names, validity, CRL extensions and signatures | — |
| `token` | `X-Forwarded-Access-Token` (unverified JWT claims): amr, session id, impersonation claims | — |
| `request_path` | request target / `X-Forwarded-Uri` / `-Host` / `-For`: gate path, path candidates (percent-decoding, dot segments), path groups, sign-in paths, VPN core classes, hostnames, IPv4 | the step-up return path is `/` or a same-host path (never `//`, `\`, `%5c`, a byte outside 0x21–0x7e, > 2048 bytes) |
| `public_guard` | the public guard's URI (path + query) and headers (Cookie, credential headers): PHP name normalisation, credential detection, public path match | — |
| `rules` | a sign-in rule (JSON) and method sets: validation, `rule_satisfied`, alternatives, step-up choice | `rule_satisfied` = some alternative ⊆ the session's methods |
| `json_docs` | the Hub's documents (policy, vpn.json, impersonation, user attributes): Python `json.loads` semantics, depth limits, each document's validation | — |
| `http_response` | a CRL server's raw HTTP answer, read as http.client would | — |
| `decide` | a whole forward-auth request (method, target, header bytes) through `handler::decide` on a gate with a v7 policy (app hosts, path groups, public paths, an extra domain, VPN hosts) and ready CRLs | every header the gate builds is sendable, checked on `do_get`'s own answer before `header_check` (which would turn a bad one into a fail-closed 500 and hide it), for requests hyper can deliver (httparse refuses control bytes but TAB in a header value, so such a request never reaches the gate); no allow on the gate's own paths without `X-Auth-Request-Preferred-Username`; `/metrics` series stay bounded (a label never follows the input) |

- **Builds** always run with debug assertions (`cargo fuzz … -a`), so
  overflow checks are on. The harness's ready CRL cache needs the
  `test-hooks` feature, which `src/lib.rs` refuses in an optimised build
  without them.
- **Seeds**: `fuzz/seeds/<target>/` holds at most 40 files a target,
  each ≤ 8 KiB. `fuzz/make_seeds.py` builds them from `tests/vectors/` and
  `tests/fixtures/pki/`: stdlib only, deterministic, run it again after a
  vector change (`python3 -I group-gate/fuzz/make_seeds.py`). CI gate-rust
  (`rust-hardening.sh seeds`) fails when the committed seeds differ from
  what it writes. libFuzzer grows its own corpus in a scratch directory and
  never writes here.
- **Regressions**: a crash input goes in `fuzz/regressions/<target>/` together
  with its fix. `tests/fuzz_regressions.rs` (stable, part of `cargo test`)
  replays every seed and every regression through the same harness. It
  also checks that every target has seeds, that `fuzz/Cargo.toml`'s
  `[[bin]]` targets (what `cargo fuzz list` prints) are exactly
  `harness::TARGETS`, and that the decide policy loads, because a refused
  policy would deny everything and leave the real paths unfuzzed.
- **Locks**: `fuzz/Cargo.lock` holds every version of `Cargo.lock`
  (`rust-hardening.sh locks`, CI gate-rust), so the fuzz build tests the
  versions that ship. A lock never holds two semver-compatible versions of
  one crate, so a version only the fuzz lock has is another range that a
  fuzz-only dependency needs (today getrandom 0.4, via cc's jobserver in
  libfuzzer-sys's build). The tests' `scraper` (the replays' HTML view)
  brings syn 2 beside the shipped syn 3, so `fuzz/Cargo.toml` lists the
  same `scraper` as a dev-dependency (never built by `cargo fuzz`) to hold
  those versions in its lock too.
- **Scratch files**: the decide target's gate reads its fixture files
  (CAs, map, policy) from `$TMPDIR/gg-fuzz-<pid>-<n>/` for the whole
  process, so the process never removes them. `rust-hardening.sh fuzz`
  points TMPDIR at its own scratch directory and removes it at the end; a
  `cargo test` leaves one such directory per run in the system temp dir.
- **CI** (`gate-fuzz`): installs the pinned nightly and cargo-fuzz, fetches
  `fuzz/Cargo.lock`'s crates (`cargo fetch --locked`), builds every target
  offline (`CARGO_NET_OFFLINE`), checks that `fuzz/Cargo.lock` didn't move, and runs each
  target for 60 s from its seeds. A crash fails the job and uploads its
  input as `gate-fuzz-crashes`.
- **Locally**:

  ```sh
  cd group-gate
  cargo +nightly-2026-12-15 fuzz run -a <target> /tmp/corpus/<target> fuzz/seeds/<target> -- -max_total_time=600
  ```

  or `bash ../.github/ci/rust-hardening.sh fuzz . 600` for all of them
  (Linux, with cargo-fuzz installed).

**Runs before this change**: all nine targets ran in parallel for 10.5
minutes each, locally on aarch64 macOS (nightly-2026-12-15, cargo-fuzz
0.13.2, `-a`, `-max_len=16384`, `-timeout=10`). There was no crash, timeout,
leak or invariant failure:

| Target | Runs | Coverage (edges) |
|---|---|---|
| client_cert | 2.56 M | 3006 |
| x509_der | 6.48 M | 4243 |
| token | 7.00 M | 1381 |
| request_path | 3.67 M | 2794 |
| public_guard | 0.64 M | 5288 |
| rules | 5.35 M | 1408 |
| json_docs | 4.08 M | 9110 |
| http_response | 4.67 M | 1053 |
| decide | 2.06 M | 10962 |

The stricter header invariant (above) fired at once on a request
whose username carried 0x02: the gate copies the username into
`X-Forwarded-User`, and `header_check` answered 500. No such request can
reach the gate (hyper's parser refuses the byte), so the harness now limits
the invariant to deliverable requests. The input is kept as
`fuzz/regressions/decide/5f9673f9…` so the limit stays in place. decide and
request_path then ran 10 more minutes each with the new invariants and
found nothing: decide 1.92 M runs (coverage 9941 edges), request_path
3.76 M runs (2779 edges).

(public_guard is the slowest: the public guard compiles the host's
`token_pattern` on every request, as the Python gate did. The pattern is
the Hub's, not the client's, and `pyre`'s size limits bound it.)

## Container

- **Image** (`Dockerfile`): `FROM scratch`. It holds only the static musl
  binary `/usr/local/bin/group-gate` and `/data` (10003:10001 0750), so
  there is no shell, libc, package manager or CA bundle. It runs as
  `USER 10003:10003`, and `CMD` is the binary alone. CI checks the image
  (`.github/ci/rust-image-check.sh` + `rust-image-files.py`, on `docker
  save`'s layers, so nothing Docker adds to a container counts): the user,
  the command, the exact file list (no whiteout, link or device), no
  setuid / setgid bit, a binary owned by root that the runtime uid can't
  write, and an ELF that is static (no interpreter) with a non-executable
  stack and full RELRO (PT_GNU_RELRO plus BIND_NOW; the musl target links
  static-pie with `-z relro -z now`). `tests/test_rust_image_files.py`
  proves each rule fails on a synthetic bad image. `.github/ci/gate-image-data.sh` checks
  `/data`'s owner and mode.
- **Compose** (`docker-compose.yml`, service `group-gate`): `cap_drop: [ALL]`,
  `security_opt: ["no-new-privileges:true"]` (the `x-hardening` anchor),
  `read_only: true`, `user: "10003:10003"` with `group_add ["10001",
  "10007"]` only, a tmpfs `/tmp`, `mem_limit` 128m, `pids_limit` 64, no
  published port and no engine socket. CI unit-tests checks the baseline on
  every service. build-and-test now also checks the running container
  against `.github/ci/container-specs/group-gate.json`
  (`rust-hardening.sh container`, which fails unless `docker compose ps -q`
  names exactly one group-gate container, then gives
  `.github/ci/rust-container-check.sh` its `docker inspect` and the
  `docker volume inspect` of its volumes):
  - the user and groups, read-only root, no capability, no-new-privileges,
    not privileged;
  - a named network only: no host or `container:` network, PID, IPC,
    UTS, user or cgroup namespace;
  - Docker's default seccomp profile (no `seccomp` entry, or
    `seccomp=builtin`); no AppArmor or `systempaths` `unconfined`, no
    `label=disable` or `label=type:` override; masked paths and read-only
    paths present, as Docker sets them by default;
  - no device or device rule, nothing published, PublishAllPorts off;
  - memory 128 MiB and 64 pids;
  - tmpfs `/tmp` only, and an allowlist of mount destinations, each with
    its type, its source (a bind's path in the checkout, a volume's name)
    and its read-write flag (only `/data` is writable); every volume
    driver `local` without options, so a volume created with
    `--opt o=bind --opt device=…` (a bind in disguise) fails;
  - at any destination, whatever the spec says, a source path, after
    `//` is collapsed and `.` / `..` resolved, that:
    - is or contains `docker.sock`, `containerd.sock` or `podman.sock`;
    - is or is under `/proc`, `/sys`, `/dev`, `/run/podman`,
      `/var/run/podman` or `/run/user/<uid>/podman`;
    - is `/`, `/var`, `/run`, `/var/run`, `/run/docker`, `/run/containerd`,
      `/var/run/docker` or `/var/run/containerd`.

  `tests/test_rust_container_check.sh` (CI unit-tests) proves each rule
  fails on a bad inspect or volume document (`//proc`, `/var//run`, a
  bind-option volume, `systempaths=unconfined`, two containers, …). Before this change the step only
  claimed "non-root, read-only" in its message.
- **Kubernetes** (`charts/portcullis/templates/group-gate.yaml` via
  `portcullis.deployment`): `runAsNonRoot`, uid/gid 10003,
  `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`,
  `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`,
  `automountServiceAccountToken: false`, `enableServiceLinks: false`; held
  by `tests/k8s_hardening.py` (and PSA restricted on e2e-k3s).
- The only writable paths are `/data` (the opened log) and `/tmp`. The gate
  never writes `/tmp`; the mount is kept as compose and the chart have it
  (`tests/k8s_parity.py` holds the mount lists equal). With no other file in
  the image, a compromised process has no tool to run from either.
