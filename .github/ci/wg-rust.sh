#!/usr/bin/env bash
#
# wg-rust.sh <stage> — CI wg-rust's steps (the Rust wg, plan
# 2026-12-23-rust-wg; the Go one stays for the harness until Task 24):
# forwarder-rust's shape plus
# gate-rust's hardening steps for wg. Kept out of ci.yml for its size cap
# (tests/lint_ci_size.sh); every step stays pinned by tests/lint_rust_ci.sh
# (the job's call of each stage and the commands below). Run from the
# repository root.
#   gocompat   rust-crate-check.sh rust-shared/gocompat --all-features:
#              tests/x509.rs and tests/ssh.rs are feature-gated
#              (`#![cfg(feature = …)]`) and compile to nothing without it;
#              the required tests prove they ran.
#   hardening  group-gate/SECURITY.md's hardening for wg: clippy -D
#              warnings, [lints] = rust-lints.toml, cargo deny (pinned,
#              sha256; ring the only TLS crypto provider, no aws-lc-rs; on
#              Cargo.lock and fuzz/Cargo.lock), fuzz/Cargo.lock has every
#              version of Cargo.lock, the seeds are make_seeds.py's output
#              (the fuzzing itself: CI wg-fuzz).
#   crate      fmt, clippy, tests of wg; vectors_manifest (every .json.gz
#              decompresses to its MANIFEST.json sha256 / length) and
#              vectors_budget (tests/vectors ≤ 25 MiB, spec D21) and
#              deny_side_classes_pinned (every PORTING.md deny-side class
#              has its accepted/ pin and README row, both ways) must run.
#   scripts    rust-toolchains-match.sh, gocompat-copies.sh,
#              porting-go-tests.sh --strict wg (every Go test mapped, no
#              TODO / PARTIAL row).
#   image      wg/Dockerfile with BuildKit (wg/.dockerignore; the
#              harness-only Go wg/Go.Dockerfile has its own
#              Go.Dockerfile.dockerignore), then wg-image.sh
#              (User 10006:10006, Entrypoint ["/wg"], Cmd ["run"], only /wg
#              and /data drwxr-s--- 10006/10001) and rust-image-check.sh
#              (group-gate/SECURITY.md "Container"; /data=2750: the one
#              setgid entry allowed).
#   buildah    the setgid bit of /data must survive buildah too (Podman
#              builds wg with it): the same Dockerfile through buildah bud,
#              loaded into Docker and checked by wg-image.sh.
set -euo pipefail
stage="${1:?usage: wg-rust.sh gocompat|hardening|crate|scripts|image|buildah}"
ci="$(dirname "$0")"

case "$stage" in
  gocompat)
    RUST_CHECK_REQUIRE_TESTS="x509_csr_vectors x509_cert_vectors authorized_key_vectors small_order_list_is_dalek_weak_set" \
      bash "$ci/rust-crate-check.sh" rust-shared/gocompat --all-features
    ;;
  hardening)
    bash "$ci/rust-hardening.sh" clippy wg
    bash "$ci/rust-hardening.sh" lints wg
    bash "$ci/rust-hardening.sh" install-deny
    bash "$ci/rust-hardening.sh" deny wg
    bash "$ci/rust-hardening.sh" locks wg
    bash "$ci/rust-hardening.sh" seeds wg
    ;;
  crate)
    RUST_CHECK_REQUIRE_TESTS="vectors_manifest vectors_budget deny_side_classes_pinned" \
      bash "$ci/rust-crate-check.sh" wg
    ;;
  scripts)
    bash "$ci/rust-toolchains-match.sh"
    bash "$ci/gocompat-copies.sh"
    bash "$ci/porting-go-tests.sh" --strict wg
    ;;
  image)
    docker build -f wg/Dockerfile -t portcullis-wg:test wg
    bash "$ci/wg-image.sh" portcullis-wg:test
    RUST_IMAGE_ARGS='["run"]' bash "$ci/rust-image-check.sh" portcullis-wg:test 10006:10006 /wg /data=2750
    ;;
  buildah)
    command -v buildah >/dev/null || { echo "::error::buildah is not installed on this runner"; exit 1; }
    tar="${RUNNER_TEMP:?}/wg-buildah.tar"
    sudo buildah bud --layers=false -f wg/Dockerfile -t localhost/portcullis-wg:buildah wg
    sudo buildah push localhost/portcullis-wg:buildah "docker-archive:$tar:portcullis-wg:buildah"
    sudo chmod 0644 "$tar"
    docker load -i "$tar"
    bash "$ci/wg-image.sh" portcullis-wg:buildah
    ;;
  *)
    echo "wg-rust.sh: unknown stage $stage (gocompat|hardening|crate|scripts|image|buildah)" >&2
    exit 2
    ;;
esac
