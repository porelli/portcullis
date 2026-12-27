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
#   replay     the committed exports of the last green harness runs (Task
#              23, CI run 52069943079) replayed in-process against the
#              Rust wg: tests/diff_fixed.rs (the differential harness's
#              edge / pod / people scenarios) and tests/replay_tunnel.rs
#              (the protocol replay's people cases through
#              tests/e2e/vpn-client, built here: go mod verify, go vet,
#              gofmt -l first, and the kernel / wireguard-go clients' steps
#              on raw packets, tests/support/rawip.rs). The
#              harness addresses (tests/wg_diff/net.py's: /32 addresses on
#              lo, sudo) and ip_unprivileged_port_start ≤ 53 (the fake DNS
#              upstream's port) for the stage only, put back by the EXIT
#              trap; WG_REPLAY_REQUIRE=1 makes a skip a failure, and each
#              test's PASS line must be in the log. Everything stays on the
#              runner (loopback addresses, local fakes).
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
stage="${1:?usage: wg-rust.sh gocompat|hardening|crate|replay|scripts|image|buildah}"
ci="$(dirname "$0")"

# The replay stage's addresses: net.py's NETS (wg's six networks with
# compose's addresses; the tests bind them).
REPLAY_ADDRS="172.31.254.3 172.31.254.16 172.31.254.17 172.31.254.18 172.31.254.40
  172.31.254.66 172.31.254.67 172.31.254.82 172.31.254.83 172.31.254.130 172.31.254.161
  172.30.99.2 172.30.99.53 172.30.98.2"
REPLAY_ADDED=""
REPLAY_UNPRIV=""
UNPRIV=/proc/sys/net/ipv4/ip_unprivileged_port_start

replay_down() { # globals only: the EXIT trap runs after the stage's locals
  local a
  for a in $REPLAY_ADDED; do sudo ip addr del "$a/32" dev lo || true; done
  if [ -n "$REPLAY_UNPRIV" ]; then sudo sysctl -qw "net.ipv4.ip_unprivileged_port_start=$REPLAY_UNPRIV" || true; fi
}

replay_up() {
  local a cur
  for a in $REPLAY_ADDRS; do
    if ! grep -qF " inet $a/32 " <<<"$(ip -4 -o addr show dev lo)"; then
      sudo ip addr add "$a/32" dev lo
      REPLAY_ADDED="$REPLAY_ADDED $a"
    fi
  done
  cur="$(cat "$UNPRIV")"
  if [ "$cur" -gt 53 ]; then
    REPLAY_UNPRIV="$cur"
    sudo sysctl -qw net.ipv4.ip_unprivileged_port_start=53
  fi
}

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
  replay)
    tmp="${RUNNER_TEMP:?}"
    (
      cd tests/e2e/vpn-client
      go mod verify
      go vet ./...
      bad="$(gofmt -l .)"
      if [ -n "$bad" ]; then
        echo "::error::gofmt: $bad"
        exit 1
      fi
      CGO_ENABLED=0 go build -o "$tmp/vpn-client" .
    )
    # The trap first: an up that fails halfway is still put back.
    trap replay_down EXIT
    replay_up
    (
      cd wg
      WG_REPLAY_REQUIRE=1 WG_VPN_CLIENT="$tmp/vpn-client" WG_REPLAY_WORK="$tmp" \
        cargo test --locked --test diff_fixed --test replay_tunnel -- --nocapture 2>&1 | tee "$tmp/wg-replays.log"
      test "${PIPESTATUS[0]}" = 0
    )
    grep -q '^diff_fixed: PASS, .* replayed from tests/vectors/diff_fixed.json' "$tmp/wg-replays.log" \
      || { echo "::error::tests/diff_fixed.rs didn't replay the committed export"; exit 1; }
    grep -q '^replay_tunnel: PASS, .* steps replayed with vpn-client and the raw devices' "$tmp/wg-replays.log" \
      || { echo "::error::tests/replay_tunnel.rs didn't replay the committed export"; exit 1; }
    grep -q '^replay_tunnel: .* cases replayed with the Rust test client' "$tmp/wg-replays.log" \
      || { echo "::error::tests/replay_tunnel.rs didn't run the Rust test client's cross-check"; exit 1; }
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
    echo "wg-rust.sh: unknown stage $stage (gocompat|hardening|crate|replay|scripts|image|buildah)" >&2
    exit 2
    ;;
esac
