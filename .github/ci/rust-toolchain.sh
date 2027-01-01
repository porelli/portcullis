#!/usr/bin/env bash
#
# rust-toolchain.sh <crate dir> — the runner's own rustup at <dir>/
# rust-toolchain.toml's channel, minimal + rustfmt + clippy (read from the
# file, so the two can't drift; no third-party action: the pin rule needs a
# semver-tagged commit), then checks rustc in <dir> is that version. The
# builder's job image (.github/ci/local/Dockerfile) has no rustup: refused
# by name, never an unpinned rustup-init download. CI gate-rust,
# forwarder-rust, enroll-rust,
# hostcare-rust.
set -euo pipefail
dir="${1:?usage: rust-toolchain.sh <crate dir>}"
job="${GITHUB_JOB:-this job}"
command -v rustup >/dev/null || { echo "::error::rustup is not installed on this runner (the builder's job image has none); $job installs no unpinned rustup-init — run it on a GitHub runner"; exit 1; }
ch="$(sed -n 's/^channel = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' "$dir/rust-toolchain.toml")"
[ -n "$ch" ] || { echo "::error::$dir/rust-toolchain.toml has no x.y.z channel"; exit 1; }
rustup toolchain install "$ch" --profile minimal --component rustfmt --component clippy --no-self-update
cd "$dir"
v="$(rustc --version | cut -d' ' -f2)"
[ "$v" = "$ch" ] || { echo "::error::rustc in $dir/ is $v, rust-toolchain.toml says $ch"; exit 1; }
cargo fmt --version
cargo clippy --version
