# The Rust mcp-gate (design "Image and hardening checks"), the image compose
# and the chart run since the cut-over (plan Task 23); its ignore file is
# .dockerignore. Go.Dockerfile (with Go.Dockerfile.dockerignore) is the
# frozen Go gate for the differential harness only, deleted in Task 26.
#
# Rust builder with pinned digest (a multi-arch index). It runs on the BUILD
# platform and cross-compiles for the target: a linux/arm64 image is built
# natively on an amd64 runner (and the other way round), never under QEMU.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build

WORKDIR /build

# Map TARGETARCH to Rust target triple. A native target (the build host's
# own) installs nothing and keeps the image's gcc (musl-dev, binutils and
# gcc come with the image). Only a cross target (the other triple) gets
# rust-lld (shipped with the toolchain) to link against Rust's self-contained
# musl — never the host's, whose proc-macros and build scripts link as host
# dylibs. No clang here: `cargo tree` shows no C-compiling crates.
# TARGETARCH is set by BuildKit and buildah; a builder without platform ARGs
# (the legacy builder, DOCKER_BUILDKIT=0) leaves it empty and builds for its
# own machine, so `uname -m` (x86_64 / aarch64) names the target there.
ARG TARGETARCH
RUN ARCH="${TARGETARCH:-$(uname -m)}" && \
    case "$ARCH" in \
      amd64|x86_64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64|aarch64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $ARCH" && exit 1 ;; \
    esac && \
    echo "$TARGET" > /build/target-triple && \
    HOST="$(rustc -vV | sed -n 's/^host: //p')" && \
    if [ "$TARGET" != "$HOST" ]; then \
      rustup target add "$TARGET" && \
      mkdir -p .cargo && \
      printf '[target.%s]\nlinker = "rust-lld"\n' "$TARGET" > .cargo/config.toml; \
    fi

# Copy dependency manifests
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# The vendored gocompat.
COPY rust-vendor/ rust-vendor/

# The dependencies alone first, against an empty crate: a layer keyed on
# the manifests, Cargo.lock and the vendored crate (CI's buildx cache
# scope is keyed on Cargo.lock), so a change in src/ rebuilds only mcp-gate.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs && \
    cargo build --locked --release --target "$(cat /build/target-triple)" && \
    rm -rf src

COPY src/ src/
# touch: COPY keeps the context's mtimes, which can be older than the
# empty crate's build above; cargo must rebuild mcp-gate from the real src.
RUN TARGET="$(cat /build/target-triple)" && \
    touch src/main.rs src/lib.rs && \
    cargo build --locked --release --target "$TARGET" && \
    cp "target/$TARGET/release/mcp-gate" /usr/local/bin/mcp-gate

# /data (mcp_gate_data): the image's empty /data, 10005:10001 0750, made
# here and put in place only by the COPY of /rootfs/ below (wg's pattern).
# Neither `COPY --chown --chmod=0750 /data /data` (buildah ignores --chmod
# on a directory) nor copying the directory itself (COPY copies a
# directory's contents: the target is a fresh 0755) keeps the mode, so the
# builder makes it as /rootfs/data and the COPY takes /rootfs/'s entries,
# which keep their owner and mode. CI checks it on BuildKit and buildah
# (.github/ci/mcp-gate-image.sh).
RUN mkdir -p /rootfs/data && chown 10005:10001 /rootfs/data && chmod 0750 /rootfs/data

# Final minimal image, one per TARGETPLATFORM: the static binary and /data
# alone (no shell, no libs, no CA bundle: design M17;
# .github/ci/mcp-gate-image.sh checks it).
FROM scratch

COPY --from=build /usr/local/bin/mcp-gate /usr/local/bin/mcp-gate
# /data (mcp_gate_data): the access log, 0750 with group 10001 so the Hub
# reads it through its read-only mount (contract §15.8); the gate re-asserts
# the mode and group at every start and refuses to start if it can't.
COPY --from=build /rootfs/ /

# HEALTHCHECK and compose's `mcp-gate keygen` find the binary by name.
ENV PATH=/usr/local/bin
# Non-root. Reads /hub-data (hub_data, read-only: mcp-gate.json,
# mcp-credentials.json, user-attributes.json), /run/portcullis/mcp-gate/
# {age.key (group 10005), hub-secret (group 10001: compose adds that group)}
# and writes only /data. No Docker access, no LLDAP / Keycloak admin
# credentials (contract §15).
USER 10005:10005
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["mcp-gate", "healthcheck"]
ENTRYPOINT ["mcp-gate"]
