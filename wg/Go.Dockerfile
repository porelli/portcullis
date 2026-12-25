# The Go wg, HARNESS ONLY (plan 2026-12-23-rust-wg): the protocol replay
# (.github/ci/wg-replay.sh) builds it to run against the Rust wg; the
# differential harness runs `go build` on the same sources instead.
# Compose, the chart, the e2e build steps and the release never use it
# (they build wg/Dockerfile, the Rust one). Its own ignore file is
# Go.Dockerfile.dockerignore (BuildKit). Never `Dockerfile.go`: the Go
# toolchain would compile it with wg's sources. Deleted in Task 24.
# golang:1.27.4-alpine3.24
FROM docker.io/library/golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /wg .

# alpine:3.24.4
FROM docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# /data (wg_data): status.json, 0640; its group 10001 (the Hub's) comes
# from the setgid directory (2750; stack_prepare's volume_own makes the
# volume 10006:10001 2750): wg is in no other group.
RUN addgroup -S -g 10006 wg \
 && adduser -S -D -H -u 10006 -G wg wg \
 && mkdir -p /data && chown 10006:10001 /data && chmod 2750 /data
COPY --from=builder /wg /wg
# Userspace WireGuard (wireguard-go + gVisor netstack): no capability, no
# /dev/net/tun, an ordinary UDP socket. Reads /vpn-doc/vpn.json
# (the vpn_doc volume, read-only) and /run/portcullis/wg/people.key, writes
# only /data. No engine access (contract §16).
USER 10006:10006
VOLUME /data
ENTRYPOINT ["/wg"]
CMD ["run"]
