# forwarder differential harness

`run.py` runs the Go forwarder (`forwarder/main.go`, the spec: Go 1.27.4)
and the Rust one (`forwarder/src/`) on the same cases and fails on any
difference outside the recorded start-up class (proof bar B, design D4:
every byte the forwarder forwards is an allow). CI job `forwarder-diff`
(`.github/ci/forwarder-diff.sh`) runs it while the Go code exists; the
cases, the comparison and the rulings are in `forwarder/PORTING.md`
("Differential harness and replay").

## What it compares

- **Start-up**: every env case of `forwarder/tests/vectors/startup.json`
  (exit code, stderr with the log stamp normalised, stdout). A `recorded`
  vector (F2 / F3 / D13) is the only accepted difference, checked against
  its record on both sides.
- **Sockets**: a fake edge and clients, all on loopback, drive each binary
  through the case's step script. Per connection the edge's bytes (the
  PROXY v2 header, which must equal the one computed from the client's
  bound port, then the payload), the client's bytes, the connect result,
  how each end saw the close and the close class (`immediate` < 1 s, `5s`
  in 4.5-6 s, `after_edge` within 1 s of the edge's end; any other
  timing is unclassified and fails).
- **Secret scan**: every payload carries `RDSECRET<n>`; the marker must
  not reach either side's stderr / stdout, the report, the export or
  run.py's output. Differing bytes are reported as length + sha256.

## Running it locally

Linux only, as a non-root user with `net.ipv4.ip_unprivileged_port_start`
above 443 (the start-up vectors' EACCES cases) and IPv6 loopback. In
Docker, from the repo root:

```sh
(cd forwarder && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/fwd/fwd-go .)
# the Rust binary: cargo build --locked --release in forwarder/ (on Linux,
# or in the pinned rust image) and copy target/release/forwarder to /tmp/fwd/fwd-rust
docker run --rm --platform linux/amd64 --user 65534:65534 \
  --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
  -v "$PWD:/src:ro" -v /tmp/fwd:/w -w /src <an image with python3> \
  python3 tests/forwarder_diff/run.py --go /w/fwd-go --rust /w/fwd-rust \
    --seed 1 --report /w/report.json --export /w/export.json
```

Options: `--kind startup|socket`, `--only <regex>` (case names, e.g.
`'^request_response$'`; selecting nothing fails), `--jobs N` (start-up
cases in parallel; default 1), `--allow-no-ipv6` (skip the IPv6 cases
with a printed line instead of failing). CI passes its run id as the seed
(printed; `--seed <id>` repeats a run).

The self-test needs the Go binary only:

```sh
python3 tests/forwarder_diff/test_harness.py --go /w/fwd-go
```

## The export and the replay

`--export` writes the Rust side only, with the inputs in order:
`{"version", "run_id", "seed", "counts", "cases": [{"name", "kind", "env",
"steps", "rust": {...}}]}` (tokens `${PORT}`, `${EDGE}`, `${INUSE}` and
`${STAMP}` stand for the run's own ports and log stamp). It is written only
when the run passes. `forwarder/tests/diff_fixed.rs` replays one through
the real binary:

```sh
cd forwarder && FORWARDER_DIFF_FIXED=/w/export.json cargo test --locked --test diff_fixed -- --ignored
```

The step language and the close classes are defined twice, in run.py
(`run_side`) and in diff_fixed.rs; a change to one is a change to both.
Never commit a local export: `forwarder/tests/vectors/diff_fixed.json` is
the last green CI run's (plan Task 8).
