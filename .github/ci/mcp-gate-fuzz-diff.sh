#!/usr/bin/env bash
#
# mcp-gate-fuzz-diff.sh [<corpus root>...] — mcp-gate's fuzz differential
# (design "Fuzz targets", the ⇄ targets; plan Task 20), while the Go gate
# exists. Every input of each ⇄ target — mcp-gate/fuzz/seeds/<target>/,
# mcp-gate/fuzz/regressions/<target>/
# and <corpus root>/<target>/ (CI: the corpus `rust-hardening.sh fuzz`
# grew, kept by FUZZ_CORPUS) — goes through the Go oracle
# (the TestFuzzDiff* tests of mcp-gate/**/oracle_fuzzdiff_test.go: the
# oracle generators' own outcome functions, every distinct outcome where Go
# walks a map) and then the Rust gate (mcp-gate/tests/fuzz_diff.rs, the
# release profile with debug assertions). Rust's outcome must be one of
# Go's. A difference counts only when it is a pinned deny-side class
# (tests/vectors/accepted/, never moved or renamed here), checked
# explicitly per target:
#
#   jsonrpc_decode.protocol  R5 (Go accepts with its azDecoy mark, Rust
#                            DecoyKey), R10 (Go's azR10 fold / duplicate
#                            mark, Rust DecoyKey / DuplicateKey)
#   gob_cursor               R6 (Go accepts or still spins after 3 s, Rust
#                            refuses on its budget), E1 (a Go runtime panic,
#                            Rust refuses with go_panic)
#   jwks_set                 R7 (an AKP key in the answer: Rust keeps the
#                            empty set)
#
# Anything else — Go accepts and Rust refuses or gives other bytes, Rust
# accepts what Go refuses — fails, printing the input (hex) and both
# outcomes. Never an input's text: a corpus input can hold fixture tokens.
# go.mod / go.sum must not change. Go comes from the environment (CI: the
# job's setup-go with GOTOOLCHAIN=local).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
gate="$root/mcp-gate"

roots="$gate/fuzz/seeds"
# The kept regression inputs (an earlier run's differences, fixed) go
# through the differential too, not only the no-panic replay.
[ -d "$gate/fuzz/regressions" ] && roots="$roots:$gate/fuzz/regressions"
for d in "$@"; do
  [ -d "$d" ] || { echo "::error::mcp-gate-fuzz-diff.sh: no corpus directory $d" >&2; exit 2; }
  roots="$roots:$(cd "$d" && pwd)"
done

# Global, not local: the EXIT trap runs at the end.
DIFF_OUT="$(mktemp -d)"
trap 'rm -rf -- "$DIFF_OUT"' EXIT
cd "$gate"

echo "::group::Go (TestFuzzDiff*)"
MCP_GATE_FUZZDIFF_IN="$roots" MCP_GATE_FUZZDIFF_OUT="$DIFF_OUT" \
  go test -count=1 -run '^TestFuzzDiff' . ./internal/authz ./internal/config ./internal/signin \
    ./internal/canon ./internal/mcpsdk ./internal/bridge ./internal/hubapi
echo "::endgroup::"
git diff --exit-code -- go.mod go.sum \
  || { echo "::error::the Go differential changed mcp-gate/go.mod or go.sum" >&2; exit 1; }

echo "::group::Rust (tests/fuzz_diff.rs, release + debug assertions)"
MCP_GATE_FUZZDIFF_IN="$roots" MCP_GATE_FUZZDIFF_OUT="$DIFF_OUT" CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
  cargo test --locked --release --test fuzz_diff
echo "::endgroup::"

python3 -I - "$DIFF_OUT" "$gate/tests/vectors/accepted" "$roots" <<'PY'
import glob
import json
import os
import sys

out, accepted, roots = sys.argv[1], sys.argv[2], sys.argv[3].split(":")

# The files each side writes (target[.part]).
STEMS = [
    "jws_compact", "jwt_claims", "jwks_set", "gate_file", "creds_file",
    "age_armor_decrypt", "age_identity_file", "user_attributes", "signin_rule",
    "canon_arguments", "jsonrpc_decode.decode", "jsonrpc_decode.sdk",
    "jsonrpc_decode.protocol", "jsonrpc_decode.call", "gob_cursor",
    "policy_match", "normalize_host_target.host", "normalize_host_target.target",
    "hubapi_answers", "logport_query",
]

# Each class's pins: (glob under accepted/, the pin's class).
PINS = {
    "R5": "protocol_r5_*.json",
    "R10": "protocol_r10_*.json",
    "R6": "gob_*.json",
    "E1": "gob_go_panic_*.json",
    "R7": "jose_akp_*.json",
}


def pinned(cls):
    files = sorted(glob.glob(os.path.join(accepted, PINS[cls])))
    return any(json.load(open(f, encoding="utf-8")).get("class") == cls for f in files)


def data_of(target, name):
    for r in roots:
        p = os.path.join(r, target, name)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                return f.read()
    return b""


def load(path):
    rows = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            rows[v["input"]] = v
    return rows


def classify(stem, go_outs, marks, rust, info):
    """The pinned class this difference is, or None."""
    if stem == "jsonrpc_decode.protocol":
        accepted_by_go = [m for g, m in zip(go_outs, marks) if "version" in g]
        kind = info.get("kind")
        for m in accepted_by_go:
            if kind == "DecoyKey" and m.get("decoy"):
                return "R5"
            if kind == "DecoyKey" and m.get("r10") == "fold":
                return "R10"
            if kind == "DuplicateKey" and m.get("r10") == "duplicate":
                return "R10"
    if stem == "gob_cursor":
        kind = info.get("kind")
        if kind == "budget" and all(g.get("ok") or g.get("spins") for g in go_outs):
            return "R6"
        if kind == "go_panic" and all("panic" in g for g in go_outs):
            return "E1"
    if stem == "jwks_set":
        if info.get("akp") and rust.get("keys") == [] and rust.get("find") == []:
            return "R7"
    return None


def norm(stem, o):
    o = dict(o)
    if stem == "gob_cursor" and "error_hex" in o:
        o.pop("error", None)
    if stem == "normalize_host_target.target":
        o.pop("uri", None)
    return o


failed = 0
report = []
for stem in STEMS:
    target = stem.split(".")[0]
    go = load(os.path.join(out, stem + ".go.jsonl"))
    rs = load(os.path.join(out, stem + ".rust.jsonl"))
    if set(go) != set(rs) or not go:
        print(f"::error::{stem}: Go and Rust read different inputs ({len(go)} vs {len(rs)})")
        failed += 1
        continue
    same, classes, skipped, bad = 0, {}, 0, 0
    for name in sorted(go):
        outs = go[name]["outcomes"]
        if stem == "user_attributes":
            outs = outs[1:]  # the first is Go's queries
        marks = [{k: g.pop(k) for k in ("decoy", "r10") if k in g} for g in outs] \
            if stem == "jsonrpc_decode.protocol" else [{} for _ in outs]
        rust, info = rs[name]["outcome"], rs[name]["info"] or {}
        if stem == "normalize_host_target.target" and all(g.get("read_err") for g in outs):
            skipped += 1  # net/http never hands such a target to the gate
            continue
        if norm(stem, rust) in [norm(stem, g) for g in outs]:
            same += 1
            continue
        cls = classify(stem, outs, marks, rust, info)
        if cls is not None and pinned(cls):
            classes[cls] = classes.get(cls, 0) + 1
            continue
        bad += 1
        failed += 1
        if bad <= 5:
            print(f"::error::{stem}: NEW difference on {target}/{name}")
            print(f"  input (hex): {data_of(target, name).hex()}")
            print(f"  go:   {json.dumps(outs)[:4000]}")
            print(f"  rust: {json.dumps(rust)[:4000]}")
    cls_text = ", ".join(f"{k} {v}" for k, v in sorted(classes.items())) or "none"
    line = f"{stem}: {len(go)} inputs, {same} equal, classified {cls_text}"
    if skipped:
        line += f", {skipped} not read by net/http"
    if bad:
        line += f", {bad} NEW"
    report.append(line)

print("\n".join(report))
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as f:
        f.write("### mcp-gate fuzz differential\n\n" + "\n".join(f"- {l}" for l in report) + "\n")
if failed:
    print(f"::error::mcp-gate fuzz differential: {failed} difference(s) outside the pinned classes")
    sys.exit(1)
print("mcp-gate fuzz differential: every difference is a pinned class")
PY
