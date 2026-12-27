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
#   gob_cursor               R6 (Rust refuses on a budget whose text a pin
#                            holds; Go, per budget: accepts, is killed
#                            still spinning 3 s into the decode, or — nesting — dies
#                            of a stack overflow), E1 (a Go runtime panic,
#                            Rust refuses with go_panic)
#   jwks_set                 R7 (a parsed keys[] member with kty AKP and a
#                            priv member: Rust keeps the empty set, Go
#                            refuses the set or keeps the rest of it)
#   jsonrpc_decode.decode    E11 (both refuse; Rust's text = Go's with each
#                            invalid UTF-8 byte one U+FFFD)
#
# normalize_host_target.target: a target url.ParseRequestURI refuses is
# compared like any other; one http.ReadRequest refuses after it parsed is
# skipped only when it holds a space (net/http never hands it over), else
# Rust must refuse it too.
#
# Anything else — Go accepts and Rust refuses or gives other bytes, Rust
# accepts what Go refuses — fails, printing every such input: a corpus
# input as hex with both outcomes, a repo seed / regression by its path
# with only the outcome keys that differ and each side's sha256.
# Never an input's text: a corpus input can hold fixture tokens. With
# $MCP_GATE_FUZZDIFF_ARTIFACT set, a failing run also writes there both
# sides' lines for the corpus inputs (never a repo input's) and new.jsonl
# (every NEW difference); CI uploads it with the corpus.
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

python3 -I - "$DIFF_OUT" "$gate/tests/vectors/accepted" "$roots" "$gate/fuzz" "${MCP_GATE_FUZZDIFF_ARTIFACT:-}" <<'PY'
import glob
import hashlib
import json
import os
import sys

out, accepted, roots, repo_fuzz, artifact = (
    sys.argv[1], sys.argv[2], sys.argv[3].split(":"), sys.argv[4], sys.argv[5])
# The repo's own inputs (fuzz/seeds, fuzz/regressions): never copied into
# the artifact, printed by name (they are in the checkout).
REPO_ROOTS = [r for r in roots if os.path.dirname(r) == repo_fuzz]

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
    "E11": "jsonrpc_e11_*.json",
}


def pins(cls):
    files = sorted(glob.glob(os.path.join(accepted, PINS[cls])))
    loaded = [json.load(open(f, encoding="utf-8")) for f in files]
    return [p for p in loaded if p.get("class") == cls]


def pinned(cls):
    return bool(pins(cls))


# R6: the Rust budget texts the pins hold, and what Go must do for each.
# Each budget fires only past its bound (gocompat's gob tests
# gob_value_nesting_edge, gob_map_pairs_edge pin the edges), so the text
# names the bound the input crossed: value nesting > 10,000 (Go accepts or
# dies of a stack overflow), empty map pairs > 2^24 (Go accepts after
# spinning through them, or spins on), the work budget (Go accepts after
# seconds of CPU, or spins).
R6_GO = {
    "gob: gocompat: value nesting too deep": ("ok", "fatal", "spins"),
    "gob: gocompat: empty map pairs budget exceeded": ("ok", "spins"),
    "gob: gocompat: work budget exceeded": ("ok", "spins"),
}
R6_TEXTS = {p.get("rust", {}).get("text") for p in pins("R6")}


def go_lossy(b):
    """Go's bytes as its JSON encoder writes them: each byte of an
    invalid UTF-8 sequence one U+FFFD (gocompat json::seg::go_lossy)."""
    out, i = [], 0
    while i < len(b):
        for n in (1, 2, 3, 4):
            try:
                s = b[i:i + n].decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(s) == 1:
                out.append(s)
                i += n
                break
        else:
            out.append("\ufffd")
            i += 1
    return "".join(out).encode("utf-8")


def source_of(target, name):
    """(root, bytes) of the input's first root (the sides' own order)."""
    for r in roots:
        p = os.path.join(r, target, name)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                return r, f.read()
    return None, b""


def from_repo(target, name):
    return source_of(target, name)[0] in REPO_ROOTS


def digest(o):
    """sha256 of an outcome's canonical JSON: how a repo input's outcome
    is named (never printed or stored itself)."""
    return hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest()


def differing_keys(outs, rust):
    """The outcome keys whose values differ between Rust and any of Go's."""
    keys = set()
    for g in outs:
        keys |= {k for k in set(g) | set(rust) if g.get(k) != rust.get(k)}
    return sorted(keys)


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
        text = info.get("text")
        if kind == "budget" and text in R6_TEXTS and text in R6_GO and all(
                any(g.get(k) for k in R6_GO[text]) for g in go_outs):
            return "R6"
        if kind == "go_panic" and all("panic" in g for g in go_outs):
            return "E1"
    if stem == "jwks_set":
        # R7: a parsed keys[] member with kty AKP and a priv member; Rust
        # loads nothing, Go refuses the set or keeps the rest of it.
        rest = info.get("without_akp")
        if (info.get("akp") and rust.get("keys") == [] and rust.get("find") == []
                and all(g.get("err") == "not a JWK set"
                        or (rest is not None and "keys" in g and "keys" in rest
                            and g["keys"] == rest["keys"] and g.get("find") == rest.get("find"))
                        for g in go_outs)):
            return "R7"
    if stem == "jsonrpc_decode.decode":
        # E11: both refuse, Rust's text is Go's with each invalid UTF-8
        # byte one U+FFFD, nothing else.
        r = rust.get("err_hex")
        if r is not None and any(
                "err_hex" in g and bytes.fromhex(r) == go_lossy(bytes.fromhex(g["err_hex"]))
                for g in go_outs):
            return "E11"
    return None


def norm(stem, o):
    o = dict(o)
    if stem == "gob_cursor" and "error_hex" in o:
        o.pop("error", None)
    return o


def request_target(data):
    """normalize_host_target's target: the bytes after the first LF."""
    i = data.find(b"\n")
    return data[i + 1:] if i >= 0 else b""


failed = 0
report = []
new_rows = []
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
            # url.ParseRequestURI accepted it, http.ReadRequest refused the
            # request line. A target with a space never reaches a handler
            # (the request line splits there); any other such target must
            # be refused by Rust too.
            if b" " in request_target(source_of(target, name)[1]):
                skipped += 1
                continue
            if rust.get("ok") is False:
                same += 1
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
        root, data = source_of(target, name)
        print(f"::error::{stem}: NEW difference on {target}/{name}")
        row = {"stem": stem, "target": target, "name": name}
        if root in REPO_ROOTS:
            # A repo input's outcomes can carry its fixture contents:
            # only its path, the keys that differ and each side's digest.
            path = f"mcp-gate/fuzz/{os.path.basename(root)}/{target}/{name}"
            row.update({"path": path, "keys": differing_keys(outs, rust),
                        "go_sha256": [digest(g) for g in outs], "rust_sha256": digest(rust)})
            print(f"  input: {path} (in the checkout)")
            print(f"  differing keys: {row['keys']}")
            print(f"  go sha256:   {row['go_sha256']}")
            print(f"  rust sha256: {row['rust_sha256']}")
        else:
            row.update({"input_hex": data.hex(), "go": outs, "rust": rust, "info": info})
            print(f"  input (hex): {data.hex()}")
            print(f"  go:   {json.dumps(outs)[:4000]}")
            print(f"  rust: {json.dumps(rust)[:4000]}")
        new_rows.append(row)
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
if failed and artifact:
    # Both sides' lines for the corpus inputs only (never a repo input's
    # outcome: seeds hold fixture tokens) and every NEW difference.
    os.makedirs(artifact, exist_ok=True)
    for stem in STEMS:
        target = stem.split(".")[0]
        for side in ("go", "rust"):
            src = os.path.join(out, f"{stem}.{side}.jsonl")
            with open(src, encoding="utf-8") as f, \
                    open(os.path.join(artifact, f"{stem}.{side}.jsonl"), "w", encoding="utf-8") as w:
                for line in f:
                    if not from_repo(target, json.loads(line)["input"]):
                        w.write(line)
    with open(os.path.join(artifact, "new.jsonl"), "w", encoding="utf-8") as w:
        for row in new_rows:
            w.write(json.dumps(row) + "\n")
    print(f"the corpus side of both outcomes and every NEW difference: {artifact}")
if failed:
    print(f"::error::mcp-gate fuzz differential: {failed} difference(s) outside the pinned classes")
    sys.exit(1)
print("mcp-gate fuzz differential: every difference is a pinned class")
PY
