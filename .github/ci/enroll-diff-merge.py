#!/usr/bin/env python3
"""enroll-diff-merge.py: CI job enroll-diff-merge (tests/enroll_diff/).

Joins the enroll-diff legs' partial exports (`run.py --shard I/N
--export`, plain or gzipped JSON) into the one export
enroll/tests/diff_fixed.rs reads (the same document as an unsharded
run's: version, run_id, seed, scenarios, steps, counts; no "shard"), and
their reports into one. Fails closed (exit 1, nothing written) unless:

- every leg is the same run (version, run_id, seed) of the same corpus
  (shard.corpus_sha256 / corpus_count, shard.count) and the legs are
  exactly 1..N, each once;
- each leg's counts match its own scenarios and steps, and every step
  belongs to one of its leg's scenarios;
- the scenario names of all legs are distinct and their sorted list
  hashes to the corpus's digest (run.py's corpus_digest): every scenario
  of the corpus exactly once.

    enroll-diff-merge.py --out <export.json[.gz]> [--report-out F
        [--report <leg report>]...] <partial export>...

stdlib only.
"""
import argparse
import gzip
import hashlib
import json
import sys
from pathlib import Path

SUMMED = ("scenarios", "steps", "allow", "deny", "failed_steps", "failed_scenarios")


class MergeError(Exception):
    pass


def load(path):
    b = Path(path).read_bytes()
    if b[:2] == b"\x1f\x8b":
        b = gzip.decompress(b)
    return json.loads(b.decode("utf-8", "surrogateescape"))


def corpus_sha256(names):
    """run.py's corpus_digest: sha256 of the sorted names, newline-joined."""
    return hashlib.sha256("\n".join(sorted(names)).encode("utf-8", "surrogateescape")).hexdigest()


def merge(legs):
    """The legs (partial export documents) as one export."""
    if not legs:
        raise MergeError("no legs")
    first = legs[0]
    for leg in legs:
        if not isinstance(leg.get("shard"), dict):
            raise MergeError("a leg without its shard: not a run.py --shard export")
    sh0 = first["shard"]
    for leg in legs:
        for k in ("version", "run_id", "seed"):
            if leg.get(k) != first.get(k):
                raise MergeError("legs of different runs: %s %r vs %r" % (k, leg.get(k), first.get(k)))
        for k in ("count", "corpus_sha256", "corpus_count"):
            if leg["shard"].get(k) != sh0.get(k):
                raise MergeError("legs of different corpora: shard.%s" % k)
    n = sh0["count"]
    idx = sorted(leg["shard"]["index"] for leg in legs)
    if idx != list(range(1, n + 1)):
        raise MergeError("the legs are %s, not exactly 1..%d" % (idx, n))
    names, scens, steps = [], [], []
    counts = {k: 0 for k in SUMMED}
    accepted = {}
    for leg in sorted(legs, key=lambda x: x["shard"]["index"]):
        mine = [s["name"] for s in leg["scenarios"]]
        c = leg.get("counts") or {}
        if c.get("scenarios") != len(mine) or c.get("steps") != len(leg["steps"]):
            raise MergeError("leg %d: counts %s/%s vs %d scenarios, %d steps" % (
                leg["shard"]["index"], c.get("scenarios"), c.get("steps"), len(mine), len(leg["steps"])))
        if any(s.get("scenario") not in set(mine) for s in leg["steps"]):
            raise MergeError("leg %d: a step of a scenario it doesn't list" % leg["shard"]["index"])
        for k in SUMMED:
            if not isinstance(c.get(k), int):
                raise MergeError("leg %d: counts.%s" % (leg["shard"]["index"], k))
            counts[k] += c[k]
        for pin, m in (c.get("accepted") or {}).items():
            accepted[pin] = accepted.get(pin, 0) + m
        names += mine
        scens += leg["scenarios"]
        steps += leg["steps"]
    if len(set(names)) != len(names):
        dup = sorted({x for x in names if names.count(x) > 1})
        raise MergeError("scenarios in more than one leg: %s" % dup[:10])
    if len(names) != sh0["corpus_count"] or corpus_sha256(names) != sh0["corpus_sha256"]:
        raise MergeError("the legs cover %d scenarios, not the corpus's %d exactly" % (len(names), sh0["corpus_count"]))
    counts["accepted"] = accepted
    return {"version": first["version"], "run_id": first["run_id"], "seed": first["seed"], "scenarios": scens,
            "steps": steps, "counts": counts}


def merge_reports(reports):
    out = {"run_id": None, "seed": None, "coverage": None, "scenarios": [], "legs": []}
    for r in sorted(reports, key=lambda x: (x.get("shard") or {}).get("index", 0)):
        for k in ("run_id", "seed", "coverage", "go", "rust"):
            out[k] = out.get(k) or r.get(k)
        out["scenarios"] += r.get("scenarios") or []
        out["legs"].append({"shard": r.get("shard"), "counts": r.get("counts")})
    return out


def write(path, doc):
    b = (json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8", "surrogateescape")
    if str(path).endswith(".gz"):
        b = gzip.compress(b, 9)
    Path(path).write_bytes(b)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--report-out")
    ap.add_argument("--report", action="append", default=[])
    ap.add_argument("partials", nargs="+")
    a = ap.parse_args(argv)
    try:
        doc = merge([load(p) for p in a.partials])
        reports = [load(p) for p in a.report]
    except (MergeError, OSError, ValueError, KeyError, TypeError) as e:
        print("FAIL enroll-diff merge: %s: %s" % (type(e).__name__, e), flush=True)
        return 1
    write(a.out, doc)
    if a.report_out:
        write(a.report_out, merge_reports(reports))
    c = doc["counts"]
    print("enroll-diff merge: %d legs, %d scenarios, %d steps (%d allow-side, %d deny-side) -> %s" % (
        len(a.partials), c["scenarios"], c["steps"], c["allow"], c["deny"], a.out), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
