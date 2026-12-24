#!/usr/bin/env python3
"""enroll-diff-merge.py: CI job enroll-diff-merge (tests/enroll_diff/).

Joins the enroll-diff legs' partial exports (`run.py --shard I/N
--export`, plain or gzipped JSON) into the one export
enroll/tests/diff_fixed.rs reads (the same document as an unsharded
run's: version, run_id, seed, scenarios, steps, counts; no "shard"), and
their reports into one. Fails closed (exit 1, nothing written) unless:

- every file is at most CAP bytes, raw and decompressed (read through a
  capped gzip read), and the merged export is at most CAP bytes too;
- every leg is an object of the expected types (a named error otherwise),
  export version 1, the same run (run_id, seed) of the same corpus
  (shard.corpus_sha256 / corpus_count, shard.count), and the legs are
  exactly 1..N, each once;
- each leg passed (counts.failed_steps == failed_scenarios == 0,
  allow + deny == steps), its counts match its own scenarios and steps,
  and every step belongs to one of its leg's scenarios;
- the scenario names of all legs are distinct and their sorted list
  hashes to the corpus's digest (run.py's corpus_digest): every scenario
  of the corpus exactly once;
- with --report-out: exactly one report per leg index, each of the
  merged export's run_id and seed.

    enroll-diff-merge.py --out <export.json[.gz]> [--report-out F
        --report <leg report>...] <partial export>...

stdlib only.
"""
import argparse
import gzip
import hashlib
import io
import json
import sys
from pathlib import Path

# The cap on every file read and on the merged export, decompressed. It
# MUST equal enroll/tests/diff_fixed.rs's EXPORT_CAP (the replay refuses a
# bigger export); test_harness.py's MergeUnitTest checks both.
CAP = 512 * 1024 * 1024
EXPORT_VERSION = 1
SUMMED = ("scenarios", "steps", "allow", "deny", "failed_steps", "failed_scenarios")


class MergeError(Exception):
    pass


def load(path):
    """One JSON file, plain or gzipped, refused past CAP (raw or decompressed)."""
    p = Path(path)
    with p.open("rb") as f:
        raw = f.read(CAP + 1)
    if len(raw) > CAP:
        raise MergeError("%s: the file is over the %d-byte cap" % (p.name, CAP))
    if raw[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
                raw = g.read(CAP + 1)
        except (OSError, EOFError) as e:
            raise MergeError("%s: gzip: %s" % (p.name, e))
        if len(raw) > CAP:
            raise MergeError("%s: decompresses past the %d-byte cap" % (p.name, CAP))
    try:
        return json.loads(raw.decode("utf-8", "surrogateescape"))
    except ValueError as e:
        raise MergeError("%s: not JSON: %s" % (p.name, e))


def corpus_sha256(names):
    """run.py's corpus_digest: sha256 of the sorted names, newline-joined."""
    return hashlib.sha256("\n".join(sorted(names)).encode("utf-8", "surrogateescape")).hexdigest()


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def need(ok, what):
    if not ok:
        raise MergeError(what)


def check_leg(i, leg):
    """The leg's shape, by name (i: its position on the command line)."""
    need(isinstance(leg, dict), "leg #%d: not a JSON object" % i)
    need(leg.get("version") == EXPORT_VERSION and is_int(leg.get("version")),
         "leg #%d: export version %r, not %d" % (i, leg.get("version"), EXPORT_VERSION))
    sh = leg.get("shard")
    need(isinstance(sh, dict), "leg #%d: no shard object: not a run.py --shard export" % i)
    for k in ("index", "count", "corpus_count"):
        need(is_int(sh.get(k)) and sh[k] >= 1, "leg #%d: shard.%s is not a positive integer" % (i, k))
    need(isinstance(sh.get("corpus_sha256"), str), "leg #%d: shard.corpus_sha256 is not a string" % i)
    need(isinstance(leg.get("run_id"), str) and isinstance(leg.get("seed"), (str, int)),
         "leg #%d: run_id / seed" % i)
    need(isinstance(leg.get("scenarios"), list), "leg #%d: scenarios is not a list" % i)
    for s in leg["scenarios"]:
        need(isinstance(s, dict) and isinstance(s.get("name"), str), "leg #%d: a scenario without a string name" % i)
    need(isinstance(leg.get("steps"), list), "leg #%d: steps is not a list" % i)
    for s in leg["steps"]:
        need(isinstance(s, dict) and isinstance(s.get("scenario"), str), "leg #%d: a step without a string scenario" % i)
    c = leg.get("counts")
    need(isinstance(c, dict), "leg #%d: counts is not an object" % i)
    for k in SUMMED:
        need(is_int(c.get(k)) and c[k] >= 0, "leg #%d: counts.%s is not a count" % (i, k))
    acc = c.get("accepted", {})
    need(isinstance(acc, dict) and all(isinstance(k, str) and is_int(v) for k, v in acc.items()),
         "leg #%d: counts.accepted is not {pin: count}" % i)


def merge(legs):
    """The legs (partial export documents) as one export."""
    if not legs:
        raise MergeError("no legs")
    for i, leg in enumerate(legs, 1):
        check_leg(i, leg)
    first = legs[0]
    sh0 = first["shard"]
    for leg in legs:
        for k in ("run_id", "seed"):
            if leg[k] != first[k]:
                raise MergeError("legs of different runs: %s %r vs %r" % (k, leg[k], first[k]))
        for k in ("count", "corpus_sha256", "corpus_count"):
            if leg["shard"][k] != sh0[k]:
                raise MergeError("legs of different corpora: shard.%s" % k)
    n = sh0["count"]
    idx = sorted(leg["shard"]["index"] for leg in legs)
    if idx != list(range(1, n + 1)):
        raise MergeError("the legs are %s, not exactly 1..%d" % (idx, n))
    names, scens, steps = [], [], []
    counts = {k: 0 for k in SUMMED}
    accepted = {}
    for leg in sorted(legs, key=lambda x: x["shard"]["index"]):
        li = leg["shard"]["index"]
        mine = [s["name"] for s in leg["scenarios"]]
        c = leg["counts"]
        if c["scenarios"] != len(mine) or c["steps"] != len(leg["steps"]):
            raise MergeError("leg %d: counts %s/%s vs %d scenarios, %d steps" % (
                li, c["scenarios"], c["steps"], len(mine), len(leg["steps"])))
        for k in ("failed_steps", "failed_scenarios"):
            if c[k] != 0:
                raise MergeError("leg %d: counts.%s = %d: the leg failed" % (li, k, c[k]))
        if c["allow"] + c["deny"] != c["steps"]:
            raise MergeError("leg %d: counts.allow %d + deny %d != steps %d" % (li, c["allow"], c["deny"], c["steps"]))
        listed = set(mine)
        if any(s["scenario"] not in listed for s in leg["steps"]):
            raise MergeError("leg %d: a step of a scenario it doesn't list" % li)
        for k in SUMMED:
            counts[k] += c[k]
        for pin, m in c.get("accepted", {}).items():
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


def merge_reports(reports, doc, legs=None):
    """The legs' reports as one: exactly one per leg index (1..shard.count,
    = legs when given), each of the merged export's run."""
    seen = {}
    n = legs
    for j, r in enumerate(reports, 1):
        need(isinstance(r, dict), "report #%d: not a JSON object" % j)
        sh = r.get("shard")
        need(isinstance(sh, dict) and is_int(sh.get("index")), "report #%d: no shard index" % j)
        for k in ("run_id", "seed"):
            need(r.get(k) == doc[k], "report #%d: %s %r, not the export's %r" % (j, k, r.get(k), doc[k]))
        need(sh["index"] not in seen, "report #%d: a second report of leg %d" % (j, sh["index"]))
        need(is_int(sh.get("count")) and (n is None or sh["count"] == n),
             "report #%d: shard.count %r, not %s" % (j, sh.get("count"), n))
        n = sh["count"]
        need(isinstance(r.get("scenarios", []), list), "report #%d: scenarios is not a list" % j)
        seen[sh["index"]] = r
    need(sorted(seen) == list(range(1, (n or 0) + 1)),
         "the reports are of legs %s, not exactly 1..%s" % (sorted(seen), n))
    out = {"run_id": doc["run_id"], "seed": doc["seed"], "coverage": None, "scenarios": [], "legs": [],
           "expected_credentials_removed": {}}
    for i in sorted(seen):
        r = seen[i]
        removed = r.get("expected_credentials_removed") or {}
        need(isinstance(removed, dict), "report of leg %d: expected_credentials_removed is not an object" % i)
        for label, c in removed.items():
            need(isinstance(c, dict) and all(is_int(c.get(k)) for k in ("parsed", "wire")),
                 "report of leg %d: expected_credentials_removed[%s]" % (i, label))
            t = out["expected_credentials_removed"].setdefault(label, {"parsed": 0, "wire": 0})
            t["parsed"] += c["parsed"]
            t["wire"] += c["wire"]
        for k in ("coverage", "go", "rust"):
            out[k] = out.get(k) or r.get(k)
        out["scenarios"] += r.get("scenarios") or []
        out["legs"].append({"shard": r.get("shard"), "counts": r.get("counts")})
    return out


def dump(doc):
    """The document's bytes, refused past CAP."""
    b = (json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8", "surrogateescape")
    if len(b) > CAP:
        raise MergeError("the merged document is %d bytes, over the %d-byte cap (diff_fixed.rs EXPORT_CAP)" % (
            len(b), CAP))
    return b


def write(path, b):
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
        rep = None
        if a.report_out:
            rep = dump(merge_reports([load(p) for p in a.report], doc, len(a.partials)))
        elif a.report:
            raise MergeError("--report without --report-out")
        out = dump(doc)
    except (MergeError, OSError) as e:
        print("FAIL enroll-diff merge: %s: %s" % (type(e).__name__, e), flush=True)
        return 1
    write(a.out, out)
    if rep is not None:
        write(a.report_out, rep)
    c = doc["counts"]
    print("enroll-diff merge: %d legs, %d scenarios, %d steps (%d allow-side, %d deny-side) -> %s" % (
        len(a.partials), c["scenarios"], c["steps"], c["allow"], c["deny"], a.out), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
