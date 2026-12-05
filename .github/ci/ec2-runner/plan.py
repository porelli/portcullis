#!/usr/bin/env python3
"""The EC2 runner plan of a `runner=ec2` dispatch (ci.yml job ec2-plan).

e2e-ha-k3d's scenarios are split over parallel shards
(.github/ci/e2e-ha-k3d-shards.json), each its own k3d HA cluster on its own
EC2 runner; the sites cluster (e2e-ha-k3d-sites' ha_dns_failover_sites) is
one more leg. This prints the legs as JSON for the matrix:

    [{"leg": "1", "kind": "main", "scenarios": "ha_dns_failover ...",
      "admission": true, "label": "pc-ec2-<run>-<attempt>-1-<random>"}, ...,
     {"leg": "sites", "kind": "sites", "scenarios": "ha_dns_failover_sites", ...}]

- JOBS (the `jobs` input): `e2e-ha-k3d` (or empty / all) selects every
  shard and the sites leg, `e2e-ha-k3d-sites` the sites leg only; other
  names select nothing here (they run on GitHub's runners).
- SCENARIOS (the `scenarios` input): empty = every scenario; otherwise each
  shard runs only its named ones (plus what they need: scenarios.closure)
  and a shard left with none is dropped; the sites leg runs only when
  ha_dns_failover_sites is named.
- The admission vectors (e2e-ha-k3d's last step) run on the first main leg
  (as e2e-ha-k3d runs them whatever the scenarios).
- Each leg's runner label is unique to this run and attempt, with a random
  part, so no other run or workflow can pick that runner up.

Writes `legs=<json>` and `count=<n>` to $GITHUB_OUTPUT when set.

    plan.py [--shards <file>]           (env JOBS, SCENARIOS, RUN_ID, RUN_ATTEMPT)
    plan.py check [--shards <file>]     every e2e_ha.py main scenario in exactly one shard
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests/e2e"))
import scenarios  # noqa: E402

SHARDS = ROOT / ".github/ci/e2e-ha-k3d-shards.json"
RUNNER = ROOT / "tests/e2e/e2e_ha.py"
SITES = "ha_dns_failover_sites"


def load(path: Path = SHARDS) -> list[list[str]]:
    data = json.loads(path.read_text())
    shards = data["shards"]
    if not isinstance(shards, list) or not shards or not all(isinstance(s, list) and s for s in shards):
        raise ValueError(f"{path}: shards must be a non-empty list of non-empty lists")
    return shards


def problems(shards: list[list[str]]) -> list[str]:
    """Every main scenario of e2e_ha.py in exactly one shard, closed under needs()."""
    out = []
    known = scenarios.known([RUNNER]).get(RUNNER.name, set())
    main = known - {SITES}
    seen: dict[str, int] = {}
    for i, s in enumerate(shards, 1):
        for n in s:
            if n == SITES:
                out.append(f"shard {i}: {SITES} is the sites leg's, not a shard's")
            elif n not in main:
                out.append(f"shard {i}: {n} isn't an e2e_ha.py scenario")
            if n in seen:
                out.append(f"{n} is in shards {seen[n]} and {i}")
            seen.setdefault(n, i)
        extra = scenarios.closure(set(s), [RUNNER]) - set(s)
        if extra:
            out.append(f"shard {i} needs scenarios of another shard: {' '.join(sorted(extra))}")
    missing = main - set(seen)
    if missing:
        out.append(f"in no shard: {' '.join(sorted(missing))}")
    return out


def _wants(jobs: str, name: str) -> bool:
    names = scenarios.split_names(jobs)
    return not names or names == ["all"] or name in names


def legs(jobs: str, wanted: str, run_id: str, attempt: str, shards: list[list[str]], rand=None) -> list[dict]:
    rand = rand or (lambda: secrets.token_hex(4))
    if not re.fullmatch(r"[0-9]+", run_id or "") or not re.fullmatch(r"[0-9]+", attempt or ""):
        raise ValueError("RUN_ID and RUN_ATTEMPT must be numbers")
    want = set(scenarios.split_names(wanted))
    if want:
        want = scenarios.closure(want, [RUNNER])
    out: list[dict] = []
    if _wants(jobs, "e2e-ha-k3d"):
        for i, s in enumerate(shards, 1):
            pick = [n for n in s if not want or n in want]
            if pick:
                out.append({"leg": str(i), "kind": "main", "scenarios": " ".join(pick)})
    if (_wants(jobs, "e2e-ha-k3d") or _wants(jobs, "e2e-ha-k3d-sites")) and (not want or SITES in want):
        out.append({"leg": "sites", "kind": "sites", "scenarios": SITES})
    first = True
    for leg in out:
        leg["admission"] = leg["kind"] == "main" and first
        if leg["kind"] == "main":
            first = False
        leg["label"] = f"pc-ec2-{run_id}-{attempt}-{leg['leg']}-{rand()}"
    return out


def main(argv: list[str]) -> int:
    path = SHARDS
    if "--shards" in argv:
        path = Path(argv[argv.index("--shards") + 1])
    shards = load(path)
    if argv[:1] == ["check"]:
        bad = problems(shards)
        for b in bad:
            print(f"FAIL: {b}")
        if not bad:
            print(f"ok: {len(shards)} shards cover every e2e_ha.py main scenario once")
        return 1 if bad else 0
    plan = legs(os.environ.get("JOBS", ""), os.environ.get("SCENARIOS", ""), os.environ.get("RUN_ID", ""),
                os.environ.get("RUN_ATTEMPT", ""), shards)
    if not plan:
        print("FAIL: runner=ec2 runs only e2e-ha-k3d / e2e-ha-k3d-sites, and none of their scenarios is selected", file=sys.stderr)
        return 1
    doc = json.dumps(plan, separators=(",", ":"))
    for leg in plan:
        print(f"leg {leg['leg']} ({leg['kind']}): {leg['scenarios']}{' + admission vectors' if leg['admission'] else ''}")
    gh = os.environ.get("GITHUB_OUTPUT")
    if gh:
        with open(gh, "a") as f:
            f.write(f"legs={doc}\ncount={len(plan)}\n")
    else:
        print(doc)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
