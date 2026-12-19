#!/usr/bin/env python3
"""Every Python group-gate test must have a row in group-gate/PORTING.md.

Lists the `def test_` names of tests/test_group_gate.py and fails when one is
missing from PORTING.md's "Python test mapping" table (or the table names a
test that no longer exists). `--strict` also fails while any row is `pending`.
Stdlib only; run with `python3 -I tests/gate_diff/check_porting_tests.py`.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SECTION = "## Python test mapping"


def python_tests() -> set[str]:
    text = (ROOT / "tests/test_group_gate.py").read_text(encoding="utf-8")
    return set(re.findall(r"^\s+def (test_\w+)\s*\(", text, re.M))


def table_rows() -> dict[str, str]:
    text = (ROOT / "group-gate/PORTING.md").read_text(encoding="utf-8")
    if SECTION not in text:
        sys.exit(f"FAIL: PORTING.md has no '{SECTION}' section")
    section = text.split(SECTION, 1)[1].split("\n## ", 1)[0]
    rows: dict[str, str] = {}
    for line in section.splitlines():
        m = re.match(r"\|\s*`(test_\w+)`\s*\|.*\|\s*(\w+)\s*\|\s*$", line)
        if m:
            if m.group(1) in rows:
                sys.exit(f"FAIL: PORTING.md lists {m.group(1)} twice")
            rows[m.group(1)] = m.group(2)
    return rows


def main() -> int:
    strict = "--strict" in sys.argv[1:]
    tests = python_tests()
    rows = table_rows()
    missing = sorted(tests - set(rows))
    stale = sorted(set(rows) - tests)
    bad = sorted(n for n, s in rows.items() if s not in ("ported", "pending"))
    pending = sorted(n for n, s in rows.items() if s == "pending")
    for n in missing:
        print(f"FAIL: {n} has no row in group-gate/PORTING.md")
    for n in stale:
        print(f"FAIL: {n} is in PORTING.md but not in tests/test_group_gate.py")
    for n in bad:
        print(f"FAIL: {n}: status must be ported or pending")
    print(f"{len(tests)} Python tests: {len(tests) - len(pending)} ported, {len(pending)} pending")
    if strict and pending:
        print("FAIL: --strict and tests are still pending")
        return 1
    return 1 if missing or stale or bad else 0


if __name__ == "__main__":
    sys.exit(main())
