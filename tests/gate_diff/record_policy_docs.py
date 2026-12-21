"""Run in a subprocess by oracle_policy.py: runs the Python suite's
PolicyHostsTest, PolicyExpiringTest, SigninV6Test and BrandingTest (with
the GateTest tests they inherit) and records, in order, every policy file
`write_policy` left on disk (None = removed) and every portal document
`GateTest.portal` was given. Writes them as JSON to argv[1].

A subprocess because tests/test_group_gate.py sets process-wide
environment variables and starts servers at import.
"""

import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CLASSES = ("PolicyHostsTest", "PolicyExpiringTest", "SigninV6Test", "BrandingTest")


def main():
    out_path = sys.argv[1]
    spec = importlib.util.spec_from_file_location("test_group_gate", REPO_ROOT / "tests" / "test_group_gate.py")
    tg = importlib.util.module_from_spec(spec)
    sys.modules["test_group_gate"] = tg
    spec.loader.exec_module(tg)

    policies, portals = [], []
    original_write = tg.write_policy

    def write_policy(doc, raw=False, malformed=False):
        original_write(doc, raw=raw, malformed=malformed)
        if os.path.exists(tg.POLICY):
            with open(tg.POLICY, encoding="utf-8") as f:
                policies.append(f.read())
        else:
            policies.append(None)

    tg.write_policy = write_policy

    original_portal = tg.GateTest.portal

    def portal(self, groups, doc):
        portals.append(doc if doc is None or isinstance(doc, str) else json.dumps(doc))
        return original_portal(self, groups, doc)

    tg.GateTest.portal = portal

    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    for name in CLASSES:
        suite.addTests(loader.loadTestsFromTestCase(getattr(tg, name)))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
    if not result.wasSuccessful():
        sys.stderr.write(stream.getvalue())
        sys.exit(1)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"policies": policies, "portals": portals}, f)


if __name__ == "__main__":
    main()
