#!/usr/bin/env python3
"""Generate oracle test vectors from the Python group-gate implementation.

This script imports the Python group-gate module and generates JSON test vectors
that the Rust port uses to verify byte-identical output.

Usage:
    oracle.py [metrics]  # Generate vectors
    oracle.py --check    # Regenerate and check for differences (exit 1 if any)
"""

import importlib.util
import json
import os
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path


def load_group_gate_module():
    """Load the group-gate.py module by file path (name has a dash)."""
    # From tests/gate_diff/oracle.py -> repo root -> group-gate/group-gate.py
    gate_path = Path(__file__).parent.parent.parent / "group-gate" / "group-gate.py"
    if not gate_path.exists():
        print(f"Error: {gate_path} not found", file=sys.stderr)
        sys.exit(1)

    spec = importlib.util.spec_from_file_location("group_gate", gate_path)
    if spec is None or spec.loader is None:
        print(f"Error: Could not load {gate_path}", file=sys.stderr)
        sys.exit(1)

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def generate_metrics_vectors():
    """Generate metrics test vectors.

    Returns a dict with:
    - script: list of increment operations
    - gauges: gauge values to pass to render
    - output: the rendered metrics text from Python
    """
    gg = load_group_gate_module()

    # Create a fresh Metrics instance
    m = gg.Metrics()

    # Script of increments that exercises:
    # - Multiple metric names
    # - Multiple labels per metric
    # - Different label orders (should be normalized)
    # - Repeated increments (should sum)
    # - Labels with values that need escaping
    # - Zero-default families (policy_load_errors, crl_fetch_failures, opened_log_failures)

    script = [
        {"name": "group_gate_requests_total", "labels": {"endpoint": "gate", "result": "allow"}},
        {"name": "group_gate_requests_total", "labels": {"endpoint": "gate", "result": "deny"}},
        {"name": "group_gate_requests_total", "labels": {"endpoint": "portal", "result": "allow"}},
        {"name": "group_gate_denials_total", "labels": {"reason": "group"}},
        {"name": "group_gate_denials_total", "labels": {"reason": "host"}},
        {"name": "group_gate_denials_total", "labels": {"reason": "group"}},  # Second increment
        {"name": "group_gate_stepups_total", "labels": {"reason": "stepup"}},
        {"name": "group_gate_stepups_total", "labels": {"reason": "needs_stronger"}},
        # Test label order normalization: these should produce the same key
        {"name": "group_gate_requests_total", "labels": {"result": "stepup", "endpoint": "gate"}},
        {"name": "group_gate_requests_total", "labels": {"endpoint": "gate", "result": "stepup"}},
        # Test label value escaping
        {"name": "group_gate_denials_total", "labels": {"reason": 'quote"test'}},
        {"name": "group_gate_denials_total", "labels": {"reason": 'backslash\\test'}},
        {"name": "group_gate_denials_total", "labels": {"reason": 'both\\"test'}},
        # Zero-default families: not incremented, should still appear with 0
        # (policy_load_errors, crl_fetch_failures, opened_log_failures)
    ]

    # Execute the script
    for step in script:
        m.inc(step["name"], **step["labels"])

    # Set up CRL cache with test data (fractional timestamps like time.time())
    CrlCache = namedtuple('CrlCache', ['last_success', 'next_update', 'serials'])
    gg.CRL_CACHE = CrlCache(
        last_success=1234567890.123,  # Fractional timestamp
        next_update=1735689600.0,     # From build_crl (2025-01-01T00:00:00Z)
        serials={7, 42}               # 2 revoked serials
    )

    # Create a temporary revoked file with 3 serials
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        f.write("0a:bc\n")
        f.write("de:ad:be:ef\n")
        f.write("12:34\n")
        revoked_file = f.name

    # Monkey-patch the REVOKED_FILE path
    old_revoked = gg.REVOKED_FILE
    gg.REVOKED_FILE = revoked_file

    try:
        # Render the output with gauges
        output = m.render()
    finally:
        # Clean up
        gg.REVOKED_FILE = old_revoked
        os.unlink(revoked_file)
        gg.CRL_CACHE = None

    return {
        "script": script,
        "gauges": {
            "crl": {
                "last_success": 1234567890.123,
                "next_update": 1735689600.0,
                "revoked_serials": 2,
            },
            "revoked_file_serials": 3,
        },
        "output": output,
    }


def generate_metrics_no_crl_vectors():
    """Generate metrics vectors with no CRL cache (crl_enabled = 0)."""
    gg = load_group_gate_module()
    m = gg.Metrics()

    # Simple script
    m.inc("group_gate_requests_total", endpoint="gate", result="allow")

    # No CRL cache
    gg.CRL_CACHE = None

    # Create revoked file with 1 serial
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        f.write("ab:cd\n")
        revoked_file = f.name

    old_revoked = gg.REVOKED_FILE
    gg.REVOKED_FILE = revoked_file

    try:
        output = m.render()
    finally:
        gg.REVOKED_FILE = old_revoked
        os.unlink(revoked_file)
        gg.CRL_CACHE = None

    return {
        "script": [
            {"name": "group_gate_requests_total", "labels": {"endpoint": "gate", "result": "allow"}},
        ],
        "gauges": {
            "crl": None,
            "revoked_file_serials": 1,
        },
        "output": output,
    }


def generate_metrics_unreadable_file_vectors():
    """Generate metrics vectors with unreadable revoked file (renders -1)."""
    gg = load_group_gate_module()
    m = gg.Metrics()

    m.inc("group_gate_requests_total", endpoint="gate", result="deny")

    # CRL cache with next_update=None (renders 0)
    CrlCache = namedtuple('CrlCache', ['last_success', 'next_update', 'serials'])
    gg.CRL_CACHE = CrlCache(
        last_success=1500000000.0,
        next_update=None,  # Will render as 0
        serials={1, 2, 3, 4, 5}  # 5 serials
    )

    # Make revoked file unreadable (directory, not file)
    with tempfile.TemporaryDirectory() as revoked_dir:
        old_revoked = gg.REVOKED_FILE
        gg.REVOKED_FILE = revoked_dir  # Directory, can't read as file

        try:
            output = m.render()
        finally:
            gg.REVOKED_FILE = old_revoked
            gg.CRL_CACHE = None

    return {
        "script": [
            {"name": "group_gate_requests_total", "labels": {"endpoint": "gate", "result": "deny"}},
        ],
        "gauges": {
            "crl": {
                "last_success": 1500000000.0,
                "next_update": None,  # Renders as 0
                "revoked_serials": 5,
            },
            "revoked_file_serials": None,  # Unreadable, renders as -1
        },
        "output": output,
    }


def generate_py_float_repr_vectors():
    """Generate test vectors for py_float_repr.

    Python's float repr rule (format 'r', style 'short'):
    - Use exponential notation when exponent e < -4 or e >= 16
    - Format: mantissa + 'e' + sign + at least 2 digits (e.g., '1e-05', '1e+16')
    - Otherwise plain positional with '.0' for integral values
    """
    import math
    import struct
    import random

    # Test values that exercise Python's float repr edge cases
    # Store as (value_str, value, repr) tuples to handle inf/nan
    test_cases = [
        # Basic values
        ("0.1", 0.1),
        ("-1.0", -1.0),
        ("1.0", 1.0),
        ("0.0", 0.0),
        ("-0.0", -0.0),

        # Exponential notation: e < -4
        ("1e-5", 1e-5),       # 1e-05
        ("2.5e-7", 2.5e-7),   # 2.5e-07
        ("1e-4", 1e-4),       # Boundary: 0.0001 (no exponential)
        ("9.9e-5", 9.9e-5),   # 9.9e-05 (exponential)

        # Exponential notation: e >= 16
        ("1e16", 1e16),       # 1e+16 (boundary)
        ("1e22", 1e22),       # 1e+22
        ("1.5e300", 1.5e300), # 1.5e+300

        # Normal range
        ("123456789.125", 123456789.125),
        ("9999999999999998.0", 9999999999999998.0),

        # Floating point precision
        ("0.30000000000000004", 0.1 + 0.2),

        # Special values (use string representation for JSON)
        ("inf", float('inf')),
        ("-inf", float('-inf')),
        ("nan", float('nan')),

        # From actual usage
        ("1735689600.0", 1735689600.0),
        ("1234567890.123", 1234567890.123),
    ]

    # Build vectors with string keys for special values
    values = []
    reprs = []
    for value_str, value in test_cases:
        # For special values, use the string key
        if math.isinf(value) or math.isnan(value):
            values.append(value_str)
        else:
            values.append(value)
        reprs.append(repr(value))

    return {
        "values": values,
        "reprs": reprs,
    }


def generate_py_float_repr_property_vectors():
    """Generate property test vectors for py_float_repr.

    These test the half-to-even rounding issue for large values (> 2^50)
    where the value can be exactly halfway between two decimal representations.

    Uses bit patterns to avoid decimal round-trip issues.
    """
    import struct
    import random

    def float_to_bits(f):
        """Convert float to its bit pattern as u64."""
        return struct.unpack('>Q', struct.pack('>d', f))[0]

    def bits_to_float(bits):
        """Convert bit pattern to float."""
        return struct.unpack('>d', struct.pack('>Q', bits))[0]

    test_values = []

    # Known mismatch example from the bug report
    test_values.append(-2082555547958542.3)

    # Additional large values that might have rounding issues
    test_values.extend([
        2082555547958542.3,
        -2082555547958542.2,
        2082555547958542.2,
    ])

    # Values near 2^50 boundary (where rounding issues start)
    for i in range(50, 55):
        power = float(2 ** i)  # Ensure it's a float, not int
        test_values.extend([
            power,
            power + 0.5,
            power + 1.5,
            -power,
            -power - 0.5,
        ])

    # Values near 1e-4 boundary (exponential notation threshold)
    test_values.extend([
        1e-4,
        1e-4 + 1e-20,
        1e-4 - 1e-20,
        9.9999e-5,
        1.0001e-4,
    ])

    # Values near 1e16 boundary (exponential notation threshold)
    test_values.extend([
        1e16,
        1e16 + 1.0,
        1e16 - 1.0,
        9.9999999999999e15,
        1.0000000000001e16,
    ])

    # Seeded random values for property testing (keep under 1MB)
    # Use fixed seed for reproducibility
    rng = random.Random(42)

    # Generate 500 random bit patterns (keeps JSON reasonable size)
    for _ in range(500):
        # Random 64-bit pattern
        bits = rng.randint(0, (1 << 64) - 1)
        try:
            f = bits_to_float(bits)
            # Only include finite values
            if not (f != f or f == float('inf') or f == float('-inf')):
                test_values.append(f)
        except:
            pass

    # Build result with bit patterns
    result = []
    for value in test_values:
        try:
            bits = float_to_bits(value)
            repr_str = repr(value)
            result.append({
                "bits": bits,
                "repr": repr_str,
            })
        except:
            pass

    return result


def main():
    """Generate all oracle vectors."""
    # Check for --check mode
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        return check_mode()

    # Normal generation mode
    if len(sys.argv) > 1:
        # Support subcommands for future expansion
        cmd = sys.argv[1]
        if cmd == "metrics":
            vectors = {
                "metrics": generate_metrics_vectors(),
                "metrics_no_crl": generate_metrics_no_crl_vectors(),
                "metrics_unreadable": generate_metrics_unreadable_file_vectors(),
                "py_float_repr": generate_py_float_repr_vectors(),
                "py_float_repr_property": generate_py_float_repr_property_vectors(),
            }
        else:
            print(f"Unknown command: {cmd}", file=sys.stderr)
            print("Usage: oracle.py [metrics | --check]", file=sys.stderr)
            sys.exit(1)
    else:
        # Default: generate all metrics vectors
        vectors = {
            "metrics": generate_metrics_vectors(),
            "metrics_no_crl": generate_metrics_no_crl_vectors(),
            "metrics_unreadable": generate_metrics_unreadable_file_vectors(),
            "py_float_repr": generate_py_float_repr_vectors(),
            "py_float_repr_property": generate_py_float_repr_property_vectors(),
        }

    # Write to vectors directory (repo root / group-gate / tests / vectors)
    repo_root = Path(__file__).parent.parent.parent
    output_dir = repo_root / "group-gate" / "tests" / "vectors"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "metrics.json"

    with open(output_path, "w") as f:
        json.dump(vectors, f, indent=2, sort_keys=True)

    print(f"Generated {output_path}")


def check_mode():
    """Regenerate vectors and check for differences."""
    # Generate fresh vectors
    vectors = {
        "metrics": generate_metrics_vectors(),
        "metrics_no_crl": generate_metrics_no_crl_vectors(),
        "metrics_unreadable": generate_metrics_unreadable_file_vectors(),
        "py_float_repr": generate_py_float_repr_vectors(),
    }

    # Read existing vectors
    repo_root = Path(__file__).parent.parent.parent
    vectors_path = repo_root / "group-gate" / "tests" / "vectors" / "metrics.json"
    if not vectors_path.exists():
        print(f"Error: {vectors_path} not found", file=sys.stderr)
        sys.exit(1)

    with open(vectors_path, "r") as f:
        existing = json.load(f)

    # Compare (use JSON for stable comparison)
    fresh_json = json.dumps(vectors, indent=2, sort_keys=True)
    existing_json = json.dumps(existing, indent=2, sort_keys=True)

    if fresh_json != existing_json:
        print("Oracle vectors are out of date!", file=sys.stderr)
        print(f"Regenerate with: {sys.argv[0]}", file=sys.stderr)
        # Show first difference
        fresh_lines = fresh_json.splitlines()
        existing_lines = existing_json.splitlines()
        for i, (f, e) in enumerate(zip(fresh_lines, existing_lines), 1):
            if f != e:
                print(f"First difference at line {i}:", file=sys.stderr)
                print(f"  Current:  {e}", file=sys.stderr)
                print(f"  Expected: {f}", file=sys.stderr)
                break
        sys.exit(1)

    print(f"✓ Oracle vectors are up to date: {vectors_path}")
    sys.exit(0)


if __name__ == "__main__":
    main()
