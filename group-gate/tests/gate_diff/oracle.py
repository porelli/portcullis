#!/usr/bin/env python3
"""Generate oracle test vectors from the Python group-gate implementation.

This script imports the Python group-gate module and generates JSON test vectors
that the Rust port uses to verify byte-identical output.
"""

import importlib.util
import json
import os
import sys
from pathlib import Path


def load_group_gate_module():
    """Load the group-gate.py module by file path (name has a dash)."""
    gate_path = Path(__file__).parent.parent.parent / "group-gate.py"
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

    # Render the output (without gauges - those are runtime state)
    # We need to capture just the counter output for comparison
    output = m.render()

    return {
        "script": script,
        "output": output,
    }


def main():
    """Generate all oracle vectors."""
    if len(sys.argv) > 1:
        # Support subcommands for future expansion
        cmd = sys.argv[1]
        if cmd == "metrics":
            vectors = generate_metrics_vectors()
        else:
            print(f"Unknown command: {cmd}", file=sys.stderr)
            print("Usage: oracle.py [metrics]", file=sys.stderr)
            sys.exit(1)
    else:
        # Default: generate metrics vectors
        vectors = generate_metrics_vectors()

    # Write to vectors directory
    output_dir = Path(__file__).parent.parent / "vectors"
    output_dir.mkdir(exist_ok=True)
    output_path = output_dir / "metrics.json"

    with open(output_path, "w") as f:
        json.dump(vectors, f, indent=2, sort_keys=True)

    print(f"Generated {output_path}")


if __name__ == "__main__":
    main()
