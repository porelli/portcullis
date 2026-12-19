#!/usr/bin/env python3
"""Generate oracle test vectors from the Python group-gate implementation.

This script imports the Python group-gate module and generates JSON test vectors
(and generated Rust tables) that the Rust port uses to verify byte-identical output.

Usage:
    oracle.py              # Regenerate every output
    oracle.py <name> ...   # Regenerate the named outputs (see OUTPUTS)
    oracle.py --check      # Regenerate in memory and compare byte for byte (exit 1 if any differs)
"""

import importlib.util
import json
import os
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle_attributes  # noqa: E402
import oracle_certs  # noqa: E402
import oracle_config  # noqa: E402
import oracle_impersonation  # noqa: E402
import oracle_vpn  # noqa: E402
import oracle_depth  # noqa: E402
import oracle_hosts  # noqa: E402
import oracle_http  # noqa: E402
import oracle_opened_log  # noqa: E402
import oracle_policy  # noqa: E402
import oracle_pages  # noqa: E402
import oracle_paths  # noqa: E402
import oracle_public_guard  # noqa: E402
import oracle_rules  # noqa: E402
import oracle_session  # noqa: E402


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


def generate_py_repr_str_vectors():
    """Generate test vectors for py_repr_str, py_repr_list, py_repr_opt.

    Tests over a hostile corpus per the task brief.
    """
    import random

    test_strings = [
        # Empty string
        "",
        # Quote kinds
        "hello",
        "it's",
        'say "hi"',
        '''both'"''',
        # Backslash
        "back\\slash",
        # Common escapes
        "line\nbreak",
        "tab\there",
        "carriage\rreturn",
        # Control characters
        "null\x00byte",
        "del\x7f",
        "\x80\x81\x9f",
        # Unicode non-printable (from task brief)
        "\u00a0",  # Non-breaking space
        "\u00ad",  # Soft hyphen
        "\u2028",  # Line separator
        "\ufeff",  # Zero-width no-break space
        # Non-BMP
        "😀",  # U+1F600
        "\U000e0001",  # Tag character
        # Combining marks
        "e\u0301",  # e with acute
        # RTL marks
        "\u200e\u200f",
        # Mixed
        "normal with\nnewline and 'quotes' and \x00null",
    ]

    # Seeded random set of a few thousand code points
    rng = random.Random(42)
    for _ in range(3000):
        # Random code point in valid range, excluding surrogates
        cp = rng.randint(0, 0x10FFFF)
        if 0xD800 <= cp <= 0xDFFF:  # Skip surrogates
            continue
        try:
            test_strings.append(chr(cp))
        except ValueError:
            pass

    # Generate vectors
    result = []
    for s in test_strings:
        result.append({
            "input": s,
            "py_repr_str": repr(s),
            "py_repr_opt_some": repr(s),
        })

    # Add None case
    result.append({
        "input": None,
        "py_repr_str": None,
        "py_repr_opt_some": None,
        "py_repr_opt_none": "None",
    })

    # Test py_repr_list with various combinations, hostile items included
    list_cases = [
        [],
        ["a"],
        ["a", "b"],
        ["it's", 'say "hi"'],
        ["with\nnewline", "and\ttab"],
        ['''both'"''', "back\\slash", '''it's \\ "x"'''],
        ["\x00\x1c\x7f", "\u00a0\u2028\ufeff", "\U000e0001", "😀"],
        ["'", '"', "\\", "", "'\"\\\n"],
    ]

    list_result = []
    for lst in list_cases:
        list_result.append({
            "input": lst,
            "output": repr(lst),
        })

    return {
        "str_cases": result,
        "list_cases": list_result,
    }


def generate_pyprintable_rs():
    """src/pyprintable.rs (I6): Python's str.isprintable() as ranges.

    One range per line: rustfmt leaves the file as generated.
    """
    import unicodedata

    ranges = []
    start = None
    for i in range(0x110000):
        printable = chr(i).isprintable()
        if not printable:
            if start is None:
                start = i
        elif start is not None:
            ranges.append((start, i - 1))
            start = None
    if start is not None:
        ranges.append((start, 0x10FFFF))

    lines = [
        "//! Python Unicode printable character data.",
        "//!",
        "//! Generated by `tests/gate_diff/oracle.py pyprintable` from Python's str.isprintable(),",
        "//! to match Python's repr() output exactly. Do not edit: `oracle.py --check` compares",
        "//! this file byte for byte.",
        "",
        f"// Generated from Python {sys.version.split()[0]}",
        f"// Unicode version: {unicodedata.unidata_version}",
        f"// Total non-printable ranges: {len(ranges)}",
        "",
        "static NON_PRINTABLE_RANGES: &[(u32, u32)] = &[",
    ]
    lines += [f"    (0x{s:04X}, 0x{e:04X})," for s, e in ranges]
    lines += [
        "];",
        "",
        "/// Returns true if a Unicode code point is considered non-printable by Python's isprintable().",
        "pub fn is_non_printable(c: char) -> bool {",
        "    let cp = c as u32;",
        "    NON_PRINTABLE_RANGES",
        "        .binary_search_by(|&(start, end)| {",
        "            if cp < start {",
        "                std::cmp::Ordering::Greater",
        "            } else if cp > end {",
        "                std::cmp::Ordering::Less",
        "            } else {",
        "                std::cmp::Ordering::Equal",
        "            }",
        "        })",
        "        .is_ok()",
        "}",
        "",
        "#[cfg(test)]",
        "mod tests {",
        "    use super::*;",
        "",
        "    #[test]",
        "    fn test_non_printable_examples() {",
        "        assert!(is_non_printable('\\x00'));",
        "        assert!(is_non_printable('\\x7f'));",
        "        assert!(is_non_printable('\\u{80}'));",
        "        assert!(is_non_printable('\\n'));",
        "        assert!(is_non_printable('\\t'));",
        "        assert!(is_non_printable('\\r'));",
        "        assert!(is_non_printable('\\u{00A0}')); // Non-breaking space",
        "        assert!(is_non_printable('\\u{00AD}')); // Soft hyphen",
        "        assert!(is_non_printable('\\u{2028}')); // Line separator",
        "        assert!(is_non_printable('\\u{FEFF}')); // Zero-width no-break space",
        "        assert!(is_non_printable('\\u{200B}')); // Zero-width space",
        "",
        "        assert!(!is_non_printable('a'));",
        "        assert!(!is_non_printable('Z'));",
        "        assert!(!is_non_printable('0'));",
        "        assert!(!is_non_printable(' '));",
        "        assert!(!is_non_printable('!'));",
        "        assert!(!is_non_printable('~'));",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VECTORS = REPO_ROOT / "group-gate" / "tests" / "vectors"
SRC = REPO_ROOT / "group-gate" / "src"


def _json_text(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _metrics():
    return _json_text({
        "metrics": generate_metrics_vectors(),
        "metrics_no_crl": generate_metrics_no_crl_vectors(),
        "metrics_unreadable": generate_metrics_unreadable_file_vectors(),
        "py_float_repr": generate_py_float_repr_vectors(),
        "py_float_repr_property": generate_py_float_repr_property_vectors(),
    })


# name -> (output path, function returning the file's exact text)
OUTPUTS = {
    "metrics": (VECTORS / "metrics.json", _metrics),
    "py_repr": (VECTORS / "py_repr.json", lambda: _json_text(generate_py_repr_str_vectors())),
    "startup": (VECTORS / "startup.json", lambda: _json_text(oracle_config.generate_startup_vectors())),
    "pynum": (VECTORS / "pynum.json", lambda: _json_text(oracle_config.generate_pynum_vectors())),
    "ipv4": (VECTORS / "ipv4.json", lambda: _json_text(oracle_config.generate_ipv4_vectors())),
    "pyunicode": (VECTORS / "pyunicode.json", lambda: _json_text(oracle_config.generate_pyunicode_vectors())),
    "hosts": (VECTORS / "hosts.json", lambda: _json_text(oracle_hosts.generate_hosts_vectors())),
    "rules": (VECTORS / "rules.json", lambda: _json_text(oracle_rules.generate_rules_vectors())),
    "policy": (VECTORS / "policy.json", lambda: _json_text(oracle_policy.generate_policy_vectors())),
    "paths": (VECTORS / "paths.json", lambda: _json_text(oracle_paths.generate_paths_vectors())),
    "public_guard": (VECTORS / "public_guard.json",
                     lambda: _json_text(oracle_public_guard.generate_public_guard_vectors())),
    "attributes": (VECTORS / "attributes.json", lambda: _json_text(oracle_attributes.generate_attributes_vectors())),
    "vpn": (VECTORS / "vpn.json", lambda: _json_text(oracle_vpn.generate_vpn_vectors())),
    "impersonation": (VECTORS / "impersonation.json",
                      lambda: _json_text(oracle_impersonation.generate_impersonation_vectors())),
    "certs": (VECTORS / "certs.json", lambda: _json_text(oracle_certs.generate_certs_vectors())),
    "http_client": (VECTORS / "http_client.json", lambda: _json_text(oracle_http.generate_http_client_vectors())),
    "session": (VECTORS / "session.json", lambda: _json_text(oracle_session.generate_session_vectors())),
    "pages": (VECTORS / "pages.json", lambda: _json_text(oracle_pages.generate_pages_vectors())),
    "depth": (VECTORS / "depth.json", lambda: _json_text(oracle_depth.generate_depth_vectors())),
    "opened_log": (VECTORS / "opened_log.json",
                   lambda: _json_text(oracle_opened_log.generate_opened_log_vectors())),
    **{f"pki:{n}": (oracle_certs.FIXTURES / n, (lambda n=n: oracle_certs.fixture_texts()[n]))
       for n in oracle_certs.FIXTURE_NAMES},
    "pyprintable": (SRC / "pyprintable.rs", generate_pyprintable_rs),
    "pyunicode_tables": (SRC / "pyunicode_tables.rs", oracle_config.generate_pyunicode_tables_rs),
}


def check_mode():
    """Regenerate every output in memory and compare byte for byte."""
    all_ok = True
    for name, (path, make) in OUTPUTS.items():
        fresh = make()
        try:
            existing = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            print(f"✗ Missing: {path} (generate with: oracle.py {name})", file=sys.stderr)
            all_ok = False
            continue
        if fresh != existing:
            print(f"✗ Out of date: {path} (regenerate with: oracle.py {name})", file=sys.stderr)
            for i, (f, e) in enumerate(zip(fresh.splitlines(), existing.splitlines()), 1):
                if f != e:
                    print(f"  First difference at line {i}:", file=sys.stderr)
                    print(f"    Current:  {e[:80]}", file=sys.stderr)
                    print(f"    Expected: {f[:80]}", file=sys.stderr)
                    break
            all_ok = False
        else:
            print(f"✓ Up to date: {path}")
    sys.exit(0 if all_ok else 1)


def main():
    args = sys.argv[1:]
    if args == ["--check"]:
        return check_mode()
    names = args or list(OUTPUTS)
    unknown = [n for n in names if n not in OUTPUTS]
    if unknown:
        print(f"Unknown output(s): {', '.join(unknown)}", file=sys.stderr)
        print(f"Usage: oracle.py [{' | '.join(OUTPUTS)} ...] | --check", file=sys.stderr)
        sys.exit(1)
    for name in names:
        path, make = OUTPUTS[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(make(), encoding="utf-8")
        print(f"Generated {path}")


if __name__ == "__main__":
    main()
