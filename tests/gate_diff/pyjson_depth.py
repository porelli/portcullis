"""Where the Rust gate's pyjson refuses a text json.loads refuses (fix round 2, N1).

CPython's JSON scanner recurses on every `[` / `{`, so a text that nests past
Python's own limit (~7000 levels, host-dependent) raises RecursionError on the
way down, before its syntax error, and several of group-gate.py's loaders
catch only ValueError. The Rust gate's pyjson therefore refuses every text
that fails after nesting deeper than 127 (MAX_DEPTH) as too deep
(`DEPTH_INVALID_UNSUPPORTED`), never with Python's syntax text: equal or
stricter. `too_deep_invalid` says whether a text json.loads refuses is such a
text, the way the scanner counts (the depth reached before the error).
"""

import json

RUST_MAX_DEPTH = 127


def depth_reached(text: str, end: int) -> int:
    """The deepest `[` / `{` nesting of text[:end] outside strings (text[:end]
    is the valid prefix json.loads scanned before its error)."""
    depth = deepest = 0
    in_str = esc = False
    for c in text[:end]:
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif c in "]}":
            depth -= 1
    return deepest


def too_deep_invalid(data, object_pairs_hook=None):
    """json.loads(data) raises; did its scan nest deeper than 127 first (the
    Rust gate then refuses it as too deep)? True / False; None when it can't
    be told: another ValueError (the 4300-digit limit, a duplicate key from the
    hook) carries no position, and the whole text nests deeper than 127. False
    for a text json.loads reads."""
    try:
        json.loads(data, object_pairs_hook=object_pairs_hook)
    except RecursionError:
        return True
    except json.JSONDecodeError as e:
        return depth_reached(e.doc, e.pos) > RUST_MAX_DEPTH
    except UnicodeDecodeError:
        return False
    except ValueError:
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
        return None if depth_reached(text, len(text)) > RUST_MAX_DEPTH else False
    return False


def refused(data, object_pairs_hook=None) -> bool:
    """The harness's view: True when the Rust gate may refuse a text json.loads
    refuses as too deep (True or None above)."""
    return too_deep_invalid(data, object_pairs_hook) is not False
