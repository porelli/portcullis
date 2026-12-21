"""Task 4 oracle generator: sign-in methods and compiled rules.

`generate_rules_vectors()` records what group-gate.py's rule functions
answer: validate_rule (result or exact message), rule_satisfied,
alternatives (in order) and choose_stepup over

- every literal rule in tests/test_group_gate.py's SigninV6Test and
  SigninPart2Test (found with `ast`) plus the computed ones there,
- every `rule` / `compiled` of tests/signin_vectors.json,
- GENERATED seeded rule trees (depth <= 5, items <= 9, valid and invalid),

each validated against every method switched on and one other `on` set, and
every rule that validates evaluated over the 20 fixed (have, set_up, held)
triples in `evals`. session_methods / held_cert_methods over amr values.
Deterministic (fixed seed), so `oracle.py --check` compares byte for byte.

Method sets are bit masks in METHOD_IDS order (bit 0 = password).

Not generated here: NaN / Infinity and lone surrogates (json.loads accepts
them, the Rust gate refuses the whole file; oracle_policy.py covers them).
Big integers, `-0` and `1e400` in messages: oracle_policy.py's mutations
(pyjson's `PyValue` keeps Python's int / float).
"""

import ast
import importlib.util
import json
import os
import random
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
TEST_PATH = REPO_ROOT / "tests" / "test_group_gate.py"
SIGNIN_VECTORS = REPO_ROOT / "tests" / "signin_vectors.json"
SEED = 4004
GENERATED = 2000


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        spec = importlib.util.spec_from_file_location("group_gate_rules", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ── Rules from the Python suite ──────────────────────────────────────

def _test_file_rules():
    """Every dict literal with an "op" key in SigninV6Test / SigninPart2Test
    (nested ones included), in source order."""
    tree = ast.parse(TEST_PATH.read_text(encoding="utf-8"))
    out = []
    for cls in tree.body:
        if not (isinstance(cls, ast.ClassDef) and cls.name in ("SigninV6Test", "SigninPart2Test")):
            continue
        for node in ast.walk(cls):
            if not isinstance(node, ast.Dict):
                continue
            if not any(isinstance(k, ast.Constant) and k.value == "op" for k in node.keys):
                continue
            try:
                out.append(ast.literal_eval(node))
            except ValueError:
                pass  # names (STRONG, ...) or computed items: listed by hand below
    return out


def _computed_rules(gg):
    """The suite's rules that aren't literals (module constants, `* n`)."""
    ok = {"op": "any", "items": ["security_key"]}
    deep = ok
    for _ in range(4):
        deep = {"op": "all", "items": [deep]}
    standard = {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
                                       {"op": "any", "items": ["yubikey_cert"]}]}
    strong = {"op": "any", "items": ["security_key", "yubikey_cert"]}
    basic = {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
                                    {"op": "any", "items": ["yubikey_cert"]}]}
    return [
        standard, strong, basic, deep,
        "security_key", [], {"op": "any"}, {"op": "any", "items": []},
        {"op": "any", "items": ["security_key"], "x": 1}, {"op": "ANY", "items": ["security_key"]},
        {"op": "any", "items": ["security_key"] * 9}, {"op": "any", "items": [True]},
        {"op": "any", "items": [{"op": "any", "items": ["security_key"] * 8}] * 7},
        {"op": "any", "items": [{"op": "any", "items": ["security_key"] * 8}] * 6},
        {"op": "all", "items": [{"op": "any", "items": [{"op": "all", "items": [ok]}]}]},
        # Not in the suite: the leaf limit around 48 and its order against the code-only check.
        {"op": "any", "items": [{"op": "any", "items": ["totp"] * 8}] * 7},
        {"op": "any", "items": [{"op": "any", "items": ["totp"] * 8}] * 6},
        {"op": "all", "items": [{"op": "all", "items": ["security_key"] * 8}] * 6 + ["password"]},
        {"op": "all", "items": [{"op": "all", "items": ["security_key"] * 8}] * 5 + ["password"] * 8},
        {"op": "all", "items": [{"op": "all", "items": [{"op": "any", "items": ["password", "totp"]}] * 4}] * 8},
        {"op": "any", "items": [{"op": "all", "items": [{"op": "any", "items": ["passkey_synced", "totp"]}] * 8}] * 6},
        {"op": "all", "items": [{"op": "any", "items": [{"op": "all", "items": [{"op": "any", "items": ["webauthn"]}]}]}]},
        {"op": "all", "items": [{"op": "any", "items": [{"op": "all", "items": [
            {"op": "any", "items": [{"op": "any", "items": ["password"]}]}]}]}]},
    ]


def _signin_vector_rules():
    doc = json.loads(SIGNIN_VECTORS.read_text(encoding="utf-8"))
    out = []
    for c in doc["cases"]:
        for key in ("rule", "compiled"):
            if key in c:
                out.append(c[key])
    return out


# ── Generated trees ──────────────────────────────────────────────────

BAD_STRINGS = ["webauthn", "family:passkey", "inv", "hwk", "pwd", "otp", "mtls", "file", "", "Password", "totp ",
               "passkey", "sécurité", "it's", 'a"b', "a'b\"c", "\x00", "\u2028", "\\", "security_key\n", "ＴＯＴＰ",
               "\U0001f511", "\x7f", "\ud7ff"]
NON_STR = [0, 1, -1, 7, 2 ** 63 - 1, -(2 ** 63), 2 ** 64 - 1, True, False, None, 1.5, 0.1, 1e300, -0.0, 1e16, 1e-7,
           2.5, 100.0, [], ["security_key"], [1, [2, {"a": None}]], {"k": [True, 1.0]}, [[[["x"]]]]]
BAD_OPS = ["ANY", "All", "", "all ", " any", "aný", "or", 1, 0, 1.0, True, False, None, ["any"], {"op": "any"}, [],
           "a'll"]
BAD_ITEMS = ["security_key", {}, None, 3, True, 0.5, {"items": []}]


def _gen_leaf(rng, methods):
    r = rng.random()
    if r < 0.96:
        return rng.choice(methods)
    if r < 0.98:
        return rng.choice(BAD_STRINGS)
    return rng.choice(NON_STR)


def _gen_group(rng, depth, max_depth, bad_rate, methods, wide=False):
    weights = [2, 2, 2, 4, 6, 10, 14, 30, 1] if wide else [30, 30, 18, 8, 5, 3, 2, 3, 1]
    n = rng.choices([1, 2, 3, 4, 5, 6, 7, 8, 9], weights=weights)[0]
    items = []
    for _ in range(n):
        if depth < max_depth and rng.random() < (0.6 if wide else 0.35):
            items.append(_gen_group(rng, depth + 1, max_depth, bad_rate, methods, wide))
        else:
            items.append(_gen_leaf(rng, methods))
    op = rng.choice(["all", "any"])
    group = {"op": op, "items": items} if rng.random() < 0.8 else {"items": items, "op": op}
    if rng.random() < bad_rate:
        kind = rng.randrange(7)
        if kind == 0:
            group.pop("op")
        elif kind == 1:
            group.pop("items")
        elif kind == 2:
            group[rng.choice(["x", "Op", "items ", "acr"])] = rng.choice(NON_STR + ["any"])
        elif kind == 3:
            group["op"] = rng.choice(BAD_OPS)
        elif kind == 4:
            group["items"] = rng.choice(BAD_ITEMS)
        elif kind == 5:
            group["items"] = []
        else:
            group["items"] = [rng.choice(methods) for _ in range(9)]
    return group


def _gen_rule(rng, gg):
    r = rng.random()
    if r < 0.02:
        return rng.choice(["security_key", [], None, 7, ["any"], True, 1.5, "", [{"op": "any", "items": ["password"]}]])
    # A third of the trees lean on totp (the code-only refusal), the rest on all seven.
    methods = list(gg.METHOD_IDS)
    if rng.random() < 0.33:
        methods = ["totp", "totp", "totp", "password", "security_key"]
    max_depth = rng.choices([1, 2, 3, 4, 5], weights=[10, 25, 30, 25, 10])[0]
    bad_rate = rng.choice([0.0, 0.0, 0.0, 0.05, 0.2])
    wide = rng.random() < 0.06
    return _gen_group(rng, 1, max_depth, bad_rate, methods, wide)


# ── Evaluation ───────────────────────────────────────────────────────

def _mask(gg, ms):
    return sum(1 << i for i, m in enumerate(gg.METHOD_IDS) if m in ms)


def _unmask(gg, mask):
    return {m for i, m in enumerate(gg.METHOD_IDS) if mask >> i & 1}


def _eval_triples(gg):
    """20 fixed (have, set_up or None, held) masks."""
    rng = random.Random(SEED + 1)
    fixed = [(0, None, 0), (127, None, 0), (_mask(gg, {"password"}), None, 0),
             (_mask(gg, {"passkey_synced"}), _mask(gg, {"security_key"}), 0),
             (_mask(gg, {"passkey_synced"}), 0, 0), (0, _mask(gg, {"passkey_device", "security_key"}), 0),
             (0, None, _mask(gg, {"yubikey_cert"})), (0, None, _mask(gg, {"browser_cert"})),
             (_mask(gg, {"password"}), _mask(gg, {"password", "totp"}), 0), (_mask(gg, {"totp"}), None, 0)]
    out = list(fixed)
    while len(out) < 20:
        have = rng.randrange(128) & rng.randrange(128)
        set_up = None if rng.random() < 0.4 else rng.randrange(128)
        held = rng.choice([0, 0, 1 << 3, 1 << 6, (1 << 3) | (1 << 6)])
        out.append((have, set_up, held))
    return out


def _alts(gg, rule):
    return [_mask(gg, a) for a in gg.alternatives(rule)]


def _case(gg, rule, other_on, triples):
    all_on = set(gg.METHOD_IDS)
    err = gg.validate_rule(rule, all_on)
    err_other = gg.validate_rule(rule, _unmask(gg, other_on))
    case = {"rule": rule, "error": err, "on": other_on, "error_on": err_other}
    if err is None:
        case["alternatives"] = _alts(gg, rule)
        evals = []
        for have, set_up, held in triples:
            h = _unmask(gg, have)
            pc = gg.choose_stepup(rule, h, None if set_up is None else _unmask(gg, set_up),
                                  frozenset(_unmask(gg, held)))
            evals.append(f"{int(gg.rule_satisfied(rule, h))}/{pc or '-'}")
        # One token per `evals` triple: <rule_satisfied 0|1>/<choose_stepup or ->.
        case["evals"] = " ".join(evals)
    return case


def _amr_cases(gg):
    amrs = [[], ["pwd"], ["pwd", "otp"], ["inv"], ["inv", "spk"], ["mtls"], ["file"], ["mtls", "file"],
            ["hwk", "dpk", "spk", "pwd", "otp", "mtls", "file"], ["x", "PWD", "hwk "], "pwd", None, {"pwd": 1},
            [1, True, None, "hwk", ["mtls"]], ["mtls", "mtls"], 7]
    sets = [127, 0, _mask(gg, {"password"}), 127 & ~(1 << 1), 127 & ~(1 << 3), 127 & ~(1 << 6)]
    bounds = [0, 1 << 6, 1 << 3, (1 << 3) | (1 << 6)]
    out = []
    for amr in amrs:
        sess = [[_mask(gg, gg.session_methods(amr, _unmask(gg, e), _unmask(gg, b))) for b in bounds] for e in sets]
        out.append({"amr": amr, "session": sess, "held": _mask(gg, gg.held_cert_methods(amr))})
    return {"enabled": sets, "bound": bounds, "cases": out}


def generate_rules_vectors():
    gg = _load()
    rng = random.Random(SEED)
    triples = _eval_triples(gg)
    rules = _test_file_rules() + _computed_rules(gg) + _signin_vector_rules()
    rules += [_gen_rule(rng, gg) for _ in range(GENERATED)]
    cases = [_case(gg, r, rng.randrange(128), triples) for r in rules]
    return {
        "method_ids": list(gg.METHOD_IDS),
        "amr_to_method": gg.AMR_TO_METHOD,
        "tenths": gg.METHOD_TENTHS,
        "stepup_methods": sorted(gg.STEPUP_METHODS),
        "limits": [gg.RULE_MAX_DEPTH, gg.RULE_MAX_ITEMS, gg.RULE_MAX_LEAVES],
        "evals": [[h, s, d] for h, s, d in triples],
        "cases": cases,
        "amr": _amr_cases(gg),
    }


if __name__ == "__main__":
    v = generate_rules_vectors()
    from collections import Counter
    c = Counter((x["error"] or "OK")[:40] for x in v["cases"])
    for k, n in c.most_common():
        print(n, k)
    print(len(v["cases"]))
