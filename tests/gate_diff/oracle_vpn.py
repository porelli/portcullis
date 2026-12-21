"""Task 8 oracle generator: vpn.json and the VPN binding.

`generate_vpn_vectors()` records what group-gate.py answers for:

- `json.loads(text, object_pairs_hook=_vpn_pairs)` + `parse_vpn_doc(doc,
  now)` over VpnTest's refusal cases, the documents of the shared
  tests/vpn_json_vectors.json, hand-made edge cases (int / bool
  addresses, float / bool / huge edge ports, `version` 2.0, duplicate keys
  at every level, NaN / lone surrogates / deep nesting where nothing reads
  them) and SEEDED mutations of a valid document, with `now` fixed per
  case (also NaN / ±inf / huge / negative); each parsed document is
  summarised (times as repr) and queried with `vpn_device(doc, provider,
  ip, now)` for every device / peer address and a few others;
- `load_vpn_file()` through real files (scenarios of writes, removals, a
  directory, bad JSON / UTF-8, a path below a file), with `time.time()`
  fixed per step; the scenario's directory shows as `{DIR}`;
- `vpn_binding(policy, vpn_doc, host, kind, path, addr, username, now,
  vpn_path)` over four policies × GATE_VPN_MODE / _PUBLIC_ENROL × five
  device lists (None included), SEEDED requests per group, with the mode
  warnings (`_VPN_MODE_WARNED` reset per group);
- `core_class(host, raw_uri)`, `client_address(headers)` and
  `vpn_mode_from_env(env)`.

Deterministic (fixed seed), so `oracle.py --check` compares byte for byte.
"""

import base64
import contextlib
import copy
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import random
import tempfile
import types
from pathlib import Path

import oracle_policy
import pyjson_depth

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SHARED = REPO_ROOT / "tests" / "vpn_json_vectors.json"
SEED = 9009
MUTATIONS = 2500
REQUESTS_PER_GROUP = 25

NOW = 1763035200.0  # 2025-11-13T12:00:00Z
SERVER_KEY = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
PEER_BOB = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
PEER_ALICE = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="
# 32 bytes whose last base64 character carries bits a canonical encoding never sets.
NONCANON_KEY = SERVER_KEY[:42] + "x="


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        for k in ("GATE_MAP", "GATE_CORE_SUBNETS", "GATE_VPN_MODE", "GATE_VPN_PUBLIC_ENROL", "GATE_VPN_FILE"):
            os.environ.pop(k, None)
        spec = importlib.util.spec_from_file_location("group_gate_vpn", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _lines(text):
    return text.split("\n")[:-1]


def iso(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def good_doc(now=NOW, hs_stale=False, hs_age=60, bob_expires=None, valid_for=3600, peer_expires=None):
    bob_exp = None if bob_expires is None else iso(bob_expires)
    return {
        "version": 2,
        "valid_until": iso(now + valid_for),
        "builtin": {"subnet": "10.213.0.0/22", "server_public_key": SERVER_KEY, "domains": ["example.com"],
                    "peers": [{"ip": "10.213.0.5", "public_key": PEER_BOB, "device_id": "b1",
                               "expires": None if peer_expires is None else iso(peer_expires)},
                              {"ip": "10.213.0.6", "public_key": PEER_ALICE, "device_id": "a1", "expires": None}]},
        "providers": [
            {"id": "builtin", "source": "builtin", "ranges": ["10.213.0.0/22"], "edge_port": 0, "gateway_ip": "",
             "stale": False},
            {"id": "hs-1", "source": "hook", "label": "Tailnet", "ranges": ["100.64.0.0/10"], "edge_port": 9001,
             "gateway_ip": "172.31.254.16", "refreshed_at": iso(now - hs_age), "stale_after": iso(now - hs_age + 180),
             "stale": hs_stale},
            {"id": "st", "source": "static", "label": "Static", "ranges": ["198.18.0.0/16", "198.19.0.0/24"],
             "edge_port": 9047, "gateway_ip": "172.31.254.17", "stale": False}],
        "devices": [
            {"ip": "10.213.0.5", "provider": "builtin", "user": "bob", "device_id": "b1", "name": "laptop",
             "expires": bob_exp},
            {"ip": "10.213.0.6", "provider": "builtin", "user": "alice", "device_id": "a1", "name": "phone",
             "expires": None},
            {"ip": "100.64.0.7", "provider": "hs-1", "user": "bob", "device_id": "hs:12", "name": "tab", "expires": None},
            {"ip": "198.18.0.9", "provider": "st", "user": "carol", "device_id": "st:1", "name": "pc", "expires": None},
            {"ip": "198.19.0.200", "provider": "st", "user": "ΑΛΙΚΗ", "device_id": "st:2", "name": "x",
             "expires": iso(now + 30)}],
    }


def _r(x):
    return None if x is None else repr(x)


def _dev(d):
    return {"ip": d["ip"], "provider": d["provider"], "user": d["user"], "device_id": d["device_id"],
            "name": d["name"], "expires": _r(d["expires"])}


def summary(doc):
    return {
        "valid_until": _r(doc["valid_until"]),
        "providers": [{"id": p["id"], "source": p["source"], "nets": [str(n) for n in p["nets"]],
                       "stale": p["stale"], "stale_after": _r(p["stale_after"]),
                       "refreshed_at": _r(p["refreshed_at"])} for p in doc["providers"].values()],
        "nets": [[str(n), pid] for n, pid in doc["nets"]],
        "devices": [_dev(d) for d in doc["devices"].values()],
        "peers": [[ip, did, _r(e)] for (ip, did), e in doc["peers"].items()],
    }


LOOKUP_IPS = ["10.213.0.0", "10.213.0.1", "10.213.3.255", "10.213.0.9", "100.64.0.8", "203.0.113.9", "192.168.1.5",
              "", "10.213.0.05", "10.213.0.5 ", "x"]


def _lookups(gg, doc, now, rng):
    ips = list(doc["devices"]) + [ip for ip, _ in doc["peers"]] + LOOKUP_IPS
    providers = list(doc["providers"]) + ["", "nope"]
    nows = [now, doc["valid_until"], doc["valid_until"] - 1e-6, float("nan"), float("inf"), -float("inf")]
    for p in doc["providers"].values():
        if p["stale_after"] is not None:
            nows += [p["stale_after"], p["stale_after"] - 1]
    for d in doc["devices"].values():
        if d["expires"] is not None:
            nows += [d["expires"], d["expires"] - 0.5]
    out = []
    for ip in dict.fromkeys(ips):
        for prov in providers:
            for t in rng.sample(nows, min(3, len(nows))):
                d = gg.vpn_device(doc, prov, ip, t)
                out.append([prov, ip, repr(t), None if d is None else _dev(d)])
    return out


def parse_case(gg, text, now, rng, lookups=True):
    case = {"text": text, "now": repr(now)}
    try:
        raw = json.loads(text, object_pairs_hook=gg._vpn_pairs)
    except ValueError as e:
        case["error"] = str(e)
        # After nesting past 127 the Rust gate refuses it as too deep (N1).
        case["too_deep"] = pyjson_depth.too_deep_invalid(text, gg._vpn_pairs)
        return case
    except Exception as e:  # noqa: BLE001 — RecursionError
        case["error_kind"] = type(e).__name__
        return case
    case["unsupported"] = oracle_policy._unsupported(text)
    try:
        doc = gg.parse_vpn_doc(raw, now)
    except ValueError as e:
        case["error"] = str(e)
    except Exception as e:  # noqa: BLE001
        case["error_kind"] = type(e).__name__
    else:
        case["result"] = summary(doc)
        if lookups:
            case["lookups"] = _lookups(gg, doc, now, rng)
    if case["unsupported"]:
        # Rust refuses the text before parsing it: keep only which outcome
        # Python had (its values may hold lone surrogates, which a strict
        # JSON reader of the vectors refuses).
        outcome = next(k for k in ("result", "error", "error_kind") if k in case)
        for k in ("result", "error", "error_kind", "lookups"):
            case.pop(k, None)
        case["python_outcome"] = outcome
    return case


# ── documents ────────────────────────────────────────────────────────

def _refusal_cases():
    good = good_doc()
    p = good["providers"]
    d = good["devices"]
    b = good["builtin"]
    cases = [
        '{"version": 2, "version": 2, "providers": [], "devices": []}',
        dict(good, extra=1), dict(good, version=1), dict(good, version=True), dict(good, version=2.0),
        dict(good, version="2"), dict(good, version=None),
        dict(good, providers=[p[0], {k: v for k, v in p[1].items() if k != "source"}, p[2]]),
        dict(good, providers=[p[0], dict(p[1], source="mesh"), p[2]]),
        dict(good, providers=[p[0], {k: v for k, v in p[1].items() if k != "stale_after"}, p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after="2099-01-01T00:00:00Z"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], source="static"), p[2]]),
        dict(good, providers=[dict(p[0], stale_after=p[1]["stale_after"]), p[1], p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["10.213.0.0/16"]), p[2]]),
        dict(good, providers=[p[0], p[1], dict(p[1], id="nb", ranges=["100.200.0.0/16"])]),
        dict(good, devices=[dict(d[2], ip="10.0.0.7")]), dict(good, devices=[dict(d[2], provider="x")]),
        dict(good, devices=[d[2], dict(d[2], user="eve")]), {k: v for k, v in good.items() if k != "builtin"},
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], public_key="x")])),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], public_key=NONCANON_KEY)])),
        dict(good, builtin=dict(b, server_public_key=NONCANON_KEY)),
        dict(good, builtin=dict(b, server_public_key=SERVER_KEY[:-1])),
        dict(good, builtin=dict(b, server_public_key=" " + SERVER_KEY)),
        dict(good, builtin=dict(b, server_public_key=base64.b64encode(b"\x00" * 31).decode())),
        dict(good, builtin=dict(b, server_public_key=base64.b64encode(b"\x00" * 33).decode())),
        dict(good, builtin=dict(b, server_public_key=SERVER_KEY.replace("=", ""))),
        dict(good, builtin=dict(b, server_public_key="é" + SERVER_KEY[1:])),
        dict(good, builtin=dict(b, peers=[b["peers"][0], dict(b["peers"][1], public_key=PEER_BOB)])),
        # addresses as ints / bools (IPv4Address accepts ints), subnets as ints
        dict(good, devices=[dict(d[0], ip=int(ipaddress.IPv4Address("10.213.0.5"))), d[1]]),
        dict(good, devices=[dict(d[0], ip=True)]), dict(good, devices=[dict(d[0], ip=2 ** 32)]),
        dict(good, devices=[dict(d[0], ip=-1)]), dict(good, devices=[dict(d[0], ip=1.5)]),
        dict(good, devices=[dict(d[0], ip=["10.213.0.5"])]),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], ip=int(ipaddress.IPv4Address("10.213.0.5")))])),
        dict(good, builtin=dict(b, subnet=int(ipaddress.IPv4Address("10.213.0.0")))),
        dict(good, builtin=dict(b, subnet=True)), dict(good, builtin=dict(b, subnet=2 ** 40)),
        dict(good, builtin=dict(b, subnet="10.213.0.1/22")), dict(good, builtin=dict(b, subnet="10.213.0.0/255.255.252.0")),
        dict(good, builtin=dict(b, subnet="10.213.0.0/0.0.3.255")), dict(good, builtin=dict(b, subnet="10.213.0.0/31")),
        dict(good, builtin=dict(b, subnet="10.0.0.0/7")), dict(good, builtin=dict(b, subnet="10.213.0.0")),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], ip="10.213.0.0")])),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], ip="10.213.0.1")])),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], ip="10.213.3.255")])),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], ip="10.213.4.1")])),
        dict(good, builtin=dict(b, peers=[dict(b["peers"][0], device_id="")])),
        dict(good, builtin=dict(b, peers=[b["peers"][0], dict(b["peers"][1], ip="10.213.0.5")])),
        dict(good, builtin=dict(b, domains="example.com")), dict(good, builtin=dict(b, domains=[1])),
        dict(good, builtin=dict(b, x=1)), dict(good, builtin=[]), dict(good, builtin=None),
        dict(good, providers=[p[0], dict(p[1], edge_port=9001.0), p[2]]),
        dict(good, providers=[p[0], dict(p[1], edge_port=True), p[2]]),
        dict(good, providers=[p[0], dict(p[1], edge_port="__BIG__"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], edge_port=9000), p[2]]),
        dict(good, providers=[p[0], dict(p[1], edge_port=9048), p[2]]),
        dict(good, providers=[p[0], {k: v for k, v in p[1].items() if k != "edge_port"}, p[2]]),
        dict(good, providers=[dict(p[0], edge_port="__NEG0__"), p[1], p[2]]),
        dict(good, providers=[dict(p[0], edge_port=False), p[1], p[2]]),
        dict(good, providers=[dict(p[0], gateway_ip="1.2.3.4"), p[1], p[2]]),
        dict(good, providers=[p[0], dict(p[1], gateway_ip="172.31.254.256"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], gateway_ip=""), p[2]]),
        dict(good, providers=[p[0], dict(p[1], label=None), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=[]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["100.%d.0.0/16" % i for i in range(64, 73)]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["100.%d.0.0/16" % i for i in range(64, 72)]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["100.64.0.0/10", "100.64.0.0/16"]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["172.20.0.0/16"]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], ranges=["8.0.0.0/7"]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale="false"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale=0), p[2]]),
        dict(good, providers=[p[0], dict(p[1], id="builtin"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], id=""), p[2]]),
        dict(good, providers=[p[0], p[1], dict(p[2], id="hs-1")]),
        dict(good, providers=[p[0], dict(p[1], refreshed_at=iso(NOW + 121)), p[2]]),
        dict(good, providers=[p[0], dict(p[1], refreshed_at=iso(NOW + 120), stale_after=iso(NOW + 300)), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after=p[1]["refreshed_at"]), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after="2025-11-13T12:29:00.000001Z"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after="2025-11-13T12:29:00Z"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after="2025-11-13T13:29:00+01:00"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], stale_after="2025-11-13T12:29:00"), p[2]]),
        dict(good, providers=[p[0], dict(p[1], refreshed_at=None, stale_after=None), p[2]]),
        dict(good, providers=[p[0], dict(p[1], refreshed_at=5), p[2]]),
        dict(good, providers=[p[0], p[1], dict(p[2], refreshed_at=iso(NOW))]),
        dict(good, providers=[dict(p[0], ranges=["10.213.0.0/22", "10.212.0.0/24"]), p[1], p[2]]),
        dict(good, providers=[dict(p[0], ranges=["10.213.0.0/23"]), p[1], p[2]]),
        dict(good, providers=[p[1], p[2]]), dict(good, providers=None), dict(good, providers={}),
        dict(good, providers=[p[0], p[1], p[2], "x"]),
        dict(good, devices=None), dict(good, devices=[d[0], "x"]), dict(good, devices=[dict(d[0], user="")]),
        dict(good, devices=[dict(d[0], name=None)]), dict(good, devices=[dict(d[0], expires="never")]),
        dict(good, devices=[dict(d[0], device_id=7)]), dict(good, devices=[dict(d[0], extra=1)]),
        dict(good, devices=[{k: v for k, v in d[0].items() if k != "name"}]),
        dict(good, devices=[{k: v for k, v in d[0].items() if k != "provider"}]),
        dict(good, valid_until=iso(NOW + 3900)), dict(good, valid_until=iso(NOW + 3901)),
        dict(good, valid_until="2025-11-13T13:05:00.000001Z"), dict(good, valid_until=None),
        dict(good, valid_until=17630352000), dict(good, valid_until="9999-12-31T23:59:59Z"),
        dict(good, valid_until="0001-01-01T00:00:00Z"), dict(good, valid_until="2025-11-13T12:00:00.123456789Z"),
        dict(good, valid_until="2025-11-13T24:00:00Z"), dict(good, valid_until="2025-02-30T00:00:00Z"),
        {k: v for k, v in good.items() if k != "valid_until"}, [], "x", None, 2,
        {"version": 2, "valid_until": iso(NOW + 60)},
        {"version": 2, "valid_until": iso(NOW + 60), "providers": [p[2]], "devices": [d[3]]},
        dict(good, builtin=None, providers=[p[1], p[2]], devices=d[2:]),
    ]
    texts = []
    for c in cases:
        texts.append(c if isinstance(c, str) else oracle_policy._dumps(c))
    full = json.dumps(good)
    texts += [
        full.replace('"label": "Tailnet"', '"label": "Tailnet", "label": "x"'),
        full.replace('"name": "laptop"', '"name": "laptop", "name": "laptop"'),
        full.replace('"subnet": "10.213.0.0/22"', '"subnet": "10.213.0.0/22", "subnet": "10.213.0.0/22"'),
        full.replace('"version": 2', '"version": 2, "version": 2'),
        full[:-1] + ', "devices": []}',
        full.replace('"name": "laptop"', '"name": "laptop", "name": "laptop", "' + "k" * 200 + '": 1, "'
                     + "k" * 200 + '": 2'),
        full.replace('"label": "Tailnet"', '"label": "Tailnet", "' + "q" * 300 + '": 1'),
        full.replace('"label": "Tailnet"', '"label": "Tailnet", "label": NaN'),
        full.replace('"label": "Tailnet"', '"label": NaN'),
        full.replace('"label": "Tailnet"', '"label": "\\ud800"'),
        full.replace('"name": "laptop"', '"name": "\\udc00x"'),
        full.replace('"domains": ["example.com"]', '"domains": [' + "[" * 200 + "]" * 200 + "]"),
        full.replace('"label": "Tailnet"', '"label": "Tailnet", "label": ' + "[" * 130 + "]" * 130),
        full.replace('"edge_port": 9001', '"edge_port": 9001.0'), full.replace('"edge_port": 9001', '"edge_port": 9.001e3'),
        full.replace('"edge_port": 9001', '"edge_port": 1e400'), full.replace('"edge_port": 9001', '"edge_port": -0'),
        full.replace('"version": 2', '"version": 2.0'), full.replace('"version": 2', '"version": 20e-1'),
        full.replace("\n", "\r\n"), full + "x", full[:-3], "", "{", "{not json", "\ufeff" + full, "null",
    ]
    return texts


def _shared_cases():
    with open(SHARED, encoding="utf-8") as f:
        vectors = json.load(f)
    out = []
    for v in vectors:
        raw = v["doc"] if isinstance(v["doc"], str) else json.dumps(v["doc"])
        if "raw" in v:
            raw = v["raw"]
        out.append((raw, v["now"]))
    return out


ODD = [None, True, False, 0, 1, -1, 2, 9001, 9047, 9048, 2.0, 1.5, "", "x", [], {}, [1], {"a": 1}, "10.213.0.0/22",
       "10.213.0.1", "10.213.0.5", "100.64.0.7", "10.213.0.0/8", "0.0.0.0/8", "100.64.0.0/31", 167837701, "builtin",
       "hook", "static", SERVER_KEY, PEER_ALICE, NONCANON_KEY, "AAAA", "2025-11-13T12:00:00Z", "2025-11-13T12:00:00",
       "2025-11-13T12:02:00.5+00:00", "__BIG__", "__NEG0__", "__HUGE__", "__FRAC__", "é", "\u2028", "hs-1", "st"]
UNKNOWN_KEYS = ["x", "Version", "id ", "peer", "stale_After", "ranges2"]


def _paths(node, prefix=()):
    out = [prefix]
    if isinstance(node, dict):
        for k, v in node.items():
            out += _paths(v, prefix + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _paths(v, prefix + (i,))
    return out


def _get(node, path):
    for p in path:
        node = node[p]
    return node


def _mutate(rng, doc):
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        kind = rng.randrange(7)
        paths = [p for p in _paths(doc) if p]
        if not paths:
            return
        if kind == 0:  # a value replaced
            target = rng.choice(paths)
            _get(doc, target[:-1])[target[-1]] = rng.choice(ODD)
        elif kind == 1:  # a key dropped
            ds = [p for p in paths if isinstance(_get(doc, p[:-1]), dict)]
            if ds:
                t = rng.choice(ds)
                del _get(doc, t[:-1])[t[-1]]
        elif kind == 2:  # an unknown key
            ds = [p for p in _paths(doc) if isinstance(_get(doc, p), dict)]
            _get(doc, rng.choice(ds))[rng.choice(UNKNOWN_KEYS)] = 1
        elif kind == 3:  # a list entry duplicated / dropped
            ls = [p for p in _paths(doc) if isinstance(_get(doc, p), list) and _get(doc, p)]
            if ls:
                lst = _get(doc, rng.choice(ls))
                if rng.random() < 0.5:
                    lst.append(copy.deepcopy(rng.choice(lst)))
                else:
                    lst.pop(rng.randrange(len(lst)))
        elif kind == 4:  # a time shifted
            ts = [p for p in paths if isinstance(_get(doc, p), str) and _get(doc, p).startswith("20")]
            if ts:
                t = rng.choice(ts)
                delta = rng.choice([-1e6, -3900, -181, -1, 0.5, 1, 59, 119, 120, 121, 1799, 1800, 1801, 3899, 3900, 3901])
                text = iso(NOW + delta) if rng.random() < 0.8 else iso(NOW) [:-1] + rng.choice(
                    [".5Z", "+01:00", "-00:30", ".1234567Z", "Z"])
                _get(doc, t[:-1])[t[-1]] = text
        elif kind == 5:  # an address moved
            ips = [p for p in paths if p[-1] in ("ip", "gateway_ip", "subnet") or (len(p) >= 2 and p[-2] == "ranges")]
            if ips:
                t = rng.choice(ips)
                _get(doc, t[:-1])[t[-1]] = rng.choice(
                    ["10.213.0.%d" % rng.randrange(256), "100.64.%d.%d" % (rng.randrange(4), rng.randrange(256)),
                     "198.18.0.%d" % rng.randrange(256), "10.213.%d.0/%d" % (rng.randrange(8), rng.randrange(6, 33)),
                     "100.64.0.0/%d" % rng.randrange(6, 33), "172.%d.0.0/16" % rng.randrange(14, 34),
                     "192.168.%d.0/24" % rng.randrange(256), "10.214.0.%d/25" % rng.choice([0, 128])])
        else:  # flags and ids
            ps = [p for p in paths if p[-1] in ("stale", "source", "id", "provider", "edge_port", "device_id", "user")]
            if ps:
                t = rng.choice(ps)
                _get(doc, t[:-1])[t[-1]] = rng.choice(["builtin", "hook", "static", "hs-1", "st", "x", True, False,
                                                       9001, 9002, 9047, 0, "bob", ""])


NOWS = [NOW] * 8 + [NOW + 3600, NOW - 3900, NOW + 1e6, float("nan"), float("inf"), -float("inf"), 0.0, -1e300, 1e300,
                    NOW + 0.5]


def _parse_cases(gg, rng):
    cases = [parse_case(gg, t, NOW, rng) for t in _refusal_cases()]
    for raw, now in _shared_cases():
        cases.append(parse_case(gg, raw, gg._parse_rfc3339(now), rng))
    templates = [good_doc(), good_doc(hs_stale=True), good_doc(bob_expires=NOW + 30, peer_expires=NOW + 20),
                 dict(good_doc(), builtin=None, providers=good_doc()["providers"][1:], devices=good_doc()["devices"][2:])]
    for _ in range(MUTATIONS):
        doc = copy.deepcopy(rng.choice(templates))
        _mutate(rng, doc)
        cases.append(parse_case(gg, oracle_policy._dumps(doc), rng.choice(NOWS), rng, lookups=rng.random() < 0.3))
    return cases


# ── load_vpn_file ────────────────────────────────────────────────────

def unsupported_bytes(data):
    """The file's text is JSON json.loads accepts and the Rust gate refuses."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        json.loads(text)
    except Exception:  # noqa: BLE001
        return False
    return oracle_policy._unsupported(text)


def _scenario(gg, steps):
    import time as real_time
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "vpn.json")
        gg._VPN_CACHE.clear()
        out = []
        unsupported = False
        for step in steps:
            kind = step[0]
            rec = {"step": kind}
            if kind in ("write", "write_bytes"):
                data = step[1].encode("utf-8", "surrogatepass") if kind == "write" else step[1]
                tmp = path + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, path)
                rec["b64"] = base64.b64encode(data).decode()
                rec["unsupported"] = unsupported = unsupported_bytes(data)
            elif kind == "remove":
                os.remove(path)
                unsupported = False
            elif kind == "mkdir":
                os.mkdir(path)
                unsupported = False
            elif kind == "under_file":
                with open(os.path.join(d, "file"), "w"):
                    pass
                path = os.path.join(d, "file", "vpn.json")
                unsupported = False
            elif kind == "load":
                now = step[1]
                rec["now"] = repr(now)
                gg.VPN_FILE = path
                gg.time = types.SimpleNamespace(time=lambda: now, monotonic=real_time.monotonic)
                buf = io.StringIO()
                try:
                    with contextlib.redirect_stdout(buf):
                        doc = gg.load_vpn_file()
                finally:
                    gg.time = real_time
                rec["result"] = None if doc is None else summary(doc)
                rec["logs"] = [line.replace(d, "{DIR}") for line in _lines(buf.getvalue())]
                if unsupported:  # Rust refuses it (see parse_case)
                    rec["python_outcome"] = "result" if doc is not None else "none"
                    del rec["result"], rec["logs"]
            out.append(rec)
        return out


def _scenarios():
    good = json.dumps(good_doc())
    long_key = good.replace('"label": "Tailnet"', '"label": "Tailnet", "' + "q" * 300 + '": 1')
    dup_long = good.replace('"label": "Tailnet"', '"label": "Tailnet", "' + "é" * 300 + '": 1, "' + "é" * 300 + '": 2')
    return [
        [("load", NOW), ("load", NOW)],
        [("write", good), ("load", NOW), ("load", NOW + 10), ("load", NOW + 5000)],
        [("write", good), ("load", NOW + 5000)],
        [("write", good), ("load", NOW - 5000), ("load", NOW)],
        [("write", good), ("load", NOW), ("write", "{"), ("load", NOW), ("load", NOW), ("write", good), ("load", NOW)],
        [("write", good), ("load", NOW), ("remove",), ("load", NOW), ("load", NOW), ("write", good), ("load", NOW)],
        [("write", long_key), ("load", NOW)],
        [("write", dup_long), ("load", NOW)],
        [("write", '{"version": 2, "version": 2}'), ("load", NOW)],
        [("write", good.replace('"label": "Tailnet"', '"label": NaN')), ("load", NOW)],
        [("write", good.replace('"label": "Tailnet"', '"label": "\\ud800"')), ("load", NOW)],
        [("write", good.replace('"domains": ["example.com"]', '"domains": [' + "[" * 100000 + "]" * 100000 + "]")),
         ("load", NOW)],
        [("write_bytes", good.replace('"tab"', '"t\xe9b"').encode("latin-1")), ("load", NOW)],
        [("write_bytes", b"\xef\xbb\xbf" + good.encode()), ("load", NOW)],
        [("write", good.replace(", ", ",\r\n")), ("load", NOW)],
        [("mkdir",), ("load", NOW), ("load", NOW)],
        [("under_file",), ("load", NOW), ("load", NOW)],
        [("write", ""), ("load", NOW)],
        [("write", "null"), ("load", NOW)],
        [("write", "[]"), ("load", NOW)],
        [("write", good), ("load", float("nan")), ("load", float("inf"))],
        [("write", good), ("load", float("inf"))],
        [("write", good), ("load", -float("inf"))],
    ]


# ── the binding ──────────────────────────────────────────────────────

POLICY_VPNS = [
    oracle_policy.FULL["vpn"],
    {"hosts": {"grafana.example.com": {"via": ["*"], "public_links": False},
               "st.example.com": {"via": ["st"], "public_links": True},
               "x.team-b.example.org": {"via": ["builtin"], "public_links": False}},
     "server_mode": True, "admin_only": False, "public_enrol": True, "devices_file": "vpn.json"},
    {"hosts": {}, "server_mode": False, "admin_only": False, "public_enrol": True, "devices_file": "vpn.json"},
    {"hosts": {"grafana.example.com": {"via": ["hs-1"], "public_links": False}},
     "server_mode": False, "admin_only": False, "public_enrol": False, "devices_file": "vpn.json"},
]
MODES = [("apps", True), ("apps", False), ("admin", True), ("admin", False), ("server", True), ("server", False)]
B_HOSTS = ["grafana.example.com", "cloud.example.com", "none.example.com", "st.example.com", "random.example.com",
           "example.com", "hub.example.com", "people.example.com", "auth.example.com", "traefik.example.com",
           "directory.example.com", "metrics.example.com", "enroll.example.com", "mcp.example.com",
           "x.team-b.example.org", "team-b.example.org", "evil.com"]
B_PATHS = ["/", "/vpn/", "/vpn/x", "/vpn", "/vpn/../x", "/x/../vpn/y", "/%76pn/x", "/vpn/%2e%2e/x", "/vpn/#f", "",
           "//vpn/x", "/vpn/\x01", "/vpn/x?y=1", "/VPN/x", "/vpn/%2fx", "/vpn;x/y"]
B_ADDRS = ["10.213.0.5", "10.213.0.6", "10.213.0.9", "10.213.0.0", "100.64.0.7", "100.64.0.8", "198.18.0.9",
           "198.19.0.200", "203.0.113.9", "192.168.1.5", None]
B_USERS = ["bob", "alice", "BOB", "carol", "Carol", None, "Bob", "ALICE", "αλικη", "ΑΛΙΚΗ", "eve"]
B_NOWS = [NOW, NOW, NOW, NOW + 25, NOW + 45, NOW + 61, NOW + 200, NOW + 3599, NOW + 4000, float("nan"),
          float("inf"), -float("inf")]


def _binding_docs(gg):
    texts = [json.dumps(good_doc()), json.dumps(good_doc(hs_stale=True)), json.dumps(good_doc(hs_age=400)),
             json.dumps(good_doc(bob_expires=NOW + 30, peer_expires=NOW + 20, valid_for=60))]
    return texts, [gg.parse_vpn_doc(json.loads(t, object_pairs_hook=gg._vpn_pairs), NOW) for t in texts] + [None]


def _binding(gg, rng):
    policies = []
    for v in POLICY_VPNS:
        doc = copy.deepcopy(oracle_policy.FULL)
        doc["vpn"] = copy.deepcopy(v)
        assert gg.validate_policy_doc(doc) is None, gg.validate_policy_doc(doc)
        policies.append(doc)
    texts, vdocs = _binding_docs(gg)
    groups = []
    try:
        for pi, pol in enumerate(policies):
            extra = gg.extra_domains(pol)
            for mode, pe in MODES:
                gg.VPN_MODE, gg.VPN_PUBLIC_ENROL = mode, pe
                for di, vdoc in enumerate(vdocs):
                    gg._VPN_MODE_WARNED.clear()
                    calls = []
                    for _ in range(REQUESTS_PER_GROUP):
                        host = rng.choice(B_HOSTS)
                        path, addr, user = rng.choice(B_PATHS), rng.choice(B_ADDRS), rng.choice(B_USERS)
                        now, vpn_path = rng.choice(B_NOWS), rng.random() < 0.8
                        kind = gg.host_kind(host, extra)
                        a = None if addr is None else ipaddress.IPv4Address(addr)
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            reason, text, dev = gg.vpn_binding(pol, vdoc, host, kind, path, a, user, now, vpn_path)
                            check = gg.vpn_check(pol, vdoc, host, kind, path, a, user, now, vpn_path)
                        assert check == (None if reason is None else (reason, text))
                        calls.append({"host": host, "kind": kind, "path": path, "addr": addr, "user": user,
                                      "now": repr(now), "vpn_path": vpn_path, "reason": reason, "text": text,
                                      "device": None if dev is None else dev["ip"], "logs": _lines(buf.getvalue())})
                    groups.append({"policy": pi, "mode": mode, "public_enrol": pe, "doc": di, "calls": calls})
    finally:
        gg.VPN_MODE, gg.VPN_PUBLIC_ENROL = "apps", True
    return {"policies": [json.dumps(p) for p in policies], "docs": texts, "doc_now": repr(NOW), "groups": groups}


# ── small functions ──────────────────────────────────────────────────

def _core_class(gg):
    hosts = ["example.com", "hub.example.com", "people.example.com", "auth.example.com", "traefik.example.com",
             "directory.example.com", "metrics.example.com", "enroll.example.com", "mcp.example.com",
             "x.people.example.com", "com", "e.com", "xexample.com", "people.example.org"]
    uris = B_PATHS + ["/vpn/a/../../b", "/vpn/a/..", "/vpn/%5cx", "/vpn\\x", "/vpn/\x7f", None]
    return [[h, u, gg.core_class(h, u)] for h in hosts for u in uris]


def _msg(headers):
    msg = http.client.HTTPMessage()
    for k, v in headers:
        msg[k] = v
    return msg


def _client_address(gg):
    xffs = ["10.213.0.5", "10.213.0.5, 203.0.113.9", "203.0.113.9 , 10.213.0.5 ", "", "fd00::5", "10.213.0.5, x",
            "1.2.3", "010.213.0.5", " 1.2.3.4", "1.2.3.4\t", "1.2.3.4\x85", "1.2.3.4\xa0", "1.2.3.4,", ",1.2.3.4",
            "1.2.3.4/32", "255.255.255.255", "256.1.1.1", "1.2.3.4,,5.6.7.8", "0.0.0.0", "١.2.3.4", "1.2.3.4 5"]
    cases = [[["X-Forwarded-For", x]] for x in xffs]
    cases += [[], [["x-forwarded-for", "1.2.3.4"]], [["X-FORWARDED-FOR", "1.2.3.4"]],
              [["X-Forwarded-For", "1.2.3.4"], ["X-Forwarded-For", "5.6.7.8"]],
              [["X-Forwarded-For", "x"], ["X-Forwarded-For", "5.6.7.8"]], [["X-Forwarded-Fo", "1.2.3.4"]],
              [["X-Real-Ip", "1.2.3.4"]]]
    out = []
    for h in cases:
        a = gg.client_address(_msg(h))
        out.append([h, None if a is None else str(a)])
    return out


def _modes(gg):
    envs = [{}, {"GATE_VPN_MODE": "server", "GATE_VPN_PUBLIC_ENROL": "false"},
            {"GATE_VPN_MODE": "admin", "GATE_VPN_PUBLIC_ENROL": "true"}, {"GATE_VPN_MODE": "everything"},
            {"GATE_VPN_MODE": ""}, {"GATE_VPN_MODE": "Server"}, {"GATE_VPN_PUBLIC_ENROL": "yes"},
            {"GATE_VPN_PUBLIC_ENROL": ""}, {"GATE_VPN_MODE": "x", "GATE_VPN_PUBLIC_ENROL": "x"}]
    out = []
    for env in envs:
        try:
            out.append([env, list(gg.vpn_mode_from_env(env))])
        except ValueError as e:
            out.append([env, str(e)])
    return out


def generate_vpn_vectors():
    gg = _load()
    rng = random.Random(SEED)
    old = gg.VPN_FILE
    try:
        scenarios = [_scenario(gg, s) for s in _scenarios()]
    finally:
        gg.VPN_FILE = old
    return {
        "docs": _parse_cases(gg, rng),
        "scenarios": scenarios,
        "binding": _binding(gg, rng),
        "core_class": _core_class(gg),
        "client_address": _client_address(gg),
        "modes": _modes(gg),
    }
