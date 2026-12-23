"""The harness's scenarios (stdlib only): scenarios(seed) -> [scenario].

A scenario:
  name      unique;
  clock     RFC 3339 (both sides' clock file) or "live" (the real time
            when the scenario starts, the same for both sides);
  env       extra env over fixtures.env_for (None removes a variable);
  files     extra fixture files over fixtures.write_fixture_files;
  vault     {"mode": "script", "answers": {"<METHOD> <URI>": [{status,
            body (hex)}]}, "faults": [...]} | {"mode": "proxy"} (each
            side's own real dev Vault: needs --vault-<side>[-dir]) |
            {"mode": "down"};
  ldap      {"directory": <fake_ldap directory> | None, "down": bool};
  keycloak  {"mode": ..., "users": ..., "expires_in": ...};
  steps     [{name, listener (public / api / oidc / local), request:
            {method, target, headers: [[k, v]], body, host, close, cl} or
            {raw}, optional clock ("+<s>" or RFC 3339) and vault / ldap /
            keycloak reconfiguration before the step}].
Templates: ${FIX:NAME} = a fixture secret, ${KIND<n>} = this side's bound
value (run.py's D3 binding).

This is the starter set (part 2b): enough to drive both real binaries
end to end. Part 3 adds the corpus (every Go test's request-level case,
the whole flows, generators.py).
"""
import binascii
import json
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[2] / "enroll" / "tests" / "vectors"
BEARER = "Bearer ${FIX:API_SECRET}"


def _vectors(name):
    return json.loads((VECTORS / (name + ".json")).read_text())


def _yubikey(name):
    v = _vectors("yubikey")
    for s in v["scenarios"]:
        if s["name"] == name:
            return v, s
    raise KeyError(name)


def scenarios(seed):
    yk, issue = _yubikey("issue_ok")
    login = {"PUT /v1/auth/approle/login": issue["answers"]["PUT /v1/auth/approle/login"]}
    script = {"mode": "script", "answers": login}
    out = [
        {"name": "healthz", "clock": yk["now"], "vault": script,
         "steps": [{"name": "get", "listener": "public", "request": {"method": "GET", "target": "/healthz"}}]},
        {"name": "invite_create_show", "clock": yk["now"], "vault": script,
         "steps": [
             {"name": "create", "listener": "api",
              "request": {"method": "POST", "target": "/internal/invites", "body": '{"username":"alice"}',
                          "headers": [["Authorization", BEARER], ["Content-Type", "application/json"]]}},
             {"name": "show", "listener": "public", "request": {"method": "GET", "target": "/invite/${INVITE1}"}},
         ]},
        {"name": "yubikey_issue_ok", "clock": yk["now"], "vault": {"mode": "script", "answers": issue["answers"]},
         "steps": [{"name": "issue", "listener": "api",
                    "request": {"method": "POST", "target": issue["target"],
                                "body": binascii.unhexlify(issue["body"]),
                                "headers": [["Authorization", BEARER], ["Content-Type", "application/json"]]}}]},
        {"name": "yubikey_wrong_bearer", "clock": yk["now"], "vault": {"mode": "script", "answers": issue["answers"]},
         "steps": [{"name": "issue", "listener": "api",
                    "request": {"method": "POST", "target": issue["target"],
                                "body": binascii.unhexlify(issue["body"]),
                                "headers": [["Authorization", "Bearer ${FIX:WRONG_BEARER}"],
                                            ["Content-Type", "application/json"]]}}]},
        # Each side's own real dev Vault (vault_setup.sh): the listing.
        {"name": "certificates_list_real_vault", "clock": "live", "vault": {"mode": "proxy"},
         "steps": [{"name": "list", "listener": "api",
                    "request": {"method": "GET", "target": "/internal/certificates",
                                "headers": [["Authorization", BEARER]]}}]},
    ]
    return out
