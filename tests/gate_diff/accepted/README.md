# Accepted differences (pass bar B)

`tests/gate_diff/run.py` sends every request to both gates. When the answers
or the request's log lines differ:

- **Rust answered 2xx** (an allow): the run fails. Nothing in this directory
  can accept it — `run.py` refuses a rule or a pinned case that names a 2xx
  Rust status, and checks allow-side differences before looking here.
- **Rust did not answer 2xx** (a deny, a step-up page, a 4xx/5xx, a closed
  connection): the difference passes only when one of these matches it,
  else the run fails and writes a candidate file.

## Pinned cases: `<sha256>.json`

One request, with both answers recorded:

```json
{"sha256": "<key>", "phase": "<pair>/<phase>", "request_summary": {…},
 "python": {"status": 403, "body_sha256": "…"},
 "rust": {"status": 500, "body_sha256": "…"},
 "reason": "why Rust's answer is right (PORTING.md class)",
 "request_b64": "…"}
```

The key is sha256 of `<phase> NUL <request>`, the request being the recorded
head for the Python suite's requests (before the time shift) and the bytes
sent otherwise, with the run's `GDSECRET<nnnn>` markers folded to `GDSECRET`.
It passes when both statuses and body hashes are still the recorded ones;
any other answer fails (`pinned_changed`). Both answers must be denies
(`run.py` refuses a pinned 2xx on either side: a Python allow that Rust
denies needs a class rule with a user ruling).

How to add one: a failed run leaves `candidates/<sha256>.json` in its report
directory (the `gate-diff-report` artifact in CI). Review it against both
gates, write `reason` (the PORTING.md class and why Rust's answer is right),
copy it here, and list it in the PR. Only deterministic requests can be
pinned usefully (the Python suite's requests, the sign-in vectors, the fixed
raw heads); a generated request changes with the seed — use a class rule.

## Class rules: `classes.json`

For generated classes (a new request each seed). Each rule:

| key | |
|---|---|
| `id` | the name counted in the report's `accepted` |
| `porting` | the PORTING.md class it is (section and entry) |
| `ruling` | required whenever Python may allow (`python_status` `any` or a 2xx): the user / ledger ruling that made Rust's deny the port's answer |
| `reason` | why Rust's answer is right |
| `predicates` | names of functions in `run.py`'s `PREDICATES`; all must hold. They read the request, both answers and log lines, and the fixture files of that moment |
| `python_status` | `any` or a list (`"closed"` = Python's handler raised) |
| `rust_status` | a list of non-2xx statuses, or `any-deny` |
| `examples` | optional: base64 raw requests sent every run in the `examples` phase (a note when one stops differing) |

A predicate is code: a new rule is reviewed like code, and should be as
narrow as the class (e.g. `malformed_head` re-checks the head's syntax
itself; `pyjson_document` re-checks that a fixture file is one Python's
`json.loads` reads and pyjson refuses).
