# Host-care contract vectors (§21)

These files are fixed expectations for contract §21 (host care), never regenerated: a change to any of them is a reviewed contract change. They live per document and per major, `<doc>/v<N>/` (contract §21.18), and a released major's files are frozen. `hostcare` (Rust), the Hub (`internal/hostcare/testdata/contract/`, every file but this README, same tree) and nodeadm (`nodeadm/testdata/hostcare/`, the same) are tested against them, and CI's `.github/ci/hostcare-vectors-match.sh` holds the copies byte-equal. Each `*_vectors.json` is `{"v": 1, "cases": [...]}`. A document case's `doc` is the JSON value, or `{"raw_b64": ...}` for exact bytes. Its `why` is the reader's reason id.

The tree:

- `settings/v1/`, `request/v1/`, `running_ops/v1/`, `status/v1/`: `<doc>_vectors.json`, the cases as first released (byte for byte), and `compat_vectors.json`, the §21.18 cases (unknown keys, `crit`, closed objects, enums).
- `config/v1/`, `maintenance/v1/`, `prior/v1/`: `compat_vectors.json` only (hostcare's other tests cover the rest of these documents). The Go readers run `config` and `maintenance` too; `prior` is hostcare's alone.
- `metrics/v1/`: the two §21.10 goldens. `window/v1/`: §21.11's window cases. `nodeadm/v1/`: nodeadm's routes (§20.2; their request bodies are API envelopes, not §21 documents, and stay closed).

**Superseded cases.** §21.18 changed what some released v1 cases expect (an unknown key, an informational enum value, the check order). Those cases stay unchanged in `<doc>_vectors.json`; a `compat_vectors.json` case with `"supersedes": "<released name>"` and no `doc` replaces it: the released case's document (and `now`) with the compat case's `valid` / `why`. A reader runs the released cases that aren't superseded, then every compat case.

The check order. When a document has several faults, the first check in this order that fails gives the id, and each case's expected id follows it. Readers check in this order:

1. The size cap, on the bytes, whitespace included (`too_large`).
2. The parse. The bytes are valid UTF-8, and no `\u` escape is a lone surrogate (a high surrogate not followed by a low one, or a low one on its own), in a key or a value (`bad_utf8`). JSON whitespace (space, tab, `\n`, `\r`) after the value is accepted, and any other byte there is `trailing_data`.
3. Key checks, each a pass over the whole tree: an unknown key in a closed object (`unknown_key`: only config's `operator`; an unknown key anywhere else is ignored), a duplicate key at any depth, inside ignored values too (`duplicate_key`), a missing key, a null key (`missing_key`, `null_key`: keys the reader knows only).
4. `v` (`bad_version`).
4a. `crit` (§21.18), when the document has one: a list of 1–32 distinct names, each 1–8 parts joined by `.`, each part `^[a-z][a-z0-9_]{0,63}$` (anything else, `null` included, is `bad_crit`); then every name must be a key this reader knows, its parts walked through objects, lists and nullable values (`ops.key`, `kernel.groups.sample`; else `unknown_critical`).
5. The value checks. An ignored key's value is never checked beyond the parse and the duplicate pass.
6. The cross-field checks (status only): `os.next_step` is `null` if and only if `eol_state` is `supported` (`bad_next_step`), and `maintenance` is non-null if and only if `carrier` is `kubernetes` (`bad_maintenance`). There are no other cross-field rules.
7. The clock checks (request, running ops), at the reader's own clock, `now` in a case: the request's `at` may be up to 5 min after it (`future` beyond), and running-ops' `written_at` up to 10 min before it (`stale` beyond) or 5 min after it (`future` beyond); both bounds are inclusive. Every reader applies them when it reads: `hostcare` at each run, the agent on its `PUT`, nodeadm on its `PUT` and again when it answers.
8. The settings sequence (`seq_not_newer`).

Within the value checks, `window.days` is checked for its length (1–7) and its values (`bad_days`) before uniqueness (`duplicate_day`), and running-ops' `ops` count (`too_many_ops`, more than 256) before its entries.

Value rules and ids:

- Times. Every time field, in every document, is exactly `YYYY-MM-DDTHH:MM:SSZ`: an uppercase `T` and `Z`, no fraction, no offset, seconds `00`–`59` and a valid calendar date. Anything else fails as `bad_time`. A time that is well formed but too far from the clock is `future` or `stale`, never `bad_time`.
- Dates. `os.eol_date` is exactly `YYYY-MM-DD` with a valid calendar date, or `null`; else `bad_eol_date`.
- Integers. The counts (`security_pending`, `other_pending`, `count`, `dropped`), `seq`, `uptime_seconds`, `freed_bytes`, `minutes`, `grace_days` (and `uid`, `gid`, `writer_uid` in `config.json`) are JSON integers without a fraction or an exponent (`1.0`, `1e3` are refused), from 0 to 2^53 − 1 unless a tighter bound is stated. A fault is `bad_<leaf key>`, or the document's own id for that key where it has one: `grace_days` fails as `bad_grace`.
- Numbers. `checks[].value` is a finite JSON number (a fraction or an exponent is fine) or `null`; else `bad_value`.
- Enums (§21.18 rule 4). A decision field refuses a value it doesn't know with its `bad_<key>`: a request's `kind`, the settings' `mode` and `updates` (a status's `settings.effective` too), the maintenance file's `state` and a status's `maintenance.state`, the status's `carrier` and `reboot.last.result`, config's `carrier` and `runtime`, `prior.json`'s `family`. Every other status enum is informational: a value it doesn't know that matches `^[a-z][a-z0-9_-]{0,63}$` is kept raw, shown as unknown and never as a good value (an unknown severity counts as a warning, in the metrics as `2`); any other value is still `bad_<key>`. `reboot.reasons`: no value twice, the known ones in the contract's order, the unknown ones anywhere. `checks`: every required id (the nine) present, no id twice, a new id (that token shape) in any place; else `bad_check_set`. `fixes`: no id twice (`bad_fixes`).
- Settings ids, for a settings document and for a status's `settings.effective`: `bad_seq`, `bad_mode`, `bad_days`, `duplicate_day`, `bad_start`, `bad_minutes`, `bad_grace`, `bad_updates`, `bad_time`, `bad_actor`.
- Every other status value fault fails as `bad_<key>`, `<key>` being the offending JSON key's own name: keys with the same name share an id (for example `bad_kind`, `bad_state`, `bad_result`, `bad_id`, `bad_detail`). The status's `version` fails as `bad_version`, the same id as a wrong `v`. The check list fails as `bad_check_set` (the required ids, see Enums).
- Status strings: `server` per §21.2's rule for the document's `carrier`; `version` `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, ≤ 32; `tz` `^[A-Za-z0-9_+/-]{1,64}$`; `boot_id` 32 lowercase hex; `os.id` `^[a-z0-9._-]{1,32}$`; `os.version_id` `^[0-9A-Za-z._-]{1,32}$`; `os.pretty_name` ≤ 128 printable ASCII; `running_kernel` / `newest_kernel` ≤ 128 printable ASCII or `null`; `fixes[].detail` ≤ 200 or `null`.
- A kernel `sample` is printable ASCII (0x20–0x7E) plus the redaction mark `…` (U+2026). Its 200 characters count Unicode scalar values, not bytes. So does every string bound in §21 that has no unit ("≤ 200"); bounds in bytes say bytes or KiB.
- Running-ops `key`: readers check only 1–128 bytes of printable ASCII without spaces. The Hub's `validOpKey` grammar is its writer-side rule, not a reader check. The Hub writes at most 256 ops (when more run it writes 256: the file is not empty, so it reads as running either way). nodeagent writes only `{"ops": []}` or its one `cluster_busy` op (key `_nodeadm`), from nodeadm's `busy`.

A `last_seq` case means the host's stored settings differ from `doc` in content (`mode`, `window`, `grace_days`, `updates`), so a `seq` ≤ `last_seq` is `seq_not_newer`. These reader rules and ids apply to every reader of every §21 document (hostcare, the Hub, the agent, nodeagent, nodeadm, `./portcullis`), not only to hostcare's input files. The status cases named `reader rules base: …` are the lean primary, worker and kubernetes documents that the raw cases after them change one thing in.

`metrics/v1/metrics_golden.prom` is §21.10 rendered from the case `full: primary, every nullable field set but maintenance`, and `metrics/v1/metrics_golden_none.prom` from the case `settings source none (never any valid settings)` (no `reboot_mode`, `reboot_grace_seconds`, `reboot_scheduled_timestamp_seconds` or `reboot_postponed` family: they have no samples there). A nodeadm case's `state` is the cluster as nodeadm sees it at `state.now`, and its `node` is the signing node (`null` for the Hub's internal routes). The state's keys:

- `settings`: the cluster's settings, or `null`;
- `reports`: each node's last report `{reported_at, status}` (a node is `enabled` while it has one and no unread off order);
- `zones`: the time zone nodeadm pinned for each node, the `tz` of its first report stored after it turned on (later reports don't move it; an off drops it); the windows are computed in it;
- `offs`: each node's off order `{id, actor, at, read}` (`read` once an answer carried it);
- `last_off`: each node's last off `{actor, at}`;
- `running_ops`: the Hub's copy `{received_at, doc}`, or `null`;
- `requests`: the reboot request held for each node;
- `windows`: the open maintenance windows `{since, until, by: "admin"|"hostcare"}`;
- `window_log`: host care's windows `{node, on_at, off_at, why}`, oldest first;
- `last_window_at`: when nodeadm last granted each node a host-care window (the once-per-24 h cap reads it, not the log);
- `op_lock_held`, `db_hold`;
- `removing`: the node a removal is under way for, or `null`;
- `ids`: the ids nodeadm's random source returns, in order (an off order takes the next one; `"*"` gives them to the nodes in name order);
- `hostcare_sha256`.

A case's `after` holds the new value of every state key the route changes (`ids` aside); a key it doesn't list is unchanged, and `{}` means nothing changes. A refusal's answer is `{"error", "kind"}`: the `kind` is the contract's, the `error` text is the expected one. The node's answer never carries the Hub's running ops: `busy` is `true` while that copy is missing, older than 10 min or more than 5 min ahead of `state.now`, or not empty, while `op_lock_held` or `db_hold`, while a removal is under way (`removing`), or while another node holds a window.
