# hostcare: security

`hostcare` keeps a server's host patched (contract §21). A systemd timer
(or, on a kubernetes node, nodeagent) runs it **as root**, and it reads files
that a container wrote. A bug an attacker can reach would be a way onto the
host itself. This page lists the rules the crate is held to and how each one
is checked. The defences shared with the other Rust crates are described in
`/group-gate/SECURITY.md`.

## What runs as root, and why

It runs as root because only root can do the job:

- install packages and remove old kernels (apt / dnf / rpm);
- write the updater's drop-ins under `/etc` and turn its units on or off;
- read the kernel journal;
- reboot.

It reads its config, `/etc/portcullis-hostcare/config.json` (`0:0 0644`,
written by the carrier's installer; hostcare only reads it). It also reads
and writes its own root-only files:

| File | Mode |
|---|---|
| `/var/lib/portcullis-hostcare/` | `0700` |
| `state.json`, `prior.json`, the CLI side files in that dir | `0600` |
| `/run/portcullis-hostcare.lock` | `0600` |

It writes `<out>/status.json` and `host.prom` as `0644`. Nothing secret goes
into them: no environment, no command output, and kernel samples are
redacted.

**Root never runs the operator's code.** Every `./portcullis` call and
every engine call goes through this one shape, which is built in
`operator.rs` `as_operator`:

```
/usr/sbin/runuser -u <operator> -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=<home> [PORTCULLIS_LOCKED=1] [XDG_RUNTIME_DIR=<runtime_dir>] <prog> <args…>
```

It runs in `<checkout>`, and the user name must match
`^[a-z_][a-z0-9_-]{0,31}$`. `runuser` itself also gets the clean environment
described under "Commands" below.

Those calls are:

- `./portcullis backup`, with `PORTCULLIS_LOCKED=1` while hostcare holds the
  CLI lock;
- `./portcullis status --json`, or `./portcullis worker status --json`;
- `docker` / `podman` `ps -q --no-trunc`, `inspect --format …` and
  `start <id>`. The engine is the bare name `docker` or `podman` (from
  `config.runtime`), which `env` resolves as the operator through the fixed
  `PATH` above, the same command the operator's own CLI runs.

Only ids that are 64 lowercase hex reach argv. The output goes to the
journal, never into the status. Of the root binary, only the copy at
`/usr/local/lib/portcullis/hostcare` (`0:0 0755`) is run; the operator's
checkout is never run as root.

## Commands

Every external command goes through `exec.rs` `Cmd`. Each one:

- runs by absolute path (a relative `prog` is refused before spawning). The
  operator's engine is the one bare name, run as the operator by
  `/usr/bin/env` (above), never as root;
- gets an emptied environment plus `PATH=/usr/sbin:/usr/bin:/sbin:/bin`,
  `LC_ALL=C`, `LANG=C`. The only extra variable is
  `DEBIAN_FRONTEND=noninteractive` for apt. An `env_extra` may not override
  those or name a variable twice;
- has stdin `/dev/null` or a fixed buffer;
- has a cap on stdout and stderr (default 64 KiB each). The rest is read and
  thrown away, so a child never blocks on a full pipe;
- has a timeout. On timeout its own process group gets SIGTERM, then SIGKILL
  10 s later.

The group is signalled only while its leader is unreaped. `waitid(WNOWAIT)`
sees the exit first, so a reused pgid is never hit. When a command returns,
whatever it left behind is SIGKILLed.

With `stop_at_cap` (journalctl), output past the cap ends the run instead of
being drained.

No command line is ever built from a string that an input file supplied.
Arguments come from constants, enums, and the config's operator, checkout,
home and runtime dir. Package names never come from `<in>`:

- the tooling and runtime packages are fixed lists (C3, C11);
- kernel packages are built from fixed shapes (`linux-image-<v>`,
  `linux-image-unsigned-<v>`, `linux-image-<v>-unsigned`,
  `linux-modules[-extra]-<v>`; dnf's `kernel-core-<v>`, `kernel-modules-<v>`, …)
  around a release that the host's own package database printed
  (`dpkg-query` / `rpm`) and that passes `adapter::is_version`. On apt the
  names are checked with `is_package_name`; dnf / rpm match the exact names
  they asked for. Either way a database row that wasn't asked for is
  refused.

The full list, from `Cmd::new` in `src/` (tests and `fakesys.rs` aside):

| Program | Arguments (shape) | Timeout | Cap |
|---|---|---|---|
| `/usr/bin/apt-get` | `-s -o Debug::NoLocking=1 dist-upgrade` / `purge <names>` (dry runs); `install -y -q --no-remove [--no-install-recommends] -o Dpkg::Options::=--force-confold -o …confdef -o <lock wait> <names>`; `purge -y -q -o <lock wait> <names>`; `-q -o <lock wait> clean` | 600 s query, 1800 s install / purge | 4 MiB lists |
| `/usr/bin/apt-config` | `dump` | 600 s | 4 MiB |
| `/usr/bin/dpkg-query` | `-W -f=<fmt> <tooling names>` (64 KiB); `-W -f=<fmt> linux-image-*` / `<kernel module packages>` (4 MiB) | 600 s | as given |
| `/usr/sbin/needrestart` | `-b -r l` (list only) | 300 s | 64 KiB |
| `/usr/bin/dnf5`, `/usr/bin/dnf` (dnf4) | `-q check-update`; `-q advisory\|updateinfo list --updates --security`; `needs-restarting -r` (300 s, 64 KiB); `-y -q install\|upgrade <names>` (never `--allowerasing`); `-y -q --setopt=clean_requirements_on_remove=False remove <names>`; `-q clean packages` | 600 s query, 1800 s install / upgrade / remove | 4 MiB lists |
| `/usr/bin/rpm` | `-q <name>`; `-q kernel-core --qf …`; `-q --qf … <names>`; `-e --test <names>` (dry run before any removal) | 600 s | 4 MiB |
| `/usr/bin/systemctl` | `show --timestamp=utc -p Result -p ExecMainExitTimestamp <svc>` (60 s); `--failed --plain --no-legend` (30 s); `show -p ActiveState -p Job <svc>` (disable's / a failed enable's wait for the automatic tool's services, R71: 120 s, every 5 s for at most 720 polls = 1 h); `is-enabled\|is-active\|enable\|disable\|mask\|unmask\|start\|stop <unit>` and `enable --now <unit>` (enable step 6), unit names from the adapter's constants only, recorded in `prior.json` and restored to them (120 s); `reboot` (60 s) | as given | 64 KiB |
| `/usr/bin/timedatectl` | `show -p NTPSynchronized` | 10 s | 64 KiB |
| `/usr/bin/chronyc` | `-n tracking` | 10 s | 64 KiB |
| `/usr/bin/journalctl` | `_TRANSPORT=kernel --priority=info --output=json --output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,_KERNEL_SUBSYSTEM,_KERNEL_DEVICE --no-pager --quiet` + one of `--after-cursor=<c>` / `--since=@<s>` / `--since=-24h` | 30 s | 4 MiB, stop-at-cap |
| `/usr/sbin/runuser` → `/usr/bin/env -i …` | the operator calls above | backup 2 h, health 300 s, engine 120 s | engine lists 1 MiB |

The journal cursor comes from our own `state.json`. It reaches argv only as
printable `[A-Za-z0-9=;_-]`, at most 256 characters; anything else counts as
no cursor (C17).

Package changes are bounded:

- Every removal is first dry-run (`apt-get -s purge`, `rpm -e --test`). It is
  refused if anything beyond the named packages would go. On dnf, removals go
  only through `remove_exact`: `rpm -e --test` first, then `dnf remove` with
  `clean_requirements_on_remove=False`, so unused dependencies stay.
- apt installs never remove anything (`--no-remove`). dnf never runs with
  `--allowerasing`, so it can't erase a package to resolve a conflict, but a
  `dnf upgrade` / `install` still replaces the packages the new ones
  obsolete. That is the distro's own upgrade path, the same one
  dnf-automatic takes.
- The runtime packages are exactly the 12 names of contract §21.12 (C3).
  After a step-7 install that no reboot follows (the step-8 re-check
  postponed it, or the install failed), the containers step 6 recorded are
  started again if they exist but don't run, through the same operator call
  as post-boot (`start <id>`, rulings C45 and C48). No other container is
  ever started.
  - `running-ops.json` is read again right before. If an op runs, or the
    file is stale, unreadable or missing, nothing is started: a Hub op may
    have stopped them on purpose.
  - Containers that weren't started wait in the state's `restart_pending`,
    each with its install's end time (rounded up to the second). The list
    is bounded to 512 and checked like the marker's. The step `containers`
    fails. If a merge goes over 512, the extra entries are never started
    and the step fails with "N containers over the 512 bound are not
    started" (ruling C50). The same applies when pending containers are
    merged into a reboot's marker.
  - Each later run with no op running starts the listed ones that are down,
    then clears the list. It does this only while holding the operator's
    CLI lock (ruling C50; §21.5 counts the lock as running). A busy or
    failed take starts nothing; the list stays and the step fails ("the CLI
    lock is held"). The restart inside the acting steps already holds the
    lock taken for the reboot plan.
  - A down container is started only if its `State.FinishedAt` (asked as
    the operator, `inspect --format '{{.State.FinishedAt}}'`, Docker's
    RFC 3339 or Podman's Go form) is at or before its install's end. One
    that stopped later was stopped by someone else: it is left stopped
    and dropped from the list, with a journal line. A stop time that
    can't be read or parsed, or the zero time, starts nothing; the entry
    stays and the step fails.
  - A failed start, or a container that can't be found, stays listed and
    fails the step again.
  - A reboot clears the list and adds its containers to the marker, so
    post-boot starts them.
  - A rebuilt state has no list, so nothing is started: fail closed.
- Kernels are removed only within the running flavour (C15). A version
  comparison error removes nothing (C16).
- A safe fix that fails (old kernels, the package cache) is recorded only in
  the status's `fixes[]` with its error (and a journal warning), not as a
  failed run step: the run
  goes on and its exit code doesn't change. The fix is tried again 24 h
  later.

The updater's drop-ins (apt's `52portcullis-hostcare` and needrestart's
`50-portcullis-hostcare.conf`; dnf's `automatic.conf`) are written by
`enable`, which records the originals in `prior.json`, and by a run whose
valid settings' `updates` differs from the value the state says they were
last written for (`drop_ins_updates`; unknown after a rebuilt state, so
written again; ruling C44). The run uses `enable`'s own write path
(`write_managed`: `O_NOFOLLOW` walk, `0644`, root's) and then `enable`'s check
of the effective values (`apt-config dump`). It:

- writes only `managed_files()`, the paths `prior.json` records. These
  refuse with nothing changed:
  - a missing parent directory (a run never creates a directory);
  - anything but a regular file at the path;
  - a file whose mode is above `0o777` (setuid, setgid or sticky: it
    couldn't be put back exactly, ruling C48);
- reads every file first. On any failure (a write, the check, a key another
  file overrides), each file is put back with its old bytes, mode and owner,
  or unlinked if it didn't exist. The step `updates setting` fails, the old
  value stays recorded, and the status's `settings.effective.updates` keeps
  saying what the files say. The next run tries again;
- runs only while host care is on (a run on a host without
  `/var/lib/portcullis-hostcare` changes nothing).

## Input files

`<in>` is `settings.json`, `request.json`, `running-ops.json` and, on
kubernetes, `maintenance.json`. They are read by `safefs::read_input`
(contract §21.1, §21.3):

- **Opening.** Relative to the `<in>` directory descriptor, with
  `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`. A symlink gives ELOOP,
  which counts as `unreadable`.
- **fstat checks.** The file must be a regular file, its owner must be
  `config.writer_uid`, it must have no group or other write bit, and it must
  be no larger than the document's cap.
- **Reading.** At most cap + 1 bytes are read, so a file that grows after the
  fstat is still `too_large`.
- **Decoding.** Strict, with hostcare's own parser:
  - unknown, duplicate, missing and null keys and trailing data are refused;
  - nesting is at most 32 deep;
  - text must be UTF-8 with no lone surrogate (`bad_utf8`);
  - times must be exactly `YYYY-MM-DDTHH:MM:SSZ`;
  - integers can't have a fraction or an exponent, and are at most 2^53 − 1.
- **Clock checks.** A request `at` or ops `written_at` more than 5 min ahead
  is `future`; ops older than 10 min are `stale`.
- **Fail closed.** A refused file is treated as missing. A missing, unreadable
  or invalid input means report only, postpone, or "unknown". It never means
  "go ahead", and never a reboot.
- **Refused requests.** A refused `request.json` that still has a readable
  16-hex `id` and a valid `kind` is shown in the status as `reboot.request
  {state: refused}`. Any other refused file is dropped with a fixed stderr
  line (C38).

The shared vectors in `testdata/contract/` hold these rules
(`tests/vectors.rs`); they are never edited here.

`config.json` (root-written) and `state.json` / `prior.json` (hostcare's own)
are decoded just as strictly. An invalid `state.json` is rebuilt empty with
a hold and a 24 h limit from now, which fails closed: no reboot until an
admin clears the hold.

## Never a daemon, never the network

One run, then exit. hostcare's own process opens no socket of any kind:
`std::net`, Unix sockets and HTTP crates are never used, and rustix is built
without its `net` feature. `tests/no_network.rs` fails on any of them in
`src/`, `Cargo.toml` or `Cargo.lock` (transitive dependencies included).

The commands it runs are another matter. The package managers reach the
host's configured repositories: `dnf check-update` and the security list
(metadata) on every run, and `apt-get install` / `dnf install|upgrade`
(packages). `apt-get -s dist-upgrade` reads only apt's local lists; their
refresh is the distro updater's own timer, not hostcare. That traffic goes
to the repositories the admin configured, with the package manager's own
signature checks. hostcare adds no source and no URL, and nothing from
`<in>` reaches those command lines.

The release build reads no environment at all; config comes from argv and
the fixed config path.

## Filesystem safety

- **Writes.** No path is opened by name from `/`. `safefs::open_dir` walks
  each path component by component with `O_DIRECTORY|O_NOFOLLOW`, and every
  file is opened relative to that descriptor with `O_NOFOLLOW`. A symlink
  anywhere refuses. Writes go to `.<name>.tmp-<pid>` (`O_CREAT|O_EXCL`), get
  their mode set, are fsynced, then are renamed (§21.1).
- **Directories.** `hostcare` never creates `<in>` or `<out>`. If one is
  missing, the run fails, names it, and creates nothing (U3).
- **Removal.** `disable` removes trees with `safefs::remove_tree`, through
  directory descriptors:
  - a symlink is unlinked, never followed;
  - the whole tree is checked before anything is removed: a directory on
    another mount, a bind mount of the same filesystem included (statx
    `STATX_MNT_ID`; a kernel that doesn't report it refuses), stops it, and
    the same check runs again during the removal;
  - before any change, `/proc/self/mountinfo` is scanned for a mount at or
    under a tree to remove, or under the state dir.
- **Path-shape guard (C28).** `disable` removes only the exact paths its
  carrier's §21.1 layout gives:
  - primary: `<checkout>/hostcare-data/{hub,host}`, with `textfile_dir` =
    `<checkout>/monitoring/textfile`;
  - worker: `<checkout>/worker-data/hostcare`;
  - kubernetes: `/var/lib/portcullis/nodeagent/hostcare`.

  A checkout of `/` or null refuses, and so does any other path; the message
  names it.
- **Drop-ins last (R71).** `disable` (and a failed first enable's rollback)
  puts the units' recorded enablement back first with every timer kept
  stopped, then waits at most 720 polls of 5 s (1 h, counted in polls, not
  by the clock) until the automatic tool's services (`apt-daily.service`
  and `apt-daily-upgrade.service`, or dnf-automatic's) read `ActiveState`
  inactive / failed with no queued job, and only then restores the
  drop-ins that hold the runtime packages back, then removes the packages,
  and only then starts the timers `prior.json` marks active: no run that was
  already going or queued reads the pre-host-care configuration, and no
  new run starts while the files or the packages change. A run still going
  after the bound, or a state that can't be read, puts the units back as
  the disable found them ("the timers are back as this disable found them;
  no file was changed") and exits 1 with every file untouched; so does a
  unit call failing in step 3 (the put-back's result named). A recorded
  unit that now reads not-found stops the disable at step 3, before any
  file is restored, when its record is enabled (`systemctl enable` fails
  on a missing unit; fail closed). Recorded masked, it is masked again
  (`systemctl mask` works on a missing name). Recorded disabled, static,
  indirect, generated or not-found, it needs no call; one of those
  recorded active fails the last start at step 5 instead. A timer that doesn't start at the end is
  exit 1 (step 5, naming it and `sudo systemctl start …`), `prior.json`
  kept; a re-run starts it; a step 4 / 5 failure lists it as "starting …"
  among what is left. There is no signal handler (`unsafe_code` is
  forbidden): an interrupt during the wait leaves the units stopped at
  their recorded enablement, the drop-ins and `prior.json` in place, which
  a re-run continues from (R75). The CLI's root script traps INT / TERM /
  HUP around the `hostcare disable` call alone (R76): the trap only marks
  the interrupt (sh runs it once the call returns), then the script exits 1
  and restarts no host-care unit, saying `prior.json` and the
  package-manager configuration are kept while `prior.json` is there, else
  that the package-manager configuration is back as before enable and a
  re-run removes what's left; an interrupted run never ends in success.
- **The CLI lock** (`config.lock_file`). It is opened with `O_NOFOLLOW`. A
  symlink or a non-regular file counts as held (fail closed). The probe never
  creates it. Taking it before a backup or reboot creates it with
  `O_EXCL 0644`, chowned to the operator. If the chown fails, the file is
  unlinked.

## Kernel classifier

The kernel journal feeds the status's `kernel` groups: OOM kills, segfaults,
MCE / EDAC / APEI hardware errors, disk I/O and filesystem errors. Its text
can carry attacker-chosen bytes: a process name (`comm`, ≤ 15 bytes), a
path, or a netfilter log prefix. Kernel groups are status and alerts only.
They never take a hold, postpone or reboot, so the worst a forgery can do is
a false alert, and the defences aim to keep a real event from being hidden.

Defences, in the order they apply:

1. **Metadata first.** Only `SYSLOG_FACILITY` 0 (the kernel) is accepted.
   Each pattern has a bound on the kernel's real printk level, so a spoofed
   KERN_INFO line can't reach an error class. The nvme controller lines must
   carry `_KERNEL_SUBSYSTEM` / `_KERNEL_DEVICE`.
2. **comm-led lines.** These are the forms `<comm>[pid]: …` and
   `traps: <comm>[pid] …`. Segfault and traps patterns match first and always
   win, and they are never excluded. Any other match that has a comm-led
   shape is refused, so a process name can't forge another class (MEDIUM #1).
3. **OOM lines.** These are the `Killed process …` line and the `oom-kill:`
   summary. They must match the kernel's exact format from `^` to `$`, and
   then they win over the netfilter exclusion (C21).
4. **nf_log.** Netfilter LOG lines are excluded only in the kernel's
   structural form: `IN=… OUT=…` within the first 128 bytes, then
   `(MAC=… )?` and `SRC=` / `ARP` / protocol fields as `nf_log_syslog.c` /
   `ebt_log.c` print them. That form doesn't apply to a line that a comm
   pattern matched, so a comm or path of `IN= OUT=` can't hide a segfault or
   an OOM (MEDIUM #3).
5. **ext4.** An ext4 error has to pass three tests (C22, MEDIUM #4):
   - it matches the exact `__ext4_error*` structure, anchored;
   - no netfilter tail appears anywhere in the line;
   - it is **corroborated** by `/sys/fs/ext4/<dev>/errors_count`. `<dev>` is
     a safe name with `/sys/class/block/<dev>` present, and the counter is
     read through safefs (`O_NOFOLLOW`, at most 16 bytes, decimal only). It
     must have risen past the recorded value, or `last_error_time` must have
     changed.

   A counter rise with no matching line gives a synthetic event, so ext4
   errors can be neither forged nor hidden. A device with no sysfs entry
   (unmounted) is not classified.
6. **ext4 first reading (C25).** With no record yet and a non-zero historic
   count, the device gets ONE **warning**: "first reading: the filesystem
   has recorded N errors since its last check …; run e2fsck". This sets the
   baseline. After that, a rise is critical.
7. **Container ids (C20, MEDIUM #2).** A container id comes only from the
   cgroup shape of this host's configured engine:
   - Docker: `/system.slice/docker-<id>.scope`;
   - rootless Podman: `libpod-<id>.scope` under
     `user@<operator uid>.service` only;
   - kubernetes: the kubepods cri-containerd / crio shapes.

   Any other shape gives `container_id: null`, and the event is still
   counted.
8. **Samples.** A sample is redacted: hex runs of 8 or more become `…`, and
   every character outside printable ASCII becomes `?`
   (`docs::redact_sample`). It is cut to 200 characters. Subjects are
   ≤ 64 printable ASCII (C18).

Residual risks, known and accepted:

- **Rootless ids.** A rootless id is only as trustworthy as the operator
  account, which can create `libpod-<any id>.scope` in its own delegated
  tree. Other users can't. The Hub maps ids to instances, and an unknown id
  maps to nothing.
- **NET_ADMIN.** A host-netns `CAP_NET_ADMIN` holder (root, or any netns
  with `nf_log_all_netns=1`, which is off by default) can forge a segfault
  note through a comm-led LOG prefix. That is a false positive only. An ext4
  forgery still needs a real counter rise.
- **cgroupfs.** k3s with the cgroupfs driver, and rootful Podman, give no
  container id.

## Side files: CLI replay protection

`hostcare request` and `hostcare clear-hold` can't wait on the run lock:
§21.14 gives them no busy exit. So each writes its own `0600` side file in
the state dir (`cli-request.json`, `clear-hold.json`), and the next run
applies it (C31).

- **Claiming (C32).** The run claims each side file with `renameat` to
  `<name>.applying` through the dir fd: a symlink is renamed as itself, never
  followed. It is read `O_NOFOLLOW`, then removed once acted on. If the
  removal fails, the run doesn't reboot (fail closed).
- **Request ids (C40).** A request id is 8 bytes from `/dev/urandom`, which
  must be a character device; there is no weaker fallback. A request is taken
  only when all three hold:
  - its id isn't in `request_ids`;
  - its id isn't the never-evicted `last_cli_request.id`;
  - its `at` is after `cli_floor`, which only a state rebuild sets.

  This key never compares clocks with the last request, so a future-dated
  request can't block later ones. An `at` more than 5 min ahead is refused
  and the refusal shows in the status. The CLI also warns at write time about
  a refusal it can foresee.
- **clear-hold (C33, C34).** The side file names the exact `since` of the
  current hold, read from `state.json`. It clears only that hold, so an old
  file can't clear a newer one. A file that doesn't match does nothing and is
  removed. With no hold set, `clear-hold` writes nothing.
- **Unremovable side files (C41).** If hostcare acts on or refuses a
  claimed side file and then can't remove it, `state.json` lists it in
  `stuck_files`. While it is listed and present:
  - no run reads it again; each run only retries the removal;
  - no new file of its kind is taken;
  - the status's `run` check names the path to remove;
  - `hostcare request` / `clear-hold` store nothing and print the path on
    stderr (exit 0).

  The status keeps only the first failed step, so another step that failed
  first (for a file that got stuck only after the save, any step of the
  run, such as `updates`) can hide the stuck one there; the journal always
  has its line. Once the file is gone, the next run clears the listing, and a
  `cli-request.json` / `clear-hold.json` queued behind it is taken in that
  same run. A request already taken before its file got stuck stays pending
  and acts once (C43): that is the one take, not a replay.
- **Rebuilds (C42).** A rebuilt (invalid) `state.json` first claims every
  CLI request file, records its id as refused (never acted on) and removes
  it. Clear-hold files are removed unapplied. A file that can't be claimed
  is removed unread under its own name; one that can't be removed is stuck
  (C41), listed under that name (`cli-request.json` / `clear-hold.json`
  then), so no later run takes a file made before the rebuild. When the
  claim failed on the `.applying` name itself (it can't even be checked),
  that name is listed as well. The next run removes whatever is at a listed
  plain name unread, so while one is listed `hostcare request` /
  `clear-hold` store nothing, even when the file is already gone: they say
  the next run clears it and to run the command again after it. A `cli_floor`
  more than 5 min ahead of the run's clock (a rebuild made while the clock
  ran ahead) is set to now, logged once. The leftovers it guarded were
  already claimed at the rebuild. `hostcare request` foresees that reset:
  with the floor that far ahead it stores nothing and says to run the
  command again after the next run.

## Test hooks

`src/lib.rs` has
`#[cfg(all(feature = "test-hooks", not(debug_assertions)))] compile_error!`,
so a release build with the hooks can't compile. The hook variables are
`HOSTCARE_TEST_ROOT`, `HOSTCARE_TEST_CLOCK_OFFSET_FILE`,
`HOSTCARE_TEST_REBOOT_FILE`, `HOSTCARE_TEST_EUID` and `HOSTCARE_TEST_PANIC`.
`sys.rs` reads them only under `test-hooks`, and `fakesys.rs` exists only
with `test` or `test-hooks`. The image builds `--release` without the
feature (`HOSTCARE_TEST_BUILD=0`); CI's release clippy and image build prove
it.

## Panics

`main` wraps the run in `catch_unwind` (release `panic = "unwind"`,
`overflow-checks = true`). A panic writes the status check `run` warning
"hostcare stopped unexpectedly", exits 1 and never reboots
(`run_e2e.rs` `panic_writes_a_stopped_status`).

## The image

`Dockerfile`: `FROM scratch` with `/hostcare-linux-amd64` and
`/hostcare-linux-arm64`, root-owned `0555`, and their packages (below),
root-owned `0444`, nothing else. Both binaries are built on the build
platform, the other arch cross-compiled, never under QEMU. Both are
static-pie with full RELRO (BIND_NOW) and a non-executable stack.

- **amd64:** rustc's default for the musl triple.
- **arm64:** linked by hand, because rustc's default there is non-PIE. The
  link uses rust-lld, `-pie --no-dynamic-linker -z now -z text` and the
  toolchain's self-relocating `rcrt1.o` + `crti.o` / `crtn.o`, set in
  target `rustflags` so build scripts are unaffected. A toolchain that moves
  `rcrt1.o` fails the build (`test -f`).

The image never runs as a service. The installer creates a container from
it and copies the host's binary out. The `ENTRYPOINT` exists only so
`docker create` works.

## The package

`packaging/` builds `portcullis-hostcare` (.deb and .rpm, amd64 and arm64)
in the Dockerfile's `packages` stage, from the two binaries above: the
package's `/usr/libexec/portcullis/hostcare` is the image's file byte for
byte, and two builds are byte-equal (`packages.yml`). The maintainer scripts
run as root at every install, upgrade and removal, so they do as little as
possible:

- `postinstall` / `postremove`: `systemctl daemon-reload`, only when systemd
  runs. Nothing is enabled, started, stopped or restarted: a stop would
  SIGTERM a run in the middle of a package step (R58), and the running
  process keeps the old file's inode while dpkg / rpm rename the new one in.
- `preremove`: refuses a removal (deb `remove`, rpm `$1 = 0`) while
  `/etc/portcullis-hostcare/config.json` exists, a dangling link included.
  An upgrade is never refused.

The package creates no user and nothing in `/etc` or `/var/lib`, and the
install enables and starts nothing. What its preset
`90-portcullis-hostcare.preset` (`disable portcullis-host*`) guarantees is
narrower: systemd reads every preset file sorted by name and the first
matching line wins, so it keeps `systemctl preset` (or a first boot's
preset-all) from turning the units on against any preset that sorts AFTER
it (`91-`…`99-`, later names), in `/usr/lib` or `/etc`. A site preset that
sorts earlier (`00-`…`89-`, an earlier name at 90-) and enables
`portcullis-host*` does enable them: an administrator who writes one has
asked for it. packages.yml checks the install and the later-preset case (a
control unit the same site preset must enable proves the preset ran).
A test-hooks build (`HOSTCARE_TEST_BUILD=1`, the debug profile) always
gets a `+testhooks` version, which is never published.

## Checks

| Defence | What it stops | Checked by |
|---|---|---|
| Security lints | panics on input, silent overflow / truncation, unsafe code | CI `hostcare-rust`: clippy `-D warnings`; `[lints]` = `/.github/ci/rust-lints.toml` (`rust-hardening.sh lints`) |
| Supply chain (cargo-deny, `/deny.toml`) | known-vulnerable, unmaintained or yanked crates; non-crates.io sources; incompatible licences | CI `hostcare-rust` (`rust-hardening.sh deny`) |
| No network | a socket or an HTTP crate | `tests/no_network.rs` |
| Strict inputs | malformed / hostile documents acting | `tests/vectors.rs` (the shared vectors), `safefs` / `state` unit tests |
| Clean commands, process groups | env leaks, hangs, pgid reuse, endless output | `exec.rs` unit tests |
| Classifier | forged or hidden kernel events | `kernel.rs` unit tests (spoof forms per category, nf_log forms, ext4 corroboration) |
| Owner / mode checks and the CLI lock as root | skipped owner checks | CI `hostcare-rust` "Owner checks as root" (`sudo env PATH=… CARGO_HOME=… RUSTUP_HOME=… cargo test --features test-hooks --test run_e2e`) |
| Release build without test hooks | a hook in the shipped binary | `compile_error!` in `src/lib.rs`; CI `hostcare-rust` release clippy and image build |
| Image | anything but the two binaries; a writable or dynamically linked one; missing RELRO / NX stack; the wrong arch | CI `hostcare-rust`: `.github/ci/hostcare-image.sh` (both files) |
