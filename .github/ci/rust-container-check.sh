#!/usr/bin/env bash
#
# rust-container-check.sh <spec.json> <inspect.json> — a running Rust
# service container is configured exactly as its spec says
# (group-gate/SECURITY.md "Container"). <inspect.json> is `docker inspect
# <container>` output; <spec.json> (e.g. .github/ci/container-specs/
# group-gate.json) names the user, the extra groups, the networks, the
# memory / pids limits, the tmpfs mounts and every mount destination with
# its read-write flag — an allowlist: a mount not listed (the engine
# socket, a host path) or listed with another RW flag fails. Also refused
# whatever the spec says: root, a capability, no no-new-privileges,
# privileged, a host network / pid / ipc / uts / user / cgroup namespace or
# `container:` sharing, seccomp / apparmor unconfined, label=disable,
# devices, published ports or PublishAllPorts, a writable root.
# Prints every failure and exits 1; tests/test_rust_container_check.sh
# proves each rule fails on a bad spec. CI build-and-test (group-gate).
set -euo pipefail
spec="${1:?usage: rust-container-check.sh <spec.json> <inspect.json>}"
inspect="${2:?usage: rust-container-check.sh <spec.json> <inspect.json>}"

# shellcheck disable=SC2016 # a jq program, not shell
prog='
  $s[0] as $s | .[0] as $c | $c.HostConfig as $h
  | def bad(cond; msg): if cond then msg else empty end;
    def hostish: . == "host" or (. // "" | startswith("container:"));
  [ bad($c.Config.User != $s.user; "user is \($c.Config.User | tojson), want \($s.user)"),
    bad(($c.Config.User // "" | test("^(0|root)?(:|$)")); "runs as root"),
    bad(($h.GroupAdd // []) != $s.group_add; "extra groups \($h.GroupAdd | tojson), want \($s.group_add | tojson)"),
    bad($h.ReadonlyRootfs != true; "root filesystem is writable"),
    bad($h.CapDrop != ["ALL"]; "cap_drop is \($h.CapDrop | tojson), want [\"ALL\"]"),
    bad(($h.CapAdd // []) != []; "capabilities added: \($h.CapAdd | tojson)"),
    bad(($h.SecurityOpt // [] | index("no-new-privileges:true")) == null; "no no-new-privileges"),
    bad([$h.SecurityOpt // [] | .[] | select(test("^(seccomp|apparmor)[:=]unconfined$|^label[:=]disable$"))] != [];
        "confinement off: \($h.SecurityOpt | tojson)"),
    bad($h.Privileged != false; "privileged"),
    bad(($s.networks | index($h.NetworkMode)) == null; "network mode \($h.NetworkMode | tojson), want one of \($s.networks | tojson)"),
    bad(($c.NetworkSettings.Networks // {} | keys) != ($s.networks | sort); "networks \($c.NetworkSettings.Networks // {} | keys | tojson), want \($s.networks | tojson)"),
    bad($h.PidMode | hostish; "pid namespace \($h.PidMode)"),
    bad($h.IpcMode | hostish; "ipc namespace \($h.IpcMode)"),
    bad($h.UTSMode | hostish; "uts namespace \($h.UTSMode)"),
    bad($h.UsernsMode | hostish; "user namespace \($h.UsernsMode)"),
    bad($h.CgroupnsMode == "host"; "cgroup namespace host"),
    bad($h.PublishAllPorts != false; "PublishAllPorts"),
    bad(($h.PortBindings // {} | length) != 0; "published ports \($h.PortBindings | tojson)"),
    bad(($h.Devices // []) != []; "devices \($h.Devices | tojson)"),
    bad(($h.DeviceCgroupRules // []) != []; "device cgroup rules \($h.DeviceCgroupRules | tojson)"),
    bad($h.Memory != $s.memory; "memory limit \($h.Memory), want \($s.memory)"),
    bad($h.PidsLimit != $s.pids_limit; "pids limit \($h.PidsLimit), want \($s.pids_limit)"),
    bad(($h.Tmpfs // {} | keys) != ($s.tmpfs | sort); "tmpfs \($h.Tmpfs // {} | keys | tojson), want \($s.tmpfs | tojson)"),
    ( [$c.Mounts // [] | .[] | {(.Destination): .RW}] | add // {} ) as $m
    | bad(($m | keys) != ($s.mounts | keys); "mount destinations \($m | keys | tojson), want \($s.mounts | keys | tojson)"),
      ( $s.mounts | to_entries[] | select($m[.key] != null and $m[.key] != .value)
        | "mount \(.key) read-write=\($m[.key]), want \(.value)" ),
    bad(([$c.Mounts // [] | .[] | .Destination] | length) != ([$c.Mounts // [] | .[] | .Destination] | unique | length); "a mount destination twice")
  ] | .[]'

fails="$(jq -r --slurpfile s "$spec" "$prog" "$inspect")" || { echo "FAIL: unreadable spec or inspect JSON" >&2; exit 1; }
if [ -n "$fails" ]; then
  while IFS= read -r line; do echo "FAIL: $line"; done <<<"$fails" >&2
  exit 1
fi
echo "PASS: container matches $(basename "$spec")"
