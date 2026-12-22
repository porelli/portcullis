#!/usr/bin/env bash
#
# rust-container-check.sh <spec.json> <inspect.json> [<checkout>] — a running Rust
# service container is configured exactly as its spec says
# (group-gate/SECURITY.md "Container"). <inspect.json> is `docker inspect
# <container>` output; <spec.json> (e.g. .github/ci/container-specs/
# group-gate.json) names the user, the extra groups, the networks, the
# memory / pids limits, the tmpfs mounts and every mount destination with
# its type, its source (a bind's host path relative to <checkout>, default
# this repo's root; a volume's name) and its read-write flag — an
# allowlist: a mount not listed, or listed with another type, source or
# RW flag fails. Refused at any destination, whatever the spec says: a
# source naming docker.sock / containerd.sock / podman.sock, and the host
# roots /, /proc, /sys, /var/run, /run, /dev (or anything under /proc,
# /sys, /dev). Also refused
# whatever the spec says: root, a capability, no no-new-privileges,
# privileged, a host network / pid / ipc / uts / user / cgroup namespace or
# `container:` sharing, seccomp / apparmor unconfined, label=disable,
# devices, published ports or PublishAllPorts, a writable root.
# Prints every failure and exits 1; tests/test_rust_container_check.sh
# proves each rule fails on a bad spec. CI build-and-test (group-gate).
set -euo pipefail
spec="${1:?usage: rust-container-check.sh <spec.json> <inspect.json>}"
inspect="${2:?usage: rust-container-check.sh <spec.json> <inspect.json> [<checkout>]}"
checkout="${3:-$(cd "$(dirname "$0")/../.." && pwd)}"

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
    ( [$c.Mounts // [] | .[] | {(.Destination): .}] | add // {} ) as $m
    | bad(($m | keys) != ($s.mounts | keys); "mount destinations \($m | keys | tojson), want \($s.mounts | keys | tojson)"),
      ( $s.mounts | to_entries[] | .key as $d | .value as $w | $m[$d] as $g | select($g != null)
        | bad($g.Type != $w.type; "mount \($d) type \($g.Type), want \($w.type)"),
          bad($w.type == "bind" and $g.Source != ($root + "/" + $w.source); "mount \($d) source \($g.Source), want \($root)/\($w.source)"),
          bad($w.type == "volume" and $g.Name != $w.name; "mount \($d) volume \($g.Name | tojson), want \($w.name)"),
          bad($g.RW != $w.rw; "mount \($d) read-write=\($g.RW), want \($w.rw)") ),
    bad(([$c.Mounts // [] | .[] | .Destination] | length) != ([$c.Mounts // [] | .[] | .Destination] | unique | length); "a mount destination twice"),
    ( $c.Mounts // [] | .[] | (.Source // "") as $src | ($src | sub("/+$"; "") | if . == "" then "/" else . end) as $n
      | bad($src | test("(docker|containerd|podman)\\.sock"); "mount \(.Destination) source \($src) is an engine socket"),
        bad(($n | IN("/", "/proc", "/sys", "/var/run", "/run", "/dev")) or ($n | test("^/(proc|sys|dev)/")); "mount \(.Destination) source \($src) is a host root") )
  ] | .[]'

fails="$(jq -r --slurpfile s "$spec" --arg root "${checkout%/}" "$prog" "$inspect")" || { echo "FAIL: unreadable spec or inspect JSON" >&2; exit 1; }
if [ -n "$fails" ]; then
  while IFS= read -r line; do echo "FAIL: $line"; done <<<"$fails" >&2
  exit 1
fi
echo "PASS: container matches $(basename "$spec")"
