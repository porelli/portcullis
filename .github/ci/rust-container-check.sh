#!/usr/bin/env bash
#
# rust-container-check.sh <spec.json> <inspect.json> <volumes.json> [<checkout>]
# — a running Rust service container is configured exactly as its spec says
# (group-gate/SECURITY.md "Container"). <inspect.json> is `docker inspect`
# of exactly one container, <volumes.json> `docker volume inspect` of its
# named volumes. <spec.json> (e.g. .github/ci/container-specs/group-gate.json)
# names the user, the extra groups, the networks, the memory / pids limits,
# the tmpfs mounts, the published ports (optional `ports`: container port
# "<n>/udp" → host port; UDP only, none when absent — wg's WireGuard ports)
# and every mount destination with its type, its source (a
# bind's host path relative to <checkout>, default this repo's root; a
# volume's name) and its read-write flag — an allowlist: a mount not
# listed, or listed with another type, source or RW flag fails, and every
# volume must be driver `local` without options (a local volume with
# `o=bind` options is a bind in disguise).
#
# Refused whatever the spec says:
# - a mount source (after collapsing // and resolving . / ..) whose name
#   is or contains docker.sock / containerd.sock / podman.sock; equal to
#   or under /proc, /sys, /dev, /run/podman, /var/run/podman or
#   /run/user/<uid>/podman; equal to /, /var, /run, /var/run, /run/docker,
#   /run/containerd, /var/run/docker or /var/run/containerd;
# - root, a capability, no no-new-privileges, privileged, a writable root;
# - a host network / pid / ipc / uts / user / cgroup namespace or
#   `container:` sharing;
# - a seccomp profile other than Docker's default, AppArmor or system paths
#   unconfined, label=disable or a label=type: override, no masked or no
#   read-only paths;
# - devices or device rules, PublishAllPorts, a published port the spec
#   doesn't list, any non-UDP published port.
#
# Prints every failure and exits 1; tests/test_rust_container_check.sh
# proves each rule fails on a bad document. CI build-and-test (group-gate,
# wg).
set -euo pipefail
usage="usage: rust-container-check.sh <spec.json> <inspect.json> <volumes.json> [<checkout>]"
spec="${1:?$usage}"
inspect="${2:?$usage}"
volumes="${3:?$usage}"
checkout="${4:-$(cd "$(dirname "$0")/../.." && pwd)}"

# shellcheck disable=SC2016 # a jq program, not shell
prog='
  $s[0] as $s | $v[0] as $v | .[0] as $c | $c.HostConfig as $h
  | def bad(cond; msg): if cond then msg else empty end;
    def hostish: . == "host" or (. // "" | startswith("container:"));
    # An absolute path with // collapsed and . / .. resolved (lexically).
    def norm: split("/") | reduce .[] as $p ([];
        if $p == "" or $p == "." then . elif $p == ".." then .[:-1] else . + [$p] end)
      | "/" + join("/");
    def under($d): . == $d or startswith($d + "/");
  [ bad(length != 1; "inspect document holds \(length) containers, want 1"),
    bad($c.Config.User != $s.user; "user is \($c.Config.User | tojson), want \($s.user)"),
    bad(($c.Config.User // "" | test("^(0|root)?(:|$)")); "runs as root"),
    bad(($h.GroupAdd // []) != $s.group_add; "extra groups \($h.GroupAdd | tojson), want \($s.group_add | tojson)"),
    bad($h.ReadonlyRootfs != true; "root filesystem is writable"),
    bad($h.CapDrop != ["ALL"]; "cap_drop is \($h.CapDrop | tojson), want [\"ALL\"]"),
    bad(($h.CapAdd // []) != []; "capabilities added: \($h.CapAdd | tojson)"),
    bad(($h.SecurityOpt // [] | index("no-new-privileges:true")) == null; "no no-new-privileges"),
    # The default seccomp profile of Docker shows as no seccomp entry (or
    # `seccomp=builtin`); any other profile, an unconfined AppArmor or
    # system paths, and any SELinux label override are refused.
    bad([$h.SecurityOpt // [] | .[]
         | select(test("^seccomp[:=]") and (test("^seccomp[:=]builtin$") | not))] != [];
        "seccomp profile other than the default: \($h.SecurityOpt | tojson)"),
    bad([$h.SecurityOpt // [] | .[]
         | select(test("^(apparmor|systempaths)[:=]unconfined$|^label[:=](disable|type:)"))] != [];
        "confinement off: \($h.SecurityOpt | tojson)"),
    bad(($h.MaskedPaths // []) == []; "no masked paths (Docker masks /proc/kcore etc. by default)"),
    bad(($h.ReadonlyPaths // []) == []; "no read-only paths (Docker mounts /proc/sys etc. read-only by default)"),
    bad($h.Privileged != false; "privileged"),
    bad(($s.networks | index($h.NetworkMode)) == null; "network mode \($h.NetworkMode | tojson), want one of \($s.networks | tojson)"),
    bad(($c.NetworkSettings.Networks // {} | keys) != ($s.networks | sort); "networks \($c.NetworkSettings.Networks // {} | keys | tojson), want \($s.networks | tojson)"),
    bad($h.PidMode | hostish; "pid namespace \($h.PidMode)"),
    bad($h.IpcMode | hostish; "ipc namespace \($h.IpcMode)"),
    bad($h.UTSMode | hostish; "uts namespace \($h.UTSMode)"),
    bad($h.UsernsMode | hostish; "user namespace \($h.UsernsMode)"),
    bad($h.CgroupnsMode == "host"; "cgroup namespace host"),
    bad($h.PublishAllPorts != false; "PublishAllPorts"),
    # Published ports: exactly those of the spec (none by default), UDP only, each
    # on its listed host port.
    ($h.PortBindings // {}) as $pb | ($s.ports // {}) as $sp
    | bad(($pb | keys) != ($sp | keys); "published ports \($pb | keys | tojson), want \($sp | keys | tojson)"),
      bad([$pb | keys[] | select(test("^[0-9]+/udp$") | not)] != []; "published non-UDP ports \([$pb | keys[] | select(test("^[0-9]+/udp$") | not)] | tojson)"),
      ( $sp | to_entries[] | .key as $p | .value as $hp | select($pb[$p] != null)
        | bad(($pb[$p] | length) == 0 or ([$pb[$p][] | .HostPort] | unique) != [$hp];
              "published port \($p) on host ports \([$pb[$p][] | .HostPort] | tojson), want [\($hp | tojson)]") ),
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
          ( select($w.type == "volume") | [$v[] | select(.Name == $w.name)] as $vi
            # A local volume with driver options can be a bind in disguise
            # (--opt type=none --opt o=bind --opt device=/var/run).
            | bad(($vi | length) != 1; "volume \($w.name): \($vi | length) volume inspect entries, want 1"),
              bad(($vi | length) == 1 and ($vi[0].Driver != "local" or ($vi[0].Options // {} | length) != 0 or ($g.Driver // "local") != "local");
                  "volume \($w.name): driver \($vi[0].Driver | tojson) options \($vi[0].Options | tojson), want local without options") ),
          bad($g.RW != $w.rw; "mount \($d) read-write=\($g.RW), want \($w.rw)") ),
    bad(([$c.Mounts // [] | .[] | .Destination] | length) != ([$c.Mounts // [] | .[] | .Destination] | unique | length); "a mount destination twice"),
    ( $c.Mounts // [] | .[] | (.Source // "") as $src | ($src | norm) as $n | ($n | split("/") | last // "") as $base
      | bad(($base | test("^(docker|containerd|podman)\\.sock$")) or ($n | test("(docker|containerd|podman)\\.sock"));
            "mount \(.Destination) source \($src) is an engine socket"),
        bad(($n | under("/proc") or under("/sys") or under("/dev") or under("/run/podman") or under("/var/run/podman"))
            or ($n | IN("/", "/var", "/run", "/var/run", "/run/docker", "/run/containerd", "/var/run/docker", "/var/run/containerd"))
            or ($n | test("^(/var)?/run/user/[^/]+/podman(/|$)"));
            "mount \(.Destination) source \($src) is a host root or engine directory") )
  ] | .[]'

fails="$(jq -r --slurpfile s "$spec" --slurpfile v "$volumes" --arg root "${checkout%/}" "$prog" "$inspect")" \
  || { echo "FAIL: unreadable spec, inspect or volume JSON" >&2; exit 1; }
if [ -n "$fails" ]; then
  while IFS= read -r line; do echo "FAIL: $line"; done <<<"$fails" >&2
  exit 1
fi
echo "PASS: container matches $(basename "$spec")"
