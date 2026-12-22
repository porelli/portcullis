#!/usr/bin/env bash
#
# tests/test_rust_container_check.sh — .github/ci/rust-container-check.sh
# passes group-gate's container as compose runs it and fails each
# misconfiguration on its own: one jq mutation of the good `docker inspect`
# fixture per rule, each must fail naming the rule. No Docker needed (CI
# unit-tests).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
check="$root/.github/ci/rust-container-check.sh"
spec="$root/.github/ci/container-specs/group-gate.json"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# group-gate as `docker compose up` runs it (the fields the check reads,
# with Docker's own values for the defaults).
cat > "$tmp/good.json" <<'JSON'
[{
  "Config": {"User": "10003:10003"},
  "HostConfig": {
    "GroupAdd": ["10001", "10007"], "ReadonlyRootfs": true,
    "CapDrop": ["ALL"], "CapAdd": null, "SecurityOpt": ["no-new-privileges:true"],
    "Privileged": false, "NetworkMode": "portcullis", "PidMode": "", "IpcMode": "private",
    "UTSMode": "", "UsernsMode": "", "CgroupnsMode": "private", "PublishAllPorts": false,
    "PortBindings": {}, "Devices": null, "DeviceCgroupRules": null,
    "Memory": 134217728, "PidsLimit": 64, "Tmpfs": {"/tmp": ""}
  },
  "NetworkSettings": {"Networks": {"portcullis": {}}},
  "Mounts": [
    {"Type": "bind", "Source": "/w/group-gate/group-gate-map.conf", "Destination": "/etc/group-gate/map.conf", "RW": false},
    {"Type": "volume", "Name": "portcullis_hub_data", "Destination": "/hub-data", "RW": false},
    {"Type": "volume", "Name": "portcullis_vpn_doc", "Destination": "/vpn-doc", "RW": false},
    {"Type": "bind", "Source": "/w/certs/revocation", "Destination": "/etc/group-gate/revocation", "RW": false},
    {"Type": "bind", "Source": "/w/certs/yubikey-ca.crt", "Destination": "/etc/group-gate/ca/yubikey-ca.crt", "RW": false},
    {"Type": "bind", "Source": "/w/certs/browser-ca.crt", "Destination": "/etc/group-gate/ca/browser-ca.crt", "RW": false},
    {"Type": "volume", "Name": "portcullis_group_gate_data", "Destination": "/data", "RW": true}
  ]
}]
JSON

fails=0
bash "$check" "$spec" "$tmp/good.json" >/dev/null || { echo "FAIL: the good container is refused"; bash "$check" "$spec" "$tmp/good.json" || true; fails=1; }

# <name> <expected message part> <jq mutation>
while IFS='|' read -r name want mut; do
  [ -n "$name" ] || continue
  jq ".[0] |= ($mut)" "$tmp/good.json" > "$tmp/bad.json"
  if out="$(bash "$check" "$spec" "$tmp/bad.json" 2>&1)"; then
    echo "FAIL: $name passed the check"; fails=1
  elif ! grep -qF -- "$want" <<<"$out"; then
    echo "FAIL: $name refused without '$want': $out"; fails=1
  else
    echo "ok: $name refused"
  fi
done <<'CASES'
root user|runs as root|.Config.User = "0:0"
other user|user is|.Config.User = "10004:10004"
extra group|extra groups|.HostConfig.GroupAdd += ["0"]
writable root|root filesystem is writable|.HostConfig.ReadonlyRootfs = false
caps kept|cap_drop|.HostConfig.CapDrop = []
cap added|capabilities added|.HostConfig.CapAdd = ["NET_RAW"]
no no-new-privileges|no no-new-privileges|.HostConfig.SecurityOpt = []
seccomp unconfined|confinement off|.HostConfig.SecurityOpt += ["seccomp=unconfined"]
apparmor unconfined|confinement off|.HostConfig.SecurityOpt += ["apparmor:unconfined"]
label disable|confinement off|.HostConfig.SecurityOpt += ["label=disable"]
privileged|privileged|.HostConfig.Privileged = true
host network|network mode|.HostConfig.NetworkMode = "host" | .NetworkSettings.Networks = {"host": {}}
shared network|network mode|.HostConfig.NetworkMode = "container:abc"
extra network|networks|.NetworkSettings.Networks["portcullis-proxy"] = {}
host pid|pid namespace|.HostConfig.PidMode = "host"
shared pid|pid namespace|.HostConfig.PidMode = "container:abc"
host ipc|ipc namespace|.HostConfig.IpcMode = "host"
host uts|uts namespace|.HostConfig.UTSMode = "host"
host userns|user namespace|.HostConfig.UsernsMode = "host"
host cgroupns|cgroup namespace|.HostConfig.CgroupnsMode = "host"
publish all|PublishAllPorts|.HostConfig.PublishAllPorts = true
published port|published ports|.HostConfig.PortBindings = {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]}
device|devices|.HostConfig.Devices = [{"PathOnHost": "/dev/kmsg", "PathInContainer": "/dev/kmsg", "CgroupPermissions": "rwm"}]
device rule|device cgroup rules|.HostConfig.DeviceCgroupRules = ["c 1:* rwm"]
memory|memory limit|.HostConfig.Memory = 0
pids|pids limit|.HostConfig.PidsLimit = null
tmpfs|tmpfs|.HostConfig.Tmpfs["/run"] = ""
engine socket|mount destinations|.Mounts += [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": false}]
host path|mount destinations|.Mounts += [{"Type": "bind", "Source": "/", "Destination": "/host", "RW": false}]
missing mount|mount destinations|.Mounts |= map(select(.Destination != "/vpn-doc"))
read-only mount made writable|mount /hub-data read-write=true|.Mounts |= map(if .Destination == "/hub-data" then .RW = true else . end)
data read-only|mount /data read-write=false|.Mounts |= map(if .Destination == "/data" then .RW = false else . end)
mount twice|a mount destination twice|.Mounts += [.Mounts[0]]
CASES

[ "$fails" -eq 0 ] && echo "PASS: rust-container-check.sh"
exit "$fails"
