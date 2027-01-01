#!/usr/bin/env bash
#
# tests/test_rust_container_check.sh — .github/ci/rust-container-check.sh
# passes group-gate's, wg's and mcp-gate's containers as compose runs them
# and fails each misconfiguration on its own: one jq mutation of the good
# `docker inspect` fixture per rule, each must fail naming the rule. Then
# .github/ci/rust-image-check.sh's Entrypoint / Cmd rule (RUST_IMAGE_ENTRYPOINT,
# RUST_IMAGE_ARGS, the default) against a fake docker. No Docker needed (CI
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
    "Memory": 134217728, "PidsLimit": 64, "Tmpfs": {"/tmp": ""},
    "MaskedPaths": ["/proc/asound", "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
                    "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware"],
    "ReadonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"]
  },
  "NetworkSettings": {"Networks": {"portcullis": {}}},
  "Mounts": [
    {"Type": "bind", "Source": "/w/group-gate/group-gate-map.conf", "Destination": "/etc/group-gate/map.conf", "RW": false},
    {"Type": "volume", "Name": "portcullis_hub_data", "Source": "/var/lib/docker/volumes/portcullis_hub_data/_data", "Destination": "/hub-data", "RW": false},
    {"Type": "volume", "Name": "portcullis_vpn_doc", "Source": "/var/lib/docker/volumes/portcullis_vpn_doc/_data", "Destination": "/vpn-doc", "RW": false},
    {"Type": "bind", "Source": "/w/certs/revocation", "Destination": "/etc/group-gate/revocation", "RW": false},
    {"Type": "bind", "Source": "/w/certs/yubikey-ca.crt", "Destination": "/etc/group-gate/ca/yubikey-ca.crt", "RW": false},
    {"Type": "bind", "Source": "/w/certs/browser-ca.crt", "Destination": "/etc/group-gate/ca/browser-ca.crt", "RW": false},
    {"Type": "volume", "Name": "portcullis_group_gate_data", "Source": "/var/lib/docker/volumes/portcullis_group_gate_data/_data", "Destination": "/data", "RW": true}
  ]
}]
JSON

# `docker volume inspect` of its three volumes, as compose creates them.
jq '[.[0].Mounts[] | select(.Type == "volume")
     | {Name, Driver: "local", Mountpoint: .Source, Labels: {"com.docker.compose.project": "portcullis"},
        Options: null, Scope: "local"}]' "$tmp/good.json" > "$tmp/vols.json"

fails=0
bash "$check" "$spec" "$tmp/good.json" "$tmp/vols.json" /w >/dev/null \
  || { echo "FAIL: the good container is refused"; bash "$check" "$spec" "$tmp/good.json" "$tmp/vols.json" /w || true; fails=1; }

# <name>|<expected message part>|<jq mutation of the container, or
# VOL:<jq mutation of the volumes>>
while IFS='|' read -r name want mut; do
  [ -n "$name" ] || continue
  vmut=.
  case "$mut" in VOL:*) vmut="${mut#VOL:}"; mut=. ;; esac
  jq ".[0] |= ($mut)" "$tmp/good.json" > "$tmp/bad.json"
  jq "$vmut" "$tmp/vols.json" > "$tmp/badvols.json"
  if out="$(bash "$check" "$spec" "$tmp/bad.json" "$tmp/badvols.json" /w 2>&1)"; then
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
seccomp unconfined|seccomp profile other than the default|.HostConfig.SecurityOpt += ["seccomp=unconfined"]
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
socket path with //|is an engine socket|.Mounts |= map(if .Destination == "/etc/group-gate/map.conf" then .Source = "/var/run//docker.sock" else . end)
socket path with ..|is an engine socket|.Mounts |= map(if .Destination == "/etc/group-gate/map.conf" then .Source = "/w/../run/docker.sock" else . end)
//proc|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "//proc" else . end)
/proc via ..|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/w/../proc/1/root" else . end)
/var//run|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/var//run" else . end)
/run/./|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/./" else . end)
/var|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/var" else . end)
/run/containerd|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/containerd" else . end)
/run/docker|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/docker" else . end)
/var/run/containerd|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/var/run/containerd/" else . end)
/var/run/docker|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/var/run/docker" else . end)
rootless podman dir|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/user/1000/podman" else . end)
under rootful podman dir|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/podman/sub" else . end)
under /dev|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/dev/shm" else . end)
bind-opt volume|without options|VOL:map(if .Name == "portcullis_hub_data" then .Options = {"type": "none", "o": "bind", "device": "/var/run"} else . end)
other volume driver|without options|VOL:map(if .Name == "portcullis_vpn_doc" then .Driver = "rclone" else . end)
volume not inspected|volume inspect entries|VOL:map(select(.Name != "portcullis_group_gate_data"))
custom seccomp profile|seccomp profile other than the default|.HostConfig.SecurityOpt += ["seccomp={\"defaultAction\":\"SCMP_ACT_ALLOW\"}"]
seccomp file|seccomp profile other than the default|.HostConfig.SecurityOpt += ["seccomp:/tmp/allow.json"]
systempaths unconfined|confinement off|.HostConfig.SecurityOpt += ["systempaths=unconfined"]
label type override|confinement off|.HostConfig.SecurityOpt += ["label=type:spc_t"]
no masked paths|no masked paths|.HostConfig.MaskedPaths = []
no read-only paths|no read-only paths|.HostConfig.ReadonlyPaths = null
socket at an allowed bind|is an engine socket|.Mounts |= map(if .Destination == "/etc/group-gate/map.conf" then .Source = "/var/run/docker.sock" else . end)
containerd socket at an allowed bind|is an engine socket|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run/containerd/containerd.sock" else . end)
podman socket at an allowed bind|is an engine socket|.Mounts |= map(if .Destination == "/etc/group-gate/ca/yubikey-ca.crt" then .Source = "/run/user/1000/podman/podman.sock" else . end)
host root at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/" else . end)
host /proc at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/proc/" else . end)
under /sys at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/sys/kernel" else . end)
host /var/run at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/var/run" else . end)
host /run at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/run" else . end)
host /dev at an allowed bind|is a host root|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Source = "/dev" else . end)
other host path at an allowed bind|mount /etc/group-gate/map.conf source|.Mounts |= map(if .Destination == "/etc/group-gate/map.conf" then .Source = "/etc/passwd" else . end)
bind outside the checkout|mount /etc/group-gate/ca/browser-ca.crt source|.Mounts |= map(if .Destination == "/etc/group-gate/ca/browser-ca.crt" then .Source = "/x/certs/browser-ca.crt" else . end)
wrong volume name|mount /hub-data volume|.Mounts |= map(if .Destination == "/hub-data" then .Name = "evil_data" else . end)
bind where a volume belongs|mount /data type|.Mounts |= map(if .Destination == "/data" then .Type = "bind" | .Source = "/w/data" | del(.Name) else . end)
volume where a bind belongs|mount /etc/group-gate/revocation type|.Mounts |= map(if .Destination == "/etc/group-gate/revocation" then .Type = "volume" | .Name = "x" else . end)
CASES

# Two containers in one document (two ids from `compose ps -q`).
jq '. + .' "$tmp/good.json" > "$tmp/two.json"
if out="$(bash "$check" "$spec" "$tmp/two.json" "$tmp/vols.json" /w 2>&1)"; then
  echo "FAIL: two containers passed the check"; fails=1
elif ! grep -qF "holds 2 containers" <<<"$out"; then
  echo "FAIL: two containers refused without the count: $out"; fails=1
else
  echo "ok: two containers refused"
fi
# seccomp=builtin is Docker's default profile named explicitly: allowed.
jq '.[0].HostConfig.SecurityOpt += ["seccomp=builtin"]' "$tmp/good.json" > "$tmp/builtin.json"
bash "$check" "$spec" "$tmp/builtin.json" "$tmp/vols.json" /w >/dev/null || { echo "FAIL: seccomp=builtin refused"; fails=1; }

# wg (container-specs/wg.json) as `docker compose up` runs it with the
# people and link roles on (build-and-test: vpn init, then link init): its
# six networks, the two WireGuard UDP ports, no tmpfs, 128m / 128 pids.
wgspec="$root/.github/ci/container-specs/wg.json"
jq '.[0] |= (.Config.User = "10006:10006"
  | .HostConfig.GroupAdd = ["10007", "10009"] | .HostConfig.PidsLimit = 128 | .HostConfig.Tmpfs = null
  | .HostConfig.NetworkMode = "portcullis-vpn"
  | .HostConfig.PortBindings = {"51820/udp": [{"HostIp": "", "HostPort": "51820"}], "51821/udp": [{"HostIp": "", "HostPort": "51821"}]}
  | .NetworkSettings.Networks = {"portcullis-vpn": {}, "portcullis-vpn-edge": {}, "portcullis_wg-egress": {},
      "portcullis_portcullis-metrics-wg": {}, "portcullis-link": {}, "portcullis-link-data": {}}
  | .Mounts = [
      {"Type": "volume", "Name": "portcullis_vpn_doc", "Source": "/var/lib/docker/volumes/portcullis_vpn_doc/_data", "Destination": "/vpn-doc", "RW": false},
      {"Type": "volume", "Name": "portcullis_link_doc", "Source": "/var/lib/docker/volumes/portcullis_link_doc/_data", "Destination": "/link-doc", "RW": false},
      {"Type": "volume", "Name": "portcullis_wg_data", "Source": "/var/lib/docker/volumes/portcullis_wg_data/_data", "Destination": "/data", "RW": true},
      {"Type": "bind", "Source": "/w/secrets/wg/people.key", "Destination": "/run/portcullis/wg/people.key", "RW": false},
      {"Type": "bind", "Source": "/w/secrets/wg/link.key", "Destination": "/run/portcullis/wg/link.key", "RW": false},
      {"Type": "bind", "Source": "/w/secrets/wg/link-tls.key", "Destination": "/run/portcullis/wg/link-tls.key", "RW": false},
      {"Type": "bind", "Source": "/w/secrets/wg/link-tls.crt", "Destination": "/run/portcullis/wg/link-tls.crt", "RW": false},
      {"Type": "bind", "Source": "/w/certs/node-ca.crt", "Destination": "/run/portcullis/wg/node-ca.crt", "RW": false}])' \
  "$tmp/good.json" > "$tmp/wg.json"
jq '[.[0].Mounts[] | select(.Type == "volume")
     | {Name, Driver: "local", Mountpoint: .Source, Labels: {"com.docker.compose.project": "portcullis"},
        Options: null, Scope: "local"}]' "$tmp/wg.json" > "$tmp/wgvols.json"
bash "$check" "$wgspec" "$tmp/wg.json" "$tmp/wgvols.json" /w >/dev/null \
  && echo "ok: the good wg container passes" \
  || { echo "FAIL: the good wg container is refused"; bash "$check" "$wgspec" "$tmp/wg.json" "$tmp/wgvols.json" /w || true; fails=1; }
# Each must fail on its own, naming the rule.
while IFS='|' read -r name want mut; do
  [ -n "$name" ] || continue
  jq ".[0] |= ($mut)" "$tmp/wg.json" > "$tmp/wgbad.json"
  if out="$(bash "$check" "$wgspec" "$tmp/wgbad.json" "$tmp/wgvols.json" /w 2>&1)"; then
    echo "FAIL: wg $name passed the check"; fails=1
  elif ! grep -qF -- "$want" <<<"$out"; then
    echo "FAIL: wg $name refused without '$want': $out"; fails=1
  else
    echo "ok: wg $name refused"
  fi
done <<'CASES'
cap added|capabilities added|.HostConfig.CapAdd = ["NET_ADMIN"]
device|devices|.HostConfig.Devices = [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rwm"}]
TCP port|published non-UDP ports|.HostConfig.PortBindings["8443/tcp"] = [{"HostIp": "", "HostPort": "8443"}]
TCP port instead of UDP|published non-UDP ports|.HostConfig.PortBindings |= {"51820/tcp": .["51820/udp"], "51821/udp": .["51821/udp"]}
extra UDP port|published ports|.HostConfig.PortBindings["53/udp"] = [{"HostIp": "", "HostPort": "53"}]
other host port|published port 51820/udp on host ports|.HostConfig.PortBindings["51820/udp"] = [{"HostIp": "", "HostPort": "51999"}]
extra mount|mount destinations|.Mounts += [{"Type": "volume", "Name": "portcullis_hub_data", "Source": "/var/lib/docker/volumes/portcullis_hub_data/_data", "Destination": "/hub-data", "RW": false}]
extra bind|mount destinations|.Mounts += [{"Type": "bind", "Source": "/w/secrets/hub/core.env", "Destination": "/run/x", "RW": false}]
vpn_doc writable|mount /vpn-doc read-write=true|.Mounts |= map(if .Destination == "/vpn-doc" then .RW = true else . end)
the Hub's group|extra groups|.HostConfig.GroupAdd += ["10001"]
extra network|networks|.NetworkSettings.Networks["portcullis"] = {}
host network|network mode|.HostConfig.NetworkMode = "host"
privileged|privileged|.HostConfig.Privileged = true
memory raised|memory limit|.HostConfig.Memory = 268435456
tmpfs|tmpfs|.HostConfig.Tmpfs = {"/tmp": ""}
CASES

# mcp-gate (container-specs/mcp-gate.json, mcp-gate-rust plan Task 23) as
# `docker compose up -d mcp-gate` runs it (build-and-test): portcullis-mcp
# + portcullis-proxy, 10005:10005 + group 10001 only, tmpfs /tmp, hub_data
# ro, mcp_gate_data rw, the age key and the Hub secret ro, 1g / 256 pids,
# no ports.
mgspec="$root/.github/ci/container-specs/mcp-gate.json"
jq '.[0] |= (.Config.User = "10005:10005"
  | .HostConfig.GroupAdd = ["10001"] | .HostConfig.Memory = 1073741824 | .HostConfig.PidsLimit = 256
  | .HostConfig.NetworkMode = "portcullis-mcp"
  | .NetworkSettings.Networks = {"portcullis-mcp": {}, "portcullis-proxy": {}}
  | .Mounts = [
      {"Type": "volume", "Name": "portcullis_hub_data", "Source": "/var/lib/docker/volumes/portcullis_hub_data/_data", "Destination": "/hub-data", "RW": false},
      {"Type": "volume", "Name": "portcullis_mcp_gate_data", "Source": "/var/lib/docker/volumes/portcullis_mcp_gate_data/_data", "Destination": "/data", "RW": true},
      {"Type": "bind", "Source": "/w/secrets/mcp-gate/age.key", "Destination": "/run/portcullis/mcp-gate/age.key", "RW": false},
      {"Type": "bind", "Source": "/w/secrets/mcp-gate/hub-secret", "Destination": "/run/portcullis/mcp-gate/hub-secret", "RW": false}])' \
  "$tmp/good.json" > "$tmp/mg.json"
jq '[.[0].Mounts[] | select(.Type == "volume")
     | {Name, Driver: "local", Mountpoint: .Source, Labels: {"com.docker.compose.project": "portcullis"},
        Options: null, Scope: "local"}]' "$tmp/mg.json" > "$tmp/mgvols.json"
if [ ! -f "$mgspec" ]; then
  echo "FAIL: no $mgspec"; fails=1
elif bash "$check" "$mgspec" "$tmp/mg.json" "$tmp/mgvols.json" /w >/dev/null; then
  echo "ok: the good mcp-gate container passes"
  while IFS='|' read -r name want mut; do
    [ -n "$name" ] || continue
    jq ".[0] |= ($mut)" "$tmp/mg.json" > "$tmp/mgbad.json"
    if out="$(bash "$check" "$mgspec" "$tmp/mgbad.json" "$tmp/mgvols.json" /w 2>&1)"; then
      echo "FAIL: mcp-gate $name passed the check"; fails=1
    elif ! grep -qF -- "$want" <<<"$out"; then
      echo "FAIL: mcp-gate $name refused without '$want': $out"; fails=1
    else
      echo "ok: mcp-gate $name refused"
    fi
  done <<'CASES'
on portcullis|networks|.NetworkSettings.Networks["portcullis"] = {}
proxy only|networks|.NetworkSettings.Networks |= {"portcullis-proxy": {}}
published port|published ports|.HostConfig.PortBindings["8080/tcp"] = [{"HostIp": "", "HostPort": "8080"}]
engine socket|engine socket|.Mounts += [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": false}]
hub_data writable|mount /hub-data read-write=true|.Mounts |= map(if .Destination == "/hub-data" then .RW = true else . end)
age.key writable|mount /run/portcullis/mcp-gate/age.key read-write=true|.Mounts |= map(if .Destination == "/run/portcullis/mcp-gate/age.key" then .RW = true else . end)
another age.key|mount /run/portcullis/mcp-gate/age.key source|.Mounts |= map(if .Destination == "/run/portcullis/mcp-gate/age.key" then .Source = "/w/secrets/hub/age.key" else . end)
extra mount|mount destinations|.Mounts += [{"Type": "volume", "Name": "portcullis_hub_secrets", "Source": "/var/lib/docker/volumes/portcullis_hub_secrets/_data", "Destination": "/hub-secrets", "RW": false}]
no tmpfs|tmpfs|.HostConfig.Tmpfs = null
another group|extra groups|.HostConfig.GroupAdd += ["10007"]
root|runs as root|.Config.User = "0:0"
rootfs writable|root filesystem is writable|.HostConfig.ReadonlyRootfs = false
memory raised|memory limit|.HostConfig.Memory = 2147483648
pids raised|pids limit|.HostConfig.PidsLimit = 1024
cap added|capabilities added|.HostConfig.CapAdd = ["NET_BIND_SERVICE"]
device|devices|.HostConfig.Devices = [{"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/fuse", "CgroupPermissions": "rwm"}]
CASES
else
  echo "FAIL: the good mcp-gate container is refused"; bash "$check" "$mgspec" "$tmp/mg.json" "$tmp/mgvols.json" /w || true; fails=1
fi

# rust-image-check.sh's Entrypoint / Cmd rule (parked from mcp-gate Task 1):
# a fake docker answers `image inspect`; a passing rule reaches `docker save`
# (the fake then fails, before rust-image-files.py), a refused one never does.
fake="$tmp/fakebin"; mkdir -p "$fake"
cat > "$fake/docker" <<'SH'
#!/usr/bin/env bash
case "$1 $2" in
  "image inspect")
    case "$*" in
      *Config.User*) echo "10005:10005" ;;
      *Entrypoint*) printf '%s %s\n' "$FAKE_ENTRYPOINT" "$FAKE_CMD" ;;
    esac ;;
  "save "*) echo save >> "$FAKE_LOG"; exit 1 ;;
  *) exit 1 ;;
esac
SH
chmod +x "$fake/docker"
imgcheck="$root/.github/ci/rust-image-check.sh"
# <name>|<FAKE_ENTRYPOINT>|<FAKE_CMD>|<RUST_IMAGE_ENTRYPOINT>|<RUST_IMAGE_ARGS>|<pass|the refusal's text>
while IFS='|' read -r name ep cmd want_ep want_args want; do
  [ -n "$name" ] || continue
  : > "$tmp/fake.log"
  out="$(PATH="$fake:$PATH" FAKE_LOG="$tmp/fake.log" FAKE_ENTRYPOINT="$ep" FAKE_CMD="$cmd" \
    RUST_IMAGE_ENTRYPOINT="$want_ep" RUST_IMAGE_ARGS="$want_args" \
    bash "$imgcheck" img:test 10005:10005 /usr/local/bin/mcp-gate /data 2>&1)" && rc=0 || rc=$?
  if [ "$want" = pass ]; then
    if [ "$rc" != 0 ] && grep -qx save "$tmp/fake.log" && ! grep -q 'entrypoint/cmd\|both set' <<<"$out"; then
      echo "ok: rust-image-check $name: the Entrypoint / Cmd rule passes"
    else
      echo "FAIL: rust-image-check $name: want the Entrypoint / Cmd rule to pass (rc=$rc): $out"; fails=1
    fi
  elif [ "$rc" != 0 ] && grep -qF -- "$want" <<<"$out" && ! grep -q save "$tmp/fake.log"; then
    echo "ok: rust-image-check $name refused"
  else
    echo "FAIL: rust-image-check $name: want '$want' before docker save (rc=$rc): $out"; fails=1
  fi
done <<'CASES'
entrypoint exact|["mcp-gate"]|null|["mcp-gate"]||pass
entrypoint plus a Cmd|["mcp-gate"]|["serve"]|["mcp-gate"]||entrypoint/cmd ["mcp-gate"] ["serve"], want ["mcp-gate"] null
entrypoint by path|["/usr/local/bin/mcp-gate"]|null|["mcp-gate"]||entrypoint/cmd
Cmd only where an entrypoint is wanted|null|["/usr/local/bin/mcp-gate"]|["mcp-gate"]||entrypoint/cmd
a shell entrypoint|["/bin/sh","-c"]|["mcp-gate"]|["mcp-gate"]||entrypoint/cmd
both variables|["mcp-gate"]|null|["mcp-gate"]|["run"]|RUST_IMAGE_ARGS and RUST_IMAGE_ENTRYPOINT are both set
default: Cmd = the binary|null|["/usr/local/bin/mcp-gate"]|||pass
default refuses an entrypoint|["mcp-gate"]|null|||entrypoint/cmd
CASES

[ "$fails" -eq 0 ] && echo "PASS: rust-container-check.sh"
exit "$fails"
