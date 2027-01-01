#!/usr/bin/env bash
# e2e-ha-vm setup (ci.yml job e2e-ha-vm: workflow_dispatch with
# -f runner=builder only; plan Task 33 part B, D9). The four test VMs are
# reused: reset, prepared and installed from this checkout every run. The
# builder host is never a node and nothing here touches it (the runner is a
# container on it; every VM operation goes over SSH).
#
#   access   the VMs' inventory, SSH key and host keys from the job's secrets
#            (E2E_HA_VM_INVENTORY, E2E_HA_VM_SSH_KEY, E2E_HA_VM_KNOWN_HOSTS)
#            into $E2E_HA_VM_DIR (0700; the key 0600), every address masked;
#            each VM answers over SSH with its host key pinned, and none is
#            marked host-care-dirty (a warning only with vm_base=golden)
#   reset [vm…], prep [vm…]  every inventory VM, or only the named ones
#            (the host-care job: vm1 vm2; vm3 / vm4 never touched)
#   reset    every VM in parallel: a marked VM refused; host care put back
#            (and a leftover of it fails the reset); then k3s and Portcullis uninstalled, the
#            harness's state wiped (the test disk, faults, fixtures, trust,
#            hosts lines), then rebooted and back
#   prep     packages, modules, the harness's host side
#            (tests/e2e/ha/vm-host.sh: faults, the Longhorn test disk on the
#            servers), vm1's fixtures (Docker, host network: Pebble on vm1's
#            private address with its own TLS CA, an S3 server for the backup
#            destination; never a published port: Docker's DNAT would hide
#            the address the pods' egress policies name), vm1's key for its
#            peers (the local images)
#   images   the nodeagent, nodeadm and Self Node Remediation images built
#            here (the Hub's from the hub-image action), loaded into vm1's
#            Docker (a checked tarball); nodeadm's carries the release
#            hostcare binaries (no test hooks: every clock stays real, R42)
#   install  this checkout on vm1 (git archive, three harness-only patches,
#            below), init on vm1 (it becomes the first node), the backup
#            destination, vm2 and vm3 joined as servers and vm4 as an agent
#            at site edge (codes in 0600 files, on the nodes' stdin), then
#            ha enable --yes and its last step's N−1 result recorded
#   status   ha status (and --json into the artifacts)
#   keep-*   keep=true, the HA iteration mode (below: keep-check, keep-up,
#            keep-save, keep-invalidate); keep-check also takes vm_base=golden
#            (e2e-ha-vm-golden.sh restore's marker → up)
#   healthy  exit 0 when the install is a healthy HA install (keep_healthy)
#   hostcare-begin / hostcare-end  plan 05 Task 7's host-care scenarios:
#            before (every VM's `before` snapshot, then e2e-hostcare-vm.sh
#            ha freeze) and after (ha putback + compare before final; also
#            the job's always() step, a no-op when nothing froze); keep-save
#            refuses after a run that selected or ran one
#
# Harness-only patches of the copy on vm1 (never of this checkout, never
# shipped): config.sh takes E2E_HA_VM_ACME_CA as the ACME CA (Pebble; the
# product knows only Let's Encrypt); node.sh gives the fake DNS provider a
# probe egress host (github.com: real providers have their API host there,
# and without one nodeadm pushes no probe targets); the front door's
# template gets Pebble's TLS CA (LEGO_CA_CERTIFICATES) and the fake zone on
# vm1 (DOMAINS_FAKEDNS_REMOTE: its records outlive a front-door restart).
# Each patch is checked to have matched (fail closed).
#
# Secrets never reach argv or the log: the join codes, the S3 credentials
# and the Pebble key go through 0600 files and stdin.
set -euo pipefail
cd "$(dirname "$0")/../.."
D="${E2E_HA_VM_DIR:-${RUNNER_TEMP:-/tmp}/ha-vm}"
# CloudNativePG's PostgreSQL 18 (kube-images.json's 19's flavour): the install's
# starting point for ha_vm_db_upgrade (the same pin as e2e-ha-k3d-phases.sh).
E2E_HA_VM_PG_OLD="ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie@sha256:13f5dc1b42c5d96233724be976740df031136ca013f98a56a2877a62b362b453"
ART="${E2E_ARTIFACTS:-e2e-artifacts}"
# E2E_HA_VM_HC: tests/test_ha_vm_keep.sh's fake only.
HC_VM="${E2E_HA_VM_HC:-.github/ci/e2e-hostcare-vm.sh}"
PEBBLE_IMG="${PEBBLE_IMG:-ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef}"
RCLONE_IMG="docker.io/rclone/rclone:1.71.2@sha256:3103526c506266a9ecdf064efe99bf3677d92ef6407af124d8c56b4f49cbaa51"
# Pebble's certificates: 30 days (the front door's RenewBefore) + 12 min,
# so the front door renews each one about 12 minutes after it was issued
# (the renewal-across-a-leader-move check waits for that).
PEBBLE_VALIDITY=$(( 30 * 86400 + 720 ))
fail() { echo "FAIL: $*" >&2; exit 1; }
redact() { sed -E 's#(https?://[^ ]*/invite/)[A-Za-z0-9_-]+#\1<redacted>#g; s#pcj[0-9]\.[A-Za-z0-9_-]{16,}#<join code>#g'; }
inv() { jq -er "$1" "$D/inventory.json"; }
vms() { inv '.vms[].vm'; }
field() { inv ".vms[] | select(.vm == \"$1\") | .$2"; }
role_vms() { inv ".vms[] | select(.role == \"$1\") | .vm"; }
domain() { inv .domain; }
# vm <vm> <command> — a command on a VM (its stdin passed through).
vm() { local h="$1"; shift; ssh -F "$D/ssh_config" "$h" "$@"; }
# vmq — the same without the connection multiplexer (a node that rebooted).
vmq() { local h="$1"; shift; ssh -F "$D/ssh_config" -o ControlMaster=no -o ControlPath=none "$h" "$@"; }
# shellcheck disable=SC2088  # the remote shell expands ~
pc() { vm vm1 "~/e2e-ha/pc $*"; }
# K — kubectl on vm1; an API server that is (re)starting (k3s answers
# "apiserver not ready", or the connection is refused) is waited for on
# /readyz and the call retried, for at most 3 min (VM run 4: needrestart
# from unattended-upgrades restarted k3s 5 s after init). Any other error
# fails at once.
K() {
  local out rc i
  for i in $(seq 1 36); do
    rc=0; out="$(vm vm1 "sudo k3s kubectl $*" 2>&1)" || rc=$?
    if [ "$rc" = 0 ]; then printf '%s\n' "$out"; return 0; fi
    case "$out" in
      *"apiserver not ready"*|*"connection refused"*|*"ServiceUnavailable"*|*"the server is currently unable"*|*"TLS handshake timeout"*) ;;
      *) printf '%s\n' "$out" >&2; return "$rc" ;;
    esac
    [ "$i" = 1 ] && echo "  (the API server isn't ready: waiting on /readyz, then retrying)" >&2
    vm vm1 'for j in $(seq 1 10); do sudo k3s kubectl get --raw /readyz >/dev/null 2>&1 && exit 0; sleep 2; done; exit 0' || true
    sleep 3
  done
  printf '%s\n' "$out" >&2
  return "$rc"
}
# pick <vm>… — SEL: the named VMs (each in the inventory, none twice), or
# every inventory VM when none is named (the HA job; the host-care job
# names vm1 vm2, so vm3 / vm4 are never touched).
pick() {
  local all h
  all="$(vms)" || fail "can't read the inventory's VMs"
  SEL=()
  if [ $# = 0 ]; then
    while IFS= read -r h; do SEL+=("$h"); done <<<"$all"
    return 0
  fi
  for h in "$@"; do
    grep -qxF -- "$h" <<<"$all" || { echo "FAIL: $h isn't in the inventory" >&2; exit 2; }
    case " ${SEL[*]} " in *" $h "*) echo "FAIL: $h is named twice" >&2; exit 2 ;; esac
    SEL+=("$h")
  done
}
picked() { case " ${SEL[*]} " in *" $1 "*) return 0 ;; esac; return 1; }
each() { # each <fn> <vm>…: fn on every VM in parallel, every failure named
  local fn="$1" pids=() names=() rc=0 i; shift
  for h in "$@"; do "$fn" "$h" > "$D/log-$fn-$h" 2>&1 & pids+=($!); names+=("$h"); done
  for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then rc=1; echo "::group::$fn ${names[$i]}: failed"; redact < "$D/log-$fn-${names[$i]}" | tail -40; echo "::endgroup::"; fi
  done
  return $rc
}

# tools — what the runner needs (the builder's job image has no SSH
# client): openssh-client and jq from apt, kubectl at e2e-ha-k3d's pin
# (sha256-checked; the drills reach the API through an SSH tunnel).
KUBECTL_VERSION=v1.37.2
KUBECTL_SHA256_AMD64=c04487523e7aa7d1493f7808174c899db93d7a9cf57531420cd76b9bd415f8f4
HELM_VERSION=v4.3.1
HELM_SHA256_AMD64=0403a88ae20913d11b10a2467b50087721fea7581736da6b9d3992f5357fe54b
tools() {
  local missing="" t
  for t in ssh:openssh-client jq:jq openssl:openssl curl:curl; do command -v "${t%%:*}" >/dev/null 2>&1 || missing="$missing ${t#*:}"; done
  if [ -n "$missing" ]; then
    sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing >/dev/null || fail "couldn't install$missing"
  fi
  if ! { command -v kubectl >/dev/null 2>&1 && kubectl version --client 2>/dev/null | grep -- "$KUBECTL_VERSION" >/dev/null; }; then
    [ "$(uname -m)" = x86_64 ] || fail "no pinned kubectl for $(uname -m)"
    local tmp; tmp="$(mktemp -d)"
    curl -fsSL --retry 3 -o "$tmp/kubectl" "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl"
    echo "$KUBECTL_SHA256_AMD64  $tmp/kubectl" | sha256sum -c --quiet - || fail "kubectl doesn't match its pinned sha256"
    sudo /usr/bin/install -m 0755 "$tmp/kubectl" /usr/local/bin/kubectl
    rm -rf "$tmp"
  fi
  for t in ssh ssh-keygen jq openssl curl kubectl docker git python3; do command -v "$t" >/dev/null 2>&1 || fail "$t is missing on the runner"; done
  echo "PASS: the runner's tools (ssh, jq, openssl, curl, kubectl $KUBECTL_VERSION, docker, git, python3)"
}

access() {
  : "${E2E_HA_VM_INVENTORY:?the VM inventory (secret E2E_HA_VM_INVENTORY)}" "${E2E_HA_VM_SSH_KEY:?the VM SSH key (secret E2E_HA_VM_SSH_KEY)}" \
    "${E2E_HA_VM_KNOWN_HOSTS:?the VM host keys (secret E2E_HA_VM_KNOWN_HOSTS)}"
  (umask 077 && mkdir -p "$D" && printf '%s\n' "$E2E_HA_VM_INVENTORY" > "$D/inventory.json" \
    && printf '%s\n' "$E2E_HA_VM_SSH_KEY" > "$D/id" && printf '%s\n' "$E2E_HA_VM_KNOWN_HOSTS" > "$D/known_hosts")
  chmod 700 "$D"
  jq -e '(.vms | length) == 4 and ([.vms[].vm] | sort) == ["vm1","vm2","vm3","vm4"] and (.domain | test("^[a-z0-9.-]+$"))
    and ([.vms[] | select(.role == "first")] | length) == 1 and ([.vms[] | select(.role == "agent")] | length) == 1
    and (.lan_cidr | test("^[0-9.]+/[0-9]+$"))' "$D/inventory.json" >/dev/null || fail "the inventory isn't the four D9 VMs (vm1 first, vm2/vm3 servers, vm4 the agent)"
  local ip
  for ip in $(inv '.vms[] | .public, .private'); do
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "an inventory address isn't IPv4"
    echo "::add-mask::$ip"
  done
  # The domain, the LAN range and the SSH user too (final review minor):
  # init's and the drills' output names them.
  local v
  for v in "$(inv .domain)" "$(inv .lan_cidr)" "$(inv .user)"; do
    [ -n "$v" ] && echo "::add-mask::$v"
  done
  {
    printf 'Host vm1 vm2 vm3 vm4\n  User %s\n  IdentityFile %s/id\n  IdentitiesOnly yes\n  UserKnownHostsFile %s/known_hosts\n' "$(inv .user)" "$D" "$D"
    printf '  StrictHostKeyChecking yes\n  ConnectTimeout 15\n  ServerAliveInterval 5\n  ServerAliveCountMax 3\n  BatchMode yes\n  LogLevel ERROR\n'
    printf '  ControlMaster auto\n  ControlPath %s/cm-%%h\n  ControlPersist 20m\n' "$D"
    for h in $(vms); do printf 'Host %s\n  HostName %s\n' "$h" "$(field "$h" public)"; done
  } > "$D/ssh_config"
  for h in $(vms); do
    vm "$h" true || fail "$h doesn't answer over SSH (its host key pinned)"
  done
  # No run on a VM a host-care run left changed. With vm_base=golden the
  # restore (after this step) replaces the root volume, the marker with it:
  # only a warning here, and reset_one refuses a VM still marked.
  local dirty=0
  for h in $(vms); do
    hostcare_dirty "$h" || continue
    if [ "${E2E_HA_VM_BASE:-}" = golden ]; then
      echo "::warning::$h was changed by a host-care run that couldn't put it back: the golden restore replaces its root volume"
    else
      echo "FAIL: $h $DIRTY_WHY" >&2; dirty=1
    fi
  done
  [ "$dirty" = 0 ] || exit 1
  echo "PASS: the four VMs answer over SSH"
}

# reboot_vm <vm> — a reboot, and the node back over SSH with a new boot id.
reboot_vm() {
  local b0 b="" i
  b0="$(vmq "$1" cat /proc/sys/kernel/random/boot_id)"
  vmq "$1" 'sudo systemd-run --on-active=2 systemctl reboot >/dev/null' || true
  ssh -F "$D/ssh_config" -O exit "$1" >/dev/null 2>&1 || true
  sleep 20
  for i in $(seq 1 60); do
    b="$(vmq "$1" cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    [ -n "$b" ] && [ "$b" != "$b0" ] && return 0
    sleep 5
  done
  fail "$1 didn't come back from its reboot"
}

# The marker a host-care run leaves on a VM it couldn't put back (written
# by that run's put-back only; hostcare-prior-check.sh compares). It lives
# outside /var/lib/e2e-ha, so a reset never removes it. A golden restore
# replaces the root volume, and so removes it by construction.
DIRTY_WHY="was changed by a host-care run that couldn't put it back: run e2e-ha-vm with vm_base=golden or reset it by hand"

# hostcare_dirty <vm> — 0 when the VM has the marker, 1 when it hasn't; no
# answer fails.
hostcare_dirty() {
  local a
  a="$(vmq "$1" 'sudo sh -c "if [ -e /var/lib/e2e-hostcare-dirty ] || [ -L /var/lib/e2e-hostcare-dirty ]; then echo dirty; else echo clean; fi"' </dev/null)" || a=""
  case "$a" in
    dirty) return 0 ;;
    clean) return 1 ;;
    *) fail "$1: can't check for the host-care marker" ;;
  esac
}

# hostcare_off <vm> — host care put back before a reset touches anything.
# With prior.json: `hostcare disable` (the exact restore), then the files it
# leaves to its carrier (§21.14; the CLI's `host disable` step 6). Then any
# host-care path still there fails the reset: the rest of the reset would
# delete it, and hide a broken restore.
hostcare_off() {
  local a left
  a="$(vmq "$1" 'sudo sh -c "if [ -e /var/lib/portcullis-hostcare/prior.json ] || [ -L /var/lib/portcullis-hostcare/prior.json ]; then echo present; else echo absent; fi"' </dev/null)" || a=""
  case "$a" in
    present)
      echo "$1: host care: prior.json is there: hostcare disable"
      # R58: a running host-care run is never stopped (its package step
      # would get the SIGTERM): the timer and request path stopped, the
      # services waited for (10 min at most), then hostcare disable, in one
      # root body. Still busy (exit 1) or a failed disable (exit 3): the
      # timer and path started again as they were, nothing reset.
      local drc=0
      vmq "$1" "sudo sh -s $1" <<'EOF' || drc=$?
set -eu
h="$1"
st() { systemctl show --property=ActiveState --value "$1" </dev/null 2>/dev/null || true; }
idle() {
  for s in portcullis-host.service portcullis-host-boot.service; do
    case "$(st "$s")" in inactive|failed) ;; *) return 1 ;; esac
  done
}
was=""
for u in portcullis-host.timer portcullis-host-request.path; do
  case "$(st "$u")" in active|activating|reloading) was="$was $u" ;; esac
done
systemctl stop portcullis-host.timer portcullis-host-request.path </dev/null >/dev/null 2>&1 || true
n=0
while ! idle && [ "$n" -lt 60 ]; do n=$((n + 1)); sleep 10; done
if ! idle; then
  [ -z "$was" ] || systemctl start $was </dev/null || true
  echo "$h: host care: a host-care run is still going after 10 min: never stopped mid-run" >&2
  exit 1
fi
if ! /usr/local/lib/portcullis/hostcare disable </dev/null; then
  [ -z "$was" ] || systemctl start $was </dev/null || echo "$h: host care: couldn't start$was again" >&2
  exit 3
fi
EOF
      case "$drc" in
        0) ;;
        3) fail "$1: hostcare disable failed: nothing was reset (fix what it says above, or restore the golden set)" ;;
        *) fail "$1: a host-care run is still going (or its state is unreadable): nothing was reset; wait for it and reset again" ;;
      esac
      vmq "$1" "sudo sh -s $1" <<'EOF' || fail "$1: the host-care units, config or binary couldn't be removed: nothing was reset"
set -eu
say() { echo "$h: host care: removed $1"; }
h="$1"
gone=0
for u in portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service; do
  f="/etc/systemd/system/$u"
  [ -e "$f" ] || [ -L "$f" ] || continue
  # Nothing is stopped here (R58): the timer and path are, the services idle.
  systemctl disable "$u" </dev/null
  systemctl disable --runtime "$u" </dev/null
  rm -f -- "$f"; say "$f"; gone=1
done
[ "$gone" = 0 ] || systemctl daemon-reload </dev/null
f=/etc/portcullis-hostcare/config.json
if [ -e "$f" ] || [ -L "$f" ]; then rm -f -- "$f"; say "$f"; fi
d=/etc/portcullis-hostcare
if [ -d "$d" ] && [ ! -L "$d" ] && rmdir -- "$d"; then say "$d"; fi
f=/usr/local/lib/portcullis/hostcare
if [ -e "$f" ] || [ -L "$f" ]; then rm -f -- "$f"; say "$f"; fi
d=/usr/local/lib/portcullis
if [ -d "$d" ] && [ ! -L "$d" ] && rmdir -- "$d" 2>/dev/null; then say "$d"; fi
EOF
      ;;
    absent) ;;
    *) fail "$1: can't check for host care's prior.json" ;;
  esac
  left="$(vmq "$1" 'sudo sh -s' <<'EOF'
set -eu
home=$(getent passwd "${SUDO_USER:-ubuntu}" | cut -d: -f6)
[ -n "$home" ]
for p in /etc/portcullis-hostcare /var/lib/portcullis-hostcare /usr/local/lib/portcullis/hostcare \
         /etc/apt/apt.conf.d/52portcullis-hostcare /etc/needrestart/conf.d/50-portcullis-hostcare.conf \
         "$home/portcullis/hostcare-data"; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo "$p"; fi
done
find /etc/systemd/system -name 'portcullis-host*'
echo end-of-hostcare-check
EOF
  )" || left=""
  [ "${left##*$'\n'}" = end-of-hostcare-check ] || fail "$1: can't check for host-care leftovers"
  left="${left%end-of-hostcare-check}"
  [ -z "$left" ] || fail "$1: host care is still there, nothing was deleted: ${left//$'\n'/ }"
}

reset_one() {
  ! hostcare_dirty "$1" || fail "$1 $DIRTY_WHY"
  hostcare_off "$1"
  # Then a boot with nothing started that arms the watchdog: Self Node
  # Remediation pets softdog, and killing k3s under it reboots the node
  # in the middle of the uninstall (seen). k3s, its agent and the
  # nodeagent are disabled, then the node reboots; only then the uninstall.
  vmq "$1" 'sudo systemctl disable k3s.service k3s-agent.service portcullis-nodeagent.service >/dev/null 2>&1; true'
  if vmq "$1" 'systemctl list-unit-files k3s.service k3s-agent.service 2>/dev/null | grep -q -E "^k3s"'; then reboot_vm "$1"; fi
  vmq "$1" 'sudo bash -s' <<'EOF'
set -u
systemctl disable --now portcullis-kube-check.timer portcullis-kube-params.timer portcullis-nodeagent.service >/dev/null 2>&1
[ -x /usr/local/bin/k3s-uninstall.sh ] && /usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1
[ -x /usr/local/bin/k3s-agent-uninstall.sh ] && /usr/local/bin/k3s-agent-uninstall.sh >/dev/null 2>&1
systemctl disable --now wg-quick@pcmesh >/dev/null 2>&1
ip link del pcmesh 2>/dev/null; ip link del flannel-wg 2>/dev/null
rm -f /etc/systemd/system/portcullis-* /etc/wireguard/pcmesh.conf /etc/wireguard/pcmesh.key
rm -rf /etc/systemd/system/k3s.service.d /etc/systemd/system/k3s-agent.service.d /etc/systemd/system/k3s*.env \
  /usr/local/lib/portcullis /var/lib/portcullis /etc/rancher /var/lib/rancher /var/lib/kubelet
# The harness's own state (the test disk, its faults, a dark flag).
systemctl disable --now e2e-ha-disk.service e2e-ha-net.service e2e-ha-softdog.service >/dev/null 2>&1
umount -l /var/lib/longhorn 2>/dev/null; dmsetup remove -f e2e-lh 2>/dev/null
for l in $(losetup -j /var/lib/e2e-ha/longhorn.img 2>/dev/null | cut -d: -f1); do losetup -d "$l"; done
rm -rf /var/lib/e2e-ha /var/lib/longhorn /etc/e2e-ha /usr/local/sbin/e2e-ha-host /usr/local/sbin/k3s \
  /etc/systemd/system/e2e-ha-*.service /etc/systemd/system/*.service.d/90-e2e-ha-dark.conf
iptables -w -t raw -S 2>/dev/null | grep -q E2EHA && { iptables -w -t raw -D PREROUTING -j E2EHA; iptables -w -t raw -D OUTPUT -j E2EHA; iptables -w -t raw -F E2EHA; iptables -w -t raw -X E2EHA; } 2>/dev/null
# vm1's fixtures and checkout; the earlier hand-built harness (vmr*).
if command -v docker >/dev/null 2>&1; then docker rm -f e2e-pebble e2e-s3 e2e-fakezone >/dev/null 2>&1; fi
home=$(getent passwd "${SUDO_USER:-ubuntu}" | cut -d: -f6)
for p in "$home"/vmr-*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
rm -rf "$home/portcullis" "$home/e2e-ha" "$home"/vmr* /var/tmp/e2e-imp.*
sed -i '/# e2e-ha-vm$/d; /ha\.portcullis\.test/d' /etc/hosts
rm -f /usr/local/share/ca-certificates/e2e-ha-*.crt /usr/local/share/ca-certificates/vmr-*.crt /etc/modules-load.d/vmr-ha.conf
update-ca-certificates --fresh >/dev/null 2>&1
systemctl daemon-reload
EOF
  reboot_vm "$1"
  vmq "$1" 'test ! -e /usr/local/bin/k3s && ! ip link show pcmesh >/dev/null 2>&1 && ! systemctl list-unit-files | grep -q -E "^(k3s|portcullis)"' \
    || fail "$1: k3s or Portcullis is still there after the reset"
  echo "$1: reset (boot $(vmq "$1" cat /proc/sys/kernel/random/boot_id))"
}

# reset [vm…] — the named VMs (default: every inventory VM).
reset() {
  pick "$@"
  each reset_one "${SEL[@]}"
  # What was done to host care, in the job log (each VM's log is shown only
  # when it fails).
  local h
  for h in "${SEL[@]}"; do grep -F "$h: host care:" "$D/log-reset_one-$h" || true; done
  echo "PASS: the VMs reset and rebooted: ${SEL[*]}"
}

prep_one() {
  local h="$1" pk="jq git wireguard-tools open-iscsi nfs-common curl iptables dmsetup e2fsprogs"
  # docker-compose-v2: e2e-hostcare-vm's ./portcullis init --runtime docker
  # on vm1 (docker compose; Ubuntu's docker.io has no compose plugin).
  [ "$h" != vm1 ] || pk="$pk docker.io docker-buildx docker-compose-v2 python3"
  local tools=""
  # The servers run helm / kubectl (init on vm1, the joins): fresh VMs have
  # neither (the 2026-12-04 rebuild); the pins of e2e-k3s-install.sh.
  [ "$(field "$h" role)" = agent ] || tools="$HELM_VERSION:$HELM_SHA256_AMD64:$KUBECTL_VERSION:$KUBECTL_SHA256_AMD64"
  # shellcheck disable=SC2029  # the package list, $h and the pins are expanded here
  vm "$h" "sudo E2E_TOOLS='$tools' bash -s $h $pk" <<'EOF'
set -euo pipefail
h="$1"; shift
export DEBIAN_FRONTEND=noninteractive
# Not SSM-managed: the account's SSM Patch Manager association
# (AWS-RunPatchBaseline Install, every managed instance, weekly and on a
# new instance at once) reboots an instance when a patch needs it (it did
# so to two EC2 CI runners minutes after launch, 2026-12-10; most likely
# vm4's reboot 3 min after prep on 2026-12-08 too), and the account's
# association attaches an instance profile to managed instances. The
# agent off for good on these harness-owned VMs (a patch running now with
# it); the VMs are reached over SSH only.
snap stop --disable amazon-ssm-agent >/dev/null 2>&1 || true
pkill -f /snap/amazon-ssm-agent/ >/dev/null 2>&1 || true
# No package upgrades during the run (VM run 4: unattended-upgrades'
# needrestart restarted k3s 5 s after init): the timers off for good on
# these harness-owned VMs, and a run already going is waited for (never
# killed mid-dpkg), at most 15 min.
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
systemctl disable unattended-upgrades.service >/dev/null 2>&1 || true
for _ in $(seq 1 90); do
  busy=""
  for u in apt-daily.service apt-daily-upgrade.service; do systemctl is-active --quiet "$u" && busy=1; done
  pgrep -f "/usr/bin/unattended-upgrade" >/dev/null 2>&1 && busy=1
  [ -n "$busy" ] || break
  sleep 10
done
# A fresh EC2 instance's first unattended-upgrades run schedules a reboot
# when it is done (seen 2026-12-08: vm4 rebooted 3 min after prep, so the
# softdog prep had loaded was gone): no automatic reboot, and one already
# scheduled is cancelled.
printf 'Unattended-Upgrade::Automatic-Reboot "false";\n' > /etc/apt/apt.conf.d/99-e2e-ha-no-reboot
shutdown -c >/dev/null 2>&1 || true
missing=""
for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then apt-get -o DPkg::Lock::Timeout=600 update -qq; apt-get -o DPkg::Lock::Timeout=600 install -y -qq $missing >/dev/null; fi
[ "$h" != vm1 ] || usermod -aG docker "${SUDO_USER:-ubuntu}"
if [ -n "$E2E_TOOLS" ]; then
  IFS=: read -r hv hs kv ks <<< "$E2E_TOOLS"
  [ "$(uname -m)" = x86_64 ] || { echo "no pinned helm / kubectl for $(uname -m)" >&2; exit 1; }
  t="$(mktemp -d)"
  if ! helm version --short 2>/dev/null | grep -q "^$hv"; then
    curl -fsSL --retry 3 -o "$t/helm.tgz" "https://get.helm.sh/helm-$hv-linux-amd64.tar.gz"
    echo "$hs  $t/helm.tgz" | sha256sum -c --quiet -
    tar -xzf "$t/helm.tgz" -C "$t" --strip-components=1 linux-amd64/helm && install -m 0755 "$t/helm" /usr/local/bin/helm
  fi
  if ! kubectl version --client 2>/dev/null | grep -q "$kv"; then
    curl -fsSL --retry 3 -o "$t/kubectl" "https://dl.k8s.io/release/$kv/bin/linux/amd64/kubectl"
    echo "$ks  $t/kubectl" | sha256sum -c --quiet -
    install -m 0755 "$t/kubectl" /usr/local/bin/kubectl
  fi
  rm -rf "$t"
fi
printf 'iscsi_tcp\ndm_mod\n' > /etc/modules-load.d/e2e-ha.conf
# softdog at boot is the product's (portcullis-watchdog.service, written by
# init and the nodeagent's install: HA follow-ups 7); prep loads it once so
# the pre-install checks see a watchdog, and keeps no boot unit of its own
# (the drills' reboots then prove the product's).
rm -f /etc/systemd/system/e2e-ha-softdog.service; systemctl daemon-reload
# The host keys are pinned (E2E_HA_VM_KNOWN_HOSTS): cloud-init never
# deletes or regenerates them, even on a boot it takes for a new instance.
printf 'ssh_deletekeys: false\n' > /etc/cloud/cloud.cfg.d/99-e2e-ha-keep-host-keys.cfg
modprobe softdog; modprobe iscsi_tcp; modprobe dm_mod
systemctl enable --now iscsid >/dev/null 2>&1 || true
if [ -e /etc/multipath.conf ] && ! grep -q '^blacklist' /etc/multipath.conf; then
  printf 'blacklist {\n    devnode "^sd[a-z0-9]+"\n}\n' >> /etc/multipath.conf; systemctl restart multipathd 2>/dev/null || true
fi
EOF
  vm "$h" 'cat > /tmp/e2e-ha-host' < tests/e2e/ha/vm-host.sh
  local disk=""
  [ "$(field "$h" role)" = agent ] || disk=disk
  # shellcheck disable=SC2029
  vm "$h" "sudo bash /tmp/e2e-ha-host install $disk && rm -f /tmp/e2e-ha-host && sudo e2e-ha-host state"
  # The domain's names at vm1 (its private address in the region, its public
  # one from the other region).
  local to
  to="$(field vm1 private)"; [ "$(field "$h" site)" = main ] || to="$(field vm1 public)"
  local d; d="$(domain)"
  for n in "" auth. hub. people. portal. enroll. status. vpn.; do printf '%s %s%s # e2e-ha-vm\n' "$to" "$n" "$d"; done | vm "$h" 'sudo tee -a /etc/hosts >/dev/null'
}

fixtures() {
  # Pebble's TLS CA and its certificate for vm1's private address (made
  # here; the key only into vm1's 0700 dir), the S3 server's credentials
  # (random, a 0600 file read by docker --env-file, never argv).
  local p priv w
  p="$(field vm1 private)"; priv="$p"
  w="$(mktemp -d)"; chmod 700 "$w"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=e2e-ha-vm Pebble TLS CA" \
    -keyout "$w/ca.key" -out "$w/ca.crt" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$p" -keyout "$w/key.pem" -out "$w/csr.pem" 2>/dev/null
  printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$p" > "$w/ext"
  openssl x509 -req -in "$w/csr.pem" -CA "$w/ca.crt" -CAkey "$w/ca.key" -CAcreateserial -days 30 -extfile "$w/ext" -out "$w/cert.pem" 2>/dev/null
  jq -n --argjson v "$PEBBLE_VALIDITY" --arg l "$p:14443" '{pebble: {listenAddress: $l, managementListenAddress: "127.0.0.1:15443",
    certificate: "/p/cert.pem", privateKey: "/p/key.pem", httpPort: 5002, tlsPort: 5001, ocspResponderURL: "",
    externalAccountBindingRequired: false, retryAfter: {authz: 3, order: 5}, keyAlgorithm: "ecdsa",
    profiles: {default: {description: "e2e-ha-vm: renewed 12 min after issue", validityPeriod: $v}}}}' > "$w/pebble.json"
  { printf 'RCLONE_AUTH_KEY=%s,%s\n' "e2e$(openssl rand -hex 8)" "$(openssl rand -hex 24)"; } > "$w/s3.env"
  chmod 600 "$w"/*
  cp "$w/ca.crt" "$D/pebble-tls-ca.crt"
  tar -C "$w" -cf - ca.crt cert.pem key.pem pebble.json s3.env | vm vm1 'umask 077; mkdir -p ~/e2e-ha/pebble ~/e2e-ha/s3/data/e2e-bucket && tar -C ~/e2e-ha/pebble -xf - && mv ~/e2e-ha/pebble/s3.env ~/e2e-ha/s3.env && chmod 755 ~/e2e-ha ~/e2e-ha/pebble && chmod 644 ~/e2e-ha/pebble/*.pem ~/e2e-ha/pebble/*.json ~/e2e-ha/pebble/ca.crt'
  rm -rf "$w"
  # shellcheck disable=SC2029  # the images and addresses are expanded here
  vm vm1 "set -e; docker pull -q '$PEBBLE_IMG' >/dev/null; docker pull -q '$RCLONE_IMG' >/dev/null
    docker rm -f e2e-pebble e2e-s3 >/dev/null 2>&1 || true
    # unless-stopped (Task 33b ruling): SNR may reboot vm1 in a drill (VM run
    # 46508865403); the fixtures come back with it (Pebble and the fake zone
    # keep their state in memory: they come back empty, but answering).
    docker run -d --name e2e-pebble --restart unless-stopped --network host \
      -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -v ~/e2e-ha/pebble:/p:ro '$PEBBLE_IMG' -config /p/pebble.json >/dev/null
    docker run -d --name e2e-s3 --restart unless-stopped --network host --env-file ~/e2e-ha/s3.env -v ~/e2e-ha/s3/data:/data \
      --user \"\$(id -u):\$(id -g)\" '$RCLONE_IMG' serve s3 --addr '$priv:9100' /data >/dev/null
    for i in \$(seq 1 30); do curl -fsk https://127.0.0.1:15443/roots/0 -o ~/e2e-ha/pebble-root.crt 2>/dev/null && break; sleep 1; done
    test -s ~/e2e-ha/pebble-root.crt"
  vm vm1 'cat ~/e2e-ha/pebble-root.crt' > "$D/pebble-root.crt"
  openssl x509 -noout -in "$D/pebble-root.crt" || fail "Pebble's root didn't come"
  # Pebble's issuing root on every host's trust: the CA bundle the CLI
  # builds for forward-auth from the host's store, and every join's `curl
  # https://<domain>/node/join.sh` (the served certificate is Pebble's after
  # ha enable's step 9; production's is a public CA's). VM run 9: only the
  # main hosts had it, so vm4's (edge) rejoin after its removal failed
  # "unable to get local issuer certificate"; its first join had come
  # before step 9, under core's certificate.
  for h in "${SEL[@]}"; do
    vm "$h" 'sudo install -m 0644 /dev/stdin /usr/local/share/ca-certificates/e2e-ha-pebble-root.crt && sudo update-ca-certificates >/dev/null 2>&1' < "$D/pebble-root.crt"
  done
  echo "PASS: Pebble (validity $PEBBLE_VALIDITY s) and the S3 server on vm1"
}

peers_key() {
  # vm1's key for the image copies to its peers (the harness's k3s wrapper
  # there), its known_hosts the pinned host keys under the addresses vm1
  # uses (private in the region, the mesh address for vm4 once it joined).
  local w peers=() h; w="$(mktemp -d)"; chmod 700 "$w"
  for h in "${SEL[@]}"; do [ "$h" = vm1 ] || peers+=("$h"); done
  ssh-keygen -q -t ed25519 -N '' -C e2e-ha-vm-peers -f "$w/peer"
  for h in ${peers[@]+"${peers[@]}"}; do vm "$h" 'umask 077; mkdir -p ~/.ssh; sed -i "/e2e-ha-vm-peers$/d" ~/.ssh/authorized_keys 2>/dev/null; cat >> ~/.ssh/authorized_keys' < "$w/peer.pub"; done
  : > "$w/known_hosts"; : > "$w/ssh_config"
  for h in ${peers[@]+"${peers[@]}"}; do
    local pub addr
    pub="$(field "$h" public)"
    addr="$(field "$h" private)"; [ "$(field "$h" site)" = main ] || addr="10.215.0.4"
    awk -v p="$pub" -v a="$addr" '$1 == p { $1 = a; print }' "$D/known_hosts" >> "$w/known_hosts"
    printf 'Host %s\n  HostName %s\n  User %s\n  IdentityFile /etc/e2e-ha/peer\n  IdentitiesOnly yes\n  UserKnownHostsFile /etc/e2e-ha/known_hosts\n  StrictHostKeyChecking yes\n  BatchMode yes\n  ConnectTimeout 10\n' \
      "$h" "$addr" "$(inv .user)" >> "$w/ssh_config"
  done
  # The k3s wrapper (sudo's secure_path finds /usr/local/sbin first): the
  # CLI's `k3s ctr -n k8s.io images import -` and `images tag` also on every
  # peer in /etc/e2e-ha/peers (the K1 local images on every node; a peer's
  # failure fails the CLI's import, fail closed). Anything else is k3s.
  cat > "$w/k3s" <<'EOF'
#!/bin/bash
# e2e-ha-vm harness (vm1, a test VM only): see .github/ci/e2e-ha-vm-setup.sh peers_key.
set -euo pipefail
real=/usr/local/bin/k3s
if [ "${1:-}" = ctr ] && [ "${2:-}" = -n ] && [ "${3:-}" = k8s.io ] && [ "${4:-}" = images ] && { [ "${5:-}" = import ] || [ "${5:-}" = tag ]; }; then
  tmp=""
  if [ "$5" = import ] && [ "${6:-}" = - ]; then
    tmp="$(mktemp /var/tmp/e2e-imp.XXXXXX)"; trap 'rm -f "$tmp"' EXIT
    cat > "$tmp"; "$real" "$@" < "$tmp"
  else
    "$real" "$@"
  fi
  [ -s /etc/e2e-ha/peers ] || exit 0
  while read -r peer; do
    [ -n "$peer" ] || continue
    if [ -n "$tmp" ]; then
      ssh -F /etc/e2e-ha/ssh_config "$peer" sudo k3s "$(printf '%q ' "$@")" < "$tmp"
    else
      ssh -F /etc/e2e-ha/ssh_config "$peer" sudo k3s "$(printf '%q ' "$@")" < /dev/null
    fi
  done < /etc/e2e-ha/peers
  exit 0
fi
exec "$real" "$@"
EOF
  tar -C "$w" -cf - peer known_hosts ssh_config k3s | vm vm1 'sudo bash -c "umask 077; mkdir -p /etc/e2e-ha && tar -C /etc/e2e-ha -xf - && install -m 0755 /etc/e2e-ha/k3s /usr/local/sbin/k3s && rm /etc/e2e-ha/k3s && : > /etc/e2e-ha/peers"'
  rm -rf "$w"
}

# prep [vm…] — the named VMs (default: every inventory VM); vm1's fixtures
# and its peer key only when vm1 is named, trusted / authorised on the named
# VMs only.
prep() {
  pick "$@"
  each prep_one "${SEL[@]}"
  if picked vm1; then
    # prep_one added vm1's user to the docker group inside the multiplexed
    # connection, whose session keeps its old groups (fresh VMs: "permission
    # denied" on the docker socket): the next call opens a new session.
    ssh -F "$D/ssh_config" -O exit vm1 >/dev/null 2>&1 || true
    fixtures
    peers_key
  fi
  echo "PASS: the VMs prepared (packages, faults, the Longhorn test disk on the servers, vm1's fixtures): ${SEL[*]}"
}

images() {
  local hub="${HUB_SRC:-${RUNNER_TEMP:-/tmp}/portcullis-hub}" i
  if [ ! -f "$hub/Dockerfile.nodeagent" ]; then git clone --quiet --depth=1 https://github.com/porelli/portcullis-hub "$hub"; fi
  echo "nodeagent: built from $hub ($(git -C "$hub" rev-parse --short HEAD 2>/dev/null || echo archive))" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  for i in 1 2 3; do
    docker buildx build --load --provenance=false -f "$hub/Dockerfile.nodeagent" -t portcullis-nodeagent:ci "$hub" && break
    [ "$i" = 3 ] && fail "the nodeagent image didn't build"; sleep 20
  done
  for i in 1 2 3; do
    docker buildx build --load --provenance=false -t portcullis-hostcare:ci hostcare && break
    [ "$i" = 3 ] && fail "the hostcare image didn't build"; sleep 20
  done
  docker buildx build --load --provenance=false --build-context nodeagent=docker-image://portcullis-nodeagent:ci \
    --build-context hostcare=docker-image://portcullis-hostcare:ci -t portcullis-nodeadm:ci nodeadm
  docker buildx build --load --provenance=false -t portcullis-snr:ci kube/ha/fencing/snr-patch
  local imgs=(portcullis-nodeagent:ci portcullis-nodeadm:ci portcullis-snr:ci)
  [ -z "${HUB_LOCAL:-}" ] || imgs+=("${HUB_IMAGE:?}")
  [ -z "${KEYCLOAK_LOCAL:-}" ] || imgs+=("${KEYCLOAK_IMAGE:?}")
  docker save "${imgs[@]}" | gzip -1 > "$D/images.tgz"
  local sum; sum="$(sha256sum "$D/images.tgz" | cut -d' ' -f1)"
  # shellcheck disable=SC2029
  vm vm1 "cat > /tmp/e2e-images.tgz && [ \"\$(sha256sum /tmp/e2e-images.tgz | cut -d' ' -f1)\" = $sum ] && gunzip -c /tmp/e2e-images.tgz | docker load -q && rm /tmp/e2e-images.tgz" < "$D/images.tgz"
  rm -f "$D/images.tgz"
  echo "PASS: ${imgs[*]} in vm1's Docker"
}

# patch <file> <python> — a harness-only edit of the copy on vm1, which
# must change the file (fail closed).
patch_copy() {
  # shellcheck disable=SC2029
  vm vm1 "cd ~/portcullis && python3 - '$1'" <<<"import sys
p = sys.argv[1]; s = open(p).read(); o = s
$2
assert s != o, 'the harness patch of ' + p + ' matched nothing'
open(p, 'w').write(s)"
}

# hub_ready — the Hub and nodeadm rolled out and Ready (an `up` restarts
# the Hub; node add needs it answering).
hub_ready() {
  K -n portcullis rollout status deploy/hub --timeout=600s >/dev/null || fail "the Hub didn't become Ready"
  K -n portcullis-nodeadm rollout status deploy/nodeadm --timeout=600s >/dev/null || fail "nodeadm didn't become Ready"
}

join_node() { # join_node <vm> <node add arguments…>
  local h="$1"; shift
  local id; id="$(field "$h" node)"
  if [ "$(K get node "$id" --no-headers 2>/dev/null | awk '{print $2}')" = Ready ]; then
    echo "$id ($h): already joined and Ready"
  else
  # The code on stdout into a 0600 file here, then onto the node's root
  # 0600 file through stdin (join.sh --code-file); never argv, never logged.
  # A Hub that is still starting answers "isn't running": waited for and
  # tried again (3 times), anything else fails at once.
  local ok=""
  for _ in 1 2 3; do
    hub_ready
    if (umask 077 && pc node add "$id" "$*" > "$D/code-$h" 2> "$D/add-$h.log"); then ok=1; break; fi
    grep -q "isn't running\|not ready\|starting" "$D/add-$h.log" || break
    sleep 20
  done
  [ -n "$ok" ] || { redact < "$D/add-$h.log"; fail "node add $id"; }
  grep -q '^pcj[0-9]\.' "$D/code-$h" || fail "node add $id printed no join code"
  vm "$h" 'sudo install -m 0600 -o root -g root /dev/stdin /root/e2e-join-code' < "$D/code-$h"
  rm -f "$D/code-$h"
  local d; d="$(domain)"
  # shellcheck disable=SC2029
  vm "$h" "curl -fsSL https://$d/node/join.sh -o /tmp/join.sh && sudo sh /tmp/join.sh --code-file /root/e2e-join-code; rc=\$?; sudo rm -f /root/e2e-join-code /tmp/join.sh; exit \$rc" 2>&1 | redact | tail -20
  local i
  for i in $(seq 1 90); do
    # (No jsonpath: its quotes don't survive the remote shell.)
    [ "$(K get node "$id" --no-headers 2>/dev/null | awk '{print $2}')" = Ready ] && break
    [ "$i" = 90 ] && fail "$id isn't Ready 7.5 min after its join"
    sleep 5
  done
  fi
  # Every local image (localhost/portcullis-*) onto the new node, then the
  # wrapper keeps it in step (the peer list). Exported to a file, imported
  # from a file: `ctr images export -` streamed into the peer's import failed
  # there ("failed to ingest index.json: short read") and nothing noticed
  # (VM run 7: nodeadm's and SNR's images never reached vm2 / vm3, and SNR's
  # manager, scheduled there, couldn't pull; earlier runs had it on vm1 by
  # chance). Every ref is then checked on the peer (fail closed).
  vm vm1 "sudo bash -s $h" <<'COPY' || fail "the local images didn't reach $h (see above)"
set -euo pipefail
h="$1"; real=/usr/local/bin/k3s; S=(ssh -F /etc/e2e-ha/ssh_config "$h")
refs="$("$real" ctr -n k8s.io images ls -q | grep -E '^localhost/portcullis-' | sort -u || true)"
if [ -n "$refs" ]; then
  t="$(mktemp /var/tmp/e2e-exp.XXXXXX)"; trap 'rm -f "$t"' EXIT
  # shellcheck disable=SC2086
  "$real" ctr -n k8s.io images export --platform linux/amd64 "$t" $refs
  ok=""
  for i in 1 2 3; do
    if "${S[@]}" 'f=$(mktemp /var/tmp/e2e-imp.XXXXXX); cat > "$f"; sudo k3s ctr -n k8s.io images import "$f" >/dev/null; rc=$?; rm -f "$f"; exit $rc' < "$t"; then ok=1; break; fi
    echo "the image import on $h failed (try $i of 3)" >&2; sleep 10
  done
  [ -n "$ok" ] || exit 1
  have="$("${S[@]}" sudo k3s ctr -n k8s.io images ls -q < /dev/null)"
  missing="$(comm -23 <(printf '%s\n' "$refs") <(printf '%s\n' "$have" | sort -u))"
  [ -z "$missing" ] || { echo "missing on $h after the import: $missing" >&2; exit 1; }
fi
grep -qx "$h" /etc/e2e-ha/peers || echo "$h" >> /etc/e2e-ha/peers
COPY
  # The node's public address (contract gap, see the job's comment): a
  # joined node behind a 1:1 NAT (Lightsail, EC2) reports none, so nodeadm
  # would publish only the first node's; the harness names it, as an admin
  # would.
  local ann
  ann="$(jq -cn --arg l "$(field "$h" private)" --arg p "$(field "$h" public)" '{lan: [$l], public: [$p]}')"
  K annotate node "$id" --overwrite "portcullis.io/addresses='$ann'" >/dev/null
  echo "$id ($h) joined and Ready"
}

# core_trust — core's CA chain (the root and its intermediates, one file
# each: Traefik serves its leaf without the intermediate, so curl on a
# joining node must hold the intermediate too) in every host's trust.
core_trust() {
  vm vm1 'cat ~/portcullis/certs/ca-chain.crt' > "$D/core-root.crt"
  local w; w="$(mktemp -d)"
  awk -v d="$w" '/-----BEGIN CERTIFICATE-----/ { n++ } n { print > (d "/e2e-ha-core-" n ".crt") }' "$D/core-root.crt"
  [ -s "$w/e2e-ha-core-1.crt" ] || fail "core's CA chain is empty"
  for h in $(vms); do
    tar -C "$w" -cf - . | vm "$h" 'sudo rm -f /usr/local/share/ca-certificates/e2e-ha-core-*.crt && sudo tar -C /usr/local/share/ca-certificates -xf - --no-same-owner && sudo update-ca-certificates >/dev/null 2>&1'
  done
  rm -rf "$w"
}

# cli_env — the CLI's environment on vm1 (~/e2e-ha/env, 0600; no secret in
# it) and its wrapper ~/e2e-ha/pc.
cli_env() {
  local d pub priv; d="$(domain)"; pub="$(field vm1 public)"; priv="$(field vm1 private)"
  {
    printf 'HUB_DEV=1\nPORTCULLIS_TESTPROVIDER=1\nPORTCULLIS_NODE_CLASS=cloud\nPORTCULLIS_KUBE_IMAGES=local\n'
    printf 'PORTCULLIS_PUBLIC_IPV4=%s\nPORTCULLIS_DOMAIN=%s\nACME_EMAIL=admin@%s\nE2E_HA_VM_ACME_CA=https://%s:14443/dir\n' "$pub" "$d" "$d" "$priv"
    [ -z "${HUB_LOCAL:-}" ] || printf 'HUB_IMAGE=%s\n' "$HUB_IMAGE"
    [ -z "${KEYCLOAK_LOCAL:-}" ] || printf 'KEYCLOAK_IMAGE=%s\n' "$KEYCLOAK_IMAGE"
  } | vm vm1 'umask 077; mkdir -p ~/e2e-ha && cat > ~/e2e-ha/env && printf "%s\n" "#!/bin/bash" "set -a; . ~/e2e-ha/env; set +a" "cd ~/portcullis && exec ./portcullis \"\$@\"" > ~/e2e-ha/pc && chmod 700 ~/e2e-ha/pc'
}

# harness_patches — the three harness-only patches of the copy on vm1 (see
# the header), each checked to have matched.
harness_patches() {
  local priv; priv="$(field vm1 private)"
  patch_copy scripts/lib/config.sh "s = s.replace('''  # Traefik's DNS-01 provider (lego): hetzner-cloud''', '''  [ -z \"\${E2E_HA_VM_ACME_CA:-}\" ] || ca_server=\"\$E2E_HA_VM_ACME_CA\"  # e2e-ha-vm harness
  # Traefik's DNS-01 provider (lego): hetzner-cloud''', 1)"
  patch_copy scripts/lib/node.sh "s = s.replace('hetzner-cloud=api.hetzner.cloud\"', 'hetzner-cloud=api.hetzner.cloud fake=github.com\"', 1)"
  patch_copy charts/portcullis/templates/frontdoor.yaml "s = s.replace('''    (dict \"name\" \"ACME_CA_SERVER\" \"value\" .Values.acme.caServer)''', '''    (dict \"name\" \"ACME_CA_SERVER\" \"value\" .Values.acme.caServer)
    (dict \"name\" \"LEGO_CA_CERTIFICATES\" \"value\" \"/run/e2e-ha/ca.crt\")
    (dict \"name\" \"DOMAINS_FAKEDNS_REMOTE\" \"value\" \"http://$priv:8054\")''', 1)
s = s.replace('''    (dict \"name\" \"control-tls\" \"mountPath\" \"/run/portcullis/frontdoor-tls\" \"readOnly\" true))''', '''    (dict \"name\" \"control-tls\" \"mountPath\" \"/run/portcullis/frontdoor-tls\" \"readOnly\" true)
    (dict \"name\" \"e2e-ha-pebble\" \"mountPath\" \"/run/e2e-ha\" \"readOnly\" true))''', 1)
s = s.replace('''\"defaultMode\" 288 \"optional\" true)))''', '''\"defaultMode\" 288 \"optional\" true))
    (dict \"name\" \"e2e-ha-pebble\" \"configMap\" (dict \"name\" \"e2e-ha-pebble-ca\")))''', 1)"
  vm vm1 'cd ~/portcullis && grep -c "e2e-ha" charts/portcullis/templates/frontdoor.yaml scripts/lib/config.sh scripts/lib/node.sh'
}

# local_images — nodeadm's and SNR's images (vm1's Docker, from `images`)
# into k3s by digest (every node, the wrapper), their refs in .env.
local_images() {
  vm vm1 'cd ~/portcullis && bash -c "source scripts/lib/common.sh
    n=\$(_kube_local_import portcullis-nodeadm:ci nodeadm) && s=\$(_kube_local_import portcullis-snr:ci snr) || exit 1
    [[ \$n =~ ^localhost/portcullis-nodeadm@sha256:[0-9a-f]{64}\$ && \$s =~ ^localhost/portcullis-snr@sha256:[0-9a-f]{64}\$ ]] || exit 1
    env_set PORTCULLIS_NODEADM_IMAGE \$n; env_set PORTCULLIS_DEV_SNR_IMAGE \$s"'
}

install() {
  local d priv; d="$(domain)"; priv="$(field vm1 private)"
  git archive --format=tar HEAD | vm vm1 'rm -rf ~/portcullis && mkdir ~/portcullis && tar -C ~/portcullis -xf -'
  # Core's PostgreSQL major upgrade drill (e2e_ha_vm.py ha_vm_db_upgrade):
  # the install starts on CloudNativePG's PostgreSQL 18 (the previous core
  # version's kube-images.json); the drill puts this checkout's file back.
  vm vm1 "cd ~/portcullis && jq --arg p '$E2E_HA_VM_PG_OLD' '.images.postgres = \$p' charts/portcullis/kube-images.json > /tmp/kube-images.json.pgold && mv /tmp/kube-images.json.pgold charts/portcullis/kube-images.json"
  cli_env
  harness_patches
  # init: k3s and pcmesh first (--env-only), then nodeadm's and SNR's
  # images by digest, then the whole init.
  pc init --env-only --runtime kubernetes --non-interactive --domain "$d" --email "admin@$d" --dns-provider none --no-config-repo 2>&1 | redact | tail -20
  vm vm1 'cd ~/portcullis && bash -c "source scripts/lib/common.sh
    env_set DNS_PROVIDER fake; env_set FAKE_API_TOKEN e2e-ha-vm-fake-token-0123456789; env_set DNS_CAA false; env_set DNS_CAA_ISSUER pebble.letsencrypt.org
    env_set PORTCULLIS_KUBE_IMAGES local; env_set PORTCULLIS_TESTPROVIDER 1"'
  local_images
  vm vm1 'cd ~/portcullis && printf "tls:\n  certificates:\n    - certFile: /certs/server.crt\n      keyFile: /certs/server.key\n" > traefik/dynamic/ci-certs.yml'
  local t0; t0=$(date +%s)
  pc init --runtime kubernetes --non-interactive --no-config-repo 2>&1 | redact | tail -30
  echo "init: $(( $(date +%s) - t0 )) s" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  # Core's root on every host (join.sh fetches from https://<d>), the
  # front door's Pebble CA, its egress to vm1's Pebble and fake zone.
  core_trust

  # shellcheck disable=SC2029
  vm vm1 "docker rm -f e2e-fakezone >/dev/null 2>&1; docker run -d --name e2e-fakezone --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges \
    --network host -e DOMAINS_FAKEDNS_API_ADDR='$priv:8054' --entrypoint domains portcullis-domains:kube-local fakezone >/dev/null"
  K -n portcullis create configmap e2e-ha-pebble-ca --from-file=ca.crt=/dev/stdin < "$D/pebble-tls-ca.crt" >/dev/null
  jq -n --arg ip "$priv/32" '{apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "e2e-ha-frontdoor-fixtures", namespace: "portcullis"},
    spec: {podSelector: {matchLabels: {"portcullis.io/component": "frontdoor"}}, policyTypes: ["Egress"],
      egress: [{to: [{ipBlock: {cidr: $ip}}], ports: [{protocol: "TCP", port: 14443}, {protocol: "TCP", port: 8054}]}]}}' | K apply -f - >/dev/null
  vm vm1 'cat ~/e2e-ha/s3.env' | sed -E 's/^RCLONE_AUTH_KEY=([^,]*),(.*)$/AWS_ACCESS_KEY_ID=\1\nAWS_SECRET_ACCESS_KEY=\2/' \
    | pc backup destination set "http://$priv:9100/e2e-bucket/portcullis" > "$D/dest.log" 2>&1 || { tail -5 "$D/dest.log"; fail "backup destination set"; }
  tail -3 "$D/dest.log"
  echo "PASS: init on vm1"
}

cluster() {
  local d priv; d="$(domain)"; priv="$(field vm1 private)"
  : "$d" "$priv"
  core_trust
  # The joins.
  local t0; t0=$(date +%s)
  for h in $(role_vms server); do join_node "$h" --role server --class cloud --site main; done
  join_node vm4 --role agent --class cloud --site "$(field vm4 site)" --public-endpoint "$(field vm4 public):51830"
  echo "joins: $(( $(date +%s) - t0 )) s" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  # The switch's served pair (_ha_cert_ok: <d> and *.<d>), from core's CA,
  # named in traefik/dynamic (as e2e-ha-k3d; the root token on the vault
  # pod's stdin, the key into a 0600 file on vm1).
  vm vm1 'cd ~/portcullis && set -e; jq -r .root_token secrets/vault-init.json | sudo k3s kubectl -n portcullis exec -i pod/vault-0 -c vault -- sh -c "IFS= read -r t; VAULT_TOKEN=\"\$t\" VAULT_ADDR=http://127.0.0.1:8200 exec vault write -format=json pki_int/issue/server-cert common_name=\"\$1\" alt_names=\"*.\$1\" ttl=2160h" _ "$(. ~/e2e-ha/env; echo "$PORTCULLIS_DOMAIN")" > /tmp/e2e-main.json
    (umask 077 && jq -r ".data.certificate, .data.issuing_ca" /tmp/e2e-main.json > certs/ha-main.crt && jq -r .data.private_key /tmp/e2e-main.json > certs/ha-main.key); rm -f /tmp/e2e-main.json
    printf "tls:\n  certificates:\n    - certFile: /certs/ha-main.crt\n      keyFile: /certs/ha-main.key\n" > traefik/dynamic/ci-ha-main.yml'
  # The backup destination reaches the Hub (HUB_BACKUP_DESTINATION, the
  # checklist's backup_destination) only through an up; then the Hub Ready.
  pc up 2>&1 | redact | tail -5
  hub_ready
  t0=$(date +%s)
  local rc=0 try wait_s at
  : > "$D/ha-enable.log"
  # ha enable is resumable, and step 9's fail-safe CAA switch refuses when
  # it can't yet judge the public CAA (a settle point not reached, or a
  # check that didn't come out clean), saying "run ./portcullis ha enable
  # again [at <time>]": followed as the product says (VM run 5: refused at
  # step 9, the same command a minute later ordered and finished). Up to 3
  # runs, waiting until the time given (at most 20 min) or 60 s; any other
  # failure stops at once.
  for try in 1 2 3; do
    rc=0
    pc ha enable --yes 2>&1 | redact | tee -a "$D/ha-enable.log" | tail -60 || rc=$?
    [ "$rc" != 0 ] || break
    [ "$try" != 3 ] || break
    tail -40 "$D/ha-enable.log" | grep "step 9 of 10" >/dev/null && tail -12 "$D/ha-enable.log" | grep -E "run \./portcullis ha enable again|run it again" >/dev/null || break
    wait_s=60
    at="$(tail -12 "$D/ha-enable.log" | grep -o -E "(after|at|until) [0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}(:[0-9]{2})?( UTC|Z)?" | tail -1 | sed -E 's/^(after|at|until) //' || true)"
    if [ -n "$at" ] && t_at="$(date -u -d "${at% UTC}" +%s 2>/dev/null)"; then
      wait_s=$(( t_at - $(date +%s) + 5 )); [ "$wait_s" -ge 5 ] || wait_s=5; [ "$wait_s" -le 1200 ] || wait_s=1200
    fi
    echo "ha enable: step 9 asked to run it again (try $try): waiting ${wait_s} s, then again" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    sleep "$wait_s"
  done
  echo "ha enable: $(( $(date +%s) - t0 )) s (exit $rc, $try run(s))" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  mkdir -p "$ART"; cp "$D/ha-enable.log" "$ART/ha-enable.log"
  # The real-install carry (d1f38b3: a pod on a node-bound volume is
  # unplaceable off its node): step 10's N−1 as ha status reports it.
  pc ha status 2>&1 | redact | tee "$ART/ha-status-after-enable.txt" | grep -i -E "n.1|yellow|red|green|ha enable" | head -20 || true
  pc ha status --json > "$ART/ha-status-after-enable.json" 2>/dev/null || true
  [ "$rc" = 0 ] || fail "ha enable failed (exit $rc): its last lines above, the N−1 result in $ART/ha-status-after-enable.txt"
  # The harness's own pairs out of traefik/dynamic (the pre-HA server
  # certificate and the switch's <d> / *.<d> pair): in HA the front door's
  # certificate is the only one for the main domain, and a file pair for the
  # same names competes with it (seen: node-1 serving the switch's pair by
  # SNI after step 9). A real install has none (step 9 deletes Traefik's
  # ACME storage); then an up so every Traefik replica reloads.
  vm vm1 'rm -f ~/portcullis/traefik/dynamic/ci-certs.yml ~/portcullis/traefik/dynamic/ci-ha-main.yml'
  pc up 2>&1 | redact | tail -3
  hub_ready
  echo "PASS: installed: init on vm1, $(role_vms server | xargs) servers, vm4 at $(field vm4 site), HA on"
}

# ── keep=true: the HA iteration mode (ci.yml input `keep`; CLAUDE.md "HA
# iteration mode") ──
#
# A keep run that ends with a healthy HA install writes vm1's
# ~/e2e-ha/keep.json (keep-save): this checkout's keep stamp. The next keep
# run compares it with its own (keep-check, keep_decide):
#   reuse  same code, Hub and Keycloak: nothing reset or installed, only
#          the selected drills run;
#   up     the code (anything tracked outside tests/, docs/, .github/ and
#          *.md, nodeadm's sources included), the Hub or Keycloak changed:
#          the images rebuilt, this commit's files over the kept tree (its
#          state stays), the harness patches again, `up` (keep-up). The
#          hosts keep their nodeagent, k3s and the ha enable installs;
#   full   no stamp, another stamp version, the harness or the cluster's
#          base changed (e2e-ha-vm-setup.sh, tests/e2e/ha/, kube/ha/ — the
#          Longhorn, fencing and snapshot pins ha enable installs —, the
#          k3s pin), or the kept install isn't healthy: the normal reset and
#          install.
# The drills change the install: the stamp is deleted before them
# (keep-invalidate) and written again only after a healthy end. A reset
# wipes ~/e2e-ha (the stamp with it). keep=false never reads or writes it.
KEEP_INFRA=(.github/ci/e2e-ha-vm-setup.sh tests/e2e/ha kube/ha)
KEEP_STAMP_V=1

# keep_hash — a short hash of stdin (git ls-tree -r lines).
keep_hash() { sha256sum | cut -c1-16; }

# keep_stamp — this checkout's keep stamp (JSON on stdout).
keep_stamp() {
  local hub="${HUB_SRC:-${RUNNER_TEMP:-/tmp}/portcullis-hub}" hub_ref infra code k3s kc
  hub_ref="$(git -C "$hub" rev-parse HEAD 2>/dev/null || echo "published:${HUB_IMAGE:-}")"
  infra="$(git ls-tree -r HEAD -- "${KEEP_INFRA[@]}" | keep_hash)"
  code="$(git ls-tree -r HEAD | grep -v -E $'\t(tests/|docs/|\\.github/|[^/]*\\.md$)' | keep_hash)"
  k3s="$(sed -n 's/^KUBE_K3S_VERSION="\(.*\)"$/\1/p' scripts/lib/kube_install.sh)"
  kc="$(docker image inspect -f '{{.Id}}' "${KEYCLOAK_IMAGE:-none}" 2>/dev/null)" || kc="published:${KEYCLOAK_IMAGE:-}"
  jq -cn --argjson v "$KEEP_STAMP_V" --arg commit "$(git rev-parse HEAD)" --arg infra "$infra" --arg code "$code" \
    --arg k3s "$k3s" --arg hub "$hub_ref" --arg kc "$kc" \
    '{v: $v, commit: $commit, infra: $infra, k3s: $k3s, code: $code, hub: $hub, keycloak: $kc}'
}

# keep_decide <kept stamp> <this stamp> — "<mode> <why>" (reuse, up, full).
keep_decide() {
  jq -rn --argjson k "$1" --argjson m "$2" '
    if ($k.v // 0) != $m.v then "full the kept stamp is another version (\($k.v // "none"))"
    elif $k.infra != $m.infra then "full the harness or the cluster base changed (e2e-ha-vm-setup.sh, tests/e2e/ha/, kube/ha/)"
    elif $k.k3s != $m.k3s then "full the k3s pin changed (\($k.k3s) → \($m.k3s))"
    elif $k.code != $m.code or $k.hub != $m.hub or $k.keycloak != $m.keycloak then
      "up the code changed since \($k.commit[0:12]) (" + ([if $k.code != $m.code then "core" else empty end,
        if $k.hub != $m.hub then "Hub" else empty end, if $k.keycloak != $m.keycloak then "Keycloak" else empty end] | join(", ")) + "): the images and up onto the kept install"
    else "reuse the kept install of \($k.commit[0:12]) matches this checkout" end' 2>/dev/null \
    || echo "full the kept stamp can't be read"
}

# keep_healthy — the install is a healthy HA install: ha status says HA on,
# ha enable done, every checklist item ok, every quorum whole, the four
# nodes Ready; and every core Deployment / StatefulSet at its replicas (the
# drills' settle check: Task 36 ruling R36-13, VM run 47031701817 kept an
# install whose session store had no master while ha status was clean).
keep_healthy() {
  pc ha status --json 2>/dev/null | jq -e '.ha == true and ((.enable.done // []) | any(.step == "status"))
    and ([.hub.checklist[]? | select(.ok != true)] | length == 0)
    and ([.hub.quorum[]? | select(.voters != .healthy or .voters < 3)] | length == 0)
    and ((.hub.nodes // []) | length == 4 and all(.ready == true))' >/dev/null 2>&1 || return 1
  vm vm1 'sudo k3s kubectl -n portcullis get deployments,statefulsets -o json' 2>/dev/null \
    | jq -e '(.items | length) > 0 and all(.items[]; (.status.readyReplicas // 0) >= (.spec.replicas // 1))' >/dev/null 2>&1
}

keep_out() { # keep_out <mode> <why>
  echo "keep: $1 ($2)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  echo "mode=$1" >> "${GITHUB_OUTPUT:-/dev/null}"
}

keep_check() {
  # vm_base=golden: e2e-ha-vm-golden.sh restore brought a healthy golden
  # install back and wrote $D/golden-restored (its set and commit): this
  # checkout goes up onto it (the keep mode's up). A restore that didn't
  # end healthy (or found no compatible set) wrote no marker: full.
  if [ "${E2E_HA_VM_BASE:-fresh}" = golden ]; then
    if [ -s "$D/golden-restored" ]; then keep_out up "vm_base=golden: the restored golden set $(cat "$D/golden-restored"), this checkout up onto it"
    else keep_out full "vm_base=golden: no golden install restored (see the restore step): the normal reset and install"; fi
    return 0
  fi
  if [ "${E2E_HA_VM_KEEP:-}" != true ]; then keep_out full "keep=false: the normal reset and install"; return 0; fi
  local mine kept mode why
  mine="$(keep_stamp)"
  kept="$(vm vm1 'cat ~/e2e-ha/keep.json 2>/dev/null' || true)"
  if [ -z "$kept" ]; then keep_out full "no kept install on vm1 (none since the last reset, or its last run didn't end healthy)"; return 0; fi
  read -r mode why <<<"$(keep_decide "$kept" "$mine")"
  if [ "$mode" != full ] && ! keep_healthy; then mode=full why="the kept install isn't a healthy HA install now (ha status)"; fi
  keep_out "$mode" "$why"
}

keep_invalidate() { vm vm1 'rm -f ~/e2e-ha/keep.json'; }

# keep_up — this commit's code onto the kept install (mode up): its tracked
# files over ~/portcullis (the install's state — .env, secrets/, certs/,
# traefik/dynamic's pairs — stays; files the kept commit tracked and this
# one doesn't go), the CLI's environment and the harness patches again,
# nodeadm's and SNR's images by digest, then up; healthy again within
# 10 min.
keep_up() {
  keep_invalidate
  local gone
  git ls-files > "$D/files.txt"
  gone="$(vm vm1 'cat ~/e2e-ha/files.txt 2>/dev/null' | sort -u | comm -23 - <(sort -u "$D/files.txt") | grep -v -E '(^/|(^|/)\.\.(/|$))' || true)"
  if [ -n "$gone" ]; then
    printf '%s\n' "$gone" | vm vm1 'cd ~/portcullis && while IFS= read -r f; do rm -f -- "$f"; done'
  fi
  git archive --format=tar HEAD | vm vm1 'tar -C ~/portcullis -xf -'
  vm vm1 'cat > ~/e2e-ha/files.txt' < "$D/files.txt"
  cli_env
  harness_patches
  local_images
  pc up 2>&1 | redact | tail -5
  hub_ready
  local i
  for i in $(seq 1 60); do
    keep_healthy && break
    [ "$i" = 60 ] && { pc ha status 2>&1 | redact | tail -30; fail "the kept install isn't healthy 10 min after up"; }
    sleep 10
  done
  echo "PASS: this checkout ($(git rev-parse --short HEAD)) up on the kept install"
}

# keep_save — the stamp for the next keep run, after a healthy end only
# (never fails the job: an unhealthy end means the next keep run installs
# from scratch).
keep_save() {
  [ "${E2E_HA_VM_KEEP:-}" = true ] || return 0
  # Plan 05 Task 7: a kept install never carries host-care state (nodeadm's
  # settings, off orders and window log outlive the put-back): never after
  # a run that selected an ha_vm_hostcare_* scenario (no list = all) or
  # froze the VMs for one.
  if [ -e "$D/hostcare-ran" ] || hostcare_selected; then
    echo "keep: not kept (a host-care scenario was selected: the next keep run does the full install; keep with a scenarios list without ha_vm_hostcare_*)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    return 0
  fi
  # R36-13: only when the drills' final settle passed (e2e_ha_vm.py writes
  # settled.json for this commit then, never otherwise).
  if [ "$(jq -r '.commit // ""' "$D/settled.json" 2>/dev/null)" != "$(git rev-parse HEAD)" ]; then
    echo "keep: not kept (the drills' final settle didn't pass for this commit: the next keep run does the full install)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    return 0
  fi
  if ! keep_healthy; then
    echo "keep: not kept (the install isn't a healthy HA install at the end: the next keep run does the full install)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    return 0
  fi
  git ls-files | vm vm1 'cat > ~/e2e-ha/files.txt'
  keep_stamp | vm vm1 'umask 077; cat > ~/e2e-ha/keep.json'
  echo "keep: the install is kept for the next keep run ($(git rev-parse --short HEAD))" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

# ── Host care on the HA VMs (plan 05 Task 7) ─────────────
# hostcare_selected — E2E_SCENARIOS empty (every scenario) or naming an
# ha_vm_hostcare_* one (commas and / or spaces, as scenarios.py splits).
hostcare_selected() {
  local s="${E2E_SCENARIOS:-}" w
  s="${s//,/ }"
  [ -n "${s// /}" ] || return 0
  for w in $s; do case "$w" in ha_vm_hostcare_*) return 0 ;; esac; done
  return 1
}

# hostcare_begin — before ha_vm_hostcare_enable (e2e_ha_vm.py calls it):
# the run marked as a host-care run first (keep-save refuses it), the kept
# stamp gone, `before` on every VM, then plan 02's freeze (each VM's dirty
# marker first, every real archive pinned at -1, the pc-hc-e2e fixture).
# `hostcare-begun` (hostcare-end's cue) is written only once `before` is
# there on every VM, right before the freeze changes anything: a snapshot
# that failed left nothing to put back.
hostcare_begin() {
  mkdir -p "$D"
  : > "$D/hostcare-ran"
  keep_invalidate
  bash "$HC_VM" ha snapshot || fail "host care: the before snapshot (nothing was changed)"
  : > "$D/hostcare-begun"
  bash "$HC_VM" ha freeze || fail "host care: the freeze (hostcare-end puts back what it did)"
  echo "PASS: host care: every VM's before snapshot taken, then frozen"
}

# hostcare_end — after ha_vm_hostcare_disable and in the job's always()
# step: nothing when no freeze began; else plan 02's putback on the four
# VMs (nodeagent's disable, the fixture and pin gone, compare before
# final). A difference or a failed step fails, is in the summary and keeps
# the VM's marker (access refuses it next time). Done once: the cue goes
# whatever the outcome (a second putback would compare a marked VM again).
hostcare_end() {
  [ -e "$D/hostcare-begun" ] || { echo "host care: no host-care scenario froze the VMs: nothing to put back"; return 0; }
  local rc=0
  bash "$HC_VM" ha putback || rc=$?
  rm -f -- "$D/hostcare-begun"
  [ "$rc" = 0 ] || fail "host care: the VMs aren't all put back (the summary names them; they stay marked)"
  echo "PASS: host care: every VM put back (compare before final identical)"
}

# cleanup — the credentials from the job's secrets and everything derived
# from them (the key, host keys, inventory, kubeconfig, SSH sockets) gone.
cleanup() {
  [ -d "$D" ] || return 0
  local h
  for h in vm1 vm2 vm3 vm4; do ssh -F "$D/ssh_config" -O exit "$h" >/dev/null 2>&1 || true; done
  rm -rf "$D"
  echo "PASS: the VM credentials removed"
}

status() {
  mkdir -p "$ART"
  pc ha status 2>&1 | redact | tee "$ART/ha-status.txt"
  pc ha status --json > "$ART/ha-status.json" 2>/dev/null || true
}

case "${1:-}" in
  tools) tools ;;
  access) access ;;
  reset) shift; reset "$@" ;;
  prep) shift; prep "$@" ;;
  images) images ;;
  install) install; cluster ;;
  init) install ;;
  cluster) cluster ;;
  status) status ;;
  cleanup) cleanup ;;
  keep-check) keep_check ;;
  keep-up) keep_up ;;
  keep-save) keep_save ;;
  keep-invalidate) keep_invalidate ;;
  hostcare-begin) hostcare_begin ;;
  hostcare-end) hostcare_end ;;
  keep-stamp) keep_stamp ;;
  keep-decide) keep_decide "${2:?kept stamp}" "${3:?this stamp}" ;;
  healthy) keep_healthy ;;
  # ssh <vm> <command…>: a command on a VM of the inventory, stdin passed
  # through (hostcare-prior-check.sh).
  ssh) shift; grep -qxF -- "${1:?vm}" < <(vms) ||{ echo "FAIL: $1 isn't in the inventory" >&2; exit 2; }; vm "$@" ;;
  *) echo "usage: $0 tools|access|reset|prep|images|install|init|cluster|status|cleanup|keep-check|keep-up|keep-save|keep-invalidate|hostcare-begin|hostcare-end|keep-stamp|keep-decide|healthy|ssh" >&2; exit 2 ;;
esac
