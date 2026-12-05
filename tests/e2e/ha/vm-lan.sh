#!/usr/bin/env bash
# e2e-ha-vm: the LAN address shim of a test VM restored from a golden
# snapshot (never the builder host), installed by
# .github/ci/e2e-ha-vm-golden.sh restore as /usr/local/sbin/e2elan (root
# 0755) with its unit e2elan.service. Outside e2e-ha-host's paths on
# purpose: a reset (e2e-ha-vm-setup.sh reset) keeps it.
#
# Why: Lightsail can't restore a snapshot in place; the instance is made
# again from it and gets a NEW private address, while the installed
# cluster (and the inventory, E2E_HA_VM_INVENTORY) names the old one. The
# inventory's private addresses stay the VMs' LAN identities; this maps
# them onto the instances' current private addresses:
#   - a WireGuard interface e2elan (UDP 51899 between the current private
#     addresses, MTU = the uplink's − 80), its own key in /etc/e2elan/key;
#   - the VM's own LAN identity on e2elan (/32) when it isn't on the uplink;
#   - every peer's LAN identity routed through e2elan (table 0xe2e1, rule
#     "not fwmark 0xe2e1": e2elan's own UDP keeps the main table), source
#     the VM's own identity.
# The drills' faults (e2e-ha-host net …) match addresses and ports in the
# raw table on every interface, so a partition cuts e2elan's traffic and
# its UDP alike; dropmesh / natmesh see the inner packets with the
# identities, as before.
#
#   keygen            the key (once), its public key on stdout
#   set               the mapping from stdin, then apply; lines:
#                       self <identity> <current>
#                       peer <public key> <identity> <current>
#   apply             (boot, after the network) the saved mapping
#   clear             no shim (live and at boot)
#   state             one JSON line: on/off, identity, peers
set -euo pipefail
umask 077
ETC=/etc/e2elan
CONF="$ETC/lan.conf"
DEV=e2elan
PORT=51899
TABLE=0xe2e1
[ "$(id -u)" = 0 ] || { echo "e2elan: run as root" >&2; exit 2; }
ipv4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

down() {
  ip rule del not fwmark "$TABLE" table "$TABLE" priority 1100 2>/dev/null || true
  ip route flush table "$TABLE" 2>/dev/null || true
  ip link del "$DEV" 2>/dev/null || true
}

apply() {
  down
  [ -s "$CONF" ] || return 0
  local self="" cur="" k a b c up mtu
  while read -r k a b c; do
    case "$k" in self) self="$a"; cur="$b" ;; esac
  done < "$CONF"
  ipv4 "$self" && ipv4 "$cur" || { echo "e2elan: no self line in $CONF" >&2; exit 1; }
  up="$(ip -o -4 route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
  mtu=$(( $(cat "/sys/class/net/$up/mtu") - 80 ))
  ip link add "$DEV" type wireguard
  wg set "$DEV" listen-port "$PORT" private-key "$ETC/key" fwmark "$TABLE"
  ip link set "$DEV" mtu "$mtu" up
  sysctl -q -w "net.ipv4.conf.$DEV.rp_filter=2"
  grep -qx "$self/[0-9]*" < <(ip -o -4 addr show | awk '{print $4}') || ip addr add "$self/32" dev "$DEV"
  while read -r k a b c; do
    [ "$k" = peer ] || continue
    ipv4 "$b" && ipv4 "$c" || { echo "e2elan: a bad peer line" >&2; exit 1; }
    wg set "$DEV" peer "$a" endpoint "$c:$PORT" allowed-ips "$b/32" persistent-keepalive 25
    ip route replace "$b/32" dev "$DEV" src "$self" table "$TABLE"
  done < "$CONF"
  ip rule add not fwmark "$TABLE" table "$TABLE" priority 1100
}

install_unit() {
  cat > /etc/systemd/system/e2elan.service <<'EOF'
[Unit]
Description=e2e-ha-vm harness: the LAN address shim of a restored test VM (test VMs only)
After=network-online.target
Wants=network-online.target
Before=k3s.service k3s-agent.service portcullis-nodeagent.service wg-quick@pcmesh.service docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/e2elan apply

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable e2elan.service >/dev/null 2>&1
}

case "${1:-}" in
  keygen)
    mkdir -p "$ETC"
    [ -s "$ETC/key" ] || wg genkey > "$ETC/key"
    chmod 600 "$ETC/key"
    wg pubkey < "$ETC/key" ;;
  set)
    mkdir -p "$ETC"
    [ -s "$ETC/key" ] || { echo "e2elan: keygen first" >&2; exit 1; }
    t="$(mktemp "$ETC/.lan.XXXXXX")"; cat > "$t"; mv "$t" "$CONF"; sync
    install -m 0755 "$0" /usr/local/sbin/e2elan 2>/dev/null || true
    install_unit
    apply ;;
  apply) apply ;;
  clear) rm -f "$CONF"; sync; down ;;
  state)
    on=false; [ -s "$CONF" ] && ip link show "$DEV" >/dev/null 2>&1 && on=true
    peers="$( (wg show "$DEV" peers 2>/dev/null || true) | wc -l | tr -d ' ')"
    printf '{"on":%s,"peers":%s}\n' "$on" "$peers" ;;
  *) sed -n '2,32p' "$0"; exit 2 ;;
esac
