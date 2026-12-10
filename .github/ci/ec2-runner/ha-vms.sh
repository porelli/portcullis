#!/usr/bin/env bash
# ha-vms.sh — the four e2e-ha-vm test VMs on EC2 (admin, outside CI; run on
# your own machine with your own AWS profile, never written into the repo):
#
#   AWS_PROFILE=<admin profile> HA_VM_SSH_CIDRS=<you>/32,<builder>/32 \
#     HA_VM_BUILDER_CIDR=<builder>/32 .github/ci/ec2-runner/ha-vms.sh create|firewall|access <dir>|plan
#
#   create    (idempotent) per region a security group portcullis-ci-ha-vm
#             in the default VPC; the key pair portcullis-ha-vms (from
#             HA_VM_KEY, default ~/.ssh/portcullis-ha-vms.pub); per VM an
#             Elastic IP and an instance with a FIXED private address (the
#             subnet's base + 100 on site main, + 110 on site edge: both
#             regions' default VPCs are 172.31.0.0/16 and their subnets can
#             start at the same address, so the offsets keep every VM's LAN
#             address distinct — the Hub refuses a LAN address another node
#             has), Ubuntu 24.04, IMDSv2 only (hop limit 1),
#             no instance profile, termination protection, the root volume
#             gp3; every resource tagged AT CREATION portcullis-ci=ha-vm,
#             pc-ha-vm=<vm>, Name=pc-ha-<vm> (the CI role, portcullis-ci-ha-vm,
#             can only snapshot and replace the root volume of instances
#             carrying that tag; nothing in CI can tag). Then firewall.
#   firewall  the security groups made to match exactly (a changed admin
#             address: run it again): SSH from HA_VM_SSH_CIDRS only;
#             51830/udp (the mesh), 80/tcp and 443/tcp from the four
#             Elastic IPs and HA_VM_BUILDER_CIDR; everything from the same
#             group (the VMs' private network in a region, as Lightsail's
#             private networking was). Nothing else.
#   access    <dir> (0700): inventory.json (E2E_HA_VM_INVENTORY's shape) and
#             known_hosts, the host keys checked over two paths first —
#             ssh-keyscan over this machine's network against cloud-init's
#             fingerprints in the console output (the AWS API) or, when the
#             image prints none (Ubuntu 24.04 on EC2), a keyscan from another
#             network (HA_VM_KEYSCAN_VIA="<command prefix>", e.g. ssh to the
#             builder); a mismatch or a missing key writes nothing. Set the secrets from
#             the files with `gh secret set NAME < file` (stdin).
#   plan      what exists (names, states, types; no address, no id)
#
# The VMs: vm1 (first) us-west-2a, vm2 us-west-2b, vm3 us-west-2c (servers,
# HA_VM_SERVER_TYPE, default c7i.xlarge: 4 vCPU, 8 GB, not burstable); vm4
# (the agent, site edge) us-east-2a (HA_VM_AGENT_TYPE, default t3.small).
# A fixed private address and an Elastic IP each, so a golden restore (EC2
# replace-root-volume: the same instance, its addresses and host keys) keeps
# the inventory and the pinned host keys valid.
set -euo pipefail
: "${AWS_PROFILE:?set AWS_PROFILE to your admin profile (never written into the repo)}"
SERVER_TYPE="${HA_VM_SERVER_TYPE:-c7i.xlarge}"
AGENT_TYPE="${HA_VM_AGENT_TYPE:-t3.small}"
KEY_PUB="${HA_VM_KEY:-$HOME/.ssh/portcullis-ha-vms.pub}"
KEY_NAME=portcullis-ha-vms
SG_NAME=portcullis-ci-ha-vm
UBUNTU_SSM=/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id
DOMAIN="${HA_VM_DOMAIN:-ha.portcullis.test}"
# vm region zone role site root-GB
VMS="vm1 us-west-2 us-west-2a first main 80
vm2 us-west-2 us-west-2b server main 80
vm3 us-west-2 us-west-2c server main 80
vm4 us-east-2 us-east-2a agent edge 30"
say() { echo "ha-vms: $*"; }
fail() { echo "ha-vms: $*" >&2; exit 1; }
E() { local r="$1"; shift; aws ec2 --region "$r" --output json "$@" </dev/null; }
regions() { awk '{print $2}' <<<"$VMS" | sort -u; }
row() { awk -v v="$1" '$1 == v' <<<"$VMS"; }
tags() { # tags <resource type> <vm>
  printf 'ResourceType=%s,Tags=[{Key=portcullis-ci,Value=ha-vm},{Key=pc-ha-vm,Value=%s},{Key=Name,Value=pc-ha-%s}]' "$1" "$2" "$2"
}

vpc() { E "$1" describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text; }
sg() { E "$1" describe-security-groups --filters Name=vpc-id,Values="$(vpc "$1")" Name=group-name,Values="$SG_NAME" --query 'SecurityGroups[0].GroupId' --output text; }
instance() { # instance <vm> — its instance id (not terminated), or None
  local r; r="$(row "$1" | awk '{print $2}')"
  E "$r" describe-instances --filters Name=tag:portcullis-ci,Values=ha-vm Name=tag:pc-ha-vm,Values="$1" \
    Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].InstanceId | [0]' --output text
}
eip() { # eip <vm> — "<allocation id> <public ip>", or "None None"
  local r; r="$(row "$1" | awk '{print $2}')"
  E "$r" describe-addresses --filters Name=tag:portcullis-ci,Values=ha-vm Name=tag:pc-ha-vm,Values="$1" \
    --query 'Addresses[0].[AllocationId, PublicIp]' --output text
}

create() {
  [ -s "$KEY_PUB" ] || fail "no public key at $KEY_PUB (ssh-keygen -t ed25519 -f ${KEY_PUB%.pub})"
  local r v region zone role site gb
  for r in $(regions); do
    local vid sid
    vid="$(vpc "$r")"; [[ "$vid" =~ ^vpc- ]] || fail "no default VPC in $r"
    sid="$(sg "$r")"
    if [[ ! "$sid" =~ ^sg- ]]; then
      E "$r" create-security-group --vpc-id "$vid" --group-name "$SG_NAME" --description "portcullis CI: the e2e-ha-vm test VMs" \
        --tag-specifications 'ResourceType=security-group,Tags=[{Key=portcullis-ci,Value=ha-vm-sg}]' >/dev/null
      say "$r: security group $SG_NAME made"
    fi
    if ! E "$r" describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
      E "$r" import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://$KEY_PUB" \
        --tag-specifications 'ResourceType=key-pair,Tags=[{Key=portcullis-ci,Value=ha-vm}]' >/dev/null
      say "$r: key pair $KEY_NAME imported"
    fi
  done
  while read -r v region zone role site gb; do
    local id ami subnet cidr priv type a
    read -r a _ <<<"$(eip "$v")"
    if [ "$a" = None ]; then
      E "$region" allocate-address --domain vpc --tag-specifications "$(tags elastic-ip "$v")" >/dev/null
      say "$v: Elastic IP allocated"
    fi
    id="$(instance "$v")"
    if [ "$id" = None ]; then
      ami="$(aws ssm get-parameter --region "$region" --name "$UBUNTU_SSM" --query Parameter.Value --output text </dev/null)"
      read -r subnet cidr <<<"$(E "$region" describe-subnets --filters Name=vpc-id,Values="$(vpc "$region")" Name=availability-zone,Values="$zone" \
        Name=default-for-az,Values=true --query 'Subnets[0].[SubnetId, CidrBlock]' --output text)"
      [[ "$subnet" =~ ^subnet- ]] || fail "$v: no default subnet in $zone"
      local off=100; [ "$site" = main ] || off=110
      priv="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1])[int(sys.argv[2])])' "$cidr" "$off")"
      type="$SERVER_TYPE"; [ "$role" != agent ] || type="$AGENT_TYPE"
      E "$region" run-instances --image-id "$ami" --instance-type "$type" --key-name "$KEY_NAME" \
        --subnet-id "$subnet" --private-ip-address "$priv" --security-group-ids "$(sg "$region")" \
        --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1,HttpEndpoint=enabled \
        --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=$gb,VolumeType=gp3,DeleteOnTermination=true}" \
        --disable-api-termination --count 1 \
        --tag-specifications "$(tags instance "$v")" "$(tags volume "$v")" "$(tags network-interface "$v")" >/dev/null
      say "$v: instance pc-ha-$v ($type, $zone) launched"
    fi
  done <<<"$VMS"
  while read -r v region _; do
    local id a
    id="$(instance "$v")"
    E "$region" wait instance-running --instance-ids "$id"
    read -r a _ <<<"$(eip "$v")"
    if [ "$(E "$region" describe-addresses --allocation-ids "$a" --query 'Addresses[0].InstanceId' --output text)" != "$id" ]; then
      E "$region" associate-address --allocation-id "$a" --instance-id "$id" >/dev/null
      say "$v: Elastic IP associated"
    fi
  done <<<"$VMS"
  firewall
}

# perms <region> — the group's inbound rules as lines "<proto> <from> <to> <cidr | sg:id>".
perms() {
  E "$1" describe-security-groups --group-ids "$(sg "$1")" --query 'SecurityGroups[0].IpPermissions' \
    | jq -r '.[] | . as $p | ((.IpRanges[]? | .CidrIp), (.UserIdGroupPairs[]? | "sg:\(.GroupId)"))
        | "\($p.IpProtocol) \($p.FromPort // -1) \($p.ToPort // -1) \(.)"' | sort -u
}
ipperm() { # ipperm <proto> <from> <to> <cidr | sg:id> — one IpPermissions JSON
  case "$4" in
    sg:*) jq -cn --arg p "$1" --argjson f "$2" --argjson t "$3" --arg g "${4#sg:}" \
            '[{IpProtocol: $p, UserIdGroupPairs: [{GroupId: $g}]} + (if $p == "-1" then {} else {FromPort: $f, ToPort: $t} end)]' ;;
    *) jq -cn --arg p "$1" --argjson f "$2" --argjson t "$3" --arg c "$4" '[{IpProtocol: $p, FromPort: $f, ToPort: $t, IpRanges: [{CidrIp: $c}]}]' ;;
  esac
}

firewall() {
  : "${HA_VM_SSH_CIDRS:?the SSH sources (you and the builder): HA_VM_SSH_CIDRS=a.b.c.d/32,…}" "${HA_VM_BUILDER_CIDR:?the builder: HA_VM_BUILDER_CIDR=a.b.c.d/32}"
  local members="$HA_VM_BUILDER_CIDR" v c r
  for v in $(awk '{print $1}' <<<"$VMS"); do
    read -r _ c <<<"$(eip "$v")"; [ "$c" != None ] || fail "$v has no Elastic IP: create first"
    members="$members,$c/32"
  done
  for c in ${HA_VM_SSH_CIDRS//,/ } ${members//,/ }; do [[ "$c" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || fail "not an IPv4 CIDR: $c"; done
  for r in $(regions); do
    local sid want have l
    sid="$(sg "$r")"
    want="$( { for c in ${HA_VM_SSH_CIDRS//,/ }; do echo "tcp 22 22 $c"; done
      for c in ${members//,/ }; do echo "udp 51830 51830 $c"; echo "tcp 80 80 $c"; echo "tcp 443 443 $c"; done
      echo "-1 -1 -1 sg:$sid"; } | sort -u)"
    have="$(perms "$r")"
    comm -13 <(printf '%s\n' "$want") <(printf '%s\n' "$have") | while read -r l; do
      [ -n "$l" ] || continue
      # shellcheck disable=SC2086
      E "$r" revoke-security-group-ingress --group-id "$sid" --ip-permissions "$(ipperm $l)" >/dev/null
    done
    comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$have") | while read -r l; do
      [ -n "$l" ] || continue
      # shellcheck disable=SC2086
      E "$r" authorize-security-group-ingress --group-id "$sid" --ip-permissions "$(ipperm $l)" >/dev/null
    done
    say "$r: $SG_NAME = SSH from $(tr ',' '\n' <<<"$HA_VM_SSH_CIDRS" | wc -l | tr -d ' ') sources; 51830/udp, 80, 443 from the 4 VMs + the builder; all from the group"
  done
}

access() {
  local out="${1:?access <dir>}" v region zone role site id pub priv fp got w
  w="$(mktemp -d)"; chmod 700 "$w"; trap 'rm -rf "$w"' RETURN
  : > "$w/known_hosts"; echo '[]' > "$w/vms.json"
  while read -r v region zone role site _; do
    id="$(instance "$v")"; [ "$id" != None ] || fail "$v doesn't exist: create first"
    read -r _ pub <<<"$(eip "$v")"
    priv="$(E "$region" describe-instances --instance-ids "$id" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
    # Path 1: the keys over this machine's network.
    ssh-keyscan -T 10 -t ed25519,ecdsa,rsa "$pub" 2>/dev/null </dev/null | grep -v '^#' > "$w/scan-$v"
    [ -s "$w/scan-$v" ] || fail "$v: ssh-keyscan got no key"
    got="$(ssh-keygen -lf "$w/scan-$v" | awk '{print $2}' | sort -u)"
    # Path 2: cloud-init's fingerprints in the console output (the AWS API)
    # when the image prints them, else the keys scanned from another
    # network (HA_VM_KEYSCAN_VIA: a command prefix that runs its argument
    # elsewhere, e.g. over SSH on the builder).
    fp="$(E "$region" get-console-output --instance-id "$id" --query Output --output text 2>/dev/null \
      | sed -n '/BEGIN SSH HOST KEY FINGERPRINTS/,/END SSH HOST KEY FINGERPRINTS/p' | grep -oE 'SHA256:[A-Za-z0-9+/]+' | sort -u || true)"
    local how="the console output"
    if [ -z "$fp" ]; then
      [ -n "${HA_VM_KEYSCAN_VIA:-}" ] || fail "$v: no fingerprints in its console output: set HA_VM_KEYSCAN_VIA for a second path"
      how="a scan from another network"
      # shellcheck disable=SC2086  # a command prefix
      $HA_VM_KEYSCAN_VIA "ssh-keyscan -T 10 -t ed25519,ecdsa,rsa $pub 2>/dev/null" </dev/null | grep -v '^#' > "$w/scan2-$v" || true
      [ -s "$w/scan2-$v" ] || fail "$v: the second path's keyscan got no key"
      fp="$(ssh-keygen -lf "$w/scan2-$v" | awk '{print $2}' | sort -u)"
    fi
    [ "$got" = "$fp" ] || fail "$v: the host keys differ between the two paths: refusing (nothing written)"
    cat "$w/scan-$v" >> "$w/known_hosts"
    local node="$v"
    [ "$role" != first ] || node="node-1"
    jq --arg v "$v" --arg n "$node" --arg r "$role" --arg s "$site" --arg p "$pub" --arg q "$priv" \
      '. + [{vm: $v, node: $n, role: $r, site: $s, public: $p, private: $q}]' "$w/vms.json" > "$w/vms.new" && mv "$w/vms.new" "$w/vms.json"
    say "$v: $(wc -l < "$w/scan-$v" | tr -d ' ') host keys, the same over the network and $how"
  done <<<"$VMS"
  [ "$(jq '[.[].private] | unique | length' "$w/vms.json")" = 4 ] || fail "two VMs share a private address: refusing (the Hub would)"
  (umask 077; mkdir -p "$out")
  chmod 700 "$out"
  local lan; lan="$(E us-west-2 describe-vpcs --vpc-ids "$(vpc us-west-2)" --query 'Vpcs[0].CidrBlock' --output text)"
  (umask 077; jq -n --arg d "$DOMAIN" --arg l "$lan" --slurpfile v "$w/vms.json" '{user: "ubuntu", domain: $d, lan_cidr: $l, vms: $v[0]}' > "$out/inventory.json"
   cp "$w/known_hosts" "$out/known_hosts")
  say "written: $out/inventory.json, $out/known_hosts (0600). Secrets: gh secret set E2E_HA_VM_INVENTORY < $out/inventory.json, …"
}

plan() {
  local v region
  while read -r v region _; do
    local id; id="$(instance "$v")"
    if [ "$id" = None ]; then echo "$v ($region): none"; continue; fi
    E "$region" describe-instances --instance-ids "$id" --query 'Reservations[0].Instances[0].[State.Name, InstanceType, Placement.AvailabilityZone]' --output text \
      | awk -v v="$v" '{print v": pc-ha-"v" "$1" "$2" "$3}'
  done <<<"$VMS"
}

case "${1:-}" in
  create) create ;;
  firewall) firewall ;;
  access) access "${2:-}" ;;
  plan) plan ;;
  *) echo "usage: $0 create|firewall|access <dir>|plan" >&2; exit 2 ;;
esac
