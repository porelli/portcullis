#!/usr/bin/env bash
# ci.yml job e2e-podman, step "Install and prepare rootless Podman (one-time host preparation)".
# Moved out of ci.yml byte for byte (its size cap, tests/lint_ci_size.sh);
# the step runs it from the workspace root with GitHub's default shell
# behaviour: `bash -e {0}`, no pipefail (the step has no `shell:`).
set -e
set -o pipefail
sudo apt-get update -qq
sudo apt-get install -y -qq podman passt uidmap acl >/dev/null
podman --version
me="$(id -un)"
for f in /etc/subuid /etc/subgid; do
  if ! grep -q "^$me:" "$f"; then
    case "$f" in */subuid) sudo usermod --add-subuids 100000-165535 "$me" ;; *) sudo usermod --add-subgids 100000-165535 "$me" ;; esac
  fi
  n="$(awk -F: -v u="$me" '$1 == u { s += $3 } END { print s + 0 }' "$f")"
  [ "$n" -ge 65536 ] || { echo "FAIL: $f gives $me $n ids"; exit 1; }
  echo "$f: $(grep "^$me:" "$f")"
done
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80
# The SELinux overlay's layout for the whole Podman phase (the Hub's
# /project a tmpfs, long-syntax z / Z binds, label=disable on the
# proxies): a getenforce stub saying Enforcing, first on PATH from
# the next step on (GITHUB_PATH; the Docker phase is over). Ubuntu
# has no SELinux, so the labels themselves are no-ops here: Fedora
# enforcing stays a manual release check (CLAUDE.md).
mkdir -p "$RUNNER_TEMP/selinux-stub"
printf '#!/bin/sh\necho Enforcing\n' > "$RUNNER_TEMP/selinux-stub/getenforce"
chmod +x "$RUNNER_TEMP/selinux-stub/getenforce"
echo "$RUNNER_TEMP/selinux-stub" >> "$GITHUB_PATH"
# Ubuntu's AppArmor (bug 2154379): pasta's profile refuses podman's
# SIGTERM, so removing a network's last container fails ("rootless
# netns: kill network process: permission denied"). The host-prep
# rule (runtime_host_checks refuses init / up without it).
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] && [ -f /etc/apparmor.d/usr.bin.pasta ]; then
  grep -n 'include\|signal' /etc/apparmor.d/usr.bin.pasta || true
  if grep -q 'local/usr.bin.pasta' /etc/apparmor.d/usr.bin.pasta; then
    echo 'signal (receive) set=(term) peer=podman,' | sudo tee -a /etc/apparmor.d/local/usr.bin.pasta >/dev/null
  else
    sudo sed -i 's/^}$/  signal (receive) set=(term) peer=podman,\n}/' /etc/apparmor.d/usr.bin.pasta
  fi
  sudo apparmor_parser -r /etc/apparmor.d/usr.bin.pasta
  echo "AppArmor: pasta now accepts podman's SIGTERM"
fi
sudo loginctl enable-linger "$me"
XDG_RUNTIME_DIR="/run/user/$(id -u)"
for i in $(seq 1 30); do [ -S "$XDG_RUNTIME_DIR/bus" ] && break; [ "$i" -eq 30 ] && { echo "FAIL: no user manager for $me"; exit 1; }; sleep 1; done
export XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
{ echo "XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"; echo "DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS"; } >> "$GITHUB_ENV"
# Podman's address pools, pinned (I3 ruling; runtime_host_checks
# refuses init / up without the exact line): every network lies in
# 10.88.0.0/16 (the default one) or 10.89.0.0/16, both reserved
# against VPN provider ranges.
mkdir -p "$HOME/.config/containers"
[ ! -f "$HOME/.config/containers/containers.conf" ] || { echo "FAIL: an existing containers.conf on the runner"; cat "$HOME/.config/containers/containers.conf"; exit 1; }
printf '[network]\ndefault_subnet_pools = [{"base" = "10.89.0.0/16", "size" = 24}]\n' > "$HOME/.config/containers/containers.conf"
podman system migrate
systemctl --user enable --now podman.socket podman-restart.service
podman network create ci-pool-probe >/dev/null
probe="$(podman network inspect ci-pool-probe --format '{{range .Subnets}}{{.Subnet}} {{end}}')"
podman network rm ci-pool-probe >/dev/null
case "$probe" in 10.89.*) echo "Podman networks come from 10.89.0.0/16 ($probe)" ;; *) echo "FAIL: a new Podman network got $probe, not 10.89.0.0/16"; exit 1 ;; esac
DOCKER_HOST="unix://$XDG_RUNTIME_DIR/podman/podman.sock"
export DOCKER_HOST
echo "DOCKER_HOST=$DOCKER_HOST" >> "$GITHUB_ENV"
docker version --format '{{json .Server.Components}}' | jq -e 'any(.[]; .Name == "Podman Engine")' >/dev/null \
  || { echo "FAIL: the Docker CLI doesn't reach Podman: $(docker version 2>&1 | tail -5)"; exit 1; }
while read -r tar img; do
  podman load -i "$tar"
  docker image inspect "$img" >/dev/null || { echo "FAIL: $img isn't visible through the compat API after podman load"; podman images; exit 1; }
done < "$RUNNER_TEMP/pod-images.txt"
podman unshare cat /proc/self/uid_map
echo "PASS: rootless Podman $(podman version --format '{{.Client.Version}}') on the user socket"
