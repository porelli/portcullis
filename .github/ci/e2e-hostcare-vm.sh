#!/usr/bin/env bash
# The host-care e2e (contract §21; plan 02 Task 8): host care turned on, run
# and turned off on real hosts, which are then put back exactly.
#
#   e2e-hostcare-vm.sh <vm|local|ha> <phase>
#   e2e-hostcare-vm.sh exec <vm1|vm2|local> <command>
#
# Targets:
#   ha     plan 05 Task 7: e2e-ha-vm's four VMs as the HA cluster they run
#          (tests/e2e/e2e_ha_vm.py's ha_vm_hostcare_* scenarios, through
#          e2e-ha-vm-setup.sh hostcare-begin / hostcare-end): phases
#          snapshot, freeze and putback only. No primary (nothing is
#          installed or brought down here: the cluster is the HA job's);
#          no kernel .debs; putback's step 1 is nodeagent's own
#          `hostcare disable` (carrier kubernetes); the check is compare
#          before final right after steps 1–4 (no reset or prep: the HA
#          install stays), the identical VMs unmarked, the others marked
#          again and named in the summary (no golden phase in that job).
#   vm     ci.yml job e2e-hostcare-vm (workflow_dispatch, runner=builder):
#          vm1 and vm2 of e2e-ha-vm's inventory, over e2e-ha-vm-setup.sh's
#          ssh; vm3 and vm4 are never touched. vm1 runs a single Docker
#          server at ~/portcullis (the install below); vm2 is frozen, joins
#          vm1 as a Docker worker (phase join, plan 04) and is put back.
#          Without a hc_worker_* scenario in E2E_SCENARIOS (empty = all)
#          vm2 gets no Docker and doesn't join.
#   local  ci.yml job e2e-hostcare-local (GitHub-hosted ubuntu-24.04): this
#          runner itself, through sudo, no ssh; the checkout is this one.
#          No marker (a hosted runner is thrown away) and no reboot: only
#          tests/e2e/e2e_hostcare.py's reboot-free scenarios run there.
#
# Phases (in the jobs' order):
#   prep      local only: what an Ubuntu server image has and the VMs' prep
#             does (unattended-upgrades and needrestart installed, the apt
#             timers off, no automatic reboot), before the snapshot
#   snapshot  hostcare-prior-check.sh snapshot <host> before
#   freeze    so host care can upgrade nothing real, per host: (vm) the
#             dirty marker FIRST (ruling R29: a runner that dies before
#             putback leaves the VM refused by e2e-ha-vm-setup.sh access);
#             (vm1, only when hc_old_kernels is selected) the older
#             kernels' .debs it installs (apt-get download, before the
#             pin); every site of every apt source pinned at -1 (PIN_BODY);
#             the fixture repo (tests/e2e/hostcare/fixture-repo.sh) and
#             pc-hc-e2e 1.0 from it (it offers 1.1); the pin's effect (a
#             simulated dist-upgrade changes only pc-hc-e2e); then the
#             snapshot `frozen`. Local: only with
#             RUNNER_ENVIRONMENT=github-hosted (every local phase), and
#             (ruling R50, local only) one installed host-care runtime
#             package offered by the fixture repo at <installed>+pc99 as
#             an empty .deb, pinned like pc-hc-e2e: the effect check then
#             wants exactly both, and hc_enable_restore proves host care
#             holds it (RUNTIME_FAKE_BODY, ~/e2e-hostcare/runtime-fake)
#   install   ./portcullis init --runtime docker (vm1: this commit's files
#             at ~/portcullis, Pebble as the ACME CA as e2e-ha-vm does, the
#             test-hooks hostcare binary staged in ~/e2e-hostcare), then a
#             healthy ./portcullis status. With the worker: the CI template
#             echo seeded as the Hub's only source, COMPOSE_PROFILES
#             monitoring in vm1's .env (Prometheus' link job), the CI relay
#             image on vm1, the test-hooks hostcare staged on vm2 too
#   join      vm only, with the worker (freeze installed Docker on vm2 before
#             the pin, its packages recorded for putback): ./portcullis link
#             init on vm1; this commit's files at vm2's ~/portcullis; the CI
#             agent image; the agent's extra_hosts to vm1's private address;
#             server vm2 added on vm1's Hub (e2e_hostcare.py add-worker: a
#             fresh sign-in, the join code into a 0600 file of a 0700 dir);
#             ./portcullis worker join on vm2 with the code on its STDIN
#             (never argv, never printed: an output naming pcj1. fails);
#             the agent and the Hub's server vm2 ready
#   run       tests/e2e/e2e_hostcare.py (E2E_SCENARIOS picks a subset)
#   putback   (always) per host: the harness's own extras gone, then
#             0. (vm2, joined) ./portcullis worker leave --yes;
#             1. ./portcullis host disable (hostcare disable and the
#                carrier's step 6 when the CLI is gone, only after that
#                hostcare disable succeeded: a failed one keeps every file
#                and fails the host; ha: sudo nodeagent hostcare disable
#                unless nodeagent reads off, and it must read off after);
#             2. pc-hc-e2e purged, the fixture source, its key and the pin
#                removed; (vm2) exactly the packages freeze added for
#                Docker purged, the docker group / membership and the
#                engine's directories gone when freeze made them;
#             3. every kernel package not in `before` purged;
#             4. a reboot when the running kernel isn't `before`'s;
#             5. docker compose --profile '*' down -v on the primary
#                (./portcullis down keeps volumes; a failure: the
#                primary isn't put back);
#             6. THE check: hostcare-prior-check.sh compare <host> before
#                putback on each host whose 1–5 succeeded, before the
#                harness touches it again (the reset and prep would hide
#                drift: prep turns the apt timers off, rewrites its apt
#                drop-in, reinstalls its packages);
#             7. (vm) only the hosts identical there: the marker removed,
#                e2e-ha-vm-setup.sh reset and prep again (the state
#                `before` was taken in), then compare before final, the
#                harness's own check.
#             A difference, a failed step, reset or prep goes in the job
#             summary and fails the job; a VM is marked again
#             (golden=needed in GITHUB_OUTPUT)
#   golden    vm only, after putback found a difference: e2e-ha-vm-golden.sh
#             restore-vms of the different VMs (their root volumes replaced
#             from the newest matching golden set, the marker with them);
#             with no set they stay marked
#   collect   (always) per host: journalctl -u portcullis-host*, the
#             status.json / host.prom putback kept, the prior-check
#             reports; never .env or secrets/; every file through
#             redact_artifacts.py, REDACTED.txt last
#
# Secrets: none of host care's. The Hub's proxy secret (hc_hub_*) is read on
# the host by ~/e2e-hostcare/hubapi from the checkout's .env and goes to
# curl through a file descriptor, never argv; the VM credentials stay with
# e2e-ha-vm-setup.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."
# E2E_HC_SETUP / E2E_HC_PRIOR / E2E_HC_APT: tests/test_hostcare_vm.sh's
# fakes and fixtures only.
SETUP="${E2E_HC_SETUP:-.github/ci/e2e-ha-vm-setup.sh}"
PRIOR="${E2E_HC_PRIOR:-.github/ci/hostcare-prior-check.sh}"
APT="${E2E_HC_APT:-/etc/apt}"
[[ "$APT" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "FAIL: E2E_HC_APT isn't an absolute path of the expected shape" >&2; exit 2; }
GOLDEN=.github/ci/e2e-ha-vm-golden.sh
FIXTURE=tests/e2e/hostcare/fixture-repo.sh
ART="${E2E_ARTIFACTS:-e2e-artifacts}"
D="${E2E_HA_VM_DIR:-${RUNNER_TEMP:-/tmp}/ha-vm}"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
MARKER=/var/lib/e2e-hostcare-dirty
RUN="${GITHUB_RUN_ID:-manual}-${GITHUB_RUN_ATTEMPT:-1}"
[[ "$RUN" =~ ^[A-Za-z0-9-]+$ ]] || { echo "FAIL: a bad run id" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# APT_UPDATE_FN — the bash function `apt_update [sudo]` that every remote
# body / command line defines first (ruling R41 minor 3): apt-get update,
# up to 3 attempts 20 s apart (a flaky third-party source), then a failure
# (fail closed). The sources are never narrowed. E2E_HC_APT_PAUSE:
# tests/test_hostcare_vm.sh only.
APT_PAUSE="${E2E_HC_APT_PAUSE:-20}"
[[ "$APT_PAUSE" =~ ^[0-9]{1,3}$ ]] || { echo "FAIL: E2E_HC_APT_PAUSE must be 0 to 999 seconds" >&2; exit 2; }
APT_UPDATE_FN="apt_update() {
  local i
  for i in 1 2 3; do
    \"\$@\" apt-get -o DPkg::Lock::Timeout=600 update -qq && return 0
    [ \"\$i\" = 3 ] && break
    echo \"apt-get update failed (attempt \$i of 3): again in $APT_PAUSE s\" >&2
    sleep $APT_PAUSE
  done
  echo \"apt-get update failed 3 times\" >&2
  return 1
}
"
redact() { sed -u -E -e 's#(https?://[^ ]*/invite/)[A-Za-z0-9_-]+#\1<redacted>#g' -e 's#pcj1\.[A-Za-z0-9_-]+#pcj1.<redacted>#g'; }

# on <host> <command> — a command on the host as the operator (stdin passed
# through): a VM over e2e-ha-vm-setup.sh's ssh (inventory-checked), local
# through bash.
on() {
  local h="$1"; shift
  if [ "$h" = local ]; then bash -c "$*"; else bash "$SETUP" ssh "$h" "$*"; fi
}
# unmark <host> — the dirty marker removed: the rm is a stdin body for
# root's sh, never part of an ssh string.
unmark() { printf 'rm -f %s\n' "$MARKER" | on "$1" "sudo sh -s"; }
# on_root_script <host> <script> <args…> — the script as root on the host
# (args: plain words).
on_root_script() {
  local h="$1" s="$2"; shift 2
  on "$h" "sudo bash -s -- $*" < "$s"
}
hosts() { case "$TARGET" in vm) echo vm1 vm2 ;; local) echo local ;; ha) echo vm1 vm2 vm3 vm4 ;; esac; }
# primary — the host of the single Docker server (none on ha: the HA
# install is the HA job's, never brought down here).
primary() { case "$TARGET" in vm) echo vm1 ;; local) echo local ;; ha) ;; esac; }
# carrier — what put-back step 1 turns host care off with.
carrier() { if [ "$TARGET" = ha ]; then echo kubernetes; else echo docker; fi; }
marks() { [ "$TARGET" = vm ] || [ "$TARGET" = ha ]; }
# ck — the primary's checkout as its shell writes it.
# shellcheck disable=SC2016  # the VM's shell expands $HOME
ck() { if [ "$TARGET" = local ]; then printf '%q' "$PWD"; else printf '%s' '$HOME/portcullis'; fi; }

# ── prep (local) ─────────────────────────────────────────
prep() {
  [ "$TARGET" = local ] || fail "the VMs are prepared by e2e-ha-vm-setup.sh prep vm1 vm2"
  { printf '%s\n' "$APT_UPDATE_FN"; cat <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
systemctl disable unattended-upgrades.service >/dev/null 2>&1 || true
for _ in $(seq 1 90); do
  busy=""
  for u in apt-daily.service apt-daily-upgrade.service; do systemctl is-active --quiet "$u" && busy=1; done
  pgrep -f /usr/bin/unattended-upgrade >/dev/null 2>&1 && busy=1
  [ -n "$busy" ] || break
  sleep 10
done
printf 'Unattended-Upgrade::Automatic-Reboot "false";\n' > /etc/apt/apt.conf.d/99-e2e-ha-no-reboot
missing=""
for p in unattended-upgrades needrestart gnupg; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
  apt_update
  # shellcheck disable=SC2086  # one package per word
  apt-get -o DPkg::Lock::Timeout=600 install -y -qq $missing >/dev/null
fi
echo "prepared: apt timers off, no automatic reboot, tooling:${missing:- already there}"
EOF
  } | sudo bash -s
}

snapshot() {
  local h
  for h in $(hosts); do bash "$PRIOR" snapshot "$h" before; done
}

# ── freeze ───────────────────────────────────────────────
# The pin: EVERY site of every apt source present before the fixture repo
# at -1 (Ubuntu's archives and anything else: nothing real may upgrade, so
# pinning a non-Ubuntu site too is harmless). The fixture's own file: repo
# is added after the pin and is the one source left unpinned. After the
# fixture install, the effect check (EFFECT_BODY) proves it: a simulated
# dist-upgrade would change pc-hc-e2e and nothing else.
#
# Each body below goes to `bash -s` on stdin: one brace group (bash has read
# all of it before anything runs) whose first command takes stdin away from
# every command in it (a command reading stdin would eat the script).
#
# The pin's sources, <apt> = its $1 (default /etc/apt; E2E_HC_APT:
# tests/test_hostcare_vm.sh's fixtures only): every URIs field of every
# <apt>/sources.list.d/*.sources (deb822, the field name in any case,
# folded continuation lines included; e2e-hostcare.sources — the fixture —
# skipped) and every deb / deb-src line of <apt>/sources.list and
# <apt>/sources.list.d/*.list. http(s)://<host>[:port][/…] pins <host>;
# mirror+file:<path> (GitHub's hosted runners:
# mirror+file:/etc/apt/apt-mirrors.txt) pins origin "": apt records no host
# as such an index's site (measured: a Pin: origin "<mirror host>" leaves
# them at 500, CI run 52735531137 upgraded the runner's own packages), and
# "" is what it matches. Its list must still be readable and name only
# http(s) mirrors (one URI per line, tab-separated metadata after it, #
# comments). origin "" also matches the fixture's file: source, so the pin
# always ends with the one specific record Package: pc-hc-e2e, origin "",
# 500 (a specific record beats every general one; no archive has that
# package). Its optional $2 (local target, ruling R50) is the runtime
# package the fixture repo also offers: a second record of that shape,
# Package: <it>, origin "", 500 (every archive site stays at -1, so only
# the fixture's empty copy can be its candidate). Anything else — a remote mirror list (mirror:, mirror+http(s):,
# never fetched here), file:, cdrom:, an unreadable or empty list, a mirror
# that isn't http(s) — fails the freeze closed, naming it and printing every
# URIs / deb line read.
PIN_BODY='{
exec </dev/null
set -euo pipefail
export LC_ALL=C
a="${1:-/etc/apt}"
[[ "$a" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "pin: a bad apt root $a" >&2; exit 2; }
fake="${2:-}"
[ -z "$fake" ] || [[ "$fake" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] || { echo "pin: a bad runtime package name $fake" >&2; exit 2; }
d822=(); lists=()
for f in "$a"/sources.list.d/*.sources; do
  [ -f "$f" ] || continue
  case "${f##*/}" in e2e-hostcare.sources) continue ;; esac
  d822+=("$f")
done
for f in "$a/sources.list" "$a"/sources.list.d/*.list; do [ -f "$f" ] && lists+=("$f"); done
read_from="${d822[*]:-} ${lists[*]:-}"
lines="$( { for f in ${d822[@]+"${d822[@]}"}; do
              awk "tolower(\$0) ~ /^uris:/ {on = 1; print; next}
                   on && /^[ \t]+[^ \t]/ {print; next}
                   /^#/ {next}
                   {on = 0}" "$f"
            done
            for f in ${lists[@]+"${lists[@]}"}; do grep -h -E "^[[:space:]]*deb(-src)?[[:space:]]" "$f" || true; done; } )"
refuse() {
  echo "pin: $1: nothing pinned" >&2
  echo "pin: the URIs / deb lines read from: ${read_from:-(no source file)}" >&2
  if [ -n "$lines" ]; then printf "%s\n" "$lines" | sed "s/^/pin:   /" >&2; else echo "pin:   (none)" >&2; fi
  exit 1
}
host_of() { printf "%s\n" "$1" | sed -n -E "s#^https?://([A-Za-z0-9.-]+)(:[0-9]+)?(/.*)?\$#\1#p"; }
uris="$(printf "%s\n" "$lines" | sed -E -e "s/^[Uu][Rr][Ii][Ss]://" \
  -e "s/^[[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?([^[:space:]]+).*/\3/" | tr "\t" " ")"
sites="" local_site=0
set -f  # the words below are URIs, never globs
for u in $uris; do
  case "$u" in
    mirror+file:*)
      f="${u#mirror+file:}"; f="${f#//}"
      [[ "$f" =~ ^/[A-Za-z0-9._/-]+$ ]] || refuse "the mirror list of $u isn'"'"'t an absolute path"
      [ -f "$f" ] && [ -r "$f" ] || refuse "the mirror list $f ($u) is missing or unreadable"
      n=0
      while read -r m _; do
        case "$m" in ""|"#"*) continue ;; esac
        s="$(host_of "$m")"
        [ -n "$s" ] || refuse "the mirror $m in $f ($u) isn'"'"'t an http(s) URI"
        n=$((n + 1))
      done < "$f"
      [ "$n" -gt 0 ] || refuse "the mirror list $f ($u) names no mirror"
      local_site=1
      ;;
    *)
      s="$(host_of "$u")"
      [ -n "$s" ] || refuse "$u isn'"'"'t an http(s) archive URI or a mirror+file: list"
      sites="$sites $s"
      ;;
  esac
done
sites="$(printf "%s\n" $sites | sed "/^\$/d" | sort -u)"
[ -n "$sites" ] || [ "$local_site" = 1 ] || refuse "no archive site in any apt source"
t="$(mktemp)"
{ echo "# e2e-hostcare freeze (.github/ci/e2e-hostcare-vm.sh): no version from these sites is ever a candidate"
  for s in $sites; do printf "\nPackage: *\nPin: origin \"%s\"\nPin-Priority: -1\n" "$s"; done
  if [ "$local_site" = 1 ]; then printf "\n# mirror+file: sources (apt records no host for them)\nPackage: *\nPin: origin \"\"\nPin-Priority: -1\n"; fi
  printf "\n# the fixture (file:, origin \"\"): the one package that may move\nPackage: pc-hc-e2e\nPin: origin \"\"\nPin-Priority: 500\n"
  if [ -n "$fake" ]; then printf "\n# the fixture'"'"'s empty runtime package (R50): host care must hold it\nPackage: %s\nPin: origin \"\"\nPin-Priority: 500\n" "$fake"; fi; } > "$t"
sudo install -m 0644 "$t" "$a/preferences.d/90-e2e-hostcare"
rm -f "$t"
if [ "$local_site" = 1 ]; then sites="$sites origin-\"\"(mirror+file)"; fi
echo "pinned at -1: $(echo $sites); pc-hc-e2e at 500${fake:+; $fake at 500 (the runtime fake)}"
}'

# Ruling R50 (local target only): the host-care runtime packages in the
# order the fake is picked — moby-tini first (no files anything else needs
# at once if the hold ever failed), then hostcare/src/adapter.rs
# RUNTIME_PACKAGES' order (tests/test_hostcare_vm.sh holds the set equal).
RUNTIME_FAKE_ORDER="moby-tini docker-ce docker-ce-cli containerd containerd.io podman runc crun conmon k3s k3s-selinux
docker-buildx-plugin docker-compose-plugin moby-engine moby-cli moby-containerd moby-runc moby-buildx moby-compose
docker.io docker-cli docker-compose-v2 docker-buildx docker-compose netavark aardvark-dns containers-common
golang-github-containers-common passt slirp4netns catatonit"
# The first of them installed ("ii"): "<name> <version>"; none → exit 1.
RUNTIME_FAKE_BODY='{
exec </dev/null
set -euo pipefail
export LC_ALL=C
inst="$(dpkg-query -W -f "\${Package} \${db:Status-Abbrev} \${Version}\n" | awk "\$2 == \"ii\" {print \$1, \$3}")"
for p in '"$(echo $RUNTIME_FAKE_ORDER)"'; do
  v="$(printf "%s\n" "$inst" | awk -v p="$p" "\$1 == p {print \$2; exit}")"
  [ -z "$v" ] || { printf "%s %s\n" "$p" "$v"; exit 0; }
done
echo "no host-care runtime package is installed" >&2; exit 1
}'

# The kernels hc_old_kernels installs: three of this flavour older than
# the running one AND than every older one already installed (so the keep
# set's "newest older than running" is never ours unless none was there:
# host care then removes only kernels this job added, which putback can
# purge; with two or more older ones installed host care would remove one
# of the host's own: refused), image and modules, downloaded while the
# archive is still a candidate.
DEBS_BODY='{
exec </dev/null
set -euo pipefail
export LC_ALL=C
d="$HOME/e2e-hostcare/debs"; rm -rf "$d"; mkdir -p "$d"; cd "$d"
run="$(uname -r)"; fl="${run#*-}"; fl="${fl#*-}"; abi="${run%-"$fl"}"
[[ "$fl" =~ ^[a-z0-9]+$ ]] && [[ "$abi" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$ ]] || { echo "unexpected kernel release $run" >&2; exit 1; }
older_than() { [ "$1" != "$2" ] && [ "$(printf "%s\n%s\n" "$1" "$2" | sort -V | head -1)" = "$1" ]; }
inst="$(dpkg-query -W -f "\${Package} \${db:Status-Abbrev}\n" "linux-image-[0-9]*" 2>/dev/null | awk "\$2 ~ /^.i/ {print \$1}" \
  | sed -n -E "s/^linux-image-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-$fl\$/\1/p" | sort -V || true)"
floor="$abi" n_old=0
for v in $inst; do if older_than "$v" "$abi"; then n_old=$((n_old + 1)); older_than "$v" "$floor" && floor="$v"; fi; done
[ "$n_old" -le 1 ] || { echo "$n_old kernels older than $run are installed: host care would remove the host'"'"'s own (hc_old_kernels needs at most one)" >&2; exit 1; }
apt_update sudo
older=""
for v in $(apt-cache pkgnames linux-image- | sed -n -E "s/^linux-image-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-$fl\$/\1/p" | sort -u -V); do
  if older_than "$v" "$floor"; then older="$older $v"; fi
done
older="$(printf "%s\n" $older | tail -n 3 | xargs)"
[ "$(printf "%s\n" $older | grep -c . || true)" = 3 ] || { echo "fewer than three $fl kernels older than $floor in the archive: $older" >&2; exit 1; }
for v in $older; do
  apt-get download -q "linux-image-$v-$fl" "linux-modules-$v-$fl" >/dev/null
done
ls -1 "$d"/*.deb | wc -l | grep -qx 6 || { echo "the six kernel .debs did not all download" >&2; exit 1; }
echo "kernel debs for hc_old_kernels: $(echo $older) ($fl)"
}'

# The pin's effect, after the fixture install: what a simulated
# dist-upgrade would install or remove, one "Inst|Remv <package>" line each
# (freeze_one requires exactly "Inst pc-hc-e2e").
EFFECT_BODY='{
exec </dev/null
set -euo pipefail
export LC_ALL=C
o="$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>&1)" || { printf "%s\n" "$o" | tail -n 20 >&2; echo "apt-get -s dist-upgrade failed" >&2; exit 1; }
printf "%s\n" "$o" | awk "\$1 == \"Inst\" || \$1 == \"Remv\" {print \$1, \$2}"
}'

# old_kernels_wanted — E2E_SCENARIOS empty (everything) or naming
# hc_old_kernels (commas and / or spaces, as scenarios.py splits them).
old_kernels_wanted() {
  local s="${E2E_SCENARIOS:-}"
  s="${s//,/ }"
  [ -z "${s// /}" ] || [[ " $s " == *" hc_old_kernels "* ]]
}

# worker_wanted — (vm) E2E_SCENARIOS empty or naming a hc_worker_*
# scenario: vm2 gets Docker (freeze), the install its extras, vm2 joins.
worker_wanted() {
  [ "$TARGET" = vm ] || return 1
  local s="${E2E_SCENARIOS:-}"
  s="${s//,/ }"
  [ -z "${s// /}" ] || [[ " $s " == *" hc_worker_"* ]]
}

# Docker on vm2 for the worker (freeze, before the pin: the archive is
# still a candidate), --no-install-recommends. Records under
# ~/e2e-hostcare/worker-docker what putback removes: `added` (every
# package new to the host, dependencies included), `group-new` (the docker
# group didn't exist), `member-new` (the operator was put in it),
# `dirs-new` (the engine's directories that didn't exist). A package the
# host had whose version the install changed fails the freeze (putback
# couldn't put it back). Run after APT_UPDATE_FN (its apt_update).
DOCKER_BODY='{
exec </dev/null
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
w="$HOME/e2e-hostcare/worker-docker"; rm -rf "$w"; mkdir -p "$w"
pk() { dpkg-query -W -f "\${Package} \${Version} \${db:Status-Abbrev}\n" | awk "\$3 ~ /^.i/ {print \$1, \$2}" | sort; }
pre="$(pk)"
getent group docker >/dev/null || : > "$w/group-new"
: > "$w/dirs-new"
for p in /var/lib/docker /var/lib/containerd /etc/docker; do [ -e "$p" ] || echo "$p" >> "$w/dirs-new"; done
apt_update sudo
sudo apt-get -o DPkg::Lock::Timeout=600 install -y -qq --no-install-recommends docker.io docker-compose-v2 docker-buildx >/dev/null
post="$(pk)"
comm -13 <(printf "%s\n" "$pre" | cut -d" " -f1) <(printf "%s\n" "$post" | cut -d" " -f1) > "$w/added"
changed="$(join <(printf "%s\n" "$pre") <(printf "%s\n" "$post") | awk "\$2 != \$3 {print \$1}" | xargs)"
[ -z "$changed" ] || { echo "installing Docker changed packages the host had: $changed" >&2; exit 1; }
if ! id -nG | tr " " "\n" | grep -qx docker; then sudo usermod -aG docker "$(id -un)"; : > "$w/member-new"; fi
docker_v="$(sudo docker version --format "{{.Server.Version}}")"
echo "Docker $docker_v for the worker: $(grep -c . "$w/added" || true) packages added"
}'

freeze_one() {
  local h="$1" code
  rm -f -- "$D/frozen-$h"
  if marks; then
    # shellcheck disable=SC2016  # expanded on the host
    on "$h" "sudo sh -c 'umask 022; printf \"%s\\n\" \"$RUN host-care e2e in progress\" > $MARKER'" </dev/null \
      || fail "$h: the dirty marker couldn't be written: nothing was changed"
    echo "$h: marked $MARKER ($RUN) before any change"
  fi
  # The harness's own scratch on the host, as the operator: a stdin body
  # (never an rm in the ssh string, like unmark).
  # shellcheck disable=SC2088  # ~ is expanded by the host's sh
  # The worker's record and join flag (vm target) go in the same body.
  printf '%s\n' 'rm -rf ~/e2e-hostcare/debs ~/e2e-hostcare/evidence ~/e2e-hostcare/runtime-fake' 'mkdir -p ~/e2e-hostcare' \
    'rm -rf ~/e2e-hostcare/worker-docker ~/e2e-hostcare/worker-joining' | on "$h" "sh -s"
  # Ruling R50, the local target only (the hosted runner is thrown away; a
  # VM keeps R49's installed-set checks): the runtime package the fixture
  # repo offers again at <installed>+pc99, empty. fake / fake_v stay empty
  # on a VM, and nothing below adds it then.
  local fake="" fake_v="" pick
  if [ "$TARGET" = local ]; then
    pick="$(on "$h" "bash -s" <<<"$RUNTIME_FAKE_BODY")" || fail "$h: no host-care runtime package is installed to offer an upgrade of (R50)"
    read -r fake fake_v <<<"$pick"
    [[ " $(echo $RUNTIME_FAKE_ORDER) " == *" $fake "* ]] && [[ "$fake_v" =~ ^[0-9][A-Za-z0-9.+~:-]*$ ]] \
      || fail "$h: the runtime package picked isn't of the expected shape: $pick"
    echo "$h: the runtime fake (R50): $fake $fake_v installed, the fixture offers $fake_v+pc99"
  fi
  # vm2's Docker for the worker (its packages recorded for putback), while
  # the archive is still a candidate; a new SSH master so the operator's
  # docker group membership counts. The vm target's only (worker_wanted).
  if [ "$h" = vm2 ] && worker_wanted; then
    on "$h" "bash -s" <<<"$APT_UPDATE_FN$DOCKER_BODY" || fail "$h: Docker for the worker (its record in ~/e2e-hostcare/worker-docker)"
    ssh -F "$D/ssh_config" -O exit "$h" >/dev/null 2>&1 || true
    on "$h" 'docker info --format "{{.ServerVersion}}" >/dev/null' </dev/null || fail "$h: the operator can't reach Docker after the install"
  elif [ "$TARGET" = vm ] && [ "$h" = vm2 ]; then
    echo "$h: no hc_worker_* scenario selected (E2E_SCENARIOS): no Docker, no join"
  fi
  # Only when hc_old_kernels runs (no other scenario needs its state):
  # without the .debs it fails closed (its dpkg -i finds none). The vm
  # target's only (e2e_hostcare.py); ha has no such scenario.
  if [ "$TARGET" = vm ] && [ "$h" = vm1 ] && old_kernels_wanted; then
    on "$h" "bash -s" <<<"$APT_UPDATE_FN$DEBS_BODY" || fail "$h: the kernel .debs"
  elif [ "$TARGET" = vm ] && [ "$h" = vm1 ]; then
    echo "$h: hc_old_kernels not selected (E2E_SCENARIOS): no kernel .debs, no installed-kernel refusal"
  fi
  # A failed pin stops the freeze (vm2 isn't frozen then: fail closed; the
  # always() putback puts back what vm1's freeze did and leaves the
  # untouched vm2 as it was).
  on "$h" "bash -s -- $APT${fake:+ $fake}" <<<"$PIN_BODY" || fail "$h: the pin (its sources above)"
  code="$(on "$h" '. /etc/os-release && printf %s "$VERSION_CODENAME"' </dev/null)"
  [[ "$code" =~ ^[a-z]+$ ]] || fail "$h: no VERSION_CODENAME"
  on_root_script "$h" "$FIXTURE" install "$code" $fake $fake_v || fail "$h: the fixture repo"
  on "$h" "$APT_UPDATE_FN"'set -e; apt_update sudo
    sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -o DPkg::Lock::Timeout=600 install -y -qq pc-hc-e2e=1.0 >/dev/null
    [ "$(dpkg-query -W -f "\${Version}" pc-hc-e2e)" = 1.0 ]
    apt-cache policy pc-hc-e2e | grep -q -E "^[[:space:]]+Candidate: 1\.1$"' </dev/null \
    || fail "$h: pc-hc-e2e 1.0 isn't installed with 1.1 its candidate"
  if [ -n "$fake" ]; then
    # Still the installed version (nothing installed it), the fake its candidate.
    on "$h" "[ \"\$(dpkg-query -W -f '\${Version}' $fake)\" = '$fake_v' ] && apt-cache policy $fake | grep -q -F -x '  Candidate: $fake_v+pc99'" </dev/null \
      || fail "$h: $fake isn't $fake_v with the fixture's $fake_v+pc99 its candidate"
  fi
  # The pin's effect: nothing real may upgrade, only the fixture (and, R50,
  # its runtime fake: both, nothing else).
  local eff want="Inst pc-hc-e2e"
  [ -z "$fake" ] || want="$(printf 'Inst %s\n' pc-hc-e2e "$fake" | LC_ALL=C sort)"
  eff="$(on "$h" "bash -s" <<<"$EFFECT_BODY")" || fail "$h: the effect check (apt-get -s dist-upgrade) failed"
  [ "$(printf '%s\n' "$eff" | LC_ALL=C sort)" = "$want" ] \
    || fail "$h: with the pin a dist-upgrade would change more than $(echo $want | sed 's/Inst //g; s/ / and /') (or not it): $(printf '%s\n' "$eff" | head -n 40 | xargs)"
  echo "$h: the pin holds: a dist-upgrade would change only $(echo $want | sed 's/Inst //g; s/ / and /')"
  bash "$PRIOR" snapshot "$h" frozen
  if [ -n "$fake" ]; then
    on "$h" "printf '%s %s\n' $fake '$fake_v' > ~/e2e-hostcare/runtime-fake" </dev/null || fail "$h: the runtime fake's state"
  fi
  echo "$h: frozen (pc-hc-e2e 1.0, the archive pinned, the fixture repo offers 1.1${fake:+; $fake $fake_v with $fake_v+pc99 offered})"
}

freeze() {
  local h
  for h in $(hosts); do freeze_one "$h"; done
}

# ── install ──────────────────────────────────────────────
# domain_ok <d> — the domain goes into remote command lines: ^[a-z0-9.-]+$,
# no empty label, no leading / trailing dot or hyphen.
domain_ok() {
  [[ "$1" =~ ^[a-z0-9.-]+$ ]] && [[ "$1" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
    || fail "the domain isn't of the expected shape (^[a-z0-9.-]+\$, dotted labels)"
}

install() {
  # rc: a step's exit through `|| rc=$?` (set -e with pipefail would end
  # install at the failed pipeline itself, before its FAIL line).
  local h d email rc
  h="$(primary)"
  mkdir -p "$D"
  if [ "$TARGET" = vm ]; then
    d="$(jq -er .domain "$D/inventory.json")"
    domain_ok "$d"
    # The rm a stdin body (never in the ssh string), then the tar stream.
    # shellcheck disable=SC2088  # ~ is expanded by the host's sh
    printf '%s\n' 'rm -rf ~/portcullis' 'mkdir ~/portcullis' | on vm1 "sh -s" || fail "vm1's checkout couldn't be reset"
    git archive --format=tar HEAD | on vm1 'tar -C ~/portcullis -xf -'
    vm_images
    vm_test_binary
    vm_env "$d"
    # The harness-only patch of the copy on vm1 (e2e-ha-vm-setup.sh's: the
    # ACME CA is Pebble, never Let's Encrypt), checked to have matched.
    on vm1 "cd ~/portcullis && python3 - scripts/lib/config.sh" <<'PY' || fail "the harness patch of config.sh matched nothing"
import sys
p = sys.argv[1]; s = open(p).read(); o = s
s = s.replace('''  # Traefik's DNS-01 provider (lego): hetzner-cloud''', '''  [ -z "${E2E_HA_VM_ACME_CA:-}" ] || ca_server="$E2E_HA_VM_ACME_CA"  # e2e-hostcare harness
  # Traefik's DNS-01 provider (lego): hetzner-cloud''', 1)
assert s != o
open(p, 'w').write(s)
PY
    email="admin@$d"
  else
    d="${PORTCULLIS_DOMAIN:?}"; domain_ok "$d"; email="ci@$d"
    local_env
  fi
  # Both go into a remote command line: strict shapes only.
  [[ "$email" =~ ^[a-z0-9._-]+@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
    || fail "the e-mail address isn't of the expected shape"
  override "$h"
  # shellcheck disable=SC2088  # the host's shell expands ~
  on "$h" "~/e2e-hostcare/pc init --env-only --runtime docker --non-interactive --domain $d --email $email --dns-provider none --no-config-repo" </dev/null 2>&1 | redact | tail -10 || rc=$?
  [ "${rc:-0}" = 0 ] || fail "init --env-only on $h"
  # .env carries everything the CI shape needs, so hostcare's own
  # ./portcullis runs (env -i: .env + docker-compose.override.yml only) see
  # the same stack: the CI keys, and the domains service's fake provider
  # and zone (build-and-test's shape: the records check answers from it,
  # so status can come out clean — the post-boot health check is its exit 0).
  on "$h" "cd $(ck) && bash -c 'source scripts/lib/common.sh && while IFS== read -r k v; do [ -n \"\$k\" ] && env_set \"\$k\" \"\$v\"; done < ~/e2e-hostcare/dotenv'" </dev/null \
    || fail "the CI keys into .env on $h"
  if worker_wanted; then worker_extras "$h"; fi
  on "$h" "cd $(ck) && printf 'tls:\n  certificates:\n    - certFile: /certs/server.crt\n      keyFile: /certs/server.key\n' > traefik/dynamic/ci-certs.yml" </dev/null
  local t0; t0=$(date +%s)
  # --skip-dns: init writes the records before it starts the stack, and the
  # fake provider's zone is served by the domains service itself (not up
  # yet: "no route to host", CI run 52766035423); the records go in with
  # dns setup once the stack runs (e2e-mail's order).
  # shellcheck disable=SC2088
  on "$h" "~/e2e-hostcare/pc init --runtime docker --non-interactive --no-config-repo --skip-dns" </dev/null 2>&1 | redact | tail -30 || rc=$?
  [ "${rc:-0}" = 0 ] || fail "init on $h"
  # shellcheck disable=SC2088
  on "$h" "~/e2e-hostcare/pc dns setup --yes" </dev/null 2>&1 | redact | tail -20 || rc=$?
  [ "${rc:-0}" = 0 ] || fail "dns setup on $h (the fake provider's records)"
  echo "init: $(( $(date +%s) - t0 )) s" | tee -a "$SUMMARY"
  status_wait "$h" 600
  echo "PASS: installed on $h (Docker, single server, ./portcullis status exit 0)"
}

# worker_extras <primary> — (with the worker, before the full init) the
# Hub's only template source the CI template echo (tests/e2e/apps/echo,
# a local source seeded into hub_data as e2e-servers-setup.sh does:
# hc_worker_ops_block's app on vm2) and COMPOSE_PROFILES=monitoring in
# .env alone (hc_worker_metrics' Prometheus; never in ~/e2e-hostcare/env:
# the wrapper exports it, and an exported value would hide link init's wg).
ALPINE="docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
worker_extras() {
  local h="$1"
  tar -C tests/e2e/apps -cf - echo | on "$h" "cd $(ck) && docker volume create --label com.docker.compose.project=portcullis --label com.docker.compose.volume=hub_data portcullis_hub_data >/dev/null && docker run --rm -i --network none -v portcullis_hub_data:/data $ALPINE sh -c 'mkdir -p /data/repos/ci && tar -C /data/repos/ci -xf - && printf \"sources:\\n  - name: ci\\n    url: \\\"\\\"\\n    path: /data/repos/ci\\n\" > /data/state.yaml && chown -R 10001:10001 /data && chmod 600 /data/state.yaml'" \
    || fail "$h: the CI template source in hub_data"
  on "$h" "cd $(ck) && bash -c 'source scripts/lib/common.sh && env_set COMPOSE_PROFILES monitoring'" </dev/null \
    || fail "$h: COMPOSE_PROFILES=monitoring into .env"
  echo "PASS: $h: the CI template echo as the Hub's source, COMPOSE_PROFILES=monitoring (the worker's scenarios)"
}

# status_wait <host> <s> — ./portcullis status exits 0 within <s> (what
# hostcare's post-boot health check asks for; contract §21.13).
status_wait() {
  local h="$1" t0=$SECONDS
  # shellcheck disable=SC2088
  until on "$h" "~/e2e-hostcare/pc status --json" </dev/null > "$D/status.json" 2>/dev/null; do
    if (( SECONDS - t0 >= $2 )); then
      on "$h" "~/e2e-hostcare/pc status" </dev/null 2>&1 | redact | tail -60 || true
      fail "$h: ./portcullis status doesn't exit 0 after $2 s"
    fi
    sleep 10
  done
}

# override <host> — docker-compose.override.yml (hostcare's runs read it
# too, COMPOSE_FILE unset), kept as ~/e2e-hostcare/override.base.yml:
# hc_boot_hold adds to it and putback puts it back. The domains service as
# e2e-mail's (the testprovider build, its fake zone on :8053 that the
# records check reads, the zone's API for the dns tool); the Hub takes the
# CI virtual authenticator (hc_hub_reboot_request's fresh sign-in); on vm1
# Traefik trusts Pebble's TLS CA (e2e-ha-vm-setup.sh's fixtures).
override() {
  local traefik=""
  # shellcheck disable=SC2016  # ${HOME}: compose interpolates it
  [ "$1" != vm1 ] || traefik='  traefik:
    environment:
      LEGO_CA_CERTIFICATES: /run/e2e-hostcare/pebble-ca.crt
    volumes:
      - ${HOME}/e2e-ha/pebble/ca.crt:/run/e2e-hostcare/pebble-ca.crt:ro
'
  on "$1" "mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/override.base.yml && cp ~/e2e-hostcare/override.base.yml $(ck)/docker-compose.override.yml" <<YML
services:
${traefik}  hub:
    environment:
      HUB_DEV: "1"
      HUB_SIGNIN_EXTRA_AUTHENTICATORS: /run/portcullis/signin/extra-authenticators.json
    volumes:
      - ./tests/e2e/fixtures/virtual-authenticators.json:/run/portcullis/signin/extra-authenticators.json:ro
  domains:
    build:
      args:
        GO_TAGS: testprovider
    environment:
      DOMAINS_RESOLVERS: 127.0.0.1:8053
      DOMAINS_FAKEDNS_API_ADDR: ":8054"
    networks:
      domains-egress:
        ipv4_address: 172.30.87.53
  dns-tool:
    environment:
      DOMAINS_RESOLVERS: 172.30.87.53:8053
      DOMAINS_FAKEDNS_REMOTE: http://172.30.87.53:8054
networks:
  domains-egress:
    ipam:
      config:
        - subnet: 172.30.87.0/24
YML
}

# The keys every target's .env gets (dotenv): the fake provider for the
# main domain (records into the domains service's zone), CAA off (Pebble
# isn't Let's Encrypt), staging, the public address the records say; core's
# images built from this commit (PORTCULLIS_CORE_IMAGES=local: hostcare's
# own ./portcullis runs see .env only).
DOTENV_COMMON='PORTCULLIS_CORE_IMAGES=local
DNS_PROVIDER=fake
FAKE_API_TOKEN=e2e-hostcare-fake-token-0123456789
PORTCULLIS_TESTPROVIDER=1
DNS_CAA=false
ACME_STAGING=true
'

vm_images() {
  local imgs=() sum
  [ -z "${HUB_LOCAL:-}" ] || imgs+=("${HUB_IMAGE:?}")
  [ -z "${KEYCLOAK_LOCAL:-}" ] || imgs+=("${KEYCLOAK_IMAGE:?}")
  # The worker's relays (the Hub runs one per routed app on a worker): the
  # CI relay built with the Hub (the Hub takes only a digest or :edge).
  if [ -n "${HUB_LOCAL:-}" ] && worker_wanted; then imgs+=("${RELAY_IMAGE:?}"); fi
  [ "${#imgs[@]}" -gt 0 ] || return 0
  mkdir -p "$D"
  docker save "${imgs[@]}" | gzip -1 > "$D/hc-images.tgz"
  sum="$(sha256sum "$D/hc-images.tgz" | cut -d' ' -f1)"
  # The load, then the archive removed as a stdin body (never an rm in the
  # ssh string), also after a failed load (it is only our /tmp copy).
  local lrc=0
  on vm1 "cat > /tmp/e2e-hc-images.tgz && [ \"\$(sha256sum /tmp/e2e-hc-images.tgz | cut -d' ' -f1)\" = $sum ] && gunzip -c /tmp/e2e-hc-images.tgz | docker load -q" < "$D/hc-images.tgz" || lrc=$?
  printf '%s\n' 'rm -f /tmp/e2e-hc-images.tgz' | on vm1 "sh -s" || fail "the image archive removed on vm1"
  rm -f -- "$D/hc-images.tgz"
  [ "$lrc" = 0 ] || fail "the images into vm1's Docker (exit $lrc)"
  echo "PASS: ${imgs[*]} in vm1's Docker"
}

# vm_test_binary — ruling R24: hostcare/Dockerfile with HOSTCARE_TEST_BUILD=1
# (the test-hooks build: the clock offset file only, real reboots), its
# binary for vm1's CPU staged at ~/e2e-hostcare/hostcare-test; the scenarios
# swap it in after each ./portcullis host enable.
vm_test_binary() {
  local arch id sum h built=""
  docker build --build-arg HOSTCARE_TEST_BUILD=1 -t portcullis-hostcare:e2e-test -f hostcare/Dockerfile hostcare >/dev/null
  # vm1, and vm2 when it joins as the worker (its host care is swapped too).
  for h in vm1 $(if worker_wanted; then echo vm2; fi); do
    case "$(on "$h" 'uname -m' </dev/null)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) fail "$h: no hostcare binary for its CPU" ;; esac
    id="$(docker create "portcullis-hostcare:e2e-test")"
    docker cp "$id:/hostcare-linux-$arch" "$D/hostcare-test" >/dev/null
    docker rm "$id" >/dev/null
    sum="$(sha256sum "$D/hostcare-test" | cut -d' ' -f1)"
    on "$h" "mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/hostcare-test.tmp && [ \"\$(sha256sum ~/e2e-hostcare/hostcare-test.tmp | cut -d' ' -f1)\" = $sum ] && chmod 0755 ~/e2e-hostcare/hostcare-test.tmp && mv ~/e2e-hostcare/hostcare-test.tmp ~/e2e-hostcare/hostcare-test" < "$D/hostcare-test" \
      || fail "$h: the test-hooks hostcare wasn't staged"
    rm -f -- "$D/hostcare-test"
    built="$built $h"
  done
  echo "PASS: the test-hooks hostcare staged on$built ($sum)"
}

# The helpers on the primary, both targets: ~/e2e-hostcare/pc (./portcullis
# in the checkout, with the CI environment), dotenv (the keys init's .env
# gets, so hostcare's env -i runs see them too) and hubapi (the Hub's admin
# API as Traefik calls it: hubapi <METHOD> </api/…>, the body on stdin;
# prints the HTTP status, then the answer).
helpers() { # helpers <host> <checkout>
  on "$1" "mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/hubapi && chmod 700 ~/e2e-hostcare/hubapi" <<EOF
#!/bin/bash
# e2e-hostcare harness (.github/ci/e2e-hostcare-vm.sh): the Hub's admin API.
set -euo pipefail
m="\$1" p="\$2"
[[ "\$m" =~ ^(GET|PUT|POST)\$ ]] && [[ "\$p" =~ ^/api/[A-Za-z0-9/_?=.-]*\$ ]] || { echo "usage: hubapi GET|PUT|POST /api/…" >&2; exit 2; }
cd $2
id="\$(docker ps -q --filter label=com.docker.compose.project=portcullis --filter label=com.docker.compose.service=hub)"
[ -n "\$id" ] || { echo "the Hub isn't running" >&2; exit 1; }
ip="\$(docker inspect -f '{{(index .NetworkSettings.Networks "portcullis").IPAddress}}' "\$id")"
out="\$(mktemp)"; trap 'rm -f "\$out"' EXIT
body=(); [ "\$m" = GET ] || body=(--data-binary @-)
code="\$(curl -sS -o "\$out" -w '%{http_code}' -X "\$m" --max-time 60 -H 'Content-Type: application/json' \\
  -H @<(printf 'X-Portcullis-Proxy-Secret: %s\nX-Forwarded-User: admin\n' "\$(grep '^HUB_PROXY_SECRET=' .env | cut -d= -f2-)") \\
  "\${body[@]}" "http://\$ip:8888\$p")"
echo "\$code"; cat "\$out"
EOF
}

vm_env() {
  local d="$1" pub priv
  pub="$(jq -er '.vms[] | select(.vm == "vm1") | .public' "$D/inventory.json")"
  priv="$(jq -er '.vms[] | select(.vm == "vm1") | .private' "$D/inventory.json")"
  # dotenv: the keys .env gets (E2E_HA_VM_ACME_CA included: the patched
  # config.sh reads it from the CLI's environment, the wrapper's env).
  {
    printf '%s' "$DOTENV_COMMON"
    printf 'PORTCULLIS_PUBLIC_IPV4=%s\nPORTCULLIS_PUBLIC_IPV6=\nE2E_HA_VM_ACME_CA=https://%s:14443/dir\n' "$pub" "$priv"
    [ -z "${HUB_LOCAL:-}" ] || printf 'HUB_IMAGE=%s\n' "$HUB_IMAGE"
    if [ -n "${HUB_LOCAL:-}" ] && worker_wanted; then printf 'RELAY_IMAGE=%s\n' "$RELAY_IMAGE"; fi
    [ -z "${KEYCLOAK_LOCAL:-}" ] || printf 'KEYCLOAK_IMAGE=%s\n' "$KEYCLOAK_IMAGE"
  } | on vm1 'umask 077; mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/dotenv && cp ~/e2e-hostcare/dotenv ~/e2e-hostcare/env
    printf "%s\n" "#!/bin/bash" "set -a; . ~/e2e-hostcare/env; set +a" "cd ~/portcullis && exec ./portcullis \"\$@\"" > ~/e2e-hostcare/pc && chmod 700 ~/e2e-hostcare/pc'
  : "$d"
  # shellcheck disable=SC2016  # the host's $HOME
  helpers vm1 '$HOME/portcullis'
}

local_env() {
  local k
  for k in PORTCULLIS_DOMAIN PORTCULLIS_PUBLIC_IPV4; do [ -n "${!k:-}" ] || fail "$k is empty"; done
  {
    printf '%s' "$DOTENV_COMMON"
    printf 'PORTCULLIS_PUBLIC_IPV4=%s\nPORTCULLIS_PUBLIC_IPV6=\n' "$PORTCULLIS_PUBLIC_IPV4"
    [ -z "${HUB_LOCAL:-}" ] || printf 'HUB_IMAGE=%s\n' "$HUB_IMAGE"
    [ -z "${KEYCLOAK_LOCAL:-}" ] || printf 'KEYCLOAK_IMAGE=%s\n' "$KEYCLOAK_IMAGE"
  } | (umask 077; mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/dotenv)
  printf '%s\n' "#!/bin/bash" "cd $(printf '%q' "$PWD") && exec ./portcullis \"\$@\"" > ~/e2e-hostcare/pc
  chmod 700 ~/e2e-hostcare/pc
  helpers local "$(printf '%q' "$PWD")"
}

# ── join (vm) ────────────────────────────────────────────
# vm2 joins vm1 as a Docker worker (contract §17.7), as e2e-servers-worker.sh
# joins its workers: the join code only ever in a 0600 file of a 0700 dir
# under $D and on worker join's stdin.
join() {
  [ "$TARGET" = vm ] || fail "join: the VM pair only (vm2 joins vm1)"
  if ! worker_wanted; then echo "join: no hc_worker_* scenario selected (E2E_SCENARIOS): vm2 doesn't join"; return 0; fi
  local d priv i cdir jout jrc=0 py="${E2E_PY:-python3}"
  d="$(jq -er .domain "$D/inventory.json")"; domain_ok "$d"
  priv="$(jq -er '.vms[] | select(.vm == "vm1") | .private' "$D/inventory.json")"
  [[ "$priv" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "vm1's private address isn't an IPv4 address"
  on vm2 'docker info --format "{{.ServerVersion}}" >/dev/null' </dev/null || fail "vm2 has no Docker (freeze installs it with the worker)"
  # 1. The link role on vm1 (the tunnel the agent dials, 51821/udp).
  # shellcheck disable=SC2088  # the host's shell expands ~
  { on vm1 "~/e2e-hostcare/pc link init" </dev/null 2>&1 | redact | tail -10; } || fail "link init on vm1"
  for i in $(seq 1 40); do
    # shellcheck disable=SC2088
    on vm1 "~/e2e-hostcare/pc link status --json" </dev/null 2>/dev/null | jq -e '.up' >/dev/null && break
    [ "$i" -lt 40 ] || fail "vm1's link isn't up after link init"
    sleep 3
  done
  # 2. vm2's checkout (the flag first: putback leaves even a half join).
  on vm2 'mkdir -p ~/e2e-hostcare && : > ~/e2e-hostcare/worker-joining' </dev/null
  # The rm a stdin body (never in the ssh string).
  # shellcheck disable=SC2088  # ~ is expanded by the host's sh
  printf '%s\n' 'rm -rf ~/portcullis' 'mkdir ~/portcullis' | on vm2 "sh -s"
  git archive --format=tar HEAD | on vm2 'tar -C ~/portcullis -xf -'
  local agent_env=""
  if [ -n "${AGENT_IMAGE:-}" ]; then
    [[ "$AGENT_IMAGE" =~ ^[A-Za-z0-9./:@_-]+$ ]] || fail "AGENT_IMAGE isn't of the expected shape"
    agent_env="AGENT_IMAGE=$AGENT_IMAGE"
    if docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1; then
      local sum
      docker save "$AGENT_IMAGE" | gzip -1 > "$D/hc-agent.tgz"
      sum="$(sha256sum "$D/hc-agent.tgz" | cut -d' ' -f1)"
      on vm2 "cat > /tmp/e2e-hc-agent.tgz && [ \"\$(sha256sum /tmp/e2e-hc-agent.tgz | cut -d' ' -f1)\" = $sum ] && gunzip -c /tmp/e2e-hc-agent.tgz | docker load -q" < "$D/hc-agent.tgz" \
        || fail "the agent image into vm2's Docker"
      printf '%s\n' 'rm -f /tmp/e2e-hc-agent.tgz' | on vm2 "sh -s" \
        || fail "the agent image's archive removed on vm2"
      rm -f -- "$D/hc-agent.tgz"
      echo "PASS: $AGENT_IMAGE in vm2's Docker"
    fi
  fi
  # The agent reaches the join code's host (the domain) at vm1's private
  # address; ~/e2e-hostcare/pc: ./portcullis with the agent image.
  printf 'services:\n  agent:\n    extra_hosts:\n      - "%s:%s"\n' "$d" "$priv" | on vm2 'cat > ~/portcullis/docker-compose.worker.override.yml'
  printf '%s\n' "$agent_env" | on vm2 'umask 077; cat > ~/e2e-hostcare/env
    printf "%s\n" "#!/bin/bash" "set -a; . ~/e2e-hostcare/env; set +a" "cd ~/portcullis && exec ./portcullis \"\$@\"" > ~/e2e-hostcare/pc && chmod 700 ~/e2e-hostcare/pc'
  # 3. Server vm2 on vm1's Hub; the code into a 0600 file (O_EXCL) of a
  # 0700 dir, never printed.
  [ -x "$py" ] || command -v "$py" >/dev/null || py=python3
  cdir="$(mktemp -d "$D/join.XXXXXX")"
  local arc=0
  { E2E_HOSTCARE_TARGET=vm PYTHONUNBUFFERED=1 "$py" -u tests/e2e/e2e_hostcare.py add-worker "$cdir/code" 2>&1 | redact; } || arc=$?
  if [ "$arc" != 0 ] || [ ! -s "$cdir/code" ]; then
    rm -rf -- "$cdir"; fail "server vm2 wasn't added on vm1's Hub"
  fi
  # 4. worker join on vm2, the code on its stdin.
  # shellcheck disable=SC2088
  jout="$(on vm2 "~/e2e-hostcare/pc worker join --runtime docker" < "$cdir/code" 2>&1)" || jrc=$?
  rm -rf -- "$cdir"
  case "$jout" in *pcj1.*) fail "the join code reached worker join's output (not printed)" ;; esac
  printf '%s\n' "$jout" | redact | tail -30
  [ "$jrc" = 0 ] || fail "worker join on vm2: exit $jrc"
  # hostcare's own ./portcullis runs on vm2 (env -i: .env only) see the agent image too.
  [ -z "$agent_env" ] || on vm2 "cd ~/portcullis && bash -c 'source scripts/lib/common.sh && env_set AGENT_IMAGE $AGENT_IMAGE'" </dev/null \
    || fail "AGENT_IMAGE into vm2's .env"
  # host enable on vm2 builds hostcare from this commit, as on vm1.
  on vm2 "cd ~/portcullis && bash -c 'source scripts/lib/common.sh && env_set PORTCULLIS_CORE_IMAGES local'" </dev/null \
    || fail "PORTCULLIS_CORE_IMAGES=local into vm2's .env"
  # 5. Ready on both sides.
  local srv
  for _ in $(seq 1 60); do
    # shellcheck disable=SC2088
    srv="$(on vm1 '~/e2e-hostcare/hubapi GET /api/servers/vm2' </dev/null 2>/dev/null || true)"
    # shellcheck disable=SC2088
    if on vm2 "~/e2e-hostcare/pc worker status --json" </dev/null 2>/dev/null | jq -e '.agent.state == "ready" and .agent.server_id == "vm2"' >/dev/null \
      && [ "${srv%%$'\n'*}" = 200 ] && printf '%s\n' "$srv" | sed 1d | jq -e '.state == "ready"' >/dev/null; then
      echo "PASS: vm2 joined vm1 as a Docker worker (agent ready, the Hub's server vm2 ready)" | tee -a "$SUMMARY"
      return 0
    fi
    sleep 5
  done
  # shellcheck disable=SC2088
  on vm2 "~/e2e-hostcare/pc worker status" </dev/null 2>&1 | redact | tail -20 || true
  fail "vm2's agent / the Hub's server vm2 not ready within 300 s"
}

# ── run ──────────────────────────────────────────────────
run() {
  local py="${E2E_PY:-python3}"
  [ -x "$py" ] || command -v "$py" >/dev/null || py=python3
  E2E_HOSTCARE_TARGET="$TARGET" E2E_HOSTCARE_CHECKOUT="$PWD" PYTHONUNBUFFERED=1 "$py" -u tests/e2e/e2e_hostcare.py 2>&1 | redact
  return "${PIPESTATUS[0]}"
}

# ── putback ──────────────────────────────────────────────
# Steps 1–4 on one host (as the operator, root through sudo): $1 = the
# checkout. Prints "putback-ok" last when every step succeeded.
PUTBACK_BODY='{
exec </dev/null
set -uo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
ck="$1"; rc=0
# The apt root the pin was written under (freeze: the same E2E_HC_APT).
apt="${2:-/etc/apt}"
[[ "$apt" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "putback: a bad apt root $apt"; exit 0; }
# What turns host care off in step 1: docker (the CLI, or hostcare itself)
# or kubernetes (nodeagent, the ha target).
carrier="${3:-docker}"
case "$carrier" in docker|kubernetes) ;; *) echo "putback: a bad carrier $carrier"; exit 0 ;; esac
say() { echo "putback: $*"; }
step() { local what="$1"; shift; if "$@"; then say "$what"; else say "FAILED: $what"; rc=1; fi; }
ev="$HOME/e2e-hostcare/evidence"; mkdir -p "$ev"
for f in hostcare-data/host/status.json monitoring/textfile/host.prom; do
  [ -f "$ck/$f" ] && cp -- "$ck/$f" "$ev/${f##*/}" 2>/dev/null
done
# A worker'"'"'s status.json (the agent'"'"'s tree: root reads it).
if sudo test -f "$ck/worker-data/hostcare/status.json"; then sudo cat -- "$ck/worker-data/hostcare/status.json" > "$ev/status.json" 2>/dev/null; fi
# The harness extras (e2e_hostcare.py): the app container, the ready unit,
# the clock hook, the CI override back to its base.
if command -v docker >/dev/null 2>&1; then docker rm -f e2e-hc-app >/dev/null 2>&1 || true; fi
gone=0
for u in /etc/systemd/system/e2e-hostcare-*.service; do
  [ -e "$u" ] || continue
  sudo systemctl disable --now "${u##*/}" >/dev/null 2>&1; sudo rm -f -- "$u"; gone=1; say "removed $u"
done
if [ -e /etc/systemd/system/portcullis-host.service.d ]; then
  sudo rm -f /etc/systemd/system/portcullis-host.service.d/90-e2e-clock.conf
  sudo rmdir /etc/systemd/system/portcullis-host.service.d && say "removed the clock hook" || { say "FAILED: /etc/systemd/system/portcullis-host.service.d holds other files"; rc=1; }
  gone=1
fi
[ "$gone" = 0 ] || sudo systemctl daemon-reload
sudo rm -f /var/lib/e2e-hostcare/clock-offset
# The HA scenarios'"'"' (tests/e2e/ha/hostcare-node.sh): the reboot-required
# file only when the harness made it (its flag under /run/e2e-hostcare),
# the probe unit, and the unit name held by a sleep of its own (never
# nodeagent'"'"'s hostcare unit: only one whose command is that sleep).
[ ! -e /run/e2e-hostcare/reboot-required ] || { sudo rm -f /run/reboot-required; say "removed the harness'"'"'s /run/reboot-required"; }
if command -v systemctl >/dev/null 2>&1; then
  sudo systemctl stop e2e-hc-probe.service >/dev/null 2>&1 || true
  case "$(sudo systemctl show -p ExecStart --value portcullis-nodeagent-hostcare.service 2>/dev/null)" in
    *"argv[]=/bin/sleep 1171 "*) sudo systemctl stop portcullis-nodeagent-hostcare.service; say "stopped the harness'"'"'s held unit" ;;
  esac
fi
sudo rm -rf /run/e2e-hostcare
[ ! -f "$HOME/e2e-hostcare/override.base.yml" ] || [ ! -d "$ck" ] || cp -- "$HOME/e2e-hostcare/override.base.yml" "$ck/docker-compose.override.yml"
# 0. a joined worker leaves (its apps down, the agent'"'"'s identity wiped,
# worker-data removed), before host care goes.
if [ -f "$ck/.env" ] && grep -qx "PORTCULLIS_ROLE=worker" "$ck/.env"; then
  step "0. ./portcullis worker leave --yes" "$HOME/e2e-hostcare/pc" worker leave --yes
fi
# 1. host care off.
# R58: a running host-care run is never stopped (its package step would
# get the SIGTERM). hc_quiet: the timer and the request path stopped, the
# services waited for (20 x 30 s); still busy (or a state unreadable) =
# the timer and path back as they were, FAILED, 1. hc_back: each one that
# was active and is still enabled started again (after a failed disable).
hc_state() { sudo systemctl show --property=ActiveState --value "$1" 2>/dev/null || true; }
hc_idle() {
  local u
  for u in portcullis-host.service portcullis-host-boot.service; do
    case "$(hc_state "$u")" in inactive|failed) ;; *) return 1 ;; esac
  done
}
hc_back() {
  local u
  for u in $was; do
    sudo systemctl is-enabled --quiet "$u" 2>/dev/null || continue
    sudo systemctl start "$u" >/dev/null 2>&1 || say "FAILED: 1. couldn'"'"'t start $u again"
  done
}
hc_quiet() {
  local u n=0
  was=""
  for u in portcullis-host.timer portcullis-host-request.path; do
    case "$(hc_state "$u")" in active|activating|reloading) was="$was $u" ;; esac
  done
  sudo systemctl stop portcullis-host.timer portcullis-host-request.path >/dev/null 2>&1 || true
  while ! hc_idle && [ "$n" -lt 20 ]; do n=$((n + 1)); sleep 30; done
  hc_idle && return 0
  hc_back
  say "FAILED: 1. a host-care run is still going after 10 min (or its state is unreadable): nothing was changed (never stopped mid-run)"
  return 1
}
na=/usr/local/lib/portcullis/nodeagent hc_busy=0
if [ "$carrier" = kubernetes ]; then
  # nodeagent'"'"'s own disable (hostcare disable with prior.json, then its
  # directory, config and binary; a failure keeps what it says). R64 / R65:
  # its hostcare unit is never stopped, and a disable waits for it up to
  # 1 h itself, past this step'"'"'s limit. So the unit is waited for here
  # first (its ActiveState every 10 s, 300 s at most; unreadable = at
  # once), then ONE disable bounded at 180 s (TERM: nodeagent stops
  # waiting, the unit runs on). Still busy, unreadable or a failed
  # disable = FAILED, nothing more removed (the marker stays). A run that
  # may still be going (the unit busy or unreadable, the disable'"'"'s 6 or
  # its timeout 124 / 137), or any other failed disable after which the
  # node does not read off, also skips steps 2-3 (hc_busy: no apt or purge
  # beside a running package step or a half-off host care); the golden
  # fallback takes the VM.
  if ! sudo test -x "$na"; then
    say "FAILED: 1. no nodeagent at $na"; rc=1
  else
    s="$(sudo timeout -k 5 30 "$na" hostcare state 2>/dev/null)" || s=unreadable
    if [ "$s" = off ]; then
      say "1. host care was off (nodeagent hostcare state)"
    else
      nu=portcullis-nodeagent-hostcare.service end=$(( $(date +%s) + 300 ))
      while :; do
        us="$(sudo timeout 10 systemctl show -p ActiveState --value "$nu" 2>/dev/null)" || us=""
        case "$us" in
          inactive|failed) us=idle; break ;;
          active|activating|deactivating|reloading|maintenance|refreshing)
            [ "$(date +%s)" -lt "$end" ] || break
            sleep 10 ;;
          *) us=unreadable; break ;;
        esac
      done
      if [ "$us" = unreadable ]; then
        say "FAILED: 1. the state of $nu can not be read: nothing was changed (never stopped mid-run)"; rc=1; hc_busy=1
      elif [ "$us" != idle ]; then
        say "FAILED: 1. a host-care run is still going ($nu $us) after 300 s: nothing was changed (never stopped mid-run)"; rc=1; hc_busy=1
      else
        drc=0; sudo timeout -k 30 180 "$na" hostcare disable || drc=$?
        case "$drc" in 6|124|137) hc_busy=1 ;; esac
        s2="$(sudo timeout -k 5 30 "$na" hostcare state 2>/dev/null)" || s2=unreadable
        # Any other failed disable that leaves the node not reading off
        # (on, incomplete, unreadable) skips steps 2-3 too.
        [ "$drc" = 0 ] || [ "$s2" = off ] || hc_busy=1
        if [ "$drc" = 0 ] && [ "$s2" = off ]; then say "1. nodeagent hostcare disable (it read $s)"
        else say "FAILED: 1. nodeagent hostcare disable: exit $drc, it reads $s2 (nothing more removed)"; rc=1; fi
      fi
    fi
  fi
elif [ -x "$ck/portcullis" ] && [ -f "$ck/.env" ]; then
  # The CLI waits for a run itself (up to an hour, past this step'"'"'s
  # limit): the bounded pre-wait first, so a run still going is a FAILED
  # step (marker, golden fallback), never a killed one.
  if ! hc_quiet; then rc=1; hc_busy=1
  elif "$HOME/e2e-hostcare/pc" host disable; then say "1. ./portcullis host disable"
  else hc_back; say "FAILED: 1. ./portcullis host disable"; rc=1; hc_busy=1; fi
elif sudo test -e /var/lib/portcullis-hostcare/prior.json -o -L /var/lib/portcullis-hostcare/prior.json; then
  # Its units, config and binary go only after hostcare disable put the
  # host back; a failed one keeps everything (prior.json included) for the
  # marker / golden fallback, never a half-removed host care.
  if ! hc_quiet; then rc=1; hc_busy=1
  elif sudo /usr/local/lib/portcullis/hostcare disable; then
    say "1. hostcare disable (no CLI)"
    # Nothing is stopped here: the timer and path are, the services idle.
    for u in portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service; do
      [ -e "/etc/systemd/system/$u" ] || continue
      sudo systemctl disable "$u" >/dev/null 2>&1; sudo systemctl disable --runtime "$u" >/dev/null 2>&1
      sudo rm -f "/etc/systemd/system/$u"
    done
    sudo systemctl daemon-reload
    sudo rm -rf /etc/portcullis-hostcare; sudo rm -f /usr/local/lib/portcullis/hostcare
    sudo rmdir /usr/local/lib/portcullis 2>/dev/null || true
  else
    hc_back
    say "FAILED: 1. hostcare disable (no CLI): its units, config and binary kept"; rc=1; hc_busy=1
  fi
else
  say "1. host care was off"
fi
# R65 / R67: a host-care run that may still be going (hc_busy, step 1:
# on Kubernetes the unit or nodeagent'"'"'s disable, on Docker / Podman a
# failed hc_quiet or a failed disable: hc_back may start the timer
# again, and a Persistent timer fires a missed run at once) is never
# raced by apt or a purge: steps 2-3 are skipped, the VM is FAILED.
if [ "$hc_busy" = 1 ]; then
  say "FAILED: 2-3. skipped: a host-care run may still be going or host care is not off (step 1): no apt, no purge; the marker stays"; rc=1
else
# 2. the fixture package, repo, key and pin. The R50 runtime fake (local)
# is only offered, never installed: its .deb goes with the repo and its pin
# record with the pin file; the real package it shadows stays untouched.
rm -f "$HOME/e2e-hostcare/runtime-fake"
if dpkg -s pc-hc-e2e >/dev/null 2>&1; then step "2. pc-hc-e2e purged" sudo apt-get -o DPkg::Lock::Timeout=600 purge -y -qq pc-hc-e2e; fi
step "2. the fixture repo removed (pc-hc-e2e and any runtime fake)" sudo bash -c "$(cat "$HOME/e2e-hostcare/fixture-repo.sh")" fixture-repo.sh remove
step "2. the pin removed (both fixture records)" sudo rm -f "$apt/preferences.d/90-e2e-hostcare"
step "2. the package lists refreshed" apt_update sudo
# 2b. the worker'"'"'s Docker (freeze'"'"'s DOCKER_BODY record): exactly the
# packages it added, the group and membership and directories it made.
wd="$HOME/e2e-hostcare/worker-docker"
if [ -f "$wd/added" ]; then
  wrc=$rc
  if command -v docker >/dev/null 2>&1; then
    left="$(sudo docker ps -aq 2>/dev/null || true)"
    [ -z "$left" ] || sudo docker rm -f $left >/dev/null 2>&1 || true
  fi
  if [ -f "$wd/member-new" ] && [ ! -f "$wd/group-new" ]; then step "2b. $(id -un) out of the docker group" sudo gpasswd -d "$(id -un)" docker; fi
  pk="$(xargs < "$wd/added")"
  if [ -n "$pk" ]; then step "2b. the worker'"'"'s Docker purged: $pk" sudo apt-get -o DPkg::Lock::Timeout=600 purge -y -qq $pk; fi
  if [ -f "$wd/group-new" ] && getent group docker >/dev/null; then step "2b. the docker group removed" sudo groupdel docker; fi
  while read -r p; do
    case "$p" in /var/lib/docker|/var/lib/containerd|/etc/docker) ;; *) continue ;; esac
    if sudo test -e "$p"; then step "2b. $p removed" sudo rm -rf --one-file-system -- "$p"; fi
  done < "$wd/dirs-new"
  [ "$rc" != "$wrc" ] || [ "$rc" != 0 ] || rm -rf -- "$wd"
fi
# 3. every kernel package not in before.
b="$HOME/e2e-hostcare/before/packages"
if [ -s "$b" ]; then
  extra="$(dpkg-query -W -f "\${Package} \${db:Status-Abbrev}\n" "linux-*" 2>/dev/null | awk "\$2 ~ /^.i/ {print \$1}" \
    | grep -E "^linux-(image|image-unsigned|modules|modules-extra|headers)-[0-9]" | while read -r p; do grep -q "^$p " "$b" || echo "$p"; done)"
  if [ -n "$extra" ]; then
    run="$(uname -r)"
    if echo "$extra" | grep -q -- "-$run\$"; then say "FAILED: 3. the running kernel $run is not in before"; rc=1
    else step "3. kernels purged: $(echo $extra)" sudo apt-get -o DPkg::Lock::Timeout=600 purge -y -qq $extra; fi
  else say "3. no kernel package beyond before"; fi
else say "FAILED: 3. no before snapshot"; rc=1; fi
fi
rm -rf "$HOME/e2e-hostcare/debs"
[ "$rc" = 0 ] && echo putback-ok
}'

putback_one() { # putback_one <host> — steps 0–4; 0 when all succeeded
  local h="$1" out k b c
  on "$h" 'mkdir -p ~/e2e-hostcare && cat > ~/e2e-hostcare/fixture-repo.sh' < "$FIXTURE" || return 1
  # The checkout: the primary's; vm2's once join started there (its flag;
  # the vm target's only), so a joined worker leaves and its host care goes
  # with the CLI. ha: no checkout, nodeagent is the carrier.
  # shellcheck disable=SC2016  # the host's $HOME
  if [ "$h" = "$(primary)" ]; then c="$(ck)"
  elif [ "$TARGET" = vm ] && [ "$h" = vm2 ] && on "$h" 'test -e ~/e2e-hostcare/worker-joining' </dev/null; then c='$HOME/portcullis'
  else c='$HOME/no-checkout'; fi
  out="$(on "$h" "bash -s -- $c $APT $(carrier)" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)" || true
  printf '%s\n' "$out" | sed "s/^/$h: /" | redact
  [ "${out##*$'\n'}" = putback-ok ] || return 1
  # 4. the kernel before's (a reboot on a VM; never on the runner).
  k="$(on "$h" 'uname -r' </dev/null)"; b="$(on "$h" 'cat ~/e2e-hostcare/before/kernel' </dev/null)"
  [ -n "$b" ] || { echo "$h: putback: FAILED: 4. no before kernel"; return 1; }
  [ "$k" != "$b" ] || { echo "$h: putback: 4. running $k = before"; return 0; }
  marks || { echo "$h: putback: FAILED: 4. running $k, before $b, and the runner can't reboot"; return 1; }
  echo "$h: putback: 4. running $k, before $b: a reboot"
  reboot_host "$h" || return 1
  k="$(on "$h" 'uname -r' </dev/null)"
  [ "$k" = "$b" ] || { echo "$h: putback: FAILED: 4. still $k after the reboot"; return 1; }
}

# reboot_host <vm> — a reboot and the VM back over SSH with a new boot id.
reboot_host() {
  local b0 b
  b0="$(on "$1" 'cat /proc/sys/kernel/random/boot_id' </dev/null)"
  on "$1" 'sudo systemd-run --on-active=2 systemctl reboot >/dev/null' </dev/null || true
  ssh -F "$D/ssh_config" -O exit "$1" >/dev/null 2>&1 || true
  sleep 20
  for _ in $(seq 1 60); do
    b="$(on "$1" 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null || true)"
    [ -n "$b" ] && [ "$b" != "$b0" ] && return 0
    ssh -F "$D/ssh_config" -O exit "$1" >/dev/null 2>&1 || true
    sleep 5
  done
  echo "$1: didn't come back from its reboot"; return 1
}

# compare_to <host> <name> — snapshot <name> and compare it with `before`
# (the report into $ART, a difference into the job summary); 0 identical.
compare_to() {
  local crc=0
  bash "$PRIOR" snapshot "$1" "$2" || crc=2
  [ "$crc" != 0 ] || bash "$PRIOR" compare "$1" before "$2" > "$ART/hostcare-compare-$1-$2.txt" 2>&1 || crc=$?
  if [ "$crc" = 0 ]; then
    echo "PASS: $1 is as before (hostcare-prior-check.sh compare $1 before $2)" | tee -a "$SUMMARY"
    return 0
  fi
  { echo "### $1 is not put back: before / $2 differ (compare exit $crc)"; echo '```diff'
    head -c 20000 "$ART/hostcare-compare-$1-$2.txt"; echo '```'; } | tee -a "$SUMMARY"
  return 1
}

putback() {
  local h ok=() bad=() differ=() rc=0
  mkdir -p "$ART" "$D"
  : > "$D/hostcare-differ"
  for h in $(hosts); do
    if putback_one "$h"; then ok+=("$h"); else bad+=("$h"); rc=1; fi
  done
  # drop <host> — out of ok, into bad (its marker stays).
  drop() {
    local k=() x
    for x in ${ok[@]+"${ok[@]}"}; do [ "$x" = "$1" ] || k+=("$x"); done
    ok=(${k[@]+"${k[@]}"})
    case " ${bad[*]} " in *" $1 "*) ;; *) bad+=("$1") ;; esac
  }
  # 5. down (a failed one: the primary isn't put back). None on ha.
  # shellcheck disable=SC2088
  if [ -n "$(primary)" ] && on "$(primary)" "[ -x $(ck)/portcullis ] && [ -f $(ck)/.env ]" </dev/null; then
    # `./portcullis down` keeps volumes (no -v): compose itself removes the
    # core stack's containers, networks and volumes, every profile.
    local drc=0 dout
    dout="$(on "$(primary)" "cd $(ck) && docker compose --profile '*' down -v --remove-orphans" </dev/null 2>&1)" || drc=$?
    printf '%s\n' "$dout" | redact | tail -5
    if [ "$drc" != 0 ]; then
      echo "FAIL: $(primary): docker compose down -v failed" | tee -a "$SUMMARY"
      rc=1; drop "$(primary)"
    fi
  fi
  # 6. THE check of host care's putback: each host as it is now (before
  # anything of the harness's own touches it) against `before`. A
  # difference keeps the marker. The reset and prep below would hide drift
  # (prep turns the apt timers off again, rewrites its apt drop-in,
  # reinstalls its packages: what host care changes), so they come after.
  # On ha this is the final check itself (no reset or prep follows: the HA
  # install stays as it is), so its snapshot is `final`.
  local clean=() check=putback
  [ "$TARGET" != ha ] || check=final
  for h in ${ok[@]+"${ok[@]}"}; do
    if compare_to "$h" "$check"; then clean+=("$h"); else rc=1; differ+=("$h"); fi
  done
  if [ "$TARGET" = ha ]; then
    for h in ${clean[@]+"${clean[@]}"}; do
      unmark "$h" && echo "$h: the marker removed (host care put back exactly)"
    done
  fi
  # 7. (vm) the marker removed from the clean hosts only, then the reset of
  # exactly those and their prep again (the reset removes prep's own files
  # too: its e2e-ha-* units under /etc/systemd/system), then the harness's
  # own check `before` / `final`. A failed reset or prep: every host of it
  # is marked again (the golden fallback).
  if [ "$TARGET" = vm ] && [ "${#clean[@]}" -gt 0 ]; then
    for h in "${clean[@]}"; do unmark "$h" && echo "$h: the marker removed (host care put back exactly)"; done
    if ! bash "$SETUP" reset "${clean[@]}"; then
      echo "FAIL: the reset of ${clean[*]} failed" | tee -a "$SUMMARY"; rc=1; differ+=("${clean[@]}")
    elif ! bash "$SETUP" prep "${clean[@]}"; then
      echo "FAIL: the prep of ${clean[*]} after the reset failed" | tee -a "$SUMMARY"; rc=1; differ+=("${clean[@]}")
    else
      for h in "${clean[@]}"; do compare_to "$h" final || { rc=1; differ+=("$h"); }; done
    fi
  fi
  for h in ${bad[@]+"${bad[@]}"}; do
    case " ${differ[*]} " in *" $h "*) ;; *) differ+=("$h") ;; esac
    echo "FAIL: $h: putback steps 1–5 didn't all succeed (above): not put back" | tee -a "$SUMMARY"
  done
  if marks && [ "${#differ[@]}" -gt 0 ]; then
    for h in "${differ[@]}"; do
      # shellcheck disable=SC2016
      if on "$h" "sudo sh -c 'umask 022; printf \"%s\\n\" \"$RUN host-care e2e: not put back\" > $MARKER'" </dev/null; then
        echo "$h: marked $MARKER again"
      else
        echo "FAIL: $h: couldn't be marked again" | tee -a "$SUMMARY"
      fi
      echo "$h" >> "$D/hostcare-differ"
    done
    if [ "$TARGET" = vm ]; then
      echo "golden=needed" >> "${GITHUB_OUTPUT:-/dev/null}"
    else
      echo "FAIL: not put back, marked $MARKER (e2e-ha-vm-setup.sh access refuses them until vm_base=golden or a hand reset): ${differ[*]}" | tee -a "$SUMMARY"
    fi
  fi
  return "$rc"
}

# ── golden (vm) ──────────────────────────────────────────
golden() {
  [ "$TARGET" = vm ] || fail "the golden fallback is the VMs'"
  local list
  list="$(xargs < "$D/hostcare-differ" 2>/dev/null || true)"
  [ -n "$list" ] || { echo "golden: nothing to restore"; return 0; }
  # shellcheck disable=SC2086  # one VM per word
  bash "$GOLDEN" restore-vms $list || { echo "golden: the restore failed: $list stay marked" | tee -a "$SUMMARY"; return 1; }
  if [ -s "$D/golden-replaced" ]; then
    echo "golden: $(cat "$D/golden-replaced") replaced from the golden set (their markers with them)" | tee -a "$SUMMARY"
  else
    echo "golden: no matching golden set: $list stay marked ($MARKER)" | tee -a "$SUMMARY"
  fi
}

# ── collect ──────────────────────────────────────────────
collect() {
  local h out
  for h in $(hosts); do
    out="$ART/hostcare-$h"; mkdir -p "$out"
    on "$h" "sudo journalctl -u 'portcullis-host*' --no-pager -o short-iso-precise --since '6 hours ago' 2>&1 | tail -n 20000" </dev/null > "$out/journal-portcullis-host.log" 2>&1 \
      || echo "(no answer from $h)" >> "$out/journal-portcullis-host.log"
    on "$h" "sudo journalctl -u apt-daily-upgrade -u unattended-upgrades --no-pager --since '6 hours ago' 2>&1 | tail -n 3000" </dev/null > "$out/journal-apt.log" 2>&1 || true
    for f in status.json host.prom; do
      on "$h" "cat ~/e2e-hostcare/evidence/$f 2>/dev/null || cat $(ck)/$( [ $f = status.json ] && echo hostcare-data/host || echo monitoring/textfile )/$f 2>/dev/null" </dev/null > "$out/$f" 2>/dev/null || rm -f -- "$out/$f"
    done
    # The worker's status.json is in the agent's tree (root reads it).
    if [ "$h" = vm2 ] && [ ! -s "$out/status.json" ]; then
      on "$h" "sudo cat $(ck)/worker-data/hostcare/status.json 2>/dev/null" </dev/null > "$out/status.json" 2>/dev/null || rm -f -- "$out/status.json"
    fi
    for f in before frozen after_disable final; do
      on "$h" "for k in units packages kernel; do echo \"## $f/\$k\"; cat ~/e2e-hostcare/$f/\$k 2>/dev/null; done" </dev/null > "$out/snapshot-$f.txt" 2>/dev/null || true
    done
  done
  [ ! -d "$D" ] || cp "$D"/hostcare-*.txt "$ART/" 2>/dev/null || true
  local py="${E2E_PY:-python3}"; [ -x "$py" ] || py=python3
  if [ "$TARGET" = vm ]; then E2E_HA_VM_DIR="$D" "$py" .github/ci/redact_artifacts.py --mark "$ART"
  else env -u E2E_HA_VM_DIR "$py" .github/ci/redact_artifacts.py --mark "$ART"; fi
}

# local_guard — the local target changes this machine's apt, host care and
# kernels, and its prep is never put back: only on a throwaway GitHub-hosted
# runner (ci.yml pins e2e-hostcare-local to ubuntu-24.04; this is the second
# guard, so the dev builder or a workstation is refused even by hand).
local_guard() {
  [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && return 0
  echo "FAIL: the local target runs only on a GitHub-hosted runner (RUNNER_ENVIRONMENT=github-hosted; here: '${RUNNER_ENVIRONMENT:-unset}'): it changes this machine's apt and host care and its prep isn't put back" >&2
  exit 1
}

# local_compose — the job sets COMPOSE_FILE=docker-compose.yml for its image
# actions (no CI override), but an explicit COMPOSE_FILE makes compose skip
# docker-compose.override.yml, which hostcare's own runs (COMPOSE_FILE
# unset) read: the domains testprovider build and its fake zone were lost
# and init failed (CI run 52751447918). Every local phase runs as they do:
# the job's value checked (never the CI override), then unset.
local_compose() {
  [ "${COMPOSE_FILE-docker-compose.yml}" = docker-compose.yml ] \
    || fail "COMPOSE_FILE must be docker-compose.yml alone or unset (hostcare's runs see .env and docker-compose.override.yml only)"
  unset COMPOSE_FILE
}

case "${1:-}" in
  exec)
    [ $# -ge 3 ] || { echo "usage: $0 exec <vm1|vm2|local> <command>" >&2; exit 2; }
    case "$2" in local) TARGET=local; local_guard; local_compose ;; vm1|vm2) TARGET=vm ;; *) echo "FAIL: exec: $2 isn't vm1, vm2 or local" >&2; exit 2 ;; esac
    h="$2"; shift 2; on "$h" "$*" ;;
  vm|local)
    TARGET="$1"
    [ "$TARGET" != local ] || { local_guard; local_compose; }
    case "${2:-}" in
      prep|snapshot|freeze|install|join|run|putback|golden|collect) "$2" ;;
      *) echo "usage: $0 <vm|local> prep|snapshot|freeze|install|join|run|putback|golden|collect" >&2; exit 2 ;;
    esac ;;
  ha)
    TARGET=ha
    case "${2:-}" in
      snapshot|freeze|putback) "$2" ;;
      *) echo "usage: $0 ha snapshot|freeze|putback" >&2; exit 2 ;;
    esac ;;
  *) echo "usage: $0 <vm|local|ha> <phase> | exec <vm1|vm2|local> <command>" >&2; exit 2 ;;
esac
