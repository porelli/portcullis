#!/bin/bash
# The EC2 runner's pre-runner script (ci.yml job ec2-start: the
# `pre-runner-script` of machulav/ec2-github-runner, run as root from
# cloud-init and `source`d under `set -e` before the JIT runner starts, so
# any failure here leaves the runner unregistered and the start step fails;
# runner=ec2-all: `source`d the same way by fleet.py's setup script, whose
# last command is the JIT run.sh).
#
#   0. no reboot: the account's SSM Patch Manager association
#      (AWS-RunPatchBaseline Install on every managed instance) reaches a
#      new runner through its SSM agent ~30 s after launch and reboots it
#      minutes later, and a JIT runner never comes back (runs 48466302392
#      and 48475936642, shard 3: "the runner lost communication"). So the
#      SSM agent is stopped and disabled first (a running patch with it; a
#      managed runner would also get an instance profile attached), reboots
#      can't start (reboot.target, ctrl-alt-del and kexec masked; the
#      deadline below is a power-off), unattended-upgrades is stopped and
#      masked with automatic reboots off, and a reboot already scheduled is
#      cancelled; nothing of it can stop the script (`|| true`);
#   1. then the hard deadline: `shutdown -h +240` — a runner nobody tears
#      down powers off within 4 h (e2e-ha-k3d-ec2's 180 min timeout plus
#      ec2-start's boot wait are below it; an instance that rebooted anyway
#      lost it, and ec2-stop or the reaper's tag scan still ends it), and
#      the end of the job: an EXIT trap on the action's setup script (this
#      file is `source`d into it, and the single-job JIT `run.sh` is its last
#      command) powers the instance off as soon as the runner exits, so
#      teardown never waits for a GitHub-hosted slot for ec2-stop (run
#      52989884767: ec2-stop queued over an hour behind the 20-job cap with
#      the instance still running). ec2-start sets the instance's
#      shutdown behaviour to terminate, so either power-off terminates it
#      (spot ones always terminate); were that missing, the instance would
#      sit stopped until ec2-stop or ec2-reaper.yml (past 5 h) ends it;
#   2. the parts of GitHub's ubuntu-26.04 image ci.yml's HA k3d jobs use
#      (Docker + buildx + compose from Ubuntu's archive, git, jq, yq at its
#      pin, Python + venv, the NSS tools, curl, unzip, openssh-client) and
#      the moved jobs (runner=ec2-all) use: crun, the image's OCI runtime —
#      e2e-podman's apt podman would otherwise take docker.io's runc, where
#      the docker CLI's PidsLimit 0 becomes pids.max 1 under rootless Podman
#      (podman #29826; run 53241034907: "sh: can't fork");
#   3. user `runner` (1001, passwordless sudo, docker group), the runner's
#      account (the action's `run-runner-as-user`), as on GitHub's runners;
#   4. the host limits k3d clusters need (inotify, file handles).
# The instance has no instance profile (no AWS credentials), IMDSv2 only
# with hop limit 1 (containers can't reach the metadata service), and a
# security group without inbound rules.
snap stop --disable amazon-ssm-agent >/dev/null 2>&1 || true
pkill -f /snap/amazon-ssm-agent/ >/dev/null 2>&1 || true
systemctl mask reboot.target ctrl-alt-del.target kexec.target >/dev/null 2>&1 || true
systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
printf 'Unattended-Upgrade::Automatic-Reboot "false";\n' > /etc/apt/apt.conf.d/99-portcullis-ci-no-reboot || true
shutdown -c >/dev/null 2>&1 || true
shutdown -h +240 "portcullis CI runner: 4 h hard deadline" || true
# The job is over (or this script failed): power off now (terminate, see 1.).
trap 'shutdown -h now "portcullis CI runner: the runner exited" || true' EXIT

export DEBIAN_FRONTEND=noninteractive
# an unattended-upgrades run stopped above may have left dpkg half-done
dpkg --configure -a >/dev/null 2>&1 || true
YQ_VERSION=v4.54.3
YQ_SHA256=129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973

apt-get -o DPkg::Lock::Timeout=300 update -qq
apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends \
  docker.io docker-buildx docker-compose-v2 containerd crun git jq curl ca-certificates unzip xz-utils zstd \
  python3 python3-venv python3-pip python3-yaml libnss3-tools openssh-client acl iproute2 iptables \
  gcc libc6-dev make sudo >/dev/null
curl -fsSL --retry 3 -o /usr/local/bin/yq "https://github.com/mikefarah/yq/releases/download/${YQ_VERSION}/yq_linux_amd64"
echo "${YQ_SHA256}  /usr/local/bin/yq" | sha256sum -c --quiet -
chmod 0755 /usr/local/bin/yq

id runner >/dev/null 2>&1 || useradd -m -u 1001 -s /bin/bash runner
usermod -aG docker runner
printf 'runner ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/runner
chmod 0440 /etc/sudoers.d/runner

cat > /etc/sysctl.d/90-portcullis-ci.conf <<'EOF'
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 1048576
fs.file-max = 2097152
EOF
sysctl --system >/dev/null
systemctl enable --now docker >/dev/null
docker version >/dev/null
docker buildx version >/dev/null
# A throwaway VM, like GitHub's runner: jobs may change its host setup
# (e2e-k3s-phases.sh provides Longhorn's node prerequisites then).
touch /etc/portcullis-ci-runner
echo "portcullis CI runner ready: $(nproc) vCPU, $(free -g | awk '/^Mem:/ {print $2}') GiB"
