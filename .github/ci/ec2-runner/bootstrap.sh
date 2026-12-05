#!/bin/bash
# The EC2 runner's pre-runner script (ci.yml job ec2-start: the
# `pre-runner-script` of machulav/ec2-github-runner, run as root from
# cloud-init and `source`d under `set -e` before the JIT runner starts, so
# any failure here leaves the runner unregistered and the start step fails).
#
#   1. a hard deadline first: `shutdown -h +240` — a runner nobody tears
#      down powers off within 4 h (the ci.yml jobs' timeouts are below it;
#      on-demand instances then sit stopped until ec2-reaper.yml terminates
#      them past 5 h, spot ones terminate at once);
#   2. the parts of GitHub's ubuntu-26.04 image ci.yml's HA k3d jobs use
#      (Docker + buildx + compose from Ubuntu's archive, git, jq, yq at its
#      pin, Python + venv, the NSS tools, curl, unzip, openssh-client);
#   3. user `runner` (1001, passwordless sudo, docker group), the runner's
#      account (the action's `run-runner-as-user`), as on GitHub's runners;
#   4. the host limits k3d clusters need (inotify, file handles).
# The instance has no instance profile (no AWS credentials), IMDSv2 only
# with hop limit 1 (containers can't reach the metadata service), and a
# security group without inbound rules.
shutdown -h +240 "portcullis CI runner: 4 h hard deadline" || true

export DEBIAN_FRONTEND=noninteractive
YQ_VERSION=v4.54.3
YQ_SHA256=129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973

apt-get -o DPkg::Lock::Timeout=300 update -qq
apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends \
  docker.io docker-buildx docker-compose-v2 containerd git jq curl ca-certificates unzip xz-utils zstd \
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
echo "portcullis CI runner ready: $(nproc) vCPU, $(free -g | awk '/^Mem:/ {print $2}') GiB"
