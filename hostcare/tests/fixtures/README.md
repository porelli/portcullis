# hostcare test fixtures

`os-release/` holds `/etc/os-release` files. `<distro>/` holds command outputs
that the apt and dnf adapters parse.

## Regenerating

    bash hostcare/tests/fixtures/capture.sh <empty scratch dir> [distro...]

It only runs `docker run --rm` of the images below. Review the outputs, strip any
host name or address, then copy `<scratch>/<distro>/*` over `<distro>/`.
The repositories move, so a new capture has different versions and counts:
update the tests that assert them.

Captured 2026-12-28 on linux/arm64 (so package and kernel names are `arm64` /
`aarch64`). Index digests:

| Directory | Image |
|---|---|
| `debian-12` | `docker.io/library/debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6` |
| `debian-13` | `docker.io/library/debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c` |
| `ubuntu-24.04` | `docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09` |
| `ubuntu-26.04` | `docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd` |
| `fedora-44` | `docker.io/library/fedora:44@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e` |
| `fedora-45` | `docker.io/library/fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c` |
| `almalinux-9` | `docker.io/library/almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047` |
| `almalinux-10` | `docker.io/library/almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375` |

## What the capture does in each container

**Debian, Ubuntu.** Installs a few packages and the kernel meta package as they
were at the release (Debian: `snapshot.debian.org`; Ubuntu: the base suite
only), then switches to today's repositories plus Docker's and installs the third
newest engine packages. That gives real security, other and held updates. After
`unattended-upgrades` and `needrestart` it simulates the upgrade, then installs
more kernels and removes one (`dpkg --remove`, so its config files stay).

**Fedora.** Installs and downgrades packages from the release repository
(`--repo=fedora`). **AlmaLinux** takes the oldest version each repository has,
and adds the previous minor's vault for kernels if needed. Both add Docker's
repository (the distribution's `containerd`, `runc` and `podman` where Docker has
none), then install several `kernel-core` with `tsflags=noscripts`. Fedora's
`updates-archive` repository supplies the kernels and is removed before the
captures.

Worth knowing when writing tests:

- `rpm -q kernel-core` prints in install order, not version order.
- `almalinux-9`'s `dnf-needs-restarting-r` exits 0 although newer packages are
  installed: its dnf4 doesn't count `kernel-core`. The other three dnf
  directories exit 1, so test the exit-1 case with one of those (`fedora-44`,
  `fedora-45`, `almalinux-10`).
- Docker's `docker-ce-rootless-extras` is pending everywhere and is not a runtime
  package (contract §21.12), so it counts as an ordinary update.

## Files

Each `<name>.txt` is the stdout of one command, run with hostcare's command
environment (`PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C`, and
`DEBIAN_FRONTEND=noninteractive`). **A sibling `<name>.exit` holds the exit
code; without it the exit code is 0.**

### Captured

| File | Command | Families |
|---|---|---|
| `apt-get-s-dist-upgrade` | `apt-get -s -o Debug::NoLocking=1 dist-upgrade` | apt |
| `apt-cache-policy-docker-ce`, `-containerd.io` | `apt-cache policy <pkg>` (installed, update pending) | apt |
| `apt-cache-policy-podman` | `apt-cache policy podman` (not installed) | apt |
| `dpkg-query-linux-image` | `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 'linux-image-*'` | apt |
| `dpkg-query-tooling-partial`, `dpkg-query-tooling` | the same format for `unattended-upgrades needrestart`, before and after `needrestart` is installed | apt |
| `needrestart-b-container` | `needrestart -b -r l`; real format, but its `KCUR` is the Docker VM's kernel | apt |
| `dnf-check-update` | `dnf -q check-update` (exit 100) | dnf |
| `dnf-updateinfo-list-security` | `dnf -q updateinfo list --updates --security` | AlmaLinux (dnf4) |
| `dnf-advisory-list-security` | `dnf -q advisory list --updates --security` | Fedora (dnf5) |
| `rpm-q-kernel-core`, `rpm-q-kernel-core-none` | `rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'`, with kernels and before any (exit 1) | dnf |
| `dnf-needs-restarting-r` | `dnf needs-restarting -r` after the installs | dnf |
| `dnf-needs-restarting-r-clean` | the same before them | dnf |
| `rpm-q-automatic-missing`, `rpm-q-automatic` | `rpm -q` of `dnf-automatic` (dnf4) or `dnf5-plugin-automatic` (dnf5) | dnf |
| `rpm-ql-automatic` | `rpm -ql` of it (the unit names) | dnf |
| `systemctl-is-enabled` | `systemctl is-enabled <automatic timer>` (reads unit files; needs no running systemd) | all |
| `apt-config-dump` (`debian-13` with `tests/golden/apt-52-security.conf`, `ubuntu-24.04` with `apt-52-all-ubuntu.conf`, captured by hand 2026-12-28 for plan 01 Task 11, not by `capture.sh`) | `apt-config dump` after `unattended-upgrades` is installed and the golden drop-in is copied to `/etc/apt/apt.conf.d/52portcullis-hostcare`. The Ubuntu image's own `docker-disable-periodic-update` sets `APT::Periodic::Enable "0"`: a real override `enable` must refuse. **Edited by hand 2026-12-30** (rulings R47, R51, R52): the 19 `Package-Blacklist::` lines after `^docker-compose-plugin$` (`^moby-engine$` … `^catatonit$`) were added in the golden drop-in's order, as `apt-config dump` prints a list's entries, for the runtime packages added after the capture; the rest is as captured | apt |

### Synthetic

A container has no systemd as PID 1, no chronyd and no booted kernel. These are
written by `capture.sh` in the tool's documented output format:

| File | Stands for | Format from |
|---|---|---|
| `uname-r` | the running kernel: the second newest installed one | `uname(1)` |
| `needrestart-b`, `needrestart-b-clean` (apt) | `needrestart -b` with a newer kernel and services to restart, and with nothing to do | needrestart's `README.batch.md` |
| `systemctl-show-auto`, `-failed`, `-never` | `systemctl show -p Result,ExecMainExitTimestamp <automatic service>` | `systemctl(1)`, `systemd.service(5)` |
| `systemctl-failed` | `systemctl --failed --plain --no-legend` | `systemctl(1)` |
| `dnf-check-update-extra` (exit 100, `almalinux-9` only) | `dnf -q check-update` on a booted host: the obsoletes section and the running-kernel `Security:` lines, none of them one more pending update | dnf4's `check-update` output |
| `timedatectl-show-synced`, `-unsynced` | `timedatectl show -p NTPSynchronized` | `timedatectl(1)` |
| `chronyc-tracking`, `-unsynced`, `-no-daemon` (exit 1) | `chronyc -n tracking` | `chronyc(1)` |
| `journalctl-k-p-err` | `journalctl -k -p err -o json` (one JSON object a line) | `journalctl(1)`, `systemd.journal-fields(7)` |
