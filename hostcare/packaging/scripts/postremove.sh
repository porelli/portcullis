#!/bin/sh
# portcullis-hostcare: after removal / upgrade (deb postrm, rpm %postun).
# Only systemd reloads the unit files: nothing is enabled, started, stopped
# or restarted (the next timer tick runs the new binary; a running run keeps
# the old inode). No systemd running (a container, a chroot): nothing to do.
set -e
if [ -d /run/systemd/system ]; then
  systemctl --system daemon-reload >/dev/null || true
fi
exit 0
