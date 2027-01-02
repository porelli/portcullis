#!/bin/sh
# portcullis-hostcare: before removal (deb prerm, rpm %preun).
# A removal is refused while host care is on (config.json exists): the
# package's units and binary are what the enabled timer runs. An upgrade is
# never refused. Nothing is stopped: a stop would SIGTERM a run in the middle
# of a package step (R58).
# deb: $1 = remove | upgrade | deconfigure | failed-upgrade; rpm: $1 = the
# number of copies left after this one goes (0 = erase, 1+ = upgrade).
set -e
CONFIG=/etc/portcullis-hostcare/config.json
case "${1:-}" in
  remove|0) removing=yes ;;
  *) removing=no ;;
esac
if [ "$removing" = yes ] && { [ -e "$CONFIG" ] || [ -L "$CONFIG" ]; }; then
  echo "portcullis-hostcare: host care is on: run ./portcullis host disable first" >&2
  exit 1
fi
exit 0
