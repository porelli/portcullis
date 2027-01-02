#!/usr/bin/env bash
#
# hostcare-package-lint.sh <dir> — packages.yml job `lint`: lintian (every
# level, pedantic included) on the .deb files and rpmlint on the .rpm files
# in <dir> (hostcare-package-build.sh's new/, canonical file names), each in
# a pinned container of the distro whose linter it is. The only tags let
# through are hostcare/packaging/lint/lintian-suppress and the filters of
# hostcare/packaging/lint/rpmlint.toml, each with its reason there; any other
# tag, or a linter that can't run, fails.
set -euo pipefail
dir="${1:?usage: hostcare-package-lint.sh <dir>}"
here="$(cd "$(dirname "$0")" && pwd)"
lint="$here/../../hostcare/packaging/lint"
DEBIAN_IMAGE=docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
FEDORA_IMAGE=docker.io/library/fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c

dir="$(cd "$dir" && pwd)"
lint="$(cd "$lint" && pwd)"
ls "$dir"/*.deb "$dir"/*.rpm >/dev/null || { echo "FAIL: no .deb / .rpm in $dir" >&2; exit 1; }
suppress="$(grep -vE '^\s*(#|$)' "$lint/lintian-suppress" | paste -sd, -)"
[ -n "$suppress" ] || { echo "FAIL: empty lintian-suppress" >&2; exit 1; }
bash "$here/pull-retry.sh" "$DEBIAN_IMAGE" "$FEDORA_IMAGE"

# shellcheck disable=SC2016  # the container's own shell expands these
docker run --rm -e "SUPPRESS=$suppress" -v "$dir:/p:ro" "$DEBIAN_IMAGE" sh -ec '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends lintian >/dev/null
  lintian --version
  # --fail-on: any tag that is shown (suppressed ones are not) fails.
  lintian --fail-on error,warning,info,pedantic,experimental -EvIL +pedantic --tag-display-limit 0 \
    --suppress-tags "$SUPPRESS" /p/*.deb
  echo "lintian: clean"'

# shellcheck disable=SC2016
docker run --rm -v "$dir:/p:ro" -v "$lint/rpmlint.toml:/rpmlint.toml:ro" "$FEDORA_IMAGE" sh -ec '
  dnf -y -q install rpmlint >/dev/null
  rpmlint --version
  # rpmlint exits non-zero on any error; -s fails on warnings too (badness).
  out="$(rpmlint -c /rpmlint.toml /p/*.rpm)" || { echo "$out"; exit 1; }
  echo "$out"
  echo "$out" | grep -Eq "(^| )0 errors, 0 warnings" || { echo "rpmlint: warnings"; exit 1; }
  echo "rpmlint: clean"'
