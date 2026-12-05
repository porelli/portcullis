#!/usr/bin/env bash
# lint_runner_image.sh — the builder's job image (.github/ci/local/Dockerfile,
# the self-hosted runner's and run-job.sh's) has the tools the unit-tests'
# suites call that Ubuntu's base image lacks, as GitHub's ubuntu-24.04
# runner does: a runner=builder unit-tests run once failed 18 breakglass
# checks on a missing ssh-keygen (run 46645722268).
#   tool (as the tests call it) → the Ubuntu package that ships it.
# Run by CI unit-tests.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
df=.github/ci/local/Dockerfile
rc=0
# The packages of the Dockerfile's apt-get install lines (continuations
# joined, flags and shell words dropped).
pkgs=" $(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$df" | grep -o 'apt-get install [^&]*' \
  | sed 's/apt-get install//' | tr ' ' '\n' | grep -v '^-' | grep -v '^$' | tr '\n' ' ') "
while read -r tool pkg; do
  grep -rqsw -- "$tool" tests/*.sh || continue
  case "$pkgs" in *" $pkg "*) ;; *) echo "FAIL: the tests call $tool but $df doesn't install $pkg"; rc=1 ;; esac
done <<'LIST'
ssh-keygen openssh-client
jq jq
xxd xxd
sqlite3 sqlite3
openssl openssl
LIST
[ "$rc" = 0 ] && echo "ok: the job image installs the tools the tests call"
exit "$rc"
