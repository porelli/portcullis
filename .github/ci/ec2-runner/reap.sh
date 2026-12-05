#!/usr/bin/env bash
# reap.sh — terminate CI runner instances (EC2, tag portcullis-ci=runner
# only: the IAM roles can't terminate anything else).
#
#   reap.sh old [<hours>]      every runner instance launched more than
#                              <hours> (default 5) ago, in any state but
#                              terminated (ec2-reaper.yml, hourly)
#   reap.sh run <run>          every runner instance of one run
#                              (portcullis-ci-run=<run_id>-<attempt>; the
#                              always() job ec2-stop)
#   reap.sh leg <run> <leg>    one leg's (a spot try that failed late,
#                              before the on-demand one)
# Region: AWS_REGION. Prints the instance ids it terminates (not secret)
# and exits 0 when there is nothing to do; any AWS error fails.
set -euo pipefail
: "${AWS_REGION:?AWS_REGION}"
NOW="${REAP_NOW:-$(date -u +%s)}"
states=Name=instance-state-name,Values=pending,running,stopping,stopped
ids() { aws ec2 describe-instances --region "$AWS_REGION" --filters Name=tag:portcullis-ci,Values=runner "$states" "$@" \
  --query 'Reservations[].Instances[].[InstanceId,LaunchTime]' --output text; }
kill_ids() {
  [ $# -gt 0 ] || { echo "reap: nothing to terminate"; return 0; }
  aws ec2 terminate-instances --region "$AWS_REGION" --instance-ids "$@" --query 'TerminatingInstances[].InstanceId' --output text >/dev/null
  echo "reap: terminated $*"
}
case "${1:-}" in
  old)
    h="${2:-5}"; [[ "$h" =~ ^[0-9]+$ ]] || { echo "reap: hours must be a number" >&2; exit 2; }
    limit=$(( NOW - h * 3600 )); pick=()
    while read -r id t; do
      [ -n "${id:-}" ] || continue
      s="$(date -u -d "$t" +%s 2>/dev/null)" || { echo "reap: unreadable launch time for $id" >&2; exit 1; }
      [ "$s" -ge "$limit" ] || pick+=("$id")
    done < <(ids)
    kill_ids "${pick[@]}" ;;
  run)
    r="${2:?run}"; [[ "$r" =~ ^[0-9]+-[0-9]+$ ]] || { echo "reap: run is <run_id>-<attempt>" >&2; exit 2; }
    mapfile -t pick < <(ids Name=tag:portcullis-ci-run,Values="$r" | awk 'NF {print $1}')
    kill_ids "${pick[@]}" ;;
  leg)
    r="${2:?run}"; l="${3:?leg}"
    [[ "$r" =~ ^[0-9]+-[0-9]+$ && "$l" =~ ^[a-z0-9]+$ ]] || { echo "reap: run <run_id>-<attempt>, leg [a-z0-9]+" >&2; exit 2; }
    mapfile -t pick < <(ids Name=tag:portcullis-ci-run,Values="$r" Name=tag:portcullis-ci-leg,Values="$l" | awk 'NF {print $1}')
    kill_ids "${pick[@]}" ;;
  *) echo "usage: $0 old [<hours>] | run <run_id>-<attempt> | leg <run_id>-<attempt> <leg>" >&2; exit 2 ;;
esac
