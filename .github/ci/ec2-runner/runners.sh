#!/usr/bin/env bash
# runners.sh — this repository's self-hosted runner registrations (GH_TOKEN:
# the runner App's installation token, Administration write; never printed).
#
#   runners.sh delete <name>           the runner of that exact name
#   runners.sh delete-prefix <prefix>  every runner whose name starts with
#                                      it (prefix ≥ 12 characters, starting
#                                      ec2-pc-ec2-: only CI's EC2 runners)
#   runners.sh prune-offline           every offline CI EC2 runner whose run
#                                      (the run id in its name) has
#                                      completed (the reaper; RUNS_TOKEN = a
#                                      token that reads Actions runs, the
#                                      workflow's GITHUB_TOKEN)
# A runner that is busy is left (its job ends it: JIT runners deregister
# after their one job). Exits 0 when nothing matches.
set -euo pipefail
REPO="${GITHUB_REPOSITORY:-porelli/portcullis}"
list() { gh api --paginate "repos/$REPO/actions/runners?per_page=100" --jq '.runners[] | "\(.id) \(.busy) \(.name) \(.status)"'; }
del() { # del <match: exact|prefix> <value>
  local n=0 id busy name status run st
  while read -r id busy name status; do
    [ -n "${id:-}" ] || continue
    case "$1" in
      exact) [ "$name" = "$2" ] || continue ;;
      prefix) [[ "$name" == "$2"* ]] || continue ;;
      offline)
        [[ "$name" =~ ^ec2-pc-ec2-([0-9]+)-[0-9]+- ]] && [ "$status" = offline ] || continue
        run="${BASH_REMATCH[1]}"
        st="$(GH_TOKEN="${RUNS_TOKEN:?RUNS_TOKEN}" gh api "repos/$REPO/actions/runs/$run" --jq .status 2>/dev/null || echo unknown)"
        [ "$st" = completed ] || { echo "runners: $name kept (run $run: $st)"; continue; } ;;
    esac
    if [ "$busy" = true ]; then echo "runners: $name is busy (its job removes it)"; continue; fi
    gh api -X DELETE "repos/$REPO/actions/runners/$id" >/dev/null && echo "runners: removed $name" && n=$((n + 1))
  done < <(list)
  [ "$n" -gt 0 ] || echo "runners: none to remove"
}
case "${1:-}" in
  delete) [[ "${2:-}" =~ ^ec2-pc-ec2-[0-9]+-[0-9]+-[a-z0-9]+-[0-9a-f]+$ ]] || { echo "runners: not a CI EC2 runner name" >&2; exit 2; }; del exact "$2" ;;
  delete-prefix) [[ "${2:-}" =~ ^ec2-pc-ec2-[0-9]+-[0-9]+-$ ]] || { echo "runners: the prefix is ec2-pc-ec2-<run_id>-<attempt>-" >&2; exit 2; }; del prefix "$2" ;;
  prune-offline) del offline "" ;;
  *) echo "usage: $0 delete <name> | delete-prefix ec2-pc-ec2-<run_id>-<attempt>- | prune-offline" >&2; exit 2 ;;
esac
