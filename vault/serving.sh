#!/bin/sh
# vault/serving.sh — the HA Vault voter's readiness and liveness (Task 31
# fix round 2; charts/portcullis/templates/vault.yaml): exit 0 only when
# this voter serves requests — it is the active node itself, or a standby
# whose advertised active node (one of our voters, <pod>.vault-internal)
# confirms on its own sys/leader that it is active (is_self). Anything
# else is "no active Vault behind this voter" and exits 1: sealed or not
# answering, no leader advertised, a leader advertised that isn't active
# (found live: an advertisement left by a dead active node while the
# Raft leader failed its post-unseal with `cannot mount under existing
# mount "sys/"`, Vault v2.2.1, ~50 min with no active node).
#
# sys/leader is unauthenticated and answered locally by every voter
# (Vault v2.2.1 http/handler.go: never forwarded), so the probe needs no
# token, writes nothing and never seals or steps anything down. The
# active node answers is_self from its own state, so it passes unless the
# other voters show it stale (below):
# the liveness restart (kubelet, after its 60 s grace: the chart's
# liveGrace) only ever hits a voter
# that can't serve, and a restart is what clears that state (the
# entrypoint unseals again). Each call waits 1 s at most (two fit the
# probe's 3 s timeout). VAULT_SERVING_ADDR is the local API (tests).
#
# A stale active node (final review ruling C — Vault readiness requires the
# active node to be raft's leader; k3d run 46645722268: after a partition
# healed vault-1 still answered is_self while vault-2, raft's leader, held
# the HA lock, and every write on vault-1 failed "node is not the leader"):
# the active node asks the other voters (VAULT_RAFT_PEERS, in parallel) for
# their sys/leader; when a standby advertises another of our voters and that
# voter confirms is_self — the lock as raft replicated it, which only raft's
# leader can write — this node is not serving. Tokenless, like the rest. No
# evidence (peers unreachable, an advertisement nobody confirms) changes
# nothing: readiness only on the mismatch; liveness, the same script,
# restarts a mismatch that lasts past its 60 s grace.
a="${VAULT_SERVING_ADDR:-http://127.0.0.1:8200}"
# ours <url>: strictly one of our voters' names (round 3: a glob's * would
# let http://vault-1@evil.example/.vault-internal:8200 by).
ours() {
  case "$1" in
    http://vault-[0-9].vault-internal:8200 | http://vault-[0-9][0-9].vault-internal:8200) return 0 ;;
  esac
  return 1
}
adv() { printf '%s' "$1" | sed -n 's/.*"leader_address":"\([^"]*\)".*/\1/p'; }
# other <peer url>: prints the voter it advertises when that peer is a
# standby advertising another of our voters (not this one) that confirms
# is_self; nothing else (unreachable, active itself, no or a foreign
# advertisement, no confirmation).
other() {
  [ "$1" != "$me" ] && ours "$1" || return 0
  r="$(wget -q -T 1 -O - "$1/v1/sys/leader" 2>/dev/null)" || return 0
  case "$r" in *'"is_self":false'*) ;; *) return 0 ;; esac
  o="$(adv "$r")"
  [ -n "$o" ] && [ "$o" != "$me" ] && ours "$o" || return 0
  c="$(wget -q -T 1 -O - "$o/v1/sys/leader" 2>/dev/null)" || return 0
  case "$c" in *'"is_self":true'*) echo "$o" ;; esac
  return 0
}
me="http://${VAULT_RAFT_NODE_ID:-}.vault-internal:8200"
l="$(wget -q -T 1 -O - "$a/v1/sys/leader" 2>/dev/null)" || exit 1
case "$l" in
  *'"is_self":true'*)
    stale="$(for p in ${VAULT_RAFT_PEERS:-}; do other "http://$p:8200" & done; wait)"
    [ -z "$stale" ] || exit 1
    exit 0 ;;
esac
u="$(adv "$l")"
ours "$u" || exit 1
r="$(wget -q -T 1 -O - "$u/v1/sys/leader" 2>/dev/null)" || exit 1
case "$r" in *'"is_self":true'*) exit 0 ;; esac
exit 1
