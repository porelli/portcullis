#!/usr/bin/env bash
# Tests for .github/ci/hostcare-version.sh (a throwaway git repository with
# fixed commit times) and .github/ci/hostcare-published.sh (a fake curl for
# the registry, a fake gh for the releases; no network).
# Run: bash tests/test_hostcare_version.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$HERE/.github/ci/hostcare-version.sh
PUBLISHED=$HERE/.github/ci/hostcare-published.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fails=0
ok() { echo "ok: $*"; }
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }

# ---- hostcare-version.sh ----------------------------------------------------
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
unset GITHUB_REF_NAME || true
R=$WORK/repo
mkdir -p "$R/hostcare"
g() { git -C "$R" -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
# commit <epoch> <message>: everything, at that author and committer time.
commit() { g add -A; GIT_AUTHOR_DATE="@$1 +0000" GIT_COMMITTER_DATE="@$1 +0000" g commit -qm "$2"; }
cargo() { printf '[package]\nname = "hostcare"\nversion = "%s"\n\n[dependencies]\nversion = "9.9.9"\n' "$1" > "$R/hostcare/Cargo.toml"; }
ver() { (cd "$R" && bash "$VERSION" "$@"); }
field() { sed -n "s/^$1=//p"; }

g init -q -b main
cargo 0.1.0; echo one > "$R/hostcare/x"; commit 1000000100 "A: hostcare one"
A=$(g rev-parse HEAD)
echo two > "$R/hostcare/x"; commit 1000000200 "B: hostcare two"
B=$(g rev-parse HEAD)
echo one > "$R/hostcare/x"; commit 1000000300 "C: revert to one"
echo core > "$R/core"; commit 1000000400 "D: not hostcare"

out=$(ver edge)
tree=$(echo "$out" | field tree)
[ "$tree" = "$(g rev-parse "$A:hostcare")" ] && ok "tree = hostcare/'s tree" || bad "tree: $out"
[ "$(echo "$out" | field epoch)" = 1000000100 ] \
  && ok "a change and its revert: the epoch is the tree's first commit (A), not the revert's" || bad "epoch after revert: $out"
[ "$(echo "$out" | field version)" = "0.1.0~dev.1000000100.g${tree:0:12}" ] && ok "edge version" || bad "edge version: $out"
out_a=$(g checkout -q "$A" && ver edge); g checkout -q main
[ "$out_a" = "$out" ] && ok "commit A and HEAD (same tree) give the same version, epoch, tree" || bad "A: $out_a vs $out"
out_b=$(g checkout -q "$B" && ver edge); g checkout -q main
[ "$(echo "$out_b" | field epoch)" = 1000000200 ] && ok "commit B: its own epoch" || bad "B: $out_b"

# A side branch that reached tree A's twin earlier in time still counts
# (--full-history): branch off B, back to one at an older clock, merged.
g checkout -q -b side "$B"
echo one > "$R/hostcare/x"; commit 1000000050 "E: one again, an older clock"
g checkout -q main
GIT_AUTHOR_DATE="@1000000500 +0000" GIT_COMMITTER_DATE="@1000000500 +0000" g merge -q --no-edit -s ours side
[ "$(ver edge | field epoch)" = 1000000050 ] && ok "a merged side branch's earlier commit of the same tree" || bad "side branch: $(ver edge)"

echo dirty > "$R/hostcare/y"
if ver edge >/dev/null 2>&1; then bad "an untracked hostcare/ file passed"; else ok "untracked hostcare/ file refused"; fi
g clean -qfd
if (cd "$R" && bash "$VERSION" bogus) >/dev/null 2>&1; then bad "a bad mode passed"; else ok "a bad mode refused"; fi

# release: the tags.
g tag v0.9.0 "$A"
ver release >/dev/null 2>&1 && ok "release: an earlier tag with the same version and tree passes" || bad "same tree refused"
g tag v0.9.1 "$B"
if msg=$(ver release 2>&1); then bad "same version, another tree passed"; else
  [[ "$msg" == *"another tree"* ]] && ok "release: same version from another tree refused" || bad "message: $msg"; fi
if msg=$(GITHUB_REF_NAME=v0.9.1 ver release 2>&1); then ok "release: the tag being released is skipped"; else bad "self tag: $msg"; fi
g tag -d v0.9.1 >/dev/null
g checkout -q -b up main; cargo 0.2.0; commit 1000000600 "F: 0.2.0"; g tag v0.9.2; g checkout -q main
if msg=$(ver release 2>&1); then bad "a lower version passed"; else
  [[ "$msg" == *"never moves hostcare back"* ]] && ok "release: below a released version refused" || bad "message: $msg"; fi

# ---- hostcare-published.sh --------------------------------------------------
TA=$(printf 'a%.0s' {1..40}) TB=$(printf 'b%.0s' {1..40})
mkdir -p "$WORK/bin"
# curl: -o / -D files from $FIX/<url path with / ? = : & as _>[.hdr]; a
# missing fixture fails like -f (exit 22); the token must come through -H @…
cat > "$WORK/bin/curl" <<'EOF'
#!/usr/bin/env bash
out= hdr= url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -D) hdr=$2; shift 2 ;;
    -H) case "$2" in *Bearer*) echo "token on argv" >&2; exit 99 ;; esac; shift 2 ;;
    --retry) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
key=$(printf '%s' "${url#http://reg.test}" | tr '/?=:&' '_____')
[ -f "$FIX/$key" ] || exit 22
cp "$FIX/$key" "$out"
if [ -n "$hdr" ]; then
  if [ -f "$FIX/$key.hdr" ]; then cp "$FIX/$key.hdr" "$hdr"; else printf 'HTTP/1.1 200 OK\r\n' > "$hdr"; fi
fi
EOF
# gh api …: the --jq result is $FIX/releases ("<tag> <asset>" lines); no file = failure.
cat > "$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
[ -f "$FIX/releases" ] || exit 1
cat "$FIX/releases"
EOF
chmod +x "$WORK/bin/curl" "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" HOSTCARE_REGISTRY=http://reg.test GITHUB_REPOSITORY=o/portcullis GH_TOKEN=tok
IMG=o/portcullis-hostcare
key() { printf '%s' "$1" | tr '/?=:&' '_____'; }
put() { printf '%s' "$2" > "$FIX/$(key "$1")"; }
fresh() {
  export FIX=$WORK/fix.$1
  mkdir -p "$FIX"
  put "/token?scope=repository:$IMG:pull" '{"token":"t0k"}'
  : > "$FIX/releases"
}
tags() { put "/v2/$IMG/tags/list?n=1000" "$(jq -cn --args '{tags: $ARGS.positional}' "$@")"; }
# image <tag> <labels json>: index → linux/amd64 manifest → config.
image() {
  local cfg d m md
  cfg=$(jq -cn --argjson l "$2" '{architecture: "amd64", os: "linux", config: {Labels: $l}}')
  d="sha256:$(printf '%s' "$cfg" | sha256sum | cut -d' ' -f1)"
  put "/v2/$IMG/blobs/$d" "$cfg"
  m=$(jq -cn --arg d "$d" '{schemaVersion: 2, config: {digest: $d}, layers: []}')
  md="sha256:$(printf '%s' "$m" | sha256sum | cut -d' ' -f1)"
  put "/v2/$IMG/manifests/$md" "$m"
  put "/v2/$IMG/manifests/$1" "$(jq -cn --arg d "$md" '{schemaVersion: 2, manifests: [
    {digest: $d, platform: {os: "linux", architecture: "amd64"}},
    {digest: "sha256:\("0" * 64)", platform: {os: "unknown", architecture: "unknown"}}]}')"
}
labels() { jq -cn --arg v "$1" --arg t "$2" '{"portcullis.hostcare.version": $v, "portcullis.tree": $t}'; }
pub() { bash "$PUBLISHED" "$IMG" "$@" 2>&1; }
expect_pass() { local name=$1; shift; if msg=$(pub "$@"); then ok "$name"; else bad "$name: $msg"; fi; }
expect_fail() {
  local name=$1 want=$2; shift 2
  if msg=$(pub "$@"); then bad "$name passed: $msg"
  elif [[ "$msg" == *"$want"* ]]; then ok "$name"
  else bad "$name: wrong refusal: $msg"; fi
}

fresh none; tags edge sha256-abc.sig
expect_pass "only edge and signature tags" 0.1.0 "$TA"

fresh same; tags edge 1.0.0; image 1.0.0 "$(labels 0.1.0 "$TA")"
expect_pass "published from the same tree" 0.1.0 "$TA"
expect_fail "published from another tree (a deleted / moved git tag)" "already published" 0.1.0 "$TB"
expect_pass "a new hostcare version" 0.1.1 "$TB"
expect_fail "below a published hostcare" "never moves hostcare back" 0.0.9 "$TB"

fresh nolabels; tags 1.0.0; image 1.0.0 '{}'
expect_fail "a release tag without labels" "can't be told" 0.1.0 "$TA"

fresh notoken; rm "$FIX/$(key "/token?scope=repository:$IMG:pull")"
expect_fail "no registry token" "no registry token" 0.1.0 "$TA"
fresh notags
expect_fail "the tag list unreadable" "registry read failed" 0.1.0 "$TA"
fresh emptytags; tags
expect_fail "no tags at all" "has no tags" 0.1.0 "$TA"
fresh nomanifest; tags 1.0.0
expect_fail "a tag's manifest unreadable" "registry read failed" 0.1.0 "$TA"

fresh baddigest; tags 1.0.0; image 1.0.0 "$(labels 0.1.0 "$TA")"
for f in "$FIX"/_v2_"${IMG//\//_}"_blobs_*; do printf '{"config":{"Labels":{}}}' > "$f"; done
expect_fail "a config that doesn't match its digest" "doesn't match its digest" 0.1.0 "$TA"

fresh pages; put "/v2/$IMG/tags/list?n=1000" '{"tags":["edge"]}'
printf 'HTTP/1.1 200 OK\r\nLink: </v2/%s/tags/list?last=edge&n=1000>; rel="next"\r\n' "$IMG" > "$FIX/$(key "/v2/$IMG/tags/list?n=1000").hdr"
put "/v2/$IMG/tags/list?last=edge&n=1000" '{"tags":["1.0.0"]}'
image 1.0.0 "$(labels 0.1.0 "$TA")"
expect_fail "a second page of tags is read" "already published" 0.1.0 "$TB"

fresh assets; tags 1.0.0; image 1.0.0 "$(labels 0.1.0 "$TA")"
printf 'v1.0.0 portcullis-1.0.0.tar.gz\nv1.0.0 portcullis-hostcare_0.1.0-1_amd64.deb\nv1.0.0 portcullis-hostcare-0.1.0-1.aarch64.rpm\n' > "$FIX/releases"
expect_pass "release assets explained by their image tag" 0.1.0 "$TA"
printf 'v0.9.0 portcullis-hostcare_0.1.0-1_arm64.deb\n' >> "$FIX/releases"
expect_fail "a release's assets with no image tag to tell the tree" "can't be told" 0.1.0 "$TA"
printf 'v1.0.0 portcullis-hostcare_0.3.0-1_amd64.deb\n' > "$FIX/releases"
expect_fail "a release asset above this hostcare" "never moves hostcare back" 0.2.0 "$TA"
rm "$FIX/releases"
expect_fail "the releases unreadable" "can't list the releases" 0.1.0 "$TA"

if bash "$PUBLISHED" "$IMG" 0.1.0 short >/dev/null 2>&1; then bad "a bad tree passed"; else ok "a bad tree refused (usage)"; fi

[ "$fails" = 0 ] || { echo "$fails failure(s)"; exit 1; }
echo "all hostcare version / published tests passed"
