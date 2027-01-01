#!/usr/bin/env bash
# The host-care e2e's fixture apt repository (.github/ci/e2e-hostcare-vm.sh
# freeze / putback; test hosts only, run as root on the host itself):
#
#   install <codename> [<pkg> <version>]
#                        a file:// repo under /var/lib/e2e-hostcare/ offering
#                        pc-hc-e2e 1.0 and 1.1 (Architecture: all, one
#                        README, no maintainer scripts) and, given <pkg>
#                        (ruling R50: an installed host-care runtime
#                        package, the local target only), <pkg>
#                        <version>+pc99 for this architecture: an empty
#                        .deb (no files, no maintainer scripts, no
#                        Depends) that host care must hold; its Release shaped
#                        like Ubuntu's security pocket (Origin / Label
#                        Ubuntu, Suite <codename>-security, Codename
#                        <codename>) and signed by a throwaway key made here
#                        (its private half deleted at once; the public one is
#                        this source's Signed-By only), and the deb822 source
#                        /etc/apt/sources.list.d/e2e-hostcare.sources; the
#                        guard (below) written first
#   remove               the source, the repo and its key, then the guard
#   guard-conf           prints the guard's content (no root; unit-tests)
#
# So the production unattended-upgrades drop-in's security pattern
# (origin=Ubuntu,archive=<codename>-security) matches it unchanged, and with
# every Ubuntu archive site pinned at -1 (freeze's preferences file) the
# only package host care can upgrade is pc-hc-e2e (planner's call: a
# test-only fixture shaped like the security pocket, never a test hook in
# the binary). Fail closed: anything that doesn't work exits non-zero.
#
# The guard, $GUARD: the stock Ubuntu configuration (50unattended-upgrades'
# ${distro_id}:${distro_codename}-security origin) matches this repo too,
# and it blacklists no runtime package. An unattended-upgrade run under any
# configuration but host care's — the distro's own apt-daily-upgrade.service
# firing while `host disable` has already put 52portcullis-hostcare away and
# not yet stopped the timers (CI run 53118040068: started 1 s after the
# disable, it installed docker-ce …+pc99) — would install the runtime fake
# (or pc-hc-e2e 1.1). The guard clears every allowed origin and turns
# APT::Periodic::Unattended-Upgrade off; it sorts after 20auto-upgrades /
# 50unattended-upgrades and before host care's 52portcullis-hostcare, which
# #clears the origins itself and sets its own values over it. So only host
# care's configuration can upgrade anything from this repo, and the test
# proves host care's own origin pattern matches it (tests/test_hostcare_vm.sh
# holds the order and the content).
set -euo pipefail
export LC_ALL=C
DIR=/var/lib/e2e-hostcare
SRC=/etc/apt/sources.list.d/e2e-hostcare.sources
GUARD=/etc/apt/apt.conf.d/51e2e-hostcare-fixture
need_root() { [ "$(id -u)" = 0 ] || { echo "fixture-repo.sh: run as root" >&2; exit 1; }; }

guard_conf() {
  printf '%s\n' "// The host-care e2e's fixture guard (tests/e2e/hostcare/fixture-repo.sh; test hosts only)." \
    "// Nothing but host care's 52portcullis-hostcare may upgrade from the fixture repo." \
    'APT::Periodic::Unattended-Upgrade "0";' \
    '#clear Unattended-Upgrade::Origins-Pattern;' \
    '#clear Unattended-Upgrade::Allowed-Origins;'
}

install_repo() {
  # t is global on purpose: the EXIT trap runs after this function returned,
  # and under set -u a local would be unbound there (CI run 52714978508).
  local code="$1" fake="${2:-}" fake_v="${3:-}" arch repo dists v d deb
  [[ "$code" =~ ^[a-z]+$ ]] || { echo "fixture-repo.sh: bad codename '$code'" >&2; exit 2; }
  if [ -n "$fake" ] || [ -n "$fake_v" ]; then
    [[ "$fake" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] && [[ "$fake_v" =~ ^[0-9][A-Za-z0-9.+~:-]*$ ]] \
      || { echo "fixture-repo.sh: bad runtime package '$fake' '$fake_v'" >&2; exit 2; }
  fi
  arch="$(dpkg --print-architecture)"
  [[ "$arch" =~ ^[a-z0-9]+$ ]] || { echo "fixture-repo.sh: bad dpkg architecture '$arch'" >&2; exit 1; }
  rm -rf -- "$DIR/repo" "$DIR/key.gpg"
  install -d -m 0755 "$DIR" "$DIR/repo" "$DIR/repo/pool"
  t="$(mktemp -d)"; trap 'rm -rf -- "$t"' EXIT
  repo="$DIR/repo"; dists="$repo/dists/$code-security/main/binary-$arch"
  install -d -m 0755 "$dists"
  for v in 1.0 1.1; do
    d="$t/pkg-$v"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/doc/pc-hc-e2e"
    printf 'Portcullis host-care e2e fixture, version %s (test hosts only).\n' "$v" > "$d/usr/share/doc/pc-hc-e2e/README"
    printf '%s\n' "Package: pc-hc-e2e" "Version: $v" "Architecture: all" "Maintainer: Portcullis CI <ci@portcullis.invalid>" \
      "Section: misc" "Priority: optional" "Description: Portcullis host-care e2e fixture (test only)" \
      " The only package a host-care e2e run may upgrade." > "$d/DEBIAN/control"
    deb="pool/pc-hc-e2e_${v}_all.deb"
    dpkg-deb --root-owner-group -Zgzip --build "$d" "$repo/$deb" >/dev/null
    { dpkg-deb -f "$repo/$deb"
      printf 'Filename: %s\nSize: %s\nSHA256: %s\n\n' "$deb" "$(stat -c %s "$repo/$deb")" "$(sha256sum < "$repo/$deb" | cut -d' ' -f1)"
    } >> "$dists/Packages"
  done
  if [ -n "$fake" ]; then
    # R50: the runtime package again, higher, empty: DEBIAN/control alone.
    d="$t/fake"; v="$fake_v+pc99"
    install -d -m 0755 "$d/DEBIAN"
    printf '%s\n' "Package: $fake" "Version: $v" "Architecture: $arch" "Maintainer: Portcullis CI <ci@portcullis.invalid>" \
      "Section: misc" "Priority: optional" "Description: Portcullis host-care e2e runtime fake (test only)" \
      " Empty. Host care must hold it (ruling R50): installing it is the failure." > "$d/DEBIAN/control"
    deb="pool/${fake}_${v#*:}_$arch.deb"
    dpkg-deb --root-owner-group -Zgzip --build "$d" "$repo/$deb" >/dev/null
    [ -z "$(dpkg-deb -c "$repo/$deb" | awk '$NF != "./"')" ] || { echo "fixture-repo.sh: the runtime fake isn't empty" >&2; exit 1; }
    { dpkg-deb -f "$repo/$deb"
      printf 'Filename: %s\nSize: %s\nSHA256: %s\n\n' "$deb" "$(stat -c %s "$repo/$deb")" "$(sha256sum < "$repo/$deb" | cut -d' ' -f1)"
    } >> "$dists/Packages"
  fi
  {
    printf '%s\n' "Origin: Ubuntu" "Label: Ubuntu" "Suite: $code-security" "Codename: $code" \
      "Date: $(date -u '+%a, %d %b %Y %H:%M:%S UTC')" "Architectures: $arch" "Components: main" \
      "Description: Portcullis host-care e2e fixture (test only)" "SHA256:"
    printf ' %s %s main/binary-%s/Packages\n' "$(sha256sum < "$dists/Packages" | cut -d' ' -f1)" "$(stat -c %s "$dists/Packages")" "$arch"
  } > "$repo/dists/$code-security/Release"
  # The throwaway key: made, used once, its secret half gone with $t.
  export GNUPGHOME="$t/gnupg"
  install -d -m 0700 "$GNUPGHOME"
  gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key 'pc-hc-e2e fixture (test only)' ed25519 sign 2d 2>/dev/null
  gpg --batch --quiet --yes --clearsign -o "$repo/dists/$code-security/InRelease" "$repo/dists/$code-security/Release"
  gpg --batch --quiet --export > "$DIR/key.gpg"
  [ -s "$DIR/key.gpg" ] && [ -s "$repo/dists/$code-security/InRelease" ] || { echo "fixture-repo.sh: signing failed" >&2; exit 1; }
  chmod -R a+rX "$repo"; chmod 0644 "$DIR/key.gpg"
  printf '%s\n' "Types: deb" "URIs: file:$repo" "Suites: $code-security" "Components: main" "Signed-By: $DIR/key.gpg" > "$t/src"
  guard_conf > "$t/guard"
  install -m 0644 "$t/guard" "$GUARD"
  install -m 0644 "$t/src" "$SRC"
  echo "fixture repo: pc-hc-e2e 1.0 and 1.1${fake:+, $fake $fake_v+pc99 (empty)} at file:$repo ($code-security, signed)"
}

remove_repo() {
  rm -f -- "$SRC"
  rm -rf -- "$DIR/repo" "$DIR/key.gpg"
  if [ -d "$DIR" ]; then rmdir -- "$DIR" 2>/dev/null || true; fi
  rm -f -- "$GUARD"
  echo "fixture repo removed"
}

case "${1:-}" in
  install) [ $# -eq 2 ] || [ $# -eq 4 ] || { echo "usage: $0 install <codename> [<runtime package> <its version>]" >&2; exit 2; }
    need_root; install_repo "${2:?codename}" "${3:-}" "${4:-}" ;;
  remove) need_root; remove_repo ;;
  guard-conf) guard_conf ;;
  *) echo "usage: $0 install <codename> [<runtime package> <its version>] | remove | guard-conf" >&2; exit 2 ;;
esac
