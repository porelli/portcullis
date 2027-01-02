#!/usr/bin/env bash
#
# hostcare-package-build.sh <out dir> — packages.yml job `build`: the
# portcullis-hostcare packages as images.yml builds them (edge version,
# hostcare-version.sh), proven reproducible and equal to the image, plus the
# packages the distro tests need. Writes into <out dir>:
#   new/   the edge build: portcullis-hostcare_<v>-1_<amd64|arm64>.deb,
#          portcullis-hostcare-<v>-1.<x86_64|aarch64>.rpm (canonical names),
#          and the image's hostcare-linux-<arch> binaries
#   old/   the same tree at an older edge version (epoch - 1, tree 0…0): the
#          upgrade / downgrade partner
#   versions.env  NEW=… OLD=… CARGO=… (the package versions, no revision)
# Checks, each fatal (fail closed):
#   - two builds without any cache give byte-equal files: both binaries and
#     all four packages (diffoscope on a mismatch);
#   - each package's /usr/libexec/portcullis/hostcare is byte-equal to the
#     image's /hostcare-linux-<arch> (type=local exports the final scratch
#     stage: the image's own files), and the image holds exactly those six;
#   - each package's name, version, architecture and revision;
#   - a test-hooks build (HOSTCARE_TEST_BUILD=1) gives +testhooks packages
#     whose binary differs, and the published build never has +testhooks.
# Needs docker buildx, dpkg-deb, rpm (apt: rpm), cmp, sha256sum.
set -euo pipefail
out="${1:?usage: hostcare-package-build.sh <out dir>}"
root="$(git rev-parse --show-toplevel)"
cd "$root"

fail() { echo "::error::hostcare packages: $*" >&2; exit 1; }

new="" sde=""
while IFS='=' read -r k val; do
  case "$k" in version) new="$val" ;; epoch) sde="$val" ;; esac
done < <(bash .github/ci/hostcare-version.sh edge)
{ [ -n "$new" ] && [ -n "$sde" ]; } || fail "no version from hostcare-version.sh"
cargo="${new%%~*}"
old="$cargo~dev.$((sde - 1)).g000000000000"
echo "hostcare packages: new $new, old $old (SOURCE_DATE_EPOCH $sde)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out/new" "$out/old"

build() { # build <dest> <version> [<extra buildx arg>…]: the final stage's files
  local dest="$1" v="$2"; shift 2
  docker buildx build --progress=plain \
    --build-arg "VERSION=$v" --build-arg "SOURCE_DATE_EPOCH=$sde" "$@" \
    --output "type=local,dest=$dest" hostcare >"$tmp/build.log" 2>&1 \
    || { tail -n 60 "$tmp/build.log"; fail "docker buildx build (VERSION=$v $*) failed"; }
}

FILES="hostcare-linux-amd64 hostcare-linux-arm64 hostcare-linux-amd64.deb hostcare-linux-arm64.deb hostcare-linux-amd64.rpm hostcare-linux-arm64.rpm"

# Both without any cache: nothing of one reaches the other.
build "$tmp/a" "$new" --no-cache
build "$tmp/b" "$new" --no-cache
got="$(cd "$tmp/a" && find . -mindepth 1 | sed 's|^\./||' | sort | tr '\n' ' ')"
want="$(tr ' ' '\n' <<<"$FILES" | sort | tr '\n' ' ')"
[ "$got" = "$want" ] || fail "the image holds '$got', want exactly '$want'"
diffs=""
for f in $FILES; do
  cmp -s "$tmp/a/$f" "$tmp/b/$f" || diffs="$diffs $f"
done
if [ -n "$diffs" ]; then
  echo "two builds differ:$diffs" >&2
  if sudo apt-get install -y -qq --no-install-recommends diffoscope >/dev/null 2>&1; then
    for f in $diffs; do diffoscope --max-report-size 2000000 "$tmp/a/$f" "$tmp/b/$f" | head -n 400 || true; done
  else
    echo "(diffoscope couldn't be installed)" >&2
  fi
  fail "the build isn't reproducible:$diffs"
fi
echo "reproducible: $FILES"
for f in $FILES; do sha256sum "$tmp/a/$f"; done

inner() { # inner <package>: its hostcare, on stdout
  case "$1" in
    *.deb) dpkg-deb --fsys-tarfile "$1" | tar -xOf - ./usr/libexec/portcullis/hostcare ;;
    *.rpm) rpm2cpio "$1" | cpio -i --quiet --to-stdout ./usr/libexec/portcullis/hostcare ;;
  esac
}

# check <dir> <version> <dest>: names, fields and the binary of each package;
# copied to <dest> under their canonical names.
check() {
  local dir="$1" v="$2" dest="$3" arch rarch deb rpm field
  for arch in amd64 arm64; do
    case "$arch" in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
    deb="$dir/hostcare-linux-$arch.deb" rpm="$dir/hostcare-linux-$arch.rpm"
    for field in "Package=portcullis-hostcare" "Version=$v-1" "Architecture=$arch"; do
      [ "$(dpkg-deb -f "$deb" "${field%%=*}")" = "${field#*=}" ] || fail "$deb: ${field%%=*} is '$(dpkg-deb -f "$deb" "${field%%=*}")', want '${field#*=}'"
    done
    [ "$(rpm -qp --nosignature --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{FILEDIGESTALGO}' "$rpm")" = "portcullis-hostcare $v 1 $rarch 8" ] \
      || fail "$rpm: '$(rpm -qp --nosignature --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{FILEDIGESTALGO}' "$rpm")', want 'portcullis-hostcare $v 1 $rarch 8' (8 = SHA-256 digests)"
    inner "$deb" > "$tmp/deb-bin"
    inner "$rpm" > "$tmp/rpm-bin"
    cmp -s "$tmp/deb-bin" "$dir/hostcare-linux-$arch" || fail "$deb's hostcare isn't the image's /hostcare-linux-$arch"
    cmp -s "$tmp/rpm-bin" "$dir/hostcare-linux-$arch" || fail "$rpm's hostcare isn't the image's /hostcare-linux-$arch"
    cp "$deb" "$dest/portcullis-hostcare_$v-1_$arch.deb"
    cp "$rpm" "$dest/portcullis-hostcare-$v-1.$rarch.rpm"
    cp "$dir/hostcare-linux-$arch" "$dest/hostcare-linux-$arch"
  done
}
check "$tmp/a" "$new" "$out/new"
case "$new" in *+*) fail "the published build's version $new carries a build suffix" ;; esac
echo "each package's binary is the image's: ok"

# From the cache: only the packages stage runs again.
build "$tmp/o" "$old"
check "$tmp/o" "$old" "$out/old"
cmp -s "$tmp/o/hostcare-linux-amd64" "$tmp/a/hostcare-linux-amd64" || fail "a new VERSION changed the binary"

# The test-hooks build: +testhooks, another binary; never under new/ or old/.
build "$tmp/t" "$new" --build-arg HOSTCARE_TEST_BUILD=1
for arch in amd64 arm64; do
  [ "$(dpkg-deb -f "$tmp/t/hostcare-linux-$arch.deb" Version)" = "$new+testhooks-1" ] || fail "the test-hooks .deb isn't $new+testhooks-1"
  [ "$(rpm -qp --nosignature --qf '%{VERSION}' "$tmp/t/hostcare-linux-$arch.rpm")" = "$new+testhooks" ] || fail "the test-hooks .rpm isn't $new+testhooks"
  ! cmp -s "$tmp/t/hostcare-linux-$arch" "$tmp/a/hostcare-linux-$arch" || fail "the test-hooks binary equals the release one"
  inner "$tmp/t/hostcare-linux-$arch.deb" | cmp -s - "$tmp/t/hostcare-linux-$arch" || fail "the test-hooks .deb's binary isn't its image's"
done
echo "test-hooks packages: $new+testhooks (built here only, never published)"

printf 'NEW=%s\nOLD=%s\nCARGO=%s\n' "$new" "$old" "$cargo" > "$out/versions.env"
ls -l "$out/new" "$out/old"
