#!/usr/bin/env bash
# release-archive: the adapter for this machine, packed the way a release
# publishes it. CI runs it on every pull request and the release runs it for a
# version tag, so a release packs nothing CI has not packed.
#
#   bash ci/release-archive.sh <out dir>           on an Apple silicon Mac
#   bash ci/release-archive.sh <out dir> <image>   on Linux, x86_64 or aarch64
#
# The archive is for the machine that runs this, never another: the program is
# native, never cross-compiled, the same rule the image follows. On an Apple
# silicon Mac (Darwin arm64) it builds ekka-backend with cargo. On Linux it
# takes /usr/local/bin/ekka-backend out of <image>, an image of the adapter
# built on this machine, so the Linux archive holds the very program that image
# runs: a static musl build that needs no library on the machine it runs on.
#
# <target> is aarch64-apple-darwin, x86_64-unknown-linux-musl or
# aarch64-unknown-linux-musl. Into <out dir> it writes:
#
#   ekka-backend-<target>.tar.gz         ekka-backend (0755), LICENSE, NOTICE
#                                        and THIRD-PARTY-NOTICES.md (0644), each
#                                        a regular file at the top, owned by
#                                        root (uid and gid 0)
#   ekka-backend-<target>.tar.gz.sha256  the archive's SHA-256, one line in the
#                                        form `shasum -a 256 -c` and
#                                        `sha256sum -c` read; the release joins
#                                        these lines into
#                                        ekka-backend-checksums-sha256.txt
#
# Any error stops it: a program that is not this machine's executable (on
# Linux, a static one), one that does not answer --version with Cargo.toml's
# version and the contract, an archive that holds anything else, or an
# unpacked program that differs from the one built or does not run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?usage: bash ci/release-archive.sh <out dir> [<image>]}"
IMAGE="${2:-}"
FILES=(ekka-backend LICENSE NOTICE THIRD-PARTY-NOTICES.md)

fail() { echo "release-archive: $*" >&2; exit 1; }

version="$(awk -F'"' '/^version *=/ {print $2; exit}' "$ROOT/Cargo.toml")"
want="ekka-backend $version (contract ekka.backend.v1)"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/program" "$stage/pack" "$stage/unpack"

machine="$(uname -sm)"
case "$machine" in
  "Darwin arm64")
    [[ -z "$IMAGE" ]] || fail "on a Mac the program is built here, not taken from an image"
    TARGET=aarch64-apple-darwin
    kind_re='^Mach-O 64-bit executable arm64$'
    sha256() { shasum -a 256 "$@"; }
    (cd "$ROOT" && cargo build --release --locked --target "$TARGET" -p ekka-backend)
    bin="${CARGO_TARGET_DIR:-$ROOT/target}/$TARGET/release/ekka-backend"
    ;;
  "Linux x86_64" | "Linux aarch64")
    [[ -n "$IMAGE" ]] || fail "on Linux the archive holds the ekka-backend of an image built on this machine; name it"
    TARGET="$(uname -m)-unknown-linux-musl"
    if [[ "$TARGET" == x86_64-* ]]; then elf=x86-64; else elf="ARM aarch64"; fi
    # Static: no interpreter and no shared library, so it runs on a clean server.
    kind_re="^ELF 64-bit LSB (pie )?executable, $elf, .*, static(-pie|ally) linked"
    sha256() { sha256sum "$@"; }
    cid="$(docker create "$IMAGE")"
    if ! docker cp "$cid:/usr/local/bin/ekka-backend" "$stage/program/ekka-backend"; then
      docker rm "$cid" > /dev/null
      fail "$IMAGE holds no /usr/local/bin/ekka-backend"
    fi
    docker rm "$cid" > /dev/null
    bin="$stage/program/ekka-backend"
    ;;
  *)
    fail "this machine is $machine: an archive is packed on an Apple silicon Mac (Darwin arm64) or on Linux (x86_64 or aarch64)"
    ;;
esac
ARCHIVE="ekka-backend-$TARGET.tar.gz"

kind="$(file -b "$bin")"
[[ "$kind" =~ $kind_re ]] || fail "the program is '$kind', not a $TARGET executable"
got="$("$bin" --version)"
[[ "$got" == "$want" ]] || fail "--version answered '$got', not '$want'"

cp "$bin" "$stage/pack/ekka-backend"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/THIRD-PARTY-NOTICES.md" "$stage/pack/"
chmod 0755 "$stage/pack/ekka-backend"
chmod 0644 "$stage/pack/LICENSE" "$stage/pack/NOTICE" "$stage/pack/THIRD-PARTY-NOTICES.md"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
# No build machine's user or group names: each file is root's (uid and gid 0).
if [[ "$TARGET" == *-apple-darwin ]]; then
  # No AppleDouble (._*) entries or extended attributes.
  COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --uid 0 --gid 0 --uname root --gname wheel \
    -czf "$OUT/$ARCHIVE" -C "$stage/pack" "${FILES[@]}"
else
  # ustar: no extended headers, so any tar reads it.
  tar --format=ustar --owner=root:0 --group=root:0 \
    -czf "$OUT/$ARCHIVE" -C "$stage/pack" "${FILES[@]}"
fi

# The archive holds exactly the four files, each a regular file with its mode,
# and the program unpacked from it is the one built and runs.
listed="$(tar -tvzf "$OUT/$ARCHIVE" | awk '{print $1 ":" $NF}' | LC_ALL=C sort | paste -sd ' ' -)"
expected="$(printf '%s\n' -rwxr-xr-x:ekka-backend -rw-r--r--:LICENSE -rw-r--r--:NOTICE \
  -rw-r--r--:THIRD-PARTY-NOTICES.md | LC_ALL=C sort | paste -sd ' ' -)"
[[ "$listed" == "$expected" ]] || fail "the archive holds '$listed', not '$expected'"
tar -xzf "$OUT/$ARCHIVE" -C "$stage/unpack"
cmp -s "$bin" "$stage/unpack/ekka-backend" || fail "the unpacked ekka-backend is not the one built"
got="$("$stage/unpack/ekka-backend" --version)"
[[ "$got" == "$want" ]] || fail "the unpacked ekka-backend answered '$got', not '$want'"

(cd "$OUT" && sha256 "$ARCHIVE" > "$ARCHIVE.sha256" && sha256 -c "$ARCHIVE.sha256" > /dev/null) \
  || fail "the checksum of $ARCHIVE does not check"

echo "release-archive: $want, $TARGET"
echo "  $OUT/$ARCHIVE sha256 $(sha256 "$OUT/$ARCHIVE" | cut -c1-64)"
echo "  ekka-backend sha256 $(sha256 "$bin" | cut -c1-64)"
echo "  $OUT/$ARCHIVE.sha256"
