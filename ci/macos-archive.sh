#!/usr/bin/env bash
# macos-archive: build the adapter for Apple silicon Macs and pack it the way
# a release publishes it. CI runs it on every pull request and the release runs
# it for a version tag, so a release packs nothing CI has not packed.
#
#   bash ci/macos-archive.sh <out dir>
#
# It runs on an Apple silicon Mac only (Darwin arm64): the build is native,
# never cross-compiled, the same rule the image follows. Into <out dir> it
# writes:
#
#   ekka-backend-aarch64-apple-darwin.tar.gz  ekka-backend, LICENSE, NOTICE and
#                                             THIRD-PARTY-NOTICES.md, at the top
#   ekka-backend-checksums-sha256.txt         the archive's SHA-256, in the form
#                                             `shasum -a 256 -c` and
#                                             `sha256sum -c` read
#
# Any error stops it: a binary that is not an arm64 Mac executable, one that
# does not answer --version with Cargo.toml's version and the contract, an
# archive that holds anything else, or an unpacked binary that differs from the
# one built or does not run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?usage: bash ci/macos-archive.sh <out dir>}"
TARGET=aarch64-apple-darwin
ARCHIVE="ekka-backend-$TARGET.tar.gz"
SUMS=ekka-backend-checksums-sha256.txt
FILES=(ekka-backend LICENSE NOTICE THIRD-PARTY-NOTICES.md)

fail() { echo "macos-archive: $*" >&2; exit 1; }

[[ "$(uname -sm)" == "Darwin arm64" ]] || fail "this machine is $(uname -sm), not an Apple silicon Mac (Darwin arm64)"

version="$(awk -F'"' '/^version *=/ {print $2; exit}' "$ROOT/Cargo.toml")"
want="ekka-backend $version (contract ekka.backend.v1)"

(cd "$ROOT" && cargo build --release --locked --target "$TARGET" -p ekka-backend)
bin="${CARGO_TARGET_DIR:-$ROOT/target}/$TARGET/release/ekka-backend"

kind="$(file -b "$bin")"
[[ "$kind" == "Mach-O 64-bit executable arm64" ]] || fail "the build is '$kind', not an arm64 Mac executable"
got="$("$bin" --version)"
[[ "$got" == "$want" ]] || fail "--version answered '$got', not '$want'"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/pack" "$stage/unpack"
cp "$bin" "$stage/pack/ekka-backend"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/THIRD-PARTY-NOTICES.md" "$stage/pack/"
chmod 0755 "$stage/pack/ekka-backend"
chmod 0644 "$stage/pack/LICENSE" "$stage/pack/NOTICE" "$stage/pack/THIRD-PARTY-NOTICES.md"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
# No AppleDouble (._*) entries or extended attributes, and no build machine's
# user or group names: each file is root:wheel.
COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --uid 0 --gid 0 --uname root --gname wheel \
  -czf "$OUT/$ARCHIVE" -C "$stage/pack" "${FILES[@]}"

# The archive holds exactly the four files, and the binary unpacked from it is
# the one built and runs.
listed="$(tar -tzf "$OUT/$ARCHIVE" | LC_ALL=C sort | paste -sd ' ' -)"
expected="$(printf '%s\n' "${FILES[@]}" | LC_ALL=C sort | paste -sd ' ' -)"
[[ "$listed" == "$expected" ]] || fail "the archive holds '$listed', not '$expected'"
tar -xzf "$OUT/$ARCHIVE" -C "$stage/unpack"
cmp -s "$bin" "$stage/unpack/ekka-backend" || fail "the unpacked ekka-backend is not the one built"
got="$("$stage/unpack/ekka-backend" --version)"
[[ "$got" == "$want" ]] || fail "the unpacked ekka-backend answered '$got', not '$want'"

(cd "$OUT" && shasum -a 256 "$ARCHIVE" > "$SUMS" && shasum -a 256 -c "$SUMS" > /dev/null) \
  || fail "the checksum of $ARCHIVE does not check"

echo "macos-archive: $want"
echo "  $OUT/$ARCHIVE sha256 $(shasum -a 256 "$OUT/$ARCHIVE" | cut -c1-64)"
echo "  ekka-backend sha256 $(shasum -a 256 "$bin" | cut -c1-64)"
echo "  $OUT/$SUMS"
