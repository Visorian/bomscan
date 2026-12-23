#!/usr/bin/env bash
# Builds both Linux engine archives and their SHA256SUMS. The bytes depend only on the source tree,
# the version and the exact Go toolchain in engine/go.mod. Every release step runs the copy of this
# script in the tree it builds, so a later change here cannot change the checksums of an earlier pin.
# Use Go from go.dev. A distribution's own build of the same version can produce other bytes.
#
#   bash scripts/engine-archives.sh <source tree> <version> <output directory>
set -euo pipefail

source_dir="$1" version="$2" out_dir="$3"

# Without a toolchain line, Go's own default is the version in the go line.
toolchain="$(sed -n 's/^toolchain //p' "$source_dir/engine/go.mod")"
toolchain="${toolchain:-go$(sed -n 's/^go //p' "$source_dir/engine/go.mod")}"

stage="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-engine-archives.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT

for arch in amd64 arm64; do
  mkdir "$stage/$arch"
  # Go downloads a missing toolchain itself and verifies it against its checksum database.
  GOTOOLCHAIN="$toolchain" GOENV=off GOFLAGS='' CGO_ENABLED=0 \
    GOOS=linux GOARCH="$arch" GOAMD64=v1 GOARM64=v8.0 \
    go -C "$source_dir/engine" build \
    -trimpath \
    -buildvcs=false \
    -ldflags "-s -w -X main.version=${version}" \
    -o "$stage/$arch/bomscan-engine" \
    ./cmd/bomscan-engine
  tar --format=gnu --mode=0755 --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -C "$stage/$arch" -cf - bomscan-engine |
    gzip -n -9 > "$out_dir/bomscan-engine_${version}_linux_${arch}.tar.gz"
done

case "$(uname -sm)" in
  'Linux x86_64') host=amd64 ;;
  'Linux aarch64') host=arm64 ;;
  *) host='' ;;
esac
if [[ -n "$host" ]]; then
  reported="$("$stage/$host/bomscan-engine" version)"
  if [[ "$reported" != "$version" ]]; then
    echo "engine-archives.sh: built version '$reported', expected '$version'." >&2
    exit 1
  fi
fi

cd "$out_dir"
sha256sum "bomscan-engine_${version}_linux_amd64.tar.gz" "bomscan-engine_${version}_linux_arm64.tar.gz" > SHA256SUMS
