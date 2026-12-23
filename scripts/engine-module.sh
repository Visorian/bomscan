#!/usr/bin/env bash
# Builds the WASI preview 1 module of the engine, which has only scan-archive, and packs it. As in
# engine-archives.sh, the bytes depend only on the source tree, the version and the exact Go
# toolchain. It is a separate script because actions/image-sbom/engine.sha256 pins only what that
# one builds.
#
#   bash scripts/engine-module.sh <source tree> <version> <output directory>
set -euo pipefail

source_dir="$1" version="$2" out_dir="$3"
toolchain="$(sed -n 's/^toolchain //p' "$source_dir/engine/go.mod")"

stage="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-engine-module.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT

GOTOOLCHAIN="${toolchain:?engine/go.mod has no toolchain line}" GOENV=off GOFLAGS='' CGO_ENABLED=0 \
  GOOS=wasip1 GOARCH=wasm GOWASM='' \
  go -C "$source_dir/engine" build \
  -trimpath \
  -buildvcs=false \
  -ldflags "-s -w -X main.version=${version}" \
  -o "$stage/bomscan-engine.wasm" \
  ./cmd/bomscan-engine-wasi
tar --format=gnu --mode=0644 --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -C "$stage" -cf - bomscan-engine.wasm |
  gzip -n -9 > "$out_dir/bomscan-engine_${version}_wasip1_wasm.tar.gz"
