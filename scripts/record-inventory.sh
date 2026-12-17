#!/usr/bin/env bash

# Records the inventory comparison fixtures in server/fixtures/inventory/: the bomscan-sboms.json
# the image-sbom action writes for two public release images, generated with its pinned syft, and
# the lockfiles of the commits they were built from. miniflux 2.3.5 is built from tag 2.3.5; the
# newer branch head's go.mod is kept for drift between build and branch. verdaccio 6.11.2 installs
# its published tarball with npm instead of its yarn.lock, so its packages drift from the lockfile.
# The run IDs name each repository's Docker workflow run on the built commit.
# The .fixture suffix keeps dependency tools from updating these historical lockfiles.
#
#   bash scripts/record-inventory.sh && bun run fmt

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${root}/server/fixtures/inventory"
work="$(mktemp -d -p /tmp bomscan-record-inventory.XXXXXX)"
trap 'rm -rf "${work}"' EXIT

# Arguments: <name> <service> <image reference> <build commit> <run ID> <repository>
record_image() {
  touch "${work}/output"
  RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="${work}/$1" GITHUB_OUTPUT="${work}/output" \
    IMAGES="[{\"service\": \"$2\", \"sbom\": \"generated\", \"reference\": \"$3\"}]" \
    PUBLIC_KEYS='' INSECURE_IGNORE_TLOG=false BUILD_SHA="$4" RUN_ID="$5" \
    RUN_URL="https://github.com/$6/actions/runs/$5" \
    bash "${root}/actions/image-sbom/image-sbom.sh"
  mkdir -p "${target}/$1"
  cp "${work}/$1/bomscan-sboms/bomscan-sboms.json" "${target}/$1/bomscan-sboms.json"
}

# Arguments: <repository> <commit> <path> <target file>
record_file() {
  mkdir -p "$(dirname "$4")"
  curl -fsSL --retry 3 -o "$4" "https://raw.githubusercontent.com/$1/$2/$3"
}

record_image miniflux miniflux \
  ghcr.io/miniflux/miniflux@sha256:a469f92a51d527b481ece281f80386dc55c885a1f426f5098d34b323bf385f27 \
  faecfa2fac61a91f4f69550bb1afd506c4b51749 41751241208 miniflux/v2
record_file miniflux/v2 faecfa2fac61a91f4f69550bb1afd506c4b51749 go.mod \
  "${target}/miniflux/build/go.mod.fixture"
record_file miniflux/v2 fb043227ef6ad98569c848e8cdade0d237dab87e go.mod \
  "${target}/miniflux/head/go.mod.fixture"

record_image verdaccio verdaccio \
  docker.io/verdaccio/verdaccio@sha256:1f38716f23809da23273fd8abba5aac6f5df54b67a0381c34ca233f949471962 \
  695ea34d1dbd13c5f82cfca9a438b2bafe06e62f 43724625990 verdaccio/verdaccio
record_file verdaccio/verdaccio 695ea34d1dbd13c5f82cfca9a438b2bafe06e62f yarn.lock \
  "${target}/verdaccio/build/yarn.lock.fixture"
