#!/usr/bin/env bash
# Packs @visorian/bomscan-matching from a source tree with its dependencies installed. The tarball
# holds only the compiled package and a manifest with the release version, which the workspace
# manifest leaves out.
#
#   bash scripts/matching-package.sh <source tree> <version> <output directory>
set -euo pipefail

source_dir="$1" version="$2" out_dir="$3"
package="$source_dir/packages/matching"

stage="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-matching-package.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT

"$source_dir/node_modules/.bin/tsc" -p "$package/tsconfig.build.json" --outDir "$stage/package/dist"
cp "$source_dir/LICENSE" "$package/README.md" "$stage/package/"
jq --arg version "$version" '
  del(.private) | .version = $version |
  .exports = {types: "./dist/index.d.ts", default: "./dist/index.js"}
' "$package/package.json" > "$stage/package/package.json"

tar --format=ustar --sort=name --mode=u=rwX,go=rX --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -C "$stage" -cf - package |
  gzip -n -9 > "$out_dir/visorian-bomscan-matching-${version}.tgz"
