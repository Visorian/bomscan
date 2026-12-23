#!/usr/bin/env bash
# Keeps actions/image-sbom/engine.sha256, the engine archives the action installs, equal to the
# archives a release publishes. The file has the format and content of the release's SHA256SUMS.
#
#   archives <commit or tree> <version> <output directory>   build with that revision's own recipe
#   check     fail unless HEAD's pins match the archives built from HEAD
#   prepare   build the open release PR as merged into main and report whether its pins changed
#   commit    commit the pins from prepare to the release PR
#   seed      put the pinned archive in RUNNER_TOOL_CACHE if its release is not published yet
set -euo pipefail
shopt -s inherit_errexit

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PINS=actions/image-sbom/engine.sha256
ZERO=0000000000000000000000000000000000000000
cd "${RELEASE_REPO_DIR:-$SCRIPT_DIR/..}"

die() {
  printf 'engine-pins.sh: %s\n' "$*" >&2
  exit 1
}

make_scratch() {
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-engine-pins.XXXXXX")"
  trap 'rm -rf -- "$scratch"' EXIT
}

cmd_archives() {
  local revision="$1" version="$2" out_dir="$3" recipe
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid version '$version'."
  make_scratch
  mkdir "$scratch/src"
  git archive "$revision" | tar -x -C "$scratch/src"
  recipe="$scratch/src/scripts/engine-archives.sh"
  # Releases up to v0.8.0 have no recipe of their own.
  [[ -f "$recipe" ]] || recipe="$SCRIPT_DIR/engine-archives.sh"
  bash "$recipe" "$scratch/src" "$version" "$out_dir"
}

archives() {
  bash "$SCRIPT_DIR/engine-pins.sh" archives "$@"
}

cmd_check() {
  make_scratch
  archives HEAD "$(git show HEAD:version.txt)" "$scratch"
  git show "HEAD:$PINS" | diff - "$scratch/SHA256SUMS" ||
    die "$PINS does not match the engine this pull request would release. The Release run on main updates it."
}

# Release Please can leave its PR alone when main changes, so build what a merge would release.
cmd_prepare() {
  local out_dir="${OUT_DIR:?}" pulls number head base merged version tree
  pulls="$(gh api --method GET "repos/$GITHUB_REPOSITORY/pulls" \
    -f state=open -f base=main -f head="${GITHUB_REPOSITORY%%/*}:$RELEASE_BRANCH" |
    jq -c --arg author "$RELEASE_AUTHOR" '[.[] | select(.user.login == $author)]')"
  case "$(jq length <<<"$pulls")" in
    0) echo 'No open release PR.'; return ;;
    1) ;;
    *) die 'Expected one open release PR.' ;;
  esac
  number="$(jq -er '.[0].number' <<<"$pulls")"
  head="$(jq -er '.[0].head.sha' <<<"$pulls")"
  git fetch --quiet --no-tags origin \
    "+refs/heads/main:refs/remotes/origin/main" \
    "+refs/heads/$RELEASE_BRANCH:refs/remotes/origin/$RELEASE_BRANCH"
  [[ "$(git rev-parse "refs/remotes/origin/$RELEASE_BRANCH")" == "$head" ]] || die "The head of #$number moved."
  base="$(git rev-parse refs/remotes/origin/main)"
  merged="$(git merge-tree --write-tree "$base" "$head")" || die "#$number conflicts with main."

  version="$(git show "$merged:version.txt")"
  mkdir -p "$out_dir"
  archives "$merged" "$version" "$out_dir"
  if git show "$merged:$PINS" | cmp -s - "$out_dir/SHA256SUMS"; then
    echo "The pins of #$number already match v$version."
    return
  fi
  tree="$(
    export GIT_INDEX_FILE="$out_dir/index"
    git read-tree "$merged"
    git update-index --add --cacheinfo "100644,$(git hash-object -w "$out_dir/SHA256SUMS"),$PINS"
    git write-tree
  )"
  jq -n --arg base "$base" --arg head "$head" --arg tree "$tree" --arg version "$version" \
    '{$base, $head, $tree, $version}' > "$out_dir/pins.json"
  echo 'changed=true' >> "$GITHUB_OUTPUT"
}

# GitHub signs commits an App creates through its API without an author. The files and the merge of
# main go into one commit, so the commit that sets a pin always has the engine source it was built from.
cmd_commit() {
  local out_dir="${OUT_DIR:?}" base head tree version entries created commit parents
  read -r base head tree version < <(jq -r '"\(.base) \(.head) \(.tree) \(.version)"' "$out_dir/pins.json")

  entries="$(
    git diff-tree -r --no-renames "$base" "$tree" | while IFS=$'\t' read -r change path; do
      read -r _ mode _ blob _ <<<"$change"
      if [[ "$blob" == "$ZERO" ]]; then
        jq -n --arg path "$path" '{$path, mode: "100644", type: "blob", sha: null}'
      else
        git cat-file blob "$blob" |
          jq -Rs --arg path "$path" --arg mode "$mode" '{$path, $mode, type: "blob", content: .}'
      fi
    done
  )"
  created="$(jq -s --arg base "$(git rev-parse "$base^{tree}")" '{base_tree: $base, tree: .}' <<<"$entries" |
    gh api --method POST "repos/$GITHUB_REPOSITORY/git/trees" --input - | jq -er .sha)"
  [[ "$created" == "$tree" ]] || die 'GitHub created a different tree than the one built.'

  parents="$(jq -nc --arg head "$head" --arg base "$base" '[$head, $base]')"
  if git merge-base --is-ancestor "$base" "$head"; then
    parents="$(jq -nc --arg head "$head" '[$head]')"
  fi
  commit="$(jq -n --arg message "chore(release): pin the v$version engine archives" \
    --arg tree "$tree" --argjson parents "$parents" '{$message, $tree, $parents}' |
    gh api --method POST "repos/$GITHUB_REPOSITORY/git/commits" --input - |
    jq -er 'select(.verification.verified) | .sha')" || die 'GitHub did not sign the pin commit.'
  # Without force, GitHub refuses the update if the head moved, since the commit then drops its changes.
  gh api --method PATCH "repos/$GITHUB_REPOSITORY/git/refs/heads/$RELEASE_BRANCH" \
    -f sha="$commit" -F force=false --silent || die 'The release PR head moved.'
  echo "Pinned the v$version engine archives in $commit."
}

cmd_seed() {
  local asset version published commit cache
  read -r _ asset < "$PINS"
  version="${asset#bomscan-engine_}"
  version="${version%%_*}"
  # Drafts are invisible to a read-only token.
  published="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '.[].tag_name')"
  if grep -Fxq "v$version" <<<"$published"; then
    echo "v$version is published. The action downloads it."
    return
  fi
  # Git leaves out merges that took the file from a parent, so this finds the commit that wrote it.
  commit="$(git log -1 --format=%H -- "$PINS")"
  make_scratch
  archives "$commit" "$version" "$scratch"
  diff "$PINS" "$scratch/SHA256SUMS" || die "The archives built from $commit do not match $PINS."
  cache="${RUNNER_TOOL_CACHE:?}/bomscan-image-sbom/bomscan-engine/$version"
  mkdir -p "$cache"
  cp "$scratch"/bomscan-engine_*.tar.gz "$cache/"
  echo "Built the unpublished v$version archives from $commit."
}

command="${1:-}"
case "$command" in
  archives) [[ $# == 4 ]] || die 'Usage: engine-pins.sh archives <revision> <version> <output directory>' ;;
  check | prepare | commit | seed) [[ $# == 1 ]] || die "$command takes no arguments." ;;
  *) die 'Usage: engine-pins.sh archives|check|prepare|commit|seed' ;;
esac
"cmd_$command" "${@:2}"
