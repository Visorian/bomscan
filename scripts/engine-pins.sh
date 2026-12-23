#!/usr/bin/env bash
# Keeps actions/image-sbom/engine.sha256, the engine archives the action installs, equal to the
# archives a release publishes. The file has the format and content of the release's SHA256SUMS.
#
#   archives <commit or tree> <version> <output directory>   build with that revision's own recipe
#   check     fail unless HEAD's pins match the archives built from HEAD
#   prepare   build the head of the open release PR and output it as head if its pins are stale
#   commit    commit the pins from prepare to the release PR if PR_HEAD is still its head
#   seed      put the pinned archive in RUNNER_TOOL_CACHE if its release is not published yet
set -euo pipefail
shopt -s inherit_errexit

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PINS=actions/image-sbom/engine.sha256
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

cmd_prepare() {
  local out_dir="${OUT_DIR:?}" pulls number head version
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
  git fetch --quiet --no-tags origin "$head"

  version="$(git show "$head:version.txt")"
  mkdir -p "$out_dir"
  archives "$head" "$version" "$out_dir"
  if git show "$head:$PINS" | cmp -s - "$out_dir/SHA256SUMS"; then
    echo "The pins of #$number already match v$version."
    return
  fi
  echo "head=$head" >> "$GITHUB_OUTPUT"
}

# GitHub signs this commit as the App. It compares expectedHeadOid with the branch in the same step,
# so any other head stops the commit, including one the branch was reset to.
cmd_commit() {
  local head="${PR_HEAD:?}" version commit
  version="$(git show "$head:version.txt")"
  # shellcheck disable=SC2016 # GraphQL variables.
  commit="$(jq -n --rawfile sums "${OUT_DIR:?}/SHA256SUMS" --arg path "$PINS" --arg head "$head" \
    --arg repo "$GITHUB_REPOSITORY" --arg branch "$RELEASE_BRANCH" \
    --arg headline "chore(release): pin the v$version engine archives" '{
      query: "mutation($input: CreateCommitOnBranchInput!) {
        createCommitOnBranch(input: $input) { commit { oid signature { isValid } } } }",
      variables: {input: {
        branch: {repositoryNameWithOwner: $repo, branchName: $branch},
        expectedHeadOid: $head,
        message: {$headline},
        fileChanges: {additions: [{$path, contents: ($sums | @base64)}]}}}}' |
    gh api graphql --input -)" || die "GitHub refused the pin commit. The release PR head may have moved from $head."
  jq -e '.data.createCommitOnBranch.commit.signature.isValid' <<<"$commit" >/dev/null ||
    die 'GitHub did not sign the pin commit.'
  echo "Pinned the v$version engine archives in $(jq -r .data.createCommitOnBranch.commit.oid <<<"$commit")."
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
