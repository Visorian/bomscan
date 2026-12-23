#!/usr/bin/env bash
# GitHub boundary for engine-pins.test.ts. Commits are real objects in $ORIGIN. Like GitHub,
# createCommitOnBranch refuses every head except expectedHeadOid.
set -euo pipefail
printf '%s\n' "$*" >> "$STATE/requests"
export GIT_DIR="$ORIGIN" GIT_AUTHOR_NAME=bot GIT_AUTHOR_EMAIL=bot GIT_COMMITTER_NAME=bot GIT_COMMITTER_EMAIL=bot
base="repos/$GITHUB_REPOSITORY"
ref="refs/heads/$RELEASE_BRANCH"
[[ "$1" == api ]]
case "$*" in
  "api --method GET $base/pulls -f state=open -f base=main -f head=${GITHUB_REPOSITORY%%/*}:$RELEASE_BRANCH")
    if sha="$(git rev-parse --verify --quiet "$ref")"; then
      jq -n --arg sha "$sha" --arg login "$RELEASE_AUTHOR" '[{number: 64, head: {$sha}, user: {$login}}]'
    else
      echo '[]'
    fi ;;
  "api --paginate $base/releases?per_page=100 --jq "*) jq -r "$5" "$STATE/releases" ;;
  "api graphql --input -")
    input="$(jq -c .variables.input)"
    [[ "$(jq -r '.branch | "\(.repositoryNameWithOwner) \(.branchName)"' <<<"$input")" == "$GITHUB_REPOSITORY $RELEASE_BRANCH" ]]
    head="$(git rev-parse "$ref")"
    if [[ "$(jq -r .expectedHeadOid <<<"$input")" != "$head" ]]; then
      echo "gh: Expected branch to point to \"$head\" but it did not." >&2
      exit 1
    fi
    export GIT_INDEX_FILE="$STATE/index"
    git read-tree "$head"
    while read -r path contents; do
      blob="$(base64 -d <<<"$contents" | git hash-object -w --stdin)"
      git update-index --add --cacheinfo "100644,$blob,$path"
    done < <(jq -r '.fileChanges.additions[] | "\(.path) \(.contents)"' <<<"$input")
    sha="$(jq -r .message.headline <<<"$input" | git commit-tree "$(git write-tree)" -p "$head")"
    git update-ref "$ref" "$sha" "$head"
    jq -n --arg oid "$sha" --argjson isValid "${SIGNED:-true}" \
      '{data: {createCommitOnBranch: {commit: {$oid, signature: {$isValid}}}}}' ;;
  *) echo "Unexpected request: $*" >&2; exit 99 ;;
esac
