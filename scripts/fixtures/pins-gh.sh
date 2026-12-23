#!/usr/bin/env bash
# GitHub boundary for engine-pins.test.ts. Trees, commits and refs are real objects in $ORIGIN, so
# a wrong tree, a dropped parent or a moved branch fails as it does on GitHub.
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
  "api --method POST $base/git/trees --input -")
    body="$(cat)"
    GIT_INDEX_FILE="$(mktemp -u "$STATE/index.XXXXXX")"
    export GIT_INDEX_FILE
    git read-tree "$(jq -r .base_tree <<<"$body")"
    while read -r entry; do
      path="$(jq -r .path <<<"$entry")"
      if jq -e 'has("content")' <<<"$entry" > /dev/null; then
        blob="$(jq -j .content <<<"$entry" | git hash-object -w --stdin)"
        git update-index --add --cacheinfo "$(jq -r .mode <<<"$entry"),$blob,$path"
      else
        printf '0 %040d\t%s\n' 0 "$path" | git update-index --index-info
      fi
    done < <(jq -c '.tree[]' <<<"$body")
    jq -n --arg sha "$(git write-tree)" '{$sha}' ;;
  "api --method POST $base/git/commits --input -")
    body="$(cat)"
    mapfile -t parents < <(jq -r '.parents[] | "-p", .' <<<"$body")
    sha="$(jq -r .message <<<"$body" | git commit-tree "$(jq -r .tree <<<"$body")" "${parents[@]}")"
    jq -n --arg sha "$sha" --argjson verified "${SIGNED:-true}" '{$sha, verification: {$verified}}' ;;
  "api --method PATCH $base/git/$ref -f sha="*" -F force=false --silent")
    sha="${6#sha=}"
    git merge-base --is-ancestor "$ref" "$sha" || { echo 'Update is not a fast forward' >&2; exit 1; }
    git update-ref "$ref" "$sha" ;;
  *) echo "Unexpected request: $*" >&2; exit 99 ;;
esac
