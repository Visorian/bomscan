#!/usr/bin/env bash
# Stateful GitHub boundary for release.test.ts. Unrecognised requests fail locally.
set -euo pipefail
printf '%s\n' "$*" >> "$STATE/requests"
if [[ $1 == api ]]; then
  base="repos/$GITHUB_REPOSITORY"
  case "$2" in
    "$base/commits/$MERGE/pulls?per_page=100") cat "$STATE/pulls" ;;
    "$base/pulls/47") cat "$STATE/pull" ;;
    "$base/pulls/47/reviews?per_page=100") cat "$STATE/reviews" ;;
    "$base/collaborators/maintainer/permission") cat "$STATE/permission" ;;
    "$base/actions/runs?head_sha=$MERGE&event=push&branch=main&per_page=100") cat "$STATE/runs" ;;
    --method)
      case "$3 $4" in
        "POST $base/issues/47/labels")
          [[ $6 == 'labels[]=autorelease: tagged' ]]
          echo '[{"name":"autorelease: tagged"}]' ;;
        "DELETE $base/issues/47/labels/autorelease%3A%20pending")
          [[ ! -e "$STATE/fail-label" ]]
          jq '(.[][] | select(.number == 47)).labels = [{"name":"autorelease: tagged"}]' "$STATE/pulls" > "$STATE/labeled"
          mv "$STATE/labeled" "$STATE/pulls" ;;
        *) exit 98 ;;
      esac ;;
    *) exit 99 ;;
  esac
  exit
fi
[[ "$1" == release ]]
sub="$2"; tag="$3"; shift 3
rel_dir="$STATE/$tag"

case "$sub" in
  view)
    [[ -f "${rel_dir}/meta.json" ]] || exit 1
    assets_json="[]"
    if [[ -d "${rel_dir}/assets" ]]; then
      assets_json="$(
        for f in "${rel_dir}/assets"/*; do
          [[ -f "$f" ]] || continue
          sz="$(wc -c < "$f" | tr -d ' ')"
          jq -nc --arg n "$(basename "$f")" --argjson s "$sz" '{name:$n,size:$s}'
        done | jq -sc '.'
      )"
    fi
    jq --argjson a "$assets_json" '. + {assets: $a}' "${rel_dir}/meta.json"
    ;;
  create)
    mkdir -p "${rel_dir}/assets"
    jq -nc --arg tag "$tag" '{tagName:$tag,isDraft:true,isLatest:false}' > "${rel_dir}/meta.json"
    ;;
  upload)
    mkdir -p "${rel_dir}/assets"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo) shift 2 ;;
        --clobber) shift ;;
        *)
          cp "$1" "${rel_dir}/assets/$(basename "$1")"
          if [[ "${GH_STUB_CORRUPT:-false}" == "true" && "$(basename "$1")" == *amd64* ]]; then
            printf 'CORRUPTED' > "${rel_dir}/assets/$(basename "$1")"
          fi
          shift
          ;;
      esac
    done
    ;;
  download)
    dir="."
    patterns=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo) shift 2 ;;
        --dir) dir="$2"; shift 2 ;;
        --pattern) patterns+=("$2"); shift 2 ;;
        *) shift ;;
      esac
    done
    for p in "${patterns[@]}"; do
      cp "${rel_dir}/assets/${p}" "${dir}/${p}"
    done
    ;;
  edit)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo|--title|--notes-file) shift 2 ;;
        --draft=false)
          jq '.isDraft = false' "${rel_dir}/meta.json" > "${rel_dir}/meta.tmp" && mv "${rel_dir}/meta.tmp" "${rel_dir}/meta.json"
          shift ;;
        --latest)
          jq '.isLatest = true' "${rel_dir}/meta.json" > "${rel_dir}/meta.tmp" && mv "${rel_dir}/meta.tmp" "${rel_dir}/meta.json"
          shift ;;
        --latest=false)
          jq '.isLatest = false' "${rel_dir}/meta.json" > "${rel_dir}/meta.tmp" && mv "${rel_dir}/meta.tmp" "${rel_dir}/meta.json"
          shift ;;
        *) shift ;;
      esac
    done
    ;;
  *) exit 98 ;;
esac
