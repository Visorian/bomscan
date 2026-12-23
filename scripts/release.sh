#!/usr/bin/env bash
set -euo pipefail

# Self-contained release orchestration script for Visorian/bomscan.
# Run on main via workflow_dispatch. The write job rechecks the verified selection.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${RELEASE_REPO_DIR:-$(cd -- "${SCRIPT_DIR}/.." && pwd)}"
REPO_SLUG="${GITHUB_REPOSITORY:-Visorian/bomscan}"

die() {
  printf 'release.sh: %s\n' "$*" >&2
  exit 1
}

validate_single_line() {
  local name="$1"
  local value="$2"
  if [[ "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
    die "${name} must not contain newline characters."
  fi
}

validate_semver() {
  local value="$1"
  validate_single_line "version" "$value"
  if [[ ! "$value" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    die "Invalid version '${value}': expected strict SemVer X.Y.Z without a leading 'v'."
  fi
}

validate_full_sha() {
  local name="$1"
  local value="$2"
  validate_single_line "$name" "$value"
  if [[ ! "$value" =~ ^[0-9a-f]{40}$ ]]; then
    die "${name} must be a 40-character lowercase hex SHA (got '${value}')."
  fi
}

write_output() {
  local key="$1"
  local value="$2"
  validate_single_line "$key" "$value"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf '%s=%s\n' "$key" "$value" >> "$GITHUB_OUTPUT"
  fi
}

# Fetches live refs/heads/main and tags from the remote so workflow reruns and failed-job
# retries evaluate advancement and Latest eligibility against current repository state rather
# than the stale checkout snapshot from the original dispatch.
fetch_live_main_and_tags() {
  local remote_name="$1"
  local live_ref="refs/remotes/${remote_name}/main"
  local remote_url=""
  if ! remote_url="$(git -C "$REPO_ROOT" remote get-url "$remote_name" 2>/dev/null)"; then
    die "Git remote '${remote_name}' is not configured in ${REPO_ROOT}."
  fi
  local git_args=(-C "$REPO_ROOT")
  if [[ -n "${GH_TOKEN:-}" && "$remote_url" == https://* ]]; then
    # shellcheck disable=SC2016 # Git passes the helper to a separate shell.
    git_args+=(-c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo password="$GH_TOKEN"; }; f')
  fi
  git "${git_args[@]}" fetch --quiet --prune --no-tags "$remote_name" \
    "+refs/heads/main:${live_ref}" \
    "+refs/tags/*:refs/tags/*" \
    || die "Failed to fetch live main and tags from remote '${remote_name}'."
}

check_dispatch() {
  [[ "${GITHUB_REF:-}" == refs/heads/main ]] || die 'Dispatch Release from main.'
  [[ -z "${INPUT_VERSION:-}${INPUT_SHA:-}${REQUESTED_VERSION:-}${TARGET_SHA:-}" ]] || die 'Version and SHA overrides are not supported.'
  case "${INPUT_DRY_RUN:-true}" in
    true|false) ;;
    *) die 'Invalid dry_run value.' ;;
  esac
}

live_plan() {
  fetch_live_main_and_tags origin
  (cd "$REPO_ROOT" && bun "$SCRIPT_DIR/release.ts" plan)
}

cmd_verify() {
  local plan
  plan="$(live_plan)"
  write_output plan "$plan"
  printf 'Verified release plan: %s\n' "$plan"
}

# The plan comes from the read-only verification step, never a dispatch field.
load_plan() {
  version="$(jq -er .version <<<"$RELEASE_PLAN")"
  tag="$(jq -er .tag <<<"$RELEASE_PLAN")"
  target_sha="$(jq -er .sha <<<"$RELEASE_PLAN")"
  validate_semver "$version"
  validate_full_sha "merge commit" "$target_sha"
  [[ "$tag" == "v$version" ]] || die 'Version and tag do not match.'
}

# Releases from before the WASI module existed have no script that builds it.
has_module() {
  git -C "$REPO_ROOT" cat-file -e "$target_sha:scripts/engine-module.sh" 2>/dev/null
}

# Releases from before the matching package existed have no tarball of it.
has_matching() {
  git -C "$REPO_ROOT" cat-file -e "$target_sha:packages/matching" 2>/dev/null
}

# The files of the selected release, in the order of its SHA256SUMS.
release_assets() {
  printf 'bomscan-engine_%s_linux_%s.tar.gz\n' "$version" amd64 "$version" arm64
  if has_module; then
    printf 'bomscan-engine_%s_wasip1_wasm.tar.gz\n' "$version"
  fi
  if has_matching; then
    printf 'visorian-bomscan-matching-%s.tgz\n' "$version"
  fi
}

checksums() {
  local assets
  mapfile -t assets < <(release_assets)
  (cd "$1" && sha256sum "${assets[@]}")
}

download_assets() {
  local dir="$1" name patterns=(--pattern SHA256SUMS)
  while read -r name; do
    patterns+=(--pattern "$name")
  done < <(release_assets)
  gh release download "$tag" --repo "$REPO_SLUG" --dir "$dir" "${patterns[@]}"
}

notes() {
  (cd "$REPO_ROOT" && ASSETS_DIR="$1" bun "$SCRIPT_DIR/release.ts" notes)
}

# The action at a release tag must install the archives of that release.
check_pins() {
  local pins="$target_sha:actions/image-sbom/engine.sha256"
  if git -C "$REPO_ROOT" cat-file -e "$pins" 2>/dev/null; then
    git -C "$REPO_ROOT" show "$pins" | diff - "$1/SHA256SUMS" \
      || die "The engine pins in ${target_sha} do not match the archives built from it."
  elif ! jq -e '.tagObject != null' <<<"$RELEASE_PLAN" >/dev/null; then
    # Only tags created before the pin file existed can lack it.
    die "Commit ${target_sha} has no engine pins."
  fi
}

# Builds the assets the pins do not cover, with the scripts and the locked compiler of the selected commit.
build_unpinned() {
  (
    local tree
    tree="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-release-tree.XXXXXX")"
    trap 'rm -rf -- "$tree"' EXIT
    git -C "$REPO_ROOT" archive "$target_sha" | tar -x -C "$tree"
    if has_module; then
      bash "$tree/scripts/engine-module.sh" "$tree" "$version" "$1"
    fi
    if has_matching; then
      (cd "$tree" && bun install --frozen-lockfile --ignore-scripts)
      bash "$tree/scripts/matching-package.sh" "$tree" "$version" "$1"
    fi
  )
}

cmd_build() {
  local target_sha version tag
  load_plan
  local out_dir="${OUT_DIR:-dist-release}"
  mkdir -p "$out_dir"
  out_dir="$(cd -- "$out_dir" && pwd)"

  bash "$SCRIPT_DIR/engine-pins.sh" archives "$target_sha" "$version" "$out_dir"
  (cd "$out_dir" && sha256sum --check SHA256SUMS)
  check_pins "$out_dir"
  build_unpinned "$out_dir"
  checksums "$out_dir" > "$out_dir/SHA256SUMS"
  printf '%s\n' "$target_sha" > "$out_dir/SOURCE_SHA"
  printf '%s\n' "$RELEASE_PLAN" > "$out_dir/plan.json"
  notes "$out_dir" > "$out_dir/RELEASE_NOTES.md"
  write_output sums_sha256 "$(sha256sum "$out_dir/SHA256SUMS" | cut -d' ' -f1)"

  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      # shellcheck disable=SC2016 # Literal Markdown code spans.
      printf '## bomscan release build (`v%s`)\n\n' "$version"
      # shellcheck disable=SC2016
      printf -- '- Commit: `%s`\n' "$target_sha"
      # shellcheck disable=SC2016
      printf -- '- Dry run: `%s`\n\n' "${INPUT_DRY_RUN:-true}"
      if [[ -f "${out_dir}/RELEASE_NOTES.md" ]]; then
        cat "${out_dir}/RELEASE_NOTES.md"
      fi
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

# Downloads the published release to a directory and checks that it is complete.
download_published() {
  local name
  download_assets "$1"
  while read -r name; do
    [[ -f "$1/$name" ]] || die "Published release ${tag} is missing ${name}."
  done < <(release_assets; echo SHA256SUMS)
  checksums "$1" | cmp - "$1/SHA256SUMS" || die 'Published archive checksums disagree.'
}

verify_published_release_assets() {
  (
    local tmp_verify
    tmp_verify="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-release-verify.XXXXXX")"
    trap 'rm -rf -- "$tmp_verify"' EXIT
    download_published "$tmp_verify"
  )
}

verify_draft_release_assets() {
  local assets_dir="$1"
  local release_json
  release_json="$(gh release view "$tag" --repo "$REPO_SLUG" --json assets)"
  local file
  while read -r file; do
    local expected_size actual_size
    expected_size="$(wc -c < "${assets_dir}/${file}" | tr -d ' ')"
    actual_size="$(printf '%s\n' "$release_json" | jq -r --arg name "$file" '.assets[] | select(.name == $name) | .size' | head -n 1)"
    if [[ -z "$actual_size" || "$actual_size" != "$expected_size" ]]; then
      die "Draft release ${tag} asset ${file} size mismatch (expected ${expected_size}, got '${actual_size}')."
    fi
  done < <(release_assets; echo SHA256SUMS)

  # Download uploaded draft assets and verify byte-for-byte SHA-256 parity against the verified build.
  (
    local tmp_verify
    tmp_verify="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-draft-verify.XXXXXX")"
    trap 'rm -rf -- "$tmp_verify"' EXIT

    download_assets "$tmp_verify"
    cmp -s "${assets_dir}/SHA256SUMS" "${tmp_verify}/SHA256SUMS" \
      || die "Draft release ${tag} SHA256SUMS does not match verified build."
    (
      cd "$tmp_verify"
      sha256sum --check SHA256SUMS
    )
  )
}

verify_tag() {
  local remote_tag
  remote_tag="$(git -C "$REPO_ROOT" ls-remote --refs --tags origin "refs/tags/$tag")"
  [[ "$remote_tag" == "$tag_object"$'\t'"refs/tags/$tag" ]] || die "Release tag $tag is missing or moved."
}

publish_assets() {
  local assets_dir="$1" latest="$2" release latest_flag="--latest=false" assets
  local repo_slug="$REPO_SLUG"
  verify_tag
  if release="$(gh release view "$tag" --repo "$repo_slug" --json tagName,isDraft 2>/dev/null)"; then
    [[ "$(jq -er .tagName <<<"$release")" == "$tag" ]] || die 'Wrong release tag.'
    if jq -e '.isDraft == false' <<<"$release" >/dev/null; then
      verify_published_release_assets
      printf 'Release %s is already published and complete.\n' "$tag"
      return
    fi
    jq -e '.isDraft == true' <<<"$release" >/dev/null || die 'Unknown release state.'
    printf 'Resuming draft %s.\n' "$tag"
  else
    gh release create "$tag" --repo "$repo_slug" --draft --verify-tag \
      --title "$tag" --notes-file "$assets_dir/RELEASE_NOTES.md"
  fi
  mapfile -t assets < <(release_assets)
  gh release upload "$tag" --repo "$repo_slug" --clobber \
    "${assets[@]/#/$assets_dir/}" "$assets_dir/SHA256SUMS"
  gh release edit "$tag" --repo "$repo_slug" --title "$tag" --notes-file "$assets_dir/RELEASE_NOTES.md"
  verify_draft_release_assets "$assets_dir"
  verify_tag
  if [[ "$latest" == true ]]; then
    latest_flag="--latest"
  fi
  gh release edit "$tag" --repo "$repo_slug" --draft=false "$latest_flag"
}

cmd_publish() {
  [[ "${INPUT_DRY_RUN:-true}" == false ]] || die 'Publication requires dry_run=false.'
  local target_sha version tag tag_object live assets_dir pr
  load_plan
  assets_dir="$(cd -- "${ASSETS_DIR:?Missing bundle directory}" && pwd)"
  [[ "$(cat "$assets_dir/SOURCE_SHA")" == "$target_sha" ]] || die 'SOURCE_SHA does not match the verified commit.'
  [[ "$(cat "$assets_dir/plan.json")" == "$RELEASE_PLAN" ]] || die 'Bundle does not match the verified plan.'
  [[ "$(sha256sum "$assets_dir/SHA256SUMS" | cut -d' ' -f1)" == "$SUMS_SHA256" ]] || die 'Checksum file changed after build.'
  checksums "$assets_dir" | cmp - "$assets_dir/SHA256SUMS" || die 'Archive checksums disagree.'
  notes "$assets_dir" | cmp - "$assets_dir/RELEASE_NOTES.md" || die 'Release notes changed after build.'

  # Recheck approval, CI attempts and live tag objects before the first write.
  # A newer release can change Latest, but never the target of an older retry.
  live="$(live_plan)"
  jq -e --argjson planned "$RELEASE_PLAN" \
    'del(.isLatest, .pending) == ($planned | del(.isLatest, .pending))' <<<"$live" >/dev/null \
    || die 'The verified release target changed.'
  tag_object="$(jq -r '.tagObject // ""' <<<"$live")"
  if [[ -z "$tag_object" ]]; then
    [[ -z "${INPUT_RETRY_TAG:-}" ]] || die 'Cannot create a tag on retry.'
    git -C "$REPO_ROOT" -c user.name="bomscan-release[bot]" -c user.email="bomscan-release[bot]@users.noreply.github.com" \
      tag -a "$tag" -m "Release $tag" "$target_sha"
    git -C "$REPO_ROOT" push origin "refs/tags/$tag"
    tag_object="$(git -C "$REPO_ROOT" rev-parse "refs/tags/$tag")"
  fi
  # The optional publisher token has contents access only. Use the job token
  # for reviews, checks and labels, even if an App owns the release.
  GH_TOKEN="${PUBLISH_TOKEN:-${GH_TOKEN:-}}" publish_assets "$assets_dir" "$(jq -r .isLatest <<<"$live")"
  if jq -e '.pending' <<<"$live" >/dev/null; then
    pr="$(jq -er .pullRequest <<<"$live")"
    # Add first. If interrupted, the same pending PR remains recoverable by tag.
    gh api --method POST "repos/$REPO_SLUG/issues/$pr/labels" -f 'labels[]=autorelease: tagged' |
      jq -e 'any(.[]; .name == "autorelease: tagged")' >/dev/null
    gh api --method DELETE "repos/$REPO_SLUG/issues/$pr/labels/autorelease%3A%20pending" --silent
  fi
}

# Publishes the tarball of the GitHub Release, so npm gets the bytes that release has.
cmd_npm() {
  [[ "${INPUT_DRY_RUN:-true}" == false ]] || die 'Publication requires dry_run=false.'
  local target_sha version tag
  load_plan
  git -C "$REPO_ROOT" cat-file -e "$target_sha^{commit}" || die "Commit ${target_sha} is missing."
  if ! has_matching; then
    echo "Release $tag has no matching package."
    return
  fi
  if npm view "@visorian/bomscan-matching@$version" version >/dev/null 2>&1; then
    echo "npm already has @visorian/bomscan-matching@$version."
    return
  fi
  (
    local release
    release="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-release-npm.XXXXXX")"
    trap 'rm -rf -- "$release"' EXIT
    download_published "$release"
    npm publish "$release/visorian-bomscan-matching-${version}.tgz" --access public --provenance
  )
}

[[ $# == 1 ]] || die 'Usage: scripts/release.sh verify|build|publish|npm. No version or SHA overrides.'
check_dispatch
case "$1" in
  verify) cmd_verify ;;
  build) cmd_build ;;
  publish) cmd_publish ;;
  npm) cmd_npm ;;
  *) die "Unknown release command: $1" ;;
esac
