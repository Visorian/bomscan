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

checksums() {
  (cd "$1" && sha256sum "bomscan-engine_${2}_linux_amd64.tar.gz" "bomscan-engine_${2}_linux_arm64.tar.gz")
}

notes() {
  (cd "$REPO_ROOT" && ASSETS_DIR="$1" bun "$SCRIPT_DIR/release.ts" notes)
}

host_goarch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "Unsupported host architecture: $(uname -m)" ;;
  esac
}

make_tarball() {
  local stage_dir="$1"
  local archive_path="$2"
  local commit_epoch="$3"
  if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
    tar --sort=name --mtime="@${commit_epoch}" --owner=0 --group=0 --numeric-owner -C "$stage_dir" -cf - bomscan-engine | gzip -n -9 > "$archive_path"
  else
    tar -C "$stage_dir" -czf "$archive_path" bomscan-engine
  fi
}

cmd_build() {
  local target_sha version tag
  load_plan
  local out_dir="${OUT_DIR:-dist-release}"
  mkdir -p "$out_dir"
  out_dir="$(cd -- "$out_dir" && pwd)"

  (
    local tmp_work
    tmp_work="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-release-build.XXXXXX")"
    trap 'rm -rf -- "$tmp_work"' EXIT

    local src_dir="${tmp_work}/src"
    mkdir -p "$src_dir"
    git -C "$REPO_ROOT" archive "$target_sha" | tar -x -C "$src_dir"
    [[ -f "${src_dir}/engine/go.mod" ]] || die "Archived commit ${target_sha} is missing engine/go.mod."

    local commit_epoch
    commit_epoch="$(git -C "$REPO_ROOT" show -s --format=%ct "$target_sha")"
    local runner_arch
    runner_arch="$(host_goarch)"

    local arch
    for arch in amd64 arm64; do
      local stage="${tmp_work}/stage-${arch}"
      mkdir -p "$stage"
      CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C "${src_dir}/engine" build \
        -trimpath \
        -buildvcs=false \
        -ldflags "-s -w -X main.version=${version}" \
        -o "${stage}/bomscan-engine" \
        ./cmd/bomscan-engine

      if [[ "$arch" == "$runner_arch" && "$(uname -s)" == "Linux" ]]; then
        local reported
        reported="$("${stage}/bomscan-engine" version)"
        if [[ "$reported" != "$version" ]]; then
          die "Built binary reported version '${reported}', expected '${version}'."
        fi
      fi

      local archive_name="bomscan-engine_${version}_linux_${arch}.tar.gz"
      make_tarball "$stage" "${out_dir}/${archive_name}" "$commit_epoch"
    done
  )

  checksums "$out_dir" "$version" > "$out_dir/SHA256SUMS"
  (cd "$out_dir" && sha256sum --check SHA256SUMS)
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

verify_published_release_assets() {
  local repo_slug="$1"
  local tag="$2"
  local version="$3"
  (
    local tmp_verify
    tmp_verify="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-release-verify.XXXXXX")"
    trap 'rm -rf -- "$tmp_verify"' EXIT

    local expected_amd64="bomscan-engine_${version}_linux_amd64.tar.gz"
    local expected_arm64="bomscan-engine_${version}_linux_arm64.tar.gz"

    gh release download "$tag" --repo "$repo_slug" --dir "$tmp_verify" \
      --pattern "SHA256SUMS" \
      --pattern "$expected_amd64" \
      --pattern "$expected_arm64"

    [[ -f "${tmp_verify}/SHA256SUMS" ]] || die "Published release ${tag} is missing SHA256SUMS."
    [[ -f "${tmp_verify}/${expected_amd64}" ]] || die "Published release ${tag} is missing ${expected_amd64}."
    [[ -f "${tmp_verify}/${expected_arm64}" ]] || die "Published release ${tag} is missing ${expected_arm64}."

    checksums "$tmp_verify" "$version" | cmp - "$tmp_verify/SHA256SUMS" || die 'Published archive checksums disagree.'
  )
}

verify_draft_release_assets() {
  local repo_slug="$1"
  local tag="$2"
  local assets_dir="$3"
  local version="$4"

  local expected_amd64="bomscan-engine_${version}_linux_amd64.tar.gz"
  local expected_arm64="bomscan-engine_${version}_linux_arm64.tar.gz"

  local release_json
  release_json="$(gh release view "$tag" --repo "$repo_slug" --json assets)"
  local file
  for file in "$expected_amd64" "$expected_arm64" "SHA256SUMS"; do
    local expected_size actual_size
    expected_size="$(wc -c < "${assets_dir}/${file}" | tr -d ' ')"
    actual_size="$(printf '%s\n' "$release_json" | jq -r --arg name "$file" '.assets[] | select(.name == $name) | .size' | head -n 1)"
    if [[ -z "$actual_size" || "$actual_size" != "$expected_size" ]]; then
      die "Draft release ${tag} asset ${file} size mismatch (expected ${expected_size}, got '${actual_size}')."
    fi
  done

  # Download uploaded draft assets and verify byte-for-byte SHA-256 parity against the verified build.
  (
    local tmp_verify
    tmp_verify="$(mktemp -d "${TMPDIR:-/tmp}/bomscan-draft-verify.XXXXXX")"
    trap 'rm -rf -- "$tmp_verify"' EXIT

    gh release download "$tag" --repo "$repo_slug" --dir "$tmp_verify" \
      --pattern "SHA256SUMS" \
      --pattern "$expected_amd64" \
      --pattern "$expected_arm64"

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
  local assets_dir="$1" latest="$2" release latest_flag="--latest=false"
  local repo_slug="$REPO_SLUG"
  verify_tag
  if release="$(gh release view "$tag" --repo "$repo_slug" --json tagName,isDraft 2>/dev/null)"; then
    [[ "$(jq -er .tagName <<<"$release")" == "$tag" ]] || die 'Wrong release tag.'
    if jq -e '.isDraft == false' <<<"$release" >/dev/null; then
      verify_published_release_assets "$repo_slug" "$tag" "$version"
      printf 'Release %s is already published and complete.\n' "$tag"
      return
    fi
    jq -e '.isDraft == true' <<<"$release" >/dev/null || die 'Unknown release state.'
    printf 'Resuming draft %s.\n' "$tag"
  else
    gh release create "$tag" --repo "$repo_slug" --draft --verify-tag \
      --title "$tag" --notes-file "$assets_dir/RELEASE_NOTES.md"
  fi
  gh release upload "$tag" --repo "$repo_slug" --clobber \
    "$assets_dir/bomscan-engine_${version}_linux_amd64.tar.gz" \
    "$assets_dir/bomscan-engine_${version}_linux_arm64.tar.gz" \
    "$assets_dir/SHA256SUMS"
  gh release edit "$tag" --repo "$repo_slug" --title "$tag" --notes-file "$assets_dir/RELEASE_NOTES.md"
  verify_draft_release_assets "$repo_slug" "$tag" "$assets_dir" "$version"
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
  checksums "$assets_dir" "$version" | cmp - "$assets_dir/SHA256SUMS" || die 'Archive checksums disagree.'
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

[[ $# == 1 ]] || die 'Usage: scripts/release.sh verify|build|publish. No version or SHA overrides.'
check_dispatch
case "$1" in
  verify) cmd_verify ;;
  build) cmd_build ;;
  publish) cmd_publish ;;
  *) die "Unknown release command: $1" ;;
esac
