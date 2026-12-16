#!/usr/bin/env bash
set -euo pipefail

# Self-contained release orchestration script for Visorian/bomscan.
# Subcommands: resolve | verify | build | tag | publish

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
  if [[ "${RELEASE_SKIP_FETCH:-false}" == "true" ]]; then
    return 0
  fi
  local remote_url=""
  if ! remote_url="$(git -C "$REPO_ROOT" remote get-url "$remote_name" 2>/dev/null)"; then
    die "Git remote '${remote_name}' is not configured in ${REPO_ROOT}."
  fi
  local git_args=(-C "$REPO_ROOT")
  if [[ -n "${GH_TOKEN:-}" && "$remote_url" == https://* ]]; then
    git_args+=(-c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo password="$GH_TOKEN"; }; f')
  fi
  git "${git_args[@]}" fetch --quiet --prune --no-tags "$remote_name" \
    "+refs/heads/main:${live_ref}" \
    "+refs/tags/*:refs/tags/*" \
    || die "Failed to fetch live main and tags from remote '${remote_name}'."
}

resolve_live_main_ref() {
  local remote_name="$1"
  if [[ -n "${RELEASE_MAIN_REF:-}" ]]; then
    printf '%s\n' "$RELEASE_MAIN_REF"
    return 0
  fi
  local remote_ref="refs/remotes/${remote_name}/main"
  if git -C "$REPO_ROOT" rev-parse --verify "${remote_ref}^{commit}" >/dev/null 2>&1; then
    printf '%s\n' "$remote_ref"
  else
    printf '%s\n' "refs/heads/main"
  fi
}

cmd_resolve() {
  local ref="${GITHUB_REF:-refs/heads/main}"
  if [[ "$ref" != "refs/heads/main" ]]; then
    die "Releases must be dispatched from refs/heads/main (got ${ref})."
  fi

  local dry_run="${INPUT_DRY_RUN:-true}"
  validate_single_line "dry_run" "$dry_run"
  if [[ "$dry_run" != "true" && "$dry_run" != "false" ]]; then
    die "dry_run must be 'true' or 'false' (got '${dry_run}')."
  fi

  local input_version="${INPUT_VERSION:-}"
  if [[ -n "$input_version" ]]; then
    validate_semver "$input_version"
  fi

  local input_sha="${INPUT_SHA:-}"
  validate_single_line "sha" "$input_sha"

  local main_ref="${RELEASE_MAIN_REF:-refs/heads/main}"
  local target_sha
  if [[ -n "$input_sha" ]]; then
    target_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${input_sha}^{commit}")" \
      || die "Could not resolve target SHA '${input_sha}'."
  else
    target_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${main_ref}^{commit}")" \
      || die "Could not resolve ${main_ref}."
  fi
  validate_full_sha "target_sha" "$target_sha"

  write_output "dry_run" "$dry_run"
  write_output "target_sha" "$target_sha"
  write_output "requested_version" "$input_version"
  printf 'Resolved release dispatch: sha=%s dry_run=%s requested_version=%s\n' \
    "$target_sha" "$dry_run" "${input_version:-<auto>}"
}

cmd_verify() {
  local target_sha="${TARGET_SHA:-}"
  local requested_version="${REQUESTED_VERSION:-}"
  local remote_name="${RELEASE_REMOTE:-origin}"
  local main_ref=""
  local plan_out="${PLAN_OUT:-plan.json}"
  local skip_ci="${RELEASE_SKIP_CI_CHECK:-false}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --sha) target_sha="$2"; shift 2 ;;
      --version) requested_version="$2"; shift 2 ;;
      --main-ref) main_ref="$2"; shift 2 ;;
      --remote) remote_name="$2"; shift 2 ;;
      --plan-out) plan_out="$2"; shift 2 ;;
      *) die "Unknown argument to verify: $1" ;;
    esac
  done

  if [[ -n "$requested_version" ]]; then
    validate_semver "$requested_version"
  fi
  if [[ -n "$target_sha" ]]; then
    validate_single_line "sha" "$target_sha"
  fi

  if [[ -z "$main_ref" ]]; then
    fetch_live_main_and_tags "$remote_name"
    main_ref="$(resolve_live_main_ref "$remote_name")"
  fi

  local plan_args=(plan --cwd "$REPO_ROOT" --main-ref "$main_ref")
  if [[ -n "$target_sha" ]]; then
    plan_args+=(--sha "$target_sha")
  fi
  if [[ -n "$requested_version" ]]; then
    plan_args+=(--version "$requested_version")
  fi

  local plan_json
  plan_json="$(bun "${SCRIPT_DIR}/release.ts" "${plan_args[@]}")"
  printf '%s\n' "$plan_json" > "$plan_out"

  local sha version tag previous_tag already_tagged is_latest
  sha="$(jq -r '.sha' "$plan_out")"
  version="$(jq -r '.version' "$plan_out")"
  tag="$(jq -r '.tag' "$plan_out")"
  previous_tag="$(jq -r '.previousTag // ""' "$plan_out")"
  already_tagged="$(jq -r '.alreadyTagged' "$plan_out")"
  is_latest="$(jq -r '.isLatest' "$plan_out")"

  if [[ "$skip_ci" != "true" ]]; then
    local runs_json
    if [[ -n "${RELEASE_RUNS_FILE:-}" ]]; then
      runs_json="$(cat "$RELEASE_RUNS_FILE")"
    else
      runs_json="$(gh api --paginate "repos/${REPO_SLUG}/actions/runs?head_sha=${sha}&event=push&branch=main&per_page=100" --jq '.workflow_runs' | jq -s 'add // []')"
    fi
    local verify_out
    if ! verify_out="$(printf '%s\n' "$runs_json" | bun "${SCRIPT_DIR}/release.ts" verify-runs)"; then
      printf '%s\n' "$verify_out" >&2
      die "Workflow verification failed for ${sha}."
    fi
    printf 'Verified workflows for %s:\n%s\n' "$sha" "$verify_out"
  fi

  write_output "sha" "$sha"
  write_output "version" "$version"
  write_output "tag" "$tag"
  write_output "previous_tag" "$previous_tag"
  write_output "already_tagged" "$already_tagged"
  write_output "is_latest" "$is_latest"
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
  local target_sha="${TARGET_SHA:-}"
  local version="${RELEASE_VERSION:-}"
  local out_dir="${OUT_DIR:-dist-release}"
  local plan_path="${PLAN_PATH:-}"
  local repo_slug="${REPO_SLUG}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --sha) target_sha="$2"; shift 2 ;;
      --version) version="$2"; shift 2 ;;
      --out) out_dir="$2"; shift 2 ;;
      --plan) plan_path="$2"; shift 2 ;;
      --repo) repo_slug="$2"; shift 2 ;;
      *) die "Unknown argument to build: $1" ;;
    esac
  done

  if [[ -n "$plan_path" && -f "$plan_path" ]]; then
    if [[ -z "$target_sha" ]]; then
      target_sha="$(jq -r '.sha' "$plan_path")"
    fi
    if [[ -z "$version" ]]; then
      version="$(jq -r '.version' "$plan_path")"
    fi
  fi

  if [[ -z "$target_sha" ]]; then
    target_sha="$(git -C "$REPO_ROOT" rev-parse --verify HEAD)"
  else
    target_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${target_sha}^{commit}")"
  fi
  if [[ -z "$version" ]]; then
    die "build requires --version or --plan."
  fi
  validate_semver "$version"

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

  (
    cd "$out_dir"
    sha256sum "bomscan-engine_${version}_linux_amd64.tar.gz" "bomscan-engine_${version}_linux_arm64.tar.gz" > SHA256SUMS
    sha256sum --check SHA256SUMS
  )

  printf '%s\n' "$target_sha" > "${out_dir}/SOURCE_SHA"

  if [[ -n "$plan_path" && -f "$plan_path" ]]; then
    if [[ "$(cd -- "$(dirname -- "$plan_path")" && pwd)/$(basename -- "$plan_path")" != "${out_dir}/plan.json" ]]; then
      cp "$plan_path" "${out_dir}/plan.json"
    fi
    bun "${SCRIPT_DIR}/release.ts" notes \
      --plan "$plan_path" \
      --checksums "${out_dir}/SHA256SUMS" \
      --repo "$repo_slug" > "${out_dir}/RELEASE_NOTES.md"
  fi

  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      printf '## bomscan release build (`v%s`)\n\n' "$version"
      printf -- '- Commit: `%s`\n' "$target_sha"
      printf -- '- Dry run: `%s`\n\n' "${DRY_RUN:-false}"
      if [[ -f "${out_dir}/RELEASE_NOTES.md" ]]; then
        cat "${out_dir}/RELEASE_NOTES.md"
      fi
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

cmd_tag() {
  local target_sha="${TARGET_SHA:-}"
  local tag="${RELEASE_TAG:-}"
  local remote_name="${RELEASE_REMOTE:-origin}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --sha) target_sha="$2"; shift 2 ;;
      --tag) tag="$2"; shift 2 ;;
      --remote) remote_name="$2"; shift 2 ;;
      *) die "Unknown argument to tag: $1" ;;
    esac
  done

  [[ -n "$target_sha" && -n "$tag" ]] || die "tag requires --sha and --tag."
  [[ "$tag" == v* ]] || die "Release tag must start with 'v' (got '${tag}')."
  local version="${tag#v}"
  validate_semver "$version"

  # Refresh live main and tags so a retried publish job cannot tag behind a newer release.
  fetch_live_main_and_tags "$remote_name"
  local main_ref
  main_ref="$(resolve_live_main_ref "$remote_name")"
  target_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${target_sha}^{commit}")"

  bun "${SCRIPT_DIR}/release.ts" plan \
    --cwd "$REPO_ROOT" \
    --main-ref "$main_ref" \
    --sha "$target_sha" \
    --version "$version" >/dev/null

  local ls_out peeled_sha direct_sha existing_sha=""
  ls_out="$(git -C "$REPO_ROOT" ls-remote --tags "$remote_name" "refs/tags/${tag}" "refs/tags/${tag}^{}")"
  peeled_sha="$(printf '%s\n' "$ls_out" | awk '$2 ~ /\^\{\}$/ { print $1; exit }')"
  direct_sha="$(printf '%s\n' "$ls_out" | awk '$2 !~ /\^\{\}$/ { print $1; exit }')"
  existing_sha="${peeled_sha:-$direct_sha}"

  if [[ -n "$existing_sha" ]]; then
    if [[ "$existing_sha" == "$target_sha" ]]; then
      printf 'Tag %s already points to %s; continuing idempotently.\n' "$tag" "$target_sha"
      return 0
    fi
    die "Tag ${tag} already exists on ${remote_name} pointing to ${existing_sha}, not ${target_sha}."
  fi

  git -C "$REPO_ROOT" \
    -c user.name="bomscan-release[bot]" \
    -c user.email="bomscan-release[bot]@users.noreply.github.com" \
    -c tag.gpgSign=false \
    -c tag.forceSignAnnotated=false \
    tag -a -f "$tag" -m "Release ${tag}" "$target_sha"
  git -C "$REPO_ROOT" push "$remote_name" "refs/tags/${tag}"
  printf 'Created and pushed annotated tag %s at %s.\n' "$tag" "$target_sha"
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

    grep -qE "^[a-f0-9]{64}  ${expected_amd64}$" "${tmp_verify}/SHA256SUMS" \
      || die "Published SHA256SUMS for ${tag} does not list ${expected_amd64}."
    grep -qE "^[a-f0-9]{64}  ${expected_arm64}$" "${tmp_verify}/SHA256SUMS" \
      || die "Published SHA256SUMS for ${tag} does not list ${expected_arm64}."

    (
      cd "$tmp_verify"
      sha256sum --check SHA256SUMS
    )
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

cmd_publish() {
  local assets_dir="${ASSETS_DIR:-dist-release}"
  local repo_slug="${REPO_SLUG}"
  local remote_name="${RELEASE_REMOTE:-origin}"
  local plan_path=""
  local tag="${RELEASE_TAG:-}"
  local version="${RELEASE_VERSION:-}"
  local expected_sha="${TARGET_SHA:-}"
  local is_latest=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --assets-dir) assets_dir="$2"; shift 2 ;;
      --repo) repo_slug="$2"; shift 2 ;;
      --remote) remote_name="$2"; shift 2 ;;
      --plan) plan_path="$2"; shift 2 ;;
      --tag) tag="$2"; shift 2 ;;
      --version) version="$2"; shift 2 ;;
      --sha) expected_sha="$2"; shift 2 ;;
      --is-latest) is_latest="$2"; shift 2 ;;
      *) die "Unknown argument to publish: $1" ;;
    esac
  done

  assets_dir="$(cd -- "$assets_dir" && pwd)"
  if [[ -z "$plan_path" && -f "${assets_dir}/plan.json" ]]; then
    plan_path="${assets_dir}/plan.json"
  fi
  if [[ -n "$plan_path" && -f "$plan_path" ]]; then
    tag="${tag:-$(jq -r '.tag' "$plan_path")}"
    version="${version:-$(jq -r '.version' "$plan_path")}"
    expected_sha="${expected_sha:-$(jq -r '.sha' "$plan_path")}"
  fi

  [[ -n "$tag" && -n "$version" && -n "$expected_sha" ]] \
    || die "publish requires --tag, --version, and --sha (or plan.json)."
  validate_semver "$version"
  [[ "$tag" == "v${version}" ]] || die "Release tag '${tag}' does not match version '${version}'."
  validate_full_sha "target_sha" "$expected_sha"

  local notes_file="${assets_dir}/RELEASE_NOTES.md"
  [[ -f "$notes_file" ]] || die "Missing ${notes_file}."
  [[ -f "${assets_dir}/SHA256SUMS" ]] || die "Missing ${assets_dir}/SHA256SUMS."
  [[ -f "${assets_dir}/SOURCE_SHA" ]] || die "Missing ${assets_dir}/SOURCE_SHA."

  local built_sha
  built_sha="$(tr -d '[:space:]' < "${assets_dir}/SOURCE_SHA")"
  if [[ "$built_sha" != "$expected_sha" ]]; then
    die "Verified bundle SOURCE_SHA (${built_sha}) does not match target SHA (${expected_sha})."
  fi

  # Recompute live advancement and Latest eligibility from freshly fetched main and tags
  # so a retried publish job never promotes an older release over a newer published one.
  fetch_live_main_and_tags "$remote_name"
  local main_ref live_plan
  main_ref="$(resolve_live_main_ref "$remote_name")"
  live_plan="$(bun "${SCRIPT_DIR}/release.ts" plan \
    --cwd "$REPO_ROOT" \
    --main-ref "$main_ref" \
    --sha "$expected_sha" \
    --version "$version")"
  is_latest="$(printf '%s\n' "$live_plan" | jq -r '.isLatest')"

  # Always verify the pre-built archives passed from the build job before touching GitHub.
  (
    cd "$assets_dir"
    sha256sum --check SHA256SUMS
  )

  local existing_json=""
  if existing_json="$(gh release view "$tag" --repo "$repo_slug" --json tagName,isDraft,assets 2>/dev/null)"; then
    local is_draft
    is_draft="$(printf '%s\n' "$existing_json" | jq -r '.isDraft')"
    if [[ "$is_draft" == "false" ]]; then
      # Already published: verify completeness using the published release's own assets & SHA256SUMS
      # so rebuilt tarball timestamps never invalidate an immutable published release.
      verify_published_release_assets "$repo_slug" "$tag" "$version"
      printf 'Release %s is already published and complete; nothing to mutate.\n' "$tag"
      return 0
    fi
    printf 'Resuming existing draft release %s.\n' "$tag"
  else
    gh release create "$tag" \
      --repo "$repo_slug" \
      --draft \
      --verify-tag \
      --title "$tag" \
      --notes-file "$notes_file"
  fi

  gh release upload "$tag" \
    --repo "$repo_slug" \
    --clobber \
    "${assets_dir}/bomscan-engine_${version}_linux_amd64.tar.gz" \
    "${assets_dir}/bomscan-engine_${version}_linux_arm64.tar.gz" \
    "${assets_dir}/SHA256SUMS"

  gh release edit "$tag" \
    --repo "$repo_slug" \
    --title "$tag" \
    --notes-file "$notes_file"

  verify_draft_release_assets "$repo_slug" "$tag" "$assets_dir" "$version"

  local latest_flag="--latest=false"
  if [[ "$is_latest" == "true" ]]; then
    latest_flag="--latest"
  fi
  gh release edit "$tag" \
    --repo "$repo_slug" \
    --draft=false \
    "$latest_flag"

  printf 'Published release %s (latest=%s).\n' "$tag" "$is_latest"
}

main() {
  local cmd="${1:-}"
  shift || true
  case "$cmd" in
    resolve) cmd_resolve "$@" ;;
    verify) cmd_verify "$@" ;;
    build) cmd_build "$@" ;;
    tag) cmd_tag "$@" ;;
    publish) cmd_publish "$@" ;;
    *) die "Usage: scripts/release.sh <resolve|verify|build|tag|publish> [options]" ;;
  esac
}

main "$@"
