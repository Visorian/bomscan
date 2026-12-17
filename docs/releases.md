# Releases

`Visorian/bomscan` releases directly from `main`'s first-parent history using strict SemVer tags (`vX.Y.Z`). There is no separate `develop` branch.

## How versioning works

`scripts/release.ts plan` inspects `refs/heads/main`'s first-parent history and existing `vX.Y.Z` tags (ignoring unrelated tags):

- **First release:** defaults to `0.1.0` unless an explicit `version` (`X.Y.Z`) is provided.
- **Subsequent releases:** scans conventional-commit squash subjects (and `BREAKING CHANGE:` footers) since the previous `vX.Y.Z` release on `main`:
  - `!` or `BREAKING CHANGE:` → major bump (`X+1.0.0`)
  - `feat` → minor bump (`X.Y+1.0`)
  - any other commit → patch bump (`X.Y.Z+1`)
- **Explicit override:** pass `version` (`X.Y.Z`, strictly greater than any existing release on `main`).
- **Historical commits:** an optional `sha` input may target an earlier commit on `main`'s first-parent history, provided that an untagged commit strictly advances the last released commit on `main`.

## Build versions

A `vX.Y.Z` tag versions the whole repository: the engine binaries, the action at that tag and the dashboard. The `package.json` files carry no version.

The release workflow stamps the engine with the tag's version through `-ldflags`. `bun run build:engine` stamps a local build with a version that describes `engine/` only, in the form of `git describe`:

- It starts with the nearest `vX.Y.Z` tag in the checkout's history without the leading `v`. A build at `v0.4.0` reports `0.4.0`, and so does a build after commits that change nothing under `engine/`.
- When `n` commits since that tag changed `engine/`, it adds `-<n>-g<commit>`, where `<commit>` is the abbreviated hash of the last of them, as long as `git describe` would make it. Three such commits give `0.4.0-3-g<commit>`.
- When `engine/` has a change Git does not ignore, tracked or untracked, it adds `-dirty`. Build output under `engine/bin/` is ignored and does not count.
- A source tree without Git metadata or without a matching tag reports `0.0.0-dev`.

The version follows `engine/` and not the whole repository because identical engine sources must give an identical binary. The server reuses a stored computed inventory only while the engine's SHA-256 is unchanged, and the engine's layer cache is keyed on the same hash, so a version that changed with every docs or dashboard commit would recompute every inventory after each rebuild.

The `image-sbom` action pins the last released engine in `actions/image-sbom/image-sbom.sh`, not the release that contains the pin, because the archive checksums it verifies exist only after a release is published. A follow-up commit bumps `engine_version` and its checksums after each release.

## Release verification and artifacts

Every release dispatch runs three jobs in `.github/workflows/release.yml` (serialized under concurrency group `bomscan-release`):

1. **`verify` (`contents: read`, `actions: read`):** validates `refs/heads/main` and strict `version`/`sha` dispatch inputs before writing any workflow output, fetches live `origin/main` and tags, runs `scripts/release.ts plan`, and checks GitHub Actions `push` runs on `main` at the exact target SHA. `CI` must have a completed `success` run (inspecting the current attempt so pending or failed reruns are rejected); `Engine` and `Image artifacts` must also succeed whenever path filters triggered them for that SHA.
2. **`build` (`contents: read`):** archives the exact verified target SHA with `git archive`, cross-compiles static `bomscan-engine` binaries (`CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags "-s -w -X main.version=<version>"`) for `linux/amd64` and `linux/arm64`, verifies `bomscan-engine version` on the runner architecture, packages `bomscan-engine_<version>_linux_<arch>.tar.gz` and `SHA256SUMS`, writes `SOURCE_SHA`, renders `RELEASE_NOTES.md`, writes `$GITHUB_STEP_SUMMARY`, and uploads the verified bundle as a workflow artifact.
3. **`publish` (`contents: write`, gated directly on `inputs.dry_run == false` and `github.ref == 'refs/heads/main'`):** downloads the verified bundle from `build`, requires `SOURCE_SHA` and `SHA256SUMS` to match the verified commit, refreshes live `origin/main` and tags before tagging and publishing (so retried jobs evaluate advancement and Latest eligibility against current repository state), idempotently creates the annotated `vX.Y.Z` tag on the verified commit, creates/updates a **draft** GitHub Release, uploads and verifies every asset on the draft byte-for-byte before promoting it to published (`--latest` only when live `isLatest` is `true`, preserving the current Latest release if resuming an older tag).

## Running a dry run

Dispatch the `Release` workflow on `main` with `dry_run: true` (the default):

```bash
gh workflow run release.yml --repo Visorian/bomscan --ref main -f dry_run=true
```

To dry-run an explicit version or historical commit SHA:

```bash
gh workflow run release.yml --repo Visorian/bomscan --ref main \
  -f dry_run=true -f version=0.2.0 -f sha=<40-char-sha>
```

No git tag or GitHub Release is created. Review the rendered release notes in the `build` job summary and inspect the uploaded `release-bundle` workflow artifact.

## Running a real release

```bash
gh workflow run release.yml --repo Visorian/bomscan --ref main -f dry_run=false
```

## Reruns and resuming an interrupted release

- If a run fails after tagging or while the release is still a draft, re-dispatching with the same `sha` (and `version`, if explicit) resumes idempotently: `scripts/release.ts plan` recognizes the existing tag on that commit, `scripts/release.sh tag` verifies the tag points to the exact commit, and `scripts/release.sh publish` finishes uploading/verifying the draft assets and promotes it.
- If a release is already published, `scripts/release.sh publish` verifies completeness using the published release's own `SHA256SUMS` and archives rather than mutating the published release, so reruns remain compatible with GitHub immutable releases and unaffected by tarball timestamps.
- Resuming an older published tag (`v0.1.0` when `v0.2.0` already exists) sets `isLatest: false` so the current Latest release is preserved.

## Verifying downloaded engine archives

```bash
sha256sum --check SHA256SUMS
tar -xzf bomscan-engine_<version>_linux_amd64.tar.gz
./bomscan-engine version
```

## Repository settings for releases

Repository admins manage these settings separately from the release workflow.

### 1. Immutable releases

Bomscan has immutable releases enabled. When the workflow publishes a draft, GitHub locks the tag and release assets and generates a release attestation. If an archive needs a correction, publish a new version.

Releases through `v0.6.1` predate this setting and remain unchanged.

### 2. Optional tag protection ruleset for `v*`

Restrict creation, update, and deletion of `v*` tags to repository admins (`RepositoryRole` ID `5`) and, if configured, the dedicated Release GitHub App (`Integration` with your App's numeric ID):

```bash
gh api --method POST repos/Visorian/bomscan/rulesets --input - <<'JSON'
{
  "name": "Protect release tags",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_id": 5,
      "actor_type": "RepositoryRole",
      "bypass_mode": "always"
    },
    {
      "actor_id": 123456,
      "actor_type": "Integration",
      "bypass_mode": "always"
    }
  ],
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    { "type": "creation" },
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "update" }
  ]
}
JSON
```

Replace `123456` with the numeric GitHub App ID of your Release App (or remove the `Integration` entry if only repository admins should bypass tag rules).

### 3. Optional Release App credentials

If a tag ruleset restricts `v*` tag creation to a dedicated GitHub App (with `contents: write` on `Visorian/bomscan`), configure:

- Repository variable `RELEASE_APP_ID`
- Repository secret `RELEASE_APP_PRIVATE_KEY`

When `vars.RELEASE_APP_ID` is unset, the `publish` job automatically uses `github.token`.

### 4. Optional protected release environment

To require manual reviewer approval before tagging and publishing a release, create a GitHub Actions environment named `release` restricted to the `main` branch (with required reviewers configured in **Settings → Environments → `release`**), and attach it to the `publish` job in `.github/workflows/release.yml`:

```yaml
publish:
  name: Tag and publish GitHub Release
  environment: release
```

Because `publish` is skipped on `dry_run: true`, dry runs continue to complete without waiting for environment approval.
