# Releases

One `vX.Y.Z` tag versions the engine, its WASI module, the action, the dashboard and the matching package. Release Please proposes the version and changelog in a pull request. A maintainer decides when to publish. The `package.json` files stay unversioned.

## Review a release

On each push to `main`, [Release](../.github/workflows/release.yml) checks for a merged release PR with `autorelease: pending`. While one awaits publication, preparation stops. Otherwise Release Please can open or update a PR from `release-please--branches--main` with a title such as `chore(release): release v0.8.0`.

Review the root version in [the manifest](../.release-please-manifest.json), [version.txt](../version.txt) and the top entry in [the changelog](../CHANGELOG.md). Check for repeated entries when a merge message repeats a child commit. The first comparison starts at `v0.7.0` (`a90d9821ec64bb4090add0468835d03a0b28e9aa`).

[Release Please](../release-please-config.json) reads conventional commits, including changes inside merges. A breaking change (`!` or a `BREAKING CHANGE:` footer) bumps the major version even before 1.0. A feature bumps the minor version. Fixes and performance improvements bump the patch version. The old planner proposed a patch for any change. Documentation or CI changes alone no longer trigger a release.

The same run then builds both Linux archives from the release PR head. If their checksums differ from [engine.sha256](../actions/image-sbom/engine.sha256), `bomscan-release[bot]` commits the new file to the PR. The action reads its engine version and checksums from that file, so the action at a release tag installs the engine of that release.

Every push to `main` makes Release Please rewrite its branch on the current `main`, which drops the pin commit. The run then adds it again. `always-update` in the Release Please configuration also covers pushes that leave the release notes unchanged. The required `Quality` check rebuilds the archives from the proposed merge and fails if the pins don't match.

If `Quality` fails because the PR is behind `main`, or if the pin commit stopped because the PR head moved, rerun the latest **Release** push run. Release Please rewrites the branch and the run pins it again.

**Merging the release PR yourself counts as approval** if you have write access or higher. If a bot will merge it, approve the final revision on GitHub first. Review again after the bot updates the PR. The publisher checks the merge or review against the exact revision and verifies that the maintainer still has write access.

## Verify and publish

1. Wait for the push checks on the release PR’s merge commit. In **Actions → Release → Run workflow**, select `main`, leave `retry_tag` empty and keep `dry_run` checked.
2. Check the build summary and the `release-bundle` artifact. Confirm the merge SHA, version, changelog, comparison link and the checksums of both Linux archives, the WASI module and the matching package. A dry run writes no tag, release or label.
3. When ready, run the workflow on `main` again with `dry_run` unchecked. Leave `retry_tag` empty for a new release.
4. Leave `engine.sha256` as it is. The build has already compared both archives with the pins in the selected commit and stops on a mismatch.
5. After publication, pin the action examples in the README, guides and [landing page](../browser/loader/landing.html) to the full SHA of the release commit. Update the CLI download links and verify them against the published assets.

The selector requires exactly one merged, pending PR from `bomscan-release[bot]` in this repository. The title, manifest, version file and changelog must agree. The merge must advance the previous release on the first-parent history of `main`, and the version must increase. A later push cannot redirect the build. There are no version or SHA inputs.

The latest `CI` push run on that commit must succeed. The same applies to `Engine` and `Image artifacts` when their path filters trigger them. A queued, running or failed rerun blocks publication. The build archives the selected commit, cross-compiles static Linux amd64 and arm64 binaries with `main.version` set to `X.Y.Z` and runs `bomscan-engine version` on the host architecture.

[engine-archives.sh](../scripts/engine-archives.sh) builds the archives with the exact Go version in the `toolchain` line of [go.mod](../engine/go.mod) and a fixed timestamp. Each build uses the script and the `toolchain` line of the commit it builds. Use the Go distribution from go.dev to reproduce a checksum. A distribution package of the same version, such as the one in Nixpkgs, can produce other bytes.

The build runs [engine-module.sh](../scripts/engine-module.sh) of the selected commit to pack the [WASI module](engine.md#wasi-module) as `bomscan-engine_X.Y.Z_wasip1_wasm.tar.gz`. Two builds of a commit are identical. The Engine workflow checks that and runs the module. `SHA256SUMS` covers the module. `engine.sha256` does not, because the action never installs it. A commit without the script has no module, and a retry of its release verifies the assets without it.

The build also packs `@visorian/bomscan-matching` as `visorian-bomscan-matching-X.Y.Z.tgz`. It installs the locked dependencies of the selected commit and runs that commit's [matching-package.sh](../scripts/matching-package.sh). `SHA256SUMS` covers this tarball too, while `engine.sha256` covers only the engine archives. Releases of commits without `packages/matching/` have no tarball, and a retry verifies them without it.

`Image artifacts` runs the action before its engine is published, on the release PR and on the merge. It builds the archives from the commit that set the pins and puts them in the runner's tool cache, where the action checks them against the pinned checksum. For a published version, the action downloads the archive.

Before writing, the publisher rechecks the selection, approval, CI, notes and archive digests. It creates an annotated tag, uploads the assets and `SHA256SUMS` to a draft, downloads and verifies them, then publishes. Only then does it add `autorelease: tagged` and remove `autorelease: pending` from that PR. GitHub locks immutable releases and their assets. Publish a new version for corrections.

## Publish the matching package to npm

The `npm` job is off. It runs only when the Actions variable `PUBLISH_NPM` is `true`, after the `publish` job succeeds. Before you set the variable, create `@visorian/bomscan-matching` on npmjs.com and add a trusted publisher for the repository `Visorian/bomscan` and the workflow `release.yml`. The job authenticates with its OIDC token and needs no npm secret.

The job downloads the tarball from the GitHub Release, checks it against `SHA256SUMS` and publishes it with provenance. It skips a release without the tarball and a version that npm already has. To publish a release from before you set the variable, run the workflow with its tag as `retry_tag` and `dry_run` unchecked. The `package.json` in the repository is private and has no version, so `npm publish` refuses to run in `packages/matching/`.

## Recover a release

- **No tag yet** — fix the failed check and run the workflow again with `retry_tag` empty.
- **Tag exists** — enter that exact `vX.Y.Z` as `retry_tag`. Check the dry run first, then uncheck `dry_run` to resume. A retry resolves the existing annotated tag. It cannot create or move a tag. The four original tags from `v0.5.0` through `v0.7.0` predate the manifest and are recognized by tag object ID. Later tags still require the reviewed release PR. Tags up to `v0.8.0` have no `engine.sha256`, so a retry skips the pin comparison for them.
- **Already published** — a retry verifies the published assets against their own `SHA256SUMS` and completes any missed label update. It leaves released assets, a newer Latest release and any newer pending PR alone.

To verify a download on Linux amd64, put the archive and `SHA256SUMS` in the same directory and substitute the release version.

```nu
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf bomscan-engine_0.8.0_linux_amd64.tar.gz
./bomscan-engine version
```

## Repository setup

Install the `bomscan-release` GitHub App on `Visorian/bomscan`. Set the Actions variable `RELEASE_APP_CLIENT_ID` and repository secret `BOMSCAN_RELEASE_APP_PRIVATE_KEY`. The workflow passes the key as the named secret `RELEASE_APP_PRIVATE_KEY` to the shared preparation workflow. Its token is limited to this repository with contents, issues and pull requests write access. Confirm the bot login, branch and both labels above before the first merge. Preparation uses `create-release: false`. The job that commits the pins requests a second token with contents write access only, after it has built the archives.

Publication uses the job token by default. If a `v*` tag ruleset requires an App, allow that publisher to create tags and configure its separate `RELEASE_APP_ID` variable and `RELEASE_APP_PRIVATE_KEY` secret. The publisher requests only contents write access for that App. The job token checks reviews and runs and updates PR labels. For an additional gate, attach a protected `release` environment to the `publish` job and restrict it to `main`.

## Local engine versions

`bun run build:engine` derives a version from changes under `engine/`. An unchanged engine keeps the same binary hash, so a dashboard or docs change alone won’t invalidate the layer cache or stored inventories.

- Start with the nearest release tag without the `v` prefix.
- Append the number of commits touching `engine/` since that tag and the abbreviated hash of the last one, as in `0.7.0-3-g<commit>`.
- Append `-dirty` for uncommitted changes under `engine/`, including untracked files. Git ignores `engine/bin/`.
- Without Git metadata or a matching tag, the version is `0.0.0-dev`.
