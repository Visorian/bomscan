# CI integration

This page covers the native engine on a CI worker: checking that a runner can
build, collecting an inventory of a production target and keeping its cache.
The bomscan app reads image SBOMs from the `bomscan-sboms.json` artifact described in
[Image SBOM action and artifact contract](image-sbom-action.md), and computes them itself
only for a repository without one, as [Computed image SBOMs](engine.md#computed-image-sboms)
explains. For a ready-made workflow, see [GitHub Actions](github-actions.md). The engine's output below is not that artifact; it produces files for the CI system
to retain or pass to a scanner.

## Runner setup

Use a Linux amd64 worker for native source builds. The engine can run without
Syft. The full comparison suite below installs it to test both catalogers.
Install the Bun version `packageManager` in `package.json` names, Node 24.24.0 or
newer, Go 1.27.4 or newer, and Git. `bun run tools:install` downloads the pinned
Syft source commit, checks the recorded patch SHA-256, builds with the host's
native Go (`GOTOOLCHAIN=local`), and verifies the resulting `syft version -o json`
identity without requiring Nix or custom Go toolchains.

Source builds require a Linux 6.8 or newer worker with enabled user namespaces,
kernel overlayfs, subordinate UID/GID allocations, and working `newuidmap` and
`newgidmap` helpers. A Docker socket is not needed. On Ubuntu 24.04+/26.04 hosts
where `kernel.apparmor_restrict_unprivileged_userns=1`, either grant `userns` to
`bomscan-engine` via an AppArmor profile (verified by `bomscan-engine check-namespaces`)
or, on an ephemeral CI runner VM, set `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
Run the native checks below on the intended runner before enabling repository builds.
A worker without the setuid helpers can use another `--id-map` mode, described in
[Restricted workers](engine.md#restricted-workers).
Registry-only `fetch` does not execute Dockerfile commands or need the native build namespaces.

Build commands execute repository code with host networking unless you pass
`--run-network none`. Use an isolated
worker for repository builds. Keep caches from untrusted jobs separate from
caches used by trusted jobs.

## Validate Bomscan

Run from the Bomscan checkout. These are Nushell commands.

```nu
bun install --frozen-lockfile
bun run check
bun run build
bun run tools:install
bun run build:engine
with-env { BOMSCAN_E2E_SYFT: ($env.PWD | path join .tools syft) } { bun run check:engine }
with-env { BOMSCAN_E2E: "1" } { bun run test server/engine.test.ts server/computed-sboms.test.ts server/import-targets.test.ts }
```

`bun run check` runs the format check, oxlint and ESLint, `vue-tsc` and the
Vitest suite, and `bun run build` builds the client; neither needs Go or Syft,
and they validate nothing about the build executor. `check:engine` runs `go vet`
for Linux and the Go tests with cgo disabled; the tests need Linux, so on another
host it runs only `go vet` and says so. With `BOMSCAN_E2E_SYFT` naming the pinned
Syft, its native tests exercise the real Go process, Syft, namespaces, RUN/COPY,
cache reuse, ownership, cancellation and cleanup; without it they skip, and a
skipped test verifies nothing. `BOMSCAN_E2E=1` runs the Bun-to-Go adapter and a
whole computed refresh against the real engine. Keep these native checks on a
compatible worker.

## Engine checks without the app

The engine needs Go and Git. The Syft integration tests and public comparison
also need the pinned Syft and, for the Syft installer, Bun. They do not use `package.json`. Run from
the repository root:

```nu
bun tools/install-syft.ts
with-env { CGO_ENABLED: "0" } {
  go -C engine vet ./...
  go -C engine build -trimpath -buildvcs=false -o bin/bomscan-engine ./cmd/bomscan-engine
}
with-env { CGO_ENABLED: "0", BOMSCAN_E2E_SYFT: ($env.PWD | path join .tools syft) } {
  go -C engine test ./... -count=1
}
```

Without `BOMSCAN_E2E_SYFT` the native tests skip, and a skipped native test does
not verify the build executor. The Bun-to-Go test in `server/engine.test.ts`
needs the application and runs with the Bomscan validation above.

## Public image comparison

`bomscan-compare` rebuilds the public fixtures in
[validation/public/fixtures.json](../validation/public/fixtures.json) and
compares each build inventory with the engine's fetch inventory of the image the
project published from the same revision. It checks the published image's SLSA
provenance for that revision and its base image digests. The build uses the
release's original Dockerfile, ignore rules and base references. A tag may
resolve to a different digest today. The comparison fails if the Dockerfile
hash in the build receipt differs from the checkout. It writes one summary per
fixture to `validation/public/`. Run it after the engine checks above.

```nu
with-env { CGO_ENABLED: "0" } { go -C engine run ./cmd/bomscan-compare }
```

`-only NAME` runs one fixture. Each engine run gets a transient systemd user
scope, so the summary's `cgroupPeakBytes` covers the engine, its RUN commands
and Syft, including page cache charged to that scope. `maxProcessRSSBytes` is
the largest single process. On a worker without a systemd user manager, pass
`-cgroup=false`; the cgroup peak is then omitted. Scratch data goes to the
system temporary directory and is removed with the same subordinate ID mapping
the builder uses; `-keep` retains it. The fixtures build with host networking
and need about 10 GB of memory and a few minutes on a 24-CPU worker.

## Collect a production target

Check out Bomscan and the source repository separately. The example assumes the
source checkout is `$GITHUB_WORKSPACE/source`; adapt the Dockerfile to the
repository. Flags precede the source path.

Authenticate the runner before collection if a base image or the published image
is private. Use the CI system's registry login step, or set `DOCKER_CONFIG` to a
directory containing an existing Docker-compatible credential configuration.
Any credential helper referenced there must be available on the worker's PATH.
The Bun wrapper forwards registry authentication settings to the engine.

```nu
let source = ($env.GITHUB_WORKSPACE | path join source)
let output = ($env.RUNNER_TEMP | path join bomscan-inventory api)
let cache = ($env.RUNNER_TEMP | path join bomscan-cache)
with-env { BOMSCAN_CACHE_DIR: $cache } {
  bun run inventory build --file apps/api/Dockerfile --target production --platform linux/amd64 --output $output $source
}
{
  repositoryRevision: (git -C $source rev-parse HEAD)
  target: "production"
  sourceKind: "reconstructed-build"
} | to json | save ($output | path join source.json)
```

The output directory must not exist before collection. Give each target its own
directory. Retain `sbom.cdx.json`, `receipt.json` and the source metadata as CI
artifacts. Record the build profile and any non-secret build arguments too.
`--build-arg KEY=VALUE` is repeatable.

If the authoritative subject is an image already published by the release job,
catalog its immutable digest instead. Set `IMAGE_REFERENCE` to that digest
reference, authenticate for that registry as described above, and run:

```nu
let output = ($env.RUNNER_TEMP | path join bomscan-inventory published)
bun run inventory fetch --image $env.IMAGE_REFERENCE --platform linux/amd64 --output $output
```

Fetch also retains `image/`, the selected OCI layout. Keep it only when required
for replay. Build mode writes no runnable image or OCI export. Preserve the
receipt's image digest or filesystem fingerprint and platform when ingesting
the SBOM. A reconstructed build does not replace a release image's signed
attestation. Build-only native and JavaScript evidence can make its inventory
different from a fetch of the original image.

## Resolve and import OCI SBOM artifacts

To pull existing CycloneDX SBOM artifacts, `bomscan.sboms/v1` bundles, or
Sigstore DSSE CycloneDX attestations from any OCI registry without running
Docker, namespaces, `cosign`, or `oras` (using standard `DOCKER_CONFIG`
credentials):

```nu
let output = ($env.RUNNER_TEMP | path join bomscan-sboms)
bun run inventory sbom --image api=registry.example/app/api@sha256:... --public-key ./cosign.pub --output $output
```

Optional flags include `--sbom-ref <ref>` for direct OCI SBOM/bundle/attestation
artifacts, `--sbom-repo <registry/repo>` for `<repo>:sha256-<hex>` digest-tag
fallback, `--manifest <path|->`, `--platform <os/arch>` (default `linux/amd64`),
and `--scan-missing` (unsigned mode only). The engine scans missing images
natively. If it detects an unsupported ecosystem, it needs Syft to continue.
Set `BOMSCAN_SYFT_PATH` to an empty string to disable fallback in
`bun run inventory`, or set `syft-fallback: false` in the image SBOM action.

If parallel jobs each write a bundle, [merge them](image-sbom-action.md#merge-bundles)
before you import or publish the result.

To ingest local files, manifests, or OCI references directly into bomscan's
local database (matching against OSV unless `--no-match` is passed):

```nu
bun run import --target release-v1 --sbom-ref registry.example/sboms:v1
bun run import --target release-v1 --file ./bomscan-sboms.json
```

## Cache policy

The temporary cache above makes the example work on a fresh worker. Warm builds
need `BOMSCAN_CACHE_DIR` on a persistent volume. The engine shares instruction
snapshots and OCI inputs across targets. When every reachable snapshot is a
cache hit, the engine can reuse the recorded filesystem fingerprint for that
exact committed snapshot stack and engine identity after verifying the cached
SBOM checksum; pass `--verify` to force full evidence and fingerprint
recomputation before catalog lookup. Keep `BOMSCAN_CACHE_DIR` isolated across
trust boundaries because warm reuse trusts the local cache directory.

Use the same host UID/GID, subordinate mappings and compatible filesystem when
reusing native snapshots. The engine has no command to export its cache. A
generic CI cache archive loses mapped owners, overlay metadata and extended
attributes. [GitHub Actions](github-actions.md#keep-the-cache) shows how to
pack the cache with `tar` in a user namespace and restore it on another worker.
Go's build/module caches, Bun's download cache and the checksum-verified Syft
executable can be cached separately.

RUN snapshot hits do not refresh package-manager downloads. Use a new cache
directory or cache generation for a deliberate fresh dependency resolution.
When building Go Dockerfiles without `--mount=type=cache`, operators can opt in
to local read-through Go module caching with
`--dep-cache-goproxy-scope <scope>` (and optional
`--dep-cache-goproxy-upstream <url>`) in CLI/CI runs or
`BOMSCAN_GOPROXY_CACHE=repository|owner` in the server. Cached immutable Go
module artifacts (`.info`, `.mod`, `.zip`) persist under
`<cache>/dep-cache/goproxy/<sha256(scope)>/` and are served per build over an
ephemeral token-authenticated loopback proxy so host-networked `RUN` commands
cannot read another trust scope's cache or write to the cache directory
directly. Go's `go.sum` and `GOSUMDB` checks remain enabled.
`--dep-cache-crates-scope <scope>` (and optional
`--dep-cache-crates-upstream <url>`) or `BOMSCAN_CRATES_CACHE=repository|owner`
does the same for crates from crates.io. See
[the engine documentation](engine.md#opt-in-cold-dependency-caching) for the
Cargo calls that use it.
Base tags resolve freshly once per canonical reference and platform within a
`build` or `build-batch` invocation; digest references can resolve from the
local cache.
A reused SBOM keeps its original serial number and timestamp, and
`receipt.sbom.cached` reports that reuse. Cache eviction is not implemented.

For the [unkernel runtime](engine.md#unkernel-runtime), keep `BOMSCAN_VM_DIR`
on a persistent volume for each trust boundary. It holds the runner's
`tool-hashes/`, the guest setup and tool markers in `setup.img`, and the
engine's caches under `/scratch/cache` in the sparse ext4 `cache.img`.
The runner checks each boot input against its pin and reuses hashes for
unchanged files. Before a build it replaces the cache disk if its size changed
or its allocated space exceeds `BOMSCAN_VM_CACHE_MAX_GIB` (default 16, or half
the disk size when that is smaller).
Choose a whole number of GiB below `BOMSCAN_VM_SCRATCH_GIB` (default 32).
Leave room for the current build to grow beyond the cap.

After one service changes, invoke every selected production target. The engine
decides which COPY/RUN snapshots and catalogs can be reused. A broad context
COPY can invalidate more than one target even if only one service was edited.

## Scanner handoff

Keep CycloneDX as the canonical inventory. Grype can read the raw file. bomscan
matches an image's SBOM against OSV only when it arrives as the
`bomscan-sboms.json` artifact, which the `image-sbom` action writes and
normalizes, or as bomscan's own computation.

Store scanner version, matching configuration, SBOM checksum and the advisory
database or feed snapshot identity with each result. The `image-sbom` action can
compare such results for its bundle with the repository's Dependabot alerts, as
[findings-report.md](findings-report.md) describes. Retain the database itself
when exact replay is required. Advisory updates can be matched against retained
SBOMs without rebuilding their source. The SBOM cache does not cache scanner
findings.

The experiments established warm and source-change gains under a fixed resource
budget. They do not establish a 50% cold-build gain. See
[research notes](research.md) and [repository checks](../validation/repositories.json).
