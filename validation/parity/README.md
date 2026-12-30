# Compare native and browser builds locally

Run from the repository root on Linux x86-64. The suite needs Git, Bun, Chromium, Go, pnpm, Python 3.11 or newer, uv and the [native engine prerequisites](../../docs/engine.md#computed-image-sboms). The Rust cases use Nix store outputs available locally or from a configured cache. The runner downloads source and build inputs. Allow several minutes for Umami’s Next.js build.

Build the engine and browser assets from the checkout you want to test.

```nu
bun install --frozen-lockfile
bun install --cwd browser --frozen-lockfile
bun run build:engine
bun run --cwd browser build
bun run test:parity
```

To select cases, pass exact repository names or language groups from [projects.json](projects.json).

```nu
bun run test:parity nitrojs/nitro nuxt/nuxt
bun run test:parity 'JavaScript/TypeScript'
bun run test:parity Go Python Rust
```

The runner uses `chromium` on PATH unless you set `PLAYWRIGHT_MCP_EXECUTABLE_PATH`. Each browser gets a fresh profile. The suite stays outside normal test discovery and refuses to start when either `CI` or `GITHUB_ACTIONS` is set.

## What the two paths cover

Both paths use the Git revision in the manifest. A loopback server serves its Git tree and files to the production browser worker. The worker still verifies the blobs. For Go, the server also streams module ZIPs listed in the pinned `go.sum` from the public Go proxy. This avoids redirects to storage that browsers cannot read. Chromium resolves the modules and verifies their checksums independently of the native module cache. The native path prepares artifacts separately and runs `bomscan-engine build` with the native cataloger on a scratch image containing just those artifacts. This isolates package coverage from upstream Dockerfiles, base images and deployment settings. Unlocked dependencies can change between runs.

| Group                 | Native image contents                                                                                 | Browser input                                                                                |
| --------------------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Go                    | Linux amd64 executable, CGO disabled                                                                  | Go build metadata with an explicit command or automatic Dockerfile selection                 |
| JavaScript/TypeScript | Bun Node bundle with source maps, or pnpm production install for Nitro, Nuxt and Umami                | Selected entry, automatic module resolution, project script, workspace or production install |
| Python                | Wheels installed by uv for CPython 3.14.10                                                            | uv, Pipenv, Poetry or requirements file with Linux markers and verified wheels               |
| Rust                  | Nix cargo-auditable executable verified against the [reference hashes](../public/browser-parity.json) | Same executable, with a separate Cargo.lock comparison                                       |

Native pnpm installs include linked workspace dependencies. For Umami the browser independently follows the production graph in `pnpm-lock.yaml` for Linux x64 with glibc and scans the verified packages. The separate `runner` comparison uses automatic Next.js tracing and reconstructs the Alpine runner. Its base and final-stage install can add packages. Tracing can leave out dependencies that the full installation includes. The Nuxt OIDC case leaves the browser entry blank to check discovery of the source module when the generated export is missing.

Both Rust scanners read the same pinned executable. Each must match the reference digest of the embedded names and versions, including local crates. Only crates.io components participate in advisory matching. The report distinguishes the embedded count from the matchable package count. The separate `lockfile` comparison uses the upstream `Cargo.lock` across targets and features. Neither path compiles Rust from source.

## Reading the results

Each selected project replaces its own `.data/parity/owner_repo.json`. Both sides report their scope and counts. The two difference lists identify matchable package versions and findings present on only one side. Findings include ecosystem, package, version and advisory ID. The report lists results with a missing or `UNKNOWN` version separately under `unversioned`. Each side also reports the source paths it found for those results under `unversionedSources`. For npm manifests without versions, the offline comparison also replays name-only results from each side's own SBOM. The live browser does not submit those names as versioned queries. Differences in unversioned results still fail the primary comparison. Paths can differ between build layouts.

Each side independently matches its inventory against the [recorded advisory fixture](../../server/fixtures/osv/advisories.json). Chromium receives the offline responses through the browser matching API. A synthetic exact-version advisory for each package checks the matching path even when the fixture has no hits. Controls never count as findings. These results measure parity on that fixture and cannot establish current vulnerability status.

A `primary` pass means both inventories and finding sets agree with no reported coverage gap. A primary mismatch, partial coverage or an error in any run causes a nonzero exit after the remaining projects run. This includes empty inventories and missing controls. The `lockfile` and `runner` comparisons report their differences separately. Their expected scope differences do not count against primary parity.
