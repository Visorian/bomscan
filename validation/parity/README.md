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

Both paths use the Git revision in the manifest. A loopback server serves its Git tree and files to the production browser worker. The worker still verifies the blobs. The native path prepares artifacts separately and runs `bomscan-engine build` with the native cataloger on a scratch image containing just those artifacts. This isolates package coverage from upstream Dockerfiles, base images and deployment settings. Unlocked dependencies can change between runs.

| Group                 | Native image contents                                                                                 | Browser input                                                                            |
| --------------------- | ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Go                    | Linux amd64 executable, CGO disabled                                                                  | Go build metadata with an explicit command or automatic Dockerfile selection             |
| JavaScript/TypeScript | Bun Node bundle with source maps, or pnpm production install for Nitro, Nuxt and Umami                | Selected entry, automatic module resolution, project script, workspace or Next.js runner |
| Python                | Wheels installed by uv for CPython 3.14.10                                                            | uv, Pipenv, Poetry or requirements file with Linux markers                               |
| Rust                  | Nix cargo-auditable executable verified against the [reference hashes](../public/browser-parity.json) | Cargo.lock across targets and features, then the same executable as a separate control   |

The native pnpm install for Nuxt includes the selected package and the workspaces it depends on. Chromium reads the matching production packages and checks their JavaScript bundles.

Umami exercises automatic Next.js tracing and reconstruction of the Alpine runner. Its native comparison covers the production dependency install, which excludes that base and can include packages absent from the traced output. The Nuxt OIDC case leaves the browser entry blank to check discovery of the source module when the generated export is missing.

The browser cannot compile Rust. The primary Rust comparison measures lockfile coverage against a packaged build. The `sameBinary` comparison removes that input difference. Each scanner must also match the reference digest of the complete embedded list, including duplicate entries and local crates. The report separates this count (`embedded`) from versions eligible for advisory matching (`packages`). Neither path compiles the Rust source from scratch.

## Reading the results

Each selected project replaces its own `.data/parity/owner_repo.json`. Both sides report their scope and counts. The two difference lists identify matchable package versions and findings present on only one side. Findings include ecosystem, package, version and advisory ID. The report lists results with a missing or `UNKNOWN` version separately under `unversioned`. Each side also reports the source paths it found for those results under `unversionedSources`. Differences in unversioned results still fail the run. Paths can differ between build layouts.

Each side independently matches its inventory against the [recorded advisory fixture](../../server/fixtures/osv/advisories.json). Chromium receives the offline responses through the browser matching API. A synthetic exact-version advisory for each package checks the matching path even when the fixture has no hits. Controls never count as findings. These results measure parity on that fixture and cannot establish current vulnerability status.

A pass means both inventories and finding sets agree with no reported coverage gap. Read both scopes even on a pass. Errors, empty inventories, missing controls, partial coverage and differences cause a nonzero exit after the remaining projects run.
