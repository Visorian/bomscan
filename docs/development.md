# Development

## Requirements

- Bun, at the version named by `packageManager` in `package.json` (aligned with `nixpkgs-unstable`).
- Node.js 24.24.0 or newer for checks (lint configs load via Node type stripping, and Vitest runs on Node).
- Go 1.27.4 or newer to build `engine/` or the browser WebAssembly cataloger.

## Run from a source checkout

```sh
bun install --frozen-lockfile
bun run dev
```

Open `http://127.0.0.1:3000`. `bun run dev` runs one process where the HTTP server mounts Vite in middleware mode so the client updates in place as you edit it. `bun install` also installs the git hooks.

To serve the built client instead:

```sh
bun run build
bun run start
```

`bun run build` writes the client to `dist/`. `bun run start` serves those files and the JSON API through `node:http`.

## Checks

### Application checks

```sh
bun install --cwd engine-vm --frozen-lockfile
bun run check
```

`bun run check` runs the format check, oxlint and ESLint, `vue-tsc`, and the Vitest suite. oxlint type-checks `engine-vm/` too, so install its dependencies first. Run `bun run fmt` to format the repository. `.github/workflows/ci.yml` runs the same checks on every pull request.

oxlint uses tsrs for its type-aware rules. On NixOS, install the dependencies with `bun install --frozen-lockfile --libc='*'`. This adds the static tsrs binary, because NixOS lacks the loader that the default one needs.

### Engine checks

`bun run check` and `bun run build` need neither Go nor Syft. On a Linux host meeting the native prerequisites in [Inventory engine](engine.md#computed-image-sboms):

```nu
bun run tools:install
bun run build:engine
with-env { BOMSCAN_E2E_SYFT: ($env.PWD | path join .tools syft) } { bun run check:engine }
bash scripts/engine-module.sh . dev .tools
tar -xzf .tools/bomscan-engine_dev_wasip1_wasm.tar.gz -C .tools
with-env { BOMSCAN_E2E_WASI: ($env.PWD | path join .tools bomscan-engine.wasm) } { bun run check:engine }
with-env { BOMSCAN_E2E: "1" } { bun run test server/engine.test.ts server/computed-sboms.test.ts }
with-env { BOMSCAN_E2E_PUBLIC: "1" } { bun run test server/computed-public.test.ts }
```

- `check:engine` runs `go vet` for Linux and the Go tests with `CGO_ENABLED=0`. On non-Linux hosts it runs only `go vet`. Native build tests skip unless `BOMSCAN_E2E_SYFT` points to the pinned Syft binary.
- `BOMSCAN_E2E_WASI` is the path of a [WASI module](engine.md#wasi-module) built with version `dev`. With it, `TestScanArchive` runs the module in Node.js and compares it with the native command. The Engine workflow sets it.
- `engine/cmd/bomscan-engine/testdata/syntax/Dockerfile` checks the supported Dockerfile syntax in its own `RUN` steps. When you change it, build it with BuildKit as well, so that the expectations stay BuildKit's. Create `archive.tar.gz` and set the directory modes as `syntax_test.go` does, serve it over HTTP, and pass the server as the build argument `URL` and the archive's checksum as `SHA256`.
- `BOMSCAN_E2E=1` runs the engine adapter and a full computed refresh against the real engine without requiring Syft (checking out a tagged local repo, building, storing, matching, reusing at the same commit, retaining stale results on failure, and verifying timeouts and cancellation cleanup).
- `BOMSCAN_E2E_PUBLIC=1` computes the public fixtures in [the decision record](decisions/self-computed-sboms.md) (Umami v3.5.0 and Mailpit v1.34.0) through Bomscan's server path and checks package identity, version, and location parity; Umami takes roughly 10 minutes and 10 GiB of memory, so it stays manual.
- `.github/workflows/engine.yml` runs on `ubuntu-26.04` for changes to the engine, its tooling, server and shared code, and the inputs to these checks. It runs `check:engine` with pinned Syft and sets `BOMSCAN_E2E=1` for `server/engine.test.ts`, `server/computed-sboms.test.ts`, and `server/import-targets.test.ts`. The tests use small local projects. Keep public repository builds and benchmarks out of CI.

### Browser and unkernel checks

- **Browser build.** Run `bun install --cwd browser --frozen-lockfile` and `bun run --cwd browser check`. The browser package has its own formatting, lint, type checks and Bun tests for the browser API and build workers. The root check excludes `browser/`. To try the full flow, [build and serve the static site](browser.md#build-and-run-the-static-site-locally).
- **unkernel runner:** run `bun run --cwd engine-vm check` to type-check against the pinned SDK. Manual guest boot and build checks are documented in [Inventory engine](engine.md#unkernel-runtime).

### SBOM bundle schema

[bomscan.sboms-v1.schema.json](../schemas/bomscan.sboms-v1.schema.json) describes the bundles the action, the engine and the browser write. No test in `bun run check` validates against it. After changing a writer or the schema, validate the recorded bundles and a new one from that writer:

```nu
nix run nixpkgs#check-jsonschema -- --schemafile schemas/bomscan.sboms-v1.schema.json server/fixtures/artifacts/bomscan-sboms.json ...(glob server/fixtures/inventory/*/bomscan-sboms.json) out/bomscan-sboms.json
```

## Matching package

`packages/matching/` is a Bun workspace. The server imports its public API as `@visorian/bomscan-matching`, which resolves to the TypeScript source, so there is no build step during development. The action and the browser build run without the root install, so they import its modules by relative path. Server and client code does the same for helpers that are not part of the public API in `src/index.ts`.

`bun run typecheck` also compiles the package without types for Node.js, Bun or the DOM. An import of server code, a Node.js module, `fetch` or `process` fails there.

Other projects import `src/index.ts` [from a checkout](../packages/matching/README.md#import-it-from-a-checkout). `scripts/matching-package.test.ts` does this in a project outside the repository with Bun, Node.js and `tsc`, and compares the results with the server's.

## Recording test fixtures

Most Vitest suites replay recorded public responses so `bun run check` stays fast and offline:

- **GitHub API and image artifacts (`server/fixtures/github/`, `server/fixtures/artifacts/`):** `bun scripts/record-github.ts <credentials directory> <App ID>` re-records public repository responses while scrubbing installation tokens and refusing to write credentials. `bun scripts/record-image-artifacts.ts <credentials directory> <App ID> <snapshot>` records image artifact reads with placeholder storage URLs (including fork PR filtering and pagination). `server/fixtures/artifacts/bomscan-sboms.json` holds `actions/image-sbom/image-sbom.sh` output (`UPLOAD=false`) for pinned `node:24-alpine` and BellSoft `hardened-base` digests with synthetic repo/run metadata; `server/fixtures/github/image-unsupported.json` covers unsupported artifact lists.
- **Lockfiles (`server/fixtures/github/lockfiles.json`):** `bun scripts/record-lockfiles.ts <credentials directory>` re-records lockfile responses; re-recording advances branch heads and may require updating expected counts.
- **OSV advisories and refresh (`server/fixtures/osv/advisories.json`):** `bun scripts/record-advisories.ts` records offline OSV databases and checks offline vs online parity. `bun scripts/record-refresh.ts <credentials directory>` records combined refreshes with `bun audit --ignore`.
- **Inventory comparison (`server/fixtures/inventory/`):** `bash scripts/record-inventory.sh` records `bomscan-sboms.json` and built-commit lockfiles for pinned public images (Miniflux 2.3.5 and Verdaccio 6.11.2).
- **Findings and remediation (`server/fixtures/github/older-build.json`, `server/fixtures/bun/audits.json`):** `bun scripts/record-older-build.ts <credentials directory>` records an older built commit in `server/fixtures/github/older-build.json` whose lockfile versions were later dropped on the default branch. `server/remediation.test.ts` runs over recorded public inputs (lockfiles, the satus refresh, `Visorian/diagram-canvas-skill`, and `UQBITZ/example-nuxt`); `bun scripts/record-refresh.ts <credentials directory> remediation` and `bun scripts/record-advisories.ts remediation` record the last two repositories, and `bun scripts/record-bun-audits.ts`, run with the Bun to record, writes the plans to `server/fixtures/bun/audits.json`.
- **Computed SBOMs (`server/fixtures/computed/brace-expansion.json`):** `bun scripts/record-computed.ts` re-records engine output for the local computed-SBOM fixture.

## Code standards

Lint, format, commit message, and TypeScript settings extend [`@visorian/code-standards`](https://www.npmjs.com/package/@visorian/code-standards) for a Vue project without Nuxt:

- `oxlint.config.ts` and `eslint.config.mjs`: oxlint type-checks and lints TypeScript files and Vue `<script>` blocks; ESLint covers Vue templates. Warnings fail the run. oxlint enforces import boundaries: `src/` imports `server/` only for types, `shared/` imports no runtime from `src/`, `server/`, Node, Bun, Turso, or Vite, and `server/` does not import `src/`. `packages/matching/` imports only its own modules.
- `oxfmt.config.ts`: formatting.
- `tsconfig.json`: extends the shared strict configuration across all source, test, and config files.
- `commitlint.config.ts`: [Conventional Commits](https://www.conventionalcommits.org/) with scopes `client`, `server`, `engine`, `action`, `deps`, `ci`, `docs`, or `config`.
- `lefthook.yml`: formats and lints staged files before commit, validates commit messages, and runs `vue-tsc` before push.

## Dependency updates

Updates use the public preset and workflow in `Visorian/public-workflows`:

- `renovate.json` extends the shared Renovate preset, proposing updates weekly once a release is 7 days old and aligning Bun with `nixpkgs-unstable`.
- `bunfig.toml` enforces a 7-day minimum release age on `bun install` (except `@visorian/code-standards`).
- `.github/workflows/security-fixes.yml` runs `bun audit fix` twice daily and on `main` lockfile changes, maintaining a single PR with security fixes.

## Structure

| Path                             | Responsibility                                                                      |
| -------------------------------- | ----------------------------------------------------------------------------------- |
| `server/index.ts`                | Server entry: database, Vite middleware in development, listening on loopback       |
| `server/http.ts`                 | Request handling: loopback check, JSON API, built client or Vite                    |
| `server/api.ts`                  | JSON API and its local Host and same-origin checks                                  |
| `server/database.ts`             | Turso database and schema migrations (`server/migrations.ts`)                       |
| `server/settings.ts`             | Saved settings, encrypted credentials, and access checks before each save           |
| `server/github*.ts`              | GitHub REST client, App installation tokens, repository catalog, browser connection |
| `server/repository-selection.ts` | Applies whole-owner and single-repository selections to the current catalog         |
| `server/repository-store.ts`     | Removes stored records of repositories that left the selection                      |
| `server/lockfile-coverage.ts`    | Last lockfile collection outcome and lockfiles that could not be read               |
| `server/image-artifacts.ts`      | Finds the newest `bomscan-sboms.json` artifact and reads it                         |
| `server/image-inventory.ts`      | Stores image inventories, refreshes them, and reports stale or missing ones         |
| `server/scanned-build.ts`        | Where an artifact's build stands on the default branch                              |
| `actions/image-sbom/`            | Composite action that publishes `bomscan-sboms.json` from CI                        |
| `actions/image-sbom/report/`     | Opt-in Dependabot alert comparison, SARIF generation, and code scanning upload      |
| `server/lockfile-*.ts`           | Lockfile collector, supported formats, and stored lockfile inventories              |
| `server/osv-scanner.ts`          | Pinned `osv-scanner`: download, checksum verification, offline extraction, matching |
| `server/refresh.ts`              | Combined refresh on request and on schedule                                         |
| `server/findings.ts`             | Matching stored inventories, finding store, and CI audit ignores                    |
| `server/findings-feed.ts`        | Findings tab data; model and parser live in `shared/findings-model.ts`              |
| `server/branch-fixes.ts`         | Whether a branch dropped a version installed by the scanned build                   |
| `server/remediation*.ts`         | Per-finding remediation state and stored plans                                      |
| `server/bun-audit*.ts`           | `bun audit fix --dry-run` plan for each stored `bun.lock`                           |
| `server/security-fixes.ts`       | Detection of shared Bun security-fix workflows and `security-fixes/bun` branches    |
| `server/audit-ignores.ts`        | `bun audit --ignore` advisories parsed from repository workflows                    |
| `server/node-advisories.ts`      | Downloads and caches the Node.js core advisories                                    |
| `server/osv-offline.ts`          | Writes recorded OSV advisories as offline `osv-scanner` databases for tests         |
| `server/bun-lock.ts`             | `bun.lock` dependency graph: runtime or dev per workspace, chains to a package      |
| `server/pnpm-lock.ts`            | `pnpm-lock.yaml` importer graph: runtime or dev per package                         |
| `server/inventory*.ts`           | Inventory comparison, service mappings, package search, and their API               |
| `server/engine.ts`               | Runs `bomscan-engine` for one inventory and checks its receipt and SBOM             |
| `shared/`                        | Code shared with the client; imports no runtime from server, client, Node, or Bun   |
| `shared/json.ts`                 | Typed JSON field reader, defined in the matching package                            |
| `shared/*-model.ts`              | API findings, remediation, settings, and computed-SBOM models and parsers           |
| `shared/sbom-source.ts`          | Source codes of `bomscan.sboms/v1` images and the browser's earlier labels          |
| `packages/matching/`             | Matching code, which other projects can import from a checkout                      |
| `engine/`                        | Go engine: native Dockerfile builds, registry fetch, and SBOM extraction            |
| `schemas/`                       | JSON Schema of the `bomscan.sboms/v1` bundle                                        |
| `browser/`                       | Browser API, build workers and static site build                                    |
| `scripts/engine-pins.sh`         | Keeps the engine archives the action installs equal to the released ones            |
| `scripts/engine-module.sh`       | Packs the WASI module of the engine for a release                                   |
| `tools/`                         | Builds `bomscan-engine` and optional pinned Syft                                    |
| `src/App.vue`                    | Page shell with hash navigation between tabs                                        |
| `src/components/`                | Findings, Inventory, and Settings pages and section navigation                      |
| `src/utils/`                     | Findings ordering, filters, counts, and investigation prompt                        |
| `src/styles/`                    | Global style layers: tokens, element defaults, controls, page shell                 |
