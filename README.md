# bomscan

Finds known vulnerabilities in GitHub projects from their lockfiles and the SBOMs of the images they ship, including transitive dependencies, and shows what each project declares next to what its images actually contain.

The implementation plan lives in this repository's GitHub Issues.

Run the [dashboard in your browser](#in-the-browser) or [start the local server](#start-the-prebuilt-dashboard). Findings groups vulnerabilities by package and shows which upgrades fix them. Inventory compares the packages in an image with its repository's lockfiles. Open Settings to add repositories, import images and configure Dockerfile builds.

## Install the CLI

The [latest GitHub release](https://github.com/Visorian/bomscan/releases/latest) includes prebuilt `bomscan-engine` binaries for Linux x64 and ARM64. The CLI panel on the landing page links directly to the release archives and checksums. If the repository is private, sign in with an account that can read it.

With [mise](https://mise.jdx.dev/dev-tools/backends/github.html) active in your shell, sign in through `gh auth login`, then run

```nu
mise use -g github:Visorian/bomscan
```

With [ubi](https://github.com/houseabsolute/ubi), set `GITHUB_TOKEN` to a token with read access to the release and put `~/.local/bin` on your `PATH`. Then run

```nu
ubi --project Visorian/bomscan --exe bomscan-engine --in ~/.local/bin
```

On Linux x64 or ARM64 with Nix flakes enabled, install the CLI from the repository's default branch or run it once without adding it to your profile.

```nu
nix profile add github:Visorian/bomscan
nix run github:Visorian/bomscan -- version
```

The flake packages the source revision you select. Nix can build it locally on a cache miss. From a checkout, use `nix run . -- version` to test that revision.

Check the installed version and scan a published image. The engine reads the registry's SBOM when available and scans the image layers otherwise.

```nu
bomscan-engine version
bomscan-engine sbom --image docker.io/coredns/coredns:1.15.0 --scan-missing --output out/image
```

The bundle is in `out/image/bomscan-sboms.json`. To generate `out/build/sbom.cdx.json` from a Dockerfile, run the following command at the root of a trusted project. It executes build steps and needs the [native Linux build environment](docs/engine.md#choosing-the-runtime). Use a new output directory for each run.

```nu
bomscan-engine build --file Dockerfile --output out/build .
```

## Dashboard requirements

- Bun, at the version `packageManager` in `package.json` names. It follows the release nixpkgs-unstable ships.
- Node 24.23.0 or newer for the checks: the lint configs load through Node type stripping, and Vitest runs on Node.

## Run

### Start the prebuilt dashboard

The [Dashboard tab](https://visorian.github.io/bomscan/#bun) has the Linux downloads. The archive includes the local server, built web interface and matching engine. The standalone `bomscan-engine` CLI has no web server.

In an empty directory on Linux x64, download and verify the archive. For ARM64 replace `linux-amd64` with `linux-arm64`.

```nu
curl -fsSLO 'https://visorian.github.io/bomscan/app/linux-amd64/{bomscan-dashboard.tar.gz,SHA256SUMS}'
sha256sum --check SHA256SUMS
```

Choose one of the following options, then open `http://127.0.0.1:3000`. The server keeps its own data. To run the same browser-based demo locally, [serve the static site](#build-and-run-it-locally).

#### With Bun

```nu
mkdir bomscan
tar -xzf bomscan-dashboard.tar.gz -C bomscan
cd bomscan
chmod +x engine/bin/bomscan-engine
bun install --production --frozen-lockfile --ignore-scripts
bun run start
```

Run `bun run start` again from the extracted directory to reopen the same database.

#### With Docker on Linux

Run this in the directory containing the archive. The container shares the host network because the server listens only on loopback. Docker keeps the database and settings in the `bomscan-data` volume after the container stops.

```nu
docker run --rm --network host -v ./bomscan-dashboard.tar.gz:/bundle.tgz:ro -v bomscan-data:/app/.data -w /app oven/bun:1.4.5 sh -c 'tar -xzf /bundle.tgz && chmod +x engine/bin/bomscan-engine && bun install --production --frozen-lockfile --ignore-scripts && exec bun run start'
```

### From a source checkout

```nu
bun install --frozen-lockfile
bun run dev
```

Open `http://127.0.0.1:3000`. `bun run dev` is one process: the HTTP server runs Vite in middleware mode, so the client updates in place while you edit it. `bun install` also installs the git hooks.

To serve the built client instead:

```nu
bun run build
bun run start
```

`bun run build` writes the client to `dist/`. `bun run start` serves those files and the JSON API through `node:http`. Both servers listen on `127.0.0.1` only, answer only requests addressed to a loopback host, and accept changes only as same-origin JSON requests. Opening the dashboard requires no login. Set `PORT` to use another port. Data lives in a Turso database at `.data/bomscan.db` (or `$BOMSCAN_DATA_DIR/bomscan.db` when `BOMSCAN_DATA_DIR` is set).

## Generic local and OCI SBOM ingestion

bomscan can also ingest SBOMs directly without connecting GitHub: local CycloneDX JSON files (`*.cdx.json`), `bomscan.sboms/v1` bundles (`bomscan-sboms.json`), or remote OCI image and SBOM artifact references (direct OCI artifacts, OCI 1.1 referrers, Sigstore DSSE attestations verified with PEM public keys, digest-tagged `--sbom-repo` fallbacks, and optional `--scan-missing` scans).

### CLI (`bun run import`)

The CLI writes straight to the same database the server opens (`BOMSCAN_DATA_DIR/bomscan.db` or `.data/bomscan.db`), so it works even with the HTTP server stopped:

```nu
# Import local CycloneDX or bomscan-sboms.json files
bun run import --target my-platform --file ./api.cdx.json --file worker=./worker.cdx.json

# Import from an OCI registry using ambient DOCKER_CONFIG credentials (no Docker or cosign required)
bun run import --target prod-images --sbom-ref ghcr.io/org/sboms:v1.2.3
bun run import --target prod-images --image api=ghcr.io/org/api@sha256:... --public-key ./cosign.pub

# Import from a JSON manifest file or stdin (`-`)
cat manifest.json | bun run import --manifest -

# List and delete imported targets
bun run import --list
bun run import --delete my-platform
```

Every ingested CycloneDX document passes through `normalizeSbomForOsv` before storage and OSV matching. Imported targets use isolated storage keys (`import:<name>`), survive GitHub repository selection pruning, re-match against OSV automatically on refreshes without contacting GitHub or OCI registries, and appear in Findings, Inventory, and Package Search even when GitHub is disconnected.

### Engine OCI SBOM resolver (`bomscan-engine sbom`)

To resolve OCI SBOM artifacts and Sigstore DSSE attestations standalone into a `bomscan-sboms.json` bundle and `receipt.json` without Docker or rootless namespaces:

```nu
bun run inventory sbom --image api=ghcr.io/org/api@sha256:... --public-key ./cosign.pub --output out/sboms
bun run inventory sbom --sbom-ref ghcr.io/org/release-sboms:v1 --output out/release-sboms
```

### HTTP API (`/api/imports`) and Settings UI

- `GET /api/imports` lists imported targets with image, component, package, and finding counts.
- `POST /api/imports` ingests local file paths, remote OCI image/SBOM references, or inline JSON documents into a named target (same-origin local JSON requests only, bounded to 64 MiB).
- `DELETE /api/imports` removes a target by `name` along with its stored inventories, findings, and match rows.
- The **Images and SBOMs** section in Settings lets you list, import, and remove targets from the browser.

For self-hosted Azure Container Registry (ACR) scans, set `BOMSCAN_ACR_LOGIN_SERVER` to the **Login server** shown in Azure, such as `contoso.azurecr.io`. Give the account running bomscan pull access through its Docker credentials (`DOCKER_CONFIG`). Restart bomscan and choose **ACR** under **Container images** in Settings. The dashboard receives only the hostname. The browser-only app omits ACR.

## Add a public repository

In **Settings → Repositories**, enter a GitHub repository URL or `owner/repository` and choose **Add**. You can paste several names on separate lines. Each addition saves immediately. Choose **Remove** to deselect a repository.

Open **Findings** and choose **Scan** beside a repository marked **First scan pending**. Only that repository runs. The findings totals cover repositories with scan records.

bomscan reads default-branch lockfiles and discovers Dockerfiles. Public scans work without signing in. GitHub API requests use your signed-in account first, then your active personal access token (PAT) if you have one, and anonymous access otherwise. Signing in and using a PAT for the same account share one API quota. Public selections always skip Actions artifacts and use anonymous Git checkouts.

To use a GitHub account for the current session, open **Settings → GitHub access → Sign in to GitHub**. Enter the displayed code on GitHub, approve access and return to Findings to retry the refresh. This sign-in takes priority over a saved token for public API reads. The session token stays in memory until you sign out, the session expires or the server or browser VM stops.

To configure sign-in, register a [GitHub OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app) with **Enable Device Flow** checked. Set `BOMSCAN_GITHUB_CLIENT_ID` to its public client ID before starting the server or building the browser site. For the Pages workflow, set the repository variable with the same name. Otherwise you can enter the client ID under **GitHub access**. Device flow needs no client secret.

## Connect GitHub

To save credentials, open **Settings → GitHub access → Personal access token or GitHub App**. Choose one of these methods.

- **GitHub App.** Enter the App ID and its private key. The App needs read access to **Metadata**, **Contents** and **Actions** on the repositories bomscan should read, and nothing else. bomscan asks GitHub for read-only installation tokens with exactly these three permissions, even when the App is granted more, so it never writes to GitHub. An account where the App lacks one of them is listed but can't be selected. On the local server, the App's client ID, client secret and callback URL (`http://localhost:<port>/api/github/callback`) let you sign in through the browser and choose from the installations your account sees.
- **Personal access token.** Public read access is enough for public scans. For private repositories, grant a fine-grained token read access to Metadata and Contents. Add Actions read access to download workflow artifacts. A classic token needs the `repo` scope for private repositories, which also allows writing.

The repository list groups every repository the connection can read by owner. Select single repositories, or a whole owner: a whole owner includes the repositories it gains later at the next refresh and drops the ones it loses, while a single repository stays selected and is reported while the connection can't read it. Findings and Inventory show only selected repositories. Once a refresh has read the catalog, it removes what bomscan stored of every other repository: deselected ones, ones an owner lost, the old name of a renamed one, and ones the connection can no longer read. It keeps what it stored for an owner whose repositories couldn't be listed, and a refresh that couldn't read the catalog removes nothing. Service mappings are settings and stay.

Saving the connection or the selection first checks with GitHub that the connection can read every selected owner and repository, and changes nothing if it can't. Credentials are encrypted with AES-256-GCM using `.data/settings.key`, which the server creates readable only by its own user (`0600`, in a `0700` directory). The API answers only whether each credential is saved, never the credential. A blank credential field keeps the saved value; removing one is an explicit choice. Keep `settings.key` with the database: without it the saved credentials can't be decrypted.

The tests replay GitHub responses recorded from the real API in `server/fixtures/github/`. `bun scripts/record-github.ts <credentials directory> <App ID>` records them again through the app's own code, keeping only public repositories of the owners it names and replacing minted installation tokens; it refuses to write a file that would contain a credential. `bun scripts/record-image-artifacts.ts <credentials directory> <App ID> <snapshot>` records the image artifact reads the same way, from the Image artifacts workflow's uploads, with storage URLs replaced by placeholders; its header lists the snapshots, among them a fork pull request's artifacts in python/mypy and the App reading a list over several pages. `server/fixtures/artifacts/bomscan-sboms.json` is what the image-sbom action wrote for `node:24-alpine` and BellSoft's `hardened-base`, pinned by digest; the Findings, matching and remediation tests use it as the image artifact of repositories that publish none. It was written by running `actions/image-sbom/image-sbom.sh` locally with `UPLOAD=false`, as `scripts/record-inventory.sh` runs it, for `docker.io/library/node@sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c`, generated, and `docker.io/bellsoft/hardened-base@sha256:587dd3ad24ef5997431f639f8644af2d3ab3efb93eac05c81186d949cd7a020d`, verified with BellSoft's key. The checked-in image fixtures use synthetic repository, workflow, artifact and run IDs and commit hashes for bomscan. `server/fixtures/github/image-unsupported.json` is the artifact list of a branch whose only image artifact came from a scan script bomscan no longer reads, which bomscan treats as a branch without an image artifact.

## Image SBOMs from CI

"Shipped" means the images of the newest build CI published from a repository's default branch. CI publishes their SBOMs as a GitHub Actions artifact, and bomscan reads that artifact with the connection's Actions read access.

### The `image-sbom` action

`actions/image-sbom` is a composite action, so it runs in your build job after your registry login and reads the images with the same credentials:

```yaml
- uses: Visorian/bomscan/actions/image-sbom@313453d3667d985226eeaf243dda7ca049c78523 # engine v0.5.0
  with:
    images: >-
      [{"service": "api", "reference": "registry.example.com/api@sha256:…"},
       {"service": "web", "reference": "registry.example.com/web@sha256:…"}]
    public-keys: ${{ vars.COSIGN_PUBLIC_KEYS }}
```

| Input                  | Default                        | Meaning                                                                                                                                                                                                                                        |
| ---------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `images`               | required                       | JSON array of the build's images, each with a `service` name and a `reference` pinned by digest. An entry may set `"sbom": "attested"` or `"generated"`.                                                                                       |
| `public-keys`          | empty                          | PEM public keys, one or more, that verify the images' cosign CycloneDX attestations. When set, images default to `attested`; when empty, to `generated`.                                                                                       |
| `insecure-ignore-tlog` | `false`                        | `true` accepts attestations that were never uploaded to the Rekor transparency log, such as those made with `cosign attest --tlog-upload=false`.                                                                                               |
| `build-sha`            | the pull request head or `sha` | The commit the images were built from.                                                                                                                                                                                                         |
| `run-id`, `run-url`    | the current run                | The workflow run that built the images.                                                                                                                                                                                                        |
| `retention-days`       | `30`                           | How long GitHub keeps the artifact.                                                                                                                                                                                                            |
| `upload`               | `true`                         | Whether to upload `bomscan-sboms.json` as an unarchived workflow artifact. Set `false` to consume the `path` output directly without uploading.                                                                                                |
| `normalize`            | `true`                         | Whether to normalize each CycloneDX SBOM through `osv-sbom.jq`. Set `false` to preserve raw CycloneDX documents (e.g. for OCI archives).                                                                                                       |
| `token`                | `github.token` on `github.com` | Optional token for the engine download. The public release needs no separate secret. The reporting step always uses the caller's `github.token`.                                                                                               |
| `report`               | `off`                          | `preview` or `complementary` compares scanner results you already have for the bundle's images with the repository's Dependabot alerts, as [docs/findings-report.md](docs/findings-report.md) describes. `off` adds no step and no permission. |
| `report-findings`      | empty                          | Path of the `bomscan.findings/v1` scanner results for this bundle. Required when `report` is on.                                                                                                                                               |
| `report-evidence`      | empty                          | Path of the `bomscan.source-evidence/v1` file that names the source line of each shipped package.                                                                                                                                              |
| `report-services`      | empty                          | JSON array of every service of the report's scope. Required when `report` is on.                                                                                                                                                               |
| `report-scope`         | `images`                       | The scope's name, which keeps one code scanning category per repository and scope.                                                                                                                                                             |
| `source-root`          | `github.workspace`             | The caller's checkout, which must contain the build commit.                                                                                                                                                                                    |

For an attested image the action verifies the CycloneDX attestation against each key in turn with cosign 3.1.6 and takes the one predicate it finds; an image no key verifies fails the job. For a generated image it runs `bomscan-engine` 0.5.0 (`fetch --no-export-image --cataloger auto`) with a shared per-run OCI and layer catalog cache, and lazily installs official Syft 1.57.2 only when an image contains ecosystems unsupported by the native cataloger. Set `syft-fallback: false` to fail on those images without downloading Syft or publishing an incomplete bundle. All tools are downloaded from their releases and checked against pinned SHA-256 sums for Linux X64 and ARM64 runners. Unless `normalize` is set to `false`, each SBOM then passes through `osv-sbom.jq`, which prepares it for OSV-Scanner: Debian packages take their source package name and version and their major release in the purl distro, and Go's standard library loses the `go` version prefix. The action outputs `path`, the file on the runner, and `artifact-id` (empty when `upload` is `false`).

With `report` set, a last step runs after the artifact upload. It reads the caller's scanner results for the bundle, every Dependabot alert of the repository with `github.token`, and the caller's source evidence at the build commit. It writes a job summary and, for a complete report of at most 20 results, a SARIF 2.1.0 file. In `complementary` mode a trusted run at the head of the default branch uploads that file to code scanning. The action runs no scanner. [docs/findings-report.md](docs/findings-report.md) documents the input contracts, permissions, runner requirements, decisions and a worked example.

`.github/workflows/image-artifacts.yml` runs the action on pinned public images in both modes: `docker:28-cli` generated with `bomscan-engine`, and BellSoft's `hardened-base`, verified with the key BellSoft publishes.

#### Publish SARIF to GitHub code scanning

Use this variant in a Linux job that already checks out the build commit, pushes an image in a step with `id: build` and prepares [findings and source evidence](docs/findings-report.md#scanner-results) for that digest. The runner needs Git and Node.js 24 or newer. Replace the image name and list every service in the scope.

Merge these settings into a dedicated publishing job. Keep the permissions needed to push your image. Enable Dependabot alerts and GitHub code scanning.

```yaml
if: >-
  github.event_name == 'push' &&
  github.ref == format('refs/heads/{0}', github.event.repository.default_branch)
permissions:
  contents: read
  actions: read
  vulnerability-alerts: read
  security-events: write
concurrency:
  group: bomscan-report-${{ github.repository }}-production
  cancel-in-progress: false
```

Replace the SBOM step with the following step. Try [a read-only preview](docs/findings-report.md#a-safe-first-run) first with `report: preview`. With `report: complementary`, the action uploads eligible SARIF reports itself.

```yaml
- name: Publish image SBOM and SARIF
  uses: Visorian/bomscan/actions/image-sbom@313453d3667d985226eeaf243dda7ca049c78523
  with:
    images: >-
      [{"service": "api",
        "reference": "ghcr.io/my-org/api@${{ steps.build.outputs.digest }}"}]
    report: complementary
    report-findings: ${{ runner.temp }}/findings.json
    report-evidence: ${{ runner.temp }}/evidence.json
    report-services: '["api"]'
    report-scope: production
```

### Artifact contract

The action uploads one unarchived file, so the artifact is named after it: `bomscan-sboms.json`. Unarchived uploads take a single file, which is why the SBOMs are embedded instead of uploaded beside the manifest.

```json
{
  "schema": "bomscan.sboms/v1",
  "scannedAt": "2026-11-17T09:57:13Z",
  "build": {
    "sha": "<commit>",
    "runId": 123,
    "runUrl": "https://github.com/<owner>/<repo>/actions/runs/123"
  },
  "images": [
    {
      "service": "api",
      "reference": "registry.example.com/api@sha256:…",
      "digest": "sha256:…",
      "source": "attestation",
      "sbom": { "bomFormat": "CycloneDX", "components": [] }
    }
  ]
}
```

`source` is `attestation`, `engine` or `syft`, and `sbom` is that image's normalized CycloneDX document.

### How bomscan reads it

For each repository bomscan takes the newest unexpired `bomscan-sboms.json` artifact whose run was on the default branch of the repository itself. A pull request from a fork runs in the repository too, under the fork's branch name, so an artifact counts only when its run's `head_repository_id` equals its `repository_id`. The page links to `build.runUrl` only when it is `https://github.com/<that repository>/actions/runs/<runId>`. It downloads an artifact only when its ID differs from the stored one, and stops any download above 64 MiB. It keeps each image's CycloneDX document and every component in it, nested ones included, with its type, purl and origin: syft's `foundBy` cataloger and the paths and layers where it found the component. A component counts as matchable when its purl has a version and a package type OSV-Scanner matches. Files, the operating system and versionless purls stay in the inventory as unmatched components. Counts keep components apart from distinct packages, since an image can hold the same purl many times, such as Go modules shared by several binaries.

The build the artifact names is compared with the default branch on every read: how many commits the branch gained since, and whether a newer successful run of the same workflow on the repository's own branch built images that no artifact covers yet. A fork's pull request from a branch of the same name doesn't count, and when the 20 newest successful runs don't reach back to the scanned build, whether a newer one exists stays unknown.

### When the artifact can't be read

A repository whose default branch has no `bomscan-sboms.json` artifact, only expired ones, or whose artifacts the connection can't read for lack of Actions access gets an error that names it, and keeps the inventory it last stored, marked stale. A repository that never had a readable artifact has no inventory, which means bomscan doesn't know what its images ship, not that they ship nothing.

## Computed image SBOMs

For a repository whose CI publishes no image SBOM, bomscan can compute one itself. This is experimental and off by default. [The decision record](docs/decisions/self-computed-sboms.md) says why bomscan computes SBOMs this way and how well they agree with published images, [docs/engine.md](docs/engine.md) how the engine works, and [docs/ci.md](docs/ci.md) how to run it on a CI worker.

**The approach.** `engine/` holds a native engine that builds a Dockerfile's stages without Docker, in rootless Linux user, mount and PID namespaces on kernel overlayfs. The engine scans the final filesystem itself. When it detects an unsupported ecosystem, it runs Syft if available. Otherwise the scan fails without publishing a partial SBOM. It writes CycloneDX and a receipt with the reconstructed filesystem's fingerprint, the platform and the SBOM's checksum.

**Where builds run.** `BOMSCAN_ENGINE_RUNTIME` is `auto`, `native` or `unkernel`, and unset or empty means `auto`. `auto` first runs the native check below and uses the native engine when nothing is missing. Otherwise it uses the [unkernel guest](#without-the-native-prerequisites-the-unkernel-runtime) when the runner's prerequisites and its `runtime` answer check out. When neither works, computed builds stay unavailable, and Settings and the refresh name what each runtime lacks. The native engine needs Linux on amd64 with unprivileged user namespaces, `newuidmap`, `newgidmap` and Git; it does not need Docker. bomscan decides once per server process, the first time a refresh or Settings needs the runtime, and keeps that choice until the server restarts, so a runtime that starts working later takes effect only after a restart. `native` and `unkernel` force their runtime, which is checked again at each refresh. Settings shows the runtime in use and whether it was configured or picked by `auto`, and when `auto` fell back to unkernel, what the native check found missing.

**The switch.** Settings lists, under **Computed SBOMs**, every selected repository with a Dockerfile on its default branch: `Dockerfile`, `Containerfile`, `<name>.Dockerfile` or `Dockerfile.<name>`, found in the tree listing the lockfile collector reads. Each Dockerfile shows the service its image is stored as: the directory's name for a plain `Dockerfile` (the repository's name at the root), else the name the file adds, or the path when two files would share a name. Turn a repository's switch on and leave out single Dockerfiles if needed. A Dockerfile builds with the repository root as its build context, as `docker/build-push-action` does by default; one in a subdirectory can build with its own directory instead, as `docker build <directory>` does. Settings also shows the engine runtime and lists what this host lacks to build, if anything.

**At each refresh**, after the lockfiles, a repository with its switch on and no CI image artifact on its default branch, not even an expired one, is computed:

1. bomscan checks the host for the runtime in use. The native engine needs Linux on amd64 at 6.8 or newer, unprivileged user namespaces, subordinate UIDs and GIDs with `newuidmap` and `newgidmap`, Git and the engine at `engine/bin/bomscan-engine`. Anything missing is reported by name before collection. On Ubuntu hosts with `kernel.apparmor_restrict_unprivileged_userns=1`, bomscan probes `bomscan-engine check-namespaces` directly so hosts with an AppArmor profile for `bomscan-engine` work without disabling AppArmor globally. The [unkernel runtime](#without-the-native-prerequisites-the-unkernel-runtime) checks its own, shorter list instead.
2. It checks out the branch head commit into a temporary directory, with only the tags that point at it, as a CI job building that commit sees it; Go, for example, stamps a binary's module version from those tags. Only that commit is fetched. The connection's token reaches Git through its environment as an HTTP header for `https://github.com` and never appears in a command line, the checkout's configuration or a log.
3. It builds each enabled Dockerfile's final stage for `linux/amd64` (`linux/arm64` in the unkernel runtime) with the engine, one at a time, and stores each SBOM through the image inventory as a computed image, with the approach (`bomscan-engine native build`), the engine's version and SHA-256, the version and SHA-256 of any available Syft fallback, the commit and its tags, the Dockerfile, build context, target and platform, the filesystem fingerprint and the receipt. The checkout is removed afterwards.
4. The match then reads the computed SBOMs like any other, so their findings appear with the next match.

A refresh at the same commit, with the same Dockerfiles and tools, keeps the stored computation instead of building again. Each engine run may take 60 minutes, or what `BOMSCAN_BUILD_TIMEOUT_MINUTES` sets; then the engine is stopped and the build counts as failed. The checkout gets the same limit, and Git gives up on a connection that transfers nothing for a minute. Stopping the server stops a running checkout or build the same way. Either way Git and its helpers, the engine, its worker and the build's processes end and the checkout is removed. If the server is killed outright, the engine still ends with its worker and the build's processes, but a running Git carries on until it finishes or stalls, and the checkout stays in the temporary directory. When the host lacks a prerequisite, a build fails or it is stopped, the previous computed inventory stays, marked stale, and the error names the repository and the Dockerfile, such as the line with an unsupported instruction. Turning the switch off, or leaving out every Dockerfile, removes the computed images from Findings and Inventory at the next refresh.

**CI stays authoritative on the local server.** A repository with a `bomscan-sboms.json` artifact is read from it and never computed, and an artifact that appears replaces a computed inventory at the next refresh. When the artifact list can't be read, or only expired artifacts are left, nothing is computed either.

**How it shows.** Findings names a computed image as `<service> (computed)` and says in the detail that bomscan rebuilt it and nothing attests it. Inventory says the images were computed and from which commit, shows each service's Dockerfile, commit, tags, tools and filesystem fingerprint, and lists the approach's limits.

**Limits and trust.**

- The build runs the repository's `RUN` commands on the bomscan host, as your user, with host networking. Turn the switch on only for repositories you trust, or run bomscan on an isolated machine. Registry credentials in the server's environment, such as `DOCKER_CONFIG`, reach the engine for private base images; the GitHub token does not.
- The engine supports a Dockerfile subset. `ADD`, `VOLUME`, `ONBUILD`, heredocs, `COPY --link` or `--chmod`, `RUN --network` and secret, SSH or tmpfs mounts fail with the offending line, and `CMD` and `ENTRYPOINT` must use JSON form.
- Mutable base tags, unlocked installs and package upgrades resolve when bomscan builds, so a computed inventory can differ from an image CI built from the same commit earlier.
- The engine cache keeps each finished `RUN` as a snapshot keyed on the state before it and the instruction's text, and never expires it. An unlocked install therefore resolves once, at the first build, and later builds with the same inputs reuse that result instead of picking up newer packages; remove the cache to resolve again.
- Build arguments, secrets and Git history beyond the commit and its tags are not part of the build, and they can change stamped versions. Targets other than the final stage can't be chosen yet.
- The filesystem fingerprint is not a registry digest, and nothing attests a computed SBOM.
- Builds need the memory and disk of the target's own build; Umami's needed about 10 GiB. The engine cache lives in `.data/engine-cache` (or `BOMSCAN_CACHE_DIR`) and keeps base layers, instruction snapshots and SBOMs without eviction. Its snapshots hold files owned by your subordinate IDs, so remove it as root of a user namespace with that mapping, for example `unshare --map-root-user --map-users=1:<start>:<count> --map-groups=1:<start>:<count> -- rm -rf .data/engine-cache` with the ranges from `/etc/subuid` and `/etc/subgid`.

After `bun install`, run `bun run build:engine` to build `engine/bin/bomscan-engine`. Set `BOMSCAN_ENGINE_PATH` to use another engine.

Syft is optional. Leave `.tools/syft` absent or set `BOMSCAN_SYFT_PATH` to an empty string to disable fallback in the server and `bun run inventory`. When running the engine directly, use `--syft=''` to prevent lookup on `PATH`. Keep the default `--cataloger auto` so unsupported ecosystems trigger an error. For Syft's additional metadata, including CPEs and licenses, install Syft and pass `--cataloger syft` to the engine.

`bun run tools:install` builds Syft from the upstream commit and verified lazy-license patch `tools/syft.json` pins into `.tools/syft` using the host's native Go (1.27.4 or newer, without custom Go toolchains or Nix) and writes `.tools/syft.provenance.json` binding its SHA-256 to the pinned inputs. Use `BOMSCAN_SYFT_PATH` to point to a different copy. Before running Syft, the server accepts either the official upstream release checksum at any path or the installer-controlled `.tools/syft` matched by `.tools/syft.provenance.json`.

### Without the native prerequisites: the unkernel runtime

On a host that fails the checks above, such as macOS, an arm64 machine or a kernel without unprivileged user namespaces, computed builds can run inside an [unkernel](https://github.com/pithings/unkernel) Linux guest instead. `auto` picks it there once the runner works, and `BOMSCAN_ENGINE_RUNTIME=unkernel` uses it even on a host that could build natively. unkernel is Linux compiled to WebAssembly. It runs aarch64 user space under emulation inside Node, so the guest brings its own kernel, namespaces and overlayfs. `engine-vm/` is a small package of its own that holds the pinned `unkernel` SDK. It is an executable with the engine's command line that runs each invocation in the guest. The host needs Node 24.11 or newer with JSPI, Git and `flock`, the arm64 engine, and the runner's own install:

```nu
bun run build:engine --platform linux/arm64
bun install --cwd engine-vm --frozen-lockfile
bun run start
```

The guest can also run without Syft. Set `BOMSCAN_VM_SYFT` to an empty string to disable an installed copy. For fallback, `bun run tools:install --platform linux/arm64` cross-builds the patched Syft into `.tools/linux-arm64/syft` and accepts it only by the SHA-256 `tools/syft.json` pins for exactly that Go version (or the official arm64 release with `--from`). `build:engine --platform linux/arm64` writes `engine/bin/linux-arm64/bomscan-engine` and, beside it, `bomscan-engine.json` with its SHA-256 and version, which the runner checks the binary against. Neither touches the native tools. In the unkernel runtime, Settings checks the runner, Node, Git and `flock` instead of the host kernel, namespaces and Syft. `BOMSCAN_ENGINE_VM_PATH` points at another runner. Remote OCI imports keep using the native engine.

The runner boots the Debian 13 image `engine-vm/pins.json` pins, after checking it and the SDK's kernel against their SHA-256. The first run creates a setup image at `.data/engine-vm/setup.img` (`BOMSCAN_VM_DIR` moves the directory) from the SDK's 4 GiB template, installs the guest's packages and subordinate IDs, and installs the verified arm64 engine and optional Syft binary. Later runs reuse that setup. One runner at a time uses the setup image; another waits until it is released. Each build gets a new sparse scratch disk for the engine cache and its outputs, and the runner deletes it afterwards. The host keeps only the setup image and the Git mirrors in `BOMSCAN_CACHE_DIR`: in the guest, base layers, snapshots, catalog results and the opt-in Go proxy cache last for one invocation. The configured Go proxy upstream still applies.

A computed SBOM from the guest is built for `linux/arm64`. Its approach is `bomscan-engine unkernel build`, and its provenance records the SDK's version, the kernel's and Debian image's SHA-256, the guest engine's SHA-256 and the digest of Syft if available. Inventory shows the platform and the guest. A change to any of them computes the inventory again at the next refresh.

Limits of the guest:

- It emulates aarch64, so compile-heavy builds are about 27 times slower. Mailpit v1.34.0 took 27 min 45 s on 4 CPUs against 61 s natively. `BOMSCAN_BUILD_TIMEOUT_MINUTES` still limits each run.
- Every build starts from an empty cache, so each new commit downloads its base images and dependencies again.
- Memory is at most 4 GiB, because the published kernel is wasm32. `BOMSCAN_VM_MEMORY_MIB` defaults to 3584, and more than 4096 is refused with the SDK's explanation. `BOMSCAN_VM_CPUS` defaults to 4, and `BOMSCAN_VM_SCRATCH_GIB` sets the scratch disk's capacity (32 by default, allocated only as the build writes).
- `RUN` reaches the network through the host's sockets, as a native build does. Of the host's environment only `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` (either case) reach the guest, verbatim, so a proxy must be reachable from the guest; `127.0.0.1` there is the guest itself. Registry credentials, `DOCKER_CONFIG` and credential files that exist only on the host do not reach it, so private base images fail to pull.

The engine also runs from the command line, and it can catalog a published image, which needs no namespaces:

```nu
bun run inventory build --file Dockerfile --target production --output out/api ../source
bun run inventory fetch --image ghcr.io/owner/image@sha256:... --output out/published
```

Each run writes `sbom.cdx.json` and `receipt.json` into an output directory that must not exist yet. `BOMSCAN_CACHE_DIR` keeps snapshots and SBOMs between runs.

## Lockfiles

The lockfile collector reads every lockfile on the default branch of each selected repository and stores all of its packages, transitive ones included, with repository, path and commit. bomscan doesn't parse lockfiles itself. It runs the pinned osv-scanner offline on each file, the same release that matches image SBOMs, so lockfiles and image SBOMs go through the same extractors. Each refresh runs the collector together with the image SBOMs, as [Refresh and matching](#refresh-and-matching) describes.

- **osv-scanner.** `server/osv-scanner.ts` holds the one pin: version 2.7.1 and the checksums of its linux/amd64 and linux/arm64 release binaries. On first use bomscan downloads the binary for the host's architecture to `.data/tools/`, checks its checksum and the version it reports, and later runs reuse it. A cached file with another checksum is downloaded again before anything runs it. On other platforms, or to take it from Nix, point `BOMSCAN_OSV_SCANNER` at an osv-scanner 2.7.1 binary; bomscan checks its version before use. Updating means changing the version and both checksums there.

  ```nu
  $env.BOMSCAN_OSV_SCANNER = $"(nix build --no-link --print-out-paths nixpkgs#osv-scanner | str trim)/bin/osv-scanner"
  ```

- **Formats.** The lockfiles osv-scanner 2.7.1 extracts without network access: `bun.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `gems.locked`, `composer.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, `gradle.lockfile`, `buildscript-gradle.lockfile`, `gradle/verification-metadata.xml`, `packages.lock.json`, `pubspec.lock`, `mix.lock`, `conan.lock`, `cabal.project.freeze`, `stack.yaml.lock` and `renv.lock`. For Go the module graph is `go.mod`; `go.sum` holds only checksums and the scanner doesn't read it. Manifests the scanner also reads, such as `pom.xml` or `requirements.txt`, don't record installed versions and are left out. `bun.lockb` and `deno.lock` are reported as unsupported.
- **Dependency types.** For `bun.lock`, bomscan follows the dependency graph of each workspace. The scanner reports development dependencies from `package-lock.json` and `npm-shrinkwrap.json`. For `pnpm-lock.yaml` v6 and v9, bomscan follows each workspace's dependencies and optional dependencies through `packages` (v6) or `snapshots` (v9). Packages reachable only through dev dependencies count as dev. Other lockfiles and packages no importer reaches count as runtime.
- **Peer dependencies.** bomscan matches peer declarations to installed versions in Bun, npm v2/v3 lockfiles and pnpm v6/v9 lockfiles. It also reads the `package.json` of each pnpm workspace with resolved packages, since pnpm can list peers as regular dependencies. A peer can also be a runtime or dev dependency. An uninstalled peer has no version to check.
- **Identity.** Each package keeps the ecosystem, name and version the scanner reports, with its purl. A version that isn't a registry version, such as a `bun.lock` workspace, has no purl.
- **Changes.** GitHub's tree and blob SHAs say what changed. A refresh without a new commit reads only the repository and its branch head. A new commit with the same tree moves every snapshot to it without reading the tree, and bomscan downloads only new lockfile and manifest blobs. Contents are stored once per blob.
- **Problems.** An unsupported or unreadable lockfile is reported with its path and keeps the snapshot read before it. A failed GitHub read or a scanner that can't start keeps everything stored for that repository. The outcome of each repository's last collection is stored, so it survives a restart. Findings lists every repository whose lockfiles weren't all read under "Lockfiles not read", with each path and reason, a truncated tree listing, or why the collection failed, including a repository whose first collection failed and that has nothing stored. Inventory counts only lockfiles whose current content was read and lists the rest the same way. What wasn't read is unknown, not free of findings.
- **Scanned builds.** For the commit a CI build scanned, bomscan keeps that commit's lockfiles too, reusing stored contents. When GitHub can't show the commit or a lockfile in it can't be read, that lockfile counts as unknown for comparison, not as empty.
- **Beside a `bun.lock`.** The `package.json` of every workspace, `bunfig.toml` and the files under `patches/` are kept for remediation.

The tests replay real responses from public repositories in `server/fixtures/github/lockfiles.json` and run the real scanner. `bun scripts/record-lockfiles.ts <credentials directory>` records them again from the same commits and branch heads; re-recording moves the branch heads, so the expected package counts in the test need recounting.

## Refresh and matching

In **Findings**, **Refresh all** checks every repository selected in Settings and rechecks stored imports against OSV. Expand the line below the heading to see what the refresh includes. Filters only change the results you see.

Use the refresh button next to a repository or import to check just that entry. On narrow screens, open **Filters** to find the list. Refreshing an import checks the stored SBOM against current advisories without fetching it again.

A repository refresh has three steps.

1. **Collect.** For each repository the lockfile collector reads the default branch, the image reader reads the newest artifact or [computes the image SBOMs](#computed-image-sboms), and the lockfiles at the commit those images were built from are kept. Only metadata is read when nothing changed: repository and branch head, the artifact list and the build position. A tree, file or artifact body is downloaded only when its SHA or artifact ID is new.
2. **Match.** Every repository with a stored inventory goes through one osv-scanner run, `scan source --format=json --all-packages`, with each lockfile at its repository path and each image SBOM as a `--lockfile`. Stored CycloneDX SBOMs pass through the same OSV-Scanner normalization as `actions/image-sbom/osv-sbom.jq` (Debian source package/version and major release, and Go `stdlib` without its `go` version prefix) before matching, so computed SBOMs and CI-published SBOMs give the scanner identical inputs. This step needs api.osv.dev but no GitHub request, so it runs on every refresh and picks up advisories published since without a new commit or CI run.
3. **Plan.** Every stored `bun.lock` gets Bun's remediation plan, described under [Remediation](#remediation). Like matching, it reads npm's endpoints but nothing from GitHub, and runs on every refresh.

The API accepts an empty object for a full refresh or a single `repository` value for one target. Prefix imported target names with `import:`.

```nu
http post --content-type application/json http://127.0.0.1:3000/api/refresh {}
http post --content-type application/json http://127.0.0.1:3000/api/refresh {repository: 'unjs/ofetch'}
http get http://127.0.0.1:3000/api/refresh
```

Run one refresh at a time. A request for a different target while a refresh is running returns HTTP 409. `GET` returns the active refresh and the last report, including the repository name for a single target. The server schedules a full refresh every 6 hours by default. Set `BOMSCAN_REFRESH_HOURS` to change the interval or use `0` to turn the schedule off.

- **Findings.** bomscan records one finding per advisory group and package version. It takes the severity from the group's `max_severity` or the reviewed rating if that field is missing. It lists fixed versions and skips Debian advisories marked unimportant. Each finding keeps its purl and every lockfile and image that has the package, and its dependency types in each lockfile.
- **Failures.** A scanner that is missing, can't be provided or fails leaves the findings of the last successful match in place and records the error for that repository. A repository whose collection fails gets the problem in the refresh report, and the refresh goes on with the others and still matches what is stored of it.
- **CI ignores.** The workflows under `.github/workflows/` are read with the tree, like the lockfiles. Each `bun audit --ignore GHSA-…` and the comment that explains it marks the findings in a `bun.lock` with that advisory, and an ignore that matches no finding is reported so it can go.

The matching tests run the real scanner against advisories recorded from api.osv.dev in `server/fixtures/osv/advisories.json`, which osv-scanner reads as its offline databases. `bun scripts/record-advisories.ts` records them again for the inventories the tests store, and checks that matching offline gives the same output as online. Offline, osv-scanner's local matcher also matches packages whose ecosystem names no release, such as BellSoft's `Alpine`, where api.osv.dev doesn't; the recording lists those differences. `bun scripts/record-refresh.ts <credentials directory>` records the combined refresh of two public repositories with `bun audit --ignore` in their workflows.

## Inventory

The Inventory tab compares, per repository and image service, what the image ships with what the lockfile declares for that service, and finds a package across all selected repositories. `GET /api/inventory` answers the comparison and `GET /api/inventory/search?q=` the search.

- **Service and workspace.** Each image service is compared with the lockfile workspace that builds it. bomscan proposes one by name: a `bun.lock` workspace whose directory or package name equals the service, or a lockfile whose directory does (the repository's name for the root), ignoring case, a package scope and everything but letters and digits. Settings shows the proposal for each service and lets you choose another workspace or every lockfile. A service without a mapping is compared with every lockfile of its repository, and the Inventory says so. Workspaces narrow the comparison only for `bun.lock`, the one lockfile whose packages bomscan knows per workspace.
- **Which lockfile.** The comparison reads the lockfile at the commit the images were built from. When that one is unknown, it reads the branch head's and says why.
- **Shipped but not declared.** Packages in the image that the lockfile doesn't name, grouped by what the SBOM says about their origin: OS packages by their purl or syft's package database catalogers; Go binary modules by syft's Go binary cataloger; the base image's runtime and tooling, which is what syft's binary classifier finds and packages under the runtime's own `node_modules/npm`, `node_modules/corepack`, `/opt/yarn-*` or pip, setuptools and wheel; bundled packages found inside another package, inside an archive or in an SBOM the image carries; and unknown for the rest. The repository's own packages (its workspaces, its Go module, git dependencies) are counted, not listed.
- **Declared at runtime but not observed.** Packages the workspace needs at runtime with no match in the image, as a count with the list behind a toggle. Bundled code can lack recoverable package identities, so this list is not proof that code was left out. A repository whose images were never read has no services at all, which is different from an empty image; a stale inventory is marked with the error of the last read.
- **Version drift.** The image against the lockfile at the built commit, and the built commit against the branch head. Without the built commit's lockfile both are unknown, never empty. A difference alone doesn't prove a build defect or a fix; each version shows the advisories bomscan's match found for it.
- **Identity.** Image components are compared by their purl, mapped to the ecosystem names osv-scanner gives lockfile packages. Go versions lose their `v`, PyPI names are normalized, and names compare without case. The base image's runtime and tooling count for neither the declared-only list nor drift.

### Package search

A query is a package name, optionally followed by `@` or a space and a version or a range: `destr`, `destr@2.0.5`, `@scope/name@^1.2` or `ufo >=1.6 <1.7`. It returns every lockfile on the default branches and every image that has the package, with its versions and their advisories.

- An exact version works for every ecosystem; Go's `v1.2.3` and `1.2.3` are the same.
- Ranges work for npm, Go and crates.io, whose versions follow SemVer. A range is comparators joined by spaces or commas, all of which must hold, and sets joined by `||`, any of which may hold. A comparator is a version with `<`, `<=`, `>`, `>=`, `=`, `^` or `~`, or `*`. `^1.2.3` means `>=1.2.3 <2.0.0` and `^0.2.3` means `>=0.2.3 <0.3.0`; `~1.2.3` means `>=1.2.3 <1.3.0`. Missing parts count as 0. Prereleases order before their release and match like any other version, unlike npm.
- Anything else, such as hyphen ranges, `x` placeholders, Ruby's `~>` or Maven's `[1.0,2.0)`, fails with `RangeSyntaxError`. A range for a package stored only in other ecosystems, such as Debian or Alpine, fails with `UnsupportedRange` instead of finding nothing; when some matches are in SemVer ecosystems, the others are listed as left out. The API answers both with status 400 and the name in `code`.

The tests compare recorded public images with their source lockfiles: `server/fixtures/inventory/` holds the `bomscan-sboms.json` the action wrote for miniflux 2.3.5 and verdaccio 6.11.2 and the lockfiles of their built commits, as `bash scripts/record-inventory.sh` records them. Each set is checked against expectations worked out from those files without bomscan's code, and the search against a direct SQL query over the stored inventories.

## In the browser

Choose **Open in browser** on a phone or desktop. The landing page simulates a scan. The **Findings** dashboard checks live OSV data and saves results in this browser. You can reopen **Findings**, **Inventory** and **Settings** without starting Linux.

- In **Settings → Repositories**, add a public GitHub repository. In **Findings**, choose **Scan** beside its name. Bomscan reads the default branch and creates a CycloneDX SBOM from npm lockfiles (v2 and v3), pnpm lockfiles (v6 and v9), `bun.lock` and requirements in `go.mod`, including nested files. Open **Scan details** to check coverage and download the SBOM.
- In **Settings → Images and SBOMs**, open CycloneDX, SPDX 2 or Bomscan SBOM JSON up to 32 MiB. To try it without a file, choose **Scan CoreDNS example**.
- To check what shipped in an image, choose an uncompressed Docker save or OCI `.tar` archive containing a single Linux image. Only this scan loads the Go cataloger in a WebAssembly worker. It checks layer digests and reads slices of the selected file. It supports up to 256 layers and 2 GiB of expanded data. A phone may run out of memory with smaller images.

Files stay on the device. Bomscan sends package names, ecosystems and versions to OSV. Public scans use GitHub's API to read the Git tree and supported lockfiles. Bomscan also reads up to 60 pnpm workspace manifests to label peer dependencies, or six if GitHub doesn't report the remaining quota. It reserves requests for lockfiles and limits all files together to 16 MiB. If a manifest is skipped, **Scan details** explains which peer labels may be missing. For a higher API limit, enter a personal access token in **Settings → GitHub access**. Direct scans keep it in memory until you reload or close the tab.

### Choose a scan mode

Findings, Inventory and Settings show the current scan mode. On a supported device, select **Scan mode** in Findings or Settings to change it. Opening the chooser leaves your current mode running.

| Mode             | What you can scan                                                                    | How it connects                                                                           |
| ---------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| Direct (default) | Public GitHub lockfiles, SBOM files and, on supported browsers, local image archives | The tab contacts GitHub and OSV directly. Only an archive scan starts the Wasm cataloger. |
| Tailscale        | Dockerfiles, registry images, repositories and published artifacts                   | Linux runs in the tab and sends internet traffic through an approved Tailscale exit node. |
| Bomscan relay    | The same Linux scans through a restricted set of destinations                        | A trusted computer runs the Wisp relay. Its allowlist controls which downloads work.      |

Both Linux modes use the same Debian guest, disk, credentials and build cache. Starting Linux adds your public repository names to its selection. Save any edits first because the first start may reload the page. Select **Scan mode → Switch to Direct** to shut down Linux and return to your direct scan history. To change the Linux connection, switch to Direct first.

#### Tailscale

1. Have an administrator [set up an exit node](https://tailscale.com/docs/features/exit-nodes) and allow your device to use it. The browser needs no local relay program or Tailscale installation.
2. Select **Scan mode → Tailscale → Connect to Tailscale**. Select **Sign in to Tailscale** and authorize the temporary `bomscan` device. If device approval is enabled, wait for an administrator to approve it.
3. Return to the tab, choose an online exit node and select **Use exit node**. The Linux engine waits for the selected route before installing tools or starting scans. You can see the chosen device under **Scan mode**.

The [unkernel browser client](https://github.com/pithings/unkernel/blob/8c60aa6/README.md#join-a-tailnet) uses WireGuard over Tailscale's DERP relays. It routes the guest's internet IPv4 traffic and DNS through the selected node. If the node disconnects, those requests fail until it reconnects. Bomscan never switches to a Wisp server on its own.

Bomscan requests an ephemeral device and keeps the node identity in memory for this session. The guest can reach tailnet devices allowed by [your access policy](https://tailscale.com/docs/reference/syntax/policy). Restrict it to the destinations you intend to expose to builds. Only run Dockerfiles you trust.

#### Bomscan relay

On a supported desktop browser, select **Scan mode → Bomscan relay**. Download the relay, run the command shown for this site with Bun and leave it running. Select **Test relay** to check the WebSocket connection, then **Start Linux engine**. On a phone, use a trusted computer running the relay and enter its secure WebSocket address. The [relay allowlist](#the-proxy) applies only to this mode.

### Build and run it locally

Install both packages from the repository root. The build uses Bun for the dashboard and Go for the Linux binaries and WebAssembly cataloger.

```nu
bun install --frozen-lockfile
bun install --cwd browser --frozen-lockfile
bun run --cwd browser check
bun run --cwd browser build
```

`browser/dist/` then holds a static site:

- `index.html`, `landing.css` and `landing.js` show the scan simulation, benchmarks and install commands. The comparison charts use the [catalog timings](validation/public/catalog-comparison.json) and the [Mailpit](validation/public/mailpit.json) and [Umami](validation/public/umami.json) cold runs. All timings come from native Linux.
- `demo.html` and `assets/` serve the Vue dashboard. Older `scan.html` links redirect to Findings. Only an image archive needs `archive.js`, `wasm_exec.js` and `catalog.wasm`.
- `loader.js` and `sw.js` start the optional Linux engine. Download `bomscan-proxy.js` to run the network relay on your computer.
- `unkernel.wasm` and `distros/<image>.erofs`: the kernel and the Debian image `engine-vm/pins.json` pins. The build checks the SDK's kernel and the release's `distros.json` entry and image against those SHA-256 values and fails on a mismatch. It keeps a checked download in `browser/.cache/`.
- `app/linux-amd64/` and `app/linux-arm64/` each contain the prebuilt dashboard archive with its matching engine and a `SHA256SUMS` file. The browser guest uses the ARM64 dashboard archive. Its version covers every bundled file. To verify a download, save the checksum for the same architecture alongside it and run `sha256sum --check SHA256SUMS`. For the standalone binary, [install the CLI from a release](#install-the-cli).
- `licenses/`: the notices for the kernel bundle, the Debian image and the adapted relay, with their source references, and unkernel's own third-party notices.

Serve the static site with the first command. For the optional network relay, run the second in another terminal.

```nu
bun run --cwd browser serve
bun run --cwd browser proxy
```

Open `http://localhost:8790/demo.html#findings` for the dashboard or `http://localhost:8790/` for the landing page. To serve the built demo with Docker on Linux, replace the serve command with this one from the repository root.

```nu
docker run --rm --network host -v ./browser:/site:ro oven/bun:1.4.5 bun /site/scripts/serve.ts
```

`serve` answers like a static host such as GitHub Pages: no isolation headers, single byte ranges with `206` and `Content-Range`, a stable `ETag`, and `If-None-Match` and `If-Range`. `--port` moves it; the proxy's `--origin` must then name the new origin.

### Scan a container image

Start the Linux engine and open **Settings → Repositories → Container images**. Choose **Docker Hub** or **GHCR**, enter an image with a tag or digest and select **Scan image**. Pasting a full reference selects its registry. Bomscan resolves the image for `linux/amd64`, checks for a published SBOM and catalogs the layers if none is available. It does not run the image or need a GitHub connection.

The example menu lists these images from the publishers' releases, deployment manifests and charts.

| Upstream                                                                                                                                       | Component            | Release image                                       |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------- |
| [CoreDNS](https://hub.docker.com/r/coredns/coredns)                                                                                            | DNS server           | `docker.io/coredns/coredns:1.15.0`                  |
| [Rancher Local Path Provisioner](https://github.com/rancher/local-path-provisioner/blob/v0.0.38/deploy/local-path-storage.yaml#L87)            | Provisioner          | `docker.io/rancher/local-path-provisioner:v0.0.38`  |
| [Kyverno](https://github.com/kyverno/kyverno/blob/v1.20.0/Makefile#L6-L23)                                                                     | Admission controller | `ghcr.io/kyverno/kyverno:v1.20.0`                   |
| [KEDA](https://github.com/kedacore/charts/blob/v2.21.1/keda/values.yaml#L21-L42)                                                               | Operator             | `ghcr.io/kedacore/keda:2.21.1`                      |
| [External Secrets](https://github.com/external-secrets/external-secrets/blob/helm-chart-2.15.0/deploy/charts/external-secrets/values.yaml#L43) | Operator             | `ghcr.io/external-secrets/external-secrets:v2.15.0` |

**Inventory** shows the resolved image and digest. **Findings** checks the saved snapshot against OSV. Choose **Rescan image** to resolve the tag again. **Add repo** selects the source separately for lockfile checks. To scan several images together, open **Settings → Images and SBOMs**, enter a target name and paste the publisher's tags or digests, one per line. Enable **Scan image layers if no published SBOM is available** for unsigned images.

### Scan Dockerfiles from a GitHub repository

Start the Linux engine before configuring builds.

1. In **Settings → Repositories**, add a public repository or select one through your GitHub connection. In **Findings**, choose **Scan** beside its name to discover Dockerfiles before choosing which to run. For a public repository, you can skip this first scan if you want to run all Dockerfiles with the repository root as the build context.
2. In **Settings → Computed SBOMs**, turn on **Scan Dockerfiles in this browser** for a repository you trust. Choose the Dockerfiles and build contexts, then save. Leave out test fixtures and base images that you don't ship.
3. In Findings, choose **Scan** or the refresh button beside the repository. Keep the tab open. The browser checks out the default branch and runs the selected Dockerfiles in the Linux arm64 guest, one at a time. It downloads base images and dependencies. You don't need Docker or a published application image.
4. Open Inventory for components and Findings for advisory matches. A successful scan replaces the repository's published inventory in this browser. A failure keeps the last inventory and marks it stale. To switch back, turn off the setting and refresh.

Only enable builds for trusted repositories. Their `RUN` instructions execute with access to the guest's network. In Bomscan relay mode, builds that need a host outside the proxy's allowlist fail. The browser omits Syft, so a scan that needs Syft reports an error.

### How the Linux engine starts

1. The dashboard checks browser features before offering Linux modes. Selecting **Connect to Tailscale** or starting Linux with a reachable relay loads the guest code and runs the SDK's `checkSupport()`.
2. It registers `sw.js` under the site's project directory. The worker adds cross-origin isolation headers to `demo.html`. If needed, the tab reloads once to apply those headers and resumes startup.
3. It takes a Web Lock for the disk. If another tab has the engine open, close it before retrying.
4. It boots the kernel in a dedicated worker, reads the Debian image by range requests and attaches two disks in the origin private file system (OPFS). The loader checks both disks before starting the server. If storage fails during a session, the page warns that changes might be lost.
5. On first boot the guest installs Git, `uidmap` and `e2fsprogs` in parallel with Bun and the app. The loader verifies the bundle against its build checksum. The guest verifies Bun against `browser/pins.json`, unpacks the app and runs `bun install --frozen-lockfile --production`. An app update replaces only `~/bomscan/app`. The guest keeps Bun in `~/.local/bin` and stores the database and scanner in `~/bomscan/data`. Subsequent starts reuse the tools and mount the build cache.
6. It starts `bun server/index.ts --production` with `BOMSCAN_BROWSER_BUILD=1` inside the guest. The dashboard sends API requests directly to `http://localhost:3000/api/` inside the guest with `vm.fetch()`. The page's cookies and authorization headers stay outside the guest. If the server exits, the dashboard switches back to direct scans.

The guest reports the browser build through `/api/status`. In **Settings → GitHub access**, a new connection defaults to a personal access token. You can also enter a GitHub App ID and private key. Only the local server offers GitHub App callback settings.

### The proxy

In Bomscan relay mode, the Linux guest reaches the internet through a [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) proxy that runs on your machine. TLS ends inside the guest: the proxy sees the host names, ports and encrypted bytes of each connection, and GitHub and OSV see the guest's requests as they would see the server's. `browser/proxy/` implements Wisp v1 on Bun's WebSocket server and TCP sockets, with no other dependency:

```nu
bun install --cwd browser --frozen-lockfile
bun run --cwd browser proxy
```

It listens on `ws://127.0.0.1:8791/` only, which the loader uses by default. `--port` picks another port, and each `--origin` adds a page origin that may use the proxy, replacing the defaults `http://localhost:8790` (the local loader) and `https://symmetrical-barnacle-mk2prwp.pages.github.io` (the private Pages test site). The proxy compares the WebSocket's `Origin` exactly and refuses a missing or foreign one at the handshake, so other sites' pages can't use it. A program on your machine can still send any `Origin`; listening on loopback is what keeps it local.

The proxy allows HTTPS on port 443 for the hosts below. It also allows HTTP on port 80 for signed Debian package indexes and packages from `deb.debian.org`.

| Host                                                                   | Used for                                                   |
| ---------------------------------------------------------------------- | ---------------------------------------------------------- |
| `api.github.com`                                                       | The GitHub API, including Actions artifacts and lockfiles  |
| `github.com`                                                           | Git checkouts and release downloads of Bun and osv-scanner |
| `release-assets.githubusercontent.com`                                 | Where those release downloads redirect                     |
| `productionresultssa<N>.blob.core.windows.net`                         | Where Actions artifact downloads redirect                  |
| `registry.npmjs.org`                                                   | bomscan's production dependencies and `bun audit`          |
| `api.osv.dev`                                                          | Matching against OSV                                       |
| `ghcr.io`, `pkg-containers.githubusercontent.com`                      | GitHub Container Registry tokens, manifests and layers     |
| `auth.docker.io`, `index.docker.io`, `registry-1.docker.io`            | Docker Hub login, manifests and layers                     |
| `production.cloudfront.docker.com`, `production.cloudflare.docker.com` | Docker Hub layer downloads                                 |
| `mirror.gcr.io`                                                        | Docker Hub mirror                                          |
| `deb.debian.org`                                                       | Debian packages                                            |
| `biceptypes.azurecr.io`, `wus3managed232.blob.core.windows.net`        | Radius Bicep type manifests and layers                     |
| `get.helm.sh`, `get.pulumi.com`                                        | Helm and Pulumi release downloads                          |

Everything else, including UDP, is refused. `browser/proxy/allowlist.ts` holds the list. The proxy logs every destination it allows or refuses and the bytes each connection carried.

Desktop setup suggests `ws://127.0.0.1:8791/`. Allow local network access if the browser asks. To use a trusted remote relay, enter its secure `wss://` address. A `?wisp=` link prefills the address. It only connects when you choose **Test relay** or **Start Linux engine**.

### GitHub Pages

`.github/workflows/browser-pages.yml` builds the site on relevant pull requests and deploys `browser/dist` from `main`. On a public site anyone can open `demo.html#findings`. Private Pages sites require GitHub access. A static deployment needs no shared relay for public lockfiles, SBOMs or image archives.

### Linux engine requirements and limits

The Linux guest needs a secure context, WebAssembly JSPI, service workers, Web Locks, persistent browser storage and WebSockets. On unsupported devices, **Settings → Computed SBOMs** lists what is missing. Public lockfile and SBOM scans still work. Image archives require WebAssembly and a worker.

- **Credentials stay in the browser profile.** The guest's disk, with bomscan's database, its encrypted settings and `settings.key`, lives in the origin private file system of the page's origin. Any code served from that origin can read it, so serve the build only from an origin that hosts nothing but trusted bomscan code. Clearing the site's data removes everything.
- **The server runs only while the tab is open.** Scheduled refreshes run only while it is open.
- **One tab at a time** can use the data.
- GitHub device sign-in works for public repositories when configured. For private access, use a token or a GitHub App ID and private key. The installation picker requires a callback to the local server. In Bomscan relay mode, `bun audit` can reach only the npm registry.
- The browser runs the arm64 engine inside the Linux guest. The proxy forwards traffic. It never runs the engine or stores scan results. Use the file picker in **Settings → Images and SBOMs** to upload JSON files from your device.
- **Storage.** The 4 GiB data disk holds Debian's changes, Bun, bomscan and its database. A separate sparse 32 GiB disk at `/scratch` holds the build cache and checkouts. It grows as the guest writes data. Both disks count toward the site's storage quota. Use a regular browser window for large builds. In a private window, a build can hit the browser's storage limit even when the guest reports free space. Reopening the app clears interrupted builds' temporary files and retains completed layers.
- **Resources.** Desktop guests use up to four CPUs and 3.5 GiB of RAM. Phones use the SDK's smaller memory budget. Large compilations can run out of memory. A scan on arm64 can include different packages from a CI image built for amd64.

## Check

```nu
bun install --cwd engine-vm --frozen-lockfile
bun run check
```

`check` runs the format check, oxlint and ESLint, `vue-tsc` and the Vitest suite. oxlint type-checks `engine-vm/` too, so it needs that package's own install first. `bun run fmt` formats the repository. The same steps run in CI on every pull request.

`check` and `build` need neither Go nor Syft. The engine has its own checks, on a host that meets the build requirements in [Computed image SBOMs](#computed-image-sboms):

```nu
bun run tools:install
bun run build:engine
with-env { BOMSCAN_E2E_SYFT: ($env.PWD | path join .tools syft) } { bun run check:engine }
with-env { BOMSCAN_E2E: "1" } { bun run test server/engine.test.ts server/computed-sboms.test.ts }
with-env { BOMSCAN_E2E_PUBLIC: "1" } { bun run test server/computed-public.test.ts }
```

`check:engine` runs `go vet` for Linux and the Go tests with cgo disabled. The tests need Linux, so on another host it runs only `go vet` and says so. Its native build tests skip unless `BOMSCAN_E2E_SYFT` names the pinned Syft, and a skipped test verifies nothing. `BOMSCAN_E2E=1` runs the engine adapter and a whole computed refresh against the real engine without requiring Syft. A local repository with a tagged commit is checked out, built, stored, matched, reused at the same commit, and kept stale when a second Dockerfile fails; a `RUN` that never returns is stopped at its time limit and on cancellation, leaving no engine process and no checkout behind. `BOMSCAN_E2E_PUBLIC=1` computes the decision record's public fixtures, Umami v3.5.0 and Mailpit v1.34.0, through bomscan's path and checks that the stored package identities, versions and Syft locations equal the engine's own build of the release tag; each fixture builds twice, and Umami takes about ten minutes and 10 GiB. The `Engine` CI workflow runs on GitHub's `ubuntu-26.04` runner on pull requests and pushes to `main` touching the engine, tooling, server, shared or script code: it enables unprivileged user namespaces on the ephemeral runner, installs Syft with native Go via `bun run tools:install`, builds the engine, runs `BOMSCAN_E2E_SYFT="$PWD/.tools/syft" bun run check:engine`, and runs `BOMSCAN_E2E=1 bun run test server/engine.test.ts server/computed-sboms.test.ts server/import-targets.test.ts`. `BOMSCAN_E2E_PUBLIC=1` stays manual because Umami requires about 10 GiB of memory. The other computed-SBOM tests read `server/fixtures/computed/brace-expansion.json`, the real engine's output for that local repository, which `bun scripts/record-computed.ts` records again.

The browser build has its own check, `bun run --cwd browser check`, after its install: the format check, oxlint with the shared rules, `tsc` for the loader, proxy and scripts and for the service worker, and its tests with `bun test`. The tests run the proxy against the pinned SDK's own Wisp client, through a local echo server and through TLS to api.osv.dev, and check the relay's rules for what reaches the guest. The root lint and Vitest leave `browser/` out, so the root check needs no browser install.

The unkernel runner in `engine-vm/` has its own check, `bun run --cwd engine-vm check`, which typechecks it against the pinned SDK; the Vitest suite covers how it maps each invocation to the guest. Booting the guest, building in it and stopping it are checked by hand, as [docs/engine.md](docs/engine.md#unkernel-runtime) describes.

## Code standards

Lint, format, commit message and TypeScript settings come from [`@visorian/code-standards`](https://www.npmjs.com/package/@visorian/code-standards), set up as its README describes for a Vue project without Nuxt:

- `oxlint.config.ts` and `eslint.config.mjs`: oxlint type-checks and lints every TypeScript file and the script blocks of Vue files; ESLint covers the Vue templates. Warnings fail the run. oxlint also holds the import boundary: `src/` imports `server/` only for types, `shared/` imports no runtime of either and nothing from Node, Bun, Turso or Vite, and server code doesn't import `src/`.
- `oxfmt.config.ts`: formatting.
- `tsconfig.json` extends the shared strict set. Every source, test and config file belongs to it.
- `commitlint.config.ts`: [conventional commits](https://www.conventionalcommits.org/) with one of the scopes `client`, `server`, `engine`, `action`, `deps`, `ci`, `docs` or `config`.
- `lefthook.yml` extends the shared hooks: format and lint staged files before a commit, check the commit message, and type-check the Vue files before a push.
- `.github/workflows/ci.yml` checks formatting, lint, types and tests.

## Dependency updates

Updates use the preset and workflow in `Visorian/public-workflows`.

- `renovate.json` extends the shared Renovate preset. Renovate proposes updates weekly once a release is 7 days old, and keeps Bun on the release nixpkgs-unstable ships.
- `bunfig.toml` holds `bun install` to releases at least 7 days old as well, except `@visorian/code-standards`.
- `.github/workflows/security-fixes.yml` runs `bun audit fix` twice a day and on every lockfile change on `main`, and keeps one pull request with the fixes.

## Findings

The Findings tab shows every stored finding of the selected repositories in one table, one row per advisory group and package version in a repository. `GET /api/findings` answers it from the database alone.

- **Order.** Findings an image of the scanned build ships come first, then those a lockfile declares for runtime, then those only development needs, each by severity. A runtime finding the image inventory doesn't list says why that proves little: with no artifact or a failed last read, whether an image ships it is unknown; with a read one, components without an OSV identity can't match, and bundles can lose package names and versions. Bomscan can identify dependencies from versioned Bun module boundaries and shipped JavaScript source maps in Dockerfile builds, registry images and local image archives.
- **Since the build.** For a finding in an image, bomscan compares the lockfiles of the scanned build with the default branch's: the branch dropped the version when every lockfile of the build that installed it is readable on the branch and no longer does. The row names the versions installed now, which may carry advisories of their own. An OS package, a package no lockfile of the build installs, a build lockfile that couldn't be read or a branch lockfile whose newest content couldn't be read stay unknown. The scanned build's commit, its distance behind the branch and a newer build not scanned yet come from the image artifact.
- **Filters and counts.** A count strip by severity and repository sits above filters for repository, service, severity, ecosystem, dependency type and fix. **Dependency type** lists **Dependencies**, **Dev dependencies**, **Peer dependencies** and **Image packages**. A finding counts once in each type that applies and once in the total. Each filter counts what the other filters leave. Findings CI ignores with `bun audit --ignore` stay in the table, marked, and ignores that match no finding are listed below it.
- **Prompt.** Copy an investigation prompt for one finding or the filtered selection. It lists where each package version occurs, its advisories, the version that fixes it and what the branch already dropped.

The tests check the order, the branch states and the filters over the recorded findings of the matching tests. elysia gets `server/fixtures/artifacts/bomscan-sboms.json`, the node and hardened-base images, as its artifact, so one repository has image, runtime and dev findings, and its commit `2402d0c` as the scanned build, whose `bun.lock` installed versions the recorded head has since dropped. `bun scripts/record-older-build.ts <credentials directory>` records that build's commit, tree and changed lockfile.

## Remediation

Each finding shows one remediation state, and a command or snippet only where a supported fix exists. bomscan changes nothing on GitHub; it shows what to run.

| State                 | When                                                                                                                             | What the page offers                                                                                                                                                                               |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fixable               | Bun's plan moves the version to a fixed one inside every dependent's range                                                       | `bun audit fix`, run from the lockfile's directory                                                                                                                                                 |
| On security-fixes/bun | The repository calls the shared `bun-security-fixes.yml` workflow, and its `security-fixes/bun` branch already drops the version | The branch and its commit, next to the command                                                                                                                                                     |
| Blocked by a range    | A dependent's range, or a package.json range, keeps the fixed version out                                                        | The chain from the workspace manifest through each blocker, then `bun audit fix --latest` when raising a package.json range is enough, or an `overrides` snippet scoped to the blocking dependents |
| Fix published         | A non-bun lockfile, and OSV lists a version after the installed one as fixed                                                     | The ecosystem's update command, such as `npm audit fix`, `pnpm audit --fix && pnpm install`, `go get`, `cargo update --precise` or `bundle update --conservative`                                  |
| No fix published      | Neither npm's advisory data, for Bun's plan, nor OSV lists a fixed version                                                       | Nothing to run                                                                                                                                                                                     |
| Image package         | The image brings the package, not a lockfile, such as a Debian or Alpine package                                                 | The fixed version. The SBOMs bomscan reads name no base image, so it can't say which base image update ships it                                                                                    |
| Dropped on the branch | The default branch dropped the version since the scanned build                                                                   | The newer build that would ship it, that none exists yet, or that this is unknown                                                                                                                  |
| Unknown               | bomscan can't tell                                                                                                               | The reason                                                                                                                                                                                         |

- **Bun's plan.** For each `bun.lock`, bomscan writes the lockfile and the files the collector keeps beside it (every workspace `package.json`, `bunfig.toml`, `patches/`) into a temporary directory and runs `bun audit --json` and `bun audit fix --dry-run --json --ignore-scripts` there, with no source files and no `node_modules`. Nothing is installed. Bun 1.4.2 and newer report `fixes`, `blocked` with each blocker and its range, `unfixable`, and what they couldn't plan. A missing workspace manifest fails the plan with Bun's error.
- **Which Bun.** `BOMSCAN_BUN` if set, else the Bun running the server, which `packageManager` pins, else `bun` on the `PATH`. Older than 1.4.2 is refused. Each plan records the Bun version that made it. Bun runs without the server's environment, so a `bunfig.toml` can't read secrets from it; packages from a registry that needs a token come back unaudited, and their findings unknown.
- **Whose registry.** Bun honours the repository's `bunfig.toml` in the dry run, including the registry it names. bomscan then sends the package names and versions of that `bun.lock` to that registry, adding no credentials of its own, and Bun's plan rests on what it answers. A selected repository can point that request anywhere, internal hosts included, so select only repositories whose `bunfig.toml` you trust.
- **Why some findings have no command.** A command is offered only where something that is known to work exists. Bun plans from npm's advisory data, while the findings come from OSV. When npm's data doesn't list an advisory for the package, as for nuxt 4.6.4, where OSV keeps nuxt's 3.x range open and GitHub's advisory doesn't, Bun's plan says nothing about it, so the finding stays unknown rather than counted as fixed or unfixable. Packages Bun couldn't audit, couldn't fetch a manifest for, or would leave vulnerable stay unknown with Bun's reason. For other lockfiles, OSV's fixed versions name a target but don't show whether it fits every dependent's range or which dependent blocks it, so the state is "fix published" and the range stays unchecked. An image package needs a rebuild on a base that ships the fix; without the base image there is no command to give. Which fixed version comes after the installed one is decided with SemVer's order, where a prerelease comes before its release, and only for npm, Go and crates.io, whose versions follow SemVer. In other ecosystems, such as Alpine, Debian with its epochs and `~`, or PyPI with `rc`, bomscan doesn't order versions. OSV-Scanner reports only advisories that affect the installed version, though, so when every OSV range of the package in the finding's advisories runs from one introduced version to the same fix, that fix is the one, as for most Alpine and Debian packages. Otherwise, such as with a range that stays open, a finding with fixed versions is unknown, lists them and says why, and the "Fix order unknown" filter finds it. "No fix published" means OSV lists no fixed version, or only versions that come before the installed one.
- **security-fixes/bun.** bomscan finds calls of `bun-security-fixes.yml` in the workflows it already reads, and their `working-directory`. For those repositories a refresh reads the branch head, and its `bun.lock` only when the branch moved. The same check as **Since the build** decides whether the branch drops the version. That needs Contents read access only.

`server/remediation.test.ts` runs over recorded public inputs: lockfiles, satus, `Visorian/diagram-canvas-skill` (calls the shared workflow) and `UQBITZ/example-nuxt` (nuxt 4.6.4), with Bun 1.4.4's plans in `server/fixtures/bun/audits.json`. `bun scripts/record-refresh.ts <credentials directory> remediation` and `bun scripts/record-advisories.ts remediation` record the last two repositories, and `scripts/record-bun-audits.ts`, run with the Bun to record, records the plans.

## Structure

| Path                             | Responsibility                                                                         |
| -------------------------------- | -------------------------------------------------------------------------------------- |
| `server/index.ts`                | Server entry: database, Vite middleware in development, listening on loopback          |
| `server/http.ts`                 | Request handling: loopback check, JSON API, built client or Vite                       |
| `server/api.ts`                  | JSON API and its local Host and same-origin checks                                     |
| `server/database.ts`             | Turso database and schema migrations (`server/migrations.ts`)                          |
| `server/settings.ts`             | Saved settings, encrypted credentials and the access check before each save            |
| `server/github*.ts`              | GitHub REST client, App installation tokens, repository catalog, browser connection    |
| `server/repository-selection.ts` | Applies whole-owner and single-repository selections to the current catalog            |
| `server/repository-store.ts`     | Removes what is stored of repositories that left the selection                         |
| `server/lockfile-coverage.ts`    | The last lockfile collection's outcome and which lockfiles couldn't be read            |
| `server/image-artifacts.ts`      | Finds the newest `bomscan-sboms.json` artifact and reads it                            |
| `server/image-inventory.ts`      | Stores image inventories, refreshes them and reports stale or missing ones             |
| `server/scanned-build.ts`        | Where an artifact's build stands on the default branch                                 |
| `actions/image-sbom/`            | The composite action that publishes `bomscan-sboms.json` from CI                       |
| `actions/image-sbom/report/`     | The action's opt-in comparison with Dependabot alerts, its SARIF report and upload     |
| `server/lockfile-*.ts`           | Lockfile collector, its supported formats and the stored lockfile inventories          |
| `server/osv-scanner.ts`          | The pinned osv-scanner: download, checksum, offline extraction and matching            |
| `server/refresh.ts`              | The combined refresh, on request and on a schedule                                     |
| `server/findings.ts`             | Matching stored inventories, the finding store and CI's audit ignores                  |
| `server/findings-feed.ts`        | The Findings tab's data; its model and parser are in `shared/findings-model.ts`        |
| `server/branch-fixes.ts`         | Whether a branch dropped a version the scanned build installed                         |
| `server/remediation*.ts`         | Each finding's remediation state and the stored plans                                  |
| `server/bun-audit*.ts`           | Bun's `bun audit fix --dry-run` plan for each stored bun.lock                          |
| `server/security-fixes.ts`       | Calls of the shared bun security fixes workflow and its `security-fixes/bun` branch    |
| `server/audit-ignores.ts`        | The `bun audit --ignore` advisories of a repository's workflows                        |
| `server/osv-offline.ts`          | Writes recorded OSV advisories as osv-scanner's offline databases for tests            |
| `server/bun-lock.ts`             | The bun.lock dependency graph: runtime or dev per workspace, chains to a package       |
| `server/pnpm-lock.ts`            | The pnpm-lock.yaml importer graph: runtime or dev per package                          |
| `server/inventory*.ts`           | Inventory comparison, service mappings, package search and their API                   |
| `server/package-identity.ts`     | One package identity for lockfile packages and image purls                             |
| `server/engine.ts`               | Runs bomscan-engine for one inventory and checks its receipt and SBOM                  |
| `shared/`                        | Code the client runs too; it imports no runtime of the server, the client, Node or Bun |
| `shared/json.ts`                 | Reads JSON values as typed fields and says what it found when one doesn't fit          |
| `shared/*-model.ts`              | The API's findings, remediation, settings and computed-SBOM models and their parsers   |
| `shared/osv-findings.ts`         | Findings from osv-scanner's output: grouping, severity, fixed versions, filters        |
| `shared/fixed-versions.ts`       | The first version that fixes a finding, as remediation and the Findings tab name it    |
| `shared/version-range.ts`        | SemVer order and the ranges the package search supports                                |
| `engine/`                        | The Go engine: native Dockerfile builds, registry fetch and SBOM extraction            |
| `browser/`                       | The dashboard loader, Linux networking, Wisp proxy and browser build                   |
| `tools/`                         | Builds the engine and optional pinned Syft                                             |
| `src/App.vue`                    | Page shell with hash navigation between the tabs                                       |
| `src/components/`                | The Findings, Inventory and Settings pages and the section navigation                  |
| `src/utils/`                     | The Findings tab's order, filters, counts and investigation prompt                     |
| `src/styles/`                    | Global style layers: tokens, element defaults, controls, page shell                    |

## License

bomscan is licensed under the [Apache License, Version 2.0](LICENSE).

- `tools/syft-lazy-license.patch` changes [Syft](https://github.com/anchore/syft), which is licensed under Apache-2.0 as well.
- The fonts in `src/assets/fonts/` are licensed under the SIL Open Font License; each has its `-OFL.txt` beside it.
