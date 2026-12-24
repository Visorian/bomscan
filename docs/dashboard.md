# Dashboard and local server

The Bomscan dashboard runs locally with Bun or Docker, stores scan data in a local Turso database, and exposes Findings, Inventory, Package Search, Remediation, and Settings in the browser at `http://127.0.0.1:3000`.

## Start the prebuilt dashboard

The [Dashboard tab](https://visorian.github.io/bomscan/#bun) publishes prebuilt Linux archives containing the local server, built web interface, and matching `bomscan-engine` binary. The standalone `bomscan-engine` CLI has no web server.

In an empty directory on Linux x64, download and verify the archive (for ARM64, replace `linux-amd64` with `linux-arm64`):

```sh
curl -fsSLO 'https://visorian.github.io/bomscan/app/linux-amd64/{bomscan-dashboard.tar.gz,SHA256SUMS}'
sha256sum --check SHA256SUMS
```

Choose Bun or Docker below, then open `http://127.0.0.1:3000`. The local server keeps its own data separately from the [browser app](browser.md).

### With Bun

```sh
mkdir bomscan
tar -xzf bomscan-dashboard.tar.gz -C bomscan
cd bomscan
chmod +x engine/bin/bomscan-engine
bun install --production --frozen-lockfile --ignore-scripts
bun run start
```

Run `bun run start` again from the extracted directory to reopen the same database.

### With Docker on Linux

Run this in the directory containing the archive. The container shares the host network because the server listens only on loopback. Docker keeps the database and settings in the `bomscan-data` volume after the container stops.

```sh
docker run --rm --network host -v ./bomscan-dashboard.tar.gz:/bundle.tgz:ro -v bomscan-data:/app/.data -w /app oven/bun:1.4.5 sh -c 'tar -xzf /bundle.tgz && chmod +x engine/bin/bomscan-engine && bun install --production --frozen-lockfile --ignore-scripts && exec bun run start'
```

### Runtime behavior

Both `bun run dev` and `bun run start` listen on `127.0.0.1` only, answer only requests addressed to a loopback host, and accept mutating requests only as same-origin JSON requests. Opening the dashboard requires no login. Set `PORT` to use another port. Data lives in a Turso database at `.data/bomscan.db` (or `$BOMSCAN_DATA_DIR/bomscan.db` when `BOMSCAN_DATA_DIR` is set). See [Development](development.md) to run from a source checkout.

## Generic local and OCI SBOM ingestion

Bomscan can ingest SBOMs directly without connecting GitHub: local CycloneDX JSON files (`*.cdx.json`), `bomscan.sboms/v1` bundles (`bomscan-sboms.json`), or remote OCI image and SBOM artifact references (direct OCI artifacts, OCI 1.1 referrers, Sigstore DSSE attestations verified with PEM public keys, digest-tagged `--sbom-repo` fallbacks, and optional `--scan-missing` scans).

### CLI (`bun run import`)

The CLI writes straight to the same database the server opens (`BOMSCAN_DATA_DIR/bomscan.db` or `.data/bomscan.db`), so it works even with the HTTP server stopped:

```sh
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

```sh
bun run inventory sbom --image api=ghcr.io/org/api@sha256:... --public-key ./cosign.pub --output out/sboms
bun run inventory sbom --sbom-ref ghcr.io/org/release-sboms:v1 --output out/release-sboms
```

### HTTP API (`/api/imports`) and Settings UI

- `GET /api/imports` lists imported targets with image, component, package, and finding counts.
- `POST /api/imports` ingests local file paths, remote OCI image/SBOM references, or inline JSON documents into a named target (same-origin local JSON requests only, bounded to 64 MiB).
- `DELETE /api/imports` removes a target by `name` along with its stored inventories, findings, and match rows.
- The **Images and SBOMs** section in Settings lets you list, import, and remove targets from the browser.

For self-hosted Azure Container Registry (ACR) scans, set `BOMSCAN_ACR_LOGIN_SERVER` to the **Login server** shown in Azure, such as `contoso.azurecr.io`. Give the account running Bomscan pull access through its Docker credentials (`DOCKER_CONFIG`). Restart Bomscan and choose **ACR** under **Container images** in Settings. The dashboard receives only the hostname. The browser-only app omits ACR.

## Add a public repository

In **Findings**, enter a GitHub repository URL or `owner/repository` and choose **Scan**. Bomscan adds the repository and scans only that one. You can paste several names on separate lines. Bomscan adds them all, and you start each first scan from the list. The findings totals cover repositories with scan records.

Bomscan reads default-branch lockfiles and discovers Dockerfiles. Public scans work without signing in. GitHub API requests use your signed-in account first, then your active personal access token (PAT) if you have one, and anonymous access otherwise. Signing in and using a PAT for the same account share one API quota. Public selections always skip Actions artifacts and use anonymous Git checkouts.

To use a GitHub account for the current session, open **Settings → GitHub access → Sign in to GitHub**. Enter the displayed code on GitHub, approve access, and return to Findings to retry the refresh. This sign-in takes priority over a saved token for public API reads. The session token stays in memory until you sign out, the session expires, or the server stops.

To configure sign-in, register a [GitHub OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app) with **Enable Device Flow** checked. Set `BOMSCAN_GITHUB_CLIENT_ID` to its public client ID before starting the server. Otherwise you can enter the client ID under **GitHub access**. Device flow needs no client secret.

## Scan a container image

Open **Settings → Images and SBOMs → Container images**. Choose **Docker Hub** or **GHCR**, enter an image with a tag or digest, and select **Scan image**. Pasting a full reference selects its registry. Bomscan resolves the image for `linux/amd64`, checks for a published SBOM, and catalogs the layers if none is available. It does not run the image or need a GitHub connection.

The example menu lists these images from upstream releases, deployment manifests, and charts:

| Upstream                                                                                                                                       | Component            | Release image                                       |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------- |
| [CoreDNS](https://hub.docker.com/r/coredns/coredns)                                                                                            | DNS server           | `docker.io/coredns/coredns:1.15.0`                  |
| [Rancher Local Path Provisioner](https://github.com/rancher/local-path-provisioner/blob/v0.0.38/deploy/local-path-storage.yaml#L87)            | Provisioner          | `docker.io/rancher/local-path-provisioner:v0.0.38`  |
| [Kyverno](https://github.com/kyverno/kyverno/blob/v1.20.0/Makefile#L6-L23)                                                                     | Admission controller | `ghcr.io/kyverno/kyverno:v1.20.0`                   |
| [KEDA](https://github.com/kedacore/charts/blob/v2.21.1/keda/values.yaml#L21-L42)                                                               | Operator             | `ghcr.io/kedacore/keda:2.21.1`                      |
| [External Secrets](https://github.com/external-secrets/external-secrets/blob/helm-chart-2.15.0/deploy/charts/external-secrets/values.yaml#L43) | Operator             | `ghcr.io/external-secrets/external-secrets:v2.15.0` |

**Inventory** shows the resolved image and digest. **Findings** checks the saved snapshot against OSV. Choose **Rescan image** to resolve the tag again, or **Add repo** to select the source separately for lockfile checks. To scan several images together, open **Settings → Images and SBOMs**, enter a target name, and paste the publisher's tags or digests, one per line. Enable **Scan image layers if no published SBOM is available** for unsigned images.

## Scan Dockerfiles

1. Scan the repository in **Findings** to discover its Dockerfiles.
2. In **Settings → Computed SBOMs**, turn on Dockerfile scans for a repository you trust. Choose the Dockerfiles and build contexts, then save. Leave out test fixtures and base images that you do not ship.
3. In **Findings**, choose **Refresh** in the repository's menu. The engine checks out the default branch and runs the selected Dockerfiles one at a time.
4. Open **Inventory** for components and **Findings** for advisory matches. A failure keeps the last inventory and marks it stale. To switch back, turn off the setting and refresh.

Their `RUN` instructions execute with network access, so enable this only for repositories you trust.

## Connect GitHub

To save credentials, open **Settings → GitHub access → Personal access token or GitHub App** and choose one of these methods:

- **GitHub App.** Enter the App ID and its private key. The App needs read access to **Metadata**, **Contents**, and **Actions** on the repositories Bomscan should read, and nothing else. Bomscan asks GitHub for read-only installation tokens with exactly these three permissions, even when the App is granted more, so it never writes to GitHub. An account where the App lacks one of them is listed but cannot be selected. On the local server, the App's client ID, client secret, and callback URL (`http://localhost:<port>/api/github/callback`) let you sign in through the browser and choose from the installations your account sees.
- **Personal access token.** Public read access is enough for public scans. For private repositories, grant a fine-grained token read access to Metadata and Contents. Add Actions read access to download workflow artifacts. A classic token needs the `repo` scope for private repositories, which also allows writing.

With a saved connection, **Choose from your GitHub connection** beside the repository field in Findings groups every repository the connection can read by owner. Select single repositories, or a whole owner: a whole owner includes the repositories it gains later at the next refresh and drops the ones it loses, while a single repository stays selected and is reported while the connection cannot read it. Findings and Inventory show only selected repositories. Once a refresh has read the catalog, it removes what Bomscan stored of every other repository: deselected ones, ones an owner lost, the old name of a renamed one, and ones the connection can no longer read. It keeps what it stored for an owner whose repositories could not be listed, and a refresh that could not read the catalog removes nothing. Service mappings are settings and stay.

Saving the connection or adding to the selection first checks with GitHub that the connection can read every selected owner and repository, and changes nothing if it cannot. Removing entries needs no check. Credentials are encrypted with AES-256-GCM using `.data/settings.key`, which the server creates readable only by its own user (`0600`, in a `0700` directory). The API answers only whether each credential is saved, never the credential. A blank credential field keeps the saved value; removing one is an explicit choice. Keep `settings.key` with the database: without it, saved credentials cannot be decrypted.

## Lockfiles

The lockfile collector reads every lockfile on the default branch of each selected repository and stores all of its packages, transitive ones included, with repository, path, and commit. Bomscan does not parse lockfiles itself. It runs the pinned `osv-scanner` offline on each file, the same release that matches image SBOMs, so lockfiles and image SBOMs go through the same extractors.

- **osv-scanner.** Bomscan pins version 2.8.1. `packages/matching/src/match.ts` holds the version and `server/osv-scanner.ts` the checksums of its `linux/amd64` and `linux/arm64` release binaries. On first use Bomscan downloads the binary for the host's architecture to `.data/tools/`, checks its checksum and the version it reports, and reuses it on later runs. A cached file with another checksum is downloaded again before anything runs it. On other platforms, or to take it from Nix, point `BOMSCAN_OSV_SCANNER` at an `osv-scanner` 2.8.1 binary; Bomscan checks its version before use. nixpkgs can supply another release, so this works only while `nix eval --raw nixpkgs#osv-scanner.version` prints 2.8.1:

  ```nu
  $env.BOMSCAN_OSV_SCANNER = $"(nix build --no-link --print-out-paths nixpkgs#osv-scanner | str trim)/bin/osv-scanner"
  ```

- **Formats.** The lockfiles `osv-scanner` 2.8.1 extracts without network access: `bun.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `gems.locked`, `composer.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, `gradle.lockfile`, `buildscript-gradle.lockfile`, `gradle/verification-metadata.xml`, `packages.lock.json`, `pubspec.lock`, `mix.lock`, `conan.lock`, `cabal.project.freeze`, `stack.yaml.lock`, and `renv.lock`. For Go the module graph is `go.mod`; `go.sum` holds only checksums and the scanner does not read it. Manifests the scanner also reads, such as `pom.xml` or `requirements.txt`, do not record installed versions and are left out. `bun.lockb` and `deno.lock` are reported as unsupported.
- **Dependency types.** For `bun.lock`, Bomscan follows the dependency graph of each workspace. The scanner reports development dependencies from `package-lock.json` and `npm-shrinkwrap.json`. For `pnpm-lock.yaml` v6 and v9, Bomscan follows each workspace's dependencies and optional dependencies through `packages` (v6) or `snapshots` (v9). Packages reachable only through dev dependencies count as dev. Other lockfiles and packages no importer reaches count as runtime.
- **Peer dependencies.** Bomscan matches peer declarations to installed versions in Bun, npm v2/v3 lockfiles, and pnpm v6/v9 lockfiles. It also reads the `package.json` of each pnpm workspace with resolved packages, since pnpm can list peers as regular dependencies. A peer can also be a runtime or dev dependency. An uninstalled peer has no version to check.
- **Identity.** Each package keeps the ecosystem, name, and version the scanner reports, with its purl. A version that is not a registry version, such as a `bun.lock` workspace, has no purl. The scanner takes a dist-tag in a Yarn Berry `yarn.lock`, such as `node-gyp@npm:latest`, for a package name, so Bomscan drops the `npm:` in the temporary copy it scans.
- **Changes.** GitHub's tree and blob SHAs say what changed. A refresh without a new commit reads only the repository and its branch head. A new commit with the same tree moves every snapshot to it without reading the tree, and Bomscan downloads only new lockfile and manifest blobs. Contents are stored once per blob.
- **Problems.** An unsupported or unreadable lockfile is reported with its path and keeps the snapshot read before it. A failed GitHub read or a scanner that cannot start keeps everything stored for that repository. The outcome of each repository's last collection is stored so it survives a restart. Findings lists every repository whose lockfiles were not all read under **Lockfiles not read**, with each path and reason, a truncated tree listing, or why the collection failed, including a repository whose first collection failed and has nothing stored. Inventory counts only lockfiles whose current content was read and lists the rest the same way. What was not read is unknown, not free of findings.
- **Scanned builds.** For the commit a CI build scanned, Bomscan keeps that commit's lockfiles too, reusing stored contents. When GitHub cannot show the commit or a lockfile in it cannot be read, that lockfile counts as unknown for comparison, not as empty.
- **Beside a `bun.lock`.** The `package.json` of every workspace, `bunfig.toml`, and the files under `patches/` are kept for remediation.

## Refresh and matching

In **Findings**, **Refresh all** checks every selected repository and rechecks stored imports against OSV. Expand the line below the heading to see what the refresh includes. Filters only change the results you see.

The menu next to a repository or import acts on just that entry. On narrow screens, open **Filters** or the navigation menu to find the list.

- **Refresh** checks the entry. For an import it checks the stored SBOM against current advisories without fetching it again.
- **Reset findings** deletes its findings and keeps its stored dependencies and SBOMs. Its status is unknown until the next refresh. `DELETE /api/findings` with a `repository` value does the same.
- **Remove repository** deselects it, and **Remove import** deletes the import. A repository selected with its whole owner links to the selection instead, where you can deselect the owner.

A repository refresh runs three steps:

1. **Collect.** For each repository the lockfile collector reads the default branch, the image reader reads the newest CI artifact or [computes image SBOMs](engine.md#computed-image-sboms), and the lockfiles at the commit those images were built from are kept. Only metadata is read when nothing changed: repository and branch head, the artifact list, and the build position. A tree, file, or artifact body is downloaded only when its SHA or artifact ID is new.
2. **Match.** Every repository with a stored inventory goes through one `osv-scanner` run, `scan source --format=json --all-packages`, with each lockfile at its repository path and each image SBOM as a `--lockfile`. Stored CycloneDX SBOMs pass through the same OSV-Scanner normalization as `actions/image-sbom/osv-sbom.jq` (Debian source package/version and major release, and Go `stdlib` without its `go` version prefix) before matching, so computed SBOMs and CI-published SBOMs give the scanner identical inputs. Image SBOMs that carry a Node.js runtime (`pkg:generic/node@<version>`) are also matched under the `Node.js` ecosystem against the `nodejs/security-wg` core index and recent Node.js CVEs from the OpenJS CNA RSS feed and MITRE's CVE API. This step needs `api.osv.dev` (and those Node.js feeds when an image ships Node.js) but no GitHub request, so it runs on every refresh and picks up newly published advisories without a new commit or CI run.
3. **Plan.** Every stored `bun.lock` gets Bun's remediation plan, described under [Remediation](#remediation). Like matching, it reads npm's endpoints but nothing from GitHub, and runs on every refresh.

The API accepts an empty object for a full refresh or a single `repository` value for one target. Prefix imported target names with `import:`.

```nu
http post --content-type application/json http://127.0.0.1:3000/api/refresh {}
http post --content-type application/json http://127.0.0.1:3000/api/refresh {repository: 'unjs/ofetch'}
http get http://127.0.0.1:3000/api/refresh
```

Run one refresh at a time. A request for a different target while a refresh is running returns HTTP 409. `GET` returns the active refresh and the last report, including the repository name for a single target. The server schedules a full refresh every 6 hours by default. Set `BOMSCAN_REFRESH_HOURS` to change the interval or use `0` to turn the schedule off.

- **Findings.** Bomscan records one finding per advisory group and package version. It takes the severity from the group's `max_severity` or the reviewed rating if that field is missing. It lists fixed versions and skips Debian advisories marked unimportant. Each finding keeps its purl, every lockfile and image that has the package, and its dependency types in each lockfile.
- **Failures.** A missing or failing scanner leaves the findings of the last successful match in place and records the error for that repository. A repository whose collection fails gets the problem in the refresh report, and the refresh continues with the others and still matches what is stored of it.
- **CI ignores.** Workflows under `.github/workflows/` are read with the tree, like lockfiles. Each `bun audit --ignore GHSA-…` and the comment that explains it marks the findings in a `bun.lock` with that advisory, and an ignore that matches no finding is reported so it can be removed.

## Inventory

The Inventory tab compares, per repository and image service, what the image ships with what the lockfile declares for that service, and finds a package across all selected repositories. `GET /api/inventory` answers the comparison and `GET /api/inventory/search?q=` answers package search.

- **Service and workspace.** Each image service is compared with the lockfile workspace that builds it. Bomscan proposes one by name: a `bun.lock` workspace whose directory or package name equals the service, or a lockfile whose directory does (the repository's name for the root), ignoring case, a package scope, and everything but letters and digits. Settings shows the proposal for each service and lets you choose another workspace or every lockfile. A service without a mapping is compared with every lockfile of its repository, and Inventory notes that. Workspaces narrow the comparison only for `bun.lock`, the lockfile whose packages Bomscan knows per workspace.
- **Coverage.** Each service says whether its SBOM is complete, incomplete or unknown, and names [the gaps](engine.md#coverage). It is unknown when the bundle does not say, as for attested images.
- **Which lockfile.** The comparison reads the lockfile at the commit the images were built from. When that commit is unknown, it reads the branch head's lockfile and states why.
- **Shipped but not declared.** Packages in the image that the lockfile does not name, grouped by what the SBOM says about their origin: OS packages by their purl or Syft's package database catalogers; Go binary modules by Syft's Go binary cataloger; the base image's runtime and tooling (what Syft's binary classifier finds and packages under the runtime's own `node_modules/npm`, `node_modules/corepack`, `/opt/yarn-*`, or `pip`, `setuptools`, and `wheel`); bundled packages found inside another package, inside an archive, or in an SBOM the image carries; and unknown for the rest. The repository's own packages (its workspaces, its Go module, git dependencies) are counted, not listed.
- **Declared at runtime but not observed.** Packages the workspace needs at runtime with no match in the image, shown as a count with the list behind a toggle. Bundled code can lack recoverable package identities, so this list is not proof that code was left out. A repository whose images were never read has no services at all, which differs from an empty image; a stale inventory is marked with the error of the last read.
- **Version drift.** Compares the image against the lockfile at the built commit, and the built commit against the branch head. Without the built commit's lockfile both are unknown, never empty. A difference alone does not prove a build defect or a fix; each version shows the advisories Bomscan's match found for it.
- **Identity.** Image components are compared by their purl, mapped to the ecosystem names `osv-scanner` gives lockfile packages. Go versions lose their `v`, PyPI names are normalized, and names compare without case. The base image's runtime and tooling count for neither the declared-only list nor drift.

### Package search

A query is a package name, optionally followed by `@` or a space and a version or a range: `destr`, `destr@2.0.5`, `@scope/name@^1.2`, or `ufo >=1.6 <1.7`. It returns every lockfile on the default branches and every image that has the package, with its versions and their advisories.

- An exact version works for every ecosystem; Go's `v1.2.3` and `1.2.3` are the same.
- Ranges work for npm, Go, crates.io, and Node.js, whose versions follow SemVer. A range is comparators joined by spaces or commas, all of which must hold, and sets joined by `||`, any of which may hold. A comparator is a version with `<`, `<=`, `>`, `>=`, `=`, `^`, or `~`, or `*`. `^1.2.3` means `>=1.2.3 <2.0.0` and `^0.2.3` means `>=0.2.3 <0.3.0`; `~1.2.3` means `>=1.2.3 <1.3.0`. Missing parts count as `0`. Prereleases order before their release and match like any other version, unlike npm.
- Anything else, such as hyphen ranges, `x` placeholders, Ruby's `~>`, or Maven's `[1.0,2.0)`, fails with `RangeSyntaxError`. A range for a package stored only in other ecosystems, such as Debian or Alpine, fails with `UnsupportedRange` instead of finding nothing; when some matches are in SemVer ecosystems, the others are listed as left out. The API answers both with status 400 and the name in `code`.

## Findings

The Findings tab shows every stored finding of the selected repositories in one table, one row per advisory group and package version in a repository. `GET /api/findings` answers it from the database alone.

- **Order.** Findings an image of the scanned build ships come first, then those a lockfile declares for runtime, then those only development needs, each by severity. A runtime finding the image inventory does not list explains why that proves little: with no artifact or a failed last read, whether an image ships it is unknown; with a read one, components without an OSV identity cannot match, and bundles can lose package names and versions. Bomscan can identify dependencies from versioned Bun module boundaries and shipped JavaScript source maps in Dockerfile builds, registry images, and local image archives.
- **Since the build.** For a finding in an image, Bomscan compares the lockfiles of the scanned build with the default branch's: the branch dropped the version when every lockfile of the build that installed it is readable on the branch and no longer does. The row names the versions installed now, which may carry advisories of their own. An OS package, a package no lockfile of the build installs, a build lockfile that could not be read, or a branch lockfile whose newest content could not be read stay unknown. The scanned build's commit, its distance behind the branch, and a newer build not scanned yet come from the image artifact.
- **Incomplete images.** A notice names each image whose SBOM is known to lack packages. An empty result then says **Scan incomplete** instead of **No known vulnerability**.
- **Filters and counts.** A count strip by severity and repository sits above filters for repository, service, severity, ecosystem, dependency type, and fix. **Dependency type** lists **Dependencies**, **Dev dependencies**, **Peer dependencies**, and **Image packages**. A finding counts once in each type that applies and once in the total. Each filter counts what the other filters leave. Findings CI ignores with `bun audit --ignore` stay in the table, marked, and ignores that match no finding are listed below it.
- **Prompt.** Copy an investigation prompt for one finding or the filtered selection. It lists where each package version occurs, its advisories, the version that fixes it, and what the branch already dropped.

## Remediation

Each finding shows one remediation state, and a command or snippet only where a supported fix exists. Bomscan changes nothing on GitHub; it shows what to run.

| State                 | When                                                                                                                             | What the page offers                                                                                                                                                                                 |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fixable               | Bun's plan moves the version to a fixed one inside every dependent's range                                                       | `bun audit fix`, run from the lockfile's directory                                                                                                                                                   |
| On security-fixes/bun | The repository calls the shared `bun-security-fixes.yml` workflow, and its `security-fixes/bun` branch already drops the version | The branch and its commit, next to the command                                                                                                                                                       |
| Blocked by a range    | A dependent's range, or a `package.json` range, keeps the fixed version out                                                      | The chain from the workspace manifest through each blocker, then `bun audit fix --latest` when raising a `package.json` range is enough, or an `overrides` snippet scoped to the blocking dependents |
| Fix published         | A non-Bun lockfile, and OSV lists a version after the installed one as fixed                                                     | The ecosystem's update command, such as `npm audit fix`, `pnpm audit --fix && pnpm install`, `go get`, `cargo update --precise`, or `bundle update --conservative`                                   |
| No fix published      | Neither npm's advisory data, for Bun's plan, nor OSV lists a fixed version                                                       | Nothing to run                                                                                                                                                                                       |
| Image package         | The image brings the package, not a lockfile, such as a Debian or Alpine package                                                 | The fixed version. The SBOMs Bomscan reads name no base image, so it cannot say which base image update ships it                                                                                     |
| Dropped on the branch | The default branch dropped the version since the scanned build                                                                   | The newer build that would ship it, that none exists yet, or that this is unknown                                                                                                                    |
| Unknown               | Bomscan cannot tell                                                                                                              | The reason                                                                                                                                                                                           |

- **Bun's plan.** For each `bun.lock`, Bomscan writes the lockfile and the files the collector keeps beside it (every workspace `package.json`, `bunfig.toml`, `patches/`) into a temporary directory and runs `bun audit --json` and `bun audit fix --dry-run --json --ignore-scripts` there, with no source files and no `node_modules`. Nothing is installed. Bun 1.4.2 and newer report `fixes`, `blocked` with each blocker and its range, `unfixable`, and what they could not plan. A missing workspace manifest fails the plan with Bun's error.
- **Which Bun.** `BOMSCAN_BUN` if set, else the Bun running the server (pinned by `packageManager`), else `bun` on `PATH`. Older than 1.4.2 is refused. Each plan records the Bun version that made it. Bun runs without the server's environment, so a `bunfig.toml` cannot read secrets from it; packages from a registry that needs a token come back unaudited, and their findings stay unknown.
- **Whose registry.** Bun honors the repository's `bunfig.toml` in the dry run, including the registry it names. Bomscan then sends the package names and versions of that `bun.lock` to that registry, adding no credentials of its own, and Bun's plan rests on what it answers. A selected repository can point that request anywhere, internal hosts included, so select only repositories whose `bunfig.toml` you trust.
- **Why some findings have no command.** A command is offered only where something known to work exists. Bun plans from npm's advisory data, while the findings come from OSV. When npm's data does not list an advisory for the package, Bun's plan says nothing about it, so the finding stays unknown rather than counted as fixed or unfixable. Packages Bun could not audit, could not fetch a manifest for, or would leave vulnerable stay unknown with Bun's reason. For other lockfiles, OSV's fixed versions name a target but do not show whether it fits every dependent's range or which dependent blocks it, so the state is **Fix published** and the range stays unchecked. An image package needs a rebuild on a base that ships the fix; without the base image there is no command to give. Which fixed version comes after the installed one is decided with SemVer order (where a prerelease comes before its release) only for npm, Go, crates.io, and Node.js. In other ecosystems, such as Alpine, Debian (with epochs and `~`), or PyPI (with `rc`), Bomscan does not order versions; when every OSV range of the package in the finding's advisories runs from one introduced version to the same fix, that fix is used, and otherwise the finding stays unknown, lists its fixed versions and says why, and the **Fix order unknown** filter finds it. **No fix published** means OSV lists no fixed version, or only versions earlier than the installed one.
- **security-fixes/bun.** Bomscan finds calls to `bun-security-fixes.yml` in the workflows it already reads and their `working-directory`. For those repositories a refresh reads the branch head, and its `bun.lock` only when the branch moved. The same check as **Since the build** decides whether the branch drops the version, using Contents read access only.
