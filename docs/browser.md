# Bomscan in the browser

Open the [hosted browser app](https://visorian.github.io/bomscan/) on a desktop or phone and choose **Open in browser**. The landing page simulates a scan. The **Findings** dashboard checks live OSV data and saves results in your browser so you can reopen **Findings**, **Inventory**, and **Settings** without starting Linux.

## Direct scans

- In **Settings → Repositories**, add a public GitHub repository. In **Findings**, choose **Scan** beside its name. Bomscan reads the default branch and builds a CycloneDX SBOM from npm lockfiles (v2 and v3), pnpm lockfiles (v6 and v9), `bun.lock`, and requirements in `go.mod`, including nested files. Open **Scan details** to inspect coverage and download the SBOM.
- In **Settings → Images and SBOMs**, open CycloneDX, SPDX 2, or Bomscan SBOM JSON files up to 32 MiB. To try it without a file, choose **Scan CoreDNS example**.
- To inspect what shipped in a container image, choose an uncompressed Docker save or OCI `.tar` archive containing a single Linux image. Only archive scans load the Go cataloger in a WebAssembly worker. It verifies layer digests, reads slices of the selected file, and supports up to 256 layers and 2 GiB of expanded data (phones may run out of memory on smaller images).

Files stay on your device. Bomscan sends package names, ecosystems, and versions to OSV. Public scans use GitHub's API to read the Git tree and supported lockfiles. Bomscan also reads up to 60 pnpm workspace manifests to label peer dependencies, or 6 if GitHub does not report remaining quota. It reserves requests for lockfiles and limits total downloaded files to 16 MiB. If a manifest is skipped, **Scan details** explains which peer labels may be missing. For a higher API limit, enter a personal access token in **Settings → GitHub access**; direct scans keep it in memory until you reload or close the tab.

## Choose a scan mode

Findings, Inventory, and Settings show the current scan mode. On a supported device, select **Scan mode** in Findings or Settings to switch. Opening the chooser leaves your current mode running.

| Mode             | What you can scan                                                                     | How it connects                                                                           |
| ---------------- | ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Direct (default) | Public GitHub lockfiles, SBOM files, and (on supported browsers) local image archives | The tab contacts GitHub and OSV directly. Only an archive scan starts the Wasm cataloger. |
| Tailscale        | Dockerfiles, registry images, repositories, and published artifacts                   | Linux runs in the tab and sends internet traffic through an approved Tailscale exit node. |
| Bomscan relay    | The same Linux scans through a restricted set of destinations                         | A trusted computer runs the Wisp relay. Its allowlist controls which downloads work.      |

Both Linux modes share the same Debian guest, disk, credentials, and build cache. Starting Linux adds your public repository names to its selection. Save any edits first because the first start may reload the page. Select **Scan mode → Switch to Direct** to shut down Linux and return to your direct scan history. To change the Linux connection, switch to Direct first.

### Tailscale

1. Have an administrator [set up an exit node](https://tailscale.com/docs/features/exit-nodes) and allow your device to use it. The browser needs no local relay program or Tailscale installation.
2. Select **Scan mode → Tailscale → Connect to Tailscale**. Select **Sign in to Tailscale** and authorize the temporary `bomscan` device. If device approval is enabled, wait for an administrator to approve it.
3. Return to the tab, choose an online exit node, and select **Use exit node**. The Linux engine waits for the selected route before installing tools or starting scans. The chosen device appears under **Scan mode**.

The [unkernel browser client](https://github.com/pithings/unkernel/blob/8c60aa6/README.md#join-a-tailnet) uses WireGuard over Tailscale's DERP relays to route the guest's IPv4 internet traffic and DNS through the selected node. If the node disconnects, requests fail until it reconnects; Bomscan never switches to a Wisp server on its own.

Bomscan requests an ephemeral device and keeps the node identity in memory for the session. The guest can reach tailnet devices allowed by [your access policy](https://tailscale.com/docs/reference/syntax/policy). Restrict it to destinations you intend to expose to builds, and run only Dockerfiles you trust.

### Bomscan relay

On a supported desktop browser, select **Scan mode → Bomscan relay**. Download `bomscan-proxy.js`, run the command shown for this site with Bun, and leave it running. Select **Test relay** to check the WebSocket connection, then **Start Linux engine**. On a phone, run the relay on a trusted computer and enter its secure WebSocket address (`wss://`). The [relay allowlist](#the-proxy) applies only to this mode.

## Scan a container image

Start the Linux engine and open **Settings → Repositories → Container images**. Choose **Docker Hub** or **GHCR**, enter an image with a tag or digest, and select **Scan image**. Pasting a full reference selects its registry. Bomscan resolves the image for `linux/amd64`, checks for a published SBOM, and catalogs the layers if none is available. It does not run the image or need a GitHub connection.

The example menu lists these images from upstream releases, deployment manifests, and charts:

| Upstream                                                                                                                                       | Component            | Release image                                       |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------- |
| [CoreDNS](https://hub.docker.com/r/coredns/coredns)                                                                                            | DNS server           | `docker.io/coredns/coredns:1.15.0`                  |
| [Rancher Local Path Provisioner](https://github.com/rancher/local-path-provisioner/blob/v0.0.38/deploy/local-path-storage.yaml#L87)            | Provisioner          | `docker.io/rancher/local-path-provisioner:v0.0.38`  |
| [Kyverno](https://github.com/kyverno/kyverno/blob/v1.20.0/Makefile#L6-L23)                                                                     | Admission controller | `ghcr.io/kyverno/kyverno:v1.20.0`                   |
| [KEDA](https://github.com/kedacore/charts/blob/v2.21.1/keda/values.yaml#L21-L42)                                                               | Operator             | `ghcr.io/kedacore/keda:2.21.1`                      |
| [External Secrets](https://github.com/external-secrets/external-secrets/blob/helm-chart-2.15.0/deploy/charts/external-secrets/values.yaml#L43) | Operator             | `ghcr.io/external-secrets/external-secrets:v2.15.0` |

**Inventory** shows the resolved image and digest. **Findings** checks the saved snapshot against OSV. Choose **Rescan image** to resolve the tag again, or **Add repo** to select the source separately for lockfile checks. To scan several images together, open **Settings → Images and SBOMs**, enter a target name, and paste the publisher's tags or digests, one per line. Enable **Scan image layers if no published SBOM is available** for unsigned images.

## Scan Dockerfiles from a GitHub repository

Start the Linux engine before configuring builds.

1. In **Settings → Repositories**, add a public repository or select one through your GitHub connection. In **Findings**, choose **Scan** beside its name to discover Dockerfiles before choosing which to run. For a public repository, you can skip this first scan if you want to run all Dockerfiles with the repository root as the build context.
2. In **Settings → Computed SBOMs**, turn on **Scan Dockerfiles in this browser** for a repository you trust. Choose the Dockerfiles and build contexts, then save. Leave out test fixtures and base images that you do not ship.
3. In **Findings**, choose **Scan** or the refresh button beside the repository and keep the tab open. The browser checks out the default branch and runs the selected Dockerfiles in the Linux arm64 guest, one at a time, downloading base images and dependencies without Docker or a published application image.
4. Open **Inventory** for components and **Findings** for advisory matches. A successful scan replaces the repository's published inventory in this browser. A failure keeps the last inventory and marks it stale. To switch back, turn off the setting and refresh.

Only enable builds for trusted repositories. Their `RUN` instructions execute with access to the guest's network. In Bomscan relay mode, builds that need a host outside the proxy's allowlist fail. The browser omits Syft, so a scan that needs Syft reports an error.

## Try the source compilation pilot

The standalone pilot compiles public GitHub projects in a desktop browser without a relay, browser extension or registry login. It runs separately from the dashboard. Use Chrome with several GB of available memory. The Go toolchain and standard library need about 130 MiB on the first build. Large projects can download more than a gigabyte of dependencies and take several minutes.

To serve the pilot locally, run these commands from the repository root on Linux with Bun, GNU tar and at least the Go version in `engine/go.mod`. The chosen Go SDK determines the standard library version in the resulting executables. The site build packages the Go tools and SDK and extracts three shared libraries from verified Alpine packages. It needs no list of projects, base images, releases or compiler commands for the applications.

```nu
bun install --frozen-lockfile
bun install --cwd browser --frozen-lockfile
bun run --cwd browser build:pilot
bun run --cwd browser serve
```

The build includes the current Go SDK. To include more SDKs, set `BOMSCAN_GO_TOOLCHAINS` to a comma-separated list of Go patch versions when running `build:pilot`. The browser loads only the selected version. It reads a Go builder tag from the Dockerfile or a local prebuild’s `.go-version`. It logs the actual version and warns if the requested SDK is missing. A different standard library can change the inventory.

Open `http://localhost:8790/pilot/index.html`, paste a GitHub URL or `owner/repository`, and choose **Build and scan**. Leave the tab open. The browser resolves the default branch to one commit and verifies each source file against its Git blob ID. **Build options** accepts a branch, tag or commit, a project directory and an entry point. Set the directory to the module root for a nested Go module. The selected directory can contain up to 10,000 files and 192 MiB. Git submodules and truncated trees stop the build.

The pilot reads the Dockerfile to find a Go or esbuild target and a package script such as `npm run package` or `pnpm build:docker`. A single script can use its stage’s argument and environment defaults and local file copies after `COPY . .`. If no script is selected, the pilot looks for `build` in `package.json`. Set an entry point to skip scripts and runtime assembly.

**Automatic** and **Skip project scripts** stop after ten minutes, including downloads and scanning. If the limit expires, the tab releases the worker and keeps verified inputs for another attempt. Try a smaller project directory or a specific entry. **Run project scripts** allows a longer build. A large Next.js production build can take over an hour.

### Static sites on Alpine

When a final Nginx Alpine stage only copies a static site into the document root and performs supported configuration steps, **Automatic** skips the frontend build. It reads the Docker Library package report for the matching Linux amd64 image. Check the image digest, report URL and checksum in the download. The `.base.cdx.json` inventory covers Alpine and its packages. It cannot identify dependencies embedded in the site's JavaScript.

For a supported Alpine stage that installs a web server and copies the built site to a document root such as `/www`, **Automatic** reconstructs the Alpine filesystem and applies the package changes. The `.rootfs.cdx.json` report covers the operating system and installed packages. The pilot skips the frontend build and excludes site assets.

### Yarn production installs

When a Node Alpine stage copies `node_modules` from a separate stage that runs `yarn install --production --frozen-lockfile`, **Automatic** uses the Yarn version from the shared base image. The guest resolves the Yarn v1 lockfile for Linux x64 with lifecycle scripts disabled. The tab verifies the installed packages against the lockfile's SHA-512 digests and reads the package manifests inside each archive. The `.runner.cdx.json` report covers those manifests and the reconstructed runtime. It excludes generated application bundles and files created by lifecycle scripts.

### Next.js route bundles

If the final Node Alpine stage installs packages in a fresh workspace with `pnpm add`, **Automatic** prioritizes those runtime dependencies. The pilot reads the package list, pnpm version and supported overrides from the Dockerfile and checkout. The guest runs pnpm for Linux x64 musl with lifecycle scripts disabled. The tab answers registry requests using public npm metadata and tarballs verified with SHA-512. This installer has no general network access.

For supported official Node Alpine releases, the tab resolves the upstream Docker Library recipe. For retired tags it searches up to 100 catalog changes and requires an exact match. It checks the Node musl archive against the official release SHA-256, installs Alpine packages in the guest and respects a supported final-stage npm removal. The runner archive contains selected runtime files and installed manifests. It omits application output and lifecycle-generated files. Treat this inventory as partial.

When the final stage copies Next.js standalone output, the guest can install a subset of the locked workspace for Linux x64. For Turbopack, it uses the matching ARM64 compiler to build the framework alone with standalone output enabled. For supported Webpack builds, it follows server imports and uses Next.js file tracing for executable assets. This also works when the final stage has no separate package install. The scan covers traced manifests and supported assets. It skips the project's Next.js configuration, rendered pages and generated application code. Dynamic imports and custom build rules can change which packages ship.

If a traced Windows executable has no resources or managed code, the browser reports the executable name with an unknown version and counts each npm installation separately, as the native Syft scan does. Other Windows executables can stop the scan.

For other JavaScript projects that declare Next.js and have routes under `app`, `pages`, `src/app` or `src/pages`, **Automatic** uses esbuild in the offline guest. It follows local imports from route entries, emits shared chunks and source maps, and builds other detected entries. It skips the project scripts, type checks, code generation and page rendering. The tar is for inspecting compiled code. It cannot serve the production app.

With a supported pnpm v9 lock and an exact pnpm version, the guest uses Bun to read the lock. The tab verifies the packages and esbuild bundles reachable dependencies. This path does not download the pnpm executable. Next.js and unresolved `@/` and `~/` imports stay external. With other locks or **Skip project scripts**, route bundles leave npm imports external. See `routes.json` in the archive for esbuild’s input and output graph.

The archive’s CycloneDX lists what Bomscan detected in the files. A separate lockfile download and `*.lock.cdx.json` cover declared packages, including development dependencies. Neither document describes the original Dockerfile image. Choose **Run project scripts** for the project’s own build when supported.

### Project scripts

The browser verifies npm tarballs against their SHA-512 digests. The project runs in a Linux arm64 guest without a network interface. Installation skips dependency lifecycle hooks. Missing integrity records, native extensions and unsupported network operations can stop a build.

- For npm lockfiles v2 and v3, the guest runs the script with Bun. Projects without declared dependencies can run without a lockfile. Bun and the runtime libraries cost about 40 MiB on the first run.
- For pnpm lockfiles v9, the pilot can read a separate first YAML document for the package manager. Declare an exact pnpm version in `packageManager` or `engines.pnpm`. The browser loads the workspace installer and verified Linux arm64 musl pnpm executable only for that build. The release must publish that executable. For example, pnpm 12.3.4 adds about 18 MB. The installer uses browser memory for up to 1.5 GiB of expanded dependencies. It supports registry packages and local workspace links. The guest runs pnpm offline. With a workspace manifest, pnpm builds can use up to 3.5 GiB of guest memory. Other project scripts keep the 1 GiB limit. For Prisma client generation it can use the schema Wasm binary that ships with the CLI.

### Files requested by scripts and Dockerfiles

When a script requests a file with a plain HTTPS GET through `fetch` or `https.get`, the tab shows the full URL. Check the hostname and path before choosing **Download file**. The project controls the URL and the server sees it. **Deny** or Escape returns an error to the script without contacting the server. An optional step can handle that error and continue.

The tab asks once per distinct URL in each build. It shares the same read-only file across repeat requests and remembers denials until the build ends. It logs the SHA-256 digest of each download. These files can change between builds. Source files, locked dependencies and compiler tools still follow their usual verification steps.

The tab requires Chrome's public address check and a cross-origin server that allows browser reads. It sends no cookies, credentials, referrer or script headers. It rejects IP literals, custom ports, fragments and redirects. It accepts query strings only for the `family` and `display` parameters of the Google Fonts CSS2 endpoint. A build can request up to 32 distinct URLs and download up to 192 MiB this way.

For a supported Alpine runtime, the pilot can also read a public file that a Dockerfile downloads with `curl` or `wget` to an absolute path. It asks for approval before each new URL and logs the SHA-256 digest. The runtime can include up to 16 downloads totaling 192 MiB. The tab rejects queries and redirects. If you decline, the standalone Go inventory remains available. Check the runtime report to include any downloaded executables.

For `next build`, the guest uses the project's Next.js package to resolve static `next/font/google` calls. The tab asks separately for each stylesheet and each WOFF2 file. The guest embeds the approved fonts in the CSS and passes it to Turbopack through `NEXT_FONT_GOOGLE_MOCKED_RESPONSES`. This changes how the app packages and preloads fonts. It relies on internal Next.js modules and can fail with other versions, dynamically generated declarations or incompatible stylesheet formats.

### Build outputs

- **Go** uses `go list` for Linux amd64 to find a root command or a single command under `cmd/`. A frontend script can generate assets before Go resolves `//go:embed`. For a project with several commands, specify a directory such as `cmd/server`. The tab runs `go build -n` in WebAssembly and dispatches the resulting assembler, compiler, packer and linker jobs to workers. The output is a Linux amd64 executable with cgo and optimizations disabled. The driver uses vendored modules or reads the public Go module mirror in read-only module mode. When a ZIP redirects to storage the browser cannot read, the tab can reconstruct it from the upstream commit. It verifies GitHub and GitLab files against the Git tree. The browser caches GitLab tree pages and file sizes by commit so a retry can reuse that metadata even after a download fails. Go still verifies module checksums. Missing generated files, private dependencies, rate limits and toolchain mismatches can stop a build.
- **TypeScript and JavaScript** build scripts export new and changed regular files as a tar archive. The archive keeps the build paths. When the final Dockerfile stage copies a new output directory from the script stage, the archive includes hidden files and bundled dependencies under that directory. For example, `COPY --from=build /app/.next/standalone ./` selects `.next/standalone/` when the script runs in `/app` after `COPY . .`. This leaves out sibling caches and the workspace’s `node_modules`. The archive preserves relative symlinks that point directly to exported files or directories inside the same new output directory. It skips other symlinks. The pilot limits each script archive to 50,000 entries including links and 512 MiB including tar headers. Assets passed to the Go compiler still have a 10,000-file and 192 MiB limit. For explicit entries and projects without a runnable project script, the pilot discovers source files from manifests, workspace sources, conventional entry points and literal Rollup or tsup configurations. You can specify comma-separated files such as `src/index.ts,src/cli.ts`. This path fetches imported packages from npm and checks SHA-512 digests. It selects compatible versions from supported npm, pnpm or Yarn v1 lockfile records or registry metadata. esbuild emits bundles and source maps in the isolated guest. It skips dynamic configuration, type checking and framework packaging.

### Runtime filesystems

For a supported Go build with cgo disabled, **Automatic** runs the native engine’s dependency query in Wasm and encodes the result with the same Go build information generator. It recognizes direct `go build`, simple `xx-go` commands, some Make targets and conditional builds that invoke a Go driver. It reads the Makefile or driver source without running it. For supported Make targets the pilot checks the output path and resolves literal build tags. For a plain `make` it also checks the first target and the module name. It skips frontend scripts for direct scans. If Go requires generated files, select **Run project scripts**. A `.buildinfo.elf` download contains scan metadata and cannot run independently.

For supported staged builds the pilot reads the Go version from the builder’s Linux amd64 image history and can derive an untagged checkout version from the commit time and hash. For an Alpine runtime it can select the upstream minirootfs release from the Docker Library report. It checks the archive checksum and requires every installed package and version to match the report before it applies the runtime package instructions.

When the builder copies the checkout, the pilot applies Docker ignore patterns before resolving Go dependencies. For an explicit release tag it verifies that the tag resolves to the selected commit. It uses that tag for a declared `VERSION` build argument and for Go version stamping when the builder has Git metadata. For a branch or commit scan with Git metadata, the pilot checks the first 100 GitHub tags for a release at that commit. When Go chooses the output name, the tag must also match the module path’s major version. If several releases match, select one in **Build options**. Ignored tracked files and module downloads inside the checkout can mark the build as modified. Arbitrary build arguments, untracked files and changes made by skipped commands can affect the result.

For `scratch` and supported static Distroless bases, the pilot scans a temporary filesystem and discards it. You get the Go artifact and one CycloneDX document covering the runtime. Bomscan uses the executable’s destination in the Dockerfile, which can differ from its download name.

A single-stage Dockerfile can copy a prebuilt command directly from the project. If the file is absent, the pilot can supply the compiled command when its destination matches the absolute executable path in a JSON `ENTRYPOINT`. The pilot reads declared argument defaults and Linux amd64 target values. For a copy to `/` that uses a declared argument as the filename, it can infer that name from the entry point. Other simple file copies use the checked-in contents and executable bits. Missing files stop the runtime scan.

A Go Dockerfile that copies one executable from a previous stage into a supported Docker Official Image can produce a second download, `<name>.rootfs.tar`. The pilot supports single-layer images with a Git-published OCI layout or a simple `FROM scratch` and `ADD` of the upstream root filesystem. This includes Debian slim tags when the final stage copies the executable without installing additional packages. The pilot resolves the tag and architecture at build time. For OCI imports it checks the published manifest digest, config and layer digests. A root filesystem built from an upstream archive can differ from the registry layer.

On Alpine the guest can apply simple `apk upgrade` and `apk add` steps before or after the copy. It can also create symbolic links to the executable. The browser reads Alpine indexes and packages from a public mirror. The build log records each index URL and SHA-256 digest. Mirrors can briefly serve different package versions after an update. The guest uses apk from the same image tag to select and verify x86-64 packages with networking and package scripts disabled. The tar omits container configuration, file capabilities and build-stage commands such as license generation. Unsupported steps, inaccessible images and package errors leave the standalone output available. A failed runtime scan is labeled separately.

### Static Distroless runtimes

The pilot supports `gcr.io/distroless/static-debian<version>` with the `latest` or `nonroot` tag. For the unversioned `gcr.io/distroless/static` alias, the upstream recipe must identify a single Debian release and the versioned amd64 image must have the same digest.

The tab resolves the image index and Linux amd64 tag in Google Artifact Registry. Both must identify a common upstream source revision. The pilot reads that revision's package selection, Debian lockfile, user and group definitions, home directories and OS configuration. The offline guest unpacks the verified Debian files and uses the original package control records, checksums and copyright files. It builds the certificate bundle and preserves numeric owners and file modes. It never runs Debian maintainer scripts.

If the build stage sets a single Linux file capability on the executable with a literal `setcap` command, Bomscan includes the corresponding extended attribute in its filesystem fingerprint. The downloaded executable receives no privileges.

The tab downloads Debian packages from `mirrors.sdu.edu.cn` and checks each SHA-256 against the upstream lock. Live mirrors remove superseded certificate updates. When you build the pilot, it also collects Debian's archived `ca-certificates` updates with versions of the form `YYYYMMDD~debNuN` and their sources from Debian Snapshot. The tab reads only the archive named by the selected package digest. It never installs these certificates as browser or system trust roots.

This path supports the static Debian rules above. An unsupported rule or missing archive stops the runtime scan. You can set an entry point to inspect the executable alone. The pilot has no copy of the registry layers. Upstream changes to the build rules can change the filesystem digest.

### Download the results

Download the artifact and its CycloneDX JSON below the log. A bundle with no embedded dependencies may produce an empty inventory. Open the JSON in **Settings → Images and SBOMs** in the dashboard to check it against OSV. The browser rechecks cached Git blobs and npm tarballs before use. The regular site build clears `browser/dist/pilot`, so run `build:pilot` last when testing both.

### Compare the scan with local Bomscan

Use the same Bomscan version, platform and project commit. Run native Bomscan on the full checkout with the project's original Dockerfile and ignore files. Keep the original base references and record the resolved digests and any release build arguments. Check the Dockerfile SHA-256 in the browser log and `build.dockerfileSha256` in the native receipt against the file at that commit.

If the Dockerfile copies a prebuilt executable, build it first with the project's own instructions. For example, run `make coredns` in the CoreDNS checkout. Compiler versions, build flags and Git metadata can change the executable and the resulting filesystem digest.

Compare the final-stage inventories by group, package name and version, counting each occurrence. Check both directions for missing or additional software. Keep build artifacts and lockfile inventories separate. Identical software lists can still have different dependency edges, paths, metadata or filesystem digests. Compare those fields separately if you need them.

The following Linux check compares the Wasm scanner with the native directory cataloger on an executable, a JavaScript archive and a filesystem with links and installed packages. It uses a user namespace for ownership and never creates a Dockerfile. It also checks that a later copy takes precedence over an earlier install when Bomscan assigns component IDs. These scanner checks cannot establish parity for a project build.

```nu
bun run build:engine
bun run --cwd browser check:pilot
```

## Build and run the static site locally

Install both packages from the repository root. The build uses Bun for the dashboard and Go for the Linux binaries and WebAssembly cataloger:

```sh
bun install --frozen-lockfile
bun install --cwd browser --frozen-lockfile
bun run --cwd browser check
bun run --cwd browser build
```

`browser/dist/` holds the built static site:

- `index.html`, `landing.css`, and `landing.js` show the scan simulation, benchmarks, and install commands. The charts compare [Bomscan and Syft on local images](../validation/public/catalog-comparison.json) and [Bomscan and Docker plus Syft starting from source](../validation/public/source-comparison.json) on Linux.
- `demo.html` and `assets/` serve the Vue dashboard. Older `scan.html` links redirect to Findings. Only an image archive scan loads `archive.js`, `wasm_exec.js`, and `catalog.wasm`.
- `loader.js` and `sw.js` start the optional Linux engine. Download `bomscan-proxy.js` to run the network relay on your computer.
- `unkernel.wasm` and `distros/<image>.erofs`: the kernel and Debian image pinned in `engine-vm/pins.json`. The build verifies the SDK's kernel and the release's `distros.json` entry and image against their SHA-256 checksums, caching checked downloads in `browser/.cache/`.
- `app/linux-amd64/` and `app/linux-arm64/` hold the prebuilt dashboard archive with its matching engine and a `SHA256SUMS` file. The browser guest uses the ARM64 archive. Verify downloads with `sha256sum --check SHA256SUMS`.
- `licenses/`: notices for the kernel bundle, the Debian image, and the adapted relay, with source references and unkernel's third-party notices.

Serve the static site with the first command and optionally start the network relay in another terminal:

```sh
bun run --cwd browser serve
bun run --cwd browser proxy
```

Open `http://localhost:8790/demo.html#findings` for the dashboard or `http://localhost:8790/` for the landing page. To serve the built demo with Docker on Linux from the repository root:

```sh
docker run --rm --network host -v ./browser:/site:ro oven/bun:1.4.5 bun /site/scripts/serve.ts
```

`serve` answers like a static host such as GitHub Pages: no isolation headers, single byte ranges with `206` and `Content-Range`, a stable `ETag`, and `If-None-Match` and `If-Range`. Pass `--port` to move it, and pass the new origin to the proxy with `--origin`.

## How the Linux engine starts

1. The dashboard checks browser features before offering Linux modes. Selecting **Connect to Tailscale** or starting Linux with a reachable relay loads the guest code and runs the SDK's `checkSupport()`.
2. It registers `sw.js` under the site's project directory. The service worker adds cross-origin isolation headers to `demo.html`. If needed, the tab reloads once to apply those headers and resumes startup.
3. It acquires a Web Lock for the disk. If another tab has the engine open, close it before retrying.
4. It boots the kernel in a dedicated worker, reads the Debian image via range requests, and attaches two disks in the origin private file system (OPFS). The loader checks both disks before starting the server and warns if storage fails during a session.
5. On first boot the guest installs Git, `uidmap`, and `e2fsprogs` in parallel with Bun and the app. The loader verifies the bundle against its build checksum. The guest verifies Bun against `browser/pins.json`, unpacks the app, and runs `bun install --frozen-lockfile --production`. An app update replaces only `~/bomscan/app`. The guest keeps Bun in `~/.local/bin` and stores the database and scanner in `~/bomscan/data`. Later starts reuse the tools and mount the build cache.
6. It starts `bun server/index.ts --production` with `BOMSCAN_BROWSER_BUILD=1` inside the guest. The dashboard sends API requests to `http://localhost:3000/api/` inside the guest via `vm.fetch()`, keeping page cookies and authorization headers outside the guest. If the server exits, the dashboard switches back to direct scans.

The guest reports the browser build through `/api/status`. In **Settings → GitHub access**, a new connection defaults to a personal access token; you can also enter a GitHub App ID and private key. Only the local server offers GitHub App callback settings.

## The proxy

In Bomscan relay mode, the Linux guest reaches the internet through a [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) proxy running on your machine. TLS terminates inside the guest: the proxy sees only hostnames, ports, and encrypted bytes, and GitHub and OSV see the guest's requests just as they see the local server's. `browser/proxy/` implements Wisp v1 on Bun's WebSocket server and TCP sockets with no external dependencies:

```sh
bun install --cwd browser --frozen-lockfile
bun run --cwd browser proxy
```

It listens on `ws://127.0.0.1:8791/` only, which the loader uses by default. `--port` selects another port, and each `--origin` adds a page origin that may use the proxy, replacing the defaults `http://localhost:8790` (the local loader) and `https://visorian.github.io` (the GitHub Pages site). The proxy compares the WebSocket `Origin` exactly and rejects missing or foreign origins at the handshake so other sites cannot use it. A program on your machine can still send any `Origin`; listening on loopback is what keeps it local.

The proxy allows HTTPS on port 443 for the hosts below, plus HTTP on port 80 for signed Debian package indexes and packages from `deb.debian.org`:

| Host                                                                   | Used for                                                   |
| ---------------------------------------------------------------------- | ---------------------------------------------------------- |
| `api.github.com`                                                       | The GitHub API, including Actions artifacts and lockfiles  |
| `github.com`                                                           | Git checkouts and release downloads of Bun and osv-scanner |
| `release-assets.githubusercontent.com`                                 | Where those release downloads redirect                     |
| `productionresultssa<N>.blob.core.windows.net`                         | Where Actions artifact downloads redirect                  |
| `registry.npmjs.org`                                                   | Bomscan's production dependencies and `bun audit`          |
| `api.osv.dev`                                                          | Matching against OSV                                       |
| `ghcr.io`, `pkg-containers.githubusercontent.com`                      | GitHub Container Registry tokens, manifests, and layers    |
| `auth.docker.io`, `index.docker.io`, `registry-1.docker.io`            | Docker Hub login, manifests, and layers                    |
| `production.cloudfront.docker.com`, `production.cloudflare.docker.com` | Docker Hub layer downloads                                 |
| `mirror.gcr.io`                                                        | Docker Hub mirror                                          |
| `deb.debian.org`                                                       | Debian packages                                            |
| `biceptypes.azurecr.io`, `wus3managed232.blob.core.windows.net`        | Radius Bicep type manifests and layers                     |
| `get.helm.sh`, `get.pulumi.com`                                        | Helm and Pulumi release downloads                          |

Everything else, including UDP, is refused. `browser/proxy/allowlist.ts` holds the list. The proxy logs every destination it allows or refuses and the bytes each connection carried.

Desktop setup suggests `ws://127.0.0.1:8791/`. Allow local network access if the browser asks. To use a trusted remote relay, enter its secure `wss://` address. A `?wisp=` link prefills the address and connects only when you choose **Test relay** or **Start Linux engine**.

## GitHub Pages

`.github/workflows/browser-pages.yml` checks and builds the site on relevant pull requests and deploys `browser/dist` from `main`. Anyone can open `demo.html#findings` without a relay for public lockfiles, SBOMs, or local image archives.

## Linux engine requirements and limits

The Linux guest requires a secure context, WebAssembly JSPI, service workers, Web Locks, persistent browser storage, and WebSockets. On unsupported devices, **Settings → Computed SBOMs** lists what is missing while public lockfile and SBOM scans continue to work. Local image archives require WebAssembly and a worker.

- **Credentials stay in the browser profile.** The guest's disk (with Bomscan's database, encrypted settings, and `settings.key`) lives in the origin private file system of the page's origin. Any code served from that origin can read it, so serve the build only from an origin hosting trusted Bomscan code. Clearing site data removes everything.
- **The server runs only while the tab is open.** Scheduled refreshes run only while the tab stays open.
- **One tab at a time** can use the data.
- **GitHub access.** Device sign-in works for public repositories when configured (`BOMSCAN_GITHUB_CLIENT_ID`). For private access, use a token or a GitHub App ID and private key (the installation picker requires a callback to the local server). In Bomscan relay mode, `bun audit` can reach only the npm registry.
- **Execution boundary.** The browser runs the arm64 engine inside the Linux guest. The proxy only forwards traffic and never runs the engine or stores scan results. Use the file picker in **Settings → Images and SBOMs** to upload JSON files from your device.
- **Storage.** A 4 GiB data disk holds Debian changes, Bun, Bomscan, and its database. A separate sparse 32 GiB disk at `/scratch` holds the build cache and checkouts and grows as the guest writes data. Both count toward the site's storage quota; use a regular browser window for large builds because private windows have lower storage caps. Reopening the app clears temporary files from interrupted builds and keeps completed layers.
- **Resources.** Desktop guests use up to 4 CPUs and 3.5 GiB of RAM; phones use the SDK's smaller memory budget. Large compilations can run out of memory, and an arm64 build can include different packages from a CI image built for amd64.
