# Bomscan in the browser

Open the [hosted browser app](https://visorian.github.io/bomscan/) on a desktop or phone and choose **Open in browser**. The landing page simulates a scan. The **Findings** dashboard checks live OSV data and saves results in your browser so you can reopen **Findings**, **Inventory**, and **Settings**.

## Choose a scan mode

The switch beside the repository field in **Findings** selects how the next repository is scanned.

| Mode                         | What you can scan                                               | What it reads                                               |
| ---------------------------- | --------------------------------------------------------------- | ----------------------------------------------------------- |
| [Lockfiles](#lockfile-scans) | Public GitHub repositories                                      | Lockfiles on the default branch                             |
| [Build](#browser-builds)     | Public Go, JavaScript, TypeScript, Python and Rust repositories | Project files, build scripts and supported Dockerfile steps |

Bomscan saves the mode with the repository, so **Refresh** repeats the same kind of scan. The tab contacts GitHub and OSV itself and needs no local helper. For Dockerfile commands, registry images and private repositories, [run the dashboard locally](dashboard.md).

## Lockfile scans

- In **Findings**, choose **Lockfiles**, enter a public GitHub repository and choose **Scan**. Bomscan reads the default branch and builds a CycloneDX SBOM from npm lockfiles (v2 and v3), pnpm lockfiles (v6 and v9), `bun.lock`, and requirements in `go.mod`, including nested files. Open **Scan details** to inspect coverage and download the SBOM.
- In **Settings → Images and SBOMs**, open CycloneDX, SPDX 2, or Bomscan SBOM JSON files up to 32 MiB. To try it without a file, choose **Scan CoreDNS example**.
- To inspect what shipped in a container image, choose an uncompressed Docker save or OCI `.tar` archive containing a single Linux image. The archive scanner loads a Go cataloger in a WebAssembly worker. It verifies layer digests, reads slices of the selected file, and supports up to 256 layers and 2 GiB of expanded data (phones may run out of memory on smaller images).

Files stay on your device. Bomscan sends package names, ecosystems, and versions to OSV. Lockfile scans use GitHub's API to read the Git tree and supported lockfiles. Bomscan also reads up to 60 pnpm workspace manifests to label peer dependencies, or 6 if GitHub does not report remaining quota. It reserves requests for lockfiles and limits total downloaded files to 16 MiB. If a manifest is skipped, **Scan details** explains which peer labels may be missing.

For a higher GitHub API limit on lockfile scans, enter a personal access token in **Settings → GitHub access**. The token stays in memory until you reload or close the tab. Browser builds always use unauthenticated GitHub requests.

## Browser builds

Browser builds require a secure context, WebAssembly and web workers. Bundling JavaScript or TypeScript, running project scripts and reconstructing runtime images also require WebAssembly JSPI. The first Go scan downloads about 42 MiB for the scanner, Go driver and standard library. If a mobile browser reloads the tab, try a desktop with several GB of available memory. Large projects can download more than a gigabyte of dependencies and take several minutes.

1. In **Findings**, choose **Build** and enter a public GitHub URL or `owner/repository`.
2. To change the defaults, open **Build options**. You can specify a branch, tag or commit, a directory and an entry point. For a nested Go module, set the directory to the module root.
3. Choose **Scan** and keep the tab open. If Bomscan offers a list of workspace packages, select one, or select **Full build** to run the root build script. If a script or Dockerfile requests a file, [check the URL](#files-requested-by-scripts-and-dockerfiles) before approving the download. Choose **Cancel** to stop the build.
4. Select the repository in **Findings** to see the coverage of each result and a warning if the build script did not run. **Scan details** shows the same coverage. Download the artifact and its CycloneDX JSON. Some projects produce a partial runtime inventory or a separate lockfile report. See [browser build coverage](#browser-build-coverage) for the differences.

The list beside **Build** selects whether Bomscan runs the project's build script. The scan is saved with this choice, and **Refresh** repeats it.

| Build type              | Build script                                                                  | What the scan can miss                                                                                                      |
| ----------------------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| **Full build**, default | Runs whenever the guest [supports it](#project-scripts), without a time limit | Code whose package the scanner cannot identify, and the packages of final Dockerfile stages that Bomscan cannot reconstruct |
| **Fast scan**           | Skipped if Bomscan can read the source or the final image stage instead       | Dependencies bundled into generated files, if it skips the script                                                           |
| **No scripts**          | Never runs                                                                    | Dependencies bundled into generated files, and the final Dockerfile stage of JavaScript projects                            |

If the guest cannot run the script, **Full build** scans the project like **Fast scan**. If the script starts and fails, the scan stops. An entry point always replaces the script. In a browser without WebAssembly JSPI, the list starts on **Fast scan**.

Each result names what it covers. **Build output** contains the files that the script generated. **External dependencies** lists runtime packages that the output can import without containing them. **Runtime files** covers the reconstructed final Dockerfile stage. **Go modules** covers the Go program. **Declared dependencies** names a lockfile. **Source bundle** is Bomscan's own bundle of the source and can differ from the published files. Scans saved by earlier versions show only their file names and have no script warning until they are built again.

The name of a saved scan states what ran. **Full build** means that the build script ran. The other names after selecting **Full build** are **Package scan** for a workspace package, and **Source scan** if no script ran, for example with an entry point, a Python or Rust lockfile or an unsupported script. **Refresh** still repeats the selected build type. The warning recommends **Full build** only if the guest can run the script.

The bar advances when a scan reaches a new stage or completes a batch of files, packages or advisories. It can pause during a long operation. Open **Build log** to read the complete messages. Scroll up to pause automatic scrolling or return to the bottom to follow new entries.

Bomscan saves the generated inventories with the build options and commit, then checks package versions against OSV. Open **Findings** for advisories and **Inventory** for packages. **Refresh** builds the repository again if its branch has a new commit. Otherwise it checks the saved snapshot against OSV.

## Browser build coverage

A [browser build](#browser-builds) resolves the selected revision or default branch to one commit. The browser verifies each file against its Git blob ID and rechecks cached Git blobs and npm tarballs before use. A truncated Git tree stops the scan. Go and JavaScript builds read up to 10,000 files and 192 MiB from the selected directory and stop at Git submodules.

For Go, JavaScript and TypeScript, Bomscan reads the Dockerfile to find a Go or esbuild target and a package script such as `npm run package` or `pnpm build:docker`. A single script can use its stage’s argument and environment defaults and local file copies after `COPY . .`. If no script is selected, Bomscan looks for `build` in `package.json`. For a library, **Fast scan** can [bundle the source instead](#libraries-built-by-a-compiler) or [combine it with the locked dependencies](#pnpm-libraries-with-other-build-scripts). Set an entry point to skip scripts and runtime assembly.

**Fast scan** and **No scripts** stop after ten minutes, including downloads and scanning but not the time a question waits for your answer. If the limit expires, the tab releases the worker. Try a smaller project directory or a specific entry. **Full build** has no limit. A large Next.js production build can take over an hour.

The browser can reuse immutable GitHub files and npm archives from its HTTP cache. Bomscan verifies their contents on every read. It removes the earlier duplicate download cache when you start a scan. GitLab batches use a separate cache so you can retry after a failed download. Bomscan clears it when a build finishes or you cancel. These steps leave saved inventories and Findings intact.

### Python and Rust

Set **Directory** to the folder containing the lockfile. Bomscan gives Go and JavaScript projects priority when it finds `go.mod`, `package.json`, a conventional JavaScript entry point or a JavaScript workspace. To select a different input in a mixed project, enter the filename under **Build options → Entry point**. If the directory has both Cargo and Python pins, choose one file per scan.

| Input                 | What the SBOM covers                                                                                                                                                                                  |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `uv.lock`             | Dependencies reachable from the local project or virtual workspace members. Bomscan excludes development groups and extras.                                                                           |
| `poetry.lock`         | Non-optional main packages. Older locks without group labels can include development packages.                                                                                                        |
| `Pipfile.lock`        | Pinned packages in the default section.                                                                                                                                                               |
| `requirements.txt`    | Exact `==` pins and compatible transitive dependencies from PyPI. Ranges, includes, extras and direct URLs in this file limit coverage.                                                               |
| `Cargo.lock` v3 or v4 | Locked crates across features and targets. Bomscan uses local `Cargo.toml` files to omit identifiable dev-only dependencies. Build dependencies stay, as in `.dep-v0`. Ambiguous branches can remain. |

Bomscan fetches up to 16 MiB of dependency files. The browser worker reads all five formats directly, using `smol-toml` for Cargo, uv and Poetry. These scans work without WebAssembly JSPI or a Linux guest. Bomscan does not install packages, compile code or run project scripts.

**Python.** Under **Build options**, choose the CPython version for Linux x86_64. The default is 3.14. Enter a patch version if a dependency checks one. Bomscan treats 3.14 as 3.14.0 for full-version checks. It skips inactive dependencies and flags markers it cannot evaluate.

For `requirements.txt`, Bomscan asks PyPI for the dependencies of the pinned releases. It tries the exact version when specified or the current release otherwise. It checks numeric constraints and the selected Python version. It does not search older releases. If a constraint conflicts, metadata is missing or the scan reaches its limits, the result covers only the direct pins. Unpinned versions can change between scans.

For all four Python formats, Bomscan also selects wheels for the chosen CPython version on Linux x86_64 with glibc. It checks each wheel’s SHA-256 digest against the lockfile. For requirements without hashes and dependencies resolved from PyPI, it uses the digest from PyPI. The separate wheel inventory includes packages found in vendored metadata and bundled `.cdx.json` files.

Bomscan downloads up to 128 MiB of wheels, smallest first. It warns when a wheel is missing, exceeds the limit, fails verification or contains files the scanner cannot identify.

**Rust.** A GitHub scan of `Cargo.lock` is partial. It cannot determine which features, targets or workspace members went into a particular build. For an existing Linux binary, choose **Build** in **Findings**, open **Build options** and select the file under **Or a local Rust binary**. Bomscan reads the ELF headers and embedded Cargo inventory (`.dep-v0`) without uploading or running the file. If the inventory is absent, the scan stops. The SBOM retains local, Git and build dependencies. Only crates.io names and versions go to OSV.

Lockfile inventories appear under **Inventory → Lockfiles only**. They cannot verify installed files or base image packages. The [CLI comparison](../validation/public/browser-parity.json) records the inputs, package counts and version checks for 13 Python and 13 Rust projects.

### Static sites on Alpine

**Fast scan** reads only this inventory. **Full build** also runs a supported build script and saves this inventory as **Runtime files** beside the build output. If the inventory fails after the build, the result keeps a warning.

When a final Nginx Alpine stage only copies a static site into the document root and performs supported configuration steps, Bomscan skips the frontend build. It reads the Docker Library package report for the matching Linux amd64 image. Check the image digest, report URL and checksum in the download. The `.base.cdx.json` inventory covers Alpine and its packages. It cannot identify dependencies embedded in the site's JavaScript.

For a supported Alpine stage that installs a web server and copies the built site to a document root such as `/www`, Bomscan reconstructs the Alpine filesystem and applies the package changes. The `.rootfs.cdx.json` report covers the operating system and installed packages. Bomscan skips the frontend build and excludes site assets.

### Yarn production installs

**Full build** also uses this scan. The guest cannot install a Yarn lockfile, so the build script usually cannot run.

When a Node Alpine stage copies `node_modules` from a separate stage that runs `yarn install --production --frozen-lockfile`, Bomscan uses the Yarn version from the shared base image. The guest resolves the Yarn v1 lockfile for Linux x64 with lifecycle scripts disabled. The tab verifies the installed packages against the lockfile's SHA-512 digests and reads the package manifests inside each archive. The `.runner.cdx.json` report covers those manifests and the reconstructed runtime. It excludes generated application bundles and files created by lifecycle scripts.

### Next.js route bundles

**Fast scan** uses the scans in this section instead of the build script. **Full build** runs a supported script and adds the packages of a supported Node Alpine stage as **Runtime files**. It bundles routes only if the guest cannot run the script.

If the final Node Alpine stage installs packages in a fresh workspace with `pnpm add`, Bomscan prioritizes those runtime dependencies. Bomscan reads the package list, pnpm version and supported overrides from the Dockerfile and checkout. The guest runs pnpm for Linux x64 musl with lifecycle scripts disabled. The tab answers registry requests using public npm metadata and tarballs verified with SHA-512. Bomscan checks installed JavaScript files for bundled modules. If they exceed the runner archive limit, the result says so and still includes the manifests and traced assets. This installer has no general network access.

For supported official Node Alpine releases, the tab resolves the upstream Docker Library recipe. For retired tags it searches up to 100 catalog changes and requires an exact match. It checks the Node musl archive against the official release SHA-256, installs Alpine packages in the guest and respects a supported final-stage npm removal. The runner archive contains selected runtime files and installed manifests. It omits application output and lifecycle-generated files. Treat this inventory as partial.

When the final stage copies Next.js standalone output, the guest can install a subset of the locked workspace for Linux x64. Bomscan traces the installed server imports without compiling the framework. It uses Next.js file tracing for supported external imports and executable assets. It releases the trace worker before installing packages for the final stage. This also works when the final stage has no separate package install. The scan covers traced manifests and supported assets. It skips the project's Next.js configuration, rendered pages and generated application code. Dynamic imports and custom build rules can change which packages ship.

If a traced Windows executable has no resources or managed code, the browser reports the executable name with an unknown version and counts each npm installation separately, as the native Syft scan does. Other Windows executables can stop the scan.

For other JavaScript projects that declare Next.js and have routes under `app`, `pages`, `src/app` or `src/pages`, Bomscan uses esbuild in the offline guest. It follows local imports from route entries, emits shared chunks and source maps, and builds other detected entries. It skips the project scripts, type checks, code generation and page rendering. The tar is for inspecting compiled code. It cannot serve the production app.

With a supported pnpm v9 lock and an exact pnpm version, the guest uses Bun to read the lock. The tab verifies the packages and esbuild bundles reachable dependencies. This path does not download the pnpm executable. Next.js and unresolved `@/` and `~/` imports stay external. With other locks or **No scripts**, route bundles leave npm imports external. See `routes.json` in the archive for esbuild’s input and output graph.

The archive's CycloneDX document lists what Bomscan detected in the files. A bundle with no embedded dependencies may produce an empty inventory. A separate lockfile download and `*.lock.cdx.json` cover declared packages, including development dependencies. Neither document describes the original Dockerfile image. Choose **Full build** for the project’s own build when supported.

### JavaScript and TypeScript packages

Set **Entry point** to `pnpm-lock.yaml` for the root project's production dependencies on Linux x64 with glibc. Bomscan follows linked workspaces, verifies the registry tarballs and scans installed package manifests, native Node addons, Windows binaries, Java archives and bundled JavaScript. It skips lifecycle scripts, application builds and the Dockerfile. This requires a supported pnpm v9 lockfile and regular files for the manifests. The explicit install allows 256 MiB of downloads and 384 MiB of package files across up to 10,000 files.

A private pnpm workspace root with no application entry, production dependencies or Dockerfile can offer a package picker. Bomscan looks for at least two named packages with production dependencies under `packages/*` or `apps/*` in a v9 lockfile. Leave **Directory** and **Entry point** empty to keep the workspace lockfile in scope.

If that layout doesn’t match and there’s no root build script, start script or direct entry, Bomscan checks the workspace paths recorded in the pnpm v9 lockfile. It offers named packages with runtime dependencies, including the repository root, when at least two qualify. If the root exports a missing generated file such as `dist/module.mjs`, choosing it bundles the matching source such as `src/module.ts` when available.

For other selections, Bomscan follows the selected package’s production dependencies and linked workspaces for Linux x64 with glibc. It verifies npm archives and scans the package manifests, native Node addons, Windows binaries, Java archives and bundled JavaScript inside them. If adding bundle evidence would exceed 10,000 files or 128 MiB, Bomscan keeps the manifests, addons, binaries and Java archives and reports the omission. This path skips compilation and scripts and works without JSPI. The result excludes workspace source, generated files and the base image. Each package gets a separate saved scan. **Full build** also offers the root build script if the guest supports it. **No scripts** offers no packages.

For a standalone library that exports a generated file such as `dist/module.mjs`, Bomscan looks for a matching source such as `src/module.ts` before trying generic entry names. This scan covers the selected bundle. Set **Entry point** to choose a different source. If the package's own CommonJS entry loads `dist` files that are missing from Git, Bomscan skips it and looks for the source.

### Libraries built by a compiler

**Fast scan** bundles a library from its source entry when the `build` script only compiles and packages it. Compilers take minutes in the emulated guest, and esbuild can read the source without them. The SBOM lists the dependencies that the source entry imports. The project's own `dist` files usually leave those dependencies external.

Bomscan reads `build`, its `pre` and `post` scripts and the package scripts they call through `npm run` or `pnpm run`. It skips them if all of these are true:

- `package.json` declares `exports`, `module` or `main`, and Bomscan finds a source entry outside `dist` and the workspace packages.
- The scripts call at least one of these compilers: `tsc`, `tshy`, `tsdown`, `tsup`, `unbuild`, `obuild`, `rollup`, `esbuild` or `ts-scripts build`.
- Other commands only delete files in `dist` with `rm` or `rimraf`, or update the documentation with `automd`.
- After the last compiler, commands can also package `dist`. They can copy files within it, add `package.json`, `README.md` or `LICENSE`, create empty `.d.ts` files and clear fields in `dist/package.json` with `json`. An inline `node -e` loop can edit or rename the `.d.ts` files with ShellJS.
- The scripts expand to at most 100 commands and script calls.
- The project has no root Dockerfile, `go.mod` or `start` script. Those can need the generated files.

Any other command, such as a copy from outside `dist` or inline code that loads a project file, needs the script. So does a quoted compiler argument or a shell operator except `&&`. Bomscan then runs it unless the library qualifies for the [pnpm scan](#pnpm-libraries-with-other-build-scripts). If esbuild cannot bundle the source, for example because a generated file is missing, Bomscan logs the error and runs the script. The coverage text below the result names the bundled source entry or says that the project script generated the files.

Choose **Full build** to scan the files that the script generates.

### pnpm libraries with other build scripts

A build script that runs project code can take many minutes in the emulated guest. For a public pnpm library, **Fast scan** skips it and saves two results.

- The `.dependencies.tar` archive and its SBOM cover the locked runtime dependencies of the root package for Linux arm64 with musl. Bomscan verifies each npm archive against its SHA-512 digest and keeps the package manifests, native Node addons, Windows binaries, Java archives and evidence of bundled JavaScript. It follows linked workspaces, but skips development dependencies, optional peers that only development dependencies provide and workspaces that are linked only as peers.
- The `.tar` archive and its SBOM cover the bundled source entry.

Neither result includes files that the script would generate. A published library can also contain code that its build copies from development dependencies. Choose **Full build** to scan the generated files.

Bomscan uses this scan if all of these are true:

- `package.json` declares `exports`, `module` or `main`, has no `start` script and isn't private.
- `package.json` declares an exact pnpm version, and the project has a pnpm v9 lockfile without patched or configuration dependencies. An npm lockfile takes precedence.
- The lockfile lists at least one runtime package from the npm registry.
- Bomscan finds a source entry outside `dist` and the workspace packages.
- The project has no root Dockerfile or `go.mod`.

Bomscan checks the runtime dependencies declared by the root and linked workspaces against the lockfile. If a dependency is missing, a package cannot be verified or esbuild cannot bundle the source with locked versions, Bomscan logs the error and runs the script.

When a library with an npm or pnpm lockfile runs its build script, the generated files can import packages without recording their versions. For a root package with `exports`, `module` or `main` and no start script, Dockerfile or Go build, Bomscan also saves a separate `.dependencies.tar` and SBOM. These contain verified manifests for the root package's runtime dependencies in the Linux arm64 musl guest. Development dependencies are left out. For pnpm, Bomscan also follows linked workspaces. The **Resolved** category includes these versions even if the library leaves them out of its generated files. If a project declares runtime dependencies but gets no such archive, the coverage text of its build output says that imported packages are not listed.

### Project scripts

The browser verifies npm tarballs against their SHA-512 digests. The project runs in a Linux arm64 guest without a network interface. Installation skips dependency lifecycle hooks. Missing integrity records, native extensions and unsupported network operations can stop a build.

- For npm lockfiles v2 and v3, the guest runs the script with Bun. Projects without declared dependencies can run without a lockfile. Bun and the runtime libraries cost about 40 MiB on the first run.
- Bomscan replaces the `tsc` command of TypeScript 6 and 7 with [tsrs](https://github.com/oxc-project/tsrs) 7.1.2, a Rust port of TypeScript 7 that runs in the tab. The project's own compiler can take minutes in the guest. The first call downloads the verified `@tsrs/wasm` archive, about 3.1 MiB. If tsrs cannot load, stops or reports an error, Bomscan discards its files and runs the project's `tsc` in the guest. The project's `tsc` also runs for `--watch`, `--init`, `--lsp`, `--api`, `--generateTrace`, `--generateCpuProfile`, `--version`, `--help` and response files, for a `tsconfig.json` with transform plugins or one of these profile options, and if the compiler needs a path outside the project and its packages. It also runs if a package can offer TypeScript 7.1 other declarations than the project's version, through `typesVersions` or a `types@` condition. Other TypeScript versions, `node node_modules/.bin/tsc` and tools that load TypeScript as a library, such as `vue-tsc`, run unchanged. Declaration files can differ from TypeScript 6, for example in the order of union types. The build log and the coverage text name the compiler behind each replaced command.
- For pnpm lockfiles v9, Bomscan can read a separate first YAML document for the package manager. Declare an exact pnpm version in `packageManager` or `engines.pnpm`. A small runner in the guest handles `pnpm run`, including `/pattern/` selectors, and `pnpm exec`, because pnpm itself takes about half a minute to start there. With `shellEmulator`, the runner starts the commands of simple scripts itself. These scripts contain only commands joined by `&&`, plain or quoted arguments and variable assignments such as `NODE_ENV=production` before a command. If a script uses other shell syntax or shell builtins with `shellEmulator`, needs another pnpm command, or the project configures the script shell, Node options or `pre` and `post` scripts, the browser loads the verified Linux arm64 musl pnpm executable, which that release must publish. For example, pnpm 12.3.4 adds about 18 MB. The installer uses browser memory for up to 1.5 GiB of expanded dependencies. It supports registry packages and local workspace links. pnpm runs offline. With a workspace manifest, pnpm builds can use up to 3.5 GiB of guest memory. Other project scripts keep the 1 GiB limit. For Prisma client generation it can use the schema Wasm binary that ships with the CLI.

### Files requested by scripts and Dockerfiles

When a script requests a file with a plain HTTPS GET through `fetch` or `https.get`, the tab shows the full URL. Check the hostname and path before approving the download. The project controls the URL and the server sees it. If you deny the request, the script receives an error and the browser skips the download. An optional step can handle that error and continue.

The tab asks once per distinct URL in each build. It shares the same read-only file across repeat requests and remembers denials until the build ends. It logs the SHA-256 digest of each download. These files can change between builds. Source files, locked dependencies and compiler tools still follow their usual verification steps.

The tab requires Chrome's public address check and a cross-origin server that allows browser reads. It sends no cookies, credentials, referrer or script headers. It rejects IP literals, custom ports, fragments and redirects. It accepts query strings only for the `family` and `display` parameters of the Google Fonts CSS2 endpoint. A build can request up to 32 distinct URLs and download up to 192 MiB this way.

For a supported Alpine runtime, Bomscan can also read a public file that a Dockerfile downloads with `curl` or `wget` to an absolute path. It asks for approval before each new URL and logs the SHA-256 digest. The runtime can include up to 16 downloads totaling 192 MiB. The tab rejects queries and redirects. If you decline, the standalone Go inventory remains available. Check the runtime report to include any downloaded executables.

For `next build`, the guest uses the project's Next.js package to resolve static `next/font/google` calls. The tab asks separately for each stylesheet and each WOFF2 file. The guest embeds the approved fonts in the CSS and passes it to Turbopack through `NEXT_FONT_GOOGLE_MOCKED_RESPONSES`. This changes how the app packages and preloads fonts. It relies on internal Next.js modules and can fail with other versions, dynamically generated declarations or incompatible stylesheet formats.

### Build outputs

- **Go** uses `go list` for Linux amd64 to find a root command or a single command under `cmd/`. For a project with several commands, specify a directory such as `cmd/server`. Every build mode uses the selected command’s dependency graph with cgo disabled. Bomscan encodes the module versions in a scan-only `.buildinfo.elf` file. It skips compilation and linking, so the file cannot run and the scan does not prove that the project compiles. The driver uses vendored modules or reads the public Go module mirror in read-only module mode. When a ZIP redirects to storage the browser cannot read, the tab can reconstruct it from the upstream commit. It verifies GitHub and GitLab files against the Git tree. The browser caches GitLab tree pages and file sizes by commit so a retry can reuse that metadata even after a download fails. Go verifies module checksums before the scanner reads individual files from the compressed archive. Missing generated files, private dependencies, rate limits and toolchain mismatches can stop a build.
- **TypeScript and JavaScript** build scripts export new and changed regular files as a tar archive. The archive keeps the build paths. When the final Dockerfile stage copies a new output directory from the script stage, the archive includes hidden files and bundled dependencies under that directory. For example, `COPY --from=build /app/.next/standalone ./` selects `.next/standalone/` when the script runs in `/app` after `COPY . .`. This leaves out sibling caches and the workspace’s `node_modules`. The archive preserves relative symlinks that point directly to exported files or directories inside the same new output directory. It skips other symlinks. Bomscan limits each script archive to 50,000 entries including links and 512 MiB including tar headers. Generated files passed to the Go scanner still have a 10,000-file and 192 MiB limit. For explicit entries, [libraries built by a compiler](#libraries-built-by-a-compiler) and projects without a runnable project script, Bomscan discovers source files from manifests, workspace sources, conventional entry points and literal Rollup or tsup configurations. You can specify comma-separated files such as `src/index.ts,src/cli.ts`. This path fetches imported packages and their declared dependencies from npm and checks SHA-512 digests. Only bundled packages enter the SBOM, including a declared dependency that a package loads in a `try` block. It selects compatible versions from supported npm, pnpm or Yarn v1 lockfile records or registry metadata. When the only lockfile is a text `bun.lock`, Bomscan resolves imports from the issuing package or workspace and requires a SHA-512 pin from the default registry. esbuild emits bundles and source maps in the isolated guest. It skips dynamic configuration, type checking and framework packaging. Builds ignore committed `node_modules` directories, such as test fixtures, and install packages from the registry instead.

### Bundled JavaScript dependencies

Choose **Full build** to scan the files a project generates. When **Fast scan** skips the project script, Bomscan scans its own source bundle. The two builds can include different packages. A library can ship code in its build tools that an application using the library leaves out.

A package can import an optional peer inside `try` and work without it. Bomscan adds the peer to its source bundle if the lockfile provides it. In a project without a lockfile, Bomscan reads npm metadata to find the version that a Bun install places in the root `node_modules`. Development dependencies can provide it, even with `bun install --production`. For example, `debug` picks up the `supports-color` version that `mocha` installs. The import stays external when nothing provides the peer or the package excludes the build platform. If the lookup fails, the scan reports a coverage gap. This can happen with Git or URL dependencies, workspaces, overrides, more than 1,500 dependency requests or a registry failure.

The browser keeps generated `.vite/license.md` and `.vite/license.json` reports alongside the JavaScript output. A report can help identify a version when the bundle also contains evidence for that package. A license entry alone does not add a component to the SBOM.

For npm and pnpm script builds, Bomscan reads the installed package versions before the script runs. It can use those versions to identify code in the generated files, including code copied from a development dependency. When Bomscan recognizes a prebuilt script or source map copied unchanged from the repository or an installed package, it avoids assigning the application's dependency versions to that copy. The version list stays outside the downloaded tar. A scan of that tar alone can identify fewer packages, so keep its SBOM as well.

### Runtime filesystems

For a supported Go build, Bomscan runs the native engine’s dependency query in Wasm and encodes the result with the same Go build information generator. It recognizes direct `go build`, simple `xx-go` commands, some Make targets and conditional builds that invoke a Go driver. It reads the Makefile or driver source without running it. For supported Make targets Bomscan checks the output path and resolves literal build tags. For a plain `make` it also checks the first target and the module name. **Fast scan** skips frontend scripts for direct scans. **Full build** runs a supported `package.json` build script first, which can provide generated files that Go requires. The inventory still covers only Go modules and the runtime files. If the repository contains a `package.json`, the coverage text says that its npm packages are not covered.

For supported staged builds Bomscan reads the Go version from the builder’s Linux amd64 image history and can derive an untagged checkout version from the commit time and hash. For an Alpine runtime it can select the upstream minirootfs release from the Docker Library report. It checks the archive checksum and requires every installed package and version to match the report before it applies the runtime package instructions.

When the builder copies the checkout, Bomscan applies Docker ignore patterns before resolving Go dependencies. For an explicit release tag it verifies that the tag resolves to the selected commit. It uses that tag for a declared `VERSION` build argument and for Go version stamping when the builder has Git metadata. For a branch or commit scan with Git metadata, Bomscan checks the first 100 GitHub tags for a release at that commit. When Go chooses the output name, the tag must also match the module path’s major version. If several releases match, select one in **Build options**. Ignored tracked files and module downloads inside the checkout can mark the build as modified. Arbitrary build arguments, untracked files and changes made by skipped commands can affect the result.

For `scratch` and supported static Distroless bases, Bomscan scans a temporary filesystem and discards it. You get the Go artifact and one CycloneDX document covering the runtime. Bomscan uses the executable’s destination in the Dockerfile, which can differ from its download name.

A single-stage Dockerfile can copy a prebuilt command directly from the project. If the file is absent, Bomscan can substitute build information for a single unambiguous Go command when its destination matches the absolute executable path in a JSON `ENTRYPOINT`. Bomscan reads declared argument defaults and Linux amd64 target values. For a copy to `/` that uses a declared argument as the filename, it can infer that name from the entry point. Other simple file copies use the checked-in contents and executable bits. Missing files stop the runtime scan.

A Go Dockerfile that copies one executable from a previous stage into a supported Docker Official Image can produce a second download, `<name>.rootfs.tar`. Bomscan supports single-layer images with a Git-published OCI layout or a simple `FROM scratch` and `ADD` of the upstream root filesystem. This includes Debian slim tags when the final stage copies the executable without installing additional packages. Bomscan resolves the tag and architecture at build time. For OCI imports it checks the published manifest digest, config and layer digests. A root filesystem built from an upstream archive can differ from the registry layer.

On Alpine the guest can apply simple `apk upgrade` and `apk add` steps before or after the copy. It can also create symbolic links to the executable. The browser reads Alpine indexes and packages from a public mirror. The build log records each index URL and SHA-256 digest. Mirrors can briefly serve different package versions after an update. The guest uses apk from the same image tag to select and verify x86-64 packages with networking and package scripts disabled. The tar omits container configuration, file capabilities and build-stage commands such as license generation. Unsupported steps, inaccessible images and package errors leave the standalone output available. A failed runtime scan is labeled separately.

### Static Distroless runtimes

Bomscan supports `gcr.io/distroless/static-debian<version>` with the `latest` or `nonroot` tag. For the unversioned `gcr.io/distroless/static` alias, the upstream recipe must identify a single Debian release and the versioned amd64 image must have the same digest.

The tab resolves the image index and Linux amd64 tag in Google Artifact Registry. Both must identify a common upstream source revision. Bomscan reads that revision's package selection, Debian lockfile, user and group definitions, home directories and OS configuration. The offline guest unpacks the verified Debian files and uses the original package control records, checksums and copyright files. It builds the certificate bundle and preserves numeric owners and file modes. It never runs Debian maintainer scripts.

If the build stage sets a single Linux file capability on the executable with a literal `setcap` command, Bomscan includes the corresponding extended attribute in its filesystem fingerprint. The downloaded executable receives no privileges.

The tab downloads Debian packages from `mirrors.sdu.edu.cn` and checks each SHA-256 against the upstream lock. Live mirrors remove superseded certificate updates. The static site build also collects Debian's archived `ca-certificates` updates with versions of the form `YYYYMMDD~debNuN` and their sources from Debian Snapshot. The tab reads only the archive named by the selected package digest. It never installs these certificates as browser or system trust roots.

This path supports the static Debian rules above. An unsupported rule or missing archive stops the runtime scan. You can set an entry point to inspect the executable alone. Bomscan has no copy of the registry layers. Upstream changes to the build rules can change the filesystem digest.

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

On Linux, install Bun, GNU tar and at least the Go version in `engine/go.mod`. Run these commands from the repository root.

```nu
bun install --frozen-lockfile
bun install --cwd browser --frozen-lockfile
bun run --cwd browser check
bun run --cwd browser build
bun run --cwd browser serve
```

Open `http://localhost:8790/` for the landing page, `http://localhost:8790/demo.html#findings` for the dashboard or `http://localhost:8790/demo.html?build#findings` for the build form.

The site build packages the browser workers, Go driver and standard library. It extracts three shared libraries from verified Alpine packages. Set `BOMSCAN_GO_TOOLCHAINS` to a comma-separated list of Go patch versions to include more SDKs. To rebuild only the workers and their assets after the first site build, run `bun run --cwd browser build:pilot`.

The browser loads only the selected SDK. It reads a Go builder tag from the Dockerfile or a local prebuild's `.go-version`. It logs the actual version and warns if the requested SDK is missing. A different standard library can change the inventory.

The built site lives in `browser/dist/`.

- `index.html`, `landing.css`, and `landing.js` show the scan simulation, benchmarks, and install commands. The charts compare [Bomscan and Syft on local images](../validation/public/catalog-comparison.json) and [Bomscan and Docker plus Syft starting from source](../validation/public/source-comparison.json) on Linux. A third chart shows [cold browser builds of three public projects](../validation/public/browser-builds.json) on the deployed site.
- `demo.html` and `assets/` serve the Vue dashboard. Older `scan.html` links redirect to Findings. Only an image archive scan loads `archive.js`, `wasm_exec.js`, and `catalog.wasm`.
- `pilot/` contains the workers, Go driver and runtime files that browser builds load on demand.
- `unkernel.wasm` is the kernel that runs project scripts and package installers in the offline guest.
- `app/linux-amd64/` and `app/linux-arm64/` hold the prebuilt dashboard archive with its matching engine and a `SHA256SUMS` file. The landing page links to them. Verify downloads with `sha256sum --check SHA256SUMS`.
- `licenses/` contains notices for the kernel bundle, source references and unkernel's third-party notices. See `pilot/licenses/` for the browser build tools and runtime.

To serve the built demo with Docker on Linux, run this command from the repository root.

```nu
docker run --rm --network host -v ./browser:/site:ro oven/bun:1.4.5 bun /site/scripts/serve.ts
```

`serve` emulates GitHub Pages. It omits isolation headers and supports single byte ranges with `206` and `Content-Range`, a stable `ETag`, `If-None-Match` and `If-Range`. Pass `--port` to change the port.

## GitHub Pages

On relevant pull requests, `.github/workflows/browser-pages.yml` runs the browser tests and bundles the dashboard and workers. Changes to the Go scan path also run a small offline fixture against the bundled worker. It checks the module inventory and rejects compiler downloads and requests that Safari would block. Packaging changes and deployments build the full site and run the same fixture once. The CoreDNS demo uses a saved SBOM. CI never builds CoreDNS.

Changes to site inputs on `main` deploy `browser/dist`. Open `demo.html#findings` for lockfile scans or `demo.html?build#findings` for browser builds.
