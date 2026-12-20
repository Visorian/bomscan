[![bomscan. See what ships in your images.](browser/public/social-card.png)](https://visorian.github.io/bomscan/)

# bomscan

[![Latest release][version-badge]][version] [![GitHub release downloads][downloads-badge]][downloads] [![CI on main][ci-badge]][ci] [![Apache 2.0 license][license-badge]][license] [![OpenSSF Scorecard][scorecard-badge]][scorecard]

[version-badge]: https://img.shields.io/github/v/release/Visorian/bomscan?label=version&labelColor=25283f&color=a5afff
[version]: https://github.com/Visorian/bomscan/releases/latest
[downloads-badge]: https://img.shields.io/github/downloads/Visorian/bomscan/total?label=release%20downloads&labelColor=25283f&color=76f2d0
[downloads]: https://github.com/Visorian/bomscan/releases
[ci-badge]: https://img.shields.io/github/actions/workflow/status/Visorian/bomscan/ci.yml?branch=main&label=CI&labelColor=25283f
[ci]: https://github.com/Visorian/bomscan/actions/workflows/ci.yml
[license-badge]: https://img.shields.io/github/license/Visorian/bomscan?labelColor=25283f&color=a5afff
[license]: LICENSE
[scorecard-badge]: https://img.shields.io/ossf-scorecard/github.com/Visorian/bomscan?label=OpenSSF%20Scorecard&labelColor=25283f
[scorecard]: https://scorecard.dev/viewer/?uri=github.com/Visorian/bomscan

Bomscan compares the packages in your lockfiles with the ones that ship in your container images. Generate a software bill of materials (SBOM) from a Dockerfile or published image and check direct and transitive dependencies for known vulnerabilities.

[Try it in your browser](https://visorian.github.io/bomscan/demo.html#findings) · [CLI](#install-the-cli) · [Dashboard](#run-the-dashboard) · [GitHub Action](docs/image-sbom-action.md) · [Docs](#documentation)

## Install the CLI

Prebuilt `bomscan-engine` binaries for Linux x64 and ARM64 are published on [GitHub Releases](https://github.com/Visorian/bomscan/releases/latest) with SHA-256 checksums. You can also install via:

```sh
# mise (with mise activated in your shell)
mise use -g github:Visorian/bomscan

# ubi (with ~/.local/bin on PATH)
ubi --project Visorian/bomscan --exe bomscan-engine --in ~/.local/bin

# Nix flakes (Linux x64 / ARM64)
nix profile add github:Visorian/bomscan
nix run github:Visorian/bomscan -- version
```

Scan a published image (reads its registry SBOM when available and catalogs layers otherwise):

```sh
bomscan-engine version
bomscan-engine sbom --image docker.io/coredns/coredns:1.15.0 --scan-missing --output out/image
```

Generate a CycloneDX SBOM from a Dockerfile at the root of a project you trust. The build executes the Dockerfile's `RUN` steps on this Linux host without a Docker daemon (see [Inventory engine](docs/engine.md#choosing-the-runtime)). Use a new output directory for each run:

```sh
bomscan-engine build --file Dockerfile --output out/build .
```

## Run the dashboard

### In the browser

Open [visorian.github.io/bomscan](https://visorian.github.io/bomscan/) and choose **Open in browser**. The default **Direct** mode scans public GitHub lockfiles, CycloneDX and SPDX JSON files, and local image `.tar` archives.

To build a public Go, JavaScript or TypeScript project in the tab, choose **Scan mode → Direct browser build → Use browser build**. In **Findings**, enter a GitHub URL and choose **Build and scan**. Check [what the build covers](docs/browser.md#browser-build-coverage) for your project. For registry pulls or Dockerfile commands that need network access, choose **Tailscale** and connect to an exit node.

### Local server (prebuilt archive)

Download and verify the prebuilt Linux dashboard archive (includes the local server, built web UI, and matching `bomscan-engine`; replace `linux-amd64` with `linux-arm64` on ARM64):

```sh
curl -fsSLO 'https://visorian.github.io/bomscan/app/linux-amd64/{bomscan-dashboard.tar.gz,SHA256SUMS}'
sha256sum --check SHA256SUMS
mkdir bomscan && tar -xzf bomscan-dashboard.tar.gz -C bomscan && cd bomscan
chmod +x engine/bin/bomscan-engine
bun install --production --frozen-lockfile --ignore-scripts
bun run start
```

Open `http://127.0.0.1:3000`. See [Dashboard and local server](docs/dashboard.md) for Docker instructions, `bun run import` / `/api/imports`, GitHub App and PAT setup, and environment variables.

### From a source checkout

```sh
bun install --frozen-lockfile
bun run dev
```

## GitHub Action (`actions/image-sbom`)

Publish `bomscan-sboms.json` from a Linux build job after registry login:

```yaml
- uses: Visorian/bomscan/actions/image-sbom@a3eff516597f3fa88d56eee3aa6f8e5d4eb84e03 # engine v0.7.0
  with:
    images: >-
      [{"service": "api", "reference": "registry.example.com/api@sha256:…"},
       {"service": "web", "reference": "registry.example.com/web@sha256:…"}]
    public-keys: ${{ vars.COSIGN_PUBLIC_KEYS }}
```

The action also supports opt-in SARIF reporting to GitHub code scanning for high and critical shipped vulnerabilities missing from Dependabot alerts. See [Image SBOM action and artifact contract](docs/image-sbom-action.md) and [Findings report](docs/findings-report.md).

## Documentation

- [Dashboard and local server](docs/dashboard.md): Prebuilt server, local/OCI SBOM imports, GitHub access, lockfiles, refresh and OSV matching, Inventory, Package Search, Findings, and Remediation.
- [Bomscan in the browser](docs/browser.md) covers direct scans, browser builds, Tailscale setup and running the static site locally.
- [Image SBOM action and artifact contract](docs/image-sbom-action.md): `actions/image-sbom` inputs, SARIF workflow setup, and the `bomscan.sboms/v1` contract.
- [Findings report](docs/findings-report.md): Dependabot comparison rules, source evidence contract, publication gates, and worked example.
- [Inventory engine](docs/engine.md): Computed image SBOMs, rootless Linux build execution, caching, optional Syft fallback, and the `unkernel` runtime.
- [CI integration](docs/ci.md): Running `bomscan-engine` on CI workers, cache policy, and scanner handoff.
- [Development](docs/development.md): Requirements, checks, test fixture recording, code standards, dependency updates, and repository structure.
- [Releases](docs/releases.md): SemVer versioning, release workflow, and archive verification.
- [Self-computed SBOMs decision record](docs/decisions/self-computed-sboms.md) and [Research record](docs/research.md): Public comparisons, methodology, and earlier benchmarks.

## License

Bomscan is licensed under the [Apache License, Version 2.0](LICENSE).

- `tools/syft-lazy-license.patch` modifies [Syft](https://github.com/anchore/syft), also licensed under Apache-2.0.
- The fonts in `src/assets/fonts/` are licensed under the SIL Open Font License; each includes its `-OFL.txt` beside it.
