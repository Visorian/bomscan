# Self-computed image SBOMs

## Decision

bomscan computes an image SBOM for a repository without CI SBOMs with the native
engine in [`engine/`](../../engine). The engine parses the repository's
Dockerfile with BuildKit's parser, runs the stages the target needs in rootless
Linux user, mount and PID namespaces on kernel overlayfs, and catalogs the
finished target filesystem with a pinned, patched Syft. It writes CycloneDX and a
receipt that names the reconstructed filesystem digest, the platform and the
SBOM checksum. [Inventory engine](../engine.md) describes how it works.

The engine's `fetch` mode catalogs a published registry image the same way. It is
the reference for agreement checks, and the right source whenever the image
already exists in a registry.

## Approaches not taken

The original plan was to measure four approaches. The owner chose the
native engine instead, because it already worked on real repositories (see
[earlier validation](#earlier-validation)). The other approaches were dropped
for these reasons:

- **Pull and scan** needs a published image. It cannot compute anything for a
  repository whose Dockerfiles have no published image, and that is where
  bomscan needs computed SBOMs most. It stays as `fetch` and as the reference.
- **Static resolution** (base image packages plus package-index and lockfile
  resolution, without running `RUN`) was not prototyped. It cannot see what
  `RUN` produces: compiled binaries, generated files, packages installed without
  a lockfile, or files copied from build stages. The Umami comparison below
  shows this. The published image contains `sql-escaper` 1.5.2, but the
  repository's `pnpm-lock.yaml` pins 1.5.1, because the runner stage installs
  its script dependencies without that lockfile. A lockfile-based resolver
  would report a version the image does not ship. Go module versions and the
  main module's VCS version likewise exist only in the compiled binary.
- **unkernel as the builder** was first set aside as riscv64-only on a single
  CPU. A later spike showed that no longer holds. unkernel
  `0.2.0-261128-df6d726` runs Debian 13 aarch64 on several CPUs in Node, and
  the unchanged engine, cross-built for `linux/arm64`, passed
  `check-namespaces` there once `uidmap` and subordinate IDs were set up.
  Mailpit v1.34.0 built in 27 min 45 s on 4 CPUs against 61 s natively, at a
  650 MB peak RSS. Its 71 packages matched the published image's for both
  architectures, apart from `apk upgrade` drift in `libcrypto3` and
  `libssl3`. It stays an optional runtime, not the default: builds produce
  arm64 instead of the amd64 that usually ships, memory is capped at 4 GiB
  because the kernel is wasm32, and the engine cache has to live on an ext4
  disk outside the guest's root overlay. The [unkernel
  runtime](../engine.md#unkernel-runtime) covers how bomscan uses it.
- **Rootless BuildKit or Podman as the builder** needs a daemon or container
  runtime, plus an image export and import before scanning. The engine catalogs
  the mounted filesystem directly and needs neither. Podman builds stayed a
  reference for the earlier internal validation.

## Public comparisons

Each fixture in [validation/public/fixtures.json](../../validation/public/fixtures.json)
is a public repository whose release workflow builds and publishes its image
from the same Dockerfile. `bomscan-compare` checks the published image index's
BuildKit SLSA provenance: the source revision must equal the fixture revision and
the base image digests must equal the fixture's pins. It then checks out the
release tag like a tag-triggered CI job, builds with the engine against those
base digests, fetches the published image with the engine, and compares the two
CycloneDX inventories.

A package is a PURL type, namespace and name plus one version. Qualifiers such as
architecture or distro are ignored. Missing means only in the published image,
extra only in the build. Version-mismatched counts packages present in both with
different version sets.

| Fixture                                                                                                       | Published image (linux/amd64)                   | Build | Fetch | Shared | Missing | Extra | Version-mismatched |
| ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | ----- | ----- | ------ | ------- | ----- | ------------------ |
| [Umami v3.5.0](../../validation/public/umami.json), multi-stage Node.js (pnpm, Next.js)                       | `ghcr.io/umami-software/umami@sha256:27775432…` | 430   | 429   | 428    | 0       | 0     | 2                  |
| [Mailpit v1.34.0](../../validation/public/mailpit.json), Go, with an npm front-end build in the builder stage | `ghcr.io/axllent/mailpit@sha256:5040a9c5…`      | 71    | 71    | 71     | 0       | 0     | 0                  |

By ecosystem (build / fetch / shared):

| Fixture | apk          | npm             | golang       | generic   | no PURL   |
| ------- | ------------ | --------------- | ------------ | --------- | --------- |
| Umami   | 31 / 31 / 31 | 397 / 396 / 395 | —            | 1 / 1 / 1 | 1 / 1 / 1 |
| Mailpit | 17 / 17 / 17 | —               | 53 / 53 / 53 | —         | 1 / 1 / 1 |

Both of Umami's mismatches come from the runner stage's unlocked `pnpm add`, not
from the engine. The build resolved `graceful-fs` 4.2.12 and `sql-escaper` 1.7.0,
which npm published after the image was created at 2026-11-12T02:59Z (at
2026-11-12T12:06Z and 2026-11-16T05:07Z). The image carries only 4.2.11 and
1.5.2. Every lockfile-installed
package, every Alpine package and every Go module matched.

Wall time and memory, cold caches, one run each:

| Fixture | Build wall | Build cgroup peak | Build largest process | Fetch wall | Fetch cgroup peak | Fetch largest process |
| ------- | ---------- | ----------------- | --------------------- | ---------- | ----------------- | --------------------- |
| Umami   | 151.6 s    | 10.3 GiB          | 2.9 GiB               | 32.3 s     | 2.1 GiB           | 0.63 GiB              |
| Mailpit | 61.3 s     | 2.7 GiB           | 0.72 GiB              | 2.6 s      | 0.12 GiB          | 0.09 GiB              |

The cgroup peak covers the engine, its `RUN` commands and Syft in one transient
systemd scope, including page cache charged to it. The largest process is the
peak resident set size of a single process. Build time includes downloading base
images and every package the Dockerfile installs. Measured on 2026-11-17 on a
24-CPU, 58 GiB Linux 7.2.8 workstation with engine
`64a9a5d26153a9e21a3937cec4051c807205a6ae3f6e255d3b4b0659afd2a368` and Syft
`86272a06d67013753ac9123644aec510080cfc8c2479a16ad0cf605643a83098`. These are
single observations, not a benchmark.

A first Mailpit run cloned the revision without its tag. Go then stamped the
main module as a pseudo-version (`v0.0.0-20261117065328-55a301791fed+dirty`)
instead of `v1.34.0+dirty`. That was the only difference. The build context's
Git state is a build input.

Rerun both from a clean checkout on a compatible worker with the commands in
[CI integration](../ci.md#public-image-comparison). Until the engine scripts
join the application's `package.json`, the comparison needs only Go, Git, Bun
for the Syft installer, and the native prerequisites below.

## Earlier validation

The comparisons above add public, rerunnable evidence to two earlier internal
studies. Only their summaries are in the repository. The internal sources and
records stay local and are not needed to read these summaries.

- [experiments.json](../../validation/experiments.json): the historical
  study of the prototype. Nine production targets, warm median 20.35 s before
  and 4.70 s after the caching changes. One changed service gave a nine-target
  median of 26.06 s before and 11.71 s after. Package components and edges were
  equal in both arms. Removing Syft's file metadata and digest catalogers kept
  package, edge and Grype match parity on nine images. The lazy license patch
  cut Syft's empty-filesystem startup from 0.74 s to 0.08 s with equal output.
- [repositories.json](../../validation/repositories.json): the migrated engine
  on a Go CLI and three production Dockerfiles. The Dockerfile inventories preserved every component field and edge of independent Podman
  builds. Retained Bun bundle evidence added two packages Syft missed. Exact
  reruns reused SBOM bytes and filesystem digests. The engine found all 29
  expected modules in the Go binary.

## Prerequisites

- Linux on amd64. The Syft installer pins `linux/amd64`, and only that platform
  was exercised.
- Linux 6.8 or newer with unprivileged user namespaces and rootless overlayfs.
- Subordinate UID and GID ranges for the user, plus working `newuidmap` and
  `newgidmap`.
- The Go, Git and Bun versions [docs/ci.md](../ci.md) names, to build the pinned
  Syft and run the installer and the application adapter. No container runtime
  or daemon is needed.
- Network access for base images and for anything the Dockerfile downloads.
- Enough memory and disk for the target's own build. Umami needed about 10 GiB
  of cgroup memory, and the build cache keeps base layers and instruction
  snapshots.

## Limits

- Builds run repository `RUN` commands with host networking. Use an isolated
  worker and keep caches from untrusted repositories separate.
- The engine supports a Dockerfile subset. `ADD`, `VOLUME`, `ONBUILD`,
  heredocs, `COPY --link` or `--chmod`, `RUN --network` and secret, SSH or
  tmpfs mounts fail with the offending line. `CMD` and `ENTRYPOINT` must use
  JSON form, and bind mounts must be read-only and come from a stage. Many
  public Dockerfiles fall outside this subset.
- A computed SBOM describes a reconstructed filesystem. Its digest is not a
  registry manifest digest, it is not attested, and it never replaces a CI
  artifact.
- Mutable base tags, unlocked installs and package upgrades resolve when the
  engine builds, so a computed inventory can differ from an image built
  earlier, as Umami's two npm packages show. Base digests can be pinned only
  when provenance or another record names them.
- The Git state of the build context, such as tags, can change stamped versions.
- Native ELF ownership from earlier stages can identify packages that a scan
  of the published image would miss. Both scan paths now inspect retained
  JavaScript bundle evidence.
- Minified JavaScript without source maps leaves dependencies unidentified.
  Cache eviction and portable cache export are not implemented.

## Application integration

- Run collection from bomscan's server through the existing adapter in
  [`server/engine.ts`](../../server/engine.ts) for each enabled Dockerfile and
  target, on a checkout of the default-branch commit that includes the refs CI
  would have, such as tags.
- Check the prerequisites above before collecting, report what is missing, and
  keep the previous inventory, marked stale, when collection fails.
- Store each computed SBOM, with the approach
  (`bomscan-engine` native build), the engine and Syft SHA256, the source
  commit, Dockerfile, target, platform and receipt. Match it against OSV.
- Keep a CI artifact authoritative whenever one exists, and mark computed images
  and their limits in Findings and Inventory.
- For the public fixtures here, verify that stored package identities and
  versions equal the engine's output for the same inputs and tool identities.
