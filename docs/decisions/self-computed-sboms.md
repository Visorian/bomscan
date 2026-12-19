# Self-computed image SBOMs

## Decision

bomscan computes an image SBOM for a repository without CI SBOMs with the native
engine in [`engine/`](../../engine). The engine parses the repository's
Dockerfile with BuildKit's parser, runs the stages the target needs in rootless
Linux user, mount and PID namespaces on kernel overlayfs, and catalogs the
finished target filesystem with its native cataloger or the pinned Syft build.
It writes CycloneDX and a receipt that names the reconstructed filesystem
digest, the platform and the SBOM checksum. [Inventory engine](../engine.md)
describes how it works.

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

For each [public fixture](../../validation/public/fixtures.json),
`bomscan-compare` verifies the published image's BuildKit SLSA provenance against
the recorded source revision and base digests. It checks out the release tag
and builds with the original Dockerfile and ignore files. The engine's receipt
must name the same Dockerfile SHA-256 as the checkout. The build resolves base
tags as written, so they can differ from the publisher's recorded digests.

The tool then fetches the published image and compares the two CycloneDX
inventories by package. It counts each version once and ignores qualifiers such
as architecture or distro. Missing packages appear only in the published
image. Extra packages appear only in the build. A version mismatch means the
package appears in both with different version sets.

| Fixture                                                                                                       | Published image (linux/amd64)                   | Build | Fetch | Shared | Missing | Extra | Version-mismatched |
| ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | ----- | ----- | ------ | ------- | ----- | ------------------ |
| [Umami v3.5.0](../../validation/public/umami.json), multi-stage Node.js (pnpm, Next.js)                       | `ghcr.io/umami-software/umami@sha256:27775432…` | 430   | 429   | 416    | 0       | 0     | 13                 |
| [Mailpit v1.34.0](../../validation/public/mailpit.json), Go, with an npm front-end build in the builder stage | `ghcr.io/axllent/mailpit@sha256:5040a9c5…`      | 71    | 71    | 56     | 0       | 0     | 15                 |

The table breaks down build, fetch and shared counts by ecosystem.

| Fixture | apk          | npm             | golang       | generic   | no PURL   |
| ------- | ------------ | --------------- | ------------ | --------- | --------- |
| Umami   | 31 / 31 / 30 | 397 / 396 / 384 | —            | 1 / 1 / 1 | 1 / 1 / 1 |
| Mailpit | 17 / 17 / 4  | —               | 53 / 53 / 52 | —         | 1 / 1 / 0 |

Umami's rebuild differed on 12 npm packages and Alpine's `zstd-libs`.
The runner stage installs packages outside the lockfile. For example, the
rebuild included `sql-escaper` 1.10.5 and the published image included 1.5.2.

Mailpit's release workflow passes `VERSION=v1.34.0`. The Dockerfile uses
`golang:alpine` and `alpine:latest` and runs `apk upgrade`. The rebuild used
Go 1.27.5 and Alpine 3.25.1. The published image contained Go 1.27.4 and
Alpine 3.24.4. Thirteen Alpine package versions also differed.

Each measurement below covers one run with cold caches.

| Fixture | Build wall | Build cgroup peak | Build largest process | Fetch wall | Fetch cgroup peak | Fetch largest process |
| ------- | ---------- | ----------------- | --------------------- | ---------- | ----------------- | --------------------- |
| Umami   | 107.6 s    | 10.73 GiB         | 3.16 GiB              | 33.3 s     | 0.46 GiB          | 0.08 GiB              |
| Mailpit | 41.4 s     | 1.75 GiB          | 0.28 GiB              | 2.5 s      | 0.06 GiB          | 0.03 GiB              |

The cgroup peak covers the engine, its `RUN` commands and Syft in one transient
systemd scope, including page cache charged to it. The largest process is the
peak resident set size of a single process. Build time includes downloading base
images and every package the Dockerfile installs. The runs used
a 24-CPU, 58 GiB Linux 7.2.8 workstation on 2026-12-19 with Bomscan
`0.6.1-16-gbdedd6b`. Both summaries include the engine and Syft checksums.

An earlier Mailpit run cloned the revision without its tag. Go then stamped the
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
- Enough memory and disk for the target's own build. Umami needed about 11 GiB
  of cgroup memory, and the build cache keeps base layers and instruction
  snapshots.

## Limits

- Builds run repository `RUN` commands with host networking. Use an isolated
  worker and keep caches from untrusted repositories separate.
- The engine treats `VOLUME` as runtime metadata. `COPY --chmod` requires
  octal permissions. With `COPY --link`, any owner and group must be numeric.
  `ADD`, `ONBUILD`, heredocs, `RUN --network` and secret, SSH or
  tmpfs mounts fail with the offending line. `CMD` and `ENTRYPOINT` must use
  JSON form, and bind mounts must be read-only and come from a stage. Many
  public Dockerfiles fall outside this subset.
- A computed SBOM describes a reconstructed filesystem. Its digest is not a
  registry manifest digest, it is not attested, and it never replaces a CI
  artifact.
- Mutable base tags, unlocked installs and package upgrades resolve when the
  engine builds, so a computed inventory can differ from an image built
  earlier. The native receipt records the resolved base digests.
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
