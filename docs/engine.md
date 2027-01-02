# Inventory engine

`engine/` is the current implementation. Bun invokes `bomscan-engine` as a separate Go process through `server/engine.ts` or `bun run inventory`. A refresh runs it for repositories whose computed-SBOM switch is enabled (see [Computed image SBOMs](#computed-image-sboms)); the HTTP API exposes no other build execution.

## Computed image SBOMs

For a repository whose CI publishes no image SBOM, Bomscan can compute one itself. This is experimental and off by default. [The decision record](decisions/self-computed-sboms.md) explains the design and agreement checks, and [CI integration](ci.md) covers running the engine on a CI worker.

- **Enabling builds.** Settings lists, under **Computed SBOMs**, every selected repository with a Dockerfile on its default branch (`Dockerfile`, `Containerfile`, `<name>.Dockerfile`, or `Dockerfile.<name>`). Each Dockerfile maps to a service name (its directory name for a plain `Dockerfile`, the repository name at the root, the suffix/prefix name, or the path on collision). Turn a repository's switch on and exclude individual Dockerfiles if needed. A Dockerfile builds with the repository root as its build context by default, or with its own directory when configured for subdirectory files.
- **At each refresh.** After lockfile collection, a repository with computed SBOMs enabled and no CI image artifact on its default branch (not even an expired one) is built sequentially:
  1. Bomscan checks host prerequisites for the active runtime. On Ubuntu hosts with `kernel.apparmor_restrict_unprivileged_userns=1`, Bomscan probes `bomscan-engine check-namespaces` directly so an AppArmor profile for `bomscan-engine` works without disabling AppArmor globally.
  2. It checks out the default-branch head commit into a temporary directory with only tags pointing at that commit (matching tag-triggered CI builds so Go module stamping sees release tags). Git credentials travel through the environment as an HTTP header for `https://github.com` and never appear in arguments, config, or logs.
  3. It builds each enabled Dockerfile's final stage (`linux/amd64` natively, `linux/arm64` under unkernel) and stores the SBOM, approach, tool versions/SHA-256 digests, commit/tags, Dockerfile, context, platform, filesystem fingerprint, and receipt, then deletes the checkout.
  4. The match step reads computed SBOMs alongside CI SBOMs and lockfiles.
- **Reuse, timeouts, and cancellation.** A refresh at the same commit with unchanged Dockerfiles and tool digests keeps the stored computation. Each engine run and checkout is bounded by `BOMSCAN_BUILD_TIMEOUT_MINUTES` (default 60 minutes; Git also times out stalled transfers after 1 minute). Stopping the server cancels running checkouts and builds and cleans up processes. On failure or missing prerequisites, the previous computed inventory stays marked stale. Turning the switch off or excluding every Dockerfile removes computed images on the next refresh.
- **CI stays authoritative on the local server.** A repository with a `bomscan-sboms.json` artifact is read from CI and never computed; a newly appearing CI artifact replaces a computed inventory on the next refresh.
- **Display.** Findings labels computed images as `<service> (computed)` and notes they were rebuilt without attestation; Inventory records the commit, tags, Dockerfile, tool hashes, filesystem fingerprint, and limits.
- **Limits and trust.**
  - The server builds with the default options, so `RUN` commands execute as your user with host networking. Enable computed SBOMs only for repositories you trust, or run Bomscan on an isolated host. Ambient registry credentials (such as `DOCKER_CONFIG`) reach the native engine for private base images; the GitHub token does not.
  - The builder follows BuildKit's Dockerfile syntax, with these limits:
    - `RUN --network`, `--security` and `--device`, `ADD` from a Git repository, required secret or SSH mounts, and cache mounts with `from` or `source` fail with the offending line. So do `.xz` files in `ADD` and base images with `ONBUILD` instructions.
    - `--chmod` takes an octal mode. When combining `--link` with `--chown`, use numeric IDs.
    - Optional secret and SSH mounts stay empty, as in a Docker build that passes no secret.
    - `VOLUME` is runtime metadata.
  - Settings builds the final stage.
  - Mutable base tags, unlocked installs, and package upgrades resolve at build time and may differ from earlier CI builds. Cached `RUN` steps and `ADD` downloads never expire; remove the cache to force fresh dependency resolution.
  - Build arguments, secrets, and Git history beyond the commit and its tags are not passed. The filesystem fingerprint is not a registry digest, and nothing attests a computed SBOM.
  - Builds require the target's own memory and disk (Umami required ~10 GiB). Native cache files live in `.data/engine-cache` (or `BOMSCAN_CACHE_DIR`) without eviction and hold files owned by subordinate IDs; remove the cache from a user namespace with matching ID maps, for example `unshare --map-root-user --map-users=1:<start>:<count> --map-groups=1:<start>:<count> -- rm -rf .data/engine-cache` using the ranges from `/etc/subuid` and `/etc/subgid`.

### Building the engine, optional Syft, and CLI usage

After `bun install`, build the native binary with `bun run build:engine` (outputs `engine/bin/bomscan-engine`; set `BOMSCAN_ENGINE_PATH` to override).

Syft is optional. Leave `.tools/syft` absent or set `BOMSCAN_SYFT_PATH=""` to disable fallback in the server and `bun run inventory` (or pass `--syft=''` directly to `bomscan-engine`). Keep `--cataloger auto` so unsupported ecosystems fail explicitly, or pass `--cataloger syft` when you want Syft's additional CPE and license metadata.

`bun run tools:install` builds the patched Syft pinned in [tools/syft.json](../tools/syft.json) into `.tools/syft` using native Go (1.27.4 or newer) and writes `.tools/syft.provenance.json`. Before invoking Syft, the server accepts either the official upstream release checksum at any path or `.tools/syft` matched by `.tools/syft.provenance.json`.

You can also invoke the engine directly from the CLI (cataloging a published image needs no namespaces):

```sh
bun run inventory build --file Dockerfile --target production --output out/api ../source
bun run inventory fetch --image ghcr.io/owner/image@sha256:... --output out/published
```

Each invocation writes `sbom.cdx.json` and `receipt.json` into a new output directory. `BOMSCAN_CACHE_DIR` keeps snapshots and SBOMs across runs.

## Choosing the runtime

Computed builds run either with the native engine on the server's host or with
the [unkernel runtime](#unkernel-runtime). `BOMSCAN_ENGINE_RUNTIME` selects
`auto`, `native` or `unkernel`; unset or empty means `auto`, and any other value
stops the server with the accepted values.

`auto` checks the runtimes in order:

1. The native engine, when the native check finds nothing missing. It needs
   Linux 6.8 or newer on amd64 with unprivileged user namespaces, subordinate
   UID/GID ranges, `newuidmap`, `newgidmap`, and Git, besides the built engine.
   Syft is optional.
2. The unkernel runtime, when the runner, Node, Git and `flock` are there and
   the runner's `runtime` answer checks out.
3. None. Computed builds stay unavailable, and Settings and the refresh list
   what each runtime lacks under its name.

The server decides once per process, the first time a refresh or Settings needs
the runtime, and keeps that choice until it restarts. A runtime that starts
working later takes effect after a restart, so a running server keeps building
for one runtime and platform. `native` and
`unkernel` force their runtime, which is checked again at each refresh. Remote
OCI imports always run the native engine.

## Production filesystem

The engine parses an existing Dockerfile and selects stages reachable through
FROM, COPY and stage bind mounts. It executes the supported instructions using
rootless user, mount and PID namespaces and kernel overlayfs. It does not start
the application. The engine parses `HEALTHCHECK`, `MAINTAINER` and `STOPSIGNAL`
as metadata. These instructions leave the filesystem unchanged.

A stage can fetch its base and run independent instructions while another
stage builds. It waits at the first `COPY --from` or `RUN --mount=from` that
reads another stage. A stage that inherits another stage through `FROM` still
waits for it to finish. Stages that share a writable cache mount run in order.

`build-batch` prepares multiple targets at once. With `--cataloger syft`,
one Syft process scans a prepared filesystem while other targets build.
On two CPUs the defaults allow two targets with two stages each. Use
`--target-concurrency` and `--stage-concurrency` to limit memory use.
Match batch events by target index or ID, since targets can finish out of order.

RUN receives the image's environment and user, private process/device mounts and
declared cache mounts. Registry credentials remain outside the command's image
environment. `RUN` uses the host network unless [`--run-network none`](#restricted-workers)
turns it off. Bind mounts are read-only by default. What `RUN` writes to a writable
one is discarded, so the build context and other stages stay unchanged. Failed or
cancelled instructions publish no successful snapshot or final artifact directory.

BuildKit is used for Dockerfile parsing and expansion, not its build engine or
daemon. OCI/registry I/O uses go-containerregistry. Ignore matching uses Moby's
pattern matcher. Namespace and filesystem operations use Linux syscalls.
The native engine uses no emulation; the [unkernel runtime](#unkernel-runtime)
runs the same engine inside an emulated aarch64 guest.

## Restricted workers

`build`, `build-batch` and `check-namespaces` take three options for workers that
cannot run setuid programs, should not give `RUN` a network or lack the newer Linux
mount API. In a batch they apply to every target. The unkernel runner does not accept them.
`build` and `check-namespaces` also take [`--bounded`](#bounded-builds).

`--id-map` selects how the build gets its user and group IDs. The engine never
switches modes. If one is unavailable, it fails and names what is missing.

| Mode                | IDs in the build                                                       | What the worker needs                                                                                                                     |
| ------------------- | ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `helpers` (default) | The caller as root, plus its ranges in `/etc/subuid` and `/etc/subgid` | `newuidmap` and `newgidmap` with their privileges, so `no_new_privs` must be off                                                          |
| `direct`            | The caller as root, plus every other ID of its current user namespace  | More than one mapped ID, `setgroups` allowed, and `CAP_SETUID` and `CAP_SETGID`. If the current namespace has a UID 0, also `CAP_SETFCAP` |
| `single`            | Only the caller, as root                                               | No capabilities. A caller with UID 0 needs `CAP_SETFCAP`                                                                                  |

`direct` suits an engine that runs as root in a container with its own user
namespace. Without one, the build's IDs are the host's. Packages often need IDs
up to 65534, so a shorter range can fail a build.

With `single`, files of other users and groups in base images and `ADD` archives unpack
as root. The build fails if `USER`, `--chown` or the `uid` or `gid` of a cache mount
names another ID, even where a build would otherwise ignore the owner. A user set by
the base image fails only at a `RUN`, or at a `WORKDIR` that creates a directory. A
program in `RUN` that switches users gets an error from the kernel and decides itself
whether to fail. `apt-get` switches to `_apt` and fails unless it gets
`-o APT::Sandbox::User=root`. `RUN` keeps the caller's supplementary groups, since the
kernel does not let an unprivileged process drop them.

`--run-network` is `host` by default. `none` gives each `RUN` its own network
namespace with only a loopback interface. The engine still downloads base images
and `ADD` sources. `none` cannot be combined with the Go module proxy cache, which
`RUN` reaches over the host's loopback. There is no allowlist. To limit `host`, limit the worker.

`--layers` selects how the engine keeps what each instruction changes. It never
switches by itself. Before it downloads anything, a build with `overlay` fails if the
kernel has no mount API, and one with `copy` fails if `check-namespaces` would.

- `overlay` (default) mounts kernel overlayfs through `fsopen`, `fsconfig`, `fsmount`
  and `move_mount`.
- `copy` gives each `RUN`, `COPY` and `ADD`, and each `WORKDIR` that creates a
  directory, a full copy of the filesystem. It uses `mount` instead of those
  calls and does not need `mount_setattr` or `openat2`, which gVisor lacks too. `RUN` keeps
  the same namespaces, read-only inputs and dropped capabilities. Without `pivot_root` it
  fails.

With `copy`, the cache needs space for the unpacked base image plus one full copy for each
of these instructions, and it must not be mounted `noexec`. Limit the size of its
volume to bound a build. `overlay` and `copy` share unpacked bases but no snapshots.

See [Build under gVisor](#build-under-gvisor) for an example.

Every mode has these requirements:

- **Kernel.** `overlay` needs Linux 6.8 or newer. `user.max_user_namespaces` must be above
  zero, and for `none` also `user.max_net_namespaces`.
- **Seccomp.** The filter must allow `clone` with new user, mount, PID, IPC and UTS
  namespaces, and a network namespace for `none`. It must also allow `sethostname`,
  `mount`, `umount2` and `pivot_root`. `overlay` also needs `mount_setattr`, `fsopen`,
  `fsconfig`, `fsmount` and `move_mount`. Podman's default filter blocks some of them for
  a container without `CAP_SYS_ADMIN`.
- **AppArmor.** The profile must allow user namespaces and mounts. On Ubuntu,
  `kernel.apparmor_restrict_unprivileged_userns=1` needs a profile that grants
  `userns` to the engine.
- **Container.** `/proc` must have no masked paths, or the kernel refuses a new
  `/proc` for `RUN`. With `--bounded` they may stay masked. With `overlay`, the cache
  must not be on the container's overlay filesystem. Mount a volume or a tmpfs there.

This Podman command runs a check without capabilities. It needs an engine built with
`bun run build:engine`:

```nu
(podman run --rm --user 1000 --cap-drop=all --security-opt=no-new-privileges
  --security-opt seccomp=unconfined --security-opt unmask=ALL
  --tmpfs /cache:mode=1777 --volume $"($env.PWD)/engine/bin/bomscan-engine:/engine:ro"
  alpine:3.22 /engine check-namespaces --cache /cache --id-map single --run-network none)
```

`seccomp=unconfined` keeps the example short. Use a filter with the calls above in
production.

`check-namespaces` enters a worker with the chosen options. It mounts the chosen layers in
`--cache`, then runs the engine there with the mounts, privileges and network of a
`RUN`. Pass the options and the cache of the build. The check needs no image and
no network. It cannot tell whether a Dockerfile needs an ID that the mode lacks.

The build receipt records the options as `build.idMap`, `build.runNetwork` and
`build.layers`. With `--bounded` it also records `build.bounded` as `true`. With `single`,
`build.remappedOwners` counts the layer entries that had another user or group for each
base image. Its `ADD` entry counts those from archives.

The `--id-map` modes do not share unpacked bases, snapshots or `RUN` cache mounts. Builds
with `none` do not reuse a `RUN`, anything after it or a cache mount from builds with
`host`. Use one cache for each range of IDs with `direct`, because the engine cannot
see which host IDs its range stands for.

### Bounded builds

Use `--bounded` to build offline from `scratch` and files in the build context.
The engine keeps the writable files of each `RUN` on the cache filesystem. Set a limit
on that volume and put the cache, output, `HOME` and `TMPDIR` there. The engine requires
all three isolation options shown below.

```nu
let options = [--bounded --cache /scratch/cache --id-map single --layers copy --run-network none]
$env.HOME = '/scratch'
$env.TMPDIR = '/scratch'
bomscan-engine check-namespaces ...$options
bomscan-engine build ...$options --output /scratch/out ../source
```

The following restrictions apply to each `RUN`.

- `/dev`, `/dev/shm` and tmpfs mounts are directories on the cache filesystem, removed after
  the `RUN`.
- `/proc` is empty and read-only, and there is no `/dev/pts`. Programs that need
  `/proc/self` fail.
- A seccomp filter refuses calls that keep data outside files, such as `memfd_create`,
  System V shared memory and message queues, and calls that create namespaces or mounts. It
  also refuses `io_uring`, `io_submit` and 32-bit programs.

For the selected target and its dependencies, the engine rejects the following inputs
with [`bounded-unsupported`](#error-codes). It checks them before the build and
checks variables again when it expands them.

- an image other than `scratch`, also in `COPY --from` and `RUN --mount`
- an `ADD` with a URL
- an optional secret or SSH mount
- a tmpfs mount with a `size`

Required secrets and `ADD` from Git still fail during parsing. Syft never runs.
The native cataloger's usual [coverage rules](#error-codes) apply. Bounded builds
keep their snapshots and cache mounts separate from ordinary builds.

The caller also sets memory and CPU limits. A step can handle a failed write, delete
files and exit successfully. If your policy rejects such builds, the worker must record
allocation failures as they happen. Checking free space afterwards can miss them.

### Build under gVisor

`engine/examples/restricted` copies a local file and checks its surroundings in one `RUN`.
Start the engine as a user other than root, without capabilities or
privilege escalation. The root filesystem can be read-only. Only the
scratch volume must be writable, here `/scratch`:

```nu
let options = [--cache /scratch/cache --id-map single --run-network none --layers copy]
$env.HOME = "/scratch"
bomscan-engine check-namespaces ...$options
bomscan-engine build ...$options --syft= --output /scratch/out engine/examples/restricted
```

The log contains `restricted example: RUN finished`, and `/scratch/out/sbom.cdx.json` lists
`pkg:npm/restricted-example@1.0.0`. Use a new scratch volume for each build that must not
share a cache. The engine itself needs access to the registry of the base image. Set
`--build-arg BASE=` to use a mirror.

The output directory must not exist, on any filesystem. By default, gVisor volumes cannot
rename without replacing (`RENAME_NOREPLACE`). There the engine creates the output directory,
which fails if anything has that name, and renames the finished output onto it. The rename
fails if the directory has content by then. The directory is therefore empty for a moment and
stays empty if the engine is killed in between, so read it only after the engine exits with 0.
`merge` writes a single file and fails on such a volume.

The gVisor sandbox must allow user namespaces, and its seccomp filter, if it applies the
container's, must allow the calls above. `copy` follows the calls that gVisor 20260406.0
implements. The engine's tests block the missing ones on Linux but do not run gVisor.

### Error codes

Put `--json-errors` before the command to get a failure as one JSON object on the last
line of stderr. Lines before it can hold progress and the output of `RUN`. The exit
status is the same as without the option.

```nu
bomscan-engine --json-errors fetch --image ghcr.io/owner/image:1.0 --platform linux/arm64 --output out/image
```

```json
{
  "code": "platform-mismatch",
  "message": "image platform linux/amd64/ does not match linux/arm64",
  "details": {
    "platform": { "os": "linux", "architecture": "amd64" },
    "requested": { "os": "linux", "architecture": "arm64" }
  }
}
```

The engine writes the object on one line. `details` is missing when the code has none.
The `message` can change between releases, but removing or renaming a code is a breaking
change. That also holds for the [gap codes](#coverage).

| Code                    | Meaning                                                                                                                                                                   |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `worker-unavailable`    | The worker lacks something the chosen options need. `check-namespaces` uses it for every failed check.                                                                    |
| `unmapped-id`           | With `single`, an instruction needs a user or group other than root.                                                                                                      |
| `bounded-unsupported`   | The Dockerfile needs something that [`--bounded`](#bounded-builds) refuses.                                                                                               |
| `run-failed`            | A `RUN` command failed. The message has its exit status or signal.                                                                                                        |
| `platform-mismatch`     | The image is not for the requested platform. `details.requested` has that platform. `details.platform` has the image's own, except for an index without a matching image. |
| `unsupported-ecosystem` | The native cataloger cannot cover the image and Syft is not available. `details.gaps` lists the [gaps](#coverage).                                                        |
| `missing-signature`     | A public key was given, but the image has no signed SBOM.                                                                                                                 |
| `invalid-signature`     | The image has a signed SBOM, but none that a given key verifies for this image.                                                                                           |
| `limit-exceeded`        | An input or result is larger than the engine's limit.                                                                                                                     |
| `invalid-archive`       | The image archive is damaged or unsupported, or several of its images can match the platform.                                                                             |
| `temp-unavailable`      | The engine cannot write to its temporary directory.                                                                                                                       |
| `not-found`             | The registry has no such image or artifact.                                                                                                                               |
| `access-denied`         | The registry rejected the credentials, or needs some.                                                                                                                     |
| `failed`                | Any other failure, including wrong options.                                                                                                                               |

Without `--json-errors`, a failure prints its message. Only the first four codes also appear
there, in brackets at the end, such as `exit status 7 [run-failed]`. The `error` event of a batch
has any code but `failed` as `code`.

## Inventory boundary

After the selected production stage finishes, the engine records evidence for
copied native ELF files and retained JavaScript package identities. It fingerprints
the read-only production filesystem. The native cataloger scans the underlying
layers and merges the evidence in memory. Syft scans the mounted filesystem
with the evidence written to temporary files.

The fingerprint hashes a normalized tar stream, including bytes, ownership,
permissions, links and relevant extended attributes. It excludes filesystem
timestamps. Unix sockets that a `RUN` leaves behind are not part of a stage, so the
fingerprint, the SBOM and `COPY --from` leave them out. Only files on the mount contribute to the fingerprint, so the two
catalogers can produce different build digests. The fingerprint does not identify
image configuration such as CMD, and it is not a registry manifest digest.

Native evidence requires a final regular ELF file to be byte-identical to a
dpkg-owned ELF file in a completed build stage. It omits packages already
represented by the final package database. The stage's ownership record is
evidence, not authentication of original distro bytes after a RUN modifies them.

Dockerfile builds, registry scans, browser builds and local image imports
share the JavaScript bundle scanner. It checks the files left after layer
replacements and deletions. A source map can identify a package when it
contains the source text or maps the source to a valid position in a shipped
script. A list of source paths alone is insufficient. The layer cache keeps
evidence and line widths without retaining the source text.

Bomscan also reads module boundary comments and esbuild or Bun JSON
metafiles. A metafile must name a script of the expected size and attribute
bytes in that script to a package. A dependency that the bundler removed
contributes no bytes.

A versioned package path can identify the exact release. For an unversioned
path, Bomscan checks nearby npm, pnpm, Yarn and Bun lockfiles and third-party
license reports, including gzip files. If several versions fit, Bomscan
leaves the package unresolved. A license report can also corroborate a named
library chunk such as `vendor/defu.js`. A lockfile or license entry alone
cannot establish that a bundle contains the package.

Bomscan marks matches based on chunk names or versions inferred from a
lockfile or installed packages as supporting evidence. A copied bundle
can contain an older version than the one the application installed.
In particular, an image scan has no build history to distinguish that
copy from code compiled locally.

Bomscan records how it identified a package in the CycloneDX
`bomscan:bundled-js` property. A match describes the scanned files. For
example, a library archive can contain a package in a CLI chunk that the
deployed application never uses. Minified code without identifying metadata
can still go unrecognized.

For eligible Linux Go builds, the engine can use `go list -deps` to record module
information without linking the executable. It writes a small ELF file in place of
the program.
For a single main package built without `-o`, the engine takes the output
name from Go's target path. It leaves existing files, ambiguous targets and
uncertain module versions to the compiler. A scan can produce a different
filesystem digest from a linked build and can miss compilation errors.
In a Go workspace the engine uses the command's module as the main module
and includes imported workspace modules as dependencies. Use `--no-shims` when you need
evidence from linked code, such as Syft's Go cryptography settings. If a
Dockerfile copies an executable built outside the recipe, provide that file
in the build context.

A Go build is eligible with and without cgo, and with `-buildmode=pie`. Go compiles
as usual in these cases:

- The command has a flag that the engine does not recognize, or `GOFLAGS` contains
  quotes.
- `GOEXPERIMENT` is set.
- A build with cgo, with `-buildmode=pie` or without `-o` runs in a Git repository
  with tags, or in one where the engine cannot tell the module version.
- Any other build runs in a Git repository where an earlier commit has a version tag
  and the current one has none, or where the current commit has several version tags.

For eligible Linux Rust builds, the engine records crates without compiling them.
It runs the project's own Cargo and sets `RUSTC_WRAPPER`, so Cargo calls the engine
instead of `rustc`. Cargo still resolves and downloads the crates and selects
features and targets. In place of each library, the engine writes a list of the
crates in it. In place of a program or a `cdylib`, it writes a small ELF file with a
`.dep-v0` section. `cargo-auditable` embeds crates in the same format. Build
scripts, procedural macros and their dependencies are recorded as build
dependencies. The source of a crate comes from `Cargo.lock`, also with a mirror or
vendored crates.

Cargo does not run the real build scripts. It runs a substitute that only passes on
the crates that the script is built from.

These files have other names than those of a real build, so both can use the same
target directory. A later `cargo run`, `cargo test` or `cargo install` from a
registry compiles what it needs. If `cargo run` replaces a program that the recipe
ships, that program lists no crates, as with `--no-shims`.

A project can have its own `RUSTC_WRAPPER`, such as `sccache`. The engine passes
Cargo's questions about the compiler to it, but does not call it to compile. To find
the wrapper and the target directory, the engine asks Cargo with
`RUSTC_BOOTSTRAP=1`. The compiler never gets this variable.

If `Cargo.lock` lists Git dependencies, `cargo fetch` and builds with stubs download
only the locked commits instead of whole histories. This needs Cargo 1.80 and a server
that allows it, such as GitHub. Otherwise, or if `CARGO_HOME` already has whole clones
or the project sets `RUSTC_BOOTSTRAP` or unstable Cargo options, Cargo clones as usual.
A compiled build cannot use these clones. If it is offline and fails, the engine
repeats the `cargo fetch` with whole ones, as for a missing program.

This covers `cargo build`, `cargo install --path` and `cargo chef cook`, also with a
toolchain such as `cargo +nightly build`, through `xx-cargo` or from a script:

```dockerfile
FROM rust:alpine AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /src/target/release/app /app
```

The build can have several programs, set `--target-dir`, or mount a cache as the
target directory.

Before Cargo 1.100, an install without `--locked` ignores `Cargo.lock`. The SBOM
then has the versions that the install selects, not the locked ones.

Cargo compiles as usual in these cases:

- The build is for another operating system or CPU, or builds tests.
- `rustc` gets an argument that the engine cannot handle, such as `--print` in
  `RUSTFLAGS`.
- A later command or stage copies the output of a build script from the target
  directory.
- The project has a build script of its own, and the recipe copies something that the
  script could write. This does not include programs that Cargo writes, unless the path
  ends in a wildcard or a real build already left a file there.
- The source of a crate is not certain. The crate is vendored or from a private registry
  or mirror, and `Cargo.lock` does not have it. An install without `--locked` counts as
  one without `Cargo.lock`, also with newer versions of Cargo.
- Cargo is older than 1.53 and the environment does not set `RUSTC_WRAPPER`.

If the engine finds such a case during the build, it removes the files it wrote and
runs only this Cargo command again with the real compiler. The build log gives the
reason after `bomscan: Cargo compiles this build`.

The engine looks at `COPY --from`, bind mounts, `cp`, `install` and `mv`. If another
command, such as `find -exec`, a script that tests for a file or a copy with `|| true`,
can do without a file from a build script, that file is missing without a message. The
same applies to an image that ships the whole build stage. Use `--no-shims` for such a
build.

The crates are the ones that Cargo would compile. `cargo-auditable` can list more,
because by default it includes crates that Cargo resolves but does not compile.
The native cataloger lists build dependencies, and Syft leaves them out. It gives only
crates from crates.io a package URL. Local, Git and private registry crates keep their
name and version, but advisory matching skips them. For a Git crate that is not
vendored, the property `bomscan:cargo:git.revision` has the commit from `Cargo.lock`.
As with Go, a scan can miss compilation errors. `--strict` and `--no-shims` compile
the binary.

A command of the build can need a program that the engine did not compile, for
example to run it. The engine then stops, writes the reason to the log and builds
again. This time it compiles in the `RUN` that should have built the program, as
with `--no-shims`. It starts from the unchanged snapshots and repeats only that `RUN`
and what depends on it. This happens in these cases:

- A command starts the program, in the same `RUN`, a later one or another stage. It
  does not matter if the program was copied, renamed or mounted, or if a script ignores
  the error.
- `ldd`, `lddtree`, `objdump`, `patchelf`, `readelf`, `scanelf` or `upx` reads the
  program.
- An instruction fails that could have used the program, for example a `COPY` of a
  file that only a real build writes. If the build also fails with the compiler, that
  error is the result.

After the second attempt succeeds, the cache keeps the decision for this Dockerfile
and target. Later builds compile right away, also after an edit of the source. A
change of the Dockerfile starts without a decision. A failed or cancelled build stores
none.

A Rust program that the engine had to compile lists its crates only if the recipe uses
`cargo-auditable`, as with `--no-shims`.

A Go program often embeds a web UI that another stage builds. A stub does not contain
those files, so the engine creates a directory with only the empty file `.bomscan-empty`
instead of copying them, and skips the stages that nothing else needs. Skipped stages and
their base images are not in the receipt, and the engine does not notice if such a stage
would fail. It does this for a `COPY --from` to a directory below the working directory if
every later `RUN` of the stage only runs `make`, `go build`, `go install`, `go version`,
`cd`, `chmod`, `chown` or `mkdir`.

The build starts again and runs the skipped stages if:

- The directory has Go files or a `go.mod` when a later `RUN` starts or ends, or a `RUN`
  mounts something over it or below it.
- The final image or another stage reads something that a later build of the stage wrote
  and that is not a stub, or reads from that directory, also through a link. So a recipe
  that takes the whole output directory of the build always runs the skipped stages.
- A later instruction works below that directory, or the omitted `COPY` has `--link` and
  its path goes through a link.
- `go build` or `go install` uses a pattern with `...`.
- An instruction fails.

The engine cannot see a Makefile that reads or tests for a file in that directory and then
builds with other flags or leaves out a program. Use `--no-shims` for such a build.

The engine compiles from the start if a `RUN` could read a program in a way that the
engine does not see. This is the case if the `RUN` names one of these tools by its path,
names one that the image does not have yet, or also changes `PATH`, and if one of its
mounts covers the files of the engine. The engine does not notice a script that calls
such a tool by its absolute path. It also does not notice a command that only reads the
size or content of a program, such as `wc -c`, `stat` or `sha256sum`, which then sees the
small ELF file. Use `--no-shims` for such a build.

Unless the image sets them, the engine also passes `PIP_COMPILE=0` and
`npm_config_audit=false` to `RUN`. An exported image then has no bytecode for
packages that pip installed. `--no-shims` turns this off too.

The default `--cataloger auto` uses the native cataloger first. It applies
file replacements and whiteouts before resolving dependencies and combines
locations for repeated packages. If it detects an unsupported ecosystem in
the final filesystem, it runs Syft or fails if Syft is unavailable. Keep
`auto` and pass `--syft=''` to disable fallback even when Syft is on `PATH`.
This applies to `build`, `build-batch`, `fetch` and `sbom --scan-missing`.
Explicit `--cataloger native` does not fail for an unsupported ecosystem. It records
the [gap](#coverage) instead.
Use `--cataloger syft` for Syft's full component metadata, including CPEs and
license information.

The native and browser catalogers read Windows version resources in native
`.exe` files up to 16 MiB, including launchers bundled in Python wheels. If
metadata is absent, the inventory uses the filename and marks the version
as unknown. Managed executables, DLLs and files the parser cannot identify
still count as coverage gaps.

Without Syft, `build` and `build-batch` in auto mode can identify the
Windows helper shipped in `ssh2@1.17.0`. The engine checks its SHA-256
digest, its installation path and the surviving npm manifest. It records
`pagent` with its CPE and unknown version and counts each npm installation
separately. If Syft is available, these builds keep using it for the full
package metadata. The two modes cache their SBOMs separately.

Syft uses its image cataloger set and imports embedded SBOMs. File metadata and
file digest catalogers are disabled; the executable cataloger remains enabled.
A private empty configuration and removal of inherited `SYFT_*` settings prevent
ambient host exclusions. Bomscan adds bundle evidence to Syft's results,
matching exact package URLs to preserve Syft's metadata and avoid duplicates.

### Coverage

The `coverage` object in a receipt and in each image of a bundle says whether the
inventory is complete:

```json
{
  "complete": false,
  "gaps": [
    { "code": "unsupported-classifier", "classifier": "postgres" },
    { "code": "unsupported-ecosystem", "ecosystem": "java-archive" }
  ]
}
```

| Gap code                 | Meaning                                                                                                  |
| ------------------------ | -------------------------------------------------------------------------------------------------------- |
| `unsupported-ecosystem`  | The image has packages of `ecosystem`, which the native cataloger does not read.                         |
| `unsupported-classifier` | The image has the software `classifier` as a binary without package metadata. Only Syft can identify it. |

A native scan without gaps is complete, and so is every Syft scan, because Syft does not
name what it misses. `complete` means that the cataloger found no gap. It does not prove
that the image has no other packages. For example, the native cataloger skips package
metadata it cannot parse and records no gap for it. An image without `coverage` has unknown
coverage. That is the case for attestations, SBOMs from a registry and bundles from
earlier releases.

Pass `--allow-partial` to `build`, `build-batch`, `fetch` or `sbom --scan-missing` to get
the native inventory with its gaps when `auto` cannot cover the image. Syft still runs first
if it is available. Without the option these commands fail with `unsupported-ecosystem`. The
cache keeps a partial inventory apart, so a later run without the option never gets it.
[`scan-archive`](#scan-an-image-archive) never runs Syft and accepts the option too.
The [unkernel runner](#unkernel-runtime) accepts neither this option nor `--json-errors`.

Fetch preserves the selected registry image and catalogs its squashed OCI
filesystem. It does not inject build-only evidence into the image. Receipts
distinguish the registry digest from a reconstructed filesystem subject.

Use `fetch --no-export-image` when you only need the SBOM and receipt. This
skips the output image directory for both catalogers. With a shared `--cache`,
concurrent native scans download and catalog each missing layer once. A hit
on the image SBOM skips layer downloads even if the cached blobs were evicted.
Tags still resolve at the registry. Omit the flag to export the OCI layout.

## SBOM bundles

`bomscan-engine sbom` writes `bomscan-sboms.json` and `receipt.json`. The bundle
follows [the artifact contract](image-sbom-action.md#artifact-contract). Each
receipt item repeats the `generator`, `platform` and `verification` of its image.
The receipt's own `platform` is the requested one, and `verified` says whether
public keys were given. `bomscan-engine merge` [combines bundles](image-sbom-action.md#merge-bundles).

## Scan an image archive

`bomscan-engine scan-archive` scans one local Docker or OCI image `.tar` file. It opens
no network connection and starts no process. It writes a
[`bomscan.sboms/v1`](image-sbom-action.md#artifact-contract) bundle with one image to
stdout. A failed scan writes nothing there.

```nu
bomscan-engine scan-archive --platform linux/amd64 --service api image.tar | save bomscan-sboms.json
```

| Argument          | Meaning                                                                                  |
| ----------------- | ---------------------------------------------------------------------------------------- |
| `--platform`      | Required. The Linux platform to scan, such as `linux/amd64` or `linux/arm/v7`.           |
| `--service`       | Required. The name of the image in the bundle. Give each image its own to merge bundles. |
| `--allow-partial` | Return an inventory with its [gaps](#coverage) instead of `unsupported-ecosystem`.       |

- **OCI archives.** The command selects the platform from `index.json` or from the one
  index it points to. The image config must name the same platform. If several entries can
  match, the scan fails, even if they name the same image. An entry without a platform can
  match any request. The bundle has the manifest digest in `digest` and in the reference
  `image@sha256:…`.
- **Docker archives.** The archive must hold one image, and its config must match the
  platform. An archive without an OCI index does not say which digest the image has in a
  registry. The bundle then has no `digest`, and its reference is `image-config:sha256:…`
  with the digest of the config.

The digests prove that the content of the archive is intact. They do not prove where it
came from, so the signature and the transparency log are `not-checked`.

### Limits

| Input                                        | Limit   |
| -------------------------------------------- | ------- |
| Entries in the archive                       | 4,095   |
| Layers                                       | 256     |
| Each index, manifest or config               | 4 MiB   |
| All layers together, uncompressed            | 2 GiB   |
| Memory for the decompression of a zstd layer | 128 MiB |
| Each JavaScript source map                   | 128 MiB |
| The bundle                                   | 64 MiB  |

The scan fails with `limit-exceeded` above any of them.

An executable over 16 MiB goes through a file in the temporary directory, one at a time.
The directory is `TMPDIR`, or `/tmp` if that is not set. It needs space for the largest
executable. If the engine cannot write there, the scan fails with `temp-unavailable`.

### WASI module

`bomscan-engine_X.Y.Z_wasip1_wasm.tar.gz` in a release has `bomscan-engine.wasm`, a WASI
preview 1 module with only this command. It takes the same arguments as the engine,
including [`--json-errors`](#error-codes), and writes the same bundle apart from
`scannedAt`. Two mounts are enough:

- the directory with the archive, which the module only reads
- an empty writable directory as `/tmp`

This Wasmtime command limits the memory to 384 MiB:

```nu
mkdir in tmp
mv image.tar in/
(wasmtime run -W max-memory-size=402653184 --dir in::/in --dir tmp::/tmp bomscan-engine.wasm
  --json-errors scan-archive --platform linux/amd64 --service api /in/image.tar) | save bomscan-sboms.json
```

`--dir` always grants write access, so put nothing else in `in`. The command line of
Wasmtime gives the module no network. An archive of 241 MB with 473 components also ran
with 96 MiB, but images with large zstd windows or source maps need more. If the memory
runs out, the module stops without a JSON error and can leave a file in `/tmp`.

## Reuse

OCI blobs are verified at admission. A first build unpacks base layers while they
download and publishes the base only after every layer matches its digest. A
cached build trusts its local OCI inputs and unpacked bases. Cache entries
publish atomically. Failed downloads, commands and cancelled work do not become
completed snapshots.

The engine leaves writing the cache to disk to the kernel. It ignores `fsync` in
`RUN` and does not flush the filesystem after each instruction. Delete the cache
after a power failure or kernel crash, or set `BOMSCAN_FLUSH_CACHE=1` to flush it
after instructions such as `RUN`. The browser and virtual machine guests do that,
because closing one stops its disk without a shutdown.

The host checks whether it can reuse the entire build or batch before entering
user namespaces. Digest references work offline. For each distinct tag and
platform, the host requests the manifest digest with `HEAD`. For an image index,
it looks up the platform image the worker selected for that index digest.
Stages and batch targets share each lookup. On a cache miss the host passes
verified platform digests to the worker through a private pipe. The worker
resolves any remaining tags. The next invocation checks tags again.

COPY plans hash live selected inputs with ownership normalized to the image's
COPY semantics. A cache miss hashes the bytes actually written. Relevant edits
between observations fail the build rather than storing an incorrect snapshot.

An unchanged instruction can reuse its snapshot. `COPY --from` can also reuse one
after an edit that rebuilds the source stage. The engine compares the selected
files with those of the last copy by content, mode, owner, link target, hard links
and extended attributes, but not by timestamp. If they are the same, it reuses that
copy and the instructions after it. An edit to a comment, for example, does not
repeat the final stage if the copied files stay the same. The first copy of a stage
is only recorded, so a build with an empty cache compares nothing.

When every reachable stage and final filesystem snapshot is a cache hit, the
engine can reuse the recorded
canonical tar-stream fingerprint for that exact committed snapshot stack and
engine executable identity (distinguishing replacement snapshots committed under
the same instruction key via per-commit snapshot IDs and filesystem metadata),
skipping final evidence generation and `rootfs.Digest` only after verifying the
cataloged SBOM checksum. Pass `--verify` to `build` or `build-batch` to always
recompute evidence and the filesystem fingerprint before catalog lookup.

Local cache trust boundary: warm digest reuse trusts the local engine cache
directory (`snapshots/`, `bases/`, `digests/`, `sboms/`) not to be modified by
untrusted code; keep separate cache directories across trust boundaries. Any
snapshot miss, missing or unusable digest record, or missing or corrupt catalog
falls back to full evidence generation and fingerprinting, and corrupt catalogs
regenerate. `bomscan.receipt/v1` and the canonical tar-stream SHA-256 subject
format are unchanged.

## Opt-in cold dependency caching

For Go Dockerfiles that omit BuildKit `--mount=type=cache`, `bomscan-engine`
provides an opt-in local read-through `GOPROXY` cache:

- **Enablement:** Disabled by default. Enable in the CLI with
  `--dep-cache-goproxy-scope <scope>` (and optional
  `--dep-cache-goproxy-upstream <url>`, defaulting to
  `https://proxy.golang.org`), or in batch manifests via
  `depCacheGoproxyScope` / `depCacheGoproxyUpstream`. In the server, enable via
  the operator environment variable `BOMSCAN_GOPROXY_CACHE=repository` (one
  isolated cache per repository) or `BOMSCAN_GOPROXY_CACHE=owner` (shared only
  within one GitHub owner), with optional `BOMSCAN_GOPROXY_UPSTREAM`.
  Repositories cannot select or cross trust scopes.
- **Isolation:** Each trust scope maps to a private `0700` directory under
  `<cache>/dep-cache/goproxy/<sha256(scope)>/`. When an enabled `RUN` executes
  without an explicit Dockerfile `ENV`/`ARG` `GOPROXY`, the engine starts an
  ephemeral loopback HTTP server (`127.0.0.1:0`) with a per-build 256-bit
  random path token (`GOPROXY=http://127.0.0.1:<port>/<token>,direct`) and
  shuts it down as soon as build stages finish or cancel. `RUN` never mounts or
  writes the cache directory directly, and unauthorized requests on the shared
  host loopback receive `403`. Affected `RUN` snapshot keys include the logical
  scope hash and upstream URL (excluding ephemeral ports/tokens) so snapshots
  never cross-reuse across disabled/enabled modes or distinct trust scopes.
- **Persistence and integrity:** Only `200 OK` immutable canonical Go module
  version artifacts (`/@v/<canonical-version>.info`, `.mod`, `.zip`) persist
  between builds, stored with per-object SHA-256 checksums that are verified
  before serving and self-heal on corruption. Mutable branch/revision queries
  (such as `/@v/main.info`), listings (`/@v/list`, `/@latest`), and non-`200`
  responses are forwarded without caching, and HTTPS upstreams refuse plaintext
  HTTP redirects. Requests to `/sumdb/` return `404` so Go continues to enforce
  `go.sum` and `GOSUMDB` verification directly.

There is a second cache of this kind for crates.io, also disabled by default:

- **Enablement:** Use `--dep-cache-crates-scope <scope>` (and optional
  `--dep-cache-crates-upstream <url>`, a sparse index, defaulting to
  `https://index.crates.io`) in the CLI, `depCacheCratesScope` /
  `depCacheCratesUpstream` in batch manifests, and
  `BOMSCAN_CRATES_CACHE=repository|owner` with optional
  `BOMSCAN_CRATES_UPSTREAM` in the server. The scopes work as for Go, in
  `<cache>/dep-cache/crates/<sha256(scope)>/`. The cache needs
  `--run-network host`.
- **Use in a `RUN`:** The Cargo shim sets `CARGO_HTTP_PROXY` and `CARGO_HTTP_CAINFO`,
  so `--strict` and `--no-shims` build without the cache. Programs that Cargo
  starts, such as `cargo chef cook`, inherit the variables and use the cache too.
  Compilers and build scripts see them as well. The password in them is useless after
  the build.
  `CARGO_HOME`, package IDs and `Cargo.lock` are the same as without the cache, so
  offline builds, `cargo vendor` and crates in the base image work as usual.
- **Connections:** The loopback proxy ends the TLS connections to
  `index.crates.io` and `static.crates.io`. All others, such as those to private
  registries and Git hosts, pass through unchanged. Requests without the random
  password of the build receive `403`. Each build has its own certificate, which is
  valid only for these two hosts and cannot sign others. Its key never leaves the
  memory of the engine. The shim gives Cargo the certificates of the image together
  with this one in a file outside the image.
- **Integrity:** The engine reads the index from the upstream each time and stores a
  crate only if it matches the checksum there. It checks a stored crate before each
  use and downloads it again if it changed.
- **Exceptions:** Cargo downloads as usual if a proxy variable or `SSL_CERT_DIR` is
  set, if `http.proxy` or `http.cainfo` is configured, if the image has no file with
  CA certificates, or if Cargo is older than 1.53.

## unkernel runtime

`engine-vm/` runs the engine's `build`, `build-batch` and `check-namespaces`
inside an [unkernel](https://github.com/pithings/unkernel) guest, so the server
can use it as the engine executable on a host without user namespaces or
amd64 (such as macOS or arm64 Linux). To prepare the guest runner:

```sh
bun run build:engine --platform linux/arm64
bun install --cwd engine-vm --frozen-lockfile
bun run start
```

Set `BOMSCAN_VM_SYFT=""` to disable Syft inside the guest, or run `bun run tools:install --platform linux/arm64` to cross-build the patched Syft into `.tools/linux-arm64/syft`. Set `BOMSCAN_ENGINE_VM_PATH` to point at another runner and `BOMSCAN_VM_DIR` to relocate `.data/engine-vm/`.

It answers `version` and `runtime` without booting: `runtime` prints the
SDK version, the pinned kernel and Debian image digests and the arm64 engine's
digest. It includes a Syft digest only when the guest has Syft. It first
checks that Node is 24.11 or newer with working JSPI, that the SDK and
any installed Syft match their pins, and that the engine matches the
build record `build:engine --platform linux/arm64` wrote beside it, whose
version it reports.

- **Verification.** Before each boot the runner compares the kernel, Debian
  image, engine and optional Syft SHA-256 digests with their pins. It keeps the digests
  in `tool-hashes/` under `BOMSCAN_VM_DIR`. It reuses a digest only when the
  device, inode, size, modification time and change time match the file it
  hashed. A miss or unreadable entry triggers a full hash. The runner replaces
  each entry atomically if the file stayed unchanged during the read.
  In the guest, separate markers under `/var/lib/bomscan-vm` record each
  placed tool's identity and verified digest. The guest skips placement and
  `sha256sum` only when both still match.
- **Two processes.** The supervisor (`src/main.ts`) takes an exclusive `flock`
  on `setup.lock` in its state directory and passes the lock's open file
  description to the VM process (`src/vm.ts`), which boots the guest with the
  SDK. The lock is released only when both have exited, and a process exit is
  what guarantees the SDK closed its disks. Under the lock the supervisor
  removes run directories that killed runners left in `runs/`, then creates
  the invocation's own there. The guest gets 8 seconds to shut down, after
  which the SDK stops it.
- **Disks.** The setup image (`setup.img`, created from the kernel's bundled
  data disk template) is the guest's `/data`. The distro's root overlay keeps
  its upper layer there, so packages, subordinate IDs, the engine and any
  installed Syft persist. A one-line marker records the setup, and another the last
  successful `check-namespaces` with the tools' digests. Builds also attach
  `cache.img`, a sparse ext4 disk mounted at `/scratch`. The guest lets ext4
  replay its journal and formats the disk only if the mount fails. It checks
  the mount with `findmnt` before starting the engine. Overlay upper and work
  directories need ext4 because the root overlay refuses an upper directory
  and 9p lacks extended attributes. The guest clears `/scratch/cache/work`
  and `/scratch/out` on each build and keeps the other engine caches on disk.
  `check-namespaces` uses only the setup image, with its overlay on `/data`.
- **Disk limit.** Under `setup.lock`, the host creates `cache.img` when missing
  and replaces it before a build if its size differs from
  `BOMSCAN_VM_SCRATCH_GIB` (default 32) or its allocated blocks exceed
  `BOMSCAN_VM_CACHE_MAX_GIB` (default 16, or half the disk size when that is
  smaller). Set the cap to a whole number of GiB from zero to one less than
  the disk size. The SDK cannot discard blocks the guest frees, so the host
  counts allocated bytes as `stat.blocks * 512`.
- **Paths.** Each outermost build context is mounted read-only over 9p at
  `/mnt/bomscan/context/<n>`, and nested contexts resolve inside it. The engine
  gets `--cache /scratch/cache`, the guest's Syft path or an empty string, and
  outputs under
  `/scratch/out/<n>`, because it publishes with `RENAME_NOREPLACE`, which 9p
  refuses. A batch manifest is rewritten with the same mapping, including
  `privateContexts`.
- **Outputs and events.** The engine's stdout and stderr stream to the
  runner's as they arrive. On each batch `done` event, and after a single build
  exits 0, the guest copies that output into a staging directory the
  supervisor created beside the requested host output (and its parent, if
  missing). The host then creates the output directory, which fails if
  anything is there, and moves the files in, `receipt.json` last. Outputs of
  failed or cancelled targets are never published, and cleanup removes only
  the staging directories the runner created.
- **Stopping.** SIGTERM, SIGINT, or the server named by
  `BOMSCAN_ENGINE_PARENT` going away sends the guest engine SIGTERM, or stops
  the guest while it boots. The VM process gets 15 seconds before SIGKILL,
  within the server's 20-second grace period. The parent PID stays on the host.
- **Environment.** Only `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` (either case) reach the guest engine; `127.0.0.1` inside the guest is the guest itself. Registry credentials and `DOCKER_CONFIG` stay on the host, so private base images fail to pull.
- **Guest resources and limits.** `BOMSCAN_VM_MEMORY_MIB` defaults to `3584` and is capped at `4096` MiB (wasm32 kernel limit). `BOMSCAN_VM_CPUS` defaults to `4`. Because aarch64 runs under WebAssembly emulation, compile-heavy builds are roughly 27× slower than native builds (Mailpit v1.34.0 took 27 min 45 s on 4 CPUs vs 61 s natively), and produced inventories target `linux/arm64` (`bomscan-engine unkernel build`). `BOMSCAN_BUILD_TIMEOUT_MINUTES` still applies.

The checks that need the guest run by hand, against a scratch state directory:

```nu
let state = (mktemp -d -p /tmp bomscan-vm.XXXXXX)
with-env { BOMSCAN_VM_DIR: $state } {
  engine-vm/src/main.ts check-namespaces
  engine-vm/src/main.ts build --file Dockerfile --output ($state | path join out) engine/examples/production
}
```

The first `check-namespaces` sets up the guest, which takes about a minute.
Later boots take about 3 seconds, and the example builds in about 10.

The Syft patch uses the license library's existing lazy scanner and preserves
license discovery. Its upstream commit, patch SHA-256, native Go build flags,
and official release checksum are pinned in [tools/syft.json](../tools/syft.json).

See [CI integration](ci.md) for cache ownership, runner requirements and artifact
handling, and [repository validation](../validation/repositories.json) for the
tested inputs and remaining coverage limits.
