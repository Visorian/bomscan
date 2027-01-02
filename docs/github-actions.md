# GitHub Actions

Bomscan can scan the image your workflow pushes, or the Dockerfile if it pushes none.

| Your workflow                                                                                     | Use                                             |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Pushes an image to a registry                                                                     | The [`image-sbom` action](image-sbom-action.md) |
| Pushes no image                                                                                   | [Scan the Dockerfile](#scan-the-dockerfile)     |
| Pushes no image, the scan takes longer than a minute, and the longest step runs before `COPY . .` | [Keep the cache](#keep-the-cache)               |

The action is the shortest setup and the fastest scan, because it reads the finished image and builds nothing. A Dockerfile scan can find more. Rust executables do not list all their crates, so the scan of the Atuin image finds 107 packages and the scan of its Dockerfile more than 500.

Both workflows below run the `RUN` steps of your Dockerfile on the runner. For most Go and Rust programs the engine [lists the packages instead of compiling](engine.md#inventory-boundary), so a scan does less work than `docker build`. They need a Linux x64 runner that is deleted after the job, as GitHub's own runners are, because the `sysctl` line turns off an AppArmor restriction for the whole machine. Add `--file`, `--target` or `--build-arg KEY=VALUE` to the scan if your build needs them. [Limits and trust](engine.md#computed-image-sboms) lists the Dockerfile instructions the engine doesn't support.

## Scan the Dockerfile

Save this as `.github/workflows/sbom.yml`. Every run starts without a cache.

```yaml
name: SBOM

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

env:
  BOMSCAN: 0.13.0

jobs:
  sbom:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Install the engine
        run: |
          cd "$RUNNER_TEMP"
          file="bomscan-engine_${BOMSCAN}_linux_amd64.tar.gz"
          curl -fsSL --remote-name-all "https://github.com/Visorian/bomscan/releases/download/v$BOMSCAN/{$file,SHA256SUMS}"
          sha256sum --check --ignore-missing SHA256SUMS
          tar -xzf "$file"
          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

      - name: Scan
        run: |
          "$RUNNER_TEMP/bomscan-engine" build --output "$RUNNER_TEMP/sbom" .

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: ${{ runner.temp }}/sbom/sbom.cdx.json
```

## Keep the cache

This workflow keeps the result of every build step in the GitHub cache. The next scan repeats only the steps that a change affects. That helps if your Dockerfile installs dependencies or runs other long steps before it copies the source.

```yaml
name: SBOM

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

env:
  BOMSCAN: 0.13.0

jobs:
  sbom:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Install the engine
        run: |
          cd "$RUNNER_TEMP"
          file="bomscan-engine_${BOMSCAN}_linux_amd64.tar.gz"
          curl -fsSL --remote-name-all "https://github.com/Visorian/bomscan/releases/download/v$BOMSCAN/{$file,SHA256SUMS}"
          sha256sum --check --ignore-missing SHA256SUMS
          tar -xzf "$file"
          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
          echo "WEEK=$(date +%G-%V)" >> "$GITHUB_ENV"

      - name: Restore the cache
        id: cache
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/bomscan.tar.zst
          key: bomscan-${{ env.BOMSCAN }}-${{ env.WEEK }}-${{ hashFiles('**/Dockerfile', '**/go.sum', '**/Cargo.lock', '**/package-lock.json', '**/pnpm-lock.yaml') }}
          restore-keys: bomscan-${{ env.BOMSCAN }}-${{ env.WEEK }}-

      - name: Unpack the cache
        if: steps.cache.outputs.cache-matched-key
        run: |
          mkdir -p ~/.cache/bomscan
          unshare --map-root-user --map-auto -- tar -C ~/.cache/bomscan --xattrs --xattrs-include='*' \
            --numeric-owner -I zstd -xpf "$RUNNER_TEMP/bomscan.tar.zst"

      - name: Scan
        run: |
          "$RUNNER_TEMP/bomscan-engine" build --output "$RUNNER_TEMP/sbom" .

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: ${{ runner.temp }}/sbom/sbom.cdx.json

      - name: Pack the cache
        if: github.ref == 'refs/heads/main' && steps.cache.outputs.cache-hit != 'true'
        run: |
          unshare --map-root-user --map-auto -- tar -C ~/.cache/bomscan --xattrs --xattrs-include='*' \
            --numeric-owner --exclude=./bases --exclude=./work --exclude=./locks \
            -I 'zstd -T0' -cf "$RUNNER_TEMP/bomscan.tar.zst" .

      - name: Save the cache
        if: github.ref == 'refs/heads/main' && steps.cache.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/bomscan.tar.zst
          key: ${{ steps.cache.outputs.cache-primary-key }}
```

If you adapt the workflow, keep these parts:

- **`tar` runs in a user namespace.** The cache has files of mapped users and overlay attributes that `actions/cache` can't read or doesn't store. `unshare` and the `--xattrs` options preserve them.
- **The cache goes back to the same path.** The engine stores absolute paths.
- **The archive stays outside the checkout.** Otherwise `COPY . .` copies it into the build and no later step is reused.
- **Only `main` saves, and only for a new key.** Pull requests read the cache of `main` but can't change it. The key changes with the Dockerfiles and lockfiles. Add the lockfiles of other package managers.
- **The key has the week.** A cached `RUN` step never expires, so an `apt-get upgrade` would never run again. Each week starts with an empty cache, which also stops the archive from growing.
- **The cache holds no secrets.** Everyone who can open a pull request can read it. Don't pass secrets as build arguments or copy them into the build.

## When the cache helps

We scanned each project on two fresh `ubuntu-26.04` runners with 4 CPUs, the second time with one changed line of source code. Scans of the same source found the same packages with and without the cache.

| Project                | Without a cache | Restore, unpack and scan | Archive |
| ---------------------- | --------------- | ------------------------ | ------- |
| Gitea                  | 172 to 182 s    | 67 s                     | 1.8 GB  |
| Dex                    | 92 to 93 s      | 82 s                     | 0.6 GB  |
| Atuin                  | 28 to 35 s      | 16 to 17 s               | 0.7 GB  |
| Flux source-controller | 18 to 25 s      | 18 s                     | 0.8 GB  |

Run the short workflow first. If its **Scan** step is fast, the cache saves little, because restoring and unpacking take 9 to 45 s. It also saves little if the step that takes longest runs after `COPY . .`, as in most Next.js projects.

Keeping only the downloaded Go modules and crates with `--dep-cache-goproxy-scope` and `--dep-cache-crates-scope` saved 17 s for Dex and nothing measurable for the other three. GitHub's runners download them quickly. Those options are for workers with a slow connection.

GitHub stores 10 GB of caches per repository for free and deletes an entry after 7 days without use.
