# Image SBOM action and artifact contract

"Shipped" means the images from the newest build CI published on a repository's default branch. CI publishes their SBOMs as a single GitHub Actions artifact (`bomscan-sboms.json`), and Bomscan reads that artifact with the connection's Actions read access.

## The `image-sbom` action

`actions/image-sbom` is a composite action, so it runs in your build job after registry login and reads images using the same credentials:

```yaml
- uses: Visorian/bomscan/actions/image-sbom@3dc138aa0724306cab0eaa7715b83f3bb5aec339 # engine v0.8.0
  with:
    images: >-
      [{"service": "api", "reference": "registry.example.com/api@sha256:…"},
       {"service": "web", "reference": "registry.example.com/web@sha256:…"}]
    public-keys: ${{ vars.COSIGN_PUBLIC_KEYS }}
```

### Inputs

| Input                  | Default                        | Meaning                                                                                                                                                                                                                                  |
| ---------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `images`               | required                       | JSON array of the build's images, each with a `service` name and a `reference` pinned by digest. An entry may set `"sbom": "attested"` or `"generated"`.                                                                                 |
| `public-keys`          | empty                          | PEM public keys, one or more, that verify the images' cosign CycloneDX attestations. When set, images default to `attested`; when empty, to `generated`.                                                                                 |
| `insecure-ignore-tlog` | `false`                        | `true` accepts attestations never uploaded to the Rekor transparency log, such as those made with `cosign attest --tlog-upload=false`.                                                                                                   |
| `build-sha`            | the pull request head or `sha` | The commit the images were built from.                                                                                                                                                                                                   |
| `run-id`, `run-url`    | the current run                | The workflow run that built the images.                                                                                                                                                                                                  |
| `retention-days`       | `30`                           | How long GitHub keeps the artifact.                                                                                                                                                                                                      |
| `upload`               | `true`                         | Whether to upload `bomscan-sboms.json` as an unarchived workflow artifact. Set `false` to consume the `path` output directly without uploading.                                                                                          |
| `normalize`            | `true`                         | Whether to normalize each CycloneDX SBOM through `osv-sbom.jq`. Set `false` to preserve raw CycloneDX documents (for example, for OCI archives).                                                                                         |
| `syft-fallback`        | `true`                         | Allow the action to lazily install and run Syft when the native cataloger detects an unsupported ecosystem. Set `false` to fail without downloading Syft or publishing a partial bundle.                                                 |
| `token`                | `github.token` on `github.com` | Optional token for the `bomscan-engine` release download. The public release needs no separate secret. The reporting step always uses the caller's `github.token`.                                                                       |
| `report`               | `off`                          | `preview` or `complementary` compares existing scanner results for the bundle's images with the repository's Dependabot alerts, as [Findings report](findings-report.md) describes. `off` adds no step and requires no extra permission. |
| `report-findings`      | empty                          | Path of the `bomscan.findings/v1` scanner results for this bundle. Required when `report` is on.                                                                                                                                         |
| `report-evidence`      | empty                          | Path of the `bomscan.source-evidence/v1` file naming the source line of each shipped package.                                                                                                                                            |
| `report-services`      | empty                          | JSON array of every service in the report's scope. Required when `report` is on.                                                                                                                                                         |
| `report-scope`         | `images`                       | Scope name keeping one code scanning category per repository and scope (`bomscan-images/<scope>/`).                                                                                                                                      |
| `source-root`          | `github.workspace`             | The caller's checkout, which must contain the build commit.                                                                                                                                                                              |

### How it runs

For an attested image, the action verifies the CycloneDX attestation against each key in turn with `cosign` 3.1.6 and takes the one predicate it finds; an image that no key verifies fails the job. For a generated image, it runs the `bomscan-engine` version in [engine.sha256](../actions/image-sbom/engine.sha256) (`fetch --no-export-image --cataloger auto`) with a shared per-run OCI and layer catalog cache, and lazily installs official Syft 1.57.2 only when an image contains ecosystems unsupported by the native cataloger. All tools are downloaded from their releases and checked against pinned SHA-256 sums for Linux x64 and ARM64 runners.

Unless `normalize` is set to `false`, each SBOM passes through `osv-sbom.jq`, which prepares it for OSV-Scanner: Debian packages take their source package name, version, and major release in the purl distro, and Go's standard library drops the `go` version prefix.

The action outputs `path` (the file on the runner) and `artifact-id` (empty when `upload` is `false`), plus the report outputs listed in [Findings report](findings-report.md#outputs) when `report` is enabled.

With `report` set, a final step runs after the artifact upload. It reads the caller's scanner results for the bundle, every Dependabot alert of the repository with `github.token`, and the caller's source evidence at the build commit. It writes a job summary and, for a complete report of at most 20 results, a SARIF 2.1.0 file. In `complementary` mode, a trusted run at the head of the default branch uploads that file to GitHub code scanning. The action runs no scanner itself. See [Findings report](findings-report.md) for full contracts, permissions, runner requirements, decisions, and a worked example.

`.github/workflows/image-artifacts.yml` exercises the action on pinned public images in both modes: `docker:28-cli` generated with `bomscan-engine`, and BellSoft's `hardened-base` verified with BellSoft's published key.

## Publish SARIF to GitHub code scanning

Use this variant in a Linux job that checks out the build commit, pushes an image in a step with `id: build`, and prepares [findings and source evidence](findings-report.md#scanner-results) for that digest. The runner needs Git and Node.js 24 or newer. Replace the image name and list every service in the scope.

Merge these settings into a dedicated publishing job, keeping the permissions needed to push your image, with Dependabot alerts and GitHub code scanning enabled:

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

Replace the SBOM step with the step below. Start with [a read-only preview](findings-report.md#a-safe-first-run) using `report: preview`; with `report: complementary`, the action uploads eligible SARIF reports itself:

```yaml
- name: Publish image SBOM and SARIF
  uses: Visorian/bomscan/actions/image-sbom@3dc138aa0724306cab0eaa7715b83f3bb5aec339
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

## Artifact contract

The action uploads one unarchived file, so the artifact takes its name: `bomscan-sboms.json`. Unarchived uploads accept a single file, which is why each image's SBOM is embedded inside the manifest.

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

`source` is `attestation`, `engine`, or `syft`, and `sbom` is that image's normalized CycloneDX document.

## How Bomscan reads it

For each repository, Bomscan takes the newest unexpired `bomscan-sboms.json` artifact whose run was on the default branch of the repository itself. Because a fork pull request can run under the default branch's name, an artifact counts only when its run's `head_repository_id` equals its `repository_id`. The UI links to `build.runUrl` only when it matches `https://github.com/<that repository>/actions/runs/<runId>`.

Bomscan downloads an artifact only when its ID differs from the stored one, and stops any download above 64 MiB. It stores each image's CycloneDX document and every component in it, nested ones included, with its type, purl, and origin (`foundBy` cataloger plus paths and layers). A component counts as matchable when its purl has a version and either a package type OSV-Scanner matches or a Node.js runtime (`pkg:generic/node@<version>`). Files, the operating system, and versionless purls stay in Inventory as unmatched components. Counts keep components separate from distinct packages, since an image can hold the same purl multiple times (such as Go modules shared across binaries).

On every read, the build named by the artifact is compared with the default branch: how many commits the branch gained since, and whether a newer successful run of the same workflow on the repository's own branch built images not yet covered by an artifact. Fork pull requests never count, and when the 20 newest successful runs do not reach back to the scanned build, whether a newer build exists stays unknown.

## When the artifact cannot be read

A repository whose default branch has no `bomscan-sboms.json` artifact, only expired ones, or whose artifacts the connection cannot read for lack of Actions access receives an error naming it and keeps its last stored inventory marked stale. A repository that never had a readable artifact has no inventory, which means Bomscan does not know what its images ship rather than assuming they ship nothing.
