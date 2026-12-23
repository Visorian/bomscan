# Findings report

The `image-sbom` action can compare scanner results you already have for the bundle's images with the repository's Dependabot alerts. It writes a job summary and a SARIF 2.1.0 file of the high and critical findings that Dependabot doesn't report. In complementary mode it also uploads that file to GitHub code scanning. The report is off by default. With `report: off` the action runs the same steps as before, writes the same `bomscan-sboms.json` and needs no extra permission.

The action runs no scanner. It reads the results the workflow passes in `report-findings` and accepts them only for the images of the current bundle.

## Modes

| `report`        | What it does                                                                                                                                                                    | Permissions                                                                               |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `off`           | Nothing beyond the bundle. This is the default.                                                                                                                                 | None beyond the bundle's.                                                                 |
| `preview`       | Reads every Dependabot alert, writes the job summary, the details file and, for a complete report within the limit, the SARIF file. It makes no security API writes.            | `contents: read`, `vulnerability-alerts: read`                                            |
| `complementary` | Does what preview does. Then, from a trusted run on the default branch at its current head, it uploads the same SARIF file to code scanning and waits for GitHub to process it. | `contents: read`, `actions: read`, `vulnerability-alerts: read`, `security-events: write` |

Both modes use the caller's `github.token` to read [Dependabot alerts](https://docs.github.com/en/rest/dependabot/alerts). The engine download uses the separate `token` input. The report step never receives that input. The `upload` switch controls the SBOM artifact independently. Use `upload: false` for a local bundle.

Preview and complementary mode select the same results from the same inputs. The upload is the file preview writes, byte for byte.

## Inputs

| Input             | Default            | Meaning                                                                                                                |
| ----------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `report`          | `off`              | `off`, `preview` or `complementary`.                                                                                   |
| `report-findings` | required when on   | Path of a `bomscan.findings/v1` file with the scanner results for this bundle.                                         |
| `report-evidence` | empty              | Path of a `bomscan.source-evidence/v1` file. Without it no finding has a source location, and publication is withheld. |
| `report-services` | required when on   | JSON array of every service the scope covers, such as `["api", "web"]`.                                                |
| `report-scope`    | `images`           | Name of the scope. Each repository and scope has one code scanning category, `bomscan-images/<scope>/`.                |
| `source-root`     | `github.workspace` | Path of the caller's checkout. It must contain the build commit.                                                       |

## Outputs

| Output            | Meaning                                                                                                                            |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `report-decision` | `would-publish`, `withheld`, `published`, `processing` or `rejected`. Empty when the report is off.                                |
| `report-complete` | `true` when the comparison ran over complete data. A withheld report with `true` was held back for its content, such as the limit. |
| `report-reasons`  | Comma-separated codes of the reasons publication is withheld. The table under [Skipped uploads](#skipped-uploads) explains each.   |
| `report-results`  | Number of candidate results.                                                                                                       |
| `report-path`     | Path of the SARIF file. The action writes it only for a complete report within the limit.                                          |
| `report-details`  | Path of a JSON file with every group, its outcome, the reasons and the counts.                                                     |
| `sarif-id`        | ID of the SARIF upload, set only when complementary mode uploaded.                                                                 |

The step fails for a broken input contract and when GitHub rejects or fails to process the upload. A withheld report doesn't fail the step. It adds a notice in preview and a warning in complementary mode.

## Runner requirements

The report runs on the same Linux runner as the action. GitHub downloads the whole Bomscan repository for `uses: Visorian/bomscan/actions/image-sbom@3dc138aa0724306cab0eaa7715b83f3bb5aec339`, and the report step runs its TypeScript from that download with Node.js type stripping. Nothing is installed and no checkout of Bomscan is needed. The runner needs Node.js 24 or newer and `git` on `PATH`.
Check out the caller's repository at the build commit. `actions/checkout` on a push already has it. A pull request checks out a merge commit by default, so a preview on a pull request needs `ref: ${{ github.event.pull_request.head.sha }}`.

A workflow that checks out only `actions/image-sbom` with a sparse checkout and uses the local path can't run the report, because the report also reads `shared/` and `packages/matching/`.

## Scanner results

`report-findings` holds the results of a scanner you already run for the SBOMs in this bundle. Each image's `osv` field holds the existing OSV-Scanner JSON for that image's SBOM.

```json
{
  "schema": "bomscan.findings/v1",
  "build": { "sha": "<the build commit>" },
  "scanner": { "name": "osv-scanner", "version": "2.7.1" },
  "status": "complete",
  "images": [
    {
      "service": "api",
      "digest": "sha256:…",
      "status": "complete",
      "osv": { "results": [] }
    }
  ]
}
```

- `build.sha` must equal the bundle's `build.sha` and the action's `build-sha`.
- `images` must name every service of the bundle once, each with the digest the bundle records for it.
- `status: "complete"` with `"osv": {"results": []}` for every image is a successful empty result. Set the top-level `status` to `"incomplete"`, or an image's `status` to `"failed"` without `osv`, when the scanner didn't finish. Either one withholds publication.
- `scanner.name` and `scanner.version` name the source of the results. The SARIF file credits them as a tool extension, and every result message names them.

The report counts a package only when the image's SBOM in the bundle lists the same package and version. Results for packages that no image ships, such as development dependencies of a lockfile, count as not shipped and never become results.

An image whose [`coverage`](image-sbom-action.md#coverage) says that its SBOM is incomplete withholds publication, because a scanner cannot report packages the SBOM lacks. If the bundle has no `coverage` for an image, the report can still be published. The summary and `unknownCoverage` in the details file name those images.

The action reads these files before it returns the bundle path. Prepare them from the build's existing records before calling the action. Keep the commit, service and digest from those records. Copying these values from a newer build would defeat the freshness check.

## Source evidence

The bundle records each image's service and how Bomscan got its SBOM. Neither one names the manifest line or build instruction that put a package in the image. `report-evidence` gives that line for each package, at the build commit.

```json
{
  "schema": "bomscan.source-evidence/v1",
  "build": { "sha": "<the build commit>" },
  "packages": [
    {
      "services": ["api"],
      "ecosystem": "npm",
      "name": "lodash",
      "versions": ["4.17.20"],
      "location": { "path": "services/api/package.json", "line": 4, "text": "\"lodash\"" },
      "manifests": ["services/api/bun.lock"]
    }
  ]
}
```

- Every entry names a package. A service alone never supplies a location.
- `ecosystem` is OSV's name or its family, such as `npm`, `Go`, `PyPI` or `Debian`. Names compare as OSV-Scanner reports them, with PyPI names normalized.
- `versions` is optional. Without it the entry accounts for every version of the package in those services.
- `location.path` is relative to the repository root. The action reads the file from Git's objects at the build commit. The path must be a regular file in that commit's tree, the line must exist, and it must contain `location.text`.
- `manifests` lists the files Dependabot reads for the same dependency, such as the lockfile next to a `package.json`. The location's own file always counts.
- Each service must be one of `report-services`.

A finding without a matching entry, with an entry that doesn't hold at the build commit, or with two entries that name different lines has no defensible location. The summary lists it, and publication is withheld.

## How the comparison decides

1. Each image's findings are grouped by advisory and package version, as the Bomscan dashboard groups them.
2. Only high and critical findings of shipped packages count. Medium, low and unrated findings stay in Bomscan, and the summary counts them.
3. Findings are grouped again by advisory, package and source location. Five services built from one `go.mod` line give one result. The same advisory in two manifests gives two results, because each needs its own fix. A result lists every affected service and version. Its `properties.images` pairs each service with its digest-pinned image reference.
4. Each group is compared with every Dependabot alert, open, dismissed, auto-dismissed and fixed, read across all pages. An alert matches a group only when all of these hold:
   - it names one of the group's advisory identifiers, GHSA or CVE,
   - it names the same ecosystem and package,
   - its manifest is the location's file or one of the entry's `manifests`,
   - its vulnerable range holds every installed version.

   A shared CVE alone never matches. A different package with the same CVE is a separate finding.

5. A group with an open matching alert is left to Dependabot. A group with a dismissed or auto-dismissed matching alert stays dismissed. A fixed alert alone doesn't cover a group, since the image ships the version again. An alert for the same advisory and package in another manifest is noted, and the group stays a candidate.
6. A group is uncertain when an alert can't be compared with it: the alert names no manifest, its range can't be ordered for the installed version, or it was dismissed with development or unknown scope while an image ships the package. A group without a defensible location is uncertain too. Uncertain groups appear in the summary only.

Bomscan orders versions with SemVer for npm, Go and crates.io. For other ecosystems Dependabot covers, it compares only versions made of dotted numbers, and anything else makes the group uncertain. Dependabot doesn't alert on operating system packages, so a Debian or Alpine finding with a location is always a candidate.

## Publication

The report is publishable when the comparison is complete, no group is uncertain and there are at most 20 candidate results. With 21 or more the whole upload is withheld. Bomscan never truncates a snapshot, because GitHub would close the alerts of the results it left out.

Complementary mode then uploads only when all of these hold:

- the repository is not a fork and the event is `push`, `schedule` or `workflow_dispatch`,
- the run's commit is the build commit,
- the run is on the repository's default branch,
- this is the latest run of the publishing workflow for that branch and commit,
- the default branch's head is still the build commit, read right before the upload.

The upload goes to `POST /repos/{owner}/{repo}/code-scanning/sarifs` with the default branch's ref and the build commit. The step then reads the upload's processing status for about two minutes. `published` means GitHub reported it complete. `processing` means it was still pending, and the run doesn't count it as published. A refused upload or failed processing is `rejected` and fails the step.

Each result's `primaryLocationLineHash` hashes the scope, the rule, the package, the file and the evidence text. It leaves out image digests, commits, versions, service order and the line number. A rebuild at another digest, a different service order or a line that moves keeps the same alert.

### Serialize each scope

GitHub keeps one analysis per category, and the newest upload replaces it. Give the job a concurrency group per scope so two runs never publish at once:

```yaml
concurrency:
  group: bomscan-report-${{ github.repository }}-production
  cancel-in-progress: false
```

Set concurrency on the caller's job. A composite action can't set it for you. Use one publishing workflow per scope. The action uses `actions: read` to check the latest workflow run for the same branch and commit, then checks the branch head. If either check fails, the action withholds publication. A rerun of an older run stays ineligible even at the same commit.

### Repository requirements

Enable Dependabot alerts for the repository. [GitHub accepts SARIF uploads](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) for public repositories and for eligible private and internal repositories with GitHub Code Security enabled. The publishing job needs `security-events: write`.

## Results over time

GitHub keeps code scanning alerts and Dependabot alerts as separate histories. Each complementary upload is a full snapshot of the category. GitHub determines alert state after processing.

- A result that leaves the snapshot because the image no longer ships the version closes as fixed in code scanning.
- When Dependabot later opens an alert for the same advisory, package and manifest, the next complete report leaves the group to Dependabot. Its code scanning alert then closes. Until that run, both alerts exist.
- A complete report with no candidates sends an empty run so GitHub can close earlier results in the category.
- An incomplete, stale or uncertain report uploads nothing, so it never closes an earlier result it can't account for. This holds even when other candidates remain.

A rule is the group's first GHSA identifier, else its first CVE, else its first identifier. If a later report groups a new GHSA record with an advisory, the rule can change and GitHub may treat it as a new alert.

## Skipped uploads

| Code                      | Meaning                                                                                    | What to do                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------ | ---------------------------------------------------------------- |
| `missing-services`        | The bundle lacks a service of `report-services`.                                           | Build and list every service of the scope.                       |
| `unexpected-services`     | The bundle has a service `report-services` doesn't declare.                                | Declare the whole scope, or split it.                            |
| `stale-bundle`            | The bundle names another commit than `build-sha`.                                          | Report from the run that built the images.                       |
| `inventory-incomplete`    | An image's `coverage` says that its SBOM is incomplete. The message names the gaps.        | Scan the image with Syft available.                              |
| `stale-findings`          | The scanner results name another commit or image digest than the bundle.                   | Pass results for this bundle's images.                           |
| `findings-incomplete`     | The results are marked incomplete, or don't cover exactly the bundle's services.           | Let the scanner finish for every image.                          |
| `matching-failed`         | The scanner failed for an image.                                                           | Fix the scan and run again.                                      |
| `stale-evidence`          | The evidence names another commit than the bundle.                                         | Generate evidence for the build commit.                          |
| `source-unavailable`      | The checkout lacks the build commit.                                                       | Check out the build commit before the action.                    |
| `dependabot-permission`   | GitHub refused the alerts.                                                                 | Grant `vulnerability-alerts: read` and enable Dependabot alerts. |
| `dependabot-rate-limited` | GitHub rate-limited the alert read.                                                        | Run again later.                                                 |
| `dependabot-interrupted`  | The read stopped partway through the pages, or a pagination link left the alerts endpoint. | Run again. More than 10,000 alerts also stop the read.           |
| `dependabot-unavailable`  | The alerts couldn't be read, or an alert had a shape Bomscan doesn't read.                 | Run again, and report a shape problem.                           |
| `uncertain-results`       | A group has no defensible location or an alert Bomscan can't compare.                      | Add evidence, or resolve the alert named in the summary.         |
| `over-limit`              | More than 20 candidate results.                                                            | Fix or triage findings until 20 or fewer remain.                 |
| `untrusted-event`         | The run is not a push, schedule or manual dispatch.                                        | Preview only on pull requests.                                   |
| `fork`                    | This repository is a fork.                                                                 | Use preview on forks.                                            |
| `superseded-run`          | A newer run exists for this workflow, branch and commit.                                   | Let the newer run publish.                                       |
| `not-default-branch`      | The run is not on the default branch.                                                      | Publish from the default branch.                                 |
| `build-not-current`       | The build commit is not the run's commit, or the default branch moved past it.             | Nothing. The newer run reports.                                  |
| `upload-unavailable`      | The latest run or branch head couldn't be verified.                                        | Grant `contents: read` and `actions: read`.                      |

## A safe first run

Start with a read-only preview in the job that builds the images. Use the actual image digests from the build. Prepare the two input files at the paths below.

```yaml
jobs:
  images:
    runs-on: ubuntu-26.04
    permissions:
      contents: read
      vulnerability-alerts: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha || github.sha }}
          persist-credentials: false
      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0
        with:
          node-version: '24'
      # Keep your registry login, build and input preparation steps here.
      - uses: Visorian/bomscan/actions/image-sbom@3dc138aa0724306cab0eaa7715b83f3bb5aec339
        with:
          images: >-
            [{"service": "api", "reference": "registry.example.com/api@sha256:…"},
             {"service": "web", "reference": "registry.example.com/web@sha256:…"}]
          report: preview
          report-findings: ${{ runner.temp }}/findings.json
          report-evidence: evidence.json
          report-services: '["api", "web"]'
          report-scope: production
```

Read the job summary. Resolve uncertain groups and check that at most 20 candidates remain. For publication, change `report: preview` to `report: complementary` in a dedicated default-branch job. Use the following job settings for that job. Keep pull request jobs on preview with read-only permissions.

```yaml
if: github.event_name == 'push' && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)
permissions:
  contents: read
  actions: read
  vulnerability-alerts: read
  security-events: write
concurrency:
  group: bomscan-report-${{ github.repository }}-production
  cancel-in-progress: false
```

## Worked example

A repository builds five services, `api`, `web`, `jobs`, `mail` and `cron`. The scanner results hold these findings in shipped packages:

- lodash 4.17.20, critical, in `api` from `services/api/package.json` line 4 and in `web` from `services/web/package.json` line 4.
- golang.org/x/net 0.20.0, critical, in all five services from `go.mod` line 3.
- openssl 3.0.15-1~deb12u1, high, in `api` from the `apt-get install` on `Dockerfile` line 3.
- One medium, one low and one unrated finding in `api`.

The `api` results also hold a critical finding for a development tool that no image ships.

Dependabot has 3 alerts. Alert 1 is open for lodash in `services/api/package.json`. Alert 2 is open for lodash-es with the same CVE. Alert 3 is a fixed lodash alert in `services/web/package.json`.

Before reconciliation there are 4 groups: lodash in `api`, lodash in `web`, x/net and openssl. The other 4 findings stay out. Three are below high, and one is in no image.

| Group            | Outcome            | Why                                                      |
| ---------------- | ------------------ | -------------------------------------------------------- |
| lodash in api    | Left to Dependabot | Alert 1 matches advisory, package, manifest and range.   |
| lodash in web    | Candidate          | Alert 3 is fixed, and the image ships the version again. |
| golang.org/x/net | Candidate          | No alert names it.                                       |
| openssl          | Candidate          | Dependabot doesn't alert on Debian packages.             |

Alert 2 names another package, so the shared CVE changes nothing. After reconciliation the report has 3 candidate results, 1 group left to Dependabot, 0 dismissed and 0 uncertain. The first upload opens up to 3 code scanning alerts. GitHub decides how many are new.

After `web` updates lodash to 4.17.21, the next report has 3 groups and 2 candidates, and GitHub closes the `web` alert. `actions/image-sbom/report/report.test.ts` checks these counts.

## Limits

- Only high and critical findings are reported, at most 20 per scope.
- Every reported package needs package-level evidence that you provide. Bomscan doesn't derive it from the bundle.
- Version ranges of ecosystems other than npm, Go and crates.io compare only for dotted numeric versions.
- The report reads at most 100 pages of 100 Dependabot alerts.
- GitHub's processing wait is bounded, so a slow upload ends as `processing`.
- A scope that is no longer used keeps its last analysis. Delete it in GitHub's code scanning settings or API.
