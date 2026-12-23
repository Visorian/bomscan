# Matching package

Bomscan's matching code as a library that other projects import from a checkout of this repository. It turns a CycloneDX SBOM, the output of OSV-Scanner and Node.js advisories into findings, and lists the components it could not match.

The package reads no files, opens no connections and starts no processes. You run OSV-Scanner and pass its output. It has no dependencies and runs in Bun and in Node.js 24.24.0 or newer.

## Import it from a checkout

The package is not on npm. Add this repository as a Git submodule, which records the exact commit in your project:

```sh
git submodule add https://github.com/Visorian/bomscan.git vendor/bomscan
git -C vendor/bomscan checkout <commit>
git add vendor/bomscan
```

After you commit this, `git submodule update --init` checks out the same commit in every clone.

Import `packages/matching/src/index.ts` by its path. Bun and Node.js run the TypeScript source, so you need no build and no `bun install` in the checkout. Keep the checkout outside `node_modules`, because Node.js does not strip types there. To type-check your project with `tsc`, set `allowImportingTsExtensions` and `noEmit`.

## Match an SBOM

Normalize the SBOM before the scan. OSV lists Debian advisories by source package and Go's standard library without the `go` version prefix, and OSV-Scanner takes a component as it is.

```ts
import { readFile, writeFile } from 'node:fs/promises'

import { normalizeSbomForOsv } from './vendor/bomscan/packages/matching/src/index.ts'

const sbom = JSON.parse(await readFile('app.cdx.json', 'utf8'))
await writeFile('/tmp/scan/app.cdx.json', JSON.stringify(normalizeSbomForOsv(sbom)))
```

Run OSV-Scanner on the normalized file. Its name must end in `.cdx.json`. Exit code 1 means that it found vulnerabilities.

```sh
osv-scanner scan source --format=json --all-packages --no-resolve \
  --lockfile=:/tmp/scan/app.cdx.json > /tmp/scan/osv.json
```

Pass the path as OSV-Scanner's output names it. Results for any other path are left out.

```ts
import { matchPackages } from './vendor/bomscan/packages/matching/src/index.ts'

const { findings, unmatched } = matchPackages({
  images: [{ path: '/tmp/scan/app.cdx.json', sbom, service: 'app' }],
  nodeAdvisories,
  osv: JSON.parse(await readFile('/tmp/scan/osv.json', 'utf8')),
})
```

Each finding is one advisory group for one package version, with every image that has the package. `findingKey` returns a key that stays the same between scans. `firstFix` returns the first fixed version after the installed one, or the reason why there is none. `unmatched` lists the components that neither OSV nor the Node.js advisories cover.

One scanner run can cover several SBOMs and lockfiles. Pass each SBOM in `images` and each lockfile in `lockfiles`.

## Node.js advisories

OSV-Scanner gives a Node.js binary (`pkg:generic/node`) no ecosystem, so Bomscan matches it against the advisories of the Node.js project. `extractNodeRuntimes` tells you whether an SBOM has one. If it does, download these documents and parse them:

- [The security-wg index](https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json) with `parseSecurityWgIndex`. It returns the advisories and the CVE IDs they cover.
- [The OpenJS Foundation feed](https://cna.openjsf.org/feed.xml) with `parseOpenJsFeed`. It returns the IDs of recent Node.js CVEs.
- The record at `https://cveawg.mitre.org/api/cve/<id>` for each CVE that the index does not cover, with `parseMitreCve`. It returns `null` for a rejected CVE.

The parsers throw when they cannot read a document. Without `nodeAdvisories`, `matchPackages` lists Node.js as unmatched.

## OSV-Scanner version

The package is tested with the output of the release that `OSV_SCANNER_VERSION` names.
