# Changelog

## [0.7.0](https://github.com/Visorian/bomscan/releases/tag/v0.7.0) (2026-12-20)

### Features

- **client**: discover, build and scan public GitHub projects in the browser ([#22](https://github.com/Visorian/bomscan/pull/22)) (`5c2021b`)
- **server**: match Node.js runtime binaries against core advisories ([#23](https://github.com/Visorian/bomscan/pull/23)) (`43b937c`)

### Fixes

- **client**: identify the CoreDNS sample as a browser fixture ([#20](https://github.com/Visorian/bomscan/pull/20)) (`9e68a1f`)

### Performance

- **engine**: reuse base digests and speed up native SBOM builds ([#26](https://github.com/Visorian/bomscan/pull/26)) (`a90d982`)
- **engine**: stream shared-base copies and reuse resolved COPY paths ([#17](https://github.com/Visorian/bomscan/pull/17)) (`01292a5`)

Other changes: 3 ci, 4 docs, 1 other, 3 test.
