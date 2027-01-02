# Changelog

## [0.13.1](https://github.com/Visorian/bomscan/compare/v0.13.0...v0.13.1) (2027-01-02)


### Bug Fixes

* **engine:** leave Unix sockets out of stages ([#134](https://github.com/Visorian/bomscan/issues/134)) ([10a2372](https://github.com/Visorian/bomscan/commit/10a2372f6fbd3cba4d65c6aaddff51ad83a4f265))


### Performance Improvements

* **client:** speed up cold Go and npm scans ([#137](https://github.com/Visorian/bomscan/issues/137)) ([a62b6d5](https://github.com/Visorian/bomscan/commit/a62b6d567c1f48c7f0228eda67f517407bf91337))

## [0.13.0](https://github.com/Visorian/bomscan/compare/v0.12.2...v0.13.0) (2026-12-31)


### Features

* **engine:** cache crates from crates.io ([#124](https://github.com/Visorian/bomscan/issues/124)) ([b6c946a](https://github.com/Visorian/bomscan/commit/b6c946ae755a32aa96b40c6c25a0d93a6431eb6d)), closes [#117](https://github.com/Visorian/bomscan/issues/117)


### Performance Improvements

* **engine:** build again with the compiler when a stub is not enough ([#122](https://github.com/Visorian/bomscan/issues/122)) ([c8e372d](https://github.com/Visorian/bomscan/commit/c8e372d4ca224e0d1a804bcdab0747e6834b034a)), closes [#114](https://github.com/Visorian/bomscan/issues/114) [#115](https://github.com/Visorian/bomscan/issues/115)
* **engine:** list crates through Cargo's compiler wrapper ([#123](https://github.com/Visorian/bomscan/issues/123)) ([f77dc0a](https://github.com/Visorian/bomscan/commit/f77dc0adcee7d239db847e963caf08611233c71f)), closes [#116](https://github.com/Visorian/bomscan/issues/116)
* **engine:** reuse COPY --from after an edit ([#120](https://github.com/Visorian/bomscan/issues/120)) ([d97600b](https://github.com/Visorian/bomscan/commit/d97600b22bd6ed6470d79b4e8203ff39b14a565e))
* **engine:** skip stages that only build files for a Go program ([#125](https://github.com/Visorian/bomscan/issues/125)) ([8e8a0d6](https://github.com/Visorian/bomscan/commit/8e8a0d6b01a22626844eafe7b11987a9643c5806)), closes [#118](https://github.com/Visorian/bomscan/issues/118)

## [0.12.2](https://github.com/Visorian/bomscan/compare/v0.12.1...v0.12.2) (2026-12-31)


### Bug Fixes

* **engine:** build Go programs that use go build -C ([#111](https://github.com/Visorian/bomscan/issues/111)) ([6442848](https://github.com/Visorian/bomscan/commit/6442848888321a8b52c446a3a7f2a548f1db6c76))

## [0.12.1](https://github.com/Visorian/bomscan/compare/v0.12.0...v0.12.1) (2026-12-31)


### Bug Fixes

* **engine:** keep inherited files out of RUN commands ([#107](https://github.com/Visorian/bomscan/issues/107)) ([b11c10f](https://github.com/Visorian/bomscan/commit/b11c10ffb209367d95fc82c14def14cb25e80618))

## [0.12.0](https://github.com/Visorian/bomscan/compare/v0.11.0...v0.12.0) (2026-12-30)


### Features

* **client:** show build coverage and compare native and browser inventories ([#96](https://github.com/Visorian/bomscan/issues/96)) ([b054794](https://github.com/Visorian/bomscan/commit/b054794179301577b6b7cee6b4f803d36a477f0b))
* **engine:** identify packages in more JavaScript bundles and native Windows programs ([b054794](https://github.com/Visorian/bomscan/commit/b054794179301577b6b7cee6b4f803d36a477f0b))


### Bug Fixes

* **engine:** give only crates.io crates a package URL ([b054794](https://github.com/Visorian/bomscan/commit/b054794179301577b6b7cee6b4f803d36a477f0b))


### Performance Improvements

* **client:** look up optional peers before bundling again ([#100](https://github.com/Visorian/bomscan/issues/100)) ([0c078db](https://github.com/Visorian/bomscan/commit/0c078db38c27f39842cb5373b8126a941b64fbb1))

## [0.11.0](https://github.com/Visorian/bomscan/compare/v0.10.0...v0.11.0) (2026-12-26)


### Features

* **engine:** support offline builds on a bounded workspace ([#91](https://github.com/Visorian/bomscan/issues/91)) ([ffa62f3](https://github.com/Visorian/bomscan/commit/ffa62f38b6e70ceb6f1200a47830a7284ad8b4fa))


### Bug Fixes

* **client:** build projects that commit node_modules fixtures ([#89](https://github.com/Visorian/bomscan/issues/89)) ([a7f7b13](https://github.com/Visorian/bomscan/commit/a7f7b13eb4d16f983d2f622e1fb5b7318077909a))

## [0.10.0](https://github.com/Visorian/bomscan/compare/v0.9.0...v0.10.0) (2026-12-24)


### Features

* **client:** bundle compiler-built libraries from source in automatic mode ([#74](https://github.com/Visorian/bomscan/issues/74)) ([86eafcf](https://github.com/Visorian/bomscan/commit/86eafcfd3c874bf4173bbb9e5f6bda98b081338a)), closes [#52](https://github.com/Visorian/bomscan/issues/52)
* **client:** manage repositories in Findings and remove the Tailscale mode ([#85](https://github.com/Visorian/bomscan/issues/85)) ([7eaf24c](https://github.com/Visorian/bomscan/commit/7eaf24cddeea705d7439e2b67930ec0940357375))
* **engine:** record Rust crates selected by cargo install --path ([#82](https://github.com/Visorian/bomscan/issues/82)) ([0f53041](https://github.com/Visorian/bomscan/commit/0f53041f51cb6aea23d18628f1385deea26af162)), closes [#76](https://github.com/Visorian/bomscan/issues/76)
* **engine:** record Rust crates without compiling eligible binaries ([#77](https://github.com/Visorian/bomscan/issues/77)) ([c2dc64a](https://github.com/Visorian/bomscan/commit/c2dc64acecd593cc9660aa839d7c47a469e430e3)), closes [#51](https://github.com/Visorian/bomscan/issues/51)
* **engine:** support copied layers on restricted Linux workers ([#84](https://github.com/Visorian/bomscan/issues/84)) ([42b392d](https://github.com/Visorian/bomscan/commit/42b392d9e446a0c3c263501d048af177a49fd3c7))


### Bug Fixes

* **client:** skip unused source links in browser builds ([#73](https://github.com/Visorian/bomscan/issues/73)) ([cb6c9cb](https://github.com/Visorian/bomscan/commit/cb6c9cb3c27d8851792e949e772d517beb6d336c)), closes [#53](https://github.com/Visorian/bomscan/issues/53)
* **release:** publish approved Release Please merges automatically ([#78](https://github.com/Visorian/bomscan/issues/78)) ([90b660e](https://github.com/Visorian/bomscan/commit/90b660e06cda4c1a8c3dde47e532bb022869ec92)), closes [#62](https://github.com/Visorian/bomscan/issues/62)
* **server:** update OSV-Scanner to 2.8.1 and preserve Yarn package names ([#75](https://github.com/Visorian/bomscan/issues/75)) ([da3b3c1](https://github.com/Visorian/bomscan/commit/da3b3c1fa76bd82fefe1ce2db360027e8a8e66e3)), closes [#54](https://github.com/Visorian/bomscan/issues/54)

## [0.9.0](https://github.com/Visorian/bomscan/compare/v0.8.0...v0.9.0) (2026-12-23)


### Features

* **engine:** build without ID helpers and isolate RUN networking ([#67](https://github.com/Visorian/bomscan/issues/67)) ([9a2499a](https://github.com/Visorian/bomscan/commit/9a2499a98b9df221331ce269d6efe57ec424e74d)), closes [#61](https://github.com/Visorian/bomscan/issues/61)
* **engine:** record SBOM provenance and merge bundles ([#68](https://github.com/Visorian/bomscan/issues/68)) ([61ca155](https://github.com/Visorian/bomscan/commit/61ca155d34e10ba1bad8117b315a3d56582319db)), closes [#57](https://github.com/Visorian/bomscan/issues/57)
* **engine:** report inventory gaps and structured errors ([#70](https://github.com/Visorian/bomscan/issues/70)) ([9b58057](https://github.com/Visorian/bomscan/commit/9b58057818d662f3de2bdf3c0dac2436063d592a)), closes [#58](https://github.com/Visorian/bomscan/issues/58)
* **engine:** scan Docker and OCI archives natively and in WASI ([#71](https://github.com/Visorian/bomscan/issues/71)) ([2783877](https://github.com/Visorian/bomscan/commit/27838771656af50af6d13ab7d6bf7c149ae17492)), closes [#59](https://github.com/Visorian/bomscan/issues/59)
* **engine:** support the Dockerfile syntax of popular projects ([48341ec](https://github.com/Visorian/bomscan/commit/48341ec8eca8ab3c183a669640c439eccc2873e5))
* **server:** package SBOM and advisory matching ([#69](https://github.com/Visorian/bomscan/issues/69)) ([cfaa1ea](https://github.com/Visorian/bomscan/commit/cfaa1ea57cdaf1439aeadd1be97bcbf5c9882241)), closes [#60](https://github.com/Visorian/bomscan/issues/60)


### Bug Fixes

* **action:** install the engine from the same release ([#66](https://github.com/Visorian/bomscan/issues/66)) ([4d5f627](https://github.com/Visorian/bomscan/commit/4d5f627f5c1e457a7f2b235489e5e3a197c45c14)), closes [#56](https://github.com/Visorian/bomscan/issues/56)
* **engine:** follow BuildKit for ARG, links and cache mounts ([ebd0cdf](https://github.com/Visorian/bomscan/commit/ebd0cdfe42e4fa442ee571b6bbdc21bf09e5f919))
* **engine:** keep the mode and owner of a COPY destination ([d3e27b2](https://github.com/Visorian/bomscan/commit/d3e27b2bbabb7432e058995eb57c0218b29f0478))


### Performance Improvements

* **client:** speed up the first direct browser build ([c987838](https://github.com/Visorian/bomscan/commit/c9878380d02470f0977204b07a9d7b5feeff275d))
* **engine:** speed up cold CLI and browser scans ([191a2f9](https://github.com/Visorian/bomscan/commit/191a2f97af55eb18da2086d5484454eb769b99e7))
* **engine:** speed up the first build of an image ([a7e3b5d](https://github.com/Visorian/bomscan/commit/a7e3b5d762839d6873f79696ff73093282e7f82f))

## [0.8.0](https://github.com/Visorian/bomscan/compare/v0.7.0...v0.8.0) (2026-12-23)


### Features

* **client:** derive Python and Rust CycloneDX inventories from pinned dependencies ([1724a92](https://github.com/Visorian/bomscan/commit/1724a926681e8169b8f1468e42ba38701e6e944a))
* **client:** explain Python and Rust scan coverage in Findings ([4bd181d](https://github.com/Visorian/bomscan/commit/4bd181d032196ef0e217ba35e724215d6dd92551))
* **client:** replace the relay with direct browser builds in Findings ([e0b17e7](https://github.com/Visorian/bomscan/commit/e0b17e7186092b796a4f92add99939c4d8548dc7))
* **client:** scan embedded Cargo inventories in local Linux binaries ([c1f62cc](https://github.com/Visorian/bomscan/commit/c1f62cca27ee2091e1f4ea69f5191e7d24f001e7)), closes [#38](https://github.com/Visorian/bomscan/issues/38)
* **client:** scan pinned Python and Rust dependencies in Direct browser build ([a7efd35](https://github.com/Visorian/bomscan/commit/a7efd3567d3a24a48d53600a5a1557e2d00eef66))
* **client:** select pinned Python and Rust inputs before fetching project files ([9fae66d](https://github.com/Visorian/bomscan/commit/9fae66df6e856673bdc350896ed0273906f7271c))
* **client:** show scan milestones above a two-line build status ([86b6623](https://github.com/Visorian/bomscan/commit/86b66239dae8f110a785c8d839391114fe493a79))
* **client:** show the deployed revision and Visorian credit on GitHub Pages ([#44](https://github.com/Visorian/bomscan/issues/44)) ([ebb5152](https://github.com/Visorian/bomscan/commit/ebb5152a0d3b2c78d679875650bf506f7a66d3f8))
* **release:** prepare versions and changelogs with Release Please ([#46](https://github.com/Visorian/bomscan/issues/46)) ([1589765](https://github.com/Visorian/bomscan/commit/1589765d12227d67960fe104312b7ddfdacbc026))


### Bug Fixes

* **client:** avoid repeating project errors in the build log ([775476e](https://github.com/Visorian/bomscan/commit/775476e78be2f765b6af2ba21b2bb020e40f5287))
* **client:** bound Python pins and retain coverage gaps in saved scans ([462e55c](https://github.com/Visorian/bomscan/commit/462e55c122e16513d4f254d343c83d3063f409ee))
* **client:** bundle standalone workspace sources before release builds ([d61c08c](https://github.com/Visorian/bomscan/commit/d61c08c763cb8716564c37747ee210d82fe26933)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** choose a pnpm workspace package and resolve generated library entries ([9548d5b](https://github.com/Visorian/bomscan/commit/9548d5b1771769a81a36391083f13ebeebec0cb7))
* **client:** enforce uv Python bounds and merge duplicate Cargo versions ([5fe0b77](https://github.com/Visorian/bomscan/commit/5fe0b772fe78188e0d68be83a403ea8714053663)), closes [#38](https://github.com/Visorian/bomscan/issues/38)
* **client:** evaluate Python pins for the selected Linux CPython version ([6605521](https://github.com/Visorian/bomscan/commit/660552184f7629aec7a1371ccf85a65664dde31b)), closes [#38](https://github.com/Visorian/bomscan/issues/38)
* **client:** follow compatible PyPI dependencies from pinned requirements ([4609697](https://github.com/Visorian/bomscan/commit/460969705d62eb83b85234f0198c13decf0a5d7d)), closes [#38](https://github.com/Visorian/bomscan/issues/38)
* **client:** follow locked imports guarded by the bundled code ([61732c1](https://github.com/Visorian/bomscan/commit/61732c176f853d2fdcdd7e4d31a246ee199c3da6)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** follow the build log at the bottom and keep errors concise ([1cc52ec](https://github.com/Visorian/bomscan/commit/1cc52ec5a8e7084e69dd085ec7a1505011aee797))
* **client:** isolate locked peer sets and preserve existing package entries ([9e4b48e](https://github.com/Visorian/bomscan/commit/9e4b48e33d26cdfe0212a1e69dce2ea6ca5f6d96)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** keep build coverage and save concurrent scans atomically ([299b663](https://github.com/Visorian/bomscan/commit/299b663f9c55cdd18064f003012654dd4530e6c5))
* **client:** keep dependency-only browser scans out of image inventory ([9412b0f](https://github.com/Visorian/bomscan/commit/9412b0f88f7aa44f6abefa90a18983682c0b7f31))
* **client:** keep Python pins readable with non-UTF-8 comments ([a612d18](https://github.com/Visorian/bomscan/commit/a612d18e1a2970767590c417712d46ebf3bc23c5))
* **client:** let isolated tabs start build workers and flag missing JSPI ([9d55eaa](https://github.com/Visorian/bomscan/commit/9d55eaac9d97fe0e2b62c25dc47ea688cd1c0eda))
* **client:** let users choose a pnpm package for a production scan ([d49d3c4](https://github.com/Visorian/bomscan/commit/d49d3c4fc5c198abf7c22114fcdfc9d0a9fc49d7)), closes [#42](https://github.com/Visorian/bomscan/issues/42)
* **client:** let WebKit set the user agent for Go module downloads ([dc5e66d](https://github.com/Visorian/bomscan/commit/dc5e66d0e017915155dd038f2b782536943ba43c))
* **client:** make package links visible between bundle passes ([9efea76](https://github.com/Visorian/bomscan/commit/9efea7627b81962d98a79f2f1c5b235b691fe235)), closes [#42](https://github.com/Visorian/bomscan/issues/42)
* **client:** match Go download errors by request origin ([f3ecc47](https://github.com/Visorian/bomscan/commit/f3ecc47b0302bb24d9ffa4ac189274a16c9218df))
* **client:** match Python and local Rust inventories to CLI package versions ([af830f2](https://github.com/Visorian/bomscan/commit/af830f2c256f9cff30c6924eaa15d59f5310c5b2))
* **client:** match standalone browser inventories to locked dependencies ([4afefc0](https://github.com/Visorian/bomscan/commit/4afefc0df640743d619aaad9843712581065987b))
* **client:** preserve gopkg.in major versions in Go scan metadata ([96bffb5](https://github.com/Visorian/bomscan/commit/96bffb50789a0c3874773100a44bdf7f8323f6c4))
* **client:** preserve JavaScript entry detection and follow verified lockfile links ([a8d3694](https://github.com/Visorian/bomscan/commit/a8d3694ad11e84dc313dd153f680b350d0f1aa25))
* **client:** preserve platform-specific package exports ([518e8b5](https://github.com/Visorian/bomscan/commit/518e8b5e2cb9bfa7ad9b569eb7600806a923f5de)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** reduce memory between browser scans and show scan progress ([c9a5f19](https://github.com/Visorian/bomscan/commit/c9a5f197928b7a58e7bcebb3be7d0e1adb6d1cd5))
* **client:** reduce memory use for direct Go scans on iOS ([194b9b8](https://github.com/Visorian/bomscan/commit/194b9b8d995316b2637e4d1e0913333162929b02))
* **client:** reject traces with unverified optional downloads ([8582f50](https://github.com/Visorian/bomscan/commit/8582f506aac7cba559a93e366b3a60eb52b0a5c7))
* **client:** release Next.js tracing and pnpm workers between scan stages ([89809ff](https://github.com/Visorian/bomscan/commit/89809ffc8f5e4da65a2a9390f669893afc53e926))
* **client:** release unused checkout metadata and clarify skipped counts ([b7e9477](https://github.com/Visorian/bomscan/commit/b7e9477ac149f82c8d203853ad62f1e00c931019))
* **client:** resolve generated library entries and pnpm file keys ([1f239cf](https://github.com/Visorian/bomscan/commit/1f239cf74dfda32c0ba9d5fc486823c5324fc592)), closes [#42](https://github.com/Visorian/bomscan/issues/42)
* **client:** resolve pnpm catalogs from locked workspace imports ([506102e](https://github.com/Visorian/bomscan/commit/506102e4e3b3c6d62c2b676f453e2aac1cbf05a2)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** respect workspace peer providers and quoted platform lists ([2813889](https://github.com/Visorian/bomscan/commit/281388923a4ea64b58ea6637f065d20504257555)), closes [#42](https://github.com/Visorian/bomscan/issues/42)
* **client:** restore Safari Go builds and follow the build log ([1d5c384](https://github.com/Visorian/bomscan/commit/1d5c3849f469fff9f61ff3481bda4934c1ec18f2))
* **client:** retain coverage warnings when runtime assembly fails ([a0b6487](https://github.com/Visorian/bomscan/commit/a0b64872ef6db1c018336be37e5025bf79d820bc))
* **client:** scan Go dependency graphs without compiling browser binaries ([906f551](https://github.com/Visorian/bomscan/commit/906f55162c8675b6e86c8a2fd2cf5c9ef6bf7f36)), closes [#33](https://github.com/Visorian/bomscan/issues/33)
* **client:** skip unrelated links for explicit source scans ([699992d](https://github.com/Visorian/bomscan/commit/699992d7f730cfec62d3883f07c46ca2bb9ea45f)), closes [#40](https://github.com/Visorian/bomscan/issues/40)
* **client:** stop duplicating immutable build downloads in cache storage ([9f82edb](https://github.com/Visorian/bomscan/commit/9f82edb4f03dbe9b83ddc073d7b1c32f63ae2d25))


### Performance Improvements

* **client:** parse Python and Cargo locks directly in the browser worker ([6285f3f](https://github.com/Visorian/bomscan/commit/6285f3f20b7affa574af7d8b05dbd5b4764f7e88))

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
