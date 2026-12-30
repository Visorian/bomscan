import { defineKnipConfig } from '@visorian/code-standards/knip'

export default defineKnipConfig({
  workspaces: {
    '.': {
      entry: [
        // actions/image-sbom/report.sh executes this with Node's type stripping.
        'actions/image-sbom/report/main.ts',
        // Manual fixture recording scripts documented in docs/development.md.
        'scripts/record-*.ts',
        // Executed by scripts/release.sh during releases.
        'scripts/release.ts',
        // Run in a project of its own by scripts/matching-package.test.ts.
        'scripts/fixtures/matching-consumer.ts',
        // Bundled by the local parity runner and executed in Chromium.
        'validation/parity/client.ts',
      ],
      // System and toolchain binaries invoked by engine builds, kernel locking, namespaces, and jq parity tests.
      ignoreBinaries: ['flock', 'go', 'jq', 'unshare'],
    },
    'packages/matching': {
      // The entry's exports are the public API.
      includeEntryExports: false,
    },
    browser: {
      // Loaded by `oxlint -c lint.config.ts` from browser/package.json.
      oxlint: { config: ['lint.config.ts'] },
      entry: [
        // Bundled into browser/dist by browser/scripts/build.ts.
        'loader/{archive,landing}.ts',
        // The dashboard loads its build worker by URL.
        'pilot/run.ts',
      ],
    },
    'engine-vm': {
      // System flock(1) binary used to hold setup.lock across disk preparation and the VM process.
      ignoreBinaries: ['flock'],
    },
  },
})
