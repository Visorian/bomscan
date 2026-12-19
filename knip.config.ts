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
      ],
      // System and toolchain binaries invoked by engine builds, kernel locking, namespaces, and jq parity tests.
      ignoreBinaries: ['flock', 'go', 'jq', 'unshare'],
    },
    browser: {
      // Loaded by `oxlint -c lint.config.ts` from browser/package.json.
      oxlint: { config: ['lint.config.ts'] },
      entry: [
        // Bundled into browser/dist by browser/scripts/build.ts.
        'loader/{archive,landing,main}.ts',
        'sw/sw.ts',
        // The pilot loads its page script and both workers by URL.
        'pilot/{go-worker,main,run}.ts',
      ],
    },
    'engine-vm': {
      // System flock(1) binary used to hold setup.lock across disk preparation and the VM process.
      ignoreBinaries: ['flock'],
    },
  },
})
