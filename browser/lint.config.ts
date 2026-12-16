// Not named oxlint.config.ts, so the root lint, which leaves browser/ out, does not load it as a nested config.
import { defineOxlintConfig } from '@visorian/code-standards/oxlint'

export default defineOxlintConfig({
  nuxt: false,
  // The proxy's command line exits with a status, as scripts do.
  scripts: ['**/*.config.ts', 'scripts/**', 'proxy/main.ts'],
  tests: ['test/**'],
  vue: false,
})
