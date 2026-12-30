// Not named oxlint.config.ts, so the root lint, which leaves browser/ out, does not load it as a nested config.
import { defineOxlintConfig } from '@visorian/code-standards/oxlint'

import { configureTsrs } from '../scripts/tsrs.ts'

configureTsrs()

export default defineOxlintConfig({
  nuxt: false,
  scripts: ['**/*.config.ts', 'scripts/**'],
  tests: ['test/**'],
  vue: false,
})
