import { defineCommitlintConfig } from '@visorian/code-standards/commitlint'

export default defineCommitlintConfig({
  scopes: ['client', 'server', 'engine', 'action', 'deps', 'ci', 'docs', 'config'],
})
