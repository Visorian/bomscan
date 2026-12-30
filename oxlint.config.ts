import { defineOxlintConfig } from '@visorian/code-standards/oxlint'

import { configureTsrs } from './scripts/tsrs.ts'

configureTsrs()

// The regexes match any relative specifier of a root directory, such as `../../server/x.ts`.
export default defineOxlintConfig({
  // The browser build lints itself with its own install (`bun run --cwd browser check`).
  ignore: ['browser/**'],
  nuxt: false,
  overrides: [
    {
      files: ['src/**'],
      rules: {
        'eslint/no-restricted-imports': [
          'error',
          {
            patterns: [
              {
                allowTypeImports: true,
                message:
                  'The client imports server/ only for types; shared runtime code is in shared/.',
                regex: String.raw`^(?:\.\./)+server/`,
              },
            ],
          },
        ],
      },
    },
    {
      files: ['shared/**'],
      rules: {
        'eslint/no-restricted-globals': [
          'error',
          'process',
          'Buffer',
          'global',
          '__dirname',
          '__filename',
        ],
        'eslint/no-restricted-imports': [
          'error',
          {
            patterns: [
              {
                message: 'shared/ runs in the browser too, so it imports no runtime of its own.',
                regex: String.raw`^(?:node:|bun(?::|$)|@tursodatabase/|vite(?:/|$))`,
              },
              {
                allowTypeImports: true,
                message: 'shared/ imports server/ and src/ only for types.',
                regex: String.raw`^(?:\.\./)+(?:server|src)/`,
              },
            ],
          },
        ],
      },
    },
    {
      // tsconfig.build.json also compiles the package without types for Node.js, Bun or the DOM.
      excludeFiles: ['packages/matching/**/*.test.ts'],
      files: ['packages/matching/**'],
      rules: {
        'eslint/no-restricted-imports': [
          'error',
          {
            patterns: [
              {
                message:
                  'The matching package has no dependencies and imports only its own modules.',
                regex: String.raw`^(?:[^.]|\.[^/])`,
              },
            ],
          },
        ],
      },
    },
    {
      // Tests may check the client's functions against the server's output.
      excludeFiles: ['server/**/*.test.ts'],
      files: ['server/**'],
      rules: {
        'eslint/no-restricted-imports': [
          'error',
          {
            patterns: [
              {
                message: 'The server does not import src/.',
                regex: String.raw`^(?:\.\./)+src/`,
              },
            ],
          },
        ],
      },
    },
  ],
  tests: ['**/*.test.ts'],
})
