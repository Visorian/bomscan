import { defineOxlintConfig } from '@visorian/code-standards/oxlint'

// The regexes match any relative specifier with the directory in it, such as `../../server/x.ts`.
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
                regex: String.raw`^\.\.?/(?:.+/)?server/`,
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
                regex: String.raw`^\.\.?/(?:.+/)?(?:server|src)/`,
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
                regex: String.raw`^\.\.?/(?:.+/)?src/`,
              },
            ],
          },
        ],
      },
    },
  ],
  tests: ['**/*.test.ts'],
})
