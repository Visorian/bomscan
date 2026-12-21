export const WORKSPACE = /^(?<dir>(?:apps|packages)\/[^/]+\/)package\.json$/u
const ENTRY_NAMES = [
  'src/index',
  'src/main',
  'source/index',
  'index',
  'main',
  'lib/index',
  'src/cli',
  'cli',
]
const EXTENSIONS = ['ts', 'tsx', 'js', 'jsx', 'mjs', 'mts', 'cjs', 'cts']
export const defaultEntries = ENTRY_NAMES.flatMap((name) =>
  EXTENSIONS.map((ext) => `${name}.${ext}`),
)
