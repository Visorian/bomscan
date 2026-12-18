// All five tarballs and SHA-512 digests are from Umami v3.5.0's pnpm-lock.yaml.
function tarball(pkg: string, version: string, sha512: string) {
  const basename = pkg.slice(pkg.lastIndexOf('/') + 1)
  const name = `${basename}-${version}.tgz`
  return { name, pkg, sha512, url: `https://registry.npmjs.org/${pkg}/-/${name}`, version }
}

const compiler = tarball(
  '@esbuild/linux-arm64',
  '0.28.2',
  'pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==',
)

const libraries = [
  tarball(
    'rrweb',
    '2.1.7',
    'UZzK43vVmbtBt5WyEVO/CO8q9hKi38LRZDQS5C+X+FYgpVLK4vhWyUzzi1K0iXzHFb3MOVaTak5TAsdK5K6V6Q==',
  ),
  tarball(
    '@modelcontextprotocol/core',
    '2.3.1',
    'laVmIhPGpWi7rG9q+0UigblRN0Hws/Yjlb6qLFtVqryXVLkc4h+yN8z731POD2LnAGQlFe7/tXhUm7Bi0YB91g==',
  ),
  tarball(
    '@modelcontextprotocol/server',
    '2.3.1',
    'e59MfWuSssj6DoQ96JCTqdW1AXT5/XtnTl0WWd6MU1Ka434fFUGGosCLJbGNySDhHGvxQWoRWK137FXYFkYNWw==',
  ),
  tarball(
    'zod',
    '4.6.7',
    'g8W2D2kU6a8untc053fX1uVBKzM7yqAxW/3zwk83+6RyF2+SKOuV+c0wBDhUwzV1PaGapmZH+rmcUzPf+3CGwg==',
  ),
]

export const umamiTools = [compiler, ...libraries]

// Use the Bun store layout recognized by Bomscan. esbuild follows the symlinks
// and records the real, versioned paths in the bundles' source maps.
const install = libraries.map(({ name, pkg, version }) => {
  const path = `/tmp/node_modules/.bun/${pkg.replace('/', '+')}@${version}/node_modules/${pkg}`
  return `mkdir -p ${path}
tar -xzf /inputs/${name} -C ${path} --strip-components=1
ln -s ${path} /tmp/node_modules/${pkg}`
})

/** Build the browser scripts and workspace bundles. The other app modules are
 * transpiled individually and still need Next.js to run as an application. */
export const umamiScript = String.raw`
mkdir -p /tmp/node_modules/@modelcontextprotocol /tmp/output
tar -xzf /inputs/${compiler.name} -C /tmp package/bin/esbuild
export PATH="/tmp/package/bin:$PATH"
${install.join('\n')}

echo "Compiling Umami with esbuild $(esbuild --version)"
# Apply the default host and endpoint from Umami's Rollup configs.
sed -i 's|__COLLECT_API_HOST__||g;s|__COLLECT_API_ENDPOINT__|/api/send|g' src/tracker/index.ts src/recorder/index.js
esbuild script=src/tracker/index.ts recorder=src/recorder/index.js \
  --bundle --target=es2022 --minify --sourcemap --outdir=/tmp/output/public
esbuild api-client/index=packages/api-client/src/index.ts \
  mcp/index=packages/mcp/src/index.ts mcp/cli=packages/mcp/src/cli.ts \
  --alias:@umami/api-client=./packages/api-client/src/index.ts \
  --bundle --target=es2022 --platform=node --format=esm --sourcemap --outdir=/tmp/output/packages
echo '{"type":"module"}' > /tmp/output/packages/package.json

echo 'Compiling application modules'
find . -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.js' \) ! -name '*.d.ts' -print0 | \
  xargs -0 -s 120000 esbuild --target=es2022 --format=esm --outbase=. --outdir=/tmp/output/modules --log-level=warning
echo "Compiled $(find /tmp/output/modules -name '*.js' | wc -l) JavaScript modules"
`
