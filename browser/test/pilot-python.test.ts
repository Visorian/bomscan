import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { pythonPackages } from '../pilot/python.ts'

const registry = 'https://pypi.org/simple'
const source = { registry }
const privateURL = 'https://user:secret@example.invalid/simple'
const tooMany = /10,000 packages/u

test('bounds requirements by distinct package versions during extraction', () => {
  const repeated = 'My_App==1\nmy-app==1\n'.repeat(10001)
  assert.equal(pythonPackages('requirements.txt', repeated).packages.length, 1)
  const many = Array.from({ length: 10001 }, (_, i) => `pkg==${String(i)}`).join('\n')
  assert.throws(() => pythonPackages('requirements.txt', many), tooMany)
})

test('uv follows the selected runtime fork through cycles and flags missing or private dependencies', () => {
  const result = pythonPackages(
    'uv.lock',
    {
      package: [
        {
          name: 'my-app',
          source: { virtual: '.' },
          dependencies: [
            { name: 'Web.App', version: '1', source },
            { name: 'absent' },
            { name: 'private' },
          ],
          'dev-dependencies': { dev: [{ name: 'pytest' }] },
          'optional-dependencies': { gui: [{ name: 'ui' }] },
        },
        {
          name: 'web_app',
          version: '1',
          source,
          dependencies: [{ name: 'client', marker: "sys_platform == 'win32'" }],
        },
        { name: 'web_app', version: '2', source },
        { name: 'web_app', version: '1', source: { registry: privateURL } },
        { name: 'client', version: '2.0rc1', source, dependencies: [{ name: 'my-app' }] },
        { name: 'private', version: '3', source: { registry: privateURL } },
        { name: 'pytest', version: '1', source },
        { name: 'ui', version: '1', source },
      ],
    },
    { project: { name: 'My_App' } },
  )
  assert.deepEqual(result.packages, [
    { name: 'web-app', version: '1' },
    { name: 'client', version: '2.0rc1' },
  ])
  assert.equal(result.skipped, 2)
  assert.ok(result.coverage.includes('markers'))
  assert.ok(result.coverage.includes('missing'))
  assert.ok(!JSON.stringify(result).includes('secret'))
})

test('uv virtual workspace starts from declared members, never the entire lock', () => {
  const packages = [
    { name: 'api', source: { editable: 'api' }, dependencies: [{ name: 'client' }] },
    { name: 'client', source, version: '1' },
    { name: 'tool', source, version: '3' },
  ]
  assert.deepEqual(
    pythonPackages('uv.lock', { manifest: { members: ['api'] }, package: packages }).packages,
    [{ name: 'client', version: '1' }],
  )
  assert.throws(() => pythonPackages('uv.lock', { package: packages }), {
    message: 'Could not find the local project or workspace members in uv.lock.',
  })
})

test('uv skips ambiguous references and traverses local packages without assigning them PyPI identities', () => {
  const result = pythonPackages('uv.lock', {
    version: 1,
    package: [
      { name: 'app', source: { editable: '.' }, dependencies: [{ name: 'internal' }] },
      {
        name: 'internal',
        source: { editable: 'src/lib' },
        dependencies: [{ name: 'fork' }, { name: 'known' }],
      },
      { name: 'fork', version: '1', source },
      { name: 'fork', version: '2', source },
      { name: 'known', version: '1', source },
    ],
  })
  assert.deepEqual(result.packages, [{ name: 'known', version: '1' }])
  assert.equal(result.skipped, 1)
  assert.ok(result.coverage.includes('ambiguous'))
})

test('Poetry keeps locked non-optional main packages and skips direct sources', () => {
  const result = pythonPackages('poetry.lock', {
    package: [
      { name: 'A..B', version: '1!2.3.post4', groups: ['dev', 'main'] },
      { name: 'C', version: '1.0', category: 'main' },
      { name: 'tool', version: '1', groups: ['dev'] },
      { name: 'other', version: '2', category: 'dev' },
      { name: 'extra', version: '3', groups: ['main'], optional: true },
      { name: 'custom', version: '4', groups: ['main'], source: { type: 'git', url: privateURL } },
    ],
  })
  assert.deepEqual(result.packages, [
    { name: 'a-b', version: '1!2.3.post4' },
    { name: 'c', version: '1.0' },
  ])
  assert.equal(result.skipped, 1)
})

test('Pipenv uses the default group and verifies a named index against its source URL', () => {
  const result = pythonPackages('Pipfile.lock', {
    _meta: {
      sources: [
        { name: 'primary', url: registry },
        { name: 'pypi', url: privateURL },
      ],
    },
    default: {
      Requests: { version: '==2.0.0' },
      hidden: { version: '==1', index: 'pypi' },
      local: { version: '==2', path: './app' },
      unpinned: { version: '>=1' },
    },
    develop: { dev: { version: '==2' } },
  })
  assert.deepEqual(result.packages, [{ name: 'requests', version: '2.0.0' }])
  assert.equal(result.skipped, 3)
})

test('requirements accept exact pins with extras, markers, comments and continued hashes', () => {
  const result = pythonPackages(
    'requirements.txt',
    [
      '# generated',
      '--index-url https://pypi.org/simple/',
      'My_LIB[socks] == 1.0rc2 \\',
      '  --hash=sha256:0123 \\',
      '  --hash=sha256:abcd # from lock',
      'client==1.0.dev1+local.2 ; python_version < "3.10"',
      '-r other.txt',
      `pkg @ ${privateURL}`,
      'bad==1.2.*',
      'approx~=2.0',
      'range==2,!=2.0.1',
      'other===release',
      'fake==1.0/not-a-version',
    ].join('\r\n'),
  )
  assert.deepEqual(result.packages, [
    { name: 'my-lib', version: '1.0rc2' },
    { name: 'client', version: '1.0.dev1+local.2' },
  ])
  assert.equal(result.skipped, 7)
  assert.throws(
    () => pythonPackages('requirements.txt', `ok==1\n--extra-index-url ${privateURL}`),
    {
      message: 'Cannot verify PyPI origins with custom package sources in requirements.txt.',
    },
  )
})
