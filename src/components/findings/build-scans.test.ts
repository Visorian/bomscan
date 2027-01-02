import { afterEach, expect, it, vi } from 'vitest'
import { createSSRApp, shallowRef } from 'vue'
import type { Component } from 'vue'
import { renderToString } from 'vue/server-renderer'

import type { FeedRepository, RepositoryBuild } from '../../../shared/findings-model.ts'
import type { Settings } from '../../../shared/settings-model.ts'
import { buildLabel, rememberBuilds, skippedScript } from '../../utils/build-scans.ts'
import { findingCounts } from '../../utils/findings-filters.ts'
import BuildCoverage from './BuildCoverage.vue'
import { repositoryDisplayName, repositoryLabel } from './finding-row.ts'
import RepositoryList from './RepositoryList.vue'

const sha = 'f247103'.padEnd(40, '0')
const request = {
  directory: '',
  entry: '',
  pythonVersion: '3.14',
  ref: '',
  repository: 'nitrojs/nitro',
}
const separate =
  /Build output.*31 components.*Scope of generated\..*External dependencies.*6 components/su
const declared = /Declared dependencies.*uv\.lock/su
const selectedFull = /<option value="run"[^>]* selected>Full build/u
const selectedFast = /<option value="auto"[^>]* selected>Fast scan/u
const describedHint =
  /aria-describedby="(?<id>[^"]+-scripts)".*<p id="\k<id>"[^>]*>\s*May skip the build script/su
const key = 'build:nitrojs/nitro-1a2b3c4d'

function saved(build: RepositoryBuild): FeedRepository {
  return {
    artifactId: null,
    build,
    contract: 'imported',
    ignores: [],
    imageError: null,
    imageState: 'read',
    images: (['generated', 'dependencies'] as const).map((artifact, index) => ({
      artifact,
      components: index === 0 ? 31 : 6,
      computed: false,
      coverage: null,
      reference: `${sha} · Scope of ${artifact}.`,
      service: `${artifact}.tar`,
      source: 'Direct browser build',
      unmatched: 0,
    })),
    importKind: 'local',
    lockfiles: {
      checkedAt: null,
      collected: false,
      complete: false,
      lockfiles: [],
      problem: null,
      treeProblem: null,
    },
    matchError: null,
    matchedAt: 1,
    position: null,
    repository: key,
    scannedAt: 1,
    unresolved: 0,
  }
}

async function htmlOf(component: Component, props: Record<string, unknown>): Promise<string> {
  return await renderToString(createSSRApp(component, props))
}

async function coverage(build: RepositoryBuild): Promise<string> {
  return await htmlOf(BuildCoverage, { build, images: saved(build).images, lockfiles: ['uv.lock'] })
}

async function list(build: RepositoryBuild): Promise<string> {
  const repositories = [saved(build)]
  return await htmlOf(RepositoryList, {
    counts: findingCounts([], repositories),
    owners: [],
    picked: null,
    refreshTarget: null,
    refreshing: false,
    repositories,
  })
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
  rememberBuilds([])
})

it('names a saved build by its outcome and options instead of its key', () => {
  expect(repositoryLabel(key)).toBe('nitrojs/nitro-1a2b3c4d (build)')
  const full = { request: { ...request, ref: sha, scripts: 'run' }, sha } as const
  rememberBuilds([saved({ ...full, script: 'ran' })])
  expect(repositoryLabel(key)).toBe('nitrojs/nitro (Full build, f247103)')
  expect(repositoryDisplayName(key)).toBe('nitrojs/nitro')
  // An earlier version did not save whether the script ran.
  rememberBuilds([saved(full)])
  expect(repositoryLabel(key)).toBe('nitrojs/nitro (Full build, f247103)')
  rememberBuilds([saved({ ...full, script: 'none' })])
  expect(repositoryLabel(key)).toBe('nitrojs/nitro (Source scan, f247103)')
})

it('tells apart builds that did the same work for different build types', () => {
  const labels = (['run', 'auto', 'skip'] as const).flatMap((scripts) =>
    [undefined, 'docs'].map((workspace) => {
      const build = { request: { ...request, scripts }, script: 'none', sha } as const
      return buildLabel(workspace === undefined ? build : { ...build, workspace })
    }),
  )
  expect(labels.slice(0, 5)).toStrictEqual([
    'nitrojs/nitro (Source scan)',
    'nitrojs/nitro/docs (Package scan)',
    'nitrojs/nitro (Fast scan)',
    'nitrojs/nitro/docs (Fast package scan)',
    'nitrojs/nitro (No scripts)',
  ])
})

it('shows build output apart from external dependencies', async () => {
  const html = await coverage({ request: { ...request, scripts: 'run' }, script: 'ran', sha })
  expect(html).toContain('Full build')
  expect(html).toMatch(separate)
  expect(html).not.toContain('did not run')
})

it('warns when the build script was skipped, also in the repository list', async () => {
  const build = { request: { ...request, scripts: 'auto' }, script: 'skipped', sha } as const
  await expect(coverage(build)).resolves.toContain('Choose Full build to include them.')
  await expect(list(build)).resolves.toContain('Fast scan · f247103 · build script skipped')
})

it('recommends a full build only if it can run the script', () => {
  const fast = { request: { ...request, scripts: 'auto' }, sha } as const
  const unsupported = skippedScript({ ...fast, script: 'unsupported' })
  expect(unsupported).toContain('cannot run this project')
  expect(unsupported).not.toContain('Full build')
  const packaged = skippedScript({ ...fast, script: 'skipped', workspace: 'docs' })
  expect(packaged).toContain('only its locked dependencies')
  expect(packaged).not.toContain('Full build')
  expect(skippedScript({ ...fast, script: 'none' })).toBeNull()
})

it('lists the lockfile that a dependency scan read', async () => {
  const build = { request: { ...request, scripts: 'run' }, script: 'none', sha } as const
  const html = await coverage(build)
  expect(html).toContain('Source scan')
  expect(html).toMatch(declared)
})

async function buildInput(jspi: boolean): Promise<string> {
  // engine.ts reads these once when it loads.
  vi.stubGlobal('location', new URL('https://example.org/demo.html?build'))
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('Worker', EventTarget)
  vi.stubGlobal('WebAssembly', {
    instantiate() {},
    ...(jspi && { promising() {}, Suspending() {} }),
  })
  vi.stubEnv('MODE', 'pages')
  vi.resetModules()
  const { settingsSession } = await import('../../composables/use-settings.ts')
  const { default: component } = await import('./RepositoryInput.vue')
  const app = createSSRApp(component, {
    build: { running: { value: false } },
    busy: false,
    connected: false,
  })
  app.provide<unknown>(settingsSession, {
    busy: shallowRef<string | null>(null),
    errors: { public: '' },
    settings: shallowRef<Settings | null>(null),
  })
  return await renderToString(app)
}

it('starts with a full build and offers the other modes beside the repository', async () => {
  const html = await buildInput(true)
  expect(html).toContain('aria-label="Build type"')
  expect(html).toMatch(selectedFull)
  expect(html).toContain('Fast scan')
  expect(html).toContain('No scripts')
  expect(html).toContain('build script when supported')
})

const withoutGuest = /bundle JavaScript source, but not run build\s+scripts/u
it('explains the fast scan where the browser cannot run build scripts', async () => {
  const html = await buildInput(false)
  expect(html).toMatch(selectedFast)
  expect(html).toMatch(withoutGuest)
  expect(html).toMatch(describedHint)
})
