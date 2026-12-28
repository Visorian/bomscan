import { afterEach, expect, it, vi } from 'vitest'
import { createSSRApp, shallowRef } from 'vue'
import type { Component } from 'vue'
import { renderToString } from 'vue/server-renderer'

import type { FeedRepository, RepositoryBuild } from '../../../shared/findings-model.ts'
import type { Settings } from '../../../shared/settings-model.ts'
import { rememberBuilds } from '../../utils/build-scans.ts'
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
const selectedFull = /<option value="run"[^>]* selected>Full build/u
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
  return await htmlOf(BuildCoverage, { build, images: saved(build).images })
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

it('names a saved build by its options instead of its key', () => {
  expect(repositoryLabel(key)).toBe('nitrojs/nitro-1a2b3c4d (build)')
  rememberBuilds([saved({ request: { ...request, ref: sha, scripts: 'run' }, sha })])
  expect(repositoryLabel(key)).toBe('nitrojs/nitro (Full build, f247103)')
  expect(repositoryDisplayName(key)).toBe('nitrojs/nitro')
  rememberBuilds([saved({ request: { ...request, scripts: 'auto' }, sha, workspace: 'docs' })])
  expect(repositoryLabel(key)).toBe('nitrojs/nitro/docs (Fast scan)')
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
  // Suggesting the mode that was already chosen would not help.
  const full = { ...build, request: { ...request, scripts: 'run' } } as const
  const html = await coverage(full)
  expect(html).toContain('The build script did not run.')
  expect(html).not.toContain('Choose Full build')
})

it('starts with a full build and offers the other modes beside the repository', async () => {
  // engine.ts reads these once when it loads.
  vi.stubGlobal('location', new URL('https://example.org/demo.html?build'))
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('Worker', EventTarget)
  vi.stubGlobal('WebAssembly', { instantiate() {}, promising() {}, Suspending() {} })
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
  const html = await renderToString(app)
  expect(html).toContain('aria-label="Build type"')
  expect(html).toMatch(selectedFull)
  expect(html).toContain('Fast scan')
  expect(html).toContain('No scripts')
  expect(html).toContain('build script when supported')
})
