import { expect, it, vi } from 'vitest'

import { parseFindingsFeed } from '../../shared/findings-model.ts'
import { parseImportedTargetsResponse, useImports } from './use-imports.ts'

const INVALID_IMPORTED_RESPONSE = /invalid imported targets response|Expected/u
const INVALID_CONTRACT = /Invalid artifact contract/u

it('cancels a local import before any target or its findings are replaced', async () => {
  const request = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({}))
  try {
    const { busy, cancel, error, submitImport } = useImports()
    const pending = submitImport({
      target: 'existing',
      uploads: [new File(['{"bomFormat":"CycloneDX","components":[]}'], 'controller.cdx.json')],
      files: [],
      images: [],
      publicKeys: [],
      sbomReferences: [],
      scanMissing: false,
    })
    cancel()
    await expect(pending).resolves.toBe(false)
    expect(request).not.toHaveBeenCalled()
    expect(error.value).toBe('')
    expect(busy.value).toBe(false)
  } finally {
    request.mockRestore()
  }
})

it('keeps invalid files local and imports selected SBOMs together without overriding bundle services', async () => {
  const request = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ targets: [] }))
  try {
    const { error, submitImport } = useImports()
    const target = {
      files: [],
      images: [],
      publicKeys: [],
      sbomReferences: [],
      scanMissing: false,
      target: 'platform',
    }
    const sbom = { bomFormat: 'CycloneDX', components: [] }
    const api = new File([JSON.stringify(sbom)], 'api.cdx.json')
    const bundle = { schema: 'bomscan.sboms/v1', images: [{ service: 'web' }] }
    const broken = new File(['{'], 'broken.json')
    await expect(submitImport({ ...target, uploads: [api, broken] })).resolves.toBe(false)
    expect(error.value).toContain('broken.json')
    expect(request).not.toHaveBeenCalled()

    const worker = new File([JSON.stringify(sbom)], 'worker.json')
    const web = new File([JSON.stringify(bundle)], 'bomscan-sboms.json')
    await expect(submitImport({ ...target, uploads: [api, worker, web] })).resolves.toBe(true)
    const body = new Response(request.mock.calls[0]?.[1]?.body)
    await expect(body.json()).resolves.toStrictEqual({
      items: [
        { document: sbom, service: 'api' },
        { document: sbom, service: 'worker' },
        { document: bundle },
      ],
      scanMissing: false,
      target: 'platform',
    })
  } finally {
    request.mockRestore()
  }
})

it('parses valid /api/imports payloads and rejects malformed entries', () => {
  const parsed = parseImportedTargetsResponse({
    targets: [
      {
        components: 3,
        findings: 1,
        images: [
          {
            components: 3,
            digest: null,
            packages: 2,
            reference: '/tmp/api.cdx.json',
            service: 'api',
            source: 'file',
          },
        ],
        importedAt: 1_700_000_000_000,
        kind: 'local',
        matchError: null,
        matchedAt: 1_700_000_001_000,
        metadata: { sources: ['file'], verified: false },
        name: 'my-platform',
        packages: 2,
        storageKey: 'import:my-platform',
      },
    ],
  })
  expect(parsed).toHaveLength(1)
  expect(parsed[0]?.name).toBe('my-platform')
  expect(parsed[0]?.images[0]?.source).toBe('file')

  expect(() =>
    parseImportedTargetsResponse({
      targets: [{ kind: 'bogus', name: 'x' }],
    }),
  ).toThrow(INVALID_IMPORTED_RESPONSE)
})

it('parses /api/findings feeds with the imported contract and rejects unknown contracts', () => {
  const feed = parseFindingsFeed({
    selection: { owners: [], repositories: [] },
    findings: [],
    repositories: [
      {
        artifactId: null,
        contract: 'imported',
        importKind: 'local',
        ignores: [],
        imageError: null,
        imageState: 'read',
        images: [
          {
            components: 1,
            computed: false,
            source: 'file',
            reference: '/tmp/api.cdx.json',
            service: 'api',
            coverage: null,
            unmatched: 0,
          },
        ],
        lockfiles: {
          checkedAt: null,
          collected: false,
          complete: false,
          lockfiles: [],
          problem: null,
          treeProblem: null,
        },
        matchError: null,
        matchedAt: 1_700_000_000_000,
        position: null,
        repository: 'import:my-platform',
        scannedAt: 1_700_000_000_000,
        unresolved: 0,
      },
    ],
  })
  expect(feed.repositories[0]?.contract).toBe('imported')
  expect(() =>
    parseFindingsFeed({
      selection: { owners: [], repositories: [] },
      findings: [],
      repositories: [
        {
          contract: 'unknown-contract',
          ignores: [],
          imageError: null,
          imageState: 'read',
          images: [],
          lockfiles: {
            checkedAt: null,
            collected: false,
            complete: false,
            lockfiles: [],
            problem: null,
            treeProblem: null,
          },
          matchError: null,
          matchedAt: null,
          position: null,
          repository: 'import:bad',
          scannedAt: null,
          unresolved: 0,
        },
      ],
    }),
  ).toThrow(INVALID_CONTRACT)
})
