import { expect, it } from 'vitest'

import type { Recording } from '../server/github-replay.ts'
import { anonymizeAppRecordings, RECORDED_APP, RECORDED_INSTALLATIONS } from './recorded-app.ts'

it('replaces App and installation metadata consistently across both recording shapes', () => {
  const appRecordings: Recording[] = [
    {
      request: { body: null, identity: 'app', method: 'GET', url: 'https://api.github.com/app' },
      response: {
        body: {
          client_id: 'Iv23liREALCLIENTID01',
          html_url: 'https://github.com/apps/personal-app',
          id: 9_876_543,
          name: 'personal-app',
          owner: { id: 55_555, login: 'real-owner', type: 'User' },
          permissions: { actions: 'write', contents: 'write', metadata: 'read', secrets: 'read' },
          slug: 'personal-app',
        },
        link: null,
        location: null,
        status: 200,
      },
    },
    {
      request: {
        body: null,
        identity: 'app',
        method: 'GET',
        url: 'https://api.github.com/app/installations?per_page=100',
      },
      response: {
        body: [
          {
            account: { id: 64_328_473, login: 'Visorian', type: 'Organization' },
            app_id: 9_876_543,
            html_url: 'https://github.com/organizations/Visorian/settings/installations/888001',
            id: 888_001,
            permissions: {
              actions: 'write',
              contents: 'write',
              metadata: 'read',
              workflows: 'write',
            },
            repository_selection: 'selected',
            suspended_at: null,
          },
          {
            account: { id: 15_030_951, login: 'itpropro', type: 'User' },
            app_id: 9_876_543,
            html_url: 'https://github.com/settings/installations/888002',
            id: 888_002,
            permissions: { actions: 'write', contents: 'write', metadata: 'read' },
            repository_selection: 'selected',
            suspended_at: null,
          },
        ],
        link: null,
        location: null,
        status: 200,
      },
    },
    {
      request: {
        body: { permissions: { actions: 'read', contents: 'read', metadata: 'read' } },
        identity: 'app',
        method: 'POST',
        url: 'https://api.github.com/app/installations/888001/access_tokens',
      },
      response: {
        body: {
          expires_at: '2026-11-17T10:22:38Z',
          permissions: { actions: 'read', contents: 'read', metadata: 'read' },
          repository_selection: 'selected',
          token: 'recorded-installation-token-visorian',
        },
        link: null,
        location: null,
        status: 201,
      },
    },
  ]

  const first = anonymizeAppRecordings(appRecordings)
  const serialized = JSON.stringify(first.recordings)
  for (const original of ['9876543', 'Iv23liREALCLIENTID01', 'personal-app', '888001', '888002']) {
    expect(first.replaced).toContain(original)
    expect(serialized).not.toContain(original)
  }
  expect(first.recordings[0]?.response.body).toStrictEqual({
    client_id: RECORDED_APP.clientId,
    html_url: RECORDED_APP.htmlUrl,
    id: RECORDED_APP.id,
    name: RECORDED_APP.name,
    owner: RECORDED_APP.owner,
    permissions: RECORDED_APP.permissions,
    slug: RECORDED_APP.slug,
  })
  expect(first.recordings[1]?.response.body).toStrictEqual([
    {
      account: { id: 64_328_473, login: 'Visorian', type: 'Organization' },
      app_id: RECORDED_APP.id,
      html_url: `https://github.com/organizations/Visorian/settings/installations/${RECORDED_INSTALLATIONS['visorian']}`,
      id: RECORDED_INSTALLATIONS['visorian'],
      permissions: RECORDED_APP.permissions,
      repository_selection: 'selected',
      suspended_at: null,
    },
    {
      account: { id: 15_030_951, login: 'itpropro', type: 'User' },
      app_id: RECORDED_APP.id,
      html_url: `https://github.com/settings/installations/${RECORDED_INSTALLATIONS['itpropro']}`,
      id: RECORDED_INSTALLATIONS['itpropro'],
      permissions: RECORDED_APP.permissions,
      repository_selection: 'selected',
      suspended_at: null,
    },
  ])
  expect(first.recordings[2]?.request.url).toBe(
    `https://api.github.com/app/installations/${RECORDED_INSTALLATIONS['visorian']}/access_tokens`,
  )

  // image-app-pages omits html_url on installations; anonymization keeps that shape and reuses the same ID.
  const pagesRecordings: Recording[] = [
    {
      request: {
        body: null,
        identity: 'app',
        method: 'GET',
        url: 'https://api.github.com/app/installations?per_page=100',
      },
      response: {
        body: [
          {
            account: { id: 64_328_473, login: 'Visorian', type: 'Organization' },
            app_id: 9_876_543,
            id: 888_001,
            permissions: { actions: 'write', contents: 'write', metadata: 'read' },
            repository_selection: 'selected',
            suspended_at: null,
          },
        ],
        link: null,
        location: null,
        status: 200,
      },
    },
    {
      request: {
        body: { permissions: { actions: 'read', contents: 'read', metadata: 'read' } },
        identity: 'app',
        method: 'POST',
        url: 'https://api.github.com/app/installations/888001/access_tokens',
      },
      response: {
        body: {
          expires_at: '2026-11-17T14:39:38Z',
          permissions: { actions: 'read', contents: 'read', metadata: 'read' },
          repository_selection: 'selected',
          token: 'recorded-installation-token-visorian',
        },
        link: null,
        location: null,
        status: 201,
      },
    },
  ]
  const second = anonymizeAppRecordings(pagesRecordings)
  expect(second.recordings[0]?.response.body).toStrictEqual([
    {
      account: { id: 64_328_473, login: 'Visorian', type: 'Organization' },
      app_id: RECORDED_APP.id,
      id: RECORDED_INSTALLATIONS['visorian'],
      permissions: RECORDED_APP.permissions,
      repository_selection: 'selected',
      suspended_at: null,
    },
  ])
  expect(second.recordings[1]?.request.url).toBe(
    `https://api.github.com/app/installations/${RECORDED_INSTALLATIONS['visorian']}/access_tokens`,
  )
})

it('refuses a token-minting request for an unmapped installation ID', () => {
  const unmapped: Recording[] = [
    {
      request: {
        body: { permissions: { actions: 'read', contents: 'read', metadata: 'read' } },
        identity: 'app',
        method: 'POST',
        url: 'https://api.github.com/app/installations/999999/access_tokens',
      },
      response: { body: {}, link: null, location: null, status: 201 },
    },
  ]
  expect(() => anonymizeAppRecordings(unmapped)).toThrow('unknown installation 999999')
})
