import { readFile } from 'node:fs/promises'

import { expect, it } from 'vitest'

import { parse } from '../shared/json.ts'
import { parseRecordings, replayGitHub } from './github-replay.ts'
import { GitHub } from './github.ts'
import { buildPosition } from './scanned-build.ts'

/*
 * TheAlgorithms/Python's `ty` workflow on `master`, read by scripts/record-image-artifacts.ts: its
 * four newest successful runs are pull requests of forks whose branch is also named `master`, and
 * run 43089112798 behind them is the repository's own build of 30507bb.
 */
const token = 'replayed-personal-access-token'
const repository = 'TheAlgorithms/Python'

it('skips fork pull requests from a branch of the same name for the newer build', async () => {
  const text = await readFile(
    new URL('fixtures/github/scanned-build-fork.json', import.meta.url),
    'utf8',
  )
  const github = new GitHub(
    { auth: 'token', personalAccessToken: token },
    replayGitHub(parseRecordings(parse(text)), token),
  )
  try {
    const older = await buildPosition(github, repository, 'master', {
      runId: 41_511_315_406,
      runUrl: null,
      sha: '574d100b7181956e9c8384552fd078165e4cc326',
    })
    expect(older).toMatchObject({
      behind: 1,
      newer: {
        runUrl: 'https://github.com/TheAlgorithms/Python/actions/runs/43089112798',
        sha: '30507bbe41397065728167fb09aa820f9fce8dc7',
      },
    })
    const newest = await buildPosition(github, repository, 'master', {
      runId: 43_089_112_798,
      runUrl: null,
      sha: '30507bbe41397065728167fb09aa820f9fce8dc7',
    })
    expect(newest).toMatchObject({ behind: 0, newer: 'none' })
  } finally {
    github.close()
  }
})
