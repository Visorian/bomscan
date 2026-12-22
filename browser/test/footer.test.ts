import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { withFooter } from '../scripts/footer.ts'

const sha = '9548d5b1771769a81a36391083f13ebeebec0cb7'
const page = '<html><head></head><body></body></html>'

test.each<[string, string]>([
  [`v0.7.0-0-g${sha}`, 'v0.7.0'],
  [`v0.7.0-11-g${sha}`, 'v0.7.0-11-g9548d5b'],
  [sha, '9548d5b'],
])('Pages links %s to the full build commit', (revision, label) => {
  const html = withFooter(page, revision)
  assert.ok(html.includes(`href="https://github.com/Visorian/bomscan/commit/${sha}"`))
  assert.ok(html.includes(`>${label}</a>`))
})

test('unexpected tag text never becomes markup', () => {
  const html = withFooter(page, `v1<img>-1-g${sha}`)
  assert.ok(!html.includes('<img>'))
  assert.ok(!html.includes('/commit/'))
})
