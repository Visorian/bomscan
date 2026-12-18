import { test } from 'bun:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { planCommands } from '../scripts/go-plan.ts'

test('plans a real Go program with embedded files and no host paths in compiler arguments', () => {
  const root = execFileSync('go', ['env', 'GOROOT'], { encoding: 'utf8' }).trim()
  const temp = realpathSync(mkdtempSync('/tmp/bomscan-plan-test.'))
  try {
    const dir = join(temp, 'src')
    mkdirSync(dir)
    writeFileSync(join(dir, 'go.mod'), 'module example.org/app\n\ngo 1.26.0\n')
    writeFileSync(join(dir, 'message.txt'), 'hello')
    writeFileSync(
      join(dir, 'main.go'),
      `package main
import _ "embed"
//go:embed message.txt
var message string
func main() { println(message) }
`,
    )
    const jobs = planCommands('mailpit', dir, root)
    const main = jobs.find((job) => job.pkg === 'main')
    assert.ok(main)
    assert.ok(main.files.includes('/s/message.txt'))
    assert.ok(main.files.includes('/s/main.go'))
    const link = jobs.at(-1)
    assert.equal(link?.pkg, 'link')
    assert.ok(link.files.includes(main.id))
    const json = JSON.stringify(jobs)
    assert.ok(!json.includes(root) && !json.includes(temp))
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
})
