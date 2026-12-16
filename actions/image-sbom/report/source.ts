/*
 * Checks the caller's source evidence against the build commit in the caller's checkout. Each
 * location is read from Git's objects at that commit, not from the working tree, so a later
 * checkout, an untracked file or a symbolic link can't stand in for it: the path must be a regular
 * file in the commit's tree, the line must exist, and it must contain the evidence text.
 */
import { execFileSync } from 'node:child_process'

import type { Evidence, Reason } from './contract.ts'
import type { VerifiedEntry } from './select.ts'

const MAX_FILE = 8 * 1024 * 1024
const LINE_BREAK = /\r?\n/u
const TREE_ENTRY = /^(?<mode>\d{6}) (?<type>\w+) (?<object>[0-9a-f]{40,64})\t(?<path>.*)$/su

/** Runs git in the checkout without the step's environment, so no token reaches it. */
function git(root: string, args: readonly string[]): Buffer {
  return execFileSync('git', ['-C', root, ...args], {
    env: {
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_LITERAL_PATHSPECS: '1',
      GIT_TERMINAL_PROMPT: '0',
      HOME: process.env['HOME'] ?? '/nonexistent',
      PATH: process.env['PATH'] ?? '/usr/bin:/bin',
    },
    maxBuffer: MAX_FILE,
    stdio: ['ignore', 'pipe', 'ignore'],
  })
}

/** A file's lines at the commit, or why it can't be read there. */
function fileAt(root: string, sha: string, path: string): string[] | string {
  let listing: string
  try {
    listing = git(root, ['ls-tree', '-z', '--full-tree', sha, '--', path]).toString('utf8')
  } catch {
    return `${path} can't be listed at the build commit`
  }
  const end = listing.indexOf('\u0000')
  const entry = TREE_ENTRY.exec(end === -1 ? listing : listing.slice(0, end))?.groups
  if (entry === undefined || entry['path'] !== path) {
    return `${path} does not exist at the build commit`
  }
  if (entry['type'] !== 'blob' || (entry['mode'] !== '100644' && entry['mode'] !== '100755')) {
    return `${path} is not a regular file at the build commit`
  }
  try {
    return git(root, ['cat-file', 'blob', entry['object'] ?? ''])
      .toString('utf8')
      .split(LINE_BREAK)
  } catch {
    return `${path} can't be read at the build commit`
  }
}

/** Whether the checkout has the build commit; a reason to withhold when it doesn't. */
function commitReason(root: string, sha: string): Reason | null {
  try {
    git(root, ['cat-file', '-e', `${sha}^{commit}`])
    return null
  } catch {
    return {
      code: 'source-unavailable',
      message:
        'The checkout lacks the build commit, so no source location can be verified. Check out the repository at the build commit before the action.',
    }
  }
}

/** Each evidence entry, verified against its file at the build commit. */
function verifyEvidence(root: string, sha: string, evidence: Evidence): VerifiedEntry[] {
  const files = new Map<string, string[] | string>()
  return evidence.packages.map((entry): VerifiedEntry => {
    const { path, line, text } = entry.location
    const lines = files.get(path) ?? fileAt(root, sha, path)
    files.set(path, lines)
    if (typeof lines === 'string') {
      return { entry, verified: false, why: lines }
    }
    if (lines[line - 1]?.includes(text) !== true) {
      return {
        entry,
        verified: false,
        why: `line ${String(line)} of ${path} does not contain the evidence text`,
      }
    }
    return { entry, verified: true }
  })
}

export { commitReason, verifyEvidence }
