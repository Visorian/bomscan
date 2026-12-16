/*
 * Read the advisories a repository's CI ignores from each `bun audit --ignore GHSA-…` flag
 * and the workflow comment that explains it.
 */
const ADVISORY_ID = /GHSA(?:-[\da-z]{4}){3}/gu
const COMMENT = /^\s*#\s?(?<text>.*)$/u
// The reason starts at the first colon after an id; ids before it share it.
const REASON = /^(?<ids>.*GHSA(?:-[\da-z]{4}){3})\s*:\s*(?<reason>.+)$/u
const IGNORE = /--ignore[=\s]+(?<id>GHSA(?:-[\da-z]{4}){3})/gu
const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/u

/** Whether a repository path is a GitHub Actions workflow. */
function isWorkflow(path: string): boolean {
  return WORKFLOW_FILE.test(path)
}

/**
 * The reason a comment gives each advisory it names. One reason can follow a list of ids that
 * runs over several comment lines, as in "# GHSA-a, GHSA-b,\n# GHSA-c: the same path".
 */
function commentReasons(workflow: string): Map<string, string> {
  const reasons = new Map<string, string>()
  let named: string[] = []
  for (const line of workflow.split('\n')) {
    const comment = COMMENT.exec(line)?.groups?.['text']
    if (comment === undefined) {
      named = []
    } else {
      const split = REASON.exec(comment)?.groups
      named = [...named, ...((split?.['ids'] ?? comment).match(ADVISORY_ID) ?? [])]
      if (split !== undefined) {
        for (const id of named) {
          reasons.set(id, (split['reason'] ?? '').trim())
        }
        named = []
      }
    }
  }
  return reasons
}

/** The advisories the workflows' `bun audit --ignore` skips, with the comment that explains each. */
function auditIgnores(workflows: readonly string[]): Map<string, string | null> {
  const ignores = new Map<string, string | null>()
  for (const workflow of workflows) {
    const reasons = commentReasons(workflow)
    for (const match of workflow.matchAll(IGNORE)) {
      const id = match.groups?.['id'] ?? ''
      ignores.set(id, reasons.get(id) ?? ignores.get(id) ?? null)
    }
  }
  return ignores
}

export { auditIgnores, isWorkflow }
