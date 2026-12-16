import { fields, string } from '../shared/json.ts'
import { GitHubError } from './github.ts'
import type { GitHub } from './github.ts'

const MISSING = 404

/** A file's text on a branch, or null when the repository has no such file. */
export async function fileText(
  github: GitHub,
  repository: string,
  path: string,
  branch: string,
): Promise<string | null> {
  const file = `/repos/${repository}/contents/${path}?ref=${encodeURIComponent(branch)}`
  try {
    const found = fields((await github.get(file)).data)
    // Contents carries files up to 1 MB inline; a larger one comes from its blob.
    const source =
      found.get('encoding') === 'base64'
        ? found
        : fields(
            (await github.get(`/repos/${repository}/git/blobs/${string(found.get('sha'))}`)).data,
          )
    return Buffer.from(string(source.get('content')), 'base64').toString('utf8')
  } catch (error) {
    if (error instanceof GitHubError && error.status === MISSING) {
      return null
    }
    throw error
  }
}
