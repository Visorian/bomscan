import { array, fields, parse, string } from '../../shared/json.ts'
import type { BuildLog } from './messages.ts'

export interface DockerLibraryManifest {
  image: string
  tag: string
  index: string
  manifest: string
  id: string
  amd64: string
  remote: string
  remoteURL: string
}

export interface DockerLibraryReport extends DockerLibraryManifest {
  local: string
  localURL: string
}

const reference =
  /^(?:(?:index\.)?docker\.io\/)?(?:library\/)?(nginx|golang|alpine)(?::([\w][\w.-]{0,127}))?(?:@(sha256:[a-f0-9]{64}))?$/u
const revision = /^[a-f0-9]{40}$/u
const platform = /^### /mu
const pull = /^\$ docker pull ([a-z0-9]+)@(sha256:[a-f0-9]{64})$/mu
const imageID = /^-\s+Image ID: `(sha256:[a-f0-9]{64})`$/mu
const raw = 'https://raw.githubusercontent.com/docker-library/repo-info'
const history = 'https://api.github.com/repos/docker-library/repo-info/commits'

async function read(url: string) {
  const response = await fetch(url, {
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    cache: url.startsWith(history) || url.includes('/master/') ? 'no-cache' : 'default',
  })
  if (response.status === 404 && url.startsWith(raw)) {
    return null
  }
  if (response.status !== 200) {
    throw new Error(`Docker Library returned HTTP ${String(response.status)}.`)
  }
  return await response.text()
}

function identity(remote: string, image: string, tag: string) {
  const [header = '', ...sections] = remote.split(platform)
  const title = `\`${image}:${tag}\``
  const targets = sections.filter((part) => part.startsWith(`${title} - linux; amd64\n`))
  const [amd64 = ''] = targets
  const [, name, index] = pull.exec(header) ?? []
  const [, repository, manifest] = pull.exec(amd64) ?? []
  const id = imageID.exec(amd64)?.[1]
  if (
    !header.startsWith(`## ${title}\n`) ||
    targets.length !== 1 ||
    name !== image ||
    repository !== image ||
    index === undefined ||
    manifest === undefined ||
    id === undefined
  ) {
    throw new Error(`Missing Docker Library linux/amd64 identity for ${image}:${tag}.`)
  }
  return { index, manifest, id, amd64 }
}

// The index and its linux/amd64 manifest are separate valid pins. An image
// configuration, layer or a different platform's digest cannot stand in for either.
function matchingReport(
  remote: string | null,
  image: string,
  tag: string,
  digest: string | undefined,
) {
  if (remote === null || (digest !== undefined && !remote.includes(digest))) {
    return null
  }
  const ids = identity(remote, image, tag)
  return digest === undefined || ids.index === digest || ids.manifest === digest
    ? { ...ids, remote }
    : null
}

// A tag can move or disappear while its immutable image remains in use.
// Read reports in bounded batches, newest first. Only the exact
// tag's history is eligible, and an unavailable pin never selects a newer tag.
async function historical(image: string, tag: string, digest: string | undefined) {
  const path = `repos/${image}/remote/${tag}.md`
  // GitHub can time out looking for ten changes to a rarely updated tag.
  // Read short pages, keeping the previous revision across page boundaries.
  const pageSize = 3
  const batch = digest === undefined ? 1 : pageSize
  let next = 'master'
  for (let page = 1; page <= Math.ceil(100 / pageSize); page++) {
    // oxlint-disable-next-line no-await-in-loop -- don't request older revisions until the newest have been ruled out.
    const body = await read(`${history}?path=${path}&per_page=${pageSize}&page=${page}`)
    const remaining = 100 - (page - 1) * pageSize
    const revisions = array(parse(string(body)))
      .slice(0, remaining)
      .map((entry) => {
        const sha = string(fields(entry).get('sha'))
        if (!revision.test(sha)) {
          throw new Error('Invalid Docker Library report revision.')
        }
        return sha
      })
    for (let offset = 0; offset < revisions.length; offset += batch) {
      // oxlint-disable-next-line no-await-in-loop -- stop at the most recent matching revision.
      const reports = await Promise.all(
        revisions
          .slice(offset, offset + batch)
          .map(async (sha) => await read(`${raw}/${sha}/${path}`)),
      )
      for (const [index, remote] of reports.entries()) {
        const sha = string(revisions[offset + index])
        const report = matchingReport(remote, image, tag, digest)
        if (report) {
          return { revision: sha, next, report }
        }
        next = sha
      }
    }
    if (revisions.length < pageSize) {
      break
    }
  }
  throw new Error(`No matching Docker Library report for ${image}:${tag} in recent history.`)
}

async function lookup(base: string, log: BuildLog) {
  const [, image, tag = 'latest', digest] = reference.exec(base) ?? []
  if (image === undefined) {
    throw new Error('Expected an official Alpine, Go or nginx image reference.')
  }
  const url = (sha: string) => `${raw}/${sha}/repos/${image}/remote/${tag}.md`
  let remoteURL = url('master')
  let report = matchingReport(await read(remoteURL), image, tag, digest)
  let refs = ['master']
  if (!report) {
    log(`Looking up ${base} in Docker Library history`, 50)
    const result = await historical(image, tag, digest)
    refs = [result.revision, result.next]
    remoteURL = url(result.revision)
    report = result.report
  }
  log(`Docker Library verified ${image}:${tag} linux/amd64 ${report.manifest}`, 72)
  return { remote: { image, tag, ...report, remoteURL }, refs }
}

/** Builder versions and layer hashes come directly from the selected
 * manifest. Package reports may lag behind a newly published manifest. */
export async function dockerLibraryManifest(
  base: string,
  log: BuildLog,
): Promise<DockerLibraryManifest> {
  return (await lookup(base, log)).remote
}

/** Only use a local package report bound to the exact platform config. */
export async function dockerLibraryReport(
  base: string,
  log: BuildLog,
): Promise<DockerLibraryReport> {
  const { remote, refs } = await lookup(base, log)
  const { image, tag, id } = remote
  // Remote and local reports are updated separately. The matching local
  // report may first appear after the remote commit, before the next update.
  for (const sha of refs) {
    const localURL = `${raw}/${sha}/repos/${image}/local/${tag}.md`
    // oxlint-disable-next-line no-await-in-loop -- fetch another report only if the config changed.
    const local = await read(localURL)
    if (
      local !== null &&
      local.startsWith(`# \`${image}:`) &&
      local.split('\n').includes('- Arch: `linux`/`amd64`') &&
      imageID.exec(local)?.[1] === id
    ) {
      return { ...remote, local, localURL }
    }
  }
  throw new Error(`No Docker Library package report matches ${id} on linux/amd64.`)
}
