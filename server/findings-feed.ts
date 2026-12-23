/*
 * The Findings tab's data: every stored finding of the selected repositories with where it
 * occurs, each repository's image inventory and scanned build position, whether the default branch
 * dropped an image finding since that build, and CI's ignores. Reads only the database.
 */
import type { Database } from '@tursodatabase/database'
import { findingKey } from '@visorian/bomscan-matching'

import type { FeedFinding, FeedRepository, FindingsFeed } from '../shared/findings-model.ts'
import { importTargetName, isImportStorageKey } from '../shared/import-keys.ts'
import type { RepositorySelection } from '../shared/settings-model.ts'
import { branchFix, branchLockfiles } from './branch-fixes.ts'
import { engineLabel } from './computed-engine.ts'
import { repositoryFindings } from './findings.ts'
import { imageInventory } from './image-inventory.ts'
import { importKind } from './import-targets.ts'
import { lockfileCoverage } from './lockfile-coverage.ts'
import { remediationContext, remediationOf } from './remediation.ts'
import { selects } from './repository-selection.ts'
import { reportedRepositories } from './repository-store.ts'

async function repositoryFeed(
  database: Database,
  repository: string,
): Promise<{ readonly entry: FeedRepository; readonly findings: FeedFinding[] }> {
  const stored = await repositoryFindings(database, repository)
  const images = await imageInventory(database, repository)
  const lockfiles = await branchLockfiles(database, repository)
  const { inventory } = images
  let imageState: FeedRepository['imageState'] = 'read'
  if (inventory === null) {
    imageState = 'none'
  } else if (images.stale) {
    imageState = 'stale'
  }
  const entry: FeedRepository = {
    artifactId: inventory?.artifactId ?? null,
    contract: inventory?.contract ?? null,
    importKind: isImportStorageKey(repository)
      ? await importKind(database, importTargetName(repository))
      : null,
    ignores: stored.ignores,
    imageError: images.error,
    imageState,
    images: (inventory?.images ?? []).map((image) => ({
      components: image.components,
      computed: image.computed !== null,
      coverage: image.coverage,
      reference: image.reference,
      service: image.service,
      source: image.computed === null ? image.source : engineLabel(image.computed),
      unmatched: image.unmatched,
    })),
    lockfiles: await lockfileCoverage(database, repository),
    matchError: stored.match.error,
    matchedAt: stored.match.matchedAt,
    position: inventory?.position ?? null,
    repository,
    scannedAt: inventory?.scannedAt ?? null,
    unresolved: stored.match.summary?.unresolved.length ?? 0,
  }
  const context = await remediationContext(database, repository, lockfiles, entry.position)
  const findings = stored.findings.map((found) => {
    const branch = found.locations.some((place) => place.kind === 'image')
      ? branchFix(lockfiles, found)
      : null
    return {
      advisory: found.advisory,
      branch,
      cves: found.cves,
      ecosystem: found.ecosystem,
      fixed: found.fixed,
      ids: found.ids,
      ignored: found.ignored,
      key: `${repository} ${findingKey(found)}`,
      locations: found.locations,
      name: found.name,
      purl: found.purl,
      ranges: found.ranges,
      remediation: remediationOf({ ...found, branch }, context),
      repository,
      severity: found.severity,
      soleFix: found.soleFix,
      summary: found.summary,
      url: found.url,
      version: found.version,
    }
  })
  return { entry, findings }
}

/** The findings feed of every selected repository and imported target, in name order. */
async function findingsFeed(
  database: Database,
  selection: RepositorySelection,
): Promise<FindingsFeed> {
  const repositories = (await reportedRepositories(database)).filter(
    (name) => isImportStorageKey(name) || selects(selection, name),
  )
  const feeds = await Promise.all(
    repositories.map(async (repository) => await repositoryFeed(database, repository)),
  )
  return {
    findings: feeds.flatMap((feed) => feed.findings),
    repositories: feeds.map((feed) => feed.entry),
    selection,
  }
}

export { findingsFeed }
