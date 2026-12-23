import type { Transaction } from '@tursodatabase/database'

import { nodeRuntimeVersion } from '../packages/matching/src/package-identity.ts'
import { array, fields, number, string } from '../shared/json.ts'

/** One schema change. Each runs once, in its own transaction, recorded in schema_version. */
interface Migration {
  readonly version: number
  readonly up: (transaction: Transaction) => Promise<void>
}

/**
 * A released migration's SQL, frozen here so that a fresh database gets the schema every existing
 * one already has. Never edit a released statement; add a new migration instead.
 */
function frozen(sql: string): Migration['up'] {
  return async (transaction) => {
    await transaction.exec(sql)
  }
}

const migrations: readonly Migration[] = [
  {
    // Settings and saved credentials, one row; the GitHub connection fills it.
    up: frozen(`
      CREATE TABLE application_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        data TEXT NOT NULL,
        secrets TEXT NOT NULL
      );
    `),
    version: 1,
  },
  {
    // Lockfiles by blob, the snapshot of each repository's branch, and the commits built from it.
    up: frozen(`
      CREATE TABLE repository_blobs (
        sha TEXT PRIMARY KEY,
        content TEXT NOT NULL
      );
      CREATE TABLE lockfile_contents (
        blob_sha TEXT NOT NULL,
        file_name TEXT NOT NULL,
        package_count INTEGER NOT NULL,
        PRIMARY KEY (blob_sha, file_name)
      );
      CREATE TABLE lockfile_packages (
        blob_sha TEXT NOT NULL,
        file_name TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        purl TEXT,
        scope TEXT,
        workspaces TEXT
      );
      CREATE INDEX lockfile_packages_content ON lockfile_packages (blob_sha, file_name);
      CREATE TABLE lockfile_repositories (
        repository TEXT PRIMARY KEY,
        branch TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        tree_sha TEXT,
        tree_problem TEXT,
        checked_at INTEGER NOT NULL
      );
      CREATE TABLE lockfile_snapshots (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        blob_sha TEXT,
        commit_sha TEXT,
        problem TEXT,
        problem_blob TEXT,
        problem_commit TEXT,
        PRIMARY KEY (repository, path)
      );
      CREATE TABLE lockfile_context (
        repository TEXT NOT NULL,
        lockfile_path TEXT NOT NULL,
        path TEXT NOT NULL,
        blob_sha TEXT NOT NULL,
        PRIMARY KEY (repository, lockfile_path, path)
      );
      CREATE TABLE built_commits (
        repository TEXT PRIMARY KEY,
        commit_sha TEXT NOT NULL,
        problem TEXT,
        checked_at INTEGER NOT NULL
      );
      CREATE TABLE built_lockfiles (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        blob_sha TEXT,
        problem TEXT,
        PRIMARY KEY (repository, path)
      );
    `),
    version: 2,
  },
  {
    // The stored image inventories, their SBOMs and components, and the outcome of each read.
    up: frozen(`
      CREATE TABLE image_inventories (
        repository TEXT PRIMARY KEY,
        branch TEXT NOT NULL,
        contract TEXT NOT NULL,
        artifact_id INTEGER NOT NULL,
        scanned_at INTEGER NOT NULL,
        build TEXT,
        position TEXT,
        osv TEXT
      );
      CREATE TABLE image_sboms (
        repository TEXT NOT NULL,
        service TEXT NOT NULL,
        reference TEXT NOT NULL,
        digest TEXT,
        source TEXT NOT NULL,
        sbom TEXT,
        PRIMARY KEY (repository, service)
      );
      CREATE TABLE image_components (
        repository TEXT NOT NULL,
        service TEXT NOT NULL,
        ordinal INTEGER NOT NULL,
        type TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT,
        purl TEXT,
        ecosystem TEXT,
        package TEXT,
        origin TEXT NOT NULL,
        PRIMARY KEY (repository, service, ordinal)
      );
      CREATE INDEX image_components_package ON image_components (package);
      CREATE TABLE image_reads (
        repository TEXT PRIMARY KEY,
        checked_at INTEGER NOT NULL,
        error TEXT
      );
    `),
    version: 3,
  },
  {
    /*
     * Where each image of a scan was matched: the file name of its SBOM in the `osv` block, or the
     * output of its own scan for an UPSTREAM image.
     */
    up: frozen(`
      ALTER TABLE image_sboms ADD COLUMN scan_file TEXT;
      ALTER TABLE image_sboms ADD COLUMN scan TEXT;
    `),
    version: 4,
  },
  {
    /*
     * Matched findings and the workflow files whose audit ignores apply to them. Forgetting each
     * stored tree makes the next refresh list it once more to read the workflows; lockfiles
     * already stored by blob are not downloaded again.
     */
    up: frozen(`
      CREATE TABLE repository_workflows (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        blob_sha TEXT NOT NULL,
        PRIMARY KEY (repository, path)
      );
      CREATE TABLE findings (
        repository TEXT NOT NULL,
        origin TEXT NOT NULL,
        advisory TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        purl TEXT,
        ids TEXT NOT NULL,
        cves TEXT NOT NULL,
        severity TEXT NOT NULL,
        summary TEXT NOT NULL,
        fixed TEXT NOT NULL,
        PRIMARY KEY (repository, origin, advisory, ecosystem, name, version)
      );
      CREATE INDEX findings_purl ON findings (purl);
      CREATE TABLE finding_locations (
        repository TEXT NOT NULL,
        origin TEXT NOT NULL,
        advisory TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        kind TEXT NOT NULL,
        path TEXT NOT NULL,
        scope TEXT,
        PRIMARY KEY (repository, origin, advisory, ecosystem, name, version, kind, path)
      );
      CREATE TABLE matches (
        repository TEXT PRIMARY KEY,
        attempted_at INTEGER NOT NULL,
        matched_at INTEGER,
        scanner TEXT,
        error TEXT,
        summary TEXT
      );
      UPDATE lockfile_repositories SET tree_sha = NULL;
    `),
    version: 5,
  },
  {
    // bun audit results per lockfile and the security branch each one is checked against.
    up: frozen(`
      CREATE TABLE bun_audits (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        blob_sha TEXT NOT NULL,
        bun_version TEXT,
        ran_at INTEGER NOT NULL,
        plan TEXT,
        advisories TEXT,
        error TEXT,
        PRIMARY KEY (repository, path)
      );
      CREATE TABLE security_branches (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        branch TEXT NOT NULL,
        commit_sha TEXT,
        blob_sha TEXT,
        packages TEXT,
        problem TEXT,
        checked_at INTEGER NOT NULL,
        PRIMARY KEY (repository, path)
      );
    `),
    version: 6,
  },
  {
    // The lockfile and workspace each image service is mapped to.
    up: frozen(`
      CREATE TABLE service_workspaces (
        repository TEXT NOT NULL,
        service TEXT NOT NULL,
        lockfile TEXT,
        workspace TEXT,
        PRIMARY KEY (repository, service)
      );
    `),
    version: 7,
  },
  {
    // The outcome of each repository's last lockfile collection.
    up: frozen(`
      CREATE TABLE lockfile_reads (
        repository TEXT PRIMARY KEY,
        checked_at INTEGER NOT NULL,
        error TEXT
      );
    `),
    version: 8,
  },
  {
    /*
     * The fix of the range the installed version is in, where OSV's ranges name it. Existing rows
     * keep null until the next match stores it.
     */
    up: frozen('ALTER TABLE findings ADD COLUMN sole_fix TEXT'),
    version: 9,
  },
  {
    /*
     * Computed SBOMs: inventories without an artifact, how bomscan computed each image, the
     * Dockerfiles of each branch and the switch per repository. Every other column of
     * `image_inventories` stays as it was. Forgetting each stored tree makes the next refresh list
     * it once more to find the Dockerfiles; lockfiles already stored by blob are not downloaded
     * again.
     */
    up: frozen(`
      CREATE TABLE image_inventories_next (
        repository TEXT PRIMARY KEY,
        branch TEXT NOT NULL,
        contract TEXT NOT NULL,
        artifact_id INTEGER,
        scanned_at INTEGER NOT NULL,
        build TEXT,
        position TEXT,
        osv TEXT
      );
      INSERT INTO image_inventories_next SELECT * FROM image_inventories;
      DROP TABLE image_inventories;
      ALTER TABLE image_inventories_next RENAME TO image_inventories;
      ALTER TABLE image_sboms ADD COLUMN provenance TEXT;
      CREATE TABLE repository_dockerfiles (
        repository TEXT NOT NULL,
        path TEXT NOT NULL,
        PRIMARY KEY (repository, path)
      );
      CREATE TABLE computed_repositories (
        repository TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL,
        excluded TEXT NOT NULL,
        directories TEXT NOT NULL
      );
      UPDATE lockfile_repositories SET tree_sha = NULL;
    `),
    version: 10,
  },
  {
    // Registry of imported external targets isolated from GitHub repository rows.
    up: frozen(`
      CREATE TABLE imported_targets (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        imported_at INTEGER NOT NULL,
        metadata TEXT
      );
    `),
    version: 11,
  },
  {
    /*
     * The OSV ranges of each finding, so whether an upgrade is still affected has an exact answer.
     * Existing rows keep null until the next match stores them.
     */
    up: frozen('ALTER TABLE findings ADD COLUMN ranges TEXT'),
    version: 12,
  },
  {
    /*
     * Retires the scan contract bomscan no longer reads. A repository's inventory stored from it has
     * another contract than the three left, a published `osv` block, or an image with the source
     * `scan`; it goes with its images, components, findings, match and read. An imported target
     * goes whole with its registry row when every image is a `scan` one. A target that mixed them
     * keeps its other images and loses its `scan` ones with its findings and match, which covered
     * the whole target, so the next refresh matches it again. Findings imported from a published
     * block are the only ones of another origin than `match`. The next refresh matches a
     * repository's lockfiles again. The components' `ecosystem` column goes too, since only the
     * scan contract filled it.
     */
    up: frozen(`
      CREATE TEMP TABLE scan_inventories AS
        SELECT DISTINCT repository FROM image_sboms WHERE source = 'scan';
      CREATE TEMP TABLE retired_inventories AS
        SELECT repository FROM image_inventories
        WHERE contract NOT IN ('bomscan-sboms.json', 'bomscan-engine', 'imported')
          OR (osv IS NOT NULL AND repository NOT LIKE 'import:%')
        UNION SELECT repository FROM scan_inventories
        WHERE repository NOT LIKE 'import:%'
          OR repository NOT IN (SELECT repository FROM image_sboms WHERE source <> 'scan');
      CREATE TEMP TABLE unmatched_inventories AS
        SELECT repository FROM retired_inventories UNION SELECT repository FROM scan_inventories;
      DELETE FROM finding_locations
        WHERE origin <> 'match' OR repository IN (SELECT repository FROM unmatched_inventories);
      DELETE FROM findings
        WHERE origin <> 'match' OR repository IN (SELECT repository FROM unmatched_inventories);
      DELETE FROM matches WHERE repository IN (SELECT repository FROM unmatched_inventories);
      DELETE FROM image_components
        WHERE repository IN (SELECT repository FROM retired_inventories)
          OR EXISTS (
            SELECT 1 FROM image_sboms s
            WHERE s.repository = image_components.repository
              AND s.service = image_components.service AND s.source = 'scan'
          );
      DELETE FROM image_sboms
        WHERE source = 'scan' OR repository IN (SELECT repository FROM retired_inventories);
      DELETE FROM image_inventories WHERE repository IN (SELECT repository FROM retired_inventories);
      DELETE FROM image_reads WHERE repository IN (SELECT repository FROM retired_inventories);
      DELETE FROM imported_targets
        WHERE 'import:' || name IN (SELECT repository FROM retired_inventories);
      UPDATE imported_targets
        SET metadata = json_set(metadata, '$.sources', json((
          SELECT json_group_array(source) FROM (
            SELECT DISTINCT source FROM image_sboms
            WHERE repository = 'import:' || imported_targets.name ORDER BY source
          )
        )))
        WHERE 'import:' || name IN (SELECT repository FROM scan_inventories);
      DROP TABLE unmatched_inventories;
      DROP TABLE retired_inventories;
      DROP TABLE scan_inventories;
      ALTER TABLE image_inventories DROP COLUMN osv;
      ALTER TABLE image_sboms DROP COLUMN scan_file;
      ALTER TABLE image_sboms DROP COLUMN scan;
      ALTER TABLE image_components DROP COLUMN ecosystem;
    `),
    version: 13,
  },
  {
    // An installed peer can also be a runtime or development dependency. The next match
    // records peer evidence for existing snapshots without downloading the lockfiles again.
    up: frozen(`
      ALTER TABLE finding_locations ADD COLUMN peer INTEGER NOT NULL DEFAULT 0;
      UPDATE lockfile_repositories SET tree_sha = NULL WHERE repository IN (
        SELECT repository FROM lockfile_snapshots
        WHERE path = 'pnpm-lock.yaml' OR path LIKE '%/pnpm-lock.yaml'
      );
    `),
    version: 14,
  },
  {
    /*
     * Backfills `image_components.package` for stored `pkg:generic/node@<semver>` components so
     * existing inventories get Node.js package identity before their next artifact change.
     */
    up: async (transaction) => {
      const rows: unknown = await transaction.all(
        "SELECT repository, service, ordinal, purl FROM image_components WHERE package IS NULL AND purl LIKE 'pkg:generic/node@%'",
      )
      for (const row of array(rows)) {
        const data = fields(row)
        const purl = string(data.get('purl'))
        if (nodeRuntimeVersion(purl) === null) {
          continue
        }
        // oxlint-disable-next-line no-await-in-loop -- Sequential updates inside one SQLite transaction.
        await transaction.run(
          'UPDATE image_components SET package = ? WHERE repository = ? AND service = ? AND ordinal = ?',
          purl,
          string(data.get('repository')),
          string(data.get('service')),
          number(data.get('ordinal')),
        )
      }
    },
    version: 15,
  },
  {
    // Null for an SBOM whose bundle or receipt doesn't say whether it is complete.
    up: frozen('ALTER TABLE image_sboms ADD COLUMN coverage TEXT;'),
    version: 16,
  },
]

export { migrations }
export type { Migration }
