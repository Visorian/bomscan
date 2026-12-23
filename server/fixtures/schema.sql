CREATE INDEX findings_purl ON findings (purl);

CREATE INDEX image_components_package ON image_components (package);

CREATE INDEX lockfile_packages_content ON lockfile_packages (blob_sha, file_name);

-- index sqlite_autoindex_built_commits_1 on built_commits

-- index sqlite_autoindex_built_lockfiles_1 on built_lockfiles

-- index sqlite_autoindex_bun_audits_1 on bun_audits

-- index sqlite_autoindex_computed_repositories_1 on computed_repositories

-- index sqlite_autoindex_finding_locations_1 on finding_locations

-- index sqlite_autoindex_findings_1 on findings

-- index sqlite_autoindex_image_components_1 on image_components

-- index sqlite_autoindex_image_inventories_1 on image_inventories

-- index sqlite_autoindex_image_reads_1 on image_reads

-- index sqlite_autoindex_image_sboms_1 on image_sboms

-- index sqlite_autoindex_imported_targets_1 on imported_targets

-- index sqlite_autoindex_lockfile_contents_1 on lockfile_contents

-- index sqlite_autoindex_lockfile_context_1 on lockfile_context

-- index sqlite_autoindex_lockfile_reads_1 on lockfile_reads

-- index sqlite_autoindex_lockfile_repositories_1 on lockfile_repositories

-- index sqlite_autoindex_lockfile_snapshots_1 on lockfile_snapshots

-- index sqlite_autoindex_matches_1 on matches

-- index sqlite_autoindex_repository_blobs_1 on repository_blobs

-- index sqlite_autoindex_repository_dockerfiles_1 on repository_dockerfiles

-- index sqlite_autoindex_repository_workflows_1 on repository_workflows

-- index sqlite_autoindex_security_branches_1 on security_branches

-- index sqlite_autoindex_service_workspaces_1 on service_workspaces

CREATE TABLE application_settings (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL, secrets TEXT NOT NULL);

CREATE TABLE built_commits (repository TEXT PRIMARY KEY, commit_sha TEXT NOT NULL, problem TEXT, checked_at INTEGER NOT NULL);

CREATE TABLE built_lockfiles (repository TEXT NOT NULL, path TEXT NOT NULL, blob_sha TEXT, problem TEXT, PRIMARY KEY (repository, path));

CREATE TABLE bun_audits (repository TEXT NOT NULL, path TEXT NOT NULL, blob_sha TEXT NOT NULL, bun_version TEXT, ran_at INTEGER NOT NULL, "plan" TEXT, advisories TEXT, error TEXT, PRIMARY KEY (repository, path));

CREATE TABLE computed_repositories (repository TEXT PRIMARY KEY, enabled INTEGER NOT NULL, excluded TEXT NOT NULL, directories TEXT NOT NULL);

CREATE TABLE finding_locations (repository TEXT NOT NULL, origin TEXT NOT NULL, advisory TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, scope TEXT, peer INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (repository, origin, advisory, ecosystem, name, version, kind, path));

CREATE TABLE findings (repository TEXT NOT NULL, origin TEXT NOT NULL, advisory TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, purl TEXT, ids TEXT NOT NULL, cves TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, fixed TEXT NOT NULL, sole_fix TEXT, ranges TEXT, PRIMARY KEY (repository, origin, advisory, ecosystem, name, version));

CREATE TABLE image_components (repository TEXT NOT NULL, service TEXT NOT NULL, ordinal INTEGER NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, version TEXT, purl TEXT, package TEXT, origin TEXT NOT NULL, PRIMARY KEY (repository, service, ordinal));

CREATE TABLE image_inventories (repository TEXT PRIMARY KEY, branch TEXT NOT NULL, contract TEXT NOT NULL, artifact_id INTEGER, scanned_at INTEGER NOT NULL, build TEXT, position TEXT);

CREATE TABLE image_reads (repository TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, error TEXT);

CREATE TABLE image_sboms (repository TEXT NOT NULL, service TEXT NOT NULL, reference TEXT NOT NULL, digest TEXT, source TEXT NOT NULL, sbom TEXT, provenance TEXT, coverage TEXT, PRIMARY KEY (repository, service));

CREATE TABLE imported_targets (name TEXT PRIMARY KEY, kind TEXT NOT NULL, imported_at INTEGER NOT NULL, metadata TEXT);

CREATE TABLE lockfile_contents (blob_sha TEXT NOT NULL, file_name TEXT NOT NULL, package_count INTEGER NOT NULL, PRIMARY KEY (blob_sha, file_name));

CREATE TABLE lockfile_context (repository TEXT NOT NULL, lockfile_path TEXT NOT NULL, path TEXT NOT NULL, blob_sha TEXT NOT NULL, PRIMARY KEY (repository, lockfile_path, path));

CREATE TABLE lockfile_packages (blob_sha TEXT NOT NULL, file_name TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, purl TEXT, scope TEXT, workspaces TEXT);

CREATE TABLE lockfile_reads (repository TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, error TEXT);

CREATE TABLE lockfile_repositories (repository TEXT PRIMARY KEY, branch TEXT NOT NULL, commit_sha TEXT NOT NULL, tree_sha TEXT, tree_problem TEXT, checked_at INTEGER NOT NULL);

CREATE TABLE lockfile_snapshots (repository TEXT NOT NULL, path TEXT NOT NULL, blob_sha TEXT, commit_sha TEXT, problem TEXT, problem_blob TEXT, problem_commit TEXT, PRIMARY KEY (repository, path));

CREATE TABLE matches (repository TEXT PRIMARY KEY, attempted_at INTEGER NOT NULL, matched_at INTEGER, scanner TEXT, error TEXT, summary TEXT);

CREATE TABLE repository_blobs (sha TEXT PRIMARY KEY, content TEXT NOT NULL);

CREATE TABLE repository_dockerfiles (repository TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY (repository, path));

CREATE TABLE repository_workflows (repository TEXT NOT NULL, path TEXT NOT NULL, blob_sha TEXT NOT NULL, PRIMARY KEY (repository, path));

CREATE TABLE schema_version (version INTEGER PRIMARY KEY);

CREATE TABLE security_branches (repository TEXT NOT NULL, path TEXT NOT NULL, branch TEXT NOT NULL, commit_sha TEXT, blob_sha TEXT, packages TEXT, problem TEXT, checked_at INTEGER NOT NULL, PRIMARY KEY (repository, path));

CREATE TABLE service_workspaces (repository TEXT NOT NULL, service TEXT NOT NULL, lockfile TEXT, workspace TEXT, PRIMARY KEY (repository, service));
