# Security policy

## Reporting a vulnerability

[Report a vulnerability in Bomscan privately through GitHub](https://github.com/Visorian/bomscan/security/advisories/new). Please keep the details out of public issues and pull requests while we investigate.

Include the Bomscan version or commit, the affected component, and what you expected to happen. For the hosted dashboard, include your browser version and the date of the scan. Describe the impact and share the smallest example that reproduces the problem.

Replace private package names, registry addresses and credentials with placeholders. A small synthetic lockfile or Dockerfile is usually enough. Avoid attaching a full image, SBOM or workflow log that contains private data.

## Vulnerabilities in scanned packages

If Bomscan reports a vulnerability in a dependency, follow the advisory linked from the finding. Report new vulnerabilities in that package to its maintainers through their security policy.
