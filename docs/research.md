# Research record

The experiments below used an earlier prototype. Bomscan maintains the
current implementation in `engine/`.

## Findings carried into the engine

The build path catalogs the completed production mount directly. Checked
live-context COPY avoids copying the entire context on cache hits. Confined
native file lookups and lazy ELF hashing reduce provenance work. Digest-pinned
bases can resolve locally. SBOM reuse is keyed on actual output bytes and exact
tool identities, with checksum verification on reads.

The external Syft patch removes eager license-matcher initialization without
disabling license matching. File metadata and file digest catalogers were
removed after package, dependency-edge and Grype parity checks. The executable
cataloger remains enabled.

The three-pair study measured a nine-target warm median of 20.35 seconds
before these changes and 4.70 seconds after. Editing one service's runtime
statement gave medians of 26.06 and 11.71 seconds across all nine targets.
That service and one with a broad context COPY executed RUN; the other seven
reused snapshots. The optimized source-change sweeps reused eight catalogs and
recataloged the edited service.
Both arms used the same patched Syft and resource budget. These are historical
prototype measurements, not timings of the final migrated Bomscan binary.

Cold installs and package download latency dominate fresh builds. The cold
observations do not establish a 50% improvement. Stage/global scheduling and
fingerprint/catalog overlap were discussed or prototyped, but are not part of the
current default path. The smaller lazy Syft patch replaced the proposed helper
module or long-lived cataloger service.

[Experiment metadata](../validation/experiments.json) preserves the measured
conditions, workload results, limitations and binary identities.

## Scanner model

Grype fits the Syft-produced CycloneDX inputs for optional local matching. The
evaluation did not justify replacing the existing OSV workflow. The same
package identity gaps can affect either matcher. Native Debian source metadata
must survive the producer, and the original release's attestation remains its
own trust boundary.

Observed gaps include a prefixed .NET runtime identity, a runtime binary whose
generic identity differs from its npm advisory identity, and versionless Debian
ELF notes. An extra unversioned binary classifier match can also cause OSV false
positives.
A default Syft JSON artifact did not improve these results. Go symbol capture
would need a separate measured benefit before adding another canonical format.

The follow-up cataloger comparison preserved all package fields, dependency
edges and Grype match fields across the nine retained images using one exact
advisory database. This proves parity for those inputs, not complete attribution
of every dependency in an opaque binary.

The migrated engine was tested on a Go CLI and three production Dockerfiles.
The Dockerfiles required named users, ownership and HEALTHCHECK parsing. Retained bundle evidence recovered
two packages in one service that Syft missed. Outcomes, counts and limits are in
[repositories.json](../validation/repositories.json).

The public comparisons in the [decision record](decisions/self-computed-sboms.md)
compare engine builds with the images two public projects published from the
same revision, and can run from a clean checkout.

## Historical material

The original experiment tree, including source, scripts, profiles, scanner
snapshots, logs, SBOMs and receipts, is kept outside the repository because it
contains internal repository data. It is not needed to read or rerun anything
here. [experiments.json](../validation/experiments.json) and the repository
validation summary keep the aggregate measurements, conclusions and tool
identities.
