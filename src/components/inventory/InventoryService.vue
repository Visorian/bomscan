<script setup lang="ts" vapor>
import { computed, ref, useId } from 'vue'

import type { Origin, ServiceComparison } from '../../../server/inventory.ts'
import { coverageText } from '../../../shared/coverage.ts'
import { artifactLabels } from '../../utils/build-scans.ts'
import { localProblem } from '../../utils/github-limit.ts'
import AppIcon from '../app/AppIcon.vue'
import PackageTable from './PackageTable.vue'
import PackageVersions from './PackageVersions.vue'

const { service, imported } = defineProps<{
  readonly service: ServiceComparison
  readonly imported: false | 'Browser build' | 'Imported SBOM'
}>()
const ids = useId()
const showDeclared = ref(false)
const originNames: Readonly<Record<Origin, string>> = {
  'base-image': 'Base image runtime and tooling',
  bundled: 'Bundled in other packages',
  'go-binary': 'Go binary modules',
  os: 'OS packages',
  unknown: 'Unknown origin',
}
const undeclaredCount = computed(() =>
  service.undeclared.reduce((total, group) => total + group.packages.length, 0),
)
const filled = computed(() => service.undeclared.filter((group) => group.packages.length > 0))
// The same names inside a sentence.
const originPhrases: Readonly<Record<Origin, string>> = {
  'base-image': 'the base image runtime and tooling',
  bundled: 'other packages',
  'go-binary': 'Go binaries',
  os: 'OS packages',
  unknown: 'unknown origins',
}
const empty = computed(() =>
  service.undeclared
    .filter((group) => group.packages.length === 0)
    .map((group) => originPhrases[group.origin]),
)
const driftCount = computed(
  () => service.drift.image.entries.length + service.drift.branch.entries.length,
)
const mappingNote = computed(() => {
  const { source } = service.mapping
  if (source === 'missing') {
    return 'The workspace chosen in Settings is no longer on the branch, so every lockfile is compared.'
  }
  if (service.mapping.effective === null) {
    return source === 'none'
      ? 'Settings compares this service with every lockfile of the repository.'
      : 'No workspace matches this service by name, so every lockfile of the repository is compared.'
  }
  return source === 'chosen' ? 'Chosen in Settings.' : 'Proposed by name.'
})

function short(commit: string | null): string {
  return commit === null ? 'unknown commit' : commit.slice(0, 7)
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`
}
</script>

<template>
  <details class="inventory-service">
    <summary>
      <span class="service-name"
        ><b>{{ service.service }}</b
        ><span v-if="service.computed" class="service-flag">Computed image</span
        ><span v-if="service.coverage?.complete === false" class="service-flag"
          >Incomplete</span
        ></span
      >
      <span class="service-stat"
        ><b>{{ service.counts.components }}</b
        ><span class="service-stat-label"> package entries</span></span
      >
      <template v-if="!imported">
        <span class="service-stat" :data-attention="undeclaredCount > 0"
          ><b>{{ undeclaredCount }}</b><span class="service-stat-label"> not declared</span></span
        >
        <span class="service-stat"
          ><b>{{ service.declaredOnly.length }}</b
          ><span class="service-stat-label"> declared only</span></span
        >
        <span class="service-stat" :data-attention="driftCount > 0"
          ><b>{{ driftCount }}</b
          ><span class="service-stat-label">
            {{ driftCount === 1 ? 'drift' : 'drifts' }}</span
          ></span
        >
      </template>
      <span v-else class="service-imported">{{
        service.artifact ? artifactLabels[service.artifact] : imported
      }}</span>
      <AppIcon name="chevron" class="service-chevron" />
    </summary>
    <div class="inventory-service-body">
      <dl class="inventory-facts">
        <div v-if="service.computed">
          <dt>Computed from</dt>
          <dd>
            <code>{{ service.computed.dockerfile }}</code>,
            {{ service.computed.target ?? 'final stage' }}, built in
            <code>{{
              service.computed.context === '.'
                ? 'the repository root'
                : `${service.computed.context}/`
            }}</code>
            at
            <code>{{ service.computed.commit.slice(0, 12) }}</code
            ><template v-if="service.computed.tags.length">
              (tagged {{ service.computed.tags.join(', ') }})</template
            >, for {{ service.computed.platform }}
          </dd>
        </div>
        <div v-if="service.computed">
          <dt>Computed with</dt>
          <dd>
            {{ service.computed.approach }} {{ service.computed.engine.version }}
            <code>sha256:{{ service.computed.engine.sha256 }}</code
            ><template v-if="service.computed.runtime"
              >, inside an unkernel {{ service.computed.runtime.sdk.version }} guest running
              {{ service.computed.runtime.distro.image }}
              <span class="inventory-line inventory-note"
                >Built for {{ service.computed.platform }} in the guest, so it can differ from the
                image a registry ships for another platform.</span
              ></template
            >
          </dd>
        </div>
        <div v-if="service.computed?.syft">
          <dt>Available fallback</dt>
          <dd>
            Syft {{ service.computed.syft.version }}
            <code>sha256:{{ service.computed.syft.sha256 }}</code>
          </dd>
        </div>
        <div v-if="service.computed">
          <dt>Filesystem</dt>
          <dd>
            <code>{{ service.computed.filesystemDigest }}</code>
            <span class="inventory-line inventory-note"
              >A fingerprint of the rebuilt filesystem, not a registry digest. Nothing attests
              it.</span
            >
          </dd>
        </div>
        <div v-else>
          <dt>{{ service.artifact ? 'Scanned' : 'Image' }}</dt>
          <dd>
            <code>{{ service.reference }}</code>
          </dd>
        </div>
        <div v-if="service.digest && !service.computed">
          <dt>Digest</dt>
          <dd>
            <code>{{ service.digest }}</code>
          </dd>
        </div>
        <div v-if="!imported">
          <dt>Compared with</dt>
          <dd>
            {{ service.mapping.label }}. {{ mappingNote }}
            <a class="text-button" href="#settings">Change in Settings</a>
          </dd>
        </div>
        <div v-if="!imported">
          <dt>Lockfiles read</dt>
          <dd>
            <span v-if="!service.lockfiles.length">No readable lockfile.</span>
            <span v-for="lockfile in service.lockfiles" :key="lockfile.path" class="inventory-line">
              {{ lockfile.path }} at
              {{ lockfile.at === 'build' ? 'the built commit' : 'the branch head' }}
              {{ short(lockfile.commit)
              }}<template v-if="lockfile.reason"
                >, because the built commit's lockfile is unknown.
                {{ localProblem(lockfile.reason) }}</template
              >
            </span>
          </dd>
        </div>
        <div>
          <dt>Components</dt>
          <dd>
            {{ service.counts.components }} package entries in the SBOM,
            <template v-if="!imported"
              >{{ service.counts.own }} built by the repository itself,
            </template>
            {{ service.counts.withoutIdentity }} without a package identity
          </dd>
        </div>
        <div>
          <dt>Coverage</dt>
          <dd>{{ coverageText(service.coverage) }}</dd>
        </div>
      </dl>

      <section :aria-labelledby="`${ids}-undeclared`">
        <h3 :id="`${ids}-undeclared`">
          {{
            service.artifact
              ? 'Packages found'
              : imported
                ? 'Packages in the image'
                : 'Shipped but not declared'
          }}
        </h3>
        <p v-if="!undeclaredCount" class="inventory-help">
          {{
            imported
              ? 'No packages with a recognized identity.'
              : 'Every package the SBOM lists is declared by the lockfile.'
          }}
        </p>
        <section v-for="group in filled" :key="group.origin" class="inventory-group">
          <h4>{{ originNames[group.origin] }} ({{ group.packages.length }})</h4>
          <PackageTable
            :label="`${service.service}: ${originNames[group.origin]}`"
            :packages="group.packages"
            paths
          />
        </section>
        <p v-if="undeclaredCount && empty.length" class="inventory-help">
          None from {{ empty.join(', ') }}.
        </p>
      </section>

      <section v-if="imported && service.declaredOnly.length" :aria-labelledby="`${ids}-locked`">
        <h3 :id="`${ids}-locked`">Only in the lockfile</h3>
        <p class="inventory-help">
          These versions were absent from the scanned artifacts. They can include development tools
          or dependencies bundled without package metadata.
        </p>
        <PackageTable
          :label="`${service.service}: lockfile only`"
          :packages="service.declaredOnly"
          paths
        />
      </section>
      <section v-if="!imported" :aria-labelledby="`${ids}-declared`">
        <h3 :id="`${ids}-declared`">Declared at runtime but not observed</h3>
        <p class="inventory-help">
          {{ plural(service.declaredOnly.length, 'package', 'packages') }} the lockfile needs at
          runtime have no match in the image inventory. Bundled code can lack recoverable package
          identities, so this is not proof that code was left out.
        </p>
        <button
          v-if="service.declaredOnly.length"
          type="button"
          class="button"
          :aria-expanded="showDeclared"
          :aria-controls="`${ids}-declared-list`"
          @click="showDeclared = !showDeclared"
        >
          {{ showDeclared ? 'Hide' : 'Show' }} the {{ service.declaredOnly.length }} packages
        </button>
        <div v-if="showDeclared" :id="`${ids}-declared-list`" class="inventory-group">
          <PackageTable
            :label="`${service.service}: declared at runtime but not observed`"
            :packages="service.declaredOnly"
          />
        </div>
      </section>

      <section v-if="!imported" :aria-labelledby="`${ids}-drift`">
        <h3 :id="`${ids}-drift`">Version drift</h3>
        <p class="inventory-help">
          A difference alone doesn't prove a build defect or a fix; the advisories next to each
          version are what bomscan's match found for it.
        </p>
        <section
          v-for="part in [
            {
              key: 'image',
              title: 'Image against the lockfile at the built commit',
              from: 'Lockfile',
              to: 'Image',
              drift: service.drift.image,
            },
            {
              key: 'branch',
              title: 'Built commit against the branch head',
              from: 'Built commit',
              to: 'Branch head',
              drift: service.drift.branch,
            },
          ]"
          :key="part.key"
          class="inventory-group"
        >
          <h4>{{ part.title }}</h4>
          <p v-if="part.drift.status === 'unknown'" class="inventory-help">
            Unknown: {{ part.drift.reason }}
          </p>
          <p v-else-if="!part.drift.entries.length" class="inventory-help">No difference.</p>
          <div v-else class="table-scroll">
            <table class="inventory-table" :aria-label="`${service.service}: ${part.title}`">
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">{{ part.from }}</th>
                  <th scope="col">{{ part.to }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="entry in part.drift.entries" :key="`${entry.ecosystem} ${entry.name}`">
                  <th scope="row">
                    {{ entry.name }} <span class="inventory-ecosystem">{{ entry.ecosystem }}</span>
                  </th>
                  <td><PackageVersions :versions="entry.from" /></td>
                  <td><PackageVersions :versions="entry.to" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </section>
    </div>
  </details>
</template>

<style scoped>
@import '../../styles/media.css';
.inventory-service + .inventory-service {
  border-top: 1px solid var(--line);
}
summary {
  display: grid;
  grid-template-columns: minmax(0, 2fr) repeat(4, minmax(0, 1fr)) 16px;
  align-items: center;
  gap: 16px;
  padding: 12px 16px;
  cursor: pointer;
  list-style: none;
}
summary:focus-visible {
  outline-offset: -2px;
}
summary::-webkit-details-marker {
  display: none;
}
summary:hover,
.inventory-service[open] summary {
  background: var(--sunken);
}
.service-name {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
  min-width: 0;
  overflow-wrap: anywhere;
}
.service-flag {
  color: var(--warning);
  font-size: var(--text-xs);
  font-weight: 700;
}
.service-stat {
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.service-stat b {
  font-size: var(--text-base);
}
.service-stat[data-attention='true'] b {
  color: var(--warning);
}
.service-stat-label {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
.service-imported {
  grid-column: span 3;
  color: var(--muted);
  font-size: var(--text-sm);
  text-align: right;
}
.service-chevron {
  width: 16px;
  height: 16px;
  color: var(--faint);
  transition: transform 0.15s;
}
.inventory-service[open] .service-chevron {
  transform: rotate(90deg);
}
.inventory-note {
  color: var(--muted);
}
.inventory-service-body {
  display: grid;
  gap: 22px;
  padding: 4px 16px 20px;
  border-top: 1px solid var(--line);
  background: var(--sunken);
}
h3 {
  margin: 14px 0 6px;
  font-size: var(--text-base);
}
h4 {
  margin: 0 0 8px;
  font-size: var(--text-sm);
  font-weight: 700;
}
.inventory-group {
  margin-top: 14px;
}
.inventory-help {
  max-width: 78ch;
  margin: 0 0 8px;
  color: var(--muted);
  font-size: var(--text-sm);
}
.inventory-facts {
  display: grid;
  gap: 6px;
  margin: 12px 0 0;
  font-size: var(--text-sm);
}
.inventory-facts > div {
  display: grid;
  grid-template-columns: minmax(0, 10rem) minmax(0, 1fr);
  gap: 2px 14px;
}
.inventory-facts dt {
  color: var(--muted);
}
.inventory-facts dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.inventory-line {
  display: block;
}
.inventory-ecosystem {
  margin-left: 6px;
  color: var(--muted);
  font-size: var(--text-xs);
  font-weight: 400;
}
@media (--phone) {
  summary {
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px 10px;
    padding: 12px;
  }
  .service-name {
    grid-row: 1;
    grid-column: 1 / 4;
  }
  .service-chevron {
    grid-row: 1;
    grid-column: 4;
    justify-self: end;
  }
  .service-stat {
    display: grid;
    text-align: left;
  }
  .service-stat-label {
    position: static;
    width: auto;
    height: auto;
    overflow: visible;
    clip-path: none;
    color: var(--muted);
    font-size: var(--text-xs);
    white-space: normal;
  }
  .service-imported {
    grid-column: 2 / -1;
    text-align: left;
  }
  .inventory-facts > div {
    grid-template-columns: minmax(0, 1fr);
  }
  .inventory-service-body {
    padding-inline: 12px;
  }
}
</style>
