<script setup lang="ts" vapor>
import type { FeedImage, RepositoryBuild } from '../../../shared/findings-model.ts'
import { artifactLabels, buildOutcome, buildScope, skippedScript } from '../../utils/build-scans.ts'
import { plural } from '../../utils/findings-order.ts'
import AppIcon from '../app/AppIcon.vue'
import { SHORT_SHA } from './finding-row.ts'

const { build, images, lockfiles } = defineProps<{
  readonly build: RepositoryBuild
  readonly images: readonly FeedImage[]
  /** Lockfiles that the build read. */
  readonly lockfiles: readonly string[]
}>()
</script>

<template>
  <section class="build-coverage" aria-labelledby="build-coverage-heading">
    <h2 id="build-coverage-heading">
      {{ buildOutcome(build) }} of <code>{{ build.sha.slice(0, SHORT_SHA) }}</code>
    </h2>
    <p v-if="skippedScript(build)" class="notice" role="status">
      <AppIcon name="warning" /><span>{{ skippedScript(build) }}</span>
    </p>
    <dl v-if="images.length || lockfiles.length">
      <div v-for="image in images" :key="image.service">
        <dt>{{ image.artifact ? artifactLabels[image.artifact] : image.service }}</dt>
        <dd>
          <b>{{ plural(image.components, 'component') }}</b>
          <span>{{ buildScope(image, build) }}</span>
        </dd>
      </div>
      <div v-for="path in lockfiles" :key="path">
        <dt>{{ artifactLabels.lockfile }}</dt>
        <dd>
          <code>{{ path }}</code>
          <span>Pinned versions, which the build may not install or ship.</span>
        </dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
@import '../../styles/media.css';
.build-coverage {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
  margin-bottom: 16px;
  padding: 12px 16px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background: var(--surface);
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
h2 {
  margin: 0;
  font-size: var(--text-base);
}
dl {
  display: grid;
  gap: 8px;
  margin: 0;
}
dl > div {
  display: grid;
  grid-template-columns: minmax(0, 11rem) minmax(0, 1fr);
  gap: 2px 14px;
}
dt {
  font-weight: 600;
}
dd {
  display: grid;
  gap: 2px;
  margin: 0;
}
dd span {
  max-width: 90ch;
  color: var(--muted);
}
@media (--phone) {
  dl > div {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
