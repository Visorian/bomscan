import { test } from 'bun:test'
import assert from 'node:assert/strict'

import { javascriptPlan } from '../pilot/javascript.ts'
import { compileVueSfc } from '../pilot/vue-sfc.ts'

test('extracts script imports from Options API and ignores script-like text inside template and comments', () => {
  const sfc = `
<!-- <script>import fake from 'ignored-comment'</script> -->
<template>
  <div>
    <template v-if="ok"><pre>&lt;script&gt;</pre></template>
    <span><script>import nested from 'ignored-template'</script></span>
  </div>
</template>
<script>
import Modal from '@/components/Modal.vue'
import yaml from 'js-yaml'
export default {
  name: 'App',
  components: { Modal },
  methods: { parse: yaml.load },
}
</script>
<style lang="scss">
@import '@/styles/global.scss';
</style>
`
  const compiled = compileVueSfc(sfc)
  assert.ok(compiled.includes("import Modal from '@/components/Modal.vue'"))
  assert.ok(compiled.includes("import yaml from 'js-yaml'"))
  assert.equal(compiled.includes('ignored-comment'), false)
  assert.equal(compiled.includes('ignored-template'), false)
  assert.equal(compiled.includes('global.scss'), false)
})

test('preserves script setup value bindings used only in the template and skips type-only imports', () => {
  const sfc = `
<script setup lang="ts" vapor>
import type { PropType } from 'vue'
import { ref, type Ref } from 'vue'
import Child from './Child.vue'
import * as utils from './utils.ts'
import defaults from './assets/defaults.yml?raw'

const count: Ref<number> = ref(0)
defineProps<{ title: string }>()
</script>
<template><Child>{{ defaults }}</Child></template>
`
  const compiled = compileVueSfc(sfc)
  assert.ok(compiled.includes("import defaults from './assets/defaults.yml'"))
  assert.equal(compiled.includes('?raw'), false)
  assert.ok(compiled.includes('export default ['))
  assert.ok(compiled.includes('Child'))
  assert.ok(compiled.includes('utils'))
  assert.ok(compiled.includes('defaults'))
  assert.ok(compiled.includes('ref'))
  const exportOffset = compiled.lastIndexOf('export default')
  assert.equal(compiled.indexOf('PropType', exportOffset), -1)
  assert.equal(compiled.indexOf('Ref', exportOffset), -1)
  assert.equal(compiled.includes('<template>'), false)
  assert.equal(compiled.includes('<script'), false)
})

test('handles template-only SFCs, dual script blocks, and external script src', () => {
  assert.equal(compileVueSfc('<template><div>Empty</div></template>'), 'export default {}\n')

  const dual = compileVueSfc(`
<script lang="ts">
export const meta = { keep: true }
</script>
<script setup lang="ts">
import { computed } from 'vue'
const value = computed(() => 1)
</script>
`)
  assert.ok(dual.includes('export const meta'))
  assert.ok(dual.includes('export default [computed]'))

  const external = compileVueSfc('<script src="./logic.ts"></script><template><div/></template>')
  assert.ok(external.includes('export * from "./logic.ts"'))
  assert.ok(external.includes('export { default } from "./logic.ts"'))
})

test('selects esm output for plain .js entries that use ES module syntax without type module', () => {
  const encoder = new TextEncoder()
  const project = new Map([
    ['package.json', encoder.encode('{"name":"vue-app"}')],
    [
      'src/main.js',
      encoder.encode("import App from './App.vue'\nconst dev = import.meta.env.DEV\n"),
    ],
  ])
  const plan = javascriptPlan(project, '')
  assert.deepEqual(plan.groups.get('esm'), ['./src/main.js'])
  assert.equal(plan.groups.has('cjs'), false)
})
