import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'
import { configDefaults } from 'vitest/config'

export default defineConfig({
  build: { target: 'es2023' },
  // Lightning CSS compiles the named breakpoints in src/styles/media.css.
  css: { lightningcss: { drafts: { customMedia: true } }, transformer: 'lightningcss' },
  define: { __VUE_OPTIONS_API__: false, __VUE_PROD_DEVTOOLS__: false },
  plugins: [vue()],
  // The browser build runs its own tests with Bun (`bun run --cwd browser check`).
  test: { exclude: [...configDefaults.exclude, 'browser/**'] },
})
