import { createApp, vaporInteropPlugin } from 'vue'

import App from './App.vue'
import { pages } from './composables/engine.ts'

import './style.css'

createApp(App).use(vaporInteropPlugin).mount('#app')

// Earlier versions of the hosted app registered a worker here, which would outlive its removal.
if (pages && 'serviceWorker' in navigator) {
  const scope = new URL('.', location.href).href
  const registration = await navigator.serviceWorker.getRegistration(scope)
  if (registration?.scope === scope) {
    await registration.unregister()
  }
}
