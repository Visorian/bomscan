import { computed, nextTick, onMounted, onScopeDispose, ref, shallowRef } from 'vue'
import type { Ref, ShallowRef } from 'vue'

import { pages } from './engine.ts'

const sections = [
  {
    icon: 'M12 3l7 3v5.5c0 4.4-2.9 7.9-7 9.5-4.1-1.6-7-5.1-7-9.5V6l7-3m-3 9 2 2 4-4',
    id: 'findings',
    label: 'Findings',
  },
  {
    icon: 'M12 3 3 7.5l9 4.5 9-4.5L12 3M3 12l9 4.5 9-4.5M3 16.5 12 21l9-4.5',
    id: 'inventory',
    label: 'Inventory',
  },
  {
    icon: 'm9.5 3-.6 2.3-2 .9-2.2-.7-2.5 4.3 1.7 1.6v2.3L2.2 15l2.5 4.3 2.2-.6 2 .9.6 2.4h5l.6-2.4 2-.9 2.2.6 2.5-4.3-1.7-1.3v-2.3l1.7-1.6-2.5-4.3-2.2.7-2-.9-.6-2.3h-5ZM15 12.5a3 3 0 1 0-6 0 3 3 0 0 0 6 0',
    id: 'settings',
    label: 'Settings',
  },
] as const
type Section = (typeof sections)[number]['id']

const settingsItems = [
  {
    id: 'settings-computed',
    label: 'Computed SBOMs',
    icon: 'm2 5 6-3 6 3v6l-6 3-6-3zM2 5l6 3 6-3M8 8v6',
  },
  {
    id: 'settings-github',
    label: 'GitHub access',
    icon: 'M3 4a1.5 1.5 0 1 0 3 0 1.5 1.5 0 1 0-3 0M3 12a1.5 1.5 0 1 0 3 0 1.5 1.5 0 1 0-3 0M10 4a1.5 1.5 0 1 0 3 0 1.5 1.5 0 1 0-3 0M4.5 5.5v5M11.5 5.5c0 3.5-7 2.5-7 5',
  },
  { id: 'settings-imports', label: 'Images and SBOMs', icon: 'M8 2v8m-3-3 3 3 3-3M2 10v3h12v-3' },
  { id: 'settings-workspaces', label: 'Service workspaces', icon: 'M2 4h5l1 2h6v7H2z' },
] as const

/** The hosted app has no server to build Dockerfiles on or to share a workspace with. */
const serverOnly = new Set<string>(['settings-computed', 'settings-workspaces'])
const settingsSections = settingsItems.filter((entry) => !pages || !serverOnly.has(entry.id))

interface Navigation {
  readonly currentSetting: Readonly<Ref<string>>
  readonly activeSection: Ref<Section>
  /** Whether the address asks for the connected repositories, a dialog over Findings. */
  readonly addingRepositories: Readonly<Ref<boolean>>
  readonly mobile: Ref<boolean>
  readonly menuOpen: Ref<boolean>
  /** Pages shown so far. They stay mounted, so Settings keeps unsaved drafts across tabs. */
  readonly visited: ShallowRef<ReadonlySet<Section>>
  readonly navigate: (section: Section) => void
}

/** What ends a page's name in an address: a path after it, or the rest of one of its anchors. */
const PAGE_END = /[/-]/u

/** The page an address names. A page's own anchors, such as #settings-github, belong to it. */
function sectionOf(hash: string): Section | null {
  const [target = ''] = hash.slice(1).split(PAGE_END)
  return sections.find((entry) => entry.id === target)?.id ?? null
}

/** Each section is its own page, addressed by the location hash. */
export function useNavigation(): Navigation {
  const hash = ref(location.hash)
  const currentSetting = computed(
    () =>
      settingsSections.find((part) => `#${part.id}` === hash.value)?.id ??
      settingsSections[0]?.id ??
      '',
  )
  const activeSection = ref<Section>('findings')
  const addingRepositories = computed(() => hash.value === '#repositories')
  const visited = shallowRef<ReadonlySet<Section>>(new Set(['findings']))
  const controller = new AbortController()
  // Matches --tablet. The mobile menu shares the Findings repository controls.
  const tablet = matchMedia('(max-width: 900px)')
  const mobile = ref(tablet.matches)
  const menuOpen = ref(false)

  async function select(section: Section): Promise<void> {
    hash.value = location.hash
    const fromMenu = menuOpen.value
    menuOpen.value = false
    if (!visited.value.has(section)) {
      visited.value = new Set([...visited.value, section])
    }
    const changed = activeSection.value !== section
    activeSection.value = section
    await nextTick()
    if (location.hash === '#findings-add') {
      document.querySelector<HTMLElement>('#findings-add')?.focus()
      return
    }
    if ((!changed && !fromMenu) || controller.signal.aborted || activeSection.value !== section) {
      return
    }
    // The page takes focus, so keyboard and screen reader users continue on it.
    document.querySelector<HTMLElement>(`#${section}`)?.focus({ preventScroll: true })
    if (changed) {
      scrollTo({ behavior: 'instant', top: 0 })
    }
  }
  function navigate(section: Section): void {
    if (location.hash !== `#${section}`) {
      history.pushState(null, '', `#${section}`)
    }
    void select(section)
  }
  function readLocation(): void {
    void select(sectionOf(location.hash) ?? 'findings')
  }
  onMounted(() => {
    tablet.addEventListener(
      'change',
      () => {
        mobile.value = tablet.matches
        menuOpen.value = false
      },
      { signal: controller.signal },
    )
    addEventListener('hashchange', readLocation, { signal: controller.signal })
    readLocation()
  })
  onScopeDispose(() => {
    controller.abort()
  })
  return { activeSection, addingRepositories, currentSetting, mobile, menuOpen, navigate, visited }
}

export { sections, settingsSections }
export type { Section }
