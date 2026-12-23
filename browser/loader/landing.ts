import browser from '../../validation/public/browser-builds.json'
import catalog from '../../validation/public/catalog-comparison.json'
import source from '../../validation/public/source-comparison.json'
import { element, route } from './ui.ts'

const demo = new URL('demo.html', location.href)
if (route.test(location.hash)) {
  location.replace(demo.href + location.hash)
}

const replay = element('replay', HTMLElement)
const playback = element('playback', HTMLButtonElement)
const lines = [...element('log', HTMLOListElement).children]
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)')
const STEP_MS = 1100
let step = 0
let timer: ReturnType<typeof setInterval> | undefined

function renderStep(): void {
  const percent = `${Math.round((100 * step) / lines.length)}%`
  for (const [index, line] of lines.entries()) {
    line.classList.toggle('done', index < step)
    line.classList.toggle('current', index === step)
  }
  element('fill', HTMLElement).style.width = percent
  element('percent', HTMLElement).textContent = percent
  const finished = step === lines.length
  replay.classList.toggle('finished', finished)
  playback.hidden = finished
  element('stage', HTMLElement).textContent = finished
    ? '203 components · CycloneDX 1.6'
    : 'Scanning image'
}

function play(running: boolean): void {
  clearInterval(timer)
  timer = undefined
  playback.title = running ? 'Pause simulation' : 'Play simulation'
  playback.setAttribute('aria-label', playback.title)
  replay.classList.toggle('paused', !running)
  if (running) {
    timer = globalThis.setInterval(() => {
      step += 1
      if (step === lines.length) {
        play(false)
      } else {
        renderStep()
      }
    }, STEP_MS)
  }
  renderStep()
}

function respectMotion(): void {
  step = reducedMotion.matches ? lines.length : 0
  play(!reducedMotion.matches)
}

respectMotion()
reducedMotion.addEventListener('change', respectMotion)
playback.addEventListener('click', () => {
  play(timer === undefined)
})
element('restart', HTMLButtonElement).addEventListener('click', () => {
  step = 0
  play(true)
})

type View = 'catalog' | 'cold' | 'browser'

interface Bar {
  label: string
  time: number
  text: string
}

interface Chart {
  name: string
  note: string
  /** Green marks a lead over the other tool. */
  leads?: boolean
  bars: Bar[]
  details: string[]
}

const charts = element('charts', HTMLElement)
element('catalog-tools', HTMLElement).textContent = `Syft v${catalog.syft.version}`
element('cold-tools', HTMLElement).textContent =
  `Docker ${source.tools.docker} · Syft v${source.tools.syft.version}`
element('browser-tools', HTMLElement).textContent = `Chrome ${browser.chrome}`
element('trials', HTMLElement).textContent = String(catalog.method.trials)
element('cold-trials', HTMLElement).textContent = String(source.method.trials)
element('browser-trials', HTMLElement).textContent = String(browser.method.trials)
const chartTemplate = element('chart', HTMLTemplateElement)
const barTemplate = element('bar', HTMLTemplateElement)

function timeRange(samples: number[]): string {
  return `${Math.min(...samples).toFixed(1)}–${Math.max(...samples).toFixed(1)} s`
}

function milliseconds(label: string, time: number): Bar {
  return { label, time, text: `${Math.round(time)} ms` }
}

function seconds(label: string, time: number): Bar {
  return { label, time, text: `${time.toFixed(1)} s` }
}

function catalogChart({ name, auto, syft }: (typeof catalog.cases)[number]): Chart {
  return {
    name,
    note: `${(syft.medianMs / auto.medianMs).toFixed(2)}× faster`,
    leads: true,
    bars: [milliseconds('Bomscan', auto.medianMs), milliseconds('Syft', syft.medianMs)],
    details: [`Bomscan v${catalog.engine.version}`],
  }
}

function coldChart({ name, bomscan, dockerSyft, packages }: (typeof source.cases)[number]): Chart {
  const saved = Math.round(100 * (1 - bomscan.wallSeconds / dockerSyft.wallSeconds))
  const total = packages.shared + packages.bomscanOnly.length + packages.syftOnly.length
  return {
    name,
    note: saved === 0 ? 'Within 1%' : `${Math.abs(saved)}% ${saved > 0 ? 'less' : 'more'} time`,
    leads: saved > 0,
    bars: [
      seconds('Bomscan', bomscan.wallSeconds),
      seconds('Docker + Syft', dockerSyft.wallSeconds),
    ],
    details: [
      `Bomscan v${source.tools.bomscan.version} · ${timeRange(bomscan.samplesSeconds)}`,
      `Docker + Syft · ${timeRange(dockerSyft.samplesSeconds)}`,
      `${packages.shared} of ${total} package IDs matched`,
    ],
  }
}

function browserChart(item: (typeof browser.cases)[number]): Chart {
  return {
    name: item.name,
    note: item.note,
    bars: [seconds('Browser', item.wallSeconds)],
    details: [
      `${item.tag} · ${timeRange(item.samplesSeconds)}`,
      item.coverage,
      `${Math.round(item.downloadedBytes / 1e6)} MB downloaded in total`,
    ],
  }
}

const views: Record<View, Chart[]> = {
  catalog: catalog.cases.map((item) => catalogChart(item)),
  cold: source.cases.map((item) => coldChart(item)),
  browser: browser.cases.map((item) => browserChart(item)),
}

function renderChart({ name, note, leads, bars, details }: Chart, max: number): DocumentFragment {
  const chart = document.importNode(chartTemplate.content, true)
  const label = document.createElement('span')
  label.textContent = note
  label.classList.toggle('neutral', leads !== true)
  chart.querySelector('h3')?.append(name, label)
  const body = chart.querySelector('.chart')
  for (const { label: tool, time, text } of bars) {
    const row = document.importNode(barTemplate.content, true)
    row.querySelector('span')?.append(tool)
    row.querySelector('b')?.append(text)
    row.querySelector('i')?.style.setProperty('--width', `${(100 * time) / max}%`)
    body?.append(row)
  }
  const small = document.createElement('small')
  small.textContent = details.join('\n')
  body?.append(small)
  return chart
}

const benchmarks = document.querySelectorAll<HTMLButtonElement>('button[data-view]')
function plot(view: View): void {
  for (const button of benchmarks) {
    button.setAttribute('aria-pressed', String(button.dataset['view'] === view))
  }
  for (const text of document.querySelectorAll<HTMLElement>('p[data-view]')) {
    text.hidden = text.dataset['view'] !== view
  }
  charts.dataset['view'] = view
  const max = Math.max(...views[view].flatMap(({ bars }) => bars.map(({ time }) => time)))
  charts.replaceChildren(...views[view].map((chart) => renderChart(chart, max)))
}

for (const view of ['catalog', 'cold', 'browser'] as const) {
  element(view, HTMLButtonElement).addEventListener('click', () => {
    plot(view)
  })
}
plot('catalog')
const observer = new IntersectionObserver((entries) => {
  if (entries.some((entry) => entry.isIntersecting)) {
    charts.classList.add('visible')
    observer.disconnect()
  }
})
observer.observe(charts)

const methods = document.querySelectorAll<HTMLButtonElement>('[data-panel]')
function install(method: string): void {
  for (const button of methods) {
    const panel = button.dataset['panel'] ?? ''
    button.setAttribute('aria-pressed', String(panel === method))
    element(panel, HTMLElement).hidden = panel !== method
  }
}
for (const button of methods) {
  button.addEventListener('click', () => {
    const method = button.dataset['panel'] ?? ''
    install(method)
    history.replaceState(null, '', `#${method}`)
  })
}
function openInstallLink(): void {
  const method = location.hash === '#install' ? 'cli' : location.hash.slice(1)
  if ([...methods].some((button) => button.dataset['panel'] === method)) {
    install(method)
    element('install', HTMLElement).scrollIntoView()
  }
}
openInstallLink()
globalThis.addEventListener('hashchange', openInstallLink)

const manager = element('manager', HTMLSelectElement)
function showInstallCommand(): void {
  for (const panel of document.querySelectorAll<HTMLElement>('[data-manager]')) {
    panel.hidden = panel.dataset['manager'] !== manager.value
  }
}
manager.addEventListener('change', showInstallCommand)
showInstallCommand()

const whitespace = /\s+/gu
async function copyCommand(button: HTMLButtonElement, code: HTMLElement): Promise<void> {
  const status = element('copy-status', HTMLElement)
  try {
    const text = code.textContent.trim()
    await navigator.clipboard.writeText(
      code instanceof HTMLPreElement ? text : text.replaceAll(whitespace, ' '),
    )
    status.textContent = 'Copied to clipboard'
    button.textContent = 'Copied'
  } catch {
    globalThis.getSelection()?.selectAllChildren(code)
    status.textContent = 'Text selected. Copy it manually.'
    button.textContent = 'Selected'
  }
  globalThis.setTimeout(() => {
    button.textContent = 'Copy'
    status.textContent = ''
  }, 2000)
}

for (const button of document.querySelectorAll<HTMLButtonElement>('.command button')) {
  const code = button.previousElementSibling
  if (code instanceof HTMLElement) {
    if (!button.hasAttribute('aria-label')) {
      button.setAttribute('aria-label', `Copy ${code.textContent}`)
    }
    button.addEventListener('click', () => {
      void copyCommand(button, code)
    })
  }
}
