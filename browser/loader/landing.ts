import catalog from '../../validation/public/catalog-comparison.json'
import source from '../../validation/public/source-comparison.json'
import { element, route } from './ui.ts'

// Keep shared dashboard links and a suggested relay address without opening any connection.
const demo = new URL('demo.html', location.href)
element('proxy-command', HTMLElement).append(` --origin ${location.origin}`)
const wisp = new URLSearchParams(location.search).get('wisp')
if (wisp !== null && wisp !== '') {
  demo.searchParams.set('wisp', wisp)
}
for (const link of document.querySelectorAll<HTMLAnchorElement>('.launch')) {
  link.href = demo.href + link.hash
}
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

const charts = element('charts', HTMLElement)
element('catalog-tools', HTMLElement).textContent = `Syft v${catalog.syft.version}`
element('cold-tools', HTMLElement).textContent =
  `Docker ${source.tools.docker} · Syft v${source.tools.syft.version}`
element('trials', HTMLElement).textContent = String(catalog.method.trials)
element('cold-trials', HTMLElement).textContent = String(source.method.trials)
const template = element('chart', HTMLTemplateElement)
const nativeButton = element('catalog', HTMLButtonElement)
const coldButton = element('cold', HTMLButtonElement)

function timeRange(samples: number[]): string {
  return `${Math.min(...samples).toFixed(1)}–${Math.max(...samples).toFixed(1)} s`
}

function plot(cold: boolean): void {
  nativeButton.setAttribute('aria-pressed', String(!cold))
  coldButton.setAttribute('aria-pressed', String(cold))
  element('catalog-detail', HTMLElement).hidden = cold
  element('cold-detail', HTMLElement).hidden = !cold
  element('cold-results', HTMLElement).hidden = !cold
  const cases = cold
    ? source.cases.map((item) => ({
        name: item.name,
        version: source.tools.bomscan.version,
        build: item,
        times: [item.bomscan.wallSeconds, item.dockerSyft.wallSeconds] as const,
      }))
    : catalog.cases.map((item) => ({
        name: item.name,
        version: catalog.engine.version,
        build: null,
        times: [item.auto.medianMs, item.syft.medianMs] as const,
      }))
  const labels = ['Bomscan', cold ? 'Docker + Syft' : 'Syft']
  const max = Math.max(...cases.flatMap((item) => item.times))
  charts.replaceChildren()
  for (const { name, version, times, build } of cases) {
    const chart = document.importNode(template.content, true)
    const speed = document.createElement('span')
    if (cold) {
      const saved = Math.round(100 * (1 - times[0] / times[1]))
      speed.textContent =
        saved === 0 ? 'Within 1%' : `${Math.abs(saved)}% ${saved > 0 ? 'less' : 'more'} time`
      speed.classList.toggle('neutral', saved <= 0)
    } else {
      speed.textContent = `${(times[1] / times[0]).toFixed(2)}× faster`
    }
    chart.querySelector('h3')?.append(name, speed)
    const rows = chart.querySelectorAll('.bar')
    for (const [index, time] of times.entries()) {
      const row = rows.item(index)
      row.querySelector('span')?.append(labels[index] ?? '')
      row.querySelector('b')?.append(cold ? `${time.toFixed(1)} s` : `${Math.round(time)} ms`)
      row.querySelector('i')?.style.setProperty('--width', `${(100 * time) / max}%`)
    }
    const detail = document.createElement('small')
    detail.append(`Bomscan v${version}`)
    if (build !== null) {
      const { bomscan, dockerSyft, packages } = build
      const total = packages.shared + packages.bomscanOnly.length + packages.syftOnly.length
      detail.append(
        ` · ${timeRange(bomscan.samplesSeconds)}`,
        document.createElement('br'),
        `Docker + Syft · ${timeRange(dockerSyft.samplesSeconds)}`,
        document.createElement('br'),
        `${packages.shared} of ${total} package IDs matched`,
      )
    }
    chart.querySelector('.chart')?.append(detail)
    charts.append(chart)
  }
}

nativeButton.addEventListener('click', () => {
  plot(false)
})
coldButton.addEventListener('click', () => {
  plot(true)
})
plot(false)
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
