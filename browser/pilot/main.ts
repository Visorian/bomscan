import type { BuildMessage, Project } from './run.ts'

const projects: Record<Project, string> = { coredns: 'CoreDNS', mailpit: 'Mailpit', umami: 'Umami' }
const buttons = new Map<Project, HTMLButtonElement>()

function element(selector: string): HTMLElement {
  const match = document.querySelector<HTMLElement>(selector)
  if (match === null) {
    throw new Error(`Missing pilot element ${selector}`)
  }
  return match
}

let cancel: (() => void) | undefined
const panel = element('.log')
const status = element('#status')
const clock = element('time')
const output = element('pre')

function append(message: string): void {
  output.append(message, '\n')
  output.scrollTop = output.scrollHeight
}

function download(file: File, label: string) {
  const link = document.createElement('a')
  link.download = file.name
  link.href = URL.createObjectURL(file)
  link.textContent = label
  return link
}

function setButtons(active?: Project): void {
  for (const [id, button] of buttons) {
    const action = active === id ? 'Cancel' : 'Build'
    button.textContent = action
    button.ariaLabel = `${action} ${projects[id]}`
    button.disabled = active !== undefined && active !== id
  }
}

function build(id: Project): () => void {
  const name = projects[id]
  const row = element(`#${id} > div`)
  const previous = row.querySelector('footer')
  for (const link of previous?.querySelectorAll('a') ?? []) {
    URL.revokeObjectURL(link.href)
  }
  previous?.remove()
  setButtons(id)
  status.textContent = `Building ${name}`
  panel.dataset['state'] = 'running'
  output.textContent = ''
  const started = performance.now()
  function tick(): void {
    clock.textContent = `${((performance.now() - started) / 1000).toFixed(1)} s`
  }
  tick()
  const timer = globalThis.setInterval(tick, 250)
  const worker = new Worker('run.js', { type: 'module' })
  function finish(state: 'done' | 'error' | 'cancelled', message: string): void {
    worker.terminate()
    globalThis.clearInterval(timer)
    tick()
    panel.dataset['state'] = state
    status.textContent = `${name} · ${message}`
    cancel = undefined
    setButtons()
  }
  worker.addEventListener('error', (event) => {
    append(event.message || 'The build worker stopped unexpectedly.')
    finish('error', 'Build failed')
  })
  worker.addEventListener('message', ({ data }: MessageEvent<BuildMessage>) => {
    if ('log' in data) {
      append(data.log)
    } else if ('error' in data) {
      append(data.error)
      finish('error', 'Build failed')
    } else {
      const links = document.createElement('footer')
      const summary = `${String(data.components)} components`
      const size = (data.artifact.size / 1024 ** 2).toFixed(1)
      links.append(
        summary,
        download(data.artifact, `${data.artifact.name} (${size} MiB)`),
        download(data.sbom, 'CycloneDX JSON'),
      )
      row.append(links)
      append(`Bomscan found ${summary} in ${data.artifact.name}.`)
      finish('done', 'Build and scan complete')
    }
  })
  worker.postMessage(id, [])
  return () => {
    append('Stopped by user.')
    finish('cancelled', 'Cancelled')
  }
}

function connect(project: Project): void {
  const button = element(`#${project} button`)
  if (!(button instanceof HTMLButtonElement)) {
    throw new TypeError('Expected a build button.')
  }
  buttons.set(project, button)
  button.addEventListener('click', () => {
    if (cancel) {
      cancel()
    } else {
      cancel = build(project)
    }
  })
}

connect('coredns')
connect('mailpit')
connect('umami')
