import type { BuildRequest } from './repository.ts'
import type { BuildMessage } from './run.ts'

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

const form = document.querySelector<HTMLFormElement>('main form')
const button = element('main button')
const dialog = document.querySelector('dialog')
const fileURL = element('#file-url')
const links = element('footer')

function busy(active: boolean): void {
  button.textContent = active ? 'Cancel' : 'Build and scan'
  button.dataset['busy'] = String(active)
  for (const input of document.querySelectorAll<HTMLInputElement | HTMLSelectElement>(
    'input, select',
  )) {
    input.disabled = active
  }
}

function build(request: BuildRequest): () => void {
  for (const link of links.querySelectorAll('a')) {
    URL.revokeObjectURL(link.href)
  }
  links.hidden = true
  links.replaceChildren()
  busy(true)
  status.textContent = 'Building and scanning'
  panel.dataset['state'] = 'running'
  output.textContent = ''
  const started = performance.now()
  function tick(): void {
    clock.textContent = `${((performance.now() - started) / 1000).toFixed(1)} s`
  }
  tick()
  const timer = globalThis.setInterval(tick, 250)
  const lifecycle = new AbortController()
  const worker = new Worker('run.js', { type: 'module' })
  const deadline =
    request.scripts === 'run'
      ? undefined
      : globalThis.setTimeout(
          () => {
            append(
              'Reached the ten-minute limit. Choose a smaller project directory or a specific entry point.',
            )
            finish('cancelled', 'Time limit reached')
          },
          10 * 60 * 1000,
        )
  function finish(state: 'done' | 'error' | 'cancelled', message: string): void {
    worker.terminate()
    lifecycle.abort()
    dialog?.close('deny')
    globalThis.clearInterval(timer)
    globalThis.clearTimeout(deadline)
    tick()
    panel.dataset['state'] = state
    status.textContent = message
    cancel = undefined
    busy(false)
  }
  worker.addEventListener('error', (event) => {
    append(event.message || 'The build worker stopped unexpectedly.')
    finish('error', 'Build failed')
  })
  worker.addEventListener('message', ({ data }: MessageEvent<BuildMessage>) => {
    if ('approval' in data) {
      if (!dialog) {
        finish('error', 'Missing download controls')
        return
      }
      fileURL.textContent = data.approval
      status.textContent = 'Waiting for download approval'
      dialog.returnValue = 'deny'
      dialog.addEventListener(
        'close',
        () => {
          status.textContent = 'Building and scanning'
          worker.postMessage(dialog.returnValue === 'allow' ? data.approval : null, [])
        },
        { once: true, signal: lifecycle.signal },
      )
      dialog.showModal()
    } else if ('log' in data) {
      append(data.log)
    } else if ('error' in data) {
      append(data.error)
      finish('error', 'Build failed')
    } else {
      for (const result of data.outputs) {
        let summary = 'Unscanned'
        if (result.components !== undefined) {
          summary =
            result.components === 1 ? '1 component' : `${String(result.components)} components`
        }
        const bytes = result.artifact.size
        const size =
          bytes < 1024 ** 2 ? `${String(bytes)} bytes` : `${(bytes / 1024 ** 2).toFixed(1)} MiB`
        const coverage = document.createElement('p')
        coverage.textContent = result.scope
        links.append(
          coverage,
          `${summary} · ${data.sha.slice(0, 10)}`,
          download(result.artifact, `${result.artifact.name} (${size})`),
        )
        if (result.sbom) {
          links.append(download(result.sbom, 'CycloneDX JSON'))
          append(`${result.sbom.name} · ${summary}`)
        }
      }
      links.hidden = false
      finish('done', 'Artifact scan complete')
    }
  })
  worker.postMessage(request, [])
  return () => {
    append('Stopped by user.')
    finish('cancelled', 'Cancelled')
  }
}

if (!form) {
  throw new Error('Missing build controls.')
}
form.addEventListener('submit', (event) => {
  event.preventDefault()
  if (cancel) {
    cancel()
    return
  }
  const values = new FormData(form)
  const read = (field: string) => {
    const value = values.get(field)
    return typeof value === 'string' ? value.trim() : ''
  }
  const scripts = read('scripts')
  cancel = build({
    repository: read('repository'),
    ref: read('ref'),
    directory: read('directory'),
    entry: read('entry'),
    scripts: scripts === 'run' || scripts === 'skip' ? scripts : 'auto',
  })
})
