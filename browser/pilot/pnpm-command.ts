// pnpm needs about half a minute to start in the emulated guest, and most projects
// only use it to run package scripts and binaries. This command covers those and
// loads pnpm for anything else. The guest installs it as /bin/pnpm.
export const pnpmCommand = `#!/bin/bun
import { spawnSync } from 'node:child_process'
import { dirname } from 'node:path'

const args = process.argv.slice(2)
const file = Bun.file('package.json')
const manifest = (await file.exists()) ? await file.json() : {}
const scripts = new Map(Object.entries(manifest.scripts ?? {}))
const path = process.cwd() + '/node_modules/.bin:' + process.env.PATH
// A package script can share its name with one of these pnpm commands.
const commands = /^(?:add|audit|bin|cache|config|create|dedupe|deploy|dlx|env|fetch|i|import|init|install|licenses|link|list|ls|outdated|pack|patch|prune|publish|rebuild|remove|root|run|server|setup|store|unlink|update|version|why)$/

// These settings change how pnpm runs scripts and binaries.
const settings = /^\\s*["']?(?:enable-?pre-?post-?scripts|node-?options|script-?shell|shell-?emulator)\\b/im

async function configured() {
  for (let dir = process.cwd(); dir !== '/'; dir = dirname(dir)) {
    for (const name of ['.npmrc', 'pnpm-workspace.yaml']) {
      const config = Bun.file(dir + '/' + name)
      if ((await config.exists()) && settings.test(await config.text())) return true
    }
  }
  return false
}

function variables(value, prefix, env) {
  for (const [key, entry] of Object.entries(value ?? {})) {
    const name = (prefix + key).replace(/[^a-zA-Z0-9_]/g, '_')
    if (entry && typeof entry === 'object') variables(entry, name + '_', env)
    else env[name] = String(entry)
  }
  return env
}

function environment(event, script) {
  const { name = '', version = '', config, engines, bin } = manifest
  const inherited = Object.entries(process.env).filter(([key]) => !/^npm_(?!config_|execpath)/.test(key))
  return {
    ...Object.fromEntries(inherited),
    ...variables({ name, version, config: config ?? {}, engines: engines ?? {}, bin: bin ?? {} }, 'npm_package_', {}),
    PATH: path,
    INIT_CWD: process.cwd(),
    NODE: '/bin/node',
    PNPM_SCRIPT_SRC_DIR: process.cwd(),
    npm_lifecycle_event: event,
    npm_lifecycle_script: script,
    npm_node_execpath: '/bin/node',
    npm_package_json: process.cwd() + '/package.json',
  }
}

function run(command, options) {
  const { status, error } = spawnSync(...command, { stdio: 'inherit', ...options })
  if (error) console.error(String(error))
  if (status !== 0) process.exit(status ?? 1)
}

function select(name) {
  const pattern = /^\\/(.+)\\/$/.exec(name)?.[1]
  if (pattern === undefined) return scripts.has(name) ? [name] : []
  return [...scripts.keys()].filter((key) => new RegExp(pattern).test(key))
}

const [first = '', ...rest] = args[0] === 'run' ? args.slice(1) : args
const custom = await configured()
const names = !custom && (args[0] === 'run' || !commands.test(first)) ? select(first) : []
if (names.length > 0) {
  const suffix = rest.map((arg) => " '" + arg.replaceAll("'", "'\\\\''") + "'").join('')
  for (const name of names) {
    for (const event of ['pre' + name, name, 'post' + name]) {
      const script = scripts.get(event)
      // pnpm skips a pre or post script that the script itself mentions.
      if (script === undefined || (event !== name && scripts.get(name).includes(event))) continue
      const text = event === name ? script + suffix : script
      console.log('$ ' + text)
      run(['/bin/sh', ['-c', text]], { env: environment(event, text) })
    }
  }
} else if (!custom && args[0] === 'exec' && args[1] && !args[1].startsWith('-')) {
  run([args[1], args.slice(2)], { env: { ...process.env, PATH: path } })
} else {
  const { status, stdout } = spawnSync('/run/kw/bin/bomscan-pnpm', {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  if (status !== 0) process.exit(1)
  run([stdout.trim(), args])
}
`
