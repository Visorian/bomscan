// pnpm needs about half a minute to start in the emulated guest, and most projects
// only use it to run package scripts and binaries. This command covers those and
// loads pnpm for anything else, including emulated shell scripts it cannot reproduce.
// The guest installs it as /bin/pnpm.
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
const settings = /^\\s*["']?(?:enable-?pre-?post-?scripts|node-?options|script-?shell)\\b/im
const emulator = /^\\s*["']?shell-?emulator\\b/im

async function configured() {
  let config = ''
  for (let dir = process.cwd(); dir !== '/'; dir = dirname(dir)) {
    for (const name of ['.npmrc', 'pnpm-workspace.yaml']) {
      const file = Bun.file(dir + '/' + name)
      if (await file.exists()) config += (await file.text()) + '\\n'
    }
  }
  return { custom: settings.test(config), emulated: emulator.test(config) }
}

// Commands that pnpm's shell emulator or sh handles itself, and shell keywords.
const builtins = new Set(
  (': . [ [[ alias bg break builtin case cd chdir command continue declare do done echo elif else esac eval exec exit ' +
    'export false fg fi for function getopts hash help history if in jobs kill let local printf pwd read readonly ' +
    'return select set shift sleep source test then time times trap true type typeset ulimit umask unalias unset ' +
    'until wait while').split(' '),
)
const plain = /^[\\w@%+=:,./ -]+$/

/**
 * The commands of a script for pnpm's shell emulator, without a shell. Accepts only commands
 * joined by && with plain or quoted words and variable assignments. Undefined for anything else,
 * such as expansions, globs, escapes, pipes and redirections.
 */
function simple(script, extra) {
  const token = /[ \\t]*(?:(&&)|((?:[\\w@%+=:,./-]|'[^']*'|"[^"$\`\\\\]*")+)|$)/y
  const steps = [{ args: [], env: {} }]
  while (token.lastIndex < script.length) {
    const match = token.exec(script)
    if (!match) return undefined
    const [, and, word] = match
    const { args, env } = steps.at(-1)
    if (and) {
      if (args.length === 0) return undefined
      steps.push({ args: [], env: {} })
    } else if (word) {
      const [, name, value = word] = (args.length === 0 && /^([a-zA-Z_]\\w*)=(.*)$/s.exec(word)) || []
      const text = value.replace(/'([^']*)'|"([^"]*)"/g, (_, single, double) => single ?? double)
      if (name) env[name] = text
      else args.push(text)
    }
  }
  if (!steps.every(({ args }) => args[0] && !builtins.has(args[0]))) return undefined
  if (!extra.every((arg) => plain.test(arg))) return undefined
  steps.at(-1).args.push(...extra)
  return steps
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

function run([file, ...args], env, missing = 1) {
  const { status, error } = spawnSync(file, args, { env, stdio: 'inherit' })
  if (error) console.error(String(error))
  if (status !== 0) process.exit(status ?? (error?.code === 'ENOENT' ? missing : 1))
}

function select(name) {
  const pattern = /^\\/(.+)\\/$/.exec(name)?.[1]
  if (pattern === undefined) return scripts.has(name) ? [name] : []
  return [...scripts.keys()].filter((key) => new RegExp(pattern).test(key))
}

const [first = '', ...rest] = args[0] === 'run' ? args.slice(1) : args
const { custom, emulated } = await configured()
const names = !custom && (args[0] === 'run' || !commands.test(first)) ? select(first) : []
const jobs = names.flatMap((name) =>
  ['pre' + name, name, 'post' + name].flatMap((event) => {
    const script = scripts.get(event)
    // pnpm skips a pre or post script that the script itself mentions.
    if (script === undefined || (event !== name && scripts.get(name).includes(event))) return []
    const extra = event === name ? rest : []
    const text = script + extra.map((arg) => " '" + arg.replaceAll("'", "'\\\\''") + "'").join('')
    const steps = emulated ? simple(script, extra) : [{ args: ['/bin/sh', '-c', text], env: {} }]
    return [{ event, steps, text }]
  }),
)
// Check every script before running any of them. pnpm would repeat the first ones.
if (jobs.length > 0 && jobs.every(({ steps }) => steps)) {
  for (const { event, steps, text } of jobs) {
    console.log('$ ' + text)
    for (const step of steps) {
      run(step.args, { ...environment(event, text), PWD: process.cwd(), ...step.env }, 127)
    }
  }
} else if (!custom && args[0] === 'exec' && args[1] && !args[1].startsWith('-')) {
  run(args.slice(1), { ...process.env, PATH: path })
} else {
  const { status, stdout } = spawnSync('/run/kw/bin/bomscan-pnpm', {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  if (status !== 0) process.exit(1)
  run([stdout.trim(), ...args], process.env)
}
`
