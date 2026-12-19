import { array, fields, number, parse, string } from '../../shared/json.ts'

const variable = /^(\w+) = (\d+)$/gmu
const block = /^(passwd|group|home)\(\n[\s\S]*?^ {4}(?:entries|dirs) = (\[[\s\S]*?^ {4}\]),/gmu
const comment = / +#.*$/gmu
const symbol = /: ([A-Z]+)(?=\s*[,}])/gu
const trailingComma = /,\s*([\]}])/gu
const osRelease = /^OS_RELEASE = dict\(\n([\s\S]*?)^\)/mu
const releaseRule = /^ {4}os_release\(\n([\s\S]*?)^ {4}\)/mu
const explicitMode = /^ {8}mode = (.+),$/mu
const octal = /^"0([0-7]{3})"$/u
const value = /^ {4}(\w+) = ("[^"\n]*"),$/u
const home = /^\/[\w-]+(?:\/[\w-]+)*$/u
const mode = /^[0-7]{3}$/u

function id(n: unknown) {
  const v = number(n)
  if (!Number.isSafeInteger(v) || v < 0) {
    throw new Error('Invalid Distroless numeric user or group.')
  }
  return String(v)
}

// Parse only literal entries from the upstream common rules. Neither Starlark
// nor project text runs as shell code in the guest.
export function commonFiles(
  common: string,
  variables: string,
  version: string,
  codename: string,
): {
  passwd: string
  group: string
  release: string
  releaseMode: string
  homes: string[]
} {
  const constants = new Map([...variables.matchAll(variable)].map(([, name, n]) => [name, n]))
  const entries = new Map<string, ReadonlyMap<string, unknown>[]>()
  for (const [, name, body] of common.matchAll(block)) {
    const literal = string(body)
      .replaceAll(comment, '')
      .replaceAll(symbol, (_, key: string) => `: ${string(constants.get(key))}`)
      .replaceAll(trailingComma, '$1')
    entries.set(
      string(name),
      array(parse(literal)).map((item) => fields(item)),
    )
  }
  function rows(kind: string) {
    const items = entries.get(kind)
    if (!items || items.length === 0) {
      throw new Error(`Missing Distroless ${kind} entries.`)
    }
    return items
  }
  const passwd = rows('passwd')
    .map((item) =>
      [
        string(item.get('username')),
        string(item.get('password')),
        id(item.get('uid')),
        id(item.get('gid')),
        array(item.get('gecos'))
          .map((v) => string(v))
          .join(','),
        string(item.get('home')),
        string(item.get('shell')),
      ].join(':'),
    )
    .join('\n')
  const group = rows('group')
    .map((item) =>
      [string(item.get('name')), string(item.get('password')), id(item.get('gid')), ''].join(':'),
    )
    .join('\n')
  const homes = rows('home').flatMap((item) => {
    const dir = string(item.get('home'))
    const permissions = String(number(item.get('mode')))
    if (!home.test(dir) || !mode.test(permissions)) {
      throw new Error('Invalid Distroless home directory.')
    }
    return [dir, permissions, `${id(item.get('uid'))}:${id(item.get('gid'))}`]
  })
  const release = string(osRelease.exec(variables)?.[1])
    .trimEnd()
    .split('\n')
    .map((line) => {
      const [, key, template] = value.exec(line) ?? []
      return `${string(key)}=${string(template).replaceAll('{VERSION}', version).replaceAll('{CODENAME}', codename)}`
    })
    .join('\n')
  // The upstream os_release rule defaults to 0555, but may override it.
  const rule = releaseRule.exec(common)?.[1]
  if (rule === undefined) {
    throw new Error('Missing Distroless os_release rule.')
  }
  const override = explicitMode.exec(rule)?.[1]
  const releaseMode = override === undefined ? '0555' : `0${string(octal.exec(override)?.[1])}`
  return { passwd: `${passwd}\n`, group: `${group}\n`, release: `${release}\n`, releaseMode, homes }
}
