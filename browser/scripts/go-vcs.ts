import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// The virtual checkout has no .git directory or git subprocess. Give cmd/go
// the verified root release tag and commit, before it prepares the link step.
export function vcsOverlay(temp: string, base: string): Record<string, string> {
  const source = join(base, 'load/pkg.go')
  const body = readFileSync(source, 'utf8')
  const target = 'omitVCS:\n\n\tp.Internal.BuildInfo = info'
  if (!body.includes(target)) {
    throw new Error('Unrecognized Go SDK VCS implementation.')
  }
  const patched = join(temp, 'pkg.go')
  writeFileSync(
    patched,
    body.replace(
      target,
      `omitVCS:
    if tag := os.Getenv("BOMSCAN_GIT_TAG"); tag != "" && cfg.BuildN && autoVCS &&
        info.Main.Version == "(devel)" && module.CanonicalVersion(tag) == tag &&
        module.Check(info.Main.Path, tag) == nil {
      modified := os.Getenv("BOMSCAN_GIT_MODIFIED") == "true"
      appendSetting("vcs", "git")
      appendSetting("vcs.revision", os.Getenv("BOMSCAN_GIT_REVISION"))
      appendSetting("vcs.time", os.Getenv("BOMSCAN_GIT_TIME"))
      appendSetting("vcs.modified", strconv.FormatBool(modified))
      info.Main.Version = tag
      if modified {
        info.Main.Version += "+dirty"
      }
    }
    p.Internal.BuildInfo = info`,
    ),
  )
  return { [source]: patched }
}
