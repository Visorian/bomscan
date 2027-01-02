import type { MemoryFs } from 'unkernel/web'

/** The status of a tab command that did the work and changed the guest's mounts. */
export const CHANGED = 10

const PLAIN = /^[\w@./+-]+$/u

/**
 * Replaces a .bin link with a script that asks the tab first. Unless the tab did the work, the
 * script starts the link's original target. Node reads the same file as JavaScript when a project
 * runs `node .bin/tool`, and then loads the target directly.
 */
export function wrapTool(fs: MemoryFs, link: string, target: string, command: string): boolean {
  if (!PLAIN.test(target)) {
    return false
  }
  // The guest reuses names, sizes and contents for one second (metatimeout=1000 of its mounts).
  // Its own clock has to measure the wait, and it starts after the tab's last change. This shell
  // raised SHLVL, which the target must not see.
  fs.writeFile(
    link,
    `#!/bin/sh
':' //; /run/kw/bin/${command} '${target}' "$@"; case $? in 0) exit 0;; ${String(CHANGED)}) /bin/sleep 1.1; exit 0;; esac; case $SHLVL in 1) unset SHLVL;; *) SHLVL=$((SHLVL-1));; esac; exec '${target}' "$@"
import('${target}')
`,
    { mode: 0o755 },
  )
  return true
}
