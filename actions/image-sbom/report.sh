#!/usr/bin/env bash

# Runs the opt-in findings report after the bundle is written. The report is TypeScript that Node
# runs with type stripping straight from the action's download of the repository, so the runner
# needs Node.js 24 or newer and git on PATH, and nothing installed.
#
# Environment: REPORT, BUNDLE, REPORT_FINDINGS, REPORT_EVIDENCE, REPORT_SERVICES, REPORT_SCOPE,
# SOURCE_ROOT, BUILD_SHA, REPORT_TOKEN, and the runner's GITHUB_* variables and RUNNER_TEMP.

set -euo pipefail

fail() {
  echo "image-sbom report: $*" >&2
  exit 1
}

command -v git >/dev/null || fail "needs git on PATH"
command -v node >/dev/null || fail "needs Node.js 24 or newer on PATH, such as from actions/setup-node"
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' \
  || fail "needs Node.js 24 or newer on PATH, not $(node --version)"
unset ENGINE_TOKEN

exec node "$(dirname "${BASH_SOURCE[0]}")/report/main.ts"
