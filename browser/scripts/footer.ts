// git describe --long --abbrev=40 supplies the exact commit even on a release tag.
// Only interpolate release tags and commit IDs into the published HTML.
const REVISION = /^(?:(?<tag>v\d+\.\d+\.\d+)-(?<distance>\d+)-g)?(?<sha>[a-f0-9]{40})$/u

function versionLink(revision: string): string {
  const match = REVISION.exec(revision)?.groups
  const sha = match?.['sha']
  if (match === undefined || sha === undefined) {
    return 'dev'
  }
  const short = sha.slice(0, 7)
  const tag = match['tag']
  const distance = match['distance']
  const version =
    tag !== undefined && distance !== '0' ? `${tag}-${distance}-g${short}` : (tag ?? short)
  return `<a href="https://github.com/Visorian/bomscan/commit/${sha}" title="View this build on GitHub" target="_blank" rel="noopener noreferrer">${version}</a>`
}

export function withFooter(html: string, revision: string): string {
  const footer = `<footer class="site-footer">
    <span>Made by <a class="maker" href="https://www.visorian.com" target="_blank" rel="noopener noreferrer">Visorian</a></span>
    <span aria-hidden="true">·</span>
    ${versionLink(revision)}
  </footer>`
  return html
    .replace('</head>', '<link rel="stylesheet" href="./footer.css" /></head>')
    .replace('</body>', `${footer}</body>`)
}
