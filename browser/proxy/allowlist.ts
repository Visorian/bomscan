/*
 * The proxy allows HTTPS destinations used during setup, refresh and image builds.
 * Debian base images also fetch signed package indexes over HTTP.
 */

const PORT = 443
const HTTP = 80
const DEBIAN = 'deb.debian.org'

/** Host names the guest reaches, by what it uses them for. */
const HOSTS: ReadonlyMap<string, string> = new Map([
  ['api.github.com', 'GitHub API, including Actions artifact and lockfile requests'],
  ['github.com', 'Git checkouts and release downloads'],
  ['release-assets.githubusercontent.com', 'where release downloads redirect'],
  ['registry.npmjs.org', "bomscan's production dependencies and bun audit"],
  ['api.osv.dev', 'advisory matching'],
  [DEBIAN, 'Debian package repositories'],
  ['auth.docker.io', 'Docker Hub pull tokens'],
  ['ghcr.io', 'GitHub Container Registry tokens and manifests'],
  ['pkg-containers.githubusercontent.com', 'GitHub Container Registry layer downloads'],
  ['index.docker.io', 'Docker Hub registry endpoint'],
  ['registry-1.docker.io', 'Docker Hub manifests and layers'],
  ['production.cloudfront.docker.com', 'Docker Hub layer downloads'],
  ['production.cloudflare.docker.com', 'Docker Hub layer downloads'],
  ['mirror.gcr.io', 'Google mirror of Docker Hub base images'],
  ['biceptypes.azurecr.io', 'Radius Bicep type manifests'],
  ['wus3managed232.blob.core.windows.net', 'Radius Bicep type layers'],
  ['get.helm.sh', 'Helm release archives'],
  ['get.pulumi.com', 'Pulumi release archives and checksums'],
])

/** Actions artifact downloads redirect to numbered Azure storage accounts. */
const ARTIFACT_STORAGE = /^productionresultssa\d{1,3}\.blob\.core\.windows\.net$/u

function allows(host: string, port: number): boolean {
  if (port === HTTP) {
    return host === DEBIAN
  }
  return port === PORT && (HOSTS.has(host) || ARTIFACT_STORAGE.test(host))
}

export { ARTIFACT_STORAGE, HOSTS, PORT, allows }
