/** How an image's SBOM was obtained, as schemas/bomscan.sboms-v1.schema.json defines it. */
type InventorySource = 'attestation' | 'engine' | 'syft' | 'oci' | 'file'

/** The source a `bomscan.sboms/v1` image names, or `fallback` for one that names no known source. */
function sbomSource(value: unknown, fallback: InventorySource): InventorySource {
  switch (value) {
    case 'attestation':
    case 'engine':
    case 'syft':
    case 'oci':
    case 'file': {
      return value
    }
    // Direct browser scans up to v0.8.0 wrote these labels instead of a source.
    case 'Direct browser build':
    case 'bomscan Wasm': {
      return 'engine'
    }
    default: {
      return fallback
    }
  }
}

export { sbomSource }
export type { InventorySource }
