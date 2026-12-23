// Package sboms reads, writes and merges bomscan.sboms/v1 bundles.
// schemas/bomscan.sboms-v1.schema.json describes the format.
package sboms

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Visorian/bomscan/engine/internal/coverage"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const (
	Schema = "bomscan.sboms/v1"
	// MaxBytes is the largest bundle Bomscan's readers accept (64 MiB).
	MaxBytes = 64 << 20
)

// Bundle is a bomscan.sboms/v1 document. In it and its images a missing field
// means unknown.
type Bundle struct {
	Schema string `json:"schema"`
	// Generator wrote the file. Each image names the tool that wrote its record.
	Generator *Generator `json:"generator,omitempty"`
	ScannedAt string     `json:"scannedAt,omitempty"`
	Build     any        `json:"build"`
	Images    []Image    `json:"images"`
}

type Image struct {
	Service      string           `json:"service"`
	Reference    string           `json:"reference"`
	Digest       string           `json:"digest,omitempty"`
	Source       string           `json:"source,omitempty"`
	Generator    *Generator       `json:"generator,omitempty"`
	Platform     *Platform        `json:"platform,omitempty"`
	Verification *Verification    `json:"verification,omitempty"`
	Coverage     *coverage.Report `json:"coverage,omitempty"`
	SBOM         json.RawMessage  `json:"sbom"`
}

type Generator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

// PlatformOf returns nil unless p names an operating system and architecture.
func PlatformOf(p *v1.Platform) *Platform {
	if p == nil || p.OS == "" || p.Architecture == "" {
		return nil
	}
	return &Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
}

// Check is the outcome of one verification step.
type Check string

const (
	Verified   Check = "verified"
	Failed     Check = "failed"
	NotChecked Check = "not-checked"
)

// Verification states what the record's generator checked.
type Verification struct {
	Signature       Check `json:"signature,omitempty"`
	TransparencyLog Check `json:"transparencyLog,omitempty"`
	// Supplied marks checks copied from another bundle, which the tool that
	// copied them did not repeat.
	Supplied bool `json:"supplied,omitempty"`
}

// Source returns the source code for a value read from a bundle. Direct
// browser scans up to v0.8.0 wrote display labels instead.
func Source(value string) (string, bool) {
	switch value {
	case "attestation", "engine", "syft", "oci", "file":
		return value, true
	case "Direct browser build", "bomscan Wasm":
		return "engine", true
	default:
		return "", false
	}
}

// Parse reads a bundle with at least one image and checks the fields its
// readers rely on. It accepts bundles without the optional fields.
func Parse(data []byte) (*Bundle, error) {
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, err
	}
	if bundle.Schema != Schema || len(bundle.Images) == 0 {
		return nil, errors.New("document is not a non-empty bomscan.sboms/v1 bundle")
	}
	for i, image := range bundle.Images {
		if image.Service == "" || image.Reference == "" {
			return nil, fmt.Errorf("bundle image %d missing service or reference", i)
		}
		if err := CheckCycloneDX(image.SBOM); err != nil {
			return nil, fmt.Errorf("bundle image %s has invalid CycloneDX SBOM: %w", image.Service, err)
		}
		if err := image.checkMetadata(); err != nil {
			return nil, fmt.Errorf("bundle image %s: %w", image.Service, err)
		}
	}
	return &bundle, nil
}

func (image Image) checkMetadata() error {
	if g := image.Generator; g != nil && (g.Name == "" || g.Version == "") {
		return errors.New("generator needs a name and a version")
	}
	if p := image.Platform; p != nil && (p.OS == "" || p.Architecture == "") {
		return errors.New("platform needs an os and an architecture")
	}
	if v := image.Verification; v != nil {
		for _, check := range []Check{v.Signature, v.TransparencyLog} {
			switch check {
			case "", Verified, Failed, NotChecked:
			default:
				return fmt.Errorf("unknown verification result %q", check)
			}
		}
	}
	if image.Coverage != nil {
		return image.Coverage.Check()
	}
	return nil
}

// CheckCycloneDX reports whether data is a CycloneDX JSON document.
func CheckCycloneDX(data []byte) error {
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return err
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion == "" {
		return errors.New("document is not CycloneDX")
	}
	return nil
}
