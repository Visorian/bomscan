// Package catalog implements Bomscan's native in-process, layer-native
// incremental SBOM cataloger emitting deterministic CycloneDX 1.6 documents.
package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/coverage"
	"github.com/Visorian/bomscan/engine/internal/errcode"
)

const (
	// LayerCacheSchemaVersion invalidates cached per-layer catalog summaries
	// whenever parser output semantics change.
	LayerCacheSchemaVersion = "bomscan.layer-catalog/v6"

	// NativeCatalogSchemaVersion scopes top-level SBOM cache keys for the
	// native cataloger.
	NativeCatalogSchemaVersion = "bomscan-native-catalog-v5"
)

// OSInfo holds parsed /etc/os-release identity for a layer or composed image.
type OSInfo struct {
	ID         string `json:"id"`
	VersionID  string `json:"versionId"`
	PrettyName string `json:"prettyName,omitempty"`
}

// Finding represents one package observation discovered at a specific file path
// inside a single layer. PURLs that depend on the composed image's /etc/os-release
// (such as apk and dpkg) are finalized during top-down layer composition.
type Finding struct {
	Path            string            `json:"path"`
	Type            string            `json:"type"` // "library" or "application"
	Ecosystem       string            `json:"ecosystem"`
	PackageType     string            `json:"packageType"`
	FoundBy         string            `json:"foundBy"`
	Name            string            `json:"name"`
	Version         string            `json:"version,omitempty"`
	Arch            string            `json:"arch,omitempty"`
	UpstreamName    string            `json:"upstreamName,omitempty"`
	UpstreamVersion string            `json:"upstreamVersion,omitempty"`
	DistroID        string            `json:"distroId,omitempty"`
	DistroVersion   string            `json:"distroVersion,omitempty"`
	PURLOverride    string            `json:"purlOverride,omitempty"`
	Licenses        []string          `json:"licenses,omitempty"`
	Deps            []string          `json:"deps,omitempty"`
	Provides        []string          `json:"provides,omitempty"`
	ExtraProps      []Property        `json:"extraProps,omitempty"`
	Occurrences     []string          `json:"occurrences,omitempty"`
	SourceMeta      map[string]string `json:"sourceMeta,omitempty"`
}

// OwnedFileList captures ELF-candidate file paths owned by a dpkg .list file.
type OwnedFileList struct {
	ListPath string   `json:"listPath"`
	Files    []string `json:"files"`
}

// UnsupportedMarker records a file in a layer belonging to an ecosystem that
// the native cataloger does not yet match at full Syft parity (such as RPM,
// ALPM, Portage, Java archives, or unowned source-built Python/Java runtimes).
type UnsupportedMarker struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	SHA256 string `json:"sha256,omitempty"`
	// RequiresUnowned indicates the marker triggers fallback only if Path is not
	// owned by an already-cataloged OS package (e.g., dpkg).
	RequiresUnowned bool `json:"requiresUnowned,omitempty"`
}

// UnsupportedEcosystemError is returned by Compose when FailOnUnsupported is
// enabled and surviving layers contain artifacts requiring Syft fallback.
type UnsupportedEcosystemError struct {
	Reasons []string
}

func (e *UnsupportedEcosystemError) Error() string {
	return "image contains ecosystems unsupported by native cataloger (" + strings.Join(e.Reasons, ", ") + "); pass --syft or install syft"
}

// Unsupported returns an *UnsupportedEcosystemError with its error code and gaps.
func Unsupported(reasons []string) error {
	return &errcode.Failure{
		Code: errcode.UnsupportedEcosystem,
		Err:  &UnsupportedEcosystemError{Reasons: reasons},
		Details: struct {
			Gaps []coverage.Gap `json:"gaps"`
		}{coverage.Of(reasons).Gaps},
	}
}

// LayerSummary captures all SBOM-relevant facts from a single filesystem or OCI
// layer so layers can be cached independently and composed top-down without
// re-scanning unchanged base layers.
type LayerSummary struct {
	SchemaVersion string              `json:"schemaVersion"`
	EngineVersion string              `json:"engineVersion,omitempty"`
	OSRelease     *OSInfo             `json:"osRelease,omitempty"`
	DebianVersion string              `json:"debianVersion,omitempty"`
	DpkgFiles     dpkgFiles           `json:"dpkgFiles,omitempty"`
	OwnedFiles    []OwnedFileList     `json:"ownedFiles,omitempty"`
	Unsupported   []UnsupportedMarker `json:"unsupported,omitempty"`
	Findings      []Finding           `json:"findings,omitempty"`
	// Bundles holds evidence by relative path, resolved only after applying the overlay.
	Bundles map[string]*bundle.Artifact `json:"bundles,omitempty"`
	// ShadowPaths lists normalized leading-slash paths present in this layer
	// (regular files, symlinks, non-dir replacements) that shadow any finding at
	// the same path in lower layers.
	ShadowPaths []string `json:"shadowPaths,omitempty"`
	// Directories hide lower files at the same path but merge their children.
	Directories []string `json:"directories,omitempty"`
	// Whiteouts lists normalized leading-slash paths deleted by this layer.
	Whiteouts []string `json:"whiteouts,omitempty"`
	// OpaqueDirs lists normalized leading-slash directory paths made opaque by
	// this layer (all lower-layer descendants under each dir are hidden).
	OpaqueDirs []string `json:"opaqueDirs,omitempty"`
}

// CycloneDX 1.6 output structures.

type BOM struct {
	Schema       string       `json:"$schema"`
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     BOMMetadata  `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type BOMMetadata struct {
	Tools     BOMTools     `json:"tools"`
	Component BOMComponent `json:"component"`
}

type BOMTools struct {
	Components []ToolComponent `json:"components"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Author  string `json:"author,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type BOMComponent struct {
	BOMRef string `json:"bom-ref"`
	Type   string `json:"type"`
	Name   string `json:"name"`
}

type Component struct {
	BOMRef     string          `json:"bom-ref"`
	Type       string          `json:"type"`
	Name       string          `json:"name"`
	Version    string          `json:"version,omitempty"`
	PURL       string          `json:"purl,omitempty"`
	CPE        string          `json:"cpe,omitempty"`
	Licenses   []LicenseChoice `json:"licenses,omitempty"`
	Evidence   *Evidence       `json:"evidence,omitempty"`
	Properties []Property      `json:"properties,omitempty"`
}

type LicenseChoice struct {
	License *License `json:"license,omitempty"`
}

type License struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

type Occurrence struct {
	Location string `json:"location"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

func shortHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// BuildPURL constructs a Package URL matching Syft and OSV-Scanner conventions.
func (f Finding) BuildPURL(osInfo *OSInfo) string {
	if f.PURLOverride != "" {
		return f.PURLOverride
	}
	switch f.Ecosystem {
	case "pe":
		return "" // Syft reports a CPE only for the Windows helper.
	case "apk":
		distroID := f.DistroID
		distroVer := f.DistroVersion
		if distroID == "" && osInfo != nil {
			distroID = osInfo.ID
			distroVer = osInfo.VersionID
		}
		if distroID == "" {
			distroID = "alpine"
		}
		q := url.Values{}
		if f.Arch != "" {
			q.Set("arch", f.Arch)
		}
		if distroVer != "" {
			q.Set("distro", distroID+"-"+distroVer)
		} else {
			q.Set("distro", distroID)
		}
		if f.UpstreamName != "" && f.UpstreamName != f.Name {
			q.Set("upstream", f.UpstreamName)
		}
		base := "pkg:apk/" + purlNameEscape(distroID) + "/" + purlNameEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		if enc := q.Encode(); enc != "" {
			base += "?" + enc
		}
		return base

	case "deb":
		distroID := f.DistroID
		distroVer := f.DistroVersion
		if distroID == "" && osInfo != nil {
			distroID = osInfo.ID
			distroVer = osInfo.VersionID
		}
		if distroID == "" {
			distroID = "debian"
		}
		q := url.Values{}
		if f.Arch != "" {
			q.Set("arch", f.Arch)
		}
		if distroVer != "" {
			q.Set("distro", distroID+"-"+distroVer)
		} else {
			q.Set("distro", distroID)
		}
		if f.UpstreamName != "" {
			if f.UpstreamVersion != "" && f.UpstreamVersion != f.Version {
				q.Set("upstream", f.UpstreamName+"@"+f.UpstreamVersion)
			} else if f.UpstreamName != f.Name {
				q.Set("upstream", f.UpstreamName)
			}
		}
		base := "pkg:deb/" + purlNameEscape(distroID) + "/" + purlNameEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		if enc := q.Encode(); enc != "" {
			base += "?" + enc
		}
		return base

	case "golang":
		if f.Name == "stdlib" {
			ver := strings.TrimPrefix(f.Version, "go")
			if ver != "" {
				return "pkg:golang/stdlib@" + purlVersionEscape(ver)
			}
			return "pkg:golang/stdlib"
		}
		base := "pkg:golang/" + escapePathSegments(f.Name)
		if f.Version != "" && f.Version != "UNKNOWN" && f.Version != "(devel)" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "npm":
		// Only the scope separator is structural. A slash in the package
		// name (e.g. a nested offline entry point) belongs in the name.
		base := "pkg:npm/"
		name := f.Name
		if scope, rest, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
			base += "%40" + purlNameEscape(scope[1:]) + "/"
			name = rest
		}
		base += strings.ReplaceAll(purlNameEscape(name), "@", "%40")
		if f.Version != "" && f.Version != "UNKNOWN" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "nuget":
		base := "pkg:nuget/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "pypi":
		base := "pkg:pypi/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "cargo-unregistered":
		return ""

	case "cargo":
		base := "pkg:cargo/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "maven":
		base := "pkg:maven/" + escapePathSegments(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "gem":
		base := "pkg:gem/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "composer":
		base := "pkg:composer/" + escapePathSegments(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	case "generic":
		base := "pkg:generic/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base

	default:
		base := "pkg:generic/" + url.PathEscape(f.Name)
		if f.Version != "" {
			base += "@" + purlVersionEscape(f.Version)
		}
		return base
	}
}

func purlNameEscape(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "+", "%2B")
}

func escapePathSegments(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = purlNameEscape(seg)
	}
	return strings.Join(parts, "/")
}

// PURL versions encode '+' as %2B and ':' as %3A while keeping '.', '-', '_', '~'.
var versionEscaper = strings.NewReplacer(
	"%", "%25",
	"+", "%2B",
	":", "%3A",
	" ", "%20",
	"?", "%3F",
	"#", "%23",
	"@", "%40",
)

func purlVersionEscape(v string) string {
	return versionEscaper.Replace(v)
}
