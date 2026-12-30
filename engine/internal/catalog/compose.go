package catalog

import (
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/coverage"
)

type compEntry struct {
	finding     Finding
	purl        string
	bomRef      string
	locations   []string
	locSet      map[string]struct{}
	extraProps  []Property
	propSet     map[string]struct{}
	deps        []string
	provides    []string
	fromSBOMCat bool
}

// ComposeOptions controls CycloneDX BOM assembly from one or more top-down
// LayerSummary snapshots plus optional extra CycloneDX documents (such as
// in-memory provenance or bundled-JS evidence).
type ComposeOptions struct {
	SourceName        string
	SourceType        string // "file" for filesystem builds, "container" for OCI images
	ToolVersion       string
	CacheVersion      string // engine identity SHA-256 scoping layer-catalog cache entries
	AllowSSH2Helper   bool   // native build without Syft can report the verified Windows helper
	FailOnUnsupported bool   // return *UnsupportedEcosystemError instead of an inventory with gaps
	ExtraDocuments    [][]byte
}

// visibleLayers applies the same top-down overlay rules to native findings
// and to bundled evidence supplementing a Syft scan.
func visibleLayers(layers []*LayerSummary) iter.Seq2[*LayerSummary, func(string) bool] {
	return func(yield func(*LayerSummary, func(string) bool) bool) {
		// Every entry hides an exact path. Only non-directories hide a subtree.
		shadowedPaths := make(map[string]bool)
		var whiteouts []string
		var opaqueDirs []string

		isHidden := func(p string) bool {
			if _, ok := shadowedPaths[p]; ok {
				return true
			}
			// Any non-directory (file or symlink) in an upper layer shadows every
			// lower-layer descendant under that path.
			for cur := path.Dir(p); cur != "/" && cur != "."; cur = path.Dir(cur) {
				if shadowedPaths[cur] {
					return true
				}
			}
			for _, wh := range whiteouts {
				if p == wh || strings.HasPrefix(p, wh+"/") {
					return true
				}
			}
			for _, opq := range opaqueDirs {
				if opq == "/" || strings.HasPrefix(p, opq+"/") {
					return true
				}
			}
			return false
		}

		for _, layer := range layers {
			if layer == nil {
				continue
			}
			if !yield(layer, isHidden) {
				return
			}
			for _, sp := range layer.ShadowPaths {
				shadowedPaths[sp] = true
			}
			for _, dir := range layer.Directories {
				if _, ok := shadowedPaths[dir]; !ok {
					shadowedPaths[dir] = false
				}
			}
			whiteouts = append(whiteouts, layer.Whiteouts...)
			opaqueDirs = append(opaqueDirs, layer.OpaqueDirs...)
		}
	}
}

type bundleFiles map[string]*bundle.Artifact

func (files bundleFiles) collect(layer *LayerSummary, isHidden func(string) bool) {
	for name, a := range layer.Bundles {
		if !isHidden("/" + name) {
			files[name] = a
		}
	}
}

// Compose merges LayerSummaries ordered TOP-TO-BOTTOM (index 0 is the topmost
// layer, last index is the lowest base layer), applying whiteouts, opaque
// directories, and path shadowing, resolves package dependencies, and emits
// deterministic CycloneDX 1.6 JSON. The report lists what the inventory lacks.
func Compose(layers []*LayerSummary, opts ComposeOptions) ([]byte, coverage.Report, error) {
	var osInfo *OSInfo
	var debianVersion string
	debFiles := make(dpkgFiles)
	sharedObjects := make(map[string][]string)
	ownedELFPaths := make(map[string]struct{})
	var surviving []Finding
	var survivingUnsupported []UnsupportedMarker
	files := make(bundleFiles)
	for layer, isHidden := range visibleLayers(layers) {
		files.collect(layer, isHidden)
		if osInfo == nil && layer.OSRelease != nil {
			if !isHidden("/etc/os-release") && !isHidden("/usr/lib/os-release") {
				cp := *layer.OSRelease
				osInfo = &cp
			}
		}
		if debianVersion == "" && layer.DebianVersion != "" {
			if !isHidden("/etc/debian_version") {
				debianVersion = layer.DebianVersion
			}
		}
		for name, link := range layer.DpkgFiles {
			if !isHidden(name) {
				debFiles[name] = link
			}
		}
		for _, ofl := range layer.OwnedFiles {
			if isHidden(ofl.ListPath) {
				continue
			}
			if status, ok := strings.CutSuffix(ofl.ListPath, ".md5sums"); ok {
				sharedObjects[status] = ofl.Files
				continue
			}
			for _, fp := range ofl.Files {
				ownedELFPaths[fp] = struct{}{}
				if trimmed, ok := strings.CutPrefix(fp, "/usr/"); ok {
					ownedELFPaths["/"+trimmed] = struct{}{}
				} else if strings.HasPrefix(fp, "/lib") || strings.HasPrefix(fp, "/bin/") || strings.HasPrefix(fp, "/sbin/") {
					ownedELFPaths["/usr"+fp] = struct{}{}
				}
			}
		}
		for _, m := range layer.Unsupported {
			if !isHidden(m.Path) {
				survivingUnsupported = append(survivingUnsupported, m)
			}
		}
		for _, f := range layer.Findings {
			if isHidden(f.Path) {
				continue
			}
			surviving = append(surviving, f)
		}
	}

	var helpers map[string]bool
	reasonSet := make(map[string]struct{})
	for _, m := range survivingUnsupported {
		if opts.AllowSSH2Helper && m.Reason == peReason && m.SHA256 == ssh2HelperSHA256 {
			if helpers == nil {
				helpers = ssh2HelperPaths(surviving)
			}
			if helpers[m.Path] {
				surviving = append(surviving, Finding{
					Path: m.Path, Type: "application", Ecosystem: "pe",
					Name: "pagent", Version: "UNKNOWN", PackageType: "binary",
					FoundBy:    peCataloger,
					ExtraProps: []Property{{Name: "syft:package:metadataType", Value: "pe-binary"}},
					SourceMeta: map[string]string{"cpe": "cpe:2.3:a:pagent:pagent:*:*:*:*:*:*:*:*"},
				})
				continue
			}
		}
		if m.RequiresUnowned {
			if _, owned := ownedELFPaths[m.Path]; owned {
				continue
			}
		}
		reasonSet[m.Reason] = struct{}{}
	}
	reasons := slices.Sorted(maps.Keys(reasonSet))
	report := coverage.Of(reasons)
	if opts.FailOnUnsupported && !report.Complete {
		return nil, report, Unsupported(reasons)
	}

	if osInfo != nil && osInfo.ID == "debian" && debianVersion != "" {
		if osInfo.VersionID == "" || strings.HasPrefix(debianVersion, osInfo.VersionID+".") {
			osInfo.VersionID = debianVersion
		}
	}
	if len(ownedELFPaths) > 0 {
		filtered := surviving[:0]
		for _, f := range surviving {
			if f.FoundBy == "elf-binary-package-cataloger" {
				if _, owned := ownedELFPaths[f.Path]; owned {
					continue
				}
			}
			filtered = append(filtered, f)
		}
		surviving = filtered
	}

	if len(files) > 0 {
		doc, err := bundle.Document(files)
		if err != nil {
			return nil, report, err
		}
		if len(doc) > 0 {
			surviving = append(surviving, parseEmbeddedCycloneDX("/usr/share/sbom/bomscan-bundled-js.cdx.json", doc)...)
		}
	}

	// Merge any extra in-memory CycloneDX documents (provenance, bundled JS).
	for i, doc := range opts.ExtraDocuments {
		if len(doc) == 0 {
			continue
		}
		syntheticPath := fmt.Sprintf("/usr/share/sbom/bomscan-inline-%d.cdx.json", i)
		surviving = append(surviving, parseEmbeddedCycloneDX(syntheticPath, doc)...)
	}

	// Deduplicate components cleanly:
	// - Primary findings (non-sbom-cataloger) win over embedded-SBOM duplicates with the same PURL
	//   while preserving bomscan:provenance / bomscan:elf-file / bomscan:bundled-js properties.
	// - Multiple occurrences of the same package at different locations merge their locations.
	// - npm installations stay apart beside a Windows program, as in Syft.
	separateNPM := slices.ContainsFunc(surviving, func(f Finding) bool { return f.FoundBy == peCataloger })
	byKey := make(map[string]*compEntry, len(surviving))
	byPURL := make(map[string]*compEntry, len(surviving))
	var entries []*compEntry

	addLocation := func(e *compEntry, loc string) {
		if loc == "" {
			return
		}
		if _, ok := e.locSet[loc]; !ok {
			e.locSet[loc] = struct{}{}
			e.locations = append(e.locations, loc)
		}
	}
	addProp := func(e *compEntry, p Property) {
		k := p.Name + "\x00" + p.Value
		if _, ok := e.propSet[k]; !ok {
			e.propSet[k] = struct{}{}
			e.extraProps = append(e.extraProps, p)
		}
	}

	// Process non-sbom-cataloger findings first so direct observations take precedence.
	for _, pass := range []bool{false, true} {
		for _, f := range surviving {
			isSBOM := f.FoundBy == "sbom-cataloger"
			if isSBOM != pass {
				continue
			}
			if f.FoundBy == "dpkg-db-cataloger" {
				f.Occurrences = debFiles.locations(f)
				for _, lib := range sharedObjects[f.Path] {
					if _, present := debFiles[lib]; present {
						f.Provides = append(f.Provides, "so:"+path.Base(lib))
					}
				}
			}
			purl := f.BuildPURL(osInfo)
			identity := purl
			if identity == "" {
				identity = f.Name + "\x00" + f.Version
			}
			dedupKey := identity + "\x00" + f.Type + "\x00" + f.FoundBy
			if separateNPM && f.FoundBy == "javascript-package-cataloger" || f.FoundBy == peCataloger {
				dedupKey += "\x00" + f.Path
			}
			if isSBOM {
				if existing, ok := byPURL[purl]; ok {
					for _, p := range f.ExtraProps {
						addProp(existing, p)
					}
					for _, occ := range f.Occurrences {
						addLocation(existing, occ)
					}
					continue
				}
			}
			if existing, ok := byKey[dedupKey]; ok {
				existing.deps = append(existing.deps, f.Deps...)
				addLocation(existing, f.Path)
				for _, occ := range f.Occurrences {
					addLocation(existing, occ)
				}
				for _, p := range f.ExtraProps {
					addProp(existing, p)
				}
				continue
			}
			pkgID := shortHash(purl, f.Type, f.FoundBy, f.Path)
			bomRef := purl
			if bomRef == "" {
				bomRef = f.Type + ":" + f.Name + "@" + f.Version + "?" + pkgID
			} else if strings.Contains(bomRef, "?") {
				bomRef += "&package-id=" + pkgID
			} else {
				bomRef += "?package-id=" + pkgID
			}
			e := &compEntry{
				finding:     f,
				purl:        purl,
				bomRef:      bomRef,
				locSet:      make(map[string]struct{}),
				propSet:     make(map[string]struct{}),
				deps:        slices.Clone(f.Deps),
				provides:    f.Provides,
				fromSBOMCat: isSBOM,
			}
			if len(f.Occurrences) > 0 {
				for _, occ := range f.Occurrences {
					addLocation(e, occ)
				}
			} else {
				addLocation(e, f.Path)
			}
			for _, p := range f.ExtraProps {
				addProp(e, p)
			}
			byKey[dedupKey] = e
			if _, ok := byPURL[purl]; !ok && purl != "" {
				byPURL[purl] = e
			}
			entries = append(entries, e)
		}
	}

	// Build final CycloneDX components list.
	components := make([]Component, 0, len(entries)+1)
	for _, e := range entries {
		f := e.finding
		slices.Sort(e.locations)
		props := make([]Property, 0, len(e.locations)+len(e.extraProps)+4)
		props = append(props, Property{Name: "syft:package:foundBy", Value: f.FoundBy})
		if f.PackageType != "" {
			props = append(props, Property{Name: "syft:package:type", Value: f.PackageType})
		}
		for i, loc := range e.locations {
			props = append(props, Property{Name: fmt.Sprintf("syft:location:%d:path", i), Value: loc})
		}
		if f.Ecosystem == "deb" && f.UpstreamName != "" {
			props = append(props, Property{Name: "syft:metadata:source", Value: f.UpstreamName})
			if f.UpstreamVersion != "" {
				props = append(props, Property{Name: "syft:metadata:sourceVersion", Value: f.UpstreamVersion})
			}
		}
		props = append(props, e.extraProps...)

		var occs []Occurrence
		for _, loc := range e.locations {
			occs = append(occs, Occurrence{Location: loc})
		}
		var lics []LicenseChoice
		for _, l := range f.Licenses {
			lics = append(lics, LicenseChoice{License: &License{Name: l}})
		}
		ctype := f.Type
		if ctype == "" {
			ctype = "library"
		}
		comp := Component{
			BOMRef:     e.bomRef,
			Type:       ctype,
			Name:       f.Name,
			Version:    f.Version,
			PURL:       e.purl,
			CPE:        f.SourceMeta["cpe"],
			Licenses:   lics,
			Properties: props,
		}
		if len(occs) > 0 {
			comp.Evidence = &Evidence{Occurrences: occs}
		}
		components = append(components, comp)
	}

	if osInfo != nil && osInfo.ID != "" {
		osRef := "os:" + osInfo.ID
		if osInfo.VersionID != "" {
			osRef += "@" + osInfo.VersionID
		}
		components = append(components, Component{
			BOMRef:  osRef,
			Type:    "operating-system",
			Name:    osInfo.ID,
			Version: osInfo.VersionID,
		})
	}

	slices.SortFunc(components, func(a, b Component) int {
		if d := strings.Compare(a.Type, b.Type); d != 0 {
			return d
		}
		if d := strings.Compare(a.Name, b.Name); d != 0 {
			return d
		}
		if d := strings.Compare(a.Version, b.Version); d != 0 {
			return d
		}
		if d := strings.Compare(a.PURL, b.PURL); d != 0 {
			return d
		}
		return strings.Compare(a.BOMRef, b.BOMRef)
	})

	deps := resolveDependencies(entries)

	sourceType := opts.SourceType
	if sourceType == "" {
		sourceType = "file"
	}
	toolVer := opts.ToolVersion
	if toolVer == "" {
		toolVer = "dev"
	}

	bom := BOM{
		Schema:      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: BOMMetadata{
			Tools: BOMTools{
				Components: []ToolComponent{{
					Type:    "application",
					Author:  "bomscan",
					Name:    "bomscan-engine",
					Version: toolVer,
				}},
			},
			Component: BOMComponent{
				BOMRef: shortHash(opts.SourceName),
				Type:   sourceType,
				Name:   opts.SourceName,
			},
		},
		Components:   components,
		Dependencies: deps,
	}
	out, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, report, err
	}
	return append(out, '\n'), report, nil
}

// Only the published ssh2@1.17.0 helper has verified Syft metadata.
// Other executables can carry versions, managed code or Go modules.
const (
	ssh2HelperPath   = "/node_modules/ssh2/util/pagent.exe"
	ssh2HelperSHA256 = "282aa0848b35408f8aa3caca0d7185d2c79abf1ec07fec8038893d0d4e16b796"
)

func ssh2HelperPaths(findings []Finding) map[string]bool {
	helpers := make(map[string]bool)
	for i := range findings {
		f := &findings[i]
		if f.SourceMeta["npm:author"] == "unsupported" {
			return map[string]bool{}
		}
		if f.Ecosystem == "npm" && f.Name == "ssh2" {
			if root, ok := strings.CutSuffix(f.Path, "/node_modules/ssh2/package.json"); ok {
				helpers[root+ssh2HelperPath] = true
			}
		}
	}
	return helpers
}

func resolveDependencies(entries []*compEntry) []Dependency {
	// OS packages reference names and virtual providers. Go and .NET
	// identify exact versions, so match their dependencies by PURL.
	byEco := map[string]map[string][]string{
		"apk":    {},
		"deb":    {},
		"golang": {},
		"nuget":  {},
	}
	addProvider := func(eco, key, ref string) {
		if key == "" || ref == "" {
			return
		}
		m := byEco[eco]
		if !slices.Contains(m[key], ref) {
			m[key] = append(m[key], ref)
		}
	}
	for _, e := range entries {
		eco := e.finding.Ecosystem
		switch eco {
		case "golang", "nuget":
			addProvider(eco, e.purl, e.bomRef)
		case "apk", "deb":
			addProvider(eco, e.finding.Name, e.bomRef)
			for _, prov := range e.provides {
				addProvider(eco, prov, e.bomRef)
			}
		}
	}

	var deps []Dependency
	for _, e := range entries {
		eco := e.finding.Ecosystem
		if len(e.deps) == 0 {
			continue
		}
		m := byEco[eco]
		seen := make(map[string]struct{})
		var targets []string
		for _, depName := range e.deps {
			for _, targetRef := range m[depName] {
				if targetRef == e.bomRef {
					continue
				}
				if _, dup := seen[targetRef]; !dup {
					seen[targetRef] = struct{}{}
					targets = append(targets, targetRef)
				}
			}
		}
		if len(targets) > 0 {
			slices.Sort(targets)
			deps = append(deps, Dependency{Ref: e.bomRef, DependsOn: targets})
		}
	}
	slices.SortFunc(deps, func(a, b Dependency) int {
		return strings.Compare(a.Ref, b.Ref)
	})
	return deps
}
