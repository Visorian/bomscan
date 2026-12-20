package catalog

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"strings"
)

func parsePackageJSON(filePath string, data []byte) []Finding {
	var pkg struct {
		Name     string          `json:"name"`
		Version  string          `json:"version"`
		License  json.RawMessage `json:"license"`
		Licenses json.RawMessage `json:"licenses"`
		Author   json.RawMessage `json:"author"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return nil
	}
	name := strings.TrimSpace(pkg.Name)
	ver := strings.TrimSpace(pkg.Version)
	if name == "" {
		return nil
	}
	if strings.ContainsAny(name, " \t\r\n") || strings.ContainsAny(ver, " \t\r\n") {
		return nil
	}
	if strings.HasPrefix(name, "$") || strings.HasPrefix(name, "{") || strings.HasPrefix(ver, "$") || strings.HasPrefix(ver, "{") {
		return nil
	}
	if ver == "" {
		ver = "UNKNOWN"
	}
	f := Finding{
		Path:        filePath,
		Type:        "library",
		Ecosystem:   "npm",
		PackageType: "npm",
		FoundBy:     "javascript-package-cataloger",
		Name:        name,
		Version:     ver,
	}
	if lic := extractJSONLicense(pkg.License); lic != "" {
		f.Licenses = []string{lic}
	} else if len(pkg.Licenses) > 0 {
		// Older npm manifests use an array of license objects or names.
		var licenses []json.RawMessage
		if json.Unmarshal(pkg.Licenses, &licenses) == nil {
			for _, raw := range licenses {
				if name := extractJSONLicense(raw); name != "" {
					f.Licenses = append(f.Licenses, name)
				}
			}
		}
	}
	// Syft ignores manifests with unsupported author shapes, including
	// arrays. Keep them in native inventories, but do not switch a PE
	// image away from Syft when such a manifest survives.
	if len(pkg.Author) > 0 && pkg.Author[0] != '"' {
		var person struct{ Name, Email, URL string }
		if json.Unmarshal(pkg.Author, &person) != nil {
			f.SourceMeta = map[string]string{"npm:author": "unsupported"}
		}
	}
	return []Finding{f}
}

func extractJSONLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.Type)
	}
	return ""
}

func parseDotnetDepsJSON(filePath string, data []byte, foundBy string) []Finding {
	// Strip optional UTF-8 BOM.
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var doc struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(data, &doc) != nil || len(doc.Libraries) == 0 {
		return nil
	}
	// Target metadata is optional. Unknown formats must not discard the
	// package inventory or produce a partially decoded graph.
	var graph struct {
		RuntimeTarget struct {
			Name string `json:"name"`
		} `json:"runtimeTarget"`
		Targets map[string]map[string]struct {
			Dependencies map[string]string `json:"dependencies"`
		} `json:"targets"`
	}
	if json.Unmarshal(data, &graph) != nil {
		graph.Targets = nil
	}
	appBase := strings.TrimSuffix(path.Base(filePath), ".deps.json")
	target := graph.Targets[graph.RuntimeTarget.Name]
	findings := make([]Finding, 0, len(doc.Libraries))
	for key, entry := range doc.Libraries {
		name, ver, ok := strings.Cut(key, "/")
		if !ok || name == "" || ver == "" {
			continue
		}
		if entry.Type == "project" && !strings.EqualFold(name, appBase) {
			continue
		}
		var deps []string
		// Internal projects are bundled into the application. Follow their
		// references to the packages shipped with this runtime target.
		pending := []string{key}
		seen := map[string]bool{key: true}
		for len(pending) > 0 {
			current := pending[0]
			pending = pending[1:]
			for dep, version := range target[current].Dependencies {
				id := dep + "/" + version
				child, ok := doc.Libraries[id]
				if !ok || seen[id] {
					continue
				}
				seen[id] = true
				if child.Type == "project" {
					pending = append(pending, id)
					continue
				}
				lib := Finding{Ecosystem: "nuget", Name: dep, Version: version}
				deps = append(deps, lib.BuildPURL(nil))
			}
		}
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   "nuget",
			PackageType: "dotnet",
			Deps:        deps,
			FoundBy:     foundBy,
			Name:        name,
			Version:     ver,
		})
	}
	return findings
}

func parseEmbeddedCycloneDX(filePath string, data []byte) []Finding {
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Type     string `json:"type"`
			Name     string `json:"name"`
			Version  string `json:"version"`
			PURL     string `json:"purl"`
			Evidence *struct {
				Occurrences []struct {
					Location string `json:"location"`
				} `json:"occurrences"`
			} `json:"evidence"`
			Properties []Property `json:"properties"`
		} `json:"components"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.BOMFormat != "CycloneDX" {
		return nil
	}
	findings := make([]Finding, 0, len(doc.Components))
	for _, c := range doc.Components {
		if c.Name == "" {
			continue
		}
		if c.Type == "operating-system" {
			continue
		}
		eco, pkgType := ecosystemFromPURL(c.PURL)
		ctype := c.Type
		if ctype == "" {
			ctype = "library"
		}
		var occs []string
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				if o.Location != "" {
					occs = append(occs, o.Location)
				}
			}
		}
		var extraProps []Property
		for _, p := range c.Properties {
			// Skip location props since composer regenerates canonical syft:location:N:path.
			if strings.HasPrefix(p.Name, "syft:location:") || strings.HasPrefix(p.Name, "syft:package:") {
				continue
			}
			extraProps = append(extraProps, p)
		}
		findings = append(findings, Finding{
			Path:         filePath,
			Type:         ctype,
			Ecosystem:    eco,
			PackageType:  pkgType,
			FoundBy:      "sbom-cataloger",
			Name:         c.Name,
			Version:      c.Version,
			PURLOverride: c.PURL,
			ExtraProps:   extraProps,
			Occurrences:  occs,
		})
	}
	return findings
}

func ecosystemFromPURL(purl string) (ecosystem, pkgType string) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return "generic", "unknown"
	}
	t, _, _ := strings.Cut(rest, "/")
	switch t {
	case "npm":
		return "npm", "npm"
	case "deb":
		return "deb", "deb"
	case "apk":
		return "apk", "apk"
	case "golang":
		return "golang", "go-module"
	case "nuget":
		return "nuget", "dotnet"
	case "pypi":
		return "pypi", "python"
	case "cargo":
		return "cargo", "rust-crate"
	case "maven":
		return "maven", "java-archive"
	case "gem":
		return "gem", "gem"
	case "composer":
		return "composer", "php-composer"
	default:
		return t, t
	}
}

// parsePythonMetadata reads dist-info/METADATA, egg-info/PKG-INFO and standalone .egg-info files.
func parsePythonMetadata(filePath string, data []byte) []Finding {
	var name, ver, license string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break // End of RFC-822 metadata headers.
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "name":
			if name == "" {
				name = v
			}
		case "version":
			if ver == "" {
				ver = v
			}
		case "license":
			if license == "" && v != "" && !strings.EqualFold(v, "UNKNOWN") {
				license = v
			}
		}
	}
	if name == "" || ver == "" {
		return nil
	}
	f := Finding{
		Path:        filePath,
		Type:        "library",
		Ecosystem:   "pypi",
		PackageType: "python",
		FoundBy:     "python-installed-package-cataloger",
		Name:        name,
		Version:     ver,
	}
	if license != "" {
		f.Licenses = []string{license}
	}
	return []Finding{f}
}

// parseCargoLock parses Rust Cargo.lock files.
// parseJavaArchive extracts Maven pom.properties metadata from .jar/.war/.ear archives.
func parseJavaArchive(filePath string, ra io.ReaderAt, size int64) []Finding {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil
	}
	var findings []Finding
	for _, zf := range zr.File {
		if !strings.HasPrefix(zf.Name, "META-INF/maven/") || !strings.HasSuffix(zf.Name, "/pom.properties") {
			continue
		}
		if zf.UncompressedSize64 > 256*1024 {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, 256*1024))
		_ = rc.Close()
		if err != nil {
			continue
		}
		var groupID, artifactID, ver string
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "groupId":
				groupID = strings.TrimSpace(v)
			case "artifactId":
				artifactID = strings.TrimSpace(v)
			case "version":
				ver = strings.TrimSpace(v)
			}
		}
		if groupID != "" && artifactID != "" && ver != "" {
			findings = append(findings, Finding{
				Path:        filePath,
				Type:        "library",
				Ecosystem:   "maven",
				PackageType: "java-archive",
				FoundBy:     "java-archive-cataloger",
				Name:        groupID + "/" + artifactID,
				Version:     ver,
			})
		}
	}
	return findings
}

var (
	gemspecNameRe = regexp.MustCompile(`\.name\s*=\s*["']([^"']+)["']`)
	gemspecVerRe  = regexp.MustCompile(`\.version\s*=\s*["']([^"']+)["']`)
)

func parseGemspec(filePath string, data []byte) []Finding {
	nm := gemspecNameRe.FindSubmatch(data)
	vm := gemspecVerRe.FindSubmatch(data)
	if len(nm) < 2 || len(vm) < 2 {
		return nil
	}
	return []Finding{{
		Path:        filePath,
		Type:        "library",
		Ecosystem:   "gem",
		PackageType: "gem",
		FoundBy:     "ruby-gemspec-cataloger",
		Name:        string(nm[1]),
		Version:     string(vm[1]),
	}}
}

func parsePHPComposer(filePath string, data []byte) []Finding {
	type composerPkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var pkgs []composerPkg
	var wrapper struct {
		Packages []composerPkg `json:"packages"`
	}
	if json.Unmarshal(data, &wrapper) == nil && len(wrapper.Packages) > 0 {
		pkgs = wrapper.Packages
	} else {
		_ = json.Unmarshal(data, &pkgs)
	}
	findings := make([]Finding, 0, len(pkgs))
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" {
			continue
		}
		findings = append(findings, Finding{
			Path:        filePath,
			Type:        "library",
			Ecosystem:   "composer",
			PackageType: "php-composer",
			FoundBy:     "php-composer-installed-cataloger",
			Name:        p.Name,
			Version:     strings.TrimPrefix(p.Version, "v"),
		})
	}
	return findings
}
