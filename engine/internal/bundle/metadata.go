package bundle

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxMetadataBytes = 32 << 20
	metadataPrefix   = 1 << 10
)

// outputFact lists the packages that a bundler counted in one emitted script.
type outputFact struct {
	Path    string   `json:"path"`
	Size    int64    `json:"size"`
	Sources []string `json:"sources"`
}

// versionFact is a package named by a lockfile or license report. Version is
// empty when the file names a package without a usable registry version.
type versionFact struct {
	Name    string `json:"name"`
	Package string `json:"package,omitempty"` // the real name behind an alias
	Version string `json:"version,omitempty"`
}

func newVersionFact(name, pkg, version string) (versionFact, bool) {
	if !npmName.MatchString(name) {
		return versionFact{}, false
	}
	if !validIdentity(pkg, version) {
		return versionFact{Name: name}, true
	}
	if pkg == name {
		pkg = ""
	}
	return versionFact{Name: name, Package: pkg, Version: version}, true
}

func (f versionFact) identity() identity {
	if f.Package != "" {
		return identity{f.Package, f.Version}
	}
	return identity{f.Name, f.Version}
}

func licenseReport(name string) bool {
	base := strings.ToLower(strings.TrimSuffix(path.Base(name), ".gz"))
	switch path.Ext(base) {
	case ".json", ".md", ".txt":
		return strings.Contains(base, "licen") || strings.Contains(base, "third-party")
	}
	return false
}

func lockParser(name string) func([]byte) []versionFact {
	switch path.Base(name) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return parseNPMLock
	case "pnpm-lock.yaml":
		return parsePNPMLock
	case "yarn.lock":
		return parseYarnLock
	case "bun.lock":
		return parseBunLock
	}
	return nil
}

func metadataFile(name string) bool {
	return lockParser(name) != nil || licenseReport(name) || path.Ext(name) == ".json" && packageRoot(name) == ""
}

// scanMetadata reads files that describe a bundle. They only support evidence
// from shipped scripts, so malformed or excessively large ones are ignored.
func (s *Scanner) scanMetadata(ctx context.Context, name string, size int64, src io.Reader) (*Artifact, error) {
	if size > maxMetadataBytes {
		return nil, nil
	}
	input := &contextReader{ctx: ctx, reader: src}
	parse, report := lockParser(name), licenseReport(name)
	prefix := make([]byte, min(size, metadataPrefix))
	if _, err := io.ReadFull(input, prefix); err != nil {
		return nil, err
	}
	if parse == nil && !report && !metafile(prefix) {
		return nil, nil
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(input, data[copy(data, prefix):]); err != nil {
		return nil, err
	}
	var a Artifact
	switch {
	case parse != nil:
		a.Versions = parse(data)
	case report:
		a.Report, a.Versions = true, parseLicenseReport(name, data)
	default:
		a.Outputs = parseMetafile(data)
	}
	if len(a.Versions) == 0 && len(a.Outputs) == 0 {
		return nil, nil
	}
	slices.SortFunc(a.Versions, func(a, b versionFact) int {
		return strings.Compare(a.Name+"\x00"+a.Package+"\x00"+a.Version, b.Name+"\x00"+b.Package+"\x00"+b.Version)
	})
	a.Versions = slices.Compact(a.Versions)
	return &a, nil
}

// metafile recognizes the document that esbuild and Bun write.
func metafile(prefix []byte) bool {
	compact := bytes.Join(bytes.Fields(prefix), nil)
	return bytes.HasPrefix(compact, []byte(`{"inputs":{`))
}

func parseMetafile(data []byte) []outputFact {
	var document struct {
		Outputs map[string]struct {
			Bytes  int64 `json:"bytes"`
			Inputs map[string]struct {
				BytesInOutput int64 `json:"bytesInOutput"`
			} `json:"inputs"`
		} `json:"outputs"`
	}
	if json.Unmarshal(data, &document) != nil {
		return nil
	}
	var facts []outputFact
	for name, output := range document.Outputs {
		if !javascript(name) || len(name) > inlineSourceLimit {
			continue
		}
		fact := outputFact{Path: name, Size: output.Bytes}
		for source, input := range output.Inputs {
			if input.BytesInOutput <= 0 || len(source) > inlineSourceLimit {
				continue
			}
			if _, ok := packageOf(source); ok {
				fact.Sources = append(fact.Sources, source)
			}
		}
		if len(fact.Sources) > 0 {
			slices.Sort(fact.Sources)
			facts = append(facts, fact)
		}
	}
	slices.SortFunc(facts, func(a, b outputFact) int { return strings.Compare(a.Path, b.Path) })
	return facts
}

// Vite writes "## name - version (license)". Other generators, such as obuild
// and Vite's own build, group names without versions under a common heading.
var (
	versionedHeading = regexp.MustCompile(`^## (\S+) - (\S+)(?: \(.*\))?$`)
	groupedReport    = regexp.MustCompile(`(?i)^# bundled dependencies:?$`)
)

func parseLicenseReport(name string, data []byte) []versionFact {
	if path.Ext(name) == ".gz" {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		data, err = io.ReadAll(io.LimitReader(reader, maxMetadataBytes+1))
		if err != nil || len(data) > maxMetadataBytes {
			return nil
		}
		name = strings.TrimSuffix(name, ".gz")
	}
	var facts []versionFact
	add := func(name, version string) {
		// Vite substitutes 0.0.0 for a missing version.
		if version == "0.0.0" {
			version = ""
		}
		if fact, ok := newVersionFact(name, name, version); ok {
			facts = append(facts, fact)
		}
	}
	if path.Ext(name) == ".json" {
		var entries []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(data, &entries) != nil {
			return nil
		}
		for _, entry := range entries {
			add(entry.Name, entry.Version)
		}
		return facts
	}
	grouped, previous := false, ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if match := versionedHeading.FindStringSubmatch(line); match != nil {
			add(match[1], match[2])
		} else if names, ok := strings.CutPrefix(line, "## "); ok && grouped {
			for name := range strings.SplitSeq(names, ", ") {
				add(name, "")
			}
		} else if version, ok := strings.CutPrefix(line, "Version: "); ok && previous != "" {
			// rollup-plugin-license
			add(previous, version)
		}
		grouped = grouped || groupedReport.MatchString(line)
		previous, _ = strings.CutPrefix(line, "Name: ")
		if previous == line {
			previous = ""
		}
	}
	return facts
}
