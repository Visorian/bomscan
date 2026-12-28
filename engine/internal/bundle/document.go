// Package bundle records package identities embedded in shipped JavaScript artifacts.
package bundle

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
)

const maxMapBytes = 128 << 20
const maxGeneratedLines = 8 << 20

type identity struct{ name, version string }
type evidence struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"`
	Source        string `json:"source"`
	Line          int    `json:"line,omitempty"`
	SourceIndex   *int   `json:"sourceIndex,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	GeneratedPath string `json:"generatedPath,omitempty"`
	// Supporting marks evidence that relies on file names, or on a lockfile or
	// installation for the version: a script built elsewhere may contain
	// another one. VersionSource is set when Source has no version.
	Supporting    bool   `json:"supporting,omitempty"`
	VersionSource string `json:"versionSource,omitempty"`
}
type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type component struct {
	Type     string `json:"type"`
	BOMRef   string `json:"bom-ref"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Evidence struct {
		Occurrences []occurrence `json:"occurrences"`
	} `json:"evidence"`
	Properties []property `json:"properties"`
}
type occurrence struct {
	Location string `json:"location"`
}
type recorder struct {
	ctx         context.Context
	root        *os.Root
	artifact    *Artifact
	packages    map[identity]map[evidence]struct{}
	represented map[identity]bool
	scanBuf     []byte
	mapReader   *bufio.Reader
	mapDecode   []byte
	files       map[string]*Artifact
	scanner     Scanner
}

func encodeDocument(ctx context.Context, packages map[identity]map[evidence]struct{}, represented map[identity]bool) ([]byte, error) {
	components := []component{}
	for pkg, found := range packages {
		if represented[pkg] {
			continue
		}
		// Encode once. Sorting marshaled bytes inside the comparator repeated
		// the same work for every comparison in bundles with many occurrences.
		type encodedFile struct{ path, value string }
		files := make([]encodedFile, 0, len(found))
		for file := range found {
			encoded, err := json.Marshal(file)
			if err != nil {
				return nil, err
			}
			files = append(files, encodedFile{file.Path, string(encoded)})
		}
		slices.SortFunc(files, func(a, b encodedFile) int { return strings.Compare(a.value, b.value) })
		purl := pkg.purl()
		c := component{
			Type: "library", BOMRef: purl, Name: pkg.name, Version: pkg.version, PURL: purl,
			Properties: []property{{Name: "bomscan:provenance", Value: "shipped-javascript-artifact"}},
		}
		c.Evidence.Occurrences = []occurrence{}
		locations := make(map[string]bool)
		for _, file := range files {
			c.Properties = append(c.Properties, property{Name: "bomscan:bundled-js", Value: file.value})
			if !locations[file.path] {
				c.Properties = append(c.Properties, property{Name: fmt.Sprintf("syft:location:%d:path", len(locations)), Value: file.path})
				c.Evidence.Occurrences = append(c.Evidence.Occurrences, occurrence{Location: file.path})
				locations[file.path] = true
			}
		}
		components = append(components, c)
	}
	if len(components) == 0 {
		return nil, ctx.Err()
	}
	slices.SortFunc(components, func(a, b component) int { return strings.Compare(a.PURL, b.PURL) })
	document := struct {
		BOMFormat   string      `json:"bomFormat"`
		SpecVersion string      `json:"specVersion"`
		Version     int         `json:"version"`
		Components  []component `json:"components"`
	}{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: components}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (r *recorder) add(pkg identity, file evidence) {
	if r.packages[pkg] == nil {
		r.packages[pkg] = make(map[evidence]struct{})
	}
	r.packages[pkg][file] = struct{}{}
}
func (r *recorder) addBoundary(name string, fact boundaryFact) {
	if pkg, ok := packageOf(fact.Source); ok {
		kind := "module-boundary"
		if _, bun := locator(fact.Source); bun {
			kind = "bun-module-boundary"
		}
		r.add(pkg, evidence{Path: "/" + name, Kind: kind, Source: fact.Source, Line: fact.Line})
	}
}

func (pkg identity) purl() string {
	parts := strings.Split(pkg.name, "/")
	for i := range parts {
		if strings.HasPrefix(parts[i], "@") {
			parts[i] = "%40" + url.PathEscape(strings.TrimPrefix(parts[i], "@"))
		} else {
			parts[i] = url.PathEscape(parts[i])
		}
	}
	return "pkg:npm/" + strings.Join(parts, "/") + "@" + url.PathEscape(pkg.version)
}
func javascript(name string) bool {
	switch path.Ext(name) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
