package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// identity is a package without its version: the PURL type, namespace and
// name. Qualifiers and subpaths describe locations or distributions, not the
// package, so they are dropped. Components without a PURL are kept under the
// "no-purl" ecosystem by component type and name.
type identity struct {
	ecosystem string
	name      string
}

type inventory map[identity]map[string]bool

func parseInventory(data []byte) (inventory, error) {
	var document struct {
		BomFormat  string `json:"bomFormat"`
		Components []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if document.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("not a CycloneDX document")
	}
	result := make(inventory)
	for _, component := range document.Components {
		id, version := identity{"no-purl", component.Type + "/" + component.Name}, component.Version
		if component.PURL != "" {
			var err error
			if id, version, err = parsePURL(component.PURL); err != nil {
				return nil, err
			}
		}
		if result[id] == nil {
			result[id] = make(map[string]bool)
		}
		result[id][version] = true
	}
	return result, nil
}

func parsePURL(value string) (identity, string, error) {
	rest, ok := strings.CutPrefix(value, "pkg:")
	if !ok {
		return identity{}, "", fmt.Errorf("invalid package URL %q", value)
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	kind, path, ok := strings.Cut(rest, "/")
	if !ok || kind == "" || path == "" {
		return identity{}, "", fmt.Errorf("invalid package URL %q", value)
	}
	// Namespaces encode "@" (npm scopes) as %40, so a literal "@" after the last
	// "/" separates the version.
	var version string
	if at := strings.LastIndex(path, "@"); at > strings.LastIndex(path, "/") {
		path, version = path[:at], path[at+1:]
	}
	name, err := url.PathUnescape(path)
	if err != nil {
		return identity{}, "", fmt.Errorf("invalid package URL %q: %w", value, err)
	}
	if version, err = url.PathUnescape(version); err != nil {
		return identity{}, "", fmt.Errorf("invalid package URL %q: %w", value, err)
	}
	return identity{strings.ToLower(kind), name}, version, nil
}

type mismatch struct {
	Package string   `json:"package"`
	Build   []string `json:"build"`
	Fetch   []string `json:"fetch"`
}

// counts are package versions, except VersionMismatched: an identity with two
// versions counts twice. Missing and Extra count versions whose identity is
// absent from the other inventory. VersionMismatched counts identities present
// in both with different version sets; their common versions count as shared.
type counts struct {
	BuildPackages     int `json:"buildPackages"`
	FetchPackages     int `json:"fetchPackages"`
	Shared            int `json:"shared"`
	Missing           int `json:"missing"`
	Extra             int `json:"extra"`
	VersionMismatched int `json:"versionMismatched"`
}

type ecosystemDiff struct {
	counts
	MissingPackages           []string   `json:"missingPackages"`
	ExtraPackages             []string   `json:"extraPackages"`
	VersionMismatchedPackages []mismatch `json:"versionMismatchedPackages"`
}

func versions(set map[string]bool) []string {
	result := make([]string, 0, len(set))
	for version := range set {
		result = append(result, version)
	}
	slices.Sort(result)
	return result
}

func label(name string, set map[string]bool) string {
	return name + "@" + strings.Join(versions(set), ",")
}

// compare reports the build inventory against the published image's fetch
// inventory: missing packages are only in the published image, extra packages
// only in the build.
func compare(build, fetch inventory) (map[string]*ecosystemDiff, counts) {
	result := make(map[string]*ecosystemDiff)
	entry := func(ecosystem string) *ecosystemDiff {
		if result[ecosystem] == nil {
			result[ecosystem] = &ecosystemDiff{MissingPackages: []string{}, ExtraPackages: []string{}, VersionMismatchedPackages: []mismatch{}}
		}
		return result[ecosystem]
	}
	for id, built := range build {
		diff := entry(id.ecosystem)
		diff.BuildPackages += len(built)
		published, ok := fetch[id]
		if !ok {
			diff.Extra += len(built)
			diff.ExtraPackages = append(diff.ExtraPackages, label(id.name, built))
			continue
		}
		equal := len(built) == len(published)
		for version := range built {
			if published[version] {
				diff.Shared++
			} else {
				equal = false
			}
		}
		if !equal {
			diff.VersionMismatched++
			diff.VersionMismatchedPackages = append(diff.VersionMismatchedPackages, mismatch{id.name, versions(built), versions(published)})
		}
	}
	for id, published := range fetch {
		diff := entry(id.ecosystem)
		diff.FetchPackages += len(published)
		if _, ok := build[id]; !ok {
			diff.Missing += len(published)
			diff.MissingPackages = append(diff.MissingPackages, label(id.name, published))
		}
	}
	var sum counts
	for _, diff := range result {
		slices.Sort(diff.MissingPackages)
		slices.Sort(diff.ExtraPackages)
		slices.SortFunc(diff.VersionMismatchedPackages, func(a, b mismatch) int { return strings.Compare(a.Package, b.Package) })
		sum.BuildPackages += diff.BuildPackages
		sum.FetchPackages += diff.FetchPackages
		sum.Shared += diff.Shared
		sum.Missing += diff.Missing
		sum.Extra += diff.Extra
		sum.VersionMismatched += diff.VersionMismatched
	}
	return result, sum
}
