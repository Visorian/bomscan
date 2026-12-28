package bundle

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	installedSource = "installed packages"
	vendorFileLimit = 64 << 10
)

// facade matches scripts that only import and re-export other files.
var facade = regexp.MustCompile(`^(?s:\s|;|//[^\n]*|/\*.*?\*/|["']use strict["']|` +
	`import\s*["'][^"']*["']|import\b[^;"'()=]*from\s*["'][^"']*["']|` +
	`export\s*\*[^;"'()=]*from\s*["'][^"']*["']|export\s*\{[^}]*\}(?:\s*from\s*["'][^"']*["'])?|` +
	`module\.exports\s*=\s*require\(["'][^"']*["']\))*$`)

// vendorParts returns the package names in a library chunk's file name, which
// bundlers may join with a plus sign.
func vendorParts(name string) []string {
	if !javascript(name) {
		return nil
	}
	switch path.Base(path.Dir(name)) {
	case "_libs", "libs", "_vendor", "vendor", "vendors":
		return strings.Split(strings.TrimSuffix(path.Base(name), path.Ext(name)), "+")
	}
	return nil
}

type versionSource struct {
	name   string
	root   string
	report bool
	facts  map[string][]identity
}

// resolver combines evidence with the files that describe it. A description
// applies to scripts below its directory in the same installed package: a
// dependency's own bundle says nothing about the application's versions.
type resolver struct {
	recorder
	files   map[string]*Artifact
	sources map[string][]versionSource
	size    func(string) (int64, bool)
}

func resolve(packages map[identity]map[evidence]struct{}, files map[string]*Artifact, build Build, size func(string) (int64, bool)) {
	r := resolver{recorder: recorder{packages: packages}, files: files, sources: make(map[string][]versionSource), size: size}
	for name, a := range files {
		if a == nil || len(a.Versions) == 0 {
			continue
		}
		dir := path.Dir(name)
		if a.Report && path.Base(dir) == ".vite" {
			dir = path.Dir(dir)
		}
		r.addVersions(dir, name, a.Report, a.Versions)
	}
	var facts []versionFact
	for name, versions := range build.Versions {
		for _, version := range versions {
			if fact, ok := newVersionFact(name, name, version); ok {
				facts = append(facts, fact)
			}
		}
	}
	r.addVersions(".", installedSource, false, facts)
	for _, sources := range r.sources {
		slices.SortFunc(sources, func(a, b versionSource) int { return strings.Compare(a.name, b.name) })
	}

	for name, a := range files {
		if a == nil {
			continue
		}
		for _, output := range a.Outputs {
			r.addOutput(name, output)
		}
		if a.Vendor {
			r.addVendorChunk(name)
		}
	}
	copied := make(map[string]bool, len(build.Copied))
	for _, name := range build.Copied {
		copied[scriptOf(name)] = true
	}
	for pkg, found := range packages {
		if pkg.version != "" {
			continue
		}
		delete(packages, pkg)
		for item := range found {
			script := item.GeneratedPath
			if script == "" {
				script = item.Path
			}
			if copied[scriptOf(script)] || copied[scriptOf(item.Path)] {
				continue
			}
			if resolved, source, reported, ok := r.version(pkg.name, strings.TrimPrefix(script, "/")); ok {
				item.VersionSource = source
				item.Supporting = item.Supporting || !reported
				r.add(resolved, item)
			}
		}
	}
}

// scriptOf gives a script and its source map the same key.
func scriptOf(name string) string {
	return strings.TrimSuffix(path.Clean("/"+name), ".map")
}

func (r *resolver) addVersions(dir, name string, report bool, versions []versionFact) {
	if len(versions) == 0 {
		return
	}
	facts := make(map[string][]identity, len(versions))
	for _, fact := range versions {
		if id := fact.identity(); !slices.Contains(facts[fact.Name], id) {
			facts[fact.Name] = append(facts[fact.Name], id)
		}
	}
	r.sources[dir] = append(r.sources[dir], versionSource{name: name, root: packageRoot(name), report: report, facts: facts})
}

// governing yields the descriptions that cover a script, nearest first.
func (r *resolver) governing(script string, yield func(versionSource) bool) {
	root := packageRoot(script)
	for dir := path.Dir(script); ; dir = path.Dir(dir) {
		for _, source := range r.sources[dir] {
			if source.root == root && !yield(source) {
				return
			}
		}
		if dir == "." {
			return
		}
	}
}

// version requires every description to agree. A license report covers only
// the packages of its bundle, so it can single out one of several versions
// in a lockfile but can't contradict it.
func (r *resolver) version(name, script string) (pkg identity, source string, fromReport, ok bool) {
	var reported, locked []identity
	var reportedBy, lockedBy string
	r.governing(script, func(source versionSource) bool {
		for _, id := range source.facts[name] {
			list, by := &locked, &lockedBy
			if source.report {
				if id.version == "" {
					continue
				}
				list, by = &reported, &reportedBy
			}
			if *by == "" {
				*by = source.name
			}
			if !slices.Contains(*list, id) {
				*list = append(*list, id)
			}
		}
		return true
	})
	candidates, by := reported, reportedBy
	if len(candidates) == 0 {
		candidates, by = locked, lockedBy
	}
	if len(candidates) != 1 || candidates[0].version == "" || len(locked) > 0 && !slices.Contains(locked, candidates[0]) {
		return identity{}, "", false, false
	}
	if by != installedSource {
		by = "/" + by
	}
	return candidates[0], by, len(reported) > 0, true
}

// addOutput accepts a bundler's byte counts only for a script of the exact
// size that it wrote.
func (r *resolver) addOutput(metafile string, output outputFact) {
	script, size, ok := r.findOutput(metafile, output.Path)
	if !ok || size != output.Size {
		return
	}
	for _, source := range output.Sources {
		if pkg, ok := packageOf(source); ok {
			r.add(pkg, evidence{Path: "/" + metafile, Kind: "bundler-metafile", Source: source, GeneratedPath: "/" + script})
		}
	}
}

// findOutput looks for a script relative to the metafile's directory and its
// parents. An image may omit leading directories of the build's output path.
func (r *resolver) findOutput(metafile, output string) (string, int64, bool) {
	root := packageRoot(metafile)
	relative := strings.TrimPrefix(path.Clean("/"+output), "/")
	for {
		for dir := path.Dir(metafile); ; dir = path.Dir(dir) {
			script := path.Join(dir, relative)
			if packageRoot(script) == root {
				if size, ok := r.size(script); ok {
					return script, size, true
				}
			}
			if dir == "." {
				break
			}
		}
		var ok bool
		if _, relative, ok = strings.Cut(relative, "/"); !ok {
			return "", 0, false
		}
	}
}

// addVendorChunk accepts a library chunk when a license report lists every
// package in its name. Neither the name nor the report is evidence alone.
func (r *resolver) addVendorChunk(script string) {
	parts := vendorParts(script)
	// Only _libs is known to hold chunks named after scoped packages.
	scoped := path.Base(path.Dir(script)) == "_libs"
	r.governing(script, func(source versionSource) bool {
		if !source.report {
			return true
		}
		names := make([]string, 0, len(parts))
		for _, part := range parts {
			name := source.packageNamed(part, scoped)
			if name == "" {
				return true
			}
			names = append(names, name)
		}
		for _, name := range names {
			r.add(identity{name: name}, evidence{Path: "/" + script, Kind: "reported-vendor-chunk", Source: "/" + source.name, Supporting: true})
		}
		return false
	})
}

// packageNamed finds the only reported package with this name. The name may
// omit a scope only if scoped is set, but is ambiguous either way.
func (s versionSource) packageNamed(base string, scoped bool) string {
	found := ""
	for name := range s.facts {
		if path.Base(name) != base {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	if found != base && !scoped {
		return ""
	}
	return found
}
