package bundle

import (
	"path"
	"regexp"
	"strings"
)

var (
	// The cache uses a locator hash and a checksum, an unplugged package only the hash.
	yarnArchive   = regexp.MustCompile(`^(.+)-[0-9a-f]{10}-[0-9a-z]+\.zip$`)
	yarnUnplugged = regexp.MustCompile(`^(.+)-[0-9a-f]{10}$`)
)

// packageOf returns the npm package that owns a bundler's source path. The
// version is empty unless the package manager's store encodes it in the path.
func packageOf(source string) (identity, bool) {
	if pkg, ok := locator(source); ok {
		return pkg, true
	}
	// Rollup's virtual modules and esbuild's disabled ones hold no package code.
	// A webpack loader chain names build tools, as does the query of its result.
	if strings.HasPrefix(source, "\x00") || strings.HasPrefix(source, "(disabled):") || strings.Contains(source, "!") {
		return identity{}, false
	}
	source, _, _ = strings.Cut(source, "?")
	parent, name, file := splitPackage(source)
	if name == "" || file == "" {
		return identity{}, false
	}
	store := path.Base(parent)
	switch path.Base(path.Dir(parent)) {
	case ".bun":
		// The locator above needs a path that includes the outer node_modules.
		if pkg, ok := parseLocatorStore(store); ok && pkg.name == name {
			return pkg, true
		}
		if owner, _, _ := parseStore(store); owner == name {
			return identity{}, false
		}
	case ".pnpm", ".deno":
		owner, version, truncated := parseStore(store)
		if owner == name && !truncated {
			return identity{name, version}, validIdentity(name, version)
		}
	default:
		entry, ok := strings.CutPrefix(store, strings.Replace(name, "/", "-", 1)+"-npm-")
		if !ok {
			break
		}
		match := yarnArchive.FindStringSubmatch(entry)
		if match == nil {
			match = yarnUnplugged.FindStringSubmatch(entry)
		}
		if match != nil && validIdentity(name, match[1]) {
			return identity{name, match[1]}, true
		}
	}
	return identity{name: name}, true
}

// splitPackage splits a path at its innermost installed package.
func splitPackage(source string) (parent, name, file string) {
	i := strings.LastIndex(source, nodeModulesSuffix)
	if i < 0 || i > 0 && source[i-1] != '/' {
		return "", "", ""
	}
	name, file, _ = strings.Cut(source[i+len(nodeModulesSuffix):], "/")
	if strings.HasPrefix(name, "@") {
		base, rest, _ := strings.Cut(file, "/")
		name, file = name+"/"+base, rest
	}
	// Dot directories such as .vite/deps hold tool output.
	base := path.Base(name)
	if !npmName.MatchString(name) || base[0] == '.' || base[0] == '_' {
		return "", "", ""
	}
	return strings.TrimSuffix(source[:i], "/"), name, file
}

// parseStore reads a virtual store directory such as @scope+name@1.2.3_peer@4.0.0.
func parseStore(store string) (name, version string, truncated bool) {
	if store == "" {
		return "", "", false
	}
	separator := strings.IndexByte(store[1:], '@') + 1
	if separator == 0 {
		return "", "", false
	}
	name, version = store[:separator], store[separator+1:]
	if name[0] == '@' {
		name = strings.Replace(name, "+", "/", 1)
	}
	version, suffix, _ := strings.Cut(version, "_")
	// pnpm cuts names at 60 or 120 bytes and appends a hash, possibly
	// in the middle of the version.
	truncated = (len(suffix) == 26 || len(suffix) == 32) && (len(store) == 60 || len(store) == 120)
	return name, version, truncated
}

// packageRoot is the installed package directory containing name, or empty for
// files of the application itself.
func packageRoot(name string) string {
	parent, pkg, _ := splitPackage(name)
	if pkg == "" {
		return ""
	}
	return path.Join(parent, "node_modules", pkg)
}
