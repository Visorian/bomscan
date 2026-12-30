package bundle

import (
	"encoding/json"
	"regexp"
	"strings"
)

type npmLockEntry struct {
	Name         string                   `json:"name"`
	Version      string                   `json:"version"`
	Dependencies map[string]*npmLockEntry `json:"dependencies"`
}

func parseNPMLock(data []byte) []versionFact {
	var lock struct {
		Packages map[string]struct {
			Name                 string            `json:"name"`
			Version              string            `json:"version"`
			Resolved             string            `json:"resolved"`
			Dependencies         map[string]string `json:"dependencies"`
			DevDependencies      map[string]string `json:"devDependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			PeerDependencies     map[string]string `json:"peerDependencies"`
		} `json:"packages"`
		Dependencies map[string]*npmLockEntry `json:"dependencies"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil
	}
	var facts []versionFact
	add := func(name, pkg, version string) {
		if fact, ok := newVersionFact(name, pkg, version); ok {
			facts = append(facts, fact)
		}
	}
	for key, entry := range lock.Packages {
		// A resolved HTTPS URL can be either a registry archive or a direct tarball.
		for _, deps := range []map[string]string{entry.Dependencies, entry.DevDependencies, entry.OptionalDependencies, entry.PeerDependencies} {
			for name, spec := range deps {
				if strings.ContainsAny(spec, ":/") && !strings.HasPrefix(spec, "npm:") {
					add(name, name, "")
				}
			}
		}
		if _, name, _ := splitPackage(key); name != "" {
			pkg := entry.Name
			if pkg == "" {
				pkg = name
			}
			if strings.HasPrefix(entry.Resolved, "git") || strings.HasPrefix(entry.Resolved, "file:") {
				entry.Version = ""
			}
			add(name, pkg, entry.Version)
		}
	}
	if len(lock.Packages) > 0 {
		return facts
	}
	pending := []map[string]*npmLockEntry{lock.Dependencies}
	for len(pending) > 0 {
		dependencies := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for name, entry := range dependencies {
			if entry == nil {
				continue
			}
			pkg, version := name, entry.Version
			if alias, ok := strings.CutPrefix(version, "npm:"); ok {
				pkg, version = splitDescriptor(alias)
			}
			add(name, pkg, version)
			pending = append(pending, entry.Dependencies)
		}
	}
	return facts
}

// splitDescriptor splits name@range, leaving a scope's @ in the name.
func splitDescriptor(value string) (name, rest string) {
	if value == "" {
		return "", ""
	}
	if i := strings.IndexByte(value[1:], '@') + 1; i > 0 {
		return value[:i], value[i+1:]
	}
	return "", value
}

// Bun writes each package on one line.
var bunPackage = regexp.MustCompile(`(?m)^\s+"([^"\\]+)": \["([^"\\]+)"`)

func parseBunLock(data []byte) []versionFact {
	var facts []versionFact
	for _, match := range bunPackage.FindAllSubmatch(data, -1) {
		// A nested key lists its parents, such as parent/@scope/name.
		parts := strings.Split(string(match[1]), "/")
		name := parts[len(parts)-1]
		if len(parts) > 1 && strings.HasPrefix(parts[len(parts)-2], "@") {
			name = parts[len(parts)-2] + "/" + name
		}
		pkg, version := splitDescriptor(string(match[2]))
		if fact, ok := newVersionFact(name, pkg, version); ok && pkg != "" {
			facts = append(facts, fact)
		}
	}
	return facts
}

// parseYarnLock reads both the classic format and Berry's YAML.
func parseYarnLock(data []byte) []versionFact {
	var facts []versionFact
	var descriptors []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != ' ' {
			descriptors = strings.Split(strings.ReplaceAll(strings.TrimSuffix(line, ":"), `"`, ""), ", ")
			continue
		}
		version, ok := strings.CutPrefix(line, "  version")
		if !ok {
			continue
		}
		classic := !strings.HasPrefix(version, ":")
		version = strings.Trim(version, `: "`)
		for _, descriptor := range descriptors {
			name, spec := splitDescriptor(descriptor)
			pkg, resolved := name, version
			if alias, ok := strings.CutPrefix(spec, "npm:"); ok {
				if target, _ := splitDescriptor(alias); target != "" {
					pkg = target
				} else if classic {
					// Yarn 1 uses npm: for aliases, even without an explicit range.
					resolved = ""
				}
			} else if strings.ContainsAny(spec, ":/") {
				resolved = "" // Git, owner/repo, file, patch or workspace
			}
			if fact, ok := newVersionFact(name, pkg, resolved); ok {
				facts = append(facts, fact)
			}
		}
		descriptors = nil
	}
	return facts
}

// parsePNPMLock reads package keys and the aliases among dependency values.
// pnpm always writes this block layout.
func parsePNPMLock(data []byte) []versionFact {
	var facts []versionFact
	add := func(name, pkg, version string) {
		if fact, ok := newVersionFact(name, pkg, version); ok {
			facts = append(facts, fact)
		}
	}
	packages, parent := false, ""
	for line := range strings.Lines(string(data)) {
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		text = strings.TrimRight(text, "\r\n")
		if text == "" || text[0] == '#' {
			continue
		}
		if indent == 0 {
			packages = text == "packages:"
			continue
		}
		key, value, ok := strings.Cut(text, ": ")
		key, value = strings.Trim(strings.TrimSuffix(key, ":"), `'"`), strings.Trim(value, `'"`)
		if indent == 2 && packages {
			if name, version := splitPNPMKey(key); name != "" {
				add(name, name, version)
			}
			continue
		}
		if packages && indent == 4 && key == "name" {
			// Older pnpm lockfiles store Git packages under a repository key.
			add(value, value, "")
			continue
		}
		if !ok {
			parent = key
			continue
		}
		// A version can have peers, as in 1.2.3_react@18.2.0.
		if version, _, _ := strings.Cut(value, "_"); key == "specifier" || npmVersion.MatchString(version) {
			continue
		}
		if key == "version" {
			key = parent
		}
		if strings.HasPrefix(value, "link:") || strings.HasPrefix(value, "file:") {
			add(key, key, "")
		} else if name, version := splitPNPMKey(value); name != key && validIdentity(name, version) {
			add(key, name, version)
		}
	}
	return facts
}

// splitPNPMKey accepts name@1.2.3(peer), and the older /name@1.2.3 and
// /name/1.2.3_peer.
func splitPNPMKey(key string) (name, version string) {
	key, _, _ = strings.Cut(key, "(")
	key, legacy := strings.CutPrefix(key, "/")
	name, version = splitDescriptor(key)
	if i := strings.LastIndexByte(key, '/'); legacy && i > 0 && (name == "" || !npmName.MatchString(name)) {
		name, version = key[:i], key[i+1:]
	}
	version, _, _ = strings.Cut(version, "_")
	return name, version
}
